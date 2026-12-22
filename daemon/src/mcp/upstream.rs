//! Connections to MCP servers. Every JSON-RPC ID sent upstream is minted here.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use http::header::{ACCEPT, CONTENT_TYPE, HOST};
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use serde_json::{json, Map, Value};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin};
use tokio::sync::{mpsc, oneshot};

use crate::brake::Registration;
use crate::canonical::wire_bytes;
use crate::contain::{launch, Launch};
use crate::core::{Core, Progress};
use crate::egress::{credential_header, exchange, host_header};
use crate::error::{lock, Error, Result};
use crate::mcp::http::{encode_header_value, sse_events, Endpoint};
use crate::mcp::server::McpServer;
use crate::mcp::{parse_message, Message, META_VERSION, SESSION_VERSION, STATELESS_VERSION};
use crate::policy::Server;

/// Who is waiting for a response. An upstream ID maps to exactly one of these.
#[derive(Debug, Clone, PartialEq)]
pub struct Caller {
    pub session: String,
    /// The agent's own request ID.
    pub client_id: Value,
}

struct Waiting {
    caller: Caller,
    reply: oneshot::Sender<Map<String, Value>>,
    progress: Option<ProgressTo>,
}

/// Enough for any real progress bar, and a bound on what a hostile server can
/// queue for an agent that is not reading.
const MAX_PROGRESS: u32 = 1000;
const MAX_PROGRESS_TEXT: usize = 1024;

/// Where an agent wants progress for one request.
pub struct ProgressTo {
    /// The agent's own token. The upstream is given ours instead.
    token: Value,
    agent: mpsc::UnboundedSender<Value>,
    left: u32,
}

impl ProgressTo {
    pub fn new(token: Value, agent: mpsc::UnboundedSender<Value>) -> Self {
        Self {
            token,
            agent,
            left: MAX_PROGRESS,
        }
    }

    /// Rebuilds one update from the fields the protocol defines.
    fn relay(&mut self, server: &McpServer, params: &Map<String, Value>) {
        if self.left == 0 || !params.get("progress").is_some_and(Value::is_number) {
            return;
        }
        self.left -= 1;
        let mut found = Map::new();
        for name in ["progress", "total"] {
            if let Some(number) = params.get(name).filter(|value| value.is_number()) {
                found.insert(name.into(), number.clone());
            }
        }
        if let Some(text) = params.get("message").and_then(Value::as_str) {
            found.insert("message".into(), text.into());
        }
        let (mut found, leaked) = server.scrub_progress(Value::Object(found));
        if leaked {
            self.left = 0;
        }
        // Cut after scrubbing, so that no part of a secret is left at the end.
        if let Some(text) = found.get("message").and_then(Value::as_str) {
            let text: String = text.chars().take(MAX_PROGRESS_TEXT).collect();
            found["message"] = text.into();
        }
        found["progressToken"] = self.token.clone();
        let _ = self.agent.send(json!({
            "jsonrpc": "2.0", "method": "notifications/progress", "params": found,
        }));
    }
}

/// One request to forward, already validated.
pub struct Forward {
    pub caller: Caller,
    pub method: String,
    pub params: Map<String, Value>,
    /// `Mcp-Param-*` headers, used by HTTP upstreams only.
    pub headers: Vec<(HeaderName, String)>,
    /// Stdio upstreams only: an HTTP answer is read whole, so nothing is interim.
    pub progress: Option<ProgressTo>,
}

pub enum Link {
    Stdio(StdioLink),
    Http(Box<HttpLink>),
}

impl Link {
    pub fn is_alive(&self) -> bool {
        match self {
            Link::Stdio(link) => link.alive.load(Ordering::SeqCst),
            Link::Http(link) => link.alive.load(Ordering::SeqCst),
        }
    }

    /// Whether the server says when its tools change. Over HTTP no channel is held
    /// open for it, and since MCP 2026-07-28 it may only tell clients that
    /// subscribed. airlockd checks before every use instead, which does not depend
    /// on the server's honesty.
    pub fn announces_changes(&self) -> bool {
        match self {
            Link::Stdio(link) => !link.stateless.load(Ordering::SeqCst),
            Link::Http(_) => false,
        }
    }

    /// Returns the response body, holding `result` or `error`.
    pub async fn request(
        &self,
        forward: Forward,
        progress: &Progress,
    ) -> Result<Map<String, Value>> {
        match self {
            Link::Stdio(link) => link.request(forward, progress).await,
            Link::Http(link) => link.request(forward, progress).await,
        }
    }

    pub async fn notify(&self, method: &str, params: Map<String, Value>) -> Result<()> {
        match self {
            Link::Stdio(link) => link.send(&notification(method, params), None).await,
            Link::Http(link) => link.notify(method, params).await,
        }
    }

    /// Records the version used from here on.
    pub fn set_version(&self, version: &str) {
        let stateless = version == STATELESS_VERSION;
        match self {
            Link::Stdio(link) => link.stateless.store(stateless, Ordering::SeqCst),
            Link::Http(link) => {
                link.stateless.store(stateless, Ordering::SeqCst);
                *lock(&link.version) = version.to_string();
            }
        }
    }
}

fn notification(method: &str, params: Map<String, Value>) -> Value {
    let mut message = json!({ "jsonrpc": "2.0", "method": method });
    if !params.is_empty() {
        message["params"] = params.into();
    }
    message
}

fn request(id: u64, method: &str, params: &Map<String, Value>) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
}

/// The proxy's own identity. The agent's `_meta` is never forwarded.
fn add_meta(params: &mut Map<String, Value>, allowed: &[String]) {
    params.insert(
        "_meta".into(),
        json!({
            META_VERSION: STATELESS_VERSION,
            "io.modelcontextprotocol/clientInfo": client_info(),
            "io.modelcontextprotocol/clientCapabilities": capabilities(allowed),
        }),
    );
}

pub fn client_info() -> Value {
    json!({ "name": "airlockd", "version": env!("CARGO_PKG_VERSION") })
}

/// Declares only what the policy allows, so honest servers never ask for more.
pub fn capabilities(allowed: &[String]) -> Value {
    let mut out = Map::new();
    for method in allowed {
        let name = method.split('/').next().unwrap_or(method);
        out.insert(name.to_string(), json!({}));
    }
    Value::Object(out)
}

/// Reads one newline-terminated message without buffering more than `max` bytes.
/// `Ok(None)` is a clean end of input.
pub async fn read_line(
    reader: &mut (impl AsyncBufRead + Unpin),
    max: usize,
) -> Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    let read = reader
        .take(max as u64 + 1)
        .read_until(b'\n', &mut line)
        .await
        .map_err(|error| Error::io("read", error))?;
    if read == 0 {
        return Ok(None);
    }
    if line.pop() != Some(b'\n') {
        // Either too long or cut off mid-message. Both leave the stream unframed.
        crate::fail!(
            "UNFRAMED_INPUT",
            "message is truncated or exceeds {max} bytes"
        );
    }
    Ok(Some(line))
}

struct Pipe {
    pipe: ChildStdin,
    /// True while a message is partly written. A timeout can drop the write
    /// there, and the next message would then continue the fragment.
    torn: bool,
}

pub struct StdioLink {
    alive: Arc<AtomicBool>,
    stateless: AtomicBool,
    next_id: AtomicU64,
    waiting: Arc<Mutex<HashMap<u64, Waiting>>>,
    stdin: tokio::sync::Mutex<Pipe>,
    allowed: Vec<String>,
    /// Dropping it kills the process group.
    _registration: Registration,
}

/// Forgets a waiting caller when its request ends for any reason.
struct Forget<'a>(&'a StdioLink, u64);

impl Drop for Forget<'_> {
    fn drop(&mut self) {
        lock(&self.0.waiting).remove(&self.1);
    }
}

impl StdioLink {
    pub fn spawn(core: &Arc<Core>, config: &Server, owner: Weak<McpServer>) -> Result<Self> {
        let Some((program, args)) = config.command.split_first() else {
            crate::fail!("INVALID_POLICY", "mcp '{}' has no command", config.name);
        };
        let mut env = BTreeMap::new();
        for name in &config.env_passthrough {
            if let Some(value) = std::env::var_os(name) {
                env.insert(name.into(), value);
            }
        }
        for (name, value) in &config.env {
            let value = match value.strip_prefix("vault:") {
                Some(secret) => core.vault.get(secret)?,
                None => value,
            };
            env.insert(name.into(), value.into());
        }
        let (mut child, registration) = launch(
            &core.brake,
            &Launch {
                program: Path::new(program),
                args,
                env,
                cwd: config.cwd.as_deref(),
                uid: config.uid,
                gid: config.gid,
                keep_stdin: true,
            },
        )?;
        let missing = || Error::new("SPAWN_FAILED", "child has no standard streams");
        let stdin = child.stdin.take().ok_or_else(missing)?;
        let stdout = child.stdout.take().ok_or_else(missing)?;
        if let Some(stderr) = child.stderr.take() {
            tokio::spawn(relay_stderr(
                core.clone(),
                config.name.clone(),
                BufReader::new(stderr),
            ));
        }
        let link = Self {
            alive: Arc::new(AtomicBool::new(true)),
            stateless: AtomicBool::new(false),
            next_id: AtomicU64::new(0),
            waiting: Arc::default(),
            stdin: tokio::sync::Mutex::new(Pipe {
                pipe: stdin,
                torn: false,
            }),
            allowed: config.allow_server_requests.clone(),
            _registration: registration,
        };
        tokio::spawn(read_upstream(
            child,
            BufReader::new(stdout),
            config.max_response_bytes,
            link.alive.clone(),
            link.waiting.clone(),
            owner,
        ));
        Ok(link)
    }

    pub async fn send(&self, message: &Value, progress: Option<&Progress>) -> Result<()> {
        let mut bytes = wire_bytes(message);
        bytes.push(b'\n');
        let mut stdin = self.stdin.lock().await;
        if stdin.torn {
            self.alive.store(false, Ordering::SeqCst);
            crate::fail!("UPSTREAM_CLOSED", "an earlier message was cut off");
        }
        if let Some(progress) = progress {
            progress.dispatched();
        }
        stdin.torn = true;
        let write = async {
            stdin.pipe.write_all(&bytes).await?;
            stdin.pipe.flush().await
        };
        write
            .await
            .map_err(|error| Error::new("UPSTREAM_CLOSED", error.to_string()))?;
        stdin.torn = false;
        Ok(())
    }

    async fn request(
        &self,
        mut forward: Forward,
        progress: &Progress,
    ) -> Result<Map<String, Value>> {
        if self.stateless.load(Ordering::SeqCst) {
            add_meta(&mut forward.params, &self.allowed);
        }
        let id = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        if forward.progress.is_some() {
            let meta = forward.params.entry("_meta").or_insert_with(|| json!({}));
            meta["progressToken"] = id.into();
        }
        let (reply, answer) = oneshot::channel();
        {
            let mut waiting = lock(&self.waiting);
            if waiting.values().any(|other| other.caller == forward.caller) {
                crate::fail!("DUPLICATE_ID", "this request id is already in flight");
            }
            waiting.insert(
                id,
                Waiting {
                    caller: forward.caller,
                    reply,
                    progress: forward.progress,
                },
            );
        }
        let _forget = Forget(self, id);
        if !self.alive.load(Ordering::SeqCst) {
            crate::fail!("UPSTREAM_CLOSED", "the MCP server is not running");
        }
        let message = request(id, &forward.method, &forward.params);
        self.send(&message, Some(progress)).await?;
        let body = answer
            .await
            .map_err(|_| Error::new("UPSTREAM_CLOSED", "the MCP server exited"))?;
        progress.answered();
        Ok(body)
    }

    /// The upstream ID of a caller's in-flight request.
    pub fn upstream_id(&self, caller: &Caller) -> Option<u64> {
        lock(&self.waiting)
            .iter()
            .find(|(_, waiting)| waiting.caller == *caller)
            .map(|(id, _)| *id)
    }
}

async fn read_upstream(
    mut child: Child,
    mut stdout: impl AsyncBufRead + Unpin,
    max: usize,
    alive: Arc<AtomicBool>,
    waiting: Arc<Mutex<HashMap<u64, Waiting>>>,
    owner: Weak<McpServer>,
) {
    // An unframed or oversized message ends the connection: resynchronising could
    // pair a response with the wrong request.
    while let Ok(Some(line)) = read_line(&mut stdout, max).await {
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let Some(server) = owner.upgrade() else { break };
        match parse_message(&line, max) {
            Ok(Message::Response { id, body }) => {
                let found = id.as_u64().and_then(|id| lock(&waiting).remove(&id));
                // An unknown ID is late, duplicated or invented. It is dropped.
                if let Some(found) = found {
                    let _ = found.reply.send(body);
                }
            }
            Ok(Message::Request { id, method, params }) => {
                server.upstream_request(Some(id), &method, params);
            }
            Ok(Message::Notification { method, params }) if method == "notifications/progress" => {
                let id = params.get("progressToken").and_then(Value::as_u64);
                let mut waiting = lock(&waiting);
                // Only for a request still in flight that asked for it.
                let found = id.and_then(|id| waiting.get_mut(&id));
                if let Some(to) = found.and_then(|waiting| waiting.progress.as_mut()) {
                    to.relay(&server, &params);
                }
            }
            Ok(Message::Notification { method, .. }) => server.upstream_notification(&method),
            Err(error) => server.upstream_garbage(error),
        }
    }
    alive.store(false, Ordering::SeqCst);
    lock(&waiting).clear();
    let _ = child.start_kill();
    let _ = child.wait().await;
}

async fn relay_stderr(core: Arc<Core>, name: String, mut stderr: impl AsyncBufRead + Unpin) {
    while let Ok(Some(line)) = read_line(&mut stderr, 64 * 1024).await {
        let text = String::from_utf8_lossy(&line);
        eprintln!("[{name}] {}", core.scrubber.scrub_text(&text).0);
    }
}

pub struct HttpLink {
    alive: AtomicBool,
    stateless: AtomicBool,
    next_id: AtomicU64,
    endpoint: Endpoint,
    config: Server,
    core: Arc<Core>,
    owner: Weak<McpServer>,
    session: Mutex<Option<HeaderValue>>,
    version: Mutex<String>,
}

impl HttpLink {
    pub fn new(
        core: &Arc<Core>,
        config: &Server,
        endpoint: Endpoint,
        owner: Weak<McpServer>,
    ) -> Self {
        Self {
            alive: AtomicBool::new(true),
            stateless: AtomicBool::new(false),
            next_id: AtomicU64::new(0),
            endpoint,
            config: config.clone(),
            core: core.clone(),
            owner,
            session: Mutex::default(),
            version: Mutex::new(SESSION_VERSION.into()),
        }
    }

    fn headers(
        &self,
        method: &str,
        params: &Map<String, Value>,
        extra: &[(HeaderName, String)],
    ) -> Result<HeaderMap> {
        let value = |text: &str| {
            HeaderValue::from_str(text)
                .map_err(|_| Error::new("INVALID_HEADER", "value does not fit in a header"))
        };
        let endpoint = &self.endpoint;
        let stateless = self.stateless.load(Ordering::SeqCst);
        let mut out = HeaderMap::new();
        out.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        out.insert(
            ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream"),
        );
        let host = host_header(&endpoint.host, endpoint.port, endpoint.tls);
        out.insert(HOST, value(&host)?);
        let version = lock(&self.version).clone();
        out.insert("mcp-protocol-version", value(&version)?);
        if stateless {
            out.insert("mcp-method", value(method)?);
            let name = match method {
                "tools/call" | "prompts/get" => params.get("name"),
                "resources/read" => params.get("uri"),
                _ => None,
            };
            if let Some(name) = name.and_then(Value::as_str) {
                out.insert("mcp-name", value(&encode_header_value(name))?);
            }
            for (name, text) in extra {
                out.insert(name.clone(), value(&encode_header_value(text))?);
            }
        } else if let Some(session) = lock(&self.session).as_ref() {
            out.insert("mcp-session-id", session.clone());
        }
        if let Some(credential) = &self.config.credential {
            let (name, value) = credential_header(&self.core, credential)?;
            out.insert(name, value);
        }
        Ok(out)
    }

    async fn post(
        &self,
        message: &Value,
        headers: HeaderMap,
        progress: &Progress,
        expect: Option<u64>,
    ) -> Result<crate::egress::Reply> {
        let endpoint = &self.endpoint;
        let timeout = Duration::from_secs(10);
        let stream = match endpoint.loopback {
            Some(address) => crate::net::connect_loopback(address, timeout).await?,
            None => {
                self.core
                    .connector
                    .connect(&endpoint.host, endpoint.port, endpoint.tls, timeout)
                    .await?
            }
        };
        // A server may hold the stream open after answering.
        let complete = |headers: &HeaderMap, body: &[u8]| {
            is_sse(headers)
                && (body.ends_with(b"\n\n") || body.ends_with(b"\r\n\r\n"))
                && sse_events(body).iter().any(|event| {
                    let message = parse_message(event, body.len());
                    matches!(message, Ok(Message::Response { id, .. }) if id.as_u64() == expect)
                })
        };
        let reply = exchange(
            stream,
            Method::POST,
            &endpoint.path,
            headers,
            wire_bytes(message),
            self.config.max_response_bytes,
            progress,
            complete,
        )
        .await?;
        if reply.status == http::StatusCode::NOT_FOUND && lock(&self.session).is_some() {
            // The server ended the session; the next call starts a new one.
            self.alive.store(false, Ordering::SeqCst);
        }
        Ok(reply)
    }

    async fn notify(&self, method: &str, params: Map<String, Value>) -> Result<()> {
        let headers = self.headers(method, &params, &[])?;
        let message = notification(method, params);
        self.post(&message, headers, &Progress::default(), None)
            .await
            .map(|_| ())
    }

    async fn request(
        &self,
        mut forward: Forward,
        progress: &Progress,
    ) -> Result<Map<String, Value>> {
        if self.stateless.load(Ordering::SeqCst) {
            add_meta(&mut forward.params, &self.config.allow_server_requests);
        }
        let id = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        let headers = self.headers(&forward.method, &forward.params, &forward.headers)?;
        let message = request(id, &forward.method, &forward.params);
        let reply = self.post(&message, headers, progress, Some(id)).await?;
        if forward.method == "initialize" {
            *lock(&self.session) = reply.headers.get("mcp-session-id").cloned();
        }
        let max = self.config.max_response_bytes;
        let messages = if is_sse(&reply.headers) {
            sse_events(&reply.body)
        } else {
            vec![reply.body]
        };
        let mut answer = None;
        for raw in messages {
            match parse_message(&raw, max) {
                Ok(Message::Response { id: found, body }) if found == id => answer = Some(body),
                // Another ID on this exchange can only be a confused or hostile server.
                Ok(Message::Response { .. }) => {}
                Ok(Message::Request { method, params, .. }) => {
                    if let Some(owner) = self.owner.upgrade() {
                        // Replying would need a second POST, so none are forwarded.
                        owner.upstream_request(None, &method, params);
                    }
                }
                Ok(Message::Notification { method, .. }) => {
                    if let Some(owner) = self.owner.upgrade() {
                        owner.upstream_notification(&method);
                    }
                }
                Err(error) => return Err(Error::new("UPSTREAM_ERROR", error.to_string())),
            }
        }
        answer.ok_or_else(|| {
            Error::new(
                "UPSTREAM_ERROR",
                format!("HTTP {} without a matching response", reply.status.as_u16()),
            )
        })
    }
}

fn is_sse(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .is_some_and(|value| value.as_bytes().starts_with(b"text/event-stream"))
}
