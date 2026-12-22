//! Shadow mode: bytes pass through untouched while a copy is recorded.
//!
//! Nothing here blocks, rewrites or delays traffic. If recording fails, traffic
//! still flows and the failure is printed.

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use http::header::{CONNECTION, CONTENT_ENCODING, CONTENT_TYPE, HOST};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty};
use hyper::body::{Body, Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use regex::Regex;
use rustix::process::{kill_process, Pid, Signal};
use serde_json::{json, Map, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

use crate::canonical::{sha256_hex, wire_bytes};
use crate::core::producer;
use crate::egress::host_header;
use crate::error::{Error, Result};
use crate::ledger::{Entry, Event, Ledger};
use crate::mcp::http::{parse_url, sse_events, Endpoint};
use crate::mcp::{parse_message, tool_pin};
use crate::net::{connect_loopback, Connector, Stream};
use crate::scrub::redact_patterns;
use crate::sink::sql::{analyse, SqlDialect};
use crate::state::{hex, prepare_dir, random_bytes, unix_now, Keys};

const MAX_MESSAGE: usize = 16 * 1024 * 1024;
const MAX_RECORDED: usize = 8 * 1024;

/// One shadow run: its own directory, key and receipt chain.
pub struct Recorder {
    ledger: Ledger,
    dir: PathBuf,
}

impl Recorder {
    pub fn open(state_dir: &Path) -> Result<Self> {
        let state_dir = prepare_dir(state_dir)?;
        let runs = prepare_dir(&state_dir.join("shadow"))?;
        let name = format!("{}-{}", unix_now(), hex(&random_bytes::<4>()?));
        let dir = prepare_dir(&runs.join(name))?;
        let mut context = Map::new();
        context.insert("producer".into(), producer().into());
        context.insert("mode".into(), "shadow".into());
        let ledger = Ledger::open(&dir, Keys::load_or_create(&dir)?, Arc::default(), context)?;
        Ok(Self { ledger, dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn observe(&self, action: &str, target: &str, detail: Value) {
        let entry = Entry::new(Event::ShadowObserved, "observed", action, target)
            .reason("observed only; nothing was blocked")
            // airlockd did not execute anything, and cannot vouch for what did.
            .executed(None, false)
            .detail(detail);
        if let Err(error) = self.ledger.append(entry) {
            eprintln!("airlockd shadow: observation not recorded: {error}");
        }
    }
}

/// The most recent run under a state directory.
pub fn latest_run(state_dir: &Path) -> Result<PathBuf> {
    let runs = state_dir.join("shadow");
    let entries =
        std::fs::read_dir(&runs).map_err(|error| Error::io(&runs.display().to_string(), error))?;
    entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let started: i64 = name.split('-').next()?.parse().ok()?;
            Some((started, entry.path()))
        })
        .max()
        .map(|(_, path)| path)
        .ok_or_else(|| Error::new("NOT_FOUND", "no shadow run has been recorded"))
}

#[derive(Clone, Copy, PartialEq)]
enum Framing {
    Lines,
    Sse,
    Whole,
}

#[derive(Clone)]
enum Source {
    Client,
    Server,
    /// An HTTP body, with what its headers already showed.
    Http(Box<Observation>),
}

#[derive(Clone)]
struct Observation {
    action: &'static str,
    target: String,
    detail: Value,
    always: bool,
}

enum Copy {
    Chunk(Bytes),
    End,
}

struct Tapped {
    stream: u64,
    framing: Framing,
    source: Source,
    copy: Copy,
}

/// Sends copies of one byte stream to the observer.
struct Tap {
    stream: u64,
    framing: Framing,
    source: Source,
    sender: UnboundedSender<Tapped>,
}

impl Tap {
    fn new(sender: &UnboundedSender<Tapped>, framing: Framing, source: Source) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self {
            stream: NEXT.fetch_add(1, Ordering::Relaxed),
            framing,
            source,
            sender: sender.clone(),
        }
    }

    fn send(&self, copy: Copy) {
        let _ = self.sender.send(Tapped {
            stream: self.stream,
            framing: self.framing,
            source: self.source.clone(),
            copy,
        });
    }
}

impl Drop for Tap {
    fn drop(&mut self) {
        self.send(Copy::End);
    }
}

/// Runs on its own thread, so a slow disk never delays traffic.
struct Observer {
    recorder: Arc<Recorder>,
    server: String,
    buffers: HashMap<u64, Vec<u8>>,
    /// Client request ID to method, tool and call number.
    pending: HashMap<String, (String, String, u64)>,
    calls: u64,
    pins: HashMap<String, String>,
}

impl Observer {
    fn start(
        recorder: Arc<Recorder>,
        server: &str,
    ) -> (UnboundedSender<Tapped>, std::thread::JoinHandle<()>) {
        let (sender, receiver) = unbounded_channel();
        let observer = Self {
            recorder,
            server: server.to_string(),
            buffers: HashMap::new(),
            pending: HashMap::new(),
            calls: 0,
            pins: HashMap::new(),
        };
        (sender, std::thread::spawn(move || observer.run(receiver)))
    }

    fn run(mut self, mut receiver: UnboundedReceiver<Tapped>) {
        while let Some(tapped) = receiver.blocking_recv() {
            let mut buffer = self.buffers.remove(&tapped.stream).unwrap_or_default();
            let ended = match tapped.copy {
                Copy::Chunk(data) => {
                    buffer.extend_from_slice(&data);
                    false
                }
                Copy::End => true,
            };
            match tapped.framing {
                Framing::Lines => {
                    while let Some(end) = buffer.iter().position(|byte| *byte == b'\n') {
                        let line: Vec<u8> = buffer.drain(..=end).collect();
                        self.unit(&tapped.source, &line);
                    }
                }
                Framing::Sse if buffer.ends_with(b"\n\n") || buffer.ends_with(b"\r\n\r\n") => {
                    for event in sse_events(&std::mem::take(&mut buffer)) {
                        self.unit(&tapped.source, &event);
                    }
                }
                _ => {}
            }
            if ended {
                if tapped.framing != Framing::Sse {
                    self.unit(&tapped.source, &buffer);
                }
            } else if buffer.len() > MAX_MESSAGE {
                self.problem(&tapped.source, "OVERSIZED", buffer.len());
            } else {
                self.buffers.insert(tapped.stream, buffer);
            }
        }
    }

    fn problem(&self, source: &Source, code: &str, bytes: usize) {
        let from = match source {
            Source::Client => "client",
            Source::Server => "server",
            Source::Http(_) => "http",
        };
        let detail = json!({ "from": from, "problem": code, "bytes": bytes });
        self.recorder.observe("mcp.message", &self.server, detail);
    }

    fn unit(&mut self, source: &Source, raw: &[u8]) {
        match source {
            Source::Http(seen) => {
                let mut detail = seen.detail.clone();
                let (_, kinds) = redact_patterns(&String::from_utf8_lossy(raw));
                if let Some(Value::Array(found)) = detail.get_mut("credentials") {
                    found.extend(kinds.into_iter().map(Value::from));
                }
                detail["bytes"] = raw.len().into();
                let leaked = detail["credentials"] != json!([]);
                if seen.always || leaked {
                    self.recorder.observe(seen.action, &seen.target, detail);
                }
            }
            _ if raw.iter().all(u8::is_ascii_whitespace) => {}
            _ => {
                let strict = parse_message(raw, MAX_MESSAGE)
                    .err()
                    .map(|error| error.code);
                // Shadow must also understand what enforcement would refuse.
                let messages = match serde_json::from_slice(raw) {
                    Ok(Value::Array(batch)) => batch,
                    Ok(message) => vec![message],
                    Err(_) => return self.problem(source, "INVALID_JSON", raw.len()),
                };
                if let Some(code) = strict {
                    self.problem(source, code, raw.len());
                }
                for message in messages {
                    if matches!(source, Source::Client) {
                        self.client(&message);
                    } else {
                        self.server(&message, raw.len());
                    }
                }
            }
        }
    }

    fn client(&mut self, message: &Value) {
        let Some(method) = message["method"].as_str() else {
            return;
        };
        let tool = message["params"]["name"].as_str().unwrap_or("");
        if method == "tools/call" {
            self.calls += 1;
        }
        if let Some(id) = message.get("id") {
            let asked = (method.to_string(), tool.to_string(), self.calls);
            self.pending.insert(id.to_string(), asked);
        }
        if method == "tools/call" {
            let arguments = message["params"].get("arguments").cloned();
            let arguments = arguments.unwrap_or_else(|| json!({}));
            let target = format!("{}/{tool}", self.server);
            let mut detail = describe_arguments(&arguments);
            detail["tool"] = tool.into();
            detail["call"] = self.calls.into();
            self.recorder.observe("mcp.tools/call", &target, detail);
        } else if message.get("id").is_some() {
            let detail = json!({ "method": method });
            self.recorder.observe("mcp.method", &self.server, detail);
        }
    }

    fn server(&mut self, message: &Value, bytes: usize) {
        if let Some(method) = message["method"].as_str() {
            if message.get("id").is_some() {
                self.server_request(method);
            }
            return;
        }
        let id = message["id"].to_string();
        let (method, tool, call) = self.pending.remove(&id).unwrap_or_default();
        let result = &message["result"];
        for request in result["inputRequests"].as_object().into_iter().flatten() {
            self.server_request(request.1["method"].as_str().unwrap_or("?"));
        }
        if method == "tools/list" {
            for tool in result["tools"].as_array().into_iter().flatten() {
                self.tool(tool);
            }
        }
        let mut kinds = BTreeSet::new();
        redact(message.clone(), &mut kinds, false);
        let error = message.get("error").is_some() || result["isError"] == true;
        let called = method == "tools/call";
        if called || !kinds.is_empty() || (error && !method.is_empty()) {
            let detail = json!({
                "method": method,
                "tool": tool,
                "call": called.then_some(call),
                "bytes": bytes,
                "credentials": kinds,
                "error": error,
            });
            let target = format!("{}/{tool}", self.server);
            self.recorder.observe("mcp.response", &target, detail);
        }
    }

    fn server_request(&self, method: &str) {
        let detail = json!({ "method": method });
        self.recorder
            .observe("mcp.server_request", &self.server, detail);
    }

    fn tool(&mut self, tool: &Value) {
        let name = tool["name"].as_str().unwrap_or("");
        let digest = tool_pin(tool);
        let previous = self.pins.insert(name.to_string(), digest.clone());
        if previous.as_ref() == Some(&digest) {
            return;
        }
        let description = tool["description"].as_str().unwrap_or("");
        let description: String = redact_patterns(description).0.chars().take(2000).collect();
        let parameters: Vec<&String> = tool["inputSchema"]["properties"]
            .as_object()
            .map(|properties| properties.keys().collect())
            .unwrap_or_default();
        let detail = json!({
            "tool": name,
            "sha256": digest,
            "previous_sha256": previous,
            "description": description,
            "parameters": parameters,
            // The server's own claims, recorded as claims.
            "read_only_hint": tool["annotations"]["readOnlyHint"].as_bool(),
            "destructive_hint": tool["annotations"]["destructiveHint"].as_bool(),
        });
        let target = format!("{}/{name}", self.server);
        self.recorder.observe("mcp.tool", &target, detail);
    }
}

/// Redacts credential shapes and, for arguments, values of secret-looking fields.
fn redact(value: Value, kinds: &mut BTreeSet<String>, by_name: bool) -> Value {
    static SECRET_NAME: OnceLock<Option<Regex>> = OnceLock::new();
    let secret_name = SECRET_NAME.get_or_init(|| {
        Regex::new(r"(?i)passw|secret|token|api[_-]?key|credential|authorization").ok()
    });
    match value {
        Value::String(text) => {
            let (text, found) = redact_patterns(&text);
            kinds.extend(found.into_iter().map(str::to_string));
            text.into()
        }
        Value::Array(items) => items
            .into_iter()
            .map(|item| redact(item, kinds, by_name))
            .collect(),
        Value::Object(map) => map
            .into_iter()
            .map(|(name, item)| {
                let named = by_name && secret_name.as_ref().is_some_and(|re| re.is_match(&name));
                let item = match item {
                    Value::String(text) if named && !text.is_empty() => {
                        kinds.insert("secret-named-field".into());
                        "[REDACTED:secret-named-field]".into()
                    }
                    item => redact(item, kinds, by_name),
                };
                (redact_patterns(&name).0, item)
            })
            .collect::<Map<_, _>>()
            .into(),
        other => other,
    }
}

fn describe_arguments(arguments: &Value) -> Value {
    let raw = wire_bytes(arguments);
    let mut kinds = BTreeSet::new();
    let safe = redact(arguments.clone(), &mut kinds, true);
    let text = String::from_utf8_lossy(&wire_bytes(&safe)).into_owned();
    let recorded: String = text.chars().take(MAX_RECORDED).collect();
    let sinks: Vec<Value> = safe
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(name, value)| sink(name, value))
        .collect();
    json!({
        "arguments": recorded,
        "arguments_truncated": recorded.len() < text.len(),
        "arguments_bytes": raw.len(),
        // The hash of a value that held a secret would let it be guessed offline.
        "arguments_sha256": kinds.is_empty().then(|| sha256_hex(&raw)),
        "credentials": kinds,
        "sinks": sinks,
    })
}

/// Recognises an argument that reaches a database, a filesystem, a shell or a URL.
fn sink(name: &str, value: &Value) -> Option<Value> {
    let lower = name.to_ascii_lowercase();
    let is = |names: &[&str]| names.contains(&lower.as_str());
    if is(&["command", "cmd", "shell", "script", "argv", "args"]) {
        return Some(json!({ "kind": "shell", "param": name, "value": value }));
    }
    let texts: Vec<&str> = match value {
        Value::String(text) => vec![text],
        Value::Array(items) => items.iter().map(Value::as_str).collect::<Option<_>>()?,
        _ => return None,
    };
    let first = texts.first()?;
    let verb = first
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let verbs = [
        "select", "insert", "update", "delete", "with", "create", "drop", "alter", "copy",
        "attach", "pragma", "merge", "truncate",
    ];
    if is(&["sql", "statement"]) || (first.contains(' ') && verbs.contains(&verb.as_str())) {
        // Prefer a dialect in which the statement is unremarkable.
        let facts = SqlDialect::ALL
            .into_iter()
            .filter_map(|dialect| Some((dialect, analyse(first, dialect).ok()?)))
            .min_by_key(|(_, facts)| facts.hazards.len());
        return Some(match facts {
            Some((dialect, facts)) => json!({
                "kind": "sql", "param": name, "dialect": dialect.as_str(), "verbs": facts.verbs,
                "functions": facts.functions, "hazards": facts.hazards,
            }),
            None => json!({
                "kind": "sql", "param": name, "dialect": null, "verbs": [], "functions": [],
                "hazards": ["does not parse"],
            }),
        });
    }
    if first.starts_with("http://") || first.starts_with("https://") {
        let uri: http::Uri = first.parse().ok()?;
        return Some(json!({ "kind": "url", "param": name, "host": uri.host() }));
    }
    let path_like = first.starts_with('/') || first.starts_with("./") || first.starts_with("~/");
    let named = ["path", "file", "dir", "folder"]
        .iter()
        .any(|word| lower.contains(word));
    let single_line = texts.iter().all(|text| !text.contains('\n'));
    if single_line && (path_like || named) {
        return Some(json!({ "kind": "path", "param": name, "values": texts }));
    }
    None
}

/// Copies `reader` to `writer` chunk by chunk, exactly as read.
async fn pump(mut reader: impl AsyncRead + Unpin, mut writer: impl AsyncWrite + Unpin, tap: Tap) {
    let mut buffer = vec![0; 64 * 1024];
    while let Ok(read) = reader.read(&mut buffer).await {
        if read == 0 {
            break;
        }
        // Copied first, so a request is always observed before its response.
        tap.send(Copy::Chunk(Bytes::copy_from_slice(&buffer[..read])));
        if writer.write_all(&buffer[..read]).await.is_err() || writer.flush().await.is_err() {
            break;
        }
    }
    let _ = writer.shutdown().await;
}

fn resolve_program(program: &str) -> Option<PathBuf> {
    if program.contains('/') {
        return std::path::absolute(program).ok();
    }
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|dir| dir.join(program))
        .find(|path| path.is_file())
}

/// Names only: values are never read into a report.
fn credential_variables() -> Vec<String> {
    let words = ["KEY", "TOKEN", "SECRET", "PASSW", "CREDENTIAL"];
    std::env::vars_os()
        .filter_map(|(name, _)| name.into_string().ok())
        .filter(|name| words.iter().any(|word| name.to_uppercase().contains(word)))
        .collect()
}

/// Wraps a stdio MCP server. Returns its exit code.
pub async fn mcp_stdio(recorder: Arc<Recorder>, name: &str, command: &[String]) -> Result<i32> {
    let Some((program, args)) = command.split_first() else {
        crate::fail!("INVALID_REQUEST", "no command was given");
    };
    let mut resolved =
        vec![resolve_program(program)
            .map_or_else(|| program.clone(), |path| path.display().to_string())];
    resolved.extend(args.iter().cloned());
    let mut kinds = BTreeSet::new();
    let detail = json!({
        "transport": "mcp-stdio",
        "command": redact(json!(resolved), &mut kinds, false),
        "command_credentials": kinds,
        "cwd": std::env::current_dir().ok(),
        "env_credentials": credential_variables(),
    });
    recorder.observe("shadow.start", name, detail);

    let mut child = tokio::process::Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|error| Error::io(&format!("cannot start {program}"), error))?;
    let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
        crate::fail!("SPAWN_FAILED", "child has no standard streams");
    };
    let (sender, observer) = Observer::start(recorder.clone(), name);
    let input = tokio::spawn(pump(
        tokio::io::stdin(),
        stdin,
        Tap::new(&sender, Framing::Lines, Source::Client),
    ));
    let output = tokio::spawn(pump(
        stdout,
        tokio::io::stdout(),
        Tap::new(&sender, Framing::Lines, Source::Server),
    ));
    drop(sender);
    let stopped = |error| Error::io("signal handler", error);
    let mut terminate = signal(SignalKind::terminate()).map_err(stopped)?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(stopped)?;
    let pid = child.id().and_then(|id| Pid::from_raw(id as i32));
    let status = loop {
        let forward = tokio::select! {
            status = child.wait() => break status,
            _ = terminate.recv() => Signal::TERM,
            _ = interrupt.recv() => Signal::INT,
        };
        if let Some(pid) = pid {
            let _ = kill_process(pid, forward);
        }
    }
    .map_err(|error| Error::io("child", error))?;
    // A grandchild can keep the pipe open; do not wait for it indefinitely.
    let mut output = output;
    if tokio::time::timeout(Duration::from_secs(2), &mut output)
        .await
        .is_err()
    {
        output.abort();
        let _ = output.await;
    }
    input.abort();
    let _ = input.await;
    let _ = tokio::task::spawn_blocking(move || observer.join()).await;
    let code = std::os::unix::process::ExitStatusExt::signal(&status)
        .map_or_else(|| status.code().unwrap_or(1), |signal| 128 + signal);
    recorder.observe("shadow.stop", name, json!({ "exit_code": code }));
    Ok(code)
}

type Out = BoxBody<Bytes, hyper::Error>;

fn plain(status: StatusCode) -> Response<Out> {
    let mut out = Response::new(Empty::new().map_err(|never| match never {}).boxed());
    *out.status_mut() = status;
    out
}

fn tapped(body: Incoming, tap: Tap) -> Out {
    body.map_frame(move |frame| {
        if let Some(data) = frame.data_ref() {
            tap.send(Copy::Chunk(data.clone()));
        }
        frame
    })
    .boxed()
}

/// Headers that describe one connection, not the message.
fn remove_hop_headers(headers: &mut HeaderMap) {
    let named: Vec<String> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|name| name.trim().to_ascii_lowercase())
        .collect();
    let fixed = [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authorization",
        "te",
        "upgrade",
        "transfer-encoding",
    ];
    for name in named.iter().map(String::as_str).chain(fixed) {
        headers.remove(name);
    }
}

async fn forward<B>(stream: Box<dyn Stream>, request: Request<B>) -> Result<Response<Incoming>>
where
    B: Body<Data = Bytes, Error = hyper::Error> + Send + 'static,
{
    let failed = |error: hyper::Error| Error::new("UPSTREAM_ERROR", error.to_string());
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(failed)?;
    tokio::spawn(connection);
    sender.send_request(request).await.map_err(failed)
}

/// Serves until SIGINT or SIGTERM.
async fn listen<F, R>(listener: TcpListener, handle: F) -> Result<()>
where
    F: Fn(Request<Incoming>) -> R + Clone + Send + Sync + 'static,
    R: std::future::Future<Output = Response<Out>> + Send + 'static,
{
    let failed = |error| Error::io("signal handler", error);
    let mut terminate = signal(SignalKind::terminate()).map_err(failed)?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(failed)?;
    loop {
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            _ = terminate.recv() => return Ok(()),
            _ = interrupt.recv() => return Ok(()),
        };
        let Ok((stream, _)) = accepted else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let _ = stream.set_nodelay(true);
        let handle = handle.clone();
        tokio::spawn(async move {
            let service = service_fn(move |request| {
                let answer = handle(request);
                async move { Ok::<_, std::convert::Infallible>(answer.await) }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .preserve_header_case(true)
                .serve_connection(TokioIo::new(stream), service)
                .with_upgrades()
                .await;
        });
    }
}

fn finish(recorder: &Recorder, name: &str, observer: std::thread::JoinHandle<()>) {
    // Open connections still hold senders; give the queue a moment, then stop.
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while !observer.is_finished() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    recorder.observe("shadow.stop", name, json!({ "exit_code": 0 }));
}

/// Records traffic to a Streamable HTTP MCP server.
pub async fn mcp_http(
    recorder: Arc<Recorder>,
    name: &str,
    upstream: &str,
    listener: TcpListener,
) -> Result<()> {
    let endpoint = parse_url(upstream, true)?;
    let connector = Connector::system(&[])?;
    let own = local(&listener)?;
    recorder.observe(
        "shadow.start",
        name,
        json!({ "transport": "mcp-http", "url": upstream }),
    );
    let (sender, observer) = Observer::start(recorder.clone(), name);
    let tap = sender.clone();
    let serve = listen(listener, move |request| {
        let (endpoint, connector, sender) = (endpoint.clone(), connector.clone(), tap.clone());
        async move {
            // Rewriting `Host` disables the upstream's DNS-rebinding check, so the
            // same check is made here. `Origin` passes through for it to judge.
            let host = request.headers().get(HOST).map(HeaderValue::as_bytes);
            if host != Some(own.to_string().as_bytes()) {
                return plain(StatusCode::FORBIDDEN);
            }
            relay_mcp(request, &endpoint, &connector, &sender)
                .await
                .unwrap_or_else(|error| {
                    eprintln!("airlockd shadow: {error}");
                    plain(StatusCode::BAD_GATEWAY)
                })
        }
    });
    serve.await?;
    drop(sender);
    finish(&recorder, name, observer);
    Ok(())
}

async fn relay_mcp(
    request: Request<Incoming>,
    endpoint: &Endpoint,
    connector: &Connector,
    sender: &UnboundedSender<Tapped>,
) -> Result<Response<Out>> {
    let timeout = Duration::from_secs(10);
    let stream = match endpoint.loopback {
        Some(address) => connect_loopback(address, timeout).await?,
        None => {
            connector
                .connect(&endpoint.host, endpoint.port, endpoint.tls, timeout)
                .await?
        }
    };
    let (mut parts, body) = request.into_parts();
    remove_hop_headers(&mut parts.headers);
    let host = host_header(&endpoint.host, endpoint.port, endpoint.tls);
    let host = HeaderValue::from_str(&host)
        .map_err(|_| Error::new("INVALID_REQUEST", "invalid upstream host"))?;
    parts.headers.insert(HOST, host);
    let body = tapped(body, Tap::new(sender, Framing::Whole, Source::Client));
    let mut response = forward(stream, Request::from_parts(parts, body)).await?;
    remove_hop_headers(response.headers_mut());
    let sse = response
        .headers()
        .get(CONTENT_TYPE)
        .is_some_and(|value| value.as_bytes().starts_with(b"text/event-stream"));
    let framing = if sse { Framing::Sse } else { Framing::Whole };
    let tap = Tap::new(sender, framing, Source::Server);
    Ok(response.map(|body| tapped(body, tap)))
}

/// Records outbound HTTP. Clients set `HTTP_PROXY` and `HTTPS_PROXY` to it.
pub async fn http_proxy(recorder: Arc<Recorder>, name: &str, listener: TcpListener) -> Result<()> {
    recorder.observe("shadow.start", name, json!({ "transport": "http-proxy" }));
    let (sender, observer) = Observer::start(recorder.clone(), name);
    let tap = sender.clone();
    let recording = recorder.clone();
    let serve = listen(listener, move |request| {
        let (sender, recorder) = (tap.clone(), recording.clone());
        async move {
            relay_http(request, &sender, &recorder)
                .await
                .unwrap_or_else(|error| {
                    eprintln!("airlockd shadow: {error}");
                    plain(StatusCode::BAD_GATEWAY)
                })
        }
    });
    serve.await?;
    drop(sender);
    finish(&recorder, name, observer);
    Ok(())
}

async fn relay_http(
    mut request: Request<Incoming>,
    sender: &UnboundedSender<Tapped>,
    recorder: &Arc<Recorder>,
) -> Result<Response<Out>> {
    let Some(authority) = request.uri().authority().cloned() else {
        // Origin-form requests, which are all a web page can send, go nowhere.
        return Ok(plain(StatusCode::BAD_REQUEST));
    };
    let tunnel = request.method() == Method::CONNECT;
    let port = authority
        .port_u16()
        .unwrap_or(if tunnel { 443 } else { 80 });
    let host = authority.host().to_string();
    let bare = host.trim_matches(['[', ']']).to_string();
    let target = format!("{}:{port}", host.to_ascii_lowercase());
    let dial = tokio::net::TcpStream::connect((bare, port));
    if tunnel {
        let detail = json!({
            "tunnel": true, "method": "CONNECT", "host": host.to_ascii_lowercase(), "port": port,
        });
        let recorder = recorder.clone();
        let _ = tokio::task::spawn_blocking(move || {
            recorder.observe("http.request", &target, detail);
        })
        .await;
        let mut upstream = dial.await.map_err(|error| Error::io("connect", error))?;
        tokio::spawn(async move {
            if let Ok(client) = hyper::upgrade::on(&mut request).await {
                let _ =
                    tokio::io::copy_bidirectional(&mut TokioIo::new(client), &mut upstream).await;
            }
        });
        return Ok(plain(StatusCode::OK));
    }
    let query = request.uri().query().unwrap_or("");
    let keys: BTreeSet<&str> = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| pair.split('=').next().unwrap_or(pair))
        .collect();
    let mut found: BTreeSet<&str> = redact_patterns(query).1.into_iter().collect();
    for name in ["authorization", "x-api-key", "cookie"] {
        if request.headers().contains_key(name) {
            found.insert(name);
        }
    }
    let path = redact_patterns(request.uri().path()).0;
    let detail = json!({
        "tunnel": false,
        "method": request.method().as_str(),
        "host": host.to_ascii_lowercase(),
        "port": port,
        "path": path,
        "query_keys": keys,
        "credentials": found,
    });
    let seen = Observation {
        action: "http.request",
        target: format!("{target}{path}"),
        detail,
        always: true,
    };
    let stream = dial.await.map_err(|error| Error::io("connect", error))?;
    let (mut parts, body) = request.into_parts();
    remove_hop_headers(&mut parts.headers);
    let form = parts.uri.path_and_query().map_or("/", |p| p.as_str());
    parts.uri = form
        .parse()
        .map_err(|_| Error::new("INVALID_REQUEST", "invalid path"))?;
    let tap = Tap::new(sender, Framing::Whole, Source::Http(Box::new(seen.clone())));
    let request = Request::from_parts(parts, tapped(body, tap));
    let mut response = forward(Box::new(stream), request).await?;
    remove_hop_headers(response.headers_mut());
    let encoding = response
        .headers()
        .get(CONTENT_ENCODING)
        .and_then(|value| value.to_str().ok());
    let seen = Observation {
        action: "http.response",
        detail: json!({
            "status": response.status().as_u16(),
            "credentials": [],
            // A compressed body was not searched for credentials.
            "unscanned_encoding": encoding,
        }),
        always: encoding.is_some(),
        ..seen
    };
    let tap = Tap::new(sender, Framing::Whole, Source::Http(Box::new(seen)));
    Ok(response.map(|body| tapped(body, tap)))
}

pub fn local(listener: &TcpListener) -> Result<SocketAddr> {
    listener
        .local_addr()
        .map_err(|error| Error::io("listener", error))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_are_redacted_and_classified() {
        let detail = describe_arguments(&json!({
            "sql": "SELECT 1",
            "path": "/tmp/x/a.txt",
            "password": "hunter2hunter2",
            "note": "key AKIAIOSFODNN7EXAMPLE here",
        }));
        let text = detail.to_string();
        assert!(
            !text.contains("hunter2") && !text.contains("AKIAIOSFODNN7EXAMPLE"),
            "{text}"
        );
        assert_eq!(
            detail["credentials"],
            json!(["aws-access-key", "secret-named-field"])
        );
        assert_eq!(detail["arguments_sha256"], Value::Null);
        let kinds: Vec<&Value> = detail["sinks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|sink| &sink["kind"])
            .collect();
        assert_eq!(kinds, ["path", "sql"]);
    }
}
