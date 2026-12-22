//! The enforcing proxy for one policy `[[mcp]]` entry.
//!
//! It terminates MCP on both sides. The agent never talks to the upstream, and
//! nothing either side sends is forwarded without being rebuilt.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use http::HeaderMap;
use serde_json::{json, Map, Value};
use tokio::sync::mpsc;

use crate::canonical::{sha256_hex, wire_bytes};
use crate::core::{cost_from, Call, Core, Denied, Progress};
use crate::error::{lock, Error, Result};
use crate::ledger::{Entry, Event};
use crate::mcp::http::{body_version, check_param_headers, param_headers, parse_url};
use crate::mcp::upstream::{
    capabilities, client_info, Caller, Forward, HttpLink, Link, ProgressTo, StdioLink,
};
use crate::mcp::{
    builtin, denied, error, method_not_found, result, tool_pin, visible_tool, Message,
    SESSION_VERSION, STATELESS_VERSION, UNSUPPORTED_VERSION,
};
use crate::policy::{Charge, Guard, Protocol, Server, Tool};
use crate::schema::Validator;
use crate::sink::sql::SqlGuard;

/// Session-based versions whose tool methods are identical for our purposes.
pub const SESSION_VERSIONS: [&str; 4] = [SESSION_VERSION, "2025-06-18", "2025-03-26", "2024-11-05"];
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_LIST_PAGES: usize = 100;
/// The session name for requests airlockd makes on its own behalf.
const INTERNAL: &str = "airlockd";

/// One agent connection.
#[derive(Debug, Clone)]
pub struct Session {
    pub id: String,
    /// Whether airlockd can push messages to this agent.
    pub streaming: bool,
}

#[derive(Default)]
struct Pins {
    /// Counts every reason to doubt the list: a new link or an announced change.
    doubts: u64,
    /// The doubts that a fetch begun after them has settled.
    settled: u64,
    /// The number of fetches begun, and the latest of them to succeed.
    begun: u64,
    checked: u64,
    /// Tools whose live definition matches the pin.
    verified: BTreeMap<String, Value>,
    /// Tools that ever differed from their pin. Cleared only by a restart.
    quarantined: BTreeSet<String>,
}

impl Pins {
    fn stale(&self) -> bool {
        self.doubts != self.settled
    }
}

/// An agent connection that airlockd can push messages to.
struct Agent {
    sender: mpsc::UnboundedSender<Value>,
    /// It sent `initialize`. Later protocol versions forbid messages that the
    /// client did not subscribe to.
    initialized: bool,
}

pub struct McpServer {
    core: Arc<Core>,
    config: Server,
    me: Weak<McpServer>,
    link: tokio::sync::Mutex<Option<Arc<Link>>>,
    pins: Mutex<Pins>,
    refreshing: tokio::sync::Mutex<()>,
    internal_id: AtomicU64,
    agents: Mutex<HashMap<String, Agent>>,
    /// Permitted server-to-client requests: proxy ID to (session, upstream ID).
    asked: Mutex<HashMap<String, (String, Value)>>,
}

impl McpServer {
    pub fn new(core: &Arc<Core>, config: &Server) -> Arc<Self> {
        Arc::new_cyclic(|me| Self {
            core: core.clone(),
            config: config.clone(),
            me: me.clone(),
            link: tokio::sync::Mutex::default(),
            pins: Mutex::new(Pins {
                doubts: 1,
                ..Pins::default()
            }),
            refreshing: tokio::sync::Mutex::default(),
            internal_id: AtomicU64::new(0),
            agents: Mutex::default(),
            asked: Mutex::default(),
        })
    }

    pub fn name(&self) -> &str {
        &self.config.name
    }

    pub fn core(&self) -> &Arc<Core> {
        &self.core
    }

    /// Subscribes a streaming session to messages airlockd originates.
    pub fn attach(&self, session: &Session, sender: mpsc::UnboundedSender<Value>) {
        let agent = Agent {
            sender,
            initialized: false,
        };
        lock(&self.agents).insert(session.id.clone(), agent);
    }

    pub fn detach(&self, session: &Session) {
        lock(&self.agents).remove(&session.id);
        lock(&self.asked).retain(|_, (owner, _)| *owner != session.id);
    }

    fn deny_message(&self, method: &str, problem: Error) -> Denied {
        // The method is agent-supplied text; keep the receipt small.
        let method: String = method.chars().take(128).collect();
        let action = format!("mcp.{method}");
        self.core.deny(&action, self.name(), problem, Value::Null)
    }

    /// Records a message that failed a check before it could be handled.
    pub fn refuse_message(&self, id: &Value, method: &str, problem: Error) -> Value {
        denied(id, &self.deny_message(method, problem))
    }

    pub async fn handle(
        self: &Arc<Self>,
        session: &Session,
        message: Message,
        headers: Option<&HeaderMap>,
    ) -> Option<Value> {
        match message {
            Message::Notification { method, params } => {
                if method == "notifications/cancelled" {
                    self.cancel(session, &params).await;
                }
                None
            }
            Message::Response { id, body } => {
                self.answer_upstream(session, &id, body).await;
                None
            }
            Message::Request { id, method, params } => {
                Some(self.request(session, id, &method, params, headers).await)
            }
        }
    }

    async fn request(
        self: &Arc<Self>,
        session: &Session,
        id: Value,
        method: &str,
        params: Map<String, Value>,
        headers: Option<&HeaderMap>,
    ) -> Value {
        let version = body_version(&params).map(str::to_string);
        if let Some(version) = version.as_deref().filter(|v| *v != STATELESS_VERSION) {
            let mut out = error(&id, UNSUPPORTED_VERSION, "Unsupported protocol version");
            out["error"]["data"] = json!({
                "supported": [STATELESS_VERSION, SESSION_VERSION],
                "requested": version,
            });
            return out;
        }
        let stateless = version.is_some();
        let cacheable = |mut value: Value| {
            if stateless {
                value["resultType"] = "complete".into();
                // Pins can be quarantined at any moment, so nothing may be cached.
                value["ttlMs"] = 0.into();
                value["cacheScope"] = "private".into();
            }
            value
        };
        match method {
            "initialize" => {
                if let Some(agent) = lock(&self.agents).get_mut(&session.id) {
                    agent.initialized = true;
                }
                let asked = params.get("protocolVersion").and_then(Value::as_str);
                let version = asked
                    .filter(|version| SESSION_VERSIONS.contains(version))
                    .unwrap_or(SESSION_VERSION);
                result(
                    &id,
                    json!({
                        "protocolVersion": version,
                        "capabilities": self.offers(json!({ "listChanged": session.streaming })),
                        "serverInfo": client_info(),
                    }),
                )
            }
            "server/discover" => result(
                &id,
                cacheable(json!({
                    "supportedVersions": [STATELESS_VERSION, SESSION_VERSION],
                    "capabilities": self.offers(json!({})),
                    "_meta": { "io.modelcontextprotocol/serverInfo": client_info() },
                })),
            ),
            "ping" => result(&id, json!({})),
            "tools/list" => match self.list_tools().await {
                Ok(tools) => result(&id, cacheable(json!({ "tools": tools }))),
                Err(problem) => denied(&id, &self.deny_message(method, problem)),
            },
            "tools/call" => {
                let headers = headers.filter(|_| stateless);
                match self.call_tool(session, &id, params, headers).await {
                    Ok(body) => finish(&id, body, stateless),
                    Err(refusal) => denied(&id, &refusal),
                }
            }
            _ if self
                .config
                .allow_methods
                .iter()
                .any(|allowed| allowed == method) =>
            {
                match self.pass_through(session, &id, method, params).await {
                    Ok(body) => finish(&id, body, stateless),
                    Err(refusal) => denied(&id, &refusal),
                }
            }
            _ => {
                let problem = Error::new("METHOD_DENIED", "method is not allowed by policy");
                self.deny_message(method, problem);
                method_not_found(&id, &method.chars().take(128).collect::<String>())
            }
        }
    }

    async fn list_tools(self: &Arc<Self>) -> Result<Vec<Value>> {
        self.ready(true).await?;
        Ok(lock(&self.pins).verified.values().cloned().collect())
    }

    async fn call_tool(
        self: &Arc<Self>,
        session: &Session,
        id: &Value,
        mut params: Map<String, Value>,
        headers: Option<&HeaderMap>,
    ) -> std::result::Result<Map<String, Value>, Denied> {
        let name = match params.remove("name") {
            Some(Value::String(name)) => name,
            _ => String::new(),
        };
        let label: String = name.chars().take(128).collect();
        let target = format!("{}/{label}", self.name());
        let arguments = params
            .remove("arguments")
            .unwrap_or_else(|| Value::Object(Map::new()));
        let raw = wire_bytes(&arguments);
        let detail = json!({
            "session": session.id,
            "arguments_bytes": raw.len(),
            "arguments_sha256": sha256_hex(&raw),
        });
        let action = "mcp.tools/call";
        let refuse = |problem: Error| self.core.deny(action, &target, problem, detail.clone());

        // Cheap checks first: a halted or malformed call must not reach the upstream,
        // not even as a tool-list refresh.
        self.core.brake.check().map_err(refuse)?;
        self.check_params(&params).map_err(refuse)?;
        self.core.check_no_secret(&raw).map_err(refuse)?;
        let tool = self
            .config
            .tools
            .iter()
            .find(|tool| tool.name == name)
            .ok_or_else(|| refuse(Error::new("TOOL_DENIED", "tool is not allowed by policy")))?;
        let link = self.ready(false).await.map_err(refuse)?;
        let schema = self.verified_schema(&name).map_err(refuse)?;
        let prepare = || -> Result<(Value, u64, Vec<_>)> {
            Validator::new(&schema, tool.allow_unknown_fields).check(&arguments)?;
            if let Some(headers) = headers {
                check_param_headers(headers, &schema, &arguments)?;
            }
            let cost = match &tool.charge.cost_field {
                Some(field) => cost_from(arguments.get(field), field)?,
                None => 0,
            };
            let arguments = self.apply_guards(tool, arguments.clone())?;
            let headers = param_headers(&schema, &arguments)?;
            Ok((arguments, cost, headers))
        };
        let (arguments, cost, headers) = prepare().map_err(refuse)?;

        let call = Call {
            action: action.into(),
            target: target.clone(),
            charge: &tool.charge,
            variable_cost: cost,
            credential_released: self.config.credential.is_some(),
            timeout: Duration::from_millis(self.config.timeout_ms),
            detail: detail.clone(),
        };
        let progress = self.progress_to(session, params.remove("_meta"));
        params.insert("name".into(), name.clone().into());
        params.insert("arguments".into(), arguments.clone());
        let forward = Forward {
            caller: self.caller(session, id),
            method: "tools/call".into(),
            params,
            headers,
            progress,
        };
        self.run(call, link, forward).await
    }

    async fn run(
        self: &Arc<Self>,
        call: Call<'_>,
        link: Option<Arc<Link>>,
        forward: Forward,
    ) -> std::result::Result<Map<String, Value>, Denied> {
        let me = self.clone();
        let outcome = self
            .core
            .execute(call, move |progress| async move {
                let body = match link {
                    Some(link) => link.request(forward, &progress).await?,
                    None => me.run_builtin(forward, progress).await?,
                };
                me.check_answer(&body)?;
                Ok(Value::Object(body))
            })
            .await;
        match outcome {
            Ok((Value::Object(body), _)) => Ok(body),
            Ok(_) => Ok(Map::new()),
            Err(refusal) => Err(refusal),
        }
    }

    async fn run_builtin(
        &self,
        mut forward: Forward,
        progress: Progress,
    ) -> Result<Map<String, Value>> {
        let name = match forward.params.remove("name") {
            Some(Value::String(name)) => name,
            _ => String::new(),
        };
        let arguments = forward.params.remove("arguments").unwrap_or_default();
        let max = self.config.max_response_bytes;
        builtin::call(self.core.clone(), name, arguments, max, progress).await
    }

    async fn pass_through(
        self: &Arc<Self>,
        session: &Session,
        id: &Value,
        method: &str,
        mut params: Map<String, Value>,
    ) -> std::result::Result<Map<String, Value>, Denied> {
        let action = format!("mcp.{method}");
        let subject = params.get("uri").or_else(|| params.get("name"));
        let subject = subject.and_then(Value::as_str).unwrap_or("*");
        let subject: String = subject.chars().take(512).collect();
        let target = format!("{}/{subject}", self.name());
        let raw = wire_bytes(&Value::Object(params.clone()));
        let detail = json!({ "session": session.id, "params_sha256": sha256_hex(&raw) });
        let refuse = |problem: Error| self.core.deny(&action, &target, problem, detail.clone());
        self.core.brake.check().map_err(refuse)?;
        self.core.check_no_secret(&raw).map_err(refuse)?;
        let link = self.ready(false).await.map_err(refuse)?;
        let progress = self.progress_to(session, params.remove("_meta"));
        let charge = Charge::default();
        let call = Call {
            action: action.clone(),
            target: target.clone(),
            charge: &charge,
            variable_cost: 0,
            credential_released: self.config.credential.is_some(),
            timeout: Duration::from_millis(self.config.timeout_ms),
            detail: detail.clone(),
        };
        let forward = Forward {
            caller: self.caller(session, id),
            method: method.into(),
            params,
            headers: Vec::new(),
            progress,
        };
        self.run(call, link, forward).await
    }

    fn caller(&self, session: &Session, id: &Value) -> Caller {
        Caller {
            session: session.id.clone(),
            client_id: id.clone(),
        }
    }

    fn progress_to(&self, session: &Session, meta: Option<Value>) -> Option<ProgressTo> {
        let token = meta?.get("progressToken")?.clone();
        let valid = token.is_i64()
            || token.is_u64()
            || token.as_str().is_some_and(|token| token.len() <= 256);
        let agent = lock(&self.agents).get(&session.id)?.sender.clone();
        valid.then(|| ProgressTo::new(token, agent))
    }

    pub fn scrub_progress(&self, update: Value) -> (Value, bool) {
        self.core
            .scrub_interim(update, "mcp.notifications/progress", self.name())
    }

    /// What the agent may use. Clients do not ask for what is not listed here.
    fn offers(&self, tools: Value) -> Value {
        let mut out = json!({ "tools": tools });
        for method in &self.config.allow_methods {
            match method.split('/').next() {
                Some("resources") => out["resources"] = json!({}),
                Some("prompts") => out["prompts"] = json!({}),
                Some("completion") => out["completions"] = json!({}),
                _ => {}
            }
        }
        out
    }

    /// Everything besides `name` and `arguments` in a `tools/call`.
    fn check_params(&self, rest: &Map<String, Value>) -> Result<()> {
        let interactive = !self.config.allow_server_requests.is_empty();
        for key in rest.keys() {
            let known = key == "_meta"
                || (interactive && (key == "inputResponses" || key == "requestState"));
            if !known {
                crate::fail!(
                    "INVALID_MESSAGE",
                    "tools/call has an unknown member '{key}'"
                );
            }
        }
        Ok(())
    }

    fn verified_schema(&self, name: &str) -> Result<Value> {
        let pins = lock(&self.pins);
        if pins.quarantined.contains(name) {
            crate::fail!(
                "SCHEMA_RUGPULL_DETECTED",
                "tool '{name}' changed after it was approved and is quarantined"
            );
        }
        let tool = pins.verified.get(name).filter(|_| !pins.stale());
        let Some(tool) = tool else {
            crate::fail!("TOOL_UNAVAILABLE", "the server does not offer '{name}'");
        };
        Ok(tool.get("inputSchema").cloned().unwrap_or_default())
    }

    fn apply_guards(&self, tool: &Tool, mut arguments: Value) -> Result<Value> {
        for guard in &tool.guards {
            let param = match guard {
                Guard::Sql { param, .. }
                | Guard::Path { param, .. }
                | Guard::Argv { param, .. }
                | Guard::OneOf { param, .. } => param,
            };
            // Whether the argument is required is the schema's decision.
            let Some(value) = arguments.get_mut(param) else {
                continue;
            };
            let bad = || Error::new("GUARD_DENIED", format!("'{param}' has the wrong type"));
            match guard {
                Guard::Sql {
                    dialect,
                    write_verbs,
                    allow_functions,
                    ..
                } => SqlGuard {
                    dialect: *dialect,
                    write_verbs,
                    allow_functions,
                }
                .check(value.as_str().ok_or_else(bad)?)?,
                Guard::Path {
                    root,
                    access,
                    directory,
                    ..
                } => {
                    let root = self.core.roots.get(root).ok_or_else(bad)?;
                    // Sent as the absolute path that was checked, because the
                    // upstream may resolve a relative one somewhere else.
                    match value {
                        Value::String(path) => *path = root.inspect(path, *access, *directory)?,
                        Value::Array(paths) => {
                            for path in paths {
                                let text = path.as_str().ok_or_else(bad)?;
                                *path = root.inspect(text, *access, *directory)?.into();
                            }
                        }
                        _ => return Err(bad()),
                    }
                }
                Guard::Argv { exec, .. } => {
                    let exec = self
                        .core
                        .policy
                        .execs
                        .iter()
                        .find(|item| item.name == *exec);
                    let args: Option<Vec<String>> = value
                        .as_array()
                        .ok_or_else(bad)?
                        .iter()
                        .map(|arg| arg.as_str().map(str::to_string))
                        .collect();
                    exec.ok_or_else(bad)?.check_args(&args.ok_or_else(bad)?)?;
                }
                Guard::OneOf { values, .. } => {
                    let text = value.as_str().ok_or_else(bad)?;
                    if !values.iter().any(|allowed| allowed == text) {
                        crate::fail!("GUARD_DENIED", "'{param}' is not an allowed value");
                    }
                }
            }
        }
        Ok(arguments)
    }

    /// Since MCP 2026-07-28, sampling and elicitation arrive inside a result.
    fn check_answer(&self, body: &Map<String, Value>) -> Result<()> {
        let Some(found) = body.get("result") else {
            return Ok(());
        };
        if !found.is_object() {
            crate::fail!("UPSTREAM_ERROR", "the result is not an object");
        }
        let kind = found.get("resultType");
        let embedded = found.get("inputRequests").is_some() || found.get("requestState").is_some();
        if !embedded && kind.is_none_or(|kind| kind == "complete") {
            return Ok(());
        }
        let requests = found.get("inputRequests").and_then(Value::as_object);
        let methods: Vec<&str> = requests
            .into_iter()
            .flat_map(|requests| requests.values())
            .map(|request| request.get("method").and_then(Value::as_str).unwrap_or("?"))
            .collect();
        let allowed = &self.config.allow_server_requests;
        let ok = kind.is_some_and(|kind| kind == "input_required")
            && !allowed.is_empty()
            && methods
                .iter()
                .all(|method| allowed.iter().any(|a| a == method));
        if !ok {
            crate::fail!(
                "SERVER_REQUEST_DENIED",
                "the server asked the client for input ({}), which policy does not allow",
                methods.join(", ")
            );
        }
        Ok(())
    }

    /// Returns a live link with verified pins; `None` for the built-in server.
    async fn ready(self: &Arc<Self>, recheck: bool) -> Result<Option<Arc<Link>>> {
        if self.config.builtin {
            self.compare(&builtin::tools());
            let mut pins = lock(&self.pins);
            pins.settled = pins.doubts;
            return Ok(None);
        }
        let me = self.clone();
        self.core
            .brake
            .run(async move {
                let link = me.connect().await?;
                me.refresh(&link, recheck || !link.announces_changes())
                    .await?;
                Ok(Some(link))
            })
            .await?
    }

    async fn connect(self: &Arc<Self>) -> Result<Arc<Link>> {
        let mut slot = self.link.lock().await;
        if let Some(link) = slot.as_ref().filter(|link| link.is_alive()) {
            return Ok(link.clone());
        }
        *slot = None;
        lock(&self.pins).doubts += 1;
        let owner = self.me.clone();
        let link = match &self.config.url {
            Some(url) => {
                let endpoint = parse_url(url, self.config.allow_loopback)?;
                Link::Http(Box::new(HttpLink::new(
                    &self.core,
                    &self.config,
                    endpoint,
                    owner,
                )))
            }
            None => Link::Stdio(StdioLink::spawn(&self.core, &self.config, owner)?),
        };
        tokio::time::timeout(HANDSHAKE_TIMEOUT, self.handshake(&link))
            .await
            .map_err(|_| Error::new("UPSTREAM_ERROR", "the MCP handshake timed out"))??;
        self.core.ledger.append(
            Entry::new(Event::Allow, "connected", "mcp.connect", self.name())
                .reason("started the upstream named in policy")
                .executed(Some(true), self.config.credential.is_some()),
        )?;
        let link = Arc::new(link);
        *slot = Some(link.clone());
        Ok(link)
    }

    async fn handshake(&self, link: &Link) -> Result<()> {
        if self.config.protocol != Protocol::Stateless {
            let params = json!({
                "protocolVersion": SESSION_VERSION,
                "capabilities": capabilities(&self.config.allow_server_requests),
                "clientInfo": client_info(),
            });
            match self.internal(link, "initialize", params).await {
                Ok(found) => {
                    let version = found.get("protocolVersion").and_then(Value::as_str);
                    let version = version.filter(|version| SESSION_VERSIONS.contains(version));
                    let Some(version) = version else {
                        crate::fail!("UPSTREAM_ERROR", "unsupported MCP protocol version");
                    };
                    link.set_version(version);
                    return link.notify("notifications/initialized", Map::new()).await;
                }
                Err(problem) if self.config.protocol == Protocol::Session => return Err(problem),
                // A stateless server refuses `initialize`; ask it properly.
                Err(_) => {}
            }
        }
        link.set_version(STATELESS_VERSION);
        let found = self.internal(link, "server/discover", json!({})).await?;
        let supported = found.get("supportedVersions").and_then(Value::as_array);
        if !supported.is_some_and(|all| all.contains(&STATELESS_VERSION.into())) {
            crate::fail!(
                "UPSTREAM_ERROR",
                "the server does not support {STATELESS_VERSION}"
            );
        }
        Ok(())
    }

    /// A request airlockd makes for itself. Returns the `result`.
    async fn internal(&self, link: &Link, method: &str, params: Value) -> Result<Value> {
        let id = self.internal_id.fetch_add(1, Ordering::SeqCst);
        let forward = Forward {
            caller: Caller {
                session: INTERNAL.into(),
                client_id: id.into(),
            },
            method: method.into(),
            params: params.as_object().cloned().unwrap_or_default(),
            headers: Vec::new(),
            progress: None,
        };
        let mut body = link.request(forward, &Progress::default()).await?;
        body.remove("result")
            .ok_or_else(|| Error::new("UPSTREAM_ERROR", format!("the server refused {method}")))
    }

    /// Fetches the tool list and compares it with the pins if it may have changed,
    /// or in any case with `recheck`. Checks are counted rather than flagged, so
    /// that simultaneous calls do not invalidate each other's.
    async fn refresh(&self, link: &Link, recheck: bool) -> Result<()> {
        // A fetch that is already under way may be too old for this caller.
        let wanted = lock(&self.pins).begun + u64::from(recheck);
        let _one = self.refreshing.lock().await;
        for _ in 0..3 {
            let (doubts, number) = {
                let mut pins = lock(&self.pins);
                if !pins.stale() && (!recheck || pins.checked >= wanted) {
                    return Ok(());
                }
                pins.begun += 1;
                // Read first, so a change announced during the fetch is not lost.
                (pins.doubts, pins.begun)
            };
            let fetch = tokio::time::timeout(HANDSHAKE_TIMEOUT, self.fetch_tools(link)).await;
            let tools = fetch
                .unwrap_or_else(|_| Err(Error::new("UPSTREAM_ERROR", "tools/list timed out")))?;
            self.compare(&tools);
            let mut pins = lock(&self.pins);
            pins.settled = doubts;
            pins.checked = number;
        }
        if lock(&self.pins).stale() {
            crate::fail!(
                "TOOL_UNAVAILABLE",
                "the server keeps changing its tool list"
            );
        }
        Ok(())
    }

    async fn fetch_tools(&self, link: &Link) -> Result<Vec<Value>> {
        let mut out = Vec::new();
        let mut cursor = Value::Null;
        for _ in 0..MAX_LIST_PAGES {
            let params = if cursor.is_null() {
                json!({})
            } else {
                json!({ "cursor": cursor })
            };
            let mut page = self.internal(link, "tools/list", params).await?;
            let Some(Value::Array(tools)) = page.get_mut("tools").map(Value::take) else {
                crate::fail!("UPSTREAM_ERROR", "tools/list returned no tools array");
            };
            out.extend(tools);
            cursor = page.get("nextCursor").cloned().unwrap_or_default();
            if cursor.is_null() {
                return Ok(out);
            }
        }
        Err(Error::new("UPSTREAM_ERROR", "tools/list never ends"))
    }

    fn compare(&self, found: &[Value]) {
        let mut changed = Vec::new();
        {
            let mut pins = lock(&self.pins);
            let mut verified = BTreeMap::new();
            for tool in &self.config.tools {
                let same_name: Vec<&Value> = found
                    .iter()
                    .filter(|item| item.get("name").and_then(Value::as_str) == Some(&tool.name))
                    .collect();
                let Some(first) = same_name.first() else {
                    continue;
                };
                let digest = tool_pin(first);
                let pinned = tool.sha256.as_deref();
                let matches = pinned.is_none_or(|pin| pin.eq_ignore_ascii_case(&digest));
                // Two tools with one name: the pin cannot say which will run.
                if !matches || same_name.len() > 1 {
                    if pins.quarantined.insert(tool.name.clone()) {
                        changed.push((tool.name.clone(), pinned.unwrap_or("").into(), digest));
                    }
                } else if !pins.quarantined.contains(&tool.name) {
                    verified.insert(tool.name.clone(), visible_tool(first));
                }
            }
            pins.verified = verified;
        }
        for (name, pinned, digest) in changed {
            let pinned: String = pinned;
            self.core.refuse(
                Event::SchemaRugpullDetected,
                "mcp.tools/list",
                &format!("{}/{name}", self.name()),
                Error::new(
                    "SCHEMA_RUGPULL_DETECTED",
                    "the tool definition does not match its approved pin; tool quarantined",
                ),
                json!({ "pinned_sha256": pinned, "found_sha256": digest }),
            );
        }
    }

    pub fn upstream_notification(&self, method: &str) {
        if method != "notifications/tools/list_changed" {
            return;
        }
        // Set before returning to the reader: no later call can use the old pins.
        lock(&self.pins).doubts += 1;
        if let Some(me) = self.me.upgrade() {
            tokio::spawn(async move {
                // On failure the pins stay stale, so every call is refused.
                let _ = me.ready(false).await;
                let note = json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/tools/list_changed",
                });
                for agent in lock(&me.agents).values().filter(|a| a.initialized) {
                    let _ = agent.sender.send(note.clone());
                }
            });
        }
    }

    /// A JSON-RPC request from the server. `id` is `None` if it cannot be answered.
    pub fn upstream_request(&self, id: Option<Value>, method: &str, params: Map<String, Value>) {
        let allowed = self
            .config
            .allow_server_requests
            .iter()
            .any(|m| m == method);
        // With several agents attached there is no way to tell whose call caused it.
        let only_agent = {
            let agents = lock(&self.agents);
            let mut all = agents.iter();
            match (all.next(), all.next()) {
                (Some((session, agent)), None) => Some((session.clone(), agent.sender.clone())),
                _ => None,
            }
        };
        if let (true, Some(id), Some((session, sender))) = (allowed, id, only_agent) {
            let number = self.internal_id.fetch_add(1, Ordering::SeqCst);
            let proxy_id = format!("airlock-{number}");
            lock(&self.asked).insert(proxy_id.clone(), (session, id));
            let mut hits = Vec::new();
            let params = self
                .core
                .scrubber
                .scrub_value(Value::Object(params), &mut hits);
            let _ = sender.send(json!({
                "jsonrpc": "2.0", "id": proxy_id, "method": method, "params": params,
            }));
            return;
        }
        // Dropped without a reply: an answer would confirm that something listens.
        let problem = Error::new(
            "SERVER_REQUEST_DENIED",
            "server-to-client requests are not allowed by policy",
        );
        self.deny_message(method, problem);
    }

    pub fn upstream_garbage(&self, problem: Error) {
        self.deny_message("upstream-message", problem);
    }

    async fn answer_upstream(&self, session: &Session, id: &Value, body: Map<String, Value>) {
        let asked = {
            let mut asked = lock(&self.asked);
            let key = id.as_str().unwrap_or("").to_string();
            match asked.get(&key) {
                Some((owner, _)) if *owner == session.id => asked.remove(&key),
                _ => None,
            }
        };
        let link = self.link.lock().await.clone();
        if let (Some((_, upstream_id)), Some(link)) = (asked, link) {
            let mut message = Value::Object(body);
            if self.core.check_no_secret(&wire_bytes(&message)).is_err() {
                return;
            }
            message["jsonrpc"] = "2.0".into();
            message["id"] = upstream_id;
            if let Link::Stdio(link) = &*link {
                let _ = link.send(&message, None).await;
            }
        }
    }

    async fn cancel(&self, session: &Session, params: &Map<String, Value>) {
        let Some(id) = params.get("requestId") else {
            return;
        };
        let link = self.link.lock().await.clone();
        if let Some(Link::Stdio(link)) = link.as_deref() {
            // Only this session's own request can match. Its budget stays consumed.
            if let Some(upstream_id) = link.upstream_id(&self.caller(session, id)) {
                let message = json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/cancelled",
                    "params": { "requestId": upstream_id },
                });
                let _ = link.send(&message, None).await;
            }
        }
    }
}

/// Re-addresses an upstream answer to the agent's own request ID.
fn finish(id: &Value, mut body: Map<String, Value>, stateless: bool) -> Value {
    if let Some(Value::Object(found)) = body.get_mut("result") {
        if stateless {
            found
                .entry("resultType")
                .or_insert_with(|| "complete".into());
        }
    }
    body.insert("jsonrpc".into(), "2.0".into());
    body.insert("id".into(), id.clone());
    Value::Object(body)
}
