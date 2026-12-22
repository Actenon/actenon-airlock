//! The agent-facing listeners: stdio, Unix sockets and loopback HTTP.
//!
//! Every request runs in its own task. An agent that disconnects therefore cannot
//! cancel the accounting of an effect it already caused.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use http::header::{ALLOW, AUTHORIZATION, CONTENT_TYPE, HOST, ORIGIN};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio::sync::{mpsc, Semaphore};

use crate::canonical::wire_bytes;
use crate::core::Core;
use crate::egress::{broker, denial_body, single, Outbound};
use crate::error::{lock, Error, Result};
use crate::ledger::{Entry, Event};
use crate::mcp::http::{body_version, check_mirrored_headers};
use crate::mcp::server::{McpServer, Session, SESSION_VERSIONS};
use crate::mcp::upstream::read_line;
use crate::mcp::{
    parse_message, Message, HEADER_MISMATCH, METHOD_NOT_FOUND, STATELESS_VERSION,
    UNSUPPORTED_VERSION,
};
use crate::policy::is_dns_name;
use crate::state::{effective_uid, hex, random_bytes};

/// Agent messages larger than this are refused before parsing.
const MAX_MESSAGE: usize = 4 * 1024 * 1024;
const MAX_BODY: usize = 64 * 1024 * 1024;
const MAX_CONNECTIONS: usize = 256;
const MAX_IN_FLIGHT: usize = 128;
const READ_TIMEOUT: Duration = Duration::from_secs(30);
const TOKEN_HEADER: HeaderName = HeaderName::from_static("x-airlock-token");
/// Receipts written per minute for unauthenticated requests. Anyone on the host
/// can cause these, so they must not be able to fill the disk or slow the ledger.
const ANONYMOUS_RECEIPTS: u32 = 60;

pub struct Gateway {
    core: Arc<Core>,
    servers: BTreeMap<String, Arc<McpServer>>,
    /// SHA-256 of each session token, so a memory disclosure yields no token.
    tokens: Mutex<Vec<[u8; 32]>>,
    next_session: AtomicU64,
    anonymous: Mutex<(Option<Instant>, u32, u64)>,
}

type Reply = Response<Full<Bytes>>;

impl Gateway {
    pub fn new(core: Arc<Core>) -> Arc<Self> {
        let servers = core
            .policy
            .servers
            .iter()
            .map(|config| (config.name.clone(), McpServer::new(&core, config)))
            .collect();
        Arc::new(Self {
            core,
            servers,
            tokens: Mutex::default(),
            next_session: AtomicU64::new(0),
            anonymous: Mutex::default(),
        })
    }

    pub fn core(&self) -> &Arc<Core> {
        &self.core
    }

    pub fn server(&self, name: &str) -> Option<&Arc<McpServer>> {
        self.servers.get(name)
    }

    /// Mints a 256-bit token, valid until this process exits.
    pub fn new_token(&self) -> Result<String> {
        let token = hex(&random_bytes::<32>()?);
        lock(&self.tokens).push(Sha256::digest(token.as_bytes()).into());
        Ok(token)
    }

    fn session(&self, kind: &str, streaming: bool) -> Session {
        let number = self.next_session.fetch_add(1, Ordering::SeqCst) + 1;
        Session {
            id: format!("{kind}-{number}"),
            streaming,
        }
    }

    fn authenticate(&self, headers: &HeaderMap) -> Result<()> {
        let bad = || Error::new("UNAUTHENTICATED", "missing or invalid session token");
        let presented = match single(headers, &TOKEN_HEADER)? {
            Some(token) => token,
            None => single(headers, &AUTHORIZATION)?
                .and_then(|value| value.strip_prefix("Bearer "))
                .ok_or_else(bad)?,
        };
        let digest: [u8; 32] = Sha256::digest(presented.as_bytes()).into();
        // Every token is compared, so timing does not reveal a match's position.
        let found = lock(&self.tokens)
            .iter()
            .fold(subtle::Choice::from(0), |found, token| {
                found | token.ct_eq(&digest)
            });
        if bool::from(found) {
            Ok(())
        } else {
            Err(bad())
        }
    }

    /// Records a refusal by a caller who proved nothing.
    ///
    /// These never count towards the tripwire: otherwise any web page could halt
    /// the agent by sending requests to the port.
    fn refuse_anonymous(&self, target: &str, error: &Error) -> Option<String> {
        let suppressed = {
            let mut window = lock(&self.anonymous);
            let expired = window
                .0
                .is_none_or(|start| start.elapsed() > Duration::from_secs(60));
            if expired {
                window.0 = Some(Instant::now());
                window.1 = 0;
            }
            window.1 += 1;
            if window.1 > ANONYMOUS_RECEIPTS {
                window.2 += 1;
                return None;
            }
            std::mem::take(&mut window.2)
        };
        let entry = Entry::new(Event::Deny, "refused", "listener.http", target)
            .reason(error.to_string())
            .detail(json!({ "unrecorded_before_this": suppressed }));
        self.core
            .ledger
            .append(entry)
            .inspect_err(|error| eprintln!("airlockd: receipt not written: {error}"))
            .ok()
    }

    /// Serves newline-delimited MCP until the agent closes its side.
    pub async fn serve_lines(
        self: &Arc<Self>,
        server: Arc<McpServer>,
        mut reader: impl AsyncBufRead + Unpin,
        mut writer: impl AsyncWrite + Unpin + Send + 'static,
    ) {
        let session = self.session("stream", true);
        let (sender, mut outbox) = mpsc::unbounded_channel::<Value>();
        server.attach(&session, sender.clone());
        let writing = tokio::spawn(async move {
            while let Some(message) = outbox.recv().await {
                let mut bytes = wire_bytes(&message);
                bytes.push(b'\n');
                if writer.write_all(&bytes).await.is_err() || writer.flush().await.is_err() {
                    break;
                }
            }
        });
        let slots = Arc::new(Semaphore::new(MAX_IN_FLIGHT));
        loop {
            let line = match read_line(&mut reader, MAX_MESSAGE).await {
                Ok(Some(line)) => line,
                Ok(None) => break,
                Err(problem) => {
                    // The stream has lost its framing; nothing after this is safe.
                    let _ = sender.send(server.refuse_message(&Value::Null, "parse", problem));
                    break;
                }
            };
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            let message = match parse_message(&line, MAX_MESSAGE) {
                Ok(message) => message,
                Err(problem) => {
                    let _ = sender.send(server.refuse_message(&Value::Null, "parse", problem));
                    continue;
                }
            };
            let Ok(slot) = slots.clone().acquire_owned().await else {
                break;
            };
            let (server, session, sender) = (server.clone(), session.clone(), sender.clone());
            tokio::spawn(async move {
                if let Some(answer) = server.handle(&session, message, None).await {
                    let _ = sender.send(answer);
                }
                drop(slot);
            });
        }
        // Let running calls finish, so they settle and their answers are written.
        let _ = slots.acquire_many(MAX_IN_FLIGHT as u32).await;
        server.detach(&session);
        drop(sender);
        let _ = writing.await;
    }

    fn check_peer(&self, stream: &UnixStream) -> Result<()> {
        let peer = stream
            .peer_cred()
            .map_err(|error| Error::io("peer credentials", error))?
            .uid();
        let expected = self.core.policy.boundary.agent_uid;
        if peer != expected.unwrap_or_else(effective_uid) {
            crate::fail!("PEER_DENIED", "UID {peer} may not use this socket");
        }
        Ok(())
    }

    /// Accepts agents for `airlockd connect`. The first line names the server.
    pub async fn serve_mcp_socket(self: Arc<Self>, listener: UnixListener) {
        let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        while let Ok(slot) = slots.clone().acquire_owned().await {
            let Ok((stream, _)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            };
            let me = self.clone();
            tokio::spawn(async move {
                if let Err(problem) = me.serve_mcp_peer(stream).await {
                    me.refuse_anonymous("mcp_socket", &problem);
                }
                drop(slot);
            });
        }
    }

    async fn serve_mcp_peer(self: &Arc<Self>, stream: UnixStream) -> Result<()> {
        self.check_peer(&stream)?;
        let (reader, writer) = stream.into_split();
        let mut reader = BufReader::new(reader);
        let name = tokio::time::timeout(READ_TIMEOUT, read_line(&mut reader, 256))
            .await
            .map_err(|_| Error::new("TIMEOUT", "no server name was sent"))??
            .unwrap_or_default();
        let server = std::str::from_utf8(&name)
            .ok()
            .and_then(|name| self.server(name))
            .cloned()
            .ok_or_else(|| Error::new("NO_SUCH_SERVER", "unknown MCP server name"))?;
        self.serve_lines(server, reader, writer).await;
        Ok(())
    }

    pub async fn serve_http_tcp(self: Arc<Self>, listener: TcpListener) {
        let Ok(address) = listener.local_addr() else {
            return;
        };
        let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        while let Ok(slot) = slots.clone().acquire_owned().await {
            let Ok((stream, _)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            };
            let _ = stream.set_nodelay(true);
            let me = self.clone();
            tokio::spawn(async move {
                me.serve_http_peer(stream, address.to_string()).await;
                drop(slot);
            });
        }
    }

    pub async fn serve_http_socket(self: Arc<Self>, listener: UnixListener) {
        let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        while let Ok(slot) = slots.clone().acquire_owned().await {
            let Ok((stream, _)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            };
            let me = self.clone();
            tokio::spawn(async move {
                match me.check_peer(&stream) {
                    Ok(()) => me.serve_http_peer(stream, "localhost".into()).await,
                    Err(problem) => {
                        me.refuse_anonymous("http_socket", &problem);
                    }
                }
                drop(slot);
            });
        }
    }

    async fn serve_http_peer(
        self: &Arc<Self>,
        stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        host: String,
    ) {
        let host: Arc<str> = host.into();
        let service = service_fn(|request| {
            let (me, host) = (self.clone(), host.clone());
            async move {
                let work = tokio::spawn(async move { me.http(request, &host).await });
                // The task only fails if it panics; say nothing about why.
                Ok::<_, std::convert::Infallible>(
                    work.await
                        .unwrap_or_else(|_| empty(StatusCode::INTERNAL_SERVER_ERROR)),
                )
            }
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(READ_TIMEOUT)
            .max_buf_size(64 * 1024)
            .serve_connection(TokioIo::new(stream), service)
            .await;
    }

    async fn http(self: &Arc<Self>, request: Request<Incoming>, host: &str) -> Reply {
        let (parts, body) = request.into_parts();
        let headers = &parts.headers;
        // An absolute-form target means the agent is using this as an HTTP proxy,
        // and then `Host` must name the target instead of this listener.
        let expected = parts.uri.authority().map_or(host, |a| a.as_str());
        let gate = || -> std::result::Result<(), (StatusCode, Error)> {
            if headers.contains_key(ORIGIN) {
                let error = Error::new("ORIGIN_DENIED", "browser requests are refused");
                return Err((StatusCode::FORBIDDEN, error));
            }
            let named = single(headers, &HOST).map_err(|e| (StatusCode::FORBIDDEN, e))?;
            if named != Some(expected) {
                let error = Error::new("HOST_DENIED", "unexpected Host header");
                return Err((StatusCode::FORBIDDEN, error));
            }
            self.authenticate(headers)
                .map_err(|error| (StatusCode::UNAUTHORIZED, error))
        };
        if let Err((status, error)) = gate() {
            let receipt_id = self.refuse_anonymous("http", &error);
            // Closing with unread data resets the connection, and the caller could
            // lose the refusal. Read a little, briefly.
            let rest = Limited::new(body, 64 * 1024).collect();
            let _ = tokio::time::timeout(Duration::from_secs(1), rest).await;
            let denied = crate::core::Denied { error, receipt_id };
            return json_reply(status, &denial_body(&denied));
        }
        let limit = if parts.uri.path().starts_with("/mcp/") {
            MAX_MESSAGE
        } else {
            MAX_BODY
        };
        let collect = Limited::new(body, limit).collect();
        let body = match tokio::time::timeout(READ_TIMEOUT, collect).await {
            Ok(Ok(body)) => body.to_bytes().to_vec(),
            Ok(Err(_)) => return empty(StatusCode::PAYLOAD_TOO_LARGE),
            Err(_) => return empty(StatusCode::REQUEST_TIMEOUT),
        };
        let path = parts.uri.path();
        if parts.uri.authority().is_none() {
            if let Some(name) = path.strip_prefix("/mcp/") {
                let Some(server) = self.server(name) else {
                    let error = Error::new("NO_SUCH_SERVER", "unknown MCP server");
                    let denied = self.core.deny("mcp.http", "?", error, Value::Null);
                    return json_reply(StatusCode::NOT_FOUND, &denial_body(&denied));
                };
                return self.mcp_post(server, &parts.method, headers, &body).await;
            }
        }
        self.egress(&parts, body).await
    }

    async fn egress(self: &Arc<Self>, parts: &http::request::Parts, body: Vec<u8>) -> Reply {
        let found = destination(&parts.method, &parts.uri);
        let (tls, host, port, path) = match found {
            Ok(found) => found,
            Err(error) => {
                let denied = self.core.deny("http.request", "?", error, Value::Null);
                return json_reply(StatusCode::FORBIDDEN, &denial_body(&denied));
            }
        };
        let mut headers = parts.headers.clone();
        // The agent's airlock token must never travel upstream.
        headers.remove(TOKEN_HEADER);
        headers.remove(AUTHORIZATION);
        let outbound = Outbound {
            method: parts.method.as_str().to_string(),
            tls,
            host,
            port,
            path,
            query: parts.uri.query().map(str::to_string),
            headers,
            body,
        };
        match broker(&self.core, outbound).await {
            Ok((reply, receipt)) => {
                let mut out = Response::new(Full::new(Bytes::from(reply.body)));
                *out.status_mut() = reply.status;
                *out.headers_mut() = reply.headers;
                if let Ok(receipt) = HeaderValue::from_str(&receipt) {
                    out.headers_mut().insert("x-airlock-receipt", receipt);
                }
                out
            }
            Err(denied) => {
                let status = match denied.error.code {
                    "HALTED" => StatusCode::SERVICE_UNAVAILABLE,
                    "TIMEOUT" => StatusCode::GATEWAY_TIMEOUT,
                    "UPSTREAM_ERROR" | "CONNECT_FAILED" | "DNS_FAILED" => StatusCode::BAD_GATEWAY,
                    _ => StatusCode::FORBIDDEN,
                };
                json_reply(status, &denial_body(&denied))
            }
        }
    }

    /// One JSON-RPC message per POST. No session ID is issued, which both protocol
    /// versions allow, so every request is its own ID namespace.
    async fn mcp_post(
        self: &Arc<Self>,
        server: &Arc<McpServer>,
        method: &Method,
        headers: &HeaderMap,
        body: &[u8],
    ) -> Reply {
        if method != Method::POST {
            let mut out = empty(StatusCode::METHOD_NOT_ALLOWED);
            out.headers_mut()
                .insert(ALLOW, HeaderValue::from_static("POST"));
            return out;
        }
        let media = headers
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .unwrap_or("")
            .trim();
        if !media.eq_ignore_ascii_case("application/json") {
            return empty(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
        let message = match parse_message(body, MAX_MESSAGE) {
            Ok(message) => message,
            Err(problem) => {
                let out = server.refuse_message(&Value::Null, "parse", problem);
                return json_reply(StatusCode::BAD_REQUEST, &out);
            }
        };
        let mut stateless = false;
        let checked = match &message {
            Message::Request { id, method, params } => Some((id.clone(), method, params)),
            Message::Notification { method, params } => Some((Value::Null, method, params)),
            Message::Response { .. } => None,
        };
        if let Some((id, method, params)) = checked {
            stateless = body_version(params) == Some(STATELESS_VERSION);
            let check = check_version(headers)
                .and_then(|()| check_mirrored_headers(headers, method, params));
            if let Err(problem) = check {
                let out = server.refuse_message(&id, method, problem);
                return json_reply(StatusCode::BAD_REQUEST, &out);
            }
        }
        let session = self.session("http", false);
        let Some(answer) = server.handle(&session, message, Some(headers)).await else {
            return empty(StatusCode::ACCEPTED);
        };
        let status = match answer["error"]["code"].as_i64() {
            Some(HEADER_MISMATCH | UNSUPPORTED_VERSION) => StatusCode::BAD_REQUEST,
            Some(METHOD_NOT_FOUND) if stateless => StatusCode::NOT_FOUND,
            _ => StatusCode::OK,
        };
        json_reply(status, &answer)
    }
}

fn check_version(headers: &HeaderMap) -> Result<()> {
    let name = HeaderName::from_static("mcp-protocol-version");
    let known = |version: &str| version == STATELESS_VERSION || SESSION_VERSIONS.contains(&version);
    match single(headers, &name)? {
        Some(version) if !known(version) => Err(Error::new(
            "UNSUPPORTED_VERSION",
            "unsupported MCP-Protocol-Version",
        )),
        _ => Ok(()),
    }
}

/// `/https/<host>[:port]/<path>`, or an absolute URL from a proxy-aware client.
fn destination(method: &Method, uri: &http::Uri) -> Result<(bool, String, u16, String)> {
    let bad = |why: &str| Error::new("INVALID_REQUEST", why);
    if method == Method::CONNECT {
        return Err(bad(
            "CONNECT is refused: a tunnel would hide the request from policy",
        ));
    }
    let (scheme, authority, path) = match (uri.scheme_str(), uri.authority()) {
        (Some(scheme), Some(authority)) => (scheme, authority.as_str(), uri.path()),
        _ => {
            let mut parts = uri.path().splitn(4, '/').skip(1);
            let (Some(scheme), Some(authority)) = (parts.next(), parts.next()) else {
                return Err(bad("expected /https/<host>/<path>"));
            };
            let used = scheme.len() + authority.len() + 2;
            (scheme, authority, uri.path().get(used..).unwrap_or(""))
        }
    };
    let tls = match scheme {
        "https" => true,
        "http" => false,
        _ => return Err(bad("expected /https/<host>/<path>")),
    };
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, port.parse().map_err(|_| bad("invalid port"))?),
        None => (authority, if tls { 443 } else { 80 }),
    };
    if !is_dns_name(host) {
        return Err(bad("the host must be a lower-case DNS name"));
    }
    let path = if path.is_empty() { "/" } else { path };
    Ok((tls, host.to_string(), port, path.to_string()))
}

fn empty(status: StatusCode) -> Reply {
    let mut out = Response::new(Full::default());
    *out.status_mut() = status;
    out
}

fn json_reply(status: StatusCode, body: &Value) -> Reply {
    let mut out = Response::new(Full::new(Bytes::from(wire_bytes(body))));
    *out.status_mut() = status;
    out.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    out
}

pub async fn bind_http(address: SocketAddr) -> Result<TcpListener> {
    if !address.ip().is_loopback() {
        crate::fail!("INVALID_POLICY", "{address} is not a loopback address");
    }
    TcpListener::bind(address)
        .await
        .map_err(|error| Error::io(&format!("cannot listen on {address}"), error))
}

/// Binds a Unix socket, replacing only a stale *socket* at that path.
pub fn bind_unix(path: &Path, mode: u32) -> Result<UnixListener> {
    let name = path.display().to_string();
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if !meta.file_type().is_socket() {
            crate::fail!("UNSAFE_FILE", "{name} exists and is not a socket");
        }
        if std::os::unix::net::UnixStream::connect(path).is_ok() {
            crate::fail!("ALREADY_RUNNING", "another process is listening on {name}");
        }
        std::fs::remove_file(path).map_err(|error| Error::io(&name, error))?;
    }
    // Bound under a private name and renamed once its mode is right, so it is
    // never reachable with the permissions the umask happened to give it.
    let staging = path.with_extension(format!("{}", std::process::id()));
    let bind = || -> std::io::Result<UnixListener> {
        let listener = UnixListener::bind(&staging)?;
        std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(mode))?;
        std::fs::rename(&staging, path)?;
        Ok(listener)
    };
    bind().map_err(|error| {
        let _ = std::fs::remove_file(&staging);
        Error::io(&format!("cannot listen on {name}"), error)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destinations_are_exact() {
        let get = |uri: &str| destination(&Method::GET, &uri.parse().unwrap());
        let want = (
            true,
            "api.example.com".to_string(),
            443,
            "/v1/x".to_string(),
        );
        assert_eq!(get("/https/api.example.com/v1/x").unwrap(), want);
        assert_eq!(get("https://api.example.com/v1/x").unwrap(), want);
        assert_eq!(get("/http/a.example.com:81").unwrap().2, 81);
        for bad in [
            "/",
            "/https",
            "/ftp/a.example.com/",
            "/https/169.254.169.254/latest",
            "/https/[::1]/",
            "/https/2130706433/",
            "/https/localhost/",
            "/https/A.example.com/",
            "/https/u@a.example.com/",
            "/https/a.example.com:x/",
            "/https/a.example.com./",
            "/https//x",
            "http://127.0.0.1/",
        ] {
            assert!(get(bad).is_err(), "{bad}");
        }
        assert!(destination(&Method::CONNECT, &"a.example.com:443".parse().unwrap()).is_err());
    }
}
