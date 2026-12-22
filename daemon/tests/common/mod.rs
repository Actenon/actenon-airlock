//! Local-only stand-ins: DNS, public hosts, TLS upstreams and agents.
#![allow(dead_code)]

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use airlockd::core::Core;
use airlockd::ledger::{verify_log, LOG_NAME};
use airlockd::listen::{bind_http, Gateway};
use airlockd::mcp::tool_pin;
use airlockd::net::{BoxFuture, Connector, Dialer, Resolver};
use airlockd::policy::Policy;
use airlockd::state::load_public_key;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

pub const PUBLIC: &str = "93.184.216.34";

/// DNS answers in order (the last repeats), and a dialer that records every
/// address. Mapped addresses reach a local mock; any other is dialled for real,
/// so an attempt to reach loopback really would arrive there.
#[derive(Default)]
pub struct FakeNet {
    pub answers: Mutex<Vec<Vec<IpAddr>>>,
    pub lookups: Mutex<Vec<String>>,
    pub dials: Mutex<Vec<SocketAddr>>,
    pub routes: Mutex<HashMap<IpAddr, SocketAddr>>,
}

impl FakeNet {
    pub fn new(answers: &[&[&str]], upstream: SocketAddr) -> Arc<Self> {
        let parse = |list: &&[&str]| list.iter().map(|ip| ip.parse().unwrap()).collect();
        let routes = HashMap::from([(PUBLIC.parse().unwrap(), upstream)]);
        Arc::new(Self {
            answers: Mutex::new(answers.iter().map(parse).collect()),
            routes: Mutex::new(routes),
            ..Self::default()
        })
    }

    pub fn dials(&self) -> Vec<String> {
        self.dials
            .lock()
            .unwrap()
            .iter()
            .map(|a| a.to_string())
            .collect()
    }
}

pub struct Shared(pub Arc<FakeNet>);

impl Resolver for Shared {
    fn resolve(&self, host: &str) -> BoxFuture<io::Result<Vec<IpAddr>>> {
        self.0.lookups.lock().unwrap().push(host.to_string());
        let mut answers = self.0.answers.lock().unwrap();
        let answer = if answers.len() > 1 {
            answers.remove(0)
        } else {
            answers[0].clone()
        };
        Box::pin(async move { Ok(answer) })
    }
}

impl Dialer for Shared {
    fn dial(&self, address: SocketAddr) -> BoxFuture<io::Result<TcpStream>> {
        self.0.dials.lock().unwrap().push(address);
        let mapped = self.0.routes.lock().unwrap().get(&address.ip()).copied();
        Box::pin(TcpStream::connect(mapped.unwrap_or(address)))
    }
}

pub struct Received {
    pub head: String,
    pub body: Vec<u8>,
}

pub enum Action {
    /// Raw bytes, status line included.
    Reply(Vec<u8>),
    /// Keep the connection open until the other side closes it.
    Hang,
}

type Handler = dyn Fn(&Received) -> Action + Send + Sync;

/// A local HTTP/1.1 upstream, plain or TLS.
pub struct Upstream {
    pub address: SocketAddr,
    pub received: Arc<Mutex<Vec<Received>>>,
    /// When each hanging connection was closed by the other side.
    pub closed: Arc<Mutex<Vec<Instant>>>,
    pub root: Option<CertificateDer<'static>>,
}

impl Upstream {
    pub async fn start(
        tls: bool,
        handler: impl Fn(&Received) -> Action + Send + Sync + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (acceptor, root) = if tls {
            let made = rcgen::generate_simple_self_signed(vec!["api.example.com".into()]).unwrap();
            let root = made.cert.der().clone();
            let key = PrivateKeyDer::try_from(made.key_pair.serialize_der()).unwrap();
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let config = rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![root.clone()], key)
                .unwrap();
            (Some(TlsAcceptor::from(Arc::new(config))), Some(root))
        } else {
            (None, None)
        };
        let received = Arc::new(Mutex::new(Vec::new()));
        let closed = Arc::new(Mutex::new(Vec::new()));
        let handler: Arc<Handler> = Arc::new(handler);
        let (seen, ended) = (received.clone(), closed.clone());
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (acceptor, handler) = (acceptor.clone(), handler.clone());
                let (seen, ended) = (seen.clone(), ended.clone());
                tokio::spawn(async move {
                    match acceptor {
                        Some(acceptor) => {
                            if let Ok(stream) = acceptor.accept(stream).await {
                                serve(stream, handler, seen, ended).await;
                            }
                        }
                        None => serve(stream, handler, seen, ended).await,
                    }
                });
            }
        });
        Self {
            address,
            received,
            closed,
            root,
        }
    }

    pub fn hits(&self) -> usize {
        self.received.lock().unwrap().len()
    }

    pub async fn wait_for_hits(&self, count: usize) {
        until(|| self.hits() >= count).await;
    }
}

async fn serve(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    handler: Arc<Handler>,
    seen: Arc<Mutex<Vec<Received>>>,
    ended: Arc<Mutex<Vec<Instant>>>,
) {
    let mut stream = BufReader::new(stream);
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        if stream.read_line(&mut head).await.unwrap_or(0) == 0 {
            return;
        }
    }
    let length = head
        .lines()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length:")?
                .trim()
                .parse()
                .ok()
        })
        .unwrap_or(0);
    let mut body = vec![0; length];
    if stream.read_exact(&mut body).await.is_err() {
        return;
    }
    let request = Received { head, body };
    let action = handler(&request);
    seen.lock().unwrap().push(request);
    match action {
        Action::Reply(bytes) => {
            let _ = stream.write_all(&bytes).await;
            let _ = stream.shutdown().await;
        }
        Action::Hang => {
            let _ = stream.read(&mut [0; 1]).await;
            ended.lock().unwrap().push(Instant::now());
        }
    }
}

pub fn reply(status: &str, headers: &str, body: impl AsRef<[u8]>) -> Action {
    let body = body.as_ref();
    let mut out = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{headers}\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    Action::Reply(out)
}

pub async fn until(mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < deadline, "condition not reached in 10 s");
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

/// An in-process airlockd with a loopback HTTP listener.
pub struct Airlock {
    pub core: Arc<Core>,
    pub gateway: Arc<Gateway>,
    pub address: SocketAddr,
    pub token: String,
    pub state: PathBuf,
}

impl Airlock {
    pub async fn start(
        dir: &Path,
        policy: &str,
        net: Arc<FakeNet>,
        upstream: Option<&Upstream>,
    ) -> Self {
        let roots: Vec<_> = upstream.and_then(|u| u.root.clone()).into_iter().collect();
        let connector =
            Connector::new(Arc::new(Shared(net.clone())), Arc::new(Shared(net)), &roots).unwrap();
        let policy = Policy::parse(policy).unwrap_or_else(|error| panic!("{error}\n{policy}"));
        #[cfg(target_os = "linux")]
        airlockd::contain::use_launcher(env!("CARGO_BIN_EXE_airlockd"));
        let state = dir.join("state");
        let core = Core::open(policy, &state, connector).unwrap();
        let gateway = Gateway::new(core.clone());
        let listener = bind_http("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(gateway.clone().serve_http_tcp(listener));
        let token = gateway.new_token().unwrap();
        Self {
            core,
            gateway,
            address,
            token,
            state,
        }
    }

    /// Sends a request with a valid token and Host.
    pub async fn request(&self, line: &str, headers: &str, body: &[u8]) -> Answer {
        let headers = format!(
            "Host: {}\r\nX-Airlock-Token: {}\r\n{headers}",
            self.address, self.token
        );
        raw_request(self.address, line, &headers, body).await
    }

    pub async fn mcp(&self, server: &str, headers: &str, body: &str) -> Answer {
        let headers = format!("Content-Type: application/json\r\n{headers}");
        self.request(&format!("POST /mcp/{server}"), &headers, body.as_bytes())
            .await
    }

    pub async fn call(&self, server: &str, tool: &str, arguments: Value) -> Value {
        let body = serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": tool, "arguments": arguments },
        });
        self.mcp(server, "", &body.to_string()).await.json()
    }

    /// Verifies the whole log and returns its rows.
    pub fn receipts(&self) -> Vec<Value> {
        verified(&self.state)
    }
}

pub fn verified(state: &Path) -> Vec<Value> {
    let key = load_public_key(&state.join("public-key.json")).unwrap();
    let found = verify_log(&state.join(LOG_NAME), &key, None).unwrap();
    assert_eq!(found.broken, None);
    assert!(found.anchored);
    found.rows
}

/// The signed receipts for one event whose reason mentions `text`.
pub fn matching<'a>(rows: &'a [Value], event: &str, text: &str) -> Vec<&'a Value> {
    rows.iter()
        .filter(|row| row["event"] == event && row["reason"].as_str().unwrap().contains(text))
        .collect()
}

#[derive(Debug)]
pub struct Answer {
    pub status: u16,
    pub raw: Vec<u8>,
    pub body: Vec<u8>,
}

impl Answer {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&self.raw)))
    }

    pub fn code(&self) -> String {
        self.json()["error"]["code"]
            .as_str()
            .unwrap_or("")
            .to_string()
    }
}

pub async fn raw_request(address: SocketAddr, line: &str, headers: &str, body: &[u8]) -> Answer {
    let mut stream = TcpStream::connect(address).await.unwrap();
    let head = format!(
        "{line} HTTP/1.1\r\nConnection: close\r\nContent-Length: {}\r\n{headers}\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("no response head");
    let status = std::str::from_utf8(&raw[9..12]).unwrap().parse().unwrap();
    Answer {
        status,
        body: raw[split + 4..].to_vec(),
        raw,
    }
}

pub fn mock_server() -> String {
    let bin = Path::new(env!("CARGO_BIN_EXE_airlockd"));
    let path = bin.parent().unwrap().join("examples/mock_mcp_server");
    assert!(
        path.exists(),
        "run through `cargo test`, which builds the examples"
    );
    path.display().to_string()
}

/// Pins for the mock server's tools, taken from the server itself.
pub fn mock_pins() -> HashMap<String, String> {
    use std::io::Write;
    let mut child = std::process::Command::new(mock_server())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let ask = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n";
    child.stdin.take().unwrap().write_all(ask).unwrap();
    let out = child.wait_with_output().unwrap();
    let answer: Value = serde_json::from_slice(&out.stdout).unwrap();
    let tools = answer["result"]["tools"].as_array().unwrap();
    tools
        .iter()
        .map(|t| (t["name"].as_str().unwrap().into(), tool_pin(t)))
        .collect()
}

/// A stdio `[[mcp]]` entry for the mock, with the given tools and their extras.
pub fn mock_policy(name: &str, args: &[&str], tools: &[(&str, &str)]) -> String {
    let pins = mock_pins();
    let mut command = vec![mock_server()];
    command.extend(args.iter().map(|arg| arg.to_string()));
    let mut out =
        format!("[[mcp]]\nname = \"{name}\"\ncommand = {command:?}\ntimeout_ms = 20000\n");
    for (tool, extra) in tools {
        out += &format!(
            "[[mcp.tool]]\nname = \"{tool}\"\nsha256 = \"{}\"\n{extra}\n",
            pins[*tool]
        );
    }
    out
}
