//! The operator's control socket. It lives in the 0700 state directory with mode
//! 0600, and the peer's UID is checked as well. There is no TCP equivalent.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;
use tokio::net::{UnixListener, UnixStream};

use crate::brake::Brake;
use crate::budget::Budgets;
use crate::canonical::wire_bytes;
use crate::core::producer;
use crate::error::{Error, Result};
use crate::ledger::{Entry, Event, Ledger};
use crate::listen::Gateway;
use crate::mcp::upstream::read_line;
use crate::state::{effective_uid, prepare_dir, Keys, OwnerLock};

pub const SOCKET_NAME: &str = "admin.sock";
const MAX_REQUEST: usize = 16 * 1024;
const TIMEOUT: Duration = Duration::from_secs(5);

pub async fn serve(gateway: Arc<Gateway>, listener: UnixListener) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let gateway = gateway.clone();
        tokio::spawn(async move {
            let _ = tokio::time::timeout(TIMEOUT, serve_one(gateway, stream)).await;
        });
    }
}

async fn serve_one(gateway: Arc<Gateway>, stream: UnixStream) {
    let peer = stream.peer_cred().map(|peer| peer.uid());
    let (reader, mut writer) = stream.into_split();
    let answer = match peer {
        Ok(uid) if uid == effective_uid() || uid == 0 => {
            let mut reader = tokio::io::BufReader::new(reader);
            match read_line(&mut reader, MAX_REQUEST).await {
                Ok(Some(line)) => run(&gateway, &line),
                Ok(None) => return,
                Err(error) => Err(error),
            }
        }
        _ => {
            let error = Error::new("PEER_DENIED", "only the airlockd user may administer it");
            let entry = Entry::new(Event::Deny, "refused", "listener.admin", "*");
            let _ = gateway
                .core()
                .ledger
                .append(entry.reason(error.to_string()));
            Err(error)
        }
    };
    let answer = match answer {
        Ok(value) => json!({ "ok": value }),
        Err(error) => json!({ "error": { "code": error.code, "message": error.message } }),
    };
    let mut bytes = wire_bytes(&answer);
    bytes.push(b'\n');
    let _ = writer.write_all(&bytes).await;
}

fn run(gateway: &Gateway, line: &[u8]) -> Result<Value> {
    let request = crate::strict_json::parse(line, MAX_REQUEST)?;
    let core = gateway.core();
    if request["command"] == "session-new" {
        return Ok(json!({ "token": gateway.new_token()? }));
    }
    command(&core.brake, &core.budgets, &core.ledger, &request)
}

fn command(brake: &Brake, budgets: &Budgets, ledger: &Ledger, request: &Value) -> Result<Value> {
    let reason = request["reason"].as_str().unwrap_or("not given");
    match request["command"].as_str().unwrap_or("") {
        "brake-pull" => brake.pull(reason, "operator"),
        "brake-status" => Ok(brake.status()),
        "brake-reset" => brake.reset(reason),
        "budget-status" => budgets.status(),
        "budget-reconcile" => {
            let (Some(id), Some(executed)) = (
                request["reservation"].as_i64(),
                request["executed"].as_bool(),
            ) else {
                crate::fail!("INVALID_REQUEST", "reservation and executed are required");
            };
            let budget = budgets.reconcile(id, executed)?;
            let receipt = ledger.append(
                Entry::new(
                    Event::BudgetReconciled,
                    "budget",
                    "airlock.budget.reconcile",
                    &budget,
                )
                .reason(reason)
                .executed(Some(executed), false)
                .detail(json!({ "reservation": id, "executed": executed })),
            )?;
            Ok(json!({ "reservation": id, "budget": budget, "receipt_id": receipt }))
        }
        _ => Err(Error::new("INVALID_REQUEST", "unknown admin command")),
    }
}

/// Sends one command to the daemon, or applies it directly if none is running.
pub fn send(state_dir: &Path, request: &Value) -> Result<Value> {
    let socket = state_dir.join(SOCKET_NAME);
    if let Ok(stream) = StdUnixStream::connect(&socket) {
        return ask(stream, request);
    }
    if request["command"] == "session-new" {
        crate::fail!(
            "NOT_RUNNING",
            "no airlockd is running on this state directory"
        );
    }
    if !state_dir.exists() {
        crate::fail!("NOT_FOUND", "{} does not exist", state_dir.display());
    }
    let state_dir = prepare_dir(state_dir)?;
    let _owner = OwnerLock::acquire(&state_dir).map_err(|_| {
        Error::new(
            "NOT_ANSWERING",
            "airlockd is running but its admin socket does not answer; kill the process, \
             then run this command again",
        )
    })?;
    let mut context = serde_json::Map::new();
    context.insert("producer".into(), producer().into());
    context.insert("mode".into(), "offline-admin".into());
    let keys = Keys::load_or_create(&state_dir)?;
    let ledger = Arc::new(Ledger::open(&state_dir, keys, Arc::default(), context)?);
    let brake = Brake::open(&state_dir, ledger.clone(), 0, None)?;
    let budgets = Budgets::open(&state_dir.join("budgets.sqlite3"))?;
    command(&brake, &budgets, &ledger, request)
}

fn ask(mut stream: StdUnixStream, request: &Value) -> Result<Value> {
    let io = |error| Error::io("admin socket", error);
    stream.set_read_timeout(Some(TIMEOUT)).map_err(io)?;
    stream.set_write_timeout(Some(TIMEOUT)).map_err(io)?;
    let mut bytes = wire_bytes(request);
    bytes.push(b'\n');
    stream.write_all(&bytes).map_err(io)?;
    let mut line = Vec::new();
    BufReader::new(stream)
        .take(1024 * 1024)
        .read_until(b'\n', &mut line)
        .map_err(io)?;
    let answer = crate::strict_json::parse(&line, 1024 * 1024)?;
    if let Some(error) = answer.get("error") {
        let text = |name: &str| error[name].as_str().unwrap_or("unknown").to_string();
        return Err(Error::new(
            "REFUSED",
            format!("{}: {}", text("code"), text("message")),
        ));
    }
    Ok(answer["ok"].clone())
}
