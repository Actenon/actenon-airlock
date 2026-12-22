//! The Unix sockets and operator commands, through the real binary.

mod common;

use std::io::{BufRead, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};

use common::*;
use serde_json::{json, Value};

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn airlockd(args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_airlockd"));
    command.args(args);
    command
}

/// Starts `enforce` and waits until it has printed `ready`.
fn enforce(dir: &Path, policy: &str, ready: &str) -> Daemon {
    let path = dir.join("airlock.toml");
    std::fs::write(&path, policy).unwrap();
    let mut child = airlockd(&["enforce", "--policy"])
        .arg(&path)
        .arg("--state-dir")
        .arg(dir.join("s"))
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = std::io::BufReader::new(child.stderr.take().unwrap());
    let mut seen = String::new();
    while !seen.contains(ready) {
        assert!(
            stderr.read_line(&mut seen).unwrap() > 0,
            "airlockd exited:\n{seen}"
        );
    }
    std::thread::spawn(move || std::io::copy(&mut stderr, &mut std::io::sink()));
    Daemon(child)
}

fn operator(dir: &Path, args: &[&str]) -> Output {
    airlockd(args)
        .arg("--state-dir")
        .arg(dir.join("s"))
        .output()
        .unwrap()
}

fn connect(socket: &Path, server: &str, input: &str) -> String {
    let mut child = airlockd(&["connect", "--server", server, "--socket"])
        .arg(socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap()
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

const ADD: &str = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"add","arguments":{"a":2,"b":2}}}"#;

#[test]
fn agents_and_operators_use_separate_sockets() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let (mcp, web) = (dir.join("mcp"), dir.join("web"));
    let budget = "[[budget]]\nname = \"b\"\nmax_calls = 2\n";
    let policy = format!(
        "version = 1\n[listen]\nmcp_socket = {mcp:?}\nhttp_socket = {web:?}\n{budget}{}",
        mock_policy("m", &[], &[("add", "charge = { budget = \"b\" }")])
            .replace("timeout_ms = 20000", "timeout_ms = 500")
    );
    let daemon = enforce(dir, &policy, "HTTP socket");
    let state = dir.join("s");
    for private in [
        &mcp,
        &web,
        &state.join("admin.sock"),
        &state.join("session-token"),
    ] {
        assert_eq!(mode(private), 0o600, "{private:?}");
    }
    assert_eq!(mode(&state), 0o700);

    let answer: Value = serde_json::from_str(&connect(&mcp, "m", &format!("{ADD}\n"))).unwrap();
    assert_eq!(answer["result"]["content"][0]["text"], "4");
    assert_eq!(connect(&mcp, "other", &format!("{ADD}\n")), "");

    // A Unix socket is no reason to skip the token.
    let post = |token: &str| {
        let mut stream = UnixStream::connect(&web).unwrap();
        write!(
            stream,
            "POST /mcp/m HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
             X-Airlock-Token: {token}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{ADD}",
            ADD.len()
        )
        .unwrap();
        let mut out = String::new();
        stream.read_to_string(&mut out).unwrap();
        out
    };
    assert!(post("wrong").starts_with("HTTP/1.1 401"));
    let token = operator(dir, &["session"]);
    let token = String::from_utf8(token.stdout).unwrap();
    assert_eq!(token.trim().len(), 64);
    assert!(post(token.trim()).starts_with("HTTP/1.1 200"));
    assert!(post(token.trim()).contains("BUDGET_EXCEEDED"));

    // Agent-side protocols cannot express an operator command.
    let pull = "{\"command\":\"brake-pull\",\"reason\":\"x\"}\n";
    assert!(connect(&mcp, "m", pull).contains("INVALID_MESSAGE"));
    let status = operator(dir, &["brake", "status"]);
    let status: Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status["halted"], false);

    // A second daemon may not share the state directory.
    let second = airlockd(&["enforce", "--check", "--policy"])
        .arg(dir.join("airlock.toml"))
        .arg("--state-dir")
        .arg(&state)
        .output()
        .unwrap();
    assert!(!second.status.success());
    assert!(String::from_utf8_lossy(&second.stderr).contains("ALREADY_RUNNING"));

    // With the daemon gone, the brake still works and holds.
    drop(daemon);
    assert!(operator(dir, &["brake", "pull", "--reason", "offline"])
        .status
        .success());
    // An emergency stop needs nothing more than the command itself.
    assert!(operator(dir, &["brake", "pull"]).status.success());
    let _daemon = enforce(dir, &policy, "HTTP socket");
    assert!(connect(&mcp, "m", &format!("{ADD}\n")).contains("HALTED"));
    let rows = verified(&state);
    assert_eq!(matching(&rows, "SAFETY_BRAKE_ENGAGED", "offline").len(), 1);
}

#[test]
fn another_uid_is_refused_by_the_kernel_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let mcp = dir.join("mcp");
    let own = rustix::process::geteuid().as_raw();
    let policy = |uid: u32| {
        format!(
            "version = 1\n[boundary]\nrequire_separate_uid = true\nagent_uid = {uid}\n\
             [listen]\nmcp_socket = {mcp:?}\n{}",
            mock_policy("m", &[], &[("add", "")])
        )
    };
    // This process is not the declared agent, so it is the wrong peer.
    let _daemon = enforce(dir, &policy(own + 1), "MCP socket");
    assert_eq!(connect(&mcp, "m", &format!("{ADD}\n")), "");
    until_receipt(&dir.join("s"), "PEER_DENIED");

    let same = tempfile::tempdir().unwrap();
    let path = same.path().join("p.toml");
    std::fs::write(&path, policy(own)).unwrap();
    let out = airlockd(&["enforce", "--check", "--policy"])
        .arg(&path)
        .arg("--state-dir")
        .arg(same.path().join("s"))
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("NOT_CONTAINED"),
        "{out:?}"
    );
    assert!(!out.status.success());
}

#[test]
fn an_uncertain_call_is_reconciled_by_the_operator() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let mcp = dir.join("mcp");
    let policy = format!(
        "version = 1\n[listen]\nmcp_socket = {mcp:?}\n[[budget]]\nname = \"b\"\nmax_calls = 1\n{}",
        mock_policy("m", &[], &[("slow", "charge = { budget = \"b\" }")])
            .replace("timeout_ms = 20000", "timeout_ms = 300")
    );
    let _daemon = enforce(dir, &policy, "MCP socket");
    let slow = format!(
        "{}\n",
        ADD.replace("add", "slow").replace(r#""a":2,"b":2"#, "")
    );
    assert!(connect(&mcp, "m", &slow).contains("TIMEOUT"));
    assert!(connect(&mcp, "m", &slow).contains("BUDGET_EXCEEDED"));
    let status = operator(dir, &["budget", "status"]);
    let status: Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status["uncertain_reservations"], json!([1]));
    let args = [
        "budget",
        "reconcile",
        "1",
        "--executed",
        "false",
        "--reason",
        "checked",
    ];
    assert!(operator(dir, &args).status.success());
    assert!(!operator(dir, &args).status.success(), "reconciled twice");
    assert!(connect(&mcp, "m", &slow).contains("TIMEOUT"));
    assert_eq!(
        matching(&verified(&dir.join("s")), "BUDGET_RECONCILED", "checked").len(),
        1
    );
}

fn until_receipt(state: &Path, text: &str) {
    for _ in 0..500 {
        if !matching(&verified(state), "DENY", text).is_empty() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("no receipt mentions {text}");
}
