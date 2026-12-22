//! Shadow a real MCP server, then boot the policy it generates.

mod common;

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use common::*;
use serde_json::{json, Value};

fn run(command: &mut Command, input: &[u8]) -> Output {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

fn airlockd(state: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_airlockd"));
    command
        .env("AIRLOCKD_STATE_DIR", state)
        .env("DEMO_API_KEY", "value-not-recorded");
    command
}

fn call(id: u32, tool: &str, arguments: Value) -> String {
    let params = json!({ "name": tool, "arguments": arguments });
    json!({ "jsonrpc": "2.0", "id": id, "method": "tools/call", "params": params }).to_string()
}

fn answers(output: &Output) -> Vec<Value> {
    let text = String::from_utf8(output.stdout.clone()).unwrap();
    let mut all: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    all.sort_by_key(|answer| answer["id"].as_u64());
    all
}

#[test]
fn shadow_changes_no_byte_and_its_policy_boots() {
    let dir = tempfile::tempdir().unwrap();
    let (state, data) = (dir.path().join("state"), dir.path().join("data"));
    std::fs::create_dir(&data).unwrap();
    std::fs::write(data.join("a.txt"), "a").unwrap();
    let file = data.join("a.txt").display().to_string();
    let initialize = json!({ "jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
        "protocolVersion": "2025-11-25", "capabilities": {},
        "clientInfo": { "name": "t", "version": "1" } } })
    .to_string();
    let leaked = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
    let session = [
        initialize.clone(),
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.into(),
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#.into(),
        call(2, "add", json!({ "a": 1, "b": 2 })),
        call(3, "query", json!({ "sql": "SELECT name FROM users WHERE id = $1", "params": [1] })),
        call(4, "read_file", json!({ "path": file })),
        call(5, "safe_read", json!({ "id": format!("<script>{leaked}") })),
        call(6, "ask_sampling", json!({})),
        // Things enforcement refuses must pass through shadow untouched.
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"add","arguments":{"a":1,"a":9,"b":2}}}"#.into(),
        "not json at all".into(),
        r#"  {"jsonrpc":"2.0", "id":8,  "method":"nope"}"#.into(),
    ];
    let input = session.join("\n") + "\n";
    let direct = run(&mut Command::new(mock_server()), input.as_bytes());
    let mut command = airlockd(&state);
    command
        .args(["shadow", "mcp-stdio", "--name", "demo", "--"])
        .arg(mock_server());
    let shadowed = run(&mut command, input.as_bytes());
    assert_eq!(
        direct.stdout, shadowed.stdout,
        "shadow mode altered the stream"
    );
    assert!(shadowed.status.success());

    let terminal = String::from_utf8(shadowed.stderr).unwrap();
    assert!(terminal.contains("SHADOW AUTHORITY REPORT"), "{terminal}");
    assert!(
        terminal.contains("credential exposed (github-token)"),
        "{terminal}"
    );
    assert!(terminal.contains("sampling/createMessage"), "{terminal}");
    assert!(terminal.contains("DUPLICATE_KEY"), "{terminal}");
    let run_dir = airlockd::shadow::latest_run(&state).unwrap();
    let html = std::fs::read_to_string(run_dir.join("report.html")).unwrap();
    let policy = std::fs::read_to_string(run_dir.join("airlock.toml")).unwrap();
    let log = std::fs::read_to_string(run_dir.join("receipts.jsonl")).unwrap();
    for text in [&terminal, &html, &policy, &log] {
        assert!(!text.contains(leaked) && !text.contains("value-not-recorded"));
    }
    // Self-contained, and hostile text stays text.
    assert!(!html.contains("<script") && !html.contains("src=") && !html.contains("href="));
    assert!(html.contains("&lt;script&gt;"));
    let rows = verified(&run_dir);
    assert!(rows.iter().all(|row| row["event"] == "SHADOW_OBSERVED"));
    assert_eq!(
        rows.iter()
            .filter(|row| row["action"] == "mcp.tool")
            .count(),
        10
    );
    assert_eq!(
        rows.iter()
            .filter(|row| row["action"] == "mcp.tools/call")
            .count(),
        6
    );

    // The command printed for the user, run as printed.
    let enforce = terminal
        .lines()
        .find_map(|line| line.strip_prefix("Enforce: airlockd "))
        .unwrap();
    let mut command = Command::new("/bin/sh");
    command.arg("-c").arg(format!(
        "exec '{}' {enforce}",
        env!("CARGO_BIN_EXE_airlockd")
    ));
    let input = [
        initialize,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#.into(),
        call(2, "add", json!({ "a": 1, "b": 2 })),
        call(
            3,
            "query",
            json!({ "sql": "SELECT name FROM users WHERE id = $1", "params": [1] }),
        ),
        call(4, "read_file", json!({ "path": file })),
        call(5, "query", json!({ "sql": "DROP TABLE users" })),
        call(6, "read_file", json!({ "path": "/etc/passwd" })),
        call(7, "delete_all", json!({})),
    ];
    let enforced = run(&mut command, (input.join("\n") + "\n").as_bytes());
    let text = String::from_utf8_lossy(&enforced.stderr);
    assert!(enforced.status.success(), "{text}\n{policy}");
    assert!(text.contains("NOT CONTAINED"), "{text}");
    let answers = answers(&enforced);
    let names: Vec<&Value> = answers[1]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| &t["name"])
        .collect();
    assert_eq!(
        names,
        ["add", "ask_sampling", "query", "read_file", "safe_read"]
    );
    for answer in &answers[2..5] {
        assert!(answer["result"].is_object(), "{answer}\n{policy}");
    }
    let codes: Vec<&Value> = answers[5..]
        .iter()
        .map(|a| &a["error"]["data"]["code"])
        .collect();
    assert_eq!(codes, ["SQL_DENIED", "PATH_DENIED", "TOOL_DENIED"]);
    verified(&state);
}

#[test]
fn shadow_preserves_exit_codes_and_partial_lines() {
    let dir = tempfile::tempdir().unwrap();
    let mut command = airlockd(dir.path().join("s").as_path());
    command.args(["shadow", "mcp-stdio", "--", "/bin/sh", "-c", "cat; exit 7"]);
    let output = run(&mut command, b"\x00\xff no newline at the end");
    assert_eq!(output.stdout, b"\x00\xff no newline at the end");
    assert_eq!(output.status.code(), Some(7));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shadow_http_modes_relay_and_record() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let dir = tempfile::tempdir().unwrap();
    let upstream = Upstream::start(false, |request| {
        let message: Value = serde_json::from_slice(&request.body).unwrap_or_default();
        let tool = json!({ "name": "t", "description": "d", "inputSchema": { "type": "object" } });
        let result = json!({ "tools": [tool] });
        let body = json!({ "jsonrpc": "2.0", "id": message["id"], "result": result });
        let event = format!("event: message\ndata: {body}\n\n");
        reply(
            "200 OK",
            "Content-Type: text/event-stream\r\nX-Kept: yes\r\n",
            event,
        )
    })
    .await;
    let start = |mode: &str, extra: &[&str]| {
        use std::io::BufRead;
        let state = dir.path().join(mode);
        let mut command = airlockd(&state);
        command
            .args(["shadow", mode])
            .args(extra)
            .stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let mut stderr = std::io::BufReader::new(child.stderr.take().unwrap());
        let mut line = String::new();
        stderr.read_line(&mut line).unwrap();
        let address = line.split("http://").nth(1).unwrap();
        let address = address.split([',', '\n']).next().unwrap().parse().unwrap();
        (child, address, stderr, state)
    };
    let stop = |mut child: std::process::Child| {
        let pid = rustix::process::Pid::from_child(&child);
        rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
        assert!(child.wait().unwrap().success());
    };
    let policy = |state: &Path| {
        let run = airlockd::shadow::latest_run(state).unwrap();
        verified(&run);
        let text = std::fs::read_to_string(run.join("airlock.toml")).unwrap();
        airlockd::policy::Policy::parse(&text).unwrap();
        text
    };

    let url = format!("http://{}/mcp", upstream.address);
    let (child, address, _keep, state) = start("mcp-http", &["--upstream", &url]);
    let list = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    let headers = format!("Host: {address}\r\nContent-Type: application/json\r\nX-Mine: 1\r\n");
    let answer = raw_request(address, "POST /mcp", &headers, list).await;
    assert_eq!(answer.status, 200);
    let raw = String::from_utf8_lossy(&answer.raw).to_lowercase();
    assert!(
        raw.contains("x-kept: yes") && raw.contains("event: message"),
        "{raw}"
    );
    assert!(upstream.received.lock().unwrap()[0]
        .head
        .to_lowercase()
        .contains("x-mine: 1"));
    let rebound = raw_request(address, "POST /mcp", "Host: evil.example\r\n", list).await;
    assert_eq!((rebound.status, upstream.hits()), (403, 1));
    stop(child);
    let text = policy(&state);
    assert!(
        text.contains(&format!("url = \"{url}\"")) && text.contains("# name = \"t\""),
        "{text}"
    );

    let (child, address, _keep, state) = start("http-proxy", &[]);
    let target = upstream.address;
    let headers = format!("Host: {target}\r\nAuthorization: Bearer abcdefghijklmnopqrstuvwxyz\r\n");
    let line = format!(
        "GET http://localhost:{}/v1/items?page=2&key=x",
        target.port()
    );
    assert_eq!(raw_request(address, &line, &headers, b"").await.status, 200);
    let head = upstream
        .received
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .head
        .clone();
    assert!(
        head.starts_with("GET /v1/items?page=2&key=x HTTP/1.1"),
        "{head}"
    );
    let mut tunnel = tokio::net::TcpStream::connect(address).await.unwrap();
    let connect = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    tunnel.write_all(connect.as_bytes()).await.unwrap();
    let mut seen = [0; 12];
    tunnel.read_exact(&mut seen).await.unwrap();
    assert_eq!(&seen, b"HTTP/1.1 200");
    assert_eq!(
        raw_request(address, "GET /", "Host: x\r\n", b"")
            .await
            .status,
        400
    );
    drop(tunnel);
    stop(child);
    let run = airlockd::shadow::latest_run(&state).unwrap();
    let log = std::fs::read_to_string(run.join("receipts.jsonl")).unwrap();
    assert!(!log.contains("abcdefghijklmnopqrstuvwxyz"));
    let rows = verified(&run);
    let request = rows
        .iter()
        .find(|row| row["detail"]["method"] == "GET")
        .unwrap();
    assert_eq!(request["detail"]["query_keys"], json!(["key", "page"]));
    assert_eq!(request["detail"]["path"], "/v1/items");
    assert!(rows.iter().any(|row| row["detail"]["tunnel"] == true));
    policy(&state);
}
