//! A force-killed airlockd takes its upstreams with it. Linux only: no other
//! platform here can promise this. The cgroup half needs a delegated cgroup, so it
//! is in `linux_cross_uid.py`.
#![cfg(target_os = "linux")]

mod common;

use std::io::{BufRead, Write};
use std::process::{Command, Stdio};
use std::time::Duration;

use common::*;

fn running(pid: &str) -> bool {
    // A zombie has already been killed; it only waits to be collected.
    std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .is_ok_and(|stat| !stat.rsplit(')').next().unwrap().starts_with(" Z"))
}

#[tokio::test]
async fn a_force_killed_airlockd_leaves_no_upstream_behind() {
    // Control: this server really does ignore the end of its input.
    let mut alone = Command::new(mock_server())
        .arg("--linger")
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(alone.try_wait().unwrap().is_none());
    alone.kill().unwrap();
    alone.wait().unwrap();

    let dir = tempfile::tempdir().unwrap();
    let pid_file = dir.path().join("pid");
    let script = format!("echo $$ > {pid_file:?}; exec {:?} --linger", mock_server());
    let policy = mock_policy("m", &[], &[("add", "")]).replace(
        &format!("command = [{:?}]", mock_server()),
        &format!("command = [\"/bin/sh\", \"-c\", {script:?}]"),
    );
    let path = dir.path().join("airlock.toml");
    std::fs::write(&path, format!("version = 1\n{policy}")).unwrap();
    let mut airlockd = Command::new(env!("CARGO_BIN_EXE_airlockd"))
        .args(["enforce", "--stdio", "m", "--policy"])
        .arg(&path)
        .arg("--state-dir")
        .arg(dir.path().join("s"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = airlockd.stdin.take().unwrap();
    let call = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"add","arguments":{"a":2,"b":2}}}"#;
    writeln!(stdin, "{call}").unwrap();
    let mut answer = String::new();
    std::io::BufReader::new(airlockd.stdout.take().unwrap())
        .read_line(&mut answer)
        .unwrap();
    assert!(answer.contains("\"4\""), "{answer}");
    let pid = std::fs::read_to_string(&pid_file).unwrap();
    // Well past the point where an idle runtime thread would have been retired.
    tokio::time::sleep(Duration::from_secs(12)).await;
    assert!(running(pid.trim()), "killed while airlockd was still alive");

    airlockd.kill().unwrap();
    airlockd.wait().unwrap();
    until(|| !running(pid.trim())).await;
}
