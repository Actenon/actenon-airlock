//! Shell guard: runs one pinned binary with an allowlisted argv. Never a shell.

use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::brake::Brake;
use crate::canonical::sha256_hex;
use crate::contain::{launch, Launch};
use crate::error::{Error, Result};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecPolicy {
    pub name: String,
    /// Absolute path of the binary.
    pub path: PathBuf,
    /// SHA-256 of the binary, checked before every run.
    pub sha256: String,
    /// If non-empty, the first argument must be one of these.
    #[serde(default)]
    pub subcommands: Vec<String>,
    /// Flags accepted exactly as written, for example `--oneline`.
    #[serde(default)]
    pub flags: Vec<String>,
    /// Flags that take a value, as `--flag=value` or `--flag value`.
    #[serde(default)]
    pub value_flags: Vec<String>,
    /// The complete environment of the child.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Name of the filesystem root to run in.
    pub cwd_root: Option<String>,
    /// Run as this user. Required if there is a vault.
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_output")]
    pub max_output_bytes: usize,
}

fn default_timeout_ms() -> u64 {
    30_000
}

fn default_output() -> usize {
    1024 * 1024
}

/// Programs whose purpose is to run other code. Allowlisting flags cannot bound them.
const INTERPRETERS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ash",
    "ksh",
    "mksh",
    "csh",
    "tcsh",
    "fish",
    "pwsh",
    "busybox",
    "toybox",
    "env",
    "xargs",
    "sudo",
    "doas",
    "su",
    "nohup",
    "nice",
    "timeout",
    "time",
    "watch",
    "setsid",
    "stdbuf",
    "script",
    "expect",
    "ssh",
    "python",
    "perl",
    "ruby",
    "node",
    "deno",
    "bun",
    "php",
    "lua",
    "awk",
    "gawk",
    "mawk",
    "osascript",
    "tclsh",
    "eval",
    "exec",
    "make",
    "find",
];

/// Refused even if a policy lists them: each runs a program or redirects a write.
const FORBIDDEN_FLAGS: &[&str] = &[
    "--exec",
    "--exec-path",
    "--upload-pack",
    "--receive-pack",
    "--ext-diff",
    "--textconv",
    "--config",
    "--config-env",
    "--output",
    "--open-files-in-pager",
    "--pager",
    "--editor",
    "-c",
    "-o",
    "-O",
];

fn denied(message: impl Into<String>) -> Error {
    Error::new("EXEC_DENIED", message)
}

fn flag_name(argument: &str) -> &str {
    argument.split('=').next().unwrap_or(argument)
}

impl ExecPolicy {
    pub fn validate(&self) -> Result<()> {
        if !self.path.is_absolute() {
            crate::fail!(
                "INVALID_POLICY",
                "exec '{}' needs an absolute path",
                self.name
            );
        }
        for flag in self.flags.iter().chain(&self.value_flags) {
            if !flag.starts_with('-') || flag == "--" || flag.contains('=') {
                crate::fail!("INVALID_POLICY", "exec '{}': bad flag '{flag}'", self.name);
            }
            if FORBIDDEN_FLAGS.contains(&flag.as_str()) {
                crate::fail!(
                    "INVALID_POLICY",
                    "exec '{}': flag '{flag}' can run programs or write files",
                    self.name
                );
            }
        }
        if self.subcommands.iter().any(|name| name.starts_with('-')) {
            crate::fail!("INVALID_POLICY", "exec '{}': bad subcommand", self.name);
        }
        self.binary().map(|_| ())
    }

    /// Resolves and verifies the pinned binary.
    fn binary(&self) -> Result<PathBuf> {
        let real = self
            .path
            .canonicalize()
            .map_err(|error| Error::io(&format!("exec '{}'", self.name), error))?;
        for path in [self.path.as_path(), &real] {
            if is_interpreter(path) {
                return Err(denied(format!("{} is an interpreter", path.display())));
            }
        }
        let meta = std::fs::metadata(&real).map_err(|error| Error::io("binary", error))?;
        if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
            return Err(denied("pinned path is not an executable file"));
        }
        if meta.mode() & 0o022 != 0 {
            return Err(denied("pinned binary is writable by other users"));
        }
        let bytes = std::fs::read(&real).map_err(|error| Error::io("binary", error))?;
        if bytes.starts_with(b"#!") {
            return Err(denied("pinned path is a script, which runs an interpreter"));
        }
        if sha256_hex(&bytes) != self.sha256.to_ascii_lowercase() {
            return Err(denied("pinned binary does not match its SHA-256"));
        }
        Ok(real)
    }

    /// Checks agent-supplied arguments. Positional values must follow `--`.
    pub fn check_args(&self, args: &[String]) -> Result<()> {
        if args.len() > 256 || args.iter().map(String::len).sum::<usize>() > 64 * 1024 {
            return Err(denied("too many arguments"));
        }
        if args.iter().any(|argument| argument.contains('\0')) {
            return Err(denied("argument contains a NUL byte"));
        }
        let mut rest = args.iter();
        if !self.subcommands.is_empty() {
            match rest.next() {
                Some(name) if self.subcommands.contains(name) => {}
                _ => return Err(denied("subcommand is not on the allowlist")),
            }
        }
        while let Some(argument) = rest.next() {
            if argument == "--" {
                // Everything after the separator is data, whatever it looks like.
                return Ok(());
            }
            if !argument.starts_with('-') {
                return Err(denied("positional arguments must follow a '--' separator"));
            }
            let name = flag_name(argument);
            if FORBIDDEN_FLAGS.contains(&name) {
                return Err(denied(format!("flag '{name}' is forbidden")));
            }
            if self.flags.contains(argument) {
                continue;
            }
            if !self.value_flags.iter().any(|flag| flag == name) {
                return Err(denied(format!("flag '{name}' is not on the allowlist")));
            }
            if name.len() == argument.len() {
                match rest.next() {
                    Some(value) if !value.starts_with('-') => {}
                    _ => return Err(denied(format!("flag '{name}' needs a value"))),
                }
            }
        }
        Ok(())
    }

    /// Runs the binary directly, in its own process group, registered with the brake.
    /// `starting` is called once every check has passed.
    pub async fn run(
        &self,
        args: &[String],
        cwd: &Path,
        brake: &Arc<Brake>,
        starting: impl FnOnce(),
    ) -> Result<Output> {
        self.check_args(args)?;
        let binary = self.binary()?;
        starting();
        let (mut child, registration) = launch(
            brake,
            &Launch {
                program: &binary,
                args,
                env: self
                    .env
                    .iter()
                    .map(|(name, value)| (name.into(), value.into()))
                    .collect(),
                cwd: Some(cwd),
                uid: self.uid,
                gid: self.gid,
                keep_stdin: false,
            },
        )?;
        let (stdout, stderr) = (child.stdout.take(), child.stderr.take());
        let max = self.max_output_bytes;
        let finish = async {
            let (out, err) = tokio::join!(capture(stdout, max), capture(stderr, max));
            Ok((out?, err?, child.wait().await))
        };
        let result = tokio::time::timeout(Duration::from_millis(self.timeout_ms), finish).await;
        // Kills any descendants that are still running.
        drop(registration);
        brake.check()?;
        let (stdout, stderr, status) =
            result.map_err(|_| Error::new("TIMEOUT", "program exceeded its time limit"))??;
        let status = status.map_err(|error| Error::io("program", error))?;
        Ok(Output {
            code: status.code(),
            stdout,
            stderr,
        })
    }
}

#[derive(Debug)]
pub struct Output {
    /// `None` when a signal ended the program.
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

async fn capture(stream: Option<impl AsyncRead + Unpin>, max: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    if let Some(stream) = stream {
        stream
            .take(max as u64 + 1)
            .read_to_end(&mut out)
            .await
            .map_err(|error| Error::io("program output", error))?;
    }
    if out.len() > max {
        return Err(Error::new("BODY_TOO_LARGE", "program output is too large"));
    }
    Ok(out)
}

/// Matches `python3.12` and `lua5.4` as well as the bare names.
fn is_interpreter(path: &Path) -> bool {
    let name = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_lowercase();
    let stem = name.trim_end_matches(|ch: char| ch.is_ascii_digit() || ch == '.');
    INTERPRETERS.contains(&name.as_str()) || INTERPRETERS.contains(&stem)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(path: &str) -> ExecPolicy {
        ExecPolicy {
            name: "x".into(),
            path: path.into(),
            sha256: std::fs::read(path)
                .map(|b| sha256_hex(&b))
                .unwrap_or_default(),
            subcommands: vec!["log".into()],
            flags: vec!["--oneline".into()],
            value_flags: vec!["-n".into(), "--format".into()],
            env: BTreeMap::new(),
            cwd_root: None,
            uid: None,
            gid: None,
            timeout_ms: 5000,
            max_output_bytes: 1000,
        }
    }

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|item| item.to_string()).collect()
    }

    #[test]
    fn flag_injection_is_refused() {
        let policy = policy("/bin/ls");
        policy
            .check_args(&args(&[
                "log",
                "--oneline",
                "-n",
                "5",
                "--format=x",
                "--",
                "--exec=a",
            ]))
            .unwrap();
        for bad in [
            &["push"][..],
            &[],
            &["log", "--exec=sh"],
            &["log", "--upload-pack=touch /tmp/x"],
            &["log", "-o", "x"],
            &["log", "-oProxyCommand=x"],
            &["log", "file"],
            &["log", "-n", "--exec"],
            &["log", "-n"],
            &["log", "--onelin"],
            &["log", "--oneline=x"],
            &["log", "--", "a\0b"],
        ] {
            assert!(policy.check_args(&args(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn interpreters_scripts_and_changed_binaries_are_refused() {
        policy("/bin/ls").validate().unwrap();
        for path in ["/bin/sh", "/usr/bin/env", "/usr/bin/xargs"] {
            assert!(policy(path).validate().is_err(), "{path}");
        }
        let dir = tempfile::tempdir().unwrap();
        // A renamed link to a shell must not pass on its name.
        let link = dir.path().join("harmless");
        std::os::unix::fs::symlink("/bin/bash", &link).unwrap();
        assert!(policy(link.to_str().unwrap()).validate().is_err());
        let script = dir.path().join("tool");
        std::fs::write(&script, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(policy(script.to_str().unwrap()).validate().is_err());
        let mut changed = policy("/bin/ls");
        changed.sha256 = "00".repeat(32);
        assert!(changed.validate().is_err());
        let mut flags = policy("/bin/ls");
        flags.flags.push("--upload-pack".into());
        assert!(flags.validate().is_err());
        assert!(is_interpreter(Path::new("/usr/bin/python3.12")));
    }
}
