#![forbid(unsafe_code)]
// A panic in a proxy is a denial of service, so production code may not contain one.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable
    )
)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

#[cfg(target_os = "linux")]
use airlockd::contain::{become_program, LAUNCHER_ARG};
use airlockd::core::Core;
use airlockd::error::{Error, Result};
use airlockd::ledger::verify_log;
use airlockd::listen::{bind_http, bind_unix, Gateway};
use airlockd::net::Connector;
use airlockd::policy::Policy;
use airlockd::report::Report;
use airlockd::state::{atomic_write, effective_uid, load_public_key};
use airlockd::{admin, shadow};
use clap::{Args, Parser, Subcommand};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;
use serde_json::{json, Value};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::signal::unix::{signal, SignalKind};

/// Out-of-band authority proxy, credential broker and receipt ledger for AI agents.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct State {
    /// Private directory for keys, receipts and state [default: ~/.airlockd]
    #[arg(long, global = true, env = "AIRLOCKD_STATE_DIR")]
    state_dir: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Command {
    /// Observe without changing anything, then write a report and starter policy.
    Shadow {
        #[command(subcommand)]
        mode: Shadow,
        #[command(flatten)]
        state: State,
    },
    /// Enforce a policy.
    Enforce {
        #[arg(long)]
        policy: PathBuf,
        #[command(flatten)]
        state: State,
        /// Serve this MCP server on stdin and stdout.
        #[arg(long, value_name = "SERVER")]
        stdio: Option<String>,
        /// Load everything, report problems and exit.
        #[arg(long)]
        check: bool,
        /// Development only: let child processes run as a user that can read the vault.
        #[arg(long)]
        allow_shared_uid_unsafe: bool,
    },
    /// Bridge stdio to a running airlockd's MCP socket.
    Connect {
        #[arg(long)]
        socket: PathBuf,
        #[arg(long)]
        server: String,
    },
    /// Rebuild the report of a shadow run.
    Report {
        /// Run directory [default: the most recent run]
        #[arg(long)]
        run: Option<PathBuf>,
        /// Where to write report.html and airlock.toml [default: the run directory]
        #[arg(long)]
        out: Option<PathBuf>,
        #[command(flatten)]
        state: State,
    },
    /// Verify a receipt log. Exits 1 and names the first broken receipt if it fails.
    VerifyLog {
        path: PathBuf,
        #[arg(long)]
        pubkey: PathBuf,
        /// SHA-256 of the last receipt, noted earlier. Detects a shortened log.
        #[arg(long)]
        expect_head: Option<String>,
    },
    /// The safety brake.
    Brake {
        #[command(subcommand)]
        action: Brake,
        #[command(flatten)]
        state: State,
    },
    /// Budgets and uncertain outcomes.
    Budget {
        #[command(subcommand)]
        action: Budget,
        #[command(flatten)]
        state: State,
    },
    /// Mint an HTTP session token from a running airlockd.
    Session {
        #[command(flatten)]
        state: State,
    },
}

#[derive(Subcommand)]
enum Shadow {
    /// Wrap a stdio MCP server.
    McpStdio {
        /// Name of this server in the starter policy.
        #[arg(long)]
        name: Option<String>,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Stand in front of a Streamable HTTP MCP server.
    McpHttp {
        #[arg(long, default_value = "upstream")]
        name: String,
        #[arg(long)]
        upstream: String,
        #[arg(long, default_value = "127.0.0.1:0")]
        listen: SocketAddr,
    },
    /// Record outbound HTTP as a forward proxy.
    HttpProxy {
        #[arg(long, default_value = "127.0.0.1:0")]
        listen: SocketAddr,
    },
}

#[derive(Subcommand)]
enum Brake {
    /// Abort everything in flight, kill child processes and refuse new work.
    Pull {
        // Optional: an emergency stop must not fail over a missing note.
        #[arg(long, default_value = "not given")]
        reason: String,
    },
    Status,
    Reset {
        #[arg(long)]
        reason: String,
    },
}

#[derive(Subcommand)]
enum Budget {
    Status,
    /// Settle an uncertain reservation after checking what really happened.
    Reconcile {
        reservation: i64,
        /// Whether the effect occurred. `false` refunds the budget.
        #[arg(long, action = clap::ArgAction::Set)]
        executed: bool,
        #[arg(long)]
        reason: String,
    },
}

impl State {
    fn dir(&self) -> Result<PathBuf> {
        match &self.state_dir {
            Some(dir) => Ok(dir.clone()),
            None => std::env::var_os("HOME")
                .map(|home| PathBuf::from(home).join(".airlockd"))
                .ok_or_else(|| Error::new("INVALID_REQUEST", "HOME is not set; use --state-dir")),
        }
    }
}

fn main() -> ExitCode {
    #[cfg(target_os = "linux")]
    {
        let mut args = std::env::args_os().skip(1);
        if args.next().is_some_and(|arg| arg == LAUNCHER_ARG) {
            return become_program(args);
        }
    }
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("airlockd: {error}");
            ExitCode::FAILURE
        }
    }
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        // Ledger writes block a worker briefly, so there are never only one or two.
        .worker_threads(std::thread::available_parallelism().map_or(4, |n| n.get().max(4)))
        .enable_all()
        .build()
        .map_err(|error| Error::io("runtime", error))
}

fn run(cli: Cli) -> Result<ExitCode> {
    match cli.command {
        Command::Shadow { mode, state } => run_shadow(mode, &state.dir()?),
        Command::Enforce {
            policy,
            state,
            stdio,
            check,
            allow_shared_uid_unsafe,
        } => {
            let mut policy = Policy::load(&policy)?;
            policy.allow_shared_uid_unsafe = allow_shared_uid_unsafe;
            let runtime = runtime()?;
            let code = runtime.block_on(enforce(policy, &state.dir()?, stdio, check))?;
            // A pending read of stdin would otherwise block the runtime's shutdown.
            runtime.shutdown_background();
            Ok(code)
        }
        Command::Connect { socket, server } => {
            let runtime = runtime()?;
            let done = runtime.block_on(connect(&socket, &server));
            runtime.shutdown_background();
            done.map(|()| ExitCode::SUCCESS)
        }
        Command::Report { run, out, state } => {
            let run = match run {
                Some(run) => run,
                None => shadow::latest_run(&state.dir()?)?,
            };
            report(&run, out.as_deref().unwrap_or(&run), &state.dir()?)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::VerifyLog {
            path,
            pubkey,
            expect_head,
        } => {
            let key = load_public_key(&pubkey)?;
            let found = verify_log(&path, &key, expect_head.as_deref())?;
            if let Some((seq, why)) = found.broken {
                eprintln!("BROKEN at sequence {seq}: {why}");
                return Ok(ExitCode::FAILURE);
            }
            println!(
                "OK {} receipts, head {}",
                found.receipts,
                found.head_sha256.as_deref().unwrap_or("none")
            );
            if !found.anchored {
                println!(
                    "note: no signed head anchor or --expect-head was checked, so receipts \
                     missing from the end would not be noticed"
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Brake { action, state } => admin_command(
            &state,
            match action {
                Brake::Pull { reason } => json!({ "command": "brake-pull", "reason": reason }),
                Brake::Status => json!({ "command": "brake-status" }),
                Brake::Reset { reason } => json!({ "command": "brake-reset", "reason": reason }),
            },
        ),
        Command::Budget { action, state } => admin_command(
            &state,
            match action {
                Budget::Status => json!({ "command": "budget-status" }),
                Budget::Reconcile {
                    reservation,
                    executed,
                    reason,
                } => json!({
                    "command": "budget-reconcile", "reservation": reservation,
                    "executed": executed, "reason": reason,
                }),
            },
        ),
        Command::Session { state } => {
            let out = admin::send(&state.dir()?, &json!({ "command": "session-new" }))?;
            println!("{}", out["token"].as_str().unwrap_or(""));
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn admin_command(state: &State, request: Value) -> Result<ExitCode> {
    println!("{}", admin::send(&state.dir()?, &request)?);
    Ok(ExitCode::SUCCESS)
}

fn report(run: &Path, out: &Path, state_dir: &Path) -> Result<()> {
    let report = Report::load(run)?;
    let (policy, text) = report.write(out)?;
    let quoted = |path: &Path| format!("'{}'", path.display().to_string().replace('\'', r"'\''"));
    let stdio = report
        .server()
        .map(|name| format!(" --stdio {name}"))
        .unwrap_or_default();
    // Standard output may be carrying MCP, so everything goes to standard error.
    eprintln!("{}", report.terminal(&text));
    eprintln!("Report:  {}", out.join("report.html").display());
    eprintln!("Policy:  {}", policy.display());
    if let Err(error) = Policy::load(&policy) {
        eprintln!("The starter policy needs editing before it will load: {error}");
        return Ok(());
    }
    eprintln!(
        "Enforce: airlockd enforce --policy {} --state-dir {}{stdio}",
        quoted(&policy),
        quoted(state_dir),
    );
    Ok(())
}

fn run_shadow(mode: Shadow, state_dir: &Path) -> Result<ExitCode> {
    let recorder = Arc::new(shadow::Recorder::open(state_dir)?);
    let runtime = runtime()?;
    let code = match mode {
        Shadow::McpStdio { name, command } => {
            let program = command.first().map_or("", String::as_str);
            let name = name.unwrap_or_else(|| server_name(program));
            runtime.block_on(shadow::mcp_stdio(recorder.clone(), &name, &command))?
        }
        Shadow::McpHttp {
            name,
            upstream,
            listen,
        } => runtime.block_on(async {
            let listener = bind_http(listen).await?;
            let address = shadow::local(&listener)?;
            eprintln!("airlockd shadow: listening on http://{address}, forwarding to {upstream}");
            shadow::mcp_http(recorder.clone(), &name, &upstream, listener).await?;
            Ok(0)
        })?,
        Shadow::HttpProxy { listen } => runtime.block_on(async {
            let listener = bind_http(listen).await?;
            let address = shadow::local(&listener)?;
            eprintln!("airlockd shadow: HTTP proxy on http://{address}");
            shadow::http_proxy(recorder.clone(), "http", listener).await?;
            Ok(0)
        })?,
    };
    runtime.shutdown_background();
    if let Err(error) = report(recorder.dir(), recorder.dir(), state_dir) {
        eprintln!("airlockd shadow: no report: {error}");
    }
    // The wrapped program's own exit code, as if airlockd were not there.
    Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)))
}

fn server_name(program: &str) -> String {
    let base = Path::new(program).file_name().unwrap_or_default();
    let name: String = base
        .to_string_lossy()
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '-' })
        .collect();
    if name.is_empty() {
        "server".into()
    } else {
        name
    }
}

async fn connect(socket: &Path, server: &str) -> Result<()> {
    let failed = |error| Error::io("MCP socket", error);
    let stream = tokio::net::UnixStream::connect(socket)
        .await
        .map_err(failed)?;
    let (mut from, mut to) = stream.into_split();
    let hello = format!("{}\n", server.replace('\n', ""));
    to.write_all(hello.as_bytes()).await.map_err(failed)?;
    let sending = tokio::spawn(async move {
        let _ = tokio::io::copy(&mut tokio::io::stdin(), &mut to).await;
        let _ = to.shutdown().await;
    });
    let mut stdout = tokio::io::stdout();
    tokio::io::copy(&mut from, &mut stdout)
        .await
        .map_err(failed)?;
    sending.abort();
    stdout.flush().await.map_err(failed)
}

async fn enforce(
    policy: Policy,
    state_dir: &Path,
    stdio: Option<String>,
    check: bool,
) -> Result<ExitCode> {
    let roots: Vec<CertificateDer<'static>> = match &policy.extra_ca_file {
        Some(path) => CertificateDer::pem_file_iter(path)
            .and_then(Iterator::collect)
            .map_err(|error| Error::new("INVALID_POLICY", format!("extra_ca_file: {error}")))?,
        None => Vec::new(),
    };
    let listen = policy.listen.clone();
    let boundary = policy.boundary.clone();
    let core = Core::open(policy, state_dir, Connector::system(&roots)?)?;
    if boundary.require_separate_uid {
        eprintln!(
            "airlockd: serving UID {} only; blocking its other network access is up to you",
            boundary.agent_uid.unwrap_or_default()
        );
    } else {
        eprintln!(
            "airlockd: NOT CONTAINED. The agent may run as this user and could bypass airlockd, \
             read its keys or stop it. Set boundary.require_separate_uid for containment."
        );
    }
    if core.policy.allow_shared_uid_unsafe {
        eprintln!(
            "airlockd: UNSAFE: --allow-shared-uid-unsafe is set, and recorded in the log. Able \
             to read the vault: {}.",
            match core.policy.vault_readers(effective_uid()) {
                readers if readers.is_empty() => "nothing in this policy".into(),
                readers => readers.join(", "),
            }
        );
    }
    if core.brake.is_halted() {
        eprintln!(
            "airlockd: SAFETY_BRAKE_ACTIVE: the brake was pulled earlier. Every call is refused \
             until an operator runs `airlockd brake reset`."
        );
    }
    let gateway = Gateway::new(core.clone());
    let front = match &stdio {
        Some(name) => Some(
            gateway
                .server(name)
                .cloned()
                .ok_or_else(|| Error::new("NO_SUCH_SERVER", format!("no [[mcp]] named {name}")))?,
        ),
        None => None,
    };
    if check {
        eprintln!("airlockd: policy loads");
        return Ok(ExitCode::SUCCESS);
    }
    let nothing = listen.http.is_none()
        && listen.http_socket.is_none()
        && listen.mcp_socket.is_none()
        && front.is_none();
    if nothing {
        return Err(Error::new(
            "INVALID_POLICY",
            "nothing to serve: set [listen] or pass --stdio",
        ));
    }

    serve_admin(gateway.clone())?;
    // Another user's agent must be able to open the socket; its UID is checked.
    let mode = if boundary.require_separate_uid {
        0o666
    } else {
        0o600
    };
    if let Some(path) = &listen.mcp_socket {
        tokio::spawn(gateway.clone().serve_mcp_socket(bind_unix(path, mode)?));
        eprintln!("airlockd: MCP socket {}", path.display());
    }
    if listen.http.is_some() || listen.http_socket.is_some() {
        let path = core.state_dir.join("session-token");
        atomic_write(&path, gateway.new_token()?.as_bytes(), 0o600, false)?;
        eprintln!("airlockd: session token in {}", path.display());
    }
    if let Some(path) = &listen.http_socket {
        tokio::spawn(gateway.clone().serve_http_socket(bind_unix(path, mode)?));
        eprintln!("airlockd: HTTP socket {}", path.display());
    }
    if let Some(address) = listen.http {
        let listener = bind_http(address).await?;
        eprintln!(
            "airlockd: listening on http://{}",
            shadow::local(&listener)?
        );
        tokio::spawn(gateway.clone().serve_http_tcp(listener));
    }

    let failed = |error| Error::io("signal handler", error);
    let mut terminate = signal(SignalKind::terminate()).map_err(failed)?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(failed)?;
    let front = async {
        match front {
            Some(server) => {
                let stdin = BufReader::new(tokio::io::stdin());
                gateway
                    .serve_lines(server, stdin, tokio::io::stdout())
                    .await;
            }
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        _ = front => {}
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
    core.brake.stop_all();
    Ok(ExitCode::SUCCESS)
}

/// The admin plane has its own thread, so a flood of agent work cannot starve it.
fn serve_admin(gateway: Arc<Gateway>) -> Result<()> {
    let path = gateway.core().state_dir.join(admin::SOCKET_NAME);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| Error::io("admin runtime", error))?;
    let listener = {
        let _context = runtime.enter();
        bind_unix(&path, 0o600)?
    };
    std::thread::Builder::new()
        .name("admin".into())
        .spawn(move || runtime.block_on(admin::serve(gateway, listener)))
        .map_err(|error| Error::io("admin thread", error))?;
    Ok(())
}
