# airlockd

One binary between an AI agent and the tools, APIs and files it uses. It checks
every call against a policy, keeps credentials away from the agent, signs a
receipt for each decision, and can stop everything at once.

Read [ARCHITECTURE_THREAT_MODEL.md](ARCHITECTURE_THREAT_MODEL.md) before relying
on it. In short: **it contains an agent only if the agent runs as a different
user with no network of its own.** Otherwise it is a strong seat belt.

## Observe, then enforce

```sh
cargo build --release

# 1. Put it in front of an MCP server. Nothing is changed or blocked.
airlockd shadow mcp-stdio --name files -- npx -y some-mcp-server /work

# 2. When the session ends it prints a report, writes report.html and
#    airlock.toml, and prints the exact command that enforces them:
airlockd enforce --policy .../airlock.toml --state-dir ~/.airlockd --stdio files
```

There are two more modes: `shadow mcp-http --upstream http://127.0.0.1:3000/mcp`
and `shadow http-proxy`. `airlockd report` rebuilds the last report.

## Policy

Anything not written down is denied. See [examples/airlock.toml](examples/airlock.toml).
`airlockd enforce --check` loads a policy and exits; run it while no daemon is
using the same state directory.

An agent reaches an API through `http://127.0.0.1:PORT/https/api.example.com/v1/x`
with its session token in `X-Airlock-Token`. airlockd adds the real credential.
The first token is in `<state-dir>/session-token`; `airlockd session` mints more.

For several agents, or an agent under another user, set `listen.mcp_socket` and
give each agent `airlockd connect --socket PATH --server NAME` as its MCP command.

If the policy has a vault, everything airlockd starts must have its own `uid`, or
`enforce` refuses to start. As a systemd service:

```ini
[Service]
User=airlockd
AmbientCapabilities=CAP_SETUID CAP_SETGID CAP_KILL
Delegate=yes
ExecStart=/usr/local/bin/airlockd enforce --policy /etc/airlockd/airlock.toml --state-dir /var/lib/airlockd
```

`Delegate=yes` lets the brake kill processes that detach themselves with `setsid`.

## Stop

```sh
airlockd brake pull          # abort requests, SIGKILL children, stay halted
airlockd brake status
airlockd brake reset --reason "what I checked"
```

`pull` also works when the daemon is not running, and the halt survives restarts.
Add `--reason "what I saw"` to put a note on the receipt.

## Check the evidence

```sh
airlockd verify-log ~/.airlockd/receipts.jsonl --pubkey ~/.airlockd/public-key.json
airlockd budget status       # includes calls whose outcome is unknown
airlockd budget reconcile 12 --executed false --reason "provider shows no charge"
```

Receipts use the `actenon-airlock/receipt/v1` format, so the Python package
verifies them too: `python tests/cross_verify.py target/debug`.

## Release builds

Linux releases use musl and are fully static. They look names up through `/etc/hosts` and
`/etc/resolv.conf` and ignore `nsswitch.conf`. macOS releases are one file that uses only system
libraries, and are not notarized by Apple.

To release, set `version` in `Cargo.toml`, merge, and push the tag `airlockd-vVERSION` on `main`.
[The workflow](../.github/workflows/release-airlockd.yml) publishes only if every platform passes.

## Tests

```sh
cargo test                                  # everything, offline
cargo test --test redteam_hostile_agent     # the red-team gates
python3 tests/mutation_check.py             # does each gate notice a missing protection?
# Linux, on a disposable machine: airlockd and the agent as two real users
sudo python3 tests/linux_cross_uid.py target/debug --create-users
```
