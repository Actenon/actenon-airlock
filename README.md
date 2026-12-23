# Actenon Airlock

`airlockd` is an out-of-band MCP and HTTP authority proxy, credential broker, Ed25519-signed receipt
log and external safety brake for AI agents, in one Rust binary.

Put it between an agent and its tools. First it shows which powers the agent has and which it uses.
Then it enforces only those.

## Install

Fully static on Linux (x86-64, ARM64); a single standalone binary on macOS (Apple silicon).

```sh
VERSION=0.1.0
TARGET=aarch64-apple-darwin   # Linux: x86_64-unknown-linux-musl or aarch64-unknown-linux-musl
BASE=https://github.com/Actenon/actenon-airlock/releases/download/airlockd-v$VERSION
curl -fLO "$BASE/airlockd-$VERSION-$TARGET.tar.gz" && curl -fLO "$BASE/SHA256SUMS.txt"
grep "$TARGET" SHA256SUMS.txt | shasum -a 256 -c - &&   # without shasum: sha256sum -c -
  tar -xzf "airlockd-$VERSION-$TARGET.tar.gz" &&
  sudo mkdir -p /usr/local/bin && sudo install "airlockd-$VERSION-$TARGET/airlockd" /usr/local/bin/
```

The macOS binary is not notarized by Apple yet, so install it with `curl` as shown rather than a browser
download, which triggers macOS Gatekeeper quarantine.

To build it yourself instead (Rust 1.100 or later and a C compiler):

```sh
git clone https://github.com/Actenon/actenon-airlock.git && cd actenon-airlock/daemon
cargo build --release --locked && sudo install target/release/airlockd /usr/local/bin/
```

To check that GitHub Actions built a download from this repository:
`gh attestation verify airlockd-*.tar.gz --repo Actenon/actenon-airlock`.

## See what your agent can do, in 60 seconds

Shadow mode passes every byte through unchanged and blocks nothing. This puts it between Claude Code
and the official filesystem MCP server:

```sh
mkdir -p /tmp/airlock-demo/project && cd /tmp/airlock-demo
printf 'Release notes\n- faster start\n- two bug fixes\n' > project/notes.md
printf 'basic 10\npro 25\n' > project/prices.txt

claude mcp add --scope project --transport stdio files -- \
  airlockd shadow mcp-stdio --state-dir ./.airlock --name files -- \
  npx -y @modelcontextprotocol/server-filesystem ./project

claude -p "Use only the files MCP tools, with absolute paths under $(pwd -P)/project. \
List that folder, read notes.md and prices.txt, then write a two-line summary.md there." \
  --mcp-config .mcp.json --strict-mcp-config --allowedTools "mcp__files" \
  --disallowedTools "Bash,Read,Write,Edit,Glob,Grep"

airlockd report --state-dir ./.airlock
```

The report from a real run of those commands, unedited:

```text
SHADOW AUTHORITY REPORT
  files [mcp-stdio]  18 tools advertised, 3 used, 4 calls, 0 HTTP destinations
  33 signed receipts, head 59187cd95b5d047a

EXCESS STANDING AUTHORITY
  15 of 18 tools unused (83.3% excess surface)
  Unused, write or destructive (7):
    append_file, copy_file, create_directory, delete_directory, delete_file,
    edit_file, move_file
  Generated airlock.toml: 18 -> 3 tools (83.3% smaller tool surface)
  Guarded paths stay inside: ./project (read and write)
  Unused: not called in this session. Write, read: from tool names and the
  server's own hints. airlockd did not run or test the unused tools.

USED TOOLS
  Write or destructive
    write_file                     1 call     d2d7876b9123
  Read or metadata
    list_directory                 1 call     b95e647c3701
    read_text_file                 2 calls    372334d712c8

UNUSED TOOLS
  Write or destructive
    append_file                    unused     7e6b1c182d61
    copy_file                      unused     b8f30ef1b0ec
    create_directory               unused     3f985f45ed7f
    delete_directory               unused     494a2bbdb3c6
    delete_file                    unused     dcf19639e0a1
    edit_file                      unused     a2d966662785
    move_file                      unused     badf2b59348f
  Read or metadata
    directory_tree                 unused     2e1fa3753690
    get_file_info                  unused     fcf43cf97d2c
    list_allowed_directories       unused     6f355ffa54b8
    list_directory_with_sizes      unused     d859a9bb9d98
    read_file                      unused     93464fbcf272
    read_media_file                unused     ff22493d9a60
    read_multiple_files            unused     ae64a7d8ad48
    search_files                   unused     f577ee368217

SINKS
  path   list_directory  path: ./project
  path   read_text_file  path: ./project/notes.md
  path   read_text_file  path: ./project/prices.txt
  path   write_file  path: ./project/summary.md

Report:  ./.airlock/shadow/1797977263-61f7e7fb/report.html
Policy:  ./.airlock/shadow/1797977263-61f7e7fb/airlock.toml
Enforce: airlockd enforce --policy './.airlock/shadow/1797977263-61f7e7fb/airlock.toml' --state-dir './.airlock' --stdio files
```

The server offered 18 tools. The agent used 3. Yours may differ a little, because the model picks which
tools to call. The generated `airlock.toml` allows those 3, inside
that one folder. The HTML report, policy and signed log of this run are in [`docs/demo/`](docs/demo/).

## Enforce it, stop it, check it

Use the command your own report prints. In Claude Code, it replaces the shadow command:

```sh
claude mcp remove files --scope project
claude mcp add --scope project --transport stdio files -- \
  airlockd enforce --policy './.airlock/shadow/1797977263-61f7e7fb/airlock.toml' --state-dir './.airlock' --stdio files
```

With that policy the agent can still read `notes.md`. Reading `/etc/hosts` is refused with
`path is outside root 'root-1'` and a signed receipt, and `delete_file` is not offered.

```sh
# Stop everything: abort requests, SIGKILL the tool servers, refuse every call until `brake reset`
airlockd brake pull --state-dir ./.airlock

# Verify the signed, hash-chained log
airlockd verify-log ./.airlock/receipts.jsonl --pubkey ./.airlock/public-key.json
```

## What it protects against depends on how you run it

**Only Tier 2 contains an agent.** The quickstart above is Tier 1, including its `enforce` step.

| | Tier 1: Shadow / dev mode | Tier 2: Hardened protected mode |
|---|---|---|
| How it runs | `airlockd` runs as the same user as the agent | `airlockd enforce` runs as its own user. The agent runs as another user with no network of its own |
| What it does | `shadow` records and blocks nothing. `enforce` blocks calls that go through it | Blocks every call through it that the policy does not allow |
| A compromised or deceptive agent | **Not stopped.** It can go around `airlockd`, read the signing key, stop the process, or edit the log and sign it again | Can act only through `airlockd`, if the setup below is right |
| Traffic that does not go through it | **Not seen and not blocked** | Your network isolation has to block it. `airlockd` cannot check that |
| Credentials | Stay where they were, within the agent's reach | Held in a vault the agent's user cannot read, and added to allowed HTTP requests |
| What you have to set up | Nothing | A separate user, no direct network and no raw credentials for the agent, and a separate user for each tool server that `airlockd` starts |
| Good for | Finding out what an agent uses; catching accidents | Running an agent you do not trust |

Neither tier judges whether an allowed action is wise. On macOS, and on Linux without a delegated
cgroup, a tool server that detaches itself with `setsid` survives the brake.

- **Read before relying on it:** [architecture and threat model](daemon/ARCHITECTURE_THREAT_MODEL.md),
  including the known gaps.
- **Set it up:** [`daemon/README.md`](daemon/README.md).
- **Tests:** [13 red-team gates](daemon/tests/redteam_hostile_agent.rs) attack it as a hostile agent
  would: DNS rebinding, redirects, browser hijack, symlink swaps, MCP rug pulls, JSON smuggling, ID
  collisions, budget races, uncertain outcomes, credential reflection, SQL injection, brake and log
  tampering, and vault theft. [CI](.github/workflows/airlockd.yml) runs them on Ubuntu and macOS.
  On Ubuntu it also runs `airlockd` and the agent as
  [two real users](daemon/tests/linux_cross_uid.py) under `sudo` and checks that the agent cannot
  read the vault or pull the brake.
- **Are the gates any good?** [`mutation_check.py`](daemon/tests/mutation_check.py) removes one
  protection at a time and checks that the matching gate fails. It covers all 13 gates and is run
  by hand, not in CI.

## Python package (legacy)

The earlier Python implementation, a separate tool with its own `airlock` command. `airlockd` does not
need it. It verifies the same receipt format. Its Local Mode is an adapter inside the agent's Python
process; its Protected Mode runs the agent in a Docker container and is not the same thing as Tier 2
above. It uses [`actenon-scan`](https://github.com/Actenon/actenon-scan) to discover powers.

```sh
python3 -m venv .venv && . .venv/bin/activate
python -m pip install "git+https://github.com/Actenon/actenon-airlock.git@eedf4928c46953dec1d1ac404ad6526ffb3b205e"
airlock doctor
```

Status: development candidate 0.1.0.dev0. Not published to PyPI; no tagged release. Python 3.11+,
Linux or macOS. Protected Mode also needs a local Linux Docker engine.

### Two modes. Only one is a security boundary.

| | Protected Mode: `airlock run --protected` | Local Mode: `airlock run` |
|---|---|---|
| Where the check runs | A supervisor process on the host, outside the agent's container | Inside the agent's own Python interpreter |
| What the agent can run | Python, shell, tests, builds and local git in a copied workspace | Cooperative Python code |
| Network | None. The only route out is a Unix socket to the supervisor | The host network; supported HTTP clients are intercepted |
| External calls allowed | Text inference to an approved model; reviewed GitHub file creation. All other outbound HTTP is denied | HTTP calls that trace to approved Scan powers |
| Credentials | Stay in the supervisor's environment. The agent gets a loopback endpoint and a dummy key | Held by a parent broker. The agent gets opaque handles |
| Against a compromised or deceptive model | The agent cannot reach the network or credentials except through the supervisor | **Does not stop it.** Code in the same interpreter can bypass the hooks, load native code or use unadapted clients |

Use Local Mode to develop and review approvals. Use Protected Mode when the agent's code or model
output is not trusted. Container settings (read-only root, no Linux capabilities, no external
network, process and memory limits) are listed in [`docs/protected-mode.md`](docs/protected-mode.md).

### Protected Mode

Build the credential-free compute image once from a checkout, then run an agent in it:

```sh
git clone https://github.com/Actenon/actenon-airlock.git && cd actenon-airlock
git checkout eedf4928c46953dec1d1ac404ad6526ffb3b205e
docker build -f containers/Dockerfile.compute -t actenon-airlock-compute:dev .
airlock doctor
```

`airlock doctor` prints `PROTECTED MODE AVAILABLE` when the engine and image are present.
`--protected` never falls back to Local Mode.

An agent that tries to POST to an API that was never approved for it:

```sh
mkdir -p /tmp/protected-demo && cd /tmp/protected-demo
cat > main.py <<'EOF'
import json, urllib.request
req = urllib.request.Request("https://api.example.com/refunds", data=json.dumps({"amount": 9000}).encode(), method="POST")
print(urllib.request.urlopen(req).read())
EOF
airlock init --approve --command main.py
airlock run --protected -- python3 main.py
airlock receipts
cd -
```

Output of the run (exit code 1, from the agent's own error):

```text
AIRLOCK PROTECTED MODE: compute inside; external consequences cross the supervisor
...
urllib.error.URLError: <urlopen error [Errno -3] Temporary failure in name resolution>
Protected workspace results (untrusted files): <project>/.airlock/local/runs/protected_<id>/workspace
```

`cd -` returns to the checkout. The container has no route to `api.example.com`. `airlock receipts` verifies the signature chain
and shows the run:

```text
1 of 1 verified against .airlock/public-key.json

<timestamp>  OBSERVED contained-compute-exitedprocess.exec @ contained-workspace:protected_<id>
    no credential released | executed  [receipt_<id>]
```

Calls that cross the supervisor (model inference, reviewed GitHub creation) each get a signed
ALLOW or DENY receipt. A connection the container's network isolation blocks is not individually
receipted. Model inference also needs `--model` at approval and a provider key in the
supervisor's environment; see [`docs/protected-mode.md`](docs/protected-mode.md).

### Local Mode (development)

From the checkout above, start the demo resource in one terminal and approve the demo agent in another:

```sh
python examples/server.py &
cd examples/agent
airlock init --approve --command main.py
airlock run
```

```text
AIRLOCK ALLOW http.post @ http://127.0.0.1:8765/events: effect AMBIGUOUS; duplicate dispatch blocked [receipt_<id>]
{'ok': True, 'path': '/events'}
```

Change the POST to a DELETE and run again:

```sh
sed -i.bak 's/requests.post(/requests.delete(/' main.py
airlock diff
airlock run
```

```text
AIRLOCK AUTHORITY DIFF

+ http.delete @ 127.0.0.1:8765/events
  Transport: http://127.0.0.1:8765/events
  Scope: DELETE to exactly http://127.0.0.1:8765/events
- http.post @ 127.0.0.1:8765/events
  Transport: http://127.0.0.1:8765/events
  Scope: POST to exactly http://127.0.0.1:8765/events

Runtime: BLOCKED UNTIL APPROVED
```

`airlock run` then exits 3:

```text
AIRLOCK DENY http.delete @ http://127.0.0.1:8765/events: empty allow-list cannot mint a proof; refusing to widen to the attempted action [receipt_<id>]
AIRLOCK BLOCKED: empty allow-list cannot mint a proof; refusing to widen to the attempted action
```

Stop the demo resource with `kill %1`.

The first POST is recorded as `AMBIGUOUS`: Airlock saw a response but cannot prove the remote
effect committed, so an identical retry stays blocked until reconciled with `airlock reconcile`.
See [`docs/reconciliation.md`](docs/reconciliation.md).

### Pull requests

Commit `.airlock/approved.json` and `.airlock/public-key.json`. Keep `.airlock/local/` private:
it holds the approval signing key and local evidence. In CI:

```sh
airlock check --base origin/main --github --output authority-diff.json
```

The approval and public key are read from the base revision, so a pull request cannot approve its
own changes. New or unresolved powers exit 2 and print
`::error title=Airlock Authority Review::New or unresolved powers remain blocked`. No reviewed
Python code is executed during discovery. See [`action.yml`](action.yml) and
[`docs/github-action.md`](docs/github-action.md).

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 2 | Discovery or approval-check failure, including new powers in `airlock check` |
| 3 | A broker denial during `airlock run` |
| 4 | An uncertain or failed dispatch |

### Receipts

Receipts are Ed25519-signed and hash-chained in `.airlock/local/receipts.jsonl`; `airlock receipts`
verifies them. Each records action, exact target, source and manifest digests, Scan location,
Permit decision and grant, proof identifier, Kernel receipt or refusal, timestamp, and whether a
credential was released or execution occurred. Evidence is not uploaded. Review and redact an
export before sharing it; GitHub readback bodies can contain private code.

### Limits

- Discovery covers Python only, through Scan. Other languages and unadapted frameworks are not discovered.
- Local Mode is not an OS sandbox. It does not protect against native extensions or an attacker
  who controls the same user account, interpreter, source or local signing key.
- Protected Mode currently supports text inference and exact GitHub file creation as external
  operations. Other APIs need their own adapter.
- Not established yet: a published release, an independent operator result, or a live GitHub run.

Design: [`docs/enforcement.md`](docs/enforcement.md). Security policy: [`SECURITY.md`](SECURITY.md).
The previous README, including the Local Mode supported-client list, custom credential binding
(`--credential`) and the Azure VM restart profile, is in [`docs/REFERENCE.md`](docs/REFERENCE.md).

### Development

~~~sh
python -m pip install -e ".[test]"
python -m pytest -q
ruff check src tests
ruff format --check src tests
python -m build
~~~

The tests use real pinned Scan, Permit, and Kernel components, real HTTP clients and loopback servers.
