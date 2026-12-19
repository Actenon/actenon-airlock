# Actenon Airlock

Runs an AI agent with only the external powers you approved, keeps credentials outside the agent,
and writes a signed receipt for each decision. Step 2 of Actenon; step 1 is
[`actenon-scan`](https://github.com/Actenon/actenon-scan), which Airlock uses to discover powers.

```sh
python3 -m venv .venv && . .venv/bin/activate
python -m pip install "git+https://github.com/Actenon/actenon-airlock.git@eedf4928c46953dec1d1ac404ad6526ffb3b205e"
airlock doctor
```

Status: development candidate 0.1.0.dev0. Not published to PyPI; no tagged release. Python 3.11+,
Linux or macOS. Protected Mode also needs a local Linux Docker engine.

## Two modes. Only one is a security boundary.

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

## Protected Mode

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

## Local Mode (development)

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

## Pull requests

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

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 2 | Discovery or approval-check failure, including new powers in `airlock check` |
| 3 | A broker denial during `airlock run` |
| 4 | An uncertain or failed dispatch |

## Receipts

Receipts are Ed25519-signed and hash-chained in `.airlock/local/receipts.jsonl`; `airlock receipts`
verifies them. Each records action, exact target, source and manifest digests, Scan location,
Permit decision and grant, proof identifier, Kernel receipt or refusal, timestamp, and whether a
credential was released or execution occurred. Evidence is not uploaded. Review and redact an
export before sharing it; GitHub readback bodies can contain private code.

## Limits

- Discovery covers Python only, through Scan. Other languages and unadapted frameworks are not discovered.
- Local Mode is not an OS sandbox. It does not protect against native extensions or an attacker
  who controls the same user account, interpreter, source or local signing key.
- Protected Mode currently supports text inference and exact GitHub file creation as external
  operations. Other APIs need their own adapter.
- Not established yet: a published release, an independent operator result, or a live GitHub run.

Design: [`docs/enforcement.md`](docs/enforcement.md). Security policy: [`SECURITY.md`](SECURITY.md).
The previous README, including the Local Mode supported-client list, custom credential binding
(`--credential`) and the Azure VM restart profile, is in [`docs/REFERENCE.md`](docs/REFERENCE.md).

## Development

~~~sh
python -m pip install -e ".[test]"
python -m pytest -q
ruff check src tests
ruff format --check src tests
python -m build
~~~

The tests use real pinned Scan, Permit, and Kernel components, real HTTP clients and loopback servers.
