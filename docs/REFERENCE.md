# Actenon Airlock — previous README

> Moved here unchanged except for link paths. Commands on this page were not re-run when it moved;
> the verified walkthrough is [`README.md`](../README.md).


**See what new powers your AI agent gained—and block them until approved.**

Airlock scans Python source, shows new and removed powers, and checks supported HTTP calls
before they execute. New and unresolved powers stay blocked. Consequential requests reserve
their effect before dispatch; duplicates and blind retries of uncertain outcomes are refused.
Signed receipts preserve each decision and its evidence.

This is an installable development product, version 0.1.0.dev0. Its dependencies are pinned to the
coherent integration candidate, including unmerged Kernel and Permit candidates. These are staging source pins; public registry dependencies are still
a release gate. No Airlock package, tag, or release has been published.

## Install

Airlock is **not published to PyPI or any other package registry**, and there is no release.
You install the development candidate directly from GitHub, at an exact commit, so every
install gets the same code.

Python 3.11+ on Linux or macOS, with Git installed. Install into your agent's own Python
environment (create one first if you need to):

~~~sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install "git+https://github.com/Actenon/actenon-airlock.git@c38093e8a521fac4f5dbeaef32eb454b989260d0"
airlock doctor
~~~

One Airlock installation includes Scan, Permit, Kernel, and Protocol at the exact commits in
[dependency-pins.json](../evidence/dependency-pins.json). Install your agent's own requirements
in the same environment. To try the latest development state instead, replace the commit with
`@main`. That changes with every merge and is not a fixed release. Neither is a production release.

## Quickstart

In your agent's project:

~~~sh
airlock init --command "main.py"
~~~

Review the displayed action, resource, and transport. Then explicitly activate the resolved powers:

~~~sh
airlock init --approve --command "main.py"
airlock run
~~~

You can also select the script directly: airlock run -- main.py arg1.
Python modules are supported with airlock init --approve --command "-m myagent".
If exactly one of main.py, agent.py, or run.py exists, Airlock selects it automatically.
Init without --approve writes a proposal; it does not grant authority.

Change a POST URL or add a DELETE call, then:

~~~sh
airlock diff
airlock diff --json
airlock check
airlock run
~~~

~~~text
AIRLOCK AUTHORITY DIFF

+ http.delete @ api.example.com/sessions
  Transport: https://api.example.com/sessions

Runtime: BLOCKED UNTIL APPROVED
~~~

Existing approved powers can continue. New powers are denied by Permit. Removed powers are
automatically removed from the runtime grant. Re-run init --approve after reviewing the change
to activate the new resolved powers. Templates and unknown targets stay blocked after approval.

For a demonstration without any external account, get the examples first; they are not part of
the pip install:

~~~sh
git clone https://github.com/Actenon/actenon-airlock.git
cd actenon-airlock
git checkout c38093e8a521fac4f5dbeaef32eb454b989260d0
~~~

Run examples/server.py directly in one terminal. In another terminal, change into examples/agent
and run init --approve followed by run. Then change the POST to DELETE in main.py: diff shows the
new power and run denies it. Running the unchanged agent a second time is also denied. The first
POST's outcome is uncertain to Airlock, and it refuses blind retries of an uncertain effect.

## Credentials and receipts

The parent broker retains credentials. In Local Mode, the agent receives opaque handles for GITHUB_TOKEN,
GH_TOKEN, OPENAI_API_KEY, and ANTHROPIC_API_KEY, bound to their standard HTTPS API origins.
Only a verified, authorized request can materialize a handle in an authorization/API-key header.
Unknown environment variables are not inherited; nonsecret configuration inputs observed by
Scan are forwarded. The broker ignores proxy environment variables.
SDK credential-profile discovery is directed to a new, empty per-run directory.
In Protected Mode, the contained agent receives a loopback bridge and dummy model keys;
the supervisor selects the reviewed credential for each supported external operation.

For a custom credential, bind it during approval:

~~~sh
airlock init --approve --command "main.py" --credential SERVICE_TOKEN=https://api.example.com
~~~

Bindings are part of the signed approval. Pass credentials in the parent environment, not in
source, CLI arguments, URLs, or request bodies. Files such as .env, private keys, and Airlock's
local state are unavailable to the child. Nonsecret .env inputs used by discovery are forwarded
as environment variables, so use os.environ rather than reopening .env from the agent.

The terminal prints ALLOW/DENY receipts. Durable evidence is at
.airlock/local/receipts.jsonl, including action, exact target, source and manifest digests,
Scan location, Permit decision/grant, proof identifier, Kernel receipt or refusal, timestamp,
and credential/execution flags. Authorization is recorded before the effect; observation gets a
linked completion record. Consequential HTTP uses Permit's durable effect reservation, verified
and claimed independently by Kernel before credential release. Lost responses leave AMBIGUOUS
ownership held, and identical retries remain blocked across new runs and grants. In Local Mode,
read-only classification comes from Scan; those requests remain repeatable. Protected Mode
supports reviewed text inference and exact GitHub file creation. Other outbound calls, including
arbitrary GETs, are denied: an HTTP verb alone does not establish harmless consequences.

A generic HTTP response is returned to the agent, but does not prove the remote consequence
committed. Its signed receipt says `response-received`, `transport_completed: true`,
`outcome: AMBIGUOUS`, and `execution_occurred: null`. The effect remains held. A timeout also
records AMBIGUOUS / OUTCOME_UNKNOWN, never a false statement of non-execution. The local
fingerprint binds method, exact URL, body and caller headers, with stable parent credential
references instead of random credential handles. Source/proof/grant changes do not reset it.
The protected [GitHub create-only profile](github-consequence.md) derives its effect identity
from repository identity, branch, file, content and commit message; trace headers do not reset it.
Its host readback validates exact provider state under a reviewed exclusive-writer assumption.
Other APIs still require their own consequence projection and finality checks.
Use `airlock reconcile <effect-id>` to inspect a held effect. An explicitly approved,
separate observer key can attest `--committed` or `--not-executed`, with evidence bound to
the exact original attempt and the ledger state reviewed. See [reconciliation](reconciliation.md)
for local signing, detached review and the authenticated provider hook. This build does not claim
COMMITTED from HTTP status, cross-host ownership, or complete G1–G40 acceptance.
Generic HTTP receipts retain body hashes. The GitHub profile also retains the exact reviewed
creation body inside the signed authorization receipt so it can be verified after a lost response.
Its readback saves bounded provider bodies privately under `.airlock/local/`; these can contain
private code and GitHub user metadata. Headers and credential values are excluded. Evidence is
not uploaded automatically; review and redact an export before sharing it.
If the agent handles an error itself, Airlock still exits nonzero for a broker denial (3) or
an uncertain/failed dispatch (4). Discovery and approval-check failures exit 2.

Commit .airlock/approved.json and .airlock/public-key.json for CI review.
Keep .airlock/local/ private; it contains the approval signing key and local runtime evidence.
A fresh checkout cannot reapprove or run until its trusted local key is provisioned.

## CI and pull requests

~~~sh
airlock check --base origin/main --github --output authority-diff.json
~~~

The baseline approval and public key come from the **trusted base revision**, so a PR cannot approve
itself by editing its manifest or public key. No reviewed Python code is executed during discovery.
Missing/invalid baselines, parse errors, authority expansions, and unresolved authority fail the check.
GitHub job summaries show the human-readable diff; JSON is suitable for other CI systems.
See [the reusable action](../action.yml) and [workflow example](github-action.md).

## Execution modes

`airlock run` uses Local Mode: cooperative Python interception.
`airlock run --protected -- python3 main.py` requires the outside-process
container boundary and fails closed when it is unavailable. Protected Mode allows
shell, tests/builds and local git in a copied workspace while the external supervisor
retains credentials, keys and effect state. See [Protected Mode](protected-mode.md)
for the candidate image setup, model constraints, evidence and remaining gates.

## Local Mode supported boundary

- Python requests (including PyGithub), httpx sync/async, and urllib.request.
- Generic HTTP authority binds the scheme, host, port, exact path, and query.
- GitHub authority uses Scan's action and repository vocabulary and an HTTPS API origin.
- Requests and responses are buffered, limited to 4 MiB. Redirects are returned without being followed.
- Runtime HTTP must trace to resolved Scan evidence in the project. Unresolved calls cannot inherit
  the authority of a resolved call to the same URL.
- Source lines and columns distinguish callsites. Ambiguous async expressions or source sites
  shared with unresolved evidence remain blocked.
- Adapters are registered by Scan power kind: HTTP and GitHub are executed by the broker.
  Unresolved HTTP methods remain blocked. Process and filesystem effects are released to the
  agent after Permit and the Kernel verify them. `email.send` is intercepted and always denied.
- Direct Azure CLI execution (`az`, including plain wrappers such as `env az ...`) is blocked:
  the generic process capability names only the executable and cannot constrain Azure actions or
  resources. Other Azure SDK and direct HTTP paths need their own brokered, action-scoped adapter;
  the CLI block does not claim to mediate those alternate routes.
- The preview [brokered Azure VM restart profile](AZURE_VM_RESTART.md) authorizes exact ARM
  restart endpoints with parent-held credentials; other Azure actions remain denied.
- Unresolved, template, and unscanned calls are denied one call at a time with a signed receipt;
  they no longer block launch. Launch is refused only for a Scan power kind with no adapter.
- Receipts are Ed25519-signed and hash-chained; `airlock receipts` verifies them.
- Raw sockets, forks, native library loading, aiohttp, and reads outside the project fail closed.

Airlock's Python adapter and audit hooks protect cooperative Python agents from unintended powers.
They are **not an OS sandbox for hostile code**, native extensions, or an attacker controlling the
same user account, interpreter, source, or local signing key. Use OS/container isolation for that
threat model. Airlock does not claim complete discovery of arbitrary Python, other languages, or
unadapted frameworks. See [the enforcement design](enforcement.md) and [security policy](../SECURITY.md).

## Development

~~~sh
python -m pip install -e ".[test]"
python -m pytest -q
ruff check src tests
ruff format --check src tests
python -m build
~~~

The tests use real pinned Scan, Permit, and Kernel components, real HTTP clients and loopback servers.
They exercise target changes, approvals, empty/unresolved authority, credential release, revocation,
proof mutation/replay, JSON/CI output, and attempted runtime bypasses.

The local signed receipt journal serializes appends across threads and broker
processes. An interrupted partial record stops further appends until recovery;
evidence is preserved. See [the journal attack evidence and guarantees](evidence/receipt-journal/README.md).
