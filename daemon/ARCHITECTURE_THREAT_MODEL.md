# airlockd: architecture and threat model

`airlockd` is a single-binary authority proxy that sits between an AI agent and
the tools, networks and files it wants to affect. It is a Trusted Computing Base
(TCB) component. This document says what it defends, what it assumes, and what it
does not do. Where the code and this document disagree, that is a bug.

The adversary is **the agent itself**: a capable model that may be deceptive, may
be prompt-injected, reads its own error messages, retries, races, and probes for
parser differentials. Upstream MCP servers and HTTP services are also untrusted.

## 1. Two tiers, and only one of them contains anything

### Tier 1: Shadow / dev mode (`airlockd shadow`)

Runs as the **same OS user** as the agent and wraps an MCP stdio server, a
Streamable HTTP MCP upstream, or HTTP egress. Bytes pass through unchanged.

It gives runtime visibility into the traffic that goes *through the wrapper*, a
signed record of it, and a starter policy.

It is **not containment**. A hostile model with shell or file access under the
same UID can bypass the wrapper, read the signing key, kill the process, or edit
the log and re-sign it. Enforce mode run under one UID has the same weakness. It
blocks accidents and in-band attacks, not a model that can open its own socket.

HTTPS sent through `CONNECT` is encrypted end to end. Shadow mode sees host and
port only, never method or path. It does not install a CA or intercept TLS. Use
the gateway form (`/https/<host>/<path>`) to get full path visibility.

### Tier 2: Hardened protected mode (`airlockd enforce`)

Containment depends on a deployment that satisfies **all** of these:

| Requirement | Who provides it | Checked by airlockd? |
| --- | --- | --- |
| Agent runs under a different UID (or container/sandbox) | operator | Yes, on Unix data sockets, when `boundary.require_separate_uid = true` |
| Agent has no direct outbound network | operator (netns, container, pf/nftables) | **No.** airlockd cannot prove a negative about another UID |
| Agent has no raw credentials in env or files | operator | **No** |
| Agent cannot write the state directory (key, vault, log, brake, budgets) | operator plus airlockd | Yes: owner, `0700` mode and non-overlap with sandbox roots |
| Agent talks only over a Unix socket or stdio pipe to airlockd | operator | Partly: peer UID is verified on Unix sockets |

With `require_separate_uid = false` (the default in a generated starter policy)
airlockd boots, prints `NOT CONTAINED`, and records `boundary: "same-uid"` in
its receipts. It never describes that state as protected.

```
  agent UID (no network, no credentials)        airlockd UID (0700 state dir)
 +--------------------------------------+      +-------------------------------+
 | agent --stdio--> airlockd connect    |      |  parse -> validate -> guard   |
 |                     |                |      |  -> reserve -> receipt        |
 |                     +--unix socket---+----->|  -> dispatch -> scrub         |---> upstreams
 | agent --HTTP--> 127.0.0.1 + token ---+----->|  -> settle -> receipt         |
 +--------------------------------------+      |                               |
                                               |  key, vault, ledger, budgets  |
   operator --- 0600 admin.sock (peer UID) --->|  brake                        |
                                               +-------------------------------+
```

## 2. TCB boundary and control plane

**Inside the TCB:** the `airlockd` process, its state directory, the policy file,
the OS kernel, and the Rust crates in `Cargo.lock`.

**Outside it:** the agent, every upstream, DNS answers, response bodies, tool
descriptions, and any stdio MCP server airlockd starts.

- The agent data plane and the admin control plane are different sockets with
  different code paths. No data-plane request can reach a brake, budget or
  session operation.
- The admin plane is one Unix socket, mode `0600`, inside a `0700` directory. Each
  connection is checked with kernel peer credentials (`SO_PEERCRED` on Linux,
  `getpeereid`/`LOCAL_PEERCRED` on macOS). Only airlockd's own UID or root passes.
  There is no TCP admin listener and no option to create one.
- One daemon owns a state directory at a time, through an exclusive file lock.
- The crate is `#![forbid(unsafe_code)]` throughout. Peer credentials, process
  groups and `flock` go through safe `tokio`, `std` and `rustix` APIs.

**Stdio upstreams are a TCB hazard.** A stdio MCP server started by airlockd
inherits airlockd's UID unless the policy sets `uid`/`gid` for it, and could then
read the vault. In Tier 2, run airlockd with the privilege to change UID and set
`uid`/`gid` for every stdio upstream, or run upstreams as separate HTTP services.
airlockd warns when a vault is configured and an upstream shares its UID.

## 3. Request pipeline

Every enforced call takes the same path and stops at the first failure:

1. Brake check, in memory (repeated immediately before dispatch).
2. Strict parse: size cap, depth cap, no duplicate keys, no `-0`, no integers that
   would lose precision, no batch arrays, no unknown JSON-RPC envelope members.
3. Transport checks. For HTTP, `Origin`, `Host` and the token are checked first,
   before the body is read; MCP header/body equality follows the parse.
4. Tool pin lookup, then strict argument schema validation.
5. Sink guards (SQL, path, argv).
6. Atomic budget reservation.
7. Signed `ALLOW` receipt with `stage: "authorized"`. If it cannot be written, the
   call does not happen.
8. Dispatch of freshly serialised bytes. Received bytes are never forwarded.
9. Response cap, then secret scrub.
10. Settlement and a signed outcome receipt.

## 4. Receipts

Receipts use the repository's existing `actenon-airlock/receipt/v1` contract:
one canonical JSON object per line, EdDSA over
`"actenon-airlock/receipt/v1\n" + canonical(row without signature)`, and `prev`
holding the SHA-256 of the previous line. The brief calls this link `prev_hash`;
the shipped field name is `prev`, and a second name would break existing verifiers.
airlockd adds `seq` and `event`, which the existing verifier tolerates.

**A canonicalisation conflict had to be resolved.** The Python journal signs
`json.dumps(..., ensure_ascii=True)`. The Kernel and `sdk-rust` profile,
`ACTENON-JCS-STRICT-1`, emits raw UTF-8. The two differ for any character outside
`0x00-0x7E`. airlockd therefore escapes such characters into visible ASCII text
(`<U+00E9>`) *before* signing, and refuses floats. On that subset both profiles
produce identical bytes, so one signature verifies under both. The original bytes
remain bound through a SHA-256 digest where they matter.

A hash chain proves the integrity of the lines present. It cannot prove that the
tail was not removed. airlockd writes a signed head anchor beside the log, so
`verify-log` detects tail truncation when the anchor is present. An attacker who
can replace **both** files with an older consistent pair is not detected. Ship the
head hash off the machine and pass `--expect-head` if that matters. An attacker
who holds the signing key can forge anything.

## 5. Threat classes and controls

Each row is a gate in `tests/redteam_hostile_agent.rs`, run in CI.

| # | Threat | Control | Residual risk |
| --- | --- | --- | --- |
| 1 | DNS rebinding TOCTOU | One lookup; every returned address checked; the validated IP literal is dialled; SNI and `Host` set by hand | An allowed public host can itself proxy to private space |
| 2 | Redirect SSRF | The client has no redirect support; any 3xx becomes a denial | none known |
| 3 | Browser / origin hijack | Loopback bind, exact `Host`, any `Origin` rejected, 256-bit bearer token compared in constant time. These refusals never count towards the tripwire, so a web page cannot halt the agent | A same-UID process can read the token. After 60 such refusals in a minute they are counted, not individually recorded |
| 4 | Symlink swap, dotfile escape | Component-by-component no-follow descriptor walk; regular files with one link only; control-file denylist by name and by inode | Path arguments sent to a *third-party* MCP server are checked, but that server opens the file itself, so a race remains. Use the built-in file tools to close it. Path guards accept files only, so directory-listing tools cannot be path-guarded |
| 5 | MCP rug pull | SHA-256 pin over `(name, description, inputSchema)`; re-verified on `list_changed`, on every agent `tools/list`, and before every call to an HTTP upstream; quarantine lasts until restart; unpinned tool fields never reach the agent | A server that keeps its schema but changes its *behaviour* is not detectable by schema pinning. A stdio server that changes silently is noticed at the next `tools/list`; until then the agent still sees only the approved text |
| 6 | JSON-RPC / MCP smuggling | Strict parser, no batches, header/body equality including the Base64 sentinel form, no unknown arguments, reserialisation, default-deny for server-to-client requests **including those embedded in `2026-07-28` `InputRequiredResult`** | none known |
| 7 | JSON-RPC ID collision (CVE-2026-25536) | Upstream IDs are proxy-owned monotonic integers bound to `(session, client, original id)` | none known |
| 8 | Budget race | One SQLite `BEGIN IMMEDIATE` transaction covers check and reserve; integer minor units | none known |
| 9 | Uncertain outcome drained by retries | Timeouts, brake pulls and disconnects after dispatch keep the reservation, and an agent that hangs up does not cancel the accounting; a connection that failed before any byte was sent is refunded; rows left `RESERVED` by a crash become `UNCERTAIN` at start | Needs operator reconciliation, by design |
| 10 | Credential reflection | Scrub of raw, Base64/Base64url (all three alignments), hex, URL and JSON-escaped forms; compressed responses refused | A cooperating upstream can use an encoding we do not know: encryption, reversal, or splitting across fields |
| 11 | SQL CTE and stacked queries | AST allowlist, function **allowlist**, comments refused | Views, triggers, or allowlisted function names redefined in the database. airlockd inspects the SQL argument of a tool; it does not connect to the database. Use a read-only role too |
| 12 | Runaway agent, log tamper | Brake cancels sockets and `SIGKILL`s process groups, persists `HALTED`; `verify-log` names the broken sequence | A child that calls `setsid` leaves its group (see below) |

### Things a naive version of these controls would miss

- **Compressed reflection.** A gzipped echo of a secret passes a byte scan.
  airlockd requests `identity` and refuses any other `Content-Encoding`.
- **MRTR.** Since MCP `2026-07-28`, sampling and elicitation arrive inside a
  *result*, so filtering only JSON-RPC requests misses them.
- **Function denylists.** A list of dangerous SQL functions is never complete, and
  user-defined functions can write from inside a `SELECT`.
- **Hard links.** `O_NOFOLLOW` does not stop a hard link to a file outside the root.
- **Case folding.** `.GIT/hooks` is `.git/hooks` on default macOS volumes.
- **FIFOs.** Opening one to look at its type blocks forever without `O_NONBLOCK`.

### Known gaps

- **Same-UID stdio upstreams** can read the vault unless the policy sets `uid`.
  airlockd warns at start; it does not refuse.
- **airlockd killed with `SIGKILL`** cannot kill its children. They see their
  standard input close, which a hostile server can ignore. Run airlockd under a
  supervisor that kills the whole cgroup or container.
- **Agent hang-up over HTTP** does not cancel the upstream call. It runs to its
  timeout, because cancelling could hide an effect that already happened.
- **Permitted server requests** (`allow_server_requests`) reach the agent only over
  stdio or the MCP socket, and only while exactly one agent is attached.
- **MCP over HTTP** issues no session ID and offers no server push, so clients do
  not receive `list_changed`. Enforcement does not depend on it.
- **Shadow mode** cannot search compressed HTTP bodies or `CONNECT` tunnels for
  credentials, and says so in the log. Its credential detection is pattern
  matching and misses unknown formats.

## 6. Explicit non-goals

- Containing an agent that shares airlockd's UID or has its own network route.
- Judging whether an *allowed* action is wise. Policy decides authority, not intent.
- Closing covert channels. Byte caps, header stripping and rate limits reduce
  bandwidth; timing, ordering and allowed parameters still carry information.
- TLS interception.
- Defending against a compromised kernel, a root attacker, or a malicious crate.
- Vetting third-party MCP server code.
- Hardware-backed keys. The signing key is a `0600` file in this version.
- Windows.

## 7. Platform differences

| Topic | Linux | macOS |
| --- | --- | --- |
| Peer credentials | `SO_PEERCRED`: UID and PID | `getpeereid`: UID and GID |
| Killing an upstream | `SIGKILL` to the process group. A child that calls `setsid` escapes; use a container or cgroup | Same, with no cgroup equivalent |
| `fsync` | Reaches stable storage subject to the device | Plain `fsync` does **not** flush the drive cache. A power cut can lose the newest receipts. The Python journal has the same property |
| Network isolation for the agent | netns, container or nftables by UID | `pf` by user, or a VM/container |
| File systems | Usually case-sensitive | Usually case-insensitive; the denylist handles both |
