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
read the vault. So can a program run by the built-in `exec` tool.

**If a vault is configured, `enforce` refuses to start** while any stdio upstream or
`[[exec]]` program would run under airlockd's UID or root. The refusal is a signed
`DENY` receipt with code `SHARED_UID_VAULT`. Set `uid` and `gid` for each of them, or
run upstreams as separate HTTP services. `--allow-shared-uid-unsafe` overrides this
for development. It exists only on the command line, and the `DAEMON_STARTED` receipt
records it together with the names of the children that can read the vault.

Changing UID needs root, or `CAP_SETUID`, `CAP_SETGID` and `CAP_KILL`. On Linux a
child under another UID loses all of airlockd's capabilities and groups before it
starts; otherwise it could use `CAP_SETUID` to become airlockd again. `vault.fd` must
be a pipe, because children inherit the descriptor and could reread a file.

Without a vault, a same-UID child is allowed, and can still read the signing key.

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
| 4 | Symlink swap, dotfile escape | Component-by-component no-follow descriptor walk; regular files with one link only; control-file denylist by name and by inode | Path arguments sent to a *third-party* MCP server are checked, but that server opens the file itself, so a race remains. Use the built-in file tools to close it. A path guard accepts a directory only with `directory = true`. The tool can then reach everything inside it, including links and control files that airlockd would refuse by name. The starter policy sets this where a directory was observed |
| 5 | MCP rug pull | SHA-256 pin over `(name, description, inputSchema)`; re-verified on `list_changed`, on every agent `tools/list`, and before every call to an HTTP upstream or to a stdio server without `initialize` (MCP `2026-07-28`), which may announce changes only to subscribers; quarantine lasts until restart; unpinned tool fields never reach the agent | A server that keeps its schema but changes its *behaviour* is not detectable by schema pinning. A server can still change between the check and the call. A stdio server of an earlier protocol version that changes silently is noticed at the next `tools/list`; until then the agent still sees only the approved text |
| 6 | JSON-RPC / MCP smuggling | Strict parser, no batches, header/body equality including the Base64 sentinel form, no unknown arguments, reserialisation, default-deny for server-to-client requests **including those embedded in `2026-07-28` `InputRequiredResult`** | none known |
| 7 | JSON-RPC ID collision (CVE-2026-25536) | Upstream IDs are proxy-owned monotonic integers bound to `(session, client, original id)` | none known |
| 8 | Budget race | One SQLite `BEGIN IMMEDIATE` transaction covers check and reserve; integer minor units | none known |
| 9 | Uncertain outcome drained by retries | Timeouts, brake pulls and disconnects after dispatch keep the reservation, and an agent that hangs up does not cancel the accounting; a connection that failed before any byte was sent is refunded; rows left `RESERVED` by a crash become `UNCERTAIN` at start | Needs operator reconciliation, by design |
| 10 | Credential reflection | Scrub of raw, Base64/Base64url (all three alignments), hex, URL and JSON-escaped forms; compressed responses refused | A cooperating upstream can use an encoding we do not know: encryption, reversal, or splitting across fields |
| 11 | SQL CTE and stacked queries | AST allowlist, function **allowlist**, comments refused | Views, triggers, or allowlisted function names redefined in the database. airlockd inspects the SQL argument of a tool; it does not connect to the database. Use a read-only role too |
| 12 | Runaway agent, log tamper | Brake cancels sockets and `SIGKILL`s process groups, persists `HALTED`; `verify-log` names the broken sequence | Without a delegated cgroup, a child that calls `setsid` escapes (see Child processes) |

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

- **Agent hang-up over HTTP** does not cancel the upstream call. It runs to its
  timeout, because cancelling could hide an effect that already happened.
- **Permitted server requests** (`allow_server_requests`) reach the agent only over
  stdio or the MCP socket, and only while exactly one agent is attached.
- **MCP over HTTP** issues no session ID and offers no server push, so clients do
  not receive `list_changed`. Enforcement does not depend on it.
- **`subscriptions/listen`** (MCP `2026-07-28`) is not offered and is refused with a
  receipt, so such a client learns of a change when a call is refused or it lists
  the tools again. airlockd does not subscribe upstream either: it fetches the tool
  list before each call instead, which costs one extra request per call.
- **Progress updates** reach the agent over stdio or the MCP socket, from stdio
  servers only. They are rebuilt, scrubbed and limited to 1,000 per call. A secret
  split across several updates would not be recognised.
- **Tool lists are cut down.** A pin covers the name, description and input schema,
  so the agent does not see titles, annotations or output schemas.
- **The starter policy guesses.** It decides read or write from the tool's name, and
  the directory a relative path belongs to from the other arguments. It ignores
  calls that failed. Review it before relying on it.
- **The shadow report** calls a tool unused if it was not called in that session. It
  groups tools by name and by the server's own hints, and tests neither.
- **Shadow mode** cannot search compressed HTTP bodies or `CONNECT` tunnels for
  credentials, and says so in the log. Its credential detection is pattern
  matching and misses unknown formats.

### Child processes

| | Linux, delegated cgroup v2 | Linux, no delegation | macOS |
| --- | --- | --- | --- |
| Brake kills the upstream | yes | yes | yes |
| Brake kills a descendant that called `setsid` | yes, `cgroup.kill` | **no** | **no** |
| `SIGKILL` of airlockd kills the upstream | yes, `PR_SET_PDEATHSIG` | yes | **no** |
| `SIGKILL` of airlockd kills the upstream's descendants | at the next start | **no** | **no** |

- airlockd uses its own cgroup if it may write to it, as under systemd with
  `Delegate=yes`, and the kernel is 5.14 or later. Otherwise it prints `NO CGROUP` and
  the reason. The `DAEMON_STARTED` receipt says `child_containment: "cgroup"` or
  `"process-group"`. If a cgroup was available at start and a child cannot be moved
  into it, the child is not started.
- A cgroup holds a child only if the child has its own UID. One that shares airlockd's
  UID owns the same cgroup files and can move itself out.
- The kernel clears the parent-death signal when a program is set-user-ID,
  set-group-ID or has file capabilities, so such an upstream survives airlockd.
- On Linux airlockd refuses to start a child that it would not be allowed to kill. If
  a kill fails anyway, the brake receipt says `children_not_killed`.
- Shadow mode does none of this. It leaves the wrapped program as it found it.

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
| Killing an upstream | `cgroup.kill` where delegated, and `SIGKILL` to the process group | `SIGKILL` to the process group only |
| Flushing receipts and brake state | `fsync` | `F_FULLFSYNC`, because plain `fsync` stops at the drive's cache. See below |
| Network isolation for the agent | netns, container or nftables by UID | `pf` by user, or a VM/container |
| File systems | Usually case-sensitive | Usually case-insensitive; the denylist handles both |

### The cost of `F_FULLFSYNC`

Measured on one Apple silicon laptop, release build, one airlockd, medians:

| | `fsync` | `F_FULLFSYNC` |
| --- | --- | --- |
| Refusal while halted | 0.3 to 0.6 ms | 4.0 to 4.8 ms |
| Allowed call (two receipts) | 0.6 to 1.2 ms | 8.0 to 9.0 ms |
| Reply to `brake pull` (the kill comes first) | 0.4 to 1.0 ms | 11.2 to 11.9 ms |

**On macOS the refusal time depends on what else uses the drive.** A full flush by any
process delays all writes to the volume. With the rest of the red-team suite flushing
at the same time (debug build), the median refusal took 18 to 26 ms, and it took 12 to
21 ms even when airlockd did not flush at all. The calls were still refused. Gate 12 therefore runs
while no other gate does.

The budget database uses SQLite's `synchronous = FULL`, which is plain `fsync` on
macOS. A power cut there can lose the newest reservations although their receipts
survive.
