# Security policy

Do not post credentials or private advisory contents in public issues.
Use GitHub private vulnerability reporting where available, or contact the Actenon repository owners
privately to arrange disclosure. The currently supported binary release is
[`airlockd-v0.1.0`](https://github.com/Actenon/actenon-airlock/releases/tag/airlockd-v0.1.0).

## Limits of `airlockd`

`airlockd` contains an agent only in its hardened setup: the agent runs as another user, with no direct
network access and no raw credentials. In shadow mode, or run as the same user as the agent, it does not
stop a hostile one. Read [the architecture and threat model](daemon/ARCHITECTURE_THREAT_MODEL.md) before
relying on it.

## Limits of the legacy Python package

The Python package is a development product. It supports cooperative Python agents at a brokered HTTP boundary.
It does not sandbox hostile Python or native code, and it does not protect against an attacker
who controls the local user account or signing key. Unsupported effects fail closed.
Read [the enforcement design](docs/enforcement.md) before relying on the runtime.
