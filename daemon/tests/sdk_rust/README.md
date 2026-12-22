# Verifier sources from Actenon/sdk-rust

Unmodified copies of `src/{errors,signers,types}.rs` at commit
`6b57afc48ead68c958756ec112760f0bb0ada11a` (Apache-2.0). `crypto_conformance.rs` uses them to
verify airlockd receipts with code that airlockd does not contain.

They are copied because the published crate requires `ed25519-dalek = "=2.1.1"`, which
brings in RUSTSEC-2026-0620. Here they compile against the fixed release. Go back to a
normal dev-dependency once sdk-rust has upgraded.

```
eca0266ab70340ef7515e9af21a5a46399122b2a42822ab0f4aacd8fdbc143ec  errors.rs
f1e51463cde8246ed939512e079bfd94c18125876f53fe81c09a1df845800a0e  signers.rs
f9420455039c4c4d434ccb23b1d75bda47c82128ed378dcfb5e5b494e3775f2d  types.rs
```
