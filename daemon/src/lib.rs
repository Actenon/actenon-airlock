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
//! airlockd: an out-of-band authority proxy for AI agents.
//!
//! Start with `ARCHITECTURE_THREAT_MODEL.md`.

pub mod admin;
pub mod brake;
pub mod budget;
pub mod canonical;
pub mod contain;
pub mod core;
pub mod egress;
pub mod error;
pub mod ledger;
pub mod listen;
pub mod mcp;
pub mod net;
pub mod policy;
pub mod report;
pub mod schema;
pub mod scrub;
pub mod shadow;
pub mod sink;
pub mod state;
pub mod strict_json;
pub mod vault;
