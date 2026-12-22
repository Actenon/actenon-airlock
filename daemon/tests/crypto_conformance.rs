//! airlockd's canonical bytes and signatures against the shared Actenon corpora
//! and against `Actenon/sdk-rust`, whose verifier shares no code with this crate.

mod common;

/// Copied unchanged from `Actenon/sdk-rust`; see `tests/sdk_rust/README.md`.
#[allow(dead_code, clippy::all)]
#[path = "sdk_rust/errors.rs"]
mod errors;
#[allow(dead_code, clippy::all)]
#[path = "sdk_rust/signers.rs"]
mod signers;
#[allow(dead_code, clippy::all)]
#[path = "sdk_rust/types.rs"]
mod types;

use airlockd::canonical::{canonicalize_bytes, sha256_hex};
use airlockd::ledger::{Entry, Event, Ledger};
use airlockd::state::{load_public_key, Keys};
use airlockd::strict_json;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};
use signers::{Ed25519Verifier, SignatureVerifier};
use types::SignatureSpec;

fn fixture(name: &str) -> Vec<Value> {
    let path = format!("{}/tests/fixtures/{name}.json", env!("CARGO_MANIFEST_DIR"));
    let document: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    document["cases"].as_array().unwrap().clone()
}

#[test]
fn raw_corpus_decisions_match() {
    let cases = fixture("raw_corpus_adversarial");
    assert_eq!(cases.len(), 51);
    for case in cases {
        let raw = STANDARD
            .decode(case["raw_base64"].as_str().unwrap())
            .unwrap();
        let result = strict_json::parse(&raw, 1 << 22)
            .map_err(|error| error.to_string())
            .and_then(|value| canonicalize_bytes(&value));
        if case["expected_decision"] == "ACCEPT" {
            let bytes = result.unwrap_or_else(|error| panic!("{}: {error}", case["id"]));
            assert_eq!(
                case["canonical_sha256"],
                sha256_hex(&bytes),
                "{}",
                case["id"]
            );
        } else {
            assert!(result.is_err(), "{} was accepted", case["id"]);
        }
    }
}

#[test]
fn strict_profile_cases_match() {
    let mut ran = 0;
    for case in fixture("canonicalization_strict_v1") {
        // Python-only values, whole proofs, and depths the raw corpus covers.
        if case.get("generator").is_some() {
            continue;
        }
        let result = canonicalize_bytes(&case["input"]);
        // Beyond u64/i64, which Rust refuses rather than rounds. The SDK does too.
        let expected = case["expected_pass"] == true && case["id"] != "integer_boundaries";
        assert_eq!(result.is_ok(), expected, "{}", case["id"]);
        if let Ok(bytes) = result {
            assert_eq!(case["expected_output"], String::from_utf8(bytes).unwrap());
        }
        ran += 1;
    }
    assert_eq!(ran, 7);
}

#[test]
fn receipts_verify_with_the_rust_sdk() {
    let dir = tempfile::tempdir().unwrap();
    let keys = Keys::load_or_create(dir.path()).unwrap();
    let context = json!({ "producer": "airlockd/test" })
        .as_object()
        .unwrap()
        .clone();
    let ledger = Ledger::open(dir.path(), keys, Default::default(), context).unwrap();
    for text in [
        "plain",
        "héllo 日本語 \u{1F600}",
        "line\u{2028}break\u{7f}",
        "\"\\\n\t\u{0}",
    ] {
        let entry = Entry::new(Event::Allow, "authorized", "mcp.tools/call", text);
        ledger
            .append(entry.reason(text).detail(json!({ text: [1, null, true] })))
            .unwrap();
    }
    let key = load_public_key(&dir.path().join("public-key.json")).unwrap();
    let log = std::fs::read_to_string(ledger.path()).unwrap();
    assert_eq!(log.lines().count(), 4);
    for line in log.lines() {
        let mut row: Value = serde_json::from_str(line).unwrap();
        let signature: SignatureSpec =
            serde_json::from_value(row.as_object_mut().unwrap().remove("signature").unwrap())
                .unwrap();
        let verifier = Ed25519Verifier::new()
            .with_key(&signature.key_id, key.to_bytes())
            .unwrap();
        let payload = |row: &Value| {
            let mut out = b"actenon-airlock/receipt/v1\n".to_vec();
            out.extend(canonicalize_bytes(row).unwrap());
            out
        };
        assert!(verifier.verify(&payload(&row), &signature));
        row["target"] = "changed".into();
        assert!(!verifier.verify(&payload(&row), &signature));
    }
}
