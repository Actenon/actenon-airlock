//! `ACTENON-JCS-STRICT-1` canonical JSON.
//!
//! `write_canonical_json` and its limits are vendored unchanged from
//! `Actenon/sdk-rust` `src/canonical.rs` at commit
//! 6b57afc48ead68c958756ec112760f0bb0ada11a (Apache-2.0). The SDK does not export
//! them, so they cannot be called as a dependency. The shared conformance corpora
//! are run against this copy in `tests/crypto_conformance.rs`.

use std::fmt::Write;

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

pub const CANONICALIZATION_PROFILE: &str = "ACTENON-JCS-STRICT-1";
const MAX_CANONICAL_DEPTH: usize = 32;
const MAX_CANONICAL_OUTPUT_BYTES: usize = 1_048_576;

pub fn canonicalize_bytes(value: &Value) -> Result<Vec<u8>, String> {
    let mut output = String::new();
    write_canonical_json(&mut output, value, 0)?;
    if output.len() > MAX_CANONICAL_OUTPUT_BYTES {
        return Err("canonical JSON output exceeds the maximum size".to_string());
    }
    Ok(output.into_bytes())
}

fn write_canonical_json(output: &mut String, value: &Value, depth: usize) -> Result<(), String> {
    if depth > MAX_CANONICAL_DEPTH {
        return Err("JSON value exceeds the maximum nesting depth".to_string());
    }
    match value {
        Value::Null => output.push_str("null"),
        Value::Bool(flag) => output.push_str(if *flag { "true" } else { "false" }),
        Value::String(text) => {
            let encoded = serde_json::to_string(text).map_err(|error| error.to_string())?;
            output.push_str(&encoded);
        }
        Value::Number(number) => {
            if let Some(signed) = number.as_i64() {
                write!(output, "{signed}").map_err(|error| error.to_string())?;
            } else if let Some(unsigned) = number.as_u64() {
                write!(output, "{unsigned}").map_err(|error| error.to_string())?;
            } else {
                return Err(
                    "floating-point values are not supported in canonical action hashing"
                        .to_string(),
                );
            }
        }
        Value::Array(items) => {
            output.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                write_canonical_json(output, item, depth + 1)?;
            }
            output.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            output.push('{');
            for (index, key) in keys.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                let encoded = serde_json::to_string(*key).map_err(|error| error.to_string())?;
                output.push_str(&encoded);
                output.push(':');
                write_canonical_json(output, &map[*key], depth + 1)?;
            }
            output.push('}');
        }
    }
    Ok(())
}

/// Sorted-key serialisation for bytes sent *upstream* and for tool-schema pins.
///
/// Identical to `ACTENON-JCS-STRICT-1` for every value that profile accepts.
/// Tool arguments and JSON Schemas may legitimately hold fractions, which the
/// signing profile refuses; those use the shortest round-trip form.
pub fn wire_bytes(value: &Value) -> Vec<u8> {
    fn write(out: &mut Vec<u8>, value: &Value) {
        match value {
            Value::Array(items) => {
                out.push(b'[');
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        out.push(b',');
                    }
                    write(out, item);
                }
                out.push(b']');
            }
            Value::Object(map) => {
                let mut entries: Vec<(&String, &Value)> = map.iter().collect();
                entries.sort_by_key(|(key, _)| *key);
                out.push(b'{');
                for (index, (key, item)) in entries.into_iter().enumerate() {
                    if index > 0 {
                        out.push(b',');
                    }
                    out.extend_from_slice(Value::from(key.as_str()).to_string().as_bytes());
                    out.push(b':');
                    write(out, item);
                }
                out.push(b'}');
            }
            scalar => out.extend_from_slice(scalar.to_string().as_bytes()),
        }
    }
    let mut out = Vec::with_capacity(256);
    write(&mut out, value);
    out
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        // Writing to a String cannot fail.
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Rewrites every string so that the Kernel profile (raw UTF-8) and the Python
/// journal's `ensure_ascii=True` encoding yield the same bytes.
///
/// They differ only outside `0x00..=0x7E`: Python escapes DEL and everything
/// above it, the Kernel profile does not. Such characters become visible ASCII
/// (`<U+00E9>`) before signing, so one signature verifies under both.
pub fn ascii_safe(value: Value) -> Value {
    match value {
        Value::String(text) => Value::String(ascii_text(&text)),
        Value::Array(items) => Value::Array(items.into_iter().map(ascii_safe).collect()),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(key, item)| (ascii_text(&key), ascii_safe(item)))
                .collect::<Map<_, _>>(),
        ),
        other => other,
    }
}

fn ascii_text(text: &str) -> String {
    if text.bytes().all(|byte| byte < 0x7f) {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len() + 16);
    for ch in text.chars() {
        if (ch as u32) < 0x7f {
            out.push(ch);
        } else {
            let _ = write!(out, "<U+{:04X}>", ch as u32);
        }
    }
    out
}
