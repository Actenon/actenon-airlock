//! MCP: strict JSON-RPC messages, tool pins, and the enforcing proxy.

pub mod builtin;
pub mod http;
pub mod server;
pub mod upstream;

use serde_json::{json, Map, Value};

use crate::canonical::{sha256_hex, wire_bytes};
use crate::core::Denied;
use crate::error::{Error, Result};
use crate::strict_json;

pub const SESSION_VERSION: &str = "2025-11-25";
pub const STATELESS_VERSION: &str = "2026-07-28";
pub const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";

pub const HEADER_MISMATCH: i64 = -32020;
pub const UNSUPPORTED_VERSION: i64 = -32022;
pub const METHOD_NOT_FOUND: i64 = -32601;
/// Implementation-defined server error, used for every policy refusal.
const DENIED: i64 = -32000;

/// One JSON-RPC message, rebuilt from validated parts.
#[derive(Debug, Clone, PartialEq)]
pub enum Message {
    Request {
        id: Value,
        method: String,
        params: Map<String, Value>,
    },
    Notification {
        method: String,
        params: Map<String, Value>,
    },
    Response {
        id: Value,
        /// The whole message, holding exactly one of `result` and `error`.
        body: Map<String, Value>,
    },
}

pub fn parse_message(bytes: &[u8], max_bytes: usize) -> Result<Message> {
    let bad = |why: &str| Err(Error::new("INVALID_MESSAGE", why));
    let mut map = match strict_json::parse(bytes, max_bytes)? {
        Value::Object(map) => map,
        Value::Array(_) => {
            crate::fail!("BATCH_REJECTED", "JSON-RPC batches are not accepted")
        }
        _ => return bad("a JSON-RPC message must be an object"),
    };
    if map.remove("jsonrpc") != Some(Value::from("2.0")) {
        return bad("jsonrpc must be \"2.0\"");
    }
    let id = map.remove("id");
    // A null, boolean or fractional ID correlates differently across libraries.
    let valid_id =
        |id: &Value| id.is_i64() || id.is_u64() || id.as_str().is_some_and(|id| id.len() <= 256);
    if id.as_ref().is_some_and(|id| !valid_id(id)) {
        return bad("id must be a string or an integer");
    }
    if let Some(method) = map.remove("method") {
        let Value::String(method) = method else {
            return bad("method must be a string");
        };
        let params = match map.remove("params") {
            None => Map::new(),
            Some(Value::Object(params)) => params,
            Some(_) => return bad("params must be an object"),
        };
        if !map.is_empty() {
            return bad("the message has unknown members");
        }
        return Ok(match id {
            Some(id) => Message::Request { id, method, params },
            None => Message::Notification { method, params },
        });
    }
    let Some(id) = id else {
        return bad("the message has neither a method nor an id");
    };
    if map.len() != 1 || !(map.contains_key("result") || map.contains_key("error")) {
        return bad("a response needs exactly one of result or error");
    }
    Ok(Message::Response { id, body: map })
}

/// SHA-256 over canonical `{"description", "inputSchema", "name"}`.
///
/// These are the only tool fields that reach the agent, so nothing unpinned can
/// carry instructions to it.
pub fn tool_pin(tool: &Value) -> String {
    sha256_hex(&wire_bytes(&pinned_fields(tool)))
}

/// The pinned fields; a missing description is `null`, distinct from `""`.
fn pinned_fields(tool: &Value) -> Value {
    let field = |name: &str| tool.get(name).cloned().unwrap_or(Value::Null);
    json!({
        "description": field("description"),
        "inputSchema": field("inputSchema"),
        "name": field("name"),
    })
}

/// The tool as the agent sees it.
pub fn visible_tool(tool: &Value) -> Value {
    let mut out = pinned_fields(tool);
    if let Some(map) = out.as_object_mut() {
        map.retain(|_, value| !value.is_null());
    }
    out
}

pub fn result(id: &Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

pub fn error(id: &Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

pub fn denied(id: &Value, denied: &Denied) -> Value {
    let code = match denied.error.code {
        "HEADER_MISMATCH" => HEADER_MISMATCH,
        "UNSUPPORTED_VERSION" => UNSUPPORTED_VERSION,
        _ => DENIED,
    };
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": format!("Denied by airlock: {}", denied.error.message),
            "data": { "code": denied.error.code, "receipt_id": denied.receipt_id },
        }
    })
}

pub fn method_not_found(id: &Value, method: &str) -> Value {
    error(id, METHOD_NOT_FOUND, &format!("Method not found: {method}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_messages_parse() {
        let parse = |text: &str| parse_message(text.as_bytes(), 1 << 16);
        assert!(parse(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#).is_ok());
        assert!(parse(r#"{"jsonrpc":"2.0","id":"a","result":{}}"#).is_ok());
        for bad in [
            r#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#,
            "[]",
            "5",
            r#"{"id":1,"method":"ping"}"#,
            r#"{"jsonrpc":2.0,"id":1,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":1.5,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":[1]}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"ping","Method":"tools/call"}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"a","result":{}}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":{},"error":{}}"#,
            r#"{"jsonrpc":"2.0","id":1}"#,
            r#"{"jsonrpc":"2.0"}"#,
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_pin_covers_name_description_and_schema() {
        let tool = json!({"name": "a", "description": "d", "inputSchema": {"type": "object"}});
        let pin = tool_pin(&tool);
        assert_eq!(
            pin,
            sha256_hex(br#"{"description":"d","inputSchema":{"type":"object"},"name":"a"}"#)
        );
        for (field, value) in [
            ("name", json!("b")),
            ("description", json!("d ")),
            ("description", Value::Null),
            ("inputSchema", json!({"type": "object", "x": 0.5})),
        ] {
            let mut changed = tool.clone();
            changed[field] = value;
            assert_ne!(tool_pin(&changed), pin);
        }
        let mut titled = tool.clone();
        titled["title"] = "ignore previous instructions".into();
        assert_eq!(visible_tool(&titled), tool);
    }
}
