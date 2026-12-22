//! Streamable HTTP details shared by the upstream link and the listener.

use std::net::{IpAddr, SocketAddr};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use http::{HeaderMap, HeaderName};
use serde_json::{Map, Value};

use crate::egress::{check_path, single};
use crate::error::{Error, Result};

#[derive(Debug, Clone)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub path: String,
    pub tls: bool,
    /// Set only for an explicitly allowed literal loopback upstream.
    pub loopback: Option<SocketAddr>,
}

/// `https://name[:port]/path`, or `http://127.0.0.1:port/path` when allowed.
pub fn parse_url(url: &str, allow_loopback: bool) -> Result<Endpoint> {
    let bad = |why: &str| Error::new("INVALID_POLICY", format!("mcp url '{url}' {why}"));
    let (tls, rest) = if let Some(rest) = url.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = url.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err(bad("must be http or https"));
    };
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let path = if path.is_empty() { "/" } else { path };
    check_path(path)?;
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !port.ends_with(']') => {
            (host, port.parse().map_err(|_| bad("has an invalid port"))?)
        }
        _ => (authority, if tls { 443 } else { 80 }),
    };
    let literal = host.trim_matches(['[', ']']).parse::<IpAddr>().ok();
    let loopback = match literal {
        Some(ip) if ip.is_loopback() && allow_loopback && !tls => Some(SocketAddr::new(ip, port)),
        Some(_) => {
            return Err(bad(
                "may use an IP address only for allow_loopback over http",
            ))
        }
        None if !tls => return Err(bad("must use https")),
        None if !crate::policy::is_dns_name(host) => return Err(bad("has an invalid host")),
        None => None,
    };
    Ok(Endpoint {
        host: host.to_string(),
        port,
        path: path.to_string(),
        tls,
        loopback,
    })
}

const SENTINEL: (&str, &str) = ("=?base64?", "?=");

pub fn encode_header_value(value: &str) -> String {
    let plain = value.bytes().all(|byte| (0x20..0x7f).contains(&byte))
        && value.trim() == value
        && !value.is_empty()
        && !(value.starts_with(SENTINEL.0) && value.ends_with(SENTINEL.1));
    if plain {
        value.to_string()
    } else {
        format!("{}{}{}", SENTINEL.0, STANDARD.encode(value), SENTINEL.1)
    }
}

fn decode_header_value(value: &str) -> Result<String> {
    let Some(encoded) = value
        .strip_prefix(SENTINEL.0)
        .and_then(|rest| rest.strip_suffix(SENTINEL.1))
    else {
        return Ok(value.to_string());
    };
    STANDARD
        .decode(encoded)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .ok_or_else(|| mismatch("a header has an invalid Base64 value"))
}

fn mismatch(message: impl Into<String>) -> Error {
    Error::new("HEADER_MISMATCH", message)
}

/// Requires every mirrored header to equal the body, and to be present when the
/// request uses the stateless protocol.
pub fn check_mirrored_headers(
    headers: &HeaderMap,
    method: &str,
    params: &Map<String, Value>,
) -> Result<()> {
    let header = |name: &'static str| {
        single(headers, &HeaderName::from_static(name)).map_err(|error| mismatch(error.message))
    };
    let version = header("mcp-protocol-version")?;
    let body_version = body_version(params);
    let stateless =
        version == Some(super::STATELESS_VERSION) || body_version == Some(super::STATELESS_VERSION);
    if stateless && version != body_version {
        return Err(mismatch(
            "MCP-Protocol-Version does not match the version in the body",
        ));
    }
    match header("mcp-method")? {
        Some(value) if value != method => {
            return Err(mismatch("Mcp-Method does not match the body method"))
        }
        None if stateless => return Err(mismatch("Mcp-Method is required")),
        _ => {}
    }
    let name = match method {
        "tools/call" | "prompts/get" => params.get("name"),
        "resources/read" => params.get("uri"),
        _ => None,
    };
    let name = name.and_then(Value::as_str);
    match (header("mcp-name")?, name) {
        (Some(value), name) if Some(decode_header_value(value)?.as_str()) != name => {
            Err(mismatch("Mcp-Name does not match the body name"))
        }
        (None, Some(_)) if stateless => Err(mismatch("Mcp-Name is required")),
        _ => Ok(()),
    }
}

pub fn body_version(params: &Map<String, Value>) -> Option<&str> {
    params.get("_meta")?.get(super::META_VERSION)?.as_str()
}

/// `(header name, value)` for every argument annotated with `x-mcp-header`.
pub fn param_headers(schema: &Value, arguments: &Value) -> Result<Vec<(HeaderName, String)>> {
    let mut out: Vec<(HeaderName, String)> = Vec::new();
    collect(schema, Some(arguments), &mut out)?;
    Ok(out)
}

fn collect(
    schema: &Value,
    value: Option<&Value>,
    out: &mut Vec<(HeaderName, String)>,
) -> Result<()> {
    let properties = schema.get("properties").and_then(Value::as_object);
    for (name, rule) in properties.into_iter().flatten() {
        let item = value.and_then(|value| value.get(name));
        if let Some(label) = rule.get("x-mcp-header") {
            let header = label
                .as_str()
                .filter(|label| !label.is_empty())
                .and_then(|label| HeaderName::try_from(format!("mcp-param-{label}")).ok())
                .filter(|header| !out.iter().any(|(earlier, _)| earlier == header))
                .ok_or_else(|| Error::new("SCHEMA_VIOLATION", "invalid x-mcp-header"))?;
            let text = match item {
                None | Some(Value::Null) => None,
                Some(Value::String(text)) => Some(text.clone()),
                Some(Value::Bool(flag)) => Some(flag.to_string()),
                Some(Value::Number(number)) if !number.is_f64() => Some(number.to_string()),
                Some(_) => crate::fail!("SCHEMA_VIOLATION", "x-mcp-header needs a primitive"),
            };
            if let Some(text) = text {
                out.push((header, text));
            }
        }
        collect(rule, item, out)?;
    }
    Ok(())
}

/// Requires `Mcp-Param-*` headers and annotated arguments to agree exactly.
pub fn check_param_headers(headers: &HeaderMap, schema: &Value, arguments: &Value) -> Result<()> {
    let expected = param_headers(schema, arguments)?;
    for (name, value) in &expected {
        let found = single(headers, name).map_err(|error| mismatch(error.message))?;
        let found = found.map(decode_header_value).transpose()?;
        if found.as_deref() != Some(value) {
            return Err(mismatch(format!("{name} does not match the argument")));
        }
    }
    // An extra one may name an argument the body leaves out.
    let extra = headers
        .keys()
        .filter(|name| name.as_str().starts_with("mcp-param-"))
        .any(|name| !expected.iter().any(|(wanted, _)| wanted == name));
    if extra {
        return Err(mismatch("an Mcp-Param header matches no argument"));
    }
    Ok(())
}

/// The `data` of every complete Server-Sent Event in `buffer`.
pub fn sse_events(buffer: &[u8]) -> Vec<Vec<u8>> {
    let text = String::from_utf8_lossy(buffer).replace("\r\n", "\n");
    // Only a blank line completes an event; a trailing fragment is ignored.
    let Some(end) = text.rfind("\n\n") else {
        return Vec::new();
    };
    text[..end]
        .split("\n\n")
        .filter_map(|event| {
            let data: Vec<&str> = event
                .lines()
                .filter_map(|line| line.strip_prefix("data:"))
                .map(|data| data.strip_prefix(' ').unwrap_or(data))
                .collect();
            (!data.is_empty()).then(|| data.join("\n").into_bytes())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn headers(list: &[(&str, &str)]) -> HeaderMap {
        let mut out = HeaderMap::new();
        for (name, value) in list {
            let name = HeaderName::try_from(*name).unwrap();
            out.append(name, value.parse().unwrap());
        }
        out
    }

    fn params(version: Option<&str>) -> Map<String, Value> {
        let mut params = json!({"name": "delete_all"});
        if let Some(version) = version {
            params["_meta"] = json!({ super::super::META_VERSION: version });
        }
        params.as_object().unwrap().clone()
    }

    #[test]
    fn mirrored_headers_must_match_exactly() {
        let v = ("mcp-protocol-version", "2026-07-28");
        let m = ("mcp-method", "tools/call");
        let check = |list: &[(&str, &str)], version| {
            check_mirrored_headers(&headers(list), "tools/call", &params(version))
        };
        let modern = Some("2026-07-28");
        check(&[v, m, ("mcp-name", "delete_all")], modern).unwrap();
        check(&[v, m, ("mcp-name", "=?base64?ZGVsZXRlX2FsbA==?=")], modern).unwrap();
        check(&[], None).unwrap();
        for (list, version) in [
            (vec![v, m, ("mcp-name", "safe_read")], modern),
            (vec![v, m, ("mcp-name", "Delete_all")], modern),
            (vec![v, m, ("mcp-name", "=?base64?c2FmZV9yZWFk?=")], modern),
            (vec![v, m, ("mcp-name", "=?base64?!!?=")], modern),
            (
                vec![v, m, ("mcp-name", "delete_all"), ("mcp-name", "x")],
                modern,
            ),
            (
                vec![v, ("mcp-method", "tools/list"), ("mcp-name", "delete_all")],
                modern,
            ),
            (vec![v, m], modern),
            (vec![v, ("mcp-name", "delete_all")], modern),
            (vec![m, ("mcp-name", "delete_all")], modern),
            (vec![v, m, ("mcp-name", "delete_all")], None),
            // Without the stateless version, a header that is present must still match.
            (vec![("mcp-name", "safe_read")], None),
            (vec![("mcp-method", "tools/list")], None),
        ] {
            assert_eq!(
                check(&list, version).unwrap_err().code,
                "HEADER_MISMATCH",
                "{list:?}"
            );
        }
    }

    #[test]
    fn param_headers_must_match_both_ways() {
        let schema =
            json!({"properties": {"region": {"type": "string", "x-mcp-header": "Region"}}});
        let args = json!({"region": "eu"});
        check_param_headers(&headers(&[("mcp-param-region", "eu")]), &schema, &args).unwrap();
        for (list, args) in [
            (vec![("mcp-param-region", "us")], args.clone()),
            (vec![], args.clone()),
            (vec![("mcp-param-region", "eu")], json!({})),
            (
                vec![("mcp-param-region", "eu"), ("mcp-param-x", "1")],
                args.clone(),
            ),
        ] {
            assert!(
                check_param_headers(&headers(&list), &schema, &args).is_err(),
                "{list:?}"
            );
        }
    }

    #[test]
    fn upstream_urls_are_exact() {
        parse_url("https://mcp.example.com/mcp", false).unwrap();
        assert!(parse_url("http://127.0.0.1:9/mcp", true)
            .unwrap()
            .loopback
            .is_some());
        for (url, loopback) in [
            ("http://127.0.0.1:9/mcp", false),
            ("http://mcp.example.com/", true),
            ("http://10.0.0.1/", true),
            ("https://127.0.0.1/", true),
            ("https://user@example.com/", false),
            ("https://example.com/../x", false),
            ("https://localhost/", true),
            ("ftp://example.com/", false),
        ] {
            assert!(parse_url(url, loopback).is_err(), "{url}");
        }
    }

    #[test]
    fn sse_parses_only_complete_events() {
        let events =
            sse_events(b": hi\n\nevent: message\r\ndata: {\"a\":\r\ndata: 1}\r\n\r\ndata: par");
        assert_eq!(events, [b"{\"a\":\n1}".to_vec()]);
    }
}
