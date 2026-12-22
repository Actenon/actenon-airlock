//! The credential broker: exact routes, a pinned dialer, no redirects.

use std::sync::Arc;
use std::time::Duration;

use http::header::{
    HeaderMap, HeaderName, HeaderValue, ACCEPT, ACCEPT_ENCODING, CONNECTION, CONTENT_ENCODING,
    CONTENT_TYPE, HOST, USER_AGENT,
};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};

use crate::canonical::{sha256_hex, wire_bytes};
use crate::core::{cost_from, Call, Core, Denied, Progress, Scrub};
use crate::error::{Error, Result};
use crate::net::Stream;
use crate::policy::{Credential, Route};
use crate::scrub::{Hit, Scrubber};
use crate::strict_json;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// A request as the agent described it. Nothing here is trusted.
#[derive(Debug, Clone)]
pub struct Outbound {
    pub method: String,
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub query: Option<String>,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

/// Response headers the agent may see. Others can carry cookies or credentials.
const RESPONSE_HEADERS: [&str; 7] = [
    "content-type",
    "content-language",
    "etag",
    "last-modified",
    "retry-after",
    "request-id",
    "x-request-id",
];

impl Scrub for Reply {
    fn scrub(self, scrubber: &Scrubber) -> (Self, Vec<Hit>) {
        let (body, mut hits) = scrubber.scrub(&self.body);
        let mut headers = HeaderMap::new();
        for (name, value) in &self.headers {
            if !RESPONSE_HEADERS.contains(&name.as_str()) {
                continue;
            }
            let (value, found) = scrubber.scrub(value.as_bytes());
            hits.extend(found);
            if let Ok(value) = HeaderValue::from_bytes(&value) {
                headers.append(name, value);
            }
        }
        hits.sort();
        hits.dedup();
        let status = self.status;
        (
            Self {
                status,
                headers,
                body,
            },
            hits,
        )
    }
}

/// Accepts only paths that every server would read the same way.
pub fn check_path(path: &str) -> Result<()> {
    let bad = |why: &str| Err(Error::new("PATH_NOT_NORMALISED", format!("path {why}")));
    if !path.starts_with('/') {
        return bad("must start with '/'");
    }
    // `%` covers %2f, %5c, %00, %2e and every double encoding at once.
    if let Some(ch) = path
        .chars()
        .find(|ch| !ch.is_ascii_alphanumeric() && !"/-._~:,+=!$'()*".contains(*ch))
    {
        return bad(&format!("contains the forbidden character {ch:?}"));
    }
    let mut parts = path.split('/').skip(1).peekable();
    while let Some(part) = parts.next() {
        if part == "." || part == ".." || (part.is_empty() && parts.peek().is_some()) {
            return bad("contains an empty or dot segment");
        }
    }
    Ok(())
}

fn path_matches(template: &str, path: &str) -> bool {
    let (mut want, mut have) = (template.split('/'), path.split('/'));
    loop {
        match (want.next(), have.next()) {
            (None, None) => return true,
            (Some(want), Some(have)) => {
                let placeholder = want.starts_with('{') && want.ends_with('}');
                if (placeholder && have.is_empty()) || (!placeholder && want != have) {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

/// Checks a query string or form body and returns its decoded pairs.
fn pairs(raw: &str) -> Result<Vec<(String, String)>> {
    let bad = || Error::new("INVALID_QUERY", "query or form data is malformed");
    let decode = |text: &str| -> Result<String> {
        let bytes = text.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut at = 0;
        while at < bytes.len() {
            match bytes[at] {
                b'%' => {
                    let digits = text.get(at + 1..at + 3).ok_or_else(bad)?;
                    let byte = u8::from_str_radix(digits, 16).map_err(|_| bad())?;
                    // `from_str_radix` accepts a leading '+'.
                    if digits.starts_with('+') || byte == 0 {
                        return Err(bad());
                    }
                    out.push(byte);
                    at += 3;
                }
                b'+' => {
                    out.push(b' ');
                    at += 1;
                }
                byte if (0x21..0x7f).contains(&byte) && !b"#\"<>\\^`{|}".contains(&byte) => {
                    out.push(byte);
                    at += 1;
                }
                _ => return Err(bad()),
            }
        }
        String::from_utf8(out).map_err(|_| bad())
    };
    raw.split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            // Some servers also split on ';'.
            if pair.contains(';') {
                return Err(bad());
            }
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            Ok((decode(key)?, decode(value)?))
        })
        .collect()
}

struct Prepared<'a> {
    route: &'a Route,
    body: Vec<u8>,
    cost: u64,
}

fn prepare<'a>(core: &'a Core, request: &Outbound) -> Result<Prepared<'a>> {
    check_path(&request.path)?;
    let query = pairs(request.query.as_deref().unwrap_or(""))?;
    let route = core
        .policy
        .routes
        .iter()
        .find(|route| {
            let port = route.port.unwrap_or(if route.plaintext { 80 } else { 443 });
            route.method == request.method
                && route.host == request.host
                && port == request.port
                && route.plaintext != request.tls
                && path_matches(&route.path, &request.path)
        })
        .ok_or_else(|| Error::new("NO_ROUTE", "no policy route allows this request"))?;
    for (index, (key, _)) in query.iter().enumerate() {
        if !route.query.contains(key) {
            crate::fail!("QUERY_DENIED", "query parameter '{key}' is not allowed");
        }
        if query[..index].iter().any(|(earlier, _)| earlier == key) {
            crate::fail!("QUERY_DENIED", "query parameter '{key}' is repeated");
        }
    }
    if request.body.len() > route.max_request_bytes {
        crate::fail!("BODY_TOO_LARGE", "request body exceeds the route limit");
    }
    core.check_no_secret(&request.body)?;
    core.check_no_secret(request.path.as_bytes())?;
    core.check_no_secret(request.query.as_deref().unwrap_or("").as_bytes())?;

    let content_type = single(&request.headers, &CONTENT_TYPE)?.unwrap_or("");
    let media = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let is_json = media == "application/json" || media.ends_with("+json");
    let mut cost = 0;
    let body = if is_json && !request.body.is_empty() {
        let value = strict_json::parse(&request.body, route.max_request_bytes)?;
        if let Some(field) = &route.charge.cost_field {
            cost = cost_from(value.get(field), field)?;
        }
        wire_bytes(&value)
    } else {
        if let Some(field) = &route.charge.cost_field {
            if media != "application/x-www-form-urlencoded" {
                crate::fail!("INVALID_COST", "this route needs a JSON or form body");
            }
            let text = std::str::from_utf8(&request.body)
                .map_err(|_| Error::new("INVALID_COST", "form body is not UTF-8"))?;
            let form = pairs(text)?;
            let mut found = form.iter().filter(|(key, _)| key == field);
            let value = match (found.next(), found.next()) {
                (Some((_, value)), None) => strict_json::parse(value.as_bytes(), 32).ok(),
                _ => None,
            };
            cost = cost_from(value.as_ref(), field)?;
        }
        request.body.clone()
    };
    Ok(Prepared { route, body, cost })
}

/// Repeated headers are read differently by different servers.
pub fn single<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Result<Option<&'a str>> {
    let mut values = headers.get_all(name).iter();
    let first = values.next();
    if values.next().is_some() {
        crate::fail!("DUPLICATE_HEADER", "header '{name}' appears more than once");
    }
    first
        .map(|value| {
            value
                .to_str()
                .map_err(|_| Error::new("INVALID_HEADER", format!("header '{name}' is not ASCII")))
        })
        .transpose()
}

pub fn credential_header(
    core: &Core,
    credential: &Credential,
) -> Result<(HeaderName, HeaderValue)> {
    let bad = |_| Error::new("INVALID_CREDENTIAL", "credential does not fit in a header");
    let name = HeaderName::from_bytes(credential.header.as_bytes())
        .map_err(|_| Error::new("INVALID_CREDENTIAL", "invalid header name"))?;
    let secret = core.vault.get(&credential.secret)?;
    let text = zeroize::Zeroizing::new(format!("{}{secret}", credential.prefix));
    let mut value = HeaderValue::from_str(&text).map_err(bad)?;
    value.set_sensitive(true);
    Ok((name, value))
}

pub fn host_header(host: &str, port: u16, tls: bool) -> String {
    if port == if tls { 443 } else { 80 } {
        host.to_string()
    } else {
        format!("{host}:{port}")
    }
}

/// Brokers one agent request to one policy route.
pub async fn broker(
    core: &Arc<Core>,
    request: Outbound,
) -> std::result::Result<(Reply, String), Denied> {
    let action = format!("http.{}", request.method.to_ascii_lowercase());
    let scheme = if request.tls { "https" } else { "http" };
    let target = format!(
        "{scheme}://{}{}",
        host_header(&request.host, request.port, request.tls),
        request.path
    );
    let detail = json!({
        "request_bytes": request.body.len(),
        "request_sha256": sha256_hex(&request.body),
    });
    if let Err(error) = core.brake.check() {
        return Err(core.deny(&action, &target, error, detail));
    }
    let (prepared, headers) = match prepare(core, &request).and_then(|prepared| {
        let headers = headers(core, prepared.route, &request)?;
        Ok((prepared, headers))
    }) {
        Ok(ready) => ready,
        Err(error) => return Err(core.deny(&action, &target, error, detail)),
    };
    let route = prepared.route;
    let mut detail = detail;
    detail["route"] = route.name.clone().into();
    let call = Call {
        action,
        target,
        charge: &route.charge,
        variable_cost: prepared.cost,
        credential_released: route.credential.is_some(),
        timeout: Duration::from_millis(route.timeout_ms),
        detail,
    };
    let connector = core.connector.clone();
    let uri = match &request.query {
        Some(query) if !query.is_empty() => format!("{}?{query}", request.path),
        _ => request.path.clone(),
    };
    let (body, max) = (prepared.body, route.max_response_bytes);
    core.execute(call, move |progress| async move {
        let stream = connector
            .connect(&request.host, request.port, request.tls, CONNECT_TIMEOUT)
            .await?;
        let method = Method::from_bytes(request.method.as_bytes())
            .map_err(|_| Error::new("INVALID_REQUEST", "invalid method"))?;
        exchange(
            stream,
            method,
            &uri,
            headers,
            body,
            max,
            &progress,
            |_, _| false,
        )
        .await
    })
    .await
}

fn headers(core: &Core, route: &Route, request: &Outbound) -> Result<HeaderMap> {
    let mut out = HeaderMap::new();
    let extra = route.headers.iter().map(String::as_str);
    for name in ["accept", "content-type", "user-agent"]
        .into_iter()
        .chain(extra)
    {
        let name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| Error::new("INVALID_POLICY", "invalid header name"))?;
        if let Some(value) = single(&request.headers, &name)? {
            core.check_no_secret(value.as_bytes())?;
            let value = HeaderValue::from_str(value)
                .map_err(|_| Error::new("INVALID_HEADER", "invalid header value"))?;
            out.insert(name, value);
        }
    }
    let host = host_header(&request.host, request.port, request.tls);
    let host =
        HeaderValue::from_str(&host).map_err(|_| Error::new("INVALID_REQUEST", "invalid host"))?;
    out.insert(HOST, host);
    // Last, so nothing the agent or `headers` supplied can replace it.
    if let Some(credential) = &route.credential {
        let (name, value) = credential_header(core, credential)?;
        out.insert(name, value);
    }
    Ok(out)
}

/// One HTTP/1.1 exchange on a dedicated connection.
///
/// The connection is driven inside this future, not a detached task, so dropping
/// the future closes the socket. `complete` can end a streamed body early.
#[allow(clippy::too_many_arguments)]
pub async fn exchange(
    stream: Box<dyn Stream>,
    method: Method,
    uri: &str,
    mut headers: HeaderMap,
    body: Vec<u8>,
    max_response: usize,
    progress: &Progress,
    mut complete: impl FnMut(&HeaderMap, &[u8]) -> bool,
) -> Result<Reply> {
    let transport = |error: hyper::Error| Error::new("UPSTREAM_ERROR", error.to_string());
    // A compressed body would hide a reflected secret from the scrubber.
    headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
    headers.insert(CONNECTION, HeaderValue::from_static("close"));
    headers
        .entry(ACCEPT)
        .or_insert(HeaderValue::from_static("*/*"));
    headers
        .entry(USER_AGENT)
        .or_insert(HeaderValue::from_static("airlockd"));
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .body(Full::new(Bytes::from(body)))
        .map_err(|error| Error::new("INVALID_REQUEST", error.to_string()))?;
    *request.headers_mut() = headers;

    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(transport)?;
    let work = async {
        progress.dispatched();
        let response = sender.send_request(request).await.map_err(transport)?;
        let (parts, mut incoming) = response.into_parts();
        if parts.status.is_redirection() {
            progress.answered();
            crate::fail!(
                "REDIRECT_BLOCKED",
                "the upstream answered {} and redirects are never followed",
                parts.status.as_u16()
            );
        }
        let encoded = parts
            .headers
            .get_all(CONTENT_ENCODING)
            .iter()
            .any(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"));
        if encoded {
            progress.answered();
            crate::fail!(
                "ENCODED_RESPONSE",
                "the upstream compressed its response, so it cannot be scrubbed"
            );
        }
        let mut body = Vec::new();
        while let Some(frame) = incoming.frame().await {
            // Trailers are dropped: they are not scrubbed and nothing needs them.
            if let Ok(data) = frame.map_err(transport)?.into_data() {
                if body.len() + data.len() > max_response {
                    progress.answered();
                    crate::fail!("BODY_TOO_LARGE", "the response exceeds the size limit");
                }
                body.extend_from_slice(&data);
                if complete(&parts.headers, &body) {
                    break;
                }
            }
        }
        progress.answered();
        Ok(Reply {
            status: parts.status,
            headers: parts.headers,
            body,
        })
    };
    tokio::pin!(work, connection);
    let mut open = true;
    loop {
        tokio::select! {
            biased;
            result = &mut work => return result,
            _ = &mut connection, if open => open = false,
        }
    }
}

/// The body of a refusal, in the shape agents already handle for API errors.
pub fn denial_body(denied: &Denied) -> Value {
    json!({
        "error": {
            "type": "airlock_denied",
            "code": denied.error.code,
            "message": denied.error.message,
            "receipt_id": denied.receipt_id,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ambiguous_paths_are_refused() {
        for path in [
            "",
            "v1",
            "/a/../b",
            "/a/./b",
            "/a//b",
            "/a%2fb",
            "/a%2Fb",
            "/a%5cb",
            "/a\\b",
            "/a@b",
            "/a\0b",
            "/a%00",
            "/a?b",
            "/a#b",
            "/a;b",
            "/a b",
            "/é",
            "/..",
            "/%2e%2e/x",
            "//x",
        ] {
            assert!(check_path(path).is_err(), "{path:?}");
        }
        for path in [
            "/",
            "/v1/charges",
            "/v1/x/",
            "/v1/models/gpt-5:run",
            "/a.b/c~d_e",
        ] {
            check_path(path).unwrap();
        }
    }

    #[test]
    fn templates_match_whole_segments() {
        assert!(path_matches("/v1/c/{id}/x", "/v1/c/cus_1/x"));
        for path in [
            "/v1/c//x",
            "/v1/c/a/b/x",
            "/v1/c/a/x/",
            "/v1/c/a",
            "/v1/d/a/x",
        ] {
            assert!(!path_matches("/v1/c/{id}/x", path), "{path}");
        }
    }

    #[test]
    fn form_and_query_pairs_are_strict() {
        assert_eq!(pairs("a=1&b=%20x+y").unwrap()[1].1, " x y");
        for raw in [
            "a=%0", "a=%zz", "a=%+1", "a=%00", "a=1;b=2", "a=\u{1}", "a=%ff",
        ] {
            assert!(pairs(raw).is_err(), "{raw}");
        }
    }
}
