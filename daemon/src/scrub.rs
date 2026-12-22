//! Removes vault secrets from anything on its way to the agent or the ledger.
//!
//! Matching is decode-aware: at each position the scanner reads one *logical*
//! byte, which may be a literal, `%41` (at any nesting, `%2541`), `\u0041`,
//! `\x41`, a JSON escape, or an HTML entity. Raw, hex and Base64 needles are all
//! compared through that reader, so stacked encodings such as URL-encoded Base64
//! or partially percent-encoded text are caught by the same code.

use std::sync::OnceLock;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use regex::Regex;
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

pub const MARKER: &str = "[REDACTED_BY_AIRLOCK]";
/// Shorter values would match ordinary text and corrupt responses.
pub const MIN_SECRET_LEN: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hit {
    pub secret: String,
    pub encoding: &'static str,
}

struct Needle {
    kind: Kind,
    bytes: Zeroizing<Vec<u8>>,
    /// Base64 characters before the needle that also carry secret bits.
    lead: usize,
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Raw,
    Hex,
    Base64,
}

struct Secret {
    name: String,
    needles: Vec<Needle>,
}

#[derive(Default)]
pub struct Scrubber {
    secrets: Vec<Secret>,
}

impl Scrubber {
    pub fn new<'a>(secrets: impl IntoIterator<Item = (&'a str, &'a str)>) -> Result<Self> {
        let mut out = Vec::new();
        for (name, value) in secrets {
            let printable = value.bytes().all(|byte| (0x21..0x7f).contains(&byte));
            if value.len() < MIN_SECRET_LEN || !printable {
                return Err(Error::new(
                    "UNSCRUBBABLE_SECRET",
                    format!(
                        "secret '{name}' must be at least {MIN_SECRET_LEN} printable ASCII \
                         characters without spaces, or it cannot be scrubbed reliably"
                    ),
                ));
            }
            out.push(Secret {
                name: name.to_string(),
                needles: needles(value.as_bytes()),
            });
        }
        Ok(Self { secrets: out })
    }

    pub fn is_empty(&self) -> bool {
        self.secrets.is_empty()
    }

    pub fn scrub(&self, input: &[u8]) -> (Vec<u8>, Vec<Hit>) {
        let mut hits = Vec::new();
        if self.secrets.is_empty() {
            return (input.to_vec(), hits);
        }
        let mut out = Vec::with_capacity(input.len());
        let mut at = 0;
        while at < input.len() {
            match self.match_at(input, at) {
                Some((end, lead, hit)) => {
                    // Neighbouring Base64 characters share bits with the secret.
                    for _ in 0..lead {
                        if out.last().is_some_and(|byte| is_base64(*byte)) {
                            out.pop();
                        }
                    }
                    out.extend_from_slice(MARKER.as_bytes());
                    if !hits.contains(&hit) {
                        hits.push(hit);
                    }
                    at = end;
                }
                None => {
                    out.push(input[at]);
                    at += 1;
                }
            }
        }
        (out, hits)
    }

    fn match_at(&self, input: &[u8], at: usize) -> Option<(usize, usize, Hit)> {
        for secret in &self.secrets {
            for needle in &secret.needles {
                if let Some((mut end, encoded)) = match_needle(input, at, needle) {
                    if needle.kind == Kind::Base64 {
                        // At most one trailing character carries secret bits.
                        if input.get(end).is_some_and(|byte| is_base64(*byte)) {
                            end += 1;
                        }
                        while input.get(end) == Some(&b'=') {
                            end += 1;
                        }
                    }
                    let encoding = match (needle.kind, encoded) {
                        (Kind::Raw, false) => "raw",
                        (Kind::Raw, true) => "escaped",
                        (Kind::Hex, _) => "hex",
                        (Kind::Base64, _) => "base64",
                    };
                    let hit = Hit {
                        secret: secret.name.clone(),
                        encoding,
                    };
                    return Some((end, needle.lead, hit));
                }
            }
        }
        None
    }

    pub fn scrub_text(&self, input: &str) -> (String, Vec<Hit>) {
        let (bytes, hits) = self.scrub(input.as_bytes());
        // Matches start and end on ASCII, so the remainder is still UTF-8.
        (String::from_utf8_lossy(&bytes).into_owned(), hits)
    }

    /// Scrubs strings, object keys, and numbers whose digits spell a secret.
    pub fn scrub_value(&self, value: Value, hits: &mut Vec<Hit>) -> Value {
        let mut clean = |text: &str| {
            let (text, found) = self.scrub_text(text);
            for hit in found {
                if !hits.contains(&hit) {
                    hits.push(hit);
                }
            }
            text
        };
        match value {
            Value::String(text) => Value::String(clean(&text)),
            Value::Number(number) => {
                let text = number.to_string();
                let cleaned = clean(&text);
                if cleaned == text {
                    Value::Number(number)
                } else {
                    Value::String(cleaned)
                }
            }
            Value::Array(items) => Value::Array(
                items
                    .into_iter()
                    .map(|item| self.scrub_value(item, hits))
                    .collect(),
            ),
            Value::Object(map) => {
                let mut out = Map::new();
                for (key, item) in map {
                    let (key, found) = self.scrub_text(&key);
                    hits.extend(found);
                    out.insert(key, self.scrub_value(item, hits));
                }
                Value::Object(out)
            }
            other => other,
        }
    }
}

fn needles(secret: &[u8]) -> Vec<Needle> {
    let hex = Zeroizing::new(crate::state::hex(secret).into_bytes());
    let mut out = vec![
        Needle {
            kind: Kind::Raw,
            bytes: Zeroizing::new(secret.to_vec()),
            lead: 0,
        },
        Needle {
            kind: Kind::Hex,
            bytes: hex,
            lead: 0,
        },
    ];
    // A secret inside a larger encoded blob starts at one of three alignments.
    for offset in 0..3usize {
        let mut padded = Zeroizing::new(vec![0u8; offset]);
        padded.extend_from_slice(secret);
        let encoded = Zeroizing::new(URL_SAFE_NO_PAD.encode(padded.as_slice()).into_bytes());
        let lead = [0, 2, 3][offset];
        let tail = usize::from(padded.len() % 3 != 0);
        out.push(Needle {
            kind: Kind::Base64,
            bytes: Zeroizing::new(encoded[lead..encoded.len() - tail].to_vec()),
            lead,
        });
    }
    out
}

fn is_base64(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'-' | b'_')
}

fn same(kind: Kind, found: u8, wanted: u8) -> bool {
    match kind {
        Kind::Raw => found == wanted,
        Kind::Hex => found.eq_ignore_ascii_case(&wanted),
        Kind::Base64 => {
            let url_safe = match found {
                b'+' => b'-',
                b'/' => b'_',
                other => other,
            };
            url_safe == wanted
        }
    }
}

/// Returns the end of the match and whether any escape was used.
fn match_needle(input: &[u8], start: usize, needle: &Needle) -> Option<(usize, bool)> {
    let mut at = start;
    let mut encoded = false;
    for (index, wanted) in needle.bytes.iter().enumerate() {
        // MIME Base64 is wrapped, and hex dumps are often separated.
        if index > 0 {
            loop {
                let gap = match (needle.kind, input.get(at)?) {
                    (Kind::Base64, b'\r' | b'\n') => 1,
                    (Kind::Base64, b'\\') if matches!(input.get(at + 1), Some(b'r' | b'n')) => 2,
                    (Kind::Hex, b':' | b' ' | b'-') if index % 2 == 0 => 1,
                    _ => break,
                };
                at += gap;
            }
        }
        let literal = *input.get(at)?;
        let escaped = match literal {
            b'%' => decode_percent(input, at, |byte| same(needle.kind, byte, *wanted)),
            b'\\' | b'&' => decode_escape(input, at)
                .filter(|(byte, _)| same(needle.kind, *byte, *wanted))
                .map(|(_, len)| len),
            _ => None,
        };
        match escaped {
            Some(len) => {
                at += len;
                encoded = true;
            }
            _ if same(needle.kind, literal, *wanted) => at += 1,
            _ => return None,
        }
    }
    Some((at, encoded))
}

fn hex_pair(input: &[u8], at: usize) -> Option<u8> {
    let high = (*input.get(at)? as char).to_digit(16)?;
    let low = (*input.get(at + 1)? as char).to_digit(16)?;
    u8::try_from(high * 16 + low).ok()
}

/// `%2541` is a doubly encoded `A` or a singly encoded `%` followed by `41`.
/// Tries every layer and returns the length of the first acceptable reading.
fn decode_percent(input: &[u8], at: usize, accept: impl Fn(u8) -> bool) -> Option<usize> {
    let mut end = at + 1;
    loop {
        let byte = hex_pair(input, end)?;
        end += 2;
        if accept(byte) {
            return Some(end - at);
        }
        if byte != b'%' {
            return None;
        }
    }
}

/// Decodes one JSON, C or HTML escape, returning the byte and its length.
fn decode_escape(input: &[u8], at: usize) -> Option<(u8, usize)> {
    match *input.get(at)? {
        b'\\' => match *input.get(at + 1)? {
            b'u' if hex_pair(input, at + 2) == Some(0) => Some((hex_pair(input, at + 4)?, 6)),
            b'x' => Some((hex_pair(input, at + 2)?, 4)),
            byte @ (b'/' | b'"' | b'\\' | b'\'') => Some((byte, 2)),
            _ => None,
        },
        b'&' => {
            let tail = &input[at + 1..input.len().min(at + 10)];
            let end = tail.iter().position(|byte| *byte == b';')?;
            let body = std::str::from_utf8(&tail[..end]).ok()?;
            let byte = match body {
                "amp" => b'&',
                "lt" => b'<',
                "gt" => b'>',
                "quot" => b'"',
                "apos" => b'\'',
                _ => {
                    let number = body.strip_prefix('#')?;
                    match number.strip_prefix(['x', 'X']) {
                        Some(digits) => u8::from_str_radix(digits, 16).ok()?,
                        None => number.parse().ok()?,
                    }
                }
            };
            Some((byte, end + 2))
        }
        _ => None,
    }
}

/// Well-known credential shapes, for secrets that are *not* in the vault.
fn patterns() -> &'static [(&'static str, Regex)] {
    static PATTERNS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        [
            (
                "private-key",
                r"-----BEGIN [A-Z ]*PRIVATE KEY-----[^-]*(?:-----END [A-Z ]*PRIVATE KEY-----)?",
            ),
            ("aws-access-key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
            (
                "github-token",
                r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})",
            ),
            ("stripe-key", r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{10,}"),
            ("api-key", r"\bsk-[A-Za-z0-9_-]{20,}"),
            ("slack-token", r"\bxox[abeoprs]-[A-Za-z0-9-]{10,}"),
            ("google-api-key", r"\bAIza[0-9A-Za-z_-]{35}"),
            (
                "jwt",
                r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
            ),
            ("bearer-token", r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]{20,}=*"),
            ("url-password", r"://[^/\s:@]+:[^/\s:@]+@"),
        ]
        .into_iter()
        // The patterns are constants covered by a unit test, so none is dropped.
        .filter_map(|(name, pattern)| Some((name, Regex::new(pattern).ok()?)))
        .collect()
    })
}

/// Replaces credential-shaped text, returning the kinds found.
pub fn redact_patterns(text: &str) -> (String, Vec<&'static str>) {
    let mut out = text.to_string();
    let mut kinds = Vec::new();
    for (name, pattern) in patterns() {
        if pattern.is_match(&out) {
            kinds.push(*name);
            let replacement = format!("[REDACTED:{name}]");
            out = pattern
                .replace_all(&out, regex::NoExpand(&replacement))
                .into_owned();
        }
    }
    (out, kinds)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE};

    const SECRET: &str = "sk+live/9f$Qz~7Xw=Kp";

    fn scrubber() -> Scrubber {
        Scrubber::new([("k", SECRET)]).unwrap()
    }

    fn assert_clean(body: &str) {
        let (out, hits) = scrubber().scrub_text(body);
        assert!(!hits.is_empty(), "missed: {body}");
        assert!(out.contains(MARKER), "{out}");
        assert!(!out.contains(SECRET), "{out}");
    }

    #[test]
    fn all_patterns_compile() {
        assert_eq!(patterns().len(), 10);
    }

    #[test]
    fn finds_every_supported_encoding() {
        let percent: String = SECRET.bytes().map(|b| format!("%{b:02X}")).collect();
        let double = percent.replace('%', "%25");
        let partial = SECRET
            .replace('+', "%2b")
            .replace('/', "%2F")
            .replace('=', "%3D");
        let unicode: String = SECRET.bytes().map(|b| format!("\\u{:04x}", b)).collect();
        let entity: String = SECRET.bytes().map(|b| format!("&#{b};")).collect();
        let hex = crate::state::hex(SECRET.as_bytes());
        let hex_colons: Vec<String> = SECRET.bytes().map(|b| format!("{b:02X}")).collect();
        for body in [
            SECRET.to_string(),
            percent,
            double,
            partial,
            unicode,
            entity,
            hex.clone(),
            hex.to_uppercase(),
            hex_colons.join(":"),
            STANDARD.encode(SECRET),
            URL_SAFE.encode(SECRET),
            STANDARD
                .encode(SECRET)
                .replace('+', "%2B")
                .replace('/', "%2F"),
            SECRET.replace('/', "\\/"),
        ] {
            assert_clean(&format!("prefix {body} suffix"));
            assert_clean(&body);
        }
    }

    #[test]
    fn finds_base64_at_every_alignment_without_leaking_edges() {
        for prefix in ["", "a", "ab", "abc", "Authorization: Bearer "] {
            for suffix in ["", "z", "zz", "\r\n"] {
                let blob = STANDARD.encode(format!("{prefix}{SECRET}{suffix}"));
                let (out, hits) = scrubber().scrub_text(&blob);
                assert_eq!(hits.len(), 1, "{prefix:?} {suffix:?}");
                let rest: String = out.replace(MARKER, "");
                assert!(rest.len() <= (prefix.len() + suffix.len()) * 4 / 3 + 4);
            }
        }
        let wrapped = STANDARD.encode(SECRET);
        assert_clean(&format!("{}\r\n{}", &wrapped[..10], &wrapped[10..]));
    }

    #[test]
    fn values_keys_and_numbers_are_scrubbed() {
        let scrubber = Scrubber::new([("pin", "1234567890")]).unwrap();
        let mut hits = Vec::new();
        let out = scrubber.scrub_value(
            serde_json::json!({"1234567890": [1234567890, "x1234567890y"], "ok": 5}),
            &mut hits,
        );
        assert!(!out.to_string().contains("1234567890"), "{out}");
        assert_eq!(out["ok"], 5);
    }

    #[test]
    fn ordinary_text_is_untouched() {
        let text = "100% of \\users & <tags> %zz &amp; &#300; \\u12";
        let (out, hits) = scrubber().scrub_text(text);
        assert_eq!((out.as_str(), hits.len()), (text, 0));
    }

    #[test]
    fn short_secrets_are_refused() {
        assert!(Scrubber::new([("k", "short")]).is_err());
        assert!(Scrubber::new([("k", "has a space in it")]).is_err());
    }

    #[test]
    fn known_credential_shapes_are_redacted() {
        let (out, kinds) =
            redact_patterns("k=ghp_abcdefghijklmnopqrstuvwxyz0123 AKIAABCDEFGHIJKLMNOP");
        assert_eq!(kinds, ["aws-access-key", "github-token"]);
        assert!(!out.contains("ghp_") && !out.contains("AKIA"));
    }
}
