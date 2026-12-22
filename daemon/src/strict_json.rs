//! JSON parsing that refuses anything two parsers could read differently.
//!
//! Refused: duplicate keys at any depth (compared after unescaping), `-0`,
//! non-finite numbers, integers that would silently lose precision, excess depth,
//! trailing data, and invalid UTF-8. The caller reserialises the returned value;
//! the original bytes are never forwarded.

use std::cell::Cell;
use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use crate::error::{Error, Result};

pub const MAX_DEPTH: usize = 64;
/// 2^53: above this, an `f64` no longer identifies one integer.
const MAX_EXACT_FLOAT: f64 = 9_007_199_254_740_992.0;

pub fn parse(bytes: &[u8], max_bytes: usize) -> Result<Value> {
    if bytes.len() > max_bytes {
        return Err(Error::new(
            "BODY_TOO_LARGE",
            format!("JSON input exceeds {max_bytes} bytes"),
        ));
    }
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let duplicate = Cell::new(false);
    let strict = Strict {
        depth: 0,
        duplicate: &duplicate,
    };
    strict
        .deserialize(&mut de)
        .and_then(|value| de.end().map(|()| value))
        .map_err(|error| {
            // Named apart from a syntax error: it is a smuggling attempt, not a typo.
            let code = if duplicate.get() {
                "DUPLICATE_KEY"
            } else {
                "INVALID_JSON"
            };
            Error::new(code, error.to_string())
        })
}

struct Strict<'a> {
    depth: usize,
    duplicate: &'a Cell<bool>,
}

impl<'de> DeserializeSeed<'de> for Strict<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, de: D) -> std::result::Result<Value, D::Error> {
        if self.depth > MAX_DEPTH {
            return Err(D::Error::custom("nesting is too deep"));
        }
        de.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Strict<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("strict JSON")
    }

    fn visit_unit<E>(self) -> std::result::Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E>(self, value: bool) -> std::result::Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> std::result::Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_u64<E>(self, value: u64) -> std::result::Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_f64<E: serde::de::Error>(self, value: f64) -> std::result::Result<Value, E> {
        if value == 0.0 && value.is_sign_negative() {
            return Err(E::custom("negative zero is ambiguous"));
        }
        // serde_json also delivers integers wider than 64 bits here, rounded.
        if value.abs() >= MAX_EXACT_FLOAT {
            return Err(E::custom(
                "number is outside the exactly representable range",
            ));
        }
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("number is not finite"))
    }

    fn visit_str<E>(self, value: &str) -> std::result::Result<Value, E> {
        Ok(Value::String(value.to_string()))
    }

    fn visit_string<E>(self, value: String) -> std::result::Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(Strict {
            depth: self.depth + 1,
            duplicate: self.duplicate,
        })? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> std::result::Result<Value, A::Error> {
        let mut map = Map::new();
        while let Some(key) = access.next_key::<String>()? {
            if map.contains_key(&key) {
                self.duplicate.set(true);
                return Err(A::Error::custom("duplicate object key"));
            }
            let value = access.next_value_seed(Strict {
                depth: self.depth + 1,
                duplicate: self.duplicate,
            })?;
            map.insert(key, value);
        }
        Ok(Value::Object(map))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(text: &str) -> bool {
        parse(text.as_bytes(), 1 << 20).is_ok()
    }

    #[test]
    fn refuses_every_parser_differential() {
        for bad in [
            r#"{"amount":5,"amount":50000}"#,
            r#"{"a":{"b":[{"c":1,"c":2}]}}"#,
            r#"{"a":1,"\u0061":2}"#,
            r#"{"a":-0}"#,
            r#"{"a":-0.0}"#,
            r#"{"a":NaN}"#,
            r#"{"a":Infinity}"#,
            r#"{"a":1e999}"#,
            r#"{"a":18446744073709551616}"#,
            r#"{"a":-9223372036854775809}"#,
            r#"{"a":007}"#,
            r#"{"a":+1}"#,
            r#"{"a":1,}"#,
            r#"{"a":1} {"a":2}"#,
            r#"{"a":"\ud800"}"#,
            "\u{feff}{}",
            "{'a':1}",
            "{\"a\":1}\0",
            "/*x*/{}",
        ] {
            assert!(!ok(bad), "accepted {bad:?}");
        }
        assert!(parse(b"{\"a\":\"\xff\"}", 100).is_err());
        assert!(!ok(&("[".repeat(100) + &"]".repeat(100))));
        assert!(parse(b"[1,2,3]", 3).is_err());
    }

    #[test]
    fn accepts_and_preserves_ordinary_values() {
        let text = r#"{"a":[1,-2,0.5,18446744073709551615],"b":null,"c":"\u00e9"}"#;
        let value = parse(text.as_bytes(), 1 << 20).unwrap();
        assert_eq!(value["a"][3], u64::MAX);
        assert_eq!(value["c"], "é");
    }
}
