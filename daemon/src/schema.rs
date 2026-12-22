//! Strict validation of tool arguments against a pinned JSON Schema.
//!
//! Unknown fields are refused whether or not the schema says
//! `additionalProperties: false`. A keyword this module does not implement makes
//! the call fail; ignoring it would mean validating less than the schema claims.

use std::collections::BTreeSet;

use regex::Regex;
use serde_json::{Map, Value};

use crate::error::{Error, Result};

/// Keywords that never affect validity.
const ANNOTATIONS: &[&str] = &[
    "$schema",
    "$id",
    "$comment",
    "$defs",
    "definitions",
    "title",
    "description",
    "default",
    "examples",
    "example",
    "deprecated",
    "readOnly",
    "writeOnly",
    "format",
    "contentMediaType",
    "contentEncoding",
    "x-mcp-header",
];
const MAX_DEPTH: usize = 48;

fn invalid(path: &str, message: impl std::fmt::Display) -> Error {
    let path = if path.is_empty() { "arguments" } else { path };
    Error::new("SCHEMA_VIOLATION", format!("{path}: {message}"))
}

pub struct Validator<'a> {
    root: &'a Value,
    /// Policy override for tools that genuinely take open-ended objects.
    allow_unknown: bool,
}

impl<'a> Validator<'a> {
    pub fn new(root: &'a Value, allow_unknown: bool) -> Self {
        Self {
            root,
            allow_unknown,
        }
    }

    pub fn check(&self, arguments: &Value) -> Result<()> {
        if !arguments.is_object() {
            return Err(invalid("", "must be an object"));
        }
        self.value(self.root, arguments, "", 0)?;
        self.unknown_fields(self.root, arguments, "")
    }

    fn resolve(&self, reference: &str) -> Result<&'a Value> {
        reference
            .strip_prefix('#')
            .and_then(|pointer| self.root.pointer(pointer))
            .ok_or_else(|| invalid("schema", format!("cannot resolve $ref '{reference}'")))
    }

    fn value(&self, schema: &'a Value, value: &Value, path: &str, depth: usize) -> Result<()> {
        if depth > MAX_DEPTH {
            return Err(invalid(path, "schema nesting is too deep"));
        }
        let schema = match schema {
            Value::Bool(true) => return Ok(()),
            Value::Bool(false) => return Err(invalid(path, "no value is allowed here")),
            Value::Object(schema) => schema,
            _ => return Err(invalid(path, "schema is malformed")),
        };
        for (keyword, rule) in schema {
            self.keyword(schema, keyword, rule, value, path, depth)?;
        }
        Ok(())
    }

    fn keyword(
        &self,
        schema: &'a Map<String, Value>,
        keyword: &str,
        rule: &'a Value,
        value: &Value,
        path: &str,
        depth: usize,
    ) -> Result<()> {
        let malformed = || invalid(path, format!("schema keyword '{keyword}' is malformed"));
        let size = || {
            rule.as_u64()
                .and_then(|size| usize::try_from(size).ok())
                .ok_or_else(malformed)
        };
        let schemas = || rule.as_array().ok_or_else(malformed);
        let matching = |rules: &'a Vec<Value>| {
            rules
                .iter()
                .filter(|rule| self.value(rule, value, path, depth + 1).is_ok())
                .count()
        };
        let ensure = |ok: bool, message: &str| {
            if ok {
                Ok(())
            } else {
                Err(invalid(path, message))
            }
        };
        match keyword {
            "type" => {
                let names: Vec<&str> = match rule {
                    Value::String(name) => vec![name],
                    Value::Array(names) => names.iter().filter_map(Value::as_str).collect(),
                    _ => return Err(malformed()),
                };
                ensure(
                    names.iter().any(|name| is_type(name, value)),
                    &format!("expected {}", names.join(" or ")),
                )
            }
            "enum" => ensure(schemas()?.contains(value), "value is not in the enum"),
            "const" => ensure(rule == value, "value does not equal the constant"),
            "$ref" => {
                let target = self.resolve(rule.as_str().ok_or_else(malformed)?)?;
                self.value(target, value, path, depth + 1)
            }
            "allOf" => {
                for rule in schemas()? {
                    self.value(rule, value, path, depth + 1)?;
                }
                Ok(())
            }
            "anyOf" => ensure(matching(schemas()?) > 0, "no anyOf branch matches"),
            "oneOf" => ensure(matching(schemas()?) == 1, "oneOf needs exactly one match"),
            "not" => ensure(
                self.value(rule, value, path, depth + 1).is_err(),
                "value matches a forbidden schema",
            ),
            "properties" => {
                let rules = rule.as_object().ok_or_else(malformed)?;
                for (name, item) in value.as_object().into_iter().flatten() {
                    if let Some(rule) = rules.get(name) {
                        self.value(rule, item, &format!("{path}/{name}"), depth + 1)?;
                    }
                }
                Ok(())
            }
            "required" => {
                for name in schemas()? {
                    let name = name.as_str().ok_or_else(malformed)?;
                    if value.is_object() && value.get(name).is_none() {
                        return Err(invalid(path, format!("missing required field '{name}'")));
                    }
                }
                Ok(())
            }
            "additionalProperties" => {
                let known = schema.get("properties").and_then(Value::as_object);
                for (name, item) in value.as_object().into_iter().flatten() {
                    if known.is_none_or(|known| !known.contains_key(name)) {
                        self.value(rule, item, &format!("{path}/{name}"), depth + 1)?;
                    }
                }
                Ok(())
            }
            "items" => {
                for (index, item) in value.as_array().into_iter().flatten().enumerate() {
                    self.value(rule, item, &format!("{path}/{index}"), depth + 1)?;
                }
                Ok(())
            }
            "minItems" | "maxItems" => {
                let limit = size()?;
                let ok = value
                    .as_array()
                    .is_none_or(|items| in_bound(keyword, items.len(), limit));
                ensure(ok, "wrong number of items")
            }
            "uniqueItems" => {
                let unique = value.as_array().is_none_or(|items| {
                    let seen: BTreeSet<Vec<u8>> =
                        items.iter().map(crate::canonical::wire_bytes).collect();
                    seen.len() == items.len()
                });
                ensure(
                    unique || rule == &Value::Bool(false),
                    "items are not unique",
                )
            }
            "minProperties" | "maxProperties" => {
                let limit = size()?;
                let ok = value
                    .as_object()
                    .is_none_or(|map| in_bound(keyword, map.len(), limit));
                ensure(ok, "wrong number of fields")
            }
            "minLength" | "maxLength" => {
                let limit = size()?;
                let ok = value
                    .as_str()
                    .is_none_or(|text| in_bound(keyword, text.chars().count(), limit));
                ensure(ok, "string has the wrong length")
            }
            "pattern" => {
                let pattern = Regex::new(rule.as_str().ok_or_else(malformed)?)
                    .map_err(|_| invalid(path, "schema pattern is not supported"))?;
                ensure(
                    value.as_str().is_none_or(|text| pattern.is_match(text)),
                    "string does not match the pattern",
                )
            }
            "minimum" | "maximum" | "exclusiveMinimum" | "exclusiveMaximum" => {
                if !value.is_number() {
                    return Ok(());
                }
                let order = compare(value, rule).ok_or_else(malformed)?;
                let ok = match keyword {
                    "minimum" => order.is_ge(),
                    "maximum" => order.is_le(),
                    "exclusiveMinimum" => order.is_gt(),
                    _ => order.is_lt(),
                };
                ensure(ok, "number is out of range")
            }
            "multipleOf" => match (integer(value), integer(rule)) {
                _ if !value.is_number() => Ok(()),
                (Some(value), Some(step)) if step > 0 => {
                    ensure(value % step == 0, "number is not a multiple")
                }
                // Fractional steps are not exactly decidable in binary floating point.
                _ => Err(invalid(path, "multipleOf is supported for integers only")),
            },
            _ if ANNOTATIONS.contains(&keyword) => Ok(()),
            _ => Err(invalid(
                path,
                format!("schema keyword '{keyword}' is not supported"),
            )),
        }
    }

    /// Refuses fields that no applicable schema declares.
    fn unknown_fields(&self, schema: &'a Value, value: &Value, path: &str) -> Result<()> {
        if self.allow_unknown {
            return Ok(());
        }
        match value {
            Value::Object(map) => {
                for (name, item) in map {
                    let here = format!("{path}/{name}");
                    let declared = self.declarations(schema, 0, &|schema| {
                        let listed = schema.get("properties").and_then(|all| all.get(name));
                        // An explicit schema (not a bare `true`) declares a map type.
                        listed.or_else(|| {
                            schema
                                .get("additionalProperties")
                                .filter(|rule| rule.as_object().is_some_and(|r| !r.is_empty()))
                        })
                    })?;
                    self.nested(&declared, item, &here)?;
                }
            }
            Value::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    let declared = self.declarations(schema, 0, &|schema| schema.get("items"))?;
                    // An untyped array may hold scalars but not undeclared objects.
                    if declared.is_empty() && !item.is_object() && !item.is_array() {
                        continue;
                    }
                    self.nested(&declared, item, &format!("{path}/{index}"))?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn nested(&self, declared: &[&'a Value], value: &Value, path: &str) -> Result<()> {
        // With alternatives, one branch must account for every nested field.
        let mut problem = invalid(path, "unknown field");
        for schema in declared {
            match self.unknown_fields(schema, value, path) {
                Ok(()) => return Ok(()),
                Err(error) => problem = error,
            }
        }
        Err(problem)
    }

    /// Applies `pick` to a schema and everything it composes.
    fn declarations(
        &self,
        schema: &'a Value,
        depth: usize,
        pick: &dyn Fn(&'a Value) -> Option<&'a Value>,
    ) -> Result<Vec<&'a Value>> {
        if depth > MAX_DEPTH {
            return Err(invalid("schema", "nesting is too deep"));
        }
        let mut out: Vec<&Value> = pick(schema).into_iter().collect();
        if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
            out.extend(self.declarations(self.resolve(reference)?, depth + 1, pick)?);
        }
        for keyword in ["allOf", "anyOf", "oneOf"] {
            for branch in schema
                .get(keyword)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                out.extend(self.declarations(branch, depth + 1, pick)?);
            }
        }
        Ok(out)
    }
}

fn in_bound(keyword: &str, size: usize, limit: usize) -> bool {
    if keyword.starts_with("min") {
        size >= limit
    } else {
        size <= limit
    }
}

fn integer(value: &Value) -> Option<i128> {
    value
        .as_i64()
        .map(i128::from)
        .or_else(|| value.as_u64().map(i128::from))
}

/// Exact for integers, so a limit near 2^63 is not rounded.
fn compare(left: &Value, right: &Value) -> Option<std::cmp::Ordering> {
    match (integer(left), integer(right)) {
        (Some(left), Some(right)) => Some(left.cmp(&right)),
        _ => left.as_f64()?.partial_cmp(&right.as_f64()?),
    }
}

/// `5.0` is not an integer here: upstream parsers disagree about it.
fn is_type(name: &str, value: &Value) -> bool {
    match name {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "null" => value.is_null(),
        "integer" => integer(value).is_some(),
        "number" => value.is_number(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn check(schema: Value, value: Value) -> bool {
        Validator::new(&schema, false).check(&value).is_ok()
    }

    #[test]
    fn unknown_fields_are_refused_at_every_depth() {
        let schema = json!({"type": "object", "additionalProperties": true, "properties": {
            "amount": {"type": "integer"},
            "to": {"type": "object", "properties": {"iban": {"type": "string"}}},
            "list": {"type": "array", "items": {"$ref": "#/$defs/row"}},
            "free": {"type": "object"},
            "tags": {"type": "object", "additionalProperties": {"type": "string"}}},
            "$defs": {"row": {"type": "object", "properties": {"id": {"type": "integer"}}}}});
        assert!(check(
            schema.clone(),
            json!({"amount": 5, "to": {"iban": "x"},
            "list": [{"id": 1}], "tags": {"any": "thing"}, "free": {}})
        ));
        for bad in [
            json!({"amount": 5, "admin": true}),
            json!({"to": {"iban": "x", "override": 1}}),
            json!({"list": [{"id": 1, "x": 2}]}),
            json!({"free": {"x": 1}}),
            json!({"tags": {"any": 1}}),
            json!([]),
        ] {
            assert!(!check(schema.clone(), bad.clone()), "{bad}");
        }
        let open = Validator {
            root: &schema,
            allow_unknown: true,
        };
        open.check(&json!({"free": {"x": 1}})).unwrap();
    }

    #[test]
    fn numeric_confusion_is_refused() {
        let schema = json!({"properties": {"n": {"type": "integer", "minimum": 1, "maximum": 10}}});
        assert!(check(schema.clone(), json!({"n": 10})));
        for bad in [
            json!("007"),
            json!(5.0),
            json!(0),
            json!(-1),
            json!(11),
            json!(true),
            json!(null),
            json!([5]),
        ] {
            assert!(!check(schema.clone(), json!({"n": bad})), "{bad}");
        }
    }

    #[test]
    fn composition_and_strings() {
        let schema = json!({"properties": {
            "v": {"oneOf": [
                {"type": "object", "properties": {"a": {"type": "string"}}, "required": ["a"]},
                {"type": "object", "properties": {"b": {"type": "string"}}, "required": ["b"]}]},
            "s": {"type": ["string", "null"], "pattern": "^[a-z]+$", "maxLength": 3},
            "e": {"enum": ["x", 1]}}, "required": ["s"]});
        assert!(check(
            schema.clone(),
            json!({"s": "abc", "v": {"a": "1"}, "e": 1})
        ));
        assert!(check(schema.clone(), json!({"s": null})));
        for bad in [
            json!({}),
            json!({"s": "abcd"}),
            json!({"s": "A"}),
            json!({"s": "a", "e": "1"}),
            json!({"s": "a", "v": {"a": "1", "b": "1"}}),
            json!({"s": "a", "v": {"a": "1", "c": 1}}),
        ] {
            assert!(!check(schema.clone(), bad.clone()), "{bad}");
        }
    }

    /// The shapes that the official TypeScript (zod) and Python (pydantic) servers
    /// publish: `$schema`, optional fields, `anyOf` with null, `default: null`.
    #[test]
    fn schemas_as_real_servers_write_them() {
        let zod = json!({"type": "object", "$schema": "https://json-schema.org/draft/2020-12/schema",
            "properties": {
                "path": {"type": "string", "description": "d"},
                "head": {"type": "integer", "minimum": 0, "maximum": 9007199254740991_i64},
                "dryRun": {"default": false, "type": "boolean"},
                "edits": {"type": "array", "minItems": 1, "items": {"type": "object",
                    "properties": {"oldText": {"type": "string"}}, "required": ["oldText"]}}},
            "required": ["path"]});
        let full = json!({"path": "a", "head": 1, "dryRun": true, "edits": [{"oldText": "x"}]});
        for good in [json!({"path": "a"}), full] {
            assert!(check(zod.clone(), good.clone()), "{good}");
        }
        for bad in [
            json!({"head": 1}),
            json!({"path": "a", "head": null}),
            json!({"path": "a", "head": 9007199254740992_i64}),
            json!({"path": "a", "edits": []}),
            json!({"path": "a", "edits": [{"oldText": "x", "regex": true}]}),
        ] {
            assert!(!check(zod.clone(), bad.clone()), "{bad}");
        }
        let pydantic = json!({"type": "object", "title": "GitLog", "properties": {
            "repo_path": {"title": "Repo Path", "type": "string"},
            "max_count": {"default": 10, "minimum": 1, "type": "integer"},
            "since": {"anyOf": [{"type": "string"}, {"type": "null"}], "default": null}},
            "required": ["repo_path"]});
        for since in [json!(null), json!("yesterday")] {
            assert!(check(
                pydantic.clone(),
                json!({"repo_path": "r", "since": since})
            ));
        }
        assert!(!check(pydantic, json!({"repo_path": "r", "since": 5})));
    }

    #[test]
    fn unsupported_or_broken_schemas_fail_closed() {
        for schema in [
            json!({"patternProperties": {}}),
            json!({"properties": {"a": {"$ref": "https://evil.example/s"}}}),
            json!({"properties": {"a": {"$ref": "#"}}, "$ref": "#"}),
            json!({"properties": {"a": {"pattern": "(?=x)"}}}),
            json!({"properties": {"a": {"type": 5}}}),
        ] {
            assert!(!check(schema.clone(), json!({"a": "x"})), "{schema}");
        }
    }
}
