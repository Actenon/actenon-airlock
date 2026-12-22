//! Append-only, Ed25519-signed, SHA-256 hash-chained receipt log.
//!
//! The line format is the repository's `actenon-airlock/receipt/v1`, so
//! `airlock receipts` verifies it without changes. See section 4 of the threat
//! model for how the two canonical JSON profiles are reconciled.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, VerifyingKey};
use rustix::fs::{FlockOperation, OFlags};
use serde_json::{json, Map, Value};

use crate::canonical::{ascii_safe, canonicalize_bytes, sha256_hex};
use crate::error::{lock, Error, Result};
use crate::scrub::{redact_patterns, Scrubber};
use crate::state::{atomic_write, fsync, hex, lock_file, now_rfc3339, random_bytes, Keys};

pub const RECEIPT_SCHEMA: &str = "actenon-airlock/receipt/v1";
/// Domain separation: a receipt signature never verifies as an approval or head.
const RECEIPT_DOMAIN: &[u8] = b"actenon-airlock/receipt/v1\n";
const HEAD_SCHEMA: &str = "airlockd/ledger-head/v1";
const HEAD_DOMAIN: &[u8] = b"airlockd/ledger-head/v1\n";
pub const LOG_NAME: &str = "receipts.jsonl";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Allow,
    Deny,
    ShadowObserved,
    UncertainOutcome,
    SchemaRugpullDetected,
    CredentialReflectionAttempt,
    SafetyBrakeEngaged,
    SafetyBrakeReset,
    BudgetReconciled,
    DaemonStarted,
}

impl Event {
    pub fn as_str(self) -> &'static str {
        match self {
            Event::Allow => "ALLOW",
            Event::Deny => "DENY",
            Event::ShadowObserved => "SHADOW_OBSERVED",
            Event::UncertainOutcome => "UNCERTAIN_OUTCOME",
            Event::SchemaRugpullDetected => "SCHEMA_RUGPULL_DETECTED",
            Event::CredentialReflectionAttempt => "CREDENTIAL_REFLECTION_ATTEMPT",
            Event::SafetyBrakeEngaged => "SAFETY_BRAKE_ENGAGED",
            Event::SafetyBrakeReset => "SAFETY_BRAKE_RESET",
            Event::BudgetReconciled => "BUDGET_RECONCILED",
            Event::DaemonStarted => "DAEMON_STARTED",
        }
    }

    /// The v1 `decision` vocabulary. A scrubbed or uncertain call *was* allowed;
    /// recording it as DENY would falsely claim that nothing executed.
    fn decision(self) -> &'static str {
        match self {
            Event::Allow | Event::UncertainOutcome | Event::CredentialReflectionAttempt => "ALLOW",
            Event::Deny | Event::SchemaRugpullDetected | Event::SafetyBrakeEngaged => "DENY",
            Event::ShadowObserved => "OBSERVED",
            Event::SafetyBrakeReset | Event::BudgetReconciled | Event::DaemonStarted => "OPERATOR",
        }
    }
}

/// The caller-supplied part of a receipt.
#[derive(Debug, Clone)]
pub struct Entry {
    pub event: Event,
    pub stage: &'static str,
    pub action: String,
    pub target: String,
    pub reason: String,
    pub credential_released: bool,
    /// `None` means unknown, which is the honest value after a lost response.
    pub execution_occurred: Option<bool>,
    pub parent: Option<String>,
    pub detail: Value,
}

impl Entry {
    pub fn new(event: Event, stage: &'static str, action: &str, target: &str) -> Self {
        Self {
            event,
            stage,
            action: action.to_string(),
            target: target.to_string(),
            reason: String::new(),
            credential_released: false,
            execution_occurred: Some(false),
            parent: None,
            detail: Value::Null,
        }
    }

    pub fn reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = reason.into();
        self
    }

    pub fn detail(mut self, detail: Value) -> Self {
        self.detail = detail;
        self
    }

    pub fn parent(mut self, parent: &str) -> Self {
        self.parent = Some(parent.to_string());
        self
    }

    pub fn executed(mut self, occurred: Option<bool>, credential_released: bool) -> Self {
        self.execution_occurred = occurred;
        self.credential_released = credential_released;
        self
    }
}

pub struct Ledger {
    path: PathBuf,
    keys: Keys,
    /// Signed into every receipt: which mode, boundary and policy were in force.
    context: Map<String, Value>,
    scrubber: Arc<Scrubber>,
    writer: Mutex<()>,
}

impl Ledger {
    pub fn open(
        state_dir: &Path,
        keys: Keys,
        scrubber: Arc<Scrubber>,
        context: Map<String, Value>,
    ) -> Result<Self> {
        let ledger = Self {
            path: state_dir.join(LOG_NAME),
            keys,
            context,
            scrubber,
            writer: Mutex::new(()),
        };
        // Surfaces an incomplete or foreign tail now, not on the first decision.
        ledger.tail()?;
        Ok(ledger)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn is_empty(&self) -> Result<bool> {
        Ok(self.tail()?.is_none())
    }

    /// Appends one durable receipt and returns its `id`.
    ///
    /// The head is re-read from disk under a process-shared lock every time, so
    /// two writers cannot fork the chain.
    pub fn append(&self, entry: Entry) -> Result<String> {
        let _writer = lock(&self.writer);
        let guard = lock_file(&self.path.with_extension("lock"))?;
        rustix::fs::flock(&guard, FlockOperation::LockExclusive)
            .map_err(|error| Error::io("ledger lock", error.into()))?;
        let (seq, prev) = match self.tail()? {
            Some((seq, digest)) => (seq + 1, Value::from(digest)),
            None => (1, Value::Null),
        };
        let id = format!("receipt_{}", hex(&random_bytes::<16>()?));
        let mut row = self.context.clone();
        let mut set = |key: &str, value: Value| {
            row.insert(key.to_string(), value);
        };
        set("schema", RECEIPT_SCHEMA.into());
        set("id", id.clone().into());
        set("seq", seq.into());
        set("timestamp", now_rfc3339().into());
        set("event", entry.event.as_str().into());
        set("decision", entry.event.decision().into());
        set("stage", entry.stage.into());
        set("action", self.clean(entry.action.into()));
        set("target", self.clean(entry.target.into()));
        set("reason", self.clean(entry.reason.into()));
        set("credential_released", entry.credential_released.into());
        set("execution_occurred", entry.execution_occurred.into());
        if let Some(parent) = entry.parent {
            set("parent_receipt_id", parent.into());
        }
        if entry.event == Event::UncertainOutcome {
            set("outcome", "AMBIGUOUS".into());
        }
        if !entry.detail.is_null() {
            set("detail", self.clean(entry.detail));
        }
        set("prev", prev);
        let line = self.sign(row, RECEIPT_DOMAIN)?;

        let write = || -> std::io::Result<()> {
            let mut file = OpenOptions::new()
                .append(true)
                .create(true)
                .mode(0o600)
                .custom_flags(OFlags::NOFOLLOW.bits() as i32)
                .open(&self.path)?;
            file.write_all(&[line.as_slice(), b"\n"].concat())?;
            fsync(&file)
        };
        write().map_err(|error| Error::io("cannot append receipt", error))?;

        // Written after the durable append, so a crash can leave the anchor behind
        // the log (harmless) but never ahead of it (a false truncation alarm).
        let mut head = Map::new();
        head.insert("schema".into(), HEAD_SCHEMA.into());
        head.insert("seq".into(), seq.into());
        head.insert("sha256".into(), sha256_hex(&line).into());
        let head = self.sign(head, HEAD_DOMAIN)?;
        atomic_write(&head_path(&self.path), &head, 0o600, false)?;
        Ok(id)
    }

    fn clean(&self, value: Value) -> Value {
        fn redact(value: Value) -> Value {
            match value {
                Value::String(text) => Value::String(redact_patterns(&text).0),
                Value::Array(items) => Value::Array(items.into_iter().map(redact).collect()),
                Value::Object(map) => {
                    Value::Object(map.into_iter().map(|(k, v)| (k, redact(v))).collect())
                }
                other => other,
            }
        }
        ascii_safe(redact(self.scrubber.scrub_value(value, &mut Vec::new())))
    }

    fn sign(&self, mut row: Map<String, Value>, domain: &[u8]) -> Result<Vec<u8>> {
        row.insert("signer_key_id".into(), self.keys.key_id.clone().into());
        let fail = |message| Error::new("RECEIPT_REFUSED", message);
        let body = Value::Object(row);
        let mut signing_input = domain.to_vec();
        signing_input.extend(canonicalize_bytes(&body).map_err(fail)?);
        let signature = self.keys.signing.sign(&signing_input);
        let Value::Object(mut row) = body else {
            return Err(fail("receipt is not an object".into()));
        };
        row.insert(
            "signature".into(),
            json!({
                "algorithm": "EdDSA",
                "encoding": "base64url",
                "key_id": self.keys.key_id,
                "value": URL_SAFE_NO_PAD.encode(signature.to_bytes()),
            }),
        );
        canonicalize_bytes(&Value::Object(row)).map_err(fail)
    }

    /// Sequence number and digest of the last line.
    fn tail(&self) -> Result<Option<(u64, String)>> {
        let mut file = match File::open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(Error::io("receipt log", error)),
        };
        let end = file
            .seek(SeekFrom::End(0))
            .map_err(|error| Error::io("receipt log", error))?;
        if end == 0 {
            return Ok(None);
        }
        let mut size = end.min(16 * 1024);
        loop {
            let mut tail = Vec::new();
            file.seek(SeekFrom::Start(end - size))
                .and_then(|_| file.read_to_end(&mut tail))
                .map_err(|error| Error::io("receipt log", error))?;
            let Some(body) = tail.strip_suffix(b"\n") else {
                return Err(Error::new(
                    "INCOMPLETE_LEDGER",
                    "the receipt log ends in a partial append; preserve it for recovery",
                ));
            };
            let start = body.iter().rposition(|byte| *byte == b'\n');
            if start.is_none() && size < end {
                size = end.min(size * 4);
                continue;
            }
            let line = &body[start.map_or(0, |index| index + 1)..];
            let seq = serde_json::from_slice::<Value>(line)
                .ok()
                .and_then(|row| row.get("seq").and_then(Value::as_u64))
                .ok_or_else(|| {
                    Error::new(
                        "FOREIGN_LEDGER",
                        "the last receipt was not written by airlockd; use a separate log",
                    )
                })?;
            return Ok(Some((seq, sha256_hex(line))));
        }
    }
}

pub fn head_path(log: &Path) -> PathBuf {
    let mut name = log.file_name().unwrap_or_default().to_os_string();
    name.push(".head");
    log.with_file_name(name)
}

#[derive(Debug, Clone)]
pub struct Verification {
    pub receipts: u64,
    pub head_sha256: Option<String>,
    /// The first broken sequence number and why.
    pub broken: Option<(u64, String)>,
    pub anchored: bool,
    pub rows: Vec<Value>,
}

/// Reads the log and its anchor as one consistent pair.
///
/// Without the writer's lock, a receipt appended between the two reads by a running
/// daemon would look like a truncated tail. A copied log has no lock file.
fn snapshot(log: &Path) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
    let guard = File::open(log.with_extension("lock")).ok();
    if let Some(guard) = &guard {
        rustix::fs::flock(guard, FlockOperation::LockShared)
            .map_err(|error| Error::io("ledger lock", error.into()))?;
    }
    let bytes = std::fs::read(log).map_err(|error| Error::io("receipt log", error))?;
    Ok((bytes, std::fs::read(head_path(log)).ok()))
}

/// Verifies signatures, canonical bytes, sequence numbers and links.
///
/// The result names the first sequence number that is not what it should be.
pub fn verify_log(
    log: &Path,
    key: &VerifyingKey,
    expect_head: Option<&str>,
) -> Result<Verification> {
    let (bytes, head) = snapshot(log)?;
    let mut out = Verification {
        receipts: 0,
        head_sha256: None,
        broken: None,
        anchored: false,
        rows: Vec::new(),
    };
    let mut rest = bytes.as_slice();
    let mut seq = 0u64;
    while !rest.is_empty() {
        seq += 1;
        let Some(end) = rest.iter().position(|byte| *byte == b'\n') else {
            out.broken = Some((seq, "the final line is incomplete".into()));
            return Ok(out);
        };
        let line = &rest[..end];
        rest = &rest[end + 1..];
        match verify_line(line, seq, out.head_sha256.as_deref(), key) {
            Ok(row) => out.rows.push(row),
            Err(problem) => {
                out.broken = Some((seq, problem));
                return Ok(out);
            }
        }
        out.receipts = seq;
        out.head_sha256 = Some(sha256_hex(line));
    }
    if let Some(expected) = expect_head {
        if out.head_sha256.as_deref() != Some(expected) {
            out.broken = Some((seq + 1, "the log does not end at the expected head".into()));
            return Ok(out);
        }
        out.anchored = true;
    }
    if let Some(raw) = head {
        match verify_head(&raw, key) {
            Err(problem) => out.broken = Some((seq + 1, problem)),
            Ok((anchor_seq, _)) if anchor_seq > seq => {
                out.broken = Some((
                    seq + 1,
                    format!(
                        "receipts {}..={anchor_seq} are missing from the tail",
                        seq + 1
                    ),
                ));
            }
            Ok((anchor_seq, digest)) => {
                let index = usize::try_from(anchor_seq).unwrap_or(usize::MAX);
                let line = bytes
                    .split(|byte| *byte == b'\n')
                    .nth(index.wrapping_sub(1));
                if line.map(sha256_hex) == Some(digest) {
                    out.anchored = true;
                } else {
                    out.broken = Some((anchor_seq, "receipt differs from the signed head".into()));
                }
            }
        }
    }
    Ok(out)
}

fn verify_line(
    line: &[u8],
    seq: u64,
    prev: Option<&str>,
    key: &VerifyingKey,
) -> std::result::Result<Value, String> {
    let row: Value = serde_json::from_slice(line).map_err(|_| "unreadable receipt".to_string())?;
    // Any edit that survives JSON parsing (whitespace, key order, escapes) fails here.
    if canonicalize_bytes(&row).ok().as_deref() != Some(line) {
        return Err("receipt is not in canonical form".into());
    }
    if row.get("schema").and_then(Value::as_str) != Some(RECEIPT_SCHEMA) {
        return Err("unsupported receipt schema".into());
    }
    verify_signature(&row, RECEIPT_DOMAIN, key)?;
    match row.get("seq").and_then(Value::as_u64) {
        Some(found) if found == seq => {}
        found => {
            let found = found.map_or("none".into(), |found| found.to_string());
            return Err(format!(
                "expected sequence {seq}, found {found} (removed, inserted or reordered)"
            ));
        }
    }
    if row.get("prev").and_then(Value::as_str) != prev {
        return Err("hash link to the previous receipt is broken".into());
    }
    Ok(row)
}

fn verify_signature(
    row: &Value,
    domain: &[u8],
    key: &VerifyingKey,
) -> std::result::Result<(), String> {
    let mut unsigned = row.as_object().ok_or("receipt is not an object")?.clone();
    let signature = unsigned.remove("signature").ok_or("receipt is unsigned")?;
    let text = |name: &str| signature.get(name).and_then(Value::as_str);
    if text("algorithm") != Some("EdDSA")
        || text("encoding") != Some("base64url")
        || text("key_id") != unsigned.get("signer_key_id").and_then(Value::as_str)
    {
        return Err("unsupported signature metadata".into());
    }
    let raw = URL_SAFE_NO_PAD
        .decode(text("value").unwrap_or_default())
        .map_err(|_| "signature is not canonical base64url")?;
    let raw = Signature::from_slice(&raw).map_err(|_| "signature has the wrong length")?;
    let mut input = domain.to_vec();
    input.extend(canonicalize_bytes(&Value::Object(unsigned))?);
    key.verify_strict(&input, &raw)
        .map_err(|_| "signature does not verify".to_string())
}

fn verify_head(raw: &[u8], key: &VerifyingKey) -> std::result::Result<(u64, String), String> {
    let bad = || "the signed head anchor is invalid".to_string();
    let row: Value = serde_json::from_slice(raw).map_err(|_| bad())?;
    if row.get("schema").and_then(Value::as_str) != Some(HEAD_SCHEMA) {
        return Err(bad());
    }
    verify_signature(&row, HEAD_DOMAIN, key).map_err(|_| bad())?;
    Ok((
        row.get("seq").and_then(Value::as_u64).ok_or_else(bad)?,
        row.get("sha256")
            .and_then(Value::as_str)
            .ok_or_else(bad)?
            .to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn ledger(dir: &Path) -> Ledger {
        let keys = Keys::load_or_create(dir).unwrap();
        Ledger::open(dir, keys, Arc::default(), Map::new()).unwrap()
    }

    fn filled(dir: &Path, count: usize) -> VerifyingKey {
        let ledger = ledger(dir);
        for index in 0..count {
            ledger
                .append(Entry::new(Event::Deny, "policy", "t", &format!("x{index}")).reason("no"))
                .unwrap();
        }
        ledger.keys.signing.verifying_key()
    }

    #[test]
    fn every_single_bit_flip_is_pinpointed() {
        let dir = tempfile::tempdir().unwrap();
        let key = filled(dir.path(), 3);
        let log = dir.path().join(LOG_NAME);
        let original = std::fs::read(&log).unwrap();
        let mut line = 1;
        for index in 0..original.len() {
            let mut copy = original.clone();
            copy[index] ^= 1 << (index % 8);
            std::fs::write(&log, &copy).unwrap();
            let broken = verify_log(&log, &key, None).unwrap().broken;
            assert_eq!(broken.map(|(seq, _)| seq), Some(line), "byte {index}");
            if original[index] == b'\n' {
                line += 1;
            }
        }
    }

    #[test]
    fn deletion_insertion_swap_and_truncation_are_pinpointed() {
        let dir = tempfile::tempdir().unwrap();
        let key = filled(dir.path(), 5);
        let log = dir.path().join(LOG_NAME);
        let text = std::fs::read_to_string(&log).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let check = |lines: Vec<&str>| {
            std::fs::write(&log, lines.join("\n") + "\n").unwrap();
            verify_log(&log, &key, None).unwrap().broken.map(|b| b.0)
        };
        let l = &lines;
        assert_eq!(check(l.clone()), None);
        assert_eq!(check(vec![l[1], l[2], l[3], l[4]]), Some(1));
        assert_eq!(check(vec![l[0], l[1], l[3], l[4]]), Some(3));
        assert_eq!(check(vec![l[0], l[2], l[1], l[3], l[4]]), Some(2));
        assert_eq!(check(vec![l[0], l[1], l[1], l[2], l[3], l[4]]), Some(3));
        // Tail truncation leaves a valid chain; only the anchor reveals it.
        assert_eq!(check(vec![l[0], l[1], l[2]]), Some(4));
        std::fs::remove_file(head_path(&log)).unwrap();
        let unanchored = verify_log(&log, &key, None).unwrap();
        assert!(unanchored.broken.is_none() && !unanchored.anchored);
        assert!(verify_log(&log, &key, Some("00")).unwrap().broken.is_some());
    }

    #[test]
    fn a_log_verifies_while_it_is_being_written() {
        let dir = tempfile::tempdir().unwrap();
        let key = filled(dir.path(), 1);
        let log = dir.path().join(LOG_NAME);
        let done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                filled(dir.path(), 300);
                done.store(true, Ordering::SeqCst);
            });
            // Several readers, so that some read lands between a writer's two steps.
            for _ in 0..4 {
                scope.spawn(|| {
                    while !done.load(Ordering::SeqCst) {
                        let (bytes, head) = snapshot(&log).unwrap();
                        let lines = bytes.iter().filter(|byte| **byte == b'\n').count();
                        let (anchored, _) = verify_head(&head.unwrap(), &key).unwrap();
                        assert_eq!(anchored, lines as u64);
                    }
                });
            }
            assert_eq!(verify_log(&log, &key, None).unwrap().broken, None);
        });
    }

    #[test]
    fn parallel_writers_share_one_chain() {
        let dir = tempfile::tempdir().unwrap();
        let key = filled(dir.path(), 1);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| filled(dir.path(), 8));
            }
        });
        let result = verify_log(&dir.path().join(LOG_NAME), &key, None).unwrap();
        assert_eq!((result.receipts, result.broken), (33, None));
        assert!(result.anchored);
    }

    #[test]
    fn partial_append_blocks_further_writes() {
        let dir = tempfile::tempdir().unwrap();
        filled(dir.path(), 1);
        let ledger = ledger(dir.path());
        let mut file = OpenOptions::new().append(true).open(ledger.path()).unwrap();
        file.write_all(b"{\"partial\":").unwrap();
        let error = ledger
            .append(Entry::new(Event::Deny, "policy", "a", "b"))
            .unwrap_err();
        assert_eq!(error.code, "INCOMPLETE_LEDGER");
    }
}
