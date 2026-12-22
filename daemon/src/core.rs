//! The one path every enforced action takes: reserve, record, execute, settle.

use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Map, Value};

use crate::brake::Brake;
use crate::budget::{Budgets, Limits, Outcome};
use crate::contain::Cgroup;
use crate::error::{Error, Result};
use crate::ledger::{Entry, Event, Ledger};
use crate::net::Connector;
use crate::policy::{Charge, Policy};
use crate::scrub::{Hit, Scrubber};
use crate::sink::fs::FsRoot;
use crate::state::{effective_uid, prepare_dir, Keys, OwnerLock};
use crate::vault::Vault;

pub struct Core {
    pub policy: Policy,
    pub ledger: Arc<Ledger>,
    pub brake: Arc<Brake>,
    pub budgets: Budgets,
    pub scrubber: Arc<Scrubber>,
    pub vault: Vault,
    pub roots: BTreeMap<String, FsRoot>,
    pub connector: Connector,
    pub state_dir: PathBuf,
    _owner: OwnerLock,
}

/// A refusal the agent may see, with the receipt that proves it.
#[derive(Debug, Clone)]
pub struct Denied {
    pub error: Error,
    pub receipt_id: Option<String>,
}

/// How far a call got. Decides whether its budget can be refunded.
#[derive(Clone, Default)]
pub struct Progress(Arc<AtomicU8>);

const DISPATCHED: u8 = 1;
const ANSWERED: u8 = 2;

impl Progress {
    /// Call immediately *before* the first byte that could cause an effect.
    pub fn dispatched(&self) {
        self.0.fetch_max(DISPATCHED, Ordering::SeqCst);
    }

    /// Call when a complete answer has arrived, whatever it says.
    pub fn answered(&self) {
        self.0.fetch_max(ANSWERED, Ordering::SeqCst);
    }

    fn get(&self) -> u8 {
        self.0.load(Ordering::SeqCst)
    }
}

/// Upstream data that must be scrubbed before the agent sees it.
pub trait Scrub: Send + 'static {
    fn scrub(self, scrubber: &Scrubber) -> (Self, Vec<Hit>)
    where
        Self: Sized;
}

impl Scrub for Value {
    fn scrub(self, scrubber: &Scrubber) -> (Self, Vec<Hit>) {
        let mut hits = Vec::new();
        let out = scrubber.scrub_value(self, &mut hits);
        (out, hits)
    }
}

/// An authorised-in-principle call, ready to be charged and executed.
pub struct Call<'a> {
    pub action: String,
    pub target: String,
    pub charge: &'a Charge,
    /// Cost taken from the arguments, already validated as non-negative.
    pub variable_cost: u64,
    pub credential_released: bool,
    pub timeout: Duration,
    pub detail: Value,
}

impl Core {
    pub fn open(policy: Policy, state_dir: &Path, connector: Connector) -> Result<Arc<Self>> {
        let state_dir = prepare_dir(state_dir)?;
        let owner = OwnerLock::acquire(&state_dir)?;
        let uid = effective_uid();
        if policy.boundary.require_separate_uid && policy.boundary.agent_uid == Some(uid) {
            crate::fail!(
                "NOT_CONTAINED",
                "require_separate_uid is set, but airlockd runs as the agent's UID {uid}"
            );
        }
        let mut roots = BTreeMap::new();
        for root in &policy.roots {
            let opened = FsRoot::open(root)?;
            let path = opened.canonical();
            if state_dir.starts_with(path) || path.starts_with(&state_dir) {
                crate::fail!(
                    "UNSAFE_STATE_DIR",
                    "root '{}' overlaps the airlockd state directory",
                    root.name
                );
            }
            roots.insert(root.name.clone(), opened);
        }
        let vault = Vault::load(policy.vault.as_ref())?;
        let scrubber = Arc::new(Scrubber::new(vault.iter())?);
        let credentials = policy
            .routes
            .iter()
            .filter_map(|route| route.credential.as_ref())
            .chain(policy.servers.iter().filter_map(|s| s.credential.as_ref()));
        for credential in credentials {
            vault.get(&credential.secret)?;
        }
        let boundary = if policy.boundary.require_separate_uid {
            "separate-uid"
        } else {
            "same-uid"
        };
        let mut context = Map::new();
        context.insert("producer".into(), producer().into());
        context.insert("mode".into(), "enforce".into());
        context.insert("boundary".into(), boundary.into());
        context.insert("policy_sha256".into(), policy.digest.clone().into());
        let keys = Keys::load_or_create(&state_dir)?;
        let ledger = Arc::new(Ledger::open(&state_dir, keys, scrubber.clone(), context)?);
        let tripwire = policy.brake.max_consecutive_denials;
        let cgroup = policy.starts_children().then(|| Cgroup::open(&state_dir));
        let cgroup = match cgroup {
            Some(Ok(cgroup)) => Some(cgroup),
            Some(Err(why)) => {
                if cfg!(target_os = "linux") {
                    eprintln!(
                        "airlockd: NO CGROUP ({why}). A child process that calls setsid can \
                         survive the brake. Run airlockd with a delegated cgroup, for example \
                         systemd's Delegate=yes."
                    );
                }
                None
            }
            None => None,
        };
        let containment = if cgroup.is_some() {
            "cgroup"
        } else {
            "process-group"
        };
        let brake = Brake::open(&state_dir, ledger.clone(), tripwire, cgroup)?;
        let vault_readers = policy.vault_readers(uid);
        if !vault_readers.is_empty() && !policy.allow_shared_uid_unsafe {
            let error = Error::new(
                "SHARED_UID_VAULT",
                format!(
                    "{} would run as a user that can read the vault; give it its own uid, or \
                     pass --allow-shared-uid-unsafe for development",
                    vault_readers.join(", ")
                ),
            );
            ledger.append(
                Entry::new(Event::Deny, "startup", "airlock.start", "*")
                    .reason(error.to_string())
                    .detail(json!({ "vault_readers": vault_readers, "uid": uid })),
            )?;
            return Err(error);
        }
        let budgets = Budgets::open(&state_dir.join("budgets.sqlite3"))?;
        ledger.append(
            Entry::new(Event::DaemonStarted, "startup", "airlock.start", "*").detail(json!({
                "halted": brake.is_halted(),
                "uid": uid,
                "child_containment": containment,
                "allow_shared_uid_unsafe": policy.allow_shared_uid_unsafe,
                "vault_readers": vault_readers,
            })),
        )?;
        Ok(Arc::new(Self {
            policy,
            ledger,
            brake,
            budgets,
            scrubber,
            vault,
            roots,
            connector,
            state_dir,
            _owner: owner,
        }))
    }

    /// Records a refusal and counts it towards the tripwire.
    pub fn deny(&self, action: &str, target: &str, error: Error, detail: Value) -> Denied {
        self.refuse(Event::Deny, action, target, error, detail)
    }

    pub fn refuse(
        &self,
        event: Event,
        action: &str,
        target: &str,
        error: Error,
        detail: Value,
    ) -> Denied {
        let entry = Entry::new(event, "refused", action, target)
            .reason(error.to_string())
            .detail(detail);
        let receipt_id = self.record(entry);
        self.brake.note_denied();
        self.public(error, receipt_id)
    }

    /// Error text can quote upstream data, so it is scrubbed like a response.
    fn public(&self, error: Error, receipt_id: Option<String>) -> Denied {
        Denied {
            error: Error::new(error.code, self.scrubber.scrub_text(&error.message).0),
            receipt_id,
        }
    }

    /// The refusal stands even if the disk is full; there is no effect to undo.
    fn record(&self, entry: Entry) -> Option<String> {
        self.ledger
            .append(entry)
            .inspect_err(|error| eprintln!("airlockd: receipt not written: {error}"))
            .ok()
    }

    fn limits(&self, charge: &Charge) -> Result<Option<&Limits>> {
        match &charge.budget {
            None => Ok(None),
            Some(name) => self
                .policy
                .budget(name)
                .map(Some)
                .ok_or_else(|| Error::new("BUDGET_EXCEEDED", "budget is not defined")),
        }
    }

    /// Runs `work` after charging and recording it, then settles by what happened.
    pub async fn execute<T, F>(
        self: &Arc<Self>,
        call: Call<'_>,
        work: impl FnOnce(Progress) -> F,
    ) -> std::result::Result<(T, String), Denied>
    where
        T: Scrub,
        F: Future<Output = Result<T>> + Send + 'static,
    {
        let (action, target) = (call.action.as_str(), call.target.as_str());
        let refuse = |error: Error| self.deny(action, target, error, call.detail.clone());
        self.brake.check().map_err(refuse)?;
        let reserve = || -> Result<Option<i64>> {
            let Some(limits) = self.limits(call.charge)? else {
                return Ok(None);
            };
            let spend = call
                .charge
                .cost
                .checked_add(call.variable_cost)
                .ok_or_else(|| Error::new("BUDGET_EXCEEDED", "spend is too large"))?;
            self.budgets.reserve(limits, spend).map(Some)
        };
        let reservation = reserve().map_err(refuse)?;
        let settle = |outcome: Outcome| -> Result<()> {
            reservation.map_or(Ok(()), |id| self.budgets.settle(id, outcome))
        };
        let mut detail = call.detail.clone();
        if let (Some(id), Some(map)) = (reservation, detail.as_object_mut()) {
            map.insert("reservation".into(), id.into());
        }
        let authorized = Entry::new(Event::Allow, "authorized", action, target)
            .reason("allowed by policy")
            .detail(detail.clone());
        let parent = match self.ledger.append(authorized) {
            Ok(id) => id,
            Err(error) => {
                // No receipt, no effect.
                let _ = settle(Outcome::NotDispatched);
                return Err(self.public(error, None));
            }
        };
        self.brake.note_allowed();

        let progress = Progress::default();
        let work = work(progress.clone());
        let timeout = call.timeout;
        let result = self
            .brake
            .run(async move {
                tokio::time::timeout(timeout, work)
                    .await
                    .unwrap_or_else(|_| {
                        Err(Error::new("TIMEOUT", "the upstream did not answer in time"))
                    })
            })
            .await
            .and_then(|result| result);

        let released = call.credential_released;
        let entry = |event, stage| Entry::new(event, stage, action, target).parent(&parent);
        match (result, progress.get()) {
            (Ok(value), _) => {
                let (value, hits) = value.scrub(&self.scrubber);
                let settled = settle(Outcome::Settled);
                if !hits.is_empty() {
                    self.reflection(entry, &hits, released);
                }
                let receipt = self.ledger.append(
                    entry(Event::Allow, "executed")
                        .reason("the upstream answered")
                        .executed(Some(true), released)
                        .detail(detail),
                );
                settled.map_err(|error| self.public(error, None))?;
                let receipt = receipt.map_err(|error| self.public(error, None))?;
                Ok((value, receipt))
            }
            (Err(error), 0) => {
                let _ = settle(Outcome::NotDispatched);
                let entry = entry(Event::Deny, "not-dispatched")
                    .reason(error.to_string())
                    .detail(detail);
                let receipt = self.record(entry);
                self.brake.note_denied();
                Err(self.public(error, receipt))
            }
            (Err(error), DISPATCHED) => {
                let _ = settle(Outcome::Uncertain);
                let receipt = self.record(
                    entry(Event::UncertainOutcome, "execution-error")
                        .reason(format!("outcome unknown, budget stays consumed: {error}"))
                        .executed(None, released)
                        .detail(detail),
                );
                Err(self.public(error, receipt))
            }
            (Err(error), _) => {
                // An answer arrived but may not be passed on. Its effect is unknown.
                let _ = settle(Outcome::Settled);
                let receipt = self.record(
                    entry(Event::Deny, "response-refused")
                        .reason(error.to_string())
                        .executed(None, released)
                        .detail(detail),
                );
                self.brake.note_denied();
                Err(self.public(error, receipt))
            }
        }
    }

    /// Scrubs a message the upstream sent while a call was still running. Returns
    /// whether it held a vault secret, which is then on record.
    pub fn scrub_interim(&self, value: Value, action: &str, target: &str) -> (Value, bool) {
        let (value, hits) = value.scrub(&self.scrubber);
        if !hits.is_empty() {
            let entry = |event, outcome| Entry::new(event, outcome, action, target);
            self.reflection(entry, &hits, true);
        }
        (value, !hits.is_empty())
    }

    fn reflection(
        &self,
        entry: impl Fn(Event, &'static str) -> Entry,
        hits: &[Hit],
        released: bool,
    ) {
        let found: Vec<Value> = hits
            .iter()
            .map(|hit| json!({ "secret": hit.secret, "encoding": hit.encoding }))
            .collect();
        self.record(
            entry(Event::CredentialReflectionAttempt, "response-scrubbed")
                .reason("the upstream response contained a vault secret; it was removed")
                .executed(Some(true), released)
                .detail(json!({ "found": found })),
        );
        if self.policy.brake.on_credential_reflection {
            if let Err(error) = self.brake.pull("credential reflection", "policy") {
                eprintln!("airlockd: brake engaged but not fully recorded: {error}");
            }
        }
    }

    /// Refuses agent input that contains a vault secret in any encoding: the agent
    /// should never have one, and an allowed upstream is an exfiltration channel.
    pub fn check_no_secret(&self, bytes: &[u8]) -> Result<()> {
        match self.scrubber.scrub(bytes).1.first() {
            Some(hit) => Err(Error::new(
                "CREDENTIAL_IN_REQUEST",
                format!("the request contains the vault secret '{}'", hit.secret),
            )),
            None => Ok(()),
        }
    }
}

pub fn producer() -> String {
    format!("airlockd/{}", env!("CARGO_PKG_VERSION"))
}

/// A cost must be a plain non-negative integer in minor units.
pub fn cost_from(value: Option<&Value>, field: &str) -> Result<u64> {
    value.and_then(Value::as_u64).ok_or_else(|| {
        Error::new(
            "INVALID_COST",
            format!("'{field}' must be a non-negative integer in minor units"),
        )
    })
}
