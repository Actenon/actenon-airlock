//! The external safety brake.
//!
//! `HALTED` is held in memory for speed and on disk for durability. Everything
//! airlockd has in flight is registered here, so one pull stops all of it.

use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use rustix::io::Errno;
use rustix::process::{kill_process_group, Pid, Signal};
use serde_json::{json, Value};
use tokio::sync::oneshot;
use tokio::task::AbortHandle;

use crate::canonical::wire_bytes;
use crate::contain::Cgroup;
use crate::error::{lock, Error, Result};
use crate::ledger::{Entry, Event, Ledger};
use crate::state::{atomic_write, now_rfc3339};

enum Handle {
    /// Aborting drops the future, which closes its sockets.
    Task(AbortHandle),
    Child {
        group: Pid,
        /// Catches descendants that left the process group.
        leaf: Option<PathBuf>,
    },
}

#[derive(Default)]
struct Registry {
    next: u64,
    handles: HashMap<u64, Handle>,
}

pub struct Brake {
    path: PathBuf,
    ledger: Arc<Ledger>,
    cgroup: Option<Cgroup>,
    halted: AtomicBool,
    reason: Mutex<String>,
    registry: Mutex<Registry>,
    consecutive_denials: AtomicU32,
    /// Zero disables the tripwire.
    tripwire: u32,
}

/// Removes the handle when the work ends. Child processes are killed on drop, so
/// an upstream never outlives its registration.
pub struct Registration {
    brake: Arc<Brake>,
    id: u64,
}

impl Drop for Registration {
    fn drop(&mut self) {
        let handle = lock(&self.brake.registry).handles.remove(&self.id);
        if let Some(Handle::Child { group, leaf }) = handle {
            self.brake.kill(group, leaf, &mut Stopped::default());
        }
    }
}

#[derive(Default)]
struct Stopped {
    tasks: u32,
    groups: u32,
    cgroups: u32,
    /// Children the kernel would not let airlockd signal.
    failed: u32,
}

pub fn halted_error() -> Error {
    Error::new(
        "HALTED",
        "the safety brake is engaged; an operator must reset it",
    )
}

impl Brake {
    /// `cgroup` is `None` where cgroups are unavailable or nothing will be started.
    pub fn open(
        state_dir: &Path,
        ledger: Arc<Ledger>,
        tripwire: u32,
        cgroup: Option<Cgroup>,
    ) -> Result<Arc<Self>> {
        let path = state_dir.join("brake.json");
        let stored = match std::fs::read(&path) {
            Ok(raw) => match serde_json::from_slice::<Value>(&raw) {
                Ok(state) if state.get("halted") == Some(&Value::Bool(false)) => None,
                Ok(state) => Some(
                    state
                        .get("reason")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                        .to_string(),
                ),
                Err(_) => Some("brake state is unreadable".to_string()),
            },
            // Only a brand-new state directory may lack a brake file.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && ledger.is_empty()? => {
                None
            }
            Err(error) => Some(format!("brake state is unavailable: {error}")),
        };
        let brake = Arc::new(Self {
            path,
            ledger,
            cgroup,
            halted: AtomicBool::new(stored.is_some()),
            reason: Mutex::new(stored.clone().unwrap_or_default()),
            registry: Mutex::default(),
            consecutive_denials: AtomicU32::new(0),
            tripwire,
        });
        if stored.is_none() {
            brake.persist(false, "")?;
        }
        Ok(brake)
    }

    pub fn cgroup(&self) -> Option<&Cgroup> {
        self.cgroup.as_ref()
    }

    fn kill(&self, group: Pid, leaf: Option<PathBuf>, stopped: &mut Stopped) {
        let enclosed = self
            .cgroup
            .as_ref()
            .zip(leaf)
            .is_some_and(|(cgroup, leaf)| {
                let killed = cgroup.kill(&leaf);
                cgroup.retire(leaf);
                killed
            });
        stopped.cgroups += u32::from(enclosed);
        // ESRCH only means it already exited. macOS also reports EPERM for that.
        match kill_process_group(group, Signal::KILL) {
            Err(Errno::PERM) if cfg!(target_os = "linux") && !enclosed => stopped.failed += 1,
            _ => stopped.groups += 1,
        }
    }

    fn stop(&self, handles: HashMap<u64, Handle>) -> Stopped {
        let mut stopped = Stopped::default();
        for handle in handles.into_values() {
            match handle {
                Handle::Task(task) => {
                    task.abort();
                    stopped.tasks += 1;
                }
                Handle::Child { group, leaf } => self.kill(group, leaf, &mut stopped),
            }
        }
        stopped
    }

    pub fn is_halted(&self) -> bool {
        self.halted.load(Ordering::SeqCst)
    }

    pub fn check(&self) -> Result<()> {
        if self.is_halted() {
            return Err(halted_error());
        }
        Ok(())
    }

    fn register(self: &Arc<Self>, handle: Handle) -> Result<Registration> {
        // `pull` sets the flag while holding this lock, so work is either seen
        // here as halted or present in the registry when it is drained.
        let mut registry = lock(&self.registry);
        if self.is_halted() {
            return Err(halted_error());
        }
        registry.next += 1;
        let id = registry.next;
        registry.handles.insert(id, handle);
        Ok(Registration {
            brake: self.clone(),
            id,
        })
    }

    /// `leader` must be the PID of a child started as its own group leader.
    pub fn register_group(
        self: &Arc<Self>,
        leader: u32,
        leaf: Option<PathBuf>,
    ) -> Result<Registration> {
        let pid = i32::try_from(leader)
            .ok()
            .and_then(Pid::from_raw)
            .ok_or_else(|| Error::new("SPAWN_FAILED", "child has no valid process ID"))?;
        let handle = Handle::Child {
            group: pid,
            leaf: leaf.clone(),
        };
        self.register(handle).inspect_err(|_| {
            self.kill(pid, leaf, &mut Stopped::default());
        })
    }

    /// Runs `work` so that a pull aborts it. It does not start if halted.
    pub async fn run<T: Send + 'static>(
        self: &Arc<Self>,
        work: impl Future<Output = T> + Send + 'static,
    ) -> Result<T> {
        let (start, started) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            // An error means the registration failed and the task is aborting.
            if started.await.is_err() {
                std::future::pending::<()>().await;
            }
            work.await
        });
        let registration = match self.register(Handle::Task(task.abort_handle())) {
            Ok(registration) => registration,
            Err(error) => {
                task.abort();
                return Err(error);
            }
        };
        let _ = start.send(());
        let out = task.await;
        drop(registration);
        out.map_err(|error| {
            if error.is_cancelled() {
                halted_error()
            } else {
                Error::new("INTERNAL", "an internal task failed")
            }
        })
    }

    /// Stops everything, then persists, then records. In that order: a slow disk
    /// must not delay the kill, and a failed write must not un-halt the process.
    pub fn pull(&self, reason: &str, source: &str) -> Result<Value> {
        let start = Instant::now();
        let handles = {
            let mut registry = lock(&self.registry);
            if self.halted.swap(true, Ordering::SeqCst) {
                return Ok(json!({ "halted": true, "already_halted": true }));
            }
            std::mem::take(&mut registry.handles)
        };
        let stopped = self.stop(handles);
        let teardown = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
        *lock(&self.reason) = reason.to_string();
        let persisted = self.persist(true, reason);
        let mut detail = json!({
            "source": source,
            "aborted_requests": stopped.tasks,
            "killed_process_groups": stopped.groups,
            "killed_cgroups": stopped.cgroups,
            "teardown_us": teardown,
        });
        if stopped.failed > 0 {
            // Never let the receipt claim a kill that did not happen.
            detail["children_not_killed"] = stopped.failed.into();
        }
        let receipt = self.ledger.append(
            Entry::new(
                Event::SafetyBrakeEngaged,
                "brake",
                "airlock.brake.pull",
                "*",
            )
            .reason(reason)
            .detail(detail.clone()),
        );
        persisted?;
        let mut out = detail;
        out["halted"] = true.into();
        out["receipt_id"] = receipt?.into();
        Ok(out)
    }

    /// Stops everything without halting, for a normal exit: `process::exit` runs
    /// no destructors, so the child processes would otherwise be left behind.
    pub fn stop_all(&self) {
        let handles = std::mem::take(&mut lock(&self.registry).handles);
        self.stop(handles);
        if let Some(cgroup) = &self.cgroup {
            cgroup.close();
        }
    }

    pub fn reset(&self, reason: &str) -> Result<Value> {
        // Recorded first: there must be no un-halted state without a receipt.
        let receipt = self.ledger.append(
            Entry::new(Event::SafetyBrakeReset, "brake", "airlock.brake.reset", "*").reason(reason),
        )?;
        self.persist(false, "")?;
        self.consecutive_denials.store(0, Ordering::SeqCst);
        lock(&self.reason).clear();
        self.halted.store(false, Ordering::SeqCst);
        Ok(json!({ "halted": false, "receipt_id": receipt }))
    }

    pub fn status(&self) -> Value {
        json!({
            "halted": self.is_halted(),
            "reason": lock(&self.reason).as_str(),
            "in_flight": lock(&self.registry).handles.len(),
            "consecutive_denials": self.consecutive_denials.load(Ordering::SeqCst),
            "tripwire": self.tripwire,
        })
    }

    pub fn note_allowed(&self) {
        self.consecutive_denials.store(0, Ordering::SeqCst);
    }

    /// Counts a denial and pulls the brake when the tripwire is reached.
    pub fn note_denied(&self) {
        let count = self.consecutive_denials.fetch_add(1, Ordering::SeqCst) + 1;
        if self.tripwire > 0 && count >= self.tripwire && !self.is_halted() {
            let reason = format!("tripwire: {count} consecutive denials");
            if let Err(error) = self.pull(&reason, "tripwire") {
                eprintln!("airlockd: brake engaged but not fully recorded: {error}");
            }
        }
    }

    fn persist(&self, halted: bool, reason: &str) -> Result<()> {
        let state = json!({ "halted": halted, "reason": reason, "at": now_rfc3339() });
        atomic_write(&self.path, &wire_bytes(&state), 0o600, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::Keys;

    fn open(dir: &Path, tripwire: u32) -> Arc<Brake> {
        let keys = Keys::load_or_create(dir).unwrap();
        let ledger = Ledger::open(dir, keys, Arc::default(), Default::default()).unwrap();
        Brake::open(dir, Arc::new(ledger), tripwire, None).unwrap()
    }

    #[tokio::test]
    async fn damaged_or_missing_state_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let brake = open(dir.path(), 0);
        brake.pull("x", "test").unwrap();
        brake.reset("y").unwrap();
        assert!(!open(dir.path(), 0).is_halted());
        let file = dir.path().join("brake.json");
        for damage in ["", "{}", "{\"halted\":0}", "not json"] {
            std::fs::write(&file, damage).unwrap();
            assert!(open(dir.path(), 0).is_halted(), "{damage:?}");
        }
        std::fs::remove_file(&file).unwrap();
        assert!(open(dir.path(), 0).is_halted());
    }

    #[tokio::test]
    async fn tripwire_counts_only_consecutive_denials() {
        let dir = tempfile::tempdir().unwrap();
        let brake = open(dir.path(), 3);
        brake.note_denied();
        brake.note_denied();
        brake.note_allowed();
        brake.note_denied();
        brake.note_denied();
        assert!(!brake.is_halted());
        brake.note_denied();
        assert!(brake.is_halted());
        let ran = Arc::new(AtomicBool::new(false));
        let flag = ran.clone();
        let result = brake
            .run(async move { flag.store(true, Ordering::SeqCst) })
            .await;
        assert_eq!(result.unwrap_err().code, "HALTED");
        assert!(!ran.load(Ordering::SeqCst), "work started while halted");
    }
}
