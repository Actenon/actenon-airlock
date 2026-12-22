//! RESERVE -> EXECUTE -> SETTLE budgets.
//!
//! Check and reserve happen in one `BEGIN IMMEDIATE` transaction, so concurrent
//! callers are serialised by SQLite. Money is integer minor units. A reservation
//! is refunded only when airlockd can prove that no request bytes were sent.

use std::path::Path;
use std::sync::Mutex;

use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::error::{lock, Error, Result};
use crate::state::unix_now;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub name: String,
    /// Lifetime ceilings. A missing one is unlimited, so at least one is required.
    pub max_calls: Option<u32>,
    pub max_spend: Option<u64>,
    /// Optional rate limit over a sliding window.
    pub rate_calls: Option<u32>,
    pub rate_window_seconds: Option<u32>,
}

impl Limits {
    pub fn validate(&self) -> Result<()> {
        if self.rate_calls.is_some() != self.rate_window_seconds.is_some() {
            crate::fail!(
                "INVALID_POLICY",
                "budget '{}' needs both rate_calls and rate_window_seconds",
                self.name
            );
        }
        if self.max_calls.is_none() && self.max_spend.is_none() && self.rate_calls.is_none() {
            crate::fail!("INVALID_POLICY", "budget '{}' limits nothing", self.name);
        }
        if self.max_spend.is_some_and(|spend| spend > i64::MAX as u64) {
            crate::fail!(
                "INVALID_POLICY",
                "budget '{}' max_spend is too large",
                self.name
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The upstream answered. Any answer, including a 500, consumes the budget.
    Settled,
    /// Dispatched, but the result is unknown. Consumed until an operator decides.
    Uncertain,
    /// Proven not dispatched. The only automatic refund.
    NotDispatched,
}

pub struct Budgets {
    db: Mutex<Connection>,
}

fn sql(error: rusqlite::Error) -> Error {
    Error::new("BUDGET_STORE", error.to_string())
}

impl Budgets {
    pub fn open(path: &Path) -> Result<Self> {
        // Created first so SQLite inherits 0600 for the database and its journal.
        drop(crate::state::lock_file(path)?);
        let db = Connection::open(path).map_err(sql)?;
        db.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(sql)?;
        db.execute_batch(
            "PRAGMA synchronous = FULL;
             CREATE TABLE IF NOT EXISTS reservation (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 budget TEXT NOT NULL,
                 spend INTEGER NOT NULL CHECK (spend >= 0),
                 state TEXT NOT NULL
                     CHECK (state IN ('RESERVED','SETTLED','UNCERTAIN','REFUNDED')),
                 created INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS reservation_budget ON reservation (budget, state);
             UPDATE reservation SET state = 'UNCERTAIN' WHERE state = 'RESERVED';",
        )
        .map_err(sql)?;
        Ok(Self { db: Mutex::new(db) })
    }

    fn transaction<T>(&self, run: impl FnOnce(&Transaction) -> Result<T>) -> Result<T> {
        let mut db = lock(&self.db);
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql)?;
        let out = run(&tx)?;
        tx.commit().map_err(sql)?;
        Ok(out)
    }

    /// Checks every limit and reserves one call, or changes nothing.
    pub fn reserve(&self, limits: &Limits, spend: u64) -> Result<i64> {
        let spend = i64::try_from(spend)
            .map_err(|_| Error::new("BUDGET_EXCEEDED", "spend is too large"))?;
        let now = unix_now();
        self.transaction(|tx| {
            // SQLite raises an error on SUM overflow, which fails closed here.
            let (calls, spent): (i64, i64) = tx
                .query_row(
                    "SELECT COUNT(*), COALESCE(SUM(spend), 0) FROM reservation
                     WHERE budget = ?1 AND state != 'REFUNDED'",
                    [&limits.name],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .map_err(sql)?;
            let exceeded = |what: &str| {
                Err(Error::new(
                    "BUDGET_EXCEEDED",
                    format!("budget '{}' {what} exhausted", limits.name),
                ))
            };
            if limits.max_calls.is_some_and(|max| calls >= i64::from(max)) {
                return exceeded("max_calls");
            }
            let total = i128::from(spent) + i128::from(spend);
            if limits.max_spend.is_some_and(|max| total > i128::from(max)) {
                return exceeded("max_spend");
            }
            if let (Some(max), Some(window)) = (limits.rate_calls, limits.rate_window_seconds) {
                let recent: i64 = tx
                    .query_row(
                        "SELECT COUNT(*) FROM reservation
                         WHERE budget = ?1 AND state != 'REFUNDED' AND created > ?2",
                        params![limits.name, now - i64::from(window)],
                        |row| row.get(0),
                    )
                    .map_err(sql)?;
                if recent >= i64::from(max) {
                    return exceeded("rate limit");
                }
            }
            tx.execute(
                "INSERT INTO reservation (budget, spend, state, created)
                 VALUES (?1, ?2, 'RESERVED', ?3)",
                params![limits.name, spend, now],
            )
            .map_err(sql)?;
            Ok(tx.last_insert_rowid())
        })
    }

    pub fn settle(&self, reservation: i64, outcome: Outcome) -> Result<()> {
        let state = match outcome {
            Outcome::Settled => "SETTLED",
            Outcome::Uncertain => "UNCERTAIN",
            Outcome::NotDispatched => "REFUNDED",
        };
        self.change(reservation, "RESERVED", state).map(|_| ())
    }

    /// Operator only: decides an uncertain reservation from outside evidence.
    pub fn reconcile(&self, reservation: i64, executed: bool) -> Result<String> {
        let state = if executed { "SETTLED" } else { "REFUNDED" };
        self.change(reservation, "UNCERTAIN", state)
    }

    fn change(&self, id: i64, from: &str, to: &str) -> Result<String> {
        self.transaction(|tx| {
            let budget: Option<String> = tx
                .query_row(
                    "SELECT budget FROM reservation WHERE id = ?1 AND state = ?2",
                    params![id, from],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sql)?;
            let Some(budget) = budget else {
                crate::fail!("NO_SUCH_RESERVATION", "reservation {id} is not {from}");
            };
            tx.execute(
                "UPDATE reservation SET state = ?2 WHERE id = ?1",
                params![id, to],
            )
            .map_err(sql)?;
            Ok(budget)
        })
    }

    pub fn status(&self) -> Result<Value> {
        self.transaction(|tx| {
            let mut totals = tx
                .prepare(
                    "SELECT budget, state, COUNT(*), SUM(spend) FROM reservation
                     GROUP BY budget, state ORDER BY budget, state",
                )
                .map_err(sql)?;
            let totals = totals
                .query_map([], |row| {
                    Ok(json!({
                        "budget": row.get::<_, String>(0)?,
                        "state": row.get::<_, String>(1)?,
                        "calls": row.get::<_, i64>(2)?,
                        "spend": row.get::<_, i64>(3)?,
                    }))
                })
                .and_then(Iterator::collect::<rusqlite::Result<Vec<_>>>)
                .map_err(sql)?;
            let mut open = tx
                .prepare("SELECT id FROM reservation WHERE state = 'UNCERTAIN' ORDER BY id")
                .map_err(sql)?;
            let open = open
                .query_map([], |row| row.get(0))
                .and_then(Iterator::collect::<rusqlite::Result<Vec<i64>>>)
                .map_err(sql)?;
            Ok(json!({ "totals": totals, "uncertain_reservations": open }))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(calls: Option<u32>, spend: Option<u64>) -> Limits {
        Limits {
            name: "b".into(),
            max_calls: calls,
            max_spend: spend,
            rate_calls: None,
            rate_window_seconds: None,
        }
    }

    #[test]
    fn only_proven_non_dispatch_refunds() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("b.sqlite3");
        let budgets = Budgets::open(&path).unwrap();
        let one = limits(Some(1), None);
        let id = budgets.reserve(&one, 0).unwrap();
        budgets.settle(id, Outcome::NotDispatched).unwrap();
        let id = budgets.reserve(&one, 0).unwrap();
        budgets.settle(id, Outcome::Uncertain).unwrap();
        assert_eq!(
            budgets.reserve(&one, 0).unwrap_err().code,
            "BUDGET_EXCEEDED"
        );
        assert!(budgets.settle(id, Outcome::NotDispatched).is_err());
        budgets.reconcile(id, false).unwrap();
        // A crash between reserve and settle must not free the budget.
        budgets.reserve(&one, 0).unwrap();
        drop(budgets);
        let budgets = Budgets::open(&path).unwrap();
        assert!(budgets.reserve(&one, 0).is_err());
    }

    #[test]
    fn spend_boundary_and_rate() {
        let dir = tempfile::tempdir().unwrap();
        let budgets = Budgets::open(&dir.path().join("b.sqlite3")).unwrap();
        let cap = limits(None, Some(100));
        budgets.reserve(&cap, 100).unwrap();
        assert!(budgets.reserve(&cap, 1).is_err());
        assert!(budgets.reserve(&cap, u64::MAX).is_err());
        assert!(budgets.reserve(&cap, i64::MAX as u64).is_err());
        let rate = Limits {
            name: "r".into(),
            rate_calls: Some(2),
            rate_window_seconds: Some(3600),
            ..limits(None, None)
        };
        budgets.reserve(&rate, 0).unwrap();
        budgets.reserve(&rate, 0).unwrap();
        assert!(budgets.reserve(&rate, 0).is_err());
    }
}
