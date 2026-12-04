//! wltbase Request — the user-approval queue backing Web3/RemoteKey prompts.
//!
//! A request is a DB row plus an in-memory waiter channel (held in the Env):
//! `run` persists a `pending` row, broadcasts a `request` host event, and blocks
//! until `Request:approve`/`Request:reject` resolves the waiter (or a 2-minute
//! timeout fires). Entirely local — no spot network.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{Env, Result, SqlValue};

const TABLE_DDL: &str = r#"CREATE TABLE IF NOT EXISTS "Request" ("Id" text, "Type" text, "Host" text, "Status" text, "Account" text, "Transaction" text, "Value" text, "Result" text, "Created" text, "Updated" text, PRIMARY KEY ("Id"));"#;
const COLS: &str = r#""Id", "Type", "Host", "Status", "Account", "Transaction", "Value", "Result", "Created", "Updated""#;

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct Request {
    #[serde(rename = "Id", default)]
    pub id: String,
    #[serde(rename = "Type", default)]
    pub kind: String,
    #[serde(rename = "Host", default)]
    pub host: String,
    #[serde(rename = "Status", default)]
    pub status: String,
    #[serde(rename = "Account", default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    #[serde(rename = "Transaction", default, skip_serializing_if = "Option::is_none")]
    pub transaction: Option<Value>,
    #[serde(rename = "Value", default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
    #[serde(rename = "Result", default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(rename = "Created", default)]
    pub created: String,
    #[serde(rename = "Updated", default)]
    pub updated: String,
}

pub fn init(env: &Env) -> Result<()> {
    env.ensure_table(TABLE_DDL)
}

pub fn fetch(env: &Env, id: &str) -> Result<Option<Request>> {
    let sql = format!(r#"SELECT {COLS} FROM "Request" WHERE "Id" = ?1"#);
    let rows = env.query(&sql, vec![SqlValue::Text(id.to_owned())])?;
    Ok(rows.first().map(|r| row_to_request(r)))
}

/// The 50 most recent requests, newest first (so a pending prompt is never
/// hidden behind old, finished ones).
pub fn list(env: &Env) -> Result<Vec<Request>> {
    let sql = format!(r#"SELECT {COLS} FROM "Request" ORDER BY "Created" DESC LIMIT 50"#);
    let rows = env.query(&sql, Vec::new())?;
    Ok(rows.iter().map(|r| row_to_request(r)).collect())
}

/// Ids of the `pending` requests raised for `host`.
pub fn pending_ids_for_host(env: &Env, host: &str) -> Result<Vec<String>> {
    let rows = env.query(
        r#"SELECT "Id" FROM "Request" WHERE "Host" = ?1 AND "Status" = 'pending'"#,
        vec![SqlValue::Text(host.to_owned())],
    )?;
    Ok(rows.iter().filter_map(|r| r.first().and_then(|v| v.as_text()).map(str::to_owned)).collect())
}

/// How long a finished (accepted / rejected / timed-out) request is kept.
pub const FINISHED_RETENTION_SECS: i64 = 7 * 24 * 60 * 60;

/// Delete finished requests last updated more than [`FINISHED_RETENTION_SECS`]
/// ago. Pending / processing rows are never touched. (Timestamps are
/// fixed-width RFC3339 UTC, so they compare as text.)
pub fn prune_finished(env: &Env) -> Result<()> {
    let cutoff = crate::db::unix_to_rfc3339(chrono::Utc::now().timestamp() - FINISHED_RETENTION_SECS);
    env.exec(
        r#"DELETE FROM "Request" WHERE "Status" IN ('accepted', 'rejected', 'timedout') AND "Updated" < ?1"#,
        vec![SqlValue::Text(cutoff)],
    )
    .map(|_| ())
}

/// Insert or replace a request row (keyed on `Id`).
pub fn save(env: &Env, r: &Request) -> Result<()> {
    let j = |v: &Option<Value>| -> String { v.as_ref().map(|x| x.to_string()).unwrap_or_default() };
    env.exec(r#"DELETE FROM "Request" WHERE "Id" = ?1"#, vec![SqlValue::Text(r.id.clone())])?;
    env.exec(
        &format!(r#"INSERT INTO "Request" ({COLS}) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)"#),
        vec![
            SqlValue::Text(r.id.clone()),
            SqlValue::Text(r.kind.clone()),
            SqlValue::Text(r.host.clone()),
            SqlValue::Text(r.status.clone()),
            SqlValue::Text(r.account.clone().unwrap_or_default()),
            SqlValue::Text(j(&r.transaction)),
            SqlValue::Text(j(&r.value)),
            SqlValue::Text(j(&r.result)),
            SqlValue::Text(r.created.clone()),
            SqlValue::Text(r.updated.clone()),
        ],
    )?;
    Ok(())
}

/// Move a request from status `from` to status `to` in ONE guarded statement
/// (`UPDATE … WHERE "Status" = from`). Returns whether this call performed the
/// transition — false when the row is missing or was not in `from`. This is the
/// compare-and-swap the approval flow claims a request with, so two racing
/// callers can never both win.
pub fn transition(env: &Env, id: &str, from: &str, to: &str) -> Result<bool> {
    let changed = env.exec(
        r#"UPDATE "Request" SET "Status" = ?1, "Updated" = ?2 WHERE "Id" = ?3 AND "Status" = ?4"#,
        vec![
            SqlValue::Text(to.to_owned()),
            SqlValue::Text(crate::now_rfc3339()),
            SqlValue::Text(id.to_owned()),
            SqlValue::Text(from.to_owned()),
        ],
    )?;
    Ok(changed > 0)
}

fn row_to_request(row: &[SqlValue]) -> Request {
    let text = |i: usize| row.get(i).and_then(|v| v.as_text()).unwrap_or("").to_owned();
    let opt_json = |i: usize| -> Option<Value> {
        row.get(i).and_then(|v| v.as_text()).filter(|s| !s.is_empty()).and_then(|s| serde_json::from_str(s).ok())
    };
    let opt_text = |i: usize| -> Option<String> {
        row.get(i).and_then(|v| v.as_text()).filter(|s| !s.is_empty()).map(str::to_owned)
    };
    Request {
        id: text(0),
        kind: text(1),
        host: text(2),
        status: text(3),
        account: opt_text(4),
        transaction: opt_json(5),
        value: opt_json(6),
        result: opt_json(7),
        created: text(8),
        updated: text(9),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: &str, status: &str, stamp: &str) -> Request {
        Request { id: id.into(), kind: "test".into(), status: status.into(), created: stamp.into(), updated: stamp.into(), ..Default::default() }
    }

    /// The list is newest first, so 50 old rows cannot hide a new request.
    #[test]
    fn list_is_newest_first() {
        let env = Env::init_memory().unwrap();
        init(&env).unwrap();
        for i in 0..60 {
            save(&env, &row(&format!("req-old-{i:02}"), "accepted", &format!("2026-01-01T00:00:{i:02}.000000000Z"))).unwrap();
        }
        save(&env, &row("req-new", "pending", &crate::now_rfc3339())).unwrap();
        let listed = list(&env).unwrap();
        assert_eq!(listed.len(), 50);
        assert_eq!(listed[0].id, "req-new");
        assert_eq!(listed[1].id, "req-old-59");
    }

    /// Pruning drops only finished rows past the retention period.
    #[test]
    fn prune_drops_only_old_finished_rows() {
        let env = Env::init_memory().unwrap();
        init(&env).unwrap();
        let old = "2020-01-01T00:00:00.000000000Z";
        for status in ["accepted", "rejected", "timedout", "pending", "processing"] {
            save(&env, &row(&format!("old-{status}"), status, old)).unwrap();
        }
        save(&env, &row("new-accepted", "accepted", &crate::now_rfc3339())).unwrap();
        prune_finished(&env).unwrap();
        let mut left: Vec<String> = list(&env).unwrap().into_iter().map(|r| r.id).collect();
        left.sort();
        assert_eq!(left, ["new-accepted", "old-pending", "old-processing"]);
    }
}
