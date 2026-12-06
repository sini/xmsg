//! Node-side message body capture (opt-in) and its on-demand export.
//!
//! With `--capture-message-bodies` a node keeps the text of each send it accepts in its own
//! database, for `--message-body-retention-secs`, so an owner's Mission Control can show it
//! on request. The policy row exists only while capture is on: no row means nothing is
//! stored and nothing is exported. Startup with capture off deletes every stored body.

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::observe_export::{Error, Scope};

/// Per-message cap on the stored text; longer bodies are cut on a char boundary and marked.
pub const MAX_MESSAGE_BODY_BYTES: usize = 16 * 1024;
pub const DEFAULT_RETENTION_SECS: u64 = 7 * 86400;

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS message_bodies (
    message_id TEXT PRIMARY KEY,
    created_at INTEGER NOT NULL,
    text TEXT NOT NULL,
    truncated INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_message_bodies_created_at ON message_bodies(created_at);
CREATE TABLE IF NOT EXISTS message_body_policy (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    retention_secs INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS message_body_audit (
    sequence INTEGER PRIMARY KEY, at INTEGER NOT NULL, peer TEXT NOT NULL,
    route TEXT NOT NULL, message_id TEXT NOT NULL, disposition TEXT NOT NULL,
    response_bytes INTEGER NOT NULL
);";

/// Applies the daemon's capture policy at startup. `None` turns capture off and deletes
/// every stored body; `Some(retention)` turns it on and purges bodies older than that.
/// Returns how many bodies were deleted.
pub fn install(conn: &Connection, retention_secs: Option<u64>) -> rusqlite::Result<usize> {
    let tx = conn.unchecked_transaction()?;
    let deleted = match retention_secs {
        None => {
            tx.execute("DELETE FROM message_body_policy", [])?;
            tx.execute("DELETE FROM message_bodies", [])?
        }
        Some(retention) => {
            tx.execute(
                "INSERT OR REPLACE INTO message_body_policy(singleton, retention_secs) VALUES (1, ?1)",
                [i64::try_from(retention).unwrap_or(i64::MAX)],
            )?;
            purge(&tx)?
        }
    };
    tx.commit()?;
    Ok(deleted)
}

fn retention(conn: &Connection) -> rusqlite::Result<Option<i64>> {
    conn.query_row(
        "SELECT retention_secs FROM message_body_policy WHERE singleton = 1",
        [],
        |r| r.get(0),
    )
    .optional()
}

fn cutoff(retention: i64) -> i64 {
    crate::storage::now_epoch_secs().saturating_sub(retention)
}

/// Stores an accepted send's body when capture is on; a no-op when it is off.
pub fn capture(
    conn: &Connection,
    message_id: &str,
    text: &str,
    created_at: i64,
) -> rusqlite::Result<()> {
    if retention(conn)?.is_none() {
        return Ok(());
    }
    let (text, truncated) = truncate(text);
    conn.execute(
        "INSERT OR REPLACE INTO message_bodies(message_id, created_at, text, truncated) VALUES (?1, ?2, ?3, ?4)",
        params![message_id, created_at, text, truncated],
    )?;
    Ok(())
}

/// Drops the body of a send that was not delivered, with its message record.
pub fn forget(conn: &Connection, message_id: &str) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM message_bodies WHERE message_id = ?1",
        [message_id],
    )?;
    Ok(())
}

/// Deletes bodies past the retention window (all of them when capture is off).
pub fn purge(conn: &Connection) -> rusqlite::Result<usize> {
    match retention(conn)? {
        Some(retention) => conn.execute(
            "DELETE FROM message_bodies WHERE created_at < ?1",
            [cutoff(retention)],
        ),
        None => conn.execute("DELETE FROM message_bodies", []),
    }
}

fn truncate(text: &str) -> (&str, bool) {
    if text.len() <= MAX_MESSAGE_BODY_BYTES {
        return (text, false);
    }
    let mut end = MAX_MESSAGE_BODY_BYTES;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    (&text[..end], true)
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageQuery {
    #[serde(default)]
    pub v: u8,
    pub message_id: String,
}

impl MessageQuery {
    pub fn validate(&self) -> Result<(), Error> {
        if self.v != 2
            || self.message_id.is_empty()
            || self.message_id.len() > 256
            || !self.message_id.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(Error::BadQuery);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExportMessageBody {
    pub created_at: i64,
    pub text: String,
    pub truncated: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExportMessageBodyResponse {
    pub v: u8,
    pub node: String,
    pub message_id: String,
    pub body: Option<ExportMessageBody>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoints: Option<(String, String)>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReadError {
    /// Capture is off on this node: nothing is stored, so nothing is exported.
    Disabled,
    Unavailable,
}

/// Reads one message's body for an authenticated peer under `scope`, applying the same
/// both-endpoints `targets` rule as reply text, and commits a `released` (or `empty`)
/// audit row before returning: an audit that cannot be written releases nothing.
pub fn export(
    conn: &Connection,
    scope: &Scope,
    peer: &str,
    route: &str,
    message_id: &str,
) -> Result<ExportMessageBodyResponse, ReadError> {
    let refuse = |disposition: &str| {
        let _ = audit(conn, peer, route, message_id, disposition, 0);
    };
    let Some(retention) = retention(conn).map_err(|_| ReadError::Unavailable)? else {
        refuse("disabled");
        return Err(ReadError::Disabled);
    };
    let stored = conn
        .query_row(
            "SELECT created_at, text, truncated FROM message_bodies WHERE message_id = ?1 AND created_at >= ?2",
            params![message_id, cutoff(retention)],
            |r| {
                Ok(ExportMessageBody {
                    created_at: r.get(0)?,
                    text: r.get(1)?,
                    truncated: r.get(2)?,
                })
            },
        )
        .optional()
        .map_err(|_| ReadError::Unavailable)?;
    let endpoints = crate::storage::get_message_endpoints(conn, message_id)
        .map_err(|_| ReadError::Unavailable)?
        .map(|(from, to)| {
            (
                crate::observe_export::normalize_message_endpoint(&from).to_owned(),
                crate::observe_export::normalize_message_endpoint(&to).to_owned(),
            )
        });
    let allowed = !scope.has_targets()
        || endpoints
            .as_ref()
            .is_some_and(|(from, to)| scope.allows(from) && scope.allows(to));
    let response = ExportMessageBodyResponse {
        v: 2,
        node: scope.node().to_owned(),
        message_id: message_id.to_owned(),
        body: stored.filter(|_| allowed),
        endpoints: endpoints.filter(|_| allowed),
    };
    let bytes = serde_json::to_vec(&response)
        .map_err(|_| ReadError::Unavailable)?
        .len();
    let disposition = if response.body.is_some() {
        "released"
    } else {
        "empty"
    };
    audit(conn, peer, route, message_id, disposition, bytes).map_err(|_| ReadError::Unavailable)?;
    Ok(response)
}

fn audit(
    conn: &Connection,
    peer: &str,
    route: &str,
    message_id: &str,
    disposition: &str,
    bytes: usize,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO message_body_audit(at, peer, route, message_id, disposition, response_bytes) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            crate::storage::now_epoch_secs(),
            peer,
            route,
            message_id,
            disposition,
            bytes as i64
        ],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        crate::storage::init_db(&conn).unwrap();
        conn
    }

    fn count(conn: &Connection) -> i64 {
        conn.query_row("SELECT count(*) FROM message_bodies", [], |r| r.get(0))
            .unwrap()
    }

    #[test]
    fn msgbody_capture_off_stores_nothing_and_refuses_export() {
        let conn = db();
        install(&conn, None).unwrap();
        capture(
            &conn,
            "m-1",
            "MSGBODY_OFF_CANARY",
            crate::storage::now_epoch_secs(),
        )
        .unwrap();
        assert_eq!(count(&conn), 0, "capture off stored a body");
        let scope = Scope::new("n1", "collector", None, false).unwrap();
        assert_eq!(
            export(&conn, &scope, "collector", "direct", "m-1"),
            Err(ReadError::Disabled)
        );
        // Positive control: the same capture with the opt-in on stores the body.
        install(&conn, Some(DEFAULT_RETENTION_SECS)).unwrap();
        capture(
            &conn,
            "m-1",
            "MSGBODY_OFF_CANARY",
            crate::storage::now_epoch_secs(),
        )
        .unwrap();
        assert_eq!(count(&conn), 1);
    }

    /// Sends through the bus to `to`; "pi-msgbody" is a live pi session (this test process).
    #[cfg(target_os = "linux")]
    async fn send_through_the_bus(capture_on: bool, to: &str, text: &str) -> Connection {
        use std::sync::{atomic::AtomicU64, Arc, Mutex};
        let conn = db();
        install(&conn, capture_on.then_some(DEFAULT_RETENTION_SECS)).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let state = Arc::new(crate::http::AppState {
            max_attachment_bytes: 8 * 1024 * 1024,
            sessions_dirs: vec![dir.path().join("sessions")],
            agy_config: crate::agy::AgyConfig {
                presence_dir: dir.path().join("presence"),
                brain_dir: dir.path().join("brain"),
                ..Default::default()
            },
            agy_store: crate::agy::new_agy_store(),
            pi_store: crate::pi::new_pi_store(),
            pi_notify_tx: tokio::sync::broadcast::channel(16).0,
            svc_store: crate::svc::new_svc_store(),
            svc_notify_tx: tokio::sync::broadcast::channel(16).0,
            node_name: "msgbody-host".into(),
            max_body: 65536,
            request_counter: AtomicU64::new(1),
            db: Arc::new(Mutex::new(conn)),
            notify_tx: tokio::sync::broadcast::channel(16).0,
            reply_ttl: std::time::Duration::from_secs(3600),
            idempotency_ttl: std::time::Duration::from_secs(86400),
            long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
            fed_state: None,
        });
        let pid = std::process::id();
        let start =
            crate::process::starttime(std::path::Path::new(crate::process::LIVE_PROC_ROOT), pid)
                .unwrap();
        let session = format!("pi:{pid}:{start}");
        state.pi_store.write().unwrap().insert(
            session.clone(),
            crate::pi::PiSessionInfo {
                pid,
                session_id: session,
                name: Some("pi-msgbody".into()),
                starttime: start,
                registered_at: 1000,
                cwd: "/tmp".into(),
                reg: String::new(),
            },
        );
        let sender = crate::surface::Sender::Anonymous("msgbody-sender".into());
        let sent = crate::surface::send(&state, &sender, to, text, None).await;
        assert_eq!(sent.is_ok(), to == "pi-msgbody", "{:?}", sent.err());
        let state = Arc::try_unwrap(state).ok().unwrap();
        Arc::try_unwrap(state.db)
            .ok()
            .unwrap()
            .into_inner()
            .unwrap()
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn msgbody_an_accepted_send_is_captured_only_with_the_opt_in() {
        let on = send_through_the_bus(true, "pi-msgbody", "MSGBODY_SEND_BODY").await;
        let rows: Vec<(String, String)> = on
            .prepare(
                "SELECT m.id, b.text FROM messages m JOIN message_bodies b ON b.message_id = m.id",
            )
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(
            rows.len(),
            1,
            "the send's body was not captured under its message id"
        );
        assert_eq!(rows[0].1, "MSGBODY_SEND_BODY");
        let off = send_through_the_bus(false, "pi-msgbody", "MSGBODY_SEND_BODY").await;
        let messages: i64 = off
            .query_row("SELECT count(*) FROM messages", [], |r| r.get(0))
            .unwrap();
        assert_eq!(messages, 1, "control: the send was recorded");
        assert_eq!(count(&off), 0, "capture off stored the send's body");
        // A send that is not delivered leaves neither its record nor its body.
        let failed = send_through_the_bus(true, "nobody-here", "MSGBODY_SEND_BODY").await;
        assert_eq!(count(&failed), 0, "an undelivered send kept its body");
    }

    #[test]
    fn msgbody_turning_capture_off_deletes_stored_bodies() {
        let conn = db();
        install(&conn, Some(DEFAULT_RETENTION_SECS)).unwrap();
        let now = crate::storage::now_epoch_secs();
        capture(&conn, "m-1", "one", now).unwrap();
        capture(&conn, "m-2", "two", now).unwrap();
        assert_eq!(count(&conn), 2);
        assert_eq!(install(&conn, Some(DEFAULT_RETENTION_SECS)).unwrap(), 0);
        assert_eq!(count(&conn), 2, "restart with capture on kept fresh bodies");
        assert_eq!(install(&conn, None).unwrap(), 2);
        assert_eq!(count(&conn), 0, "capture off left stored bodies behind");
    }

    #[test]
    fn msgbody_retention_purge_and_read_window() {
        let conn = db();
        install(&conn, Some(3600)).unwrap();
        let now = crate::storage::now_epoch_secs();
        capture(&conn, "old", "OLD_BODY", now - 7200).unwrap();
        capture(&conn, "new", "NEW_BODY", now).unwrap();
        let scope = Scope::new("n1", "collector", None, false).unwrap();
        // An expired body is not exported even before the purge runs.
        let old = export(&conn, &scope, "collector", "direct", "old").unwrap();
        assert!(old.body.is_none(), "expired body exported");
        // The existing reply purge path removes it.
        crate::storage::purge_replies(&conn, 604800).unwrap();
        let left: Vec<String> = conn
            .prepare("SELECT message_id FROM message_bodies")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(left, vec!["new".to_string()]);
        let new = export(&conn, &scope, "collector", "direct", "new").unwrap();
        assert_eq!(new.body.unwrap().text, "NEW_BODY");
    }

    #[test]
    fn msgbody_size_cap_truncates_on_char_boundary_and_marks_it() {
        let conn = db();
        install(&conn, Some(DEFAULT_RETENTION_SECS)).unwrap();
        let long = format!("é{}", "x".repeat(MAX_MESSAGE_BODY_BYTES));
        capture(&conn, "big", &long, crate::storage::now_epoch_secs()).unwrap();
        capture(&conn, "small", "short", crate::storage::now_epoch_secs()).unwrap();
        let scope = Scope::new("n1", "collector", None, false).unwrap();
        let big = export(&conn, &scope, "collector", "direct", "big")
            .unwrap()
            .body
            .unwrap();
        assert!(big.truncated);
        assert!(big.text.len() <= MAX_MESSAGE_BODY_BYTES);
        assert!(big.text.len() >= MAX_MESSAGE_BODY_BYTES - 1);
        let small = export(&conn, &scope, "collector", "direct", "small")
            .unwrap()
            .body
            .unwrap();
        assert!(!small.truncated);
        assert_eq!(small.text, "short");
    }

    #[test]
    fn msgbody_targets_need_both_endpoints_and_audit_is_fail_closed() {
        let conn = db();
        install(&conn, Some(DEFAULT_RETENTION_SECS)).unwrap();
        let now = crate::storage::now_epoch_secs();
        conn.execute(
            "INSERT INTO messages(id,created_at,session_id,from_name,bytes,outcome) VALUES('m-t',?1,'receiver','alice · sender@n1',1,'queued')",
            [now],
        )
        .unwrap();
        capture(&conn, "m-t", "TARGETS_BODY", now).unwrap();
        let one = vec!["sender".to_string()];
        let both = vec!["sender".to_string(), "receiver".to_string()];
        let narrow = Scope::new("n1", "collector", Some(&one), false).unwrap();
        let wide = Scope::new("n1", "collector", Some(&both), false).unwrap();
        let hidden = export(&conn, &narrow, "collector", "direct", "m-t").unwrap();
        assert!(
            hidden.body.is_none(),
            "either-endpoint targets released the body"
        );
        let shown = export(&conn, &wide, "collector", "direct", "m-t").unwrap();
        assert_eq!(shown.body.unwrap().text, "TARGETS_BODY");
        let dispositions: Vec<String> = conn
            .prepare("SELECT disposition FROM message_body_audit ORDER BY sequence")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(dispositions, vec!["empty", "released"]);
        conn.execute_batch("DROP TABLE message_body_audit").unwrap();
        assert_eq!(
            export(&conn, &wide, "collector", "direct", "m-t"),
            Err(ReadError::Unavailable),
            "a failed audit released the body"
        );
    }
}
