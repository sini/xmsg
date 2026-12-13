use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::Path;

use crate::message_body::{ExportMessageBody, ReadError};

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS recipient_body_policy (
    singleton INTEGER PRIMARY KEY CHECK (singleton=1)
);
CREATE TABLE IF NOT EXISTS recipient_message_bodies (
    message_id TEXT PRIMARY KEY, created_at INTEGER NOT NULL, receipt TEXT NOT NULL,
    text TEXT NOT NULL, truncated INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_recipient_message_bodies_age ON recipient_message_bodies(created_at);
";

#[derive(Clone, Debug, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub sender: String,
    pub recipient: String,
    pub state_epoch: String,
    pub incarnation: u64,
}

impl Receipt {
    pub(crate) fn valid(&self) -> bool {
        [&self.sender, &self.recipient].into_iter().all(|address| {
            address.len() <= 256
                && address.bytes().all(|byte| byte.is_ascii_graphic())
                && address
                    .rsplit_once('@')
                    .is_some_and(|(id, node)| !id.is_empty() && !node.is_empty())
        }) && self.state_epoch.len() == 32
            && self
                .state_epoch
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            && self.incarnation > 0
    }
}

pub fn install(db: &Connection, enable: bool) -> rusqlite::Result<()> {
    let tx = db.unchecked_transaction()?;
    if enable {
        tx.execute("INSERT OR IGNORE INTO recipient_body_policy VALUES (1)", [])?;
    } else {
        tx.execute("DELETE FROM recipient_body_policy", [])?;
        tx.execute("DELETE FROM recipient_message_bodies", [])?;
    }
    tx.commit()
}

fn retention(db: &Connection) -> rusqlite::Result<Option<i64>> {
    db.query_row(
        "SELECT m.retention_secs FROM message_body_policy m JOIN recipient_body_policy r
         ON m.singleton=r.singleton WHERE r.singleton=1",
        [],
        |row| row.get(0),
    )
    .optional()
}

pub(crate) fn purge(db: &Connection) -> rusqlite::Result<usize> {
    match retention(db)? {
        Some(seconds) => db.execute(
            "DELETE FROM recipient_message_bodies WHERE created_at < ?1",
            [crate::storage::now_epoch_secs().saturating_sub(seconds)],
        ),
        None => db.execute("DELETE FROM recipient_message_bodies", []),
    }
}

pub(crate) fn current_incarnation(
    db: &Connection,
    proc_root: &Path,
    recipient: &str,
    expected_owner: Option<u32>,
) -> rusqlite::Result<Option<(String, u64)>> {
    let Some((id, _)) = recipient.rsplit_once('@') else {
        return Ok(None);
    };
    let row = db
        .query_row(
            "SELECT m.state_epoch,a.incarnation,a.owner_pid,a.owner_started_at,a.owner_boot_id
         FROM session_activity a JOIN session_activity_meta m ON m.singleton=1
         WHERE a.address=?1 AND a.ended_at IS NULL",
            [id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Option<u32>>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                    row.get::<_, Option<String>>(4)?,
                ))
            },
        )
        .optional()?;
    let Some((epoch, incarnation, Some(pid), Some(start), Some(boot))) = row else {
        return Ok(None);
    };
    let Ok(incarnation) = u64::try_from(incarnation) else {
        return Ok(None);
    };
    let eligible = expected_owner.is_none_or(|owner| owner == pid)
        && crate::process_identity::boot_id_for_proc_root(proc_root).as_deref() == Some(&boot)
        && crate::registry::is_pid_live_in(proc_root, pid, &start.to_string());
    Ok(eligible.then_some((epoch, incarnation)))
}

pub(crate) fn bind(
    db: &Connection,
    proc_root: &Path,
    sender: String,
    recipient: String,
    owner: u32,
) -> rusqlite::Result<Option<Receipt>> {
    if retention(db)?.is_none() {
        return Ok(None);
    }
    let Some((state_epoch, incarnation)) =
        current_incarnation(db, proc_root, &recipient, Some(owner))?
    else {
        return Ok(None);
    };
    let receipt = Receipt {
        sender,
        recipient,
        state_epoch,
        incarnation,
    };
    Ok(receipt.valid().then_some(receipt))
}

fn remains_current(db: &Connection, proc_root: &Path, receipt: &Receipt) -> rusqlite::Result<bool> {
    Ok(
        current_incarnation(db, proc_root, &receipt.recipient, None)?.is_some_and(
            |(epoch, incarnation)| {
                epoch == receipt.state_epoch && incarnation == receipt.incarnation
            },
        ),
    )
}

pub(crate) fn capture(
    db: &Connection,
    proc_root: &Path,
    message_id: &str,
    receipt: &Receipt,
    text: &str,
) -> rusqlite::Result<()> {
    if retention(db)?.is_none() || !remains_current(db, proc_root, receipt)? {
        return Ok(());
    }
    let (text, truncated) = crate::message_body::truncate(text);
    let receipt = serde_json::to_string(receipt).map_err(|_| rusqlite::Error::InvalidQuery)?;
    db.execute(
        "INSERT INTO recipient_message_bodies VALUES (?1,?2,?3,?4,?5)
         ON CONFLICT(message_id) DO NOTHING",
        params![
            message_id,
            crate::storage::now_epoch_secs(),
            receipt,
            text,
            truncated
        ],
    )?;
    Ok(())
}

pub(crate) fn export(
    db: &Connection,
    proc_root: &Path,
    scope: &crate::observe_export::Scope,
    peer: &str,
    message_id: &str,
    receipt: &Receipt,
) -> Result<Option<ExportMessageBody>, ReadError> {
    let record = || -> rusqlite::Result<Option<ExportMessageBody>> {
        let Some(seconds) = retention(db)? else {
            return Ok(None);
        };
        if !receipt.valid()
            || receipt.recipient.rsplit_once('@').map(|(_, node)| node) != Some(scope.node())
            || !scope.allows(&receipt.recipient)
            || !remains_current(db, proc_root, receipt)?
        {
            return Ok(None);
        }
        let encoded = serde_json::to_string(receipt).map_err(|_| rusqlite::Error::InvalidQuery)?;
        db.query_row(
            "SELECT created_at,text,truncated FROM recipient_message_bodies
             WHERE message_id=?1 AND receipt=?2 AND created_at>=?3",
            params![
                message_id,
                encoded,
                crate::storage::now_epoch_secs().saturating_sub(seconds)
            ],
            |row| {
                Ok(ExportMessageBody {
                    created_at: row.get(0)?,
                    text: row.get(1)?,
                    truncated: row.get(2)?,
                })
            },
        )
        .optional()
    };
    let body = record().map_err(|_| ReadError::Unavailable)?;
    crate::message_body::audit(
        db,
        peer,
        "recipient",
        message_id,
        if body.is_some() { "released" } else { "denied" },
        body.as_ref().map_or(0, |body| body.text.len()),
    )
    .map_err(|_| ReadError::Unavailable)?;
    Ok(body)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn only_the_attested_recipient_incarnation_can_read_its_copy() {
        let db = Connection::open_in_memory().unwrap();
        crate::storage::init_db(&db).unwrap();
        crate::message_body::install(&db, Some(3600)).unwrap();
        let proc_root = Path::new(crate::process::LIVE_PROC_ROOT);
        let pid = std::process::id();
        let start: i64 = crate::process::starttime(proc_root, pid)
            .unwrap()
            .parse()
            .unwrap();
        let boot = crate::process_identity::boot_id_for_proc_root(proc_root).unwrap();
        db.execute(
            "INSERT OR REPLACE INTO session_activity_meta VALUES (1, ?1, 1)",
            ["0123456789abcdef0123456789abcdef"],
        )
        .unwrap();
        db.execute(
            "INSERT INTO session_activity
             (address,harness,incarnation,owner_pid,owner_started_at,owner_boot_id,
              state,open_correlations,changed_at,fresh_at)
             VALUES ('worker','codex',1,?1,?2,?3,'idle','[]',1,1)",
            params![pid, start, boot],
        )
        .unwrap();
        let bind_worker = || {
            bind(
                &db,
                proc_root,
                "origin@gateway".into(),
                "worker@receiver".into(),
                pid,
            )
            .unwrap()
        };
        assert!(bind_worker().is_none());
        install(&db, true).unwrap();
        let receipt = bind_worker().unwrap();
        let scope = crate::observe_export::Scope::new(
            "receiver",
            "collector",
            Some(&["worker".into()]),
            false,
        )
        .unwrap();
        let blocked = crate::observe_export::Scope::new(
            "receiver",
            "collector",
            Some(&["other".into()]),
            false,
        )
        .unwrap();
        let read = |scope, receipt| {
            export(&db, proc_root, scope, "collector", "test-id", receipt).unwrap()
        };
        assert!(read(&scope, &receipt).is_none());
        capture(
            &db,
            proc_root,
            "test-id",
            &receipt,
            "synthetic inbox canary",
        )
        .unwrap();
        assert_eq!(
            read(&scope, &receipt).unwrap().text,
            "synthetic inbox canary"
        );
        assert!(read(&blocked, &receipt).is_none());
        let forged = Receipt {
            sender: "different@gateway".into(),
            ..receipt.clone()
        };
        assert!(read(&scope, &forged).is_none());
        db.execute(
            "UPDATE session_activity SET incarnation=2 WHERE address='worker'",
            [],
        )
        .unwrap();
        assert!(read(&scope, &receipt).is_none());
        install(&db, false).unwrap();
        assert!(bind_worker().is_none());
    }
}
