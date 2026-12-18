use super::{Connection, OptionalExtension, Result};
use crate::fed::FedInboxMessage;
use rusqlite::params;

const SCHEMA: &str = "
CREATE TABLE routed_mailbox (
    peer TEXT NOT NULL,
    origin_node TEXT NOT NULL,
    operation TEXT NOT NULL CHECK (operation IN ('send', 'reply')),
    id TEXT NOT NULL,
    grant_key TEXT NOT NULL CHECK (length(grant_key) > 0),
    admission_revision TEXT NOT NULL CHECK (length(admission_revision) > 0),
    expires_at INTEGER NOT NULL,
    envelope TEXT NOT NULL,
    PRIMARY KEY (peer, origin_node, operation, id)
)";

/// A trusted test input only. This projection is NOT production authority.
struct FixtureProjection<'a> {
    peer: &'a str,
    target: &'a str,
    origin: &'a super::Origin,
    grant_key: &'a str,
    revision: &'a str,
    expires_at: i64,
}

#[derive(Debug, PartialEq, Eq)]
enum Enqueued {
    Inserted,
    Duplicate,
    Refused,
}

fn enqueue(
    db: &mut Connection,
    fixture: &FixtureProjection<'_>,
    item: &FedInboxMessage,
) -> Result<Enqueued> {
    if item.origin != *fixture.origin || item.to.as_deref() != Some(fixture.target) {
        return Ok(Enqueued::Refused);
    }
    let operation = if item.in_reply_to.is_some() {
        "reply"
    } else {
        "send"
    };
    let envelope = serde_json::to_string(item)
        .map_err(|err| rusqlite::Error::ToSqlConversionFailure(Box::new(err)))?;
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let inserted = tx.execute(
        "INSERT INTO routed_mailbox
         (peer, origin_node, operation, id, grant_key, admission_revision, expires_at, envelope)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT (peer, origin_node, operation, id) DO NOTHING",
        params![
            fixture.peer,
            item.origin.node,
            operation,
            item.id,
            fixture.grant_key,
            fixture.revision,
            fixture.expires_at,
            envelope,
        ],
    )?;
    let outcome = if inserted == 1 {
        Enqueued::Inserted
    } else {
        let (stored_key, stored_envelope): (String, String) = tx.query_row(
            "SELECT grant_key, envelope FROM routed_mailbox
             WHERE peer=?1 AND origin_node=?2 AND operation=?3 AND id=?4",
            params![fixture.peer, item.origin.node, operation, item.id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        if stored_key != fixture.grant_key || stored_envelope != envelope {
            return Ok(Enqueued::Refused);
        }
        Enqueued::Duplicate
    };
    tx.commit()?;
    Ok(outcome)
}

#[test]
fn stamp_survives_reopen_without_restamping_and_legacy_reader_cannot_see_it() {
    let temp = tempfile::tempdir().unwrap();
    let db_path = temp.path().join("mailbox.db");
    let mut db = Connection::open(&db_path).unwrap();
    super::init_db(&db).unwrap();
    let existing = db
        .query_row(
            "SELECT name FROM sqlite_master WHERE name='routed_mailbox'",
            [],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .unwrap();
    assert_eq!(existing, None);
    db.execute_batch(SCHEMA).unwrap();
    let message = FedInboxMessage {
        id: "message".into(),
        origin: super::Origin::service("fixture", "origin"),
        body: "synthetic".into(),
        to: Some("service".into()),
        in_reply_to: None,
        attachments: Vec::new(),
    };
    let mut projection = FixtureProjection {
        peer: "leaf",
        target: "service",
        origin: &message.origin,
        grant_key: "fixture-grant",
        revision: "original",
        expires_at: 120,
    };
    assert_eq!(
        enqueue(&mut db, &projection, &message).unwrap(),
        Enqueued::Inserted
    );
    drop(db);

    let mut db = Connection::open(db_path).unwrap();
    projection.revision = "newer";
    assert_eq!(
        enqueue(&mut db, &projection, &message).unwrap(),
        Enqueued::Duplicate
    );
    let mut changed = message.clone();
    changed.body.push_str(" changed");
    assert_eq!(
        enqueue(&mut db, &projection, &changed).unwrap(),
        Enqueued::Refused
    );
    let stored: (String, String, i64) = db
        .query_row(
            "SELECT admission_revision, envelope, expires_at FROM routed_mailbox",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(stored.0, "original");
    assert_eq!(
        serde_json::from_str::<FedInboxMessage>(&stored.1).unwrap(),
        message
    );
    assert_eq!(stored.2, 120);
    assert!(super::get_next_peer_mailbox_message(&db, projection.peer)
        .unwrap()
        .is_none());
}
