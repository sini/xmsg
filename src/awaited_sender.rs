//! The originating node owns replay progress and local delivery of remote stall notices.
use crate::{
    fed::messaging::wire::{AwaitedEvent, AwaitedPage},
    http::AppState,
    pairing::auth::{Operation, Resource},
    storage,
};
use rusqlite::{params, Connection, Error, OptionalExtension, Result};
use std::time::Duration;

pub(crate) fn init(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS awaited_sender_records(
            message_id TEXT PRIMARY KEY, node TEXT NOT NULL, principal TEXT NOT NULL,
            harness TEXT NOT NULL, session TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'pending',
            recipient TEXT NOT NULL DEFAULT '', registration TEXT NOT NULL DEFAULT '',
            target TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL DEFAULT 0,
            reply_id TEXT NOT NULL DEFAULT '', reply_delivered INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS awaited_sender_stream ON awaited_sender_records(node,principal,state);
        CREATE TABLE IF NOT EXISTS awaited_peer_cursors(
            node TEXT NOT NULL, principal TEXT NOT NULL, epoch TEXT NOT NULL DEFAULT '',
            seq INTEGER NOT NULL DEFAULT 0, continuation TEXT NOT NULL DEFAULT '', PRIMARY KEY(node,principal)
        );
        CREATE TABLE IF NOT EXISTS awaited_received_replies(
            message_id TEXT NOT NULL, reply_id TEXT NOT NULL, replier TEXT NOT NULL,
            PRIMARY KEY(message_id,reply_id)
        );
        CREATE TABLE IF NOT EXISTS awaited_sender_notices(
            message_id TEXT NOT NULL, generation INTEGER NOT NULL, notice_message_id TEXT UNIQUE NOT NULL,
            PRIMARY KEY(message_id,generation)
        );
        CREATE TABLE IF NOT EXISTS local_notice_outbox(
            notice_message_id TEXT PRIMARY KEY, message_id TEXT NOT NULL, body TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending', attempted_at INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS awaited_pending_delivery ON local_notice_outbox(status,attempted_at);
        CREATE INDEX IF NOT EXISTS awaited_outbox_root ON local_notice_outbox(message_id);
        CREATE TRIGGER IF NOT EXISTS awaited_sender_expire AFTER DELETE ON messages BEGIN
            DELETE FROM awaited_sender_records WHERE message_id=OLD.id;
        END;
        CREATE TRIGGER IF NOT EXISTS awaited_sender_cleanup AFTER DELETE ON awaited_sender_records BEGIN
            DELETE FROM awaited_sender_notices WHERE message_id=OLD.message_id;
            DELETE FROM local_notice_outbox WHERE message_id=OLD.message_id;
            DELETE FROM awaited_received_replies WHERE message_id=OLD.message_id;
            DELETE FROM awaited_peer_cursors WHERE node=OLD.node AND principal=OLD.principal AND NOT EXISTS
                (SELECT 1 FROM awaited_sender_records WHERE node=OLD.node AND principal=OLD.principal);
        END;",
    )
}

pub(crate) fn reserve(
    db: &Connection,
    id: &str,
    node: &str,
    principal: &str,
    harness: &str,
    session: &str,
) -> Result<()> {
    let prefix = if harness == "svc" { "s:" } else { "i:" };
    if session.is_empty() || principal.strip_prefix(prefix) != Some(session) {
        return Err(Error::InvalidQuery);
    }
    let changed = db.execute(
        "INSERT INTO awaited_sender_records(message_id,node,principal,harness,session)
         VALUES(?1,?2,?3,?4,?5)
         ON CONFLICT(message_id) DO UPDATE SET message_id=excluded.message_id
         WHERE node=excluded.node AND principal=excluded.principal
           AND harness=excluded.harness AND session=excluded.session",
        params![id, node, principal, harness, session],
    )?;
    if changed != 1 {
        return Err(Error::InvalidQuery);
    }
    db.execute(
        "INSERT OR IGNORE INTO awaited_peer_cursors(node,principal) VALUES(?,?)",
        params![node, principal],
    )?;
    Ok(())
}

pub(crate) fn release(db: &Connection, id: &str, harness: &str, session: &str) -> Result<bool> {
    let matched = db.execute(
        "UPDATE awaited_sender_records SET state=CASE WHEN state IN ('pending','open') THEN 'releasing' ELSE state END
         WHERE message_id=? AND harness=? AND session=?",
        params![id,harness,session],
    )?;
    Ok(matched == 1)
}

// A receipt can arrive before either the watch acceptance or the completion metadata.
pub(crate) fn record_reply(
    db: &Connection,
    id: &str,
    node: &str,
    replier_principal: &str,
    reply_id: &str,
) -> Result<()> {
    let Some(replier) = replier_principal.strip_prefix("i:") else {
        return Ok(());
    };
    if replier.is_empty() || reply_id.is_empty() {
        return Ok(());
    }
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM awaited_sender_records WHERE node=?)",
        [node],
        |row| row.get::<_, bool>(0),
    )? {
        return Ok(());
    }
    db.execute(
        "WITH RECURSIVE ancestry(id) AS (
             SELECT ?1 UNION
             SELECT r.message_id FROM replies r JOIN ancestry a ON r.pushed_message_id=a.id
         )
         INSERT OR IGNORE INTO awaited_received_replies(message_id,reply_id,replier)
         SELECT message_id,?3,?4 FROM awaited_sender_records
         WHERE message_id IN (SELECT id FROM ancestry) AND node=?2 AND (recipient='' OR recipient=?4)",
        params![id, node, reply_id, replier],
    )?;
    db.execute(
        "UPDATE awaited_sender_records SET reply_delivered=1
         WHERE node=?1 AND recipient=?2 AND reply_id=?3 AND EXISTS(
           SELECT 1 FROM awaited_received_replies r WHERE r.message_id=awaited_sender_records.message_id
             AND r.reply_id=?3 AND r.replier=?2)",
        params![node, replier, reply_id],
    )?;
    Ok(())
}

fn integer(value: u64) -> Result<i64> {
    i64::try_from(value).map_err(|_| Error::InvalidQuery)
}

pub(crate) fn apply(
    db: &Connection,
    node: &str,
    principal: &str,
    requested_epoch: &str,
    requested_seq: u64,
    page: &AwaitedPage,
) -> Result<()> {
    let tx = db.unchecked_transaction()?;
    let current: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM awaited_peer_cursors WHERE node=? AND principal=? AND epoch=? AND seq=?)",
        params![node,principal,requested_epoch,integer(requested_seq)?],|row|row.get(0),
    )?;
    if !current {
        return Ok(());
    }
    if page.epoch.is_empty()
        || (!page.reset && !requested_epoch.is_empty() && requested_epoch != page.epoch)
        || (page.reset && page.epoch == requested_epoch && page.snapshot_seq < requested_seq)
    {
        return Err(Error::InvalidQuery);
    }
    if page.reset && page.epoch != requested_epoch {
        tx.execute("UPDATE local_notice_outbox SET status='suppressed' WHERE status='pending'
            AND message_id IN (SELECT message_id FROM awaited_sender_records WHERE node=? AND principal=?)",
            params![node,principal])?;
    }
    let mut seq = requested_seq;
    for event in &page.events {
        if page.reset {
            if event.seq > page.snapshot_seq
                || (event.kind == "stall"
                    && (event.seq == 0
                        || (page.epoch == requested_epoch && event.seq <= requested_seq)))
            {
                return Err(Error::InvalidQuery);
            }
        } else {
            seq = seq.checked_add(1).ok_or(Error::InvalidQuery)?;
            if event.seq != seq {
                return Err(Error::InvalidQuery);
            }
        }
        apply_event(&tx, node, principal, event)?;
    }
    if page.reset {
        seq = if page.continuation.is_empty() {
            page.snapshot_seq
        } else if page.epoch != requested_epoch {
            0
        } else {
            requested_seq
        }
    }
    tx.execute(
        "UPDATE awaited_peer_cursors SET epoch=?,seq=?,continuation=? WHERE node=? AND principal=?",
        params![
            page.epoch,
            integer(seq)?,
            page.continuation,
            node,
            principal
        ],
    )?;
    tx.commit()
}

fn apply_event(db: &Connection, node: &str, principal: &str, event: &AwaitedEvent) -> Result<()> {
    let id = &event.message_id;
    let binding = db
        .query_row(
            "SELECT state,reply_id,node=?2 AND principal=?3 AND recipient=?4 AND registration=?5
         FROM awaited_sender_records WHERE message_id=?1",
            params![id, node, principal, event.recipient, event.registration],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, bool>(2)?,
                ))
            },
        )
        .optional()?;
    // The recipient can retain stream entries longer than our original message.
    let Some((state, reply_id, matches)) = binding else {
        return Ok(());
    };
    if !matches || state == "pending" || event.registration.is_empty() || event.recipient.is_empty()
    {
        return Err(Error::InvalidQuery);
    }
    match event.kind.as_str() {
        "open" => {}
        "stall" if event.generation > 0 && event.idle_ms > 0 => {
            if state != "open" {
                return Ok(());
            }
            let notice_id = format!("awaited-notice-{id}-{}", event.generation);
            let body = format!(
                "Awaited reply to {id} remains open. {}@{node} has been idle since {}.",
                event.recipient,
                storage::utc_rfc3339(event.idle_ms / 1000)
            );
            if db.execute("INSERT OR IGNORE INTO awaited_sender_notices(message_id,generation,notice_message_id) VALUES(?,?,?)",
                params![id,integer(event.generation)?,notice_id])?==1 {
                db.execute("INSERT INTO local_notice_outbox(notice_message_id,message_id,body) VALUES(?,?,?)",
                    params![notice_id,id,body])?;
            }
        }
        "completed"
            if !event.reply_id.is_empty()
                && (reply_id.is_empty() || reply_id == event.reply_id) =>
        {
            db.execute(
                "UPDATE awaited_sender_records SET state='completed', reply_id=?2,
                   reply_delivered=EXISTS(SELECT 1 FROM awaited_received_replies
                   WHERE message_id=?1 AND reply_id=?2 AND replier=?3)
                 WHERE message_id=?1 AND state<>'released'",
                params![id, event.reply_id, event.recipient],
            )?;
        }
        "released" => {
            db.execute("UPDATE awaited_sender_records SET state='released' WHERE message_id=? AND state<>'completed'", [id])?;
        }
        _ => return Err(Error::InvalidQuery),
    }
    Ok(())
}

struct Notice {
    id: String,
    message: String,
    node: String,
    recipient: String,
    harness: String,
    session: String,
    body: String,
}

fn pending(db: &Connection) -> Result<Vec<Notice>> {
    let mut statement = db.prepare(
        "SELECT o.notice_message_id,o.message_id,s.node,s.recipient,s.harness,s.session,o.body
         FROM local_notice_outbox o JOIN awaited_sender_records s USING(message_id)
         WHERE o.status='pending' AND s.state NOT IN ('releasing','released')
         ORDER BY o.attempted_at,o.rowid LIMIT 16",
    )?;
    let notices = statement
        .query_map([], |row| {
            Ok(Notice {
                id: row.get(0)?,
                message: row.get(1)?,
                node: row.get(2)?,
                recipient: row.get(3)?,
                harness: row.get(4)?,
                session: row.get(5)?,
                body: row.get(6)?,
            })
        })?
        .collect::<Result<Vec<_>>>()?;
    Ok(notices)
}

impl Notice {
    fn permitted(&self, state: &AppState) -> bool {
        let Some(fed) = state.fed_state.as_ref() else {
            return false;
        };
        let peers = fed.current_peers();
        let Some(peer) = peers.get(&self.node) else {
            return false;
        };
        let resource = Resource {
            target: Some(&self.session),
            principal: Some(&self.recipient),
            body_bytes: self.body.len() as u64,
            attachment_bytes: 0,
        };
        peer.targets
            .as_ref()
            .is_none_or(|targets| targets.contains(&self.session))
            && (peer.principals.is_empty() || peer.principals.contains(&self.recipient))
            && fed
                .authorize_peer_config_op(&peers, &peer.name, peer, Operation::Reply, &resource)
                .is_ok()
    }

    fn prepare(&self, db: &Connection) -> Result<bool> {
        let eligible:bool=db.query_row(
            "SELECT EXISTS(SELECT 1 FROM local_notice_outbox o JOIN awaited_sender_records s USING(message_id)
             WHERE o.notice_message_id=? AND o.status='pending' AND s.state NOT IN ('releasing','released')
               AND s.node=? AND s.recipient=? AND s.harness=? AND s.session=?)",
            params![self.id,self.node,self.recipient,self.harness,self.session],|row|row.get(0))?;
        if !eligible {
            return Ok(false);
        }
        if let Some(stored) = storage::get_message(db, &self.id)? {
            if stored.session_id != self.session
                || stored.recipient_harness != self.harness
                || stored.thread_id != self.message
                || stored.from_name != "xmsg"
            {
                return Err(Error::InvalidQuery);
            }
            if storage::outcome_reached(&stored.outcome) {
                self.ack(db)?;
                return Ok(false);
            }
            // A harness queue may have committed before the send outcome was persisted.
            let queued: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM svc_pending_messages WHERE id=?1
                  UNION ALL SELECT 1 FROM pi_pending_messages WHERE id=?1
                  UNION ALL SELECT 1 FROM agy_pending_messages WHERE id=?1
                  UNION ALL SELECT 1 FROM instance_queue WHERE id=?1)",
                [&self.id],
                |row| row.get(0),
            )?;
            if queued {
                storage::complete_message(db, &self.id, "queued", None)?;
                self.ack(db)?;
                return Ok(false);
            }
        } else {
            storage::insert_message(
                db,
                &storage::MessageRecord {
                    id: self.id.clone(),
                    created_at: storage::now_epoch_secs(),
                    session_id: self.session.clone(),
                    from_name: "xmsg".into(),
                    bytes: self.body.len(),
                    outcome: storage::KEY_PENDING.into(),
                    recipient_harness: self.harness.clone(),
                    return_harness: None,
                    return_session_id: None,
                    thread_id: self.message.clone(),
                    return_host: None,
                },
            )?;
        }
        Ok(true)
    }

    fn ack(&self, db: &Connection) -> Result<()> {
        db.execute(
            "UPDATE local_notice_outbox SET status='delivered' WHERE notice_message_id=?",
            [&self.id],
        )?;
        Ok(())
    }

    async fn send(&self, state: &AppState) -> Result<()> {
        {
            let db = state.db.lock().map_err(|_| Error::InvalidQuery)?;
            db.execute(
                "UPDATE local_notice_outbox SET attempted_at=? WHERE notice_message_id=?",
                params![storage::now_epoch_secs(), self.id],
            )?;
        }
        let Ok(target) = crate::http::resolve_target_session(state, &self.session).await else {
            return Ok(());
        };
        if !crate::claim::matches_session_or_continued_successor(
            &state.db,
            &state.agy_config.proc_root,
            &state.sessions_dirs,
            &state.node_name,
            (&self.harness, &self.session),
            (target.recipient_harness(), &target.session().session_id),
            state.reply_ttl.as_secs() as i64,
        )
        .await
            || !self.permitted(state)
        {
            return Ok(());
        }
        {
            let db = state.db.lock().map_err(|_| Error::InvalidQuery)?;
            let tx = crate::observe_effects::transaction(&state.db, &db)?;
            let send = self.prepare(&tx)?;
            tx.commit()?;
            if !send {
                return Ok(());
            }
        }
        if let Ok(Ok((_, _, outcome))) = tokio::time::timeout(
            Duration::from_secs(5),
            crate::surface::deliver_awaited_notice(
                &state.local(),
                &target,
                &self.id,
                &self.body,
                &state.node_name,
                &self.message,
            ),
        )
        .await
        {
            let db = state.db.lock().map_err(|_| Error::InvalidQuery)?;
            crate::observe_effects::autocommit_registered(&db, |conn| {
                storage::complete_message(conn, &self.id, outcome, None)
            })?;
            self.ack(&db)?;
        }
        Ok(())
    }
}

pub(crate) async fn deliver(state: &AppState) {
    let notices = state
        .db
        .lock()
        .ok()
        .and_then(|db| pending(&db).ok())
        .unwrap_or_default();
    for notice in notices {
        if let Err(error) = notice.send(state).await {
            tracing::warn!(%error,"awaited notice delivery pending");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn database() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        storage::init_db(&db).unwrap();
        init(&db).unwrap();
        opened(&db, "ask", "worker", "lead");
        db
    }

    fn opened(db: &Connection, id: &str, node: &str, session: &str) {
        db.execute(
            "INSERT INTO messages(id,created_at,session_id,from_name,bytes,outcome)
                    VALUES(?,1,'recipient',?,4,'delivered')",
            params![id, session],
        )
        .unwrap();
        reserve(db, id, node, &format!("s:{session}"), "svc", session).unwrap();
        db.execute("UPDATE awaited_sender_records SET state='open',recipient='recipient',registration='reg' WHERE message_id=?", [id]).unwrap();
    }

    fn event(seq: u64, kind: &str) -> AwaitedEvent {
        AwaitedEvent {
            seq,
            message_id: "ask".into(),
            recipient: "recipient".into(),
            registration: "reg".into(),
            kind: kind.into(),
            generation: if kind == "stall" { 7 } else { 0 },
            idle_ms: if kind == "stall" {
                1_700_000_000_000
            } else {
                0
            },
            reply_id: if kind == "completed" {
                "answer".into()
            } else {
                String::new()
            },
        }
    }

    fn page(events: Vec<AwaitedEvent>) -> AwaitedPage {
        AwaitedPage {
            epoch: "epoch".into(),
            events,
            ..Default::default()
        }
    }

    fn progress(db: &Connection) -> (String, i64, String, bool) {
        db.query_row(
            "SELECT epoch,seq,state,reply_delivered FROM awaited_sender_records JOIN awaited_peer_cursors USING(node,principal) WHERE message_id='ask'",
            [],|row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)),
        ).unwrap()
    }

    #[test]
    fn contiguous_prefix_commits_cursor_and_notices_together() {
        let db = database();
        let initial = progress(&db);
        let broken = page(vec![event(1, "stall"), event(3, "completed")]);
        assert!(apply(&db, "worker", "s:lead", "", 0, &broken).is_err());
        assert_eq!(progress(&db), initial);
        assert!(pending(&db).unwrap().is_empty());
        db.execute_batch(
            "CREATE TRIGGER fail_enqueue BEFORE INSERT ON local_notice_outbox
                        BEGIN SELECT RAISE(ABORT,'test outbox failure'); END;",
        )
        .unwrap();
        let ordered = page(vec![
            event(1, "stall"),
            event(2, "stall"),
            event(3, "completed"),
        ]);
        assert!(apply(&db, "worker", "s:lead", "", 0, &ordered).is_err());
        assert_eq!(progress(&db), initial);
        db.execute_batch("DROP TRIGGER fail_enqueue").unwrap();
        apply(&db, "worker", "s:lead", "", 0, &ordered).unwrap();
        assert_eq!(
            progress(&db),
            ("epoch".into(), 3, "completed".into(), false)
        );
        assert_eq!(pending(&db).unwrap().len(), 1);
        apply(
            &db,
            "worker",
            "s:lead",
            "epoch",
            3,
            &page(vec![event(4, "stall")]),
        )
        .unwrap();
        assert_eq!(pending(&db).unwrap().len(), 1);
    }

    #[test]
    fn event_authority_requires_peer_principal_recipient_and_registration() {
        let db = database();
        opened(&db, "other", "foreign", "lead");
        opened(&db, "delegate", "worker", "delegate");
        let stall = page(vec![event(1, "stall")]);
        for (node, principal) in [("foreign", "s:lead"), ("worker", "s:delegate")] {
            assert!(apply(&db, node, principal, "", 0, &stall).is_err());
        }
        for (recipient, registration) in [("recipient", "replaced"), ("other", "reg")] {
            let mut invalid = stall.clone();
            invalid.events[0].recipient = recipient.into();
            invalid.events[0].registration = registration.into();
            assert!(apply(&db, "worker", "s:lead", "", 0, &invalid).is_err());
        }
        assert!(pending(&db).unwrap().is_empty());
        assert!(reserve(&db, "ask", "foreign", "s:lead", "svc", "lead").is_err());
        apply(&db, "worker", "s:lead", "", 0, &stall).unwrap();
        assert_eq!(pending(&db).unwrap().len(), 1);
    }

    #[test]
    fn completion_and_its_actual_reply_are_independent_in_either_order() {
        for first in [true, false] {
            let db = database();
            for (node, principal, id) in [
                ("worker", "i:recipient", "check-in"),
                ("other", "i:recipient", "answer"),
                ("worker", "i:wrong", "answer"),
                ("worker", "s:recipient", "answer"),
            ] {
                record_reply(&db, "ask", node, principal, id).unwrap();
            }
            let parent = if first {
                db.execute_batch(
                    "INSERT INTO messages(id,created_at,session_id,from_name,bytes,outcome)
                     VALUES('plan',2,'lead','recipient',4,'delivered');
                     INSERT INTO replies(message_id,created_at,replier_session_id,text,pushed_message_id)
                     VALUES ('ask',2,'recipient','plan','plan'),('plan',3,'lead','continue','follow-up');",
                ).unwrap();
                "follow-up"
            } else {
                "ask"
            };
            let receipt = || record_reply(&db, parent, "worker", "i:recipient", "answer").unwrap();
            if first {
                receipt()
            }
            assert_eq!(progress(&db).2, "open");
            apply(
                &db,
                "worker",
                "s:lead",
                "",
                0,
                &page(vec![event(1, "completed")]),
            )
            .unwrap();
            assert_eq!(
                progress(&db),
                ("epoch".into(), 1, "completed".into(), first)
            );
            receipt();
            assert!(progress(&db).3);
            assert_eq!(
                storage::get_all_replies(&db, "ask").unwrap().len(),
                usize::from(first)
            );
        }
    }

    #[test]
    fn release_fences_delivery_and_preserves_authoritative_terminal_state() {
        for terminal in ["released", "completed"] {
            let db = database();
            assert!(!release(&db, "ask", "svc", "other").unwrap());
            assert!(!release(&db, "ask", "codex", "lead").unwrap());
            apply(
                &db,
                "worker",
                "s:lead",
                "",
                0,
                &page(vec![event(1, "stall")]),
            )
            .unwrap();
            let selected = pending(&db).unwrap().pop().unwrap();
            assert!(release(&db, "ask", "svc", "lead").unwrap());
            assert_eq!(progress(&db).2, "releasing");
            assert!(!selected.prepare(&db).unwrap());
            let mut later = event(2, "stall");
            later.generation += 1;
            apply(
                &db,
                "worker",
                "s:lead",
                "epoch",
                1,
                &page(vec![later, event(3, terminal)]),
            )
            .unwrap();
            assert!(release(&db, "ask", "svc", "lead").unwrap());
            assert_eq!(progress(&db), ("epoch".into(), 3, terminal.into(), false));
            let notices: i64 = db
                .query_row("SELECT count(*) FROM awaited_sender_notices", [], |r| {
                    r.get(0)
                })
                .unwrap();
            assert_eq!(notices, 1, "stall after local release");
        }
    }

    #[test]
    fn snapshot_replaces_epoch_then_replays_only_the_live_suffix() {
        let db = database();
        let first = page(vec![event(1, "stall")]);
        apply(&db, "worker", "s:lead", "", 0, &first).unwrap();
        let stale = pending(&db).unwrap().pop().unwrap();
        let mut reset = page(vec![event(0, "open")]);
        reset.epoch = "new".into();
        reset.reset = true;
        reset.snapshot_seq = 20;
        apply(&db, "worker", "s:lead", "epoch", 1, &reset).unwrap();
        assert!(!stale.prepare(&db).unwrap());
        let mut suffix = page(vec![event(21, "completed")]);
        assert!(apply(&db, "worker", "s:lead", "new", 20, &suffix).is_err());
        suffix.epoch = "new".into();
        apply(&db, "worker", "s:lead", "new", 20, &suffix).unwrap();
        apply(&db, "worker", "s:lead", "epoch", 1, &reset).unwrap();
        assert_eq!(progress(&db), ("new".into(), 21, "completed".into(), false));
        reset.snapshot_seq = 25;
        reset.events = vec![event(0, "completed")];
        apply(&db, "worker", "s:lead", "new", 21, &reset).unwrap();
        assert_eq!(progress(&db), ("new".into(), 25, "completed".into(), false));
    }

    #[tokio::test]
    async fn crash_before_delivery_and_after_inbox_commit_reuses_one_notice() {
        use std::sync::{Arc, Mutex};
        let dir = tempfile::tempdir().unwrap();
        let reopen = || {
            let db = Connection::open(dir.path().join("sender.db")).unwrap();
            storage::init_db(&db).unwrap();
            init(&db).unwrap();
            db
        };
        let db = reopen();
        opened(&db, "ask", "worker", "lead");
        apply(
            &db,
            "worker",
            "s:lead",
            "",
            0,
            &page(vec![event(1, "stall")]),
        )
        .unwrap();
        drop(db);

        let peers = |right: &str, target: &str| {
            let config = serde_json::json!({
                "worker": {
                    "address": "127.0.0.1:1", "pin": format!("sha256:{}", "a".repeat(64)),
                    "allow": [right], "targets": [target]
                }
            });
            Arc::new(crate::fed::PeersMap::load_from_json(&config.to_string()).unwrap())
        };
        let (_root, mut state) = crate::locator::tests::fixture();
        state.db = Arc::new(Mutex::new(reopen()));
        let mut fed = crate::executor_forward::tests::state(peers("send", "lead"));
        Arc::get_mut(&mut fed).unwrap().db = state.db.clone();
        state.fed_state = Some(fed.clone());
        let pid = std::process::id();
        state.svc_store.write().unwrap().insert(
            "lead".into(),
            crate::svc::SvcSessionInfo {
                session_id: "lead".into(),
                name: "lead".into(),
                pid,
                starttime: crate::process::starttime(&state.agy_config.proc_root, pid).unwrap(),
                cwd: "/".into(),
                registered_at: storage::now_epoch_secs(),
                token: 1,
                liveness: None,
            },
        );
        for (right, target) in [("send", "lead"), ("reply", "foreign")] {
            fed.fixture_replace_initial_peers(peers(right, target));
            deliver(&state).await;
            let db = state.db.lock().unwrap();
            assert_eq!(
                storage::count_pending_svc_messages(&db, "lead").unwrap(),
                0,
                "withdrawn {right} {target}"
            );
            assert_eq!(pending(&db).unwrap().len(), 1);
        }
        fed.fixture_replace_initial_peers(peers("reply", "lead"));
        state
            .db
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TEMP TRIGGER drop_ack BEFORE UPDATE OF status ON local_notice_outbox
             BEGIN SELECT RAISE(ABORT,'simulated lost ACK'); END;",
            )
            .unwrap();
        deliver(&state).await;
        drop(fed);
        drop(state);

        let db = reopen();
        let retry = pending(&db).unwrap().pop().unwrap();
        assert_eq!(retry.id, "awaited-notice-ask-7");
        assert_eq!(storage::count_pending_svc_messages(&db, "lead").unwrap(), 1);
        let inbox = storage::get_next_pending_svc_message(&db, "lead")
            .unwrap()
            .unwrap();
        assert_eq!(inbox.id, retry.id);
        assert_eq!(inbox.in_reply_to.as_deref(), Some("ask"));
        assert!(inbox.text.contains("recipient@worker"));
        assert!(inbox.envelope.contains("notice for message_id=ask"));
        assert!(storage::ack_svc_message(&db, "lead", &inbox.id).unwrap());
        // Even if the service has already drained and pruned its queue, the committed inbox survives.
        db.execute("DELETE FROM svc_pending_messages WHERE id=?", [&inbox.id])
            .unwrap();
        assert!(
            !retry.prepare(&db).unwrap(),
            "a committed inbox was sent again"
        );
        assert!(pending(&db).unwrap().is_empty());
        let count: i64 = db
            .query_row(
                "SELECT count(*) FROM messages WHERE thread_id='ask' AND return_session_id IS NULL",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 1);
        storage::delete_message(&db, "ask").unwrap();
        for table in [
            "awaited_sender_records",
            "awaited_peer_cursors",
            "awaited_sender_notices",
            "local_notice_outbox",
        ] {
            let count: i64 = db
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
                .unwrap();
            assert_eq!(count, 0, "{table} retained expired state");
        }
    }

    #[tokio::test]
    async fn moved_claude_sender_receives_release_and_idle_notice_target() {
        use std::sync::{Arc, Mutex};
        const OLD: &str = "11111111-1111-4111-8111-111111111111";
        const NEW: &str = "22222222-2222-4222-8222-222222222222";
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let sessions_dir = root.join("sessions");
        let cwd = root.join("work");
        let projects_dir = root.join("projects").join(
            cwd.to_str()
                .unwrap()
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
                .collect::<String>(),
        );
        std::fs::create_dir_all(&cwd).unwrap();
        std::fs::create_dir_all(&sessions_dir).unwrap();
        std::fs::create_dir_all(&projects_dir).unwrap();

        let (_fix_dir, mut state) = crate::locator::tests::fixture();
        let db = Connection::open(root.join("sender.db")).unwrap();
        storage::init_db(&db).unwrap();
        init(&db).unwrap();
        let now = storage::now_epoch_secs();
        storage::mark_live(&db, NEW, "claude", now).unwrap();
        storage::insert_message(
            &db,
            &storage::MessageRecord {
                id: "ask-moved".into(),
                created_at: now,
                session_id: "worker".into(),
                from_name: "old".into(),
                bytes: 2,
                outcome: "delivered".into(),
                recipient_harness: "codex".into(),
                return_harness: Some("claude".into()),
                return_session_id: Some(OLD.into()),
                thread_id: "ask-moved".into(),
                return_host: None,
            },
        )
        .unwrap();
        let principal = format!("i:{OLD}");
        reserve(&db, "ask-moved", "worker", &principal, "claude", OLD).unwrap();
        db.execute(
            "UPDATE awaited_sender_records SET state='open',recipient='worker',registration='reg-1' WHERE message_id='ask-moved'",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO local_notice_outbox(notice_message_id,message_id,body)
             VALUES('awaited-notice-ask-moved-7','ask-moved','idle notice')",
            [],
        )
        .unwrap();
        let peers = serde_json::json!({
            "worker": {
                "address": "127.0.0.1:1", "pin": format!("sha256:{}", "a".repeat(64)),
                "allow": ["send", "reply"], "targets": [OLD]
            }
        });
        let peers = Arc::new(crate::fed::PeersMap::load_from_json(&peers.to_string()).unwrap());
        let mut fed = crate::executor_forward::tests::state(peers);
        state.db = Arc::new(Mutex::new(db));
        Arc::get_mut(&mut fed).unwrap().db = state.db.clone();
        state.fed_state = Some(fed);
        let pid = std::process::id();
        let sock_path = root.join("new.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let inbox = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let mut reader = tokio::io::BufReader::new(s);
            let mut line = String::new();
            tokio::io::AsyncBufReadExt::read_line(&mut reader, &mut line)
                .await
                .unwrap();
            line
        });
        state.agy_config.proc_root = root.join("proc");
        let proc_dir = state.agy_config.proc_root.join(pid.to_string());
        std::fs::create_dir_all(&proc_dir).unwrap();
        let start =
            crate::process::starttime(std::path::Path::new(crate::process::LIVE_PROC_ROOT), pid)
                .unwrap();
        let mut fields = vec!["0".to_string(); 52];
        fields[1] = "(claude)".to_string();
        fields[2] = "S".to_string();
        fields[21] = start.clone();
        std::fs::write(proc_dir.join("stat"), fields.join(" ")).unwrap();
        let _ = std::os::unix::fs::symlink(std::env::current_exe().unwrap(), proc_dir.join("exe"));
        std::fs::write(
            sessions_dir.join(format!("{pid}.json")),
            serde_json::to_vec(&serde_json::json!({
                "pid": pid,
                "sessionId": NEW,
                "cwd": cwd.to_string_lossy(),
                "status": "idle",
                "startedAt": 1700000000000i64,
                "updatedAt": 1700000000000i64,
                "procStart": start,
                "messagingSocketPath": sock_path.to_string_lossy(),
                "kind": "interactive",
                "entrypoint": "cli",
                "harness": "claude"
            }))
            .unwrap(),
        )
        .unwrap();
        state.sessions_dirs = vec![sessions_dir];

        std::fs::write(
            projects_dir.join(format!("{OLD}.jsonl")),
            format!(
                r#"{{"type":"continued-in","sessionId":"{OLD}","continuedInSessionId":"{NEW}"}}"#
            ) + "\n",
        )
        .unwrap();

        // Notice target matching accepts the proven last registered successor.
        assert!(
            crate::claim::matches_session_or_continued_successor(
                &state.db,
                &state.agy_config.proc_root,
                &state.sessions_dirs,
                &state.node_name,
                ("claude", OLD),
                ("claude", NEW),
                state.reply_ttl.as_secs() as i64,
            )
            .await
        );
        if let Err(e) = crate::http::resolve_target_session(&state, OLD).await {
            panic!("resolve_target_session failed: {e:?}");
        }
        let p = pending(&state.db.lock().unwrap()).unwrap();
        assert_eq!(p.len(), 1);
        assert!(p[0].permitted(&state), "notice not permitted by fed config");
        // Deliver routes the notice to NEW's live socket.
        deliver(&state).await;
        let received = tokio::time::timeout(Duration::from_secs(5), inbox)
            .await
            .expect("moved sender inbox timed out")
            .unwrap();
        assert!(received.contains("idle notice"), "{received}");
        let db = state.db.lock().unwrap();
        assert!(pending(&db).unwrap().is_empty());
    }
}
