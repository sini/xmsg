//! The mailbox owner appends lifecycle facts inside the watch transition transaction.
use crate::fed::PeersMap;
use rusqlite::{params, Connection, Result};

pub(crate) fn init(db: &Connection) -> Result<()> {
    db.execute_batch("
 CREATE TABLE IF NOT EXISTS awaited_bindings(
 message_id TEXT PRIMARY KEY,node TEXT NOT NULL,principal TEXT NOT NULL,
 recipient TEXT NOT NULL, registration TEXT NOT NULL,
 terminal TEXT NOT NULL DEFAULT 'open',reply_id TEXT NOT NULL DEFAULT '');
 CREATE TABLE IF NOT EXISTS awaited_streams(
 node TEXT NOT NULL,principal TEXT NOT NULL,policy TEXT NOT NULL,origin TEXT NOT NULL DEFAULT '',
 epoch TEXT NOT NULL,seq INTEGER NOT NULL DEFAULT 0, floor INTEGER NOT NULL DEFAULT 0,
 rotated INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(node,principal));
 CREATE TABLE IF NOT EXISTS awaited_events(
 node TEXT NOT NULL,principal TEXT NOT NULL,seq INTEGER NOT NULL,
 message_id TEXT NOT NULL,kind TEXT NOT NULL,generation INTEGER NOT NULL,idle_ms INTEGER NOT NULL,
 PRIMARY KEY(node,principal,seq));
 CREATE TABLE IF NOT EXISTS awaited_snapshots(
 node TEXT NOT NULL,principal TEXT NOT NULL,token TEXT NOT NULL,cut INTEGER NOT NULL,
 message_id TEXT NOT NULL,payload BLOB NOT NULL,PRIMARY KEY(node,principal,token));
 CREATE INDEX IF NOT EXISTS awaited_snapshot_root ON awaited_snapshots(message_id);
 CREATE INDEX IF NOT EXISTS awaited_event_root ON awaited_events(message_id);
 CREATE TRIGGER IF NOT EXISTS awaited_expire AFTER DELETE ON messages BEGIN
 UPDATE awaited_streams SET floor=max(floor,coalesce((SELECT max(seq) FROM awaited_events WHERE message_id=OLD.id),0))
 WHERE (node,principal) IN (SELECT node,principal FROM awaited_bindings WHERE message_id=OLD.id);
 DELETE FROM awaited_snapshots WHERE message_id=OLD.id;
 DELETE FROM awaited_events WHERE message_id=OLD.id;
 DELETE FROM awaited_bindings WHERE message_id=OLD.id;
 END;")
}

pub(crate) fn authorize(
    db: &Connection,
    node: &str,
    principal: &str,
    peers: &PeersMap,
) -> Result<()> {
    let policy = policy_key(peers, node, principal);
    rotate(db, node, principal, &policy)?;
    let origin = peers.canonical_name(node).unwrap_or(node);
    db.execute(
        "UPDATE awaited_streams SET origin=? WHERE node=? AND principal=? AND origin<>?",
        params![origin, node, principal, origin],
    )?;
    Ok(())
}

fn policy_key(peers: &PeersMap, node: &str, principal: &str) -> String {
    use crate::pairing::auth::{LegacyPredicates, Operation, Resource};
    let Some(peer) = peers.get(node) else {
        return String::new();
    };
    let predicate = LegacyPredicates::from_peer(peer);
    let granted = predicate.allows(
        Operation::Send,
        &Resource {
            principal: principal.split_once(':').map(|(_, key)| key),
            ..Resource::default()
        },
    );
    serde_json::to_string(&(
        &peer.pin,
        &peer.identities,
        &peer.from,
        &peer.targets,
        peer.leaf,
        peer.is_outbound(),
        granted,
    ))
    .expect("watch policy consists of strings and flags")
}

// Persist rotations even if a revoke and regrant both happen between pulls.
pub(crate) fn refresh(db: &Connection, peers: &PeersMap) -> Result<()> {
    let tx = db.unchecked_transaction()?;
    let mut stmt = tx.prepare("SELECT node,principal FROM awaited_streams")?;
    let keys = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<Result<Vec<_>>>()?;
    drop(stmt);
    for (node, principal) in keys {
        authorize(&tx, &node, &principal, peers)?;
    }
    tx.commit()
}

fn rotate(db: &Connection, node: &str, principal: &str, policy: &str) -> Result<()> {
    let changed = db.execute(
        "INSERT INTO awaited_streams(node,principal,policy,epoch) VALUES(?1,?2,?3,lower(hex(randomblob(16))))
         ON CONFLICT(node,principal) DO UPDATE SET policy=excluded.policy,epoch=excluded.epoch,
            seq=0,floor=0,rotated=1 WHERE policy<>excluded.policy",
        params![node,principal,policy],
    )?;
    if changed != 0 {
        db.execute(
            "DELETE FROM awaited_events WHERE node=? AND principal=?",
            params![node, principal],
        )?;
        db.execute(
            "DELETE FROM awaited_snapshots WHERE node=? AND principal=?",
            params![node, principal],
        )?;
    }
    Ok(())
}

pub(crate) fn bind(
    db: &Connection,
    id: &str,
    node: &str,
    principal: &str,
    recipient: &str,
    registration: &str,
) -> Result<()> {
    db.execute("INSERT INTO awaited_bindings(message_id,node,principal,recipient,registration) VALUES(?,?,?,?,?)",params![id,node,principal,recipient,registration])?;
    Ok(())
}

fn append(db: &Connection, id: &str, kind: &str, generation: u64, idle_ms: i64) -> Result<bool> {
    if db.execute("UPDATE awaited_streams SET seq=seq+1 WHERE (node,principal) IN
 (SELECT node,principal FROM awaited_bindings WHERE message_id=?1)
 AND NOT EXISTS(SELECT 1 FROM mail_acceptance a WHERE a.intent_id=?1 AND a.origin<>awaited_streams.origin AND awaited_streams.origin<>'')",[id])?==0 {return Ok(false)}
    db.execute("INSERT INTO awaited_events SELECT node,principal,seq,?1,?2,?3,?4 FROM awaited_streams JOIN awaited_bindings USING(node,principal) WHERE message_id=?1",params![id,kind,generation as i64,idle_ms])?;
    Ok(true)
}

pub(crate) fn stall(db: &Connection, id: &str, generation: u64, idle_ms: i64) -> Result<bool> {
    append(db, id, "stall", generation, idle_ms)
}

pub(crate) fn complete(db: &Connection, id: &str, reply_id: &str) -> Result<()> {
    if db.execute("UPDATE awaited_bindings SET terminal='completed',reply_id=? WHERE message_id=? AND terminal='open'",params![reply_id,id])?!=0 {
 append(db,id,"completed",0,0)?;
 }
    Ok(())
}

#[cfg(feature = "mail-grpc")]
pub(crate) fn release(db: &Connection, id: &str, node: &str, principal: &str) -> Result<String> {
    let terminal: String = db.query_row(
        "SELECT terminal FROM awaited_bindings WHERE message_id=? AND node=? AND principal=?",
        params![id, node, principal],
        |r| r.get(0),
    )?;
    if terminal != "open" {
        return Ok(terminal);
    }
    if db.execute(
        "UPDATE awaited_replies SET closed=1 WHERE message_id=? AND closed=0",
        [id],
    )? != 1
    {
        return Err(rusqlite::Error::QueryReturnedNoRows);
    }
    db.execute(
        "UPDATE awaited_bindings SET terminal='released' WHERE message_id=?",
        [id],
    )?;
    append(db, id, "released", 0, 0)?;
    Ok("released".into())
}

#[cfg(feature = "mail-grpc")]
pub(crate) fn page(
    db: &Connection,
    node: &str,
    cursor: &crate::fed::messaging::wire::AwaitedCursor,
    allowed: impl Fn(&str, u64) -> bool,
) -> Result<crate::fed::messaging::wire::AwaitedPage> {
    read_page(db, node, cursor, allowed, false)
}

#[cfg(feature = "mail-grpc")]
pub(crate) fn snapshot(
    db: &Connection,
    node: &str,
    cursor: &crate::fed::messaging::wire::AwaitedCursor,
    allowed: impl Fn(&str, u64) -> bool,
) -> Result<crate::fed::messaging::wire::AwaitedPage> {
    read_page(db, node, cursor, allowed, true)
}

#[cfg(feature = "mail-grpc")]
fn read_page(
    db: &Connection,
    node: &str,
    cursor: &crate::fed::messaging::wire::AwaitedCursor,
    allowed: impl Fn(&str, u64) -> bool,
    force_snapshot: bool,
) -> Result<crate::fed::messaging::wire::AwaitedPage> {
    use crate::fed::messaging::wire::{AwaitedEvent, AwaitedPage};
    let (epoch, seq, floor, origin, rotated): (String, i64, i64, String, bool) = db.query_row(
        "SELECT epoch,seq,floor,origin,rotated FROM awaited_streams WHERE node=? AND principal=?",
        params![node, cursor.principal],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
    )?;
    let seq = seq as u64;
    let floor = floor as u64;
    use prost::Message;
    let owner = if origin.is_empty() { node } else { &origin };
    if !force_snapshot && !cursor.continuation.is_empty() && epoch == cursor.epoch {
        let mut stmt = db.prepare(
            "SELECT s.token,s.cut,s.payload,a.target_key,a.bytes FROM awaited_snapshots s
             JOIN mail_acceptance a ON a.intent_id=s.message_id
             WHERE s.node=? AND s.principal=? AND s.token>=?
             AND substr(s.token,1,26)=substr(?3,1,26) AND a.origin=?4 ORDER BY s.token LIMIT 65",
        )?;
        let mut rows = stmt.query(params![node, cursor.principal, cursor.continuation, owner])?;
        let mut page = AwaitedPage {
            epoch: epoch.clone(),
            reset: true,
            ..Default::default()
        };
        while let Some(row) = rows.next()? {
            let token: String = row.get(0)?;
            if page.events.is_empty() && cursor.continuation != token {
                break;
            }
            if page.events.len() == 64 {
                page.continuation = token;
                break;
            }
            if !allowed(&row.get::<_, String>(3)?, row.get::<_, i64>(4)? as u64) {
                return Err(rusqlite::Error::InvalidQuery);
            }
            page.snapshot_seq = row.get::<_, i64>(1)? as u64;
            page.events.push(
                AwaitedEvent::decode(row.get::<_, Vec<u8>>(2)?.as_slice())
                    .map_err(|_| rusqlite::Error::InvalidQuery)?,
            );
        }
        if !page.events.is_empty() {
            return Ok(page);
        }
    }
    let reset = force_snapshot
        || !cursor.continuation.is_empty()
        || (cursor.epoch.is_empty() && (rotated || cursor.seq != 0))
        || (!cursor.epoch.is_empty() && cursor.epoch != epoch)
        || cursor.seq < floor
        || cursor.seq > seq;
    let sql = if reset {
        "SELECT e.seq,b.message_id,recipient,registration,kind,generation,idle_ms,'',target_key,bytes
 FROM awaited_events e JOIN awaited_bindings b USING(message_id,node,principal)
 JOIN mail_acceptance a ON a.intent_id=b.message_id
 WHERE e.node=?1 AND e.principal=?2 AND e.seq>?3 AND kind='stall' AND a.origin=?4
 UNION ALL SELECT 0,b.message_id,recipient,registration,terminal,0,0,reply_id,target_key,bytes
 FROM awaited_bindings b JOIN mail_acceptance a ON a.intent_id=b.message_id
 WHERE node=?1 AND principal=?2 AND a.origin=?4"
    } else {
        "SELECT e.seq,b.message_id,recipient,registration,kind,generation,idle_ms,
 CASE WHEN kind='completed' THEN reply_id ELSE '' END,target_key,bytes
 FROM awaited_events e JOIN awaited_bindings b USING(message_id,node,principal)
 JOIN mail_acceptance a ON a.intent_id=b.message_id
 WHERE e.node=?1 AND e.principal=?2 AND e.seq>?3 AND a.origin=?4 ORDER BY e.seq LIMIT 64"
    };
    let mut stmt = db.prepare(sql)?;
    let after = if cursor.epoch != epoch { 0 } else { cursor.seq };
    let mut rows = stmt.query(params![
        node,
        cursor.principal,
        i64::try_from(after).map_err(|_| rusqlite::Error::InvalidQuery)?,
        owner
    ])?;
    let mut events = vec![];
    // Freeze the remaining pages at this transaction's cut. Recheck grants on every read.
    let mut continuation = String::new();
    let mut index = 0u64;
    if reset {
        db.execute(
            "DELETE FROM awaited_snapshots WHERE node=? AND principal=?",
            params![node, cursor.principal],
        )?;
    }
    let nonce = reset.then(ulid::Ulid::new);
    while let Some(r) = rows.next()? {
        if !allowed(&r.get::<_, String>(8)?, r.get::<_, i64>(9)? as u64) {
            if reset {
                continue;
            }
            return Err(rusqlite::Error::InvalidQuery);
        }
        let event = AwaitedEvent {
            seq: r.get::<_, i64>(0)? as u64,
            message_id: r.get(1)?,
            recipient: r.get(2)?,
            registration: r.get(3)?,
            kind: r.get(4)?,
            generation: r.get::<_, i64>(5)? as u64,
            idle_ms: r.get(6)?,
            reply_id: r.get(7)?,
        };
        if events.len() < 64 {
            events.push(event)
        } else {
            let token = format!(
                "{}-{index:016x}",
                nonce.ok_or(rusqlite::Error::InvalidQuery)?
            );
            if index == 0 {
                continuation = token.clone()
            }
            db.execute("INSERT INTO awaited_snapshots(node,principal,token,cut,message_id,payload) VALUES(?,?,?,?,?,?)",params![node,cursor.principal,token,seq as i64,event.message_id,event.encode_to_vec()])?;
            index += 1;
        }
    }
    Ok(AwaitedPage {
        epoch,
        reset,
        snapshot_seq: if reset { seq } else { 0 },
        events,
        continuation,
    })
}

#[cfg(all(test, feature = "mail-grpc"))]
mod tests {
    use super::*;
    use crate::fed::messaging::wire::AwaitedCursor;
    fn add(db: &Connection, node: &str, p: &str, id: &str) {
        rotate(db, node, p, "grant").unwrap();
        bind(db, id, node, p, "worker", "reg").unwrap();
        crate::awaited_reply::open(db, id).unwrap();
        db.execute("INSERT INTO mail_acceptance(intent_id,origin,digest,commit_id,target_key,session_id,from_name,bytes) VALUES(?1,?2,x'00',?1,'worker','worker','sender',1)",params![id,node]).unwrap();
    }
    fn start() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        crate::storage::init_db(&db).unwrap();
        db
    }
    #[test]
    fn interleaving_starts_each_principal_at_one() {
        let db = start();
        add(&db, "c", "i:p", "c1");
        for i in 1..=10 {
            stall(&db, "c1", i, 123).unwrap();
        }
        add(&db, "a", "i:p", "a1");
        add(&db, "a", "i:q", "a2");
        for i in 1..=3 {
            for id in ["a1", "c1", "a2"] {
                stall(&db, id, i + 10, 123).unwrap();
            }
        }
        for (node, p, id, n) in [
            ("a", "i:p", "a1", 3),
            ("a", "i:q", "a2", 3),
            ("c", "i:p", "c1", 13),
        ] {
            let c = AwaitedCursor {
                principal: p.into(),
                ..Default::default()
            };
            let result = page(&db, node, &c, |_, _| true).unwrap();
            assert_eq!(result.events.len(), n);
            for (index, e) in result.events.iter().enumerate() {
                assert_eq!(e.message_id, id);
                assert_eq!(e.seq, index as u64 + 1);
            }
            assert!(page(&db, node, &c, |_, _| false).is_err());
        }
    }
    #[test]
    fn grant_rotation_rebaseline_and_terminal_proof() {
        let db = start();
        add(&db, "a", "i:p", "root");
        stall(&db, "root", 1, 10).unwrap();
        let mut c = AwaitedCursor {
            principal: "i:p".into(),
            ..Default::default()
        };
        c.epoch = page(&db, "a", &c, |_, _| true).unwrap().epoch;
        rotate(&db, "a", "i:p", "revoked").unwrap();
        rotate(&db, "a", "i:p", "grant").unwrap();
        let snapshot = page(&db, "a", &c, |_, _| true).unwrap();
        assert!(snapshot.reset);
        assert_eq!(snapshot.snapshot_seq, 0);
        assert_eq!(snapshot.events.len(), 1);
        assert_eq!(snapshot.events[0].kind, "open");
        c.epoch = snapshot.epoch;
        assert!(release(&db, "root", "c", "i:p").is_err());
        assert!(release(&db, "root", "a", "i:q").is_err());
        assert_eq!(release(&db, "root", "a", "i:p").unwrap(), "released");
        complete(&db, "root", "later").unwrap();
        let after = page(&db, "a", &c, |_, _| true).unwrap();
        assert_eq!(after.events.len(), 1);
        assert_eq!(after.events[0].kind, "released");
        assert_eq!(after.events[0].seq, 1);
        add(&db, "a", "i:p", "second");
        complete(&db, "second", "first").unwrap();
        assert_eq!(release(&db, "second", "a", "i:p").unwrap(), "completed");
        db.execute("UPDATE awaited_streams SET floor=1", [])
            .unwrap();
        let gap = page(&db, "a", &c, |_, _| true).unwrap();
        assert!(gap.reset);
        assert_eq!(gap.snapshot_seq, 2);
        assert!(gap
            .events
            .iter()
            .any(|e| e.kind == "completed" && e.reply_id == "first"));
        // The peer can lose its first receipt and miss the entire first epoch.
        rotate(&db, "a", "i:p", "next").unwrap();
        let first = AwaitedCursor {
            principal: "i:p".into(),
            ..Default::default()
        };
        let recovered = page(&db, "a", &first, |_, _| true).unwrap();
        assert!(
            recovered.reset,
            "first pull after rotation missed terminal proof"
        );
        assert!(recovered.events.iter().any(|e| e.reply_id == "first"));
    }

    #[test]
    fn narrowing_one_principal_preserves_the_other_stream() {
        let db = start();
        let (_, _, pin) = crate::fed::generate_self_signed_ed25519("a").unwrap();
        let policy =
            |included: Vec<&str>| {
                PeersMap::load_from_json(&serde_json::json!({
            "a":{"address":"127.0.0.1:1","pin":pin,"allow":["send"],"principals":included}
        }).to_string()).unwrap()
            };
        let both = policy(vec!["p", "q"]);
        for principal in ["i:p", "i:q"] {
            authorize(&db, "a", principal, &both).unwrap();
            bind(&db, principal, "a", principal, "worker", "reg").unwrap();
            assert!(stall(&db, principal, 1, 100).unwrap());
        }
        refresh(&db, &policy(vec!["q"])).unwrap();
        refresh(&db, &both).unwrap();
        let retained: String = db
            .query_row(
                "SELECT group_concat(principal) FROM awaited_events",
                [],
                |r| r.get::<_, Option<String>>(0),
            )
            .unwrap()
            .unwrap_or_default();
        assert_eq!(
            retained, "i:q",
            "unrelated principal lost an unapplied stall"
        );
    }
    #[test]
    fn bounded_reset_preserves_retained_stalls_and_replays_concurrent_suffix() {
        let db = start();
        for i in 0..140 {
            add(&db, "a", "i:p", &format!("watch{i}"));
        }
        stall(&db, "watch0", 1, 100).unwrap();
        stall(&db, "watch1", 1, 200).unwrap();
        db.execute_batch(
            "DELETE FROM awaited_events WHERE seq=2; UPDATE awaited_streams SET floor=2",
        )
        .unwrap();
        let mut c = AwaitedCursor {
            principal: "i:p".into(),
            ..Default::default()
        };
        let mut seen = vec![];
        loop {
            let result = page(&db, "a", &c, |_, _| true).unwrap();
            assert!(result.reset);
            assert_eq!(result.snapshot_seq, 2);
            assert!(result.events.len() <= 64);
            if seen.is_empty() {
                complete(&db, "watch139", "later").unwrap();
            }
            seen.extend(result.events);
            c.epoch = result.epoch;
            c.continuation = result.continuation;
            if c.continuation.is_empty() {
                break;
            }
            assert!(seen.len() < 141);
        }
        assert_eq!(seen.len(), 141);
        assert_eq!(seen.iter().filter(|e| e.kind == "stall").count(), 1);
        assert!(!seen.iter().any(|e| e.kind == "completed"));
        c.seq = 2;
        let suffix = page(&db, "a", &c, |_, _| true).unwrap();
        assert_eq!(suffix.events.len(), 1);
        assert_eq!(suffix.events[0].reply_id, "later");
    }
    #[test]
    fn reused_peer_alias_cannot_read_the_previous_origin() {
        let db = start();
        add(&db, "a", "i:p", "watch");
        stall(&db, "watch", 1, 100).unwrap();
        let c = AwaitedCursor {
            principal: "i:p".into(),
            epoch: "obsolete".into(),
            ..Default::default()
        };
        assert!(!page(&db, "a", &c, |_, _| true).unwrap().events.is_empty());
        db.execute("UPDATE awaited_streams SET origin='replacement'", [])
            .unwrap();
        assert!(page(&db, "a", &c, |_, _| true).unwrap().events.is_empty());
        assert!(!stall(&db, "watch", 2, 200).unwrap());
    }
}
