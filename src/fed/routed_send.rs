use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};

use crate::storage::Origin;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RoutedInboxItem {
    RoutedV1(RoutedTextSend),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoutedTextSend {
    id: String,
    origin: Origin,
    target: String,
    text: String,
    grant_key: String,
    admission_revision: String,
    expires_at: i64,
    thread_id: String,
    in_reply_to: Option<String>,
}

// Supplied explicitly by the isolated harness. This is not production authority.
struct InstalledProjection<'a> {
    peer: &'a str,
    origin: &'a Origin,
    target: &'a str,
    grant_key: &'a str,
    admission_revision: &'a str,
    expires_at: i64,
}

const SCHEMA: &str = "
CREATE TABLE routed_mailbox (
    peer TEXT NOT NULL,
    origin_node TEXT NOT NULL,
    id TEXT NOT NULL,
    wire TEXT NOT NULL,
    PRIMARY KEY (peer, origin_node, id)
);
CREATE TABLE routed_effect_receipt (
    hub TEXT NOT NULL, origin_node TEXT NOT NULL, id TEXT NOT NULL, digest BLOB NOT NULL,
    PRIMARY KEY (hub, origin_node, id)
)";

#[derive(Debug, PartialEq, Eq)]
enum EnqueueOutcome {
    Inserted,
    Duplicate,
    Refused,
}

fn enqueue_routed_send(
    conn: &mut Connection,
    projection: &InstalledProjection<'_>,
    id: &str,
    origin: &Origin,
    target: &str,
    text: &str,
    correlation: (&str, Option<&str>),
) -> rusqlite::Result<EnqueueOutcome> {
    if origin != projection.origin
        || target != projection.target
        || projection.grant_key.is_empty()
        || projection.admission_revision.is_empty()
    {
        return Ok(EnqueueOutcome::Refused);
    }
    let item = RoutedTextSend {
        id: id.into(),
        origin: origin.clone(),
        target: target.into(),
        text: text.into(),
        grant_key: projection.grant_key.into(),
        admission_revision: projection.admission_revision.into(),
        expires_at: projection.expires_at,
        thread_id: correlation.0.into(),
        in_reply_to: correlation.1.map(str::to_owned),
    };
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let outcome = insert_routed_send(&tx, projection.peer, item)?;
    tx.commit()?;
    Ok(outcome)
}

fn insert_routed_send(
    tx: &Transaction<'_>,
    peer: &str,
    item: RoutedTextSend,
) -> rusqlite::Result<EnqueueOutcome> {
    let key = params![peer, item.origin.node, item.id];
    let saved: Option<String> = tx
        .query_row(
            "SELECT wire FROM routed_mailbox WHERE peer=?1 AND origin_node=?2 AND id=?3",
            key,
            |row| row.get(0),
        )
        .optional()?;
    if let Some(saved) = saved {
        let RoutedInboxItem::RoutedV1(saved) = serde_json::from_str(&saved)
            .map_err(|err| rusqlite::Error::ToSqlConversionFailure(Box::new(err)))?;
        return Ok(
            if saved.origin == item.origin
                && saved.target == item.target
                && saved.text == item.text
                && saved.grant_key == item.grant_key
                && saved.thread_id == item.thread_id
                && saved.in_reply_to == item.in_reply_to
            {
                EnqueueOutcome::Duplicate
            } else {
                EnqueueOutcome::Refused
            },
        );
    }
    let origin_node = item.origin.node.clone();
    let id = item.id.clone();
    let wire = serde_json::to_string(&RoutedInboxItem::RoutedV1(item))
        .map_err(|err| rusqlite::Error::ToSqlConversionFailure(Box::new(err)))?;
    tx.execute(
        "INSERT INTO routed_mailbox (peer, origin_node, id, wire) VALUES (?1, ?2, ?3, ?4)",
        params![peer, origin_node, id, wire],
    )?;
    Ok(EnqueueOutcome::Inserted)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item() -> RoutedTextSend {
        RoutedTextSend {
            id: "message".into(),
            origin: Origin::service("sender", "origin"),
            target: "service".into(),
            text: "synthetic".into(),
            grant_key: "grant".into(),
            admission_revision: "original".into(),
            expires_at: 120,
            thread_id: "fixture-thread".into(),
            in_reply_to: None,
        }
    }

    #[test]
    fn routed_v1_requires_revision_and_is_distinct_from_legacy() {
        let item = RoutedInboxItem::RoutedV1(item());
        let mut wire = serde_json::to_value(&item).unwrap();
        assert_eq!(wire["kind"], "routed_v1");
        assert_eq!(
            serde_json::from_value::<RoutedInboxItem>(wire.clone()).unwrap(),
            item
        );
        assert!(serde_json::from_value::<crate::fed::FedInboxItem>(wire.clone()).is_err());
        wire.as_object_mut().unwrap().remove("admissionRevision");
        assert!(serde_json::from_value::<RoutedInboxItem>(wire).is_err());

        let legacy = serde_json::json!({
            "kind": "message",
            "id": "message",
            "origin": {"node": "origin", "service": "sender"},
            "body": "synthetic",
            "to": "service"
        });
        assert!(serde_json::from_value::<crate::fed::FedInboxItem>(legacy.clone()).is_ok());
        assert!(serde_json::from_value::<RoutedInboxItem>(legacy).is_err());
    }

    #[test]
    fn routed_ack_settles_exact_custody_and_preserves_same_id_legacy_row() {
        let mut db = Connection::open_in_memory().unwrap();
        crate::storage::init_db(&db).unwrap();
        db.execute_batch(SCHEMA).unwrap();
        let item = item();
        let legacy = crate::storage::PeerMailboxMessage {
            id: item.id.clone(),
            peer: "leaf".into(),
            target_ref: item.target.clone(),
            created_at: 100,
            from_name: "legacy".into(),
            bytes: 6,
            body: "legacy".into(),
            envelope: "{}".into(),
            origin: item.origin.clone(),
        };
        crate::storage::insert_peer_mailbox(&db, &legacy).unwrap();
        let tx = db.transaction().unwrap();
        insert_routed_send(&tx, "leaf", item.clone()).unwrap();
        tx.commit().unwrap();
        let mut ack = Ack {
            origin: item.origin.clone(),
            id: item.id.clone(),
            revision: "wrong".into(),
        };
        let count = || {
            db.query_row("SELECT count(*) FROM routed_mailbox", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap()
        };
        settle(&db, "leaf", &ack).unwrap();
        assert_eq!(count(), 1);
        ack.revision = item.admission_revision;
        settle(&db, "other-leaf", &ack).unwrap();
        assert_eq!(count(), 1);
        ack.origin.service = Some("other-service".into());
        settle(&db, "leaf", &ack).unwrap();
        assert_eq!(count(), 1);
        ack.origin = item.origin;
        settle(&db, "leaf", &ack).unwrap();
        settle(&db, "leaf", &ack).unwrap();
        assert_eq!(count(), 0);
        let saved = crate::storage::get_next_peer_mailbox_message(&db, "leaf")
            .unwrap()
            .unwrap();
        assert_eq!(saved.id, legacy.id);
        assert_eq!(saved.body, "legacy");
    }

    #[test]
    fn caller_can_roll_back_routed_insert() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        assert_eq!(
            insert_routed_send(&tx, "leaf", item()).unwrap(),
            EnqueueOutcome::Inserted
        );
        tx.rollback().unwrap();
        let count: i64 = conn
            .query_row("SELECT count(*) FROM routed_mailbox", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn standalone_send_commits_original_stamp_without_touching_legacy_mailbox() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("mailbox.db");
        let mut conn = Connection::open(&file).unwrap();
        crate::storage::init_db(&conn).unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        let message = item();
        let mut projection = InstalledProjection {
            peer: "leaf",
            origin: &message.origin,
            target: &message.target,
            grant_key: &message.grant_key,
            admission_revision: &message.admission_revision,
            expires_at: message.expires_at,
        };
        let enqueue = |db: &mut Connection, projection: &InstalledProjection<'_>, text: &str| {
            enqueue_routed_send(
                db,
                projection,
                &message.id,
                &message.origin,
                &message.target,
                text,
                (&message.thread_id, None),
            )
            .unwrap()
        };
        assert_eq!(
            enqueue(&mut conn, &projection, &message.text),
            EnqueueOutcome::Inserted
        );
        drop(conn);

        let mut conn = Connection::open(file).unwrap();
        projection.admission_revision = "newer";
        projection.expires_at += 1;
        assert_eq!(
            enqueue(&mut conn, &projection, &message.text),
            EnqueueOutcome::Duplicate
        );
        assert_eq!(
            enqueue(&mut conn, &projection, "changed"),
            EnqueueOutcome::Refused
        );
        let wire: String = conn
            .query_row("SELECT wire FROM routed_mailbox", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            serde_json::from_str::<RoutedInboxItem>(&wire).unwrap(),
            RoutedInboxItem::RoutedV1(message)
        );
        assert!(crate::storage::get_next_peer_mailbox_message(&conn, "leaf")
            .unwrap()
            .is_none());
    }
}

use super::{AppError, AuthenticatedPeer, FedEnvelope, FedInboxMessage, FedState};
use std::sync::{Arc, Mutex, OnceLock, Weak};

pub(super) const HEADER: &str = "x-xmsg-routed";
pub(super) const ACK_PATH: &str = "/fed/v2/routed-inbox/{key}/ack";

#[derive(Clone)]
enum Role {
    Hub {
        leaf: String,
        origin: Origin,
        target: String,
        revision: String,
    },
    Recipient {
        hub: String,
    },
}

type Registration = (Weak<Mutex<Connection>>, Role);
fn roles() -> &'static Mutex<Vec<Registration>> {
    static ROLES: OnceLock<Mutex<Vec<Registration>>> = OnceLock::new();
    ROLES.get_or_init(Default::default)
}

fn role(state: &FedState) -> Option<Role> {
    roles()
        .lock()
        .ok()?
        .iter()
        .find_map(|(db, role)| Weak::ptr_eq(db, &Arc::downgrade(&state.db)).then(|| role.clone()))
}

fn register(state: &FedState, role: Role) {
    let mut roles = roles().lock().unwrap();
    roles.retain(|(db, _)| db.strong_count() > 0);
    let db = Arc::downgrade(&state.db);
    assert!(!roles.iter().any(|(known, _)| Weak::ptr_eq(known, &db)));
    roles.push((db, role));
}

pub fn inject_hub(state: &FedState, leaf: &str, origin: Origin, target: &str, revision: &str) {
    state.db.lock().unwrap().execute_batch(SCHEMA).unwrap();
    register(
        state,
        Role::Hub {
            leaf: leaf.into(),
            origin,
            target: target.into(),
            revision: revision.into(),
        },
    );
}

pub fn inject_recipient(state: &FedState, hub: &str, origin: &str, service: &str, target: &str) {
    let mut db = state.db.lock().unwrap();
    db.execute_batch(SCHEMA).unwrap();
    crate::storage::recipient_install_candidate::milestone::install(
        &mut db,
        &state.node_name,
        origin,
        service,
        target,
        hub,
        true,
    );
    drop(db);
    register(state, Role::Recipient { hub: hub.into() });
}

pub fn receives(state: &FedState, peer: &str) -> bool {
    matches!(role(state), Some(Role::Recipient { hub }) if hub == peer)
}

pub(super) fn serves(state: &FedState, peer: &str) -> bool {
    matches!(role(state), Some(Role::Hub { leaf, .. }) if leaf == peer)
}

pub(super) fn refused() -> AppError {
    AppError::OpDenied("routed custody unconfirmed".into())
}

pub(super) fn enqueue(
    state: &FedState,
    peer: &str,
    target: &str,
    envelope: &FedEnvelope,
) -> Option<Result<(), AppError>> {
    let Role::Hub {
        leaf,
        origin,
        target: scope,
        revision,
    } = role(state)?
    else {
        return None;
    };
    if peer != leaf {
        return None;
    }
    Some((|| {
        if envelope.forwarded.is_none() || !envelope.attachments.is_empty() {
            return Err(refused());
        }
        let mut db = state.db.lock().map_err(|_| refused())?;
        let projection = InstalledProjection {
            peer,
            origin: &origin,
            target: &scope,
            grant_key: "milestone",
            admission_revision: &revision,
            expires_at: envelope.created_at.saturating_add(60),
        };
        match enqueue_routed_send(
            &mut db,
            &projection,
            &envelope.id,
            &envelope.origin,
            target,
            &envelope.body,
            (&envelope.thread_id, None),
        )
        .map_err(|_| refused())?
        {
            EnqueueOutcome::Inserted | EnqueueOutcome::Duplicate => Ok(()),
            EnqueueOutcome::Refused => Err(refused()),
        }
    })())
}

pub(super) fn next(state: &FedState, peer: &str) -> Result<Option<RoutedInboxItem>, AppError> {
    let db = state.db.lock().map_err(|_| refused())?;
    let wire: Option<String> = db
        .query_row(
            "SELECT wire FROM routed_mailbox WHERE peer=?1 ORDER BY rowid LIMIT 1",
            [peer],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| refused())?;
    wire.map(|wire| serde_json::from_str(&wire).map_err(|_| refused()))
        .transpose()
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ack {
    origin: Origin,
    id: String,
    revision: String,
}

pub(super) fn ack_uri(item: &RoutedTextSend) -> Result<String, AppError> {
    let key = Ack {
        origin: item.origin.clone(),
        id: item.id.clone(),
        revision: item.admission_revision.clone(),
    };
    let encoded = hex::encode(serde_json::to_vec(&key).map_err(|_| refused())?);
    Ok(format!("/fed/v2/routed-inbox/{encoded}/ack"))
}

fn settle(db: &Connection, leaf: &str, ack: &Ack) -> rusqlite::Result<()> {
    let origin = serde_json::to_string(&ack.origin)
        .map_err(|err| rusqlite::Error::ToSqlConversionFailure(Box::new(err)))?;
    db.execute(
        "DELETE FROM routed_mailbox WHERE peer=?1 AND origin_node=?2 AND id=?3
         AND json_extract(wire, '$.admissionRevision')=?4
         AND json_extract(wire, '$.origin')=json(?5)",
        params![leaf, ack.origin.node, ack.id, ack.revision, origin],
    )?;
    Ok(())
}

pub(super) async fn ack_handler(
    super::State(state): super::State<Arc<FedState>>,
    super::Extension(peer): super::Extension<Arc<AuthenticatedPeer>>,
    super::AxumPath(key): super::AxumPath<String>,
) -> Result<super::StatusCode, AppError> {
    if !serves(&state, &peer.name) {
        return Ok(super::StatusCode::NOT_FOUND);
    }
    if !state
        .current_peers()
        .get_authenticated_peer_config(&peer)?
        .leaf
        || key.len() > 2048
    {
        return Err(refused());
    }
    let ack =
        serde_json::from_slice(&hex::decode(key).map_err(|_| refused())?).map_err(|_| refused())?;
    let db = state.db.lock().map_err(|_| refused())?;
    settle(&db, &peer.name, &ack).map_err(|_| refused())?;
    Ok(super::StatusCode::NO_CONTENT)
}

pub(super) async fn receive(
    state: &FedState,
    hub: &str,
    item: &RoutedTextSend,
) -> Result<(), AppError> {
    let message = FedInboxMessage {
        id: item.id.clone(),
        origin: item.origin.clone(),
        body: item.text.clone(),
        to: Some(item.target.clone()),
        in_reply_to: item.in_reply_to.clone(),
        attachments: vec![],
    };
    if !receives(state, hub)
        || item.in_reply_to.is_some()
        || super::validate_pulled_message(&message).is_err()
        || super::authorize_pulled_relay(&state.current_peers(), hub, &message).is_err()
        || super::validate_no_control_chars("thread_id", &item.thread_id).is_err()
    {
        return Err(refused());
    }
    let crate::http::ResolvedTarget::Svc(service) =
        super::resolve_target_session_fed(state, &item.target)
            .await
            .map_err(|_| refused())?
    else {
        return Err(refused());
    };
    if commit_effect(state, hub, &service.session_id, item).map_err(|_| refused())? {
        let _ = state.svc_notify_tx.send(service.session_id);
    }
    super::ack_federated_inbox_at(state, hub, &ack_uri(item)?, true).await
}

fn commit_effect(
    state: &FedState,
    hub: &str,
    service: &str,
    item: &RoutedTextSend,
) -> Result<bool, ()> {
    use crate::storage;
    let principal = item.origin.service.as_deref().ok_or(())?;
    let (context, sequence) = item.admission_revision.rsplit_once(':').ok_or(())?;
    let sequence = sequence.parse().map_err(|_| ())?;
    let mut conn = state.db.lock().map_err(|_| ())?;
    let batch = crate::observe_effects::Batch::begin(&state.db, &conn);
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| ())?;
    use sha2::Digest;
    let digest = sha2::Sha256::digest(serde_json::to_vec(item).map_err(|_| ())?);
    let previous: Option<Vec<u8>> = tx
        .query_row(
            "SELECT digest FROM routed_effect_receipt WHERE hub=?1 AND origin_node=?2 AND id=?3",
            params![hub, item.origin.node, item.id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| ())?;
    if let Some(previous) = previous {
        return if previous == digest.as_slice() {
            Ok(false)
        } else {
            Err(())
        };
    }
    let now = storage::now_epoch_secs();
    if now >= item.expires_at
        || item.grant_key != "milestone"
        || !storage::recipient_install_candidate::milestone::allows(
            &tx,
            &state.node_name,
            &item.origin.node,
            principal,
            service,
            hub,
            (context, sequence),
        )
        || storage::get_message(&tx, &item.id)
            .map_err(|_| ())?
            .is_some()
        || storage::has_svc_message(&tx, &item.id).map_err(|_| ())?
    {
        return Err(());
    }
    let from_name = item.origin.render(&item.origin.node);
    storage::insert_message(
        &tx,
        &storage::MessageRecord {
            id: item.id.clone(),
            created_at: now,
            session_id: service.into(),
            from_name: from_name.clone(),
            bytes: item.text.len(),
            outcome: "queued".into(),
            recipient_harness: "svc".into(),
            return_harness: Some("svc".into()),
            return_session_id: Some(principal.into()),
            thread_id: item.thread_id.clone(),
            return_host: Some(hub.into()),
        },
    )
    .map_err(|_| ())?;
    let cap = storage::svc_queue_cap_for_db(&state.db);
    if !storage::insert_svc_message_with_cap(
        &tx,
        &storage::SvcPendingMessage {
            id: item.id.clone(),
            session_id: service.into(),
            created_at: now,
            from_name,
            bytes: item.text.len(),
            text: item.text.clone(),
            envelope: item.text.clone(),
            delivered_at: None,
            origin: item.origin.clone(),
            in_reply_to: item.in_reply_to.clone(),
        },
        cap,
    )
    .map_err(|_| ())?
    {
        return Err(());
    }
    tx.execute(
        "INSERT INTO routed_effect_receipt (hub,origin_node,id,digest) VALUES (?1,?2,?3,?4)",
        params![hub, item.origin.node, item.id, digest.as_slice()],
    )
    .map_err(|_| ())?;
    tx.commit().map_err(|_| ())?;
    batch.settled(&conn);
    Ok(true)
}
