//! Explicit fixture-only entry point. No normal pull worker calls this path.

use super::*;
use crate::http::ResolvedTarget;
use rusqlite::TransactionBehavior;

pub fn install(fed: &FedState, origin: &str, principal: &str, service: &str, hub: &str) {
    storage::recipient_install_candidate::milestone::install(
        &mut fed.db.lock().unwrap(),
        &fed.node_name,
        origin,
        principal,
        service,
        hub,
        true,
    );
}

pub async fn pull(fed: Arc<FedState>, hub: &str) -> bool {
    let Ok(Some(FedInboxItem::Message(msg))) = get_federated_inbox(&fed, hub, 0).await else {
        return false;
    };
    if validate_pulled_message(&msg).is_err()
        || msg.in_reply_to.is_some()
        || !msg.attachments.is_empty()
    {
        return false;
    }
    let Some(target) = msg.to.as_deref() else {
        return false;
    };
    let Ok(ResolvedTarget::Svc(service)) = resolve_target_session_fed(&fed, target).await else {
        return false;
    };
    if commit_effect(&fed.db, &fed.node_name, hub, &service.session_id, &msg, 1).is_ok() {
        let _ = fed.svc_notify_tx.send(service.session_id);
        true
    } else {
        false
    }
}

fn commit_effect(
    db: &Arc<Mutex<rusqlite::Connection>>,
    recipient: &str,
    hub: &str,
    service: &str,
    item: &FedInboxMessage,
    sequence: i64,
) -> Result<(), ()> {
    let principal = item.origin.service.as_deref().ok_or(())?;
    let mut conn = db.lock().map_err(|_| ())?;
    let batch = crate::observe_effects::Batch::begin(db, &conn);
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| ())?;
    if !storage::recipient_install_candidate::milestone::allows(
        &tx,
        recipient,
        &item.origin.node,
        principal,
        service,
        hub,
        sequence,
    ) || storage::get_message(&tx, &item.id)
        .map_err(|_| ())?
        .is_some()
        || storage::has_svc_message(&tx, &item.id).map_err(|_| ())?
    {
        return Err(());
    }

    let now = storage::now_epoch_secs();
    let from_name = item.origin.render(&item.origin.node);
    storage::insert_message(
        &tx,
        &storage::MessageRecord {
            id: item.id.clone(),
            created_at: now,
            session_id: service.into(),
            from_name: from_name.clone(),
            bytes: item.body.len(),
            outcome: "queued".into(),
            recipient_harness: "svc".into(),
            return_harness: None,
            return_session_id: None,
            thread_id: item.id.clone(),
            return_host: Some(hub.into()),
        },
    )
    .map_err(|_| ())?;
    let cap = storage::svc_queue_cap_for_db(db);
    if !storage::insert_svc_message_with_cap(
        &tx,
        &storage::SvcPendingMessage {
            id: item.id.clone(),
            session_id: service.into(),
            created_at: now,
            from_name,
            bytes: item.body.len(),
            text: item.body.clone(),
            envelope: item.body.clone(),
            delivered_at: None,
            origin: item.origin.clone(),
            in_reply_to: None,
        },
        cap,
    )
    .map_err(|_| ())?
    {
        return Err(());
    }
    tx.commit().map_err(|_| ())?;
    batch.settled(&conn);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Write};
    use std::os::unix::fs::PermissionsExt;

    #[derive(Clone)]
    struct LogSink(Arc<Mutex<Vec<u8>>>);
    impl Write for LogSink {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn refusal_and_rollback_stay_invisible_with_live_detectors() {
        let logs = LogSink(Arc::new(Mutex::new(Vec::new())));
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!("fixture-log-canary");
            assert!(String::from_utf8_lossy(&logs.0.lock().unwrap()).contains("fixture-log-canary"));
            logs.0.lock().unwrap().clear();
            let dir = tempfile::tempdir().unwrap();
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            let file = dir.path().join("primary.sqlite");
            let connection = rusqlite::Connection::open(&file).unwrap();
            storage::init_db(&connection).unwrap();
            connection.busy_timeout(Duration::ZERO).unwrap();
            let db = Arc::new(Mutex::new(connection));
            let observer = crate::observe::Observer::start(
                &db,
                &dir.path().join("observe.sqlite"),
                "leaf",
                Default::default(),
            );
            let item = |id: &str| FedInboxMessage {
                id: id.into(),
                origin: storage::Origin::service("sender", "origin"),
                body: "fixture-body-canary".into(),
                to: Some("service".into()),
                in_reply_to: None,
                attachments: vec![],
            };
            let commit = |id| commit_effect(&db, "leaf", "hub", "service", &item(id), 1);
            assert!(commit("missing").is_err());
            storage::recipient_install_candidate::milestone::install(
                &mut db.lock().unwrap(),
                "leaf",
                "origin",
                "sender",
                "service",
                "hub",
                true,
            );
            let blocker = rusqlite::Connection::open(&file).unwrap();
            let busy =
                rusqlite::Transaction::new_unchecked(&blocker, TransactionBehavior::Immediate)
                    .unwrap();
            assert!(commit("busy").is_err());
            busy.rollback().unwrap();
            db.lock()
                .unwrap()
                .execute_batch(
                    "CREATE TEMP TRIGGER fixture_abort BEFORE INSERT ON svc_pending_messages
                 BEGIN SELECT RAISE(ABORT, 'fixture rollback'); END;",
                )
                .unwrap();
            assert!(commit("rollback").is_err());
            db.lock()
                .unwrap()
                .execute_batch("DROP TRIGGER fixture_abort")
                .unwrap();
            assert!(commit("positive").is_ok());
            assert!(commit("positive").is_err());
            storage::recipient_install_candidate::milestone::install(
                &mut db.lock().unwrap(),
                "leaf",
                "origin",
                "sender",
                "service",
                "hub",
                false,
            );
            assert!(commit("stale").is_err());
            assert!(commit_effect(&db, "leaf", "hub", "service", &item("denied"), 2).is_err());
            assert!(observer.flush_for_test(Duration::from_secs(3)));
            let page = observer.page(Default::default()).unwrap();
            let seen = |id: &str| {
                page.events
                    .iter()
                    .any(|e| e.observation.message_id.as_deref() == Some(id))
            };
            let conn = db.lock().unwrap();
            assert!(seen("positive"));
            assert!(storage::get_message(&conn, "positive").unwrap().is_some());
            let queue = storage::get_next_pending_svc_message(&conn, "service")
                .unwrap()
                .unwrap();
            assert_eq!(queue.id, "positive");
            assert_eq!(
                storage::count_pending_svc_messages(&conn, "service").unwrap(),
                1
            );
            for id in ["missing", "busy", "rollback", "stale", "denied"] {
                assert!(!seen(id));
                assert!(storage::get_message(&conn, id).unwrap().is_none());
            }
            assert!(logs.0.lock().unwrap().is_empty());
        });
    }
}
