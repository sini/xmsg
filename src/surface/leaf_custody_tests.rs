use super::*;

fn fixture(multi: bool) -> (tempfile::TempDir, Arc<AppState>) {
    let (dir, mut state) = crate::locator::tests::fixture();
    let mut fed = crate::fed::test_fed(&state);
    fed.is_leaf = true;
    let mut principals = vec!["svc:alpha".to_string()];
    if multi {
        principals.push("svc:beta".into());
    }
    fed.leaf_principal = Some(crate::svc::LeafAdmission::new(principals).unwrap());
    state.fed_state = Some(Arc::new(fed));
    (dir, Arc::new(state))
}

fn sent(state: &AppState, id: &str) -> MessageRecord {
    MessageRecord {
        id: id.into(),
        created_at: storage::now_epoch_secs(),
        session_id: "beta".into(),
        from_name: "display only".into(),
        bytes: 3,
        outcome: "delivered".into(),
        recipient_harness: "fed".into(),
        return_harness: Some("svc".into()),
        return_session_id: Some("alpha".into()),
        thread_id: id.into(),
        return_host: Some(state.node_name.clone()),
    }
}

#[tokio::test]
async fn multi_leaf_replies_require_the_local_origin_even_with_an_outbound_route() {
    let alpha = service_session("alpha");
    let beta = service_session("beta");
    for multi in [true, false] {
        let (_dir, state) = fixture(multi);
        {
            let db = state.db.lock().unwrap();
            storage::insert_message(&db, &sent(&state, "original")).unwrap();
            for id in ["original", "route-only"] {
                storage::insert_outbound(
                    &db,
                    id,
                    "hub",
                    "beta@hub",
                    "delivered",
                    storage::now_epoch_secs(),
                )
                .unwrap();
            }
            storage::insert_reply(
                &db,
                "original",
                "beta",
                "private",
                Some("pushed"),
                Some("pushed"),
            )
            .unwrap();
        }
        assert_eq!(
            replies_for_caller(&state, &alpha, "original", 0, 0)
                .await
                .unwrap()[0]
                .text,
            "private"
        );
        assert!(matches!(
            replies_for_caller(&state, &beta, "original", 0, 0).await,
            Err(AppError::NotFound(_))
        ));
        assert_eq!(replies(&state, "original", 0, 0).await.is_err(), multi);
        assert!(matches!(
            replies_for_caller(&state, &alpha, "route-only", 0, 0).await,
            Err(AppError::NotFound(_))
        ));
        if !multi {
            let mut incoming = sent(&state, "to-alpha");
            incoming.recipient_harness = "svc".into();
            incoming.session_id = "alpha".into();
            incoming.return_session_id = Some("beta".into());
            incoming.return_host = None;
            {
                let db = state.db.lock().unwrap();
                storage::insert_message(&db, &incoming).unwrap();
                storage::insert_reply(&db, "to-alpha", "alpha", "shared", None, None).unwrap();
            }
            assert_eq!(
                replies(&state, "to-alpha", 0, 0).await.unwrap()[0].text,
                "shared"
            );
        }
    }
}

#[tokio::test]
async fn multi_leaf_reply_wait_rechecks_the_origin_before_release() {
    for multi in [true, false] {
        check_waiting_reader(multi).await;
    }
}

async fn check_waiting_reader(multi: bool) {
    let (_dir, state) = fixture(multi);
    let alpha = service_session("alpha");
    let mut message = sent(&state, "original");
    storage::insert_message(&state.db.lock().unwrap(), &message).unwrap();
    let mut waiting = Box::pin(replies_for_caller(&state, &alpha, "original", 0, 5));
    tokio::select! {
        biased;
        result = &mut waiting => panic!("expected pending read, got {result:?}"),
        () = std::future::ready(()) => {}
    }
    {
        let db = state.db.lock().unwrap();
        message.return_session_id = Some("beta".into());
        storage::upsert_message(&db, &message).unwrap();
        storage::insert_reply(&db, "original", "remote", "private", None, None).unwrap();
    }
    state.notify_tx.send("original".into()).unwrap();
    assert!(matches!(waiting.await, Err(AppError::NotFound(_))));
}

#[tokio::test]
async fn multi_leaf_remote_names_do_not_grant_reply_or_attachment_rights() {
    for multi in [true, false] {
        check_remote_names(multi).await;
    }
}

async fn check_remote_names(multi: bool) {
    let (_dir, state) = fixture(multi);
    let alpha = service_session("alpha");
    let beta = service_session("beta");
    let mut incoming = sent(&state, "incoming");
    incoming.session_id = "alpha".into();
    incoming.recipient_harness = "svc".into();
    incoming.return_session_id = Some("beta".into());
    incoming.return_host = Some("hub".into());
    let attachment = {
        let db = state.db.lock().unwrap();
        storage::insert_message(&db, &incoming).unwrap();
        storage::insert_reply(
            &db,
            "incoming",
            "alpha",
            "reply",
            Some("pushed"),
            Some("attached-reply"),
        )
        .unwrap();
        let now = storage::now_epoch_secs();
        let attachment = attachments::stage(
            &db,
            "stager",
            "example",
            None,
            b"private",
            attachments::Limits {
                max_bytes: 80,
                now,
                ttl_secs: 60,
            },
        )
        .unwrap();
        record_pushed_reply(
            &db,
            &incoming,
            "attached-reply",
            "alpha",
            "reply",
            ("svc", "alpha"),
            None,
        )
        .unwrap();
        storage::insert_outbound(&db, "attached-reply", "hub", "beta@hub", "delivered", now)
            .unwrap();
        let pushed = participant_message(&state, &db, "attached-reply")
            .unwrap()
            .unwrap();
        assert_eq!(pushed.recipient_harness, "fed");
        assert!(is_message_sender(&state, &pushed, &alpha));
        let refs = std::slice::from_ref(&attachment);
        for id in ["incoming", "attached-reply"] {
            attachments::insert_rows(&db, id, refs, now + 60, "", "").unwrap();
        }
        authorize_attachments(&state, &db, &Sender::service("alpha"), refs, now).unwrap();
        assert!(authorize_attachments(&state, &db, &Sender::service("beta"), refs, now).is_err());
        attachment
    };
    for id in ["incoming", "attached-reply"] {
        assert!(matches!(
            reply(&state, &beta, id, "no", Some("key")).await,
            Err(AppError::NotRecipient(_))
        ));
    }
    assert!(replies_for_caller(&state, &beta, "incoming", 0, 0)
        .await
        .is_err());
    for id in ["incoming", "attached-reply"] {
        assert_eq!(
            readable_attachment(&state, Some(&alpha), id, 0)
                .unwrap()
                .attachment,
            attachment
        );
        assert!(matches!(
            readable_attachment(&state, Some(&beta), id, 0),
            Err(AppError::Denied(_))
        ));
        assert!(readable_attachment(&state, None, id, 0).is_err());
    }

    if !multi {
        assert_eq!(
            replies(&state, "incoming", 0, 0).await.unwrap()[0].text,
            "reply"
        );
    }

    // A missing upstream makes even a single attempted prefetch observable.
    state
        .db
        .lock()
        .unwrap()
        .execute("UPDATE attachments SET upstream='missing'", [])
        .unwrap();
    let refs = std::slice::from_ref(&attachment);
    assert!(matches!(
        prepare_attachment_refs(&state, &Sender::service("alpha"), refs).await,
        Err(AppError::UnknownPeer(_))
    ));
    prepare_attachment_refs(&state, &Sender::service("beta"), refs)
        .await
        .unwrap();
}

#[tokio::test]
async fn multi_leaf_identical_keys_replay_only_their_service_send_and_reply() {
    let (_dir, state) = fixture(true);
    let mut local = sent(&state, "local");
    local.recipient_harness = "svc".into();
    local.return_host = None;
    {
        let db = state.db.lock().unwrap();
        storage::insert_message(&db, &local).unwrap();
        for service in ["alpha", "beta"] {
            let id = format!("send-{service}");
            storage::reserve_idempotency_key(
                &db, service, "same", "msg", "target", "caller", &id, 60,
            )
            .unwrap();
            storage::settle_idempotency_key(&db, service, "same", "target@hub", "delivered")
                .unwrap();
            let reply_id = format!("reply-{service}");
            storage::reserve_reply_key(&db, service, "same", "local", "reply", &reply_id, 60)
                .unwrap();
            let row = storage::insert_reply(
                &db,
                "local",
                service,
                "reply",
                Some("pushed"),
                Some(&reply_id),
            )
            .unwrap();
            storage::settle_reply_key(&db, service, "same", storage::KEY_DONE, Some(row.seq))
                .unwrap();
        }
    }
    for service in ["alpha", "beta"] {
        let sender = Sender::service(service);
        let status = send_status_by_idempotency_key(&state, &sender, "same")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(status.message_id, format!("send-{service}"));
        let replay = send(&state, &sender, "target", "msg", Some("same"))
            .await
            .unwrap();
        assert_eq!(replay.message_id, status.message_id);
        let row = reply(
            &state,
            &service_session(service),
            "local",
            "reply",
            Some("same"),
        )
        .await
        .unwrap();
        assert_eq!(row.replier_session_id, service);
        assert_eq!(row.pushed_message_id, Some(format!("reply-{service}")));
    }
}
