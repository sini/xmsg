use super::*;

fn hub(state: &crate::http::AppState, principals: &[&str]) -> Arc<FedState> {
    let mut fs = locator_readonly_tests::fed(state);
    let mut peers = PeersMap::empty();
    peers
        .insert(PeerConfig {
            name: "leaf".into(),
            pin: Some("ab".repeat(32)),
            allow: vec!["send".into(), "reply".into()],
            principals: principals.iter().map(|s| s.to_string()).collect(),
            leaf: true,
            ..Default::default()
        })
        .unwrap();
    fs.peers = Arc::new(peers).into();
    Arc::new(fs)
}

#[tokio::test]
async fn hub_checks_each_sending_service() {
    let (_dir, state) = crate::locator::tests::fixture();
    let fs = hub(&state, &["alpha", "beta"]);
    let peer = Arc::new(AuthenticatedPeer {
        name: "leaf".into(),
        pin: "ab".repeat(32),
        uri: None,
        certificate_has_uri: false,
        user: String::new(),
        remote_ip: "127.0.0.1".parse().unwrap(),
        leaf_authority: LeafAuthority {
            pin: "ab".repeat(32),
            uris: vec![],
            not_after: i64::MAX,
            mode: AdmissionMode::Pin,
        },
    });
    let pid = std::process::id();
    fs.svc_store.write().unwrap().insert(
        "receiver".into(),
        crate::svc::SvcSessionInfo {
            session_id: "receiver".into(),
            name: "receiver".into(),
            pid,
            starttime: crate::process::starttime(&fs.agy_config.proc_root, pid).unwrap(),
            cwd: "/".into(),
            registered_at: storage::now_epoch_secs(),
            token: 1,
            liveness: None,
        },
    );
    for service in ["beta", "other", "alpha"] {
        let id = ulid::Ulid::new().to_string();
        let envelope = FedEnvelope {
            v: SERVICE_ONLY_WIRE_VERSION,
            id: id.clone(),
            origin: storage::Origin::service(service, "leaf"),
            to: FedTarget {
                selection: None,
                r#ref: "receiver".into(),
                expires_at: None,
            },
            body: "request".into(),
            thread_id: id.clone(),
            created_at: storage::now_epoch_secs(),
            attachments: vec![],
            forwarded: None,
        };
        let result = fed_send_message(
            fs.clone(),
            peer.clone(),
            false,
            envelope,
            None,
            None,
            None,
            false,
        )
        .await;
        let stored = storage::get_message(&fs.db.lock().unwrap(), &id).unwrap();
        if service == "other" {
            assert!(
                matches!(result, Err(AppError::OpDenied(_))),
                "unlisted sender borrowed an admitted principal"
            );
            assert!(stored.is_none());
        } else {
            result.unwrap();
            assert_eq!(stored.unwrap().return_session_id.as_deref(), Some(service));
        }
    }
}

#[tokio::test]
async fn reply_attachment_follows_the_original_service_across_policy_changes() {
    let (_dir, state) = crate::locator::tests::fixture();
    let now = storage::now_epoch_secs();
    {
        let db = state.db.lock().unwrap();
        storage::insert_message(
            &db,
            &MessageRecord {
                id: "request".into(),
                created_at: now,
                session_id: "receiver".into(),
                from_name: "alpha".into(),
                bytes: 1,
                outcome: "delivered".into(),
                recipient_harness: "svc".into(),
                return_harness: Some("fed".into()),
                return_session_id: Some("beta".into()),
                return_host: Some("leaf".into()),
                thread_id: "request".into(),
            },
        )
        .unwrap();
        storage::insert_reply(
            &db,
            "request",
            "receiver",
            "answer",
            Some("pushed"),
            Some("reply"),
        )
        .unwrap();
        let reference = attachments::stage(
            &db,
            "receiver",
            "file",
            None,
            b"answer",
            attachments::Limits {
                max_bytes: 1024,
                now,
                ttl_secs: 60,
            },
        )
        .unwrap();
        attachments::insert_rows(&db, "reply", &[reference], now + 60, "", "leaf").unwrap();
    }
    let read = |fs: Arc<FedState>| async move {
        serve_attachment_bytes(&fs, "leaf", "reply", 0, 0, 6).await
    };
    assert_eq!(
        read(hub(&state, &["alpha", "beta"])).await.unwrap(),
        b"answer"
    );
    assert_eq!(read(hub(&state, &["beta"])).await.unwrap(), b"answer");
    assert!(
        matches!(
            read(hub(&state, &["alpha"])).await,
            Err(AppError::OpDenied(_))
        ),
        "another service retained access after beta was removed"
    );
    let fs = hub(&state, &["alpha", "beta"]);
    state
        .db
        .lock()
        .unwrap()
        .execute("UPDATE messages SET return_host='other'", [])
        .unwrap();
    assert!(read(fs.clone()).await.is_err(), "wrong return peer");
    state
        .db
        .lock()
        .unwrap()
        .execute(
            "UPDATE messages SET return_host='leaf', return_session_id=NULL",
            [],
        )
        .unwrap();
    assert!(read(fs.clone()).await.is_err(), "missing sender");
    {
        let db = state.db.lock().unwrap();
        db.execute("UPDATE messages SET return_session_id='beta'", [])
            .unwrap();
        storage::insert_reply(
            &db,
            "request",
            "receiver",
            "duplicate",
            Some("pushed"),
            Some("reply"),
        )
        .unwrap();
    }
    assert!(read(fs).await.is_err(), "ambiguous reply");
}
