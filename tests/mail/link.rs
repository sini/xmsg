use super::*;

use xmsg::fed::link::{
    self,
    wire::{link_client::LinkClient, Method},
    Keys, Role,
};

fn entry(name: &str, creds: &Credentials, addr: SocketAddr, allow: &[&str]) -> PeerConfig {
    PeerConfig {
        name: name.into(),
        address: addr.to_string(),
        allow: allow.iter().map(|s| s.to_string()).collect(),
        ..config(&creds.2)
    }
}

pub(super) struct Fleet {
    pub(super) source: TestNode,
    pub(super) dest: TestNode,
    pub(super) hub: TestNode,
    pub(super) leaf_id: Credentials,
    pub(super) hub_id: Credentials,
    pub(super) hub_addr: SocketAddr,
    pub(super) dest_addr: SocketAddr,
    pub(super) keys: Keys,
    pub(super) receiver: Keys,
}

pub(super) async fn fleet() -> Fleet {
    fleet_with_controls(false, false).await
}

pub(super) async fn fleet_with_controls(hub_controls: bool, dest_controls: bool) -> Fleet {
    fleet_with_controls_executor(hub_controls, dest_controls, None).await
}

pub(super) async fn fleet_with_controls_executor(
    hub_controls: bool,
    dest_controls: bool,
    control_socket: Option<std::path::PathBuf>,
) -> Fleet {
    let leaf_id = generate_self_signed_ed25519("source").unwrap();
    let hub_id = generate_self_signed_ed25519("hub").unwrap();
    let dest_id = generate_self_signed_ed25519("dest").unwrap();

    let hub_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dest_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hub_addr = hub_listener.local_addr().unwrap();
    let dest_addr = dest_listener.local_addr().unwrap();
    let source = create_node(
        "source",
        TARGET,
        "source",
        vec![entry("hub", &hub_id, hub_addr, &["send"])],
        Some(leaf_id.clone()),
        false,
    )
    .await;
    assert_eq!(source.fed_addr.port(), 0);
    let mut leaf = entry("source", &leaf_id, source.fed_addr, &["send", "forward"]);
    leaf.leaf = true;
    let hub = create_node(
        "hub",
        TARGET,
        "hub",
        vec![leaf, entry("dest", &dest_id, dest_addr, &["send"])],
        Some(hub_id.clone()),
        true,
    )
    .await;
    let dest = create_test_node(
        "dest",
        TARGET,
        "worker",
        vec![
            entry("hub", &hub_id, hub_addr, &["send", "relayed"]),
            entry("source", &leaf_id, source.fed_addr, &["send"]),
        ],
        Some(dest_id.clone()),
    )
    .await;
    let dest_name = xmsg::node::node_name_from_cert(&dest_id.0).unwrap();
    let source_name = xmsg::node::node_name_from_cert(&leaf_id.0).unwrap();
    let src = source.state.fed_state.as_ref().unwrap();
    let dst = dest.state.fed_state.as_ref().unwrap();
    let keys = Keys::new(source._tmp_dir.path().join("keys"), dest_name.clone());
    let receiver = Keys::new(dest._tmp_dir.path().join("keys"), source_name);
    let expiry = storage::now_epoch_secs() + 3600;
    assert!(keys.rotate(src, expiry).is_err());
    let mut policy = (*src.current_peers()).clone();
    policy
        .insert(entry("dest", &dest_id, dest_addr, &["send"]))
        .unwrap();
    src.fixture_replace_initial_peers(Arc::new(policy));
    keys.rotate(src, expiry).unwrap();
    receiver.rotate(dst, expiry).unwrap();
    tokio::spawn(link::serve_with_controls_executor(
        dest_listener,
        dest.state.fed_state.clone().unwrap(),
        Role::Destination {
            hub: xmsg::node::node_name_from_pin(&hub_id.2).unwrap(),
            keys: receiver.clone(),
        },
        dest_controls,
        control_socket,
    ));
    tokio::spawn(link::serve_with_controls(
        hub_listener,
        hub.state.fed_state.clone().unwrap(),
        Role::Hub {
            destination: "dest".into(),
        },
        hub_controls,
    ));
    keys.synchronize(src, "hub").await.unwrap();
    Fleet {
        source,
        dest,
        hub,
        leaf_id,
        hub_id,
        hub_addr,
        dest_addr,
        keys,
        receiver,
    }
}

#[tokio::test]
async fn leaf_attach_and_direct_share_custody() {
    let f = fleet().await;
    let state = f.source.state.fed_state.as_ref().unwrap();
    let msg = request(&f.leaf_id, "via-hub");
    let receipt = link::submit(state, "hub", &f.keys, &msg).await.unwrap();
    assert_eq!(receipt.delivery(), Delivery::Delivered);
    assert_eq!(receipt.origin, msg.asserted_origin);
    assert_eq!(http(&f.dest, &f.leaf_id, &msg).await, receipt.commit_id);
    assert_eq!(counts(&f.dest), (1, 1));
    assert_eq!(counts(&f.hub), (0, 0));
    let reverse = request(&f.leaf_id, "direct-first");
    let id = http(&f.dest, &f.leaf_id, &reverse).await;
    assert_eq!(
        link::submit(state, "hub", &f.keys, &reverse)
            .await
            .unwrap()
            .commit_id,
        id
    );
    assert_eq!(counts(&f.dest), (2, 2));
}

#[tokio::test]
async fn interrupted_attach_reconciles_on_fresh_link() {
    let f = fleet().await;
    let state = f.source.state.fed_state.as_ref().unwrap();
    let msg = request(&f.leaf_id, "interrupted");
    let mut attempts = Vec::new();
    let mut committed = String::new();
    let result = link::interrupt_stream(state, "hub", &f.keys, &msg, |call| {
        let route = call.route.as_ref().unwrap();
        attempts.push((route.method(), route.incarnation.clone()));
        if attempts.len() == 1 {
            committed = f
                .dest
                .db
                .lock()
                .unwrap()
                .query_row("SELECT commit_id FROM mail_acceptance", [], |r| r.get(0))
                .unwrap();
            true
        } else {
            false
        }
    })
    .await
    .unwrap();
    assert_eq!(attempts.len(), 2);
    assert_eq!(attempts[0].0, Method::Submit);
    assert_eq!(attempts[1].0, Method::Reconcile);
    assert_ne!(attempts[0].1, attempts[1].1);
    assert_eq!(committed, result.commit_id);
    let missing = request(&f.leaf_id, "absent");
    assert_eq!(
        link::reconcile(state, "hub", &f.keys, &missing)
            .await
            .unwrap()
            .acceptance(),
        Acceptance::Gap
    );
    assert_eq!(counts(&f.dest), (1, 1));
}

#[tokio::test]
async fn relay_cannot_substitute_origin_or_receipt() {
    let f = fleet().await;
    let state = f.source.state.fed_state.as_ref().unwrap();
    let msg = request(&f.leaf_id, "proof");
    let original = link::protect(state, &f.keys, &msg, Method::Submit).unwrap();
    let mut hub = LinkClient::new(channel(f.dest_addr, &f.hub_id, &f.dest.pin).await.unwrap());
    let mut changed = original.clone();
    changed.route.as_mut().unwrap().origin = xmsg::node::node_name_from_pin(&f.hub_id.2).unwrap();
    assert_eq!(
        hub.forward(changed).await.unwrap_err().code(),
        tonic::Code::PermissionDenied
    );
    let mut altered = original.clone();
    altered.request.as_mut().unwrap().ciphertext[0] ^= 1;
    assert_eq!(
        hub.forward(altered).await.unwrap_err().code(),
        tonic::Code::PermissionDenied
    );
    assert_eq!(counts(&f.dest), (0, 0));
    let result = hub.forward(original.clone()).await.unwrap().into_inner();
    assert_eq!(
        link::verify(state, &f.keys, &original, &result, &msg)
            .unwrap()
            .delivery(),
        Delivery::Delivered
    );
    let newer = link::protect(state, &f.keys, &msg, Method::Reconcile).unwrap();
    assert!(link::verify(state, &f.keys, &newer, &result, &msg).is_err());
    let mut altered = result;
    altered.receipt.as_mut().unwrap().ciphertext[0] ^= 1;
    assert!(link::verify(state, &f.keys, &original, &altered, &msg).is_err());
}

#[tokio::test]
async fn hub_membership_does_not_replace_endpoint_enrollment() {
    let f = fleet().await;
    let state = f.source.state.fed_state.as_ref().unwrap();
    let dest = f.dest.state.fed_state.as_ref().unwrap();
    let original = dest.current_peers();
    let hub = original.get_peer_config("hub").unwrap();
    dest.fixture_replace_initial_peers(Arc::new(PeersMap::new(HashMap::from([(
        "hub".into(),
        hub,
    )]))));
    let msg = request(&f.leaf_id, "enrollment");
    assert_eq!(
        link::submit(state, "hub", &f.keys, &msg)
            .await
            .unwrap_err()
            .code(),
        tonic::Code::PermissionDenied
    );
    assert_eq!(counts(&f.dest), (0, 0));
    dest.fixture_replace_initial_peers(original);
    assert_eq!(
        link::submit(state, "hub", &f.keys, &msg)
            .await
            .unwrap()
            .acceptance(),
        Acceptance::Committed
    );
    assert_eq!(counts(&f.dest), (1, 1));
}

#[tokio::test]
async fn repeated_stream_loss_stops_and_only_looks_up() {
    let f = fleet().await;
    let state = f.source.state.fed_state.as_ref().unwrap();
    let msg = request(&f.leaf_id, "bounded");
    let mut methods = Vec::new();
    let failure = link::interrupt_stream(state, "hub", &f.keys, &msg, |call| {
        methods.push(call.route.as_ref().unwrap().method());
        true
    })
    .await
    .unwrap_err();
    assert_eq!(failure.code(), tonic::Code::Unavailable);
    assert_eq!(
        methods,
        [
            Method::Submit,
            Method::Reconcile,
            Method::Reconcile,
            Method::Reconcile
        ]
    );
    assert_eq!(counts(&f.dest), (1, 1));
    let recovered = link::reconcile(state, "hub", &f.keys, &msg).await.unwrap();
    assert_eq!(recovered.delivery(), Delivery::Delivered);
    assert_eq!(http(&f.dest, &f.leaf_id, &msg).await, recovered.commit_id);
}

#[tokio::test]
async fn overlap_then_revocation_survives_reopen() {
    let f = fleet().await;
    let src = f.source.state.fed_state.as_ref().unwrap();
    let dst = f.dest.state.fed_state.as_ref().unwrap();
    let msg = request(&f.leaf_id, "overlap");
    let old = link::protect(src, &f.keys, &msg, Method::Submit).unwrap();
    let mut relay = LinkClient::new(channel(f.dest_addr, &f.hub_id, &f.dest.pin).await.unwrap());
    let until = storage::now_epoch_secs() + 1800;
    assert_eq!(f.keys.rotate(src, until).unwrap(), 2);
    assert_eq!(f.receiver.rotate(dst, until).unwrap(), 2);
    f.keys.synchronize(src, "hub").await.unwrap();
    let result = relay.forward(old.clone()).await.unwrap().into_inner();
    let receipt = link::verify(src, &f.keys, &old, &result, &msg).unwrap();
    assert_eq!(receipt.delivery(), Delivery::Delivered);
    let new = link::protect(src, &f.keys, &msg, Method::Submit).unwrap();
    let route = new.route.as_ref().unwrap();
    assert_eq!(
        (route.source_generation, route.destination_generation),
        (2, 2)
    );
    f.keys.revoke_through(src, 1).unwrap();
    f.receiver.revoke_through(dst, 1).unwrap();
    f.keys.synchronize(src, "hub").await.unwrap();
    for n in [&f.source, &f.dest] {
        let file = n._tmp_dir.path().join("rotated.sqlite");
        let mut db = n.db.lock().unwrap();
        db.execute("VACUUM INTO ?1", [file.to_str().unwrap()])
            .unwrap();
        *db = rusqlite::Connection::open(file).unwrap();
        storage::init_db(&db).unwrap();
    }
    assert!(f.keys.revoke_through(src, 0).is_err());
    assert!(link::verify(src, &f.keys, &old, &result, &msg).is_err());
    assert_eq!(
        relay.forward(old).await.unwrap_err().code(),
        tonic::Code::PermissionDenied
    );
    assert_eq!(
        link::reconcile(src, "hub", &f.keys, &msg)
            .await
            .unwrap()
            .commit_id,
        receipt.commit_id
    );
    assert_eq!(counts(&f.dest), (1, 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotate_with_inflight_submit_uses_new_generation_for_lookup() {
    let f = fleet().await;
    let src = f.source.state.fed_state.as_ref().unwrap();
    let dst = f.dest.state.fed_state.as_ref().unwrap();
    let msg = request(&f.leaf_id, "rotate-during-submit");
    let mut seen = vec![];
    let mut committed = String::new();
    let result = link::interrupt_stream(src, "hub", &f.keys, &msg, |call| {
        let r = call.route.as_ref().unwrap();
        seen.push((r.method(), r.source_generation, r.destination_generation));
        if seen.len() != 1 {
            return false;
        }
        committed = f
            .dest
            .db
            .lock()
            .unwrap()
            .query_row("SELECT commit_id FROM mail_acceptance", [], |r| r.get(0))
            .unwrap();
        let until = storage::now_epoch_secs() + 1800;
        f.keys.rotate(src, until).unwrap();
        f.receiver.rotate(dst, until).unwrap();
        f.keys.revoke_through(src, 1).unwrap();
        f.receiver.revoke_through(dst, 1).unwrap();
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(f.keys.synchronize(src, "hub"))
        })
        .unwrap();
        false // Let the old response arrive after retirement.
    })
    .await
    .unwrap();
    assert_eq!(seen, [(Method::Submit, 1, 1), (Method::Reconcile, 2, 2)]);
    assert_eq!(committed, result.commit_id);
    assert_eq!(counts(&f.dest), (1, 1));
}

#[tokio::test]
async fn stale_or_changed_publication_cannot_replace_an_installed_generation() {
    use link::wire::KeyPublication;
    use prost::Message;
    let f = fleet().await;
    let src = f.source.state.fed_state.as_ref().unwrap();
    let dst = f.dest.state.fed_state.as_ref().unwrap();
    let source_name = xmsg::node::node_name_from_cert(&f.leaf_id.0).unwrap();
    let first: Vec<u8> = dst
        .db
        .lock()
        .unwrap()
        .query_row(
            "SELECT publication FROM endpoint_publications WHERE issuer=?",
            [&source_name],
            |r| r.get(0),
        )
        .unwrap();
    let old = KeyPublication::decode(first.as_slice()).unwrap();
    let mut hub = LinkClient::new(channel(f.dest_addr, &f.hub_id, &f.dest.pin).await.unwrap());
    let mut changed = old.clone();
    changed.nonce[0] ^= 1;
    assert_eq!(
        hub.exchange_keys(changed).await.unwrap_err().code(),
        tonic::Code::PermissionDenied
    );
    f.keys
        .rotate(src, storage::now_epoch_secs() + 1800)
        .unwrap();
    f.keys.synchronize(src, "hub").await.unwrap();
    let before = xmsg::pairing::store::authority_revision(&dst.db.lock().unwrap()).unwrap();
    assert_eq!(
        hub.exchange_keys(old).await.unwrap_err().code(),
        tonic::Code::PermissionDenied
    );
    assert_eq!(
        xmsg::pairing::store::authority_revision(&dst.db.lock().unwrap()).unwrap(),
        before
    );
    assert_eq!(counts(&f.dest), (0, 0));
}

#[tokio::test]
async fn protected_controls_bind_endpoints_and_attempts_independently_of_carrier() {
    use link::controls::{Attempt, Opened};
    use link::wire::{control_input::Operation, ControlInput, ControlOrigin};
    use prost::Message;
    use xmsg::fed::{AdmissionMode, AuthenticatedPeer, LeafAuthority};
    use xmsg::session_reads::wire::{
        command::Action, command_result::Result as Outcome, Approval, Command, CommandReceipt,
        CommandResult, Effect, ExecutionRef, OperationKey, SessionRef,
    };

    fn carrier(name: &str, id: &Credentials) -> AuthenticatedPeer {
        let leaf_authority = LeafAuthority::from_certificate(
            &CertificateDer::from(id.0.as_slice()),
            AdmissionMode::Pin,
        )
        .unwrap();
        AuthenticatedPeer {
            name: name.into(),
            pin: leaf_authority.pin.clone(),
            leaf_authority,
            uri: None,
            certificate_has_uri: false,
            user: String::new(),
            remote_ip: std::net::Ipv4Addr::LOCALHOST.into(),
        }
    }
    let f = fleet().await;
    let src = f.source.state.fed_state.as_ref().unwrap();
    let dst = f.dest.state.fed_state.as_ref().unwrap();
    let second = generate_self_signed_ed25519("other-hub").unwrap();
    for state in [src, dst] {
        let mut peers = (*state.current_peers()).clone();
        peers
            .insert(entry("other-hub", &second, f.dest_addr, &["relayed"]))
            .unwrap();
        state.fixture_replace_initial_peers(Arc::new(peers));
    }
    let a = carrier("hub", &f.hub_id);
    let b = carrier("other-hub", &second);
    let key = OperationKey {
        operation_id: "stable-operation".into(),
    };
    let command = Command {
        key: Some(key.clone()),
        action: Some(Action::Stop(ExecutionRef {
            session: Some(SessionRef {
                node: xmsg::node::node_name_from_cert(&f.dest.cert_der).unwrap(),
                session_id: "hidden-session".into(),
            }),
            generation: 7,
            turn_id: None,
        })),
    };
    let now = storage::now_epoch_secs() * 1000;
    let actor = ControlOrigin {
        issuer: "https://issuer.example".into(),
        subject: "hidden-subject".into(),
        presenter: "collector".into(),
        delegation_ref: Some("hidden-delegation".into()),
        requested_at_unix_ms: now,
        deadline_unix_ms: now + 60_000,
    };
    let approval = Approval {
        command: Some(command.clone()),
        intent: vec![5; 32],
        expires_unix_ms: (now + 30_000) as u64,
    };
    let receipt = CommandResult {
        result: Some(Outcome::Receipt(CommandReceipt {
            command: Some(command.clone()),
            effect: Effect::Admitted.into(),
        })),
        review_detail: None,
        compaction: None,
    };
    let input = |operation| ControlInput {
        actor: Some(actor.clone()),
        operation: Some(operation),
    };
    let original = input(Operation::Commit(approval.clone()));
    let first = Attempt::new(src, &f.keys, &a.name, original.clone()).unwrap();
    let call = first.call();
    let origin = xmsg::node::node_name_from_cert(&f.leaf_id.0).unwrap();
    assert_eq!(call.route.as_ref().unwrap().origin, origin);
    let opened = Opened::receive(dst, &f.receiver, &a.name, &a, call).unwrap();
    assert_eq!(opened.input(), &original);
    assert_eq!(opened.origin(), origin);
    let result = opened.respond(dst, &f.receiver, receipt.clone()).unwrap();
    assert_eq!(first.verify(src, &f.keys, &a, &result).unwrap(), receipt);
    for frame in [call.encode_to_vec(), result.encode_to_vec()] {
        for marker in [
            "hidden-session",
            "hidden-subject",
            "hidden-delegation",
            "stable-operation",
        ] {
            assert!(!frame
                .windows(marker.len())
                .any(|bytes| bytes == marker.as_bytes()));
        }
    }
    assert!(Opened::receive(dst, &f.receiver, &a.name, &b, call).is_err());
    assert!(first.verify(src, &f.keys, &b, &result).is_err());
    let mut renamed = b.clone();
    renamed.name = a.name.clone();
    assert!(Opened::receive(dst, &f.receiver, &a.name, &renamed, call).is_err());
    for index in 0..10 {
        let mut bad = call.clone();
        let route = bad.route.as_mut().unwrap();
        match index {
            0 => route.origin = b.name.clone(),
            1 => route.destination = a.name.clone(),
            2 => route.incarnation[0] ^= 1,
            3 => route.call_id += 1,
            4 => route.expires_unix_ms -= 1,
            5 => route.source_generation += 1,
            6 => route.destination_generation += 1,
            7 => route.version += 1,
            8 => bad.request.as_mut().unwrap().ciphertext[0] ^= 1,
            _ => bad.request.as_mut().unwrap().signature[0] ^= 1,
        }
        assert!(
            Opened::receive(dst, &f.receiver, &a.name, &a, &bad).is_err(),
            "field {index}"
        );
    }
    let mut bad = result.clone();
    bad.response.as_mut().unwrap().signature[0] ^= 1;
    assert!(first.verify(src, &f.keys, &a, &bad).is_err());
    let second = Attempt::new(src, &f.keys, &b.name, original.clone()).unwrap();
    assert_ne!(second.call().route, call.route);
    let other = Opened::receive(dst, &f.receiver, &b.name, &b, second.call()).unwrap();
    assert_eq!(other.input(), &original);
    let fresh = other.respond(dst, &f.receiver, receipt.clone()).unwrap();
    assert_ne!(fresh.response, result.response);
    assert_eq!(
        second
            .verify(src, &f.keys, &b, &fresh)
            .unwrap()
            .encode_to_vec(),
        receipt.encode_to_vec()
    );
    // Same route, a different sealed request: the valid result for the first must not answer it.
    let mut other_approval = approval.clone();
    other_approval.intent = vec![6; 32];
    let sibling = Attempt::with_route(
        src,
        &f.keys,
        &a.name,
        input(Operation::Commit(other_approval)),
        call.route.clone().unwrap(),
    )
    .unwrap();
    assert_eq!(sibling.call().route, call.route);
    assert_ne!(sibling.call().request, call.request);
    assert!(sibling.verify(src, &f.keys, &a, &result).is_err());
    let mut swapped = result.clone();
    swapped.route = second.call().route.clone();
    assert!(second.verify(src, &f.keys, &b, &swapped).is_err());
    for (operation, expected) in [
        (
            Operation::Prepare(command),
            CommandResult {
                result: Some(Outcome::Prepared(approval)),
                review_detail: None,
                compaction: None,
            },
        ),
        (Operation::Lookup(key), receipt.clone()),
    ] {
        let attempt = Attempt::new(src, &f.keys, &b.name, input(operation)).unwrap();
        let opened = Opened::receive(dst, &f.receiver, &b.name, &b, attempt.call()).unwrap();
        let answer = opened.respond(dst, &f.receiver, expected.clone()).unwrap();
        assert_eq!(attempt.verify(src, &f.keys, &b, &answer).unwrap(), expected);
    }
    let mut client = LinkClient::new(channel(f.dest_addr, &f.hub_id, &f.dest.pin).await.unwrap());
    assert_eq!(
        client
            .forward_control(call.clone())
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unimplemented
    );
    assert_eq!(
        client
            .attach_control(tokio_stream::iter([call.clone()]))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unimplemented
    );
    assert_eq!(counts(&f.dest), (0, 0));
    assert_eq!(counts(&f.hub), (0, 0));
}

#[tokio::test]
async fn capable_peer_negotiates_without_effect_and_bounded_ops() {
    let f = fleet_with_controls(true, true).await;
    let src = f.source.state.fed_state.as_ref().unwrap();
    let (caps, ops) = link::controls::probe_with_ops(src, "hub", &f.keys)
        .await
        .unwrap();
    assert_eq!(caps.version, 1);
    assert_eq!(
        caps.supported_actions,
        vec!["stop".to_owned()],
        "PR3 must advertise only implemented actions"
    );
    assert_eq!(
        ops,
        link::controls::ProbeOps {
            seals: 1,
            opens: 1,
            key_exchanges: 0,
            journal_writes: 0,
        }
    );
    assert_eq!(counts(&f.dest), (0, 0));
    assert_eq!(counts(&f.hub), (0, 0));

    // Execution RPCs remain UNIMPLEMENTED until PR3.
    let now = storage::now_epoch_secs() * 1000;
    let command = xmsg::session_reads::wire::Command {
        key: Some(xmsg::session_reads::wire::OperationKey {
            operation_id: "probe-stop".into(),
        }),
        action: Some(xmsg::session_reads::wire::command::Action::Stop(
            xmsg::session_reads::wire::ExecutionRef {
                session: Some(xmsg::session_reads::wire::SessionRef {
                    node: "dest".into(),
                    session_id: "session".into(),
                }),
                generation: 1,
                turn_id: None,
            },
        )),
    };
    let attempt = link::controls::Attempt::new(
        src,
        &f.keys,
        "hub",
        link::wire::ControlInput {
            actor: Some(link::wire::ControlOrigin {
                issuer: "https://issuer.example".into(),
                subject: "operator".into(),
                presenter: "source".into(),
                delegation_ref: None,
                requested_at_unix_ms: now,
                deadline_unix_ms: now + 30_000,
            }),
            operation: Some(link::wire::control_input::Operation::Prepare(command)),
        },
    )
    .unwrap();
    let mut hub_client =
        LinkClient::new(channel(f.hub_addr, &f.leaf_id, &f.hub.pin).await.unwrap());
    let err = hub_client
        .attach_control(tokio_stream::once(attempt.call().clone()))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unimplemented);
    assert_eq!(counts(&f.dest), (0, 0));
    assert_eq!(counts(&f.hub), (0, 0));
}

#[tokio::test]
async fn old_peer_stub_returns_unimplemented_and_fails_closed() {
    for (hub_controls, dest_controls) in [(false, false), (true, false), (false, true)] {
        let f = fleet_with_controls(hub_controls, dest_controls).await;
        let src = f.source.state.fed_state.as_ref().unwrap();
        let err = link::controls::probe(src, "hub", &f.keys)
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unimplemented);
        assert_eq!(counts(&f.dest), (0, 0));
        assert_eq!(counts(&f.hub), (0, 0));
    }
}

#[tokio::test]
async fn expired_probe_challenge_or_route_is_refused_without_effect() {
    let f = fleet_with_controls(true, true).await;
    let src = f.source.state.fed_state.as_ref().unwrap();
    let now = storage::now_epoch_secs() * 1000;

    // Expired challenge under a valid route.
    let expired_probe = link::controls::ProbeAttempt::with_probe(
        src,
        &f.keys,
        "hub",
        link::wire::ControlProbe {
            challenge: vec![7; 16],
            min_version: 1,
            max_version: 1,
            expires_unix_ms: now - 1000,
        },
        None,
    )
    .unwrap();
    let mut hub_client =
        LinkClient::new(channel(f.hub_addr, &f.leaf_id, &f.hub.pin).await.unwrap());
    let err = hub_client
        .attach_control(tokio_stream::once(expired_probe.call().clone()))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::PermissionDenied);

    let mut bad_route = expired_probe.call().route.as_ref().unwrap().clone();
    bad_route.call_id = 2;
    bad_route.expires_unix_ms = now - 1000;

    // Expired route.
    let expired_route = link::controls::ProbeAttempt::with_probe(
        src,
        &f.keys,
        "hub",
        link::wire::ControlProbe {
            challenge: vec![8; 16],
            min_version: 1,
            max_version: 1,
            expires_unix_ms: now + 5000,
        },
        Some(bad_route),
    )
    .unwrap();
    let err = hub_client
        .attach_control(tokio_stream::once(expired_route.call().clone()))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::PermissionDenied);

    // Mismatched challenge on response verification fails closed.
    let valid_probe = link::controls::ProbeAttempt::new(src, &f.keys, "hub").unwrap();
    let dst = f.dest.state.fed_state.as_ref().unwrap();
    let b = xmsg::fed::AuthenticatedPeer {
        name: xmsg::node::node_name_from_pin(&f.hub_id.2).unwrap(),
        pin: f.hub_id.2.clone(),
        uri: None,
        user: String::new(),
        certificate_has_uri: false,
        leaf_authority: xmsg::fed::LeafAuthority {
            mode: xmsg::fed::AdmissionMode::Pin,
            pin: f.hub_id.2.clone(),
            uris: Vec::new(),
            not_after: now / 1000 + 3600,
        },
        remote_ip: std::net::Ipv4Addr::LOCALHOST.into(),
    };
    let opened =
        link::controls::Opened::receive(dst, &f.receiver, &b.name, &b, valid_probe.call()).unwrap();
    let forged_caps = opened
        .respond_probe(
            dst,
            &f.receiver,
            &link::wire::ControlProbe {
                challenge: vec![9; 16],
                min_version: 1,
                max_version: 1,
                expires_unix_ms: now + 5000,
            },
        )
        .unwrap();
    let err = valid_probe
        .verify_with_ops(src, &f.keys, None, &forged_caps)
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::PermissionDenied);

    assert_eq!(counts(&f.dest), (0, 0));
    assert_eq!(counts(&f.hub), (0, 0));
}

#[tokio::test]
async fn routed_stop_over_protected_link_forwards_verified_origin_and_refuses_unqualified_route() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use xmsg::client::session_controls::{
        Approval as ScApproval, CommandAction as ScCommandAction, CommandResult as ScCommandResult,
        Effect as ScEffect, SessionControlFrame, SessionControlOp, SessionControlReply,
    };

    let socket_dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(socket_dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket_path = socket_dir.path().join("executor-control.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();
    std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let recorded = Arc::new(std::sync::Mutex::new(Vec::<SessionControlFrame>::new()));
    let recorded_bg = recorded.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                continue;
            }
            let frame: SessionControlFrame = serde_json::from_str(line.trim_end()).unwrap();
            recorded_bg.lock().unwrap().push(frame.clone());
            let result = match frame.session_control {
                SessionControlOp::Prepare(cmd) => ScCommandResult::Prepared(ScApproval {
                    command: cmd,
                    intent: vec![1, 2, 3],
                    expires_unix_ms: 9_999_999_999_000,
                }),
                SessionControlOp::Commit(approval) => ScCommandResult::Receipt {
                    command: approval.command,
                    effect: ScEffect::Confirmed,
                },
                SessionControlOp::Lookup { operation_id } => ScCommandResult::Receipt {
                    command: xmsg::client::session_controls::Command {
                        operation_id,
                        action: ScCommandAction::Stop(
                            xmsg::client::session_controls::ExecutionRef {
                                node: "dest".into(),
                                session_id: "sess-1".into(),
                                generation: 1,
                                turn_id: None,
                            },
                        ),
                    },
                    effect: ScEffect::Confirmed,
                },
            };
            let reply = serde_json::to_string(&SessionControlReply::Ok { result }).unwrap();
            let mut writer = stream;
            let _ = writer.write_all(reply.as_bytes());
            let _ = writer.write_all(b"\n");
        }
    });

    let f = fleet_with_controls_executor(true, true, Some(socket_path)).await;
    let src = f.source.state.fed_state.as_ref().unwrap();
    let dst = f.dest.state.fed_state.as_ref().unwrap();
    let origin_name = xmsg::node::node_name_from_pin(&f.leaf_id.2).unwrap();
    let now = storage::now_epoch_secs() * 1000;
    let command = xmsg::session_reads::wire::Command {
        key: Some(xmsg::session_reads::wire::OperationKey {
            operation_id: "op-stop-1".into(),
        }),
        action: Some(xmsg::session_reads::wire::command::Action::Stop(
            xmsg::session_reads::wire::ExecutionRef {
                session: Some(xmsg::session_reads::wire::SessionRef {
                    node: "dest".into(),
                    session_id: "sess-1".into(),
                }),
                generation: 2,
                turn_id: None,
            },
        )),
    };
    let actor = link::wire::ControlOrigin {
        issuer: "https://issuer.test".into(),
        subject: "owner-1".into(),
        presenter: "mc-web".into(),
        delegation_ref: None,
        requested_at_unix_ms: now,
        deadline_unix_ms: now + 5000,
    };

    let mut hub_client =
        LinkClient::new(channel(f.hub_addr, &f.leaf_id, &f.hub.pin).await.unwrap());
    let hub_peer = xmsg::fed::AuthenticatedPeer {
        name: "hub".into(),
        pin: f.hub.pin.clone(),
        uri: None,
        user: String::new(),
        certificate_has_uri: false,
        leaf_authority: xmsg::fed::LeafAuthority {
            mode: xmsg::fed::AdmissionMode::Pin,
            pin: f.hub.pin.clone(),
            uris: Vec::new(),
            not_after: now / 1000 + 3600,
        },
        remote_ip: std::net::Ipv4Addr::LOCALHOST.into(),
    };
    let send_control = |op| {
        link::controls::Attempt::new(
            src,
            &f.keys,
            "hub",
            link::wire::ControlInput {
                actor: Some(actor.clone()),
                operation: Some(op),
            },
        )
        .unwrap()
    };

    // 1. Prepare Stop -> Commit Stop -> Lookup over Link.AttachControl.
    let prepare_attempt = send_control(link::wire::control_input::Operation::Prepare(
        command.clone(),
    ));
    let prepare_reply = hub_client
        .attach_control(tokio_stream::once(prepare_attempt.call().clone()))
        .await
        .unwrap()
        .into_inner()
        .message()
        .await
        .unwrap()
        .unwrap();
    let prepared = prepare_attempt
        .verify(src, &f.keys, &hub_peer, &prepare_reply)
        .unwrap();
    let approval = match prepared.result {
        Some(xmsg::session_reads::wire::command_result::Result::Prepared(a)) => a,
        other => panic!("expected Prepared, got {other:?}"),
    };

    let commit_attempt = send_control(link::wire::control_input::Operation::Commit(approval));
    let commit_reply = hub_client
        .attach_control(tokio_stream::once(commit_attempt.call().clone()))
        .await
        .unwrap()
        .into_inner()
        .message()
        .await
        .unwrap()
        .unwrap();
    let committed = commit_attempt
        .verify(src, &f.keys, &hub_peer, &commit_reply)
        .unwrap();
    assert!(matches!(
        committed.result,
        Some(xmsg::session_reads::wire::command_result::Result::Receipt(
            _
        ))
    ));

    let lookup_attempt = send_control(link::wire::control_input::Operation::Lookup(
        xmsg::session_reads::wire::OperationKey {
            operation_id: "op-stop-1".into(),
        },
    ));
    let lookup_reply = hub_client
        .attach_control(tokio_stream::once(lookup_attempt.call().clone()))
        .await
        .unwrap()
        .into_inner()
        .message()
        .await
        .unwrap()
        .unwrap();
    let looked_up = lookup_attempt
        .verify(src, &f.keys, &hub_peer, &lookup_reply)
        .unwrap();
    assert!(matches!(
        looked_up.result,
        Some(xmsg::session_reads::wire::command_result::Result::Receipt(
            _
        ))
    ));

    let frames = recorded.lock().unwrap().clone();
    assert_eq!(frames.len(), 3);
    for frame in &frames {
        let remote = frame.remote.as_ref().unwrap();
        assert_eq!(remote.peer, origin_name);
        assert_eq!(
            remote.principal,
            format!("remote:{origin_name}/https://issuer.test#owner-1")
        );
        assert_eq!(remote.requested_at, now);
    }

    // 2. Unsupported action (Interrupt) returns Failure::Unsupported without hitting executor.
    let interrupt_attempt = send_control(link::wire::control_input::Operation::Prepare(
        xmsg::session_reads::wire::Command {
            key: Some(xmsg::session_reads::wire::OperationKey {
                operation_id: "op-interrupt".into(),
            }),
            action: Some(xmsg::session_reads::wire::command::Action::Interrupt(
                xmsg::session_reads::wire::ExecutionRef {
                    session: Some(xmsg::session_reads::wire::SessionRef {
                        node: "dest".into(),
                        session_id: "sess-1".into(),
                    }),
                    generation: 2,
                    turn_id: Some("turn-1".into()),
                },
            )),
        },
    ));
    let interrupt_reply = hub_client
        .attach_control(tokio_stream::once(interrupt_attempt.call().clone()))
        .await
        .unwrap()
        .into_inner()
        .message()
        .await
        .unwrap()
        .unwrap();
    let interrupt_res = interrupt_attempt
        .verify(src, &f.keys, &hub_peer, &interrupt_reply)
        .unwrap();
    assert_eq!(
        interrupt_res.result,
        Some(xmsg::session_reads::wire::command_result::Result::Failure(
            xmsg::session_reads::wire::CommandFailure::Unsupported.into()
        ))
    );
    assert_eq!(recorded.lock().unwrap().len(), 3);

    // 3. Missing origin network evidence (from: Some) refuses on the relayed hop.
    let hub_cfg = dst.current_peers().get_peer_config("hub").unwrap();
    let mut origin_cfg = entry("source", &f.leaf_id, f.source.fed_addr, &["send"]);
    origin_cfg.from = Some(vec!["127.0.0.1/32".into()]);
    let dst_peers = PeersMap::new(HashMap::from([
        ("hub".into(), hub_cfg),
        ("source".into(), origin_cfg),
    ]));
    dst.fixture_replace_initial_peers(Arc::new(dst_peers));

    let denied_attempt = send_control(link::wire::control_input::Operation::Prepare(command));
    let err = hub_client
        .attach_control(tokio_stream::once(denied_attempt.call().clone()))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::PermissionDenied);
    assert_eq!(recorded.lock().unwrap().len(), 3);
}

struct WireCaptureProxy {
    addr: SocketAddr,
    captured: Arc<std::sync::Mutex<Vec<u8>>>,
    task: tokio::task::JoinHandle<()>,
}

impl WireCaptureProxy {
    async fn start(upstream: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let cap_bg = captured.clone();
        let task = tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                let cap_conn = cap_bg.clone();
                tokio::spawn(async move {
                    let Ok(mut server) = tokio::net::TcpStream::connect(upstream).await else {
                        return;
                    };
                    let (mut cr, mut cw) = client.split();
                    let (mut sr, mut sw) = server.split();
                    let cap_up = cap_conn.clone();
                    let c2s = async {
                        let mut buf = [0u8; 4096];
                        loop {
                            let n = tokio::io::AsyncReadExt::read(&mut cr, &mut buf)
                                .await
                                .unwrap_or(0);
                            if n == 0 {
                                break;
                            }
                            cap_up.lock().unwrap().extend_from_slice(&buf[..n]);
                            if tokio::io::AsyncWriteExt::write_all(&mut sw, &buf[..n])
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        let _ = tokio::io::AsyncWriteExt::shutdown(&mut sw).await;
                    };
                    let s2c = async {
                        let mut buf = [0u8; 4096];
                        loop {
                            let n = tokio::io::AsyncReadExt::read(&mut sr, &mut buf)
                                .await
                                .unwrap_or(0);
                            if n == 0 {
                                break;
                            }
                            cap_conn.lock().unwrap().extend_from_slice(&buf[..n]);
                            if tokio::io::AsyncWriteExt::write_all(&mut cw, &buf[..n])
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        let _ = tokio::io::AsyncWriteExt::shutdown(&mut cw).await;
                    };
                    let _ = tokio::join!(c2s, s2c);
                });
            }
        });
        Self {
            addr,
            captured,
            task,
        }
    }
}

impl Drop for WireCaptureProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct MultiCarrierFleet {
    origin: TestNode,
    hub_a: TestNode,
    hub_b: TestNode,
    dest: TestNode,
    origin_id: Credentials,
    hub_a_id: Credentials,
    hub_b_id: Credentials,
    dest_id: Credentials,
    hub_a_addr: SocketAddr,
    hub_b_addr: SocketAddr,
    dest_addr: SocketAddr,
    proxy_a: WireCaptureProxy,
    proxy_b: WireCaptureProxy,
    keys: Keys,
    receiver: Keys,
    dest_task: Option<tokio::task::JoinHandle<Result<(), tonic::transport::Error>>>,
}

impl MultiCarrierFleet {
    async fn start(control_socket: Option<std::path::PathBuf>) -> Self {
        let origin_id = generate_self_signed_ed25519("origin").unwrap();
        let hub_a_id = generate_self_signed_ed25519("hub-a").unwrap();
        let hub_b_id = generate_self_signed_ed25519("hub-b").unwrap();
        let dest_id = generate_self_signed_ed25519("dest").unwrap();

        let hub_a_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hub_b_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hub_a_addr = hub_a_listener.local_addr().unwrap();
        let hub_b_addr = hub_b_listener.local_addr().unwrap();
        let dest_addr = dest_listener.local_addr().unwrap();

        let proxy_a = WireCaptureProxy::start(hub_a_addr).await;
        let proxy_b = WireCaptureProxy::start(hub_b_addr).await;

        let origin = create_node(
            "origin",
            TARGET,
            "origin",
            vec![
                entry("hub_a", &hub_a_id, proxy_a.addr, &["send"]),
                entry("hub_b", &hub_b_id, proxy_b.addr, &["send"]),
            ],
            Some(origin_id.clone()),
            false,
        )
        .await;
        let mut leaf = entry("origin", &origin_id, origin.fed_addr, &["send", "forward"]);
        leaf.leaf = true;
        let hub_a = create_node(
            "hub_a",
            TARGET,
            "hub_a",
            vec![leaf.clone(), entry("dest", &dest_id, dest_addr, &["send"])],
            Some(hub_a_id.clone()),
            true,
        )
        .await;
        let hub_b = create_node(
            "hub_b",
            TARGET,
            "hub_b",
            vec![leaf, entry("dest", &dest_id, dest_addr, &["send"])],
            Some(hub_b_id.clone()),
            true,
        )
        .await;
        let dest = create_test_node(
            "dest",
            TARGET,
            "worker",
            vec![
                entry("hub_a", &hub_a_id, hub_a_addr, &["send", "relayed"]),
                entry("hub_b", &hub_b_id, hub_b_addr, &["send", "relayed"]),
                entry("origin", &origin_id, origin.fed_addr, &["send"]),
            ],
            Some(dest_id.clone()),
        )
        .await;
        let dest_name = xmsg::node::node_name_from_cert(&dest_id.0).unwrap();
        let origin_name = xmsg::node::node_name_from_cert(&origin_id.0).unwrap();
        let src = origin.state.fed_state.as_ref().unwrap();
        let dst = dest.state.fed_state.as_ref().unwrap();
        let keys = Keys::new(origin._tmp_dir.path().join("keys"), dest_name);
        let receiver = Keys::new(dest._tmp_dir.path().join("keys"), origin_name);
        let expiry = storage::now_epoch_secs() + 3600;
        let mut policy = (*src.current_peers()).clone();
        policy
            .insert(entry("dest", &dest_id, dest_addr, &["send"]))
            .unwrap();
        src.fixture_replace_initial_peers(Arc::new(policy));
        keys.rotate(src, expiry).unwrap();
        receiver.rotate(dst, expiry).unwrap();

        let hub_a_name = xmsg::node::node_name_from_pin(&hub_a_id.2).unwrap();
        let hub_b_name = xmsg::node::node_name_from_pin(&hub_b_id.2).unwrap();
        let dest_task = tokio::spawn(link::serve_with_controls_executor(
            dest_listener,
            dest.state.fed_state.clone().unwrap(),
            Role::MultiHubDestination {
                hubs: vec![hub_a_name, hub_b_name],
                keys: receiver.clone(),
            },
            true,
            control_socket,
        ));
        tokio::spawn(link::serve_with_controls(
            hub_a_listener,
            hub_a.state.fed_state.clone().unwrap(),
            Role::Hub {
                destination: "dest".into(),
            },
            true,
        ));
        tokio::spawn(link::serve_with_controls(
            hub_b_listener,
            hub_b.state.fed_state.clone().unwrap(),
            Role::Hub {
                destination: "dest".into(),
            },
            true,
        ));
        keys.synchronize(src, "hub_a").await.unwrap();
        keys.synchronize(src, "hub_b").await.unwrap();
        Self {
            origin,
            hub_a,
            hub_b,
            dest,
            origin_id,
            hub_a_id,
            hub_b_id,
            dest_id,
            hub_a_addr,
            hub_b_addr,
            dest_addr,
            proxy_a,
            proxy_b,
            keys,
            receiver,
            dest_task: Some(dest_task),
        }
    }

    async fn restart_dest(&mut self, control_socket: Option<std::path::PathBuf>) {
        if let Some(task) = self.dest_task.take() {
            task.abort();
            let _ = task.await;
        }
        let dest_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        self.dest_addr = dest_listener.local_addr().unwrap();
        let mut leaf = entry(
            "origin",
            &self.origin_id,
            self.origin.fed_addr,
            &["send", "forward"],
        );
        leaf.leaf = true;
        for hub in [&self.hub_a, &self.hub_b] {
            let hub_fed = hub.state.fed_state.as_ref().unwrap();
            let mut peers = PeersMap::new(HashMap::from([
                ("origin".into(), leaf.clone()),
                (
                    "dest".into(),
                    entry("dest", &self.dest_id, self.dest_addr, &["send"]),
                ),
            ]));
            let _ = &mut peers;
            hub_fed.fixture_replace_initial_peers(Arc::new(peers));
        }
        let hub_a_name = xmsg::node::node_name_from_pin(&self.hub_a_id.2).unwrap();
        let hub_b_name = xmsg::node::node_name_from_pin(&self.hub_b_id.2).unwrap();
        self.dest_task = Some(tokio::spawn(link::serve_with_controls_executor(
            dest_listener,
            self.dest.state.fed_state.clone().unwrap(),
            Role::MultiHubDestination {
                hubs: vec![hub_a_name, hub_b_name],
                keys: self.receiver.clone(),
            },
            true,
            control_socket,
        )));
    }

    fn authenticated_peer(&self, name: &str, id: &Credentials) -> xmsg::fed::AuthenticatedPeer {
        let now = storage::now_epoch_secs();
        xmsg::fed::AuthenticatedPeer {
            name: name.into(),
            pin: id.2.clone(),
            uri: None,
            user: String::new(),
            certificate_has_uri: false,
            leaf_authority: xmsg::fed::LeafAuthority {
                mode: xmsg::fed::AdmissionMode::Pin,
                pin: id.2.clone(),
                uris: Vec::new(),
                not_after: now + 3600,
            },
            remote_ip: std::net::Ipv4Addr::LOCALHOST.into(),
        }
    }
}

fn find_executor_bin() -> Option<std::path::PathBuf> {
    if let Some(p) = std::env::var_os("XMSG_EXECUTOR_BIN") {
        let pb = std::path::PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    let fallback = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("extensions/executor/target/debug/xmsg-executor");
    if fallback.is_file() {
        return Some(fallback);
    }
    if std::env::var_os("XMSG_REQUIRE_EXECUTOR").as_deref() == Some(std::ffi::OsStr::new("1")) {
        panic!("XMSG_REQUIRE_EXECUTOR=1 set but xmsg-executor binary was not found");
    }
    None
}

#[tokio::test]
async fn tcd3_pr4_two_carrier_stop_with_real_executor_restart_and_audit() {
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Command, Stdio};
    use xmsg::client::session_controls::{
        SessionControlFrame, SessionControlOp, SessionControlReply,
    };

    let Some(executor_bin) = find_executor_bin() else {
        eprintln!("skipping real-executor E2E test: xmsg-executor binary not found");
        return;
    };

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700)).unwrap();

    // Minimal git repo for workspace worktree creation.
    let repo_dir = root.join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    assert!(Command::new("git")
        .args(["init", "-q"])
        .current_dir(&repo_dir)
        .status()
        .unwrap()
        .success());
    std::fs::write(repo_dir.join("README.md"), "tcd3-pr4\n").unwrap();
    assert!(Command::new("git")
        .args(["add", "README.md"])
        .current_dir(&repo_dir)
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .args([
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "-q",
            "-m",
            "init"
        ])
        .current_dir(&repo_dir)
        .status()
        .unwrap()
        .success());
    let base_rev = String::from_utf8(
        Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&repo_dir)
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_owned();

    // Minimal Python3 ACP adapter script that stays alive until signalled.
    let acp_path = root.join("fake-acp.py");
    let python_bin = std::fs::canonicalize(which_python3()).unwrap();
    let acp_log = root.join("acp.log");
    let script = format!(
        "#!{}\nimport json, sys, time\nlog = open({:?}, 'a')\nfor line in sys.stdin:\n    log.write('IN: ' + line); log.flush()\n    req = json.loads(line)\n    mid = req.get('id')\n    m = req.get('method')\n    if m == 'initialize':\n        res = {{'protocolVersion': 1, 'agentCapabilities': {{}}, 'agentInfo': {{'name': 'claude-agent-acp', 'version': '0.108.0'}}}}\n    elif m == 'session/new':\n        res = {{'sessionId': 'native-sess-1', 'models': {{'availableModels': [{{'modelId': 'fixture-native-model', 'name': 'fixture-native-model'}}], 'currentModelId': 'fixture-native-model'}}, 'modes': {{'availableModes': [{{'id': 'default', 'name': 'Default'}}], 'currentModeId': 'default'}}}}\n    elif m == 'session/set_config_option':\n        res = {{'configOptions': [{{'id': 'mode', 'type': 'select', 'currentValue': 'default', 'options': [{{'value': 'default'}}]}}, {{'id': 'model', 'type': 'select', 'currentValue': 'fixture-native-model', 'options': [{{'value': 'fixture-native-model'}}]}}]}}\n    elif m == 'session/prompt':\n        time.sleep(60)\n        res = {{'stopReason': 'end_turn'}}\n    else:\n        res = {{}}\n    out = json.dumps({{'jsonrpc':'2.0','id':mid,'result':res}})\n    log.write('OUT: ' + out + '\\n'); log.flush()\n    sys.stdout.write(out + '\\n')\n    sys.stdout.flush()\nlog.write('EOF\\n'); log.flush()\ntime.sleep(60)\n",
        python_bin.display(),
        acp_log
    );
    std::fs::write(&acp_path, script).unwrap();
    std::fs::set_permissions(&acp_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let python_sha = sha256_hex(&std::fs::read(&python_bin).unwrap());

    let journal_path = root.join("journal.db");
    let life_sock = root.join("life.sock");
    let owner_sock = root.join("owner.sock");
    let approval_sock = root.join("approval.sock");
    let attribution_sock = root.join("attribution.sock");
    let runtime_root = root.join("runtime");
    let owner_proof = root.join("owner-proof");
    let approval_proof = root.join("approval-proof");
    let worktrees = root.join("worktrees");
    std::fs::create_dir_all(&worktrees).unwrap();
    std::fs::create_dir_all(&runtime_root).unwrap();
    std::fs::set_permissions(&worktrees, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&runtime_root, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(&owner_proof, "owner-secret-credential-32-bytes!").unwrap();
    std::fs::write(&approval_proof, "approval-secret-credential-32-bytes!").unwrap();
    std::fs::set_permissions(&owner_proof, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::set_permissions(&approval_proof, std::fs::Permissions::from_mode(0o600)).unwrap();

    // Build fleet first so we know exact origin node name for the remote principal grant.
    // We'll write config.json once we have origin_name, then restart/start xmsg-executor.
    let drop_commit_proxy_sock = root.join("drop-commit.sock");
    let mut f = MultiCarrierFleet::start(Some(drop_commit_proxy_sock.clone())).await;
    let origin_name = xmsg::node::node_name_from_pin(&f.origin_id.2).unwrap();
    let remote_principal = format!("remote:{origin_name}/https://issuer.test#owner-1");

    let config_path = root.join("config.json");
    let git_dir = which_git().parent().unwrap().to_path_buf();
    let cfg = serde_json::json!({
        "version": 1,
        "owner_trust": true,
        "control": {
            "revision": 1,
            "local_host": "dest",
            "grants": [
                {"principal": "owner", "verb": "dispatch", "target": {"kind": "team", "team_id": "team"}},
                {"principal": "owner", "verb": "status", "target": {"kind": "node_sessions"}},
                {"principal": "owner", "verb": "stop", "target": {"kind": "node_sessions"}},
                {"principal": remote_principal, "verb": "stop", "target": {"kind": "node_sessions"}},
                {"principal": remote_principal, "verb": "status", "target": {"kind": "node_sessions"}}
            ],
            "profiles": [{
                "id": "safe",
                "revision": "1",
                "project": "project",
                "harness": "claude",
                "environment": "headless",
                "mode": "safe",
                "enabled": true,
                "owner_selected": false,
                "typed_choices": false,
                "claude_auto_without_bypass": false,
                "claude_session_mcp": false
            }],
            "defaults": [{
                "team_id": "team",
                "profile_id": "safe",
                "resolved": {
                    "harness": "claude",
                    "model": {"provider": "fixture", "name": "no-model"},
                    "environment": {
                        "id": "headless",
                        "executor": "local",
                        "host": "dest",
                        "backend": "headless",
                        "project": "project",
                        "profile": "safe"
                    },
                    "profile": {
                        "mode": "safe",
                        "owner_selection_required": false,
                        "protections": {
                            "hard_denials": {"state": "unknown", "reason": "fixture"},
                            "approval_checkpoints": {"state": "unknown", "reason": "fixture"}
                        }
                    },
                    "qualification": {
                        "pin_id": "claude-acp-v1",
                        "adapter_version": "0.108.0",
                        "runtime_version": "2.1.327",
                        "protocol_version": 1,
                        "profile": "safe",
                        "native_mode": "default",
                        "review_mode": "approval_channel_only",
                        "protocol_schema": "fixture-schema",
                        "model": {"provider": "fixture", "name": "no-model"},
                        "effective_config_digest": "a".repeat(64)
                    },
                    "workspace": {
                        "repo_identity": "repo",
                        "base_revision": base_rev,
                        "destination_selector": "owned",
                        "context_refs": [],
                        "patch_ref": null
                    },
                    "required_capabilities": [],
                    "budget": {
                        "worker_slots": 1,
                        "reviewer_slots": 0,
                        "max_wall_ms": 600000,
                        "max_content_bytes": 65536,
                        "max_prompt_turns": 10
                    }
                },
                "lifecycle_verbs": ["send", "steer", "interrupt", "resume", "stop", "status"]
            }]
        },
        "paths": {
            "journal": journal_path,
            "lifecycle_socket": life_sock,
            "owner_socket": owner_sock,
            "approval_socket": approval_sock,
            "attribution_socket": attribution_sock,
            "runtime_root": runtime_root,
            "owner_credential_file": owner_proof,
            "approval_credential_file": approval_proof
        },
        "programs": [{
            "pin_id": "claude-acp-v1",
            "adapter": {"path": python_bin, "sha256": python_sha},
            "native": {"path": python_bin, "sha256": python_sha},
            "arguments": [acp_path],
            "native_mode": "default",
            "model": {"provider": "fixture", "name": "no-model"},
            "native_model_id": "fixture-native-model"
        }],
        "workspaces": [{
            "repo_id": "repo",
            "repository": repo_dir,
            "approved_root": worktrees,
            "base_revision": base_rev,
            "destination_selector": "owned"
        }],
        "launch_environment": {
            "search_path": [git_dir, python_bin.parent().unwrap()]
        },
        "multiplexers": []
    });
    std::fs::write(&config_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
    std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    // Start real xmsg-executor OS process.
    let spawn_executor = || {
        let mut child = Command::new(&executor_bin)
            .args(["serve", "--config"])
            .arg(&config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        while std::os::unix::net::UnixStream::connect(&life_sock).is_err() {
            if let Ok(Some(st)) = child.try_wait() {
                let mut err_buf = String::new();
                if let Some(mut se) = child.stderr.take() {
                    let _ = std::io::Read::read_to_string(&mut se, &mut err_buf);
                }
                let chk = Command::new(&executor_bin)
                    .args(["check-config", "--config"])
                    .arg(&config_path)
                    .output()
                    .ok();
                panic!(
                    "xmsg-executor serve exited early: {st}; stderr: {err_buf}; check-config: {:?}",
                    chk.map(|o| String::from_utf8_lossy(&o.stderr).into_owned())
                );
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for xmsg-executor lifecycle socket"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        child
    };
    let mut exec_child = spawn_executor();

    // Dispatch session-1 (generation 1) via `xmsg-executor call`.
    let call_executor = |req: serde_json::Value| -> serde_json::Value {
        let mut c = Command::new(&executor_bin)
            .args(["call", "--config"])
            .arg(&config_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(&req).unwrap())
            .unwrap();
        let out = c.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "xmsg-executor call failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };

    let disp = call_executor(serde_json::json!({
        "request": {
            "version": 1,
            "request_id": "disp-1",
            "verb": "dispatch",
            "target": {"kind": "team", "team_id": "team"},
            "args": {"brief": "tcd3 pr4 session"}
        }
    }));
    assert_eq!(
        disp["receipt"]["admission"]["state"], "durable",
        "dispatch failed: {disp}"
    );
    let session_id = disp["dispatch"]["session_id"]
        .as_str()
        .expect("dispatch.session_id")
        .to_owned();

    // Wait until session-1 (gen 1) is working in SQLite journal.
    let wait_state = |expected_states: &[&str], fail_on_ended: bool| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        let mut last_state = None;
        loop {
            if let Ok(conn) = rusqlite::Connection::open_with_flags(
                &journal_path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            ) {
                if let Ok(state) = conn.query_row(
                    "SELECT state FROM sessions WHERE id=?1 AND generation=1",
                    [&session_id],
                    |r| r.get::<_, String>(0),
                ) {
                    if expected_states.iter().any(|s| *s == state) {
                        return state;
                    }
                    if state == "failed" || (fail_on_ended && state == "ended") {
                        let st = call_executor(serde_json::json!({
                            "request": {
                                "version": 1,
                                "request_id": "status-fail-diag",
                                "verb": "status",
                                "target": {"kind": "session", "session_id": session_id},
                                "args": {"max_events": 10, "max_text_bytes": 4096}
                            }
                        }));
                        let stderr_log = std::fs::read_to_string(
                            runtime_root.join(&session_id).join("1/stderr.log"),
                        )
                        .unwrap_or_default();
                        let acp_trace = std::fs::read_to_string(&acp_log).unwrap_or_default();
                        panic!("session entered {state} state: {st}; stderr_log={stderr_log}; acp_trace={acp_trace}");
                    }
                    last_state = Some(state);
                }
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for session state in {expected_states:?}; last_state={last_state:?}"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    };
    let _ = wait_state(&["working"], true);

    // 1-shot Unix proxy in front of xmsg-executor's real lifecycle_socket:
    // forwards Prepare normally, forwards Commit and waits for SessionControlReply::Ok
    // (durable admission in SQLite), then drops the reply so O sees an ambiguous Commit.
    let proxy_listener = std::os::unix::net::UnixListener::bind(&drop_commit_proxy_sock).unwrap();
    std::fs::set_permissions(
        &drop_commit_proxy_sock,
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let life_sock_bg = life_sock.clone();
    std::thread::spawn(move || {
        use std::io::{BufRead, BufReader};
        for mut client in proxy_listener.incoming().flatten() {
            let mut reader = BufReader::new(client.try_clone().unwrap());
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                continue;
            }
            let frame: SessionControlFrame = serde_json::from_str(line.trim_end()).unwrap();
            let is_commit = matches!(frame.session_control, SessionControlOp::Commit(_));
            let mut upstream = std::os::unix::net::UnixStream::connect(&life_sock_bg).unwrap();
            upstream.write_all(line.as_bytes()).unwrap();
            let mut ureader = BufReader::new(upstream);
            let mut reply_line = String::new();
            let _ = ureader.read_line(&mut reply_line).unwrap();
            if is_commit {
                // Verify real xmsg-executor durably admitted Commit before dropping the reply.
                let reply: SessionControlReply =
                    serde_json::from_str(reply_line.trim_end()).unwrap();
                assert!(matches!(reply, SessionControlReply::Ok { .. }));
                drop(client);
            } else {
                let _ = client.write_all(reply_line.as_bytes());
            }
        }
    });

    let src = f.origin.state.fed_state.as_ref().unwrap();
    let mut hub_a_client = LinkClient::new(
        channel(f.proxy_a.addr, &f.origin_id, &f.hub_a_id.2)
            .await
            .unwrap(),
    );
    let mut hub_b_client = LinkClient::new(
        channel(f.proxy_b.addr, &f.origin_id, &f.hub_b_id.2)
            .await
            .unwrap(),
    );
    let hub_a_peer = f.authenticated_peer("hub_a", &f.hub_a_id);
    let hub_b_peer = f.authenticated_peer("hub_b", &f.hub_b_id);

    let now = storage::now_epoch_secs() * 1000;
    let actor = link::wire::ControlOrigin {
        issuer: "https://issuer.test".into(),
        subject: "owner-1".into(),
        presenter: "mc-web".into(),
        delegation_ref: None,
        requested_at_unix_ms: now,
        deadline_unix_ms: now + 10_000,
    };
    let command = xmsg::session_reads::wire::Command {
        key: Some(xmsg::session_reads::wire::OperationKey {
            operation_id: "op-e2e-stop-1".into(),
        }),
        action: Some(xmsg::session_reads::wire::command::Action::Stop(
            xmsg::session_reads::wire::ExecutionRef {
                session: Some(xmsg::session_reads::wire::SessionRef {
                    node: "dest".into(),
                    session_id: session_id.clone(),
                }),
                generation: 1,
                turn_id: None,
            },
        )),
    };

    // 1. Prepare via Carrier A.
    let prep_attempt = link::controls::Attempt::new(
        src,
        &f.keys,
        "hub_a",
        link::wire::ControlInput {
            actor: Some(actor.clone()),
            operation: Some(link::wire::control_input::Operation::Prepare(
                command.clone(),
            )),
        },
    )
    .unwrap();
    let prep_reply = hub_a_client
        .attach_control(tokio_stream::once(prep_attempt.call().clone()))
        .await
        .unwrap()
        .into_inner()
        .message()
        .await
        .unwrap()
        .unwrap();
    let prep_res = prep_attempt
        .verify(src, &f.keys, &hub_a_peer, &prep_reply)
        .unwrap();
    let approval = match prep_res.result {
        Some(xmsg::session_reads::wire::command_result::Result::Prepared(a)) => a,
        other => panic!("expected Prepared over carrier A, got {other:?}"),
    };

    // 2. Commit via Carrier B -> ambiguous (result dropped after durable admission).
    let commit_attempt = link::controls::Attempt::new(
        src,
        &f.keys,
        "hub_b",
        link::wire::ControlInput {
            actor: Some(actor.clone()),
            operation: Some(link::wire::control_input::Operation::Commit(approval)),
        },
    )
    .unwrap();
    let commit_err = hub_b_client
        .attach_control(tokio_stream::once(commit_attempt.call().clone()))
        .await
        .expect_err("ambiguous commit must fail transport after proxy drop");
    assert_ne!(commit_err.code(), tonic::Code::Ok);

    // Wait for real xmsg-executor serve loop to observe the stop and settle session state.
    let _ = wait_state(&["ended"], false);

    // 3. Kill and RESTART the real xmsg-executor OS process, and restart D pointing directly at life_sock.
    exec_child.kill().unwrap();
    exec_child.wait().unwrap();
    let _ = std::fs::remove_file(&life_sock);
    let mut exec_restarted = spawn_executor();
    f.restart_dest(Some(life_sock.clone())).await;
    let src = f.origin.state.fed_state.as_ref().unwrap();

    // 4. Lookup via Carrier A AND via Carrier B -> identical canonical receipt.
    let lookup_a = link::controls::Attempt::new(
        src,
        &f.keys,
        "hub_a",
        link::wire::ControlInput {
            actor: Some(actor.clone()),
            operation: Some(link::wire::control_input::Operation::Lookup(
                xmsg::session_reads::wire::OperationKey {
                    operation_id: "op-e2e-stop-1".into(),
                },
            )),
        },
    )
    .unwrap();
    let reply_a = hub_a_client
        .attach_control(tokio_stream::once(lookup_a.call().clone()))
        .await
        .unwrap()
        .into_inner()
        .message()
        .await
        .unwrap()
        .unwrap();
    let receipt_a = lookup_a
        .verify(src, &f.keys, &hub_a_peer, &reply_a)
        .unwrap();

    let lookup_b = link::controls::Attempt::new(
        src,
        &f.keys,
        "hub_b",
        link::wire::ControlInput {
            actor: Some(actor),
            operation: Some(link::wire::control_input::Operation::Lookup(
                xmsg::session_reads::wire::OperationKey {
                    operation_id: "op-e2e-stop-1".into(),
                },
            )),
        },
    )
    .unwrap();
    let reply_b = hub_b_client
        .attach_control(tokio_stream::once(lookup_b.call().clone()))
        .await
        .unwrap()
        .into_inner()
        .message()
        .await
        .unwrap()
        .unwrap();
    let receipt_b = lookup_b
        .verify(src, &f.keys, &hub_b_peer, &reply_b)
        .unwrap();

    assert_eq!(
        receipt_a, receipt_b,
        "Lookup via A and via B must return identical canonical receipt"
    );
    match &receipt_a.result {
        Some(xmsg::session_reads::wire::command_result::Result::Receipt(r)) => {
            assert_eq!(
                r.effect,
                xmsg::session_reads::wire::Effect::Confirmed as i32
            );
            assert_eq!(r.command.as_ref(), Some(&command));
        }
        other => panic!("expected Confirmed receipt after restart, got {other:?}"),
    }

    // 5. Read real SQLite journal rows: 1 admission, 1 stop, 0 second Commits.
    let conn = rusqlite::Connection::open_with_flags(
        &journal_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let approvals_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM session_control_approvals WHERE operation_id='op-e2e-stop-1'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let (adm_verb, adm_principal, adm_req_id, adm_target): (String, String, String, String) = conn
        .query_row(
            "SELECT verb, principal, request_id, target FROM admissions WHERE request_id='op-e2e-stop-1'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(adm_verb, "\"stop\"");
    assert_eq!(adm_principal, remote_principal);
    assert_eq!(adm_req_id, "op-e2e-stop-1");
    assert!(
        adm_target.contains(&session_id),
        "unexpected target: {adm_target}"
    );
    let stop_admissions: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM admissions WHERE request_id='op-e2e-stop-1'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let stop_requests: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM requests WHERE request_id='op-e2e-stop-1'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(approvals_count, 1);
    assert_eq!(stop_admissions, 1);
    assert_eq!(stop_requests, 1);

    exec_restarted.kill().unwrap();
    let _ = exec_restarted.wait();
}

#[tokio::test]
async fn tcd3_pr4_result_loss_verdicts_and_adversarial_controls() {
    use std::io::{BufRead, BufReader, Write as _};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use xmsg::client::session_controls::{
        Approval as ScApproval, Command as ScCommand, CommandAction as ScCommandAction,
        CommandResult as ScCommandResult, Effect as ScEffect, ExecutionRef as ScExecutionRef,
        Failure as ScFailure, SessionControlFrame, SessionControlOp, SessionControlReply,
    };

    #[derive(Default)]
    struct DurableFixtureState {
        live_generation: u64,
        admissions: usize,
        observed_stops: usize,
        commit_frames: usize,
        drop_next_commit_reply_after_admit: bool,
        drop_next_commit_before_admit: bool,
        return_pending_on_lookup: bool,
        approvals: HashMap<String, ScApproval>,
        outcomes: HashMap<String, ScCommandResult>,
        verdicts: Vec<String>,
    }

    let tmp = tempfile::tempdir().unwrap();
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let sock_path = tmp.path().join("durable-fixture.sock");
    let state = Arc::new(std::sync::Mutex::new(DurableFixtureState {
        live_generation: 1,
        ..Default::default()
    }));

    let spawn_fixture_server =
        |sock: std::path::PathBuf, st_arc: Arc<std::sync::Mutex<DurableFixtureState>>| {
            let _ = std::fs::remove_file(&sock);
            let listener = UnixListener::bind(&sock).unwrap();
            std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).unwrap();
            let stop_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let stop_bg = stop_flag.clone();
            listener.set_nonblocking(true).unwrap();
            let handle = std::thread::spawn(move || {
                while !stop_bg.load(std::sync::atomic::Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let mut reader = BufReader::new(stream.try_clone().unwrap());
                            let mut line = String::new();
                            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                                continue;
                            }
                            let frame: SessionControlFrame =
                                serde_json::from_str(line.trim_end()).unwrap();
                            let mut st = st_arc.lock().unwrap();
                            let mut drop_reply = false;
                            let result = match frame.session_control {
                                SessionControlOp::Prepare(cmd) => {
                                    let ScCommandAction::Stop(ref r) = cmd.action else {
                                        unreachable!()
                                    };
                                    if r.generation != st.live_generation {
                                        st.verdicts.push("prepare_stale_generation".into());
                                        ScCommandResult::Failure(ScFailure::Conflict)
                                    } else {
                                        let approval = ScApproval {
                                            command: cmd.clone(),
                                            intent: b"CANARY_APPROVAL_INTENT_99".to_vec(),
                                            expires_unix_ms: 9_999_999_999_000,
                                        };
                                        st.approvals
                                            .insert(cmd.operation_id.clone(), approval.clone());
                                        st.verdicts.push("prepared".into());
                                        ScCommandResult::Prepared(approval)
                                    }
                                }
                                SessionControlOp::Commit(approval) => {
                                    st.commit_frames += 1;
                                    if st.drop_next_commit_before_admit {
                                        st.drop_next_commit_before_admit = false;
                                        st.verdicts.push("commit_dropped_before_admission".into());
                                        drop(stream);
                                        continue;
                                    }
                                    let op_id = approval.command.operation_id.clone();
                                    let stored = st.approvals.get(&op_id).cloned();
                                    let ScCommandAction::Stop(ref r) = approval.command.action
                                    else {
                                        unreachable!()
                                    };
                                    if stored.as_ref() != Some(&approval) {
                                        st.verdicts.push("commit_swapped_approval".into());
                                        ScCommandResult::Failure(ScFailure::Conflict)
                                    } else if r.generation != st.live_generation {
                                        st.verdicts.push("commit_stale_generation".into());
                                        ScCommandResult::Failure(ScFailure::Conflict)
                                    } else {
                                        st.admissions += 1;
                                        st.observed_stops += 1;
                                        let receipt = ScCommandResult::Receipt {
                                            command: approval.command,
                                            effect: ScEffect::Confirmed,
                                        };
                                        st.outcomes.insert(op_id, receipt.clone());
                                        st.verdicts.push("commit_admitted".into());
                                        if st.drop_next_commit_reply_after_admit {
                                            st.drop_next_commit_reply_after_admit = false;
                                            drop_reply = true;
                                        }
                                        receipt
                                    }
                                }
                                SessionControlOp::Lookup { operation_id } => {
                                    if st.return_pending_on_lookup {
                                        st.verdicts.push("lookup_pending".into());
                                        ScCommandResult::Receipt {
                                            command: ScCommand {
                                                operation_id,
                                                action: ScCommandAction::Stop(ScExecutionRef {
                                                    node: "dest".into(),
                                                    session_id: "CANARY_TARGET_SESSION_99".into(),
                                                    generation: st.live_generation,
                                                    turn_id: None,
                                                }),
                                            },
                                            effect: ScEffect::Admitted,
                                        }
                                    } else if let Some(res) =
                                        st.outcomes.get(&operation_id).cloned()
                                    {
                                        st.verdicts.push("lookup_settled_from_durable".into());
                                        res
                                    } else {
                                        st.verdicts.push("lookup_miss".into());
                                        ScCommandResult::Failure(ScFailure::NotFound)
                                    }
                                }
                            };
                            if drop_reply {
                                st.verdicts
                                    .push("commit_reply_dropped_after_admission".into());
                                drop(stream);
                                continue;
                            }
                            let reply =
                                serde_json::to_string(&SessionControlReply::Ok { result }).unwrap();
                            let mut writer = stream;
                            let _ = writer.write_all(reply.as_bytes());
                            let _ = writer.write_all(b"\n");
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(std::time::Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
            });
            (stop_flag, handle)
        };

    let (mut stop_srv, mut srv_handle) = spawn_fixture_server(sock_path.clone(), state.clone());
    let mut f = MultiCarrierFleet::start(Some(sock_path.clone())).await;
    let mut hub_a_client = LinkClient::new(
        channel(f.proxy_a.addr, &f.origin_id, &f.hub_a_id.2)
            .await
            .unwrap(),
    );
    let mut hub_b_client = LinkClient::new(
        channel(f.proxy_b.addr, &f.origin_id, &f.hub_b_id.2)
            .await
            .unwrap(),
    );
    let hub_a_peer = f.authenticated_peer("hub_a", &f.hub_a_id);
    let hub_b_peer = f.authenticated_peer("hub_b", &f.hub_b_id);

    let now = storage::now_epoch_secs() * 1000;
    let actor = link::wire::ControlOrigin {
        issuer: "https://issuer.test".into(),
        subject: "CANARY_ACTOR_SECRET_99".into(),
        presenter: "mc-web".into(),
        delegation_ref: None,
        requested_at_unix_ms: now,
        deadline_unix_ms: now + 10_000,
    };
    let cmd = |op_id: &str, gen_num: u64| xmsg::session_reads::wire::Command {
        key: Some(xmsg::session_reads::wire::OperationKey {
            operation_id: op_id.into(),
        }),
        action: Some(xmsg::session_reads::wire::command::Action::Stop(
            xmsg::session_reads::wire::ExecutionRef {
                session: Some(xmsg::session_reads::wire::SessionRef {
                    node: "dest".into(),
                    session_id: "CANARY_TARGET_SESSION_99".into(),
                }),
                generation: gen_num,
                turn_id: None,
            },
        )),
    };

    // 1. Result loss BEFORE durable admission + restart -> Lookup returns NotFound, 0 admissions, 0 stops.
    let prep1 = link::controls::Attempt::new(
        f.origin.state.fed_state.as_ref().unwrap(),
        &f.keys,
        "hub_a",
        link::wire::ControlInput {
            actor: Some(actor.clone()),
            operation: Some(link::wire::control_input::Operation::Prepare(cmd(
                "op-before-admit",
                1,
            ))),
        },
    )
    .unwrap();
    let r1 = hub_a_client
        .attach_control(tokio_stream::once(prep1.call().clone()))
        .await
        .unwrap()
        .into_inner()
        .message()
        .await
        .unwrap()
        .unwrap();
    let app1 = match prep1
        .verify(
            f.origin.state.fed_state.as_ref().unwrap(),
            &f.keys,
            &hub_a_peer,
            &r1,
        )
        .unwrap()
        .result
    {
        Some(xmsg::session_reads::wire::command_result::Result::Prepared(a)) => a,
        other => panic!("expected Prepared, got {other:?}"),
    };
    state.lock().unwrap().drop_next_commit_before_admit = true;
    let com1 = link::controls::Attempt::new(
        f.origin.state.fed_state.as_ref().unwrap(),
        &f.keys,
        "hub_b",
        link::wire::ControlInput {
            actor: Some(actor.clone()),
            operation: Some(link::wire::control_input::Operation::Commit(app1.clone())),
        },
    )
    .unwrap();
    assert!(hub_b_client
        .attach_control(tokio_stream::once(com1.call().clone()))
        .await
        .is_err());

    // Restart destination fixture + Link before Lookup.
    stop_srv.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = srv_handle.join();
    (stop_srv, srv_handle) = spawn_fixture_server(sock_path.clone(), state.clone());
    f.restart_dest(Some(sock_path.clone())).await;
    let src = f.origin.state.fed_state.as_ref().unwrap();
    let dst = f.dest.state.fed_state.as_ref().unwrap();

    let lkp_miss = link::controls::Attempt::new(
        src,
        &f.keys,
        "hub_a",
        link::wire::ControlInput {
            actor: Some(actor.clone()),
            operation: Some(link::wire::control_input::Operation::Lookup(
                xmsg::session_reads::wire::OperationKey {
                    operation_id: "op-before-admit".into(),
                },
            )),
        },
    )
    .unwrap();
    let r_miss = hub_a_client
        .attach_control(tokio_stream::once(lkp_miss.call().clone()))
        .await
        .unwrap()
        .into_inner()
        .message()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        lkp_miss
            .verify(src, &f.keys, &hub_a_peer, &r_miss)
            .unwrap()
            .result,
        Some(xmsg::session_reads::wire::command_result::Result::Failure(
            xmsg::session_reads::wire::CommandFailure::NotFound.into()
        ))
    );
    {
        let st = state.lock().unwrap();
        assert_eq!(st.admissions, 0);
        assert_eq!(st.observed_stops, 0);
        assert_eq!(st.commit_frames, 1);
    }

    // 2. Pending Lookup does not confirm and never triggers a second Commit.
    state.lock().unwrap().return_pending_on_lookup = true;
    let lkp_pend = link::controls::Attempt::new(
        src,
        &f.keys,
        "hub_b",
        link::wire::ControlInput {
            actor: Some(actor.clone()),
            operation: Some(link::wire::control_input::Operation::Lookup(
                xmsg::session_reads::wire::OperationKey {
                    operation_id: "op-before-admit".into(),
                },
            )),
        },
    )
    .unwrap();
    let r_pend = hub_b_client
        .attach_control(tokio_stream::once(lkp_pend.call().clone()))
        .await
        .unwrap()
        .into_inner()
        .message()
        .await
        .unwrap()
        .unwrap();
    match lkp_pend
        .verify(src, &f.keys, &hub_b_peer, &r_pend)
        .unwrap()
        .result
    {
        Some(xmsg::session_reads::wire::command_result::Result::Receipt(rec)) => {
            assert_eq!(
                rec.effect,
                xmsg::session_reads::wire::Effect::Admitted as i32
            );
        }
        other => panic!("expected Pending receipt, got {other:?}"),
    }
    state.lock().unwrap().return_pending_on_lookup = false;
    assert_eq!(state.lock().unwrap().commit_frames, 1);

    // 3. Stale generation between Prepare and Commit leaves successor untouched.
    state.lock().unwrap().live_generation = 2;
    let com_stale = link::controls::Attempt::new(
        src,
        &f.keys,
        "hub_a",
        link::wire::ControlInput {
            actor: Some(actor.clone()),
            operation: Some(link::wire::control_input::Operation::Commit(app1)),
        },
    )
    .unwrap();
    let r_stale = hub_a_client
        .attach_control(tokio_stream::once(com_stale.call().clone()))
        .await
        .unwrap()
        .into_inner()
        .message()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        com_stale
            .verify(src, &f.keys, &hub_a_peer, &r_stale)
            .unwrap()
            .result,
        Some(xmsg::session_reads::wire::command_result::Result::Failure(
            xmsg::session_reads::wire::CommandFailure::Conflict.into()
        ))
    );
    assert_eq!(state.lock().unwrap().live_generation, 2);
    assert_eq!(state.lock().unwrap().observed_stops, 0);

    // 4. Independent hop denial (deny hub_a relayed op, keep hub_b + origin allowed) vs origin denial.
    let saved_dst_peers = dst.current_peers();
    {
        let p = PeersMap::new(HashMap::from([
            (
                "hub_a".into(),
                entry("hub_a", &f.hub_a_id, f.hub_a_addr, &["send"]),
            ),
            (
                "hub_b".into(),
                entry("hub_b", &f.hub_b_id, f.hub_b_addr, &["send", "relayed"]),
            ),
            (
                "origin".into(),
                entry("origin", &f.origin_id, f.origin.fed_addr, &["send"]),
            ),
        ]));
        dst.fixture_replace_initial_peers(Arc::new(p));
    }
    let deny_hop_a = link::controls::Attempt::new(
        src,
        &f.keys,
        "hub_a",
        link::wire::ControlInput {
            actor: Some(actor.clone()),
            operation: Some(link::wire::control_input::Operation::Prepare(cmd(
                "op-hop-a-denied",
                2,
            ))),
        },
    )
    .unwrap();
    let deny_err = hub_a_client
        .attach_control(tokio_stream::once(deny_hop_a.call().clone()))
        .await
        .unwrap_err();
    assert_eq!(
        deny_err.code(),
        tonic::Code::PermissionDenied,
        "unexpected deny_err: {deny_err:?}"
    );
    // Carrier B still works while A is denied.
    let ok_via_b = link::controls::Attempt::new(
        src,
        &f.keys,
        "hub_b",
        link::wire::ControlInput {
            actor: Some(actor.clone()),
            operation: Some(link::wire::control_input::Operation::Prepare(cmd(
                "op-via-b-ok",
                2,
            ))),
        },
    )
    .unwrap();
    assert!(hub_b_client
        .attach_control(tokio_stream::once(ok_via_b.call().clone()))
        .await
        .is_ok());

    // Restore hub_a, then revoke origin before Lookup -> PermissionDenied on both A and B.
    dst.fixture_replace_initial_peers(saved_dst_peers.clone());
    {
        let p = PeersMap::new(HashMap::from([
            (
                "hub_a".into(),
                entry("hub_a", &f.hub_a_id, f.hub_a_addr, &["send", "relayed"]),
            ),
            (
                "hub_b".into(),
                entry("hub_b", &f.hub_b_id, f.hub_b_addr, &["send", "relayed"]),
            ),
        ]));
        dst.fixture_replace_initial_peers(Arc::new(p));
    }
    for (name, client) in [("hub_a", &mut hub_a_client), ("hub_b", &mut hub_b_client)] {
        let rev_lkp = link::controls::Attempt::new(
            src,
            &f.keys,
            name,
            link::wire::ControlInput {
                actor: Some(actor.clone()),
                operation: Some(link::wire::control_input::Operation::Lookup(
                    xmsg::session_reads::wire::OperationKey {
                        operation_id: "op-via-b-ok".into(),
                    },
                )),
            },
        )
        .unwrap();
        assert_eq!(
            client
                .attach_control(tokio_stream::once(rev_lkp.call().clone()))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::PermissionDenied
        );
    }
    dst.fixture_replace_initial_peers(saved_dst_peers);

    // 5. Key rotation (old/new peers in both directions).
    let expiry2 = storage::now_epoch_secs() + 7200;
    f.keys.rotate(src, expiry2).unwrap();
    f.receiver.rotate(dst, expiry2).unwrap();
    f.keys.synchronize(src, "hub_a").await.unwrap();
    let new_key_prep = link::controls::Attempt::new(
        src,
        &f.keys,
        "hub_a",
        link::wire::ControlInput {
            actor: Some(actor),
            operation: Some(link::wire::control_input::Operation::Prepare(cmd(
                "op-rotated",
                2,
            ))),
        },
    )
    .unwrap();
    let rot_reply = hub_a_client
        .attach_control(tokio_stream::once(new_key_prep.call().clone()))
        .await
        .unwrap()
        .into_inner()
        .message()
        .await
        .unwrap()
        .unwrap();
    assert!(new_key_prep
        .verify(src, &f.keys, &hub_a_peer, &rot_reply)
        .is_ok());

    // 6. Verify relay A and B ciphertext captures contain zero synthetic plaintext canaries.
    for (label, cap) in [
        ("hub_a", &f.proxy_a.captured),
        ("hub_b", &f.proxy_b.captured),
    ] {
        let bytes = cap.lock().unwrap();
        assert!(
            !bytes.is_empty(),
            "{label} should have captured relay traffic"
        );
        for canary in [
            b"CANARY_ACTOR_SECRET_99".as_slice(),
            b"CANARY_TARGET_SESSION_99".as_slice(),
            b"CANARY_APPROVAL_INTENT_99".as_slice(),
        ] {
            assert!(
                !bytes.windows(canary.len()).any(|w| w == canary),
                "{label} relay capture leaked plaintext canary {:?}",
                String::from_utf8_lossy(canary)
            );
        }
    }

    // 7. Verify failure verdicts are separately auditable.
    let verdicts = &state.lock().unwrap().verdicts;
    for expected in [
        "commit_dropped_before_admission",
        "lookup_miss",
        "lookup_pending",
        "commit_stale_generation",
    ] {
        assert!(
            verdicts.iter().any(|v| v == expected),
            "missing auditable verdict {expected} in {verdicts:?}"
        );
    }

    // 8. Preserved mail forwarding path alongside Protected Controls.
    let msg = request(&f.origin_id, "mail-alongside-controls");
    let receipt = link::submit(src, "hub_a", &f.keys, &msg).await.unwrap();
    assert_eq!(receipt.delivery(), Delivery::Delivered);

    stop_srv.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = srv_handle.join();
}

fn which_python3() -> std::path::PathBuf {
    for var in ["XMSG_EXECUTOR_FIXTURE_PYTHON"] {
        if let Some(p) = std::env::var_os(var) {
            let pb = std::path::PathBuf::from(p);
            if pb.is_file() {
                return pb;
            }
        }
    }
    find_on_path("python3").expect("python3 must be on PATH")
}

fn which_git() -> std::path::PathBuf {
    find_on_path("git").expect("git must be on PATH")
}

fn find_on_path(name: &str) -> Option<std::path::PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}
