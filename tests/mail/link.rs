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
