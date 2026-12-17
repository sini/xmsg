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
    pub(super) dest_addr: SocketAddr,
    pub(super) keys: Keys,
    pub(super) receiver: Keys,
}

pub(super) async fn fleet() -> Fleet {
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
    tokio::spawn(link::serve(
        dest_listener,
        dest.state.fed_state.clone().unwrap(),
        Role::Destination {
            hub: xmsg::node::node_name_from_pin(&hub_id.2).unwrap(),
            keys: receiver.clone(),
        },
    ));
    tokio::spawn(link::serve(
        hub_listener,
        hub.state.fed_state.clone().unwrap(),
        Role::Hub {
            destination: "dest".into(),
        },
    ));
    keys.synchronize(src, "hub").await.unwrap();
    Fleet {
        source,
        dest,
        hub,
        leaf_id,
        hub_id,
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
