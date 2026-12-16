use super::*;
use xmsg::e2e::suite::generate_keypair;
use xmsg::fed::link::{
    self,
    wire::{link_client::LinkClient, Method},
    Evidence, Keys, Role,
};

fn entry(name: &str, creds: &Credentials, addr: SocketAddr, allow: &[&str]) -> PeerConfig {
    PeerConfig {
        name: name.into(),
        address: addr.to_string(),
        allow: allow.iter().map(|s| s.to_string()).collect(),
        ..config(&creds.2)
    }
}

struct Fleet {
    source: TestNode,
    dest: TestNode,
    hub: TestNode,
    leaf_id: Credentials,
    hub_id: Credentials,
    dest_addr: SocketAddr,
    keys: Keys,
}

async fn fleet() -> Fleet {
    let leaf_id = generate_self_signed_ed25519("source").unwrap();
    let hub_id = generate_self_signed_ed25519("hub").unwrap();
    let dest_id = generate_self_signed_ed25519("dest").unwrap();
    let (ls, lp) = generate_keypair().unwrap();
    let (ds, dp) = generate_keypair().unwrap();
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
    tokio::spawn(link::serve(
        dest_listener,
        dest.state.fed_state.clone().unwrap(),
        Role::Destination {
            hub: xmsg::node::node_name_from_pin(&hub_id.2).unwrap(),
            keys: Keys {
                local: ds,
                remote: Evidence {
                    certificate: leaf_id.0.clone(),
                    encryption_key: lp,
                },
            },
        },
    ));
    tokio::spawn(link::serve(
        hub_listener,
        hub.state.fed_state.clone().unwrap(),
        Role::Hub {
            destination: "dest".into(),
        },
    ));
    Fleet {
        source,
        dest,
        hub,
        leaf_id,
        hub_id,
        dest_addr,
        keys: Keys {
            local: ls,
            remote: Evidence {
                certificate: dest_id.0,
                encryption_key: dp,
            },
        },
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
    let original = link::protect(state, &f.keys.remote, &msg, Method::Submit).unwrap();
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
        link::verify(&f.keys, &original, &result, &msg)
            .unwrap()
            .delivery(),
        Delivery::Delivered
    );
    let newer = link::protect(state, &f.keys.remote, &msg, Method::Reconcile).unwrap();
    assert!(link::verify(&f.keys, &newer, &result, &msg).is_err());
    let mut altered = result;
    altered.receipt.as_mut().unwrap().ciphertext[0] ^= 1;
    assert!(link::verify(&f.keys, &original, &altered, &msg).is_err());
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
