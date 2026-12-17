use super::*;
use sha2::{Digest, Sha256};
use std::path::Path;
use xmsg::fed::link::{
    self,
    wire::{link_client::LinkClient, Method},
};
use xmsg::fed::messaging::wire::{
    lookup_request, Acceptance, Delivery, ExactTarget, LookupRequest, OidcActor, OwnerAttestation,
};

#[tokio::test]
async fn direct_grpc_to_http_rollback_preserves_commit_id_and_dedup() {
    let (node, addr, creds) = setup().await;
    let mut client = MessagingClient::new(channel(addr, &creds, &node.pin).await.unwrap());
    let msg = request(&creds, "cutover-direct-1");

    let first = client.submit(msg.clone()).await.unwrap().into_inner();
    assert_eq!(first.acceptance(), Acceptance::Committed);
    assert_eq!(counts(&node), (1, 1));
    assert_eq!(node.inbox_rx.lock().unwrap().len(), 1);

    // Dropped receipt recovery: read-only Lookup returns the exact commit_id without creating a second row.
    let lookup = client
        .lookup(LookupRequest {
            asserted_origin: msg.asserted_origin.clone(),
            intent_id: msg.intent_id.clone(),
            actor: None,
            exact_target: None,
            principal: Some(lookup_request::Principal::InstanceId("sender".into())),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(lookup.acceptance(), Acceptance::Committed);
    assert_eq!(lookup.commit_id, first.commit_id);
    assert_eq!(counts(&node), (1, 1));

    // Rollback to HTTP /fed/v2/messages with the same intent_id preserves commit_id and prevents double delivery.
    let http_commit = http(&node, &creds, &msg).await;
    assert_eq!(http_commit, first.commit_id);
    assert_eq!(counts(&node), (1, 1));
    assert_eq!(node.inbox_rx.lock().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn link_overlap_rollback_succeeds_until_retired_key_rejects() {
    let f = link_tests::fleet().await;
    let src = f.source.state.fed_state.as_ref().unwrap();
    let dst = f.dest.state.fed_state.as_ref().unwrap();

    // Seal a generation-1 Submit before rotation.
    let msg = request(&f.leaf_id, "cutover-link-overlap");
    let old = link::protect(src, &f.keys, &msg, Method::Submit).unwrap();

    // Enroll a successor key generation while keeping generation 1 active in overlap.
    let until = storage::now_epoch_secs() + 1800;
    assert_eq!(f.keys.rotate(src, until).unwrap(), 2);
    assert_eq!(f.receiver.rotate(dst, until).unwrap(), 2);
    f.keys.synchronize(src, "hub").await.unwrap();

    // Reversible rollback window: before retirement, generation 1 is still accepted and reconciles cleanly.
    let mut relay = LinkClient::new(channel(f.dest_addr, &f.hub_id, &f.dest.pin).await.unwrap());
    let result = relay.forward(old.clone()).await.unwrap().into_inner();
    let receipt = link::verify(src, &f.keys, &old, &result, &msg).unwrap();
    assert_eq!(
        link::reconcile(src, "hub", &f.keys, &msg)
            .await
            .unwrap()
            .commit_id,
        receipt.commit_id
    );
    assert_eq!(counts(&f.dest), (1, 1));

    // Irreversible boundary: once generation 1 is revoked and synced, old-key Submit is rejected.
    f.keys.revoke_through(src, 1).unwrap();
    f.receiver.revoke_through(dst, 1).unwrap();
    f.keys.synchronize(src, "hub").await.unwrap();
    assert_eq!(
        relay.forward(old).await.unwrap_err().code(),
        tonic::Code::PermissionDenied
    );
    assert_eq!(counts(&f.dest), (1, 1));
}

#[tokio::test]
async fn post_claim_unknown_lookup_reconciles_without_second_invocation_across_rollback() {
    let (node, addr, creds) = setup().await;
    let state = node.state.fed_state.as_ref().unwrap();
    let workload = "mission-control";
    let policy = PeersMap::load_from_json(
        &json!({
            "peers": {
                "node-a": {
                    "address": "127.0.0.1:1",
                    "pin": creds.2,
                    "leaf": true,
                    "allow": ["send"],
                    "targets": [TARGET],
                    "principals": [workload]
                }
            },
            "owner_attested_send": {
                "accept": {
                    "leaf": creds.2,
                    "workload": workload,
                    "owners": [{"issuer": "https://issuer.test", "subject": "one"}]
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    state.fixture_replace_initial_peers(Arc::new(policy));

    let root = &state.agy_config.proc_root;
    let pid = std::process::id();
    let start: i64 = xmsg::process::starttime(root, pid)
        .unwrap()
        .parse()
        .unwrap();
    let boot = xmsg::process_identity::boot_id_for_proc_root(root).unwrap();
    {
        let db = node.db.lock().unwrap();
        db.execute(
            "INSERT OR REPLACE INTO session_activity_meta VALUES(1,'proof',1)",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO session_activity(address,harness,incarnation,owner_pid,owner_started_at,owner_boot_id,state,open_correlations,changed_at,fresh_at)
             VALUES(?1,'claude',1,?2,?3,?4,'working','[]',1,1)",
            rusqlite::params![TARGET, pid, start, boot],
        )
        .unwrap();
    }

    let mut client = MessagingClient::new(channel(addr, &creds, &node.pin).await.unwrap());
    let mut msg = request(&creds, "cutover-unknown-1");
    let user = OidcActor {
        issuer: "https://issuer.test".into(),
        subject: "one".into(),
        display_name: Some("Owner One".into()),
    };
    msg.principal = Some(Principal::Service(workload.into()));
    msg.exact_target = Some(ExactTarget {
        node: "peer-b".into(),
        endpoint: format!("{TARGET}@peer-b"),
        state_epoch: "proof".into(),
        incarnation: 1,
    });
    msg.owner = Some(OwnerAttestation {
        actor: Some(user.clone()),
        message_id: msg.intent_id.clone(),
        body_sha256: Sha256::digest(&msg.body).to_vec(),
        issued_at: msg.created_at,
        expires_at: msg.created_at + 300,
    });

    let committed = client.submit(msg.clone()).await.unwrap().into_inner();
    assert_eq!(committed.acceptance(), Acceptance::Committed);
    assert_eq!(counts(&node), (1, 1));

    // Reconcile ambiguous post-claim UNKNOWN by original intent_id; never triggers a second invocation.
    let reconciled = client
        .lookup(LookupRequest {
            asserted_origin: msg.asserted_origin.clone(),
            intent_id: msg.intent_id.clone(),
            actor: Some(user.clone()),
            exact_target: msg.exact_target.clone(),
            principal: Some(lookup_request::Principal::Service(workload.into())),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(reconciled.acceptance(), Acceptance::Committed);
    assert_eq!(reconciled.commit_id, committed.commit_id);
    assert_eq!(counts(&node), (1, 1));
    assert_eq!(node.inbox_rx.lock().unwrap().len(), 1);

    // An unrecorded / pruned intent_id past the retention boundary answers Gap rather than Committed.
    let gap = client
        .lookup(LookupRequest {
            asserted_origin: msg.asserted_origin.clone(),
            intent_id: "cutover-past-ttl-gap".into(),
            actor: Some(user),
            exact_target: msg.exact_target.clone(),
            principal: Some(lookup_request::Principal::Service(workload.into())),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(gap.acceptance(), Acceptance::Gap);
}

async fn spawn_custody_child(
    root: &Path,
    after_call: bool,
    recover: bool,
) -> (
    tokio::process::Child,
    tokio::io::Lines<tokio::io::BufReader<tokio::process::ChildStdout>>,
    SocketAddr,
    String,
) {
    use tokio::io::{AsyncBufReadExt, BufReader};

    let mut command = tokio::process::Command::new(std::env::current_exe().unwrap());
    if after_call {
        command.env("XMSG_FIXTURE_AFTER_CALL", "1");
    }
    if recover {
        command.env("XMSG_FIXTURE_RECOVER", "1");
    }
    let mut child = command
        .args([
            "--exact",
            "direct::custody_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("XMSG_FIXTURE_CUSTODY_DIR", root)
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let (addr, pin) = tokio::time::timeout(Duration::from_secs(15), async {
        while let Some(line) = lines.next_line().await.unwrap() {
            if let Some((_, bound)) = line.split_once("BOUND ") {
                let (socket, pin) = bound.split_once(' ').unwrap();
                return (socket.parse().unwrap(), pin.to_string());
            }
        }
        panic!("custody_child exited before binding");
    })
    .await
    .unwrap();
    (child, lines, addr, pin)
}

#[tokio::test]
async fn cutover_rollback_after_interrupted_handoff_before_provider_call_delivers_once() {
    cutover_rollback_crash_rehearsal(false).await;
}

#[tokio::test]
async fn cutover_rollback_after_interrupted_handoff_preserves_commit_and_unknown_effect() {
    cutover_rollback_crash_rehearsal(true).await;
}

async fn cutover_rollback_crash_rehearsal(after_call: bool) {
    use xmsg::fed::recover_pending_mail;

    let (node, addr, creds) = setup().await;
    let root = node._tmp_dir.path();
    fs::write(root.join("source.pin"), &creds.2).unwrap();
    let intent_id = if after_call {
        "cutover-crash-rollback-after"
    } else {
        "cutover-crash-rollback-before"
    };
    let msg = request(&creds, intent_id);

    // 1. Real disposable process 1: interrupt AFTER acceptance (and after claim when after_call),
    //    BEFORE receipt.
    let (mut child1, mut lines1, addr1, pin1) = spawn_custody_child(root, after_call, false).await;
    let ch1 = channel(addr1, &creds, &pin1).await.unwrap();
    let submit_msg = msg.clone();
    let sender = tokio::spawn(async move { MessagingClient::new(ch1).submit(submit_msg).await });
    tokio::time::timeout(Duration::from_secs(15), async {
        while let Some(line) = lines1.next_line().await.unwrap() {
            if line.contains("COMMITTED") {
                child1.kill().await.unwrap();
                let _ = child1.wait().await;
                assert!(sender.await.unwrap().is_err(), "receipt must not arrive");
                return;
            }
        }
        panic!("child1 exited before custody commit");
    })
    .await
    .unwrap();

    let (committed, outcome, jobs): (String, String, i64) = {
        let db = rusqlite::Connection::open(root.join("custody.sqlite")).unwrap();
        storage::init_db(&db).unwrap();
        db.query_row(
            "SELECT a.commit_id, m.outcome, (SELECT count(*) FROM mail_pending)
             FROM mail_acceptance a JOIN messages m ON m.id = a.intent_id
             WHERE a.intent_id = ?1",
            [&msg.intent_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap()
    };
    assert_eq!(
        outcome,
        if after_call {
            "delivery_unknown"
        } else {
            "accepted"
        }
    );
    assert_eq!(jobs, if after_call { 0 } else { 1 });
    assert_eq!(node.inbox_rx.lock().unwrap().len(), usize::from(after_call));

    // 2. Real disposable process 2 (switch replacement preserving custody.sqlite + recovery):
    //    - after_call=false: delivers the single pending job once.
    //    - after_call=true: preserves explicit Delivery::Unknown without a second invocation.
    let (mut child2, _lines2, addr2, pin2) = spawn_custody_child(root, false, true).await;
    tokio::time::timeout(Duration::from_secs(3), async {
        while node.inbox_rx.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(node.inbox_rx.lock().unwrap().len(), 1);

    let expected_delivery = if after_call {
        Delivery::Unknown
    } else {
        Delivery::Delivered
    };
    let mut client2 = MessagingClient::new(channel(addr2, &creds, &pin2).await.unwrap());
    let lookup2 = client2
        .lookup(LookupRequest {
            asserted_origin: msg.asserted_origin.clone(),
            intent_id: msg.intent_id.clone(),
            actor: None,
            exact_target: None,
            principal: Some(lookup_request::Principal::InstanceId("sender".into())),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(lookup2.acceptance(), Acceptance::Committed);
    assert_eq!(lookup2.delivery(), expected_delivery);
    assert_eq!(lookup2.commit_id, committed);

    let replay2 = client2.submit(msg.clone()).await.unwrap().into_inner();
    assert_eq!(replay2.acceptance(), Acceptance::Committed);
    assert_eq!(replay2.delivery(), expected_delivery);
    assert_eq!(replay2.commit_id, committed);
    assert_eq!(node.inbox_rx.lock().unwrap().len(), 1);

    child2.kill().await.unwrap();
    let _ = child2.wait().await;

    // 3. Rollback to HTTP /fed/v2/messages on replacement node preserving the same custody.sqlite.
    {
        let db = rusqlite::Connection::open(root.join("custody.sqlite")).unwrap();
        storage::init_db(&db).unwrap();
        *node.db.lock().unwrap() = db;
    }
    let state = node.state.fed_state.clone().unwrap();
    assert_eq!(recover_pending_mail(state).await.unwrap(), 0);

    let http_commit = http(&node, &creds, &msg).await;
    assert_eq!(http_commit, committed);
    assert_eq!(counts(&node), (1, 1));
    assert_eq!(node.inbox_rx.lock().unwrap().len(), 1);

    // Re-lookup on gRPC after rollback still reports original intent + commit_id and outcome.
    let mut client = MessagingClient::new(channel(addr, &creds, &node.pin).await.unwrap());
    let after_rollback = client
        .lookup(LookupRequest {
            asserted_origin: msg.asserted_origin.clone(),
            intent_id: msg.intent_id.clone(),
            actor: None,
            exact_target: None,
            principal: Some(lookup_request::Principal::InstanceId("sender".into())),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(after_rollback.acceptance(), Acceptance::Committed);
    assert_eq!(after_rollback.delivery(), expected_delivery);
    assert_eq!(after_rollback.commit_id, committed);
    assert_eq!(node.inbox_rx.lock().unwrap().len(), 1);
}
