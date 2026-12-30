use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::time::timeout;
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, http::header, Message},
};

use crate::enroll_oidc::signed_fixture::Fixture as Oidc;
use crate::observe_collector::tests::Fixture as Collector;

use super::admission::Refusal;
use super::authority::{Authority, DelegatedGrant, Grants, Issued, Record, Target};
use super::command::{self, CommandDouble, DoubleOutcome, ExactCommandAuthorityFixture, Reply};
use super::command_store as store;
use super::command_wire::{CommandRequest, PreparedRequest};
use super::tests::{scoped_transport_machine, transport_owner_records};
use super::{Config, Issuer, Prepared, Provider};

const WAIT: Duration = Duration::from_secs(5);
const NODE: &str = "fixture.node";
const ENDPOINT: &str = "claude-1@fixture.node";

fn target() -> Value {
    json!({
        "node":NODE,"endpoint":ENDPOINT,
        "state_epoch":"0a1b2c3d4e5f60718293a4b5c6d7e8f9","incarnation":3,
        "selector":{"kind":"execution","session_id":"exec-alpha","generation":7}
    })
}

fn request_id(case: u128) -> String {
    format!("{case:032x}")
}

struct Harness {
    issuer: Arc<Issuer>,
    authority: Arc<ExactCommandAuthorityFixture>,
    double: Arc<CommandDouble>,
    owner: String,
    native: Issued,
    now: i64,
    _directory: tempfile::TempDir,
}

impl Harness {
    async fn new_inner(setup: impl FnOnce(&mut Config), real_commands: bool) -> Self {
        let directory = tempfile::tempdir().unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let oidc = Oidc::new_at(crate::storage::now_epoch_secs()).await;
        let mut config: Config = serde_json::from_value(json!({
            "public_origin": "https://collector.example",
            "issuer": oidc.issuer(),
            "client_id": "web-client",
            "redirect_uri": "https://collector.example/login/callback",
            "allowlist": ["alice@example.org"],
            "native_client_id": "tui-client",
        }))
        .unwrap();
        setup(&mut config);
        config.validate().unwrap();
        let provider = Provider::discover_with_client(
            config.oidc(),
            &config.public_origin,
            false,
            oidc.http_client(),
        )
        .await
        .unwrap();
        let state = Authority::open(
            directory.path(),
            config.authority_config(vec![NODE.into()]).unwrap(),
        )
        .unwrap();
        let authority = Arc::new(ExactCommandAuthorityFixture::default());
        let double = Arc::new(CommandDouble::default());
        let issuer = if real_commands {
            Issuer::start(
                Prepared {
                    config,
                    provider,
                    key: None,
                    community: Vec::new(),
                },
                state,
            )
        } else {
            Issuer::start_with_command_double_for_test(
                Prepared {
                    config,
                    provider,
                    key: None,
                    community: Vec::new(),
                },
                state,
                authority.clone(),
                double.clone(),
            )
        };
        issuer.recover_commands().unwrap();
        let (owner, native, _) = transport_owner_records(&issuer, &oidc.issuer());
        authority.bind(target());
        let now = command::now_ms();
        authority.freeze_clock(now);
        Self {
            issuer,
            authority,
            double,
            owner: owner.record.principal,
            native,
            now,
            _directory: directory,
        }
    }

    async fn new(setup: impl FnOnce(&mut Config)) -> Self {
        Self::new_inner(setup, false).await
    }

    async fn new_with_real_commands(setup: impl FnOnce(&mut Config)) -> Self {
        Self::new_inner(setup, true).await
    }

    fn delegated(&self, holder: &str, held: bool) -> Issued {
        let issued = self
            .issuer
            .authority
            .mint_delegated(
                &self.owner,
                DelegatedGrant {
                    holder: holder.into(),
                    verbs: vec!["send".into()],
                    targets: vec![Target {
                        node: NODE.into(),
                        endpoint: ENDPOINT.into(),
                    }],
                    presenter: None,
                    expires_at: crate::storage::now_epoch_secs() + 60,
                    rate: 5,
                    read_scope: None,
                    confirm_verbs: Vec::new(),
                },
            )
            .unwrap();
        self.issuer
            .authority
            .allow_synthetic_for_test(&issued.handle);
        if held {
            self.issuer
                .authority
                .edit_fixture_record(&issued.record.record_id, |record| {
                    let Grants::Delegated { grant } = &mut record.grants else {
                        panic!("fixture grant must be delegated");
                    };
                    grant.confirm_verbs.push("send".into());
                });
        }
        self.authority.clear_bindings();
        self.authority.bind(target());
        issued
    }

    fn prepare_at(&self, record: &Record, case: u128, requested_at: i64) -> Result<Reply, Refusal> {
        let request: PreparedRequest = serde_json::from_value(json!({
            "request_id":request_id(case), "requested_at":requested_at, "verb":"send",
            "target":target(), "params":{"text":"Capacity fixture."}
        }))
        .unwrap();
        self.issuer.command(
            record,
            "http",
            CommandRequest::Prepare { id: None, request },
        )
    }

    fn prepare(&self, record: &Record, case: u128) -> Reply {
        let prepared = self.prepare_at(record, case, self.now).unwrap();
        assert_eq!(prepared.body["type"], "prepared");
        prepared
    }

    fn commit(&self, record: &Record, prepared: &Reply) -> Result<Reply, Refusal> {
        self.issuer.command(
            record,
            "http",
            CommandRequest::Commit {
                id: None,
                request_id: prepared.body["request_id"].as_str().unwrap().into(),
                intent: prepared.body["intent"].as_str().unwrap().into(),
                digest: prepared.body["digest"].as_str().unwrap().into(),
            },
        )
    }

    fn lookup(&self, record: &Record, case: u128) -> Reply {
        self.issuer
            .command(
                record,
                "http",
                CommandRequest::Lookup {
                    id: None,
                    request_id: request_id(case),
                },
            )
            .unwrap()
    }

    fn assert_unclaimed(&self, record: &Record, prepared: &Reply) {
        let id = prepared.body["request_id"].as_str().unwrap();
        let token = prepared.body["intent"].as_str().unwrap();
        let state = self.issuer.authority.locked().unwrap();
        assert!(store::reservation(&state.conn, &record.principal, id)
            .unwrap()
            .is_none());
        assert!(
            !store::intent(&state.conn, &super::digest(token))
                .unwrap()
                .unwrap()
                .consumed
        );
    }

    async fn submitted(&self) {
        timeout(WAIT, self.double.submitted.acquire())
            .await
            .unwrap()
            .unwrap()
            .forget();
    }
}

#[tokio::test]
async fn sc14_work_cap_refuses_fresh_commit_but_not_matching_replay() {
    let h = Harness::new(|c| {
        c.command_work_max_global = 6;
        c.command_work_max_per_record = 2;
    })
    .await;
    let record = &h.native.record;
    let first = h.prepare(record, 1);
    let other = h.prepare(record, 2);
    let rejected = h.prepare(record, 3);
    let receipt = h.commit(record, &first).unwrap();
    assert_eq!(receipt.body["outcome"], "effect_unknown");
    h.submitted().await;
    assert_eq!(
        h.commit(record, &other).unwrap().body["outcome"],
        "effect_unknown"
    );
    h.submitted().await;
    assert_eq!(
        h.commit(record, &rejected).err(),
        Some(Refusal::UNAVAILABLE),
        "work cap must refuse the first request past the per-record bound"
    );
    h.assert_unclaimed(record, &rejected);
    let repeated = h
        .commit(record, &first)
        .expect("matching consumed replay must remain available at work saturation");
    assert_eq!(repeated.body["receipt_id"], receipt.body["receipt_id"]);
    assert_eq!(repeated.body["lookup"], true);
    assert_eq!(h.lookup(record, 1).body, repeated.body);
    assert_eq!(h.double.requests.lock().unwrap().len(), 2);

    *h.double.outcome.lock().unwrap() = Some(DoubleOutcome::Admitted);
    h.double.release.notify_waiters();
    timeout(WAIT, async {
        while h.lookup(record, 1).body["outcome"] != "admitted"
            || h.lookup(record, 2).body["outcome"] != "admitted"
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        h.commit(record, &rejected).unwrap().body["outcome"],
        "effect_unknown"
    );
    h.submitted().await;
}

#[tokio::test]
async fn sc14_hold_cap_refuses_without_consuming_and_releases_on_decline() {
    let h = Harness::new(|c| {
        c.command_holds_max_global = 3;
        c.command_holds_max_per_record = 2;
    })
    .await;
    let a = h.delegated("holder-a", true);
    let b = h.delegated("holder-b", true);
    for case in [1, 2] {
        let prepared = h.prepare(&a.record, case);
        assert_eq!(
            h.commit(&a.record, &prepared).unwrap().body["outcome"],
            "held"
        );
    }
    let excess_a = h.prepare(&a.record, 3);
    assert_eq!(
        h.commit(&a.record, &excess_a).err(),
        Some(Refusal::UNAVAILABLE),
        "hold cap must refuse the first request past the per-record bound"
    );
    h.assert_unclaimed(&a.record, &excess_a);
    let third = h.prepare(&b.record, 4);
    assert_eq!(h.commit(&b.record, &third).unwrap().body["outcome"], "held");
    let excess_b = h.prepare(&b.record, 5);
    assert_eq!(
        h.commit(&b.record, &excess_b).err(),
        Some(Refusal::UNAVAILABLE),
        "hold cap must refuse past the collector-wide bound across records"
    );
    h.assert_unclaimed(&b.record, &excess_b);
    h.issuer
        .decide_command_for_test(&a.record.principal, &request_id(1), false)
        .unwrap();
    assert_eq!(h.lookup(&a.record, 1).body["code"], "declined");
    assert_eq!(
        h.commit(&a.record, &excess_a).unwrap().body["outcome"],
        "held"
    );
    assert!(h.double.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn sc14_intent_cap_refuses_prepare_only_rows_at_exact_bound() {
    let h = Harness::new(|c| {
        c.command_intents_max_global = 3;
        c.command_intents_max_per_record = 2;
    })
    .await;
    let record = &h.native.record;
    h.prepare(record, 1);
    h.prepare(record, 2);
    assert_eq!(
        h.prepare_at(record, 3, h.now).err(),
        Some(Refusal::UNAVAILABLE),
        "prepare-only cap must refuse the first intent past the per-record bound"
    );
    let other = h.delegated("intent-holder", false);
    h.prepare(&other.record, 4);
    assert_eq!(
        h.prepare_at(&other.record, 5, h.now).err(),
        Some(Refusal::UNAVAILABLE),
        "prepare-only cap must enforce the collector-wide bound across records"
    );
    {
        let state = h.issuer.authority.locked().unwrap();
        assert_eq!(store::count_unused_intents(&state.conn, None).unwrap(), 3);
        assert_eq!(store::count_reserved(&state.conn, None).unwrap(), 0);
    }
    let later = h.now + h.issuer.config.intent_ttl_ms as i64;
    h.authority.freeze_clock(later);
    {
        let state = h.issuer.authority.locked().unwrap();
        store::compact(&state.conn, h.now, later).unwrap();
    }
    assert_eq!(
        h.prepare_at(record, 3, later).unwrap().body["type"],
        "prepared"
    );
    assert!(h.double.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn sc14_reserved_cap_applies_across_records_and_releases_on_restart() {
    let h = Harness::new(|c| {
        c.command_reserved_max_global = 2;
        c.command_reserved_max_per_record = 2;
    })
    .await;
    h.authority.abandon.store(true, Ordering::SeqCst);
    let a = h.delegated("abandoned-a", false);
    let b = h.delegated("abandoned-b", false);
    let first = h.prepare(&a.record, 1);
    let second = h.prepare(&b.record, 2);
    let first_receipt = h.commit(&a.record, &first).unwrap();
    let second_receipt = h.commit(&b.record, &second).unwrap();
    let rejected = h.prepare(&b.record, 3);
    assert_eq!(
        h.commit(&b.record, &rejected).err(),
        Some(Refusal::UNAVAILABLE),
        "reserved cap must refuse the first request past the global bound"
    );
    h.assert_unclaimed(&b.record, &rejected);
    assert_eq!(
        h.lookup(&a.record, 1).body["receipt_id"],
        first_receipt.body["receipt_id"]
    );
    assert_eq!(
        h.lookup(&b.record, 2).body["receipt_id"],
        second_receipt.body["receipt_id"]
    );
    h.issuer.recover_commands().unwrap();
    assert_eq!(h.lookup(&a.record, 1).body["code"], "outcome_unknown");
    assert_eq!(h.lookup(&b.record, 2).body["code"], "outcome_unknown");
    assert_eq!(
        h.commit(&b.record, &rejected).unwrap().body["outcome"],
        "effect_unknown"
    );
    assert!(h.double.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn sc4_future_skew_and_sc2_intent_expiry_are_exact() {
    let h = Harness::new(|_| {}).await;
    let record = &h.native.record;
    let bound = h.now + h.issuer.config.clock_skew_secs as i64 * 1000;
    let too_new = h.prepare_at(record, 1, bound + 1).unwrap();
    assert_eq!(
        too_new.body["code"], "expired_request",
        "future skew bound must reject one millisecond beyond the limit"
    );
    let prepared = h.prepare_at(record, 1, bound).unwrap();
    assert_eq!(prepared.body["type"], "prepared");
    let expires = prepared.body["expires_at"].as_i64().unwrap();
    h.authority.freeze_clock(expires);
    let denied = h.commit(record, &prepared).unwrap();
    assert_eq!(
        denied.body["code"], "intent_invalid",
        "unconsumed intent must be invalid at its expiry instant"
    );
    h.assert_unclaimed(record, &prepared);
    assert!(h.double.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn sc11_machine_hello_never_grants_available_commands() {
    let h = Harness::new(|_| {}).await;
    let machine = scoped_transport_machine(&h.issuer, &h.owner);
    let collector = Collector::command_fixture(h.issuer.clone()).await;
    let mut url = reqwest::Url::parse(&collector.url).unwrap();
    url.set_scheme("ws").unwrap();
    url.set_path("/v1/mission-control/session");
    for (issued, expected) in [
        (&h.native, json!(["observe", "commands"])),
        (&machine, json!(["observe"])),
    ] {
        let mut request = url.as_str().into_client_request().unwrap();
        request.headers_mut().insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            "xmsg.mission-control.v1".parse().unwrap(),
        );
        request.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {}", issued.handle).parse().unwrap(),
        );
        let (mut socket, _) = timeout(WAIT, connect_async(request))
            .await
            .unwrap()
            .unwrap();
        let hello = json!({"v":1,"type":"hello","id":1,"protocol":1,
                           "capabilities":["observe","commands"],"require":["observe"]});
        timeout(WAIT, socket.send(Message::Text(hello.to_string().into())))
            .await
            .unwrap()
            .unwrap();
        let Message::Text(payload) = timeout(WAIT, socket.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        else {
            panic!("expected hello text")
        };
        let response: Value = serde_json::from_str(payload.as_str()).unwrap();
        assert_eq!(response["type"], "hello");
        assert_eq!(
            response["capabilities"], expected,
            "machine must not receive commands when fixture authority is available"
        );
    }
}

#[tokio::test]
async fn lc3_executor_switch_off_and_observe_on_ws() {
    // 1. Default (executor: None): hello does not advertise executor; subscribe refused.
    {
        let h = Harness::new(|_| {}).await;
        let collector = Collector::command_fixture(h.issuer.clone()).await;
        let mut url = reqwest::Url::parse(&collector.url).unwrap();
        url.set_scheme("ws").unwrap();
        url.set_path("/v1/mission-control/session");
        let mut request = url.as_str().into_client_request().unwrap();
        request.headers_mut().insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            "xmsg.mission-control.v1".parse().unwrap(),
        );
        request.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {}", h.native.handle).parse().unwrap(),
        );
        let (mut socket, _) = timeout(WAIT, connect_async(request))
            .await
            .unwrap()
            .unwrap();
        let hello = json!({"v":1,"type":"hello","id":1,"protocol":1,
                           "capabilities":["observe","executor"],"require":["observe"]});
        timeout(WAIT, socket.send(Message::Text(hello.to_string().into())))
            .await
            .unwrap()
            .unwrap();
        let Message::Text(payload) = timeout(WAIT, socket.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        else {
            panic!("expected hello")
        };
        let response: Value = serde_json::from_str(payload.as_str()).unwrap();
        assert_eq!(response["capabilities"], json!(["observe"]));

        let sub = json!({"v":1,"type":"subscribe","id":2,"sub":"ex1",
                         "scope":{"kind":"executor","node":NODE}});
        timeout(WAIT, socket.send(Message::Text(sub.to_string().into())))
            .await
            .unwrap()
            .unwrap();
        let Message::Text(err_payload) = timeout(WAIT, socket.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        else {
            panic!("expected error")
        };
        let err_val: Value = serde_json::from_str(err_payload.as_str()).unwrap();
        assert_eq!(err_val["type"], "error");
        assert_eq!(err_val["code"], "capability_unavailable");
    }

    // 2. observe: true -> hello advertises executor; snapshot + executor_changed delivered.
    {
        let h = Harness::new_with_real_commands(|cfg| {
            cfg.executor = Some(super::executor_wire::ExecutorConfig {
                lifecycle_socket: "/run/user/1000/xmsg-executor/lifecycle.sock".into(),
                node: NODE.into(),
                observe: true,
                commands: Vec::new(),
                poll_ms: 5000,
                approval_socket: None,
                approval_credential_file: None,
            });
        })
        .await;
        let collector = Collector::command_fixture(h.issuer.clone()).await;
        let hub = collector.command_read_hub();
        let now = crate::storage::now_epoch_secs();
        hub.accept_executor(
            super::executor_wire::ExecutorView::initial(NODE.into(), now * 1000),
            now,
        )
        .unwrap();

        let mut url = reqwest::Url::parse(&collector.url).unwrap();
        url.set_scheme("ws").unwrap();
        url.set_path("/v1/mission-control/session");
        let mut request = url.as_str().into_client_request().unwrap();
        request.headers_mut().insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            "xmsg.mission-control.v1".parse().unwrap(),
        );
        request.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {}", h.native.handle).parse().unwrap(),
        );
        let (mut socket, _) = timeout(WAIT, connect_async(request))
            .await
            .unwrap()
            .unwrap();
        let hello = json!({"v":1,"type":"hello","id":1,"protocol":1,
                           "capabilities":["observe","executor"],"require":["observe"]});
        timeout(WAIT, socket.send(Message::Text(hello.to_string().into())))
            .await
            .unwrap()
            .unwrap();
        let Message::Text(payload) = timeout(WAIT, socket.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        else {
            panic!("expected hello")
        };
        let response: Value = serde_json::from_str(payload.as_str()).unwrap();
        assert_eq!(response["capabilities"], json!(["observe", "executor"]));

        let sub = json!({"v":1,"type":"subscribe","id":2,"sub":"ex1",
                         "scope":{"kind":"executor","node":NODE}});
        timeout(WAIT, socket.send(Message::Text(sub.to_string().into())))
            .await
            .unwrap()
            .unwrap();
        let Message::Text(sub_ack) = timeout(WAIT, socket.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        else {
            panic!("expected subscribed")
        };
        let sub_val: Value = serde_json::from_str(sub_ack.as_str()).unwrap();
        assert_eq!(sub_val["type"], "subscribed");

        let Message::Text(snap_payload) = timeout(WAIT, socket.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        else {
            panic!("expected snapshot")
        };
        let snap_val: Value = serde_json::from_str(snap_payload.as_str()).unwrap();
        assert_eq!(snap_val["type"], "snapshot");
        assert_eq!(snap_val["executor"]["delivery"], "delayed");
        assert_eq!(snap_val["executor"]["available"]["state"], "unreachable");

        let mut updated =
            super::executor_wire::ExecutorView::initial(NODE.into(), (now + 1) * 1000);
        updated.available = super::executor_wire::ExecutorAvailability::Ok;
        hub.accept_executor(updated, now + 1).unwrap();

        let Message::Text(ev_payload) = timeout(WAIT, socket.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        else {
            panic!("expected executor_changed event")
        };
        let ev_val: Value = serde_json::from_str(ev_payload.as_str()).unwrap();
        assert_eq!(ev_val["type"], "event");
        assert_eq!(ev_val["delta"]["kind"], "executor_changed");
        assert_eq!(ev_val["delta"]["available"]["state"], "ok");

        // 3. Policy/scope shrink: unauthorized node is denied and receives no cached executor view.
        let denied_sub = json!({"v":1,"type":"subscribe","id":3,"sub":"ex2",
                                "scope":{"kind":"executor","node":"other-node"}});
        timeout(
            WAIT,
            socket.send(Message::Text(denied_sub.to_string().into())),
        )
        .await
        .unwrap()
        .unwrap();
        let Message::Text(denied_payload) = timeout(WAIT, socket.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        else {
            panic!("expected error for unauthorized executor node")
        };
        let denied_val: Value = serde_json::from_str(denied_payload.as_str()).unwrap();
        assert_eq!(denied_val["type"], "error");
        assert_eq!(denied_val["code"], "not_found_or_denied");
    }
}

#[tokio::test]
async fn mc_old_and_new_hello_decision_decider_projection() {
    let h = Harness::new_with_real_commands(|cfg| {
        cfg.executor = Some(super::executor_wire::ExecutorConfig {
            lifecycle_socket: "/run/user/1000/xmsg-executor/lifecycle.sock".into(),
            node: NODE.into(),
            observe: true,
            commands: vec!["decide".into()],
            poll_ms: 5000,
            approval_socket: Some("/run/user/1000/xmsg-executor/approval.sock".into()),
            approval_credential_file: Some("/run/user/1000/xmsg-executor/approval.cred".into()),
        });
    })
    .await;
    let collector = Collector::command_fixture(h.issuer.clone()).await;
    let hub = collector.command_read_hub();
    let now = crate::storage::now_epoch_secs();
    let mut view = super::executor_wire::ExecutorView::initial(NODE.into(), now * 1000);
    let make_row = |sid: &str, decider: Value| -> super::executor_wire::ExecutorSessionRow {
        serde_json::from_value(json!({
            "session_id": sid,
            "generation": 1,
            "team_id": "t1",
            "harness": "claude",
            "repo_identity": "r1",
            "base_revision": "b1",
            "state": "working",
            "ready": true,
            "address": null,
            "observed_at": now * 1000,
            "attention": {
                "state": "working",
                "stop_reason": null,
                "not_supported": [],
                "refused_permissions": 0,
                "last_decision": {
                    "approval_id": format!("appr-{sid}"),
                    "delivery": "submitted",
                    "decider": decider
                }
            }
        }))
        .unwrap()
    };
    view.sessions
        .push(make_row("op-sess", json!({"kind": "approval_channel"})));
    view.sessions.push(make_row(
        "role-sess",
        json!({"kind": "role", "role": "orchestrator", "session": "orch-1@node"}),
    ));
    hub.accept_executor(view.clone(), now).unwrap();

    let mut url = reqwest::Url::parse(&collector.url).unwrap();
    url.set_scheme("ws").unwrap();
    url.set_path("/v1/mission-control/session");

    async fn connect_and_sub(
        url: &reqwest::Url,
        handle: &str,
        caps: Value,
    ) -> (
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        Value,
        String,
    ) {
        let mut request = url.as_str().into_client_request().unwrap();
        request.headers_mut().insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            "xmsg.mission-control.v1".parse().unwrap(),
        );
        request.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {handle}").parse().unwrap(),
        );
        let (mut socket, _) = timeout(WAIT, connect_async(request))
            .await
            .unwrap()
            .unwrap();
        let hello = json!({"v":1,"type":"hello","id":1,"protocol":1,"capabilities":caps,"require":["observe"]});
        timeout(WAIT, socket.send(Message::Text(hello.to_string().into())))
            .await
            .unwrap()
            .unwrap();
        let _ = timeout(WAIT, socket.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let sub = json!({"v":1,"type":"subscribe","id":2,"sub":"ex","scope":{"kind":"executor","node":NODE}});
        timeout(WAIT, socket.send(Message::Text(sub.to_string().into())))
            .await
            .unwrap()
            .unwrap();
        let _ = timeout(WAIT, socket.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let Message::Text(snap) = timeout(WAIT, socket.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        else {
            panic!("expected snapshot");
        };
        let snap_val: Value = serde_json::from_str(snap.as_str()).unwrap();
        let cursor = snap_val["cursor"].as_str().unwrap().to_owned();
        (socket, snap_val, cursor)
    }

    let (mut old_ws, old_snap, old_cursor) = connect_and_sub(
        &url,
        &h.native.handle,
        json!(["observe", "executor", "commands"]),
    )
    .await;
    let (mut new_ws, new_snap, new_cursor) = connect_and_sub(
        &url,
        &h.native.handle,
        json!(["observe", "executor", "commands", "decision_decider_v1"]),
    )
    .await;

    for s in old_snap["executor"]["sessions"].as_array().unwrap() {
        assert!(
            s["attention"]["last_decision"].get("decider").is_none(),
            "old snap leaked decider: {s}"
        );
    }
    let new_sessions = new_snap["executor"]["sessions"].as_array().unwrap();
    assert_eq!(
        new_sessions[0]["attention"]["last_decision"]["decider"]["kind"], "approval_channel",
        "new_sessions[0]={}",
        new_sessions[0]
    );
    assert_eq!(
        new_sessions[1]["attention"]["last_decision"]["decider"]["kind"],
        "role"
    );
    assert_eq!(
        new_sessions[1]["attention"]["last_decision"]["decider"]["role"],
        "orchestrator"
    );

    view.observed_at = (now + 1) * 1000;
    hub.accept_executor(view, now + 1).unwrap();
    let Message::Text(old_ev) = timeout(WAIT, old_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
    else {
        panic!("ev");
    };
    let Message::Text(new_ev) = timeout(WAIT, new_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
    else {
        panic!("ev");
    };
    let old_ev: Value = serde_json::from_str(old_ev.as_str()).unwrap();
    let new_ev: Value = serde_json::from_str(new_ev.as_str()).unwrap();
    for s in old_ev["delta"]["sessions"].as_array().unwrap() {
        assert!(
            s["attention"]["last_decision"].get("decider").is_none(),
            "old delta leaked decider: {s}"
        );
    }
    assert_eq!(
        new_ev["delta"]["sessions"][1]["attention"]["last_decision"]["decider"]["kind"],
        "role"
    );

    let _ = old_ws.close(None).await;
    let _ = new_ws.close(None).await;
    async fn reconnect_replay(
        url: &reqwest::Url,
        handle: &str,
        caps: Value,
        cursor: &str,
    ) -> Value {
        let mut request = url.as_str().into_client_request().unwrap();
        request.headers_mut().insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            "xmsg.mission-control.v1".parse().unwrap(),
        );
        request.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {handle}").parse().unwrap(),
        );
        let (mut socket, _) = timeout(WAIT, connect_async(request))
            .await
            .unwrap()
            .unwrap();
        let hello = json!({"v":1,"type":"hello","id":1,"protocol":1,"capabilities":caps,"require":["observe"]});
        timeout(WAIT, socket.send(Message::Text(hello.to_string().into())))
            .await
            .unwrap()
            .unwrap();
        let _ = timeout(WAIT, socket.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let sub = json!({"v":1,"type":"subscribe","id":2,"sub":"ex","scope":{"kind":"executor","node":NODE},"cursor":cursor});
        timeout(WAIT, socket.send(Message::Text(sub.to_string().into())))
            .await
            .unwrap()
            .unwrap();
        let _ = timeout(WAIT, socket.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let Message::Text(ev) = timeout(WAIT, socket.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        else {
            panic!("expected replayed event");
        };
        serde_json::from_str(ev.as_str()).unwrap()
    }
    let old_rep = reconnect_replay(
        &url,
        &h.native.handle,
        json!(["observe", "executor", "commands"]),
        &old_cursor,
    )
    .await;
    let new_rep = reconnect_replay(
        &url,
        &h.native.handle,
        json!(["observe", "executor", "commands", "decision_decider_v1"]),
        &new_cursor,
    )
    .await;
    for s in old_rep["delta"]["sessions"].as_array().unwrap() {
        assert!(
            s["attention"]["last_decision"].get("decider").is_none(),
            "old replay leaked decider: {s}"
        );
    }
    assert_eq!(
        new_rep["delta"]["sessions"][1]["attention"]["last_decision"]["decider"]["kind"],
        "role"
    );
}
