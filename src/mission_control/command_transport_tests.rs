use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use reqwest::{Client, StatusCode};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::{header, HeaderValue};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};

use crate::enroll_oidc::signed_fixture::Fixture as Oidc;
use crate::observe_collector::tests::Fixture;
use crate::storage::now_epoch_secs;

use super::authority::{
    AuthorityError, Class, DelegatedGrant, GrantPreset, Grants, Issued, Permission, Scope,
    Target as GrantTarget,
};
use super::command::{CommandDouble, DoubleOutcome, ExactCommandAuthorityFixture};
use super::tests::{
    command_double_transport_fixture, command_double_transport_fixture_with_ttl,
    command_rows_for_test, exact_command_transport_fixture, transport_owner_records,
};
use super::Issuer;

const REQUEST_ID: &str = "6f1e2d3c4b5a69788796a5b4c3d2e1f0";
const STALE_ID: &str = "7f1e2d3c4b5a69788796a5b4c3d2e1f0";
const REMOVED_ID: &str = "8f1e2d3c4b5a69788796a5b4c3d2e1f0";
const WS_PROTOCOL: &str = "xmsg.mission-control.v1";
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

#[tokio::test]
async fn g2_g7_operator_reads_and_commands_within_the_grant_after_device_approval() {
    use http_body_util::BodyExt;

    let oidc = Oidc::new_at(now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let settings = serde_json::from_value(json!({
        "public_origin":"https://collector.example",
        "issuer":oidc.issuer(),
        "client_id":"web-client",
        "redirect_uri":"https://collector.example/login/callback",
        "native_client_id":"tui-client",
        "grants":[{
            "name":"fixture-operator",
            "match":{"email":"alice@example.org"},
            "preset":"operator",
            "scope":[{"kind":"node","node":"fixture.node"}],
            "expires_at":"never"
        }]
    }))
    .unwrap();
    let (issuer, commands) =
        super::tests::exact_command_transport_fixture_with_config(&oidc, &directory, settings)
            .await;
    let signin = super::tests::login(&issuer, &oidc).await;
    assert_eq!(signin.status(), StatusCode::OK);
    let browser_cookie = signin
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok()?.split(';').next())
        .find(|value| value.starts_with("__Host-mc_session="))
        .unwrap();
    let (_, handle) = browser_cookie.split_once('=').unwrap();
    let browser = issuer
        .admit(handle, super::authority::Carrier::Cookie)
        .await
        .unwrap();
    assert_eq!(browser.class, Class::Browser);
    assert!(matches!(
        &browser.grants,
        Grants::Granted { preset: Some(GrantPreset::Operator), scope, .. }
            if scope == &[Scope::Node { node: "fixture.node".into() }]
    ));

    let collector = Fixture::command_fixture(issuer.clone()).await;
    let http = Client::builder().timeout(RESPONSE_TIMEOUT).build().unwrap();
    let now = now_epoch_secs();
    let pending = issuer
        .begin_device(now, "fixture".into(), "operator".into())
        .unwrap();
    let pending: Value =
        serde_json::from_slice(&pending.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let csrf = super::csrf(handle);
    for action in ["review", "approve"] {
        let response = http
            .post(format!("{}/device", collector.url))
            .header(header::COOKIE, browser_cookie)
            .header(header::ORIGIN, "https://collector.example")
            .form(&[
                ("action", action),
                ("user_code", pending["user_code"].as_str().unwrap()),
                ("csrf", &csrf),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
    let device = issuer
        .poll_device(pending["device_code"].as_str().unwrap(), now + 60)
        .unwrap();
    assert_eq!(device.status(), StatusCode::OK);
    let device: Value =
        serde_json::from_slice(&device.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let native_handle = device["access_token"].as_str().unwrap();
    let native = issuer
        .authority
        .list()
        .unwrap()
        .into_iter()
        .find(|row| {
            row.class == Class::Native
                && row.parent_record.as_deref() == Some(browser.record_id.as_str())
        })
        .expect("device approval must issue a native credential");
    assert_eq!(native.principal, browser.principal);
    assert_eq!(
        native.grants, browser.grants,
        "native device widened the source grant"
    );
    assert!(native.absolute_expires_at <= browser.absolute_expires_at);
    assert_eq!(
        issuer
            .admit(native_handle, super::authority::Carrier::Bearer)
            .await
            .unwrap()
            .record_id,
        native.record_id
    );

    let node = |name: &str| {
        serde_json::from_value(json!({
            "node":name,"status":"healthy","delivery":"live","history_hidden":false,
            "endpoints_truncated":false,
            "endpoints":[{
                "descriptor":{"id":format!("claude-1@{name}"),"node":name,
                    "kind":"instance","harness":"claude","state":"registered"},
                "activity":{"state":"working","reason":"contradictory",
                    "state_epoch":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "incarnation":1,"revision":1,"changed_at":1,"fresh_at":1}
            }],
            "exchanges":[],"source_gaps":[]
        }))
        .unwrap()
    };
    collector
        .command_read_hub()
        .seed_nodes_for_test(vec![node("fixture.node"), node("outside.node")]);
    let snapshot = http
        .get(format!(
            "{}/v1/mission-control/snapshot/fleet",
            collector.url
        ))
        .header(header::COOKIE, browser_cookie)
        .header(header::ORIGIN, "https://collector.example")
        .send()
        .await
        .unwrap();
    assert_eq!(snapshot.status(), StatusCode::OK);
    let snapshot = snapshot.text().await.unwrap();
    assert!(
        snapshot.contains("contradictory"),
        "operator lost full activity detail"
    );
    assert!(snapshot.contains("claude-1@fixture.node"));
    assert!(
        !snapshot.contains("outside.node"),
        "operator received out-of-scope node"
    );

    let inside = target();
    let mut outside = target();
    outside["node"] = json!("outside.node");
    outside["endpoint"] = json!("claude-1@outside.node");
    commands.grant(&native.principal, inside.clone());
    commands.grant(&native.principal, outside.clone());
    let at = now_epoch_secs() * 1_000;
    commands.freeze_clock(at);
    for (target, request_id, expected_status, expected_type) in [
        (inside, REQUEST_ID, StatusCode::OK, "prepared"),
        (outside, STALE_ID, StatusCode::NOT_FOUND, "error"),
    ] {
        let response = http
            .post(format!(
                "{}/v1/mission-control/commands/prepare",
                collector.url
            ))
            .bearer_auth(native_handle)
            .json(&prepare(request_id, at, &target))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), expected_status);
        let response: Value = response.json().await.unwrap();
        assert_eq!(response["type"], expected_type);
        if expected_status == StatusCode::NOT_FOUND {
            assert_eq!(response["code"], "not_found_or_denied");
        } else {
            let receipt = http
                .post(format!(
                    "{}/v1/mission-control/commands/commit",
                    collector.url
                ))
                .bearer_auth(native_handle)
                .json(&commit(&response))
                .send()
                .await
                .unwrap();
            assert_eq!(receipt.status(), StatusCode::OK);
            let receipt: Value = receipt.json().await.unwrap();
            let receipt_id = receipt["receipt_id"].as_str().unwrap();
            assert!(issuer.authority.audit_records().unwrap().iter().any(|row| {
                row.action == "command_commit"
                    && row.principal.as_deref() == Some(native.principal.as_str())
                    && row.grant_name.as_deref() == Some("fixture-operator")
                    && row.request_id.as_deref() == Some(REQUEST_ID)
                    && row.receipt_id.as_deref() == Some(receipt_id)
            }));
        }
    }
}

#[tokio::test]
async fn viewer_cookie_cannot_command_or_read_receipts() {
    assert_viewer_cannot_command_or_read_receipts(super::tests::ViewerEntry::Legacy).await;
}

#[tokio::test]
async fn grants_viewer_cookie_cannot_command_or_read_receipts() {
    assert_viewer_cannot_command_or_read_receipts(super::tests::ViewerEntry::Grant).await;
}

async fn assert_viewer_cannot_command_or_read_receipts(entry: super::tests::ViewerEntry) {
    let oidc = Oidc::new_at(now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let (issuer, cookie) = super::tests::viewer_fixture(&oidc, &directory, entry).await;
    assert!(issuer.commands.enabled());
    let collector = Fixture::command_fixture(issuer.clone()).await;
    let http = Client::builder().timeout(RESPONSE_TIMEOUT).build().unwrap();
    for (method, path) in [
        (
            reqwest::Method::POST,
            "/v1/mission-control/commands/prepare",
        ),
        (reqwest::Method::POST, "/v1/mission-control/commands/commit"),
        (
            reqwest::Method::GET,
            "/v1/receipts/6f1e2d3c4b5a69788796a5b4c3d2e1f0",
        ),
        (reqwest::Method::GET, "/v1/mission-control/snapshot/fleet"),
    ] {
        let response = http
            .request(method, format!("{}{path}", collector.url))
            .header(header::COOKIE, &cookie)
            .header(header::ORIGIN, "https://collector.example")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(response.json::<Value>().await.unwrap()["code"], "forbidden");
    }

    let mut url = reqwest::Url::parse(&collector.url).unwrap();
    url.set_scheme("ws").unwrap();
    url.set_path("/v1/mission-control/session");
    let mut request = url.as_str().into_client_request().unwrap();
    request.headers_mut().insert(
        header::SEC_WEBSOCKET_PROTOCOL,
        HeaderValue::from_static(WS_PROTOCOL),
    );
    request
        .headers_mut()
        .insert(header::COOKIE, HeaderValue::from_str(&cookie).unwrap());
    request.headers_mut().insert(
        header::ORIGIN,
        HeaderValue::from_static("https://collector.example"),
    );
    let (mut socket, _) = timeout(RESPONSE_TIMEOUT, connect_async(request))
        .await
        .unwrap()
        .unwrap();
    let hello = ws_exchange(
        &mut socket,
        1,
        json!({"v":1,"type":"hello","protocol":1,"capabilities":["observe","activity","commands","executor"]}),
    )
    .await;
    assert_eq!(hello["type"], "hello");
    assert_eq!(hello["capabilities"], json!(["observe", "activity"]));
    for (id, kind) in [(2, "prepare"), (3, "commit"), (4, "lookup"), (5, "history")] {
        let refused = ws_exchange(&mut socket, id, json!({"v":1,"type":kind})).await;
        assert_eq!(refused["code"], "forbidden");
    }
    assert_eq!(command_rows_for_test(&issuer), (0, 0));
}

#[tokio::test]
async fn executor_command_hello_requires_owner_but_does_not_wait_for_executor() {
    use super::command::{tests::attested_view, Commands};
    use super::executor_wire::ExecutorConfig;

    let oidc = Oidc::new_at(now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let (mut issuer, cookie) =
        super::tests::viewer_fixture(&oidc, &directory, super::tests::ViewerEntry::Legacy).await;
    let owner = issuer
        .authority
        .login(
            "owner@example.org",
            &oidc.issuer(),
            "configured-owner",
            None,
        )
        .unwrap();
    let native = issuer
        .authority
        .issue_native(&owner.record.record_id)
        .unwrap();
    let machine = issuer
        .authority
        .mint_machine(
            &owner.record.principal,
            "readonly",
            vec![Scope::Fleet],
            None,
            5,
        )
        .unwrap();
    let target = target();
    let delegated = delegated(
        &issuer,
        &owner.record.principal,
        grant("configured-holder", &[&target]),
    );
    Arc::get_mut(&mut issuer).unwrap().commands = Commands::configured(Some(ExecutorConfig {
        lifecycle_socket: directory.path().join("executor.sock"),
        node: "fixture.node".into(),
        observe: true,
        commands: vec!["dispatch".into()],
        poll_ms: 5000,
        approval_socket: None,
        approval_credential_file: None,
    }));
    let collector = Fixture::command_fixture(issuer.clone()).await;
    for (label, bearer, cookie, allowed) in [
        ("viewer", None, Some(cookie.as_str()), false),
        ("machine", Some(machine.handle.as_str()), None, false),
        ("delegated", Some(delegated.handle.as_str()), None, false),
        ("owner", Some(native.handle.as_str()), None, true),
    ] {
        let mut url = reqwest::Url::parse(&collector.url).unwrap();
        url.set_scheme("ws").unwrap();
        url.set_path("/v1/mission-control/session");
        let mut request = url.as_str().into_client_request().unwrap();
        request.headers_mut().insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            HeaderValue::from_static(WS_PROTOCOL),
        );
        if let Some(bearer) = bearer {
            request.headers_mut().insert(
                header::AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {bearer}")).unwrap(),
            );
        }
        if let Some(cookie) = cookie {
            request
                .headers_mut()
                .insert(header::COOKIE, HeaderValue::from_str(cookie).unwrap());
            request.headers_mut().insert(
                header::ORIGIN,
                HeaderValue::from_static("https://collector.example"),
            );
        }
        let (mut session, _) = timeout(RESPONSE_TIMEOUT, connect_async(request))
            .await
            .unwrap()
            .unwrap_or_else(|error| panic!("{label} did not reach a session: {error}"));
        let hello = ws_exchange(
            &mut session,
            1,
            json!({
                "v":1,"type":"hello","protocol":1,"capabilities":["observe","commands"]
            }),
        )
        .await;
        assert_eq!(hello["type"], "hello", "{label} did not reach hello");
        assert_eq!(
            hello["capabilities"]
                .as_array()
                .unwrap()
                .contains(&json!("commands")),
            allowed,
            "{label} received the wrong executor command capability"
        );
        if allowed {
            let request = json!({
                "v":1,"type":"prepare","verb":"dispatch","request_id":REQUEST_ID,
                "requested_at":now_epoch_secs() * 1_000,
                "target":{"node":"fixture.node","selector":{"kind":"team","team_id":"team-a"}},
                "params":{"harness":"codex","brief":"review"}
            });
            let before_poll = ws_exchange(&mut session, 2, request.clone()).await;
            assert_eq!(before_poll["type"], "error");
            assert_eq!(before_poll["code"], "unavailable");
            assert_eq!(command_rows_for_test(&issuer), (0, 0));

            issuer.observe_executor(&mut attested_view());
            let after_poll = ws_exchange(&mut session, 3, request).await;
            assert_eq!(after_poll["type"], "prepared", "{after_poll:?}");
        }
    }
}

struct Carrier {
    collector: Fixture,
    http: Client,
    bearer: String,
    principal: String,
}

impl Carrier {
    async fn new(issuer: Arc<Issuer>, oidc: &Oidc) -> Self {
        let (_, native, _) = transport_owner_records(&issuer, &oidc.issuer());
        Self::with_issued(issuer, native).await
    }

    async fn with_issued(issuer: Arc<Issuer>, issued: Issued) -> Self {
        let collector = Fixture::command_fixture(issuer).await;
        let http = Client::builder().timeout(RESPONSE_TIMEOUT).build().unwrap();
        Self {
            collector,
            http,
            bearer: issued.handle,
            principal: issued.record.principal,
        }
    }

    fn post_request(&self, handle: &str, stage: &str, body: &Value) -> reqwest::RequestBuilder {
        self.http
            .post(format!(
                "{}/v1/mission-control/commands/{stage}",
                self.collector.url
            ))
            .bearer_auth(handle)
            .json(body)
    }

    async fn post(&self, stage: &str, body: Value) -> (StatusCode, Value) {
        let response = self
            .post_request(&self.bearer, stage, &body)
            .send()
            .await
            .unwrap();
        (response.status(), response.json().await.unwrap())
    }

    async fn lookup_wire(&self, handle: &str, request_id: &str) -> (StatusCode, String) {
        let response = self
            .http
            .get(format!("{}/v1/receipts/{request_id}", self.collector.url))
            .bearer_auth(handle)
            .send()
            .await
            .unwrap();
        (response.status(), response.text().await.unwrap())
    }

    async fn lookup(&self, request_id: &str) -> Value {
        let (status, body) = self.lookup_wire(&self.bearer, request_id).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "authorized receipt lookup was denied"
        );
        serde_json::from_str(&body).unwrap()
    }

    async fn ws(&self) -> Socket {
        self.ws_from(&self.bearer).await
    }

    async fn ws_from(&self, handle: &str) -> Socket {
        let mut url = reqwest::Url::parse(&self.collector.url).unwrap();
        url.set_scheme("ws").unwrap();
        url.set_path("/v1/mission-control/session");
        let mut request = url.as_str().into_client_request().unwrap();
        request.headers_mut().insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            HeaderValue::from_static(WS_PROTOCOL),
        );
        request.headers_mut().insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {handle}")).unwrap(),
        );
        let (mut socket, _) = timeout(RESPONSE_TIMEOUT, connect_async(request))
            .await
            .unwrap()
            .unwrap();
        let hello = ws_exchange(
            &mut socket,
            1,
            json!({"v":1,"type":"hello","protocol":1,"capabilities":["commands"],"require":["commands"]}),
        )
        .await;
        assert_eq!(hello["type"], "hello");
        assert_eq!(hello["capabilities"], json!(["commands"]));
        socket
    }
}

async fn ws_next(socket: &mut Socket) -> Value {
    timeout(RESPONSE_TIMEOUT, async {
        loop {
            let message = socket.next().await.unwrap().unwrap();
            match message {
                Message::Text(text) => {
                    let value: Value = serde_json::from_str(text.as_str()).unwrap();
                    if value["type"] != "tick" {
                        return value;
                    }
                }
                Message::Ping(_) | Message::Pong(_) => {}
                other => panic!("unexpected WebSocket frame {other:?}"),
            }
        }
    })
    .await
    .expect("collector must deliver the reply without the settlement barrier")
}

async fn ws_exchange(socket: &mut Socket, id: u32, mut message: Value) -> Value {
    message["id"] = json!(id);
    timeout(
        RESPONSE_TIMEOUT,
        socket.send(Message::Text(message.to_string().into())),
    )
    .await
    .unwrap()
    .unwrap();
    let mut value = ws_next(socket).await;
    assert_eq!(value.as_object_mut().unwrap().remove("re"), Some(json!(id)));
    value
}

fn target() -> Value {
    json!({
        "node":"fixture.node","endpoint":"claude-1@fixture.node",
        "state_epoch":"0a1b2c3d4e5f60718293a4b5c6d7e8f9","incarnation":3,
        "selector":{"kind":"execution","session_id":"exec-alpha","generation":7}
    })
}

fn prepare(request_id: &str, at: i64, target: &Value) -> Value {
    json!({
        "v":1,"type":"prepare","request_id":request_id,"requested_at":at,
        "verb":"send","target":target,"params":{"text":"Hello"}
    })
}

fn commit(prepared: &Value) -> Value {
    json!({
        "v":1,"type":"commit","request_id":prepared["request_id"],
        "intent":prepared["intent"],"digest":prepared["digest"]
    })
}

fn lookup(request_id: &str) -> Value {
    json!({"v":1,"type":"lookup","request_id":request_id})
}

async fn check_handoff(double: &CommandDouble) {
    timeout(RESPONSE_TIMEOUT, double.submitted.acquire())
        .await
        .unwrap()
        .unwrap()
        .forget();
    assert!(double.outcome.lock().unwrap().is_none());
}

fn release_admitted(double: &CommandDouble) {
    *double.outcome.lock().unwrap() = Some(DoubleOutcome::Admitted);
    double.release.notify_waiters();
}

#[tokio::test]
async fn sc9_http_and_ws_share_initial_handoff_and_settled_lookup() {
    let oidc = Oidc::new_at(now_epoch_secs()).await;
    let http_store = tempfile::tempdir().unwrap();
    let ws_store = tempfile::tempdir().unwrap();
    let (http_issuer, http_fixture, http_double) =
        command_double_transport_fixture(&oidc, &http_store).await;
    let (ws_issuer, ws_fixture, ws_double) =
        command_double_transport_fixture(&oidc, &ws_store).await;
    let http = Carrier::new(http_issuer, &oidc).await;
    let websocket = Carrier::new(ws_issuer, &oidc).await;
    let target = target();
    let prepared_at = now_epoch_secs() * 1000;
    for (carrier, fixture) in [(&http, &http_fixture), (&websocket, &ws_fixture)] {
        fixture.grant(&carrier.principal, target.clone());
        fixture.freeze_clock(prepared_at);
        fixture.enable_deterministic_ids();
    }
    let mut socket = websocket.ws().await;
    let request = prepare(REQUEST_ID, prepared_at, &target);
    let (http_prepared, ws_prepared) = tokio::join!(
        http.post("prepare", request.clone()),
        ws_exchange(&mut socket, 2, request.clone()),
    );
    assert_eq!(http_prepared.0, StatusCode::OK);
    assert_eq!(http_prepared.1, ws_prepared);
    assert_eq!(ws_prepared["type"], "prepared");
    assert_eq!(ws_prepared["presentation"]["selector"], target["selector"]);

    let mut changed_request = request.clone();
    changed_request["params"]["text"] = json!("The later intent must not replace the original");
    let (http_changed, ws_changed) = tokio::join!(
        http.post("prepare", changed_request.clone()),
        ws_exchange(&mut socket, 3, changed_request),
    );
    assert_eq!(http_changed.0, StatusCode::OK);
    assert_eq!(http_changed.1, ws_changed);
    assert_ne!(ws_changed["digest"], ws_prepared["digest"]);

    for fixture in [&http_fixture, &ws_fixture] {
        fixture.freeze_clock(prepared_at + 100);
    }
    let (http_initial, ws_initial) = tokio::join!(
        http.post("commit", commit(&http_prepared.1)),
        ws_exchange(&mut socket, 4, commit(&ws_prepared)),
    );
    assert_eq!(http_initial.0, StatusCode::OK);
    assert_eq!(http_initial.1, ws_initial);
    assert_eq!(ws_initial["type"], "receipt");
    assert_eq!(ws_initial["outcome"], "effect_unknown");
    assert_eq!(ws_initial["at"], prepared_at + 100);
    tokio::join!(check_handoff(&http_double), check_handoff(&ws_double));
    let mut canonical_request = request;
    let canonical_object = canonical_request.as_object_mut().unwrap();
    canonical_object.remove("v");
    canonical_object.remove("type");
    for double in [&http_double, &ws_double] {
        let inputs = double.requests.lock().unwrap();
        assert_eq!(inputs.len(), 1);
        assert_eq!(serde_json::to_value(&inputs[0]).unwrap(), canonical_request);
        assert_eq!(inputs[0].digest(), ws_prepared["digest"]);
    }

    for fixture in [&http_fixture, &ws_fixture] {
        fixture.freeze_clock(prepared_at + 200);
    }
    release_admitted(&http_double);
    release_admitted(&ws_double);
    let push = ws_next(&mut socket).await;
    assert!(push.get("re").is_none());
    assert_eq!(push["outcome"], "admitted");
    assert_eq!(push["receipt_id"], ws_initial["receipt_id"]);
    assert_eq!(push["at"], prepared_at + 200);

    let http_settled = timeout(RESPONSE_TIMEOUT, async {
        loop {
            let observed = http.lookup(REQUEST_ID).await;
            match observed["outcome"].as_str() {
                Some("admitted") => return observed,
                Some("effect_unknown") => tokio::time::sleep(Duration::from_millis(5)).await,
                other => panic!("unexpected settled HTTP outcome {other:?}"),
            }
        }
    })
    .await
    .unwrap();
    let ws_settled = ws_exchange(&mut socket, 5, lookup(REQUEST_ID)).await;
    assert_eq!(http_settled, ws_settled);
    let mut expected = push;
    expected["lookup"] = json!(true);
    assert_eq!(ws_settled, expected);
    assert_eq!(http_double.submitted.available_permits(), 0);
    assert_eq!(ws_double.submitted.available_permits(), 0);
}

struct CommandTransport {
    carrier: Carrier,
    socket: Option<Socket>,
}

impl CommandTransport {
    async fn prepare(&mut self, id: u32, request: Value) -> Value {
        if let Some(socket) = &mut self.socket {
            return ws_exchange(socket, id, request).await;
        }
        let (status, body) = self.carrier.post("prepare", request).await;
        assert!(matches!(status, StatusCode::OK | StatusCode::NOT_FOUND));
        if status == StatusCode::NOT_FOUND {
            assert_eq!(body["code"], "not_found_or_denied");
        }
        body
    }

    async fn commit(&mut self, id: u32, prepared: &Value) -> Value {
        let body = commit(prepared);
        if let Some(socket) = &mut self.socket {
            return ws_exchange(socket, id, body).await;
        }
        let (status, body) = self.carrier.post("commit", body).await;
        assert!(matches!(status, StatusCode::OK | StatusCode::NOT_FOUND));
        if status == StatusCode::NOT_FOUND {
            no_receipt(&body, "not_found_or_denied");
        }
        body
    }

    async fn lookup(&mut self, id: u32, request_id: &str) -> Value {
        if let Some(socket) = &mut self.socket {
            return ws_exchange(socket, id, lookup(request_id)).await;
        }
        self.carrier.lookup(request_id).await
    }
}

fn change_binding(fixture: &ExactCommandAuthorityFixture, principal: &str, target: Value) {
    fixture.clear_bindings();
    fixture.grant(principal, target);
}

#[tokio::test]
async fn oq13_exact_authority_checks_live_bindings_only_for_fresh_work() {
    for websocket in [false, true] {
        let oidc = Oidc::new_at(now_epoch_secs()).await;
        let store = tempfile::tempdir().unwrap();
        let (issuer, fixture) = exact_command_transport_fixture(&oidc, &store).await;
        let carrier = Carrier::new(issuer, &oidc).await;
        let principal = carrier.principal.clone();
        let target = target();
        fixture.grant(&principal, target.clone());
        let at = now_epoch_secs() * 1000;
        let socket = if websocket {
            Some(carrier.ws().await)
        } else {
            None
        };
        let mut transport = CommandTransport { carrier, socket };

        let original = prepare(REQUEST_ID, at, &target);
        let prepared = transport.prepare(2, original.clone()).await;
        let incumbent = transport.commit(3, &prepared).await;
        assert_eq!(incumbent["code"], "unattested");

        let mut next_generation = target.clone();
        next_generation["selector"]["generation"] = json!(8);
        let stale = transport.prepare(4, prepare(STALE_ID, at, &target)).await;
        assert_eq!(stale["type"], "prepared");
        change_binding(&fixture, &principal, next_generation.clone());
        let denied = transport.commit(5, &stale).await;
        assert_eq!(denied["code"], "target_changed");
        assert_eq!(denied["outcome"], "refused");

        let removed = transport
            .prepare(6, prepare(REMOVED_ID, at, &next_generation))
            .await;
        assert_eq!(removed["type"], "prepared");
        fixture.clear_bindings();
        let denied = transport.commit(7, &removed).await;
        assert_eq!(denied["code"], "denied");
        assert_eq!(denied["outcome"], "refused");

        let mut recovered = incumbent.clone();
        recovered["lookup"] = json!(true);
        assert_eq!(transport.lookup(8, REQUEST_ID).await, recovered);
        assert_eq!(transport.prepare(9, original.clone()).await, recovered);
        assert_eq!(transport.commit(10, &prepared).await, recovered);

        let mut rebound = target.clone();
        rebound["selector"]["session_id"] = json!("exec-beta");
        change_binding(&fixture, &principal, rebound);
        assert_eq!(transport.lookup(11, REQUEST_ID).await, recovered);
        assert_eq!(transport.prepare(12, original).await, recovered);
        assert_eq!(transport.commit(13, &prepared).await, recovered);
    }
}

#[tokio::test]
async fn oq13_same_node_mismatch_and_ambiguity_do_not_mint_intents() {
    let oidc = Oidc::new_at(now_epoch_secs()).await;
    let store = tempfile::tempdir().unwrap();
    let (issuer, fixture) = exact_command_transport_fixture(&oidc, &store).await;
    let carrier = Carrier::new(issuer.clone(), &oidc).await;
    let target = target();
    fixture.grant(&carrier.principal, target.clone());
    let at = now_epoch_secs() * 1000;

    let mut endpoint_mismatch = target.clone();
    endpoint_mismatch["endpoint"] = json!("claude-2@fixture.node");
    fixture.grants.lock().unwrap().push((
        carrier.principal.clone(),
        "fixture.node".to_owned(),
        "claude-2@fixture.node".to_owned(),
    ));
    let mut session_mismatch = target.clone();
    session_mismatch["selector"]["session_id"] = json!("exec-beta");
    let expected = carrier
        .post("prepare", prepare(REQUEST_ID, at, &endpoint_mismatch))
        .await;
    assert_eq!(expected.0, StatusCode::NOT_FOUND);
    assert_eq!(expected.1["code"], "not_found_or_denied");
    assert!(expected.1.get("intent").is_none());
    assert_eq!(
        carrier
            .post("prepare", prepare(REQUEST_ID, at, &session_mismatch))
            .await,
        expected
    );

    let mut socket = carrier.ws().await;
    let ws_denied = ws_exchange(&mut socket, 2, prepare(REQUEST_ID, at, &endpoint_mismatch)).await;
    assert_eq!(ws_denied["code"], "not_found_or_denied");
    assert!(ws_denied.get("intent").is_none());
    assert_eq!(
        ws_exchange(&mut socket, 3, prepare(REQUEST_ID, at, &session_mismatch)).await,
        ws_denied
    );

    fixture.grant(&carrier.principal, target.clone());
    assert_eq!(
        carrier
            .post("prepare", prepare(REQUEST_ID, at, &target))
            .await,
        expected
    );
    assert_eq!(
        ws_exchange(&mut socket, 4, prepare(REQUEST_ID, at, &target)).await,
        ws_denied
    );
    assert_eq!(counters(&issuer), (0, 0, 0));

    change_binding(&fixture, &carrier.principal, target.clone());
    let (status, prepared) = carrier
        .post("prepare", prepare(REQUEST_ID, at, &target))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(prepared["type"], "prepared");
    assert!(prepared["intent"].is_string());
}

fn counters(issuer: &Issuer) -> (i64, i64, i64) {
    issuer
        .authority
        .locked()
        .unwrap()
        .conn
        .query_row(
            "SELECT (SELECT count(*) FROM command_intents),
                    (SELECT count(*) FROM command_intents WHERE consumed = 1),
                    (SELECT count(*) FROM command_reservations)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap()
}

#[tokio::test]
async fn sc9_intents_are_bound_to_carrier_connection_and_credential_record() {
    let oidc = Oidc::new_at(now_epoch_secs()).await;
    let store = tempfile::tempdir().unwrap();
    let (issuer, fixture) = exact_command_transport_fixture(&oidc, &store).await;
    let (browser, native, _) = transport_owner_records(&issuer, &oidc.issuer());
    let other = issuer
        .authority
        .issue_native(&browser.record.record_id)
        .unwrap();
    assert_eq!(native.record.principal, other.record.principal);
    assert_ne!(native.record.record_id, other.record.record_id);
    fixture.grant(&native.record.principal, target());
    let collector = Fixture::command_fixture(issuer.clone()).await;
    let carrier = Carrier {
        collector,
        http: Client::builder().timeout(RESPONSE_TIMEOUT).build().unwrap(),
        bearer: native.handle,
        principal: native.record.principal,
    };
    let at = now_epoch_secs() * 1000;
    let mut socket = carrier.ws().await;
    let ws_prepared = ws_exchange(&mut socket, 2, prepare(REQUEST_ID, at, &target())).await;
    let (status, http_prepared) = carrier
        .post("prepare", prepare(STALE_ID, at, &target()))
        .await;
    assert_eq!(status, StatusCode::OK);
    let unused_ws = ws_exchange(&mut socket, 3, prepare(REMOVED_ID, at, &target())).await;
    assert_eq!(unused_ws["type"], "prepared");
    assert_eq!(counters(&issuer), (3, 0, 0));

    let http_denied = carrier.post("commit", commit(&ws_prepared)).await;
    assert_eq!(http_denied.0, StatusCode::OK);
    assert_eq!(http_denied.1["code"], "intent_invalid");
    let ws_denied = ws_exchange(&mut socket, 4, commit(&http_prepared)).await;
    assert_eq!(ws_denied["code"], "intent_invalid");

    let response = carrier
        .http
        .post(format!(
            "{}/v1/mission-control/commands/commit",
            carrier.collector.url
        ))
        .bearer_auth(other.handle)
        .json(&commit(&http_prepared))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let record_denied: Value = response.json().await.unwrap();
    assert_eq!(record_denied["code"], "intent_invalid");
    assert_eq!(counters(&issuer), (3, 0, 0));

    let incumbent = ws_exchange(&mut socket, 5, commit(&ws_prepared)).await;
    assert_eq!(incumbent["code"], "unattested");
    assert_eq!(counters(&issuer), (3, 1, 1));
    let wrong_carrier = carrier.post("commit", commit(&ws_prepared)).await;
    assert_eq!(wrong_carrier.1["code"], "intent_invalid");
    assert_ne!(wrong_carrier.1["receipt_id"], incumbent["receipt_id"]);

    socket.close(None).await.unwrap();
    for intent in [&ws_prepared, &unused_ws] {
        let wrong_carrier = carrier.post("commit", commit(intent)).await;
        assert_eq!(wrong_carrier.1["code"], "intent_invalid");
        assert_ne!(wrong_carrier.1["receipt_id"], incumbent["receipt_id"]);
    }
    let mut reconnected = carrier.ws().await;
    for (id, intent) in [(2, &ws_prepared), (3, &unused_ws)] {
        let wrong_socket = ws_exchange(&mut reconnected, id, commit(intent)).await;
        assert_eq!(wrong_socket["code"], "intent_invalid");
        assert_ne!(wrong_socket["receipt_id"], incumbent["receipt_id"]);
    }
    assert_eq!(counters(&issuer), (3, 1, 1));
}

fn grant(holder: &str, targets: &[&Value]) -> DelegatedGrant {
    DelegatedGrant {
        holder: holder.to_owned(),
        verbs: vec!["send".to_owned()],
        targets: targets
            .iter()
            .map(|target| GrantTarget {
                node: target["node"].as_str().unwrap().to_owned(),
                endpoint: target["endpoint"].as_str().unwrap().to_owned(),
            })
            .collect(),
        presenter: None,
        expires_at: now_epoch_secs() + 600,
        rate: 5,
        read_scope: None,
        confirm_verbs: Vec::new(),
    }
}

fn delegated(issuer: &Issuer, owner: &str, grant: DelegatedGrant) -> Issued {
    let holder = issuer.authority.mint_delegated(owner, grant).unwrap();
    issuer.authority.allow_synthetic_for_test(&holder.handle);
    holder
}

fn no_receipt(value: &Value, code: &str) {
    assert_eq!(value["type"], "error");
    assert_eq!(value["code"], code);
    for field in ["receipt_id", "outcome", "request_id"] {
        assert!(value.get(field).is_none());
    }
}

async fn assert_ws_invalidated(socket: &mut Socket) {
    let close = timeout(RESPONSE_TIMEOUT, async {
        loop {
            match socket.next().await.unwrap().unwrap() {
                Message::Close(close) => return close,
                Message::Text(text) => {
                    let message: Value = serde_json::from_str(text.as_str()).unwrap();
                    assert_ne!(message["type"], "receipt");
                }
                _ => {}
            }
        }
    })
    .await
    .unwrap()
    .unwrap();
    assert!(matches!(u16::from(close.code), 4401 | 4403));
}

#[tokio::test]
async fn sc8_lookup_is_reauthorized_and_read_only_past_the_ring() {
    let oidc = Oidc::new_at(now_epoch_secs()).await;
    let store = tempfile::tempdir().unwrap();
    let (issuer, fixture) = exact_command_transport_fixture(&oidc, &store).await;
    let (browser, native, _) = transport_owner_records(&issuer, &oidc.issuer());
    let owner = browser.record.principal.clone();
    let target = target();
    let foreign = delegated(&issuer, &owner, grant("foreign-holder", &[&target]));
    fixture.grant(&native.record.principal, target.clone());
    fixture.grants.lock().unwrap().push((
        foreign.record.principal.clone(),
        target["node"].as_str().unwrap().to_owned(),
        target["endpoint"].as_str().unwrap().to_owned(),
    ));
    let machine = issuer
        .authority
        .mint_machine(&owner, "readonly", vec![Scope::Fleet], None, 5)
        .unwrap();
    let id = native.record.record_id.clone();
    let carrier = Carrier::with_issued(issuer.clone(), native).await;
    let at = now_epoch_secs() * 1000;
    fixture.freeze_clock(at);
    let (status, prepared) = carrier
        .post("prepare", prepare(REQUEST_ID, at, &target))
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, incumbent) = carrier.post("commit", commit(&prepared)).await;
    assert_eq!(incumbent["code"], "unattested");

    fixture.freeze_clock(at + 121_000);
    let before = counters(&issuer);
    let permits = fixture.permits.load(Ordering::SeqCst);
    let mut expected = incumbent;
    expected["lookup"] = json!(true);
    assert_eq!(carrier.lookup(REQUEST_ID).await, expected);
    let mut socket = carrier.ws().await;
    assert_eq!(
        ws_exchange(&mut socket, 2, lookup(REQUEST_ID)).await,
        expected
    );

    let denied = carrier.lookup_wire(&foreign.handle, REQUEST_ID).await;
    assert_eq!(denied.0, StatusCode::NOT_FOUND);
    assert_eq!(denied, carrier.lookup_wire(&foreign.handle, STALE_ID).await);
    let mut other_socket = carrier.ws_from(&foreign.handle).await;
    let denied = ws_exchange(&mut other_socket, 2, lookup(REQUEST_ID)).await;
    no_receipt(&denied, "not_found_or_denied");
    assert_eq!(
        denied,
        ws_exchange(&mut other_socket, 3, lookup(STALE_ID)).await
    );

    assert_eq!(
        carrier.lookup_wire(&machine.handle, REQUEST_ID).await.0,
        StatusCode::FORBIDDEN
    );
    issuer.authority.revoke(&id).unwrap();
    assert_eq!(
        carrier.lookup_wire(&carrier.bearer, REQUEST_ID).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_ws_invalidated(&mut socket).await;
    assert_eq!(counters(&issuer), before);
    assert_eq!(fixture.permits.load(Ordering::SeqCst), permits);
}

#[tokio::test]
async fn sc10_sc16_command_only_holder_recovers_without_an_owner_session() {
    for websocket in [false, true] {
        let oidc = Oidc::new_at(now_epoch_secs()).await;
        let store = tempfile::tempdir().unwrap();
        let (issuer, fixture, double) = command_double_transport_fixture(&oidc, &store).await;
        let (browser, native, _) = transport_owner_records(&issuer, &oidc.issuer());
        let owner = browser.record.principal.clone();
        let target = target();
        let actor = delegated(&issuer, &owner, grant("command-only-holder", &[&target]));
        fixture.grant(&actor.record.principal, target.clone());
        issuer.authority.revoke(&browser.record.record_id).unwrap();
        issuer.authority.revoke(&native.record.record_id).unwrap();
        let actor_record = actor.record.record_id.clone();
        let carrier = Carrier::with_issued(issuer.clone(), actor).await;
        let at = now_epoch_secs() * 1000;
        fixture.freeze_clock(at);
        let mut socket = carrier.ws().await;
        let request = prepare(REQUEST_ID, at, &target);
        let prepared = if websocket {
            ws_exchange(&mut socket, 2, request.clone()).await
        } else {
            let response = carrier
                .post_request(&carrier.bearer, "prepare", &request)
                .header("Via", "spoofed-client-via")
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            response.json().await.unwrap()
        };
        assert_eq!(prepared["type"], "prepared");
        let initial = if websocket {
            ws_exchange(&mut socket, 3, commit(&prepared)).await
        } else {
            let (status, receipt) = carrier.post("commit", commit(&prepared)).await;
            assert_eq!(status, StatusCode::OK);
            receipt
        };
        assert_eq!(initial["outcome"], "effect_unknown");
        check_handoff(&double).await;
        release_admitted(&double);
        let push = ws_next(&mut socket).await;
        assert_eq!(push["outcome"], "admitted");
        assert_eq!(push["receipt_id"], initial["receipt_id"]);
        assert!(push.get("re").is_none());
        for field in ["target", "node", "endpoint", "effect"] {
            assert!(push.get(field).is_none());
        }
        let before = counters(&issuer);
        let permits = fixture.permits.load(Ordering::SeqCst);
        let writes = fixture.writes.lock().unwrap().len();
        let mut expected = push;
        expected["lookup"] = json!(true);
        assert_eq!(carrier.lookup(REQUEST_ID).await, expected);
        assert_eq!(
            ws_exchange(&mut socket, 4, lookup(REQUEST_ID)).await,
            expected
        );
        if websocket {
            assert_eq!(
                ws_exchange(&mut socket, 5, commit(&prepared)).await,
                expected
            );
        } else {
            assert_eq!(carrier.post("commit", commit(&prepared)).await.1, expected);
        }

        let mut changed = target.clone();
        changed["incarnation"] = json!(4);
        change_binding(&fixture, &carrier.principal, changed);
        assert_eq!(carrier.post("prepare", request.clone()).await.1, expected);
        assert_eq!(ws_exchange(&mut socket, 6, request.clone()).await, expected);
        assert_eq!(carrier.lookup(REQUEST_ID).await, expected);
        assert_eq!(counters(&issuer), before);
        assert_eq!(fixture.permits.load(Ordering::SeqCst), permits);
        assert_eq!(fixture.writes.lock().unwrap().len(), writes);
        assert_eq!(double.requests.lock().unwrap().len(), 1);

        let audit = issuer.authority.audit_records().unwrap();
        for action in ["command_prepare", "command_commit", "command_lookup"] {
            assert!(audit.iter().any(|row| {
                row.action == action
                    && row.actor.as_deref() == Some("command-only-holder")
                    && row.on_behalf_of.as_deref() == Some(owner.as_str())
                    && row.via.is_none()
            }));
        }
        issuer.authority.revoke(&actor_record).unwrap();
        assert_ws_invalidated(&mut socket).await;
        for (stage, body) in [("prepare", request), ("commit", commit(&prepared))] {
            let (status, error) = carrier.post(stage, body).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            no_receipt(&error, "unauthenticated");
        }
        assert_eq!(
            carrier.lookup_wire(&carrier.bearer, REQUEST_ID).await.0,
            StatusCode::UNAUTHORIZED
        );
    }
}

#[tokio::test]
async fn sc11_delegated_command_bounds_refuse_without_submission() {
    let oidc = Oidc::new_at(now_epoch_secs()).await;
    let store = tempfile::tempdir().unwrap();
    let (issuer, fixture, double) = command_double_transport_fixture(&oidc, &store).await;
    let (browser, _, production_delegate) = transport_owner_records(&issuer, &oidc.issuer());
    let owner = browser.record.principal.clone();
    let target = target();
    let mut other_target = target.clone();
    other_target["endpoint"] = json!("claude-2@fixture.node");
    other_target["selector"]["session_id"] = json!("exec-beta");
    let mut bounds = grant("limited", &[&target]);
    bounds.rate = 1;
    let actor = delegated(&issuer, &owner, bounds.clone());
    let record_id = actor.record.record_id.clone();
    fixture.grant(&actor.record.principal, target.clone());
    fixture.grant(&actor.record.principal, other_target.clone());
    let machine = issuer
        .authority
        .mint_machine(&owner, "read", vec![Scope::Fleet], None, 5)
        .unwrap();
    let mut node_only = bounds;
    node_only.targets[0].endpoint.clear();
    assert!(matches!(
        issuer.authority.mint_delegated(&owner, node_only),
        Err(AuthorityError::Invalid)
    ));

    let carrier = Carrier::with_issued(issuer.clone(), actor).await;
    let at = now_epoch_secs() * 1000;
    fixture.freeze_clock(at);
    let valid = prepare(REQUEST_ID, at, &target);
    let mut approval = valid.clone();
    approval["verb"] = json!("approve");
    let alternate = prepare(STALE_ID, at, &other_target);
    let mut socket = carrier.ws().await;

    issuer.authority.edit_fixture_record(&record_id, |record| {
        let Grants::Delegated { grant } = &mut record.grants else {
            panic!("fixture must be a delegated grant");
        };
        grant.verbs = vec!["stop".to_owned()];
    });
    let (status, error) = carrier.post("prepare", valid.clone()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    no_receipt(&error, "not_found_or_denied");
    no_receipt(
        &ws_exchange(&mut socket, 2, valid.clone()).await,
        "not_found_or_denied",
    );
    issuer.authority.edit_fixture_record(&record_id, |record| {
        let Grants::Delegated { grant } = &mut record.grants else {
            panic!("fixture must be a delegated grant");
        };
        grant.verbs = vec!["send".to_owned()];
    });
    let (status, error) = carrier.post("prepare", alternate.clone()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    no_receipt(&error, "not_found_or_denied");
    no_receipt(
        &ws_exchange(&mut socket, 3, alternate).await,
        "not_found_or_denied",
    );
    let (status, error) = carrier.post("prepare", approval.clone()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    no_receipt(&error, "bad_message");
    no_receipt(&ws_exchange(&mut socket, 4, approval).await, "bad_message");
    no_receipt(
        &ws_exchange(
            &mut socket,
            5,
            json!({"v":1,"type":"subscribe","sub":"fleet","scope":{"kind":"fleet"}}),
        )
        .await,
        "not_found_or_denied",
    );

    for (handle, expected) in [
        (machine.handle.as_str(), StatusCode::FORBIDDEN),
        (
            production_delegate.handle.as_str(),
            StatusCode::UNAUTHORIZED,
        ),
    ] {
        for stage in ["prepare", "commit"] {
            let response = carrier
                .post_request(handle, stage, &valid)
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), expected);
            let body: Value = response.json().await.unwrap();
            no_receipt(
                &body,
                if expected == StatusCode::FORBIDDEN {
                    "forbidden"
                } else {
                    "unauthenticated"
                },
            );
        }
        assert_eq!(carrier.lookup_wire(handle, REQUEST_ID).await.0, expected);
    }

    issuer.authority.edit_fixture_record(&record_id, |record| {
        let Grants::Delegated { grant } = &mut record.grants else {
            panic!("fixture must be a delegated grant");
        };
        grant.expires_at = 0;
    });
    no_receipt(
        &carrier.post("prepare", valid.clone()).await.1,
        "not_found_or_denied",
    );
    issuer.authority.edit_fixture_record(&record_id, |record| {
        let Grants::Delegated { grant } = &mut record.grants else {
            panic!("fixture must be a delegated grant");
        };
        grant.expires_at = now_epoch_secs() + 600;
    });
    issuer.authority.fixture_entitlement(false);
    assert_eq!(
        carrier.post("prepare", valid.clone()).await.0,
        StatusCode::UNAUTHORIZED
    );
    issuer.authority.fixture_entitlement(true);

    assert_eq!(counters(&issuer), (0, 0, 0));
    let (status, prepared) = carrier.post("prepare", valid.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(prepared["type"], "prepared");
    let (status, rate) = carrier
        .post("prepare", prepare(STALE_ID, at, &target))
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    no_receipt(&rate, "rate_limited");
    no_receipt(
        &ws_exchange(&mut socket, 6, prepare(STALE_ID, at, &target)).await,
        "rate_limited",
    );

    issuer.authority.revoke(&record_id).unwrap();
    assert_ws_invalidated(&mut socket).await;
    assert_eq!(
        carrier.post("prepare", valid).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(counters(&issuer), (1, 0, 0));
    assert_eq!(fixture.permits.load(Ordering::SeqCst), 0);
    assert!(double.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn sc16_narrowed_incumbent_denies_prepare_and_commit_without_consuming() {
    for websocket in [false, true] {
        let oidc = Oidc::new_at(now_epoch_secs()).await;
        let store = tempfile::tempdir().unwrap();
        let (issuer, fixture) = exact_command_transport_fixture(&oidc, &store).await;
        let (browser, _, _) = transport_owner_records(&issuer, &oidc.issuer());
        let first_target = target();
        let mut second_target = first_target.clone();
        second_target["endpoint"] = json!("claude-2@fixture.node");
        second_target["selector"]["session_id"] = json!("exec-beta");
        let actor = delegated(
            &issuer,
            &browser.record.principal,
            grant("narrowed-holder", &[&first_target, &second_target]),
        );
        let record_id = actor.record.record_id.clone();
        fixture.grant(&actor.record.principal, first_target.clone());
        fixture.grant(&actor.record.principal, second_target.clone());
        let carrier = Carrier::with_issued(issuer.clone(), actor).await;
        let at = now_epoch_secs() * 1000;
        fixture.freeze_clock(at);
        let socket = if websocket {
            Some(carrier.ws().await)
        } else {
            None
        };
        let mut transport = CommandTransport { carrier, socket };
        let original = prepare(REQUEST_ID, at, &first_target);
        let competing = prepare(REQUEST_ID, at, &second_target);
        let first = transport.prepare(2, original.clone()).await;
        let alternate = transport.prepare(3, competing.clone()).await;
        let equal = transport.prepare(4, original.clone()).await;
        assert_eq!(first["type"], "prepared");
        assert_eq!(alternate["type"], "prepared");
        assert_eq!(equal["type"], "prepared");
        assert_ne!(first["digest"], alternate["digest"]);
        assert_eq!(first["digest"], equal["digest"]);
        let incumbent = transport.commit(5, &first).await;
        assert_eq!(incumbent["code"], "unattested");

        let snapshot = || {
            let state = issuer.authority.locked().unwrap();
            state.conn
                .query_row(
                    "SELECT state || ':' || receipt_id || ':' || request_json FROM command_reservations",
                    [],
                    |row| row.get::<_, String>(0),
                )
                .unwrap()
        };
        let before = snapshot();
        let writes = fixture.writes.lock().unwrap().len();
        assert_eq!(counters(&issuer), (3, 1, 1));
        issuer.authority.edit_fixture_record(&record_id, |record| {
            let Grants::Delegated { grant } = &mut record.grants else {
                panic!("fixture must be a delegated grant");
            };
            grant
                .targets
                .retain(|target| target.endpoint == "claude-2@fixture.node");
        });

        let narrowed = transport.prepare(6, competing).await;
        no_receipt(&narrowed, "not_found_or_denied");
        let audit = issuer.authority.audit_records().unwrap();
        let current_decision = audit
            .iter()
            .find(|row| {
                row.action == "command_prepare" && row.request_id.as_deref() == Some(REQUEST_ID)
            })
            .unwrap();
        assert_eq!(current_decision.outcome.as_deref(), Some("denied"));
        assert_eq!(
            current_decision.endpoint.as_deref(),
            Some("claude-2@fixture.node")
        );
        assert_eq!(transport.commit(7, &alternate).await, narrowed);
        assert_eq!(transport.commit(8, &equal).await, narrowed);
        assert_eq!(transport.prepare(9, original).await, narrowed);
        assert_eq!(transport.commit(10, &first).await, narrowed);
        match &mut transport.socket {
            Some(socket) => {
                assert_eq!(ws_exchange(socket, 11, lookup(REQUEST_ID)).await, narrowed);
            }
            None => {
                let denied = transport
                    .carrier
                    .lookup_wire(&transport.carrier.bearer, REQUEST_ID)
                    .await;
                assert_eq!(denied.0, StatusCode::NOT_FOUND);
                assert_eq!(serde_json::from_str::<Value>(&denied.1).unwrap(), narrowed);
            }
        }

        let mut other_socket = transport.carrier.ws().await;
        let wrong_carrier = if websocket {
            let (status, wrong_carrier) =
                transport.carrier.post("commit", commit(&alternate)).await;
            assert_eq!(status, StatusCode::OK);
            let wrong_connection = ws_exchange(&mut other_socket, 2, commit(&alternate)).await;
            assert_eq!(wrong_connection["code"], "intent_invalid");
            wrong_carrier
        } else {
            ws_exchange(&mut other_socket, 2, commit(&alternate)).await
        };
        assert_eq!(wrong_carrier["code"], "intent_invalid");
        assert_ne!(wrong_carrier["receipt_id"], incumbent["receipt_id"]);
        assert_eq!(counters(&issuer), (3, 1, 1));
        assert_eq!(snapshot(), before);
        assert_eq!(fixture.writes.lock().unwrap().len(), writes);
        assert_eq!(fixture.permits.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn sc16_new_grant_cannot_recover_or_redrive_prior_grant() {
    let oidc = Oidc::new_at(now_epoch_secs()).await;
    let store = tempfile::tempdir().unwrap();
    let (issuer, fixture, double) = command_double_transport_fixture(&oidc, &store).await;
    let (browser, _, _) = transport_owner_records(&issuer, &oidc.issuer());
    let owner = browser.record.principal.clone();
    let target = target();
    let actor = delegated(&issuer, &owner, grant("same-holder", &[&target]));
    let original_record = actor.record.record_id.clone();
    fixture.grant(&actor.record.principal, target.clone());
    let carrier = Carrier::with_issued(issuer.clone(), actor).await;
    let at = now_epoch_secs() * 1000;
    fixture.freeze_clock(at);
    let mut socket = carrier.ws().await;
    let original = prepare(REQUEST_ID, at, &target);
    let (_, prepared) = carrier.post("prepare", original.clone()).await;
    let (_, initial) = carrier.post("commit", commit(&prepared)).await;
    assert_eq!(initial["outcome"], "effect_unknown");
    check_handoff(&double).await;
    fixture.freeze_clock(at + 100);
    *double.outcome.lock().unwrap() = Some(DoubleOutcome::Lost);
    double.release.notify_waiters();
    let unknown = ws_next(&mut socket).await;
    assert_eq!(unknown["outcome"], "effect_unknown");
    assert_eq!(unknown["receipt_id"], initial["receipt_id"]);
    assert_eq!(unknown["at"], at + 100);

    let replacement = delegated(&issuer, &owner, grant("same-holder", &[&target]));
    let different = delegated(&issuer, &owner, grant("another-holder", &[&target]));
    assert_ne!(replacement.record.principal, carrier.principal);
    for actor in [&replacement, &different] {
        change_binding(&fixture, &actor.record.principal, target.clone());
        let missing = carrier.lookup_wire(&actor.handle, REQUEST_ID).await;
        assert_eq!(missing.0, StatusCode::NOT_FOUND);
        assert_eq!(missing, carrier.lookup_wire(&actor.handle, STALE_ID).await);
        let mut other = carrier.ws_from(&actor.handle).await;
        let denied = ws_exchange(&mut other, 2, lookup(REQUEST_ID)).await;
        no_receipt(&denied, "not_found_or_denied");
    }

    let mut recovered = unknown;
    recovered["lookup"] = json!(true);
    assert_eq!(carrier.lookup(REQUEST_ID).await, recovered);
    assert_eq!(
        ws_exchange(&mut socket, 2, lookup(REQUEST_ID)).await,
        recovered
    );
    assert_eq!(counters(&issuer), (1, 1, 1));
    assert_eq!(double.requests.lock().unwrap().len(), 1);
    assert_eq!(fixture.permits.load(Ordering::SeqCst), 1);

    issuer
        .authority
        .edit_fixture_record(&original_record, |record| {
            record.absolute_expires_at = 0;
            record.idle_expires_at = 0;
        });
    for (stage, body) in [("prepare", original), ("commit", commit(&prepared))] {
        let (status, error) = carrier.post(stage, body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        no_receipt(&error, "unauthenticated");
    }
    assert_eq!(
        carrier.lookup_wire(&carrier.bearer, REQUEST_ID).await.0,
        StatusCode::UNAUTHORIZED
    );
    let mut websocket = reqwest::Url::parse(&carrier.collector.url).unwrap();
    websocket.set_scheme("ws").unwrap();
    websocket.set_path("/v1/mission-control/session");
    let mut request = websocket.as_str().into_client_request().unwrap();
    request.headers_mut().insert(
        header::SEC_WEBSOCKET_PROTOCOL,
        HeaderValue::from_static(WS_PROTOCOL),
    );
    request.headers_mut().insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {}", carrier.bearer)).unwrap(),
    );
    let rejection = timeout(RESPONSE_TIMEOUT, connect_async(request))
        .await
        .unwrap()
        .unwrap_err();
    assert!(matches!(
        rejection,
        tokio_tungstenite::tungstenite::Error::Http(response) if response.status() == 401
    ));
    assert_eq!(counters(&issuer), (1, 1, 1));
    assert_eq!(double.requests.lock().unwrap().len(), 1);
}

fn set_actor_target(issuer: &Issuer, record_id: &str, target: &Value, allowed: bool) {
    issuer.authority.edit_fixture_record(record_id, |record| {
        let Grants::Delegated { grant } = &mut record.grants else {
            panic!("fixture must be a delegated grant");
        };
        grant.targets = if allowed {
            vec![GrantTarget {
                node: target["node"].as_str().unwrap().to_owned(),
                endpoint: target["endpoint"].as_str().unwrap().to_owned(),
            }]
        } else {
            Vec::new()
        };
    });
}

#[tokio::test]
async fn sc16_http_and_ws_reply_handoff_recheck_stored_entitlement() {
    let oidc = Oidc::new_at(now_epoch_secs()).await;
    let store = tempfile::tempdir().unwrap();
    let (issuer, fixture) = exact_command_transport_fixture(&oidc, &store).await;
    let (browser, _, _) = transport_owner_records(&issuer, &oidc.issuer());
    let target = target();
    let actor = delegated(
        &issuer,
        &browser.record.principal,
        grant("handoff-holder", &[&target]),
    );
    let record_id = actor.record.record_id.clone();
    fixture.grant(&actor.record.principal, target.clone());
    let carrier = Carrier::with_issued(issuer.clone(), actor).await;
    let at = now_epoch_secs() * 1000;
    fixture.freeze_clock(at);
    let (_, prepared) = carrier
        .post("prepare", prepare(REQUEST_ID, at, &target))
        .await;
    assert_eq!(prepared["type"], "prepared");
    let (_, receipt) = carrier.post("commit", commit(&prepared)).await;
    assert_eq!(receipt["code"], "unattested");
    let mut expected = receipt;
    expected["lookup"] = json!(true);

    let mut current = target.clone();
    current["incarnation"] = json!(4);
    change_binding(&fixture, &carrier.principal, current);
    assert_eq!(carrier.lookup(REQUEST_ID).await, expected);

    let http_gate = fixture.arm_command_handoff();
    let request = carrier
        .http
        .get(format!(
            "{}/v1/receipts/{REQUEST_ID}",
            carrier.collector.url
        ))
        .bearer_auth(&carrier.bearer);
    let (result, ()) = tokio::join!(request.send(), async {
        timeout(RESPONSE_TIMEOUT, http_gate.entered.notified())
            .await
            .unwrap();
        set_actor_target(&issuer, &record_id, &target, false);
        http_gate.release.notify_one();
    });
    let error = result.expect_err("an HTTP receipt crossed the final entitlement fence");
    assert!(!error.is_timeout());
    assert_eq!(counters(&issuer), (1, 1, 1));

    set_actor_target(&issuer, &record_id, &target, true);
    let mut socket = carrier.ws().await;
    assert_eq!(
        ws_exchange(&mut socket, 2, lookup(REQUEST_ID)).await,
        expected
    );
    let reply_gate = fixture.arm_command_handoff();
    let (denied, ()) = tokio::join!(ws_exchange(&mut socket, 3, lookup(REQUEST_ID)), async {
        timeout(RESPONSE_TIMEOUT, reply_gate.entered.notified())
            .await
            .unwrap();
        set_actor_target(&issuer, &record_id, &target, false);
        reply_gate.release.notify_one();
    });
    no_receipt(&denied, "not_found_or_denied");

    set_actor_target(&issuer, &record_id, &target, true);
    assert_eq!(carrier.lookup(REQUEST_ID).await, expected);
    assert_eq!(counters(&issuer), (1, 1, 1));
    assert_eq!(fixture.permits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn sc16_queued_final_push_is_fenced_without_changing_the_settled_row() {
    for close_socket in [false, true] {
        let oidc = Oidc::new_at(now_epoch_secs()).await;
        let store = tempfile::tempdir().unwrap();
        let (issuer, fixture, double) = command_double_transport_fixture(&oidc, &store).await;
        let (browser, _, _) = transport_owner_records(&issuer, &oidc.issuer());
        let target = target();
        let actor = delegated(
            &issuer,
            &browser.record.principal,
            grant("push-holder", &[&target]),
        );
        let record_id = actor.record.record_id.clone();
        fixture.grant(&actor.record.principal, target.clone());
        let carrier = Carrier::with_issued(issuer.clone(), actor).await;
        let at = now_epoch_secs() * 1000;
        fixture.freeze_clock(at);
        let mut socket = carrier.ws().await;
        let prepared = ws_exchange(&mut socket, 2, prepare(REQUEST_ID, at, &target)).await;
        assert_eq!(prepared["type"], "prepared");
        let pending = ws_exchange(&mut socket, 3, commit(&prepared)).await;
        assert_eq!(pending["outcome"], "effect_unknown");
        check_handoff(&double).await;

        fixture.freeze_clock(at + 100);
        let push_gate = fixture.arm_command_handoff();
        release_admitted(&double);
        timeout(RESPONSE_TIMEOUT, push_gate.entered.notified())
            .await
            .unwrap();
        if close_socket {
            socket.close(None).await.unwrap();
            drop(socket);
            push_gate.release.notify_one();
        } else {
            set_actor_target(&issuer, &record_id, &target, false);
            push_gate.release.notify_one();
            let denied = ws_exchange(&mut socket, 4, lookup(REQUEST_ID)).await;
            no_receipt(&denied, "not_found_or_denied");
            set_actor_target(&issuer, &record_id, &target, true);
        }

        let settled = carrier.lookup(REQUEST_ID).await;
        assert_eq!(settled["receipt_id"], pending["receipt_id"]);
        assert_eq!(settled["outcome"], "admitted");
        assert_eq!(settled["at"], at + 100);
        assert_eq!(counters(&issuer), (1, 1, 1));
        assert_eq!(fixture.permits.load(Ordering::SeqCst), 1);
        assert_eq!(double.requests.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn sc5_private_client_recovers_a_real_collector_commit_after_response_loss() {
    use crate::mission_control_client::command_review::{CommandReview, CommitResult};
    let oidc = Oidc::new_at(now_epoch_secs()).await;
    let dir = tempfile::tempdir().unwrap();
    let (issuer, authority, double) = command_double_transport_fixture(&oidc, &dir).await;
    let carrier = Carrier::new(issuer.clone(), &oidc).await;
    authority.grant(&carrier.principal, target());
    let mut payload = prepare(REQUEST_ID, now_epoch_secs() * 1000, &target());
    payload["id"] = json!(2);
    let origin = reqwest::Url::parse(&carrier.collector.url).unwrap();
    let mut command = CommandReview::new(payload);
    let mut output = Vec::new();
    let (signal, gate) = tokio::sync::oneshot::channel();
    let review = command.review_session(&origin, &carrier.bearer, &mut output, 4096, || {
        assert!(signal.send(authority.arm_command_handoff()).is_ok());
        Some('\n')
    });
    let drop_receipt = async {
        let gate = gate.await.unwrap();
        gate.entered.notified().await;
        gate.drop_reply
            .store(true, std::sync::atomic::Ordering::SeqCst);
        gate.release.notify_one();
    };
    let (initial, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(review, drop_receipt)
    })
    .await
    .unwrap();
    assert_eq!(initial.unwrap(), CommitResult::EffectUnknown);
    let receipt = command
        .reconcile(&origin, &carrier.bearer)
        .await
        .expect("reconnected client sent a commit instead of lookup");
    let wire_actions: Vec<_> = issuer
        .authority
        .audit_records()
        .unwrap()
        .into_iter()
        .filter(|row| row.request_id.as_deref() == Some(REQUEST_ID))
        .map(|row| row.action)
        .collect();
    assert_eq!(
        wire_actions,
        ["command_lookup", "command_commit", "command_prepare"]
    );
    assert_eq!(receipt["request_id"], REQUEST_ID);
    assert_eq!(receipt["outcome"], "effect_unknown");
    assert_eq!(receipt["lookup"], true);
    check_handoff(&double).await;
    assert_eq!(double.submitted.available_permits(), 0);
    assert_eq!(
        authority.permits.load(std::sync::atomic::Ordering::SeqCst),
        1
    );
}

async fn assert_prepare_rate_refusal(
    transport: &mut CommandTransport,
    correlation: u32,
    request: Value,
    reason: &str,
) {
    let refusal = if let Some(socket) = &mut transport.socket {
        ws_exchange(socket, correlation, request).await
    } else {
        let (status, refusal) = transport.carrier.post("prepare", request).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{reason}");
        refusal
    };
    no_receipt(&refusal, "rate_limited");
    assert!(refusal.get("intent").is_none(), "{reason}");
}

#[tokio::test]
async fn command_budget_refusals_use_the_real_http_and_websocket_envelopes() {
    for websocket in [false, true] {
        let oidc = Oidc::new_at(now_epoch_secs()).await;
        let store = tempfile::tempdir().unwrap();
        let (issuer, fixture) = exact_command_transport_fixture(&oidc, &store).await;
        let carrier = Carrier::new(issuer.clone(), &oidc).await;
        let target = target();
        fixture.grant(&carrier.principal, target.clone());
        let at = now_epoch_secs() * 1000;
        fixture.freeze_clock(at);
        let socket = if websocket {
            Some(carrier.ws().await)
        } else {
            None
        };
        let mut transport = CommandTransport { carrier, socket };
        let mut correlation = 1;
        let mut next = || {
            correlation += 1;
            correlation
        };
        let request = |id: u32, now| prepare(&format!("{id:032x}"), now, &target);

        for (id, count) in [(1, 4), (2, 4), (3, 2)] {
            let mut prepared = Vec::new();
            for _ in 0..count {
                let reply = transport.prepare(next(), request(id, at)).await;
                assert_eq!(reply["type"], "prepared");
                prepared.push(reply);
            }
            if id == 1 {
                let before = counters(&issuer);
                assert_prepare_rate_refusal(
                    &mut transport,
                    next(),
                    request(4, at),
                    "fifth outstanding prepare",
                )
                .await;
                assert_eq!(counters(&issuer), before);
            }
            for intent in prepared {
                let receipt = transport.commit(next(), &intent).await;
                assert_eq!(receipt["code"], "unattested");
            }
        }
        let before = counters(&issuer);
        assert_prepare_rate_refusal(
            &mut transport,
            next(),
            request(4, at),
            "eleventh prepare in the window",
        )
        .await;
        assert_eq!(counters(&issuer), before);

        let fresh = at + 60_000;
        fixture.freeze_clock(fresh);
        for id in 10..=15 {
            let prepared = transport.prepare(next(), request(id, fresh)).await;
            assert_eq!(prepared["type"], "prepared");
            let before = counters(&issuer);
            let permits = fixture.permits.load(Ordering::SeqCst);
            let receipt = transport.commit(next(), &prepared).await;
            assert_eq!(receipt["type"], "receipt");
            assert_eq!(receipt["outcome"], "refused");
            assert_eq!(receipt["request_id"], prepared["request_id"]);
            if id == 15 {
                assert_eq!(receipt["code"], "budget_exceeded", "sixth commit");
                assert!(receipt["receipt_id"].is_string());
                assert!(receipt.get("lookup").is_none());
                assert_eq!(counters(&issuer), before);
                assert_eq!(fixture.permits.load(Ordering::SeqCst), permits);
            } else {
                assert_eq!(receipt["code"], "unattested");
                assert_eq!(fixture.permits.load(Ordering::SeqCst), permits + 1);
            }
        }
    }
}

async fn delegated_double_carrier(
    rate: u32,
    intent_ttl_ms: u64,
) -> (
    Oidc,
    tempfile::TempDir,
    Arc<Issuer>,
    Arc<ExactCommandAuthorityFixture>,
    Arc<CommandDouble>,
    Carrier,
    Value,
) {
    let oidc = Oidc::new_at(now_epoch_secs()).await;
    let store = tempfile::tempdir().unwrap();
    let (issuer, fixture, double) =
        command_double_transport_fixture_with_ttl(&oidc, &store, intent_ttl_ms).await;
    *double.outcome.lock().unwrap() = Some(DoubleOutcome::Admitted);
    let (browser, _, _) = transport_owner_records(&issuer, &oidc.issuer());
    let target = target();
    let mut bounds = grant("rate-test", &[&target]);
    bounds.rate = rate;
    let actor = delegated(&issuer, &browser.record.principal, bounds);
    fixture.grant(&actor.record.principal, target.clone());
    let carrier = Carrier::with_issued(issuer.clone(), actor).await;
    (oidc, store, issuer, fixture, double, carrier, target)
}

async fn commit_and_settle_admitted(
    transport: &mut CommandTransport,
    double: &CommandDouble,
    correlation: u32,
    intent: &Value,
) -> Value {
    let initial = transport.commit(correlation, intent).await;
    assert_eq!(initial["outcome"], "effect_unknown", "{initial}");
    release_admitted(double);
    if let Some(socket) = &mut transport.socket {
        let pushed = ws_next(socket).await;
        assert_eq!(pushed["outcome"], "admitted", "{pushed}");
        assert_eq!(pushed["request_id"], intent["request_id"], "{pushed}");
        return pushed;
    }
    let request_id = intent["request_id"].as_str().unwrap().to_owned();
    timeout(RESPONSE_TIMEOUT, async {
        loop {
            let observed = transport.carrier.lookup(&request_id).await;
            match observed["outcome"].as_str() {
                Some("admitted") => return observed,
                Some("effect_unknown") => tokio::time::sleep(Duration::from_millis(5)).await,
                other => panic!("unexpected settled HTTP outcome {other:?}: {observed}"),
            }
        }
    })
    .await
    .unwrap()
}

fn intent_is_consumed(issuer: &Issuer, intent_token: &str) -> bool {
    let hash: [u8; 32] = Sha256::digest(intent_token.as_bytes()).into();
    let state = issuer.authority.locked().unwrap();
    super::command_store::intent(&state.conn, &hash)
        .unwrap()
        .unwrap()
        .consumed
}

#[tokio::test]
async fn grant_rate_cell1_mint_bound_enforces_one_to_five() {
    let oidc = Oidc::new_at(now_epoch_secs()).await;
    let store = tempfile::tempdir().unwrap();
    let (issuer, _, _) = command_double_transport_fixture(&oidc, &store).await;
    let (browser, _, _) = transport_owner_records(&issuer, &oidc.issuer());
    let owner = browser.record.principal.clone();
    let target = target();

    for bad_rate in [0, 6] {
        let mut bounds = grant("bad-rate", &[&target]);
        bounds.rate = bad_rate;
        assert!(
            matches!(
                issuer.authority.mint_delegated(&owner, bounds),
                Err(AuthorityError::Invalid)
            ),
            "mint_delegated must refuse rate={bad_rate}"
        );
    }
    for ok_rate in [1, 5] {
        let mut bounds = grant(&format!("ok-rate-{ok_rate}"), &[&target]);
        bounds.rate = ok_rate;
        assert!(
            issuer.authority.mint_delegated(&owner, bounds).is_ok(),
            "mint_delegated must accept rate={ok_rate}"
        );
    }
}

#[tokio::test]
async fn grant_rate_cell2_and_cell3_separate_prepare_and_commit_ceilings() {
    let (_oidc, _store, issuer, fixture, double, carrier, target) =
        delegated_double_carrier(3, 120_000).await;
    let mut transport = CommandTransport {
        carrier,
        socket: None,
    };
    let req = |id: u32, now: i64| prepare(&format!("{id:032x}"), now, &target);
    let base = now_epoch_secs() * 1000;

    // Seed I1 outside the 60 s prepare window so 4 live intents exist for commits.
    fixture.freeze_clock(base);
    let i1 = transport.prepare(1, req(1, base)).await;
    assert_eq!(i1["type"], "prepared");

    let mut intents = vec![i1];
    for idx in 2..=4u32 {
        let t = base + 60_000 + i64::from(idx - 1);
        fixture.freeze_clock(t);
        let prepared = transport.prepare(idx, req(idx, t)).await;
        assert_eq!(prepared["type"], "prepared");
        intents.push(prepared);
    }

    // Commit I1 (outstanding drops to 2 < 4, principal prepares < 10), then verify cell 3:
    // a 4th fresh prepare in the same 60 s window is refused by grant.rate (catches M-GR1).
    fixture.freeze_clock(base + 60_004);
    let r1 = commit_and_settle_admitted(&mut transport, &double, 5, &intents[0]).await;
    assert_eq!(r1["outcome"], "admitted", "{r1}");
    assert_prepare_rate_refusal(
        &mut transport,
        6,
        req(5, base + 60_004),
        "4th fresh prepare under rate=3",
    )
    .await;

    // Commits I2 and I3 succeed (catches M-GR2 combined pool).
    for (offset, intent) in [(60_005, &intents[1]), (60_006, &intents[2])] {
        fixture.freeze_clock(base + offset);
        let receipt = commit_and_settle_admitted(&mut transport, &double, 7, intent).await;
        assert_eq!(receipt["outcome"], "admitted", "{receipt}");
    }

    // 4th commit I4 is refused budget_exceeded and leaves I4 unconsumed (catches M-GR3).
    fixture.freeze_clock(base + 60_007);
    let r4 = transport.commit(8, &intents[3]).await;
    assert_eq!(r4["outcome"], "refused", "{r4}");
    assert_eq!(r4["code"], "budget_exceeded", "{r4}");
    assert!(!intent_is_consumed(
        &issuer,
        intents[3]["intent"].as_str().unwrap()
    ));

    // Clean-commit retry at base + 120_006 (< base + 180_003): proves I4 was not expired or invalid.
    fixture.freeze_clock(base + 120_006);
    let r4_retry = commit_and_settle_admitted(&mut transport, &double, 9, &intents[3]).await;
    assert_eq!(r4_retry["outcome"], "admitted", "{r4_retry}");
    assert!(intent_is_consumed(
        &issuer,
        intents[3]["intent"].as_str().unwrap()
    ));
}

#[tokio::test]
async fn grant_rate_cell4_boundaries_one_five_and_exact_half_open_window() {
    // Arm A: rate = 1 with staggered commit
    {
        let (_oidc, _store, issuer, fixture, double, carrier, target) =
            delegated_double_carrier(1, 120_000).await;
        let mut transport = CommandTransport {
            carrier,
            socket: None,
        };
        let req = |id: u32, now: i64| prepare(&format!("{id:032x}"), now, &target);
        let base = now_epoch_secs() * 1000;

        fixture.freeze_clock(base);
        let i1 = transport.prepare(1, req(1, base)).await;
        assert_eq!(i1["type"], "prepared");

        fixture.freeze_clock(base + 60_001);
        let i2 = transport.prepare(2, req(2, base + 60_001)).await;
        assert_eq!(i2["type"], "prepared");

        fixture.freeze_clock(base + 60_002);
        assert_prepare_rate_refusal(&mut transport, 3, req(3, base + 60_002), "rate=1 prepare 2")
            .await;

        fixture.freeze_clock(base + 60_003);
        let r1 = commit_and_settle_admitted(&mut transport, &double, 4, &i1).await;
        assert_eq!(r1["outcome"], "admitted", "{r1}");

        fixture.freeze_clock(base + 60_004);
        let r2 = transport.commit(5, &i2).await;
        assert_eq!(r2["outcome"], "refused", "{r2}");
        assert_eq!(r2["code"], "budget_exceeded", "{r2}");
        assert!(!intent_is_consumed(&issuer, i2["intent"].as_str().unwrap()));
    }

    // Arm B: rate = 5 interleaved to stay below 4-outstanding cap
    {
        let (_oidc, _store, _issuer, fixture, double, carrier, target) =
            delegated_double_carrier(5, 60_000).await;
        let mut transport = CommandTransport {
            carrier,
            socket: None,
        };
        let req = |id: u32, now: i64| prepare(&format!("{id:032x}"), now, &target);
        let base = now_epoch_secs() * 1000;

        for k in 0..5u32 {
            let t = base + i64::from(k);
            fixture.freeze_clock(t);
            let p = transport.prepare(k + 1, req(k + 1, t)).await;
            assert_eq!(p["type"], "prepared");
            let c = commit_and_settle_admitted(&mut transport, &double, k + 10, &p).await;
            assert_eq!(c["outcome"], "admitted", "{c}");
        }
        fixture.freeze_clock(base + 5);
        assert_prepare_rate_refusal(&mut transport, 20, req(6, base + 5), "rate=5 prepare 6").await;
    }

    // Arm C: exact half-open 60,000 ms prepare boundary (catches M-GR5 at 60,000)
    {
        let (_oidc, _store, _issuer, fixture, double, carrier, target) =
            delegated_double_carrier(1, 120_000).await;
        let mut transport = CommandTransport {
            carrier,
            socket: None,
        };
        let req = |id: u32, now: i64| prepare(&format!("{id:032x}"), now, &target);
        let base = now_epoch_secs() * 1000;

        fixture.freeze_clock(base);
        let i1 = transport.prepare(1, req(1, base)).await;
        assert_eq!(i1["type"], "prepared");
        let c1 = commit_and_settle_admitted(&mut transport, &double, 2, &i1).await;
        assert_eq!(c1["outcome"], "admitted", "{c1}");

        fixture.freeze_clock(base + 59_999);
        assert_prepare_rate_refusal(
            &mut transport,
            3,
            req(2, base + 59_999),
            "1 ms before 60,000 prepare boundary",
        )
        .await;

        fixture.freeze_clock(base + 60_000);
        let i2 = transport.prepare(4, req(2, base + 60_000)).await;
        assert_eq!(i2["type"], "prepared", "at exact 60,000 ms boundary: {i2}");
    }

    // Arm D: exact half-open 60,000 ms commit boundary
    {
        let (_oidc, _store, issuer, fixture, double, carrier, target) =
            delegated_double_carrier(1, 120_000).await;
        let mut transport = CommandTransport {
            carrier,
            socket: None,
        };
        let req = |id: u32, now: i64| prepare(&format!("{id:032x}"), now, &target);
        let base = now_epoch_secs() * 1000;

        fixture.freeze_clock(base);
        let i1 = transport.prepare(1, req(1, base)).await;
        assert_eq!(i1["type"], "prepared");

        fixture.freeze_clock(base + 1_000);
        let c1 = commit_and_settle_admitted(&mut transport, &double, 2, &i1).await;
        assert_eq!(c1["outcome"], "admitted", "{c1}");

        fixture.freeze_clock(base + 60_000);
        let i2 = transport.prepare(3, req(2, base + 60_000)).await;
        assert_eq!(i2["type"], "prepared");

        fixture.freeze_clock(base + 60_999);
        let c2_early = transport.commit(4, &i2).await;
        assert_eq!(c2_early["outcome"], "refused", "{c2_early}");
        assert_eq!(c2_early["code"], "budget_exceeded", "{c2_early}");
        assert!(!intent_is_consumed(&issuer, i2["intent"].as_str().unwrap()));

        fixture.freeze_clock(base + 61_000);
        let c2_ok = commit_and_settle_admitted(&mut transport, &double, 5, &i2).await;
        assert_eq!(c2_ok["outcome"], "admitted", "{c2_ok}");
    }
}

#[tokio::test]
async fn grant_rate_cell5_replays_are_uncharged_under_saturated_counters() {
    for websocket in [false, true] {
        let (_oidc, _store, issuer, fixture, double, carrier, target) =
            delegated_double_carrier(3, 120_000).await;
        let socket = if websocket {
            Some(carrier.ws().await)
        } else {
            None
        };
        let mut transport = CommandTransport { carrier, socket };
        let req = |id: u32, now: i64| prepare(&format!("{id:032x}"), now, &target);
        let base = now_epoch_secs() * 1000;

        fixture.freeze_clock(base);
        let i1 = transport.prepare(1, req(1, base)).await;
        assert_eq!(i1["type"], "prepared");

        let mut intents = vec![i1];
        for idx in 2..=4u32 {
            let t = base + 60_000 + i64::from(idx - 1);
            fixture.freeze_clock(t);
            let p = transport.prepare(idx, req(idx, t)).await;
            assert_eq!(p["type"], "prepared");
            intents.push(p);
        }

        let mut last_receipt = Value::Null;
        for (idx, offset) in [(0usize, 60_004), (1, 60_005), (2, 60_006)] {
            fixture.freeze_clock(base + offset);
            let c =
                commit_and_settle_admitted(&mut transport, &double, 10 + idx as u32, &intents[idx])
                    .await;
            assert_eq!(c["outcome"], "admitted", "{c}");
            last_receipt = c;
        }
        let expected_receipt_id = last_receipt["receipt_id"].as_str().unwrap().to_owned();
        let before_counts = counters(&issuer);
        let before_rows = command_rows_for_test(&issuer);
        let before_submitted = double.submitted.available_permits();

        // t = 60,008: replay I3's accepted prepare (same requested_at = base + 60_002) -> stored receipt with lookup: true
        fixture.freeze_clock(base + 60_008);
        let replay_p = transport.prepare(20, req(3, base + 60_002)).await;
        assert_eq!(replay_p["lookup"], true, "{replay_p}");
        assert_eq!(replay_p["receipt_id"], expected_receipt_id, "{replay_p}");
        assert_eq!(counters(&issuer), before_counts);
        assert_eq!(command_rows_for_test(&issuer), before_rows);
        assert_eq!(double.submitted.available_permits(), before_submitted);

        // t = 60,009: replay I3's accepted commit -> stored receipt with lookup: true
        fixture.freeze_clock(base + 60_009);
        let replay_c = transport.commit(21, &intents[2]).await;
        assert_eq!(replay_c["lookup"], true, "{replay_c}");
        assert_eq!(replay_c["receipt_id"], expected_receipt_id, "{replay_c}");
        assert_eq!(counters(&issuer), before_counts);
        assert_eq!(command_rows_for_test(&issuer), before_rows);
        assert_eq!(double.submitted.available_permits(), before_submitted);

        // t = 60,010: eligible fresh prepare I5 is still rate_limited
        fixture.freeze_clock(base + 60_010);
        assert_prepare_rate_refusal(
            &mut transport,
            22,
            req(5, base + 60_010),
            "fresh prepare after replays",
        )
        .await;

        // t = 60,011: eligible fresh commit I4 is still budget_exceeded and unconsumed
        fixture.freeze_clock(base + 60_011);
        let c4 = transport.commit(23, &intents[3]).await;
        assert_eq!(c4["outcome"], "refused", "{c4}");
        assert_eq!(c4["code"], "budget_exceeded", "{c4}");
        assert!(!intent_is_consumed(
            &issuer,
            intents[3]["intent"].as_str().unwrap()
        ));
    }
}

#[tokio::test]
async fn grant_rate_cell6_respects_principal_four_outstanding_cap() {
    let (_oidc, _store, _issuer, fixture, _double, carrier, target) =
        delegated_double_carrier(5, 60_000).await;
    let mut transport = CommandTransport {
        carrier,
        socket: None,
    };
    let req = |id: u32, now: i64| prepare(&format!("{id:032x}"), now, &target);
    let base = now_epoch_secs() * 1000;

    for k in 0..4u32 {
        let t = base + i64::from(k);
        fixture.freeze_clock(t);
        let p = transport.prepare(k + 1, req(k + 1, t)).await;
        assert_eq!(p["type"], "prepared");
    }
    fixture.freeze_clock(base + 4);
    assert_prepare_rate_refusal(
        &mut transport,
        5,
        req(5, base + 4),
        "5th prepare hits 4-outstanding cap while grant has 1 prepare left",
    )
    .await;
}

#[tokio::test]
async fn g2_machine_token_with_send_permission_executes_command_within_scope() {
    let oidc = Oidc::new_at(now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let settings = serde_json::from_value(json!({
        "public_origin": "https://collector.example",
        "issuer": oidc.issuer(),
        "client_id": "mc",
        "redirect_uri": "https://collector.example/login/callback",
        "native_client_id": "mc-native",
        "allowlist": ["alice@example.org"],
    }))
    .unwrap();
    let (issuer, commands) =
        super::tests::exact_command_transport_fixture_with_config(&oidc, &directory, settings)
            .await;
    let target_a = target();
    let mut target_b = target();
    target_b["node"] = json!("outside.node");
    target_b["endpoint"] = json!("claude-1@outside.node");
    let (browser, _, _) = transport_owner_records(&issuer, &oidc.issuer());
    let owner = browser.record.principal.clone();
    let at = now_epoch_secs() * 1_000;
    commands.freeze_clock(at);

    let read_only = issuer
        .authority
        .mint_machine(&owner, "ro", vec![Scope::Fleet], None, 2)
        .unwrap();
    let ro_carrier = Carrier::with_issued(issuer.clone(), read_only).await;
    let (status, denied) = ro_carrier
        .post("prepare", prepare(REQUEST_ID, at, &target_a))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");

    let scoped_send = issuer
        .authority
        .mint_machine_with_permissions(
            &owner,
            "sender",
            vec![Scope::Node {
                node: "fixture.node".into(),
            }],
            None,
            2,
            Some(vec![Permission::Send]),
        )
        .unwrap();
    commands.grant(&scoped_send.record.principal, target_a.clone());
    commands.grant(&scoped_send.record.principal, target_b.clone());
    let send_carrier = Carrier::with_issued(issuer.clone(), scoped_send).await;
    let (status_a, ok_a) = send_carrier
        .post("prepare", prepare(REQUEST_ID, at, &target_a))
        .await;
    assert_eq!(status_a, StatusCode::OK, "{ok_a}");
    assert_eq!(ok_a["type"], "prepared", "{ok_a}");
    let (status_b, denied_b) = send_carrier
        .post("prepare", prepare(STALE_ID, at, &target_b))
        .await;
    assert_eq!(status_b, StatusCode::NOT_FOUND, "{denied_b}");
}

#[tokio::test]
async fn g2_delegated_wildcards_and_rate_ceiling() {
    let oidc = Oidc::new_at(now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let settings = serde_json::from_value(json!({
        "public_origin": "https://collector.example",
        "issuer": oidc.issuer(),
        "client_id": "mc",
        "redirect_uri": "https://collector.example/login/callback",
        "native_client_id": "mc-native",
        "allowlist": ["alice@example.org"],
        "delegated_wildcards": true,
        "delegated_rate_ceiling": 8,
    }))
    .unwrap();
    let (issuer, commands) =
        super::tests::exact_command_transport_fixture_with_config(&oidc, &directory, settings)
            .await;
    let target_a = target();
    let mut target_b = target();
    target_b["node"] = json!("outside.node");
    target_b["endpoint"] = json!("claude-1@outside.node");
    let (browser, _, _) = transport_owner_records(&issuer, &oidc.issuer());
    let owner = browser.record.principal.clone();
    let at = now_epoch_secs() * 1_000;
    commands.freeze_clock(at);

    let bad_rate = DelegatedGrant {
        holder: "helper".into(),
        verbs: vec!["*".into()],
        targets: vec![GrantTarget {
            node: "fixture.node".into(),
            endpoint: "*".into(),
        }],
        presenter: None,
        expires_at: now_epoch_secs() + 300,
        rate: 9,
        read_scope: None,
        confirm_verbs: Vec::new(),
    };
    assert!(matches!(
        issuer.authority.mint_delegated(&owner, bad_rate),
        Err(AuthorityError::Invalid)
    ));

    let wild = DelegatedGrant {
        holder: "helper".into(),
        verbs: vec!["*".into()],
        targets: vec![GrantTarget {
            node: "fixture.node".into(),
            endpoint: "*".into(),
        }],
        presenter: None,
        expires_at: now_epoch_secs() + 300,
        rate: 8,
        read_scope: None,
        confirm_verbs: Vec::new(),
    };
    let mut independent_target = target_a.clone();
    independent_target["endpoint"] = json!("claude-2@fixture.node");
    independent_target["selector"]["session_id"] = json!("exec-beta");
    let independent = delegated(
        &issuer,
        &owner,
        grant("independent", &[&independent_target]),
    );
    commands.grant(&independent.record.principal, independent_target.clone());
    let independent = Carrier::with_issued(issuer.clone(), independent).await;
    let issued = delegated(&issuer, &owner, wild);
    let record_id = issued.record.record_id.clone();
    commands.grant(&issued.record.principal, target_a.clone());
    commands.grant(&issued.record.principal, target_b.clone());
    let carrier = Carrier::with_issued(issuer.clone(), issued).await;
    let (status_a, ok_a) = carrier
        .post("prepare", prepare(REQUEST_ID, at, &target_a))
        .await;
    assert_eq!(status_a, StatusCode::OK, "{ok_a}");
    assert_eq!(ok_a["type"], "prepared", "{ok_a}");
    let (status_b, denied_b) = carrier
        .post("prepare", prepare(STALE_ID, at, &target_b))
        .await;
    assert_eq!(status_b, StatusCode::NOT_FOUND, "{denied_b}");

    for rate in [9, 0] {
        {
            let state = issuer.authority.locked().unwrap();
            assert_eq!(
                state.conn.execute(
                    "UPDATE records SET record=json_set(record, '$.grants.grant.rate', ?1) WHERE id=?2",
                    rusqlite::params![rate, record_id],
                ).unwrap(),
                1
            );
        }
        issuer.authority.edit_fixture_record(&record_id, |record| {
            let Grants::Delegated { grant } = &mut record.grants else {
                panic!("expected delegated record");
            };
            grant.rate = rate;
        });
        let (status, denied) = carrier
            .post("prepare", prepare(STALE_ID, at, &target_a))
            .await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "persisted rate {rate}: {denied}"
        );
        no_receipt(&denied, "not_found_or_denied");
        let (status, denied) = carrier.post("commit", commit(&ok_a)).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "persisted rate {rate}: {denied}"
        );
        no_receipt(&denied, "not_found_or_denied");
    }
    assert_eq!(counters(&issuer), (1, 0, 0));
    let (status, unaffected) = independent
        .post("prepare", prepare(REQUEST_ID, at, &independent_target))
        .await;
    assert_eq!(status, StatusCode::OK, "{unaffected}");
    assert_eq!(unaffected["type"], "prepared");
}

#[tokio::test]
async fn g2_machine_without_observe_reads_zero_scope() {
    let oidc = Oidc::new_at(now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let (issuer, _commands) = exact_command_transport_fixture(&oidc, &directory).await;
    let (browser, _, _) = transport_owner_records(&issuer, &oidc.issuer());
    let send_only = issuer
        .authority
        .mint_machine_with_permissions(
            &browser.record.principal,
            "send-only",
            vec![Scope::Node {
                node: "fixture.node".into(),
            }],
            None,
            2,
            Some(vec![Permission::Send]),
        )
        .unwrap();
    assert!(super::transport::grants(&send_only.record).is_empty());
}

#[tokio::test]
async fn g2_delegated_wildcards_off_refuses_at_mint_and_use() {
    let oidc = Oidc::new_at(now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let (issuer, _commands) = exact_command_transport_fixture(&oidc, &directory).await;
    let (browser, _, _) = transport_owner_records(&issuer, &oidc.issuer());
    let owner = browser.record.principal.clone();

    for bad in [
        DelegatedGrant {
            holder: "wild-verb".into(),
            verbs: vec!["*".into()],
            targets: vec![GrantTarget {
                node: "fixture.node".into(),
                endpoint: "claude-1@fixture.node".into(),
            }],
            presenter: None,
            expires_at: now_epoch_secs() + 300,
            rate: 1,
            read_scope: None,
            confirm_verbs: Vec::new(),
        },
        DelegatedGrant {
            holder: "wild-endpoint".into(),
            verbs: vec!["send".into()],
            targets: vec![GrantTarget {
                node: "fixture.node".into(),
                endpoint: "*".into(),
            }],
            presenter: None,
            expires_at: now_epoch_secs() + 300,
            rate: 1,
            read_scope: None,
            confirm_verbs: Vec::new(),
        },
        DelegatedGrant {
            holder: "wild-node".into(),
            verbs: vec!["send".into()],
            targets: vec![GrantTarget {
                node: "*".into(),
                endpoint: "*".into(),
            }],
            presenter: None,
            expires_at: now_epoch_secs() + 300,
            rate: 1,
            read_scope: None,
            confirm_verbs: Vec::new(),
        },
    ] {
        assert!(matches!(
            issuer.authority.mint_delegated(&owner, bad),
            Err(AuthorityError::Invalid)
        ));
    }
}

#[tokio::test]
async fn g2_operate_and_send_are_distinct_permissions() {
    let oidc = Oidc::new_at(now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let (mut issuer, _commands) = exact_command_transport_fixture(&oidc, &directory).await;
    let (browser, _, _) = transport_owner_records(&issuer, &oidc.issuer());
    let owner = browser.record.principal.clone();
    Arc::get_mut(&mut issuer).unwrap().commands =
        super::command::Commands::configured(Some(super::executor_wire::ExecutorConfig {
            lifecycle_socket: directory.path().join("executor.sock"),
            node: "fixture.node".into(),
            observe: true,
            commands: vec!["dispatch".into()],
            poll_ms: 5000,
            approval_socket: None,
            approval_credential_file: None,
        }));
    issuer.observe_executor(&mut super::command::tests::attested_view());

    let send_only = issuer
        .authority
        .mint_machine_with_permissions(
            &owner,
            "m-send",
            vec![Scope::Fleet],
            None,
            2,
            Some(vec![Permission::Send]),
        )
        .unwrap();
    assert!(!issuer.commands.advertises_to(&send_only.record));

    let operate_only = issuer
        .authority
        .mint_machine_with_permissions(
            &owner,
            "m-operate",
            vec![Scope::Node {
                node: "fixture.node".into(),
            }],
            None,
            2,
            Some(vec![Permission::Operate]),
        )
        .unwrap();
    assert!(issuer.commands.advertises_to(&operate_only.record));
    assert!(operate_only
        .record
        .grants
        .allows_executor_node("fixture.node"));
    assert!(!operate_only
        .record
        .grants
        .allows_executor_node("outside.node"));

    let operator_record = super::authority::Record {
        grants: Grants::Granted {
            preset: Some(GrantPreset::Operator),
            permissions: GrantPreset::Operator.permissions(),
            scope: vec![Scope::Node {
                node: "fixture.node".into(),
            }],
            grant_name: "ops".into(),
        },
        ..browser.record.clone()
    };
    assert!(issuer.commands.advertises_to(&operator_record));
    assert!(operator_record.grants.allows_executor_node("fixture.node"));
    assert!(!operator_record.grants.allows_executor_node("outside.node"));

    let viewer_record = super::authority::Record {
        class: Class::Viewer,
        grants: Grants::Granted {
            preset: Some(GrantPreset::Viewer),
            permissions: GrantPreset::Viewer.permissions(),
            scope: vec![Scope::Fleet],
            grant_name: "view".into(),
        },
        ..browser.record
    };
    assert!(!issuer.commands.advertises_to(&viewer_record));
}

#[tokio::test]
async fn g2_delegated_wildcards_off_refuses_previously_minted_wildcard_at_use() {
    previously_minted_wildcard_refused_at_use("*").await;
}

/// A concrete endpoint passes the target check, so only the wildcard verb can refuse the use.
#[tokio::test]
async fn g2_delegated_wildcards_off_refuses_wildcard_verb_at_use_on_a_concrete_endpoint() {
    previously_minted_wildcard_refused_at_use("claude-1@fixture.node").await;
}

async fn previously_minted_wildcard_refused_at_use(endpoint: &str) {
    let oidc = Oidc::new_at(now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let on_settings = serde_json::from_value(json!({
        "public_origin": "https://collector.example",
        "issuer": oidc.issuer(),
        "client_id": "mc",
        "redirect_uri": "https://collector.example/login/callback",
        "native_client_id": "mc-native",
        "allowlist": ["alice@example.org"],
        "delegated_wildcards": true,
    }))
    .unwrap();
    let (issuer, commands) =
        super::tests::exact_command_transport_fixture_with_config(&oidc, &directory, on_settings)
            .await;
    let target_a = target();
    let (browser, _, _) = transport_owner_records(&issuer, &oidc.issuer());
    let at = now_epoch_secs() * 1_000;
    commands.freeze_clock(at);
    let wild = DelegatedGrant {
        holder: "helper".into(),
        verbs: vec!["*".into()],
        targets: vec![GrantTarget {
            node: "fixture.node".into(),
            endpoint: endpoint.into(),
        }],
        presenter: None,
        expires_at: now_epoch_secs() + 300,
        rate: 2,
        read_scope: None,
        confirm_verbs: Vec::new(),
    };
    let issued = delegated(&issuer, &browser.record.principal, wild);
    drop(commands);
    drop(issuer);

    let off_settings = serde_json::from_value(json!({
        "public_origin": "https://collector.example",
        "issuer": oidc.issuer(),
        "client_id": "mc",
        "redirect_uri": "https://collector.example/login/callback",
        "native_client_id": "mc-native",
        "allowlist": ["alice@example.org"],
        "delegated_wildcards": false,
    }))
    .unwrap();
    let (issuer, commands) =
        super::tests::exact_command_transport_fixture_with_config(&oidc, &directory, off_settings)
            .await;
    issuer.authority.allow_synthetic_for_test(&issued.handle);
    commands.freeze_clock(at);
    commands.grant(&issued.record.principal, target_a.clone());
    let carrier = Carrier::with_issued(issuer, issued).await;
    let (status, denied) = carrier
        .post("prepare", prepare(REQUEST_ID, at, &target_a))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{denied}");
}
