//! N-6 for the community principal: a community record is refused on every owner-only route and
//! entitlement, with zero effects. Synthetic identities only.

use super::authority::Permission;
use super::tests::{config, issuer_with_config, login, send_to_issuer};
use super::*;
use crate::enroll_ca::VerifiedClaims;
use crate::enroll_oidc::signed_fixture::Fixture;
use std::collections::HashMap;

const PROVIDER: &str = "fixture";
const DIGEST: &str = "fixture-digest-1";
const NODE: &str = "fixture.node";

const ALL_PERMISSIONS: [Permission; 22] = [
    Permission::Observe,
    Permission::ObserveFull,
    Permission::History,
    Permission::ExecutorObserve,
    Permission::LiveView,
    Permission::Transcript,
    Permission::ObserveTranscript,
    Permission::TerminalView,
    Permission::TerminalInput,
    Permission::Dispatch,
    Permission::LaunchUnsafe,
    Permission::Send,
    Permission::Operate,
    Permission::Steer,
    Permission::Interrupt,
    Permission::Resume,
    Permission::Stop,
    Permission::RetiredDecide,
    Permission::Approve,
    Permission::Device,
    Permission::DeclineHeld,
    Permission::Admin,
];

/// Fails to compile when a permission is added, so `ALL_PERMISSIONS` cannot fall behind.
#[allow(dead_code)]
fn listed(permission: Permission) {
    match permission {
        Permission::Observe
        | Permission::ObserveFull
        | Permission::History
        | Permission::ExecutorObserve
        | Permission::LiveView
        | Permission::Transcript
        | Permission::ObserveTranscript
        | Permission::TerminalView
        | Permission::TerminalInput
        | Permission::Dispatch
        | Permission::LaunchUnsafe
        | Permission::Send
        | Permission::Operate
        | Permission::Steer
        | Permission::Interrupt
        | Permission::Resume
        | Permission::Stop
        | Permission::RetiredDecide
        | Permission::Approve
        | Permission::Device
        | Permission::DeclineHeld
        | Permission::Admin => {}
    }
}

fn cookie_headers(cookie: &str, origin: bool) -> header::HeaderMap {
    let mut headers = header::HeaderMap::new();
    headers.insert(header::COOKIE, cookie.parse().unwrap());
    if origin {
        headers.insert(header::ORIGIN, "https://collector.example".parse().unwrap());
    }
    headers
}

#[tokio::test]
async fn n6_community_record_is_refused_on_every_owner_only_route() {
    let oidc = Fixture::new_at(now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let mut settings = config(&oidc.issuer());
    settings.community.enable = true;
    let issuer = issuer_with_config(&oidc, &directory, false, settings).await;
    issuer
        .authority
        .apply_community_providers(HashMap::from([(PROVIDER.into(), DIGEST.into())]))
        .unwrap();
    let claims = VerifiedClaims {
        provider: "https://community.fixture.test".into(),
        iss: "https://community.fixture.test".into(),
        sub: "member".into(),
        email: Some("alice@example.org".into()),
        email_verified: true,
        hd: None,
        groups: Vec::new(),
        display_name: None,
        preferred_username: None,
    };
    let issued = issuer
        .authority
        .login_community(PROVIDER, DIGEST, &claims)
        .unwrap();
    let record = issued.record.clone();
    let cookie = format!("{SESSION_COOKIE}={}", issued.handle);

    // Entitlements: no permission, scope, device, executor, transcript, live or pane.
    for permission in ALL_PERMISSIONS {
        assert!(!record.grants.has_permission(permission), "{permission:?}");
    }
    assert!(transport::grants(&record).is_empty());
    assert!(record.grants.is_coarse_projection(record.class));
    assert!(!record.grants.allows_device());
    assert!(!record.grants.allows_executor_node(NODE));
    assert!(!record.grants.allows_transcript_node(NODE));
    assert!(!live_view::entitled(&record));
    assert!(!harness_transcript::entitled(&record, NODE));
    assert!(pane_view::configured(&issuer, &record).is_none());
    assert!(!command::Commands::unsafe_launch_entitled(&record, NODE));
    for verb in [
        "dispatch",
        "send",
        "steer",
        "interrupt",
        "resume",
        "stop",
        "approve",
    ] {
        assert!(
            !issuer
                .commands
                .executor_command_allowed(&record, verb, NODE),
            "{verb}"
        );
    }
    assert!(issuer
        .authority
        .locked()
        .unwrap()
        .command_record(&record.record_id)
        .is_err());
    assert!(issuer.authority.issue_native(&record.record_id).is_err());
    assert!(issuer
        .authority
        .mint_machine(
            &record.principal,
            "m",
            vec![authority::Scope::Fleet],
            None,
            1
        )
        .is_err());

    // Transport admission: only the socket upgrade admits it, and that carries no scope.
    for (name, route) in [
        ("snapshot", admission::Route::Snapshot),
        ("stream", admission::Route::Stream),
        ("command", admission::Route::Command),
    ] {
        assert!(
            admission::authenticate(&issuer, route, &cookie_headers(&cookie, true))
                .await
                .is_err(),
            "{name}"
        );
    }
    let mut bearer = header::HeaderMap::new();
    bearer.insert(
        header::AUTHORIZATION,
        format!("Bearer {}", issued.handle).parse().unwrap(),
    );
    for route in [admission::Route::Snapshot, admission::Route::Command] {
        assert!(admission::authenticate(&issuer, route, &bearer)
            .await
            .is_err());
    }
    let upgraded = admission::authenticate(
        &issuer,
        admission::Route::Upgrade,
        &cookie_headers(&cookie, true),
    )
    .await
    .expect("positive control: the socket upgrade admits the cookie");
    assert_eq!(upgraded.class, authority::Class::Community);

    // Owner POSTs (device approval and every owner form) require a browser-class record.
    assert_eq!(
        issuer.browser(&cookie_headers(&cookie, false)).await.err(),
        Some(StatusCode::FORBIDDEN)
    );
    let body = format!(
        "csrf={}&action=review&user_code=ABCD1234",
        csrf(&issued.handle)
    );
    for (method, path) in [
        (Method::GET, "/device"),
        (Method::POST, "/device"),
        (Method::POST, "/public-override"),
        (Method::POST, "/oauth/device_authorization"),
        (Method::POST, "/oauth/token"),
    ] {
        let (status, _, _) = send_to_issuer(
            &issuer,
            None,
            method.clone(),
            path,
            vec![
                ("cookie", &cookie),
                ("origin", "https://collector.example"),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            body.as_bytes(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}");
    }
    assert_eq!(issuer.devices.review_counts(), (0, 0));
    let classes: Vec<_> = issuer
        .authority
        .list()
        .unwrap()
        .into_iter()
        .map(|record| record.class)
        .collect();
    assert_eq!(classes, [authority::Class::Community], "zero effects");

    // `GET /` admits the cookie to the empty viewer shell (no scope, no snapshot). A change to
    // what this shell carries must be deliberate, so the exact bytes are pinned here.
    let (status, _, page) = send_to_issuer(
        &issuer,
        None,
        Method::GET,
        "/",
        vec![("cookie", &cookie), ("sec-fetch-site", "same-origin")],
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        page,
        web_shell::authenticated_shell_for_viewer(&csrf(&issued.handle), None)
    );
    // `POST /logout` admits the cookie only to end its own record.
    let (status, _, _) = send_to_issuer(
        &issuer,
        None,
        Method::POST,
        "/logout",
        vec![
            ("cookie", &cookie),
            ("origin", "https://collector.example"),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        format!("csrf={}", csrf(&issued.handle)).as_bytes(),
    )
    .await;
    assert!(status.is_redirection(), "{status}");
    assert!(issuer
        .authority
        .admit(&issued.handle, authority::Carrier::Cookie)
        .is_err());

    // The owner path is unchanged beside it.
    assert_eq!(login(&issuer, &oidc).await.status(), StatusCode::OK);
}

/// S2 (public observer): with a send submitter configured, the hello `send` capability and the
/// command carrier still go only to records that may send; a community record gets neither.
#[tokio::test]
async fn s2_community_record_is_never_offered_send() {
    let oidc = Fixture::new_at(now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let mut settings = config(&oidc.issuer());
    settings.community.enable = true;
    settings.send = Some(send::SendConfig::HttpSocket(
        directory.path().join("http.sock"),
    ));
    let issuer = issuer_with_config(&oidc, &directory, false, settings).await;
    issuer
        .authority
        .apply_community_providers(HashMap::from([(PROVIDER.into(), DIGEST.into())]))
        .unwrap();
    let claims = VerifiedClaims {
        provider: "https://community.fixture.test".into(),
        iss: "https://community.fixture.test".into(),
        sub: "member".into(),
        email: Some("alice@example.org".into()),
        email_verified: true,
        hd: None,
        groups: Vec::new(),
        display_name: None,
        preferred_username: None,
    };
    let community = issuer
        .authority
        .login_community(PROVIDER, DIGEST, &claims)
        .unwrap()
        .record;
    let (owner, _, _) = tests::transport_owner_records(&issuer, &oidc.issuer());
    assert!(
        issuer.advertises_send(&owner.record),
        "positive control: the owner is offered send"
    );
    assert!(issuer.advertises_commands(&owner.record));
    assert!(!issuer.advertises_send(&community));
    assert!(!issuer.advertises_commands(&community));
}
