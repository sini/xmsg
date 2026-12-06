//! A-4 on the wire: revoking a community identity closes its open socket with 4403 within the
//! revocation SLO, and the same cookie cannot reconnect. Synthetic identities only.

use super::viewer_tests::{connect, hello};
use super::*;
use crate::enroll_ca::VerifiedClaims;
use crate::enroll_oidc::signed_fixture::Fixture as Oidc;
use crate::mission_control::{tests, SESSION_COOKIE};
use crate::observe_collector::tests::Fixture;
use std::collections::HashMap;

#[tokio::test]
async fn a4_community_revocation_closes_the_socket_with_4403() {
    let oidc = Oidc::new_at(crate::storage::now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let mut settings = tests::config(&oidc.issuer());
    settings.community.enable = true;
    let issuer = tests::issuer_with_config(&oidc, &directory, false, settings).await;
    issuer
        .authority
        .apply_community_providers(HashMap::from([("fixture".into(), "digest-1".into())]))
        .unwrap();
    let claims = VerifiedClaims {
        provider: "https://community.fixture.test".into(),
        iss: "https://community.fixture.test".into(),
        sub: "member".into(),
        email: None,
        email_verified: false,
        hd: None,
        groups: Vec::new(),
        preferred_username: None,
    };
    let issued = issuer
        .authority
        .login_community("fixture", "digest-1", &claims)
        .unwrap();
    let cookie = format!("{SESSION_COOKIE}={}", issued.handle);
    let fixture = Fixture::command_fixture(issuer.clone()).await;
    let mut socket = connect(&fixture, &cookie).await.unwrap();
    hello(&mut socket).await;

    issuer
        .authority
        .community_revoke("fixture", "https://community.fixture.test", "member")
        .unwrap();
    let close = tokio::time::timeout(
        Duration::from_millis(issuer.config.revocation_slo_ms),
        async {
            loop {
                match socket.next().await.unwrap().unwrap() {
                    Message::Close(Some(close)) => break close,
                    Message::Text(_) | Message::Ping(_) => {}
                    other => panic!("unexpected frame during revocation: {other:?}"),
                }
            }
        },
    )
    .await
    .expect("the socket must close within the revocation SLO");
    assert_eq!(u16::from(close.code), 4403);
    assert!(matches!(
        connect(&fixture, &cookie).await,
        Err(Error::Http(response)) if response.status() == StatusCode::UNAUTHORIZED
    ));
}
