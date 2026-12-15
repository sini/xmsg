use super::*;
use ring::{
    rand::SystemRandom,
    signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING},
};
use serde_json::{json, Value};

pub(crate) const ISSUER: &str = "https://fixture.example/oidc";
const OTHER_ISSUER: &str = "https://other.example/oidc";
const ALIAS: &str = "fixture.example/oidc";
pub(crate) const NOW: i64 = 1800000000;

pub(crate) fn signing_key() -> EcdsaKeyPair {
    let random = SystemRandom::new();
    let document = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &random).unwrap();
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, document.as_ref(), &random).unwrap()
}

pub(crate) fn provider(issuer: &str, key: &EcdsaKeyPair) -> Provider {
    let public = key.public_key().as_ref();
    let jwks = serde_json::from_value(json!({"keys": [{
        "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": "fixture",
        "x": URL_SAFE_NO_PAD.encode(&public[1..33]),
        "y": URL_SAFE_NO_PAD.encode(&public[33..65])
    }]}))
    .unwrap();
    let metadata: CoreProviderMetadata = serde_json::from_value(json!({
        "issuer": issuer,
        "authorization_endpoint": "https://fixture.example/authorize",
        "token_endpoint": "https://fixture.example/token",
        "jwks_uri": "https://fixture.example/jwks",
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "scopes_supported": ["openid", "email", "offline_access"],
        "id_token_signing_alg_values_supported": ["ES256"],
    }))
    .unwrap();
    let config: Config = serde_json::from_value(json!({
        "issuer": issuer,
        "client_id": "web-client",
        "redirect_uri": "https://collector.example/login/callback",
        "accepted_iss": [ALIAS],
        "provider_auth_params": {"prompt": "consent"}
    }))
    .unwrap();
    Provider {
        redirect: RedirectUrl::new(config.redirect_uri.clone()).unwrap(),
        config,
        secret: None,
        offline: true,
        keys: Arc::new(Keys {
            metadata: RwLock::new(metadata.set_jwks(jwks)),
            attempted: Mutex::new(Attempts {
                periodic: Instant::now(),
                unknown_key: None,
            }),
            http: reqwest::Client::new(),
            interval: Duration::from_secs(3600),
        }),
        refresh_task: tokio::spawn(std::future::pending()),
    }
}

pub(crate) fn claims(issuer: &str) -> Value {
    json!({
        "iss": issuer, "sub": "owner-id", "aud": "web-client",
        "exp": NOW + 1, "iat": NOW, "nonce": "test-nonce",
        "email": "owner@example.test", "email_verified": true
    })
}

pub(crate) fn signed(header: Value, claims: Value, key: &EcdsaKeyPair) -> String {
    let encoded = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let signature = key.sign(&SystemRandom::new(), encoded.as_bytes()).unwrap();
    format!("{encoded}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()))
}

fn verify(provider: &Provider, token: &str) -> Result<VerifiedClaims, Error> {
    verify_with_groups(provider, token, None)
}

fn verify_with_groups(
    provider: &Provider,
    token: &str,
    groups_claim: Option<&str>,
) -> Result<VerifiedClaims, Error> {
    let token = SignedToken::parse(token)?;
    token
        .verify(
            &provider.keys.snapshot()?,
            &provider.config.signing_algorithms,
        )
        .map_err(|_| Error::Signature)?;
    provider
        .claims(token.payload, "test-nonce", NOW, groups_claim, None)
        .map(|(claims, _)| claims)
}

#[tokio::test]
async fn viewer_groups_come_from_the_verified_id_token() {
    let key = signing_key();
    let flow = provider(ISSUER, &key);
    let header = json!({"alg": "ES256", "kid": "fixture"});
    let mut token_claims = claims(ISSUER);
    token_claims["memberships"] = json!(["reviewers"]);
    let token = signed(header.clone(), token_claims.clone(), &key);
    assert!(verify(&flow, &token).unwrap().groups.is_empty());
    assert_eq!(
        verify_with_groups(&flow, &token, Some("memberships"))
            .unwrap()
            .groups,
        ["reviewers"]
    );
    assert!(verify_with_groups(&flow, &token, Some("groups"))
        .unwrap()
        .groups
        .is_empty());

    token_claims.as_object_mut().unwrap().remove("email");
    let group_only = signed(header.clone(), token_claims.clone(), &key);
    let verified = verify_with_groups(&flow, &group_only, Some("memberships")).unwrap();
    assert_eq!(verified.groups, ["reviewers"]);
    assert_eq!(verified.email, None);
    assert!(verify(&flow, &group_only).is_err());

    token_claims["memberships"] = json!(["reviewers", 42]);
    token_claims["email"] = json!("owner@example.test");
    let malformed = signed(header, token_claims, &key);
    assert!(verify_with_groups(&flow, &malformed, Some("memberships"))
        .unwrap()
        .groups
        .is_empty());

    let pending = flow.begin(Some("memberships".into())).unwrap();
    let url = reqwest::Url::parse(&pending.authorization_url).unwrap();
    assert!(url.query_pairs().any(|(key, value)| key == "scope"
        && value
            .split_ascii_whitespace()
            .any(|scope| scope == "groups")));
}

#[tokio::test]
async fn signed_viewer_and_general_group_claims_stay_independent() {
    use crate::enroll_oidc::signed_fixture::Fixture;

    const VIEWER_CLAIM: &str = "viewer_memberships";
    const GRANTS_CLAIM: &str = "grant_memberships";

    let fixture = Fixture::new_at(NOW).await;
    let config = serde_json::from_value(json!({
        "issuer": fixture.issuer(),
        "client_id": "web-client",
        "redirect_uri": "https://collector.example/login/callback",
    }))
    .unwrap();
    let provider = Provider::discover_with_client(
        config,
        "https://collector.example",
        false,
        fixture.http_client(),
    )
    .await
    .unwrap();
    let groups_scopes = |pending: &Pending| {
        reqwest::Url::parse(&pending.authorization_url)
            .unwrap()
            .query_pairs()
            .filter(|(key, _)| key == "scope")
            .map(|(_, value)| {
                value
                    .split_ascii_whitespace()
                    .filter(|scope| *scope == "groups")
                    .count()
            })
            .sum::<usize>()
    };
    assert_eq!(groups_scopes(&provider.begin(None).unwrap()), 0);

    for (viewer, grants, expected_viewer, expected_grants) in [
        (
            Some(json!(["reviewers"])),
            Some(json!(["operators"])),
            &["reviewers"][..],
            &["operators"][..],
        ),
        (
            Some(json!(["operators"])),
            None,
            &["operators"][..],
            &[][..],
        ),
        (
            None,
            Some(json!(["reviewers"])),
            &[][..],
            &["reviewers"][..],
        ),
        (
            Some(json!("reviewers")),
            Some(json!(["operators"])),
            &[][..],
            &["operators"][..],
        ),
        (
            Some(json!(["reviewers"])),
            Some(json!(["operators", 42])),
            &["reviewers"][..],
            &[][..],
        ),
    ] {
        let pending = provider
            .begin_with_grants(Some(VIEWER_CLAIM.into()), Some(GRANTS_CLAIM.into()))
            .unwrap();
        assert_eq!(groups_scopes(&pending), 1);
        let (code, state) = fixture.authorize(&pending.authorization_url);
        if let Some(viewer) = viewer {
            fixture.set_code_claim(&code, VIEWER_CLAIM, viewer);
        }
        if let Some(grants) = grants {
            fixture.set_code_claim(&code, GRANTS_CLAIM, grants);
        }
        let login = provider
            .exchange(pending, &code, &state, NOW)
            .await
            .unwrap();
        assert_eq!(login.claims.groups, expected_viewer);
        assert_eq!(login.groups_claim.as_deref(), Some(VIEWER_CLAIM));
        assert_eq!(login.grants_groups_claim.as_deref(), Some(GRANTS_CLAIM));
        assert_eq!(
            login.grants_groups, expected_grants,
            "signed general group claim did not match the configured key"
        );
    }

    let pending = provider
        .begin_with_grants(None, Some(GRANTS_CLAIM.into()))
        .unwrap();
    assert_eq!(groups_scopes(&pending), 1);
    let (code, state) = fixture.authorize(&pending.authorization_url);
    fixture.set_code_claim(&code, "email", serde_json::Value::Null);
    fixture.set_code_claim(&code, VIEWER_CLAIM, json!(["reviewers"]));
    fixture.set_code_claim(&code, GRANTS_CLAIM, json!(["operators"]));
    let login = provider
        .exchange(pending, &code, &state, NOW)
        .await
        .unwrap();
    assert_eq!(login.claims.email, None);
    assert!(login.claims.groups.is_empty());
    assert_eq!(login.grants_groups, ["operators"]);
}

#[tokio::test]
async fn token_checks_bind_original_signature_issuer_and_nonce() {
    let key = signing_key();
    let flow = provider(ISSUER, &key);
    let header = json!({"alg": "ES256", "kid": "fixture"});

    let sample = signed(header.clone(), claims(ISSUER), &key);
    assert_eq!(verify(&flow, &sample).unwrap().sub, "owner-id");
    let alias = signed(header.clone(), claims(ALIAS), &key);
    assert_eq!(verify(&flow, &alias).unwrap().iss, ALIAS);

    let mut narrowed = provider(ISSUER, &key);
    narrowed.config.signing_algorithms = vec![CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256];
    assert!(matches!(verify(&narrowed, &sample), Err(Error::Signature)));

    let second_flow = provider(OTHER_ISSUER, &key);
    let second_token = signed(header.clone(), claims(OTHER_ISSUER), &key);
    assert!(verify(&second_flow, &second_token).is_ok());
    assert!(matches!(verify(&flow, &second_token), Err(Error::Issuer)));

    for (issuer, claim, request_profile) in [
        (ISSUER, "preferred_username", true),
        (OTHER_ISSUER, "screen_name", false),
    ] {
        let mut flow = provider(issuer, &key);
        flow.config.actor_presentation.insert(
            issuer.into(),
            ActorPresentation {
                request_profile,
                display_claims: vec![claim.into()],
            },
        );
        let pending = flow.begin(None).unwrap();
        let url = reqwest::Url::parse(&pending.authorization_url).unwrap();
        let scopes = url.query_pairs().find(|(key, _)| key == "scope").unwrap().1;
        assert_eq!(
            scopes.split_whitespace().any(|scope| scope == "profile"),
            request_profile
        );
        for (name, expected) in [
            (None, None),
            (Some("Ada 团队"), Some("Ada 团队")),
            (Some("Ada\u{202e}"), None),
            (Some(" Ada\n "), None),
        ] {
            let mut payload = claims(issuer);
            payload["name"] = json!("Unselected claim");
            if let Some(name) = name {
                payload[claim] = json!(name);
            }
            let verified = verify(&flow, &signed(header.clone(), payload, &key)).unwrap();
            assert_eq!(
                (verified.iss.as_str(), verified.sub.as_str()),
                (issuer, "owner-id")
            );
            assert_eq!(verified.display_name.as_deref(), expected);
        }
    }

    let mut different_nonce = claims(ISSUER);
    different_nonce["nonce"] = json!("wrong-nonce");
    let replay = signed(header, different_nonce, &key);
    assert!(matches!(verify(&flow, &replay), Err(Error::Nonce)));
}

#[tokio::test]
async fn token_checks_refuse_unusable_claims_and_signing_profiles() {
    let key = signing_key();
    let flow = provider(ISSUER, &key);
    let header = json!({"alg": "ES256", "kid": "fixture"});
    for (field, value) in [
        ("aud", json!("wrong-client")),
        ("aud", json!(["web-client", "other-client"])),
        ("azp", json!("wrong-client")),
        ("sub", json!("")),
        ("sub", Value::Null),
        ("email_verified", json!(false)),
        ("email", Value::Null),
        ("exp", json!(NOW)),
        ("iat", json!(NOW + 61)),
        ("iat", json!(NOW - 61)),
    ] {
        let mut invalid = claims(ISSUER);
        invalid[field] = value;
        assert!(
            verify(&flow, &signed(header.clone(), invalid, &key)).is_err(),
            "accepted invalid {field}"
        );
    }
    for header in [
        json!({"alg":"none", "kid":"fixture"}),
        json!({"alg":"HS256", "kid":"fixture"}),
        json!({"alg":"ES256", "kid":"unknown"}),
        json!({"alg":"ES256", "kid":"fixture", "crit":["b64"], "b64":false}),
    ] {
        assert!(verify(&flow, &signed(header, claims(ISSUER), &key)).is_err());
    }

    let mismatched = signing_key();
    assert!(matches!(
        verify(&flow, &signed(header.clone(), claims(ISSUER), &mismatched)),
        Err(Error::Signature)
    ));

    let mut multi = claims(ISSUER);
    multi["aud"] = json!(["web-client", "other-client"]);
    multi["azp"] = json!("wrong-client");
    assert!(matches!(
        verify(&flow, &signed(header.clone(), multi.clone(), &key)),
        Err(Error::Audience)
    ));
    multi["azp"] = json!("web-client");
    assert!(verify(&flow, &signed(header, multi, &key)).is_ok());
}

#[tokio::test]
async fn authorization_request_binds_code_flow_and_offline_switch() {
    let key = signing_key();
    let mut flow = provider(ISSUER, &key);
    let pending = flow.begin(None).unwrap();
    let url = reqwest::Url::parse(&pending.authorization_url).unwrap();
    let query: BTreeMap<_, _> = url.query_pairs().collect();
    assert_eq!(query["response_type"], "code");
    assert_eq!(query["response_mode"], "query");
    assert_eq!(query["redirect_uri"], flow.config.redirect_uri);
    assert_eq!(query["state"], pending.state());
    assert_eq!(query["nonce"], pending.nonce.secret().as_str());
    assert_eq!(query["code_challenge_method"], "S256");
    assert_eq!(query["prompt"], "consent");
    assert!(query["scope"]
        .split_whitespace()
        .any(|s| s == "offline_access"));
    let challenge = PkceCodeChallenge::from_code_verifier_sha256(&pending.verifier);
    assert_eq!(query["code_challenge"], challenge.as_str());

    flow.offline = false;
    let pending = flow.begin(None).unwrap();
    let url = reqwest::Url::parse(&pending.authorization_url).unwrap();
    let query: BTreeMap<_, _> = url.query_pairs().collect();
    assert!(query["scope"]
        .split_whitespace()
        .all(|s| s != "offline_access"));
    assert!(!query.contains_key("prompt"));
}

#[tokio::test]
async fn https_discovery_exchange_and_refresh_use_the_fixture_provider() {
    use crate::enroll_oidc::signed_fixture::Fixture;

    let fixture = Fixture::new_at(NOW).await;
    let config = || {
        serde_json::from_value(json!({
            "issuer": fixture.issuer(),
            "accepted_iss": [ALIAS],
            "client_id": "web-client",
            "redirect_uri": "https://collector.example/login/callback",
        }))
        .unwrap()
    };

    fixture.set_discovery_claim("issuer", json!(OTHER_ISSUER));
    assert!(matches!(
        Provider::discover_with_client(
            config(),
            "https://collector.example",
            true,
            fixture.http_client(),
        )
        .await,
        Err(Error::Configuration)
    ));
    assert_eq!(
        fixture.request_paths(),
        ["/.well-known/openid-configuration"]
    );

    fixture.set_discovery_claim("issuer", json!(fixture.issuer()));
    fixture.set_discovery_claim(
        "scopes_supported",
        json!(["openid", "email", "offline_access"]),
    );
    let provider = Provider::discover_with_client(
        config(),
        "https://collector.example",
        true,
        fixture.http_client(),
    )
    .await
    .unwrap();
    let pending = provider.begin(None).unwrap();
    let url = reqwest::Url::parse(&pending.authorization_url).unwrap();
    let scopes = url.query_pairs().find(|(key, _)| key == "scope").unwrap().1;
    assert!(scopes.split_whitespace().all(|scope| scope != "profile"));
    let (code, _) = fixture.authorize(&pending.authorization_url);
    assert!(matches!(
        provider.exchange(pending, &code, "wrong-state", NOW).await,
        Err(Error::State)
    ));
    assert!(!fixture.request_paths().iter().any(|path| path == "/token"));

    let pending = provider.begin(None).unwrap();
    let (code, state) = fixture.authorize(&pending.authorization_url);
    fixture.set_code_claim(&code, "iss", json!(ALIAS));
    fixture.set_code_claim(&code, "preferred_username", Value::Null);
    let login = provider
        .exchange(pending, &code, &state, NOW)
        .await
        .unwrap();
    assert_eq!(login.claims.iss, ALIAS);
    assert_eq!(login.claims.sub, "fixture-sub");
    assert_eq!(login.claims.display_name, None);
    let refresh = login.refresh_token.unwrap();

    fixture.queue_refresh_reply(503, json!({"error":"invalid_grant"}));
    assert!(matches!(
        provider.refresh(&refresh).await,
        Err(RefreshError::Unavailable)
    ));
    let replacement = format!("fixture-rotated-{}", ulid::Ulid::new());
    fixture.queue_refresh_reply(
        200,
        json!({
            "access_token": "fixture-refresh-access",
            "token_type": "Bearer",
            "refresh_token": replacement
        }),
    );
    let rotated = provider.refresh(&refresh).await.unwrap().unwrap();
    assert!(rotated == replacement, "the refresh handle did not rotate");
    fixture.queue_refresh_reply(400, json!({"error":"invalid_grant"}));
    assert!(matches!(
        provider.refresh(&rotated).await,
        Err(RefreshError::InvalidGrant)
    ));
    assert_eq!(fixture.refresh_requests(), 3);
}
