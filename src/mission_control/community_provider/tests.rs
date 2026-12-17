//! Community provider oracle cells (O-1, O-2, O-4, O-5, O-6, O-8, O-9, O-10, O-11, O-12, G-1,
//! G-2, G-5, G-6) against mock OIDC issuers. Synthetic keys, tokens and identities only.

use super::*;
use crate::enroll_oidc::signed_fixture::Fixture as Oidc;
use crate::mission_control::authority::{AuthorityError, Carrier, Grants};
use crate::mission_control::tests::{
    config, issuer_with_config, login as owner_login, send_to_issuer,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Value};
use tempfile::TempDir;

const ORIGIN: &str = "https://collector.example";

pub(crate) fn entry_json(id: &str, issuer: &str) -> Value {
    json!({
        "id": id, "kind": "oidc", "label": format!("Sign in with {id}"),
        "mints": ["community"], "issuer": issuer, "client_id": format!("{id}-client"),
        "redirect_uri": format!("{ORIGIN}/community/{id}/callback"),
    })
}

fn settings(owner_issuer: &str, entries: Vec<Value>) -> Config {
    let mut settings = config(owner_issuer);
    settings.community.enable = true;
    settings.community_providers = serde_json::from_value(Value::Array(entries)).unwrap();
    settings
}

async fn discover_with(settings: &Config, fixtures: &[&Oidc]) -> Vec<Entry> {
    let mut entries = Vec::new();
    for (entry, fixture) in settings.community_providers.iter().zip(fixtures) {
        entries.push(
            Entry::discover(settings, entry, Some(fixture.http_client()))
                .await
                .unwrap(),
        );
    }
    entries
}

pub(crate) struct Harness {
    pub issuer: Arc<Issuer>,
    pub owner: Oidc,
    pub a: Oidc,
    pub b: Oidc,
    directory: TempDir,
}

impl Harness {
    /// Rebuilds the provider list from `entries` (paired with `fixtures`) and applies it.
    pub(crate) async fn replace(&self, entries: Vec<Value>, fixtures: &[&Oidc]) {
        let mut settings = settings(&self.owner.issuer(), entries);
        settings.validate().unwrap();
        settings.community = self.issuer.config.community.clone();
        let entries = discover_with(&settings, fixtures).await;
        self.issuer.replace_community_providers(entries).unwrap();
    }
}

/// An issuer with the owner on one mock issuer and community entries `a` and `b` on two more.
pub(crate) async fn harness(change: impl FnOnce(&mut Config)) -> Harness {
    let now = now_epoch_secs();
    let (owner, a, b) = (
        Oidc::new_at(now).await,
        Oidc::new_at(now).await,
        Oidc::new_at(now).await,
    );
    let mut settings = settings(
        &owner.issuer(),
        vec![entry_json("a", &a.issuer()), entry_json("b", &b.issuer())],
    );
    change(&mut settings);
    settings.validate().unwrap();
    let entries = discover_with(&settings, &[&a, &b]).await;
    let directory = tempfile::tempdir().unwrap();
    let issuer = issuer_with_config(&owner, &directory, false, settings).await;
    issuer.replace_community_providers(entries).unwrap();
    Harness {
        issuer,
        owner,
        a,
        b,
        directory,
    }
}

fn cookie_value(headers: &header::HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find_map(|line| {
            let (key, value) = line.split(';').next()?.split_once('=')?;
            (key == name && !value.is_empty()).then(|| value.to_owned())
        })
}

fn query_param(url: &str, name: &str) -> Option<String> {
    reqwest::Url::parse(url)
        .unwrap()
        .query_pairs()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

fn encode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

pub(crate) struct Begun {
    pub location: String,
    pub cookie: String,
}

pub(crate) async fn begin(issuer: &Arc<Issuer>, id: &str, headers: Vec<(&str, &str)>) -> Begun {
    let (status, headers, _) = send_to_issuer(
        issuer,
        None,
        Method::GET,
        &format!("/community/{id}/login"),
        headers,
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER, "community login {id}");
    Begun {
        location: headers[header::LOCATION].to_str().unwrap().to_owned(),
        cookie: cookie_value(&headers, COMMUNITY_FLOW_COOKIE).unwrap(),
    }
}

/// The callback's status, the minted session handle (from the handoff cookie) and body.
pub(crate) async fn callback(
    issuer: &Arc<Issuer>,
    id: &str,
    query: &str,
    cookie: Option<&str>,
) -> (StatusCode, Option<String>, String) {
    let cookie = cookie.map(|value| format!("{COMMUNITY_FLOW_COOKIE}={value}"));
    let headers = cookie
        .as_deref()
        .map(|value| vec![("cookie", value)])
        .unwrap_or_default();
    let (status, headers, body) = send_to_issuer(
        issuer,
        None,
        Method::GET,
        &format!("/community/{id}/callback?{query}"),
        headers,
        b"",
    )
    .await;
    // The handoff carries the session handle until `/login/finish` (see the P4 cell).
    (status, cookie_value(&headers, HANDOFF_COOKIE), body)
}

/// A full sign-in at `id`, with `claims` overriding the mock ID token's.
pub(crate) async fn sign_in(
    issuer: &Arc<Issuer>,
    id: &str,
    fixture: &Oidc,
    claims: &[(&str, Value)],
) -> (StatusCode, Option<String>) {
    let begun = begin(issuer, id, Vec::new()).await;
    let (code, state) = fixture.authorize(&begun.location);
    for (claim, value) in claims {
        fixture.set_code_claim(&code, claim, value.clone());
    }
    let (status, handle, _) = callback(
        issuer,
        id,
        &format!("code={code}&state={state}"),
        Some(&begun.cookie),
    )
    .await;
    (status, handle)
}

/// The community callback's bridge page carries the authorization code in its URL, so it must keep
/// `referrer-policy: no-referrer` exactly as the owner callback does.
#[tokio::test]
async fn community_callback_bridge_sends_no_referrer() {
    let harness = harness(|_| {}).await;
    let begun = begin(&harness.issuer, "a", Vec::new()).await;
    let (code, state) = harness.a.authorize(&begun.location);
    let cookie = format!("{COMMUNITY_FLOW_COOKIE}={}", begun.cookie);
    let (status, headers, _) = send_to_issuer(
        &harness.issuer,
        None,
        Method::GET,
        &format!("/community/a/callback?code={code}&state={state}"),
        vec![("cookie", cookie.as_str())],
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["referrer-policy"], "no-referrer");
}

fn admitted_record(issuer: &Issuer, handle: &str) -> Option<Record> {
    issuer.authority.admit(handle, Carrier::Cookie).ok()
}

fn audits(issuer: &Issuer, action: &str) -> usize {
    issuer
        .authority
        .audit_records()
        .unwrap()
        .iter()
        .filter(|entry| entry.action == action)
        .count()
}

/// O-1: an entry minting anything but `community` is refused at startup, and a community token
/// whose email is on the owner allowlist and whose `sub` equals the owner's yields community only.
#[tokio::test]
async fn o1_an_entry_mints_community_only_and_never_reaches_the_owner() {
    for mints in [json!(["owner"]), json!(["community", "owner"]), json!([])] {
        let mut entry = entry_json("a", "https://community-a.example");
        entry["mints"] = mints.clone();
        let error = match settings("https://kanidm.example", vec![entry]).validate() {
            Ok(()) => panic!("o1-mints: startup accepted mints {mints}"),
            Err(error) => error.to_string(),
        };
        assert!(
            error.contains("[\"a\"]") && error.contains("mints must be exactly"),
            "o1-mints {mints}: {error}"
        );
    }

    let harness = harness(|_| {}).await;
    let owner = owner_login(&harness.issuer, &harness.owner).await;
    let owner_handle = cookie_value(owner.headers(), SESSION_COOKIE).unwrap();
    let owner_record = admitted_record(&harness.issuer, &owner_handle).unwrap();
    assert_eq!(
        (owner_record.class, &owner_record.grants),
        (Class::Browser, &Grants::Owner),
        "owner control"
    );
    // The mock issues email alice@example.org (allowlisted) and the owner's `sub` by default.
    let (status, handle) = sign_in(&harness.issuer, "a", &harness.a, &[]).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "o1-community-only: the community sign-in"
    );
    let record = admitted_record(&harness.issuer, &handle.unwrap()).unwrap();
    assert_eq!(
        (record.class, &record.grants),
        (Class::Community, &Grants::Community),
        "o1-community-only: an allowlisted community token must stay community"
    );
    assert_ne!(record.principal, owner_record.principal);
}

/// O-2: the same verified email through two issuers is two principals, revoked independently.
#[tokio::test]
async fn o2_one_email_through_two_issuers_is_two_principals() {
    let harness = harness(|_| {}).await;
    let shared = |sub: &str| {
        vec![
            ("email", json!("shared@example.org")),
            ("email_verified", json!(true)),
            ("sub", json!(sub)),
        ]
    };
    let (_, a) = sign_in(&harness.issuer, "a", &harness.a, &shared("sub-a")).await;
    let (_, b) = sign_in(&harness.issuer, "b", &harness.b, &shared("sub-b")).await;
    let (a, b) = (a.unwrap(), b.unwrap());
    let record = |handle: &str| {
        admitted_record(&harness.issuer, handle)
            .expect("o2-two-principals: each issuer's identity keeps its own admitted record")
    };
    let (record_a, record_b) = (record(&a), record(&b));
    assert_ne!(
        record_a.principal, record_b.principal,
        "o2-two-principals: one email through two issuers must be two principals"
    );
    harness
        .issuer
        .authority
        .community_revoke("a", &harness.a.issuer(), "sub-a")
        .unwrap();
    assert!(admitted_record(&harness.issuer, &a).is_none());
    assert!(
        admitted_record(&harness.issuer, &b).is_some(),
        "o2-independent: revoking one issuer's identity must leave the other"
    );
}

/// O-4: a code, `iss` or ID token from one issuer is refused on another's callback.
#[tokio::test]
async fn o4_issuer_mix_up_is_refused() {
    let harness = harness(|_| {}).await;
    let issuer = &harness.issuer;

    // A's code and state on B's callback path.
    let begun = begin(issuer, "a", Vec::new()).await;
    let (code, state) = harness.a.authorize(&begun.location);
    let (status, handle, _) = callback(
        issuer,
        "b",
        &format!("code={code}&state={state}"),
        Some(&begun.cookie),
    )
    .await;
    assert!(
        status == StatusCode::UNAUTHORIZED && handle.is_none(),
        "o4-path: a flow begun at a must not complete on b's callback ({status})"
    );

    // An RFC 9207 `iss` naming A on B's callback; B's own `iss` is the control.
    for (iss, expected) in [
        (harness.a.issuer(), StatusCode::UNAUTHORIZED),
        (harness.b.issuer(), StatusCode::OK),
    ] {
        let begun = begin(issuer, "b", Vec::new()).await;
        let (code, state) = harness.b.authorize(&begun.location);
        let (status, _, _) = callback(
            issuer,
            "b",
            &format!("code={code}&state={state}&iss={}", encode(&iss)),
            Some(&begun.cookie),
        )
        .await;
        assert_eq!(status, expected, "o4-iss-param: iss={iss}");
    }

    // An ID token carrying A's `iss` or A's `aud`, delivered by B.
    for (claim, value, label) in [
        ("iss", json!(harness.a.issuer()), "o4-token-iss"),
        ("aud", json!("a-client"), "o4-token-aud"),
    ] {
        let (status, handle) = sign_in(issuer, "b", &harness.b, &[(claim, value)]).await;
        assert!(
            status == StatusCode::UNAUTHORIZED && handle.is_none(),
            "{label}: B's callback must refuse a token naming A ({status})"
        );
    }
}

/// O-5: filters narrow who is admitted, and each refusal is audited.
#[tokio::test]
async fn o5_admission_filters_narrow_and_audit() {
    let harness = harness(|settings| {
        settings.community_providers[0].admit.email_domains = vec!["example.org".into()];
        settings.community_providers[1].admit.claim = Some(ClaimFilter {
            name: "tier".into(),
            values: vec!["member".into()],
        });
    })
    .await;
    let issuer = &harness.issuer;
    let scope_a = query_param(&begin(issuer, "a", Vec::new()).await.location, "scope");
    let scope_b = query_param(&begin(issuer, "b", Vec::new()).await.location, "scope");
    assert_eq!(scope_a.as_deref(), Some("openid email"));
    assert_eq!(scope_b.as_deref(), Some("openid"));

    let refused = |before: usize| audits(issuer, "community_admit_refused") - before;
    let before = audits(issuer, "community_admit_refused");
    let (status, _) = sign_in(
        issuer,
        "a",
        &harness.a,
        &[
            ("email", json!("bob@example.org")),
            ("email_verified", json!(false)),
        ],
    )
    .await;
    assert_eq!(
        (status, refused(before)),
        (StatusCode::UNAUTHORIZED, 1),
        "o5-email-verified: an unverified email must not pass email_domains"
    );
    let (status, _) = sign_in(issuer, "a", &harness.a, &[("email", json!("x@other.org"))]).await;
    assert_eq!(
        (status, refused(before)),
        (StatusCode::UNAUTHORIZED, 2),
        "o5-email-domain"
    );
    let (status, _) = sign_in(issuer, "a", &harness.a, &[]).await;
    assert_eq!(status, StatusCode::OK, "verified example.org control");

    let before = audits(issuer, "community_admit_refused");
    for (value, label) in [(Value::Null, "missing"), (json!("guest"), "unlisted")] {
        let (status, _) = sign_in(issuer, "b", &harness.b, &[("tier", value)]).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "o5-claim: a {label} claim must be refused"
        );
    }
    assert_eq!(refused(before), 2, "o5-claim: audited");
    for value in [json!("member"), json!(["guest", "member"])] {
        let (status, _) = sign_in(issuer, "b", &harness.b, &[("tier", value)]).await;
        assert_eq!(status, StatusCode::OK, "listed claim control");
    }
}

type Change = Box<dyn Fn(&mut Vec<Value>)>;

/// O-6, O-10, O-12 and the rest of startup validation: each refusal names the entry and rule.
#[test]
fn o6_o10_o12_startup_refuses_each_invalid_entry() {
    let base = || {
        vec![
            entry_json("a", "https://community-a.example"),
            entry_json("b", "https://community-b.example"),
        ]
    };
    let build = |entries: Vec<Value>| {
        let mut settings = config("https://kanidm.example");
        settings.accepted_iss = vec!["https://kanidm-alias.example".into()];
        settings.community.enable = true;
        settings.community_providers = serde_json::from_value(Value::Array(entries)).unwrap();
        settings
    };
    build(base())
        .validate()
        .expect("the valid list is the control");
    let oauth2 = |entry: &mut Value| {
        entry["kind"] = json!("oauth2");
        entry["preset"] = json!("github");
    };
    let cases: Vec<(&str, &str, &str, Change)> = vec![
        (
            "o6-duplicate-id",
            "a",
            "duplicate id",
            Box::new(|e| e[1]["id"] = json!("a")),
        ),
        (
            "o6-bad-id",
            "B!",
            "id must match",
            Box::new(|e| e[1]["id"] = json!("B!")),
        ),
        (
            "o6-owner-issuer",
            "a",
            "issuer equals the owner issuer",
            Box::new(|e| e[0]["issuer"] = json!("https://kanidm.example")),
        ),
        (
            "o6-owner-accepted-iss",
            "a",
            "issuer equals the owner issuer",
            Box::new(|e| e[0]["accepted_iss"] = json!(["https://kanidm-alias.example"])),
        ),
        (
            "o6-issuer-duplicate",
            "b",
            "issuer duplicates another entry",
            Box::new(|e| e[1]["issuer"] = json!("https://community-a.example")),
        ),
        (
            "o6-unknown-kind",
            "a",
            "unknown kind",
            Box::new(|e| e[0]["kind"] = json!("saml")),
        ),
        (
            "o6-unknown-preset",
            "a",
            "unknown preset",
            Box::new(|e| {
                e[0]["kind"] = json!("oauth2");
                e[0]["preset"] = json!("gitlab");
            }),
        ),
        (
            "o6-preset-on-oidc",
            "a",
            "unknown preset",
            Box::new(|e| e[0]["preset"] = json!("github")),
        ),
        (
            "o6-http-issuer",
            "a",
            "issuer must be an https URL",
            Box::new(|e| e[0]["issuer"] = json!("http://community-a.example")),
        ),
        (
            "o10-query",
            "a",
            "carries a query or fragment",
            Box::new(|e| {
                e[0]["redirect_uri"] = json!(format!("{ORIGIN}/community/a/callback?x=1"))
            }),
        ),
        (
            "o10-fragment",
            "a",
            "carries a query or fragment",
            Box::new(|e| e[0]["redirect_uri"] = json!(format!("{ORIGIN}/community/a/callback#x"))),
        ),
        (
            "o10-origin",
            "a",
            "origin is not public_origin",
            Box::new(|e| {
                e[0]["redirect_uri"] = json!("https://elsewhere.example/community/a/callback")
            }),
        ),
        (
            "o10-http-origin",
            "a",
            "origin is not public_origin",
            Box::new(|e| {
                e[0]["redirect_uri"] = json!("http://collector.example/community/a/callback")
            }),
        ),
        (
            "o10-owner-callback",
            "a",
            "equals the owner callback",
            Box::new(|e| e[0]["redirect_uri"] = json!(format!("{ORIGIN}/login/callback"))),
        ),
        (
            "o10-duplicate",
            "b",
            "duplicates another entry's",
            Box::new(|e| e[1]["redirect_uri"] = json!(format!("{ORIGIN}/community/a/callback"))),
        ),
        (
            "o10-path",
            "a",
            "path is not /community/<id>/callback",
            Box::new(|e| e[0]["redirect_uri"] = json!(format!("{ORIGIN}/community/a/cb"))),
        ),
        (
            "o10-exact",
            "a",
            "is not exactly",
            Box::new(|e| {
                e[0]["redirect_uri"] = json!("https://user@collector.example/community/a/callback")
            }),
        ),
        (
            "o12-orgs-on-oidc",
            "a",
            "admit.orgs needs the github preset",
            Box::new(|e| e[0]["admit"] = json!({"orgs": [9001]})),
        ),
        (
            "o12-claim-on-oauth2",
            "a",
            "admit.claim needs kind oidc",
            Box::new(move |e| {
                oauth2(&mut e[0]);
                e[0]["admit"] = json!({"claim": {"name": "tier", "values": ["member"]}});
            }),
        ),
        (
            "o12-email-domains-on-github",
            "a",
            "admit.email_domains needs a verified-email",
            Box::new(move |e| {
                oauth2(&mut e[0]);
                e[0]["admit"] = json!({"email_domains": ["example.org"]});
            }),
        ),
        (
            "o12-github-pkce-false",
            "a",
            "pkce: false is refused",
            Box::new(move |e| {
                oauth2(&mut e[0]);
                e[0]["pkce"] = json!(false);
            }),
        ),
        (
            "o12-generic-oauth2",
            "a",
            "generic oauth2 entries are not admitted",
            Box::new(|e| e[0]["kind"] = json!("oauth2")),
        ),
        (
            "u1o-github-endpoint-override",
            "a",
            "github preset fixes issuer",
            Box::new(move |e| oauth2(&mut e[0])),
        ),
        (
            "scopes-offline-access",
            "a",
            "never offline_access",
            Box::new(|e| e[0]["scopes"] = json!(["openid", "offline_access"])),
        ),
        (
            "scopes-no-openid",
            "a",
            "must include openid",
            Box::new(|e| e[0]["scopes"] = json!(["email"])),
        ),
        (
            "admit-empty-claim",
            "a",
            "admit filters need",
            Box::new(|e| e[0]["admit"] = json!({"claim": {"name": "tier", "values": []}})),
        ),
    ];
    for (case, id, rule, change) in cases {
        let mut entries = base();
        change(&mut entries);
        let error = match build(entries).validate() {
            Ok(()) => panic!("{case}: startup accepted the entry"),
            Err(error) => error.to_string(),
        };
        assert!(
            error.contains(&format!("[{id:?}]")) && error.contains(rule),
            "{case}: expected {id:?} and {rule:?}, got {error}"
        );
    }
    let mut unknown = entry_json("a", "https://community-a.example");
    unknown["identity_field"] = json!("login");
    assert!(
        serde_json::from_value::<ProviderConfig>(unknown).is_err(),
        "unknown fields are refused"
    );
}

/// O-8: flows and records are bound to the entry's digest; the client secret is not material.
#[tokio::test]
async fn o8_flows_and_records_are_bound_to_the_configuration() {
    let entry: ProviderConfig =
        serde_json::from_value(entry_json("a", "https://community-a.example")).unwrap();
    let mut rotated = entry.clone();
    rotated.client_secret_file = Some("/run/rotated".into());
    rotated.label = "Renamed".into();
    assert_eq!(entry.digest(), rotated.digest(), "o8-secret-excluded");
    let changes: [fn(&mut ProviderConfig); 4] = [
        |e| e.client_id = "other".into(),
        |e| e.issuer = Some("https://other.example".into()),
        |e| e.scopes = Some(vec!["openid".into(), "profile".into()]),
        |e| e.admit.email_domains = vec!["example.org".into()],
    ];
    for change in changes {
        let mut material = entry.clone();
        change(&mut material);
        assert_ne!(entry.digest(), material.digest(), "o8-material");
    }

    let harness = harness(|_| {}).await;
    let issuer = &harness.issuer;
    let (_, live) = sign_in(issuer, "a", &harness.a, &[]).await;
    let live = live.unwrap();
    let begun = begin(issuer, "a", Vec::new()).await;
    let (code, state) = harness.a.authorize(&begun.location);
    // A client change under the same id, mid-flow and with a live record.
    let mut changed = entry_json("a", &harness.a.issuer());
    changed["client_id"] = json!("a-client-2");
    harness
        .replace(
            vec![changed, entry_json("b", &harness.b.issuer())],
            &[&harness.a, &harness.b],
        )
        .await;
    let (status, handle, _) = callback(
        issuer,
        "a",
        &format!("code={code}&state={state}"),
        Some(&begun.cookie),
    )
    .await;
    assert!(
        status == StatusCode::UNAUTHORIZED && handle.is_none(),
        "o8-flow: a flow begun under the old client must be refused ({status})"
    );
    assert!(
        admitted_record(issuer, &live).is_none(),
        "o8-record: a record minted under the old digest must end"
    );
    // The mock serves its rotated key to every discovery after the first.
    let begun = begin(issuer, "a", Vec::new()).await;
    let (code, state) = harness.a.authorize(&begun.location);
    harness
        .a
        .set_code_signing(&code, "RS256", "rotated", false, false);
    let (status, handle, _) = callback(
        issuer,
        "a",
        &format!("code={code}&state={state}"),
        Some(&begun.cookie),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the next login admits under the new entry"
    );
    assert!(admitted_record(issuer, &handle.unwrap()).is_some());
}

/// O-9: tombstones are exact; replacing an entry's issuer neither matches nor clears them.
#[tokio::test]
async fn o9_tombstones_are_exact_across_issuer_replacement() {
    let harness = harness(|_| {}).await;
    let issuer = &harness.issuer;
    let sub = [("sub", json!("same-subject"))];
    let (_, old) = sign_in(issuer, "a", &harness.a, &sub).await;
    issuer
        .authority
        .community_revoke("a", &harness.a.issuer(), "same-subject")
        .unwrap();
    assert!(admitted_record(issuer, &old.unwrap()).is_none());
    let (status, _) = sign_in(issuer, "a", &harness.a, &sub).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the revoked identity is refused"
    );

    let replacement = Oidc::new_at(now_epoch_secs()).await;
    harness
        .replace(
            vec![
                entry_json("a", &replacement.issuer()),
                entry_json("b", &harness.b.issuer()),
            ],
            &[&replacement, &harness.b],
        )
        .await;
    let (status, new) = sign_in(issuer, "a", &replacement, &sub).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "o9-new-issuer: the replaced issuer's same sub must not be refused"
    );
    let new = new.unwrap();
    issuer
        .authority
        .community_restore("a", &harness.a.issuer(), "same-subject")
        .unwrap();
    assert!(
        admitted_record(issuer, &new).is_some(),
        "o9-restore: restoring the old identity leaves the new one"
    );
    assert!(matches!(
        issuer
            .authority
            .community_restore("a", &harness.a.issuer(), "same-subject"),
        Err(AuthorityError::Denied)
    ));
}

/// O-10 (Host): the redirect URI is the validated entry's, whatever the request's Host says.
#[tokio::test]
async fn o10_the_redirect_uri_never_comes_from_the_host_header() {
    let harness = harness(|_| {}).await;
    let expected = format!("{ORIGIN}/community/a/callback");
    let begun = begin(
        &harness.issuer,
        "a",
        vec![
            ("host", "evil.example"),
            ("x-forwarded-host", "evil.example"),
        ],
    )
    .await;
    assert_eq!(
        query_param(&begun.location, "redirect_uri").as_deref(),
        Some(expected.as_str()),
        "o10-host: the authorize request's redirect_uri"
    );
    let (code, state) = harness.a.authorize(&begun.location);
    let (status, _, _) = callback(
        &harness.issuer,
        "a",
        &format!("code={code}&state={state}"),
        Some(&begun.cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let form = harness.a.token_forms().pop().unwrap();
    assert_eq!(
        form["redirect_uri"], expected,
        "o10-host: the exchange's redirect_uri"
    );
}

/// O-11: the full verifier, with only the email-or-groups requirement dropped.
#[tokio::test]
async fn o11_the_community_verifier_is_the_full_verifier() {
    use openidconnect::core::CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256;
    let harness = harness(|settings| {
        settings.community_providers[0].signing_algorithms = vec![RsaSsaPkcs1V15Sha256];
    })
    .await;
    let issuer = &harness.issuer;
    let now = now_epoch_secs();
    let (status, handle) = sign_in(
        issuer,
        "a",
        &harness.a,
        &[
            ("email", Value::Null),
            ("email_verified", json!(false)),
            ("groups", Value::Null),
        ],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "o11-no-email: an [\"openid\"] token with no email must be admitted"
    );
    assert!(admitted_record(issuer, &handle.unwrap()).is_some());
    for (claims, label) in [
        (vec![("exp", json!(now - 10))], "o11-exp"),
        (vec![("iat", json!(now - 3_600))], "o11-iat"),
        (vec![("azp", json!("other-client"))], "o11-azp"),
        (
            vec![("aud", json!(["a-client", "other-client"]))],
            "o11-azp-missing",
        ),
        (vec![("nonce", json!("forged"))], "o11-nonce"),
    ] {
        let (status, handle) = sign_in(issuer, "a", &harness.a, &claims).await;
        assert!(
            status == StatusCode::UNAUTHORIZED && handle.is_none(),
            "{label}: must be refused ({status})"
        );
    }
    let begun = begin(issuer, "a", Vec::new()).await;
    let (code, state) = harness.a.authorize(&begun.location);
    harness
        .a
        .set_code_signing(&code, "ES256", "ec", false, false);
    let (status, _, _) = callback(
        issuer,
        "a",
        &format!("code={code}&state={state}"),
        Some(&begun.cookie),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "o11-alg: an alg outside the configured list must be refused"
    );
}

/// G-1: state, cookie and expiry; a flow is consumed by its first use, even a refused one.
#[tokio::test]
async fn g1_flows_are_single_use_and_bound_to_the_browser() {
    let harness = harness(|_| {}).await;
    let issuer = &harness.issuer;
    let first = begin(issuer, "a", Vec::new()).await;
    let (code, state) = harness.a.authorize(&first.location);
    let (status, _, _) = callback(
        issuer,
        "a",
        &format!("code={code}&state=wrong-state"),
        Some(&first.cookie),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "g1-wrong-state");
    let other = begin(issuer, "a", Vec::new()).await;
    let query = format!("code={code}&state={state}");
    let (status, handle, _) = callback(issuer, "a", &query, Some(&other.cookie)).await;
    assert!(
        status == StatusCode::UNAUTHORIZED && handle.is_none(),
        "g1-cookie: another browser's cookie must be refused ({status})"
    );
    let (status, handle, _) = callback(issuer, "a", &query, Some(&first.cookie)).await;
    assert!(
        status == StatusCode::UNAUTHORIZED && handle.is_none(),
        "g1-consumed: a refused first use must consume the flow ({status})"
    );

    let begun = begin(issuer, "a", Vec::new()).await;
    let (code, state) = harness.a.authorize(&begun.location);
    let query = format!("code={code}&state={state}");
    assert_eq!(
        callback(issuer, "a", &query, None).await.0,
        StatusCode::UNAUTHORIZED,
        "g1-no-cookie"
    );
    let begun = begin(issuer, "a", Vec::new()).await;
    let (code, state) = harness.a.authorize(&begun.location);
    let query = format!("code={code}&state={state}");
    assert_eq!(
        callback(issuer, "a", &query, Some(&begun.cookie)).await.0,
        StatusCode::OK
    );
    assert_eq!(
        callback(issuer, "a", &query, Some(&begun.cookie)).await.0,
        StatusCode::UNAUTHORIZED,
        "g1-replay"
    );

    let begun = begin(issuer, "a", Vec::new()).await;
    let (code, state) = harness.a.authorize(&begun.location);
    for flow in issuer.community.flows.lock().unwrap().values_mut() {
        flow.expires = 0;
    }
    let (status, _, _) = callback(
        issuer,
        "a",
        &format!("code={code}&state={state}"),
        Some(&begun.cookie),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "g1-expired");

    for query in ["error=access_denied&code=x", "error=access_denied"] {
        let begun = begin(issuer, "a", Vec::new()).await;
        let (_, state) = harness.a.authorize(&begun.location);
        let (status, _, _) = callback(
            issuer,
            "a",
            &format!("{query}&state={state}"),
            Some(&begun.cookie),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "g1-provider-error {query}"
        );
    }
}

/// G-2: every flow sends a fresh S256 challenge and exchanges its own verifier.
#[tokio::test]
async fn g2_every_flow_uses_its_own_s256_verifier() {
    let harness = harness(|_| {}).await;
    let issuer = &harness.issuer;
    let flows = [
        begin(issuer, "a", Vec::new()).await,
        begin(issuer, "a", Vec::new()).await,
    ];
    let challenges: Vec<String> = flows
        .iter()
        .map(|flow| {
            assert_eq!(
                query_param(&flow.location, "code_challenge_method").as_deref(),
                Some("S256"),
                "g2-s256: the challenge method must be S256"
            );
            query_param(&flow.location, "code_challenge").unwrap()
        })
        .collect();
    assert_ne!(
        challenges[0], challenges[1],
        "g2-fresh: each flow must have its own verifier"
    );
    for (flow, challenge) in flows.iter().zip(&challenges) {
        let (code, state) = harness.a.authorize(&flow.location);
        let (status, _, _) = callback(
            issuer,
            "a",
            &format!("code={code}&state={state}"),
            Some(&flow.cookie),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "g2-verifier: the mock token endpoint checks S256(code_verifier)"
        );
        let form = harness.a.token_forms().pop().unwrap();
        let verifier = form.get("code_verifier").expect("g2-verifier: sent");
        assert_eq!(
            &URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())),
            challenge
        );
    }
}

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn state_bytes(directory: &Path) -> Vec<u8> {
    let mut bytes = Vec::new();
    for file in std::fs::read_dir(directory).unwrap() {
        let file = file.unwrap();
        if file.file_type().unwrap().is_file() {
            bytes.extend(std::fs::read(file.path()).unwrap());
        }
    }
    bytes
}

/// G-5: the provider's access, refresh and ID tokens reach no database, log, audit row, cookie,
/// header or response body.
#[tokio::test]
async fn g5_provider_tokens_are_never_persisted_or_logged() {
    let captured = Captured::default();
    let writer = captured.clone();
    let _logs = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish(),
    );
    tracing::info!("g5 log capture control");
    let harness = harness(|_| {}).await;
    let issuer = &harness.issuer;
    let mut corpus = Vec::new();
    for refused in [false, true] {
        let begun = begin(issuer, "a", Vec::new()).await;
        let (code, state) = harness.a.authorize(&begun.location);
        if refused {
            harness
                .a
                .set_code_claim(&code, "aud", json!("someone-else"));
        }
        let cookie = format!("{COMMUNITY_FLOW_COOKIE}={}", begun.cookie);
        let (status, headers, body) = send_to_issuer(
            issuer,
            None,
            Method::GET,
            &format!("/community/a/callback?code={code}&state={state}"),
            vec![("cookie", &cookie)],
            b"",
        )
        .await;
        let expected = if refused {
            StatusCode::UNAUTHORIZED
        } else {
            StatusCode::OK
        };
        assert_eq!(status, expected);
        corpus.extend(format!("{headers:?} {body}").into_bytes());
    }
    corpus.extend(serde_json::to_vec(&issuer.authority.audit_records().unwrap()).unwrap());
    corpus.extend(state_bytes(harness.directory.path()));
    corpus.extend(captured.0.lock().unwrap().iter());
    let canaries: Vec<String> = harness
        .a
        .secret_values()
        .into_iter()
        .filter(|value| {
            value.starts_with("fixture-access-")
                || value.starts_with("fixture-refresh-")
                || value.matches('.').count() == 2
        })
        .collect();
    assert!(
        canaries
            .iter()
            .filter(|value| value.matches('.').count() == 2)
            .count()
            >= 2
            && canaries
                .iter()
                .any(|value| value.starts_with("fixture-access-"))
            && canaries
                .iter()
                .any(|value| value.starts_with("fixture-refresh-")),
        "the mock issued access, refresh and two ID tokens"
    );
    let found = |corpus: &[u8], canary: &str| {
        corpus
            .windows(canary.len())
            .any(|window| window == canary.as_bytes())
    };
    assert!(
        found(&corpus, "g5 log capture control"),
        "the log capture is live"
    );
    let mut planted = corpus.clone();
    planted.extend(canaries[0].as_bytes());
    assert!(found(&planted, &canaries[0]), "the planted canary is found");
    for canary in &canaries {
        assert!(
            !found(&corpus, canary),
            "g5-token: a provider token reached storage, logs, audit or a response"
        );
    }
}

/// G-6: a full community flow map leaves the owner's sign-in.
#[tokio::test]
async fn g6_a_full_community_flow_map_leaves_the_owner_sign_in() {
    let harness = harness(|settings| {
        settings.community.pending_flows = 80;
        settings.community.flows_per_ip = 80;
        settings.community.logins_per_minute = 1_000;
    })
    .await;
    let issuer = &harness.issuer;
    for _ in 0..80 {
        begin(issuer, "a", Vec::new()).await;
    }
    let (status, _, _) = send_to_issuer(
        issuer,
        None,
        Method::GET,
        "/community/b/login",
        Vec::new(),
        b"",
    )
    .await;
    assert_eq!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "the community map is full"
    );
    assert!(
        issuer.begin().is_ok(),
        "g6-owner: the owner's sign-in must survive a full community flow map"
    );
    let owner = owner_login(issuer, &harness.owner).await;
    assert_eq!(owner.status(), StatusCode::OK, "g6-owner: completes");
}

/// The sign-in page: one button per entry, labels escaped; nothing community while off.
#[tokio::test]
async fn login_page_has_one_button_per_provider_only_while_enabled() {
    let harness = harness(|settings| {
        settings.community_providers[1].label = "<b>B</b> & co".into();
    })
    .await;
    let (_, _, body) =
        send_to_issuer(&harness.issuer, None, Method::GET, "/", Vec::new(), b"").await;
    assert!(body.contains("<a class=\"mc-btn\" href=\"/login\">Sign in</a>"));
    assert!(body.contains("<a class=\"mc-btn\" href=\"/community/a/login\">Sign in with a</a>"));
    assert!(body.contains(
        "<a class=\"mc-btn\" href=\"/community/b/login\">&lt;b&gt;B&lt;/b&gt; &amp; co</a>"
    ));

    let owner = Oidc::new_at(now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let mut off = settings(
        &owner.issuer(),
        vec![entry_json("a", "https://community-a.example")],
    );
    off.community.enable = false;
    off.validate().unwrap();
    assert!(
        discover(&off).await.unwrap().is_empty(),
        "nothing is contacted while off"
    );
    let issuer = issuer_with_config(&owner, &directory, false, off).await;
    let (_, _, body) = send_to_issuer(&issuer, None, Method::GET, "/", Vec::new(), b"").await;
    assert_eq!(
        body,
        web_shell::signin_shell(&[], false),
        "the baseline page while off"
    );
    let (status, _, _) = send_to_issuer(
        &issuer,
        None,
        Method::GET,
        "/community/a/login",
        Vec::new(),
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// O-4 reverse arm: B's code and state on A's callback consume B's flow; nothing reaches either
/// token endpoint, and B's own callback afterwards is refused.
#[tokio::test]
async fn o4_reverse_mix_up_consumes_the_flow() {
    let harness = harness(|_| {}).await;
    let issuer = &harness.issuer;
    let a = begin(issuer, "a", Vec::new()).await;
    let b = begin(issuer, "b", Vec::new()).await;
    let (code, state) = harness.b.authorize(&b.location);
    let query = format!("code={code}&state={state}");
    let (s1, h1, _) = callback(issuer, "a", &query, Some(&a.cookie)).await;
    let (s2, h2, _) = callback(issuer, "a", &query, Some(&b.cookie)).await;
    let (s3, h3, _) = callback(issuer, "b", &query, Some(&b.cookie)).await;
    assert!(
        h1.is_none() && h2.is_none() && h3.is_none(),
        "o4-reverse: no session from a flow tried on another entry's callback ({s1} {s2} {s3})"
    );
    assert_eq!(
        (s1, s2, s3),
        (
            StatusCode::UNAUTHORIZED,
            StatusCode::UNAUTHORIZED,
            StatusCode::UNAUTHORIZED
        ),
        "o4-reverse: a flow tried on another entry's callback must be consumed"
    );
    assert_eq!(harness.a.token_forms().len(), 0, "o4-reverse: no exchange");
    assert_eq!(harness.b.token_forms().len(), 0, "o4-reverse: no exchange");
}

/// P2: a community handshake holds one pool permit, the request's own; at a pool of 8 the
/// community holds 2 and the owner keeps 6.
#[tokio::test]
async fn p2_a_community_handshake_holds_one_pool_permit() {
    let harness = harness(|settings| settings.pending_handshakes_global = 8).await;
    let pool = harness.issuer.request_slots();
    let mut held = Vec::new();
    loop {
        // Each community request already holds its connection's lease from the same pool.
        let lease = Arc::clone(&pool).try_acquire_owned().unwrap();
        match harness.issuer.community.budget.handshake() {
            Ok(permit) => held.push((lease, permit)),
            Err(_) => break,
        }
    }
    assert_eq!(held.len(), 2, "a quarter of the pool");
    assert_eq!(
        pool.available_permits(),
        6,
        "p2-one-permit: the owner keeps three quarters"
    );
}

/// P3: community sign-in on a pool below four (a zero community share) is refused at startup.
#[test]
fn p3_a_pool_below_four_refuses_startup() {
    let mut settings = settings(
        "https://kanidm.example",
        vec![entry_json("a", "https://community-a.example")],
    );
    settings.pending_handshakes_global = 4;
    settings.validate().expect("a pool of four is the control");
    settings.pending_handshakes_global = 3;
    let error = match settings.validate() {
        Ok(()) => panic!("p3-small-pool: startup accepted a zero community share"),
        Err(error) => error.to_string(),
    };
    assert!(
        error.contains("pending_handshakes_global"),
        "p3-small-pool: {error}"
    );
    settings.community.enable = false;
    settings
        .validate()
        .expect("no community share is needed while off");
}

/// P4: the community callback hands off like the owner's: a Lax handoff cookie, then
/// `/login/finish` sets the Strict session cookie on a same-site request.
#[tokio::test]
async fn p4_community_sign_in_hands_off_through_login_finish() {
    let harness = harness(|_| {}).await;
    let issuer = &harness.issuer;
    let begun = begin(issuer, "a", Vec::new()).await;
    let (code, state) = harness.a.authorize(&begun.location);
    let cookie = format!("{COMMUNITY_FLOW_COOKIE}={}", begun.cookie);
    let (status, headers, _) = send_to_issuer(
        issuer,
        None,
        Method::GET,
        &format!("/community/a/callback?code={code}&state={state}"),
        vec![("cookie", &cookie)],
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        cookie_value(&headers, SESSION_COOKIE).is_none(),
        "p4-handoff: no Strict cookie on the cross-site callback"
    );
    let handoff =
        cookie_value(&headers, HANDOFF_COOKIE).expect("p4-handoff: the callback sets the handoff");
    let cookie = format!("{HANDOFF_COOKIE}={handoff}");
    let (status, headers, _) = send_to_issuer(
        issuer,
        None,
        Method::GET,
        "/login/finish",
        vec![("cookie", &cookie)],
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let line = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|line| line.starts_with(&format!("{SESSION_COOKIE}={handoff};")))
        .expect("p4-handoff: /login/finish sets the session");
    assert!(line.contains("SameSite=Strict"), "{line}");
    let record = admitted_record(issuer, &handoff).unwrap();
    assert_eq!(record.class, Class::Community);
}

/// P6: a community issuer that cannot be discovered at start disables only its entry: the
/// owner signs in, the failure is audited, and a later login retries discovery.
#[tokio::test]
async fn p6_a_failed_community_discovery_leaves_the_owner_and_retries() {
    let now = now_epoch_secs();
    let (owner, a) = (Oidc::new_at(now).await, Oidc::new_at(now).await);
    let settings = settings(
        &owner.issuer(),
        vec![
            entry_json("a", &a.issuer()),
            entry_json("dead", "https://127.0.0.1:9"),
        ],
    );
    settings.validate().unwrap();
    // `a` answers discovery with the wrong issuer at first, as an outage would.
    a.set_discovery_claim("issuer", json!("https://wrong.example"));
    let entries = vec![
        Entry::discover(
            &settings,
            &settings.community_providers[0],
            Some(a.http_client()),
        )
        .await
        .expect("p6-start: a failed discovery must not stop startup"),
        Entry::discover(
            &settings,
            &settings.community_providers[1],
            Some(a.http_client()),
        )
        .await
        .expect("p6-start: a dead issuer must not stop startup"),
    ];
    let directory = tempfile::tempdir().unwrap();
    let issuer = issuer_with_config(&owner, &directory, false, settings).await;
    issuer.replace_community_providers(entries).unwrap();
    assert!(
        audits(&issuer, "community_provider_unavailable") >= 2,
        "p6-audit: each failed discovery is audited"
    );
    let owner_login = owner_login(&issuer, &owner).await;
    assert_eq!(owner_login.status(), StatusCode::OK, "p6-owner");
    for id in ["a", "dead"] {
        let (status, _, _) = send_to_issuer(
            &issuer,
            None,
            Method::GET,
            &format!("/community/{id}/login"),
            Vec::new(),
            b"",
        )
        .await;
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{id} is unavailable"
        );
    }
    a.set_discovery_claim("issuer", json!(a.issuer()));
    let begun = begin(&issuer, "a", Vec::new()).await;
    let (code, state) = a.authorize(&begun.location);
    let (status, handle, _) = callback(
        &issuer,
        "a",
        &format!("code={code}&state={state}"),
        Some(&begun.cookie),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "p6-retry: a later login rediscovers"
    );
    assert!(admitted_record(&issuer, &handle.unwrap()).is_some());
}

/// P1: the routes take the sign-in budget's handshake and exchange permits.
#[tokio::test]
async fn p1_routes_take_the_handshake_and_exchange_permits() {
    let harness = harness(|settings| settings.pending_handshakes_global = 8).await;
    let issuer = &harness.issuer;
    let budget = &issuer.community.budget;
    let held: Vec<_> = std::iter::from_fn(|| budget.handshake().ok()).collect();
    assert_eq!(held.len(), 2);
    let login = |issuer: Arc<Issuer>| async move {
        send_to_issuer(
            &issuer,
            None,
            Method::GET,
            "/community/a/login",
            Vec::new(),
            b"",
        )
        .await
        .0
    };
    assert_eq!(
        login(issuer.clone()).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "p1-login-handshake: login must take a handshake permit"
    );
    let begun = begin_after(issuer, held).await;
    let (code, state) = harness.a.authorize(&begun.location);
    let query = format!("code={code}&state={state}");
    let one = budget.handshake().unwrap();
    let other = budget.handshake().unwrap();
    assert_eq!(
        callback(issuer, "a", &query, Some(&begun.cookie)).await.0,
        StatusCode::SERVICE_UNAVAILABLE,
        "p1-callback-handshake: the callback must take a handshake permit"
    );
    drop((one, other));
    let begun = begin(issuer, "a", Vec::new()).await;
    let (code, state) = harness.a.authorize(&begun.location);
    let exchanges: Vec<_> = std::iter::from_fn(|| budget.exchange().ok()).collect();
    assert_eq!(
        callback(
            issuer,
            "a",
            &format!("code={code}&state={state}"),
            Some(&begun.cookie)
        )
        .await
        .0,
        StatusCode::SERVICE_UNAVAILABLE,
        "p1-exchange: the callback must take an exchange permit"
    );
    assert_eq!(harness.a.token_forms().len(), 0, "p1-exchange: no exchange");
    drop(exchanges);
}

async fn begin_after<T>(issuer: &Arc<Issuer>, held: Vec<T>) -> Begun {
    drop(held);
    begin(issuer, "a", Vec::new()).await
}

#[test]
fn u1o_fixed_github_preset_is_admitted_at_startup() {
    let settings = settings(
        "https://owner.fixture",
        vec![json!({
            "id":"github","kind":"oauth2","preset":"github","label":"GitHub",
            "mints":["community"],"client_id":"synthetic-app",
            "client_secret_file":"synthetic-file",
            "redirect_uri":"https://collector.example/community/github/callback",
            "admit":{"orgs":[9001]}
        })],
    );
    settings.validate().unwrap();
    let entry = &settings.community_providers[0];
    let mut changed = entry.clone();
    changed.client_secret_file = Some("rotated-fixture".into());
    assert_eq!(changed.digest(), entry.digest());
    changed.admit.orgs = vec![9002];
    assert_ne!(changed.digest(), entry.digest());

    let mut settings = settings;
    settings.community_providers[0].admit.orgs = vec![0];
    assert!(settings
        .validate()
        .unwrap_err()
        .to_string()
        .contains("positive GitHub organization IDs"));
    assert!(serde_json::from_value::<super::Admit>(json!({"orgs":["fixture-org"]})).is_err());

    settings.community_providers[0].admit.orgs = vec![9001];
    let mut custom_scope = settings;
    custom_scope.community_providers[0].scopes = Some(vec!["repo".into()]);
    assert!(
        custom_scope.validate().is_err(),
        "preset scope was overridable"
    );
}

#[path = "github_tests.rs"]
mod github_tests;
