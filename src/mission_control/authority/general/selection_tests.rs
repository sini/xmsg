use super::tests::{fixture, login, policy};
use super::*;
use serde_json::{json, Value};

const ISSUER: &str = "https://identity.example.test";

fn claims(iss: &str, email: Option<&str>, sub: &str, groups: &[&str]) -> VerifiedClaims {
    VerifiedClaims {
        provider: ISSUER.into(),
        iss: iss.into(),
        sub: sub.into(),
        email: email.map(str::to_owned),
        email_verified: email.is_some(),
        hd: None,
        groups: groups.iter().map(|group| (*group).into()).collect(),
        preferred_username: None,
    }
}

#[test]
fn g5_current_verified_email_is_consulted_beside_stale_bound_email() {
    let entries = |with_a| {
        let mut list = vec![
            json!({"name":"ops","match":{"group":"ops"},"preset":"operator","scope":[{"kind":"fleet"}],"expires_at":"never"}),
            json!({"name":"b-view","match":{"email":"b@example.test"},"preset":"viewer","scope":[{"kind":"node","node":"there"}],"expires_at":"never"}),
        ];
        if with_a {
            list.push(json!({"name":"a-view","match":{"email":"a@example.test"},"preset":"viewer","scope":[{"kind":"node","node":"here"}],"expires_at":"never"}));
        }
        policy(Value::Array(list))
    };
    let (dir, config) = fixture(entries(true));
    let authority = Authority::open(dir.path(), config).unwrap();
    assert_eq!(
        login(&authority, Some("a@example.test"), "subject", &[])
            .unwrap()
            .record
            .class,
        Class::Viewer,
    );
    assert!(
        matches!(
            login(&authority, Some("b@example.test"), "subject", &["ops"]),
            Err(AuthorityError::RoleConflict)
        ),
        "both current and bound email entries must participate at the winning tier"
    );
    authority
        .apply_login_policy(ViewerPolicy::default(), Some(entries(false)))
        .unwrap();
    let issued = login(&authority, Some("b@example.test"), "subject", &["ops"]).unwrap();
    assert_eq!(
        issued.record.class,
        Class::Viewer,
        "verified email must narrow the group"
    );
    assert!(matches!(
        issued.record.grants,
        Grants::Machine { scope, .. } if scope == [Scope::Node { node: "there".into() }]
    ));
}

#[test]
fn g6_an_email_bound_to_another_subject_does_not_hide_a_valid_group_grant() {
    let (dir, config) = fixture(policy(json!([
        {"name":"ops","match":{"group":"ops"},"preset":"operator","scope":[{"kind":"fleet"}],"expires_at":"never"},
        {"name":"protected","match":{"email":"a@example.test"},"preset":"viewer","scope":[{"kind":"fleet"}],"expires_at":"never"}
    ])));
    let authority = Authority::open(dir.path(), config).unwrap();
    let bound = login(&authority, Some("a@example.test"), "original", &[]).unwrap();
    assert_eq!(bound.record.class, Class::Viewer);
    let allowed = login(&authority, Some("a@example.test"), "different", &["ops"])
        .expect("a binding mismatch excludes the email entry, not the group entry");
    assert!(matches!(allowed.record.grants, Grants::Granted {
        preset: GrantPreset::Operator, grant_name, ..
    } if grant_name == "ops"));
    assert!(matches!(
        login(&authority, Some("a@example.test"), "different", &[]),
        Err(AuthorityError::Denied)
    ));
    assert!(authority.audit_records().unwrap().iter().any(|row| {
        row.action == "grant_binding_refused" && row.grant_name.as_deref() == Some("protected")
    }));
}

#[test]
fn g3_a_group_claim_from_another_issuer_cannot_match() {
    let (dir, config) = fixture(policy(json!([{
        "name":"ops","match":{"group":"ops"},"preset":"owner","expires_at":"never"
    }])));
    let authority = Authority::open(dir.path(), config).unwrap();
    let group = ["ops".to_owned()];
    assert!(matches!(
        authority.login_with_grants(
            &claims("https://another.example.test", None, "foreign", &[]),
            ISSUER,
            None,
            Some("operators"),
            &group,
            None
        ),
        Err(AuthorityError::Denied)
    ));
    assert_eq!(
        login(&authority, None, "local", &["ops"])
            .unwrap()
            .record
            .grants,
        Grants::Owner
    );
}

#[test]
fn g6_apply_refuses_general_email_conflict_with_legacy_allowlist() {
    let active = policy(json!([{
        "name":"ops","match":{"group":"ops"},"preset":"operator","scope":[{"kind":"fleet"}],"expires_at":"never"
    }]));
    let conflicting = policy(json!([{
        "name":"narrow","match":{"email":"owner@example.test"},"preset":"viewer","scope":[{"kind":"fleet"}],"expires_at":"never"
    }]));
    let (dir, config) = fixture(active.clone());
    let authority = Authority::open(dir.path(), config).unwrap();
    let result = authority.apply_login_policy(ViewerPolicy::default(), Some(conflicting));
    assert!(
        matches!(result, Err(AuthorityError::GrantPolicy(error)) if error.contains("narrow") && error.contains("allowlist"))
    );
    assert_eq!(authority.locked().unwrap().grant_policy, active);
}

#[test]
fn g10_grants_login_preserves_fresh_legacy_viewer_to_owner_refusal() {
    let (dir, mut config) = fixture(GrantPolicy::default());
    config.viewer_policy = serde_json::from_value(json!({
        "viewer_groups":[{"group":"reviewers", "scope":[{"kind":"fleet"}], "expires_at":now()+300}]
    }))
    .unwrap();
    let authority = Authority::open(dir.path(), config.clone()).unwrap();
    let viewer = authority
        .login_verified(
            &claims(ISSUER, None, "same-subject", &["reviewers"]),
            ISSUER,
            Some("groups"),
            None,
        )
        .unwrap();
    assert_eq!(viewer.record.class, Class::Viewer);

    let active = policy(json!([{
        "name":"ops","match":{"group":"ops"},"preset":"operator","scope":[{"kind":"fleet"}],"expires_at":"never"
    }]));
    authority
        .apply_login_policy(config.viewer_policy, Some(active))
        .unwrap();
    let request = claims(ISSUER, Some("owner@example.test"), "same-subject", &[]);
    assert!(matches!(
        authority.login_with_grants(
            &request,
            ISSUER,
            Some("groups"),
            Some("operators"),
            &[],
            None
        ),
        Err(AuthorityError::RoleConflict)
    ));
    assert!(authority.audit_records().unwrap().iter().any(|row| {
        row.action == "role_conflict" && row.principal.as_deref() == Some(&viewer.record.principal)
    }));
    authority.revoke(&viewer.record.record_id).unwrap();
    assert_eq!(
        authority
            .login_with_grants(
                &request,
                ISSUER,
                Some("groups"),
                Some("operators"),
                &[],
                None
            )
            .unwrap()
            .record
            .grants,
        Grants::Owner
    );
}

#[test]
fn g10_configured_viewer_email_shadows_a_narrower_group_viewer() {
    let expiry = now() + 300;
    let (dir, config) = fixture(policy(json!([
        {"name":"mail-view","match":{"email":"a@example.test"},"preset":"viewer","scope":[{"kind":"fleet"}],"expires_at":expiry},
        {"name":"group-view","match":{"group":"reviewers"},"preset":"viewer","scope":[{"kind":"node","node":"here"}],"expires_at":expiry-20}
    ])));
    let authority = Authority::open(dir.path(), config).unwrap();
    let viewer = login(&authority, Some("a@example.test"), "reader", &["reviewers"]).unwrap();
    assert_eq!(viewer.record.class, Class::Viewer);
    assert_eq!(viewer.record.absolute_expires_at, expiry);
    assert!(
        matches!(viewer.record.grants, Grants::Machine { scope, .. } if scope == [Scope::Fleet])
    );
    let audit = authority.audit_records().unwrap();
    let event = audit
        .iter()
        .find(|row| row.grant_name.as_deref() == Some("mail-view"))
        .unwrap();
    assert!(event.outcome.as_deref().unwrap().contains("group-view"));
    let owner = login(
        &authority,
        Some("owner@example.test"),
        "owner",
        &["reviewers"],
    )
    .unwrap();
    assert_eq!(owner.record.grants, Grants::Owner);
}

#[test]
fn g5_coalesced_email_owner_alias_is_reserved_and_survives_canonical_removal() {
    let aliases = |canonical| {
        let mut entries = vec![
            json!({"name":"b-owner","match":{"email":"b@example.test"},"preset":"owner","expires_at":"never"}),
        ];
        if canonical {
            entries.insert(0, json!({"name":"a-owner","match":{"email":"a@example.test"},"preset":"owner","expires_at":"never"}));
        }
        entries.push(json!({"name":"ops","match":{"group":"ops"},"preset":"operator","scope":[{"kind":"fleet"}],"expires_at":"never"}));
        policy(Value::Array(entries))
    };
    let (dir, mut config) = fixture(aliases(true));
    let authority = Authority::open(dir.path(), config.clone()).unwrap();
    let first = login(&authority, Some("a@example.test"), "subject", &[]).unwrap();
    let second = login(&authority, Some("b@example.test"), "subject", &[]).unwrap();
    assert_eq!(first.record.principal, second.record.principal);
    assert!(
        matches!(
            login(&authority, Some("b@example.test"), "other", &[]),
            Err(AuthorityError::Denied)
        ),
        "coalescing must reserve the verified alias for the same subject"
    );

    config.grant_policy = aliases(false);
    authority
        .apply_login_policy(ViewerPolicy::default(), Some(config.grant_policy.clone()))
        .unwrap();
    let rebound = login(&authority, Some("b@example.test"), "subject", &[]).unwrap();
    assert_eq!(first.record.principal, rebound.record.principal);
    drop(authority);

    let authority = Authority::open(dir.path(), config).unwrap();
    assert!(authority.admit(&rebound.handle, Carrier::Cookie).is_ok());
}

#[test]
fn g10_extending_a_legacy_viewer_in_mixed_policy_keeps_its_session() {
    let expiry = now() + 300;
    let viewer_policy = |expires_at| {
        serde_json::from_value(json!({
            "viewer_groups":[{"group":"reviewers", "scope":[{"kind":"fleet"}], "expires_at":expires_at}]
        })).unwrap()
    };
    let (dir, mut config) = fixture(policy(json!([{
        "name":"ops","match":{"group":"ops"},"preset":"operator","scope":[{"kind":"fleet"}],"expires_at":"never"
    }])));
    config.viewer_policy = viewer_policy(expiry);
    let authority = Authority::open(dir.path(), config).unwrap();
    let viewer = authority
        .login_with_grants(
            &claims(ISSUER, None, "legacy-reader", &["reviewers"]),
            ISSUER,
            Some("groups"),
            Some("operators"),
            &[],
            None,
        )
        .unwrap();
    assert_eq!(viewer.record.class, Class::Viewer);
    assert_eq!(viewer.record.absolute_expires_at, expiry);
    authority
        .apply_login_policy(viewer_policy(expiry + 60), None)
        .unwrap();
    let kept = authority.admit(&viewer.handle, Carrier::Cookie).unwrap();
    assert_eq!(kept.policy_generation, viewer.record.policy_generation);
    assert_eq!(kept.absolute_expires_at, expiry);
    authority
        .apply_login_policy(viewer_policy(expiry - 60), None)
        .unwrap();
    assert!(authority.admit(&viewer.handle, Carrier::Cookie).is_err());
}
