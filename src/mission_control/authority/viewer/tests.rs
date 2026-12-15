use super::super::Carrier;
use super::*;
use std::{fs, net::TcpStream, time::Duration};

const ISSUER: &str = "https://identity.example.test";
const OWNER: &str = "owner@example.test";
const VIEWER: &str = "viewer@example.test";

fn fixture() -> (tempfile::TempDir, AuthorityConfig, i64) {
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir().unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let expiry = now() + 300;
    let config = AuthorityConfig {
        allowlist: vec![OWNER.into()],
        nodes: vec!["there".into(), "here".into()],
        viewer_policy: ViewerPolicy {
            viewer_allowlist: vec![AllowlistEntry {
                email: VIEWER.into(),
                scope: vec![Scope::Fleet],
                expires_at: expiry,
            }],
            viewer_groups: vec![GroupEntry {
                group: "reviewers".into(),
                scope: vec![Scope::Fleet],
                expires_at: expiry - 20,
            }],
            ..ViewerPolicy::default()
        },
        ..AuthorityConfig::default()
    };
    (directory, config, expiry)
}

fn claims(email: &str, groups: &[&str]) -> VerifiedClaims {
    VerifiedClaims {
        provider: ISSUER.into(),
        iss: ISSUER.into(),
        sub: "subject".into(),
        email: Some(email.into()),
        email_verified: true,
        hd: None,
        groups: groups.iter().map(|group| (*group).into()).collect(),
        display_name: None,
        preferred_username: None,
    }
}

fn login(authority: &Authority, claims: &VerifiedClaims) -> Result<Issued> {
    authority.login_verified(claims, ISSUER, Some("groups"), None)
}

#[test]
fn vr2b_viewer_cannot_mint_native_and_never_admits_as_bearer() {
    let (directory, config, _) = fixture();
    let authority = Authority::open(directory.path(), config).unwrap();
    let viewer = login(&authority, &claims(VIEWER, &[])).unwrap();
    assert_eq!(viewer.record.class, Class::Viewer);
    assert_eq!(
        authority
            .admit(&viewer.handle, Carrier::Cookie)
            .unwrap()
            .class,
        Class::Viewer
    );
    assert!(authority.admit(&viewer.handle, Carrier::Bearer).is_err());
    assert!(authority
        .locked()
        .unwrap()
        .native_parent(&viewer.record.record_id, now())
        .is_err());
    assert!(matches!(
        authority.issue_native(&viewer.record.record_id),
        Err(AuthorityError::Denied)
    ));
    assert_eq!(authority.list().unwrap().len(), 1);
}

#[test]
fn vr4_invalid_policy_does_not_replace_live_policy_and_expiry_is_absolute() {
    let (directory, config, expiry) = fixture();
    for data in [
        serde_json::json!({"viewer_allowlist":[{"email":VIEWER,"expires_at":expiry}]}),
        serde_json::json!({"viewer_allowlist":[{"email":VIEWER,"scope":[{"kind":"fleet"}]}]}),
        serde_json::json!({"viewer_groups":[{"group":"g","expires_at":expiry}]}),
        serde_json::json!({"viewer_groups":[{"group":"g","scope":[{"kind":"fleet"}]}]}),
    ] {
        assert!(serde_json::from_value::<ViewerPolicy>(data).is_err());
    }
    let authority = Authority::open(directory.path(), config.clone()).unwrap();
    let viewer = login(&authority, &claims(VIEWER, &[])).unwrap();
    let mut invalid_cases = vec![config.viewer_policy.clone(); 7];
    invalid_cases[0].viewer_allowlist[0].email = OWNER.into();
    invalid_cases[1].viewer_allowlist[0].scope.clear();
    invalid_cases[2].viewer_groups[0].scope.clear();
    invalid_cases[3].viewer_groups[0].expires_at = now() + MAX_VIEWER_SECS + 60;
    invalid_cases[4].viewer_max_secs = 20;
    let mut conflicting_email = invalid_cases[5].viewer_allowlist[0].clone();
    conflicting_email.scope = vec![Scope::Attention];
    invalid_cases[5].viewer_allowlist.push(conflicting_email);
    let mut conflicting_group = invalid_cases[6].viewer_groups[0].clone();
    conflicting_group.scope = vec![Scope::Attention];
    invalid_cases[6].viewer_groups.push(conflicting_group);
    for invalid in invalid_cases {
        assert!(matches!(
            authority.apply_viewer_policy(invalid),
            Err(AuthorityError::ViewerPolicy(_))
        ));
        assert_eq!(
            authority
                .admit(&viewer.handle, Carrier::Cookie)
                .unwrap()
                .policy_generation,
            viewer.record.policy_generation
        );
    }
    assert!(authority
        .admit_at(&viewer.handle, Carrier::Cookie, expiry - 1)
        .is_ok());
    assert!(matches!(
        authority.admit_at(&viewer.handle, Carrier::Cookie, expiry),
        Err(AuthorityError::Denied)
    ));
}

#[tokio::test]
async fn vr4_scope_shrink_and_revoke_invalidate_registered_viewers() {
    use std::net::TcpListener;
    let (directory, mut config, _) = fixture();
    let authority = Authority::open(directory.path(), config.clone()).unwrap();
    let request = claims(VIEWER, &[]);
    let make_socket = || {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (socket, _) = listener.accept().unwrap();
        (socket, peer)
    };
    let owner = authority
        .login(OWNER, ISSUER, "owner-subject", None)
        .unwrap();
    let mut retained_claims = claims("independent@example.test", &["reviewers"]);
    retained_claims.sub = "retained-subject".into();
    let retained = login(&authority, &retained_claims).unwrap();
    let (owner_socket, _owner_peer) = make_socket();
    let owner_live = authority
        .register(
            &owner.record,
            Instant::now() + Duration::from_secs(10),
            owner_socket,
        )
        .unwrap();
    let (retained_socket, _retained_peer) = make_socket();
    let retained_live = authority
        .register(
            &retained.record,
            Instant::now() + Duration::from_secs(10),
            retained_socket,
        )
        .unwrap();
    let viewer = login(&authority, &request).unwrap();
    let (socket, _peer) = make_socket();
    let mut live = authority
        .register(
            &viewer.record,
            Instant::now() + Duration::from_secs(10),
            socket,
        )
        .unwrap();
    config.viewer_policy.viewer_allowlist[0].scope = vec![Scope::Node {
        node: "here".into(),
    }];
    authority
        .apply_viewer_policy(config.viewer_policy.clone())
        .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), live.invalidated())
            .await
            .expect("policy change must notify live viewer")
            .unwrap()
            .reason,
        InvalidationReason::PolicyChanged
    );
    assert!(authority.admit(&viewer.handle, Carrier::Cookie).is_err());
    assert!(owner_live.authorize_send(None, || ()).is_ok());
    assert!(retained_live.authorize_send(None, || ()).is_ok());
    for unchanged in [&owner, &retained] {
        assert_eq!(
            authority
                .admit(&unchanged.handle, Carrier::Cookie)
                .unwrap()
                .policy_generation,
            unchanged.record.policy_generation,
            "viewer policy apply must preserve unaffected cursor partitions"
        );
    }
    let new_viewer = login(&authority, &request).unwrap();
    assert!(new_viewer.record.policy_generation > viewer.record.policy_generation);
    let (socket, _peer) = make_socket();
    let mut new_live = authority
        .register(
            &new_viewer.record,
            Instant::now() + Duration::from_secs(10),
            socket,
        )
        .unwrap();
    config.viewer_policy.viewer_allowlist.clear();
    authority
        .apply_viewer_policy(config.viewer_policy.clone())
        .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), new_live.invalidated())
            .await
            .expect("policy change must notify live viewer")
            .unwrap()
            .reason,
        InvalidationReason::PolicyChanged
    );
    assert!(authority
        .admit(&new_viewer.handle, Carrier::Cookie)
        .is_err());
    drop(live);
    drop(new_live);
    drop(authority);
    let restarted = Authority::open(directory.path(), config).unwrap();
    assert!(restarted
        .admit(&new_viewer.handle, Carrier::Cookie)
        .is_err());
    assert!(login(&restarted, &request).is_err());
}

#[test]
fn vr4_owner_binding_preserves_viewer_generation_high_water_mark_across_restart() {
    let (directory, mut config, _) = fixture();
    let authority = Authority::open(directory.path(), config.clone()).unwrap();
    let request = claims(VIEWER, &[]);
    let stored_generation = |authority: &Authority| -> i64 {
        authority
            .locked()
            .unwrap()
            .conn
            .query_row("SELECT generation FROM metadata WHERE id = 1", [], |row| {
                row.get(0)
            })
            .unwrap()
    };
    let mut viewer_generations = Vec::new();
    for node in ["here", "there"] {
        login(&authority, &request).unwrap();
        config.viewer_policy.viewer_allowlist[0].scope = vec![Scope::Node { node: node.into() }];
        authority
            .apply_viewer_policy(config.viewer_policy.clone())
            .unwrap();
        viewer_generations.push(stored_generation(&authority));
    }
    assert!(viewer_generations[1] > viewer_generations[0]);
    let previous_record_max = authority
        .list()
        .unwrap()
        .iter()
        .map(|record| record.policy_generation)
        .max()
        .unwrap();
    assert_eq!(previous_record_max, viewer_generations[1]);

    let owner = authority
        .login(OWNER, ISSUER, "owner-subject", None)
        .unwrap();
    let owner_generation = stored_generation(&authority);
    assert!(
        owner_generation > previous_record_max,
        "owner bind rolled the stored generation back: {owner_generation} <= {previous_record_max}"
    );
    assert_eq!(owner.record.policy_generation, owner_generation);
    drop(authority);

    let authority = Authority::open(directory.path(), config.clone()).unwrap();
    assert_eq!(stored_generation(&authority), owner_generation);
    config.viewer_policy.viewer_allowlist.clear();
    authority.apply_viewer_policy(config.viewer_policy).unwrap();
    let next_generation = stored_generation(&authority);
    assert!(next_generation > owner_generation);
    assert!(authority
        .list()
        .unwrap()
        .iter()
        .all(|record| next_generation > record.policy_generation));
}

#[test]
fn vr5_viewer_login_and_subscription_audits_are_scoped_and_coalesce() {
    let (directory, config, _) = fixture();
    let authority = Authority::open(directory.path(), config).unwrap();
    let viewer = login(&authority, &claims(VIEWER, &[])).unwrap();
    let scope = Scope::Node {
        node: "here".into(),
    };
    for _ in 0..2 {
        authority
            .audit_viewer_subscription_at(&viewer.record, &scope, viewer.record.created_at)
            .unwrap();
    }
    let audit = authority.audit_records().unwrap();
    let viewer_rows = audit
        .iter()
        .filter(|row| row.record_id.as_ref() == Some(&viewer.record.record_id))
        .collect::<Vec<_>>();
    assert_eq!(viewer_rows.len(), 2);
    assert!(viewer_rows.iter().all(
        |row| row.principal.as_ref() == Some(&viewer.record.principal)
            && row.via.as_deref() == Some("allowlist")
    ));
    assert!(viewer_rows
        .iter()
        .any(|row| row.action == "viewer_login" && row.read_scope == Some(vec![Scope::Fleet])));
    assert!(
        viewer_rows
            .iter()
            .any(|row| row.action == "viewer_subscribe"
                && row.read_scope == Some(vec![scope.clone()]))
    );
}

#[test]
fn vr8_group_scope_is_verified_and_ambiguous_sources_do_not_union() {
    let (directory, mut config, expiry) = fixture();
    let authority = Authority::open(directory.path(), config.clone()).unwrap();
    let combined = login(&authority, &claims(VIEWER, &["reviewers"])).unwrap();
    assert_eq!(combined.record.absolute_expires_at, expiry - 20);
    let group = claims("other@example.test", &["reviewers"]);
    assert_eq!(
        login(&authority, &group).unwrap().record.principal,
        combined.record.principal
    );
    let mut wrong = group;
    wrong.iss = "https://wrong.example.test".into();
    assert!(login(&authority, &wrong).is_err());
    assert!(login(&authority, &claims("other@example.test", &[])).is_err());
    let mut reused_email = claims(VIEWER, &[]);
    reused_email.sub = "another-subject".into();
    assert!(login(&authority, &reused_email).is_err());
    let mut owner = claims(OWNER, &["reviewers"]);
    owner.sub = "owner-subject".into();
    assert!(matches!(
        login(&authority, &owner),
        Err(AuthorityError::RoleConflict)
    ));
    assert!(authority
        .audit_records()
        .unwrap()
        .iter()
        .any(|row| row.action == "role_conflict"));
    config.viewer_policy.viewer_groups[0].scope = vec![Scope::Node {
        node: "here".into(),
    }];
    authority.apply_viewer_policy(config.viewer_policy).unwrap();
    assert!(matches!(
        login(&authority, &claims(VIEWER, &["reviewers"])),
        Err(AuthorityError::ViewerPolicy(
            "matching viewer entries must have identical scopes"
        ))
    ));
    let audit = authority.audit_records().unwrap();
    let names = audit
        .iter()
        .find(|row| row.action == "viewer_policy_conflict")
        .unwrap()
        .outcome
        .as_deref()
        .unwrap();
    assert!(names.contains(VIEWER) && names.contains("reviewers"));
}

#[test]
fn g10_fresh_legacy_viewer_cannot_switch_to_owner_before_its_lease_ends() {
    let (directory, config, _) = fixture();
    let authority = Authority::open(directory.path(), config).unwrap();
    let viewer = login(&authority, &claims("reviewer@example.test", &["reviewers"])).unwrap();
    assert_eq!(viewer.record.class, Class::Viewer);
    assert!(matches!(
        login(&authority, &claims(OWNER, &[])),
        Err(AuthorityError::RoleConflict),
    ));
    assert!(authority.audit_records().unwrap().iter().any(|row| {
        row.action == "role_conflict" && row.principal.as_deref() == Some(&viewer.record.principal)
    }));
    authority.revoke(&viewer.record.record_id).unwrap();
    assert_eq!(
        login(&authority, &claims(OWNER, &[])).unwrap().record.class,
        Class::Browser
    );
}

#[test]
fn g10_legacy_viewer_retains_original_expiry_on_extension() {
    let (directory, config, expiry) = fixture();
    let authority = Authority::open(directory.path(), config.clone()).unwrap();
    let viewer = login(&authority, &claims(VIEWER, &[])).unwrap();

    let mut extended = config.viewer_policy.clone();
    extended.viewer_allowlist[0].expires_at = expiry + 100;
    authority.apply_viewer_policy(extended).unwrap();
    let admitted = authority
        .admit(&viewer.handle, Carrier::Cookie)
        .expect("extending a legacy viewer entry must retain its session");
    assert_eq!(
        admitted.absolute_expires_at,
        viewer.record.absolute_expires_at
    );

    let mut shortened = config.viewer_policy;
    shortened.viewer_allowlist[0].expires_at = expiry - 100;
    authority.apply_viewer_policy(shortened).unwrap();
    assert!(authority.admit(&viewer.handle, Carrier::Cookie).is_err());
}
