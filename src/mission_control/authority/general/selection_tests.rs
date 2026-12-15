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
        display_name: None,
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
        preset: Some(GrantPreset::Operator), grant_name, ..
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

#[test]
fn g2_subject_selector_narrows_email_owner_and_revokes_on_apply() {
    let (dir, mut config) = fixture(policy(json!([
        {"name":"email-owner", "match":{"email":"owner@example.test"}, "preset":"owner", "expires_at":"never"},
        {"name":"other-owner", "match":{"email":"other@example.test"}, "preset":"owner", "expires_at":"never"}
    ])));
    config.allowlist.clear();
    let authority = Authority::open(dir.path(), config).unwrap();
    let issued = authority
        .login_with_grants(
            &claims(ISSUER, Some("owner@example.test"), "sub-1", &[]),
            ISSUER,
            None,
            None,
            &[],
            None,
        )
        .unwrap();
    assert_eq!(issued.record.grants, Grants::Owner);

    authority
        .apply_login_policy(
            ViewerPolicy::default(),
            Some(policy(json!([
                {"name":"email-owner", "match":{"email":"owner@example.test"}, "preset":"owner", "expires_at":"never"},
                {"name":"other-owner", "match":{"email":"other@example.test"}, "preset":"owner", "expires_at":"never"},
                {"name":"sub-narrow", "match":{"subject":{"iss":ISSUER,"sub":"sub-1"}},
                 "permissions":["observe","send"], "scope":[{"kind":"node","node":"here"}], "expires_at":"never"}
            ]))),
        )
        .unwrap();
    assert!(authority.admit(&issued.handle, Carrier::Cookie).is_err());

    let narrowed = authority
        .login_with_grants(
            &claims(ISSUER, Some("owner@example.test"), "sub-1", &[]),
            ISSUER,
            None,
            None,
            &[],
            None,
        )
        .unwrap();
    assert_eq!(narrowed.record.class, Class::Browser);
    assert!(narrowed
        .record
        .grants
        .is_coarse_projection(narrowed.record.class));
    assert!(!narrowed.record.grants.allows_device());
    assert!(narrowed.record.grants.has_permission(Permission::Send));
    assert!(!narrowed.record.grants.has_permission(Permission::Admin));
    assert!(authority
        .mint_machine(&narrowed.record.principal, "m", vec![Scope::Fleet], None, 1)
        .is_err());

    let other_sub = authority
        .login_with_grants(
            &claims(ISSUER, Some("other@example.test"), "sub-2", &[]),
            ISSUER,
            None,
            None,
            &[],
            None,
        )
        .unwrap();
    assert_eq!(other_sub.record.grants, Grants::Owner);
}

#[test]
fn g2_arbitrary_permissions_enforce_admin_device_and_projection() {
    let expiry = now() + 300;
    let (dir, mut config) = fixture(policy(json!([
        {"name":"custom-admin", "match":{"subject":{"iss":ISSUER,"sub":"admin-sub"}},
         "permissions":["admin","observe_full","observe"], "scope":[{"kind":"node","node":"here"}], "expires_at":expiry},
        {"name":"coarse-admin", "match":{"subject":{"iss":ISSUER,"sub":"coarse-sub"}},
         "permissions":["admin","observe"], "scope":[{"kind":"node","node":"here"}], "expires_at":expiry},
        {"name":"custom-device", "match":{"subject":{"iss":ISSUER,"sub":"dev-sub"}},
         "permissions":["device","observe"], "scope":[{"kind":"node","node":"here"}], "expires_at":"never"}
    ])));
    config.allowlist.clear();
    let authority = Authority::open(dir.path(), config).unwrap();

    let admin_user = authority
        .login_with_grants(
            &claims(ISSUER, None, "admin-sub", &[]),
            ISSUER,
            None,
            None,
            &[],
            None,
        )
        .unwrap();
    assert!(!admin_user
        .record
        .grants
        .is_coarse_projection(admin_user.record.class));
    assert!(!admin_user.record.grants.allows_device());
    assert!(matches!(
        authority.mint_machine_with_permissions(
            &admin_user.record.principal,
            "m-send-escalate",
            vec![Scope::Node {
                node: "here".into(),
            }],
            None,
            2,
            Some(vec![Permission::Send]),
        ),
        Err(AuthorityError::Denied)
    ));
    assert!(matches!(
        authority.mint_machine_with_permissions(
            &admin_user.record.principal,
            "m-fleet-escalate",
            vec![Scope::Fleet],
            None,
            2,
            Some(vec![Permission::ObserveFull]),
        ),
        Err(AuthorityError::Denied)
    ));
    let machine = authority
        .mint_machine_with_permissions(
            &admin_user.record.principal,
            "m-obs",
            vec![Scope::Node {
                node: "here".into(),
            }],
            None,
            2,
            Some(vec![Permission::ObserveFull]),
        )
        .unwrap();
    assert!(authority.admit(&machine.handle, Carrier::Bearer).is_ok());

    let coarse_user = authority
        .login_with_grants(
            &claims(ISSUER, None, "coarse-sub", &[]),
            ISSUER,
            None,
            None,
            &[],
            None,
        )
        .unwrap();
    let coarse_machine = authority
        .mint_machine(
            &coarse_user.record.principal,
            "m-coarse",
            vec![Scope::Node {
                node: "here".into(),
            }],
            None,
            2,
        )
        .unwrap();
    assert!(coarse_machine
        .record
        .grants
        .is_coarse_projection(coarse_machine.record.class));

    let dev_user = authority
        .login_with_grants(
            &claims(ISSUER, None, "dev-sub", &[]),
            ISSUER,
            None,
            None,
            &[],
            None,
        )
        .unwrap();
    assert!(dev_user
        .record
        .grants
        .is_coarse_projection(dev_user.record.class));
    assert!(dev_user.record.grants.allows_device());
    assert!(authority
        .mint_machine(&dev_user.record.principal, "m", vec![Scope::Fleet], None, 1)
        .is_err());
}

#[test]
fn g2_subject_narrows_allowlist_owner_and_revokes_machine_and_delegated() {
    let (dir, config) = fixture(GrantPolicy::default());
    let authority = Authority::open(dir.path(), config.clone()).unwrap();
    let owner = authority
        .login_with_grants(
            &claims(ISSUER, Some("owner@example.test"), "sub-1", &[]),
            ISSUER,
            None,
            None,
            &[],
            None,
        )
        .unwrap();
    let machine = authority
        .mint_machine(&owner.record.principal, "m1", vec![Scope::Fleet], None, 2)
        .unwrap();
    let delegated = authority
        .mint_delegated(
            &owner.record.principal,
            crate::mission_control::authority::DelegatedGrant {
                holder: "agent".into(),
                verbs: vec!["send".into()],
                targets: vec![crate::mission_control::authority::Target {
                    node: "here".into(),
                    endpoint: "a@here".into(),
                }],
                presenter: None,
                expires_at: now() + 300,
                rate: 1,
                read_scope: None,
                confirm_verbs: Vec::new(),
            },
        )
        .unwrap();
    assert!(authority.admit(&machine.handle, Carrier::Bearer).is_ok());

    let mut narrowed_config = config;
    narrowed_config.grant_policy = policy(json!([
        {"name":"narrow-sub", "match":{"subject":{"iss":ISSUER,"sub":"sub-1"}},
         "preset":"operator", "scope":[{"kind":"node","node":"here"}], "expires_at":"never"}
    ]));
    authority
        .apply_login_policy(
            ViewerPolicy::default(),
            Some(narrowed_config.grant_policy.clone()),
        )
        .unwrap();
    assert!(matches!(
        authority.admit(&machine.handle, Carrier::Bearer),
        Err(AuthorityError::Denied)
    ));
    assert!(matches!(
        authority.admit(&delegated.handle, Carrier::Bearer),
        Err(AuthorityError::Denied)
    ));
    assert!(authority
        .mint_machine(&owner.record.principal, "m2", vec![Scope::Fleet], None, 2)
        .is_err());
    drop(authority);

    let reopened = Authority::open(dir.path(), narrowed_config).unwrap();
    assert!(matches!(
        reopened.admit(&owner.handle, Carrier::Cookie),
        Err(AuthorityError::Denied)
    ));
    assert!(matches!(
        reopened.admit(&machine.handle, Carrier::Bearer),
        Err(AuthorityError::Denied)
    ));
}

#[test]
fn g2_subject_selector_requires_matching_issuer() {
    let (dir, mut config) = fixture(policy(json!([
        {"name":"other-iss-sub", "match":{"subject":{"iss":"https://other.example.test","sub":"sub-1"}},
         "preset":"viewer", "scope":[{"kind":"node","node":"here"}], "expires_at":"never"},
        {"name":"email-owner", "match":{"email":"owner@example.test"},
         "preset":"owner", "expires_at":"never"}
    ])));
    config.allowlist.clear();
    let authority = Authority::open(dir.path(), config).unwrap();
    let logged = authority
        .login_with_grants(
            &claims(ISSUER, Some("owner@example.test"), "sub-1", &[]),
            ISSUER,
            None,
            None,
            &[],
            None,
        )
        .unwrap();
    assert_eq!(logged.record.grants, Grants::Owner);
}

#[test]
fn g2_email_owner_regranted_without_admin_loses_machine_and_mint() {
    let (dir, mut config) = fixture(policy(json!([
        {"name":"email-owner", "match":{"email":"owner@example.test"},
         "preset":"owner", "expires_at":"never"}
    ])));
    config.allowlist.clear();
    let authority = Authority::open(dir.path(), config).unwrap();
    let owner = authority
        .login_with_grants(
            &claims(ISSUER, Some("owner@example.test"), "sub-1", &[]),
            ISSUER,
            None,
            None,
            &[],
            None,
        )
        .unwrap();
    let machine = authority
        .mint_machine(&owner.record.principal, "m1", vec![Scope::Fleet], None, 2)
        .unwrap();
    assert!(authority.admit(&machine.handle, Carrier::Bearer).is_ok());

    authority
        .apply_login_policy(
            ViewerPolicy::default(),
            Some(policy(json!([
                {"name":"email-op", "match":{"email":"owner@example.test"},
                 "preset":"operator", "scope":[{"kind":"node","node":"here"}], "expires_at":"never"}
            ]))),
        )
        .unwrap();
    assert!(matches!(
        authority.admit(&machine.handle, Carrier::Bearer),
        Err(AuthorityError::Denied)
    ));
    assert!(authority
        .mint_machine(&owner.record.principal, "m2", vec![Scope::Fleet], None, 2)
        .is_err());
}

#[test]
fn g2_upgrade_from_g1_decision_without_permissions_survives_restart() {
    let (dir, mut config) = fixture(policy(json!([
        {"name":"operators", "match":{"group":"ops"},
         "preset":"operator", "scope":[{"kind":"node","node":"here"}], "expires_at":"never"}
    ])));
    config.allowlist.clear();
    let authority = Authority::open(dir.path(), config.clone()).unwrap();
    let logged = login(&authority, None, "op-1", &["ops"]).unwrap();
    drop(authority);

    let conn = rusqlite::Connection::open(dir.path().join("authority.sqlite")).unwrap();
    let raw: String = conn
        .query_row(
            "SELECT decision FROM general_records WHERE record_id = ?1",
            [&logged.record.record_id],
            |row| row.get(0),
        )
        .unwrap();
    let mut parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();
    parsed["chosen"]
        .as_object_mut()
        .unwrap()
        .remove("permissions");
    conn.execute(
        "UPDATE general_records SET decision = ?1 WHERE record_id = ?2",
        rusqlite::params![parsed.to_string(), &logged.record.record_id],
    )
    .unwrap();
    drop(conn);

    let reopened = Authority::open(dir.path(), config).unwrap();
    let admitted = reopened.admit(&logged.handle, Carrier::Cookie).unwrap();
    assert!(admitted.grants.has_permission(Permission::Operate));
    assert!(!admitted.grants.is_coarse_projection(admitted.class));
}

#[test]
fn g2_narrowed_minter_revokes_out_of_scope_machine_and_keeps_in_scope_control() {
    let (dir, mut config) = fixture(policy(json!([
        {"name":"fleet-owner", "match":{"email":"owner@example.test"},
         "preset":"owner", "expires_at":"never"}
    ])));
    config.allowlist.clear();
    let authority = Authority::open(dir.path(), config).unwrap();
    let owner = authority
        .login_with_grants(
            &claims(ISSUER, Some("owner@example.test"), "sub-1", &[]),
            ISSUER,
            None,
            None,
            &[],
            None,
        )
        .unwrap();

    let fleet_machine = authority
        .mint_machine_with_permissions(
            &owner.record.principal,
            "m-fleet",
            vec![Scope::Fleet],
            None,
            2,
            Some(vec![Permission::Send]),
        )
        .unwrap();
    let here_machine = authority
        .mint_machine_with_permissions(
            &owner.record.principal,
            "m-here",
            vec![Scope::Node {
                node: "here".into(),
            }],
            None,
            2,
            Some(vec![Permission::Send]),
        )
        .unwrap();
    assert!(authority
        .admit(&fleet_machine.handle, Carrier::Bearer)
        .is_ok());
    assert!(authority
        .admit(&here_machine.handle, Carrier::Bearer)
        .is_ok());

    authority
        .apply_login_policy(
            ViewerPolicy::default(),
            Some(policy(json!([
                {"name":"here-admin", "match":{"email":"owner@example.test"},
                 "permissions":["admin","send","observe_full","observe"],
                 "scope":[{"kind":"node","node":"here"}], "expires_at":"never"}
            ]))),
        )
        .unwrap();
    assert!(matches!(
        authority.admit(&fleet_machine.handle, Carrier::Bearer),
        Err(AuthorityError::Denied)
    ));
    assert!(authority
        .admit(&here_machine.handle, Carrier::Bearer)
        .is_ok());
}
