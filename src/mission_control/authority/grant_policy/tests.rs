use super::*;
use serde_json::json;

fn policy(entries: Value) -> Result<GrantPolicy, GrantPolicyError> {
    GrantPolicy::new(
        serde_json::from_value(entries).unwrap(),
        "memberships".into(),
        &["here".into(), "there".into()],
    )
}

#[test]
fn email_grants_win_without_union_including_when_they_narrow_access() {
    let policy = policy(json!([
        { "name":"wide", "match":{"group":"admins"}, "preset":"operator",
          "scope":[{"kind":"fleet"}], "expires_at":"never" },
        { "name":"owner", "match":{"email":"owner@example.test"}, "preset":"owner", "expires_at":"never" },
        { "name":"narrow", "match":{"email":"viewer@example.test"}, "preset":"viewer",
          "scope":[{"kind":"node","node":"here"}], "expires_at":120 }
    ]))
    .unwrap();
    let groups = ["admins".into()];
    for (email, preset, scope, name) in [
        (
            "owner@example.test",
            GrantPreset::Owner,
            Scope::Fleet,
            "owner",
        ),
        (
            "viewer@example.test",
            GrantPreset::Viewer,
            Scope::Node {
                node: "here".into(),
            },
            "narrow",
        ),
    ] {
        let matches = policy.matching(None, Some(email), &groups, 100);
        let decision = GrantPolicy::resolve(&matches).unwrap().unwrap();
        assert_eq!(decision.chosen.preset, Some(preset));
        assert_eq!(decision.chosen.scope, [scope]);
        assert_eq!(decision.chosen.name, name);
        assert_eq!(decision.shadowed, ["wide"]);
    }
    let matches = policy.matching(None, Some("someone@example.test"), &groups, 100);
    let decision = GrantPolicy::resolve(&matches).unwrap().unwrap();
    assert_eq!(decision.chosen.preset, Some(GrantPreset::Operator));
    assert_eq!(decision.chosen.expiry_limit(), i64::MAX);
    assert_eq!(policy.groups_claim(), Some("memberships"));
}

#[test]
fn winning_tier_conflicts_never_fall_through_and_identical_entries_coalesce() {
    let policy = policy(json!([
        { "name":"left", "match":{"group":"a"}, "preset":"viewer",
          "scope":[{"kind":"node","node":"here"}], "expires_at":130 },
        { "name":"right", "match":{"group":"b"}, "preset":"viewer",
          "scope":[{"kind":"node","node":"there"}], "expires_at":120 },
        { "name":"same", "match":{"group":"c"}, "preset":"viewer",
          "scope":[{"kind":"node","node":"here"}], "expires_at":125 }
    ]))
    .unwrap();
    let matches = policy.matching(None, None, &["a".into(), "b".into()], 100);
    assert_eq!(
        GrantPolicy::resolve(&matches).unwrap_err().entries,
        ["left", "right"]
    );
    let matches = policy.matching(None, None, &["a".into(), "c".into()], 100);
    let decision = GrantPolicy::resolve(&matches).unwrap().unwrap();
    assert_eq!(decision.chosen.name, "left");
    assert_eq!(decision.chosen.expires_at, Some(125));
    assert_eq!(decision.coalesced, ["same"]);
    let reversed = [&policy.entries[2], &policy.entries[0]];
    assert_eq!(GrantPolicy::resolve(&reversed).unwrap().unwrap(), decision);
    assert!(policy.matching(None, None, &["c".into()], 125).is_empty());

    let legacy_owner = GrantEntry::legacy_owner("owner@example.test");
    let mut email_grant = policy.entries[0].clone();
    email_grant.selector = legacy_owner.selector.clone();
    assert_eq!(
        GrantPolicy::resolve(&[&legacy_owner, &email_grant, &policy.entries[1]]).unwrap_err(),
        GrantConflict {
            entries: ["allowlist[owner@example.test]".into(), "left".into()].into(),
            shadowed: vec!["right".into()],
            legacy_viewer_only: false,
        },
    );
    let mut legacy_viewer = policy.entries[0].clone();
    legacy_viewer.legacy_viewer = true;
    let conflict = GrantPolicy::resolve(&[&legacy_owner, &legacy_viewer]).unwrap_err();
    assert_eq!(conflict.entries, ["allowlist[owner@example.test]", "left"]);
    assert!(!conflict.legacy_viewer_only);
    let conflict = GrantPolicy::resolve(&[&legacy_viewer, &policy.entries[1]]).unwrap_err();
    assert!(conflict.legacy_viewer_only);
}

#[test]
fn config_refuses_unsupported_units_and_names_conflicting_emails() {
    let error = policy(json!([{
        "match":{"email":"e"}, "preset":"owner", "expires_at":"never", "allow_same_lineage":true
    }]))
    .unwrap_err()
    .to_string();
    assert!(error.contains("requires unit G4"), "{error}");

    assert!(policy(json!([
        {"match":{"email":"e"}, "preset":"owner", "permissions":["observe"], "expires_at":"never"}
    ]))
    .is_err());
    assert!(policy(json!([
        {"match":{"email":"e"}, "permissions":["observe"], "expires_at":"never"}
    ]))
    .is_err());

    let error = policy(json!([
        { "name":"first", "match":{"email":"e"}, "preset":"owner", "expires_at":"never" },
        { "name":"second", "match":{"email":"e"}, "preset":"viewer",
          "scope":[{"kind":"node","node":"here"}], "expires_at":"never" }
    ]))
    .unwrap_err()
    .to_string();
    assert!(
        error.contains("first") && error.contains("second"),
        "{error}"
    );
}

#[test]
fn parse_requires_nonempty_scope_and_expiry_without_a_legacy_ceiling() {
    let policy = policy(json!([
        { "match":{"email":"e"}, "preset":"viewer",
          "scope":[{"kind":"node","node":"here"}], "expires_at":31_536_000 }
    ]))
    .unwrap();
    assert_eq!(policy.entries[0].name, "grants[0]");
    assert_eq!(policy.groups_claim(), None);

    let check_invalid = |mut entry: Value, field: &str| {
        let entry = entry.as_object_mut().unwrap();
        entry.remove(field);
        assert!(GrantPolicy::new(
            serde_json::from_value(json!([entry])).unwrap(),
            "groups".into(),
            &["here".into()],
        )
        .is_err());
    };
    let entry = json!({"match":{"email":"e"}, "preset":"viewer",
                      "scope":[{"kind":"node","node":"here"}], "expires_at":"never"});
    for field in ["match", "preset", "scope", "expires_at"] {
        check_invalid(entry.clone(), field);
    }
    for scope in [
        json!([{"kind":"node","node":"here"}]),
        json!([{"kind":"fleet"},{"kind":"fleet"}]),
    ] {
        assert!(GrantPolicy::new(
            serde_json::from_value(json!([{
                "name":"owner", "match":{"email":"e"}, "preset":"owner",
                "scope":scope, "expires_at":"never"
            }]))
            .unwrap(),
            "groups".into(),
            &["here".into()],
        )
        .is_ok());
    }
}

#[test]
fn g2_subject_selector_beats_email_and_group_and_arbitrary_permissions_parse() {
    let gp = policy(json!([
        { "name":"wide", "match":{"group":"admins"}, "preset":"operator",
          "scope":[{"kind":"fleet"}], "expires_at":"never" },
        { "name":"email-owner", "match":{"email":"owner@example.test"}, "preset":"owner",
          "expires_at":"never" },
        { "name":"sub-narrow", "match":{"subject":{"iss":"https://idp.test","sub":"sub-1"}},
          "permissions":["send","observe","send"],
          "scope":[{"kind":"node","node":"here"}], "expires_at":"never" }
    ]))
    .unwrap();
    let groups = ["admins".into()];

    let narrowed = gp.matching(
        Some(("https://idp.test", "sub-1")),
        Some("owner@example.test"),
        &groups,
        100,
    );
    let decision = GrantPolicy::resolve(&narrowed).unwrap().unwrap();
    assert_eq!(decision.chosen.name, "sub-narrow");
    assert_eq!(decision.chosen.preset, None);
    assert_eq!(
        decision.chosen.permissions,
        vec![Permission::Observe, Permission::Send]
    );
    assert_eq!(decision.shadowed, ["wide", "email-owner"]);

    let other_sub = gp.matching(
        Some(("https://idp.test", "sub-2")),
        Some("owner@example.test"),
        &groups,
        100,
    );
    let decision = GrantPolicy::resolve(&other_sub).unwrap().unwrap();
    assert_eq!(decision.chosen.name, "email-owner");
    assert_eq!(decision.shadowed, ["wide"]);

    let conflict = policy(json!([
        { "name":"s1", "match":{"subject":{"iss":"https://idp.test","sub":"sub-1"}},
          "permissions":["observe"], "scope":[{"kind":"node","node":"here"}], "expires_at":"never" },
        { "name":"s2", "match":{"subject":{"iss":"https://idp.test","sub":"sub-1"}},
          "permissions":["observe","send"], "scope":[{"kind":"node","node":"here"}], "expires_at":"never" }
    ]))
    .unwrap_err()
    .to_string();
    assert!(
        conflict.contains("s1") && conflict.contains("s2"),
        "{conflict}"
    );

    for bad in [
        json!({"match":{"email":"e"}, "permissions":[], "scope":[{"kind":"fleet"}], "expires_at":"never"}),
        json!({"match":{"email":"e"}, "permissions":["unknown_perm"], "scope":[{"kind":"fleet"}], "expires_at":"never"}),
        json!({"match":{"subject":{"iss":"","sub":"s"}}, "permissions":["observe"], "scope":[{"kind":"fleet"}], "expires_at":"never"}),
    ] {
        assert!(policy(json!([bad])).is_err());
    }
}

#[test]
fn g2_coalescing_prefers_owner_preset_over_custom_regardless_of_name() {
    let owner_permissions: Vec<String> = GrantPreset::Owner
        .permissions()
        .iter()
        .map(|p| {
            serde_json::to_value(p)
                .unwrap()
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    let policy = policy(json!([
        { "name":"a-custom", "match":{"group":"ops"},
          "permissions":owner_permissions, "scope":[{"kind":"fleet"}], "expires_at":"never" },
        { "name":"z-owner", "match":{"group":"admin"},
          "preset":"owner", "expires_at":"never" }
    ]))
    .unwrap();
    let matches = policy.matching(
        Some(("https://idp.test", "sub")),
        [],
        &["ops".into(), "admin".into()],
        0,
    );
    let decision = GrantPolicy::resolve(&matches).unwrap().unwrap();
    assert_eq!(decision.chosen.name, "z-owner");
    assert_eq!(decision.chosen.preset, Some(GrantPreset::Owner));
}

#[test]
fn g3_approver_preset_has_scoped_review_and_approval_permissions() {
    let parsed = policy(json!([{
        "match": {"email": "approver@example.test"},
        "preset": "approver",
        "scope": [{"kind": "node", "node": "here"}],
        "expires_at": 200
    }]))
    .unwrap();
    let entry = &parsed.entries[0];
    assert_eq!(entry.preset.unwrap().name(), "approver");
    assert_eq!(
        entry.scope,
        vec![Scope::Node {
            node: "here".into()
        }]
    );
    assert_eq!(entry.expires_at, Some(200));
    assert!(policy(json!([{
        "match": {"email": "approver@example.test"},
        "preset": "approver",
        "expires_at": "never"
    }]))
    .is_err());
    assert_eq!(
        serde_json::to_value(&entry.permissions).unwrap(),
        json!(["observe_full", "executor_observe", "approve"])
    );
}

#[test]
fn g3_explicit_approval_is_distinct_and_replaces_decide_config() {
    let parsed = policy(json!([
        {"match":{"email":"e"}, "permissions":["approve"], "scope":[{"kind":"fleet"}], "expires_at":"never"},
        {"match":{"email":"o"}, "permissions":["send","operate"], "scope":[{"kind":"fleet"}], "expires_at":"never"}
    ]))
    .unwrap();
    let approve = Permission::Approve;
    assert!(parsed.entries[0].has_permission(approve));
    assert!(!parsed.entries[1].has_permission(approve));
    let retired = policy(json!([{
        "match":{"email":"old"}, "permissions":["decide"],
        "scope":[{"kind":"fleet"}], "expires_at":"never"
    }]))
    .unwrap_err();
    assert!(retired.to_string().contains("use approve"));
    assert!(GrantPreset::Owner.permissions().contains(&approve));
    assert!(!GrantPreset::Operator.permissions().contains(&approve));
}
