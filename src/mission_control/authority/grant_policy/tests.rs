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
        let matches = policy.matching(Some(email), &groups, 100);
        let decision = GrantPolicy::resolve(&matches).unwrap().unwrap();
        assert_eq!(decision.chosen.preset, preset);
        assert_eq!(decision.chosen.scope, [scope]);
        assert_eq!(decision.chosen.name, name);
        assert_eq!(decision.shadowed, ["wide"]);
    }
    let matches = policy.matching(Some("someone@example.test"), &groups, 100);
    let decision = GrantPolicy::resolve(&matches).unwrap().unwrap();
    assert_eq!(decision.chosen.preset, GrantPreset::Operator);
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
    let matches = policy.matching(None, &["a".into(), "b".into()], 100);
    assert_eq!(
        GrantPolicy::resolve(&matches).unwrap_err().entries,
        ["left", "right"]
    );
    let matches = policy.matching(None, &["a".into(), "c".into()], 100);
    let decision = GrantPolicy::resolve(&matches).unwrap().unwrap();
    assert_eq!(decision.chosen.name, "left");
    assert_eq!(decision.chosen.expires_at, Some(125));
    assert_eq!(decision.coalesced, ["same"]);
    let reversed = [&policy.entries[2], &policy.entries[0]];
    assert_eq!(GrantPolicy::resolve(&reversed).unwrap().unwrap(), decision);
    assert!(policy.matching(None, &["c".into()], 125).is_empty());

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
    for (entry, unit) in [
        (
            json!({"match":{"email":"e"}, "preset":"owner", "permissions":["observe"], "expires_at":"never"}),
            "G2",
        ),
        (
            json!({"match":{"email":"e"}, "permissions":["observe"], "expires_at":"never"}),
            "G2",
        ),
        (
            json!({"match":{"subject":{"iss":"i","sub":"s"}}, "preset":"owner", "expires_at":"never"}),
            "G2",
        ),
        (
            json!({"match":{"email":"e"}, "preset":"approver", "expires_at":"never"}),
            "G3",
        ),
        (
            json!({"match":{"email":"e"}, "preset":"owner", "expires_at":"never","allow_same_lineage":true}),
            "G4",
        ),
    ] {
        let error = policy(json!([entry])).unwrap_err().to_string();
        assert!(error.contains(&format!("requires unit {unit}")), "{error}");
    }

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
        let error = GrantPolicy::new(
            serde_json::from_value(json!([{
                "name":"owner", "match":{"email":"e"}, "preset":"owner",
                "scope":scope, "expires_at":"never"
            }]))
            .unwrap(),
            "groups".into(),
            &["here".into()],
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("owner:") && error.contains("unit G2"),
            "{error}"
        );
    }
}
