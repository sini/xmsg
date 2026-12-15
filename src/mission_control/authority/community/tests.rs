//! Oracle cells for the community principal. Every identity, token and email here is synthetic.

use super::*;
use serde_json::json;
use std::{net::TcpListener, path::PathBuf};

const PROVIDER: &str = "fixture";
const DIGEST: &str = "fixture-digest-1";
const COMMUNITY_ISS: &str = "https://community.fixture.test";
const OTHER_ISS: &str = "https://replacement.fixture.test";
const KANIDM: &str = "https://kanidm.fixture.test";
const OWNER_EMAIL: &str = "owner@example.test";
const SPARE_OWNER_EMAIL: &str = "spare-owner@example.test";

fn state_dir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir().unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    directory
}

fn configured() -> AuthorityConfig {
    AuthorityConfig {
        allowlist: vec![OWNER_EMAIL.into(), SPARE_OWNER_EMAIL.into()],
        nodes: vec!["here".into(), "there".into()],
        community: CommunityConfig {
            enable: true,
            ..CommunityConfig::default()
        },
        ..AuthorityConfig::default()
    }
}

fn open(config: AuthorityConfig) -> (tempfile::TempDir, Arc<Authority>) {
    let directory = state_dir();
    let authority = Authority::open(directory.path(), config).unwrap();
    authority
        .apply_community_providers(HashMap::from([(PROVIDER.into(), DIGEST.into())]))
        .unwrap();
    (directory, authority)
}

fn claims(iss: &str, sub: &str, email: Option<&str>) -> VerifiedClaims {
    VerifiedClaims {
        provider: iss.into(),
        iss: iss.into(),
        sub: sub.into(),
        email: email.map(str::to_owned),
        email_verified: email.is_some(),
        hd: None,
        groups: Vec::new(),
        display_name: None,
        preferred_username: None,
    }
}

fn member(sub: &str) -> VerifiedClaims {
    claims(COMMUNITY_ISS, sub, None)
}

fn count(authority: &Authority, table: &str) -> i64 {
    authority
        .locked()
        .unwrap()
        .conn
        .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .unwrap()
}

fn community_records(authority: &Authority) -> usize {
    authority
        .list()
        .unwrap()
        .iter()
        .filter(|record| record.class == Class::Community)
        .count()
}

fn audited(authority: &Authority, action: &str) -> bool {
    authority
        .audit_records()
        .unwrap()
        .iter()
        .any(|entry| entry.action == action)
}

fn grant_policy(entries: serde_json::Value, claim: &str) -> GrantPolicy {
    GrantPolicy::new(
        serde_json::from_value(entries).unwrap(),
        claim.into(),
        &["here".into(), "there".into()],
    )
    .unwrap()
}

/// A-1: a fixture-provider login is `(Community, Community)` with the three capabilities; the
/// owner control stays `(Browser, Owner)`; the owner path still refuses the stranger.
#[test]
fn a1_fixture_login_is_community_with_the_three_capabilities() {
    let (_directory, authority) = open(configured());
    let issued = authority
        .login_community(PROVIDER, DIGEST, &member("stranger"))
        .unwrap();
    assert_eq!(issued.record.class, Class::Community);
    assert_eq!(issued.record.grants, Grants::Community);
    assert_eq!(
        authority.community_capabilities(&issued.record),
        [
            CommunityCapability::PublicRoster,
            CommunityCapability::PublicMessages,
            CommunityCapability::PublicTranscripts,
        ]
    );
    assert!(authority.admit(&issued.handle, Carrier::Cookie).is_ok());
    assert!(audited(&authority, "community_login"));

    let owner = authority
        .login(OWNER_EMAIL, KANIDM, "owner-subject", None)
        .unwrap();
    assert_eq!(
        (owner.record.class, owner.record.grants.clone()),
        (Class::Browser, Grants::Owner)
    );
    assert!(authority.community_capabilities(&owner.record).is_empty());
    assert!(matches!(
        authority.login_with_grants(
            &claims(KANIDM, "stranger", Some("stranger@example.test")),
            KANIDM,
            None,
            None,
            &[],
            None,
        ),
        Err(AuthorityError::Denied)
    ));
    for (provider, digest) in [(PROVIDER, "fixture-digest-0"), ("unknown", DIGEST)] {
        assert!(matches!(
            authority.login_community(provider, digest, &member("stranger")),
            Err(AuthorityError::Denied)
        ));
    }

    let (_off_directory, off) = open(AuthorityConfig {
        community: CommunityConfig::default(),
        ..configured()
    });
    assert!(matches!(
        off.login_community(PROVIDER, DIGEST, &member("stranger")),
        Err(AuthorityError::Denied)
    ));
    assert_eq!(count(&off, "community_principals"), 0);

    let (_narrow_directory, narrow) = open(AuthorityConfig {
        community: CommunityConfig {
            enable: true,
            capabilities: vec![CommunityCapability::PublicRoster],
            ..CommunityConfig::default()
        },
        ..configured()
    });
    let issued = narrow
        .login_community(PROVIDER, DIGEST, &member("stranger"))
        .unwrap();
    assert_eq!(
        narrow.community_capabilities(&issued.record),
        [CommunityCapability::PublicRoster]
    );
}

/// A-2: a Kanidm login matching nothing keeps `grant_login_refused`; a community token whose
/// verified email is on the owner allowlist is community only.
#[test]
fn a2_no_cross_issuer_admission() {
    let (_directory, authority) = open(AuthorityConfig {
        grant_policy: grant_policy(
            json!([{"name":"viewers","match":{"group":"viewers"},"preset":"viewer",
                    "scope":[{"kind":"fleet"}],"expires_at":"never"}]),
            "groups",
        ),
        ..configured()
    });
    assert!(matches!(
        authority.login_with_grants(
            &claims(KANIDM, "nobody", Some("nobody@example.test")),
            KANIDM,
            None,
            Some("groups"),
            &[],
            None,
        ),
        Err(AuthorityError::Denied)
    ));
    assert!(audited(&authority, "grant_login_refused"));
    assert_eq!(count(&authority, "community_principals"), 0);
    assert_eq!(community_records(&authority), 0);

    for email in [OWNER_EMAIL, SPARE_OWNER_EMAIL] {
        let issued = authority
            .login_community(PROVIDER, DIGEST, &claims(COMMUNITY_ISS, email, Some(email)))
            .unwrap();
        assert_eq!(
            (issued.record.class, issued.record.grants),
            (Class::Community, Grants::Community),
            "{email}"
        );
    }
    assert_eq!(count(&authority, "owners"), 0, "no owner was bound");
}

/// A-3: a Kanidm login in a role conflict is refused and never becomes community.
#[test]
fn a3_role_conflict_is_never_downgraded() {
    let (_directory, authority) = open(AuthorityConfig {
        grant_policy: grant_policy(
            json!([
                {"name":"a-view","match":{"email":"a@example.test"},"preset":"viewer",
                 "scope":[{"kind":"node","node":"here"}],"expires_at":"never"},
                {"name":"b-view","match":{"email":"b@example.test"},"preset":"viewer",
                 "scope":[{"kind":"node","node":"there"}],"expires_at":"never"}
            ]),
            "operators",
        ),
        ..configured()
    });
    // Binding a@ to the subject first makes b@ on the same subject an equal-tier conflict.
    let bound = authority
        .login_with_grants(
            &claims(KANIDM, "subject", Some("a@example.test")),
            KANIDM,
            None,
            None,
            &[],
            None,
        )
        .unwrap();
    assert_eq!(bound.record.class, Class::Viewer);
    assert!(matches!(
        authority.login_with_grants(
            &claims(KANIDM, "subject", Some("b@example.test")),
            KANIDM,
            None,
            None,
            &[],
            None,
        ),
        Err(AuthorityError::RoleConflict)
    ));
    assert!(audited(&authority, "role_conflict"));
    assert_eq!(count(&authority, "community_principals"), 0);
    assert_eq!(community_records(&authority), 0);
}

fn socket() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let reader = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (writer, _) = listener.accept().unwrap();
    (writer, reader)
}

/// A-4: revoking the exact identity mid-stream pushes a revocation within the SLO, holds a
/// page already fetched, and refuses the next one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a4_revoke_mid_stream_ends_stream_and_cursor() {
    let (_directory, authority) = open(configured());
    let issued = authority
        .login_community(PROVIDER, DIGEST, &member("member"))
        .unwrap();
    let current = authority.admit(&issued.handle, Carrier::Cookie).unwrap();
    let (writer, _reader) = socket();
    let mut live = authority
        .register(&current, Instant::now() + Duration::from_secs(10), writer)
        .unwrap();
    assert_eq!(
        live.authorize_send(None, || 1).unwrap(),
        1,
        "open stream control"
    );

    authority
        .community_revoke(PROVIDER, COMMUNITY_ISS, "member")
        .unwrap();
    assert!(live
        .authorize_send(None, || panic!(
            "a fetched page was released after revocation"
        ))
        .is_err());
    let invalidation = tokio::time::timeout(authority.cutoff(), live.invalidated())
        .await
        .expect("revocation must reach the open stream")
        .unwrap();
    assert_eq!(invalidation.reason, InvalidationReason::Revoked);
    assert_eq!(
        invalidation.cutoff - invalidation.changed_at,
        authority.cutoff()
    );
    assert!(matches!(
        authority.admit(&issued.handle, Carrier::Cookie),
        Err(AuthorityError::Denied)
    ));
    assert!(audited(&authority, "community_revoked"));
}

/// A-5: idle principal rows are purged, a tombstone outlives the purge, and the tombstoned
/// identity stays refused.
#[test]
fn a5_idle_purge_keeps_tombstones() {
    let (_directory, authority) = open(configured());
    let at = now();
    for index in 0..40 {
        authority
            .login_community_at(PROVIDER, DIGEST, &member(&format!("m{index}")), at)
            .unwrap();
    }
    authority
        .login_community_at(PROVIDER, DIGEST, &member("banned"), at)
        .unwrap();
    authority
        .community_revoke(PROVIDER, COMMUNITY_ISS, "banned")
        .unwrap();
    assert_eq!(count(&authority, "community_principals"), 41);

    let later = at + 31 * 86_400;
    authority
        .login_community_at(PROVIDER, DIGEST, &member("fresh"), later)
        .unwrap();
    assert_eq!(
        count(&authority, "community_principals"),
        1,
        "idle rows purged"
    );
    assert_eq!(count(&authority, "community_revoked"), 1, "tombstone kept");
    assert!(audited(&authority, "community_purged"));
    assert!(matches!(
        authority.login_community_at(PROVIDER, DIGEST, &member("banned"), later),
        Err(AuthorityError::Denied)
    ));
}

/// Revoke and restore act on the exact `(provider, iss, sub)`: an issuer replaced under the
/// same provider id is a different identity, and restore leaves it untouched.
#[test]
fn revoke_and_restore_are_exact() {
    let (_directory, authority) = open(configured());
    let old = authority
        .login_community(PROVIDER, DIGEST, &member("same-sub"))
        .unwrap();
    authority
        .community_revoke(PROVIDER, COMMUNITY_ISS, "same-sub")
        .unwrap();
    let replacement = authority
        .login_community(PROVIDER, DIGEST, &claims(OTHER_ISS, "same-sub", None))
        .expect("the new issuer's same subject is not refused");
    assert_ne!(old.record.principal, replacement.record.principal);
    assert!(matches!(
        authority.login_community(PROVIDER, DIGEST, &member("same-sub")),
        Err(AuthorityError::Denied)
    ));
    authority
        .community_restore(PROVIDER, COMMUNITY_ISS, "same-sub")
        .unwrap();
    assert!(matches!(
        authority.community_restore(PROVIDER, COMMUNITY_ISS, "same-sub"),
        Err(AuthorityError::Denied)
    ));
    assert!(authority
        .admit(&replacement.handle, Carrier::Cookie)
        .is_ok());
    assert!(
        authority.admit(&old.handle, Carrier::Cookie).is_err(),
        "a restore does not revive revoked records"
    );
    assert!(authority
        .login_community(PROVIDER, DIGEST, &member("same-sub"))
        .is_ok());
    assert!(matches!(
        authority.community_revoke("Bad_Id", COMMUNITY_ISS, "same-sub"),
        Err(AuthorityError::Invalid)
    ));
}

/// Exact keys with both identities live: revoking A leaves B admitted, and restoring A leaves
/// B's tombstone.
#[test]
fn revoke_and_restore_are_exact_with_both_identities_live() {
    let (_directory, authority) = open(configured());
    let old = authority
        .login_community(PROVIDER, DIGEST, &member("same"))
        .unwrap();
    let new = authority
        .login_community(PROVIDER, DIGEST, &claims(OTHER_ISS, "same", None))
        .unwrap();
    authority
        .community_revoke(PROVIDER, COMMUNITY_ISS, "same")
        .unwrap();
    assert!(
        authority.admit(&old.handle, Carrier::Cookie).is_err(),
        "control: A revoked"
    );
    assert!(
        authority.admit(&new.handle, Carrier::Cookie).is_ok(),
        "revoking A must not end B's live record"
    );
    authority
        .community_revoke(PROVIDER, OTHER_ISS, "same")
        .unwrap();
    authority
        .community_restore(PROVIDER, COMMUNITY_ISS, "same")
        .unwrap();
    assert!(
        authority
            .login_community(PROVIDER, DIGEST, &claims(OTHER_ISS, "same", None))
            .is_err(),
        "restoring A must leave B's tombstone"
    );
    assert!(authority
        .login_community(PROVIDER, DIGEST, &member("same"))
        .is_ok());
}

/// A-6: a community handle is refused as Bearer, and admitted as Cookie only while its
/// principal row exists.
#[test]
fn a6_carrier_and_principal_row() {
    let (_directory, authority) = open(configured());
    let issued = authority
        .login_community(PROVIDER, DIGEST, &member("member"))
        .unwrap();
    assert!(matches!(
        authority.admit(&issued.handle, Carrier::Bearer),
        Err(AuthorityError::Denied)
    ));
    assert!(authority.admit(&issued.handle, Carrier::Cookie).is_ok());
    authority
        .locked()
        .unwrap()
        .conn
        .execute("DELETE FROM community_principals", [])
        .unwrap();
    assert!(matches!(
        authority.admit(&issued.handle, Carrier::Cookie),
        Err(AuthorityError::Forbidden)
    ));
}

/// A-6, digest arm: a record minted under a provider digest that is no longer current is not
/// entitled, at admission and at the write boundary even when no invalidation was pushed.
#[tokio::test]
async fn a6_stale_provider_digest_withdraws_at_the_write_boundary() {
    let (_directory, authority) = open(configured());
    let issued = authority
        .login_community(PROVIDER, DIGEST, &member("member"))
        .unwrap();
    let current = authority.admit(&issued.handle, Carrier::Cookie).unwrap();
    let (writer, _reader) = socket();
    let live = authority
        .register(&current, Instant::now() + Duration::from_secs(10), writer)
        .unwrap();
    assert_eq!(live.authorize_send(None, || 1).unwrap(), 1);
    authority
        .locked()
        .unwrap()
        .community_providers
        .insert(PROVIDER.into(), "fixture-digest-2".into());
    assert!(
        live.authorize_send(None, || panic!("stale digest released"))
            .is_err(),
        "table-only backstop"
    );
    assert!(matches!(
        authority.admit(&issued.handle, Carrier::Cookie),
        Err(AuthorityError::Forbidden)
    ));

    let (_directory, authority) = open(configured());
    let issued = authority
        .login_community(PROVIDER, DIGEST, &member("member"))
        .unwrap();
    let current = authority.admit(&issued.handle, Carrier::Cookie).unwrap();
    let (writer, _reader) = socket();
    let mut live = authority
        .register(&current, Instant::now() + Duration::from_secs(10), writer)
        .unwrap();
    authority.apply_community_providers(HashMap::new()).unwrap();
    let invalidation = tokio::time::timeout(authority.cutoff(), live.invalidated())
        .await
        .expect("provider removal must reach the open stream")
        .unwrap();
    assert_eq!(invalidation.reason, InvalidationReason::PolicyChanged);
    assert!(audited(&authority, "community_provider_changed"));
}

/// `community.enable = false` revokes every community record at apply, persistently.
#[test]
fn disabling_community_revokes_its_records_at_apply() {
    let directory = state_dir();
    let authority = Authority::open(directory.path(), configured()).unwrap();
    authority
        .apply_community_providers(HashMap::from([(PROVIDER.into(), DIGEST.into())]))
        .unwrap();
    let issued = authority
        .login_community(PROVIDER, DIGEST, &member("member"))
        .unwrap();
    drop(authority);
    let off = Authority::open(
        directory.path(),
        AuthorityConfig {
            community: CommunityConfig::default(),
            ..configured()
        },
    )
    .unwrap();
    assert!(off
        .list()
        .unwrap()
        .iter()
        .any(|record| record.record_id == issued.record.record_id && record.revoked));
    assert!(audited(&off, "community_disabled"));
}

/// L-2: budgets are per person: ten logins by one identity leave at most four live records.
#[test]
fn l2_one_person_holds_at_most_four_records() {
    let (_directory, authority) = open(configured());
    let issued: Vec<_> = (0..10)
        .map(|_| {
            authority
                .login_community(PROVIDER, DIGEST, &member("member"))
                .unwrap()
        })
        .collect();
    assert!(issued
        .iter()
        .all(|one| one.record.principal == issued[0].record.principal));
    let admitted = issued
        .iter()
        .filter(|one| authority.admit(&one.handle, Carrier::Cookie).is_ok())
        .count();
    assert_eq!(admitted, 4);
    assert!(
        authority.admit(&issued[9].handle, Carrier::Cookie).is_ok(),
        "the newest record is kept"
    );
    assert!(audited(&authority, "community_record_evicted"));
}

/// The configuration refuses values outside the closed set and the bounds.
#[test]
fn community_config_is_closed_and_bounded() {
    assert!(
        serde_json::from_value::<CommunityConfig>(json!({"capabilities":["observe_full"]}))
            .is_err()
    );
    assert!(serde_json::from_value::<CommunityConfig>(json!({"unknown":true})).is_err());
    let parsed: CommunityConfig = serde_json::from_value(json!({})).unwrap();
    assert!(!parsed.enable, "off by default");
    for bad in [
        CommunityConfig {
            records_per_principal: 0,
            ..CommunityConfig::default()
        },
        CommunityConfig {
            flows_per_ip: 300,
            ..CommunityConfig::default()
        },
        CommunityConfig {
            trusted_proxy_header: Some("bad header".into()),
            ..CommunityConfig::default()
        },
    ] {
        let directory = state_dir();
        assert!(matches!(
            Authority::open(
                directory.path(),
                AuthorityConfig {
                    community: bad,
                    ..configured()
                }
            ),
            Err(AuthorityError::Invalid)
        ));
    }
}

// A-6 census: every `_ =>` arm on `Class` or `Grants` in Mission Control's decision code, with
// how it decides `Community`. A new wildcard arm fails this cell until it is listed here.
const CENSUS: &[(&str, &str, &str)] = &[
    (
        "authority.rs",
        "match current.record.class {",
        "registration lease: no owner or admin deadline; the record's own expiry bounds it",
    ),
    (
        "budgets.rs",
        "match &record.grants {",
        "HTTP rate: the global ceiling (Community has no per-record rate)",
    ),
    (
        "command.rs",
        "let ceiling = match &record.grants {",
        "command rate: unreachable, admission refuses Community on the command route",
    ),
    (
        "command.rs",
        "let (actor, owner) = match &record.grants {",
        "command audit actor: the principal; unreachable for the same reason",
    ),
];

/// Wildcard arms whose sibling arms name `Class::`/`Grants::` variants (or `Self::` inside
/// `impl Class` and `impl Grants`): `(file, match header)`.
fn wildcard_arms(file: &str, source: &str) -> Vec<(String, String)> {
    let lines: Vec<&str> = source.lines().collect();
    let mut found = Vec::new();
    let mut in_class_or_grants = false;
    for (index, line) in lines.iter().enumerate() {
        // `Self::` arms name Class or Grants variants only inside their own impl blocks.
        if line.starts_with("impl") {
            in_class_or_grants =
                line.starts_with("impl Class ") || line.starts_with("impl Grants ");
        }
        let indent = line.len() - line.trim_start().len();
        if !line.trim_start().starts_with("_ =>") {
            continue;
        }
        let mut arms = Vec::new();
        let mut header = None;
        for above in lines[..index].iter().rev() {
            let trimmed = above.trim_start();
            if trimmed.is_empty() {
                continue;
            }
            let depth = above.len() - trimmed.len();
            if depth < indent {
                if trimmed.contains("match ") {
                    header = Some(trimmed.to_owned());
                }
                break;
            }
            if depth == indent {
                arms.push(trimmed);
            }
        }
        let on_class_or_grants = arms.iter().any(|arm| {
            let arm = arm.trim_start_matches("| ");
            arm.starts_with("Class::")
                || arm.starts_with("Grants::")
                || arm.starts_with("super::authority::Class::")
                || arm.starts_with("super::authority::Grants::")
                || (in_class_or_grants && arm.starts_with("Self::"))
        });
        if let (Some(header), true) = (header, on_class_or_grants) {
            found.push((file.to_owned(), header));
        }
    }
    found
}

#[test]
fn a6_census_of_wildcard_arms_on_class_and_grants() {
    let planted =
        "    match record.class {\n        Class::Browser => 1,\n        _ => 2,\n    }\n";
    assert_eq!(
        wildcard_arms("planted.rs", planted),
        [("planted.rs".to_owned(), "match record.class {".to_owned())],
        "scanner positive control"
    );
    let planted_self = "impl Grants {\n    fn f(&self) -> bool {\n        match self {\n            Self::Owner => true,\n            _ => false,\n        }\n    }\n}\n";
    assert_eq!(
        wildcard_arms("planted.rs", planted_self),
        [("planted.rs".to_owned(), "match self {".to_owned())],
        "scanner positive control: Self:: arms inside impl Grants"
    );
    let other_self = "impl Delta {\n    fn f(&self) -> bool {\n        match self {\n            Self::Exchange => true,\n            _ => false,\n        }\n    }\n}\n";
    assert!(
        wildcard_arms("planted.rs", other_self).is_empty(),
        "Self:: arms of other types are not in the census"
    );
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/mission_control");
    let mut files = vec![PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/mission_control.rs")];
    let mut directories = vec![root.clone()];
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(directory).unwrap() {
            let entry_path = entry.unwrap().path();
            if entry_path.is_dir() {
                directories.push(entry_path);
            } else if entry_path.extension().is_some_and(|ext| ext == "rs") {
                files.push(entry_path);
            }
        }
    }
    let mut found = Vec::new();
    for file in files {
        let name = file.file_name().unwrap().to_string_lossy();
        if name == "tests.rs" || name.ends_with("_tests.rs") {
            continue;
        }
        let relative = file
            .strip_prefix(&root)
            .unwrap_or(&file)
            .to_string_lossy()
            .into_owned();
        found.extend(wildcard_arms(
            &relative,
            &fs::read_to_string(&file).unwrap(),
        ));
    }
    found.sort();
    let mut expected: Vec<_> = CENSUS
        .iter()
        .map(|(file, header, _)| ((*file).to_owned(), (*header).to_owned()))
        .collect();
    expected.sort();
    assert_eq!(found, expected, "census of `_ =>` arms on Class and Grants");
}
