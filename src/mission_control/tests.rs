use super::*;
use crate::enroll_oidc::signed_fixture::Fixture;
use serde_json::{json, Value};
use std::time::Duration;
use tempfile::TempDir;

pub(crate) fn config(issuer: &str) -> Config {
    serde_json::from_value(json!({
        "public_origin": "https://collector.example",
        "issuer": issuer,
        "client_id": "web-client",
        "redirect_uri": "https://collector.example/login/callback",
        "allowlist": ["alice@example.org"],
        "native_client_id": "tui-client",
    }))
    .unwrap()
}

#[test]
fn runtime_allowlist_uses_private_owned_file_only() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let directory = TempDir::new().unwrap();
    let path = directory.path().join("allowlist.json");
    std::fs::write(&path, b"runtime@example.org\n\n second@example.org \n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let mut settings = config("https://issuer.example");
    settings.allowlist_file = Some(PathBuf::from("allowlist.json"));
    settings.resolve_files(directory.path());
    assert!(settings.authority_config(vec![]).is_err(), "both forms");
    settings.allowlist = None;
    assert_eq!(
        settings.authority_config(vec![]).unwrap().allowlist,
        ["runtime@example.org", "second@example.org"]
    );
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let authority =
        Authority::open(directory.path(), settings.authority_config(vec![]).unwrap()).unwrap();
    settings.viewer_allowlist = serde_json::from_value(json!([{
        "email": "runtime@example.org",
        "scope": [{"kind": "fleet"}],
        "expires_at": now_epoch_secs() + 300,
    }]))
    .unwrap();
    assert!(matches!(
        authority.apply_viewer_policy(settings.viewer_policy()),
        Err(AuthorityError::ViewerPolicy(_)),
    ));
    drop(authority);
    assert!(matches!(
        Authority::open(directory.path(), settings.authority_config(vec![]).unwrap()),
        Err(AuthorityError::ViewerPolicy(_)),
    ));

    let link = directory.path().join("link.json");
    symlink(&path, &link).unwrap();
    settings.allowlist_file = Some(link);
    assert!(settings.authority_config(vec![]).is_err(), "symlink");

    settings.allowlist_file = Some(path.clone());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
    assert_eq!(
        settings.authority_config(vec![]).unwrap().allowlist,
        ["runtime@example.org", "second@example.org"]
    );
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let loose_err = match settings.authority_config(vec![]) {
        Ok(_) => panic!("0644 allowlist file must be rejected"),
        Err(err) => err.to_string(),
    };
    assert!(
        loose_err.contains("mission_control.allowlist_file") && loose_err.contains("0644"),
        "unexpected loose mode error: {loose_err}"
    );
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(&path, [0xff]).unwrap();
    assert!(settings.authority_config(vec![]).is_err(), "invalid UTF-8");

    settings.allowlist_file = None;
    settings.viewer_allowlist.clear();
    assert!(
        settings.authority_config(vec![]).is_err(),
        "no admission rules"
    );
}

#[test]
fn upstream_token_key_file_accepts_owner_only_0400_and_0600_and_names_errors() {
    use std::os::unix::fs::PermissionsExt;

    let directory = TempDir::new().unwrap();
    let key_path = directory.path().join("upstream-token.key");
    std::fs::write(&key_path, [7u8; 32]).unwrap();

    // Owner-only 0400 (e.g. agenix) and 0600 must both be accepted.
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o400)).unwrap();
    assert!(
        key_file(&key_path).is_ok(),
        "0400 owner-only key file must be accepted"
    );
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(
        key_file(&key_path).is_ok(),
        "0600 owner-only key file must be accepted"
    );

    // Group/other bits must be refused with field name + mode + reason.
    for (mode, mode_str) in [(0o640, "0640"), (0o644, "0644")] {
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(mode)).unwrap();
        let err = key_file(&key_path).unwrap_err().to_string();
        assert!(
            err.contains("mission_control.upstream_token_key_file")
                && err.contains(mode_str)
                && err.contains("owner-only (0400 or 0600)"),
            "unexpected error for mode {mode_str}: {err}"
        );
    }
}

fn token_key() -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&aead::AES_256_GCM, &[3; 32]).unwrap())
}

async fn issuer(oidc: &Fixture, directory: &TempDir, refresh: bool) -> Arc<Issuer> {
    issuer_with_config(oidc, directory, refresh, config(&oidc.issuer())).await
}

pub(super) async fn issuer_with_config(
    oidc: &Fixture,
    directory: &TempDir,
    refresh: bool,
    config: Config,
) -> Arc<Issuer> {
    let (prepared, authority) = prepared_fixture(oidc, directory, refresh, config).await;
    Issuer::start(prepared, authority)
}

pub(crate) async fn remote_command_fixture(
    oidc: &Fixture,
    directory: &TempDir,
    config: Config,
    node: &str,
    subject: &str,
) -> (Arc<Issuer>, Arc<Authority>, authority::Issued) {
    let (prepared, authority) =
        prepared_fixture_for_nodes(oidc, directory, false, config, &[node]).await;
    let issuer = Issuer::start(prepared, authority.clone());
    issuer.recover_commands().unwrap();
    let owner = authority
        .login("alice@example.org", &oidc.issuer(), subject, None)
        .unwrap();
    (issuer, authority, owner)
}

async fn prepared_fixture(
    oidc: &Fixture,
    directory: &TempDir,
    refresh: bool,
    config: Config,
) -> (Prepared, Arc<Authority>) {
    prepared_fixture_for_nodes(oidc, directory, refresh, config, &["fixture.node"]).await
}

pub(crate) async fn prepared_fixture_for_nodes(
    oidc: &Fixture,
    directory: &TempDir,
    refresh: bool,
    config: Config,
    nodes: &[&str],
) -> (Prepared, Arc<Authority>) {
    let provider = Provider::discover_with_client(
        config.oidc(),
        &config.public_origin,
        refresh,
        oidc.http_client(),
    )
    .await
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let authority = Authority::open(
        directory.path(),
        config
            .authority_config(nodes.iter().map(|node| (*node).to_owned()).collect())
            .unwrap(),
    )
    .unwrap();
    (
        Prepared {
            config,
            provider,
            key: refresh.then(token_key),
            community: Vec::new(),
        },
        authority,
    )
}

pub(crate) async fn exact_command_transport_fixture(
    oidc: &Fixture,
    directory: &TempDir,
) -> (Arc<Issuer>, Arc<command::ExactCommandAuthorityFixture>) {
    exact_command_transport_fixture_with_config(oidc, directory, config(&oidc.issuer())).await
}

pub(super) async fn exact_command_transport_fixture_with_config(
    oidc: &Fixture,
    directory: &TempDir,
    config: Config,
) -> (Arc<Issuer>, Arc<command::ExactCommandAuthorityFixture>) {
    let (prepared, authority) = prepared_fixture(oidc, directory, false, config).await;
    let fixture = Arc::new(command::ExactCommandAuthorityFixture::default());
    let issuer =
        Issuer::start_with_command_authority_for_test(prepared, authority, fixture.clone());
    issuer.recover_commands().unwrap();
    (issuer, fixture)
}

pub(crate) async fn command_double_transport_fixture(
    oidc: &Fixture,
    directory: &TempDir,
) -> (
    Arc<Issuer>,
    Arc<command::ExactCommandAuthorityFixture>,
    Arc<command::CommandDouble>,
) {
    command_double_transport_fixture_for_nodes(oidc, directory, &["fixture.node"]).await
}

pub(crate) async fn command_double_transport_fixture_for_nodes(
    oidc: &Fixture,
    directory: &TempDir,
    nodes: &[&str],
) -> (
    Arc<Issuer>,
    Arc<command::ExactCommandAuthorityFixture>,
    Arc<command::CommandDouble>,
) {
    let cfg = config(&oidc.issuer());
    let (prepared, authority) =
        prepared_fixture_for_nodes(oidc, directory, false, cfg, nodes).await;
    let fixture = Arc::new(command::ExactCommandAuthorityFixture::default());
    let double = Arc::new(command::CommandDouble::default());
    let issuer = Issuer::start_with_command_double_for_test(
        prepared,
        authority,
        fixture.clone(),
        double.clone(),
    );
    issuer.recover_commands().unwrap();
    (issuer, fixture, double)
}

pub(crate) async fn command_double_transport_fixture_with_ttl(
    oidc: &Fixture,
    directory: &TempDir,
    intent_ttl_ms: u64,
) -> (
    Arc<Issuer>,
    Arc<command::ExactCommandAuthorityFixture>,
    Arc<command::CommandDouble>,
) {
    let mut cfg = config(&oidc.issuer());
    cfg.intent_ttl_ms = intent_ttl_ms;
    let (prepared, authority) = prepared_fixture(oidc, directory, false, cfg).await;
    let fixture = Arc::new(command::ExactCommandAuthorityFixture::default());
    let double = Arc::new(command::CommandDouble::default());
    let issuer = Issuer::start_with_command_double_for_test(
        prepared,
        authority,
        fixture.clone(),
        double.clone(),
    );
    issuer.recover_commands().unwrap();
    (issuer, fixture, double)
}

pub(crate) fn command_rows_for_test(issuer: &Issuer) -> (i64, i64) {
    issuer
        .authority
        .locked()
        .unwrap()
        .conn
        .query_row(
            "SELECT (SELECT count(*) FROM command_intents),
                (SELECT count(*) FROM command_reservations)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap()
}

pub(crate) async fn transport_fixture(
    oidc: &Fixture,
    directory: &TempDir,
) -> (Arc<Issuer>, authority::Issued) {
    transport_with_lease(oidc, directory, 900).await
}

pub(crate) async fn transport_with_lease(
    oidc: &Fixture,
    directory: &TempDir,
    lease_secs: u64,
) -> (Arc<Issuer>, authority::Issued) {
    transport_with_settings(oidc, directory, lease_secs, None, None, &["fixture.node"]).await
}

pub(crate) async fn transport_with_slo(
    oidc: &Fixture,
    directory: &TempDir,
    revocation_slo_ms: u64,
) -> (Arc<Issuer>, authority::Issued) {
    transport_with_settings(
        oidc,
        directory,
        900,
        Some(revocation_slo_ms),
        None,
        &["fixture.node"],
    )
    .await
}

pub(crate) async fn transport_with_handshake_timeout(
    oidc: &Fixture,
    directory: &TempDir,
    handshake_timeout_ms: u64,
) -> (Arc<Issuer>, authority::Issued) {
    transport_with_settings(
        oidc,
        directory,
        900,
        None,
        Some(handshake_timeout_ms),
        &["fixture.node"],
    )
    .await
}

pub(crate) async fn cross_node_transport_fixture(
    oidc: &Fixture,
    directory: &TempDir,
) -> (Arc<Issuer>, authority::Issued) {
    transport_with_settings(
        oidc,
        directory,
        900,
        None,
        None,
        &["fixture.node", "remote.node"],
    )
    .await
}

pub(crate) fn set_mask_checked(issuer: &Issuer, node: &str) {
    issuer.authority.set_node_masked(node, true).unwrap();
}

pub(crate) async fn transport_with_settings(
    oidc: &Fixture,
    directory: &TempDir,
    lease_secs: u64,
    revocation_slo_ms: Option<u64>,
    handshake_timeout_ms: Option<u64>,
    nodes: &[&str],
) -> (Arc<Issuer>, authority::Issued) {
    let mut settings = config(&oidc.issuer());
    settings.session_limits.lease_max_secs = lease_secs;
    if let Some(slo) = revocation_slo_ms {
        settings.revocation_slo_ms = slo;
    }
    if let Some(handshake) = handshake_timeout_ms {
        settings.handshake_timeout_ms = handshake;
    }
    let (prepared, authority) =
        prepared_fixture_for_nodes(oidc, directory, false, settings, nodes).await;
    let issuer = Issuer::start(prepared, authority);
    let browser = issuer
        .authority
        .login("alice@example.org", &oidc.issuer(), "transport-owner", None)
        .unwrap();
    let machine = issuer
        .authority
        .mint_machine(
            &browser.record.principal,
            "transport-reader",
            vec![authority::Scope::Fleet],
            None,
            60,
        )
        .unwrap();
    (issuer, machine)
}

pub(crate) fn transport_owner_records(
    issuer: &Issuer,
    upstream: &str,
) -> (authority::Issued, authority::Issued, authority::Issued) {
    let browser = issuer
        .authority
        .login("alice@example.org", upstream, "transport-owner", None)
        .unwrap();
    let native = issuer
        .authority
        .issue_native(&browser.record.record_id)
        .unwrap();
    let delegated = issuer
        .authority
        .mint_delegated(
            &browser.record.principal,
            authority::DelegatedGrant {
                holder: "synthetic-transport-holder".into(),
                verbs: vec!["send".into()],
                targets: vec![authority::Target {
                    node: "fixture.node".into(),
                    endpoint: "worker@fixture.node".into(),
                }],
                presenter: None,
                expires_at: now_epoch_secs() + 60,
                rate: 1,
                read_scope: Some(vec![authority::Scope::Attention]),
                confirm_verbs: Vec::new(),
            },
        )
        .unwrap();
    (browser, native, delegated)
}

pub(crate) fn scoped_transport_machine(issuer: &Issuer, owner: &str) -> authority::Issued {
    issuer
        .authority
        .mint_machine(
            owner,
            "fixture-scope",
            vec![authority::Scope::Node {
                node: "fixture.node".into(),
            }],
            None,
            3,
        )
        .unwrap()
}

pub(crate) fn synthetic_transport_record(issuer: &Issuer, handle: &str) {
    issuer.authority.allow_synthetic_for_test(handle);
}

pub(crate) struct WatchdogAbortGuard(
    tokio::task::JoinHandle<std::result::Result<(), super::authority::AuthorityError>>,
);

impl Drop for WatchdogAbortGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(crate) fn delay_abort_for_test(issuer: &Issuer, delay: std::time::Duration) {
    issuer.authority.delay_abort_for_test(delay);
}

pub(crate) fn abort_fired(
    issuer: &Issuer,
) -> (
    Arc<tokio::sync::Notify>,
    Arc<std::sync::Mutex<Option<std::time::Instant>>>,
) {
    issuer.authority.abort_fired_for_test()
}

pub(crate) fn authority_cutoff(issuer: &Issuer) -> std::time::Duration {
    issuer.authority.cutoff()
}

pub(crate) async fn suppress_and_revoke_scoped(
    issuer: &Arc<Issuer>,
    directory: &TempDir,
    record_id: &str,
) -> (std::time::Instant, WatchdogAbortGuard) {
    let listener = admin::bind(directory.path(), &issuer.authority).unwrap();
    let admin = tokio::spawn(admin::serve(listener, issuer.authority.clone(), None));
    let tick = issuer.authority.watchdog_tick_for_test();
    let watchdog = tokio::spawn(issuer.authority.clone().watchdog());
    issuer.authority.suppress_push_for_test();
    tokio::time::timeout(Duration::from_secs(5), tick.notified())
        .await
        .unwrap();
    admin::revoke_fixture(directory.path(), record_id).await;
    let (audit_row, at) = issuer.authority.last_revoke_for_test();
    assert!(audit_row > 0);
    assert!(issuer
        .authority
        .audit_records()
        .unwrap()
        .iter()
        .any(|row| { row.action == "revoke" && row.record_id.as_deref() == Some(record_id) }));
    admin.abort();
    (at, WatchdogAbortGuard(watchdog))
}

pub(crate) async fn suppress_and_revoke(
    issuer: &Arc<Issuer>,
    directory: &TempDir,
    record_id: &str,
) -> std::time::Instant {
    let (at, guard) = suppress_and_revoke_scoped(issuer, directory, record_id).await;
    let watchdog = guard;
    tokio::spawn(async move {
        let _guard = watchdog;
        tokio::time::sleep(Duration::from_secs(2)).await;
    });
    at
}

pub(crate) fn admission_reads(issuer: &Issuer) -> u64 {
    issuer.authority.admission_reads()
}

pub(crate) fn set_expired(issuer: &Issuer, record: &authority::Record, absolute: bool) {
    issuer
        .authority
        .edit_fixture_record(&record.record_id, |stored| {
            if absolute {
                stored.absolute_expires_at = 0;
            } else {
                stored.idle_expires_at = 0;
            }
        });
}

pub(crate) fn clear_machine_scope(issuer: &Issuer, record: &authority::Record) {
    issuer
        .authority
        .edit_fixture_record(&record.record_id, |stored| {
            if let authority::Grants::Machine { scope, .. } = &mut stored.grants {
                scope.clear();
            } else {
                panic!("fixture requires a machine record");
            }
        });
}

pub(crate) fn set_entitlement(issuer: &Issuer, value: bool) {
    issuer.authority.fixture_entitlement(value);
}

pub(crate) fn fail_store(issuer: &Issuer) {
    issuer.authority.fail_fixture_store();
}

pub(crate) async fn upstream_fixture_tokens(issuer: &Issuer, provider: &Fixture) -> Vec<String> {
    let _ = login(issuer, provider).await;
    let tokens = provider.secret_values();
    assert!(!tokens.is_empty());
    tokens
}

pub(crate) fn start_watchdog(issuer: &Issuer) -> tokio::task::JoinHandle<()> {
    let authority = issuer.authority.clone();
    tokio::spawn(async move {
        authority.watchdog().await.unwrap();
    })
}

pub(crate) fn without_push(issuer: &Issuer) {
    issuer.authority.suppress_push_for_test();
}

pub(crate) fn arm_projection(
    issuer: &Issuer,
    snapshot: bool,
) -> Arc<super::writer::ProjectionGate> {
    issuer.authority.arm_projection_gate(snapshot)
}

pub(crate) fn last_handoff(issuer: &Issuer) -> Option<std::time::Instant> {
    issuer.authority.last_handoff_for_test()
}

fn set_cookie_header(response: &WebResponse, name: &str) -> String {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|line| line.split_once('=').is_some_and(|(key, _)| key == name))
        .unwrap()
        .to_owned()
}

fn request_cookie(response: &WebResponse, name: &str) -> header::HeaderMap {
    let cookie = set_cookie_header(response, name);
    let mut headers = header::HeaderMap::new();
    headers.insert(
        header::COOKIE,
        cookie.split(';').next().unwrap().parse().unwrap(),
    );
    headers
}

pub(super) async fn login(issuer: &Issuer, oidc: &Fixture) -> WebResponse {
    login_with_claims(issuer, oidc, &[]).await
}

async fn login_with_claims(
    issuer: &Issuer,
    oidc: &Fixture,
    claims: &[(&str, Value)],
) -> WebResponse {
    let begin = issuer.begin().unwrap();
    let headers = request_cookie(&begin, FLOW_COOKIE);
    let (code, state) = oidc.authorize(begin.headers()[header::LOCATION].to_str().unwrap());
    for (claim, value) in claims {
        oidc.set_code_claim(&code, claim, value.clone());
    }
    let callback = issuer
        .callback(Some(&format!("code={code}&state={state}")), &headers)
        .await;
    with_finish(issuer, callback).await
}

/// Completes the browser flow: the callback's bridge, carrying the session cookie that the
/// same-site `/login/finish` hop sets from the callback's handoff cookie.
pub(super) async fn with_finish(issuer: &Issuer, mut callback: WebResponse) -> WebResponse {
    let handoff = callback
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|line| line.starts_with(&format!("{HANDOFF_COOKIE}=")))
        .map(|line| line.split(';').next().unwrap().to_owned());
    if let Some(handoff) = handoff {
        let mut headers = header::HeaderMap::new();
        headers.insert(header::COOKIE, handoff.parse().unwrap());
        let finish = issuer.login_finish(&headers).await;
        assert_eq!(finish.status(), StatusCode::SEE_OTHER);
        // The browser applies the callback's stale-session clear, then the finish cookie.
        let kept: Vec<_> = callback
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter(|v| {
                !v.to_str()
                    .unwrap()
                    .starts_with(&format!("{SESSION_COOKIE}="))
            })
            .cloned()
            .collect();
        callback.headers_mut().remove(header::SET_COOKIE);
        for value in kept {
            callback.headers_mut().append(header::SET_COOKIE, value);
        }
        for value in finish.headers().get_all(header::SET_COOKIE) {
            callback
                .headers_mut()
                .append(header::SET_COOKIE, value.clone());
        }
    }
    callback
}

#[tokio::test]
async fn signed_group_login_admits_only_the_bound_viewer_and_audits_role_conflict() {
    let oidc = Fixture::new_at(now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let mut settings = config(&oidc.issuer());
    settings.viewer_groups_claim = "memberships".into();
    settings.viewer_groups = serde_json::from_value(json!([{
        "group": "reviewers",
        "scope": [{"kind": "node", "node": "fixture.node"}],
        "expires_at": now_epoch_secs() + 300,
    }]))
    .unwrap();
    let issuer = issuer_with_config(&oidc, &directory, false, settings).await;

    let wrong_issuer = login_with_claims(
        &issuer,
        &oidc,
        &[
            ("memberships", json!(["reviewers"])),
            ("iss", json!("https://elsewhere.example")),
        ],
    )
    .await;
    assert_eq!(wrong_issuer.status(), StatusCode::UNAUTHORIZED);
    for claim in [Value::Null, json!(["unrelated"]), json!(["reviewers", 42])] {
        let refused = login_with_claims(
            &issuer,
            &oidc,
            &[("memberships", claim), ("email", Value::Null)],
        )
        .await;
        assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    }
    let conflict =
        login_with_claims(&issuer, &oidc, &[("memberships", json!(["reviewers"]))]).await;
    assert_eq!(conflict.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        conflict.into_body().collect().await.unwrap().to_bytes(),
        "role_conflict\n",
    );
    assert!(issuer.authority.list().unwrap().is_empty());
    assert!(issuer
        .authority
        .audit_records()
        .unwrap()
        .iter()
        .any(|entry| entry.action == "role_conflict"));

    let viewer = login_with_claims(
        &issuer,
        &oidc,
        &[
            ("memberships", json!(["reviewers"])),
            ("email", Value::Null),
        ],
    )
    .await;
    assert_eq!(viewer.status(), StatusCode::OK);
    let headers = request_cookie(&viewer, SESSION_COOKIE);
    let (_, record) = issuer.browser_reader(&headers).await.unwrap();
    assert_eq!(record.class, Class::Viewer);
    assert_eq!(
        transport::grants(&record),
        &[authority::Scope::Node {
            node: "fixture.node".into()
        }],
    );
}

#[derive(Clone, Copy)]
pub(super) enum ViewerEntry {
    Legacy,
    Grant,
}

pub(super) async fn viewer_fixture(
    oidc: &Fixture,
    directory: &TempDir,
    entry: ViewerEntry,
) -> (Arc<Issuer>, String) {
    viewer_fixture_with_live(oidc, directory, entry, None).await
}

pub(super) async fn viewer_fixture_with_live(
    oidc: &Fixture,
    directory: &TempDir,
    entry: ViewerEntry,
    live: Option<live_view::LiveViewConfig>,
) -> (Arc<Issuer>, String) {
    let mut settings = config(&oidc.issuer());
    settings.executor = Some(executor_wire::ExecutorConfig {
        lifecycle_socket: directory.path().join("executor.sock"),
        node: "fixture.node".into(),
        observe: true,
        commands: Vec::new(),
        poll_ms: 5_000,
        approval_socket: None,
        approval_credential_file: None,
    });
    settings.live_view = live;
    settings.allowlist = Some(vec!["owner@example.org".into()]);
    let expires_at = now_epoch_secs() + 300;
    match entry {
        ViewerEntry::Legacy => {
            settings.viewer_allowlist = serde_json::from_value(json!([{
                "email": "alice@example.org",
                "scope": [{"kind": "node", "node": "fixture.node"}],
                "expires_at": expires_at,
            }]))
            .unwrap();
        }
        ViewerEntry::Grant => {
            settings.grants = serde_json::from_value(json!([viewer_grant_entry(
                "alice@example.org",
                json!({"kind": "node", "node": "fixture.node"}),
                expires_at
            )]))
            .unwrap();
        }
    }
    let (prepared, authority) = prepared_fixture(oidc, directory, false, settings).await;
    let issuer = Issuer::start_with_command_authority_for_test(
        prepared,
        authority,
        Arc::new(command::ExactCommandAuthorityFixture::default()),
    );
    let callback = login(&issuer, oidc).await;
    assert_eq!(callback.status(), StatusCode::OK);
    let cookie = set_cookie_header(&callback, SESSION_COOKIE);
    let cookie_header = cookie.split(';').next().unwrap().to_owned();
    (issuer, cookie_header)
}

pub(super) fn viewer_grant_entry(email: &str, scope: Value, expires_at: i64) -> Value {
    json!({"name":email, "match":{"email":email}, "preset":"viewer",
        "scope":[scope], "expires_at":expires_at})
}

#[tokio::test]
async fn viewer_cookie_cannot_open_or_review_device_grants() {
    assert_viewer_cannot_open_or_review_device_grants(ViewerEntry::Legacy).await;
}

#[tokio::test]
async fn grants_viewer_cookie_cannot_open_or_review_device_grants() {
    assert_viewer_cannot_open_or_review_device_grants(ViewerEntry::Grant).await;
}

async fn assert_viewer_cannot_open_or_review_device_grants(entry: ViewerEntry) {
    let oidc = Fixture::new_at(now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let (issuer, cookie_header) = viewer_fixture(&oidc, &directory, entry).await;
    let handle = cookie_header.split_once('=').unwrap().1;
    let body = format!("csrf={}&action=review&user_code=ABCD1234", csrf(handle));
    for (method, path) in [
        (Method::GET, "/device"),
        (Method::GET, "/invites"),
        (Method::POST, "/device"),
        (Method::POST, "/oauth/device_authorization"),
        (Method::POST, "/oauth/token"),
    ] {
        let (status, _, _) = send_to_issuer(
            &issuer,
            None,
            method,
            path,
            vec![
                ("cookie", &cookie_header),
                ("origin", "https://collector.example"),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            body.as_bytes(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let records = issuer.authority.list().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].class, Class::Viewer);
    assert!(issuer.authority.admit(handle, Carrier::Bearer).is_err());
    assert!(issuer
        .authority
        .issue_native(&records[0].record_id)
        .is_err());
    assert_eq!(issuer.devices.review_counts(), (0, 0));
}

#[tokio::test]
async fn flow_cookie_and_callback_are_bound_single_use_and_expiring() {
    let oidc = Fixture::new_at(now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let issuer = issuer(&oidc, &directory, false).await;
    let begin = issuer.begin().unwrap();
    let flow_header = set_cookie_header(&begin, FLOW_COOKIE);
    assert!(flow_header.starts_with("__Host-mc_flow="));
    assert!(flow_header.contains("; Secure; HttpOnly; Path=/; SameSite=Lax;"));
    let headers = request_cookie(&begin, FLOW_COOKIE);
    let (code, state) = oidc.authorize(begin.headers()[header::LOCATION].to_str().unwrap());
    let callback = format!("code={code}&state={state}");
    let wrong = issuer
        .callback(Some(&format!("code={code}&state=wrong")), &headers)
        .await;
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
    assert!(set_cookie_header(&wrong, FLOW_COOKIE).ends_with("Max-Age=0"));
    assert_eq!(
        issuer.callback(Some(&callback), &headers).await.status(),
        StatusCode::UNAUTHORIZED
    );

    let begin = issuer.begin().unwrap();
    let headers = request_cookie(&begin, FLOW_COOKIE);
    let (code, state) = oidc.authorize(begin.headers()[header::LOCATION].to_str().unwrap());
    let callback = format!("code={code}&state={state}");
    assert_eq!(
        issuer
            .callback(Some(&callback), &header::HeaderMap::new())
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        issuer.callback(Some(&callback), &headers).await.status(),
        StatusCode::UNAUTHORIZED
    );

    let begin = issuer.begin().unwrap();
    let headers = request_cookie(&begin, FLOW_COOKIE);
    let (code, state) = oidc.authorize(begin.headers()[header::LOCATION].to_str().unwrap());
    issuer
        .flows
        .lock()
        .unwrap()
        .get_mut(&digest(&state))
        .unwrap()
        .expires = now_epoch_secs();
    assert_eq!(
        issuer
            .callback(Some(&format!("code={code}&state={state}")), &headers)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // The callback answers a cross-site navigation: it sets only the Lax handoff, never the
    // Strict session cookie, and bridges to the same-site /login/finish.
    let begin = issuer.begin().unwrap();
    let headers = request_cookie(&begin, FLOW_COOKIE);
    let (code, state) = oidc.authorize(begin.headers()[header::LOCATION].to_str().unwrap());
    let accepted = issuer
        .callback(Some(&format!("code={code}&state={state}")), &headers)
        .await;
    assert_eq!(accepted.status(), StatusCode::OK);
    // Its only session-cookie line clears a stale session.
    assert_eq!(
        set_cookie_header(&accepted, SESSION_COOKIE),
        "__Host-mc_session=; Secure; HttpOnly; Path=/; SameSite=Lax; Max-Age=0"
    );
    let handoff = set_cookie_header(&accepted, HANDOFF_COOKIE);
    assert!(handoff.starts_with("__Host-mc_handoff="));
    assert!(handoff.ends_with("; Secure; HttpOnly; Path=/; SameSite=Lax; Max-Age=60"));
    let finish = issuer
        .login_finish(&request_cookie(&accepted, HANDOFF_COOKIE))
        .await;
    assert_eq!(finish.status(), StatusCode::SEE_OTHER);
    assert_eq!(finish.headers()[header::LOCATION], "/");
    let session = set_cookie_header(&finish, SESSION_COOKIE);
    assert!(session.starts_with("__Host-mc_session="));
    assert!(session.contains("; Secure; HttpOnly; Path=/; SameSite=Strict;"));
    assert_eq!(
        session.split(';').next().unwrap()["__Host-mc_session=".len()..],
        handoff.split(';').next().unwrap()["__Host-mc_handoff=".len()..]
    );
    assert!(set_cookie_header(&finish, HANDOFF_COOKIE).ends_with("Max-Age=0"));
    assert_eq!(issuer.authority.list().unwrap().len(), 1);

    // Without a handoff, or with one that names no live session, finish only clears the handoff.
    for cookie in [None, Some("__Host-mc_handoff=not-a-session")] {
        let mut headers = header::HeaderMap::new();
        if let Some(cookie) = cookie {
            headers.insert(header::COOKIE, cookie.parse().unwrap());
        }
        let finish = issuer.login_finish(&headers).await;
        assert_eq!(finish.status(), StatusCode::SEE_OTHER);
        let set: Vec<_> = finish
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .collect();
        assert_eq!(set.len(), 1, "{cookie:?}");
        assert!(set[0].to_str().unwrap().starts_with("__Host-mc_handoff=;"));
    }
}

struct TestServer {
    url: String,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn local_server(issuer: Arc<Issuer>) -> TestServer {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (stream, addr) = accepted.unwrap();
                    let issuer = issuer.clone();
                    connections.spawn(async move {
                        let service = hyper::service::service_fn(move |mut request: Request<Incoming>| {
                            request.extensions_mut().insert(addr);
                            let issuer = issuer.clone();
                            async move { Ok::<_, std::convert::Infallible>(issuer.handle(request).await) }
                        });
                        hyper::server::conn::http1::Builder::new()
                            .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                            .await.unwrap();
                    });
                }
                _ = connections.join_next(), if !connections.is_empty() => {}
            }
        }
    });
    TestServer { url, task }
}

async fn body_json(response: WebResponse) -> Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn device_origin_csrf_rate_and_single_issue() {
    let oidc = Fixture::new_at(now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let issuer = issuer(&oidc, &directory, false).await;
    let session_response = login(&issuer, &oidc).await;
    let headers = request_cookie(&session_response, SESSION_COOKIE);
    let handle = cookie(&headers, SESSION_COOKIE).unwrap();
    let csrf = csrf(handle);
    let server = local_server(issuer.clone()).await;
    let client = reqwest::Client::new();
    let now = now_epoch_secs();
    let pending = body_json(
        issuer
            .begin_device(now, "fixture".into(), "<test>".into())
            .unwrap(),
    )
    .await;
    assert_eq!(
        pending["verification_uri"],
        "https://collector.example/device"
    );
    assert!(pending.get("verification_uri_complete").is_none());
    let device = pending["device_code"].as_str().unwrap();
    let user = pending["user_code"].as_str().unwrap();
    assert_eq!(
        body_json(issuer.poll_device(device, now).unwrap()).await["error"],
        "slow_down"
    );
    assert_eq!(
        body_json(issuer.poll_device(device, now + 6).unwrap()).await["error"],
        "slow_down"
    );
    assert_eq!(
        body_json(issuer.poll_device(device, now + 21).unwrap()).await["error"],
        "authorization_pending"
    );

    let wrong = client
        .post(format!("{}/oauth/token", server.url))
        .form(&[
            ("client_id", "wrong"),
            ("device_code", device),
            ("grant_type", device::DEVICE_GRANT),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(
        wrong.json::<Value>().await.unwrap()["error"],
        "invalid_client"
    );
    let malformed = client
        .post(format!("{}/oauth/token", server.url))
        .form(&[("client_id", "tui-client")])
        .send()
        .await
        .unwrap();
    assert_eq!(
        malformed.json::<Value>().await.unwrap()["error"],
        "invalid_request"
    );

    let approval = |action, origin, code, supplied| {
        client
            .post(format!("{}/device", server.url))
            .headers(headers.clone())
            .header(header::ORIGIN, origin)
            .form(&[("action", action), ("user_code", code), ("csrf", supplied)])
    };
    assert_eq!(
        approval("review", "https://other.example", user, &csrf)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        approval("review", "https://collector.example", user, "wrong")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    // `Origin: null` (a no-referrer page's own form POST) passes only as a same-origin fetch with
    // a valid synchronizer token.
    for (fetch_site, supplied) in [
        (None, csrf.as_str()),
        (Some("cross-site"), csrf.as_str()),
        (Some("same-site"), csrf.as_str()),
        (Some("same-origin"), "wrong"),
    ] {
        let mut request = approval("review", "null", user, supplied);
        if let Some(site) = fetch_site {
            request = request.header("sec-fetch-site", site);
        }
        let status = request.send().await.unwrap().status();
        assert_eq!(status, 403, "{fetch_site:?} {supplied}");
    }
    let review = approval("review", "null", user, &csrf)
        .header("sec-fetch-site", "same-origin")
        .send()
        .await
        .unwrap();
    assert_eq!(review.status(), 200);
    assert!(review.text().await.unwrap().contains("&lt;test&gt;"));
    assert_eq!(
        approval("approve", "https://collector.example", user, &csrf)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let issued = issuer.poll_device(device, now + 40).unwrap();
    assert_eq!(issued.headers()[header::CACHE_CONTROL], "no-store");
    let issued = body_json(issued).await;
    let native = issued["access_token"].as_str().unwrap();
    assert_eq!(
        issuer.admit(native, Carrier::Bearer).await.unwrap().class,
        Class::Native
    );
    assert_eq!(
        body_json(issuer.poll_device(device, now + 60).unwrap()).await["error"],
        "invalid_grant"
    );

    let expired = body_json(issuer.begin_device(now, "".into(), "".into()).unwrap()).await;
    assert_eq!(
        body_json(
            issuer
                .poll_device(expired["device_code"].as_str().unwrap(), now + 600)
                .unwrap()
        )
        .await["error"],
        "expired_token"
    );
    let denied_code = body_json(issuer.begin_device(now, "".into(), "".into()).unwrap()).await;
    let denied_user = denied_code["user_code"].as_str().unwrap();
    assert_eq!(
        approval("review", "https://collector.example", denied_user, &csrf)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        approval("deny", "https://collector.example", denied_user, &csrf)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        body_json(
            issuer
                .poll_device(denied_code["device_code"].as_str().unwrap(), now + 5)
                .unwrap()
        )
        .await["error"],
        "access_denied"
    );

    let own = now_epoch_secs();
    let valid = body_json(issuer.begin_device(own, "".into(), "".into()).unwrap()).await;
    for _ in 0..5 {
        assert_eq!(
            approval("review", "https://collector.example", "11111111", &csrf)
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
    }
    assert_eq!(
        approval(
            "review",
            "https://collector.example",
            valid["user_code"].as_str().unwrap(),
            &csrf
        )
        .send()
        .await
        .unwrap()
        .status(),
        403
    );
    for _ in 0..8 {
        issuer.begin_device(now, "".into(), "".into()).unwrap();
    }
    assert_eq!(
        issuer
            .begin_device(now, "".into(), "".into())
            .unwrap()
            .status(),
        429
    );
}

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(crate) fn capture_transport_trace(
) -> (impl FnOnce() -> Vec<u8>, tracing::subscriber::DefaultGuard) {
    let capture = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer({
            let capture = capture.clone();
            move || capture.clone()
        })
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    (move || capture.0.lock().unwrap().clone(), guard)
}

pub(crate) fn transport_files(directory: &TempDir) -> Vec<Vec<u8>> {
    state_files(directory)
}

#[tokio::test]
async fn upstream_refresh_is_encrypted_rotates_and_rechecks_entitlement() {
    use crate::mission_control::authority::Scope;

    let capture = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer({
            let capture = capture.clone();
            move || capture.clone()
        })
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let oidc = Fixture::new_at(now_epoch_secs()).await;
    oidc.set_discovery_claim(
        "scopes_supported",
        json!(["openid", "email", "offline_access"]),
    );
    let directory = tempfile::tempdir().unwrap();
    let issuer = issuer(&oidc, &directory, true).await;

    let begin = issuer.begin().unwrap();
    let location = begin.headers()[header::LOCATION].to_str().unwrap();
    assert!(url::Url::parse(location)
        .unwrap()
        .query_pairs()
        .any(|(name, value)| {
            name == "scope"
                && value
                    .split_whitespace()
                    .any(|scope| scope == "offline_access")
        }));
    let flow_headers = request_cookie(&begin, FLOW_COOKIE);
    let (code, state) = oidc.authorize(location);
    let accepted = issuer
        .callback(Some(&format!("code={code}&state={state}")), &flow_headers)
        .await;
    let accepted = with_finish(&issuer, accepted).await;
    assert_eq!(accepted.status(), StatusCode::OK);
    let issued_files = state_files(&directory);
    let headers = request_cookie(&accepted, SESSION_COOKIE);
    let handle = cookie(&headers, SESSION_COOKIE).unwrap();
    let browser = issuer.admit(handle, Carrier::Cookie).await.unwrap();
    let owner = &browser.principal;
    let refresh = issuer.authority.refresh(owner).unwrap().unwrap();
    let when = refresh.checked_at + issuer.config.upstream_revalidate_secs as i64 + 1;
    let native = issuer.authority.issue_native(&browser.record_id).unwrap();
    let machine = issuer
        .authority
        .mint_machine(owner, "fixture", vec![Scope::Fleet], None, 1)
        .unwrap();

    oidc.queue_refresh_reply(503, json!({"error":"server_error"}));
    assert!(issuer.admit_at(handle, Carrier::Cookie, when).await.is_ok());
    assert_eq!(oidc.refresh_requests(), 1);
    assert_eq!(
        issuer.authority.refresh(owner).unwrap().unwrap().encrypted,
        refresh.encrypted
    );

    let rotated = "fixture-rotated-refresh-canary-for-mission-control";
    oidc.queue_refresh_reply(200, json!({
        "access_token":"fixture-rotated-access-canary-for-mission-control", "token_type":"Bearer", "refresh_token":rotated
    }));
    assert!(issuer.admit_at(handle, Carrier::Cookie, when).await.is_ok());
    assert_eq!(oidc.refresh_requests(), 2);
    let current = issuer.authority.refresh(owner).unwrap().unwrap();
    assert_ne!(current.encrypted, refresh.encrypted);
    assert!(decrypt(issuer.key.as_ref().unwrap(), &current.encrypted)
        .is_ok_and(|value| value == rotated));

    oidc.queue_refresh_reply(400, json!({"error":"invalid_grant"}));
    assert!(issuer
        .admit_at(handle, Carrier::Cookie, when)
        .await
        .is_err());
    assert_eq!(oidc.refresh_requests(), 3);
    for issued in [&native, &machine] {
        assert!(issuer
            .authority
            .admit(&issued.handle, Carrier::Bearer)
            .is_err());
    }

    let response_headers = format!("{:?}", accepted.headers()).into_bytes();
    let response_body = accepted.into_body().collect().await.unwrap().to_bytes();
    let logs = capture.0.lock().unwrap().clone();
    let mut examined = vec![
        response_headers,
        response_body.to_vec(),
        logs,
        refresh.encrypted,
        current.encrypted,
    ];
    examined.extend(issued_files);
    examined.extend(state_files(&directory));
    let mut forbidden = oidc.secret_values();
    forbidden.push(rotated.into());
    assert!(!forbidden.is_empty());
    for canary in forbidden.into_iter().filter(|value| !value.is_empty()) {
        assert!(
            !examined.iter().any(|bytes| bytes
                .windows(canary.len())
                .any(|window| window == canary.as_bytes())),
            "upstream secret escaped the issuer"
        );
    }
}

fn state_files(directory: &TempDir) -> Vec<Vec<u8>> {
    std::fs::read_dir(directory.path())
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|file| file.file_type().unwrap().is_file())
        .map(|file| std::fs::read(file.path()).unwrap())
        .collect()
}

pub(super) async fn send_to_issuer(
    issuer: &Arc<Issuer>,
    hub: Option<&upstream::ReadHub>,
    method: Method,
    uri: &str,
    headers: Vec<(&str, &str)>,
    body: &[u8],
) -> (StatusCode, hyper::header::HeaderMap, String) {
    let (client_io, server_io) = tokio::io::duplex(65536);
    let issuer_srv = issuer.clone();
    let hub_ptr = hub.map(|h| h as *const upstream::ReadHub as usize);
    let srv = tokio::spawn(async move {
        let io = hyper_util::rt::TokioIo::new(server_io);
        let service = hyper::service::service_fn(move |req| {
            let issuer = issuer_srv.clone();
            async move {
                let hub_ref = hub_ptr.map(|p| unsafe { &*(p as *const upstream::ReadHub) });
                Ok::<_, std::convert::Infallible>(issuer.handle_with_hub(req, hub_ref).await)
            }
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(io, service)
            .await;
    });
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(client_io))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut req = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        req = req.header(k, v);
    }
    let req = req.body(Full::new(Bytes::copy_from_slice(body))).unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    drop(sender);
    let _ = srv.await;
    (
        status,
        resp_headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

#[tokio::test]
async fn callback_bridge_and_root_fetch_metadata_shells() {
    let oidc = Fixture::new_at(now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let issuer = issuer(&oidc, &directory, false).await;
    let hub = upstream::ReadHub::new(&issuer.config().session_limits).unwrap();

    // 1. finish_login returns 200 bridge (never 303 /) with canonical CSP and no credentials
    let cb = login(&issuer, &oidc).await;
    assert_eq!(cb.status(), StatusCode::OK);
    assert_eq!(cb.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(cb.headers()["x-content-type-options"], "nosniff");
    assert_eq!(cb.headers()["referrer-policy"], "no-referrer");
    let csp = cb.headers()["content-security-policy"].to_str().unwrap();
    assert!(
        !csp.contains("unsafe-inline"),
        "CSP must not allow unsafe-inline: {csp}"
    );
    assert_eq!(
        csp,
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; frame-src 'none'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'; require-trusted-types-for 'script'"
    );
    let session_cookie = set_cookie_header(&cb, SESSION_COOKIE);
    assert!(session_cookie.contains("SameSite=Strict"));
    let cb_body =
        String::from_utf8_lossy(&cb.into_body().collect().await.unwrap().to_bytes()).into_owned();
    assert!(cb_body.contains("<meta http-equiv=\"refresh\" content=\"0;url=/login/finish\">"));
    assert!(cb_body.contains("<a href=\"/login/finish\">Continue</a>"));
    assert!(!cb_body.contains("alice@example.org"));

    // 2. GET / with no cookie NEVER 303s to /login regardless of Sec-Fetch-Site, and omits logout form/bundle
    for sfs in [None, Some("same-origin"), Some("none"), Some("cross-site")] {
        let hdrs = sfs.map(|v| vec![("sec-fetch-site", v)]).unwrap_or_default();
        let (status, _, body) =
            send_to_issuer(&issuer, Some(&hub), Method::GET, "/", hdrs, b"").await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("<a class=\"mc-btn\" href=\"/login\">Sign in</a>"));
        assert!(!body.contains("action=\"/logout\""));
        assert!(!body.contains(assets::JS_PATH));
    }

    // 3. GET / with valid cookie + cross-site / same-site / missing Sec-Fetch-Site gets 200 no-data shell
    let cookie_val = session_cookie.split(';').next().unwrap();
    for hdrs in [
        vec![("cookie", cookie_val), ("sec-fetch-site", "cross-site")],
        vec![("cookie", cookie_val), ("sec-fetch-site", "same-site")],
        vec![("cookie", cookie_val)],
    ] {
        let (status, _, body) =
            send_to_issuer(&issuer, Some(&hub), Method::GET, "/", hdrs, b"").await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("<a class=\"mc-btn\" href=\"/\">Open Mission Control</a>"));
        assert!(!body.contains("action=\"/logout\""));
        assert!(!body.contains("mc-ssr"));
        assert!(!body.contains(assets::JS_PATH));
    }

    // 4. GET / with valid cookie + Sec-Fetch-Site: same-origin renders authenticated shell + SSR + bundle
    let (status, shell_headers, body) = send_to_issuer(
        &issuer,
        Some(&hub),
        Method::GET,
        "/",
        vec![("cookie", cookie_val), ("sec-fetch-site", "same-origin")],
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("action=\"/logout\""));
    // `no-referrer` would make browsers send `Origin: null` on the Sign out form.
    assert_eq!(shell_headers["referrer-policy"], "same-origin");
    assert!(body.contains("href=\"/device\""));
    assert!(body.contains("id=\"mc-ssr\""));
    assert!(body.contains(assets::JS_PATH));

    // 5. POST /logout returns 303 Location: /, Max-Age=0, and revokes the record
    let csrf_val = body
        .split("name=\"csrf\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    let form_body = format!("csrf={csrf_val}");
    let (out_status, out_hdrs, _) = send_to_issuer(
        &issuer,
        Some(&hub),
        Method::POST,
        "/logout",
        vec![
            ("cookie", cookie_val),
            ("origin", "https://collector.example"),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        form_body.as_bytes(),
    )
    .await;
    assert_eq!(out_status, StatusCode::SEE_OTHER);
    assert_eq!(out_hdrs[header::LOCATION], "/");
    let cleared = out_hdrs
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect::<Vec<_>>()
        .join(";");
    assert!(cleared.contains("Max-Age=0"));
    assert_eq!(
        issuer
            .authority
            .list()
            .unwrap()
            .iter()
            .filter(|r| r.revoked)
            .count(),
        1
    );
}

#[tokio::test]
async fn logout_clears_stale_sessions_behind_the_origin_check() {
    let oidc = Fixture::new_at(now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let issuer = issuer(&oidc, &directory, false).await;
    let revokes = |issuer: &Issuer| {
        issuer
            .authority
            .audit_records()
            .unwrap()
            .iter()
            .filter(|row| row.action == "revoke")
            .count()
    };
    for state in ["none", "unknown", "revoked", "expired", "idle", "valid"] {
        for origin in [true, false] {
            let handle = match state {
                "none" => None,
                "unknown" => Some("not-a-session-handle".to_owned()),
                _ => {
                    let cb = login(&issuer, &oidc).await;
                    let cookie = set_cookie_header(&cb, SESSION_COOKIE);
                    let handle =
                        cookie.split(';').next().unwrap()[SESSION_COOKIE.len() + 1..].to_owned();
                    let record = issuer.admit(&handle, Carrier::Cookie).await.unwrap();
                    match state {
                        "revoked" => issuer.authority.revoke(&record.record_id).unwrap(),
                        "expired" => set_expired(&issuer, &record, true),
                        "idle" => set_expired(&issuer, &record, false),
                        _ => {}
                    }
                    Some(handle)
                }
            };
            let cookie = handle.as_ref().map(|h| format!("{SESSION_COOKIE}={h}"));
            let form = format!("csrf={}", csrf(handle.as_deref().unwrap_or("")));
            let mut headers = vec![("content-type", "application/x-www-form-urlencoded")];
            if let Some(cookie) = &cookie {
                headers.push(("cookie", cookie));
            }
            if origin {
                headers.push(("origin", "https://collector.example"));
            }
            let before = revokes(&issuer);
            let (status, hdrs, body) = send_to_issuer(
                &issuer,
                None,
                Method::POST,
                "/logout",
                headers,
                form.as_bytes(),
            )
            .await;
            let case = format!("{state} origin={origin}");
            if !origin {
                assert_eq!(status, StatusCode::FORBIDDEN, "{case}: {body}");
                assert!(hdrs.get(header::SET_COOKIE).is_none(), "{case}");
                assert_eq!(revokes(&issuer), before, "{case}");
                continue;
            }
            assert_eq!(status, StatusCode::SEE_OTHER, "{case}: {body}");
            assert_eq!(hdrs[header::LOCATION], "/", "{case}");
            let cleared = hdrs[header::SET_COOKIE].to_str().unwrap();
            assert!(
                cleared.starts_with(&format!("{SESSION_COOKIE}=;"))
                    && cleared.contains("Max-Age=0"),
                "{case}: {cleared}"
            );
            let audited = usize::from(state == "valid");
            assert_eq!(revokes(&issuer), before + audited, "{case}");
        }
    }

    // A live session still needs its synchronizer token.
    let cb = login(&issuer, &oidc).await;
    let cookie = set_cookie_header(&cb, SESSION_COOKIE);
    let cookie = cookie.split(';').next().unwrap();
    let (status, hdrs, _) = send_to_issuer(
        &issuer,
        None,
        Method::POST,
        "/logout",
        vec![
            ("cookie", cookie),
            ("origin", "https://collector.example"),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        format!("csrf={}", csrf("stale-page-handle")).as_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(hdrs.get(header::SET_COOKIE).is_none());
}

#[tokio::test]
async fn logout_refusals_are_audited_and_null_origin_needs_same_origin_and_token() {
    let oidc = Fixture::new_at(now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let issuer = issuer(&oidc, &directory, false).await;
    let refusals = |issuer: &Issuer| {
        issuer
            .authority
            .audit_records()
            .unwrap()
            .into_iter()
            .filter(|row| row.action == "logout_refused")
            .collect::<Vec<_>>()
    };
    let live = |issuer: &Issuer, record: &str| {
        !issuer
            .authority
            .list()
            .unwrap()
            .iter()
            .any(|r| r.record_id == record && r.revoked)
    };
    // (origin, sec-fetch-site, session, body, status, refusal code); "TOKEN" is the session's csrf.
    type Case = (
        Option<&'static str>,
        Option<&'static str>,
        bool,
        &'static str,
        StatusCode,
        Option<&'static str>,
    );
    let cases: &[Case] = &[
        (
            Some("https://other.example"),
            Some("same-origin"),
            true,
            "csrf=TOKEN",
            StatusCode::FORBIDDEN,
            Some("origin_mismatch"),
        ),
        (
            None,
            Some("same-origin"),
            true,
            "csrf=TOKEN",
            StatusCode::FORBIDDEN,
            Some("origin_mismatch"),
        ),
        (
            Some("null"),
            None,
            true,
            "csrf=TOKEN",
            StatusCode::FORBIDDEN,
            Some("origin_mismatch"),
        ),
        (
            Some("null"),
            Some("cross-site"),
            true,
            "csrf=TOKEN",
            StatusCode::FORBIDDEN,
            Some("origin_mismatch"),
        ),
        (
            Some("null"),
            Some("same-site"),
            true,
            "csrf=TOKEN",
            StatusCode::FORBIDDEN,
            Some("origin_mismatch"),
        ),
        (
            Some("null"),
            Some("same-origin"),
            false,
            "csrf=TOKEN",
            StatusCode::FORBIDDEN,
            Some("no_session"),
        ),
        (
            Some("https://collector.example"),
            None,
            true,
            "csrf=TOKEN&extra=1",
            StatusCode::FORBIDDEN,
            Some("bad_form"),
        ),
        (
            Some("null"),
            Some("same-origin"),
            true,
            "",
            StatusCode::FORBIDDEN,
            Some("bad_form"),
        ),
        (
            Some("https://collector.example"),
            None,
            true,
            "csrf=wrong",
            StatusCode::FORBIDDEN,
            Some("csrf_mismatch"),
        ),
        (
            Some("null"),
            Some("same-origin"),
            true,
            "csrf=wrong",
            StatusCode::FORBIDDEN,
            Some("csrf_mismatch"),
        ),
        (
            Some("null"),
            Some("same-origin"),
            true,
            "csrf=TOKEN",
            StatusCode::SEE_OTHER,
            None,
        ),
        (
            Some("https://collector.example"),
            Some("same-origin"),
            true,
            "csrf=TOKEN",
            StatusCode::SEE_OTHER,
            None,
        ),
    ];
    for &(origin, fetch_site, session, body, expected, code) in cases {
        let case = format!("{origin:?} {fetch_site:?} session={session} {body:?}");
        let cb = login(&issuer, &oidc).await;
        let cookie = set_cookie_header(&cb, SESSION_COOKIE);
        let cookie = cookie.split(';').next().unwrap().to_owned();
        let handle = cookie[SESSION_COOKIE.len() + 1..].to_owned();
        let record = issuer.admit(&handle, Carrier::Cookie).await.unwrap();
        let token = csrf(&handle);
        let body = body.replace("TOKEN", &token);
        let mut headers = vec![("content-type", "application/x-www-form-urlencoded")];
        if session {
            headers.push(("cookie", &cookie));
        }
        if let Some(origin) = origin {
            headers.push(("origin", origin));
        }
        if let Some(site) = fetch_site {
            headers.push(("sec-fetch-site", site));
        }
        let before = refusals(&issuer).len();
        let (status, _, _) = send_to_issuer(
            &issuer,
            None,
            Method::POST,
            "/logout",
            headers,
            body.as_bytes(),
        )
        .await;
        assert_eq!(status, expected, "{case}");
        let rows = refusals(&issuer);
        assert_eq!(rows.len(), before + usize::from(code.is_some()), "{case}");
        // A refusal never revokes; an accepted sign-out does.
        assert_eq!(live(&issuer, &record.record_id), code.is_some(), "{case}");
        let Some(code) = code else { continue };
        let row = &rows[0];
        assert_eq!(row.code.as_deref(), Some(code), "{case}");
        let class = match origin {
            None => "absent",
            Some("null") => "null",
            Some("https://collector.example") => "exact",
            Some(_) => "foreign",
        };
        assert_eq!(row.outcome.as_deref(), Some(class), "{case}");
        // The session is named only once it is known; the handle and token are never recorded.
        let named = matches!(code, "bad_form" | "csrf_mismatch");
        assert_eq!(row.record_id.is_some(), named, "{case}");
        let text = serde_json::to_string(row).unwrap();
        assert!(
            !text.contains(&handle) && !text.contains(&token),
            "{case}: {text}"
        );
    }

    // Several Origin headers are foreign, even when the first is exact.
    let cb = login(&issuer, &oidc).await;
    let cookie = set_cookie_header(&cb, SESSION_COOKIE);
    let cookie = cookie.split(';').next().unwrap().to_owned();
    let handle = &cookie[SESSION_COOKIE.len() + 1..];
    let record = issuer.admit(handle, Carrier::Cookie).await.unwrap();
    let before = refusals(&issuer).len();
    let (status, _, _) = send_to_issuer(
        &issuer,
        None,
        Method::POST,
        "/logout",
        vec![
            ("content-type", "application/x-www-form-urlencoded"),
            ("cookie", &cookie),
            ("origin", "https://collector.example"),
            ("origin", "https://evil.example"),
            ("sec-fetch-site", "same-origin"),
        ],
        format!("csrf={}", csrf(handle)).as_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let rows = refusals(&issuer);
    assert_eq!(rows.len(), before + 1);
    assert_eq!(rows[0].code.as_deref(), Some("origin_mismatch"));
    assert_eq!(rows[0].outcome.as_deref(), Some("foreign"));
    assert!(live(&issuer, &record.record_id));

    // An exact-Origin sign-out with no live session clears the cookie and is audited as such,
    // not as a refusal.
    let stale = |issuer: &Issuer| {
        issuer
            .authority
            .audit_records()
            .unwrap()
            .into_iter()
            .filter(|row| row.action == "logout_stale_cleared")
            .collect::<Vec<_>>()
    };
    let (before, cleared) = (refusals(&issuer).len(), stale(&issuer).len());
    let (status, hdrs, _) = send_to_issuer(
        &issuer,
        None,
        Method::POST,
        "/logout",
        vec![
            ("content-type", "application/x-www-form-urlencoded"),
            ("origin", "https://collector.example"),
        ],
        b"csrf=anything",
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(hdrs[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .contains("Max-Age=0"));
    assert_eq!(refusals(&issuer).len(), before);
    let rows = stale(&issuer);
    assert_eq!(rows.len(), cleared + 1);
    assert_eq!(rows[0].outcome.as_deref(), Some("exact"));
    assert_eq!(
        (rows[0].code.as_deref(), rows[0].record_id.as_deref()),
        (None, None)
    );
}

#[tokio::test]
async fn populated_ssr_escaping_assets_and_fetch_metadata_edges() {
    use crate::observe_export::{EndpointDescriptor, EndpointKind, Harness, RegistrationState};
    let oidc = Fixture::new_at(now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let issuer = issuer(&oidc, &directory, false).await;
    issuer
        .authority
        .set_node_masked("fixture.node", true)
        .unwrap();

    let hub = upstream::ReadHub::new(&issuer.config().session_limits).unwrap();
    hub.seed_nodes_for_test(vec![
        protocol::Node {
            node: "node-a".to_owned(),
            status: protocol::Status::Healthy,
            delivery: protocol::Delivery::Delayed,
            last_success_at: Some(1000),
            last_source_at: Some(1000),
            via_hub: None,
            history_hidden: false,
            last_activity_at: None,
            activity_authority: Some(protocol::ActivityAuthority::Disabled),
            endpoints: vec![protocol::Endpoint {
                descriptor: EndpointDescriptor {
                    label_source: None,
                    label_revision: None,
                    label_shadowed: None,
                    label_witness: None,
                    transcript_page: None,
                    id: "bad<id>\"@node-a".to_owned(),
                    node: "node-a".to_owned(),
                    kind: EndpointKind::Instance,
                    harness: Harness::Declared("<img src=x onerror='1'>".to_owned()),
                    state: RegistrationState::Registered,
                    source_at: Some(1),
                    label: Some(
                        "<script>alert(\"xss\")</script><a href=\"https://evil\">".to_owned(),
                    ),
                    custom_title: None,
                    summary_title: None,
                    model: None,
                    effort: None,
                    terminal: None,
                    started_at: None,
                    last_active_at: None,
                    context: None,
                    activity: None,
                },
                activity: None,
                activity_stale: None,
            }],
            endpoints_truncated: false,
            exchanges: Vec::new(),
            source_gaps: Vec::new(),
            no_listener_alerts: vec![],
        },
        protocol::Node {
            node: "fixture.node".to_owned(),
            status: protocol::Status::Healthy,
            delivery: protocol::Delivery::Delayed,
            last_success_at: Some(1000),
            last_source_at: Some(1000),
            via_hub: None,
            history_hidden: false,
            last_activity_at: None,
            activity_authority: Some(protocol::ActivityAuthority::Disabled),
            endpoints: vec![protocol::Endpoint {
                descriptor: EndpointDescriptor {
                    label_source: None,
                    label_revision: None,
                    label_shadowed: None,
                    label_witness: None,
                    transcript_page: None,
                    id: "secret-agent@node-masked".to_owned(),
                    node: "fixture.node".to_owned(),
                    kind: EndpointKind::Instance,
                    harness: Harness::Claude,
                    state: RegistrationState::Registered,
                    source_at: Some(1),
                    label: Some("secret-label".to_owned()),
                    custom_title: None,
                    summary_title: None,
                    model: None,
                    effort: None,
                    terminal: None,
                    started_at: None,
                    last_active_at: None,
                    context: None,
                    activity: None,
                },
                activity: None,
                activity_stale: None,
            }],
            endpoints_truncated: false,
            exchanges: Vec::new(),
            source_gaps: Vec::new(),
            no_listener_alerts: vec![],
        },
    ]);

    let cb = login(&issuer, &oidc).await;
    let session_cookie = set_cookie_header(&cb, SESSION_COOKIE);
    let cookie_val = session_cookie.split(';').next().unwrap();

    // m01: duplicate Sec-Fetch-Site must return the static no-data shell
    let (dup_status, _, dup_body) = send_to_issuer(
        &issuer,
        Some(&hub),
        Method::GET,
        "/",
        vec![
            ("cookie", cookie_val),
            ("sec-fetch-site", "same-origin"),
            ("sec-fetch-site", "same-origin"),
        ],
        b"",
    )
    .await;
    assert_eq!(dup_status, StatusCode::OK);
    assert!(dup_body.contains("Open Mission Control"));
    assert!(!dup_body.contains("node-a"));
    assert!(!dup_body.contains(assets::JS_PATH));

    // m02: unknown Sec-Fetch-Site value must return the static no-data shell
    let (bogus_status, _, bogus_body) = send_to_issuer(
        &issuer,
        Some(&hub),
        Method::GET,
        "/",
        vec![("cookie", cookie_val), ("sec-fetch-site", "bogus")],
        b"",
    )
    .await;
    assert_eq!(bogus_status, StatusCode::OK);
    assert!(bogus_body.contains("Open Mission Control"));
    assert!(!bogus_body.contains("node-a"));

    // m03 & m06: populated SSR with same-origin escapes hostile label/id/harness and hides masked endpoints
    let (ssr_status, _, ssr_body) = send_to_issuer(
        &issuer,
        Some(&hub),
        Method::GET,
        "/",
        vec![("cookie", cookie_val), ("sec-fetch-site", "same-origin")],
        b"",
    )
    .await;
    assert_eq!(ssr_status, StatusCode::OK);
    assert!(ssr_body.contains("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;&lt;a href=&quot;https://evil&quot;&gt;"));
    assert!(ssr_body.contains("bad&lt;id&gt;&quot;@node-a"));
    assert!(ssr_body.contains("&lt;img src=x onerror=&#39;1&#39;&gt;"));
    assert!(!ssr_body.contains("<script>alert"));
    assert!(!ssr_body.contains("<a href=\"https://evil\">"));
    assert!(!ssr_body.contains("<img src=x"));
    assert!(ssr_body.contains("History masked by node policy."));
    assert!(!ssr_body.contains("secret-agent"));
    assert!(!ssr_body.contains("secret-label"));

    // m05: JS & CSS assets served with canonical MIME + nosniff; unknown asset path 404
    let (js_status, js_hdrs, js_body) = send_to_issuer(
        &issuer,
        Some(&hub),
        Method::GET,
        assets::JS_PATH,
        vec![],
        b"",
    )
    .await;
    assert_eq!(js_status, StatusCode::OK);
    assert_eq!(
        js_hdrs[header::CONTENT_TYPE],
        "application/javascript; charset=utf-8"
    );
    assert_eq!(js_hdrs["x-content-type-options"], "nosniff");
    assert_eq!(js_body.as_bytes(), assets::JS_BYTES);

    let (css_status, css_hdrs, css_body) = send_to_issuer(
        &issuer,
        Some(&hub),
        Method::GET,
        assets::CSS_PATH,
        vec![],
        b"",
    )
    .await;
    assert_eq!(css_status, StatusCode::OK);
    assert_eq!(css_hdrs[header::CONTENT_TYPE], "text/css; charset=utf-8");
    assert_eq!(css_hdrs["x-content-type-options"], "nosniff");
    assert_eq!(css_body.as_bytes(), assets::CSS_BYTES);

    let (miss_status, _, _) = send_to_issuer(
        &issuer,
        Some(&hub),
        Method::GET,
        "/assets/nonexistent.js",
        vec![],
        b"",
    )
    .await;
    assert_eq!(miss_status, StatusCode::NOT_FOUND);
}

/// The quoted strings in the first `[...]` list after `marker` in `source`.
fn quoted_list_after(source: &str, marker: &str) -> std::collections::BTreeSet<String> {
    let start = source
        .find(marker)
        .unwrap_or_else(|| panic!("marker {marker:?} not found"))
        + marker.len();
    let body = &source[start..];
    let body = &body[..body.find(']').expect("unterminated list")];
    let values: std::collections::BTreeSet<String> = body
        .split('"')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect();
    assert!(!values.is_empty(), "empty list after {marker:?}");
    values
}

fn wire_names<T: serde::Serialize>(variants: &[T]) -> std::collections::BTreeSet<String> {
    variants
        .iter()
        .map(|variant| match serde_json::to_value(variant).unwrap() {
            Value::String(name) => name,
            other => panic!("non-string enum encoding {other}"),
        })
        .collect()
}

/// The web client decodes the export enums the hub passes through unchanged (`descriptor.state`,
/// `descriptor.kind`, `event.kind`/`outcome`/`reason`/`available`, `source_gaps[].reason`) as
/// closed enums. Each list below is an exhaustive match, so a new export variant fails to compile
/// here until the client's set (and the client's collector-shaped test) carries it too.
#[test]
fn web_client_closed_enums_match_export_vocabulary() {
    use crate::observe_export::{
        Availability, EndpointKind, EventKind, Outcome, Reason, RegistrationState,
    };

    fn registration(value: RegistrationState) -> RegistrationState {
        match value {
            RegistrationState::Registered
            | RegistrationState::Released
            | RegistrationState::Seen
            | RegistrationState::Unknown => value,
        }
    }
    fn endpoint_kind(value: EndpointKind) -> EndpointKind {
        match value {
            EndpointKind::Instance
            | EndpointKind::Subagent
            | EndpointKind::Service
            | EndpointKind::Unknown => value,
        }
    }
    fn event_kind(value: EventKind) -> EventKind {
        match value {
            EventKind::MessageRecorded
            | EventKind::RecipientResolved
            | EventKind::Arrival
            | EventKind::OutcomeChanged
            | EventKind::ReplyRecorded
            | EventKind::ReplyPushOutcomeChanged
            | EventKind::RecordRemoved
            | EventKind::RecordTransferred
            | EventKind::ActivityChanged
            | EventKind::Gap
            | EventKind::Unknown => value,
        }
    }
    fn outcome(value: Outcome) -> Outcome {
        match value {
            Outcome::Delivered
            | Outcome::Queued
            | Outcome::Pending
            | Outcome::Failed
            | Outcome::Done
            | Outcome::Accepted
            | Outcome::Relayed
            | Outcome::Stored
            | Outcome::Pushed
            | Outcome::PushFailed
            | Outcome::SenderGone
            | Outcome::Expired
            | Outcome::Unknown => value,
        }
    }
    fn reason(value: Reason) -> Reason {
        match value {
            Reason::EpochChanged
            | Reason::CursorAhead
            | Reason::CursorEvicted
            | Reason::QueueLoss
            | Reason::SequenceGap
            | Reason::WriterRestart
            | Reason::WriterUnavailable
            | Reason::ScopeChanged
            | Reason::PolicyFiltered
            | Reason::SourceFiltered
            | Reason::Expired
            | Reason::CaptureUnavailable
            | Reason::CaptureOverflow
            | Reason::Outbound
            | Reason::QueueTransfer
            | Reason::Unknown => value,
        }
    }
    fn availability(value: Availability) -> Availability {
        match value {
            Availability::NotRecorded | Availability::RetainedAtCapture => value,
        }
    }

    let export = [
        (
            "REG_STATE",
            "registrationState",
            wire_names(
                &[
                    RegistrationState::Registered,
                    RegistrationState::Released,
                    RegistrationState::Seen,
                    RegistrationState::Unknown,
                ]
                .map(registration),
            ),
        ),
        (
            "ENDPOINT_KIND",
            "endpointKind",
            wire_names(
                &[
                    EndpointKind::Instance,
                    EndpointKind::Subagent,
                    EndpointKind::Service,
                    EndpointKind::Unknown,
                ]
                .map(endpoint_kind),
            ),
        ),
        (
            "EVENT_KIND",
            "eventKind",
            wire_names(
                &[
                    EventKind::MessageRecorded,
                    EventKind::RecipientResolved,
                    EventKind::Arrival,
                    EventKind::OutcomeChanged,
                    EventKind::ReplyRecorded,
                    EventKind::ReplyPushOutcomeChanged,
                    EventKind::RecordRemoved,
                    EventKind::RecordTransferred,
                    EventKind::ActivityChanged,
                    EventKind::Gap,
                    EventKind::Unknown,
                ]
                .map(event_kind),
            ),
        ),
        (
            "OUTCOME",
            "outcome",
            wire_names(
                &[
                    Outcome::Delivered,
                    Outcome::Queued,
                    Outcome::Pending,
                    Outcome::Failed,
                    Outcome::Done,
                    Outcome::Accepted,
                    Outcome::Relayed,
                    Outcome::Stored,
                    Outcome::Pushed,
                    Outcome::PushFailed,
                    Outcome::SenderGone,
                    Outcome::Expired,
                    Outcome::Unknown,
                ]
                .map(outcome),
            ),
        ),
        (
            "GAP_REASON",
            "reason",
            wire_names(
                &[
                    Reason::EpochChanged,
                    Reason::CursorAhead,
                    Reason::CursorEvicted,
                    Reason::QueueLoss,
                    Reason::SequenceGap,
                    Reason::WriterRestart,
                    Reason::WriterUnavailable,
                    Reason::ScopeChanged,
                    Reason::PolicyFiltered,
                    Reason::SourceFiltered,
                    Reason::Expired,
                    Reason::CaptureUnavailable,
                    Reason::CaptureOverflow,
                    Reason::Outbound,
                    Reason::QueueTransfer,
                    Reason::Unknown,
                ]
                .map(reason),
            ),
        ),
        (
            "AVAILABILITY",
            "availability",
            wire_names(
                &[Availability::NotRecorded, Availability::RetainedAtCapture].map(availability),
            ),
        ),
    ];

    let client = include_str!("../../web/mc-roster/src/protocol.ts");
    let client_test = include_str!("../../tests/mc_roster_unit.mjs");
    for (client_set, test_list, names) in export {
        assert_eq!(
            quoted_list_after(client, &format!("const {client_set} = new Set([")),
            names,
            "web client {client_set} differs from the export vocabulary"
        );
        assert_eq!(
            quoted_list_after(client_test, &format!("  {test_list}: [")),
            names,
            "mc_roster_unit.mjs EXPORT_VOCAB.{test_list} differs from the export vocabulary"
        );
    }
}

#[test]
fn attention_kind_and_detail_match_mc_roster_schema() {
    use super::protocol::{AttentionDetail, AttentionKind};
    let schema = include_str!("../../web/mc-roster/src/attention_schema.ts");
    let variants = [
        AttentionKind::BlockedInput,
        AttentionKind::BlockedPermission,
        AttentionKind::NodeStale,
        AttentionKind::NodeUnreachable,
        AttentionKind::NodeDenied,
        AttentionKind::CoverageGap,
        AttentionKind::NoListener,
        AttentionKind::ToolsDenied,
    ];
    let offered = quoted_list_after(schema, "export const ATTENTION_CAPABILITIES = [");
    let mut gated = std::collections::BTreeSet::new();
    for kind in variants {
        if let Some(name) = kind.capability() {
            let wire = serde_json::to_value(kind).unwrap();
            assert_eq!(name, format!("attention_{}", wire.as_str().unwrap()));
            assert!(super::websocket::SERVER_CAPABILITIES.contains(&name));
            gated.insert(name.to_owned());
        }
    }
    assert_eq!(gated, offered);
    let kinds = wire_names(&variants);
    assert_eq!(
        quoted_list_after(schema, "export const ATTENTION_KIND_LIST = ["),
        kinds,
        "ATTENTION_KIND_LIST in attention_schema.ts differs from Rust AttentionKind"
    );

    let full_detail = serde_json::to_value(AttentionDetail {
        reason: Some(crate::activity::model::ActivityReason::ALL[0]),
        unknown_loss: Some(false),
        delivery: super::protocol::Delivery::Live,
        label: Some("worker".into()),
        message_id: Some("m-1".into()),
        sender: Some("alice".into()),
    })
    .unwrap();
    let detail_keys = full_detail
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        quoted_list_after(schema, "export const ATTENTION_DETAIL_KEY_LIST = ["),
        detail_keys,
        "ATTENTION_DETAIL_KEY_LIST in attention_schema.ts differs from Rust AttentionDetail"
    );
}

#[tokio::test]
async fn g3_g6_signed_group_grants_keep_conflict_names_in_owner_audit() {
    let oidc = Fixture::new_at(now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let config: Config = serde_json::from_value(json!({
        "public_origin":"https://collector.example",
        "issuer":oidc.issuer(),
        "client_id":"web-client",
        "redirect_uri":"https://collector.example/login/callback",
        "native_client_id":"tui-client",
        "grants_groups_claim":"memberships",
        "grants":[
            {"name":"private-owner-rule","match":{"group":"owners"},"preset":"owner","expires_at":"never"},
            {"name":"private-operator-rule","match":{"group":"operators"},"preset":"operator",
             "scope":[{"kind":"fleet"}],"expires_at":"never"}
        ]
    })).unwrap();
    let issuer = issuer_with_config(&oidc, &directory, false, config).await;
    let denied = login_with_claims(&issuer, &oidc, &[]).await;
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);

    let conflict = login_with_claims(
        &issuer,
        &oidc,
        &[("memberships", json!(["owners", "operators"]))],
    )
    .await;
    assert_eq!(conflict.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        conflict.into_body().collect().await.unwrap().to_bytes(),
        "role_conflict\n"
    );
    assert!(issuer.authority.list().unwrap().is_empty());
    let rows = issuer.authority.audit_records().unwrap();
    let conflict = rows
        .iter()
        .find(|row| row.action == "role_conflict")
        .unwrap();
    let detail: Value = serde_json::from_str(conflict.outcome.as_deref().unwrap()).unwrap();
    assert_eq!(
        detail["conflicting"],
        json!(["private-owner-rule", "private-operator-rule"])
    );

    let owner = login_with_claims(
        &issuer,
        &oidc,
        &[("memberships", json!(["owners"])), ("email", Value::Null)],
    )
    .await;
    assert_eq!(owner.status(), StatusCode::OK);
    let headers = request_cookie(&owner, SESSION_COOKIE);
    let (_, owner) = issuer.browser(&headers).await.unwrap();
    assert_eq!(owner.grants, authority::Grants::Owner);
}

pub(crate) async fn live_view_transport_fixture(
    oidc: &Fixture,
    directory: &TempDir,
    live: Option<live_view::LiveViewConfig>,
) -> Arc<Issuer> {
    let mut settings = config(&oidc.issuer());
    settings.live_view = live;
    issuer_with_config(oidc, directory, false, settings).await
}

#[test]
fn x6_history_page_projects_counterparts_pages_backward_and_blocks_viewers_and_removed() {
    use crate::observe_collector_store::{NodePolicy, Store};
    use crate::observe_export::ExportPage;
    use std::sync::atomic::{AtomicI64, Ordering};

    let dir = tempfile::tempdir().unwrap();
    let now_s = std::sync::Arc::new(AtomicI64::new(1_795_001_000));
    let clock: std::sync::Arc<dyn Fn() -> i64 + Send + Sync> = {
        let now_s = now_s.clone();
        std::sync::Arc::new(move || now_s.load(Ordering::SeqCst))
    };
    let policies = vec![
        NodePolicy {
            node: "n1".into(),
            labels: false,
            supported: true,
            relay: None,
        },
        NodePolicy {
            node: "n2".into(),
            labels: false,
            supported: true,
            relay: None,
        },
    ];
    let store =
        std::sync::Arc::new(Store::open(&dir.path().join("store"), policies, clock).unwrap());
    let scope = "a".repeat(64);
    for (seq, at) in [
        (1_u64, 1_795_000_100_i64),
        (2, 1_795_000_200),
        (3, 1_795_000_300),
    ] {
        now_s.store(at, Ordering::SeqCst);
        let page: ExportPage = serde_json::from_value(serde_json::json!({
            "v": 2,
            "node": "n1",
            "epoch": "ep1",
            "scope": scope,
            "events": [{
                "sequence": seq,
                "source_at": at,
                "observed_at": at,
                "persisted_at": at,
                "kind": "message_recorded",
                "from": "a@n1",
                "to": "c@n2",
                "message_id": format!("m-{seq}"),
                "thread_id": "t-1",
                "available": "not_recorded"
            }],
            "next": seq,
            "has_more": false,
            "gaps": [],
            "available": true
        }))
        .unwrap();
        let cursor = store.cursor("n1").unwrap();
        store.ingest_page("n1", &cursor, page).unwrap();
    }

    let hub = upstream::ReadHub::new(&limits::ReadLimits::default()).unwrap();
    hub.set_history_store(store.clone());
    let nodes = vec![
        protocol::Node {
            node: "n1".into(),
            status: protocol::Status::Healthy,
            delivery: protocol::Delivery::Live,
            last_success_at: Some(1_795_000_300),
            last_source_at: Some(1_795_000_300),
            via_hub: None,
            history_hidden: false,
            last_activity_at: None,
            activity_authority: None,
            endpoints: vec![],
            endpoints_truncated: false,
            exchanges: vec![],
            source_gaps: vec![],
            no_listener_alerts: vec![],
        },
        protocol::Node {
            node: "n2".into(),
            status: protocol::Status::RemovedRetained,
            delivery: protocol::Delivery::Delayed,
            last_success_at: None,
            last_source_at: None,
            via_hub: None,
            history_hidden: false,
            last_activity_at: None,
            activity_authority: None,
            endpoints: vec![],
            endpoints_truncated: false,
            exchanges: vec![],
            source_gaps: vec![],
            no_listener_alerts: vec![],
        },
    ];
    hub.seed_nodes_for_test(nodes.clone());

    // 1. Viewer cannot decode a history request.
    let err = request::decode_for_role(
        br#"{"v":1,"type":"history","id":1,"scope":{"kind":"fleet"}}"#,
        16,
        1024,
        true,
    )
    .unwrap_err();
    assert_eq!(err.code, request::Code::Forbidden);

    // 2. RemovedRetained node is refused with NotFoundOrDenied.
    let removed_err = hub
        .history_page(
            &[authority::Scope::Fleet],
            &authority::Scope::Node { node: "n2".into() },
            None,
            10,
            &std::collections::HashSet::new(),
        )
        .unwrap_err();
    assert_eq!(removed_err, request::Code::NotFoundOrDenied);

    // 3. Node{n1} grant redacts cross-node counterpart c@n2 -> "other node" (#422).
    let page1 = hub
        .history_page(
            &[authority::Scope::Node { node: "n1".into() }],
            &authority::Scope::Node { node: "n1".into() },
            None,
            2,
            &std::collections::HashSet::new(),
        )
        .unwrap();
    assert!(page1.truncated);
    assert!(page1.before.is_some());
    assert_eq!(page1.retained_from, Some(1_795_000_100 * 1000));
    assert_eq!(page1.items.len(), 2);
    let upstream::HistoryItem::Exchange { event, .. } = &page1.items[0];
    assert_eq!(event.message_id.as_deref(), Some("m-3"));
    assert_eq!(event.to.as_deref(), Some("other node"));

    // 4. Backward paging via before cursor yields the oldest item and no next cursor.
    let page2 = hub
        .history_page(
            &[authority::Scope::Fleet],
            &authority::Scope::Fleet,
            page1.before.as_deref(),
            2,
            &std::collections::HashSet::new(),
        )
        .unwrap();
    assert!(!page2.truncated);
    assert!(page2.before.is_none());
    assert_eq!(page2.items.len(), 1);
    let upstream::HistoryItem::Exchange { event: oldest, .. } = &page2.items[0];
    assert_eq!(oldest.message_id.as_deref(), Some("m-1"));
    assert_eq!(oldest.to.as_deref(), Some("c@n2"));
    let session = authority::Scope::Session {
        node: "n2".into(),
        endpoint: "c@n2".into(),
    };
    hub.seed_nodes_for_test(vec![protocol::Node {
        status: protocol::Status::Healthy,
        delivery: protocol::Delivery::Live,
        ..nodes[1].clone()
    }]);
    let unmasked = std::collections::HashSet::new();
    let cross_origin = hub
        .history_page(&[authority::Scope::Fleet], &session, None, 1, &unmasked)
        .unwrap();
    assert_eq!(cross_origin.items.len(), 1);
    let upstream::HistoryItem::Exchange { event, .. } = &cross_origin.items[0];
    assert_eq!(event.message_id.as_deref(), Some("m-3"));
    assert_eq!(event.from.as_deref(), Some("a@n1"));
    assert_eq!(event.to.as_deref(), Some("c@n2"));
    let masked_origin = std::collections::HashSet::from(["n1".into()]);
    let masked = hub
        .history_page(
            &[authority::Scope::Fleet],
            &session,
            None,
            1,
            &masked_origin,
        )
        .unwrap();
    assert!(masked.items.is_empty());
    let selected_only = hub
        .history_page(std::slice::from_ref(&session), &session, None, 1, &unmasked)
        .unwrap();
    assert!(selected_only.items.is_empty());
}

#[test]
fn x7_transcript_permission_matrix_rate_limit_audit_and_no_collector_storage() {
    use super::authority::{GrantPreset, Grants, Permission, Scope};
    use super::budgets::{Budgets, Mode};
    use super::limits::ReadLimits;
    use crate::observe_export::{project_replies, Scope as ExportScope, MAX_REPLY_TEXT_BYTES};
    use crate::storage::ReplyRecord;

    // 1. Presets: only Owner includes Transcript; Operator/Viewer/Approver do not.
    assert!(GrantPreset::Owner
        .permissions()
        .contains(&Permission::Transcript));
    assert!(!GrantPreset::Operator
        .permissions()
        .contains(&Permission::Transcript));
    assert!(!GrantPreset::Viewer
        .permissions()
        .contains(&Permission::Transcript));
    assert!(!GrantPreset::Approver
        .permissions()
        .contains(&Permission::Transcript));

    // 2. Every class/grant combination:
    let viewer_req = request::decode_for_role(
        br#"{"v":1,"type":"transcript","id":1,"node":"n1","message_id":"m-1"}"#,
        16,
        1024,
        true,
    )
    .unwrap_err();
    assert_eq!(viewer_req.code, request::Code::Forbidden);

    let owner = Grants::Owner;
    assert!(owner.allows_transcript_node("n1"));
    assert!(owner.allows_transcript_node("n2"));

    let granted_no_perm = Grants::Granted {
        grant_name: "g1".into(),
        preset: Some(GrantPreset::Operator),
        permissions: GrantPreset::Operator.permissions(),
        scope: vec![Scope::Fleet],
    };
    assert!(!granted_no_perm.allows_transcript_node("n1"));

    let granted_no_observe_full = Grants::Granted {
        grant_name: "g1b".into(),
        preset: None,
        permissions: vec![Permission::Transcript],
        scope: vec![Scope::Node { node: "n1".into() }],
    };
    assert!(!granted_no_observe_full.allows_transcript_node("n1"));

    let granted_scoped = Grants::Granted {
        grant_name: "g2".into(),
        preset: None,
        permissions: vec![Permission::ObserveFull, Permission::Transcript],
        scope: vec![Scope::Node { node: "n1".into() }],
    };
    assert!(granted_scoped.allows_transcript_node("n1"));
    assert!(!granted_scoped.allows_transcript_node("n2"));

    let machine_no_perm = Grants::Machine {
        name: "m1".into(),
        scope: vec![Scope::Fleet],
        permissions: vec![Permission::ObserveFull],
        rate: 60,
    };
    assert!(!machine_no_perm.allows_transcript_node("n1"));

    let machine_scoped = Grants::Machine {
        name: "m2".into(),
        scope: vec![Scope::Node { node: "n1".into() }],
        permissions: vec![Permission::ObserveFull, Permission::Transcript],
        rate: 60,
    };
    assert!(machine_scoped.allows_transcript_node("n1"));
    assert!(!machine_scoped.allows_transcript_node("n2"));

    let delegated = Grants::Delegated {
        grant: super::authority::DelegatedGrant {
            holder: "a".into(),
            verbs: vec![],
            targets: vec![],
            presenter: None,
            expires_at: i64::MAX,
            rate: 5,
            read_scope: Some(vec![Scope::Fleet]),
            confirm_verbs: vec![],
        },
    };
    assert!(!delegated.allows_transcript_node("n1"));

    // 3. Per-record rate limit via Budgets::take(Mode::Transcript).
    let budgets = std::sync::Arc::new(Budgets::default());
    let limits = ReadLimits {
        transcript_requests_per_token_per_min: 2,
        ..Default::default()
    };
    let rec = super::authority::Record {
        record_id: "rec-x7".into(),
        class: super::authority::Class::Browser,
        session_id: "sess-x7".into(),
        principal: "owner@test".into(),
        on_behalf_of: None,
        parent_record: None,
        grants: super::authority::Grants::Owner,
        policy_generation: 1,
        created_at: 100,
        last_used_at: 100,
        idle_expires_at: i64::MAX,
        absolute_expires_at: i64::MAX,
        revoked: false,
    };
    assert!(budgets.take(&rec, Mode::Transcript, &limits).is_ok());
    assert!(budgets.take(&rec, Mode::Transcript, &limits).is_ok());
    assert!(budgets.take(&rec, Mode::Transcript, &limits).is_err());

    // 4. Bounded reply projection: truncates > MAX_REPLY_TEXT_BYTES and enforces targets scope.
    let canary = "CANARY_SECRET_REPLY_TEXT_X7_NEVER_IN_COLLECTOR";
    let huge = format!("{canary}{}", "x".repeat(MAX_REPLY_TEXT_BYTES + 128));
    let export_scope = ExportScope::new("n1", "collector", Some(&["a@n1".into()]), false).unwrap();
    let projected = project_replies(
        &export_scope,
        "m-1",
        Some(&("a@n1".to_string(), "a@n1".to_string())),
        vec![
            ReplyRecord {
                seq: 1,
                message_id: "m-1".into(),
                created_at: 1000,
                replier_session_id: "a".into(),
                text: huge,
                push_outcome: None,
                pushed_message_id: None,
                push_error: None,
                replier: None,
                attachments: Vec::new(),
            },
            ReplyRecord {
                seq: 2,
                message_id: "m-1".into(),
                created_at: 1001,
                replier_session_id: "other".into(),
                text: "filtered out by targets".into(),
                push_outcome: None,
                pushed_message_id: None,
                push_error: None,
                replier: None,
                attachments: Vec::new(),
            },
        ],
    );
    assert_eq!(projected.replies.len(), 1);
    assert!(projected.replies[0].truncated);
    assert_eq!(projected.replies[0].text.len(), MAX_REPLY_TEXT_BYTES);

    // 5. Audit & no-collector-storage scan with planted positive control.
    let dir = tempfile::tempdir().unwrap();
    let collector_dir = dir.path().join("collector");
    let _store = crate::observe_collector_store::Store::open(
        &collector_dir,
        vec![crate::observe_collector_store::NodePolicy {
            node: "n1".into(),
            labels: false,
            supported: true,
            relay: None,
        }],
        std::sync::Arc::new(|| 1_795_000_000),
    )
    .unwrap();
    let auth_dir = dir.path().join("authority");
    std::fs::create_dir_all(&auth_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&auth_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let authority =
        super::authority::Authority::open(&auth_dir, super::authority::AuthorityConfig::default())
            .unwrap();
    authority
        .audit_transcript_fetch(&rec, "n1", "m-1", Some(0), "ok")
        .unwrap();
    let audits = authority.audit_records().unwrap();
    assert!(audits.iter().any(|a| {
        a.action == "transcript_fetch"
            && a.node.as_deref() == Some("n1")
            && a.request_id.as_deref() == Some("m-1")
            && a.outcome.as_deref() == Some("ok")
            && a.after == Some(0)
    }));

    let count_canary = |root: &std::path::Path| -> usize {
        let mut hits = 0usize;
        for entry in std::fs::read_dir(root).unwrap() {
            let p = entry.unwrap().path();
            if p.is_file() {
                let bytes = std::fs::read(&p).unwrap();
                if bytes.windows(canary.len()).any(|w| w == canary.as_bytes()) {
                    hits += 1;
                }
            }
        }
        hits
    };
    assert_eq!(count_canary(&collector_dir), 0);
    assert_eq!(count_canary(&auth_dir), 0);
    // Planted positive control verifies the scanner detects the canary when present.
    let control_dir = dir.path().join("control");
    std::fs::create_dir_all(&control_dir).unwrap();
    std::fs::write(control_dir.join("probe.txt"), canary.as_bytes()).unwrap();
    assert_eq!(count_canary(&control_dir), 1);
}

#[test]
fn gate431_ws_transcript_end_to_end_and_canary_scan() {
    use super::authority::{Permission, Scope};
    use futures_util::{SinkExt, StreamExt};
    use std::io::Write;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::http::{header, HeaderValue};
    use tokio_tungstenite::tungstenite::Message;

    struct StubTranscriptFetcher {
        canary: String,
        cursors: Arc<std::sync::Mutex<Vec<Option<i64>>>>,
    }

    impl super::upstream::TranscriptFetcher for StubTranscriptFetcher {
        fn fetch_message_body<'a>(
            &'a self,
            _node: &'a str,
            _message_id: &'a str,
        ) -> super::upstream::MessageBodyFuture<'a> {
            Box::pin(async { Err(crate::observe_collector_net::Error::Unavailable) })
        }

        fn fetch_replies<'a>(
            &'a self,
            node: &'a str,
            message_id: &'a str,
            after: Option<i64>,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<
                            crate::observe_export::ExportRepliesResponse,
                            crate::observe_collector_net::Error,
                        >,
                    > + Send
                    + 'a,
            >,
        > {
            let node = node.to_string();
            let message_id = message_id.to_string();
            let canary = self.canary.clone();
            self.cursors.lock().unwrap().push(after);
            Box::pin(async move {
                Ok(crate::observe_export::ExportRepliesResponse {
                    v: 2,
                    node,
                    message_id: message_id.clone(),
                    replies: vec![crate::observe_export::ExportReplyItem {
                        seq: after.unwrap_or(0) + 1,
                        message_id,
                        created_at: 1000,
                        replier_session_id: "a".into(),
                        text: canary,
                        truncated: false,
                    }],
                    has_more: false,
                    endpoints: None,
                })
            })
        }
    }

    #[derive(Clone)]
    struct LogBuf(Arc<std::sync::Mutex<Vec<u8>>>);
    impl Write for LogBuf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let log_bytes = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let subscriber = tracing_subscriber::fmt()
        .with_writer({
            let b = log_bytes.clone();
            move || LogBuf(b.clone())
        })
        .with_max_level(tracing::Level::TRACE)
        .finish();

    let canary = "CANARY_WS_TRANSCRIPT_X7_NEVER_LOGGED_OR_STORED";
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    tracing::subscriber::with_default(subscriber, || {
        rt.block_on(async {
            let oidc = crate::enroll_oidc::signed_fixture::Fixture::new_at(
                crate::storage::now_epoch_secs(),
            )
            .await;
            let directory = tempfile::tempdir().unwrap();
            let (issuer, _owner) = transport_fixture(&oidc, &directory).await;
            let collector =
                crate::observe_collector::tests::Fixture::command_fixture(issuer.clone()).await;
            let cursors = Arc::new(std::sync::Mutex::new(Vec::new()));
            collector
                .command_read_hub()
                .set_transcript_fetcher(Arc::new(StubTranscriptFetcher {
                    canary: canary.into(),
                    cursors: cursors.clone(),
                }));
            let (browser, native, _) = transport_owner_records(&issuer, &oidc.issuer());

            let mut url = reqwest::Url::parse(&collector.url).unwrap();
            url.set_scheme("ws").unwrap();
            url.set_path("/v1/mission-control/session");
            let mut req = url.as_str().into_client_request().unwrap();
            req.headers_mut().insert(
                header::SEC_WEBSOCKET_PROTOCOL,
                HeaderValue::from_static("xmsg.mission-control.v1"),
            );
            req.headers_mut().insert(
                header::AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {}", native.handle)).unwrap(),
            );
            let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
            ws.send(Message::Text(
                serde_json::json!({
                    "v": 1, "type": "hello", "id": 1, "protocol": 1,
                    "capabilities": ["observe", "transcript"]
                })
                .to_string()
                .into(),
            ))
            .await
            .unwrap();
            let hello: Value = loop {
                if let Some(Ok(Message::Text(t))) = ws.next().await {
                    let v: Value = serde_json::from_str(t.as_str()).unwrap();
                    if v["type"] != "tick" {
                        break v;
                    }
                }
            };
            assert_eq!(hello["type"], "hello");
            assert!(hello["capabilities"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c == "transcript"));

            // D1: Three WS forbidden permission cases (no transcript, no observe_full, wrong node).
            for (name, perms, scope, req_node, expect_cap) in [
                (
                    "d1-no-transcript",
                    vec![Permission::ObserveFull],
                    vec![Scope::Fleet],
                    "fixture.node",
                    false,
                ),
                (
                    "d1-no-observe-full",
                    vec![Permission::Transcript],
                    vec![Scope::Fleet],
                    "fixture.node",
                    false,
                ),
                (
                    "d1-wrong-node",
                    vec![Permission::ObserveFull, Permission::Transcript],
                    vec![Scope::Node {
                        node: "fixture.node".into(),
                    }],
                    "other.node",
                    true,
                ),
            ] {
                let issued = issuer
                    .authority
                    .mint_machine_with_permissions(
                        &browser.record.principal,
                        name,
                        scope,
                        None,
                        60,
                        Some(perms),
                    )
                    .unwrap();
                let mut r_ws = url.as_str().into_client_request().unwrap();
                r_ws.headers_mut().insert(
                    header::SEC_WEBSOCKET_PROTOCOL,
                    HeaderValue::from_static("xmsg.mission-control.v1"),
                );
                r_ws.headers_mut().insert(
                    header::AUTHORIZATION,
                    HeaderValue::from_str(&format!("Bearer {}", issued.handle)).unwrap(),
                );
                let (mut m_ws, _) = tokio_tungstenite::connect_async(r_ws).await.unwrap();
                m_ws.send(Message::Text(
                    serde_json::json!({
                        "v": 1, "type": "hello", "id": 1, "protocol": 1,
                        "capabilities": ["observe", "transcript"]
                    })
                    .to_string()
                    .into(),
                ))
                .await
                .unwrap();
                let m_hello: Value = loop {
                    if let Some(Ok(Message::Text(t))) = m_ws.next().await {
                        let v: Value = serde_json::from_str(t.as_str()).unwrap();
                        if v["type"] != "tick" {
                            break v;
                        }
                    }
                };
                assert_eq!(
                    m_hello["capabilities"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|c| c == "transcript"),
                    expect_cap,
                    "{name}"
                );
                m_ws.send(Message::Text(
                    serde_json::json!({
                        "v": 1, "type": "transcript", "id": 2,
                        "node": req_node, "message_id": "m-canary", "after": 0
                    })
                    .to_string()
                    .into(),
                ))
                .await
                .unwrap();
                let m_err: Value = loop {
                    if let Some(Ok(Message::Text(t))) = m_ws.next().await {
                        let v: Value = serde_json::from_str(t.as_str()).unwrap();
                        if v["type"] != "tick" {
                            break v;
                        }
                    }
                };
                assert_eq!(m_err["type"], "error", "{name}");
                assert_eq!(m_err["code"], "forbidden", "{name}");
            }

            // Real transcript fetch via WS.
            ws.send(Message::Text(
                serde_json::json!({
                    "v": 1, "type": "transcript", "id": 2,
                    "node": "fixture.node", "message_id": "m-canary", "after": 5
                })
                .to_string()
                .into(),
            ))
            .await
            .unwrap();
            let resp: Value = loop {
                if let Some(Ok(Message::Text(t))) = ws.next().await {
                    let v: Value = serde_json::from_str(t.as_str()).unwrap();
                    if v["type"] != "tick" {
                        break v;
                    }
                }
            };
            assert_eq!(resp["type"], "transcript");
            assert_eq!(resp["replies"][0]["text"], canary);
            assert_eq!(resp["replies"][0]["seq"], 6);
            assert_eq!(*cursors.lock().unwrap(), vec![Some(5)]);

            // Audit row written with outcome "ok".
            let audits = issuer.authority.audit_records().unwrap();
            assert!(audits.iter().any(|a| {
                a.action == "transcript_fetch"
                    && a.node.as_deref() == Some("fixture.node")
                    && a.request_id.as_deref() == Some("m-canary")
                    && a.outcome.as_deref() == Some("ok")
                    && a.after == Some(5)
            }));

            // Scan authority DB dir, collector DB dir, and captured tracing logs for canary.
            let scan_dir = |root: &std::path::Path| -> usize {
                let mut hits = 0usize;
                for entry in std::fs::read_dir(root).unwrap() {
                    let p = entry.unwrap().path();
                    if p.is_file() {
                        let bytes = std::fs::read(&p).unwrap();
                        if bytes.windows(canary.len()).any(|w| w == canary.as_bytes()) {
                            hits += 1;
                        }
                    }
                }
                hits
            };
            assert_eq!(
                scan_dir(directory.path()),
                0,
                "canary found in authority/db dir"
            );
            assert_eq!(
                scan_dir(collector.files_path()),
                0,
                "canary found in collector/db dir"
            );
            {
                let captured = log_bytes.lock().unwrap();
                assert!(
                    !captured
                        .windows(canary.len())
                        .any(|w| w == canary.as_bytes()),
                    "canary leaked into tracing logs"
                );
            }
            // Positive control for tracing log scanner.
            tracing::info!("positive control {canary}");
            {
                let captured = log_bytes.lock().unwrap();
                assert!(
                    captured
                        .windows(canary.len())
                        .any(|w| w == canary.as_bytes()),
                    "log scanner positive control failed"
                );
            }

            // Rate-limit arm via WS on remaining quota (default 30/min).
            let mut saw_rate_limited = false;
            for req_id in 10..50 {
                ws.send(Message::Text(
                    serde_json::json!({
                        "v": 1, "type": "transcript", "id": req_id,
                        "node": "fixture.node", "message_id": "m-canary"
                    })
                    .to_string()
                    .into(),
                ))
                .await
                .unwrap();
                let r: Value = loop {
                    if let Some(Ok(Message::Text(t))) = ws.next().await {
                        let v: Value = serde_json::from_str(t.as_str()).unwrap();
                        if v["type"] != "tick" {
                            break v;
                        }
                    }
                };
                if r["type"] == "error" && r["code"] == "rate_limited" {
                    saw_rate_limited = true;
                    break;
                }
            }
            assert!(saw_rate_limited, "expected rate_limited response");

            // Fail-closed audit (C3): drop audit table and issue a fresh native token -> Internal, no text.
            let native2 = issuer
                .authority
                .issue_native(&browser.record.record_id)
                .unwrap();
            let auth_db =
                rusqlite::Connection::open(directory.path().join("authority.sqlite")).unwrap();
            auth_db.execute_batch("DROP TABLE audit").unwrap();
            drop(auth_db);

            let mut req2 = url.as_str().into_client_request().unwrap();
            req2.headers_mut().insert(
                header::SEC_WEBSOCKET_PROTOCOL,
                HeaderValue::from_static("xmsg.mission-control.v1"),
            );
            req2.headers_mut().insert(
                header::AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {}", native2.handle)).unwrap(),
            );
            let (mut ws2, _) = tokio_tungstenite::connect_async(req2).await.unwrap();
            ws2.send(Message::Text(
                serde_json::json!({
                    "v": 1, "type": "hello", "id": 1, "protocol": 1,
                    "capabilities": ["observe", "transcript"]
                })
                .to_string()
                .into(),
            ))
            .await
            .unwrap();
            let _hello2: Value = loop {
                if let Some(Ok(Message::Text(t))) = ws2.next().await {
                    let v: Value = serde_json::from_str(t.as_str()).unwrap();
                    if v["type"] != "tick" {
                        break v;
                    }
                }
            };
            ws2.send(Message::Text(
                serde_json::json!({
                    "v": 1, "type": "transcript", "id": 3,
                    "node": "fixture.node", "message_id": "m-canary"
                })
                .to_string()
                .into(),
            ))
            .await
            .unwrap();
            let err_resp: Value = loop {
                if let Some(Ok(Message::Text(t))) = ws2.next().await {
                    let v: Value = serde_json::from_str(t.as_str()).unwrap();
                    if v["type"] != "tick" {
                        break v;
                    }
                }
            };
            assert_eq!(err_resp["type"], "error");
            assert_eq!(err_resp["code"], "internal");
            assert!(!err_resp.to_string().contains(canary));
        });
    });
}

#[test]
fn u6_transcript_requires_exact_owner_or_session_grant() {
    use super::authority::{Class, GrantPreset, Grants, Record, Scope};

    let mut record = Record {
        record_id: "u6-record".into(),
        class: Class::Browser,
        session_id: "u6-session".into(),
        principal: "u6-principal".into(),
        on_behalf_of: None,
        parent_record: None,
        grants: super::authority::Grants::Owner,
        policy_generation: 1,
        created_at: 1,
        last_used_at: 1,
        idle_expires_at: 100,
        absolute_expires_at: 100,
        revoked: false,
    };
    assert!(super::harness_transcript::entitled(&record, "fixture.node"));
    for class in [Class::Viewer, Class::Machine, Class::Delegated] {
        record.class = class;
        assert!(
            !super::harness_transcript::entitled(&record, "fixture.node"),
            "{class:?}"
        );
    }
    record.class = Class::Browser;
    record.grants = Grants::Granted {
        preset: Some(GrantPreset::Owner),
        permissions: GrantPreset::Owner.permissions(),
        scope: vec![Scope::Node {
            node: "fixture.node".into(),
        }],
        grant_name: "scoped-owner".into(),
    };
    for class in [Class::Browser, Class::Native] {
        record.class = class;
        assert!(!super::harness_transcript::entitled(
            &record,
            "fixture.node"
        ));
    }
}

#[test]
fn u6_collector_audits_each_page_and_refuses_when_authority_changes() {
    const CHILD: &str = "XMSG_U6_COLLECTOR_LOG_TEST_CHILD";
    const CANARY: &str = "u6-collector-transient-projection";
    const CONTROL: &str = "u6 collector log scanner control";
    if std::env::var_os(CHILD).is_some() {
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_writer(std::io::stderr)
            .with_ansi(false)
            .init();
        tracing::info!(CONTROL);
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(exercise_u6_collector(CANARY));
        return;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "mission_control::tests::u6_collector_audits_each_page_and_refuses_when_authority_changes", "--nocapture"])
        .env(CHILD, "1")
        .output().unwrap();
    let logs = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "collector subprocess failed: {logs}"
    );
    assert!(logs.contains(CONTROL), "collector log control did not fire");
    assert!(!logs.contains(CANARY), "collector logged projected text");
}

async fn exercise_u6_collector(canary: &str) {
    use super::harness_transcript::capture;
    use crate::observe_collector_store::{CachedSnapshot, NodeStatus, NodeView};
    use crate::observe_export::{
        EndpointDescriptor, EndpointKind, ExportSnapshot, Harness, RegistrationState,
        SnapshotAvailability,
    };
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};

    const SESSION: &str = "33333333-3333-4333-8333-333333333333";
    let source = crate::observe_collector_net::tests::Fixture::new().await;
    let client =
        Arc::new(crate::observe_collector_net::Client::new(&source.load().unwrap()).unwrap());
    let node = client.sources[0].node.clone();
    let oidc = Fixture::new_at(now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let (issuer, _) = transport_with_settings(&oidc, &directory, 900, None, None, &[&node]).await;
    let owner = issuer
        .authority
        .login("alice@example.org", &oidc.issuer(), "transport-owner", None)
        .unwrap();
    let collector = crate::observe_collector::tests::Fixture::command_fixture(issuer.clone()).await;
    let hub = collector.command_read_hub().clone();
    hub.set_harness_transcript_client(client);
    let now = now_epoch_secs();
    let view = |state_epoch: String| NodeView {
        failure: None,
        origin_hub: None,
        history_hidden: false,
        has_stored_history: false,
        node: node.clone(),
        status: NodeStatus::Healthy,
        events: Vec::new(),
        latest_snapshot: Some(CachedSnapshot {
            origin_hub: None,
            received_at: now,
            source_age_seconds: 0,
            receipt_age_seconds: 0,
            snapshot: ExportSnapshot {
                v: 2,
                node: node.clone(),
                scope: "0".repeat(64),
                observed_at: now,
                endpoints: vec![EndpointDescriptor {
                    label_source: None,
                    label_revision: None,
                    label_shadowed: None,
                    label_witness: None,
                    transcript_page: Some(crate::observe_export::TranscriptPageCapability::PageV1),
                    id: format!("{SESSION}@{node}"),
                    node: node.clone(),
                    kind: EndpointKind::Instance,
                    harness: Harness::Codex,
                    state: RegistrationState::Registered,
                    source_at: Some(now),
                    label: None,
                    custom_title: None,
                    summary_title: None,
                    model: None,
                    effort: None,
                    terminal: None,
                    started_at: None,
                    last_active_at: None,
                    context: None,
                    activity: Some(crate::activity::ActivityDescriptor {
                        state: crate::activity::ActivityState::Idle,
                        block: None,
                        reason: None,
                        incarnation: 1,
                        state_epoch,
                        revision: 1,
                        changed_at: now,
                        fresh_at: now,
                    }),
                }],
                truncated: false,
                available: SnapshotAvailability::Available,
                activity: crate::activity::SnapshotActivity {
                    status: crate::activity::ActivityStatus::Disabled,
                    complete: true,
                },
                no_listener_alerts: vec![],
            },
        }),
        cursor: None,
        gaps: Vec::new(),
        truncated: false,
        backfill: false,
        last_activity: None,
    };
    hub.accept_poll(view("a".repeat(32)), Some(now), false, now)
        .unwrap();
    let body = serde_json::json!({
        "events": [{"kind":"message","role":"user","content":{"text":canary,"truncated":false}}],
        "ignored_records": 0, "oversized_records": 0, "malformed_records": 0,
        "earlier_window_omitted": false, "incomplete_tail": false, "next_cursor": "b".repeat(32)
    })
    .to_string();
    let lease = (now + 60) * 1000;

    let mut stale = owner.record.clone();
    stale.policy_generation += 1;
    assert!(matches!(
        capture(
            &issuer,
            &hub,
            &stale,
            lease,
            node.clone(),
            SESSION.into(),
            None,
            false,
            None,
        )
        .await,
        Err(request::Code::NotFoundOrDenied)
    ));
    issuer.authority.set_node_masked(&node, true).unwrap();
    assert!(matches!(
        capture(
            &issuer,
            &hub,
            &owner.record,
            lease,
            node.clone(),
            SESSION.into(),
            None,
            false,
            None,
        )
        .await,
        Err(request::Code::NotFoundOrDenied)
    ));
    assert!(
        source.ledger.lock().unwrap().is_empty(),
        "source called after capture recheck refused"
    );
    issuer.authority.set_node_masked(&node, false).unwrap();
    issuer.authority.locked().unwrap().conn.execute_batch(
        "CREATE TRIGGER u6_test_intent BEFORE INSERT ON audit WHEN NEW.action='harness_transcript_intent'
         BEGIN SELECT RAISE(ABORT, 'fixture'); END;"
    ).unwrap();
    assert!(matches!(
        capture(
            &issuer,
            &hub,
            &owner.record,
            lease,
            node.clone(),
            SESSION.into(),
            None,
            false,
            None,
        )
        .await,
        Err(request::Code::Unavailable)
    ));
    assert!(
        source.ledger.lock().unwrap().is_empty(),
        "source called without a committed intent"
    );
    issuer
        .authority
        .locked()
        .unwrap()
        .conn
        .execute_batch("DROP TRIGGER u6_test_intent")
        .unwrap();

    source.set_response("200 OK", "", body.as_bytes());
    let url = format!(
        "{}/v1/mission-control/session",
        collector.url.replacen("http", "ws", 1)
    );
    let mut upgrade = url.as_str().into_client_request().unwrap();
    let headers = upgrade.headers_mut();
    headers.insert("origin", issuer.config.public_origin.parse().unwrap());
    headers.insert(
        "sec-websocket-protocol",
        "xmsg.mission-control.v1".parse().unwrap(),
    );
    headers.insert(
        "cookie",
        format!("__Host-mc_session={}", owner.handle)
            .parse()
            .unwrap(),
    );
    let (mut socket, _) = tokio_tungstenite::connect_async(upgrade).await.unwrap();
    socket
        .send(Message::Text(
            serde_json::json!({
                "v": 1, "type": "hello", "id": 1, "protocol": 1,
                "capabilities": ["observe", "harness_transcript"]
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    let receive = |message: Message| -> Value {
        serde_json::from_str(message.into_text().unwrap().as_str()).unwrap()
    };
    let hello = receive(socket.next().await.unwrap().unwrap());
    assert_eq!(
        hello["capabilities"],
        serde_json::json!(["observe", "harness_transcript"])
    );
    socket
        .send(Message::Text(
            serde_json::json!({
                "v": 1, "type": "harness_transcript", "id": 2,
                "node": node, "session": SESSION
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    let first = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let message = receive(socket.next().await.unwrap().unwrap());
            if message["re"] == 2 {
                break message;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(first["type"], "harness_transcript", "{first}");
    assert_eq!(first["page"]["events"][0]["content"]["text"], canary);
    assert!(!source.ledger.lock().unwrap()[0].contains("cursor="));
    assert!(
        source.ledger.lock().unwrap()[0].starts_with("POST /fed/v2/observe/harness-transcript ")
    );
    let cursor = first["page"]["next_cursor"].as_str().unwrap().to_owned();
    assert_ne!(cursor, "b".repeat(32));
    drop(socket);
    source.set_response("200 OK", "", body.as_bytes());
    let second = capture(
        &issuer,
        &hub,
        &owner.record,
        lease,
        node.clone(),
        SESSION.into(),
        Some(cursor),
        false,
        None,
    )
    .await
    .unwrap();
    issuer.authority.locked().unwrap().conn.execute_batch(
        "CREATE TRIGGER u6_test_complete BEFORE INSERT ON audit WHEN NEW.action='harness_transcript_complete'
         BEGIN SELECT RAISE(ABORT, 'fixture'); END;"
    ).unwrap();
    assert!(!second.complete(
        &hub,
        &issuer.authority.locked().unwrap(),
        &owner.record,
        body.len()
    ));
    issuer
        .authority
        .locked()
        .unwrap()
        .conn
        .execute_batch("DROP TRIGGER u6_test_complete")
        .unwrap();
    issuer.authority.set_node_masked(&node, true).unwrap();
    assert!(issuer.authority.locked().unwrap().node_masked(&node));
    // The same handoff state rejects masked nodes before the durable completion write.
    assert!(!second.complete(
        &hub,
        &issuer.authority.locked().unwrap(),
        &owner.record,
        body.len()
    ));
    drop(second);
    issuer.authority.set_node_masked(&node, false).unwrap();
    let incarnation = ulid::Ulid::new().to_string();
    let stream = serde_json::json!({
        "v":1, "node":node, "session":SESSION, "snapshot":true,
        "page":{"incarnation":incarnation, "watermark":1, "gap":false,
            "rows":[{"offset":1,"display":{"kind":"message","role":"assistant",
                "content":{"text":canary,"truncated":false}}}]}
    });
    let mut upgrade = url.as_str().into_client_request().unwrap();
    upgrade
        .headers_mut()
        .insert("origin", issuer.config.public_origin.parse().unwrap());
    upgrade.headers_mut().insert(
        "sec-websocket-protocol",
        "xmsg.mission-control.v1".parse().unwrap(),
    );
    upgrade.headers_mut().insert(
        "cookie",
        format!("__Host-mc_session={}", owner.handle)
            .parse()
            .unwrap(),
    );
    let (mut socket, _) = tokio_tungstenite::connect_async(upgrade).await.unwrap();
    socket
        .send(Message::Text(
            serde_json::json!({
                "v":1,"type":"hello","id":1,"protocol":1,"capabilities":["harness_live"]
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    let hello = receive(socket.next().await.unwrap().unwrap());
    assert_eq!(hello["capabilities"], serde_json::json!(["harness_live"]));

    let open = |id| {
        Message::Text(
            serde_json::json!({
                "v":1,"type":"harness_live","id":id,"sub":"live","node":node,
                "query":{"session":SESSION,"checkpoint":null}
            })
            .to_string()
            .into(),
        )
    };
    source.set_response(
        "200 OK",
        "Content-Type: application/x-ndjson\r\n",
        format!("{stream}\n").as_bytes(),
    );
    let requests = source.requests.load(std::sync::atomic::Ordering::SeqCst);
    source.hold.store(true, std::sync::atomic::Ordering::SeqCst);
    socket.send(open(2)).await.unwrap();
    tokio::time::timeout(
        Duration::from_secs(5),
        source.wait_for_requests(requests + 1),
    )
    .await
    .unwrap();
    issuer.authority.locked().unwrap().conn.execute_batch(
        "CREATE TRIGGER reject_live_release BEFORE INSERT ON audit WHEN NEW.action='harness_live_frame'
         BEGIN SELECT RAISE(ABORT, 'fixture'); END;"
    ).unwrap();
    source
        .hold
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let response = tokio::time::timeout(Duration::from_secs(5), socket.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let response = receive(response);
    assert_eq!(response["code"], "not_found_or_denied", "{response}");
    assert!(!response.to_string().contains(canary));
    issuer
        .authority
        .locked()
        .unwrap()
        .conn
        .execute_batch("DROP TRIGGER reject_live_release")
        .unwrap();

    let requests = source.requests.load(std::sync::atomic::Ordering::SeqCst);
    source.hold.store(true, std::sync::atomic::Ordering::SeqCst);
    socket.send(open(8)).await.unwrap();
    tokio::time::timeout(
        Duration::from_secs(5),
        source.wait_for_requests(requests + 1),
    )
    .await
    .unwrap();
    hub.accept_poll(view("b".repeat(32)), Some(now), false, now)
        .unwrap();
    source
        .hold
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let stale = tokio::time::timeout(Duration::from_secs(5), socket.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let stale = receive(stale);
    assert_eq!(
        stale["code"], "not_found_or_denied",
        "replaced activity epoch: {stale}"
    );
    assert!(!stale.to_string().contains(canary));
    hub.accept_poll(view("a".repeat(32)), Some(now), false, now)
        .unwrap();

    socket.send(open(3)).await.unwrap();
    let response = tokio::time::timeout(Duration::from_secs(5), socket.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let response = receive(response);
    assert_eq!(response["type"], "harness_live", "{response}");
    assert_eq!(response["frame"], stream);
    assert_eq!(
        receive(socket.next().await.unwrap().unwrap())["type"],
        "harness_live_end"
    );

    let sequenced = |offset| {
        let mut frame = stream.clone();
        frame["snapshot"] = serde_json::json!(false);
        frame["page"]["watermark"] = serde_json::json!(offset);
        frame["page"]["rows"][0]["offset"] = serde_json::json!(offset);
        frame
    };
    let burst = format!("{stream}\n{}\n{}\n", sequenced(2), sequenced(3));
    source.set_response(
        "200 OK",
        "Content-Type: application/x-ndjson\r\n",
        burst.as_bytes(),
    );
    socket.send(open(4)).await.unwrap();
    let first = tokio::time::timeout(Duration::from_secs(5), socket.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(receive(first)["frame"], stream);
    let limited = tokio::time::timeout(Duration::from_secs(5), socket.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(receive(limited)["code"], "rate_limited");
    socket
        .send(Message::Text(
            serde_json::json!({
                "v":1,"type":"unsubscribe","id":5,"sub":"live"
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    assert_eq!(
        receive(socket.next().await.unwrap().unwrap())["type"],
        "unsubscribed"
    );
    drop(socket);
    let gate = arm_projection(&issuer, false);
    let connect = |offered: Vec<&'static str>| {
        let url = url.clone();
        let origin = issuer.config.public_origin.clone();
        let cookie = format!("__Host-mc_session={}", owner.handle);
        async move {
            let mut upgrade = url.as_str().into_client_request().unwrap();
            upgrade
                .headers_mut()
                .insert("origin", origin.parse().unwrap());
            upgrade.headers_mut().insert(
                "sec-websocket-protocol",
                "xmsg.mission-control.v1".parse().unwrap(),
            );
            upgrade
                .headers_mut()
                .insert("cookie", cookie.parse().unwrap());
            let (mut socket, _) = tokio_tungstenite::connect_async(upgrade).await.unwrap();
            socket
                .send(Message::Text(
                    serde_json::json!({
                        "v":1,"type":"hello","id":1,"protocol":1,"capabilities":offered
                    })
                    .to_string()
                    .into(),
                ))
                .await
                .unwrap();
            let hello = receive(socket.next().await.unwrap().unwrap());
            (socket, hello)
        }
    };
    let (all_socket, all_hello) = connect(
        super::websocket::SERVER_CAPABILITIES
            .iter()
            .copied()
            .chain(["future_optional"])
            .collect(),
    )
    .await;
    assert_eq!(all_hello["type"], "hello", "{all_hello}");
    let negotiated = all_hello["capabilities"].as_array().unwrap();
    assert!(negotiated.contains(&json!("observe")));
    assert!(!negotiated.contains(&json!("future_optional")));
    for field in ["observe", "body", "reply"] {
        assert_eq!(
            all_hello["actor"]["read_scope"][field],
            json!([{"kind": "fleet"}])
        );
    }
    assert!(all_hello["actor"]["read_scope"]["sources"]
        .as_array()
        .unwrap()
        .iter()
        .any(|source| source["node"] == node));
    issuer.authority.set_node_masked(&node, true).unwrap();
    let (masked_socket, masked_hello) =
        connect(super::websocket::SERVER_CAPABILITIES.to_vec()).await;
    assert!(!masked_hello["actor"]["read_scope"]["sources"]
        .as_array()
        .unwrap()
        .iter()
        .any(|source| source["node"] == node));
    drop(masked_socket);
    issuer.authority.set_node_masked(&node, false).unwrap();
    drop(all_socket);
    let (mut controls, hello) = connect(vec!["observe", "harness_live"]).await;
    let mixed = hello["capabilities"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!("harness_live"));
    let mut data = if mixed {
        None
    } else {
        let (socket, hello) = connect(vec!["harness_live", "future_optional"]).await;
        assert_eq!(hello["capabilities"], serde_json::json!(["harness_live"]));
        Some(socket)
    };
    source.set_response(
        "200 OK",
        "Content-Type: application/x-ndjson\r\n",
        format!("{stream}\n").as_bytes(),
    );
    data.as_mut()
        .unwrap_or(&mut controls)
        .send(open(10))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), gate.ready.notified())
        .await
        .unwrap();
    controls
        .send(Message::Text(
            serde_json::json!({
                "v":1,"type":"unsubscribe","id":11,"sub":"control"
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    let receipt = tokio::time::timeout(Duration::from_millis(700), async {
        loop {
            let frame = receive(controls.next().await.unwrap().unwrap());
            if frame["re"] == 11 {
                break frame;
            }
        }
    })
    .await;
    assert_eq!(
        receipt.expect("transcript flush blocked the control lane")["type"],
        "unsubscribed"
    );
    let stalled = data
        .as_mut()
        .expect("control connection negotiated the transcript lane");
    let closed = tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            if let Message::Close(Some(frame)) = stalled.next().await.unwrap().unwrap() {
                break frame;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(closed.reason, "harness_live_resume_required");
    let (replacement_data, _) = connect(vec!["harness_live"]).await;
    data = Some(replacement_data);
    let limit = issuer
        .config
        .session_limits
        .transcript_requests_per_token_per_min;
    for _ in 8..limit {
        hub.budgets
            .take(
                &owner.record,
                super::budgets::Mode::Transcript,
                &issuer.config.session_limits,
            )
            .unwrap();
    }
    let requests = source.ledger.lock().unwrap().len();
    source.set_response("200 OK", "", body.as_bytes());
    assert!(matches!(
        capture(
            &issuer,
            &hub,
            &owner.record,
            lease,
            node.clone(),
            SESSION.into(),
            None,
            false,
            None,
        )
        .await,
        Err(request::Code::RateLimited)
    ));
    assert_eq!(source.ledger.lock().unwrap().len(), requests);
    let audits = issuer.authority.audit_records().unwrap();
    assert_eq!(
        audits
            .iter()
            .filter(|a| a.action == "harness_transcript_intent")
            .count(),
        2
    );
    assert_eq!(
        audits
            .iter()
            .filter(|a| a.action == "harness_transcript_complete")
            .count(),
        1
    );
    assert!(!serde_json::to_string(&audits).unwrap().contains(canary));
    let has_canary = |root: &std::path::Path| {
        let mut directories = vec![root.to_owned()];
        while let Some(directory) = directories.pop() {
            for entry in std::fs::read_dir(directory).unwrap() {
                let entry = entry.unwrap();
                let kind = entry.file_type().unwrap();
                if kind.is_dir() {
                    directories.push(entry.path());
                } else if kind.is_file()
                    && std::fs::read(entry.path())
                        .unwrap()
                        .windows(canary.len())
                        .any(|bytes| bytes == canary.as_bytes())
                {
                    return true;
                }
            }
        }
        false
    };
    assert!(!has_canary(directory.path()));
    assert!(!has_canary(collector.files_path()));
    let control = collector.files_path().join("u6-scan-control");
    std::fs::write(&control, canary).unwrap();
    assert!(has_canary(collector.files_path()));
    std::fs::remove_file(control).unwrap();

    let device = body_json(
        issuer
            .begin_device(
                now_epoch_secs(),
                "fixture".into(),
                "transcript parity".into(),
            )
            .unwrap(),
    )
    .await;
    let approval_client = reqwest::Client::new();
    for action in ["review", "approve"] {
        let response = approval_client
            .post(format!("{}/device", collector.url))
            .header("cookie", format!("__Host-mc_session={}", owner.handle))
            .header("origin", &issuer.config.public_origin)
            .form(&[
                ("action", action),
                ("user_code", device["user_code"].as_str().unwrap()),
                ("csrf", &csrf(&owner.handle)),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
    let token = body_json(
        issuer
            .poll_device(
                device["device_code"].as_str().unwrap(),
                now_epoch_secs() + device["interval"].as_i64().unwrap(),
            )
            .unwrap(),
    )
    .await;
    let token = token["access_token"].as_str().unwrap();
    let native = issuer.admit(token, Carrier::Bearer).await.unwrap();
    assert_eq!(
        native.parent_record.as_deref(),
        Some(owner.record.record_id.as_str())
    );
    assert_eq!(native.principal, owner.record.principal);
    assert_eq!(native.class, Class::Native);

    let request = |native_bearer| {
        let mut upgrade = url.as_str().into_client_request().unwrap();
        let headers = upgrade.headers_mut();
        headers.insert(
            "sec-websocket-protocol",
            "xmsg.mission-control.v1".parse().unwrap(),
        );
        if native_bearer {
            headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
        } else {
            headers.insert("origin", issuer.config.public_origin.parse().unwrap());
            headers.insert(
                "cookie",
                format!("__Host-mc_session={}", owner.handle)
                    .parse()
                    .unwrap(),
            );
        }
        upgrade
    };
    let (mut native_socket, _) = tokio_tungstenite::connect_async(request(true))
        .await
        .unwrap();
    native_socket
        .send(Message::Text(
            json!({
                "v":1,"type":"hello","id":1,"protocol":1,
                "capabilities":["observe","harness_transcript","harness_transcript_tail",
                    "harness_live_lane","harness_live_claude","harness_live_history"]
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    let hello = receive(native_socket.next().await.unwrap().unwrap());
    assert_eq!(
        hello["capabilities"],
        json!([
            "observe",
            "harness_transcript",
            "harness_transcript_tail",
            "harness_live_history",
            "harness_live_lane",
            "harness_live_claude"
        ])
    );

    let mut tail_body = serde_json::from_str::<Value>(&body).unwrap();
    tail_body["newest_first"] = json!(true);
    let tail_body = tail_body.to_string();
    for (id, session, newest_first) in [
        (2, SESSION, false),
        (3, SESSION, true),
        (4, "44444444-4444-4444-8444-444444444444", false),
    ] {
        let response_body = if newest_first { &tail_body } else { &body };
        source.set_response("200 OK", "", response_body.as_bytes());
        native_socket
            .send(Message::Text(
                json!({
                    "v":1,"type":"harness_transcript","id":id,"node":node,"session":session,
                    "tail_v1":newest_first
                })
                .to_string()
                .into(),
            ))
            .await
            .unwrap();
        let frame = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let frame = receive(native_socket.next().await.unwrap().unwrap());
                if frame["re"] == id {
                    break frame;
                }
            }
        })
        .await
        .unwrap();
        if session == SESSION {
            assert_eq!(frame["type"], "harness_transcript", "{frame}");
            if newest_first {
                assert_eq!(frame["page"]["newest_first"], true, "{frame}");
            }
            assert_eq!(frame["page"]["events"][0]["content"]["text"], canary);
        } else {
            assert_eq!(frame["code"], "not_found_or_denied", "{frame}");
        }
    }

    issuer.authority.revoke(&owner.record.record_id).unwrap();
    for carrier in [false, true] {
        assert!(tokio_tungstenite::connect_async(request(carrier))
            .await
            .is_err());
    }
    let mut data = data.unwrap();
    let control_invalidated = async {
        while let Some(message) = controls.next().await {
            let Ok(message) = message else { break };
            if message.is_close() {
                return;
            }
            if message.is_text() && receive(message)["code"] == "revoked" {
                return;
            }
        }
        panic!("control lane did not report revocation");
    };
    let live_invalidated = async {
        while let Some(message) = data.next().await {
            let Ok(message) = message else { break };
            if message.is_close() {
                return;
            }
            if message.is_text() && receive(message)["code"] == "revoked" {
                return;
            }
        }
        panic!("transcript lane did not report revocation");
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(control_invalidated, live_invalidated);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn xmsg_5nkp_native_live_transcript_parity_and_parent_revocation() {
    use super::authority::Class;
    use crate::observe_collector_store::{CachedSnapshot, NodeStatus, NodeView};
    use crate::observe_export::{
        EndpointDescriptor, EndpointKind, ExportSnapshot, Harness, RegistrationState,
        SnapshotAvailability,
    };
    use futures_util::{SinkExt, StreamExt};
    use serde_json::{json, Value};
    use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};

    const SESSION: &str = "33333333-3333-4333-8333-333333333333";
    let canary = "XMSG_5NKP_LIVE_CANARY";

    let source = crate::observe_collector_net::tests::Fixture::new().await;
    let client =
        Arc::new(crate::observe_collector_net::Client::new(&source.load().unwrap()).unwrap());
    let node = client.sources[0].node.clone();
    let oidc = Fixture::new_at(now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let (issuer, _) = transport_with_settings(&oidc, &directory, 900, None, None, &[&node]).await;
    let owner = issuer
        .authority
        .login("alice@example.org", &oidc.issuer(), "transport-owner", None)
        .unwrap();
    let native = issuer
        .authority
        .issue_native(&owner.record.record_id)
        .unwrap();
    assert_eq!(native.record.class, Class::Native);
    assert_eq!(
        native.record.parent_record.as_deref(),
        Some(owner.record.record_id.as_str())
    );
    let collector = crate::observe_collector::tests::Fixture::command_fixture(issuer.clone()).await;
    let hub = collector.command_read_hub().clone();
    hub.set_harness_transcript_client(client);
    let now = now_epoch_secs();
    hub.accept_poll(
        NodeView {
            failure: None,
            origin_hub: None,
            history_hidden: false,
            has_stored_history: false,
            node: node.clone(),
            status: NodeStatus::Healthy,
            events: Vec::new(),
            latest_snapshot: Some(CachedSnapshot {
                origin_hub: None,
                received_at: now,
                source_age_seconds: 0,
                receipt_age_seconds: 0,
                snapshot: ExportSnapshot {
                    v: 2,
                    node: node.clone(),
                    scope: "0".repeat(64),
                    observed_at: now,
                    endpoints: vec![EndpointDescriptor {
                        label_source: None,
                        label_revision: None,
                        label_shadowed: None,
                        label_witness: None,
                        transcript_page: Some(
                            crate::observe_export::TranscriptPageCapability::PageV1,
                        ),
                        id: format!("{SESSION}@{node}"),
                        node: node.clone(),
                        kind: EndpointKind::Instance,
                        harness: Harness::Codex,
                        state: RegistrationState::Registered,
                        source_at: Some(now),
                        label: None,
                        custom_title: None,
                        summary_title: None,
                        model: None,
                        effort: None,
                        terminal: None,
                        started_at: None,
                        last_active_at: None,
                        context: None,
                        activity: Some(crate::activity::ActivityDescriptor {
                            state: crate::activity::ActivityState::Idle,
                            block: None,
                            reason: None,
                            incarnation: 1,
                            state_epoch: "a".repeat(32),
                            revision: 1,
                            changed_at: now,
                            fresh_at: now,
                        }),
                    }],
                    truncated: false,
                    available: SnapshotAvailability::Available,
                    activity: crate::activity::SnapshotActivity {
                        status: crate::activity::ActivityStatus::Disabled,
                        complete: true,
                    },
                    no_listener_alerts: vec![],
                },
            }),
            cursor: None,
            gaps: Vec::new(),
            truncated: false,
            backfill: false,
            last_activity: None,
        },
        Some(now),
        false,
        now,
    )
    .unwrap();

    let mut ws_url = reqwest::Url::parse(&collector.url).unwrap();
    ws_url.set_scheme("ws").unwrap();
    ws_url.set_path("/v1/mission-control/session");

    let connect = |handle: &str, browser: bool| {
        let mut upgrade = ws_url.as_str().into_client_request().unwrap();
        let headers = upgrade.headers_mut();
        headers.insert(
            "sec-websocket-protocol",
            "xmsg.mission-control.v1".parse().unwrap(),
        );
        if browser {
            headers.insert("origin", issuer.config.public_origin.parse().unwrap());
            headers.insert(
                "cookie",
                format!("__Host-mc_session={handle}").parse().unwrap(),
            );
        } else {
            headers.insert("authorization", format!("Bearer {handle}").parse().unwrap());
        }
        async move {
            let (mut socket, _) = tokio_tungstenite::connect_async(upgrade).await.unwrap();
            socket
                .send(Message::Text(
                    json!({
                        "v":1,"type":"hello","id":1,"protocol":1,
                        "capabilities":["harness_live"]
                    })
                    .to_string()
                    .into(),
                ))
                .await
                .unwrap();
            let hello: Value =
                serde_json::from_str(socket.next().await.unwrap().unwrap().to_text().unwrap())
                    .unwrap();
            (socket, hello)
        }
    };

    let incarnation = ulid::Ulid::new().to_string();
    let stream = json!({
        "v":1, "node":node, "session":SESSION, "snapshot":true,
        "page":{"incarnation":incarnation, "watermark":1, "gap":false,
            "rows":[{"offset":1,"display":{"kind":"message","role":"assistant",
                "content":{"text":canary,"truncated":false}}}]}
    });

    // 1. Browser owner and Native child both negotiate `harness_live` and receive the frame.
    for (handle, is_browser) in [(&owner.handle, true), (&native.handle, false)] {
        source.set_response(
            "200 OK",
            "Content-Type: application/x-ndjson\r\n",
            format!("{stream}\n").as_bytes(),
        );
        let (mut sock, hello) = connect(handle, is_browser).await;
        assert_eq!(hello["capabilities"], json!(["harness_live"]), "{hello}");
        sock.send(Message::Text(
            json!({
                "v":1,"type":"harness_live","id":2,"sub":"live","node":node,
                "query":{"session":SESSION,"checkpoint":null}
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
        let frame: Value = serde_json::from_str(
            tokio::time::timeout(Duration::from_secs(5), sock.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap()
                .to_text()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(frame["type"], "harness_live", "{frame}");
        assert_eq!(frame["frame"], stream);
    }

    // 2. Unknown target session is refused for Native just as for Browser; unrelated bearer is
    //    rejected at WebSocket upgrade.
    let (mut native_wrong, _) = connect(&native.handle, false).await;
    native_wrong
        .send(Message::Text(
            json!({
                "v":1,"type":"harness_live","id":2,"sub":"live","node":node,
                "query":{"session":"44444444-4444-4444-8444-444444444444","checkpoint":null}
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    let denied: Value = serde_json::from_str(
        native_wrong
            .next()
            .await
            .unwrap()
            .unwrap()
            .to_text()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(denied["code"], "not_found_or_denied", "{denied}");

    let mut bad_upgrade = ws_url.as_str().into_client_request().unwrap();
    bad_upgrade.headers_mut().insert(
        "sec-websocket-protocol",
        "xmsg.mission-control.v1".parse().unwrap(),
    );
    bad_upgrade
        .headers_mut()
        .insert("authorization", "Bearer unrelated-token".parse().unwrap());
    assert!(tokio_tungstenite::connect_async(bad_upgrade).await.is_err());

    // 3. Open Native live stream ends promptly when the Browser parent is revoked.
    source.set_response(
        "200 OK",
        "Content-Type: application/x-ndjson\r\n",
        format!("{stream}\n").as_bytes(),
    );
    let requests = source.requests.load(std::sync::atomic::Ordering::SeqCst);
    source.hold.store(true, std::sync::atomic::Ordering::SeqCst);
    let (mut open_native, hello) = connect(&native.handle, false).await;
    assert_eq!(hello["capabilities"], json!(["harness_live"]));
    open_native
        .send(Message::Text(
            json!({
                "v":1,"type":"harness_live","id":2,"sub":"live","node":node,
                "query":{"session":SESSION,"checkpoint":null}
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    tokio::time::timeout(
        Duration::from_secs(5),
        source.wait_for_requests(requests + 1),
    )
    .await
    .unwrap();

    issuer.authority.revoke(&owner.record.record_id).unwrap();
    let revoked_end = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(msg) = open_native.next().await {
            let Ok(msg) = msg else { return };
            if msg.is_close() {
                return;
            }
            if msg.is_text() {
                let v: Value = serde_json::from_str(msg.to_text().unwrap()).unwrap();
                if v["code"] == "revoked" {
                    return;
                }
            }
        }
    })
    .await;
    source
        .hold
        .store(false, std::sync::atomic::Ordering::SeqCst);
    revoked_end.expect("open Native live stream did not end promptly on parent revocation");
}

#[test]
fn msgbody_message_body_authority_is_one_owner_only_function() {
    use super::authority::{
        allows_message_body, Class, GrantPreset, Grants, Permission, Record, Scope,
    };
    let record = |class, grants| Record {
        record_id: "msgbody-record".into(),
        class,
        session_id: "msgbody-session".into(),
        principal: "msgbody-principal".into(),
        on_behalf_of: None,
        parent_record: None,
        grants,
        policy_generation: 1,
        created_at: 1,
        last_used_at: 1,
        idle_expires_at: 100,
        absolute_expires_at: 100,
        revoked: false,
    };
    for class in [Class::Browser, Class::Native] {
        assert!(allows_message_body(
            &record(class, Grants::Owner),
            Some("n1")
        ));
        assert!(allows_message_body(&record(class, Grants::Owner), None));
    }
    assert!(!allows_message_body(
        &record(Class::Viewer, Grants::Owner),
        Some("n1")
    ));
    let full = vec![Permission::ObserveFull, Permission::Transcript];
    for grants in [
        Grants::Granted {
            grant_name: "g".into(),
            preset: Some(GrantPreset::Owner),
            permissions: GrantPreset::Owner.permissions(),
            scope: vec![Scope::Fleet],
        },
        Grants::Granted {
            grant_name: "g".into(),
            preset: None,
            permissions: full.clone(),
            scope: vec![Scope::Fleet],
        },
        Grants::Machine {
            name: "m".into(),
            scope: vec![Scope::Fleet],
            rate: 60,
            permissions: full.clone(),
        },
    ] {
        // Each of these may read reply text, so only the exact owner grant separates them.
        assert!(grants.allows_transcript_node("n1"));
        for class in [Class::Browser, Class::Native, Class::Machine] {
            assert!(!allows_message_body(
                &record(class, grants.clone()),
                Some("n1")
            ));
            assert!(!allows_message_body(&record(class, grants.clone()), None));
        }
    }
    assert_eq!(
        request::decode_for_role(
            br#"{"v":1,"type":"message_body","id":1,"node":"n1","message_id":"m-1"}"#,
            16,
            1024,
            true,
        )
        .unwrap_err()
        .code,
        request::Code::Forbidden
    );
    for bad in [
        br#"{"v":1,"type":"message_body","id":1,"node":"n1","message_id":""}"#.as_slice(),
        br#"{"v":1,"type":"message_body","id":1,"node":"n1","message_id":"a b"}"#,
        br#"{"v":1,"type":"message_body","id":1,"node":"n1","message_id":"m","after":1}"#,
    ] {
        assert_eq!(
            request::decode(bad, 16, 1024).unwrap_err().code,
            request::Code::BadMessage
        );
    }
}

#[test]
fn msgbody_ws_message_body_end_to_end_shared_rate_fail_closed_audit_and_canary_scan() {
    use super::authority::{Permission, Scope};
    use futures_util::{SinkExt, StreamExt};
    use std::io::Write;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::http::{header, HeaderValue};
    use tokio_tungstenite::tungstenite::Message;

    struct Stub {
        canary: String,
        bodies: Arc<std::sync::Mutex<usize>>,
    }
    impl super::upstream::TranscriptFetcher for Stub {
        fn fetch_replies<'a>(
            &'a self,
            node: &'a str,
            message_id: &'a str,
            _after: Option<i64>,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<
                            crate::observe_export::ExportRepliesResponse,
                            crate::observe_collector_net::Error,
                        >,
                    > + Send
                    + 'a,
            >,
        > {
            let response = crate::observe_export::ExportRepliesResponse {
                v: 2,
                node: node.into(),
                message_id: message_id.into(),
                replies: vec![],
                has_more: false,
                endpoints: None,
            };
            Box::pin(async move { Ok(response) })
        }
        fn fetch_message_body<'a>(
            &'a self,
            node: &'a str,
            message_id: &'a str,
        ) -> super::upstream::MessageBodyFuture<'a> {
            *self.bodies.lock().unwrap() += 1;
            let response = crate::message_body::ExportMessageBodyResponse {
                v: 2,
                node: node.into(),
                message_id: message_id.into(),
                body: Some(crate::message_body::ExportMessageBody {
                    created_at: 1000,
                    text: self.canary.clone(),
                    truncated: false,
                }),
                endpoints: None,
            };
            Box::pin(async move { Ok(response) })
        }
    }

    #[derive(Clone)]
    struct LogBuf(Arc<std::sync::Mutex<Vec<u8>>>);
    impl Write for LogBuf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let log_bytes = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let subscriber = tracing_subscriber::fmt()
        .with_writer({
            let b = log_bytes.clone();
            move || LogBuf(b.clone())
        })
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let canary = format!(
        "MSGBODY_WS_BODY_{:x}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    async fn next(
        ws: &mut (impl StreamExt<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin),
    ) -> Value {
        loop {
            if let Some(Ok(Message::Text(t))) = ws.next().await {
                let v: Value = serde_json::from_str(t.as_str()).unwrap();
                if v["type"] != "tick" {
                    return v;
                }
            }
        }
    }

    tracing::subscriber::with_default(subscriber, || {
        rt.block_on(async {
            let oidc = crate::enroll_oidc::signed_fixture::Fixture::new_at(
                crate::storage::now_epoch_secs(),
            )
            .await;
            let directory = tempfile::tempdir().unwrap();
            let (issuer, _owner) = transport_fixture(&oidc, &directory).await;
            let collector =
                crate::observe_collector::tests::Fixture::command_fixture(issuer.clone()).await;
            let bodies = Arc::new(std::sync::Mutex::new(0));
            collector
                .command_read_hub()
                .set_transcript_fetcher(Arc::new(Stub {
                    canary: canary.clone(),
                    bodies: bodies.clone(),
                }));
            let (browser, native, _) = transport_owner_records(&issuer, &oidc.issuer());
            let mut url = reqwest::Url::parse(&collector.url).unwrap();
            url.set_scheme("ws").unwrap();
            url.set_path("/v1/mission-control/session");
            let connect = |handle: String| {
                let mut req = url.as_str().into_client_request().unwrap();
                req.headers_mut().insert(
                    header::SEC_WEBSOCKET_PROTOCOL,
                    HeaderValue::from_static("xmsg.mission-control.v1"),
                );
                req.headers_mut().insert(
                    header::AUTHORIZATION,
                    HeaderValue::from_str(&format!("Bearer {handle}")).unwrap(),
                );
                async move {
                    let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
                    ws.send(Message::Text(
                        serde_json::json!({
                            "v": 1, "type": "hello", "id": 1, "protocol": 1,
                            "capabilities": ["observe", "activity", "executor", "commands",
                                "transcript", "harness_transcript", "live_view", "pane_view",
                                "message_body"]
                        })
                        .to_string()
                        .into(),
                    ))
                    .await
                    .unwrap();
                    let hello = next(&mut ws).await;
                    assert_eq!(hello["type"], "hello", "{hello}");
                    let has_body = hello["capabilities"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|c| c == "message_body");
                    (ws, has_body)
                }
            };
            let body_request = |id: u32| {
                Message::Text(
                    serde_json::json!({
                        "v": 1, "type": "message_body", "id": id,
                        "node": "fixture.node", "message_id": "m-canary"
                    })
                    .to_string()
                    .into(),
                )
            };

            // Non-owner grants that may read reply text are still refused a message body.
            for (name, perms) in [
                (
                    "msgbody-machine-full",
                    vec![Permission::ObserveFull, Permission::Transcript],
                ),
                ("msgbody-machine-observe", vec![Permission::ObserveFull]),
            ] {
                let issued = issuer
                    .authority
                    .mint_machine_with_permissions(
                        &browser.record.principal,
                        name,
                        vec![Scope::Fleet],
                        None,
                        60,
                        Some(perms),
                    )
                    .unwrap();
                let (mut m_ws, has_body) = connect(issued.handle.clone()).await;
                assert!(!has_body, "{name} was offered message_body");
                m_ws.send(body_request(2)).await.unwrap();
                let err = next(&mut m_ws).await;
                assert_eq!(err["type"], "error", "{name}");
                assert_eq!(err["code"], "forbidden", "{name}");
            }
            assert_eq!(
                *bodies.lock().unwrap(),
                0,
                "a refused request reached the node"
            );

            // The owner fetches the body.
            let (mut ws, has_body) = connect(native.handle.clone()).await;
            assert!(has_body, "owner was not offered message_body");
            ws.send(body_request(3)).await.unwrap();
            let resp = next(&mut ws).await;
            assert_eq!(resp["type"], "message_body", "{resp}");
            assert_eq!(resp["re"], 3);
            assert_eq!(resp["body"]["text"], canary.as_str());
            let audits = issuer.authority.audit_records().unwrap();
            assert!(audits.iter().any(|a| a.action == "message_body_fetch"
                && a.node.as_deref() == Some("fixture.node")
                && a.request_id.as_deref() == Some("m-canary")
                && a.outcome.as_deref() == Some("ok")));
            assert!(audits
                .iter()
                .filter(|a| a.action == "message_body_fetch")
                .any(|a| a.outcome.as_deref() == Some("forbidden")));

            // Nothing kept at the collector: authority dir, collector dir and logs.
            let scan_dir = |root: &std::path::Path| -> usize {
                std::fs::read_dir(root)
                    .unwrap()
                    .map(|e| e.unwrap().path())
                    .filter(|p| p.is_file())
                    .filter(|p| {
                        std::fs::read(p)
                            .unwrap()
                            .windows(canary.len())
                            .any(|w| w == canary.as_bytes())
                    })
                    .count()
            };
            assert_eq!(scan_dir(directory.path()), 0, "body found in authority dir");
            assert_eq!(
                scan_dir(collector.files_path()),
                0,
                "body found in collector dir"
            );
            let leaked = |bytes: &[u8]| bytes.windows(canary.len()).any(|w| w == canary.as_bytes());
            assert!(!leaked(&log_bytes.lock().unwrap()), "body reached the logs");
            tracing::info!("msgbody control {canary}");
            assert!(
                leaked(&log_bytes.lock().unwrap()),
                "log scanner control failed"
            );
            let control = directory.path().join("msgbody-scan-control");
            std::fs::write(&control, &canary).unwrap();
            assert_eq!(scan_dir(directory.path()), 1, "disk scanner control failed");
            std::fs::remove_file(control).unwrap();

            // Reply text and message bodies draw on one per-record budget.
            let mut transcript_limited = false;
            for id in 10..60 {
                ws.send(Message::Text(
                    serde_json::json!({
                        "v": 1, "type": "transcript", "id": id,
                        "node": "fixture.node", "message_id": "m-canary"
                    })
                    .to_string()
                    .into(),
                ))
                .await
                .unwrap();
                let r = next(&mut ws).await;
                if r["type"] == "error" && r["code"] == "rate_limited" {
                    transcript_limited = true;
                    break;
                }
            }
            assert!(transcript_limited, "transcript budget never ran out");
            let fetched = *bodies.lock().unwrap();
            ws.send(body_request(70)).await.unwrap();
            let r = next(&mut ws).await;
            assert_eq!(
                r["code"], "rate_limited",
                "message body has its own budget: {r}"
            );
            assert_eq!(*bodies.lock().unwrap(), fetched);

            // A failed audit releases nothing.
            let native2 = issuer
                .authority
                .issue_native(&browser.record.record_id)
                .unwrap();
            let auth_db =
                rusqlite::Connection::open(directory.path().join("authority.sqlite")).unwrap();
            auth_db.execute_batch("DROP TABLE audit").unwrap();
            drop(auth_db);
            let (mut ws2, _) = connect(native2.handle.clone()).await;
            ws2.send(body_request(4)).await.unwrap();
            let r = next(&mut ws2).await;
            assert_eq!(r["type"], "error", "{r}");
            assert_eq!(r["code"], "internal");
            assert!(!r.to_string().contains(&canary));
        });
    });
}

#[test]
fn x7_audit_after_cursor_migrates_legacy_table() {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let db_path = dir.path().join("authority.sqlite");
    let rec = super::authority::Record {
        record_id: "rec-mig".into(),
        class: super::authority::Class::Browser,
        session_id: "sess-mig".into(),
        principal: "owner@test".into(),
        on_behalf_of: None,
        parent_record: None,
        grants: super::authority::Grants::Owner,
        policy_generation: 1,
        created_at: 100,
        last_used_at: 100,
        idle_expires_at: i64::MAX,
        absolute_expires_at: i64::MAX,
        revoked: false,
    };
    {
        let authority = super::authority::Authority::open(
            dir.path(),
            super::authority::AuthorityConfig::default(),
        )
        .unwrap();
        authority
            .audit_message_body_fetch(&rec, "n0", "m-legacy", "ok")
            .unwrap();
    }
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch("ALTER TABLE audit DROP COLUMN after_cursor;")
            .unwrap();
    }
    {
        let authority = super::authority::Authority::open(
            dir.path(),
            super::authority::AuthorityConfig::default(),
        )
        .unwrap();
        let audits = authority.audit_records().unwrap();
        let legacy = audits
            .iter()
            .find(|a| a.request_id.as_deref() == Some("m-legacy"))
            .unwrap();
        assert_eq!(legacy.after, None);
        authority
            .audit_transcript_fetch(&rec, "n1", "m-new", Some(42), "ok")
            .unwrap();
    }
    let authority =
        super::authority::Authority::open(dir.path(), super::authority::AuthorityConfig::default())
            .unwrap();
    let audits = authority.audit_records().unwrap();
    let legacy = audits
        .iter()
        .find(|a| a.request_id.as_deref() == Some("m-legacy"))
        .unwrap();
    assert_eq!(legacy.after, None);
    let new = audits
        .iter()
        .find(|a| a.request_id.as_deref() == Some("m-new"))
        .unwrap();
    assert_eq!(new.after, Some(42));
}

#[tokio::test]
async fn collector_expires_events_and_pane_audit_only() {
    let oidc =
        crate::enroll_oidc::signed_fixture::Fixture::new_at(crate::storage::now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let (issuer, _) = transport_fixture(&oidc, &directory).await;
    let at = crate::storage::now_epoch_secs();
    let old = at - 7 * 86_400 - 60;
    {
        let state = issuer.authority.locked().unwrap();
        for (time, action, verb) in [
            (old, "remote_executor_intent", "events"),
            (old, "remote_executor_outcome", "events"),
            (old, "remote_executor_outcome", "stop"),
            (old, "pane_view_intent", "pane_view"),
            (old, "pane_view_complete", "pane_view"),
            (at, "pane_view_complete", "pane_view"),
            (at, "remote_executor_outcome", "events"),
        ] {
            state
                .conn
                .execute(
                    "INSERT INTO audit(at, action, verb) VALUES (?1, ?2, ?3)",
                    (time, action, verb),
                )
                .unwrap();
        }
    }
    let task = tokio::spawn(issuer.clone().maintain_commands());
    let counts = || {
        let state = issuer.authority.locked().unwrap();
        state.conn.query_row(
            "SELECT COUNT(*) FILTER (WHERE verb IN ('events', 'pane_view') AND at = ?1),              COUNT(*) FILTER (WHERE verb IN ('events', 'pane_view') AND at = ?2),              COUNT(*) FILTER (WHERE verb = 'stop' AND at = ?1) FROM audit",
            (old, at),
            |row| Ok((row.get::<_, u32>(0)?, row.get::<_, u32>(1)?, row.get::<_, u32>(2)?)),
        ).unwrap()
    };
    let finished = tokio::time::timeout(Duration::from_secs(3), async {
        while counts().0 != 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    task.abort();
    let _ = task.await;
    assert!(
        finished.is_ok(),
        "expired events or pane audit rows remained"
    );
    assert_eq!(counts(), (0, 2, 1));
}

#[test]
fn reviewer_config_refuses_unbounded_links_and_reserved_idp_issuers() {
    let mut settings = config("https://identity.example");
    assert!(settings.validate().is_ok());
    settings.reviewer.invite_ttl_secs = 3601;
    assert!(settings.validate().is_err());
    settings.reviewer.invite_ttl_secs = 3600;
    assert!(settings.validate().is_ok());
    settings
        .accepted_iss
        .push(authority::REVIEWER_ISSUER.into());
    assert!(settings.validate().is_err());
    settings.accepted_iss.clear();
    settings.issuer = authority::REVIEWER_ISSUER.into();
    assert!(settings.validate().is_err());
}

#[tokio::test]
async fn next_preview_is_served_only_when_switched_on() {
    let oidc = Fixture::new_at(now_epoch_secs()).await;
    // Off by default: /next/ and its assets answer exactly like an unknown path, signed in or not.
    let directory = tempfile::tempdir().unwrap();
    let off = issuer(&oidc, &directory, false).await;
    let hub = upstream::ReadHub::new(&off.config().session_limits).unwrap();
    // The gate runs before any sign-in check, so a cookie changes nothing.
    let cookie_val = "mc_session=any";
    let (unknown_status, _, unknown_body) =
        send_to_issuer(&off, Some(&hub), Method::GET, "/no-such-page", vec![], b"").await;
    assert_eq!(unknown_status, StatusCode::NOT_FOUND);
    for asset in [
        "/next/",
        "/next",
        super::next_assets::JS_PATH,
        super::next_assets::GRAPH_PATH,
        super::next_assets::CSS_PATH,
    ] {
        for hdrs in [
            vec![],
            vec![("cookie", cookie_val), ("sec-fetch-site", "same-origin")],
        ] {
            let (status, _, body) =
                send_to_issuer(&off, Some(&hub), Method::GET, asset, hdrs, b"").await;
            assert_eq!(
                status,
                StatusCode::NOT_FOUND,
                "{asset} served with preview_next off"
            );
            assert_eq!(body, unknown_body);
        }
    }

    // On: the same sign-in gate as `/`, its own bundle, no SSR rows.
    let oidc = Fixture::new_at(now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let mut settings = config(&oidc.issuer());
    settings.preview_next = true;
    let issuer = issuer_with_config(&oidc, &directory, false, settings).await;
    let hub = upstream::ReadHub::new(&issuer.config().session_limits).unwrap();
    let cb = login(&issuer, &oidc).await;
    let session_cookie = set_cookie_header(&cb, SESSION_COOKIE);
    let cookie_val = session_cookie.split(';').next().unwrap();
    for (hdrs, signed_in) in [
        (
            vec![("cookie", cookie_val), ("sec-fetch-site", "same-origin")],
            true,
        ),
        (vec![("sec-fetch-site", "same-origin")], false),
        (
            vec![("cookie", cookie_val), ("sec-fetch-site", "cross-site")],
            false,
        ),
    ] {
        let (status, _, next_body) =
            send_to_issuer(&issuer, Some(&hub), Method::GET, "/next/", hdrs, b"").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(next_body.contains(super::next_assets::JS_PATH), signed_in);
        assert!(!next_body.contains("mc-ssr"));
        assert!(!next_body.contains(assets::JS_PATH));
        if !signed_in {
            assert!(next_body.contains(super::next_assets::GRAPH_PATH));
            assert!(!next_body.contains("name=\"csrf\""));
        }
        assert_eq!(next_body.contains("href=\"/device\""), signed_in);
        assert_eq!(next_body.contains("href=\"/invites\""), signed_in);
        assert_eq!(next_body.contains("action=\"/logout\""), signed_in);
        let handle = cookie_val.split_once('=').unwrap().1;
        assert_eq!(
            next_body.contains(&format!("name=\"csrf\" value=\"{}\"", csrf(handle))),
            signed_in
        );
    }
    let (status, _, _) = send_to_issuer(
        &issuer,
        Some(&hub),
        Method::GET,
        "/next/?x=1",
        vec![("cookie", cookie_val), ("sec-fetch-site", "same-origin")],
        b"",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Without the trailing slash the preview redirects instead of answering not found.
    let (status, hdrs, _) =
        send_to_issuer(&issuer, Some(&hub), Method::GET, "/next", vec![], b"").await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(hdrs[header::LOCATION], "/next/");
    for (path, ctype, bytes) in [
        (
            super::next_assets::JS_PATH,
            "application/javascript; charset=utf-8",
            super::next_assets::JS_BYTES,
        ),
        (
            super::next_assets::GRAPH_PATH,
            "application/javascript; charset=utf-8",
            super::next_assets::GRAPH_BYTES,
        ),
        (
            super::next_assets::CSS_PATH,
            "text/css; charset=utf-8",
            super::next_assets::CSS_BYTES,
        ),
    ] {
        let (status, hdrs, served) =
            send_to_issuer(&issuer, Some(&hub), Method::GET, path, vec![], b"").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(hdrs[header::CONTENT_TYPE], ctype);
        assert_eq!(served.as_bytes(), bytes);
    }
    for route in ["/device", "/invites"] {
        let (status, _, _) = send_to_issuer(
            &issuer,
            Some(&hub),
            Method::GET,
            route,
            vec![("cookie", cookie_val), ("sec-fetch-site", "same-origin")],
            b"",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{route} refused the owner");
    }
}

#[tokio::test]
async fn scoped_harness_reviewer_redeems_and_fences_every_read() {
    use super::harness_transcript::{capture, open_live};
    use crate::mission_control::authority::{
        GrantConfigEntry, GrantPolicy, Permission, ViewerPolicy,
    };
    use crate::observe::harness_live::{Checkpoint, Selection};
    use crate::observe_collector_store::{CachedSnapshot, NodeStatus, NodeView};
    use crate::observe_export::{
        EndpointDescriptor, EndpointKind, ExportSnapshot, Harness, RegistrationState,
        SnapshotAvailability,
    };
    use futures_util::{SinkExt, StreamExt};
    use serde_json::json;
    use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};

    const SESSION: &str = "33333333-3333-4333-8333-333333333333";
    const SIBLING: &str = "44444444-4444-4444-8444-444444444444";
    const HISTORY: &str = "55555555-5555-4555-8555-555555555555";
    let source = crate::observe_collector_net::tests::Fixture::new().await;
    let client =
        Arc::new(crate::observe_collector_net::Client::new(&source.load().unwrap()).unwrap());
    let node = client.sources[0].node.clone();
    let oidc = Fixture::new_at(now_epoch_secs()).await;
    let directory = tempfile::tempdir().unwrap();
    let (issuer, _) = transport_with_settings(&oidc, &directory, 900, None, None, &[&node]).await;
    let owner = issuer
        .authority
        .login("alice@example.org", &oidc.issuer(), "transport-owner", None)
        .unwrap();
    let collector = crate::observe_collector::tests::Fixture::command_fixture(issuer.clone()).await;
    let hub = collector.command_read_hub().clone();
    let origin = client.harness_origin(&node).unwrap();
    hub.set_harness_transcript_client(client.clone());
    let now = now_epoch_secs();
    let view = |state_epoch: String| NodeView {
        failure: None,
        origin_hub: None,
        history_hidden: false,
        has_stored_history: false,
        node: node.clone(),
        status: NodeStatus::Healthy,
        events: Vec::new(),
        latest_snapshot: Some(CachedSnapshot {
            origin_hub: None,
            received_at: now,
            source_age_seconds: 0,
            receipt_age_seconds: 0,
            snapshot: ExportSnapshot {
                v: 2,
                node: node.clone(),
                scope: "0".repeat(64),
                observed_at: now,
                endpoints: vec![EndpointDescriptor {
                    label_source: None,
                    label_revision: None,
                    label_shadowed: None,
                    label_witness: None,
                    transcript_page: None,
                    id: format!("{SESSION}@{node}"),
                    node: node.clone(),
                    kind: EndpointKind::Instance,
                    harness: Harness::Codex,
                    state: RegistrationState::Registered,
                    source_at: Some(now),
                    label: None,
                    custom_title: None,
                    summary_title: None,
                    model: None,
                    effort: None,
                    terminal: None,
                    started_at: None,
                    last_active_at: None,
                    context: None,
                    activity: Some(crate::activity::ActivityDescriptor {
                        state: crate::activity::ActivityState::Idle,
                        block: None,
                        reason: None,
                        incarnation: 1,
                        state_epoch,
                        revision: 1,
                        changed_at: now,
                        fresh_at: now,
                    }),
                }],
                truncated: false,
                available: SnapshotAvailability::Available,
                activity: crate::activity::SnapshotActivity {
                    status: crate::activity::ActivityStatus::Disabled,
                    complete: true,
                },
                no_listener_alerts: vec![],
            },
        }),
        cursor: None,
        gaps: Vec::new(),
        truncated: false,
        backfill: false,
        last_activity: None,
    };
    hub.accept_poll(view("a".repeat(32)), Some(now), false, now)
        .unwrap();
    let canary = "synthetic scoped transcript";
    let body = serde_json::json!({
        "events": [{"kind":"message","role":"user","content":{"text":canary,"truncated":false}}],
        "ignored_records": 0, "oversized_records": 0, "malformed_records": 0,
        "earlier_window_omitted": false, "incomplete_tail": false, "newest_first":true, "next_cursor": "b".repeat(32)
    })
    .to_string();
    let lease = (now + 60) * 1000;

    let policy = |witness: &str, scoped: bool, expires_at: i64| {
        let mut entry = json!({
            "name": "pilot-read", "match": {"reviewer":"synthetic-scoped"},
            "permissions": if scoped { vec!["observe","observe_full","observe_transcript"] } else { vec!["observe","observe_full"] },
            "scope":[{"kind":"session","node":node,"endpoint":format!("{SESSION}@{node}")}],
            "expires_at": expires_at
        });
        if scoped {
            entry["transcript_targets"] = json!([{
                "node":node, "endpoint":format!("{SESSION}@{node}"),
                "origin":origin, "registration":crate::harness_transcript::registration_fingerprint("codex:1"), "activity":{"state_epoch":witness,"incarnation":1}
            }]);
        }
        let grants: Vec<GrantConfigEntry> = serde_json::from_value(json!([entry])).unwrap();
        GrantPolicy::new(grants, "groups".into(), std::slice::from_ref(&node)).unwrap()
    };
    let install = |witness: &str, scoped: bool| {
        issuer
            .authority
            .apply_login_policy(
                ViewerPolicy::default(),
                Some(policy(witness, scoped, now + 300)),
            )
            .unwrap();
    };
    let mint = || {
        issuer
            .authority
            .mint_invite(&owner.record.record_id, "pilot-read", 90, 4)
            .unwrap()
    };
    install(&"a".repeat(32), false);
    let metadata_reviewer = issuer.authority.redeem_invite(&mint()).unwrap();
    assert!(!super::harness_transcript::entitled(
        &metadata_reviewer.record,
        &node
    ));
    let requests = source.requests.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        matches!(
            capture(
                &issuer,
                &hub,
                &metadata_reviewer.record,
                lease,
                node.clone(),
                SESSION.to_owned(),
                None,
                true,
                None
            )
            .await,
            Err(request::Code::Forbidden)
        ),
        "a registered row cannot grant transcript access"
    );
    assert_eq!(
        source.requests.load(std::sync::atomic::Ordering::SeqCst),
        requests
    );
    let older = mint();
    install(&"a".repeat(32), true);
    assert!(
        issuer.authority.redeem_invite(&older).is_err(),
        "old invite acquired new transcript authority"
    );
    let old_pin = mint();
    install(&"b".repeat(32), true);
    assert!(
        issuer.authority.redeem_invite(&old_pin).is_err(),
        "unused invite followed a new incarnation"
    );
    install(&"a".repeat(32), true);
    let reviewer = issuer.authority.redeem_invite(&mint()).unwrap();
    let record = &reviewer.record;
    assert_ne!(record.grants, authority::Grants::Owner);
    assert!(!authority::allows_message_body(record, Some(&node)));
    assert!(!record.grants.has_permission(Permission::Operate));
    assert!(!record.grants.has_permission(Permission::Send));
    assert!(!record.grants.allows_executor_node(&node));
    assert!(!issuer.authority.can_manage_invites(&record.record_id));

    let mut with_sibling = view("a".repeat(32));
    let endpoints = &mut with_sibling
        .latest_snapshot
        .as_mut()
        .unwrap()
        .snapshot
        .endpoints;
    let mut other = endpoints[0].clone();
    other.id = format!("{SIBLING}@{node}");
    endpoints.push(other);
    let mut historical = endpoints[0].clone();
    historical.id = format!("{HISTORY}@{node}");
    historical.state = RegistrationState::Seen;
    endpoints.push(historical);
    hub.accept_poll(with_sibling, Some(now), false, now)
        .unwrap();
    let url = format!(
        "{}/v1/mission-control/session",
        collector.url.replacen("http", "ws", 1)
    );
    let mut upgrade = url.as_str().into_client_request().unwrap();
    let headers = upgrade.headers_mut();
    headers.insert("origin", issuer.config.public_origin.parse().unwrap());
    headers.insert(
        "sec-websocket-protocol",
        "xmsg.mission-control.v1".parse().unwrap(),
    );
    headers.insert(
        "cookie",
        format!("__Host-mc_session={}", reviewer.handle)
            .parse()
            .unwrap(),
    );
    let (mut socket, _) = tokio_tungstenite::connect_async(upgrade).await.unwrap();
    let frame = |body: serde_json::Value| Message::Text(body.to_string().into());
    let parse = |message: Message| {
        serde_json::from_str::<serde_json::Value>(message.to_text().unwrap()).unwrap()
    };
    socket.send(frame(json!({
        "v":1,"type":"hello","protocol":1,"id":1,
        "capabilities":["observe","harness_transcript","harness_live_lane","harness_live_claude","commands","send","message_body","recipient_body","text_batch"]
    }))).await.unwrap();
    let hello = parse(socket.next().await.unwrap().unwrap());
    let caps = hello["capabilities"].as_array().unwrap();
    for name in ["observe", "harness_transcript", "harness_live_lane"] {
        assert!(caps.contains(&json!(name)), "{hello}");
    }
    for name in [
        "harness_live_claude",
        "commands",
        "send",
        "message_body",
        "recipient_body",
        "text_batch",
    ] {
        assert!(!caps.contains(&json!(name)), "{hello}");
    }
    socket
        .send(frame(
            json!({"v":1,"type":"subscribe","id":2,"sub":"scope","scope":{"kind":"fleet"}}),
        ))
        .await
        .unwrap();
    let projected = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let response = parse(socket.next().await.unwrap().unwrap());
            if response["type"] == "snapshot" || response["type"] == "error" {
                break response;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(projected["type"], "snapshot", "{projected}");
    assert!(projected.to_string().contains(SESSION));
    assert!(!projected.to_string().contains(SIBLING));
    socket
        .send(frame(
            json!({"v":1,"type":"message_body","id":3,"node":node,"message_id":"synthetic-body"}),
        ))
        .await
        .unwrap();
    let body_denied = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let response = parse(socket.next().await.unwrap().unwrap());
            if response["re"] == 3 {
                break response;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(body_denied["code"], "forbidden", "{body_denied}");
    socket.close(None).await.unwrap();

    let before_history = source.requests.load(std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(
        capture(
            &issuer,
            &hub,
            &owner.record,
            lease,
            node.clone(),
            HISTORY.to_owned(),
            None,
            true,
            None
        )
        .await,
        Err(request::Code::NotFoundOrDenied)
    ));
    assert_eq!(
        source.requests.load(std::sync::atomic::Ordering::SeqCst),
        before_history
    );

    let read = |session: &str, cursor: Option<String>| {
        capture(
            &issuer,
            &hub,
            record,
            lease,
            node.clone(),
            session.to_owned(),
            cursor,
            true,
            None,
        )
    };
    let requests = source.requests.load(std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(
        read(SIBLING, None).await,
        Err(request::Code::Forbidden)
    ));
    assert_eq!(
        source.requests.load(std::sync::atomic::Ordering::SeqCst),
        requests
    );

    source.set_response("200 OK", "", body.as_bytes());
    let first = read(SESSION, None).await.unwrap();
    assert!(first.complete(
        &hub,
        &issuer.authority.locked().unwrap(),
        record,
        body.len()
    ));
    let cursor = first.page.next_cursor.clone().unwrap();
    drop(first);
    source.set_response("200 OK", "", body.as_bytes());
    let older_page = read(SESSION, Some(cursor.clone())).await.unwrap();
    assert!(older_page.complete(
        &hub,
        &issuer.authority.locked().unwrap(),
        record,
        body.len()
    ));
    drop(older_page);
    source.set_response("200 OK", "", body.as_bytes());
    let held = read(SESSION, Some(cursor.clone())).await.unwrap();
    hub.accept_poll(view("b".repeat(32)), Some(now), false, now)
        .unwrap();
    assert!(!held.complete(
        &hub,
        &issuer.authority.locked().unwrap(),
        record,
        body.len()
    ));
    drop(held);
    assert!(matches!(
        read(SESSION, Some(cursor)).await,
        Err(request::Code::StaleCursor)
    ));
    hub.accept_poll(view("a".repeat(32)), Some(now), false, now)
        .unwrap();

    let mut changed_origin = source.load().unwrap();
    changed_origin.sources[0].address = Some("127.0.0.1:1".into());
    let replacement = Arc::new(crate::observe_collector_net::Client::new(&changed_origin).unwrap());
    hub.set_harness_transcript_client(replacement);
    assert!(
        matches!(read(SESSION, None).await, Err(request::Code::StaleCursor)),
        "same-node source substitution accepted"
    );
    assert_eq!(
        issuer
            .authority
            .locked()
            .unwrap()
            .command_record(&record.record_id)
            .unwrap()
            .record_id,
        record.record_id,
    );
    hub.set_harness_transcript_client(client);

    let claude_view_for_recovery = |mut view: NodeView| {
        view.latest_snapshot.as_mut().unwrap().snapshot.endpoints[0].harness = Harness::Claude;
        view
    };
    hub.accept_poll(
        claude_view_for_recovery(view("a".repeat(32))),
        Some(now),
        false,
        now,
    )
    .unwrap();
    let claude_incarnation = ulid::Ulid::new().to_string();
    let claude_page = json!({
        "v":1, "node":node, "session":SESSION,"snapshot":true,
        "page":{"incarnation":claude_incarnation,"watermark":1,"gap":false,
          "rows":[{"offset":1,"display":{"kind":"message","role":"assistant",
                   "content":{"text":canary,"truncated":false}}}]}
    });
    source.set_response(
        "200 OK",
        "Content-Type: application/x-ndjson\r\n",
        format!("{claude_page}\n").as_bytes(),
    );
    let selection = Selection {
        timestamps: false,
        session: SESSION.into(),
        checkpoint: None,
    };
    let requests = source.ledger.lock().unwrap().len();
    assert!(
        matches!(
            open_live(&issuer, &hub, record, node.clone(), selection.clone()).await,
            Err(request::Code::NotFoundOrDenied)
        ),
        "a scoped Codex registration proof authorized Claude live"
    );
    assert_eq!(source.ledger.lock().unwrap().len(), requests);
    assert!(
        matches!(
            capture(
                &issuer,
                &hub,
                record,
                lease,
                node.clone(),
                SESSION.into(),
                None,
                true,
                Some(Checkpoint {
                    incarnation: claude_incarnation,
                    offset: 1
                })
            )
            .await,
            Err(request::Code::NotFoundOrDenied)
        ),
        "a scoped reviewer opened Claude live history"
    );
    assert_eq!(source.ledger.lock().unwrap().len(), requests);

    let current_owner = issuer
        .authority
        .locked()
        .unwrap()
        .command_record(&owner.record.record_id)
        .unwrap();
    let refreshed_view = claude_view_for_recovery(view("b".repeat(32)));
    let refreshes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    hub.set_harness_refresh(Arc::new({
        let hub = Arc::downgrade(&hub);
        let refreshes = refreshes.clone();
        move |_| {
            let hub = hub.upgrade().unwrap();
            let refreshed_view = refreshed_view.clone();
            refreshes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move {
                hub.accept_poll(refreshed_view, Some(now), false, now)
                    .unwrap();
                Ok(())
            })
        }
    }));
    let claude_ndjson = format!("{claude_page}\n");
    source.set_responses(&[
        (
            "409 Conflict",
            "x-xmsg-harness-open-refusal: stale-witness\r\n",
            b"",
        ),
        (
            "200 OK",
            "Content-Type: application/x-ndjson\r\n",
            claude_ndjson.as_bytes(),
        ),
    ]);
    let posts = source.ledger.lock().unwrap().len();
    let (binding, mut connection) = open_live(
        &issuer,
        &hub,
        &current_owner,
        node.clone(),
        selection.clone(),
    )
    .await
    .unwrap();
    assert!(connection.next().await.unwrap().is_some());
    assert!(binding.complete(
        &hub,
        &issuer.authority.locked().unwrap(),
        &current_owner,
        10
    ));
    assert!(source
        .ledger
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .starts_with("POST /fed/v2/observe/harness-live/claude "));
    drop(connection);
    assert_eq!(refreshes.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(source.ledger.lock().unwrap().len() - posts, 2);
    for (status, headers, expected) in [
        ("403 Forbidden", "", request::Code::LiveDenied),
        (
            "409 Conflict",
            "x-xmsg-harness-open-refusal: no-witness\r\n",
            request::Code::LiveNoWitness,
        ),
        (
            "409 Conflict",
            "x-xmsg-harness-open-refusal: replacement\r\n",
            request::Code::LiveReplacement,
        ),
    ] {
        source.set_response(status, headers, b"");
        let posts = source.ledger.lock().unwrap().len();
        assert!(matches!(
            open_live(&issuer, &hub, &current_owner, node.clone(), selection.clone()).await,
            Err(code) if code == expected
        ));
        assert_eq!(source.ledger.lock().unwrap().len() - posts, 1);
    }
    source.set_responses(&[
        ("429 Too Many Requests", "", b""),
        ("429 Too Many Requests", "", b""),
    ]);
    let posts = source.ledger.lock().unwrap().len();
    let started = std::time::Instant::now();
    assert!(matches!(
        open_live(
            &issuer,
            &hub,
            &current_owner,
            node.clone(),
            selection.clone()
        )
        .await,
        Err(request::Code::LiveBusy)
    ));
    assert!(started.elapsed() >= Duration::from_secs(2));
    assert_eq!(source.ledger.lock().unwrap().len() - posts, 2);
    assert_eq!(refreshes.load(std::sync::atomic::Ordering::SeqCst), 1);
    for (status, headers, epoch) in [
        (
            "409 Conflict",
            "x-xmsg-harness-open-refusal: stale-witness\r\n",
            "c",
        ),
        ("429 Too Many Requests", "", "d"),
    ] {
        source.set_responses(&[
            (status, headers, b""),
            (
                "200 OK",
                "Content-Type: application/x-ndjson\r\n",
                claude_ndjson.as_bytes(),
            ),
        ]);
        use std::sync::atomic::Ordering::SeqCst;
        let posts = source.requests.load(SeqCst);
        source.hold.store(true, SeqCst);
        let update = async {
            source.wait_for_requests(posts + 1).await;
            hub.accept_poll(
                claude_view_for_recovery(view(epoch.repeat(32))),
                Some(now),
                false,
                now,
            )
            .unwrap();
            source.hold.store(false, SeqCst);
        };
        let (opened, ()) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(
                open_live(
                    &issuer,
                    &hub,
                    &current_owner,
                    node.clone(),
                    selection.clone()
                ),
                update,
            )
        })
        .await
        .unwrap();
        let (binding, mut connection) =
            opened.unwrap_or_else(|code| panic!("retry refused: {code:?}"));
        assert!(connection.next().await.unwrap().is_some());
        assert!(binding.complete(
            &hub,
            &issuer.authority.locked().unwrap(),
            &current_owner,
            10
        ));
        assert_eq!(source.requests.load(SeqCst) - posts, 2);
        assert_eq!(refreshes.load(SeqCst), 1);
    }
    hub.accept_poll(view("a".repeat(32)), Some(now), false, now)
        .unwrap();

    let incarnation = ulid::Ulid::new().to_string();
    for (offset, checkpoint) in [
        (1, None),
        (
            2,
            Some(Checkpoint {
                incarnation: incarnation.clone(),
                offset: 1,
            }),
        ),
    ] {
        let page = json!({
            "v":1, "node":node, "session":SESSION,"snapshot":checkpoint.is_none(),
            "page":{"incarnation":incarnation,"watermark":offset,"gap":false,
              "rows":[{"offset":offset,"display":{"kind":"message","role":"assistant",
                       "content":{"text":canary,"truncated":false}}}]}
        });
        source.set_response(
            "200 OK",
            "Content-Type: application/x-ndjson\r\n",
            format!("{page}\n").as_bytes(),
        );
        let (binding, mut connection) = open_live(
            &issuer,
            &hub,
            record,
            node.clone(),
            Selection {
                timestamps: false,
                session: SESSION.into(),
                checkpoint,
            },
        )
        .await
        .unwrap();
        assert!(connection.next().await.unwrap().is_some());
        assert!(binding.complete(&hub, &issuer.authority.locked().unwrap(), record, 10));
        if offset == 2 {
            issuer.authority.revoke(&record.record_id).unwrap();
            assert!(!binding.complete(&hub, &issuer.authority.locked().unwrap(), record, 10));
        }
    }
    assert!(read(SESSION, None).await.is_err());
    let audits: i64 = issuer.authority.locked().unwrap().conn.query_row(
        "SELECT count(*) FROM audit WHERE record_id=?1 AND action IN ('harness_transcript_complete','harness_live_frame')",
        [&record.record_id], |row| row.get(0),
    ).unwrap();
    assert_eq!(audits, 4);

    let expiring = issuer.authority.redeem_invite(&mint()).unwrap();
    source.set_response("200 OK", "", body.as_bytes());
    let held = capture(
        &issuer,
        &hub,
        &expiring.record,
        lease,
        node.clone(),
        SESSION.into(),
        None,
        true,
        None,
    )
    .await
    .unwrap();
    issuer
        .authority
        .apply_login_policy(
            ViewerPolicy::default(),
            Some(policy(&"a".repeat(32), true, now + 200)),
        )
        .unwrap();
    assert!(!held.complete(
        &hub,
        &issuer.authority.locked().unwrap(),
        &expiring.record,
        body.len()
    ));
    hub.accept_poll(
        claude_view_for_recovery(view("a".repeat(32))),
        Some(now),
        false,
        now,
    )
    .unwrap();
    hub.set_harness_refresh(Arc::new({
        let authority = issuer.clone();
        let record_id = current_owner.record_id.clone();
        move |_| {
            let authority = authority.clone();
            let record_id = record_id.clone();
            Box::pin(async move {
                authority.authority.revoke(&record_id).unwrap();
                Ok(())
            })
        }
    }));
    source.set_response(
        "409 Conflict",
        "x-xmsg-harness-open-refusal: stale-witness\r\n",
        b"",
    );
    let posts = source.ledger.lock().unwrap().len();
    assert!(matches!(
        open_live(&issuer, &hub, &current_owner, node.clone(), selection).await,
        Err(request::Code::LiveDenied)
    ));
    assert_eq!(source.ledger.lock().unwrap().len() - posts, 1);
}

#[tokio::test(flavor = "current_thread")]
async fn websocket_admission_deadline_runs_while_authority_storage_is_locked() {
    use std::sync::mpsc;
    use tokio_tungstenite::tungstenite::{client::IntoClientRequest, error::ProtocolError};

    let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
    let directory = TempDir::new().unwrap();
    let (issuer, issued) = transport_with_handshake_timeout(&oidc, &directory, 500).await;
    let collector = crate::observe_collector::tests::Fixture::command_fixture(issuer.clone()).await;
    let url = format!(
        "{}/v1/mission-control/session",
        collector.url.replacen("http://", "ws://", 1)
    );
    let upgrade = || {
        let mut request = url.as_str().into_client_request().unwrap();
        request.headers_mut().insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            "xmsg.mission-control.v1".parse().unwrap(),
        );
        request.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {}", issued.handle).parse().unwrap(),
        );
        request
    };

    let db = directory.path().join("authority.sqlite");
    let (held, locked) = mpsc::sync_channel(0);
    let (release, released) = mpsc::channel();
    let storage = std::thread::spawn(move || {
        let conn = rusqlite::Connection::open(db).unwrap();
        conn.execute_batch("BEGIN EXCLUSIVE").unwrap();
        held.send(()).unwrap();
        let released_in_time = released.recv_timeout(Duration::from_secs(4)).is_ok();
        conn.execute_batch("ROLLBACK").unwrap();
        released_in_time
    });
    locked.recv_timeout(Duration::from_secs(2)).unwrap();

    let timed = tokio::time::timeout(
        Duration::from_secs(2),
        tokio_tungstenite::connect_async(upgrade()),
    )
    .await;
    let _ = release.send(());
    assert!(
        storage.join().unwrap(),
        "the authority storage watchdog released the lock before the handshake completed"
    );
    assert!(
        matches!(
            timed,
            Ok(Err(tokio_tungstenite::tungstenite::Error::Protocol(
                ProtocolError::HandshakeIncomplete
            )))
        ),
        "collector must close the stalled handshake before the client watchdog: {timed:?}"
    );
    tokio_tungstenite::connect_async(upgrade()).await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn post_upgrade_logout_write_does_not_stall_unrelated_requests() {
    use std::sync::mpsc;

    let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
    let directory = TempDir::new().unwrap();
    let (issuer, issued) = transport_with_handshake_timeout(&oidc, &directory, 500).await;
    let collector = crate::observe_collector::tests::Fixture::command_fixture(issuer.clone()).await;

    let db = directory.path().join("authority.sqlite");
    let (held, locked) = mpsc::sync_channel(0);
    let (release, released) = mpsc::channel();
    let storage = std::thread::spawn(move || {
        let conn = rusqlite::Connection::open(db).unwrap();
        conn.execute_batch("BEGIN EXCLUSIVE").unwrap();
        held.send(()).unwrap();
        let released_in_time = released.recv_timeout(Duration::from_secs(4)).is_ok();
        conn.execute_batch("ROLLBACK").unwrap();
        released_in_time
    });
    locked.recv_timeout(Duration::from_secs(2)).unwrap();

    let client = reqwest::Client::new();
    let cookie = format!("mc_session={}", issued.handle);
    let csrf_body = format!("csrf={}", csrf(&issued.handle));
    let origin = issuer.config.public_origin.clone();
    let stalled = tokio::spawn({
        let issuer = issuer.clone();
        async move {
            send_to_issuer(
                &issuer,
                None,
                Method::POST,
                "/logout",
                vec![
                    ("cookie", cookie.as_str()),
                    ("origin", origin.as_str()),
                    ("sec-fetch-site", "same-origin"),
                    ("content-type", "application/x-www-form-urlencoded"),
                ],
                csrf_body.as_bytes(),
            )
            .await
        }
    });
    // Let the logout task enter its synchronous SQLite revoke() write if not offloaded.
    tokio::time::sleep(Duration::from_millis(50)).await;

    // An unrelated in-memory/async request must complete promptly without stalling on the tokio thread.
    let probe_url = format!("{}/healthz", collector.url);
    let probe =
        tokio::time::timeout(Duration::from_millis(500), client.get(probe_url).send()).await;
    let _ = release.send(());
    assert!(
        storage.join().unwrap(),
        "storage lock was not released before timeout"
    );
    assert!(
        probe.is_ok(),
        "unrelated request stalled behind locked authority SQLite write: {probe:?}"
    );
    let (status, _, _) = stalled.await.unwrap();
    assert_eq!(status, StatusCode::SEE_OTHER);
}

#[tokio::test(flavor = "current_thread")]
async fn post_upgrade_ws_subscribe_audit_does_not_stall_unrelated_requests() {
    use futures_util::{SinkExt, StreamExt};
    use std::sync::mpsc;
    use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};

    let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
    let directory = TempDir::new().unwrap();
    let (issuer, issued) = transport_with_handshake_timeout(&oidc, &directory, 500).await;
    let collector = crate::observe_collector::tests::Fixture::command_fixture(issuer.clone()).await;
    let ws_url = format!(
        "{}/v1/mission-control/session",
        collector.url.replacen("http://", "ws://", 1)
    );
    let mut ws_req = ws_url.as_str().into_client_request().unwrap();
    ws_req.headers_mut().insert(
        header::SEC_WEBSOCKET_PROTOCOL,
        "xmsg.mission-control.v1".parse().unwrap(),
    );
    ws_req.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Bearer {}", issued.handle).parse().unwrap(),
    );
    let (mut ws, _) = tokio_tungstenite::connect_async(ws_req).await.unwrap();
    ws.send(Message::Text(
        serde_json::json!({
            "v": 1,
            "type": "hello",
            "id": 1,
            "protocol": 1,
            "capabilities": ["observe"],
            "require": ["observe"],
        })
        .to_string()
        .into(),
    ))
    .await
    .unwrap();
    let hello = ws.next().await.unwrap().unwrap().into_text().unwrap();
    assert!(hello.contains("\"type\":\"hello\""), "{hello}");

    let db = directory.path().join("authority.sqlite");
    let (held, locked) = mpsc::sync_channel(0);
    let (release, released) = mpsc::channel();
    let storage = std::thread::spawn(move || {
        let conn = rusqlite::Connection::open(db).unwrap();
        conn.execute_batch("BEGIN EXCLUSIVE").unwrap();
        held.send(()).unwrap();
        let released_in_time = released.recv_timeout(Duration::from_secs(4)).is_ok();
        conn.execute_batch("ROLLBACK").unwrap();
        released_in_time
    });
    locked.recv_timeout(Duration::from_secs(2)).unwrap();

    ws.send(Message::Text(
        serde_json::json!({
            "v": 1,
            "type": "subscribe",
            "id": 2,
            "sub": "fleet",
            "scope": { "kind": "fleet" }
        })
        .to_string()
        .into(),
    ))
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let client = reqwest::Client::new();
    let probe_url = format!("{}/healthz", collector.url);
    let probe =
        tokio::time::timeout(Duration::from_millis(500), client.get(probe_url).send()).await;
    let _ = release.send(());
    assert!(
        storage.join().unwrap(),
        "storage lock was not released before timeout"
    );
    assert!(
        probe.is_ok(),
        "unrelated request stalled behind locked WS subscribe audit SQLite write: {probe:?}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn post_upgrade_ws_transcript_fences_revocation_during_blocked_audit() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};

    struct StubTranscriptFetcher {
        canary: String,
    }
    impl super::upstream::TranscriptFetcher for StubTranscriptFetcher {
        fn fetch_message_body<'a>(
            &'a self,
            _node: &'a str,
            _message_id: &'a str,
        ) -> super::upstream::MessageBodyFuture<'a> {
            Box::pin(async { Err(crate::observe_collector_net::Error::Unavailable) })
        }

        fn fetch_replies<'a>(
            &'a self,
            node: &'a str,
            message_id: &'a str,
            after: Option<i64>,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<
                            crate::observe_export::ExportRepliesResponse,
                            crate::observe_collector_net::Error,
                        >,
                    > + Send
                    + 'a,
            >,
        > {
            let node = node.to_string();
            let message_id = message_id.to_string();
            let canary = self.canary.clone();
            Box::pin(async move {
                Ok(crate::observe_export::ExportRepliesResponse {
                    v: 2,
                    node,
                    message_id: message_id.clone(),
                    replies: vec![crate::observe_export::ExportReplyItem {
                        seq: after.unwrap_or(0) + 1,
                        message_id,
                        created_at: 1000,
                        replier_session_id: "a".into(),
                        text: canary,
                        truncated: false,
                    }],
                    has_more: false,
                    endpoints: None,
                })
            })
        }
    }

    let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
    let directory = TempDir::new().unwrap();
    let (issuer, _owner) = transport_fixture(&oidc, &directory).await;
    let collector = crate::observe_collector::tests::Fixture::command_fixture(issuer.clone()).await;
    collector
        .command_read_hub()
        .set_transcript_fetcher(Arc::new(StubTranscriptFetcher {
            canary: "CANARY_VULC_TRANSCRIPT_REVOKED_DURING_AUDIT".into(),
        }));
    let (_browser, native, _) = transport_owner_records(&issuer, &oidc.issuer());
    let gate = arm_projection(&issuer, true);

    let ws_url = format!(
        "{}/v1/mission-control/session",
        collector.url.replacen("http://", "ws://", 1)
    );
    let mut ws_req = ws_url.as_str().into_client_request().unwrap();
    ws_req.headers_mut().insert(
        header::SEC_WEBSOCKET_PROTOCOL,
        "xmsg.mission-control.v1".parse().unwrap(),
    );
    ws_req.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Bearer {}", native.handle).parse().unwrap(),
    );
    let (mut ws, _) = tokio_tungstenite::connect_async(ws_req).await.unwrap();
    ws.send(Message::Text(
        serde_json::json!({
            "v": 1,
            "type": "hello",
            "id": 1,
            "protocol": 1,
            "capabilities": ["observe", "transcript"],
        })
        .to_string()
        .into(),
    ))
    .await
    .unwrap();
    let hello: Value = loop {
        if let Some(Ok(Message::Text(t))) = ws.next().await {
            let v: Value = serde_json::from_str(t.as_str()).unwrap();
            if v["type"] != "tick" {
                break v;
            }
        }
    };
    assert_eq!(hello["type"], "hello", "{hello}");

    ws.send(Message::Text(
        serde_json::json!({
            "v": 1,
            "type": "transcript",
            "id": 2,
            "node": "fixture.node",
            "message_id": "m-canary",
            "after": 5,
        })
        .to_string()
        .into(),
    ))
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(2), gate.ready.notified())
        .await
        .unwrap();

    // Mask the target node while the success audit is held at the yield boundary.
    issuer
        .authority
        .set_node_masked("fixture.node", true)
        .unwrap();
    gate.release.notify_one();

    let resp: Value = loop {
        if let Some(Ok(Message::Text(t))) = ws.next().await {
            let v: Value = serde_json::from_str(t.as_str()).unwrap();
            if v["type"] != "tick" {
                break v;
            }
        }
    };
    assert_eq!(resp["type"], "error", "{resp}");
    assert_eq!(resp["code"], "not_found_or_denied", "{resp}");
}

#[test]
fn herdr_existing_pane_end_to_end() {
    use futures_util::{SinkExt, StreamExt};
    use hyper::header::{self, HeaderValue};
    use std::os::unix::fs::PermissionsExt;
    use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};

    if std::process::Command::new("herdr")
        .arg("--version")
        .output()
        .is_err()
    {
        if std::env::var_os("XMSG_EXECUTOR_REQUIRE_HERDR").is_some_and(|v| v == "1") {
            panic!("XMSG_EXECUTOR_REQUIRE_HERDR=1 but herdr is not installed");
        }
        return;
    }

    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let dir_path = dir.path().canonicalize().unwrap();
    std::fs::set_permissions(&dir_path, std::fs::Permissions::from_mode(0o700)).unwrap();
    let home = dir_path.join("home");
    let cfg_home = dir_path.join("xdg");
    let herdr_dir = cfg_home.join("herdr");
    let sess_dir = herdr_dir.join("sessions").join("e2e");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&sess_dir).unwrap();
    std::fs::set_permissions(&herdr_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&sess_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

    // 1. Start a real scratch herdr server and launch a real child process in w1:p1.
    let herdr_child = std::process::Command::new("herdr")
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &cfg_home)
        .args(["--session", "e2e", "server"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let herdr_sock = sess_dir.join("herdr.sock");
    let wait_sock = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < wait_sock
        && std::os::unix::net::UnixStream::connect(&herdr_sock).is_err()
    {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        std::os::unix::net::UnixStream::connect(&herdr_sock).is_ok(),
        "scratch herdr.sock did not accept connections"
    );
    let _herdr_guard = ChildGuard(herdr_child);

    let herdr_rpc = |method: &str, params: Value| -> Value {
        use std::io::{BufRead, BufReader, Write};
        let mut s = std::os::unix::net::UnixStream::connect(&herdr_sock).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let req = serde_json::json!({"id":"1","method":method,"params":params});
        writeln!(s, "{req}").unwrap();
        let mut line = String::new();
        BufReader::new(s).read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    };
    herdr_rpc(
        "workspace.create",
        json!({"cwd": &dir_path, "label": "e2e"}),
    );
    let wait_shell = std::time::Instant::now() + Duration::from_secs(5);
    let mut shell_ready = false;
    while std::time::Instant::now() < wait_shell {
        let info = herdr_rpc("pane.process_info", json!({"pane_id": "w1:p1"}));
        if info["result"]["process_info"]["shell_pid"]
            .as_u64()
            .unwrap_or(0)
            > 0
        {
            shell_ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(shell_ready, "w1:p1 shell_pid did not appear");
    let sentinel = "MC_E2E_PANE_SENTINEL_9CFP";
    herdr_rpc(
        "pane.send_input",
        json!({
            "pane_id": "w1:p1",
            "text": format!("printf '%s\\n' '{sentinel}'; sleep 120"),
            "keys": ["Enter"],
        }),
    );
    let mut child_pid = None;
    let wait_child = std::time::Instant::now() + Duration::from_secs(10);
    while std::time::Instant::now() < wait_child {
        let info = herdr_rpc("pane.process_info", json!({"pane_id": "w1:p1"}));
        let pi = &info["result"]["process_info"];
        let shell_pid = pi["shell_pid"].as_u64().unwrap_or(0);
        if let Some(p) = pi["foreground_processes"].as_array().and_then(|arr| {
            arr.iter().find(|p| {
                p["pid"].as_u64().unwrap_or(0) != shell_pid
                    && (p["name"].as_str() == Some("sleep")
                        || p["argv"]
                            .as_array()
                            .and_then(|a| a.first())
                            .and_then(|v| v.as_str())
                            == Some("sleep"))
            })
        }) {
            child_pid = p["pid"].as_u64().and_then(|v| u32::try_from(v).ok());
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let child_pid = child_pid.unwrap_or_else(|| {
        let info = herdr_rpc("pane.process_info", json!({"pane_id": "w1:p1"}));
        let screen = herdr_rpc(
            "pane.read",
            json!({"pane_id": "w1:p1", "source": "visible"}),
        );
        panic!("sleep child missing; info={info}, screen={screen}");
    });
    struct PidGuard(u32);
    impl Drop for PidGuard {
        fn drop(&mut self) {
            unsafe { libc::kill(self.0 as libc::pid_t, libc::SIGTERM) };
        }
    }
    let _pid_guard = PidGuard(child_pid);

    let child_start = crate::process::starttime(Path::new("/proc"), child_pid).unwrap();

    // 2. Start a local daemon HTTP Unix listener serving /v1/recipients?read_only=true&liveness=true.
    let list_sock = dir_path.join("http.sock");
    let list_listener = std::os::unix::net::UnixListener::bind(&list_sock).unwrap();
    std::fs::set_permissions(&list_sock, std::fs::Permissions::from_mode(0o600)).unwrap();
    let payload_body = serde_json::json!({
        "read_only": true,
        "partial": true,
        "truncated": false,
        "recipients": [
            {
                "address": "s1@fixture.node",
                "kind": "instance",
                "harness": "claude",
                "status": "registered",
                "node": "fixture.node",
                "user": "owner",
                "process_liveness": {
                    "state": "live",
                    "reason": "identity_match",
                    "pid": child_pid,
                    "start_time": child_start,
                    "shared_pid_count": 1
                }
            },
            {
                "address": "s2@fixture.node",
                "kind": "instance",
                "harness": "claude",
                "status": "registered",
                "node": "fixture.node",
                "user": "owner",
                "process_liveness": {
                    "state": "live",
                    "reason": "identity_match",
                    "pid": child_pid,
                    "start_time": child_start,
                    "shared_pid_count": 1
                }
            },
            {
                "address": "s_shared@fixture.node",
                "kind": "instance",
                "harness": "codex",
                "status": "registered",
                "node": "fixture.node",
                "user": "owner",
                "process_liveness": {
                    "state": "live",
                    "reason": "identity_match",
                    "pid": child_pid,
                    "start_time": child_start,
                    "shared_pid_count": 2
                }
            },
            {
                "address": "s_timeout@fixture.node",
                "kind": "instance",
                "harness": "claude",
                "status": "registered",
                "node": "fixture.node",
                "user": "owner",
                "process_liveness": {
                    "state": "live",
                    "reason": "identity_match",
                    "pid": 999_999,
                    "start_time": "1",
                    "shared_pid_count": 1
                }
            }
        ],
        "nodes": [{"node": "fixture.node", "status": "ok"}],
    })
    .to_string();
    let stop_http = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_http_flag = stop_http.clone();
    list_listener.set_nonblocking(true).unwrap();
    let _http_thread = std::thread::spawn(move || {
        use std::io::{Read, Write};
        while !stop_http_flag.load(std::sync::atomic::Ordering::Relaxed) {
            match list_listener.accept() {
                Ok((mut stream, _)) => {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        payload_body.len(),
                        payload_body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    // 3. Build and start xmsg-executor serve against list_sock and scratch XDG_CONFIG_HOME.
    let exec_bin = std::env::var_os("XMSG_EXECUTOR_BIN")
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .or_else(|| {
            let target_dir = std::env::var("CARGO_TARGET_DIR").unwrap_or_else(|_| "target".into());
            let candidate = PathBuf::from(&target_dir)
                .join("debug")
                .join("xmsg-executor");
            candidate.is_file().then_some(candidate)
        });
    let Some(exec_bin) = exec_bin else {
        if std::env::var_os("XMSG_REQUIRE_EXECUTOR").as_deref() == Some(std::ffi::OsStr::new("1"))
            || std::env::var_os("XMSG_EXECUTOR_REQUIRE_HERDR").as_deref()
                == Some(std::ffi::OsStr::new("1"))
        {
            panic!("build xmsg-executor first or set XMSG_EXECUTOR_BIN");
        }
        return;
    };
    let lifecycle_sock = dir.path().join("lifecycle.sock");
    let owner_cred = dir.path().join("owner.proof");
    let approval_cred = dir.path().join("approval.proof");
    std::fs::write(&owner_cred, "0123456789abcdef0123456789abcdef").unwrap();
    std::fs::write(&approval_cred, "fedcba9876543210fedcba9876543210").unwrap();
    std::fs::set_permissions(&owner_cred, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::set_permissions(&approval_cred, std::fs::Permissions::from_mode(0o600)).unwrap();
    let runtime_root = dir.path().join("rt");
    std::fs::create_dir_all(&runtime_root).unwrap();
    std::fs::set_permissions(&runtime_root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let runtime_cfg = dir.path().join("runtime.json");
    std::fs::write(
        &runtime_cfg,
        serde_json::json!({
            "version": 1,
            "owner_trust": true,
            "control": {
                "revision": 1,
                "local_host": "fixture.node",
                "grants": [],
                "profiles": [],
                "defaults": []
            },
            "paths": {
                "journal": dir.path().join("executor.db"),
                "lifecycle_socket": lifecycle_sock,
                "owner_socket": dir.path().join("owner.sock"),
                "approval_socket": dir.path().join("approval.sock"),
                "attribution_socket": dir.path().join("attr.sock"),
                "runtime_root": runtime_root,
                "owner_credential_file": owner_cred,
                "approval_credential_file": approval_cred
            },
            "programs": [],
            "workspaces": [],
            "bus": {
                "node": "fixture.node",
                "register_socket": dir.path().join("reg.sock"),
                "agent_socket": dir.path().join("agent.sock"),
                "list_socket": list_sock
            }
        })
        .to_string(),
    )
    .unwrap();
    std::fs::set_permissions(&runtime_cfg, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut exec_child = std::process::Command::new(&exec_bin)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &cfg_home)
        .args(["serve", "--config"])
        .arg(&runtime_cfg)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let wait_lc = std::time::Instant::now() + Duration::from_secs(10);
    let mut lc_ready = false;
    while std::time::Instant::now() < wait_lc {
        if let Ok(Some(status)) = exec_child.try_wait() {
            let mut err = String::new();
            if let Some(mut s) = exec_child.stderr.take() {
                let _ = std::io::Read::read_to_string(&mut s, &mut err);
            }
            panic!("xmsg-executor exited early ({status}): {err}");
        }
        if let Ok(mut s) = std::os::unix::net::UnixStream::connect(&lifecycle_sock) {
            use std::io::{BufRead, BufReader, Write};
            let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
            let _ = s.set_write_timeout(Some(Duration::from_millis(500)));
            if s.write_all(b"{\"existing_pane_policy\":{\"session_id\":null}}\n")
                .is_ok()
            {
                let mut line = String::new();
                if BufReader::new(s).read_line(&mut line).unwrap_or(0) > 0
                    && serde_json::from_str::<Value>(&line)
                        .ok()
                        .and_then(|v| v["status"].as_str().map(|st| st == "ok"))
                        == Some(true)
                {
                    lc_ready = true;
                    break;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _exec_guard = ChildGuard(exec_child);
    assert!(
        lc_ready,
        "executor lifecycle.sock did not answer policy probe"
    );

    // 4. Connect through real Mission Control WebSocket and exercise all cases.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let oidc = crate::enroll_oidc::signed_fixture::Fixture::new_at(
            crate::storage::now_epoch_secs(),
        )
        .await;
        let mc_dir = tempfile::tempdir().unwrap();
        let (mut issuer, _owner) = transport_fixture(&oidc, &mc_dir).await;
        Arc::get_mut(&mut issuer).unwrap().config.executor = Some(
            serde_json::from_value(json!({
                "lifecycle_socket": lifecycle_sock,
                "node": "fixture.node",
                "observe": true,
            }))
            .unwrap(),
        );
        let collector =
            crate::observe_collector::tests::Fixture::command_fixture(issuer.clone()).await;
        let (browser, _, _) = transport_owner_records(&issuer, &oidc.issuer());
        let mut url = reqwest::Url::parse(&collector.url).unwrap();
        url.set_scheme("ws").unwrap();
        url.set_path("/v1/mission-control/session");
        let mut req = url.as_str().into_client_request().unwrap();
        req.headers_mut().insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            HeaderValue::from_static("xmsg.mission-control.v1"),
        );
        req.headers_mut().insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("{SESSION_COOKIE}={}", browser.handle)).unwrap(),
        );
        req.headers_mut().insert(
            header::ORIGIN,
            HeaderValue::from_str(&issuer.config.public_origin).unwrap(),
        );
        let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
        ws.send(Message::Text(
            json!({
                "v": 1, "type": "hello", "id": 1, "protocol": 1,
                "capabilities": ["observe", "executor", "transcript", "pane_view"]
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
        async fn next_msg(
            ws: &mut (impl StreamExt<Item = Result<Message, tokio_tungstenite::tungstenite::Error>>
                      + Unpin),
        ) -> Value {
            loop {
                if let Some(Ok(Message::Text(t))) = ws.next().await {
                    let v: Value = serde_json::from_str(t.as_str()).unwrap();
                    if v["type"] != "tick" {
                        return v;
                    }
                }
            }
        }
        let hello = next_msg(&mut ws).await;
        assert_eq!(hello["type"], "hello", "{hello}");

        // Off by default.
        ws.send(Message::Text(
            json!({"v":1,"type":"existing_pane_policy_get","id":2,"node":"fixture.node","session_id":"s1"})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        let pol = next_msg(&mut ws).await;
        assert_eq!(pol["type"], "existing_pane_policy", "{pol}");
        assert_eq!(pol["enabled"], false);
        ws.send(Message::Text(
            json!({"v":1,"type":"existing_pane_view","id":3,"node":"fixture.node","session_id":"s1"})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        let err = next_msg(&mut ws).await;
        assert_eq!(err["type"], "error", "{err}");
        assert_eq!(err["code"], "not_found_or_denied");

        // Switch on for one session and see the screen.
        ws.send(Message::Text(
            json!({"v":1,"type":"existing_pane_policy_set","id":4,"node":"fixture.node","session_id":"s1","mode":"on"})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        let pol = next_msg(&mut ws).await;
        assert_eq!(pol["enabled"], true);
        assert_eq!(pol["unlocked_by"], "this_session");

        tokio::time::sleep(Duration::from_millis(5100)).await;
        ws.send(Message::Text(
            json!({"v":1,"type":"existing_pane_view","id":5,"node":"fixture.node","session_id":"s1"})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        let view = next_msg(&mut ws).await;
        assert_eq!(view["type"], "existing_pane_view", "{view}");
        assert!(view["text"].as_str().unwrap().contains(sentinel), "{view}");
        assert_eq!(view["unlocked_by"], "this_session");

        // Switch off and lose it.
        ws.send(Message::Text(
            json!({"v":1,"type":"existing_pane_policy_set","id":6,"node":"fixture.node","session_id":"s1","mode":"off"})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        let pol = next_msg(&mut ws).await;
        assert_eq!(pol["enabled"], false);
        tokio::time::sleep(Duration::from_millis(5100)).await;
        ws.send(Message::Text(
            json!({"v":1,"type":"existing_pane_view","id":7,"node":"fixture.node","session_id":"s1"})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        let err = next_msg(&mut ws).await;
        assert_eq!(err["code"], "not_found_or_denied");

        // `off` beats `all`: s1 stays off while s2 (unset) becomes viewable.
        ws.send(Message::Text(
            json!({"v":1,"type":"existing_pane_policy_set","id":8,"node":"fixture.node","all":true})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        let pol = next_msg(&mut ws).await;
        assert_eq!(pol["all_enabled"], true);

        tokio::time::sleep(Duration::from_millis(5100)).await;
        ws.send(Message::Text(
            json!({"v":1,"type":"existing_pane_view","id":9,"node":"fixture.node","session_id":"s1"})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        assert_eq!(next_msg(&mut ws).await["code"], "not_found_or_denied");

        tokio::time::sleep(Duration::from_millis(5100)).await;
        ws.send(Message::Text(
            json!({"v":1,"type":"existing_pane_view","id":10,"node":"fixture.node","session_id":"s2"})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        let view2 = next_msg(&mut ws).await;
        assert_eq!(view2["type"], "existing_pane_view", "{view2}");
        assert_eq!(view2["unlocked_by"], "all_sessions");

        // Shared process refused.
        tokio::time::sleep(Duration::from_millis(5100)).await;
        ws.send(Message::Text(
            json!({"v":1,"type":"existing_pane_view","id":11,"node":"fixture.node","session_id":"s_shared"})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        assert_eq!(next_msg(&mut ws).await["code"], "not_found_or_denied");

        // Slow/timed-out herdr socket answers unavailable.
        let slow_dir = herdr_dir.join("sessions").join("slow");
        std::fs::create_dir_all(&slow_dir).unwrap();
        std::fs::set_permissions(&slow_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let slow_sock = slow_dir.join("herdr.sock");
        let slow_listener = std::os::unix::net::UnixListener::bind(&slow_sock).unwrap();
        std::fs::set_permissions(&slow_sock, std::fs::Permissions::from_mode(0o600)).unwrap();
        let _slow_srv = std::thread::spawn(move || {
            if let Ok((_s, _)) = slow_listener.accept() {
                std::thread::sleep(Duration::from_millis(600));
            }
        });
        tokio::time::sleep(Duration::from_millis(5100)).await;
        ws.send(Message::Text(
            json!({"v":1,"type":"existing_pane_view","id":12,"node":"fixture.node","session_id":"s_timeout"})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        assert_eq!(next_msg(&mut ws).await["code"], "unavailable");

        // No executor on host answers not_found_or_denied.
        let mc_dir_no_exec = tempfile::tempdir().unwrap();
        let (mut issuer_no_exec, _) = transport_fixture(&oidc, &mc_dir_no_exec).await;
        Arc::get_mut(&mut issuer_no_exec).unwrap().config.executor = None;
        let collector_no_exec =
            crate::observe_collector::tests::Fixture::command_fixture(issuer_no_exec.clone())
                .await;
        let (browser_no_exec, _, _) = transport_owner_records(&issuer_no_exec, &oidc.issuer());
        let mut url2 = reqwest::Url::parse(&collector_no_exec.url).unwrap();
        url2.set_scheme("ws").unwrap();
        url2.set_path("/v1/mission-control/session");
        let mut req2 = url2.as_str().into_client_request().unwrap();
        req2.headers_mut().insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            HeaderValue::from_static("xmsg.mission-control.v1"),
        );
        req2.headers_mut().insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("{SESSION_COOKIE}={}", browser_no_exec.handle)).unwrap(),
        );
        req2.headers_mut().insert(
            header::ORIGIN,
            HeaderValue::from_str(&issuer_no_exec.config.public_origin).unwrap(),
        );
        let (mut ws2, _) = tokio_tungstenite::connect_async(req2).await.unwrap();
        ws2.send(Message::Text(
            json!({"v":1,"type":"hello","id":1,"protocol":1,"capabilities":["observe","pane_view"]})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        let _ = next_msg(&mut ws2).await;
        ws2.send(Message::Text(
            json!({"v":1,"type":"existing_pane_view","id":2,"node":"fixture.node","session_id":"s2"})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        assert_eq!(next_msg(&mut ws2).await["code"], "not_found_or_denied");
    });

    stop_http.store(true, std::sync::atomic::Ordering::Relaxed);
}

#[test]
fn herdr_existing_pane_ws_security_and_nonblocking() {
    use super::request::{decode_for_role_with_public, Code};
    use futures_util::{SinkExt, StreamExt};
    use hyper::header::{self, HeaderValue};
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};

    // 1. Viewer refusal on all existing-pane request types (including stop & lookup).
    for raw in [
        r#"{"v":1,"type":"existing_pane_view","id":1,"node":"n1","session_id":"s1"}"#,
        r#"{"v":1,"type":"existing_pane_policy_get","id":2,"node":"n1"}"#,
        r#"{"v":1,"type":"existing_pane_policy_set","id":3,"node":"n1","all":true}"#,
        r#"{"v":1,"type":"existing_pane_stop","id":4,"node":"n1","session_id":"s1","request_id":"r1"}"#,
        r#"{"v":1,"type":"existing_pane_stop_lookup","id":5,"node":"n1","request_id":"r1"}"#,
    ] {
        assert_eq!(
            decode_for_role_with_public(raw.as_bytes(), 16, 4096, true, false, false)
                .unwrap_err()
                .code,
            Code::Forbidden
        );
    }

    // 2. Non-blocking policy JoinSet + node-masked mid-read withholding and audit accuracy.
    let dir = tempfile::tempdir().unwrap();
    let dir_path = dir.path().canonicalize().unwrap();
    let sock_dir = dir_path.join("exec");
    std::fs::create_dir_all(&sock_dir).unwrap();
    std::fs::set_permissions(
        &dir_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    std::fs::set_permissions(
        &sock_dir,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let silent_sock = sock_dir.join("silent.sock");
    let silent_listener = UnixListener::bind(&silent_sock).unwrap();
    std::fs::set_permissions(
        &silent_sock,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();
    let stop_silent = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_silent_flag = stop_silent.clone();
    let silent_thread = std::thread::spawn(move || {
        silent_listener.set_nonblocking(true).unwrap();
        let mut held = Vec::new();
        while !stop_silent_flag.load(std::sync::atomic::Ordering::Relaxed) {
            if let Ok((s, _)) = silent_listener.accept() {
                held.push(s);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    });

    let mask_sock = sock_dir.join("mask.sock");
    let mask_listener = UnixListener::bind(&mask_sock).unwrap();
    std::fs::set_permissions(
        &mask_sock,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let oidc = crate::enroll_oidc::signed_fixture::Fixture::new_at(
            crate::storage::now_epoch_secs(),
        )
        .await;
        let mc_dir = tempfile::tempdir().unwrap();
        let (mut issuer_s, _) = transport_fixture(&oidc, &mc_dir).await;
        Arc::get_mut(&mut issuer_s).unwrap().config.executor = Some(
            serde_json::from_value(json!({
                "lifecycle_socket": silent_sock,
                "node": "fixture.node",
                "observe": true,
            }))
            .unwrap(),
        );
        let collector_s =
            crate::observe_collector::tests::Fixture::command_fixture(issuer_s.clone()).await;
        let (browser_s, _, _) = transport_owner_records(&issuer_s, &oidc.issuer());
        let mut url_s = reqwest::Url::parse(&collector_s.url).unwrap();
        url_s.set_scheme("ws").unwrap();
        url_s.set_path("/v1/mission-control/session");
        let mut req_s = url_s.as_str().into_client_request().unwrap();
        req_s.headers_mut().insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            HeaderValue::from_static("xmsg.mission-control.v1"),
        );
        req_s.headers_mut().insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("{SESSION_COOKIE}={}", browser_s.handle)).unwrap(),
        );
        req_s.headers_mut().insert(
            header::ORIGIN,
            HeaderValue::from_str(&issuer_s.config.public_origin).unwrap(),
        );
        let (mut ws_s, _) = tokio_tungstenite::connect_async(req_s).await.unwrap();
        ws_s.send(Message::Text(
            json!({"v":1,"type":"hello","id":1,"protocol":1,"capabilities":["observe","pane_view"]})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        let _ = ws_s.next().await.unwrap().unwrap();

        // Send policy_get to silent executor, then immediately send an unrelated request.
        ws_s.send(Message::Text(
            json!({"v":1,"type":"existing_pane_policy_get","id":2,"node":"fixture.node","session_id":"s1"})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        ws_s.send(Message::Text(
            json!({"v":1,"type":"unknown_type_test","id":3})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        let first = tokio::time::timeout(Duration::from_millis(500), ws_s.next())
            .await
            .expect("unrelated subscribe must not be blocked by silent policy_get")
            .unwrap()
            .unwrap();
        let first_val: Value = serde_json::from_str(first.to_text().unwrap()).unwrap();
        assert_eq!(first_val["re"], 3, "unrelated request must answer immediately: {first_val}");

        // Masking the node during existing_pane_view must return not_found_or_denied without closing WS or auditing ok:*.
        let mc_dir2 = tempfile::tempdir().unwrap();
        let (mut issuer_m, _) = transport_fixture(&oidc, &mc_dir2).await;
        Arc::get_mut(&mut issuer_m).unwrap().config.executor = Some(
            serde_json::from_value(json!({
                "lifecycle_socket": mask_sock,
                "node": "fixture.node",
                "observe": true,
            }))
            .unwrap(),
        );
        let collector_m =
            crate::observe_collector::tests::Fixture::command_fixture(issuer_m.clone()).await;
        let (browser_m, _, _) = transport_owner_records(&issuer_m, &oidc.issuer());
        let mut url_m = reqwest::Url::parse(&collector_m.url).unwrap();
        url_m.set_scheme("ws").unwrap();
        url_m.set_path("/v1/mission-control/session");
        let mut req_m = url_m.as_str().into_client_request().unwrap();
        req_m.headers_mut().insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            HeaderValue::from_static("xmsg.mission-control.v1"),
        );
        req_m.headers_mut().insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("{SESSION_COOKIE}={}", browser_m.handle)).unwrap(),
        );
        req_m.headers_mut().insert(
            header::ORIGIN,
            HeaderValue::from_str(&issuer_m.config.public_origin).unwrap(),
        );
        let (mut ws_m, _) = tokio_tungstenite::connect_async(req_m).await.unwrap();
        ws_m.send(Message::Text(
            json!({"v":1,"type":"hello","id":1,"protocol":1,"capabilities":["observe","pane_view"]})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        let _ = ws_m.next().await.unwrap().unwrap();

        let issuer_mask_clone = issuer_m.clone();
        let mask_thread = std::thread::spawn(move || {
            // First connection: existing_pane_view masked mid-read.
            let (mut s, _) = mask_listener.accept().unwrap();
            let mut line = String::new();
            let _ = BufReader::new(&s).read_line(&mut line);
            issuer_mask_clone
                .authority
                .set_node_masked("fixture.node", true)
                .unwrap();
            let reply = json!({"status":"ok","result":{"text":"secret pane text","truncated":false,"unlocked_by":"this_session"}});
            let _ = writeln!(s, "{reply}");

            // Unmasked flow: confirm_required -> confirmed stop -> not_recorded lookup -> masked stop.
            let mut seen_actor: Option<String> = None;
            for expected in 0..4 {
                let (mut s2, _) = mask_listener.accept().unwrap();
                let mut l2 = String::new();
                let _ = BufReader::new(&s2).read_line(&mut l2);
                let req: Value = serde_json::from_str(l2.trim()).unwrap();
                let (body, is_lookup) = if let Some(inner) = req.get("existing_pane_stop_lookup") {
                    (inner, true)
                } else {
                    (
                        req.get("existing_pane_stop")
                            .expect("expected existing_pane_stop or existing_pane_stop_lookup"),
                        false,
                    )
                };
                let actor = body["actor"]
                    .as_str()
                    .expect("actor must be present on existing-pane stop/lookup frames")
                    .to_owned();
                assert!(!actor.is_empty());
                if let Some(prev) = &seen_actor {
                    assert_eq!(&actor, prev);
                } else {
                    seen_actor = Some(actor);
                }
                let out = match expected {
                    0 => {
                        assert!(!is_lookup);
                        assert_eq!(body["session_id"], "s1");
                        assert_eq!(body["request_id"], "r-stop-1");
                        assert!(body["confirmation"].is_null());
                        json!({"status":"ok","result":{"status":"confirm_required","request_id":"r-stop-1","session_id":"s1","reason":"work_in_progress","confirm":{"session_id":"s1","pid":42,"start_time":"100","expires_at":999999,"token":"secret-tok","reason":"work_in_progress","pane_will_close":false}}})
                    }
                    1 => {
                        assert!(!is_lookup);
                        assert_eq!(body["session_id"], "s1");
                        assert_eq!(body["request_id"], "r-stop-2");
                        assert_eq!(body["confirmation"]["token"], "secret-tok");
                        assert_eq!(body["confirmation"]["pid"], 42);
                        assert_eq!(body["confirmation"]["start_time"], "100");
                        assert_eq!(body["confirmation"]["expires_at"], 999999);
                        json!({"status":"ok","result":{"status":"stopped","request_id":"r-stop-2","session_id":"s1","pane_closed":false}})
                    }
                    2 => {
                        assert!(is_lookup);
                        assert_eq!(body["request_id"], "r-missing");
                        json!({"status":"ok","result":{"status":"not_recorded","request_id":"r-missing","session_id":"","reason":"not_recorded"}})
                    }
                    _ => {
                        assert!(!is_lookup);
                        assert_eq!(body["session_id"], "s1");
                        assert_eq!(body["request_id"], "r-stop-mask");
                        issuer_mask_clone
                            .authority
                            .set_node_masked("fixture.node", true)
                            .unwrap();
                        json!({"status":"ok","result":{"status":"stopped","request_id":"r-stop-mask","session_id":"s1","pane_closed":false}})
                    }
                };
                let _ = writeln!(s2, "{out}");
            }
        });

        ws_m.send(Message::Text(
            json!({"v":1,"type":"existing_pane_view","id":2,"node":"fixture.node","session_id":"s1"})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        let reply = ws_m.next().await.unwrap().unwrap();
        let reply_val: Value = serde_json::from_str(reply.to_text().unwrap()).unwrap();
        assert_eq!(reply_val["type"], "error");
        assert_eq!(reply_val["re"], 2);
        assert_eq!(reply_val["code"], "not_found_or_denied");

        // Unmask node and verify WS stop confirm -> stopped -> lookup not_recorded -> mid-stop node mask!
        issuer_m.authority.set_node_masked("fixture.node", false).unwrap();
        ws_m.send(Message::Text(
            json!({"v":1,"type":"existing_pane_stop","id":20,"node":"fixture.node","session_id":"s1","request_id":"r-stop-1"})
                .to_string()
                .into(),
        )).await.unwrap();
        let c_val: Value = serde_json::from_str(ws_m.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
        assert_eq!(c_val["type"], "existing_pane_stop_result");
        assert_eq!(c_val["status"], "confirm_required");

        ws_m.send(Message::Text(
            json!({"v":1,"type":"existing_pane_stop","id":21,"node":"fixture.node","session_id":"s1","request_id":"r-stop-2","confirmation":{"pid":42,"start_time":"100","expires_at":999999,"token":"secret-tok"}})
                .to_string()
                .into(),
        )).await.unwrap();
        let s_val: Value = serde_json::from_str(ws_m.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
        assert_eq!(s_val["status"], "stopped");

        ws_m.send(Message::Text(
            json!({"v":1,"type":"existing_pane_stop_lookup","id":22,"node":"fixture.node","request_id":"r-missing"})
                .to_string()
                .into(),
        )).await.unwrap();
        let l_val: Value = serde_json::from_str(ws_m.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
        assert_eq!(l_val["status"], "not_recorded");

        ws_m.send(Message::Text(
            json!({"v":1,"type":"existing_pane_stop","id":23,"node":"fixture.node","session_id":"s1","request_id":"r-stop-mask"})
                .to_string()
                .into(),
        )).await.unwrap();
        let m_val: Value = serde_json::from_str(ws_m.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
        assert_eq!(m_val["type"], "error");
        assert_eq!(m_val["re"], 23);
        assert_eq!(m_val["code"], "not_found_or_denied");

        // Verify WS is still open by sending subscribe.
        ws_m.send(Message::Text(
            json!({"v":1,"type":"subscribe","id":3,"sub":"after_mask","scope":{"kind":"fleet"}})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        let after = ws_m.next().await.unwrap().unwrap();
        let after_val: Value = serde_json::from_str(after.to_text().unwrap()).unwrap();
        assert_eq!(after_val["re"], 3, "ws must remain open after masked frame: {after_val}");

        // Old-client compatibility: errors for non-existing-pane requests must never include "reason".
        ws_m.send(Message::Text(
            json!({"v":1,"type":"pane_view","id":4,"node":"fixture.node","session_id":"s1","generation":1})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        let legacy_val = loop {
            let msg = ws_m.next().await.unwrap().unwrap();
            let v: Value = serde_json::from_str(msg.to_text().unwrap()).unwrap();
            if v["re"] == 4 {
                break v;
            }
        };
        assert_eq!(legacy_val["type"], "error", "{legacy_val}");
        assert!(
            legacy_val.get("reason").is_none(),
            "non-existing-pane errors must not include reason for older clients: {legacy_val}"
        );
        mask_thread.join().unwrap();
    });

    stop_silent.store(true, std::sync::atomic::Ordering::Relaxed);
    silent_thread.join().unwrap();
}
