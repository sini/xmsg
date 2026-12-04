//! Owner trust: each default-deny gate refuses with the switch off and admits a same-UID owner
//! caller with it on; a different UID and a changed program are refused either way.
use crate::{
    auth::{self, CallBinding, OwnerUid, PeerWitness, ProvisionedCredentials, OWNER_PRINCIPAL},
    caller_admission::CallerAuthority,
    caller_policy::TrustedCallerContext,
    control::{AdminCommand, ControlService, ErrorCode, LifecycleCall},
    lifecycle::tests::{fixture_with_turn_budget_at, peer, Fixture},
    protocol::{Authorization, ControlRequest},
    runtime_config::RuntimeConfig,
    runtime_policy::RuntimePolicy,
};

const OWNER_PROOF: &[u8] = b"owner-trust-fixture-owner-proof-000000";
const HUMAN_PROOF: &[u8] = b"owner-trust-fixture-human-proof-000000";
const NOW: i64 = 100;

fn base() -> Fixture {
    fixture_with_turn_budget_at(false, i64::MAX, Some(16), None, None)
}
/// The lifecycle fixture's configuration on a fresh journal, granted to the owner principal.
fn configuration(f: &Fixture, owner_trust: bool) -> RuntimeConfig {
    let mut c = f.configuration.clone();
    c.owner_trust = owner_trust;
    c.paths.journal = c.paths.journal.with_file_name("owner-trust-journal");
    c.control.grants[0].principal = OWNER_PRINCIPAL.into();
    c
}
fn credentials() -> ProvisionedCredentials {
    ProvisionedCredentials::from_bytes(OWNER_PROOF, HUMAN_PROOF).unwrap()
}
fn service(c: &RuntimeConfig) -> ControlService {
    let open = if c.owner_trust {
        ControlService::open_owner_trust
    } else {
        ControlService::open
    };
    open(
        &c.paths.journal,
        xmsg::client::current_uid(),
        c.control.clone(),
        credentials(),
    )
    .unwrap()
    .with_runtime_configuration(c.clone())
    .unwrap()
}
fn dispatch(service: &ControlService, id: &str) -> Authorization {
    service
        .lifecycle(
            peer(),
            ControlRequest::dispatch(id.into(), "brief".into()),
            NOW,
        )
        .unwrap()
        .receipt
        .authorization
}
fn denied(code: &str) -> Authorization {
    Authorization::Denied { code: code.into() }
}
fn owner_principal() -> auth::TrustedPrincipal {
    auth::principal(
        &OwnerUid,
        &CallBinding {
            peer: peer(),
            call_nonce: 1,
            input_digest: "c".repeat(64),
        },
        xmsg::client::current_uid(),
    )
    .unwrap()
}
fn journal_db(c: &RuntimeConfig) -> crate::journal::Journal {
    // Resolve the private parent as ControlService::open does; macOS tempdirs sit behind a symlink.
    let resolved =
        crate::unix::private_parent(&c.paths.journal, xmsg::client::current_uid()).unwrap();
    crate::journal::Journal::open(&resolved, &c.control).unwrap()
}
/// Sends the `xmsg-executor call` body shape through the production lifecycle handler.
fn call_through_handler(service: &ControlService, id: &str) -> serde_json::Value {
    use std::io::{BufRead, Write};
    let (ours, mut theirs) = std::os::unix::net::UnixStream::pair().unwrap();
    let mut body = serde_json::to_vec(&LifecycleCall {
        request: ControlRequest::dispatch(id.into(), "brief".into()),
        caller_context: None,
    })
    .unwrap();
    body.push(b'\n');
    theirs.write_all(&body).unwrap();
    service.handle_lifecycle_connection(ours).unwrap();
    let mut reply = String::new();
    std::io::BufReader::new(theirs)
        .read_line(&mut reply)
        .unwrap();
    serde_json::from_str(&reply).unwrap()
}

// G1: caller attestation.
#[test]
fn owner_trust_attests_a_same_uid_lifecycle_stream_without_a_daemon() {
    let f = base();
    let service = service(&configuration(&f, true));
    let (ours, _theirs) = std::os::unix::net::UnixStream::pair().unwrap();
    let reply = service
        .lifecycle_from_stream(
            &ours,
            LifecycleCall {
                request: ControlRequest::dispatch("stream".into(), "brief".into()),
                caller_context: None,
            },
        )
        .unwrap();
    assert!(
        matches!(reply.receipt.authorization, Authorization::Allowed { .. }),
        "{:?}",
        reply.receipt.authorization
    );
}
#[test]
fn owner_trust_admits_the_cli_call_shape_through_the_lifecycle_handler() {
    let f = base();
    let service = service(&configuration(&f, true));
    let reply = call_through_handler(&service, "cli");
    assert_eq!(reply["status"], "ok", "{reply}");
    assert_eq!(
        reply["result"]["receipt"]["authorization"]["state"], "allowed",
        "{reply}"
    );
}
#[test]
fn without_owner_trust_the_cli_call_shape_is_refused_by_the_lifecycle_handler() {
    let f = base();
    let service = service(&configuration(&f, false));
    let reply = call_through_handler(&service, "cli");
    assert_eq!(reply["status"], "error", "{reply}");
    assert_eq!(reply["code"], "malformed_frame", "{reply}");
}
#[test]
fn without_owner_trust_a_lifecycle_stream_without_a_daemon_is_unattested() {
    let f = base();
    let service = service(&configuration(&f, false));
    let (ours, _theirs) = std::os::unix::net::UnixStream::pair().unwrap();
    let refused = service.lifecycle_from_stream(
        &ours,
        LifecycleCall {
            request: ControlRequest::dispatch("stream".into(), "brief".into()),
            caller_context: None,
        },
    );
    assert_eq!(refused.err(), Some(ErrorCode::AttestationUnavailable));
}
#[test]
fn owner_trust_still_refuses_a_different_uid() {
    let other = PeerWitness {
        uid: xmsg::client::current_uid().wrapping_add(1),
        pid: Some(std::process::id()),
    };
    let binding = CallBinding {
        peer: other,
        call_nonce: 1,
        input_digest: "c".repeat(64),
    };
    let uid = xmsg::client::current_uid();
    assert_eq!(
        auth::principal(&OwnerUid, &binding, uid).err(),
        Some(ErrorCode::PeerUid)
    );
    // The attestor refuses on its own too, even when a caller expects the other UID.
    assert_eq!(
        auth::principal(&OwnerUid, &binding, other.uid).err(),
        Some(ErrorCode::PeerUid)
    );
    let f = base();
    let service = service(&configuration(&f, true));
    let refused = service.lifecycle(
        other,
        ControlRequest::dispatch("other-uid".into(), "brief".into()),
        NOW,
    );
    assert_eq!(refused.err(), Some(ErrorCode::PeerUid));
}

// G2: adapter eligibility.
#[test]
fn owner_trust_qualifies_configured_adapters_from_their_pins() {
    let f = base();
    let c = configuration(&f, true);
    let policy = RuntimePolicy::reviewed(c.clone()).unwrap();
    assert_eq!(
        policy.require(&c.control.defaults[0].resolved, 1, NOW, false),
        Ok(())
    );
    // Owner-disable and a policy revision bump still fail closed.
    assert_eq!(
        policy.require(&c.control.defaults[0].resolved, 1, NOW, true),
        Err(ErrorCode::ProfileDenied)
    );
    assert_eq!(
        policy.require(&c.control.defaults[0].resolved, 2, NOW, false),
        Err(ErrorCode::NotSupported)
    );
}
#[test]
fn without_owner_trust_configured_adapters_are_not_supported() {
    let f = base();
    let c = configuration(&f, false);
    let policy = RuntimePolicy::reviewed(c.clone()).unwrap();
    assert_eq!(
        policy.require(&c.control.defaults[0].resolved, 1, NOW, false),
        Err(ErrorCode::NotSupported)
    );
}
#[test]
fn owner_trust_refuses_a_program_whose_bytes_do_not_match_its_pin() {
    let f = base();
    let mut c = configuration(&f, true);
    c.programs[0].adapter.sha256 = "0".repeat(64);
    let policy = RuntimePolicy::reviewed(c.clone()).unwrap();
    assert_eq!(
        policy.require(&c.control.defaults[0].resolved, 1, NOW, false),
        Err(ErrorCode::InvalidConfiguration)
    );
    let c = configuration(&f, true);
    let policy = RuntimePolicy::reviewed(c.clone()).unwrap();
    std::fs::write(&c.programs[0].native.path, b"replaced after observation").unwrap();
    assert_eq!(
        policy.require(&c.control.defaults[0].resolved, 1, NOW, false),
        Err(ErrorCode::InvalidConfiguration)
    );
    let service = service(&configuration(&f, true));
    assert_eq!(
        dispatch(&service, "changed"),
        denied("invalid_configuration")
    );
}

// G3: caller scope.
#[test]
fn owner_trust_scopes_an_owner_principal_without_a_daemon_stamp() {
    let context = TrustedCallerContext::owner(&owner_principal()).unwrap();
    assert_eq!(context.principal(), OWNER_PRINCIPAL);
    let f = base();
    let c = configuration(&f, true);
    let service = service(&c);
    assert!(matches!(
        dispatch(&service, "scoped"),
        Authorization::Allowed { .. }
    ));
    let receipt: String = service
        .journal
        .lock()
        .unwrap()
        .db
        .query_row("SELECT receipt FROM caller_receipts", [], |r| r.get(0))
        .unwrap();
    let receipt: serde_json::Value = serde_json::from_str(&receipt).unwrap();
    assert_eq!(receipt["context"]["scope"]["source"], "owner");
    assert_eq!(receipt["context"]["principal"], OWNER_PRINCIPAL);
}
#[test]
fn without_owner_trust_an_owner_principal_has_no_caller_scope() {
    assert!(TrustedCallerContext::from_attestation(&owner_principal()).is_err());
}

// G4: caller qualification.
#[test]
fn owner_trust_qualifies_a_same_uid_owner_caller() {
    let f = base();
    let c = configuration(&f, true);
    let journal = journal_db(&c);
    let context = TrustedCallerContext::owner(&owner_principal()).unwrap();
    let authority = CallerAuthority::owner_trust(&"e".repeat(64), &"d".repeat(64));
    assert!(authority.qualify(&journal.db, context, 1, NOW).is_ok());
}
#[test]
fn without_owner_trust_an_owner_caller_has_no_policy_store() {
    let f = base();
    let c = configuration(&f, false);
    let journal = journal_db(&c);
    let context = TrustedCallerContext::owner(&owner_principal()).unwrap();
    assert_eq!(
        CallerAuthority::reviewed()
            .qualify(&journal.db, context, 1, NOW)
            .err(),
        Some(ErrorCode::CallerPolicyStoreUnproven)
    );
}

// G4b: the runtime child re-derives the caller decision from the journal alone.
#[test]
fn owner_trust_runtime_child_rechecks_an_admission_without_parent_memory() {
    let f = base();
    let c = configuration(&f, true);
    let service = service(&c);
    assert!(matches!(
        dispatch(&service, "child"),
        Authorization::Allowed { .. }
    ));
    let journal = service.journal.lock().unwrap();
    let child = RuntimePolicy::reviewed(c.clone()).unwrap();
    assert_eq!(child.callers.require(&journal.db, 1, 1, NOW), Ok(()));
    // A revision bump, a different UID or a different input in the receipt is refused.
    assert!(child.callers.require(&journal.db, 1, 2, NOW).is_err());
    let original: String = journal
        .db
        .query_row("SELECT receipt FROM caller_receipts", [], |r| r.get(0))
        .unwrap();
    for (field, value) in [
        (
            "$.context.peer_uid",
            serde_json::json!(xmsg::client::current_uid().wrapping_add(1)),
        ),
        (
            "$.context.binding.input_digest",
            serde_json::json!("0".repeat(64)),
        ),
    ] {
        journal
            .db
            .execute(
                "UPDATE caller_receipts SET receipt=json_set(receipt,?1,json(?2))",
                rusqlite::params![field, value.to_string()],
            )
            .unwrap();
        assert_eq!(
            child.callers.require(&journal.db, 1, 1, NOW),
            Err(ErrorCode::CallerQualificationUnavailable),
            "{field}"
        );
        journal
            .db
            .execute("UPDATE caller_receipts SET receipt=?1", [&original])
            .unwrap();
        assert_eq!(child.callers.require(&journal.db, 1, 1, NOW), Ok(()));
    }
}
#[test]
fn without_owner_trust_a_runtime_child_cannot_recheck_an_owner_admission() {
    let f = base();
    let c = configuration(&f, true);
    let service = service(&c);
    assert!(matches!(
        dispatch(&service, "child"),
        Authorization::Allowed { .. }
    ));
    let journal = service.journal.lock().unwrap();
    let mut off = c.clone();
    off.owner_trust = false;
    let child = RuntimePolicy::reviewed(off).unwrap();
    assert_eq!(
        child.callers.require(&journal.db, 1, 1, NOW),
        Err(ErrorCode::CallerPolicyStoreUnproven)
    );
}

// Owner-disable ends owner-trust admission.
#[test]
fn owner_disable_still_refuses_owner_trust_dispatch() {
    let f = base();
    let service = service(&configuration(&f, true));
    assert!(matches!(
        dispatch(&service, "before"),
        Authorization::Allowed { .. }
    ));
    service
        .admin(
            peer(),
            OWNER_PROOF,
            AdminCommand::DisableRuntime {
                request_id: "disable".into(),
                expected_revision: 1,
            },
            NOW,
        )
        .unwrap();
    assert_eq!(dispatch(&service, "after"), denied("profile_denied"));
}

// G5: the runtime child passes the configured native mode only for an owner-selected UNSAFE
// profile under owner trust, and declares agy's model only under owner trust.
#[test]
fn owner_trust_unsafe_profile_selects_the_configured_native_posture_at_launch() {
    let f = base();
    let mut c = configuration(&f, true);
    let selected = c.control.defaults[0].resolved.clone();
    c.programs[0].native_mode = "bypassPermissions".into();
    let pin = crate::capability::builtin_pins()
        .unwrap()
        .pins
        .into_iter()
        .find(|p| p.pin.id == selected.qualification.pin_id)
        .unwrap()
        .pin;
    let mut unsafe_selected = selected.clone();
    unsafe_selected.profile.mode = crate::capability::TrustProfile::Unsafe;
    let adapter =
        crate::runtime_process::launch_adapter(&pin, &c, &unsafe_selected, &c.programs[0]).unwrap();
    assert!(adapter.human_mode("bypassPermissions"));
    assert_eq!(
        adapter.session_params(None, "/w", &[])["_meta"]["claudeCode"]["options"]
            ["allowDangerouslySkipPermissions"],
        true
    );
}
#[test]
fn without_owner_trust_or_unsafe_profile_launch_keeps_human_native_modes() {
    let f = base();
    for (owner_trust, mode) in [
        (false, crate::capability::TrustProfile::Unsafe),
        (true, crate::capability::TrustProfile::Safe),
    ] {
        let mut c = configuration(&f, owner_trust);
        c.programs[0].native_mode = "bypassPermissions".into();
        let mut selected = c.control.defaults[0].resolved.clone();
        selected.profile.mode = mode;
        let pin = crate::capability::builtin_pins()
            .unwrap()
            .pins
            .into_iter()
            .find(|p| p.pin.id == selected.qualification.pin_id)
            .unwrap()
            .pin;
        let adapter =
            crate::runtime_process::launch_adapter(&pin, &c, &selected, &c.programs[0]).unwrap();
        assert!(!adapter.human_mode("bypassPermissions"), "{owner_trust}");
        assert_eq!(
            adapter.session_params(None, "/w", &[])["_meta"]["claudeCode"]["options"]
                ["allowDangerouslySkipPermissions"],
            false
        );
        assert_eq!(adapter.declared_model(), None);
    }
}
#[test]
fn revoking_the_owner_record_refuses_owner_trust_admission_and_recheck() {
    let f = base();
    let c = configuration(&f, true);
    let service = service(&c);
    assert!(matches!(
        dispatch(&service, "before"),
        Authorization::Allowed { .. }
    ));
    service
        .admin(
            peer(),
            OWNER_PROOF,
            AdminCommand::RevokeCallerQualification {
                request_id: "revoke".into(),
                expected_revision: 1,
                record_id: crate::caller_policy::OWNER_RECORD.into(),
                record_revision: 1,
            },
            NOW,
        )
        .unwrap();
    assert_eq!(
        dispatch(&service, "after"),
        denied("caller_qualification_unavailable")
    );
    let journal = service.journal.lock().unwrap();
    let child = RuntimePolicy::reviewed(c.clone()).unwrap();
    assert_eq!(
        child.callers.require(&journal.db, 1, 1, NOW),
        Err(ErrorCode::CallerQualificationUnavailable)
    );
}

// serve selects its attestation from the configuration.
#[test]
fn serve_opens_owner_trust_only_when_the_configuration_sets_it() {
    use std::os::unix::fs::PermissionsExt;
    let f = base();
    for (owner_trust, expect_bridge) in [(true, false), (false, true)] {
        let mut c = configuration(&f, owner_trust);
        c.paths.journal = c
            .paths
            .journal
            .with_file_name(format!("serve-journal-{owner_trust}"));
        for (file, proof) in [
            (&c.paths.owner_credential_file, OWNER_PROOF),
            (&c.paths.human_credential_file, HUMAN_PROOF),
        ] {
            std::fs::write(file, proof).unwrap();
            std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let service = crate::operator::open_service(&c).unwrap();
        assert_eq!(service.bridge_configured(), expect_bridge, "{owner_trust}");
        assert_eq!(service.owner_trust_enabled(), owner_trust);
    }
}

// The derived records follow the configured policy revision, not a fixed one.
#[test]
fn owner_trust_admits_and_rechecks_at_a_later_policy_revision() {
    let f = base();
    let mut c = configuration(&f, true);
    c.control.revision = 3;
    let policy = RuntimePolicy::reviewed(c.clone()).unwrap();
    assert_eq!(
        policy.require(&c.control.defaults[0].resolved, 3, NOW, false),
        Ok(())
    );
    let service = service(&c);
    assert!(matches!(
        dispatch(&service, "revision-3"),
        Authorization::Allowed { .. }
    ));
    let journal = service.journal.lock().unwrap();
    let child = RuntimePolicy::reviewed(c.clone()).unwrap();
    assert_eq!(child.callers.require(&journal.db, 1, 3, NOW), Ok(()));
}

/// A serve configuration on a fresh fixture, its credential files written.
fn serve_configuration(f: &Fixture) -> RuntimeConfig {
    use std::os::unix::fs::PermissionsExt;
    let c = configuration(f, true);
    for (file, proof) in [
        (&c.paths.owner_credential_file, OWNER_PROOF),
        (&c.paths.human_credential_file, HUMAN_PROOF),
    ] {
        std::fs::write(file, proof).unwrap();
        std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    c
}
fn serve_sockets(c: &RuntimeConfig) -> [std::path::PathBuf; 3] {
    [
        c.paths.lifecycle_socket.clone(),
        c.paths.owner_socket.clone(),
        c.paths.human_socket.clone(),
    ]
}
/// Waits until every serve socket answers, failing early with serve's own result if it ended.
fn await_serving(c: &RuntimeConfig, serve: &std::thread::JoinHandle<Result<(), ErrorCode>>) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !serve_sockets(c)
        .iter()
        .all(|s| std::os::unix::net::UnixStream::connect(s).is_ok())
    {
        assert!(!serve.is_finished(), "serve ended before it was serving");
        assert!(
            std::time::Instant::now() < deadline,
            "serve readiness bound"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}
fn spawn_serve(
    c: &RuntimeConfig,
) -> (
    &'static std::sync::atomic::AtomicBool,
    std::thread::JoinHandle<Result<(), ErrorCode>>,
) {
    let stop: &'static _ = Box::leak(Box::new(std::sync::atomic::AtomicBool::new(false)));
    let c = c.clone();
    (
        stop,
        std::thread::spawn(move || crate::operator::serve_until(c, stop)),
    )
}

/// Joins a serve expected to refuse; one that is still serving after the bound is stopped and fails.
fn refused(
    stop: &'static std::sync::atomic::AtomicBool,
    serve: std::thread::JoinHandle<Result<(), ErrorCode>>,
) -> Result<(), ErrorCode> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !serve.is_finished() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let finished = serve.is_finished();
    stop.store(true, std::sync::atomic::Ordering::Release);
    let result = serve.join().unwrap();
    assert!(finished, "serve started instead of refusing");
    result
}

// Socket files a killed serve left behind have no listener, so a new serve reclaims them.
#[test]
fn serve_starts_over_stale_sockets_and_removes_its_sockets_when_stopped() {
    let f = base();
    let c = serve_configuration(&f);
    for socket in serve_sockets(&c) {
        drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
        assert!(socket.exists(), "stale socket fixture");
    }
    let (stop, serve) = spawn_serve(&c);
    await_serving(&c, &serve);
    stop.store(true, std::sync::atomic::Ordering::Release);
    assert_eq!(serve.join().unwrap(), Ok(()));
    for socket in serve_sockets(&c) {
        assert!(!socket.exists(), "{} left behind", socket.display());
    }
}

// A live serve keeps its sockets: a second serve on the same paths refuses as already running.
#[test]
fn a_second_serve_refuses_while_the_first_still_answers() {
    let f = base();
    let c = serve_configuration(&f);
    let (stop, first) = spawn_serve(&c);
    await_serving(&c, &first);
    let (second_stop, second) = spawn_serve(&c);
    assert_eq!(refused(second_stop, second), Err(ErrorCode::AlreadyRunning));
    for socket in serve_sockets(&c) {
        std::os::unix::net::UnixStream::connect(&socket).unwrap();
    }
    stop.store(true, std::sync::atomic::Ordering::Release);
    assert_eq!(first.join().unwrap(), Ok(()));
}

// Only a socket is ever reclaimed: any other file at a socket path is refused and kept.
#[test]
fn serve_refuses_a_regular_file_at_a_socket_path_and_keeps_it() {
    let f = base();
    let c = serve_configuration(&f);
    std::fs::write(&c.paths.owner_socket, b"not a socket").unwrap();
    let (stop, serve) = spawn_serve(&c);
    assert_eq!(refused(stop, serve), Err(ErrorCode::InvalidConfiguration));
    assert_eq!(
        std::fs::read(&c.paths.owner_socket).unwrap(),
        b"not a socket"
    );
    let (code, reason) = crate::unix::bind_serve_socket(&c.paths.owner_socket).unwrap_err();
    assert_eq!(code, ErrorCode::InvalidConfiguration);
    assert!(reason.contains("not this user's socket"), "{reason}");
}

// SIGTERM ends serve through its handler, and serve removes its sockets on the way out.
#[test]
fn sigterm_stops_serve_and_removes_its_sockets() {
    let f = base();
    let c = serve_configuration(&f);
    let serve = {
        let c = c.clone();
        std::thread::spawn(move || crate::operator::serve(c))
    };
    await_serving(&c, &serve);
    assert_eq!(unsafe { libc::kill(libc::getpid(), libc::SIGTERM) }, 0);
    let result = serve.join().unwrap();
    for signal in [libc::SIGTERM, libc::SIGINT] {
        unsafe { libc::signal(signal, libc::SIG_DFL) };
    }
    assert_eq!(result, Ok(()));
    for socket in serve_sockets(&c) {
        assert!(!socket.exists(), "{} left behind", socket.display());
    }
}
