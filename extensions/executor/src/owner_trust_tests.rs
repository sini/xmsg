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
const APPROVAL_PROOF: &[u8] = b"owner-trust-fixture-approval-proof-000000";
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
    ProvisionedCredentials::from_bytes(OWNER_PROOF, APPROVAL_PROOF).unwrap()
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

// A timeout after the request was written is not proof it was refused: replay to learn the outcome.
#[test]
fn a_dispatch_the_client_gave_up_on_is_admitted_and_its_replay_returns_the_receipt() {
    use std::os::unix::fs::PermissionsExt;
    let f = base();
    let service = service(&configuration(&f, true));
    let root = tempfile::tempdir().unwrap();
    let private = root.path().join("private");
    std::fs::create_dir(&private).unwrap();
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket = private.join("lifecycle.sock");
    let listener = crate::unix::bind_private_socket(&socket).unwrap();
    let call = LifecycleCall {
        request: ControlRequest::dispatch("late".into(), "brief".into()),
        caller_context: None,
    };
    let first = std::thread::scope(|scope| {
        scope.spawn(|| {
            let (stream, _) = listener.accept().unwrap();
            // A serve still starting: it reads and admits the request after the client's deadline.
            std::thread::sleep(std::time::Duration::from_millis(2_500));
            let _ = service.handle_lifecycle_connection(stream);
        });
        crate::approval_operator::lifecycle_request_with_timeout(
            &socket,
            &call,
            std::time::Duration::from_secs(2),
        )
    });
    assert_eq!(first.unwrap_err(), ErrorCode::OutcomeUnknown);
    let admitted: i64 = journal_db(&configuration(&f, true))
        .db
        .query_row(
            "SELECT COUNT(*) FROM admissions WHERE request_id='late'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(admitted, 1, "the late request was not admitted");
    let replay = std::thread::scope(|scope| {
        scope.spawn(|| {
            let (stream, _) = listener.accept().unwrap();
            service.handle_lifecycle_connection(stream).unwrap();
        });
        crate::approval_operator::lifecycle_request(&socket, &call)
    })
    .unwrap();
    assert!(replay.replayed, "the replay admitted the request again");
    assert!(matches!(
        replay.receipt.authorization,
        Authorization::Allowed { .. }
    ));
    assert_eq!(replay.dispatch.unwrap().session_id, "session-1");
}

#[test]
fn journal_lock_contention_refuses_dispatch_before_admission() {
    use std::os::unix::fs::PermissionsExt;
    let f = base();
    let service = service(&configuration(&f, true));
    let root = tempfile::tempdir_in("/tmp").unwrap();
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket = root.path().join("lifecycle.sock");
    let listener = crate::unix::bind_private_socket(&socket).unwrap();
    let call = LifecycleCall {
        request: ControlRequest::dispatch("checking-contention".into(), "brief".into()),
        caller_context: None,
    };
    let journal = service.journal.lock().unwrap();
    let refused = std::thread::scope(|scope| {
        let handler = scope.spawn(|| {
            let (stream, _) = listener.accept().unwrap();
            // Separate the client and admission clocks as a scheduled serve would.
            std::thread::sleep(std::time::Duration::from_millis(100));
            let _ = service.handle_lifecycle_connection(stream);
        });
        let reply = crate::approval_operator::lifecycle_request(&socket, &call);
        handler.join().unwrap();
        reply
    });
    let rows: (u32, u32) = journal
        .db
        .query_row(
            "SELECT (SELECT COUNT(*) FROM admissions), (SELECT COUNT(*) FROM requests)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(rows, (0, 0), "refusal must precede a durable write");
    assert_eq!(refused.unwrap_err(), ErrorCode::JournalBusy);
    drop(journal);

    let retry = std::thread::scope(|scope| {
        scope.spawn(|| {
            let (stream, _) = listener.accept().unwrap();
            service.handle_lifecycle_connection(stream).unwrap();
        });
        crate::approval_operator::lifecycle_request(&socket, &call)
    })
    .unwrap();
    assert!(!retry.replayed);
    assert!(matches!(
        retry.receipt.authorization,
        Authorization::Allowed { .. }
    ));
    assert_eq!(retry.dispatch.unwrap().session_id, "session-1");
}

// A client that wrote its request and closed before serve reads (e.g. after a client timeout or
// early disconnect) must still have its buffered request admitted, on macOS as well as Linux.
#[test]
fn a_dispatch_whose_client_closed_before_serve_reads_is_still_admitted() {
    use std::io::Write;
    use std::os::unix::{fs::PermissionsExt, net::UnixStream};
    let f = base();
    let service = service(&configuration(&f, true));
    let root = tempfile::tempdir_in("/tmp").unwrap();
    let private = root.path().join("private");
    std::fs::create_dir(&private).unwrap();
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket = private.join("lifecycle.sock");
    let listener = crate::unix::bind_private_socket(&socket).unwrap();
    let call = LifecycleCall {
        request: ControlRequest::dispatch("closed-early".into(), "brief".into()),
        caller_context: None,
    };
    {
        let mut client = UnixStream::connect(&socket).unwrap();
        let mut body = serde_json::to_vec(&call).unwrap();
        body.push(b'\n');
        client.write_all(&body).unwrap();
        client.flush().unwrap();
    }
    let (stream, _) = listener.accept().unwrap();
    let _ = service.handle_lifecycle_connection(stream);
    let admitted: i64 = journal_db(&configuration(&f, true))
        .db
        .query_row(
            "SELECT COUNT(*) FROM admissions WHERE request_id='closed-early'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        admitted, 1,
        "request from a client that closed before serve read was not admitted"
    );
    let replay = call_through_handler(&service, "closed-early");
    assert_eq!(replay["status"], "ok", "{replay}");
    assert_eq!(replay["result"]["replayed"], true, "{replay}");
    // A separate runtime child rechecks the persisted owner-trust receipt even when peer_pid was
    // absent at admission time (as on macOS after peer close).
    let c = configuration(&f, true);
    let policy = RuntimePolicy::reviewed(c.clone()).unwrap();
    let child_db = journal_db(&c);
    let admission_id: i64 = child_db
        .db
        .query_row(
            "SELECT id FROM admissions WHERE request_id='closed-early'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        policy.callers.require(&child_db.db, admission_id, 1, NOW),
        Ok(())
    );
}

#[test]
fn attested_caller_without_peer_pid_and_owner_with_zero_pid_are_refused() {
    use crate::caller_policy::MissingTrustProperty;
    let uid = xmsg::client::current_uid();
    let digest = "c".repeat(64);
    let attested_no_pid = auth::principal(
        &auth::fake::FakeAttestor {
            principal: "worker".into(),
            wrong_binding: false,
        },
        &CallBinding {
            peer: PeerWitness { uid, pid: None },
            call_nonce: 1,
            input_digest: digest.clone(),
        },
        uid,
    )
    .unwrap();
    assert_eq!(
        TrustedCallerContext::from_attestation(&attested_no_pid),
        Err(MissingTrustProperty::ScopedCallerEvidence)
    );
    // Through the full non-owner-trust admission path, missing peer_pid fails closed with
    // caller_scope_unproven.
    let f = base();
    let req = ControlRequest::dispatch("attested-no-pid".into(), "brief".into());
    let reply = f
        .service
        .journal
        .lock()
        .unwrap()
        .admit_attested(
            &attested_no_pid,
            &serde_json::to_string(&req).unwrap(),
            &req,
            NOW,
        )
        .unwrap();
    assert_eq!(
        reply.receipt.authorization,
        denied("caller_scope_unproven"),
        "attested caller without peer_pid must be refused"
    );

    // Owner trust accepts pid None (peer UID is the whole proof) but still refuses explicit Some(0).
    let owner_none = auth::principal(
        &OwnerUid,
        &CallBinding {
            peer: PeerWitness { uid, pid: None },
            call_nonce: 1,
            input_digest: digest.clone(),
        },
        uid,
    )
    .unwrap();
    let owner_ctx = TrustedCallerContext::owner(&owner_none).unwrap();
    assert_eq!(owner_ctx.principal(), OWNER_PRINCIPAL);
    // An owner-trust principal can never pass from_attestation.
    assert_eq!(
        TrustedCallerContext::from_attestation(&owner_none),
        Err(MissingTrustProperty::ScopedCallerEvidence)
    );

    let owner_zero = auth::principal(
        &OwnerUid,
        &CallBinding {
            peer: PeerWitness { uid, pid: Some(0) },
            call_nonce: 1,
            input_digest: digest,
        },
        uid,
    )
    .unwrap();
    assert_eq!(
        TrustedCallerContext::owner(&owner_zero),
        Err(MissingTrustProperty::ScopedCallerEvidence)
    );
}

#[test]
fn silent_lifecycle_client_hits_the_read_deadline() {
    use std::io::Read;
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};
    let f = base();
    let service = service(&configuration(&f, true));
    let (client, server) = UnixStream::pair().unwrap();
    let mut client = Some(client);
    let (outcome, elapsed) = std::thread::scope(|scope| {
        let (tx, rx) = std::sync::mpsc::channel();
        let service_ref = &service;
        scope.spawn(move || {
            let start = Instant::now();
            let outcome = service_ref.handle_lifecycle_connection(server);
            let _ = tx.send((outcome, start.elapsed()));
        });
        match rx.recv_timeout(Duration::from_secs(4)) {
            Ok(pair) => pair,
            Err(_) => {
                // Close the client fd so poll() observes POLLHUP and exits promptly on mutants.
                drop(client.take());
                panic!("silent client did not hit the 2 s read deadline within 4 s");
            }
        }
    });
    assert_eq!(outcome, Ok(()));
    assert!(
        elapsed >= Duration::from_millis(1_800) && elapsed < Duration::from_millis(3_500),
        "silent client read deadline out of expected ~2 s window: {elapsed:?}"
    );
    let mut reply = String::new();
    client.unwrap().read_to_string(&mut reply).unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&reply).unwrap(),
        serde_json::json!({"status": "error", "code": "malformed_frame"})
    );
    let admitted: i64 = journal_db(&configuration(&f, true))
        .db
        .query_row("SELECT COUNT(*) FROM admissions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(admitted, 0);
}

#[test]
fn slow_drip_lifecycle_client_hits_the_total_read_deadline() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};
    let f = base();
    let service = service(&configuration(&f, true));
    let (client, server) = UnixStream::pair().unwrap();
    let mut client = Some(client);
    let stop = AtomicBool::new(false);
    let (outcome, elapsed) = std::thread::scope(|scope| {
        let (tx, rx) = std::sync::mpsc::channel();
        let service_ref = &service;
        let stop_ref = &stop;
        let mut feeder = client.as_ref().unwrap().try_clone().unwrap();
        scope.spawn(move || {
            let start = Instant::now();
            let outcome = service_ref.handle_lifecycle_connection(server);
            let _ = tx.send((outcome, start.elapsed()));
        });
        let feeder_thread = scope.spawn(move || {
            // Drip 1 byte every 400 ms (up to 4.8 s): resets a per-read 2 s timeout,
            // but must be cut off by a total 2 s DeadlineIo bound.
            for i in 0..12 {
                if stop_ref.load(Ordering::Relaxed) {
                    break;
                }
                let byte = if i == 0 { b"{" } else { b" " };
                if feeder.write_all(byte).is_err() {
                    break;
                }
                for _ in 0..8 {
                    if stop_ref.load(Ordering::Relaxed) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        });
        let got = rx.recv_timeout(Duration::from_secs(4));
        stop.store(true, Ordering::Relaxed);
        let _ = feeder_thread.join();
        match got {
            Ok(pair) => pair,
            Err(_) => {
                // Both client and feeder fds are now closed so the handler exits promptly.
                drop(client.take());
                panic!(
                    "slow-drip client was not cut off by the total 2 s read deadline within 4 s"
                );
            }
        }
    });
    assert_eq!(outcome, Ok(()));
    assert!(
        elapsed >= Duration::from_millis(1_800) && elapsed < Duration::from_millis(3_500),
        "slow-drip total read deadline out of expected ~2 s window: {elapsed:?}"
    );
    let mut reply = String::new();
    BufReader::new(client.unwrap())
        .read_line(&mut reply)
        .unwrap();
    assert!(reply.ends_with('\n'), "incomplete lifecycle reply");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&reply).unwrap(),
        serde_json::json!({"status": "error", "code": "malformed_frame"})
    );
    let admitted: i64 = journal_db(&configuration(&f, true))
        .db
        .query_row("SELECT COUNT(*) FROM admissions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(admitted, 0);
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

#[test]
fn existing_pane_view_refuses_wrong_peer_uid() {
    let f = base();
    let service = service(&configuration(&f, true));
    let frame = crate::unix::ExistingPaneViewFrame {
        existing_pane_view: crate::unix::ExistingPaneRequest {
            session_id: "s1".into(),
        },
    };
    let wrong_peer = crate::auth::PeerWitness {
        uid: xmsg::client::current_uid() + 1,
        pid: Some(1234),
    };
    assert_eq!(
        service
            .handle_existing_pane_view_frame(frame, wrong_peer, NOW)
            .unwrap_err(),
        ErrorCode::PeerUid
    );
}

#[test]
fn existing_pane_stop_refuses_wrong_peer_uid() {
    let f = base();
    let service = service(&configuration(&f, true));
    let stop_frame = crate::unix::ExistingPaneStopFrame {
        existing_pane_stop: crate::unix::ExistingPaneStopRequest {
            session_id: "s1".into(),
            request_id: "req-1".into(),
            actor: None,
            confirmation: None,
        },
    };
    let lookup_frame = crate::unix::ExistingPaneStopLookupFrame {
        existing_pane_stop_lookup: crate::unix::ExistingPaneStopLookupRequest {
            request_id: "req-1".into(),
            actor: None,
        },
    };
    let wrong_peer = crate::auth::PeerWitness {
        uid: xmsg::client::current_uid() + 1,
        pid: Some(1234),
    };
    assert_eq!(
        service
            .handle_existing_pane_stop_frame(stop_frame, wrong_peer, NOW)
            .unwrap_err(),
        ErrorCode::PeerUid
    );
    assert_eq!(
        service
            .handle_existing_pane_stop_lookup_frame(lookup_frame, wrong_peer, NOW)
            .unwrap_err(),
        ErrorCode::PeerUid
    );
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
    assert!(adapter.approval_mode("bypassPermissions"));
    assert_eq!(
        adapter.session_params(None, "/w", &[])["_meta"]["claudeCode"]["options"]
            ["allowDangerouslySkipPermissions"],
        true
    );
}
// The writer-profile option: an UNSAFE `auto` launch tells Claude bypass is unavailable, and a
// launch whose posture the option does not cover is refused rather than started with bypass.
#[test]
fn claude_auto_without_bypass_launch_disables_bypass_or_refuses() {
    let f = base();
    let mut c = configuration(&f, true);
    c.programs[0].native_mode = "auto".into();
    let profile = c.control.defaults[0].resolved.environment.profile.clone();
    c.control
        .profiles
        .iter_mut()
        .find(|p| p.id == profile)
        .unwrap()
        .claude_auto_without_bypass = true;
    let mut selected = c.control.defaults[0].resolved.clone();
    selected.profile.mode = crate::capability::TrustProfile::Unsafe;
    let pin = crate::capability::builtin_pins()
        .unwrap()
        .pins
        .into_iter()
        .find(|p| p.pin.id == selected.qualification.pin_id)
        .unwrap()
        .pin;
    let adapter =
        crate::runtime_process::launch_adapter(&pin, &c, &selected, &c.programs[0]).unwrap();
    assert!(adapter.approval_mode("auto"));
    assert_eq!(
        adapter.session_params(None, "/w", &[])["_meta"]["claudeCode"]["options"]
            ["allowDangerouslySkipPermissions"],
        false
    );
    let mut bypass = c.programs[0].clone();
    bypass.native_mode = "bypassPermissions".into();
    let mut safe = selected.clone();
    safe.profile.mode = crate::capability::TrustProfile::Safe;
    let mut untrusted = c.clone();
    untrusted.owner_trust = false;
    for (config, selected, program) in [
        (&c, &selected, &bypass),
        (&c, &safe, &c.programs[0]),
        (&untrusted, &selected, &c.programs[0]),
    ] {
        assert!(matches!(
            crate::runtime_process::launch_adapter(&pin, config, selected, program),
            Err(ErrorCode::InvalidConfiguration)
        ));
    }
}
#[test]
fn without_owner_trust_or_unsafe_profile_launch_keeps_approval_native_modes() {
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
        assert!(!adapter.approval_mode("bypassPermissions"), "{owner_trust}");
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
            (&c.paths.approval_credential_file, APPROVAL_PROOF),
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
        (&c.paths.approval_credential_file, APPROVAL_PROOF),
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
        c.paths.approval_socket.clone(),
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

fn fixture_git(root: &std::path::Path, args: &[&str]) -> String {
    let output = std::process::Command::new("git")
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .arg("-C")
        .arg(root)
        .args([
            "-c",
            "commit.gpgsign=false",
            "-c",
            "user.name=fixture",
            "-c",
            "user.email=fixture@example.invalid",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "fixture Git failed");
    String::from_utf8(output.stdout).unwrap()
}

// A workspace refusal fails the admission before launch, and Status shows the refusal's reason.
#[test]
fn a_dirty_workspace_fails_before_launch_with_its_reason_in_status() {
    use std::os::unix::fs::PermissionsExt;
    let f = base();
    let mut c = configuration(&f, true);
    let root = c.paths.journal.with_file_name("dirty-workspace");
    let repository = root.join("repository");
    let approved = root.join("workspaces");
    for directory in [&repository, &approved] {
        std::fs::create_dir_all(directory).unwrap();
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    fixture_git(&repository, &["init", "--quiet"]);
    std::fs::write(repository.join("file.txt"), b"base\n").unwrap();
    fixture_git(&repository, &["add", "file.txt"]);
    fixture_git(&repository, &["commit", "--quiet", "-m", "initial"]);
    let commit = fixture_git(&repository, &["rev-parse", "HEAD"])
        .trim()
        .to_owned();
    std::fs::write(repository.join("file.txt"), b"unsaved\n").unwrap();
    c.workspaces[0].repository = repository;
    c.workspaces[0].approved_root = approved;
    c.workspaces[0].base_revision = commit.clone();
    c.control.defaults[0].resolved.workspace.base_revision = commit;
    let service = service(&c);
    assert!(matches!(
        dispatch(&service, "dirty"),
        Authorization::Allowed { .. }
    ));
    assert_eq!(
        crate::operator::dispatch_once_inner(&service, &c, &mut Vec::new(), None).unwrap_err(),
        ErrorCode::InvalidConfiguration
    );
    let reply = service
        .lifecycle(
            peer(),
            ControlRequest {
                version: 1,
                request_id: "dirty-status".into(),
                target: Some(crate::protocol::Target::Execution {
                    session_id: "session-1".into(),
                    generation: 1,
                }),
                action: crate::protocol::Action::Status(crate::protocol::ReadArgs {
                    max_events: 1,
                    max_text_bytes: 1024,
                }),
                deadline: None,
            },
            NOW,
        )
        .unwrap();
    assert_eq!(
        reply.pre_launch_failure,
        Some(crate::control::PreLaunchFailure::Failed {
            admission_id: 1,
            code: ErrorCode::InvalidConfiguration,
            submission: crate::control::PreLaunchSubmission::NotAttempted,
            detail: Some("workspace dirty: 1 uncommitted changes".into()),
        })
    );
}

fn open_owner_trust(c: &RuntimeConfig) -> Result<ControlService, ErrorCode> {
    ControlService::open_owner_trust(
        &c.paths.journal,
        xmsg::client::current_uid(),
        c.control.clone(),
        credentials(),
    )
}

// The journal's stored control copy never silently outlives a changed configuration file.
#[test]
fn a_changed_control_at_the_same_revision_refuses_to_open_and_names_the_fix() {
    let f = base();
    let mut c = configuration(&f, true);
    drop(service(&c));
    c.control.defaults[0].resolved.workspace.base_revision = "d".repeat(40);
    assert!(matches!(
        open_owner_trust(&c),
        Err(ErrorCode::InvalidConfiguration)
    ));
    let journal = rusqlite::Connection::open(
        crate::unix::private_parent(&c.paths.journal, xmsg::client::current_uid()).unwrap(),
    )
    .unwrap();
    let (revision, body): (i64, String) = journal
        .query_row(
            "SELECT revision,body FROM configuration WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(revision, 1);
    let stored: serde_json::Value = serde_json::from_str(&body).unwrap();
    let message = crate::journal::control_conflict(1, &stored, &c.control)
        .unwrap()
        .unwrap();
    assert!(message.contains("same revision 1"), "{message}");
    assert!(message.contains("changed: defaults"), "{message}");
    assert!(message.contains("bump control.revision to 2"), "{message}");
    assert!(message.contains("ReplacePolicy"), "{message}");
    // An unchanged file reopens; an older revision is a rollback and refuses.
    c.control.defaults[0].resolved.workspace.base_revision = "b".repeat(40);
    drop(open_owner_trust(&c).unwrap());
    let mut older = c.clone();
    c.control.revision = 3;
    drop(open_owner_trust(&c).unwrap());
    older.control.revision = 2;
    assert!(matches!(
        open_owner_trust(&older),
        Err(ErrorCode::InvalidConfiguration)
    ));
    let message = crate::journal::control_conflict(
        3,
        &serde_json::to_value(&c.control).unwrap(),
        &older.control,
    )
    .unwrap()
    .unwrap();
    assert!(
        message.contains("older than the journal's control revision 3"),
        "{message}"
    );
}

// A higher revision in the file is adopted at open, audited, and binds admission under owner trust.
#[test]
fn a_bumped_control_revision_is_adopted_and_admits_under_owner_trust() {
    let f = base();
    let mut c = configuration(&f, true);
    let first = service(&c);
    assert_eq!(
        dispatch(&first, "before"),
        Authorization::Allowed {
            policy_revision: "1".into()
        }
    );
    drop(first);
    c.control.revision = 2;
    c.control.defaults[0].resolved.workspace.base_revision = "d".repeat(40);
    c.workspaces[0].base_revision = "d".repeat(40);
    let service = service(&c);
    assert_eq!(
        dispatch(&service, "after"),
        Authorization::Allowed {
            policy_revision: "2".into()
        }
    );
    let journal = service.journal.lock().unwrap();
    let (revision, resolved, audited): (i64, String, i64) = journal
        .db
        .query_row(
            "SELECT (SELECT revision FROM configuration),(SELECT resolved FROM admissions WHERE request_id='after'),(SELECT COUNT(*) FROM audit WHERE event='policy_changed' AND principal='owner-config')",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(revision, 2);
    assert_eq!(audited, 1);
    let resolved: serde_json::Value = serde_json::from_str(&resolved).unwrap();
    assert_eq!(resolved["workspace"]["base_revision"], "d".repeat(40));
}

fn stored_control(c: &RuntimeConfig) -> (i64, String, i64) {
    let db = rusqlite::Connection::open(
        crate::unix::private_parent(&c.paths.journal, xmsg::client::current_uid()).unwrap(),
    )
    .unwrap();
    db.query_row(
        "SELECT revision,body,(SELECT COUNT(*) FROM audit WHERE principal='owner-config') FROM configuration",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .unwrap()
}

/// Sends one dispatch to a running serve's lifecycle socket and returns its authorization.
fn dispatch_through_socket(c: &RuntimeConfig, id: &str) -> serde_json::Value {
    use std::io::{BufRead, Write};
    let mut stream = std::os::unix::net::UnixStream::connect(&c.paths.lifecycle_socket).unwrap();
    let mut body = serde_json::to_vec(&LifecycleCall {
        request: ControlRequest::dispatch(id.into(), "brief".into()),
        caller_context: None,
    })
    .unwrap();
    body.push(b'\n');
    stream.write_all(&body).unwrap();
    let mut reply = String::new();
    std::io::BufReader::new(stream)
        .read_line(&mut reply)
        .unwrap();
    let reply: serde_json::Value = serde_json::from_str(&reply).unwrap();
    reply["result"]["receipt"]["authorization"].clone()
}

// A second serve is refused as already running before it can touch the running serve's journal.
#[test]
fn a_refused_second_serve_leaves_the_running_journal_and_admission_unchanged() {
    let f = base();
    let mut c = serve_configuration(&f);
    c.paths.journal = c.paths.journal.with_file_name("contender-journal");
    let (stop, first) = spawn_serve(&c);
    await_serving(&c, &first);
    let allowed_at_1 = serde_json::json!({"state": "allowed", "policy_revision": "1"});
    assert_eq!(dispatch_through_socket(&c, "first"), allowed_at_1);
    let before = stored_control(&c);
    let mut contender = c.clone();
    contender.control.revision = 2;
    contender.control.defaults[0]
        .resolved
        .workspace
        .base_revision = "d".repeat(40);
    contender.workspaces[0].base_revision = "d".repeat(40);
    let (contender_stop, second) = spawn_serve(&contender);
    assert_eq!(
        refused(contender_stop, second),
        Err(ErrorCode::AlreadyRunning)
    );
    assert_eq!(
        stored_control(&c),
        before,
        "a refused serve changed the running journal"
    );
    assert_eq!(dispatch_through_socket(&c, "second"), allowed_at_1);
    stop.store(true, std::sync::atomic::Ordering::Release);
    assert_eq!(first.join().unwrap(), Ok(()));
    // Positive control: once the running serve is gone, a normal restart serves.
    let (stop, restarted) = spawn_serve(&c);
    await_serving(&c, &restarted);
    assert_eq!(dispatch_through_socket(&c, "third"), allowed_at_1);
    stop.store(true, std::sync::atomic::Ordering::Release);
    assert_eq!(restarted.join().unwrap(), Ok(()));
    let after = stored_control(&c);
    assert_eq!((after.0, after.1), (before.0, before.1));
}

fn revoke_safe_profile(service: &ControlService, expected_revision: u64) {
    service
        .admin(
            peer(),
            OWNER_PROOF,
            AdminCommand::RevokeProfile {
                request_id: format!("revoke-{expected_revision}"),
                expected_revision,
                profile_id: "safe".into(),
            },
            NOW,
        )
        .unwrap();
}

#[test]
fn only_profile_revocation_advances_the_owner_eligibility_cache() {
    use crate::auth::GrantTarget;
    use crate::protocol::Verb;

    let f = base();
    let mut c = serve_configuration(&f);
    let mut profile = c.control.profiles[0].clone();
    profile.id = "other".into();
    let mut template = c.control.defaults[0].clone();
    template.team_id = "other".into();
    template.profile_id = profile.id.clone();
    template.resolved.environment.profile = profile.id.clone();
    c.control.profiles.push(profile);
    c.control.defaults.push(template);
    c.control.grants.push(crate::auth::Grant {
        principal: OWNER_PRINCIPAL.into(),
        verb: Verb::Dispatch,
        target: GrantTarget::Team {
            team_id: "other".into(),
        },
    });

    let service = service(&c);
    let call = |request_id: &str, team: &str| {
        let mut request = ControlRequest::dispatch(request_id.into(), "brief".into());
        request.target = Some(crate::protocol::Target::Team {
            team_id: team.into(),
        });
        service
            .lifecycle(peer(), request, NOW)
            .unwrap()
            .receipt
            .authorization
    };
    let revision = service
        .admin(
            peer(),
            OWNER_PROOF,
            AdminCommand::RevokeProfile {
                request_id: "revoke-first".into(),
                expected_revision: 1,
                profile_id: "safe".into(),
            },
            NOW,
        )
        .unwrap();
    let revoked = call("revoked", "team");
    let untouched = call("untouched", "other");
    let mut replacement = c.control.clone();
    replacement.revision = 3;
    replacement.profiles[0].enabled = false;
    let replaced_revision = service
        .admin(
            peer(),
            OWNER_PROOF,
            AdminCommand::ReplacePolicy {
                request_id: "replace-policy".into(),
                expected_revision: 2,
                configuration: replacement,
            },
            NOW,
        )
        .unwrap();
    let final_revision = service
        .admin(
            peer(),
            OWNER_PROOF,
            AdminCommand::RevokeProfile {
                request_id: "revoke-again".into(),
                expected_revision: 3,
                profile_id: "safe".into(),
            },
            NOW,
        )
        .unwrap();
    let stale = call("stale-cache", "other");
    assert_eq!((revision, replaced_revision, final_revision), (2, 3, 4));
    assert_eq!(stale, denied("not_supported"));
    assert_eq!(revoked, denied("profile_denied"));
    assert_eq!(
        untouched,
        Authorization::Allowed {
            policy_revision: "2".into()
        }
    );
}

// Adopting a higher revision never silently undoes a runtime profile revocation.
#[test]
fn adoption_refuses_to_re_enable_a_revoked_profile_unless_the_file_reissues_it() {
    let f = base();
    let mut c = configuration(&f, true);
    let first = service(&c);
    revoke_safe_profile(&first, 1);
    assert_eq!(dispatch(&first, "revoked"), denied("profile_denied"));
    drop(first);
    // The file bumped without carrying the revocation is refused, and the journal is unchanged.
    let before = stored_control(&c);
    c.control.revision = 3;
    assert!(matches!(
        open_owner_trust(&c),
        Err(ErrorCode::InvalidConfiguration)
    ));
    assert_eq!(stored_control(&c), before);
    let stored: serde_json::Value = serde_json::from_str(&before.1).unwrap();
    let message = crate::journal::control_conflict(2, &stored, &c.control)
        .unwrap()
        .unwrap();
    assert!(message.contains("profile safe is revoked"), "{message}");
    assert!(message.contains("enabled: false"), "{message}");
    assert!(
        message.contains("bump that profile's revision"),
        "{message}"
    );
    // Carrying the revocation adopts and stays revoked.
    c.control.profiles[0].enabled = false;
    let carried = service(&c);
    assert_eq!(stored_control(&c).0, 3);
    assert_eq!(dispatch(&carried, "carried"), denied("profile_denied"));
    drop(carried);
    // Re-issuing the profile at a new profile revision re-enables it deliberately, audited.
    let audits = stored_control(&c).2;
    c.control.revision = 4;
    c.control.profiles[0].enabled = true;
    c.control.profiles[0].revision = "2".into();
    let reissued = service(&c);
    let after = stored_control(&c);
    assert_eq!(after.0, 4);
    assert_eq!(after.2, audits + 1);
    assert_eq!(
        dispatch(&reissued, "reissued"),
        Authorization::Allowed {
            policy_revision: "4".into()
        }
    );
}

// A stored copy written before a defaulted field existed reads equal to the same file.
#[test]
fn a_stored_control_missing_a_defaulted_field_is_not_a_change() {
    let f = base();
    let mut c = configuration(&f, true);
    c.control.defaults[0].lifecycle_verbs = vec![];
    drop(service(&c));
    let journal =
        crate::unix::private_parent(&c.paths.journal, xmsg::client::current_uid()).unwrap();
    let db = rusqlite::Connection::open(&journal).unwrap();
    let body: String = db
        .query_row("SELECT body FROM configuration", [], |r| r.get(0))
        .unwrap();
    let mut older: serde_json::Value = serde_json::from_str(&body).unwrap();
    older["defaults"][0]
        .as_object_mut()
        .unwrap()
        .remove("lifecycle_verbs")
        .unwrap();
    db.execute(
        "UPDATE configuration SET body=?1",
        [serde_json::to_string(&older).unwrap()],
    )
    .unwrap();
    drop(db);
    drop(open_owner_trust(&c).unwrap());
}

// The recorded detail is capped at 256 bytes, cut back to a character boundary.
#[test]
fn a_pre_launch_failure_detail_is_capped_on_a_character_boundary() {
    let f = base();
    let c = configuration(&f, true);
    let service = service(&c);
    assert!(matches!(
        dispatch(&service, "capped"),
        Authorization::Allowed { .. }
    ));
    let long = format!("a{}", "\u{e9}".repeat(400));
    let mut journal = service.journal.lock().unwrap();
    journal
        .fail_before_launch(1, ErrorCode::InvalidConfiguration, Some(&long), NOW)
        .unwrap();
    let detail: String = journal
        .db
        .query_row(
            "SELECT detail FROM pre_launch_failures WHERE admission_id=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(detail.len(), 255);
    assert_eq!(detail, format!("a{}", "\u{e9}".repeat(127)));
}

#[test]
fn owner_trust_lifecycle_socket_list_returns_list_without_journal_writes() {
    use std::io::{BufRead, Write};
    let f = base();
    let service = service(&configuration(&f, true));
    let (ours, mut theirs) = std::os::unix::net::UnixStream::pair().unwrap();
    let poll_bytes = br#"{"request":{"version":1,"request_id":"mc-poll-1","target":null,"verb":"list","args":{"max_sessions":64},"deadline":null}}
"#;
    theirs.write_all(poll_bytes).unwrap();
    service.handle_lifecycle_connection(ours).unwrap();
    let mut line = String::new();
    std::io::BufReader::new(theirs)
        .read_line(&mut line)
        .unwrap();
    let reply: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(reply["status"], "ok", "{reply}");
    assert_eq!(
        reply["result"]["receipt"]["authorization"]["state"], "allowed",
        "{reply}"
    );
    assert!(reply["result"]["list"].is_object(), "{reply}");
    let journal = service.journal.lock().unwrap();
    let requests: i64 = journal
        .db
        .query_row("SELECT COUNT(*) FROM requests", [], |r| r.get(0))
        .unwrap();
    let audit: i64 = journal
        .db
        .query_row("SELECT COUNT(*) FROM audit", [], |r| r.get(0))
        .unwrap();
    assert_eq!(requests, 0, "list poll must not write requests rows");
    assert_eq!(audit, 0, "list poll must not write audit rows");
}
