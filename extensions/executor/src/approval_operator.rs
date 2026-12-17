use crate::{
    approval::{
        ApprovalChannelConfirmation, ApprovalChannelDecisionCall, ApprovalChannelPendingQuery,
        ApprovalChannelQueryKind, NativePending,
    },
    control::{ControlReply, ErrorCode},
    protocol::{Action, ApproveArgs, ControlRequest, Decision, Target},
    runtime_config::RuntimeConfig,
};
use std::{
    io::{BufRead, BufReader, Write},
    os::fd::AsRawFd,
    time::{Duration, Instant},
};
use xmsg::client::caller_attribution as wire;

fn failure(_: impl std::fmt::Display) -> ErrorCode {
    ErrorCode::ApprovalChannelRequired
}

pub(crate) fn run(
    configuration: RuntimeConfig,
    session: String,
    generation: u64,
) -> Result<(), ErrorCode> {
    let proof = configuration.approval_proof()?;
    let query = ApprovalChannelPendingQuery {
        review_ref: None,
        operation: ApprovalChannelQueryKind::Pending,
        session_id: session,
        generation,
    };
    let Some(pending) =
        request::<_, Option<NativePending>>(&configuration.paths.approval_socket, &proof, &query)?
    else {
        println!("no pending native request");
        return Ok(());
    };
    let mut tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(failure)?;
    if unsafe { libc::isatty(tty.as_raw_fd()) } != 1 {
        return Err(ErrorCode::ApprovalChannelRequired);
    }
    let remaining = pending
        .expires_at
        .checked_sub(crate::runtime_process::unix_now()?)
        .filter(|n| *n > 0)
        .ok_or(ErrorCode::DeadlineExpired)?;
    let expires = Instant::now()
        .checked_add(Duration::from_secs(remaining as u64))
        .ok_or(ErrorCode::DeadlineExpired)?;
    let mut input = tty.try_clone().map_err(failure)?;
    let mut reader =
        BufReader::new(crate::supervisor::DeadlineIo::new(&mut input, expires).map_err(failure)?);
    let mut writer = crate::supervisor::DeadlineIo::new(&mut tty, expires).map_err(failure)?;
    let call = confirm(
        &pending,
        &mut reader,
        &mut writer,
        &crate::runtime_process::unix_now,
    )?;
    let reply: ControlReply = request(&configuration.paths.approval_socket, &proof, &call)?;
    if !matches!(
        reply.receipt.authorization,
        crate::protocol::Authorization::Allowed { .. }
    ) {
        return Err(ErrorCode::ApprovalChannelRequired);
    }
    println!("native decision recorded; response effect is not yet confirmed");
    Ok(())
}

const REQUEST_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_MAX_ATTEMPTS: usize = 3;

pub(crate) fn request<B: serde::Serialize, R: serde::de::DeserializeOwned>(
    socket: &std::path::Path,
    proof: &[u8],
    body: &B,
) -> Result<R, ErrorCode> {
    exchange(
        socket,
        Some(proof),
        body,
        false,
        REQUEST_ATTEMPT_TIMEOUT,
        wire::connect,
    )
}

pub(crate) fn lifecycle_request(
    socket: &std::path::Path,
    call: &crate::control::LifecycleCall,
) -> Result<ControlReply, ErrorCode> {
    lifecycle_request_with_timeout(socket, call, REQUEST_ATTEMPT_TIMEOUT)
}

pub(crate) fn lifecycle_request_with_timeout(
    socket: &std::path::Path,
    call: &crate::control::LifecycleCall,
    timeout: Duration,
) -> Result<ControlReply, ErrorCode> {
    lifecycle_request_via(socket, call, timeout, wire::connect)
}

fn lifecycle_request_via(
    socket: &std::path::Path,
    call: &crate::control::LifecycleCall,
    timeout: Duration,
    connect: impl FnMut(
        &std::path::Path,
        Instant,
    ) -> Result<std::os::unix::net::UnixStream, wire::FailureReason>,
) -> Result<ControlReply, ErrorCode> {
    exchange(
        socket,
        None,
        call,
        is_safe_read(&call.request.action),
        timeout,
        connect,
    )
}

pub(crate) fn is_safe_read(action: &crate::protocol::Action) -> bool {
    matches!(
        action,
        crate::protocol::Action::Status(_)
            | crate::protocol::Action::Result(_)
            | crate::protocol::Action::List(_)
            | crate::protocol::Action::Events(_)
            | crate::protocol::Action::Lookup(_)
    )
}

fn is_transient_io(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::NotFound
    )
}

fn read_reply_line(reader: &mut impl BufRead, limit: usize) -> Result<Vec<u8>, ErrorCode> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    reader
        .by_ref()
        .take((limit + 1) as u64)
        .read_until(b'\n', &mut bytes)
        .map_err(|error| {
            if is_transient_io(&error) {
                ErrorCode::OutcomeUnknown
            } else {
                ErrorCode::MalformedFrame
            }
        })?;
    if bytes.len() > limit {
        return Err(ErrorCode::MalformedFrame);
    }
    if bytes.is_empty() || bytes.last() != Some(&b'\n') {
        return Err(ErrorCode::OutcomeUnknown);
    }
    bytes.pop();
    Ok(bytes)
}

fn check_socket_policy_or_missing(socket: &std::path::Path, uid: u32) -> Result<(), ErrorCode> {
    match std::fs::symlink_metadata(socket) {
        Ok(_) => {
            xmsg::client::caller_attribution::private_socket(socket, uid)
                .map_err(|_| ErrorCode::InvalidConfiguration)?;
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Err(ErrorCode::SocketUnavailable)
        }
        Err(_) => Err(ErrorCode::InvalidConfiguration),
    }
}

fn exchange<B: serde::Serialize, R: serde::de::DeserializeOwned>(
    socket: &std::path::Path,
    proof: Option<&[u8]>,
    body: &B,
    safe_read: bool,
    timeout: Duration,
    mut connect: impl FnMut(
        &std::path::Path,
        Instant,
    ) -> Result<std::os::unix::net::UnixStream, wire::FailureReason>,
) -> Result<R, ErrorCode> {
    let uid = xmsg::client::current_uid();
    let socket = crate::unix::private_parent(socket, uid)?;
    let encoded = serde_json::to_vec(body).map_err(|error| {
        if proof.is_some() {
            failure(error)
        } else {
            ErrorCode::MalformedFrame
        }
    })?;
    if encoded.len() + 1 > crate::framing::MAX_FRAME_BYTES {
        return Err(ErrorCode::MalformedFrame);
    }
    let pre_send_connect_error = || -> ErrorCode {
        if proof.is_some() {
            ErrorCode::ApprovalChannelRequired
        } else {
            ErrorCode::SocketUnavailable
        }
    };
    let mut backoff =
        crate::content::RetryBackoff::new(Duration::from_millis(50), Duration::from_secs(1));
    for attempt in 0..REQUEST_MAX_ATTEMPTS {
        let expires = Instant::now() + timeout;
        match check_socket_policy_or_missing(&socket, uid) {
            Ok(()) => {}
            Err(ErrorCode::InvalidConfiguration) => return Err(ErrorCode::InvalidConfiguration),
            Err(ErrorCode::SocketUnavailable) => {
                #[cfg(test)]
                tests::publish_on_miss(&socket);
                if attempt + 1 < REQUEST_MAX_ATTEMPTS {
                    std::thread::sleep(backoff.next_delay());
                    continue;
                }
                return Err(pre_send_connect_error());
            }
            Err(code) => return Err(code),
        }
        let mut stream = match connect(&socket, expires) {
            Ok(stream) => stream,
            Err(_) => {
                if attempt + 1 < REQUEST_MAX_ATTEMPTS {
                    std::thread::sleep(backoff.next_delay());
                    continue;
                }
                return Err(pre_send_connect_error());
            }
        };
        if crate::unix::peer(&stream)?.uid != uid {
            return Err(ErrorCode::PeerUid);
        }
        let mut bounded = match crate::supervisor::DeadlineIo::new(&mut stream, expires) {
            Ok(bounded) => bounded,
            Err(_) => {
                if attempt + 1 < REQUEST_MAX_ATTEMPTS {
                    std::thread::sleep(backoff.next_delay());
                    continue;
                }
                return Err(pre_send_connect_error());
            }
        };
        let write_result = (|| -> std::io::Result<()> {
            if let Some(proof) = proof {
                bounded.write_all(proof)?;
                bounded.write_all(b"\n")?;
            }
            bounded.write_all(&encoded)?;
            bounded.write_all(b"\n")
        })();
        if let Err(error) = write_result {
            if safe_read && attempt + 1 < REQUEST_MAX_ATTEMPTS && is_transient_io(&error) {
                std::thread::sleep(backoff.next_delay());
                continue;
            }
            return Err(ErrorCode::OutcomeUnknown);
        }
        let mut reader = BufReader::new(bounded);
        // No reply by the deadline is not a malformed one: the broker may still admit the request.
        // Its outcome is unknown, and the same request_id replays the receipt.
        match reader.fill_buf() {
            Ok([]) => {
                if safe_read && attempt + 1 < REQUEST_MAX_ATTEMPTS {
                    std::thread::sleep(backoff.next_delay());
                    continue;
                }
                return Err(ErrorCode::OutcomeUnknown);
            }
            Ok(_) => {}
            Err(error) => {
                if is_transient_io(&error) {
                    if safe_read && attempt + 1 < REQUEST_MAX_ATTEMPTS {
                        std::thread::sleep(backoff.next_delay());
                        continue;
                    }
                    return Err(ErrorCode::OutcomeUnknown);
                }
                return Err(ErrorCode::MalformedFrame);
            }
        }
        let bytes = match read_reply_line(&mut reader, crate::framing::MAX_FRAME_BYTES) {
            Ok(bytes) => bytes,
            Err(ErrorCode::OutcomeUnknown) if safe_read && attempt + 1 < REQUEST_MAX_ATTEMPTS => {
                std::thread::sleep(backoff.next_delay());
                continue;
            }
            Err(code) => return Err(code),
        };
        match serde_json::from_slice::<crate::unix::WireReply<R>>(&bytes).map_err(|_| {
            if proof.is_some() {
                ErrorCode::ApprovalChannelRequired
            } else {
                ErrorCode::MalformedFrame
            }
        })? {
            crate::unix::WireReply::Ok { result } => return Ok(result),
            crate::unix::WireReply::Error { code } => return Err(code),
        }
    }
    Err(ErrorCode::OutcomeUnknown)
}

pub(crate) fn confirm(
    pending: &NativePending,
    input: &mut impl BufRead,
    output: &mut impl Write,
    clock: &dyn Fn() -> Result<i64, ErrorCode>,
) -> Result<ApprovalChannelDecisionCall, ErrorCode> {
    use crate::acp::PermissionKind;
    let options: Vec<_> = pending
        .options
        .iter()
        .filter(|option| {
            matches!(
                option.kind,
                PermissionKind::AllowOnce | PermissionKind::RejectOnce
            )
        })
        .collect();
    writeln!(
        output,
        "native request {} for {} generation {} turn {}",
        serde_json::to_string(&pending.approval_id).map_err(failure)?,
        serde_json::to_string(&pending.binding.identity.session_id).map_err(failure)?,
        pending.binding.identity.generation,
        serde_json::to_string(&pending.turn_id).map_err(failure)?
    )
    .map_err(failure)?;
    writeln!(
        output,
        "{}",
        serde_json::to_string_pretty(&pending.raw).map_err(failure)?
    )
    .map_err(failure)?;
    for (index, option) in options.iter().enumerate() {
        writeln!(
            output,
            "{}: {:?} {}",
            index + 1,
            option.kind,
            serde_json::to_string(&option.name).map_err(failure)?
        )
        .map_err(failure)?;
    }
    writeln!(
        output,
        "{}: cancel request\nType: confirm {} <number>",
        options.len() + 1,
        pending.approval_id
    )
    .map_err(failure)?;
    output.flush().map_err(failure)?;
    let mut line = Vec::new();
    std::io::Read::take(input, 512)
        .read_until(b'\n', &mut line)
        .map_err(failure)?;
    if line.last() != Some(&b'\n') || line.len() >= 512 {
        return Err(ErrorCode::ApprovalChannelRequired);
    }
    let text = std::str::from_utf8(&line).map_err(failure)?;
    let fields: Vec<_> = text.split_whitespace().collect();
    if fields.len() != 3 || fields[0] != "confirm" || fields[1] != pending.approval_id {
        return Err(ErrorCode::ApprovalChannelRequired);
    }
    let selection = fields[2].parse::<usize>().map_err(failure)?;
    let (option_id, decision) = if selection == options.len() + 1 {
        ("@cancel".to_owned(), Decision::Deny)
    } else {
        let option = selection
            .checked_sub(1)
            .and_then(|i| options.get(i))
            .ok_or(ErrorCode::ApprovalChannelRequired)?;
        (
            option.option_id.clone(),
            if option.kind == PermissionKind::AllowOnce {
                Decision::AllowOnce
            } else {
                Decision::Deny
            },
        )
    };
    let now = clock()?;
    if pending.expires_at <= now {
        return Err(ErrorCode::DeadlineExpired);
    }
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).map_err(failure)?;
    Ok(ApprovalChannelDecisionCall {
        carrier: None,
        request: ControlRequest {
            version: 1,
            request_id: format!("approval-{}", hex::encode(nonce)),
            target: Some(Target::Turn {
                session_id: pending.binding.identity.session_id.clone(),
                generation: pending.binding.identity.generation,
                turn_id: pending.turn_id.clone(),
            }),
            action: Action::Approve(ApproveArgs {
                approval_id: pending.approval_id.clone(),
                operation_digest: pending.operation_digest.clone(),
                policy_revision: pending.policy_revision.to_string(),
                expires_at: pending.expires_at,
                option_id,
                decision,
            }),
            deadline: Some(pending.expires_at),
        },
        confirmation: ApprovalChannelConfirmation {
            approval_id: pending.approval_id.clone(),
            operation_digest: pending.operation_digest.clone(),
            confirmed_at: now,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    thread_local! {
        static ON_MISS: std::cell::Cell<Option<mpsc::Sender<std::os::unix::net::UnixListener>>> =
            const { std::cell::Cell::new(None) };
    }

    pub(super) fn publish_on_miss(socket: &std::path::Path) {
        if let Some(tx) = ON_MISS.take() {
            tx.send(crate::unix::bind_private_socket(socket).unwrap())
                .unwrap();
        }
    }

    // A panic in another thread cannot unwind a scoped join stuck in accept.
    fn join_watchdog() -> mpsc::Sender<()> {
        let name = std::thread::current().name().unwrap().to_owned();
        let (disarm, wait) = mpsc::channel();
        std::thread::spawn(move || {
            if let Err(mpsc::RecvTimeoutError::Timeout) = wait.recv_timeout(Duration::from_secs(30))
            {
                let _ = writeln!(
                    std::io::stderr(),
                    "executor test watchdog: {name} timed out waiting for a helper"
                );
                std::process::exit(101);
            }
        });
        disarm
    }

    // A broker still working past the client's deadline may yet admit the request.
    #[test]
    fn a_reply_that_misses_the_deadline_is_outcome_unknown_not_malformed() {
        let _watchdog = join_watchdog();
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let private = root.path().join("private");
        std::fs::create_dir(&private).unwrap();
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = private.join("lifecycle.sock");
        let listener = crate::unix::bind_private_socket(&socket).unwrap();
        let held = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            std::thread::sleep(Duration::from_secs(3));
            drop(stream);
        });
        let started = Instant::now();
        let result = exchange::<_, serde_json::Value>(
            &socket,
            None,
            &serde_json::json!({}),
            false,
            Duration::from_secs(2),
            wire::connect,
        );
        assert_eq!(result.unwrap_err(), ErrorCode::OutcomeUnknown);
        assert!(started.elapsed() < Duration::from_secs(3));
        held.join().unwrap();
    }
    #[test]
    fn role_client_uses_the_same_canonical_parent_as_the_bound_server() {
        let _watchdog = join_watchdog();
        use std::os::{fd::AsRawFd, unix::fs::PermissionsExt};
        let root = tempfile::tempdir().unwrap();
        let actual = root.path().join("private");
        std::fs::create_dir(&actual).unwrap();
        std::fs::set_permissions(&actual, std::fs::Permissions::from_mode(0o700)).unwrap();
        let alias = root.path().join("alias");
        std::os::unix::fs::symlink(&actual, &alias).unwrap();
        let socket = alias.join("role.sock");
        let listener = crate::unix::bind_private_socket(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let (result, connected) = std::thread::scope(|scope| {
            let server = scope.spawn(|| {
                let mut ready = libc::pollfd {
                    fd: listener.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                if unsafe { libc::poll(&mut ready, 1, 2000) } != 1 {
                    return false;
                }
                let (mut stream, _) = listener.accept().unwrap();
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut input = BufReader::new(stream.try_clone().unwrap());
                assert_eq!(
                    crate::unix::line(&mut input, 256).unwrap(),
                    b"synthetic-role-proof"
                );
                let _: serde_json::Value = serde_json::from_slice(
                    &crate::unix::line(&mut input, crate::framing::MAX_FRAME_BYTES).unwrap(),
                )
                .unwrap();
                stream
                    .write_all(b"{\"status\":\"error\",\"code\":\"attestation_unavailable\"}\n")
                    .unwrap();
                true
            });
            let result = request::<_, serde_json::Value>(
                &socket,
                b"synthetic-role-proof",
                &serde_json::json!({"request":"fixture"}),
            );
            (result, server.join().unwrap())
        });
        assert_eq!(
            result.unwrap_err(),
            ErrorCode::AttestationUnavailable,
            "role client rejected the server's validated canonical-parent alias before connecting"
        );
        assert!(
            connected,
            "role client did not reach the bound canonical endpoint"
        );
    }
    fn pending() -> NativePending {
        NativePending {
            approval_id: "ask".into(),
            admission_id: 1,
            request_id: crate::framing::RequestId::Number(8),
            binding: crate::lifecycle::NativeBinding {
                identity: crate::execution::ExecutionIdentity {
                    session_id: "session-1".into(),
                    generation: 2,
                    launch_nonce: "a".repeat(32),
                    policy_revision: 4,
                    protocol_version: 2,
                    build_version: "fixture".into(),
                },
                native_session_id: "native".into(),
                transport_epoch: "b".repeat(32),
                native_mode: "default".into(),
                native_model_id: "fake-model".into(),
                expires_at: 200,
            },
            turn_id: "turn".into(),
            tool_call_id: "tool".into(),
            operation_digest: "c".repeat(64),
            policy_revision: 4,
            expires_at: 180,
            options: vec![
                crate::acp::PermissionOption {
                    option_id: "once".into(),
                    kind: crate::acp::PermissionKind::AllowOnce,
                    name: "allow one operation".into(),
                },
                crate::acp::PermissionOption {
                    option_id: "always".into(),
                    kind: crate::acp::PermissionKind::AllowAlways,
                    name: "persistent not supported".into(),
                },
                crate::acp::PermissionOption {
                    option_id: "reject".into(),
                    kind: crate::acp::PermissionKind::RejectOnce,
                    name: "deny one operation".into(),
                },
            ],
            raw: serde_json::json!({"title":"synthetic request\u{1b}[2J"}),
            approval_required_provenance: crate::acp::ApprovalRequiredProvenance::Unproven,
        }
    }
    #[test]
    fn exact_typed_confirmation_selects_once_and_carries_current_binding() {
        let mut output = Vec::new();
        let request = pending();
        let call = confirm(
            &request,
            &mut std::io::Cursor::new(b"confirm ask 1\n"),
            &mut output,
            &|| Ok(100),
        )
        .unwrap();
        let Action::Approve(args) = &call.request.action else {
            panic!("approval expected")
        };
        assert_eq!(
            (args.option_id.as_str(), &args.decision),
            ("once", &Decision::AllowOnce)
        );
        assert_eq!(call.confirmation.confirmed_at, 100);
        assert_eq!(call.confirmation.operation_digest, request.operation_digest);
        assert_eq!(
            call.request.target,
            Some(Target::Turn {
                session_id: "session-1".into(),
                generation: 2,
                turn_id: "turn".into()
            })
        );
        assert!(call.request.validate().is_ok());
        assert!(
            !output.contains(&0x1b),
            "native request injected terminal control bytes"
        );
    }
    #[test]
    fn no_blanket_yes_stale_confirmation_or_persistent_permission() {
        for line in [
            b"yes\n".as_slice(),
            b"confirm other 1\n",
            b"confirm ask always\n",
            b"\n",
        ] {
            assert!(
                confirm(
                    &pending(),
                    &mut std::io::Cursor::new(line),
                    &mut Vec::new(),
                    &|| Ok(100)
                )
                .is_err(),
                "typed approval confirmation did not name the exact pending request"
            );
        }
        assert!(matches!(
            confirm(
                &pending(),
                &mut std::io::Cursor::new(b"confirm ask 1\n"),
                &mut Vec::new(),
                &|| Ok(181)
            ),
            Err(ErrorCode::DeadlineExpired)
        ));
        let denied = confirm(
            &pending(),
            &mut std::io::Cursor::new(b"confirm ask 3\n"),
            &mut Vec::new(),
            &|| Ok(100),
        )
        .unwrap();
        let Action::Approve(args) = denied.request.action else {
            panic!("decision expected")
        };
        assert_eq!(
            (args.option_id, args.decision),
            ("@cancel".into(), Decision::Deny)
        );
    }

    fn fake_control_reply(request_id: &str) -> ControlReply {
        ControlReply {
            request_id: request_id.into(),
            replayed: false,
            historical: false,
            receipt: crate::protocol::OperationReceipt {
                request_id: request_id.into(),
                target: Some(Target::Session {
                    session_id: "session-1".into(),
                }),
                authorization: crate::protocol::Authorization::Allowed {
                    policy_revision: "1".into(),
                },
                admission: crate::protocol::Admission::NotAdmitted,
                submission: crate::protocol::Submission::NotAttempted,
                observed_effect: crate::protocol::ObservedEffect::NotObserved,
            },
            dispatch: None,
            lead_address: None,
            initial_message_id: None,
            decision: None,
            pre_launch_failure: None,
            status: None,
            result: None,
            reconnect: None,
            turn_budget_refusal: None,
            list: None,
            events: None,
            handoff_receipt: None,
            choice: None,
        }
    }

    #[test]
    fn lifecycle_request_retries_safe_reads_with_backoff() {
        let _watchdog = join_watchdog();
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir_in("/tmp").unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = root.path().join("lifecycle.sock");
        let listener = crate::unix::bind_private_socket(&socket).unwrap();
        let call = crate::control::LifecycleCall {
            request: ControlRequest {
                version: 1,
                request_id: "safe-read".into(),
                deadline: None,
                target: Some(Target::Session {
                    session_id: "session-1".into(),
                }),
                action: Action::Status(crate::protocol::ReadArgs {
                    max_events: 1,
                    max_text_bytes: 1024,
                }),
            },
            caller_context: None,
        };
        // A failed dial consumes an attempt without reaching accept. Isolate the three wire exchanges.
        listener.set_nonblocking(true).unwrap();
        let (clients, servers): (Vec<_>, Vec<_>) = (0..3)
            .map(|_| {
                let client = std::os::unix::net::UnixStream::connect(&socket).unwrap();
                let (server, _) = listener.accept().unwrap();
                (client, server)
            })
            .unzip();
        let expected = serde_json::to_vec(&call).unwrap();
        let reply = std::thread::scope(|scope| {
            scope.spawn(move || {
                for (idx, mut stream) in servers.into_iter().enumerate() {
                    let deadline = Instant::now() + Duration::from_secs(2);
                    let mut io = crate::supervisor::DeadlineIo::new(&mut stream, deadline).unwrap();
                    let request = crate::unix::line(
                        &mut BufReader::new(&mut io),
                        crate::framing::MAX_FRAME_BYTES,
                    )
                    .unwrap_or_else(|err| panic!("safe read attempt {}: {err:?}", idx + 1));
                    assert_eq!(request, expected);
                    if idx == 2 {
                        let mut body = serde_json::to_vec(&crate::unix::WireReply::Ok {
                            result: fake_control_reply("safe-read"),
                        })
                        .unwrap();
                        body.push(b'\n');
                        io.write_all(&body).unwrap();
                    }
                }
            });
            let mut clients = clients.into_iter();
            lifecycle_request_via(&socket, &call, Duration::from_millis(500), move |_, _| {
                Ok(clients.next().expect("unexpected fourth safe-read attempt"))
            })
        })
        .unwrap();
        assert_eq!(reply.request_id, "safe-read");
    }

    #[test]
    fn lifecycle_request_never_replays_unconfirmed_side_effect() {
        let _watchdog = join_watchdog();
        use std::os::unix::fs::PermissionsExt;
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        let root = tempfile::tempdir_in("/tmp").unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = root.path().join("lifecycle.sock");
        let listener = crate::unix::bind_private_socket(&socket).unwrap();
        let call = crate::control::LifecycleCall {
            request: ControlRequest::dispatch("no-replay".into(), "brief".into()),
            caller_context: None,
        };
        let attempts = Arc::new(AtomicUsize::new(0));
        let server_attempts = Arc::clone(&attempts);
        let result = std::thread::scope(|scope| {
            scope.spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                server_attempts.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = std::io::Read::read(&mut stream, &mut buf);
                // Server read the request and closed without replying (simulating crash or timeout).
                drop(stream);
            });
            lifecycle_request_with_timeout(&socket, &call, Duration::from_millis(300))
        });
        assert_eq!(result.unwrap_err(), ErrorCode::OutcomeUnknown);
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "unconfirmed side-effecting request must never be replayed"
        );
    }

    #[test]
    fn lifecycle_request_retries_transient_connect_failure_before_send() {
        let _watchdog = join_watchdog();
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir_in("/tmp").unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = root.path().join("lifecycle.sock");
        let call = crate::control::LifecycleCall {
            request: ControlRequest::dispatch("connect-retry".into(), "brief".into()),
            caller_context: None,
        };
        use std::os::fd::AsRawFd;
        let (tx, rx) = mpsc::channel();
        ON_MISS.set(Some(tx));
        let reply = std::thread::scope(|scope| {
            scope.spawn(move || {
                let listener = rx
                    .recv_timeout(Duration::from_secs(2))
                    .expect("first socket miss");
                listener.set_nonblocking(true).unwrap();
                let mut ready = libc::pollfd {
                    fd: listener.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                assert_eq!(
                    unsafe { libc::poll(&mut ready, 1, 2000) },
                    1,
                    "retry never connected"
                );
                let (mut stream, _) = listener.accept().unwrap();
                stream.set_nonblocking(false).unwrap();
                let mut frame = String::new();
                BufReader::new(&stream).read_line(&mut frame).unwrap();
                assert!(frame.ends_with('\n'));
                let mut body = serde_json::to_vec(&crate::unix::WireReply::Ok {
                    result: fake_control_reply("connect-retry"),
                })
                .unwrap();
                body.push(b'\n');
                stream.write_all(&body).unwrap();
            });
            lifecycle_request_with_timeout(&socket, &call, Duration::from_secs(2))
        })
        .unwrap();
        assert_eq!(reply.request_id, "connect-retry");
    }

    #[test]
    fn lifecycle_request_survives_slow_contended_dispatch_past_two_seconds() {
        let _watchdog = join_watchdog();
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir_in("/tmp").unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = root.path().join("lifecycle.sock");
        let listener = crate::unix::bind_private_socket(&socket).unwrap();
        let call = crate::control::LifecycleCall {
            request: ControlRequest::dispatch("contended-slow".into(), "brief".into()),
            caller_context: None,
        };
        let reply = std::thread::scope(|scope| {
            scope.spawn(|| {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let _ = std::io::Read::read(&mut stream, &mut buf);
                std::thread::sleep(Duration::from_millis(2_500));
                let mut body = serde_json::to_vec(&crate::unix::WireReply::Ok {
                    result: fake_control_reply("contended-slow"),
                })
                .unwrap();
                body.push(b'\n');
                stream.write_all(&body).unwrap();
            });
            lifecycle_request(&socket, &call)
        })
        .unwrap();
        assert_eq!(reply.request_id, "contended-slow");
    }

    #[test]
    fn lifecycle_request_truncated_reply_is_outcome_unknown_without_replay() {
        let _watchdog = join_watchdog();
        use std::os::unix::fs::PermissionsExt;
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        let root = tempfile::tempdir_in("/tmp").unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = root.path().join("lifecycle.sock");
        let listener = crate::unix::bind_private_socket(&socket).unwrap();
        let call = crate::control::LifecycleCall {
            request: ControlRequest::dispatch("truncated-reply".into(), "brief".into()),
            caller_context: None,
        };
        let attempts = Arc::new(AtomicUsize::new(0));
        let server_attempts = Arc::clone(&attempts);
        let result = std::thread::scope(|scope| {
            scope.spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                server_attempts.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = std::io::Read::read(&mut stream, &mut buf);
                stream.write_all(b"{\"status\":\"ok\"").unwrap();
                drop(stream);
            });
            lifecycle_request_with_timeout(&socket, &call, Duration::from_millis(300))
        });
        assert_eq!(result.unwrap_err(), ErrorCode::OutcomeUnknown);
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn proof_request_lost_reply_is_outcome_unknown_without_replay() {
        let _watchdog = join_watchdog();
        use std::os::unix::fs::PermissionsExt;
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        let root = tempfile::tempdir_in("/tmp").unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = root.path().join("approval.sock");
        let listener = crate::unix::bind_private_socket(&socket).unwrap();
        let call = crate::control::LifecycleCall {
            request: ControlRequest::dispatch("proof-lost".into(), "brief".into()),
            caller_context: None,
        };
        let attempts = Arc::new(AtomicUsize::new(0));
        let server_attempts = Arc::clone(&attempts);
        let result = std::thread::scope(|scope| {
            scope.spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                server_attempts.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = std::io::Read::read(&mut stream, &mut buf);
                drop(stream);
            });
            request::<_, ControlReply>(&socket, b"proof-token", &call)
        });
        assert_eq!(result.unwrap_err(), ErrorCode::OutcomeUnknown);
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn lifecycle_request_does_not_retry_path_policy_refusal() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir_in("/tmp").unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = root.path().join("not-a-socket");
        std::fs::write(&socket, b"plain-file").unwrap();
        let call = crate::control::LifecycleCall {
            request: ControlRequest::dispatch("policy-refusal".into(), "brief".into()),
            caller_context: None,
        };
        let started = Instant::now();
        let result = lifecycle_request_with_timeout(&socket, &call, Duration::from_millis(500));
        assert_eq!(result.unwrap_err(), ErrorCode::InvalidConfiguration);
        assert!(
            started.elapsed() < Duration::from_millis(40),
            "path-policy refusal should fail immediately without backoff"
        );
    }

    #[test]
    fn lifecycle_request_exhausted_connect_returns_socket_unavailable() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir_in("/tmp").unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = root.path().join("missing.sock");
        let call = crate::control::LifecycleCall {
            request: ControlRequest::dispatch("never-bound".into(), "brief".into()),
            caller_context: None,
        };
        let result = lifecycle_request_with_timeout(&socket, &call, Duration::from_millis(200));
        assert_eq!(result.unwrap_err(), ErrorCode::SocketUnavailable);
    }
}
