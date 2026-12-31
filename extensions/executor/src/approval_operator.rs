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
    let Some(pending) = Recovery::new(Local, TOTAL, None).exchange::<_, Option<NativePending>>(
        &configuration.paths.approval_socket,
        Some(&proof),
        &query,
        Mode::Read,
    )?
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
    let reply: ControlReply = Recovery::new(Local, TOTAL, Some(confirmation_end(&call)?))
        .exchange(
            &configuration.paths.approval_socket,
            Some(&proof),
            &call,
            Mode::Once,
        )
        .inspect_err(|code| {
            if *code == ErrorCode::OutcomeUnknown {
                eprintln!(
                    "Native decision unconfirmed for request_id={:?}. Do not repeat it.",
                    call.request.request_id
                );
            }
        })?;
    if !matches!(
        reply.receipt.authorization,
        crate::protocol::Authorization::Allowed { .. }
    ) {
        return Err(ErrorCode::ApprovalChannelRequired);
    }
    println!("native decision recorded; response effect is not yet confirmed");
    Ok(())
}

const ATTEMPT: Duration = Duration::from_secs(10);
const TOTAL: Duration = Duration::from_millis(30_150);
const READ_LIMIT: usize = 3;

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Once,
    Read,
    Reconcile,
}

trait Driver {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn connect(
        &mut self,
        socket: &std::path::Path,
        end: Instant,
    ) -> Result<std::os::unix::net::UnixStream, wire::FailureReason> {
        wire::connect(socket, end)
    }

    fn peer_uid(&self, stream: &std::os::unix::net::UnixStream) -> Result<u32, ErrorCode> {
        Ok(crate::unix::peer(stream)?.uid)
    }

    fn delay(&self, backoff: &mut xmsg::backoff::Backoff) -> Duration {
        backoff.delay()
    }

    fn pause(&mut self, delay: Duration) -> bool {
        // An interrupted wait ends the foreground call.
        let ms = delay.as_nanos().div_ceil(1_000_000) as i32;
        unsafe { libc::poll(std::ptr::null_mut(), 0, ms) == 0 }
    }
}

struct Local;
impl Driver for Local {}

struct Recovery<D> {
    driver: D,
    end: Instant,
    expiry: Option<Instant>,
    backoff: xmsg::backoff::Backoff,
    retry: bool,
    lost_write: bool,
}

impl<D: Driver> Recovery<D> {
    fn new(driver: D, budget: Duration, expiry: Option<Instant>) -> Self {
        let end = driver.now() + budget.min(TOTAL);
        Self {
            driver,
            end: expiry.map_or(end, |at| at.min(end)),
            expiry,
            backoff: xmsg::backoff::Backoff::new(Duration::from_millis(50), Duration::from_secs(1)),
            retry: false,
            lost_write: false,
        }
    }
}

fn confirmation_end(call: &ApprovalChannelDecisionCall) -> Result<Instant, ErrorCode> {
    // Confirmation ages 0 through 30 inclusive are valid at the broker.
    let end = call.confirmation.confirmed_at.saturating_add(31);
    expires_at(call.request.deadline.unwrap_or(end).min(end))
}

fn expires_at(seconds: i64) -> Result<Instant, ErrorCode> {
    let now = Instant::now();
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| ErrorCode::DeadlineExpired)?;
    let left = Duration::from_secs(seconds.try_into().map_err(|_| ErrorCode::DeadlineExpired)?)
        .checked_sub(unix)
        .ok_or(ErrorCode::DeadlineExpired)?;
    Ok(now + left.min(TOTAL))
}

pub(crate) fn request<B: serde::Serialize, R: serde::de::DeserializeOwned>(
    socket: &std::path::Path,
    proof: &[u8],
    body: &B,
) -> Result<R, ErrorCode> {
    Recovery::new(Local, TOTAL, None).exchange(socket, Some(proof), body, Mode::Once)
}

pub(crate) fn lifecycle_request(
    socket: &std::path::Path,
    call: &crate::control::LifecycleCall,
) -> Result<ControlReply, ErrorCode> {
    lifecycle_request_with_timeout(socket, call, TOTAL)
}

pub(crate) fn lifecycle_request_with_timeout(
    socket: &std::path::Path,
    call: &crate::control::LifecycleCall,
    timeout: Duration,
) -> Result<ControlReply, ErrorCode> {
    let mut expiry = call.request.deadline;
    if let Action::Approve(args) = &call.request.action {
        expiry = Some(expiry.unwrap_or(i64::MAX).min(args.expires_at));
    }
    Recovery::new(Local, timeout, expiry.map(expires_at).transpose()?).lifecycle(socket, call)
}

fn recovery_lookup(
    call: &crate::control::LifecycleCall,
) -> Result<crate::control::LifecycleCall, ErrorCode> {
    use crate::protocol::{LookupArgs, SpawnLookup};
    let original = &call.request;
    let spawn = match (&original.target, &original.action) {
        (Some(Target::Team { team_id }), Action::Dispatch(args)) => {
            args.requested.initial_message.as_ref().and_then(|id| {
                let binding = SpawnLookup {
                    team_id: team_id.clone(),
                    brief: args.brief.clone(),
                    initial_message_id: id.clone(),
                };
                (binding.dispatch(&original.request_id) == *original).then_some(binding)
            })
        }
        _ => None,
    };
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).map_err(|_| ErrorCode::OutcomeUnknown)?;
    Ok(crate::control::LifecycleCall {
        request: ControlRequest {
            version: original.version,
            request_id: format!("lookup-{}", hex::encode(nonce)),
            deadline: original.deadline,
            target: None,
            action: Action::Lookup(LookupArgs {
                request_id: original.request_id.clone(),
                spawn,
            }),
        },
        caller_context: call.caller_context.clone(),
    })
}

pub(crate) fn is_safe_read(action: &crate::protocol::Action) -> bool {
    matches!(
        action,
        crate::protocol::Action::Status(_)
            | crate::protocol::Action::Result(_)
            | crate::protocol::Action::List(_)
            | crate::protocol::Action::Events(_)
            | crate::protocol::Action::Choice(_)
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

impl<D: Driver> Recovery<D> {
    fn lifecycle(
        &mut self,
        socket: &std::path::Path,
        call: &crate::control::LifecycleCall,
    ) -> Result<ControlReply, ErrorCode> {
        if is_safe_read(&call.request.action) {
            return self.exchange(socket, None, call, Mode::Read);
        }
        let result = self.exchange(socket, None, call, Mode::Once);
        if !self.lost_write {
            return result;
        }
        let lookup = recovery_lookup(call)?;
        let recovered: ControlReply = self
            .exchange(socket, None, &lookup, Mode::Reconcile)
            .map_err(|_| ErrorCode::OutcomeUnknown)?;
        if !recovered.replayed
            || !recovered.historical
            || recovered.request_id != call.request.request_id
            || recovered.receipt.request_id != call.request.request_id
        {
            return Err(ErrorCode::OutcomeUnknown);
        }
        Ok(recovered)
    }

    fn exchange<B: serde::Serialize, R: serde::de::DeserializeOwned>(
        &mut self,
        socket: &std::path::Path,
        proof: Option<&[u8]>,
        body: &B,
        mode: Mode,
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
        let mut written = 0;
        loop {
            let remaining = self.end.saturating_duration_since(self.driver.now());
            let cancelled = self.retry && !remaining.is_zero() && {
                let delay = self.driver.delay(&mut self.backoff).min(remaining);
                !self.driver.pause(delay)
            };
            if cancelled || self.driver.now() >= self.end {
                return Err(if written != 0 {
                    ErrorCode::OutcomeUnknown
                } else if self.expiry.is_some_and(|at| self.driver.now() >= at) {
                    ErrorCode::DeadlineExpired
                } else if proof.is_some() {
                    ErrorCode::ApprovalChannelRequired
                } else {
                    ErrorCode::SocketUnavailable
                });
            }
            self.retry = true;
            let expires = self.end.min(self.driver.now() + ATTEMPT);
            match check_socket_policy_or_missing(&socket, uid) {
                Ok(()) => {}
                Err(ErrorCode::SocketUnavailable) => {
                    #[cfg(test)]
                    tests::publish_on_miss(&socket);
                    continue;
                }
                Err(code) => return Err(code),
            }
            if self.driver.now() >= expires {
                continue;
            }
            let mut stream = match self.driver.connect(&socket, expires) {
                Ok(stream) => stream,
                Err(
                    wire::FailureReason::Endpoint
                    | wire::FailureReason::Deadline
                    | wire::FailureReason::Busy
                    | wire::FailureReason::DeadPeer,
                ) => continue,
                Err(wire::FailureReason::PeerUid) => return Err(ErrorCode::PeerUid),
                Err(_) => return Err(ErrorCode::InvalidConfiguration),
            };
            if self.driver.peer_uid(&stream)? != uid {
                return Err(ErrorCode::PeerUid);
            }
            let Ok(mut bounded) = crate::supervisor::DeadlineIo::new(&mut stream, expires) else {
                continue;
            };
            if self.driver.now() >= expires {
                continue;
            }
            written += 1;
            match frame::<R>(&mut bounded, proof, &encoded) {
                Ok(crate::unix::WireReply::Ok { result }) => return Ok(result),
                Ok(crate::unix::WireReply::Error {
                    code: ErrorCode::NotFound,
                }) if mode == Mode::Reconcile && written < READ_LIMIT => continue,
                Ok(crate::unix::WireReply::Error { code }) => return Err(code),
                Err(ErrorCode::OutcomeUnknown) if mode != Mode::Once && written < READ_LIMIT => {
                    continue
                }
                Err(code) => {
                    self.lost_write = code == ErrorCode::OutcomeUnknown;
                    return Err(code);
                }
            }
        }
    }
}

fn frame<R: serde::de::DeserializeOwned>(
    io: &mut (impl std::io::Read + Write),
    proof: Option<&[u8]>,
    encoded: &[u8],
) -> Result<crate::unix::WireReply<R>, ErrorCode> {
    let mut send = || -> std::io::Result<()> {
        if let Some(proof) = proof {
            io.write_all(proof)?;
            io.write_all(b"\n")?;
        }
        io.write_all(encoded)?;
        io.write_all(b"\n")
    };
    send().map_err(|_| ErrorCode::OutcomeUnknown)?;
    let bytes = read_reply_line(&mut BufReader::new(io), crate::framing::MAX_FRAME_BYTES)?;
    serde_json::from_slice(&bytes).map_err(|_| {
        if proof.is_some() {
            ErrorCode::ApprovalChannelRequired
        } else {
            ErrorCode::MalformedFrame
        }
    })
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
        let result = Recovery::new(Local, Duration::from_secs(2), None)
            .exchange::<_, serde_json::Value>(&socket, None, &serde_json::json!({}), Mode::Once);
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

    struct Script {
        now: Instant,
        streams: std::vec::IntoIter<std::os::unix::net::UnixStream>,
        misses: usize,
        dials: usize,
        waits: Vec<Duration>,
        cancel: bool,
        foreign_uid: bool,
        delay_connect: bool,
    }

    impl Script {
        fn new(streams: Vec<std::os::unix::net::UnixStream>) -> Self {
            Self {
                now: Instant::now(),
                streams: streams.into_iter(),
                misses: 0,
                dials: 0,
                waits: vec![],
                cancel: false,
                foreign_uid: false,
                delay_connect: false,
            }
        }
    }

    impl Driver for Script {
        fn now(&self) -> Instant {
            self.now
        }
        fn peer_uid(&self, stream: &std::os::unix::net::UnixStream) -> Result<u32, ErrorCode> {
            let uid = Local.peer_uid(stream)?;
            Ok(if self.foreign_uid { uid ^ 1 } else { uid })
        }
        fn delay(&self, backoff: &mut xmsg::backoff::Backoff) -> Duration {
            let cap = Duration::from_millis((50u64 << self.waits.len().min(5)).min(1000));
            assert!((cap / 2..=cap).contains(&backoff.delay()));
            cap / 2
        }
        fn pause(&mut self, delay: Duration) -> bool {
            self.waits.push(delay);
            self.now += delay;
            !self.cancel
        }
        fn connect(
            &mut self,
            _: &std::path::Path,
            end: Instant,
        ) -> Result<std::os::unix::net::UnixStream, wire::FailureReason> {
            assert!(self.now < end);
            self.dials += 1;
            if std::mem::take(&mut self.delay_connect) {
                self.now = end;
            }
            if self.misses > 0 {
                self.misses -= 1;
                return Err(wire::FailureReason::Deadline);
            }
            self.streams.next().ok_or(wire::FailureReason::Endpoint)
        }
    }

    fn scripted(
        responses: Vec<Vec<u8>>,
    ) -> (
        tempfile::TempDir,
        std::path::PathBuf,
        Script,
        Vec<std::os::unix::net::UnixStream>,
    ) {
        use std::os::unix::{fs::PermissionsExt, net::UnixStream};
        let root = tempfile::tempdir_in("/tmp").unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = root.path().join("broker.sock");
        let listener = crate::unix::bind_private_socket(&socket).unwrap();
        let (clients, servers) = responses
            .into_iter()
            .map(|response| {
                let client = UnixStream::connect(&socket).unwrap();
                let (mut server, _) = listener.accept().unwrap();
                server.write_all(&response).unwrap();
                crate::half_close::after_peer_close(&server);
                (client, server)
            })
            .unzip();
        (root, socket, Script::new(clients), servers)
    }

    fn dispatch() -> crate::control::LifecycleCall {
        crate::control::LifecycleCall {
            request: ControlRequest::dispatch("original".into(), "brief".into()),
            caller_context: None,
        }
    }

    fn received(mut stream: std::os::unix::net::UnixStream) -> Vec<u8> {
        use std::io::Read;
        let mut bytes = Vec::new();
        stream.set_nonblocking(true).unwrap();
        // A child another test is starting can hold a copy of the peer until it execs.
        let until = Instant::now() + Duration::from_secs(10);
        while let Err(error) = stream.read_to_end(&mut bytes) {
            assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
            assert!(Instant::now() < until, "the peer never closed");
            std::thread::sleep(Duration::from_millis(1));
        }
        bytes
    }

    #[test]
    fn recovery_preserves_spawn_binding_and_caller_context() {
        let spawn = crate::protocol::SpawnLookup {
            team_id: "team".into(),
            brief: "brief".into(),
            initial_message_id: "initial".into(),
        };
        let mut call = dispatch();
        call.request = spawn.dispatch("original");
        call.caller_context = Some(wire::CallerContext::Codex {
            session_id: "00000000-0000-4000-8000-000000000001".into(),
            thread_id: "00000000-0000-4000-8000-000000000002".into(),
            turn_id: Some("turn".into()),
        });
        let lookup = recovery_lookup(&call).unwrap();
        assert_eq!(lookup.caller_context, call.caller_context);
        assert!(lookup.request.target.is_none());
        assert!(
            matches!(lookup.request.action, Action::Lookup(args) if args.request_id=="original" && args.spawn.as_ref()==Some(&spawn))
        );
    }

    #[test]
    fn recovery_rejects_wrong_receipts_and_denial() {
        for fault in 0..4 {
            let mut reply = fake_control_reply("original");
            reply.historical = true;
            reply.replayed = true;
            match fault {
                0 => reply.request_id = "foreign".into(),
                1 => reply.receipt.request_id = "foreign".into(),
                2 => reply.historical = false,
                _ => {}
            }
            let response = if fault == 3 {
                crate::unix::WireReply::Error {
                    code: ErrorCode::GrantDenied,
                }
            } else {
                crate::unix::WireReply::Ok { result: reply }
            };
            let mut bytes = serde_json::to_vec(&response).unwrap();
            bytes.push(b'\n');
            let (_dir, socket, driver, servers) = scripted(vec![vec![], bytes]);
            let mut retry = Recovery::new(driver, TOTAL, None);
            assert_eq!(
                retry.lifecycle(&socket, &dispatch()).unwrap_err(),
                ErrorCode::OutcomeUnknown
            );
            assert_eq!(retry.driver.dials, 2);
            let mut frames = servers.into_iter().map(|s| {
                serde_json::from_slice::<crate::control::LifecycleCall>(&received(s)).unwrap()
            });
            assert_eq!(frames.next().unwrap().request, dispatch().request);
            assert!(
                matches!(frames.next().unwrap().request.action,Action::Lookup(a) if a.request_id=="original")
            );
        }
    }

    #[test]
    fn recovery_exhaustion_keeps_the_write_boundary() {
        let (_dir, socket, driver, servers) = scripted(vec![vec![], vec![], vec![]]);
        let mut retry = Recovery::new(driver, TOTAL, None);
        let mut read = dispatch();
        read.request.action = Action::Lookup(crate::protocol::LookupArgs {
            request_id: "prior".into(),
            spawn: None,
        });
        assert_eq!(
            retry.lifecycle(&socket, &read).unwrap_err(),
            ErrorCode::OutcomeUnknown
        );
        assert_eq!(retry.driver.dials, 3);
        assert_eq!(retry.driver.waits.len(), 2);
        assert!(retry.driver.now() < retry.end);
        for server in servers {
            assert_eq!(
                serde_json::from_slice::<crate::control::LifecycleCall>(&received(server))
                    .unwrap()
                    .request,
                read.request
            );
        }

        for sent in [false, true] {
            let (_dir, socket, driver, servers) =
                scripted(if sent { vec![vec![]] } else { vec![] });
            let mut retry = Recovery::new(driver, TOTAL, None);
            let error = retry.lifecycle(&socket, &dispatch()).unwrap_err();
            assert_eq!(
                error,
                if sent {
                    ErrorCode::OutcomeUnknown
                } else {
                    ErrorCode::SocketUnavailable
                }
            );
            assert_eq!(retry.driver.now(), retry.end);
            assert!(retry.driver.dials > 3);
            assert!(retry
                .driver
                .waits
                .iter()
                .all(|d| !d.is_zero() && *d <= Duration::from_secs(1)));
            for server in servers {
                assert_eq!(
                    serde_json::from_slice::<crate::control::LifecycleCall>(&received(server))
                        .unwrap()
                        .request,
                    dispatch().request
                );
            }
        }
    }

    #[test]
    fn recovery_cancellation_expiry_and_peer_refusal_stop_before_write() {
        for fault in 0..4 {
            let (_dir, socket, mut driver, servers) = scripted(vec![vec![]]);
            let now = crate::runtime_process::unix_now().unwrap();
            let mut pending = pending();
            pending.expires_at = now + 60;
            let call = confirm(
                &pending,
                &mut std::io::Cursor::new(b"confirm ask 1\n"),
                &mut Vec::new(),
                &|| Ok(now - 15),
            )
            .unwrap();
            let expiry = confirmation_end(&call).unwrap();
            assert!(expiry < driver.now() + Duration::from_secs(17));
            driver.now = expiry - Duration::from_millis(10);
            let expected = match fault {
                0 => {
                    driver.misses = 1;
                    driver.cancel = true;
                    ErrorCode::ApprovalChannelRequired
                }
                1 => {
                    driver.misses = 1;
                    ErrorCode::DeadlineExpired
                }
                2 => {
                    driver.delay_connect = true;
                    ErrorCode::DeadlineExpired
                }
                _ => {
                    driver.foreign_uid = true;
                    ErrorCode::PeerUid
                }
            };
            let mut retry =
                Recovery::new(driver, TOTAL, (fault == 1 || fault == 2).then_some(expiry));
            assert_eq!(
                retry
                    .exchange::<_, ControlReply>(&socket, Some(b"proof"), &call, Mode::Once)
                    .unwrap_err(),
                expected
            );
            assert_eq!(retry.driver.dials, 1);
            assert_eq!(retry.driver.waits.len(), usize::from(fault < 2));
            assert!(retry.driver.now() <= retry.end);
            drop(retry);
            assert!(received(servers.into_iter().next().unwrap()).is_empty());
        }
    }

    #[test]
    fn recovery_expired_connect_leaves_all_reads_available() {
        let (_dir, socket, mut driver, servers) = scripted(vec![
            vec![],
            vec![],
            b"{\"status\":\"ok\",\"result\":null}\n".to_vec(),
        ]);
        driver.delay_connect = true;
        driver.misses = 1;
        let start = driver.now();
        let mut retry = Recovery::new(driver, TOTAL, None);
        let query = ApprovalChannelPendingQuery {
            review_ref: None,
            operation: ApprovalChannelQueryKind::Pending,
            session_id: "s".into(),
            generation: 1,
        };
        assert!(retry
            .exchange::<_, Option<NativePending>>(&socket, Some(b"proof"), &query, Mode::Read)
            .unwrap()
            .is_none());
        assert_eq!(retry.driver.dials, 4);
        assert!(retry.driver.now() >= start + ATTEMPT && retry.driver.now() < retry.end);
        for s in servers {
            assert!(received(s).starts_with(b"proof\n"));
        }
    }
    #[test]
    fn partial_proof_request_never_reconnects() {
        let (_dir, socket, _, _) = scripted(vec![]);
        let (stream, server) = std::os::unix::net::UnixStream::pair().unwrap();
        let size: libc::c_int = 4096;
        for (fd, opt) in [
            (stream.as_raw_fd(), libc::SO_SNDBUF),
            (server.as_raw_fd(), libc::SO_RCVBUF),
        ] {
            assert_eq!(
                unsafe {
                    libc::setsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        opt,
                        (&size as *const libc::c_int).cast(),
                        std::mem::size_of_val(&size) as _,
                    )
                },
                0
            );
        }
        let body = "a".repeat(crate::framing::MAX_FRAME_BYTES / 2);
        let mut retry = Recovery::new(Script::new(vec![stream]), Duration::from_secs(2), None);
        let result = retry.exchange::<_, ControlReply>(&socket, Some(b"proof"), &body, Mode::Once);
        assert_eq!(result.unwrap_err(), ErrorCode::OutcomeUnknown);
        assert_eq!(retry.driver.dials, 1);
        assert!(retry.driver.waits.is_empty());
        let bytes = received(server);
        assert!(bytes.starts_with(b"proof\n\"a") && bytes.len() < body.len());
    }
    #[test]
    fn lifecycle_request_retries_safe_reads_with_backoff() {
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
        let mut bytes = serde_json::to_vec(&crate::unix::WireReply::Ok {
            result: fake_control_reply("safe-read"),
        })
        .unwrap();
        bytes.push(b'\n');
        let (_dir, socket, mut driver, servers) = scripted(vec![vec![], vec![], bytes]);
        driver.misses = 1;
        let mut retry = Recovery::new(driver, Duration::from_millis(500), None);
        let reply = retry
            .lifecycle(&socket, &call)
            .expect("mixed-loss recovery");
        assert_eq!(reply.request_id, "safe-read");
        assert_eq!(retry.driver.dials, 4);
        assert_eq!(retry.driver.waits, [25, 50, 100].map(Duration::from_millis));
        assert!(retry.driver.now() < retry.end);
        let mut expected = serde_json::to_vec(&call).unwrap();
        expected.push(b'\n');
        for server in servers {
            assert_eq!(received(server), expected);
        }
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
        let mut retry = Recovery::new(Script::new(vec![]), TOTAL, None);
        assert_eq!(
            retry.lifecycle(&socket, &call).unwrap_err(),
            ErrorCode::InvalidConfiguration
        );
        assert_eq!(retry.driver.dials, 0);
        assert!(retry.driver.waits.is_empty());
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
