use crate::{
    control::{ControlService, DaemonAttributionConfig, ErrorCode},
    runtime_config::RuntimeConfig,
};
use std::{
    ffi::OsString,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

#[derive(Debug, PartialEq, Eq)]
enum Invocation {
    Call(PathBuf),
    Serve(PathBuf),
    Check(PathBuf),
    Runtime {
        fd: i32,
        max_wall_ms: u64,
    },
    ContentMcp(PathBuf),
    TerminalExec(PathBuf),
    ApprovalChannel {
        config: PathBuf,
        session: String,
        generation: u64,
    },
    OwnerDisable {
        config: PathBuf,
        revision: u64,
    },
    SetRoleHolder {
        config: PathBuf,
        revision: u64,
        role: String,
        session_address: String,
    },
    ExistingPaneStatus {
        config: PathBuf,
        session_id: Option<String>,
    },
    ExistingPaneSetAll {
        config: PathBuf,
        enabled: bool,
    },
    ExistingPaneSetSession {
        config: PathBuf,
        session_id: String,
        mode: crate::existing_pane::OverrideMode,
    },
    ExistingPaneStop {
        config: PathBuf,
        session_id: String,
        request_id: String,
        confirmation: Option<crate::existing_pane::StopConfirmationInput>,
    },
    ExistingPaneStopLookup {
        config: PathBuf,
        request_id: String,
    },
    Version,
}
fn parse(arguments: impl IntoIterator<Item = OsString>) -> Result<Invocation, ErrorCode> {
    let args: Vec<OsString> = arguments.into_iter().collect();
    if args.len() == 1 && args[0] == "--version" {
        return Ok(Invocation::Version);
    }
    if args.len() == 3 && args[0] == "call" && args[1] == "--config" {
        let file = PathBuf::from(&args[2]);
        if !file.is_absolute() {
            return Err(ErrorCode::MalformedFrame);
        }
        return Ok(Invocation::Call(file));
    }
    if args.len() >= 4 && args[0] == "existing-pane" && args[1] == "--config" {
        let config = PathBuf::from(&args[2]);
        if !config.is_absolute() {
            return Err(ErrorCode::InvalidConfiguration);
        }
        match args[3].to_str() {
            Some("status") if args.len() == 4 => {
                return Ok(Invocation::ExistingPaneStatus {
                    config,
                    session_id: None,
                });
            }
            Some("status") if args.len() == 6 && args[4] == "--session" => {
                let sid = args[5]
                    .to_str()
                    .ok_or(ErrorCode::MalformedFrame)?
                    .to_owned();
                return Ok(Invocation::ExistingPaneStatus {
                    config,
                    session_id: Some(sid),
                });
            }
            Some("set-all") if args.len() == 5 => {
                let enabled = match args[4].to_str() {
                    Some("on") => true,
                    Some("off") => false,
                    _ => return Err(ErrorCode::MalformedFrame),
                };
                return Ok(Invocation::ExistingPaneSetAll { config, enabled });
            }
            Some("set-session") if args.len() == 6 => {
                let session_id = args[4]
                    .to_str()
                    .ok_or(ErrorCode::MalformedFrame)?
                    .to_owned();
                let mode = match args[5].to_str() {
                    Some("on") => crate::existing_pane::OverrideMode::On,
                    Some("off") => crate::existing_pane::OverrideMode::Off,
                    Some("unset") => crate::existing_pane::OverrideMode::Unset,
                    _ => return Err(ErrorCode::MalformedFrame),
                };
                return Ok(Invocation::ExistingPaneSetSession {
                    config,
                    session_id,
                    mode,
                });
            }
            Some("stop") if args.len() >= 5 => {
                let mut session_id: Option<String> = None;
                let mut request_id: Option<String> = None;
                let mut token: Option<String> = None;
                let mut pid: Option<u32> = None;
                let mut start_time: Option<String> = None;
                let mut expires_at: Option<i64> = None;
                let mut i = 4usize;
                while i < args.len() {
                    let key = args[i].to_str().ok_or(ErrorCode::MalformedFrame)?;
                    let val = args
                        .get(i + 1)
                        .and_then(|v| v.to_str())
                        .ok_or(ErrorCode::MalformedFrame)?;
                    match key {
                        "--session" => session_id = Some(val.to_owned()),
                        "--request-id" => request_id = Some(val.to_owned()),
                        "--confirm-token" => token = Some(val.to_owned()),
                        "--confirm-pid" => {
                            pid = Some(val.parse().map_err(|_| ErrorCode::MalformedFrame)?)
                        }
                        "--confirm-start" => start_time = Some(val.to_owned()),
                        "--confirm-expires" => {
                            expires_at = Some(val.parse().map_err(|_| ErrorCode::MalformedFrame)?)
                        }
                        _ => return Err(ErrorCode::MalformedFrame),
                    }
                    i += 2;
                }
                let session_id = session_id.ok_or(ErrorCode::MalformedFrame)?;
                let request_id = match request_id {
                    Some(id) => id,
                    None => {
                        let mut nonce = [0u8; 16];
                        getrandom::fill(&mut nonce).map_err(|_| ErrorCode::Storage)?;
                        hex::encode(nonce)
                    }
                };
                let confirmation = match (token, pid, start_time, expires_at) {
                    (None, None, None, None) => None,
                    (Some(token), Some(pid), Some(start_time), Some(expires_at)) => {
                        Some(crate::existing_pane::StopConfirmationInput {
                            pid,
                            start_time,
                            expires_at,
                            token,
                        })
                    }
                    _ => return Err(ErrorCode::MalformedFrame),
                };
                return Ok(Invocation::ExistingPaneStop {
                    config,
                    session_id,
                    request_id,
                    confirmation,
                });
            }
            Some("stop-status") if args.len() == 6 && args[4] == "--request-id" => {
                let request_id = args[5]
                    .to_str()
                    .ok_or(ErrorCode::MalformedFrame)?
                    .to_owned();
                return Ok(Invocation::ExistingPaneStopLookup { config, request_id });
            }
            _ => return Err(ErrorCode::InvalidConfiguration),
        }
    }
    if args.len() == 5
        && args[0] == "owner-disable"
        && args[1] == "--config"
        && args[3] == "--expected-revision"
    {
        let config = PathBuf::from(&args[2]);
        let revision = args[4]
            .to_str()
            .and_then(|r| r.parse::<u64>().ok())
            .filter(|r| *r > 0)
            .ok_or(ErrorCode::MalformedFrame)?;
        if !config.is_absolute() {
            return Err(ErrorCode::MalformedFrame);
        }
        return Ok(Invocation::OwnerDisable { config, revision });
    }
    if args.len() == 9
        && args[0] == "set-role-holder"
        && args[1] == "--config"
        && args[3] == "--expected-revision"
        && args[5] == "--role"
        && args[7] == "--session"
    {
        let config = PathBuf::from(&args[2]);
        let revision = args[4]
            .to_str()
            .and_then(|r| r.parse::<u64>().ok())
            .filter(|r| *r > 0)
            .ok_or(ErrorCode::MalformedFrame)?;
        let role = args[6]
            .to_str()
            .ok_or(ErrorCode::MalformedFrame)?
            .to_owned();
        let session_address = args[8]
            .to_str()
            .ok_or(ErrorCode::MalformedFrame)?
            .to_owned();
        if !config.is_absolute()
            || role.trim().is_empty()
            || !crate::approval::is_valid_main_session_address(&session_address)
        {
            return Err(ErrorCode::MalformedFrame);
        }
        return Ok(Invocation::SetRoleHolder {
            config,
            revision,
            role,
            session_address,
        });
    }
    if args.first().is_some_and(|command| command == "human") {
        eprintln!("xmsg-executor: use the approval command in place of human");
        return Err(ErrorCode::InvalidConfiguration);
    }
    if args.len() == 7
        && args[0] == "approval"
        && args[1] == "--config"
        && args[3] == "--session"
        && args[5] == "--generation"
    {
        let config = PathBuf::from(&args[2]);
        let session = args[4]
            .to_str()
            .ok_or(ErrorCode::MalformedFrame)?
            .to_owned();
        let generation = args[6]
            .to_str()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|v| *v > 0)
            .ok_or(ErrorCode::MalformedFrame)?;
        if !config.is_absolute()
            || session.is_empty()
            || session.len() > 256
            || session.chars().any(char::is_control)
        {
            return Err(ErrorCode::MalformedFrame);
        }
        return Ok(Invocation::ApprovalChannel {
            config,
            session,
            generation,
        });
    }
    if args.len() == 3 && args[0] == "content-mcp" && args[1] == "--socket" {
        let socket = PathBuf::from(&args[2]);
        if !socket.is_absolute() {
            return Err(ErrorCode::InvalidConfiguration);
        }
        return Ok(Invocation::ContentMcp(socket));
    }
    if args.len() == 3 && args[0] == "terminal-exec" && args[1] == "--manifest" {
        let manifest = PathBuf::from(&args[2]);
        if !manifest.is_absolute() {
            return Err(ErrorCode::InvalidConfiguration);
        }
        return Ok(Invocation::TerminalExec(manifest));
    }
    if args.len() == 3
        && args[1] == "--config"
        && matches!(args[0].to_str(), Some("serve" | "check-config"))
    {
        let file = PathBuf::from(&args[2]);
        if !file.is_absolute() {
            return Err(ErrorCode::InvalidConfiguration);
        }
        return Ok(if args[0] == "serve" {
            Invocation::Serve(file)
        } else {
            Invocation::Check(file)
        });
    }
    if args.len() == 5
        && args[0] == "runtime"
        && args[1] == "--manifest-fd"
        && args[3] == "--max-wall-ms"
    {
        let fd = args[2]
            .to_str()
            .and_then(|s| s.parse::<i32>().ok())
            .filter(|n| *n > 2)
            .ok_or(ErrorCode::InvalidConfiguration)?;
        let max_wall_ms = args[4]
            .to_str()
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|n| *n > 0)
            .ok_or(ErrorCode::InvalidConfiguration)?;
        return Ok(Invocation::Runtime { fd, max_wall_ms });
    }
    Err(ErrorCode::InvalidConfiguration)
}

pub fn run(arguments: impl IntoIterator<Item = OsString>) -> Result<(), ErrorCode> {
    match parse(arguments)? {
        Invocation::Call(file) => crate::lifecycle_client::run(&file),
        Invocation::Version => {
            println!("xmsg-executor {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Invocation::Check(file) => {
            let configuration = RuntimeConfig::read(&file)?;
            if let Err(reason) = configuration.check_multiplexers() {
                eprintln!("xmsg-executor check-config: {reason}");
                return Err(ErrorCode::InvalidConfiguration);
            }
            if configuration.owner_trust {
                println!("configuration valid; owner trust enabled");
            } else {
                println!("configuration valid; runtime activation unavailable");
            }
            Ok(())
        }
        Invocation::TerminalExec(manifest) => Err(crate::multiplexer::exec(&manifest)),
        Invocation::ContentMcp(socket) => {
            crate::content::run_stdio(&socket).map_err(|_| ErrorCode::Storage)
        }
        Invocation::ApprovalChannel {
            config,
            session,
            generation,
        } => crate::approval_operator::run(RuntimeConfig::read(&config)?, session, generation),
        Invocation::OwnerDisable { config, revision } => {
            let configuration = RuntimeConfig::read(&config)?;
            let proof = configuration.owner_proof()?;
            let mut nonce = [0; 16];
            getrandom::fill(&mut nonce).map_err(|_| ErrorCode::Storage)?;
            let command = crate::control::AdminCommand::DisableRuntime {
                request_id: format!("disable-{}", hex::encode(nonce)),
                expected_revision: revision,
            };
            let changed: u64 = crate::approval_operator::request(
                &configuration.paths.owner_socket,
                &proof,
                &command,
            )?;
            println!(
                "runtime disabled at policy revision {changed}; native stopping is not confirmed"
            );
            Ok(())
        }
        Invocation::ExistingPaneStatus { config, session_id } => {
            let configuration = RuntimeConfig::read(&config)?;
            let req = serde_json::json!({ "existing_pane_policy": { "session_id": session_id } });
            let policy: crate::existing_pane::EffectivePolicy =
                crate::existing_pane::exchange_lifecycle(
                    &configuration.paths.lifecycle_socket,
                    &req,
                )?;
            println!(
                "{}",
                serde_json::to_string(&policy).map_err(|_| ErrorCode::Storage)?
            );
            Ok(())
        }
        Invocation::ExistingPaneSetAll { config, enabled } => {
            let configuration = RuntimeConfig::read(&config)?;
            let req = serde_json::json!({ "existing_pane_set": { "all": enabled } });
            let policy: crate::existing_pane::EffectivePolicy =
                crate::existing_pane::exchange_lifecycle(
                    &configuration.paths.lifecycle_socket,
                    &req,
                )?;
            println!(
                "{}",
                serde_json::to_string(&policy).map_err(|_| ErrorCode::Storage)?
            );
            Ok(())
        }
        Invocation::ExistingPaneSetSession {
            config,
            session_id,
            mode,
        } => {
            let configuration = RuntimeConfig::read(&config)?;
            let req = serde_json::json!({
                "existing_pane_set": { "session_id": session_id, "mode": mode }
            });
            let policy: crate::existing_pane::EffectivePolicy =
                crate::existing_pane::exchange_lifecycle(
                    &configuration.paths.lifecycle_socket,
                    &req,
                )?;
            println!(
                "{}",
                serde_json::to_string(&policy).map_err(|_| ErrorCode::Storage)?
            );
            Ok(())
        }
        Invocation::ExistingPaneStop {
            config,
            session_id,
            request_id,
            confirmation,
        } => {
            let configuration = RuntimeConfig::read(&config)?;
            let req = serde_json::json!({
                "existing_pane_stop": {
                    "session_id": session_id,
                    "request_id": request_id,
                    "confirmation": confirmation,
                }
            });
            let reply: crate::existing_pane::ExistingPaneStopReply =
                crate::existing_pane::exchange_lifecycle_with_timeout(
                    &configuration.paths.lifecycle_socket,
                    &req,
                    std::time::Duration::from_secs(15),
                )?;
            println!(
                "{}",
                serde_json::to_string(&reply).map_err(|_| ErrorCode::Storage)?
            );
            Ok(())
        }
        Invocation::ExistingPaneStopLookup { config, request_id } => {
            let configuration = RuntimeConfig::read(&config)?;
            let req = serde_json::json!({
                "existing_pane_stop_lookup": { "request_id": request_id }
            });
            let reply: crate::existing_pane::ExistingPaneStopReply =
                crate::existing_pane::exchange_lifecycle(
                    &configuration.paths.lifecycle_socket,
                    &req,
                )?;
            println!(
                "{}",
                serde_json::to_string(&reply).map_err(|_| ErrorCode::Storage)?
            );
            Ok(())
        }
        Invocation::SetRoleHolder {
            config,
            revision,
            role,
            session_address,
        } => {
            let configuration = RuntimeConfig::read(&config)?;
            let proof = configuration.owner_proof()?;
            let mut nonce = [0; 16];
            getrandom::fill(&mut nonce).map_err(|_| ErrorCode::Storage)?;
            let command = crate::control::AdminCommand::SetRoleHolder {
                request_id: format!("role-{}", hex::encode(nonce)),
                expected_revision: revision,
                role,
                session_address,
            };
            let changed: u64 = crate::approval_operator::request(
                &configuration.paths.owner_socket,
                &proof,
                &command,
            )?;
            println!("role holder set at policy revision {changed}");
            Ok(())
        }
        Invocation::Serve(file) => serve(RuntimeConfig::read(&file)?),
        Invocation::Runtime { fd, max_wall_ms } => {
            crate::supervisor::run_inherited(fd, max_wall_ms)
                .map_err(|_| ErrorCode::AttestationUnavailable)
        }
    }
}

pub(crate) struct Listener {
    socket: std::os::unix::net::UnixListener,
    file: PathBuf,
    identity: (u64, u64),
}
impl Listener {
    fn bind(file: &std::path::Path) -> Result<Self, ErrorCode> {
        use std::os::unix::fs::MetadataExt;
        let socket = crate::unix::bind_serve_socket(file).map_err(|(code, reason)| {
            eprintln!("xmsg-executor serve: {}: {reason}", file.display());
            code
        })?;
        let file = crate::unix::private_parent(file, xmsg::client::current_uid())?;
        socket
            .set_nonblocking(true)
            .map_err(|_| ErrorCode::Storage)?;
        let metadata = std::fs::symlink_metadata(&file).map_err(|_| ErrorCode::Storage)?;
        Ok(Self {
            socket,
            file,
            identity: (metadata.dev(), metadata.ino()),
        })
    }
}
impl Drop for Listener {
    fn drop(&mut self) {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        if let Ok(metadata) = std::fs::symlink_metadata(&self.file) {
            if metadata.file_type().is_socket() && (metadata.dev(), metadata.ino()) == self.identity
            {
                let _ = std::fs::remove_file(&self.file);
            }
        }
    }
}

/// Owner trust attests same-UID callers itself; otherwise lifecycle calls go through the daemon bridge.
pub(crate) fn open_service(configuration: &RuntimeConfig) -> Result<ControlService, ErrorCode> {
    let uid = xmsg::client::current_uid();
    if configuration.owner_trust {
        ControlService::open_owner_trust(
            &configuration.paths.journal,
            uid,
            configuration.control.clone(),
            configuration.credentials()?,
        )?
    } else {
        ControlService::open_with_daemon_attribution(
            &configuration.paths.journal,
            uid,
            configuration.control.clone(),
            configuration.credentials()?,
            DaemonAttributionConfig {
                query_socket: configuration.paths.attribution_socket.clone(),
                lifecycle_socket: crate::unix::private_parent(
                    &configuration.paths.lifecycle_socket,
                    uid,
                )?,
                expected_uid: uid,
            },
        )?
    }
    .with_runtime_configuration(configuration.clone())
}

/// Claims the sockets before opening the journal, so a refused second serve cannot migrate,
/// reconcile or adopt control in the running serve's journal.
fn open_service_with_retry<T, F>(
    stop: &AtomicBool,
    budget: Duration,
    mut open: F,
) -> Result<T, ErrorCode>
where
    F: FnMut() -> Result<T, ErrorCode>,
{
    let deadline = std::time::Instant::now() + budget;
    let mut backoff = Duration::from_millis(10);
    loop {
        match open() {
            Ok(service) => return Ok(service),
            Err(ErrorCode::JournalBusy)
                if !stop.load(Ordering::Acquire) && std::time::Instant::now() < deadline =>
            {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                let sleep = backoff.min(remaining);
                if !sleep.is_zero() {
                    std::thread::sleep(sleep);
                }
                backoff = (backoff * 2).min(Duration::from_millis(100));
            }
            Err(err) => return Err(err),
        }
    }
}

fn start_with_stop(
    configuration: &RuntimeConfig,
    stop: &AtomicBool,
    journal_busy_budget: Duration,
) -> Result<([Listener; 3], ControlService), ErrorCode> {
    let listeners = [
        Listener::bind(&configuration.paths.lifecycle_socket)?,
        Listener::bind(&configuration.paths.owner_socket)?,
        Listener::bind(&configuration.paths.approval_socket)?,
    ];
    let service =
        open_service_with_retry(stop, journal_busy_budget, || open_service(configuration))?;
    Ok((listeners, service))
}

static TERMINATE: AtomicBool = AtomicBool::new(false);
extern "C" fn terminate(_: libc::c_int) {
    TERMINATE.store(true, Ordering::Release);
}

pub(crate) fn serve(configuration: RuntimeConfig) -> Result<(), ErrorCode> {
    for signal in [libc::SIGTERM, libc::SIGINT] {
        let handler = terminate as extern "C" fn(libc::c_int) as libc::sighandler_t;
        if unsafe { libc::signal(signal, handler) } == libc::SIG_ERR {
            return Err(ErrorCode::Storage);
        }
    }
    serve_until(configuration, &TERMINATE)
}

/// Serves until `stop` is set, then returns so the listeners' drop removes the sockets.
pub(crate) fn serve_until(
    configuration: RuntimeConfig,
    stop: &'static AtomicBool,
) -> Result<(), ErrorCode> {
    let (listeners, service) = start_with_stop(&configuration, stop, Duration::from_secs(15))?;
    // Settle launches a previous serve left in flight before any new one starts.
    crate::supervisor::reconcile_on_start_with_bus(
        &configuration.paths.runtime_root,
        &service,
        crate::runtime_process::unix_now()?,
        configuration.bus.as_ref(),
    )
    .map_err(|err| {
        eprintln!("xmsg-executor: start reconciliation failed: {err}");
        match err {
            crate::supervisor::SupervisorError::Journal(code) => code,
            _ => ErrorCode::Storage,
        }
    })?;
    let service = Arc::new(service);
    if let Some(bus) = configuration.bus.clone() {
        let notices = service.clone();
        std::thread::spawn(move || crate::teammate_stall::run_notices(notices, bus, stop));
    }
    let workers = Arc::new(AtomicUsize::new(0));
    let dispatch_service = service.clone();
    std::thread::spawn(move || {
        let mut launched = Vec::new();
        let mut prune_at = std::time::Instant::now();
        while !stop.load(Ordering::Acquire) {
            serve_pass(&dispatch_service, &configuration, &mut launched);
            if std::time::Instant::now() >= prune_at {
                if let (Ok(journal), Ok(now)) = (
                    dispatch_service.journal.lock(),
                    crate::runtime_process::unix_now(),
                ) {
                    let _ = crate::teammate_stall::prune(&journal.db, now, None);
                }
                prune_at = std::time::Instant::now() + Duration::from_secs(3600);
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    });
    while !stop.load(Ordering::Acquire) {
        for (kind, listener) in listeners.iter().enumerate() {
            if workers.load(Ordering::Acquire) >= 4 {
                break;
            }
            match xmsg::client::caller_attribution::with_fd_inheritance_gate(|| {
                listener.socket.accept()
            }) {
                Ok((stream, _)) => {
                    workers.fetch_add(1, Ordering::AcqRel);
                    let service = service.clone();
                    let workers = workers.clone();
                    std::thread::spawn(move || {
                        struct Count(Arc<AtomicUsize>);
                        impl Drop for Count {
                            fn drop(&mut self) {
                                self.0.fetch_sub(1, Ordering::AcqRel);
                            }
                        }
                        let _count = Count(workers);
                        let _ = match kind {
                            0 => service.handle_lifecycle_connection(stream),
                            1 => service.handle_owner_connection(stream),
                            _ => service.handle_native_approval_connection(stream),
                        };
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => return Err(ErrorCode::Storage),
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Ok(())
}

/// `launched` holds the supervisors this serve spawned and has not reaped yet.
pub(crate) fn serve_pass(
    service: &ControlService,
    configuration: &RuntimeConfig,
    launched: &mut Vec<u32>,
) {
    dispatch_once(service, configuration, launched);
    let _ = crate::resume::process_one(service, configuration, &crate::runtime_process::unix_now);
    let _ = stop_once(service, configuration);
    let _ = replace_once(service, configuration);
    crate::supervisor::refresh_bus_on_transport_failure(
        &configuration.paths.runtime_root,
        service,
        configuration.bus.as_ref(),
    );
    settle_ended(service, launched);
    cleanup_pending_stopped(service, configuration);
}

/// Reaps the supervisors this serve launched and records each one that has exited, then checks
/// the ones it re-adopted, so a dead runtime never stays journaled as running.
pub(crate) fn settle_ended(service: &ControlService, launched: &mut Vec<u32>) {
    let Ok(now) = crate::runtime_process::unix_now() else {
        return;
    };
    for (pid, status) in reap_ended(launched) {
        let _ = crate::supervisor::settle_runtime_exit(service, pid, status, now);
    }
    let _ = crate::supervisor::settle_adopted_exits(service, launched, now);
}

#[cfg(test)]
pub(crate) fn serve_pass_with_fixture(
    service: &ControlService,
    configuration: &RuntimeConfig,
    launched: &mut Vec<u32>,
    fixture: Option<crate::supervisor::FixtureProgram>,
) {
    let _ = dispatch_once_inner(service, configuration, launched, fixture);
    let _ = crate::resume::process_one(service, configuration, &crate::runtime_process::unix_now);
    let _ = stop_once(service, configuration);
    let _ = replace_once(service, configuration);
    crate::supervisor::refresh_bus_on_transport_failure(
        &configuration.paths.runtime_root,
        service,
        configuration.bus.as_ref(),
    );
    settle_ended(service, launched);
    cleanup_pending_stopped(service, configuration);
}

#[allow(clippy::too_many_arguments)]
fn record_workspace_cleanup(
    service: &ControlService,
    session_id: &str,
    generation: i64,
    outcome: &str,
    reason: Option<&str>,
    dirty_entries: Option<usize>,
    destination: Option<&std::path::Path>,
    now: i64,
) {
    let Ok(journal) = service.journal.lock() else {
        return;
    };
    let dirty_i64 = dirty_entries.and_then(|n| i64::try_from(n).ok());
    let dest_str = destination.map(|p| p.to_string_lossy().into_owned());
    let _ = journal.db.execute(
        "INSERT OR IGNORE INTO workspace_cleanups(session_id,generation,outcome,reason,dirty_entries,destination,at) VALUES(?1,?2,?3,?4,?5,?6,?7)",
        rusqlite::params![
            session_id,
            generation,
            outcome,
            reason,
            dirty_i64,
            dest_str,
            now
        ],
    );
    let audit_event = match reason {
        Some(r) => format!("workspace_cleanup_{outcome}: {r}"),
        None => format!("workspace_cleanup_{outcome}"),
    };
    let _ = journal.db.execute(
        "INSERT INTO audit(principal,request_id,event,at) SELECT a.principal,a.request_id,?3,?4 FROM executions e JOIN admissions a ON a.id=e.admission_id WHERE e.session_id=?1 AND e.generation=?2",
        rusqlite::params![session_id, generation, audit_event, now],
    );
}

fn cleanup_one_stopped_workspace(
    service: &ControlService,
    configuration: &RuntimeConfig,
    session_id: &str,
    generation: i64,
    workspace_json: &str,
    now: i64,
) {
    let shared: bool = {
        let Ok(journal) = service.journal.lock() else {
            return;
        };
        let Ok(shared) = journal.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM executions WHERE json_extract(workspace,'$.destination')=json_extract(?1,'$.destination') AND NOT(session_id=?2 AND generation=?3))",
            rusqlite::params![workspace_json, session_id, generation],
            |r| r.get(0),
        ) else {
            return;
        };
        shared
    };
    if shared {
        record_workspace_cleanup(
            service,
            session_id,
            generation,
            "preserved",
            Some("shared_workspace"),
            None,
            None,
            now,
        );
        return;
    }

    let Ok(identity) =
        serde_json::from_str::<crate::workspace::OwnedWorkspaceIdentity>(workspace_json)
    else {
        record_workspace_cleanup(
            service,
            session_id,
            generation,
            "preserved",
            Some("invalid_workspace_identity"),
            None,
            None,
            now,
        );
        return;
    };
    let dest = identity.path().to_path_buf();

    match std::fs::symlink_metadata(&dest) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            record_workspace_cleanup(
                service,
                session_id,
                generation,
                "already_removed",
                None,
                None,
                Some(&dest),
                now,
            );
            return;
        }
        Err(_) | Ok(_) => {}
    }

    let Some(ws_cfg) = configuration.workspaces.iter().find(|w| {
        w.repo_id == identity.repo_id() && w.destination_selector == identity.destination_selector()
    }) else {
        record_workspace_cleanup(
            service,
            session_id,
            generation,
            "preserved",
            Some("unconfigured_workspace"),
            None,
            Some(&dest),
            now,
        );
        return;
    };

    let Ok(owner) = crate::workspace::OwnerWorkspaceBinding::new(
        &ws_cfg.repo_id,
        &ws_cfg.repository,
        &ws_cfg.approved_root,
        identity.base_revision(),
        &ws_cfg.destination_selector,
    ) else {
        record_workspace_cleanup(
            service,
            session_id,
            generation,
            "preserved",
            Some("invalid_owner_binding"),
            None,
            Some(&dest),
            now,
        );
        return;
    };

    let recovered = match crate::workspace::PreparedWorkspace::recover(&owner, identity.clone()) {
        Ok(r) => r,
        Err(crate::workspace::WorkspaceError::Ownership) => {
            let reason =
                if crate::workspace::PreparedWorkspace::recover_without_head(&owner, identity)
                    .is_ok()
                {
                    "new_commits"
                } else {
                    "ownership_mismatch"
                };
            eprintln!(
                "xmsg-executor: preserving stopped worktree {} (session={session_id}, generation={generation}, reason={reason})",
                dest.display()
            );
            record_workspace_cleanup(
                service,
                session_id,
                generation,
                "preserved",
                Some(reason),
                None,
                Some(&dest),
                now,
            );
            return;
        }
        Err(other) => {
            eprintln!(
                "xmsg-executor: preserving stopped worktree {} after recover error ({other}) (session={session_id}, generation={generation})",
                dest.display()
            );
            record_workspace_cleanup(
                service,
                session_id,
                generation,
                "preserved",
                Some("recover_failed"),
                None,
                Some(&dest),
                now,
            );
            return;
        }
    };

    match recovered.cleanup() {
        Ok(()) => {
            record_workspace_cleanup(
                service,
                session_id,
                generation,
                "removed",
                None,
                None,
                Some(&dest),
                now,
            );
        }
        Err(crate::workspace::WorkspaceError::Dirty(count)) => {
            eprintln!(
                "xmsg-executor: preserving dirty stopped worktree {} (session={session_id}, generation={generation}, dirty_entries={count})",
                dest.display()
            );
            record_workspace_cleanup(
                service,
                session_id,
                generation,
                "preserved",
                Some("dirty"),
                Some(count),
                Some(&dest),
                now,
            );
        }
        Err(crate::workspace::WorkspaceError::Ownership) => {
            let reason = match crate::workspace::PreparedWorkspace::recover(&owner, identity)
                .and_then(|ws| ws.verify_owned_without_head())
            {
                Ok(()) => "new_commits",
                Err(_) => "ownership_mismatch",
            };
            eprintln!(
                "xmsg-executor: preserving stopped worktree {} (session={session_id}, generation={generation}, reason={reason})",
                dest.display()
            );
            record_workspace_cleanup(
                service,
                session_id,
                generation,
                "preserved",
                Some(reason),
                None,
                Some(&dest),
                now,
            );
        }
        Err(other) => {
            eprintln!(
                "xmsg-executor: preserving stopped worktree {} after cleanup error ({other}) (session={session_id}, generation={generation})",
                dest.display()
            );
            record_workspace_cleanup(
                service,
                session_id,
                generation,
                "preserved",
                Some("cleanup_error"),
                None,
                Some(&dest),
                now,
            );
        }
    }
}

/// Maximum number of pending stopped worktrees swept per `serve_pass` so a large backlog
/// drains across successive passes without stalling the serve loop.
pub(crate) const CLEANUP_BATCH_LIMIT: i64 = 16;

/// Cleans up worktrees for settled `stopped` or exited executions that are not referenced by
/// another generation or an active replacement, removing only clean trees and preserving/reporting
/// dirty, untracked, or new-commit trees.
pub(crate) fn cleanup_pending_stopped(service: &ControlService, configuration: &RuntimeConfig) {
    let Ok(now) = crate::runtime_process::unix_now() else {
        return;
    };
    let pending: Vec<(String, i64, String)> = {
        let Ok(journal) = service.journal.lock() else {
            return;
        };
        let Ok(mut stmt) = journal.db.prepare(
            "SELECT e.session_id, e.generation, e.workspace FROM executions e
             WHERE e.state='stopped'
               AND e.workspace IS NOT NULL
               AND NOT EXISTS(
                 SELECT 1 FROM workspace_cleanups c
                 WHERE c.session_id=e.session_id AND c.generation=e.generation
               )
               AND NOT EXISTS(
                 SELECT 1 FROM replacements r
                 WHERE r.session_id=e.session_id AND r.from_generation=e.generation
                   AND r.state != 'record_failed'
               )
             ORDER BY e.admission_id
             LIMIT ?1",
        ) else {
            return;
        };
        let Ok(rows) = stmt.query_map([CLEANUP_BATCH_LIMIT], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        }) else {
            return;
        };
        rows.filter_map(Result::ok).collect()
    };

    for (session_id, generation, workspace_json) in pending {
        cleanup_one_stopped_workspace(
            service,
            configuration,
            &session_id,
            generation,
            &workspace_json,
            now,
        );
    }
}

/// Reaps each launched supervisor once it has exited, whether stopped, failed during launch or
/// ended on its own, so none stays a zombie of the long-lived serve. One that a stop or a launch
/// abort already reaped reads ECHILD and is dropped the same way. Pid reuse: serve's only other
/// children are workspace git commands, spawned and waited on this same thread before this runs,
/// so a reused pid that serve can wait on here is another supervisor it launched.
/// Returns each one dropped with its wait status, or `None` when another reaper took it.
pub(crate) fn reap_ended(launched: &mut Vec<u32>) -> Vec<(u32, Option<i32>)> {
    let mut ended = Vec::new();
    launched.retain(|&pid| {
        let Ok(leader) = i32::try_from(pid) else {
            ended.push((pid, None));
            return false;
        };
        let mut status = 0;
        match unsafe { libc::waitpid(leader, &mut status, libc::WNOHANG) } {
            0 => true,
            reaped if reaped == leader => {
                ended.push((pid, Some(status)));
                false
            }
            _ => {
                ended.push((pid, None));
                false
            }
        }
    });
    ended
}

/// Executes the oldest admitted Stop that has no recorded effect yet.
fn stop_once(
    service: &ControlService,
    configuration: &RuntimeConfig,
) -> Result<(), crate::supervisor::SupervisorError> {
    use rusqlite::OptionalExtension;
    let selected: Option<i64> = service.journal.lock().map_err(|_| ErrorCode::Storage)?.db.query_row("SELECT a.id FROM admissions a WHERE a.verb='\"stop\"' AND ((json_extract(a.payload,'$.args.mode') IS NULL AND NOT EXISTS(SELECT 1 FROM execution_effects e WHERE e.admission_id=a.id)) OR EXISTS(SELECT 1 FROM execution_effects e WHERE e.admission_id=a.id AND e.operation='close_fallback_pending')) ORDER BY a.id LIMIT 1",[],|r|r.get(0)).optional().map_err(|_|ErrorCode::Storage)?;
    let Some(id) = selected else {
        return Ok(());
    };
    let result = crate::supervisor::stop_admitted(
        &configuration.paths.runtime_root,
        service,
        id,
        crate::runtime_process::unix_now()?,
    );
    if result.as_ref().is_err_and(stop_definitively_refused) {
        // A stop refused before its effect was recorded would otherwise be selected on every pass.
        service.journal.lock().map_err(|_| ErrorCode::Storage)?.db.execute("INSERT INTO execution_effects(admission_id,operation,identity) VALUES(?1,'stop_refused','') ON CONFLICT(admission_id) DO UPDATE SET operation='stop_refused' WHERE execution_effects.operation='close_fallback_pending'",[id]).map_err(|_|ErrorCode::Storage)?;
    }
    result.map(|_| ())
}

fn mark_replacement_terminal(
    service: &ControlService,
    admission_id: i64,
    state: &str,
) -> Result<(), ErrorCode> {
    let journal = service.journal.lock().map_err(|_| ErrorCode::Storage)?;
    journal
        .db
        .execute(
            "UPDATE replacements SET state=?1 WHERE admission_id=?2 AND state IN('admitted','stopped')",
            rusqlite::params![state, admission_id],
        )
        .map_err(crate::journal::metadata_error)?;
    Ok(())
}

/// Executes the oldest non-terminal Replace: fence (stop N + cancel parked approvals),
/// record (verify worktree without HEAD-equals-base, capture result_revision/dirty, bump
/// generation and copy delegations in one transaction). Launch runs via `dispatch_once_inner`.
pub(crate) fn replace_once(
    service: &ControlService,
    configuration: &RuntimeConfig,
) -> Result<(), crate::supervisor::SupervisorError> {
    replace_once_inner(
        service,
        configuration,
        #[cfg(test)]
        None,
        #[cfg(test)]
        false,
    )
}

#[cfg(test)]
pub(crate) fn replace_once_with_hooks(
    service: &ControlService,
    configuration: &RuntimeConfig,
    after_fence: Option<&dyn Fn()>,
    stop_after_fence_commit: bool,
) -> Result<(), crate::supervisor::SupervisorError> {
    replace_once_inner(service, configuration, after_fence, stop_after_fence_commit)
}

fn replace_once_inner(
    service: &ControlService,
    configuration: &RuntimeConfig,
    #[cfg(test)] after_fence: Option<&dyn Fn()>,
    #[cfg(test)] stop_after_fence_commit: bool,
) -> Result<(), crate::supervisor::SupervisorError> {
    use rusqlite::{OptionalExtension, TransactionBehavior};
    use sha2::Digest;

    let selected: Option<(String, i64, i64, String, Option<String>, String)> = {
        let journal = service.journal.lock().map_err(|_| ErrorCode::Storage)?;
        journal
            .db
            .query_row(
                "SELECT session_id,from_generation,admission_id,reason,note,state FROM replacements WHERE state IN('admitted','stopped') ORDER BY admission_id LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()
            .map_err(crate::journal::metadata_error)?
    };
    let Some((session_id, from_gen_i64, admission_id, reason_raw, note, initial_state)) = selected
    else {
        return Ok(());
    };
    let from_gen = u64::try_from(from_gen_i64).map_err(|_| ErrorCode::Storage)?;
    let now = crate::runtime_process::unix_now()?;

    // 1. Fence
    let already_over = {
        let journal = service.journal.lock().map_err(|_| ErrorCode::Storage)?;
        let exec_state: Option<String> = journal
            .db
            .query_row(
                "SELECT state FROM executions WHERE session_id=?1 AND generation=?2",
                rusqlite::params![session_id, from_gen_i64],
                |r| r.get(0),
            )
            .optional()
            .map_err(crate::journal::metadata_error)?;
        let session_state: String = journal
            .db
            .query_row(
                "SELECT state FROM sessions WHERE id=?1",
                [&session_id],
                |r| r.get(0),
            )
            .map_err(crate::journal::metadata_error)?;
        match exec_state.as_deref() {
            Some("stopped" | "ended") => true,
            None => matches!(session_state.as_str(), "ended" | "stopped" | "failed"),
            _ => false,
        }
    };
    if !already_over {
        match crate::supervisor::stop_for_replace(
            &configuration.paths.runtime_root,
            service,
            admission_id,
            now,
        ) {
            Ok(obs) if obs.state == crate::execution::ExecutionState::Stopped => {}
            Ok(_) => {
                mark_replacement_terminal(service, admission_id, "stop_unknown")?;
                return Ok(());
            }
            Err(err) if stop_definitively_refused(&err) => {
                mark_replacement_terminal(service, admission_id, "stop_unknown")?;
                return Ok(());
            }
            Err(err) => return Err(err),
        }
    }
    #[cfg(test)]
    if let Some(hook) = after_fence {
        hook();
    }
    {
        let mut journal = service.journal.lock().map_err(|_| ErrorCode::Storage)?;
        let tx = journal
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(crate::journal::metadata_error)?;
        let changed = tx
            .execute(
                "UPDATE replacements SET state='stopped' WHERE admission_id=?1 AND state IN('admitted','stopped')",
                [admission_id],
            )
            .map_err(crate::journal::metadata_error)?;
        if changed != 1 {
            return Ok(());
        }
        let _ = initial_state;
        crate::approval::disable_pending_for_execution(&tx, &session_id, from_gen)?;
        tx.commit().map_err(crate::journal::metadata_error)?;
    }
    #[cfg(test)]
    if stop_after_fence_commit {
        return Ok(());
    }

    // 2. Record
    let (ws_raw, dispatch_payload, dispatch_resolved): (Option<String>, String, String) = {
        let journal = service.journal.lock().map_err(|_| ErrorCode::Storage)?;
        let ws_raw: Option<Option<String>> = journal
            .db
            .query_row(
                "SELECT workspace FROM executions WHERE session_id=?1 AND generation=?2",
                rusqlite::params![session_id, from_gen_i64],
                |r| r.get(0),
            )
            .optional()
            .map_err(crate::journal::metadata_error)?;
        let ws_fallback: Option<String> = if ws_raw.as_ref().and_then(|w| w.as_ref()).is_none()
            && from_gen > 1
        {
            journal
                .db
                .query_row(
                    "SELECT next_workspace FROM replacements WHERE session_id=?1 AND from_generation=?2 AND state='recorded' ORDER BY admission_id DESC LIMIT 1",
                    rusqlite::params![session_id, i64::try_from(from_gen - 1).map_err(|_| ErrorCode::Storage)?],
                    |r| r.get(0),
                )
                .optional()
                .map_err(crate::journal::metadata_error)?
                .flatten()
        } else {
            None
        };
        let (payload, resolved): (String, String) = journal
            .db
            .query_row(
                "SELECT payload,resolved FROM admissions WHERE session_id=?1 AND verb='\"dispatch\"'",
                [&session_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(crate::journal::metadata_error)?;
        (ws_raw.flatten().or(ws_fallback), payload, resolved)
    };

    let facts = (|| -> Result<crate::workspace::ReplacementWorkspaceFacts, ErrorCode> {
        let ws_raw = ws_raw.ok_or(ErrorCode::InvalidConfiguration)?;
        let identity: crate::workspace::OwnedWorkspaceIdentity =
            serde_json::from_str(&ws_raw).map_err(|_| ErrorCode::InvalidConfiguration)?;
        let resolved: crate::capability::ResolvedDispatch =
            serde_json::from_str(&dispatch_resolved).map_err(|_| ErrorCode::Storage)?;
        let workspace = configuration
            .workspaces
            .iter()
            .find(|w| {
                w.repo_id == resolved.workspace.repo_identity
                    && w.destination_selector == resolved.workspace.destination_selector
            })
            .ok_or(ErrorCode::InvalidConfiguration)?;
        let binding = crate::workspace::OwnerWorkspaceBinding::new(
            &workspace.repo_id,
            &workspace.repository,
            &workspace.approved_root,
            &resolved.workspace.base_revision,
            &workspace.destination_selector,
        )
        .map_err(|_| ErrorCode::InvalidConfiguration)?;
        // Note: if gen N was itself a replacement, its effective base_revision is stored on `identity`
        // (we also check `resolved.workspace.base_revision` vs `incoming_record` below).
        let _ = binding;
        let record_base: Option<String> = if from_gen > 1 {
            let journal = service.journal.lock().map_err(|_| ErrorCode::Storage)?;
            let prev: Option<Option<String>> = journal
                .db
                .query_row(
                    "SELECT record FROM replacements WHERE session_id=?1 AND from_generation=?2",
                    rusqlite::params![
                        session_id,
                        i64::try_from(from_gen - 1).map_err(|_| ErrorCode::Storage)?
                    ],
                    |r| r.get(0),
                )
                .optional()
                .map_err(crate::journal::metadata_error)?;
            prev.flatten()
                .map(|r| serde_json::from_str::<crate::protocol::ReplacementRecord>(&r))
                .transpose()
                .map_err(|_| ErrorCode::Storage)?
                .map(|r| r.result_revision)
        } else {
            None
        };
        let base_rev = record_base.unwrap_or(resolved.workspace.base_revision);
        let owner = crate::workspace::OwnerWorkspaceBinding::new(
            &workspace.repo_id,
            &workspace.repository,
            &workspace.approved_root,
            &base_rev,
            &workspace.destination_selector,
        )
        .map_err(|_| ErrorCode::InvalidConfiguration)?;
        match crate::workspace::PreparedWorkspace::inspect_for_replacement(&owner, identity.clone())
        {
            Ok(f) => Ok(f),
            Err(err) => {
                let cleanly_removed: bool = if !identity.path().exists() {
                    let journal = service.journal.lock().map_err(|_| ErrorCode::Storage)?;
                    journal
                        .db
                        .query_row(
                            "SELECT EXISTS(SELECT 1 FROM workspace_cleanups WHERE session_id=?1 AND generation=?2 AND outcome='removed')",
                            rusqlite::params![session_id, from_gen_i64],
                            |r| r.get(0),
                        )
                        .map_err(crate::journal::metadata_error)?
                } else {
                    false
                };
                if cleanly_removed {
                    Ok(crate::workspace::ReplacementWorkspaceFacts {
                        repo_identity: workspace.repo_id.clone(),
                        worktree: workspace.destination_selector.clone(),
                        base_revision: base_rev.clone(),
                        result_revision: base_rev,
                        dirty: false,
                        next_identity: identity,
                    })
                } else {
                    Err(err).map_err(|_| ErrorCode::InvalidConfiguration)
                }
            }
        }
    })();

    let facts = match facts {
        Ok(f) => f,
        Err(_) => {
            mark_replacement_terminal(service, admission_id, "record_failed")?;
            return Ok(());
        }
    };

    let dispatch_req: crate::protocol::ControlRequest =
        serde_json::from_str(&dispatch_payload).map_err(|_| ErrorCode::Storage)?;
    let crate::protocol::Action::Dispatch(dispatch_args) = dispatch_req.action else {
        mark_replacement_terminal(service, admission_id, "record_failed")?;
        return Ok(());
    };
    let brief = dispatch_args.brief;
    let sha256 = hex::encode(sha2::Sha256::digest(brief.as_bytes()));
    let reason: crate::protocol::ReplaceReason =
        serde_json::from_str(&reason_raw).map_err(|_| ErrorCode::Storage)?;
    let next_ws_json = if facts.next_identity.path().exists() {
        Some(serde_json::to_string(&facts.next_identity).map_err(|_| ErrorCode::Storage)?)
    } else {
        None
    };
    let mut next_resolved =
        serde_json::from_str::<crate::capability::ResolvedDispatch>(&dispatch_resolved)
            .map_err(|_| ErrorCode::Storage)?;
    next_resolved.workspace.base_revision = facts.result_revision.clone();
    let next_resolved_json =
        serde_json::to_string(&next_resolved).map_err(|_| ErrorCode::Storage)?;

    let mut journal = service.journal.lock().map_err(|_| ErrorCode::Storage)?;
    let tx = journal
        .db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(crate::journal::metadata_error)?;
    let cfg = crate::journal::config(&tx)?;
    let to_gen = from_gen + 1;
    let to_gen_i64 = i64::try_from(to_gen).map_err(|_| ErrorCode::Storage)?;
    let (status_n, mut last_result) = crate::execution::journal_reports(
        &tx,
        &crate::protocol::Target::Execution {
            session_id: session_id.clone(),
            generation: from_gen,
        },
        now,
    )?;
    // Store only a prior-generation pointer so replacement records stay O(1) across generations.
    let prior_generation = last_result.replacement.take().map(|r| r.from_generation);
    let record = crate::protocol::ReplacementRecord {
        repo_identity: facts.repo_identity,
        worktree: facts.worktree,
        base_revision: facts.base_revision,
        result_revision: facts.result_revision,
        dirty: facts.dirty,
        // An interrupted replacement never re-runs the brief, so its record keeps the digest only.
        task: crate::protocol::ReplacementTask {
            brief: if reason == crate::protocol::ReplaceReason::Interrupted {
                String::new()
            } else {
                brief
            },
            sha256,
        },
        last_result: Box::new(last_result),
        last_stop_reason: status_n.attention.stop_reason,
        reason,
        note,
        from_generation: from_gen,
        to_generation: to_gen,
        prior_generation,
        recorded_at: now,
    };
    let record_json = serde_json::to_string(&record).map_err(|_| ErrorCode::Storage)?;
    let bumped = tx
        .execute(
            "UPDATE sessions SET generation=?1,state='admitted',active_turn=NULL WHERE id=?2 AND generation=?3",
            rusqlite::params![to_gen_i64, session_id, from_gen_i64],
        )
        .map_err(crate::journal::metadata_error)?;
    if bumped != 1 {
        return Err(ErrorCode::StaleGeneration.into());
    }
    let delegations: Vec<(String, String, String, String, i64, i64)> = {
        let mut q = tx
            .prepare("SELECT principal,verb,team_id,profile_id,policy_revision,dispatch_admission FROM session_delegations WHERE session_id=?1 AND generation=?2")
            .map_err(crate::journal::metadata_error)?;
        let rows = q
            .query_map(rusqlite::params![session_id, from_gen_i64], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })
            .map_err(crate::journal::metadata_error)?;
        rows.collect::<Result<_, _>>()
            .map_err(|_| ErrorCode::Storage)?
    };
    for (principal, verb_json, team_id, profile_id, _policy_rev, dispatch_adm) in delegations {
        let Ok(verb) = serde_json::from_str::<crate::protocol::Verb>(&verb_json) else {
            continue;
        };
        let template_allows = cfg.defaults.iter().any(|d| {
            d.team_id == team_id && d.profile_id == profile_id && d.lifecycle_verbs.contains(&verb)
        });
        let dispatch_valid = cfg.grants.iter().any(|g| {
            g.principal == principal
                && g.verb == crate::protocol::Verb::Dispatch
                && g.target.matches(&crate::protocol::Target::Team {
                    team_id: team_id.clone(),
                })
        });
        let profile_valid = crate::journal::profile(&cfg, &profile_id).is_ok();
        if template_allows && dispatch_valid && profile_valid {
            tx.execute(
                "INSERT INTO session_delegations(principal,session_id,generation,verb,team_id,profile_id,policy_revision,dispatch_admission) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                rusqlite::params![
                    principal,
                    session_id,
                    to_gen_i64,
                    verb_json,
                    team_id,
                    profile_id,
                    i64::try_from(cfg.revision).map_err(|_| ErrorCode::Storage)?,
                    dispatch_adm,
                ],
            )
            .map_err(|_| ErrorCode::Storage)?;
        }
    }
    tx.execute(
        "UPDATE admissions SET resolved=?1 WHERE id=?2",
        rusqlite::params![next_resolved_json, admission_id],
    )
    .map_err(crate::journal::metadata_error)?;
    let rec_changed = tx
        .execute(
            "UPDATE replacements SET state='recorded',record=?1,next_workspace=?2 WHERE admission_id=?3 AND state='stopped'",
            rusqlite::params![record_json, next_ws_json, admission_id],
        )
        .map_err(crate::journal::metadata_error)?;
    if rec_changed != 1 {
        return Ok(());
    }
    tx.execute(
        "UPDATE interrupts SET state='replaced',updated_at=?1 WHERE session_id=?2 AND generation=?3 AND state NOT IN('turn_finished','replaced')",
        rusqlite::params![now, session_id, from_gen_i64],
    )
    .map_err(crate::journal::metadata_error)?;
    tx.commit().map_err(crate::journal::metadata_error)?;
    Ok(())
}

/// True only for refusals that a later pass would repeat: the target is gone or ended, the grant,
/// profile or deadline no longer allow it, or its effect is already recorded. Storage, I/O and
/// other transient failures leave the stop unrecorded so the next pass retries it.
fn stop_definitively_refused(error: &crate::supervisor::SupervisorError) -> bool {
    matches!(
        error,
        crate::supervisor::SupervisorError::Journal(
            ErrorCode::UnknownTarget
                | ErrorCode::StaleGeneration
                | ErrorCode::GrantDenied
                | ErrorCode::ProfileDenied
                | ErrorCode::DeadlineExpired
                | ErrorCode::RequestConflict
        )
    )
}

fn dispatch_once(service: &ControlService, configuration: &RuntimeConfig, launched: &mut Vec<u32>) {
    #[cfg(test)]
    let _ = dispatch_once_inner(service, configuration, launched, None);
    #[cfg(not(test))]
    let _ = dispatch_once_inner(service, configuration, launched);
}

pub(crate) fn dispatch_once_inner(
    service: &ControlService,
    configuration: &RuntimeConfig,
    launched: &mut Vec<u32>,
    #[cfg(test)] fixture: Option<crate::supervisor::FixtureProgram>,
) -> Result<Option<crate::execution::ExecutionObservation>, ErrorCode> {
    use rusqlite::OptionalExtension;
    let selected: Result<Option<(i64, String, Option<String>)>, ErrorCode> = (|| {
        let journal = service.journal.lock().map_err(|_| ErrorCode::Storage)?;
        journal.db.query_row(
            "SELECT a.id,COALESCE(NULLIF(a.resolved,''),(SELECT d.resolved FROM admissions d WHERE d.session_id=a.session_id AND d.verb='\"dispatch\"')),r.record FROM admissions a LEFT JOIN executions e ON e.admission_id=a.id LEFT JOIN replacements r ON r.admission_id=a.id WHERE e.admission_id IS NULL AND NOT EXISTS(SELECT 1 FROM pre_launch_failures f WHERE f.admission_id=a.id) AND (a.verb='\"dispatch\"' OR (a.verb='\"replace\"' AND r.state='recorded' AND r.record IS NOT NULL)) ORDER BY a.id LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).optional().map_err(|_|ErrorCode::Storage)
    })();
    let Some((id, raw, record_raw)) = selected? else {
        return Ok(None);
    };
    // The error carries a bounded reason for the journal; the reply keeps only the code.
    let result = (|| -> Result<_, (ErrorCode, String)> {
        let unreadable = || {
            (
                ErrorCode::Storage,
                "admission record is unreadable".to_owned(),
            )
        };
        let mut resolved = serde_json::from_str::<crate::capability::ResolvedDispatch>(&raw)
            .map_err(|_| unreadable())?;
        if let Some(rec_raw) = record_raw {
            let rec = serde_json::from_str::<crate::protocol::ReplacementRecord>(&rec_raw)
                .map_err(|_| unreadable())?;
            resolved.workspace.base_revision = rec.result_revision;
        }
        let workspace = configuration
            .workspaces
            .iter()
            .find(|w| {
                w.repo_id == resolved.workspace.repo_identity
                    && w.destination_selector == resolved.workspace.destination_selector
            })
            .ok_or_else(|| {
                (
                    ErrorCode::InvalidConfiguration,
                    "no configured workspace matches the admission".to_owned(),
                )
            })?;
        let owner = crate::workspace::OwnerWorkspaceBinding::new(
            &workspace.repo_id,
            &workspace.repository,
            &workspace.approved_root,
            &resolved.workspace.base_revision,
            &workspace.destination_selector,
        )
        .map_err(|error| (ErrorCode::InvalidConfiguration, error.to_string()))?;
        let runtime = crate::supervisor::OwnerRuntimeConfig::new(
            configuration.paths.runtime_root.clone(),
            Arc::new(owner),
        )
        .map_err(|error| (ErrorCode::InvalidConfiguration, error.to_string()))?;
        #[cfg(test)]
        let runtime = {
            let mut runtime = runtime;
            runtime.fixture = fixture;
            runtime
        };
        crate::supervisor::SupervisorController::new(runtime)
            .start_admitted_tracked(service, id, &crate::runtime_process::unix_now, launched)
            .map_err(|error| {
                let code = match error {
                    // The owner's workspace could not be prepared: a configuration refusal.
                    crate::supervisor::SupervisorError::Workspace(_) => {
                        ErrorCode::InvalidConfiguration
                    }
                    crate::supervisor::SupervisorError::SystemdScope(_) => {
                        ErrorCode::PreLaunchFailed
                    }
                    _ => ErrorCode::AttestationUnavailable,
                };
                (code, error.to_string())
            })
    })();
    if let Err((code, detail)) = &result {
        service
            .journal
            .lock()
            .map_err(|_| ErrorCode::Storage)?
            .fail_before_launch(id, *code, Some(detail), crate::runtime_process::unix_now()?)?;
    }
    result.map(Some).map_err(|(code, _)| code)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }
    #[test]
    fn transient_stop_failure_is_retried_not_refused() {
        use crate::supervisor::SupervisorError;
        for transient in [
            SupervisorError::Journal(ErrorCode::Storage),
            SupervisorError::Journal(ErrorCode::JournalBusy),
            SupervisorError::Io(std::io::Error::other("transient")),
            SupervisorError::Unknown,
        ] {
            assert!(
                !stop_definitively_refused(&transient),
                "transient {transient:?} would permanently drop an admitted stop"
            );
        }
        for refused in [
            ErrorCode::UnknownTarget,
            ErrorCode::StaleGeneration,
            ErrorCode::GrantDenied,
            ErrorCode::ProfileDenied,
            ErrorCode::DeadlineExpired,
            ErrorCode::RequestConflict,
        ] {
            assert!(stop_definitively_refused(&SupervisorError::Journal(
                refused
            )));
        }
    }
    #[test]
    fn serve_retries_transient_journal_busy_before_exiting() {
        let stop = AtomicBool::new(false);
        let mut attempts = 0usize;
        let refused = open_service_with_retry(&stop, Duration::ZERO, || {
            attempts += 1;
            Err::<(), ErrorCode>(ErrorCode::JournalBusy)
        });
        assert_eq!(refused, Err(ErrorCode::JournalBusy));
        assert_eq!(attempts, 1);

        let mut attempts = 0usize;
        let recovered = open_service_with_retry(&stop, Duration::from_secs(2), || {
            attempts += 1;
            if attempts < 3 {
                Err(ErrorCode::JournalBusy)
            } else {
                Ok("opened")
            }
        });
        assert_eq!(recovered, Ok("opened"));
        assert_eq!(attempts, 3);
    }
    #[test]
    fn prelaunch_failure_is_diagnostic_and_cannot_claim_submission() {
        let failure = serde_json::json!({"state":"failed","admission_id":1,"code":"invalid_configuration","submission":"not_attempted"});
        assert!(
            serde_json::from_value::<crate::control::PreLaunchFailure>(failure.clone()).is_ok()
        );
        let mut submitted = failure.clone();
        submitted["submission"] = "submitted".into();
        assert!(serde_json::from_value::<crate::control::PreLaunchFailure>(submitted).is_err());
        let mut forged = failure;
        forged["principal"] = "caller-asserted".into();
        assert!(serde_json::from_value::<crate::control::PreLaunchFailure>(forged).is_err());
    }
    #[test]
    fn entrypoints_refuse_activation_flags_and_unowned_standard_descriptors() {
        assert!(matches!(
            parse(args(&["call", "--config", "/fixture/config"])),
            Ok(Invocation::Call(_))
        ));
        assert!(parse(args(&[
            "call",
            "--config",
            "/fixture/config",
            "--principal",
            "owner"
        ]))
        .is_err());
        assert!(matches!(
            parse(args(&[
                "owner-disable",
                "--config",
                "/fixture/config",
                "--expected-revision",
                "1"
            ])),
            Ok(Invocation::OwnerDisable { revision: 1, .. })
        ));
        assert!(parse(args(&["owner-restore", "--config", "/fixture/config"])).is_err());
        assert!(matches!(
            parse(args(&[
                "approval",
                "--config",
                "/fixture/config",
                "--session",
                "session-1",
                "--generation",
                "1"
            ])),
            Ok(Invocation::ApprovalChannel { generation: 1, .. })
        ));
        assert!(parse(args(&[
            "approval",
            "--config",
            "/fixture/config",
            "--session",
            "session-1",
            "--generation",
            "1",
            "--yes"
        ]))
        .is_err());
        assert_eq!(
            parse(args(&["content-mcp", "--socket", "/fixture/content"])).unwrap(),
            Invocation::ContentMcp("/fixture/content".into())
        );
        assert!(parse(args(&["content-mcp", "--socket", "relative"])).is_err());
        assert!(parse(args(&[
            "content-mcp",
            "--socket",
            "/fixture/content",
            "--as-agent",
            "other"
        ]))
        .is_err());
        assert_eq!(
            parse(args(&["check-config", "--config", "/fixture/config"])).unwrap(),
            Invocation::Check("/fixture/config".into())
        );
        assert_eq!(
            parse(args(&[
                "runtime",
                "--manifest-fd",
                "3",
                "--max-wall-ms",
                "500"
            ]))
            .unwrap(),
            Invocation::Runtime {
                fd: 3,
                max_wall_ms: 500
            }
        );
        for bad in [
            args(&["serve", "--enable-unqualified"]),
            args(&["runtime", "--manifest-fd", "0", "--max-wall-ms", "500"]),
            args(&["serve", "--config", "relative"]),
        ] {
            assert!(parse(bad).is_err());
        }
    }
}
