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
    Human {
        config: PathBuf,
        session: String,
        generation: u64,
    },
    OwnerDisable {
        config: PathBuf,
        revision: u64,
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
    if args.len() == 7
        && args[0] == "human"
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
        return Ok(Invocation::Human {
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
            if RuntimeConfig::read(&file)?.owner_trust {
                println!("configuration valid; owner trust enabled");
            } else {
                println!("configuration valid; runtime activation unavailable");
            }
            Ok(())
        }
        Invocation::ContentMcp(socket) => {
            crate::content::run_stdio(&socket).map_err(|_| ErrorCode::Storage)
        }
        Invocation::Human {
            config,
            session,
            generation,
        } => crate::human_operator::run(RuntimeConfig::read(&config)?, session, generation),
        Invocation::OwnerDisable { config, revision } => {
            let configuration = RuntimeConfig::read(&config)?;
            let proof = configuration.owner_proof()?;
            let mut nonce = [0; 16];
            getrandom::fill(&mut nonce).map_err(|_| ErrorCode::Storage)?;
            let command = crate::control::AdminCommand::DisableRuntime {
                request_id: format!("disable-{}", hex::encode(nonce)),
                expected_revision: revision,
            };
            let changed: u64 = crate::human_operator::request(
                &configuration.paths.owner_socket,
                &proof,
                &command,
            )?;
            println!(
                "runtime disabled at policy revision {changed}; native stopping is not confirmed"
            );
            Ok(())
        }
        Invocation::Serve(file) => serve(RuntimeConfig::read(&file)?),
        Invocation::Runtime { fd, max_wall_ms } => {
            crate::supervisor::run_inherited(fd, max_wall_ms)
                .map_err(|_| ErrorCode::AttestationUnavailable)
        }
    }
}

struct Listener {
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
    let service = open_service(&configuration)?;
    let listeners = [
        Listener::bind(&configuration.paths.lifecycle_socket)?,
        Listener::bind(&configuration.paths.owner_socket)?,
        Listener::bind(&configuration.paths.human_socket)?,
    ];
    // Settle launches a previous serve left in flight before any new one starts.
    crate::supervisor::reconcile_on_start(
        &configuration.paths.runtime_root,
        &service,
        crate::runtime_process::unix_now()?,
    )
    .map_err(|_| ErrorCode::Storage)?;
    let service = Arc::new(service);
    let workers = Arc::new(AtomicUsize::new(0));
    let dispatch_service = service.clone();
    std::thread::spawn(move || {
        let mut launched = Vec::new();
        while !stop.load(Ordering::Acquire) {
            serve_pass(&dispatch_service, &configuration, &mut launched);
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
                            _ => service.handle_native_human_connection(stream),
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
    reap_ended(launched);
}

/// Reaps each launched supervisor once it has exited, whether stopped, failed during launch or
/// ended on its own, so none stays a zombie of the long-lived serve. One that a stop or a launch
/// abort already reaped reads ECHILD and is dropped the same way. Pid reuse: serve's only other
/// children are workspace git commands, spawned and waited on this same thread before this runs,
/// so a reused pid that serve can wait on here is another supervisor it launched.
pub(crate) fn reap_ended(launched: &mut Vec<u32>) {
    launched.retain(|&pid| {
        i32::try_from(pid).is_ok_and(
            |pid| unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) } == 0,
        )
    });
}

/// Executes the oldest admitted Stop that has no recorded effect yet.
fn stop_once(
    service: &ControlService,
    configuration: &RuntimeConfig,
) -> Result<(), crate::supervisor::SupervisorError> {
    use rusqlite::OptionalExtension;
    let selected: Option<i64> = service.journal.lock().map_err(|_| ErrorCode::Storage)?.db.query_row("SELECT a.id FROM admissions a WHERE a.verb='\"stop\"' AND NOT EXISTS(SELECT 1 FROM execution_effects e WHERE e.admission_id=a.id) ORDER BY a.id LIMIT 1",[],|r|r.get(0)).optional().map_err(|_|ErrorCode::Storage)?;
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
        service.journal.lock().map_err(|_| ErrorCode::Storage)?.db.execute("INSERT OR IGNORE INTO execution_effects(admission_id,operation,identity) VALUES(?1,'stop_refused','')",[id]).map_err(|_|ErrorCode::Storage)?;
    }
    result.map(|_| ())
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
    let selected: Result<Option<(i64, String)>, ErrorCode> = (|| {
        let journal = service.journal.lock().map_err(|_| ErrorCode::Storage)?;
        journal.db.query_row("SELECT a.id,a.resolved FROM admissions a LEFT JOIN executions e ON e.admission_id=a.id WHERE a.verb='\"dispatch\"' AND e.admission_id IS NULL AND NOT EXISTS(SELECT 1 FROM pre_launch_failures f WHERE f.admission_id=a.id) ORDER BY a.id LIMIT 1",[],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(|_|ErrorCode::Storage)
    })();
    let Some((id, raw)) = selected? else {
        return Ok(None);
    };
    let result = (|| {
        let resolved = serde_json::from_str::<crate::capability::ResolvedDispatch>(&raw)
            .map_err(|_| ErrorCode::Storage)?;
        let workspace = configuration
            .workspaces
            .iter()
            .find(|w| {
                w.repo_id == resolved.workspace.repo_identity
                    && w.destination_selector == resolved.workspace.destination_selector
            })
            .ok_or(ErrorCode::InvalidConfiguration)?;
        let owner = crate::workspace::OwnerWorkspaceBinding::new(
            &workspace.repo_id,
            &workspace.repository,
            &workspace.approved_root,
            &resolved.workspace.base_revision,
            &workspace.destination_selector,
        )
        .map_err(|_| ErrorCode::InvalidConfiguration)?;
        let runtime = crate::supervisor::OwnerRuntimeConfig::new(
            configuration.paths.runtime_root.clone(),
            Arc::new(owner),
        )
        .map_err(|_| ErrorCode::InvalidConfiguration)?;
        #[cfg(test)]
        let runtime = {
            let mut runtime = runtime;
            runtime.fixture = fixture;
            runtime
        };
        crate::supervisor::SupervisorController::new(runtime)
            .start_admitted_tracked(service, id, &crate::runtime_process::unix_now, launched)
            .map_err(|_| ErrorCode::AttestationUnavailable)
    })();
    if let Err(code) = result {
        service
            .journal
            .lock()
            .map_err(|_| ErrorCode::Storage)?
            .fail_before_launch(id, code, crate::runtime_process::unix_now()?)?;
    }
    result.map(Some)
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
                "human",
                "--config",
                "/fixture/config",
                "--session",
                "session-1",
                "--generation",
                "1"
            ])),
            Ok(Invocation::Human { generation: 1, .. })
        ));
        assert!(parse(args(&[
            "human",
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
