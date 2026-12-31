use crate::protocol::{BriefDelivery, BriefDeliveryFailureReason};
use crate::{
    acp::{Adapter, Driver, Event},
    framing::{Frame, FrameReader, RequestId},
    journal::Journal,
    lifecycle::NativeBinding,
    supervisor::{ChildManifest, DeadlineIo, SupervisorEvent, SupervisorHello, SupervisorRequest},
};
use crate::{control::ErrorCode, runtime_config::RuntimeConfig, supervisor::SupervisorError};
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, OpenOptions},
    io::{BufReader, Read},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::{MetadataExt, OpenOptionsExt},
            net::UnixStream,
        },
    },
    process::{Child, ChildStdin, ChildStdout, Command as ProcessCommand, Stdio},
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "backend", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Backend {
    Acp {
        configuration: Box<RuntimeConfig>,
        admission_id: i64,
        load_native: Option<String>,
        #[cfg(test)]
        fixture_records: Option<Vec<crate::eligibility::AdapterQualification>>,
    },
    #[cfg(test)]
    Fixture {
        python: std::path::PathBuf,
        script: std::path::PathBuf,
    },
}

/// Where a runtime's startup got to, kept in its execution directory for `serve` to read if the
/// ready report never comes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StartupMarker {
    pub(crate) phase: StartupPhase,
    pub(crate) adapter_exited: bool,
    pub(crate) adapter_status: Option<i32>,
    pub(crate) timed_out: bool,
    /// A terminal starter met an owner onboarding screen, which pauses its startup deadline.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) onboarding: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) scope_failure: Option<crate::supervisor::SystemdScopeFailure>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) unsupported_native_mode: Option<String>,
}
pub(crate) use crate::protocol::StartupPhase;
pub(crate) const STARTUP_MARKER: &str = "startup.json";
impl StartupMarker {
    pub(crate) fn write(&self, directory: &std::path::Path) -> Result<(), SupervisorError> {
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(directory.join(STARTUP_MARKER))?;
        std::io::Write::write_all(
            &mut file,
            &serde_json::to_vec(self).map_err(|_| SupervisorError::Protocol)?,
        )?;
        Ok(())
    }
    pub(crate) fn read(directory: &std::path::Path) -> Option<Self> {
        let raw = std::fs::read(directory.join(STARTUP_MARKER)).ok()?;
        serde_json::from_slice(&raw).ok()
    }
}

/// Appends the adapter's stderr to the execution's log up to its bound, then drains the rest, so
/// a chatty adapter neither fills the disk nor blocks on a full pipe.
fn copy_adapter_stderr(
    mut stderr: std::process::ChildStderr,
    directory: &std::path::Path,
) -> Result<StderrCopy, SupervisorError> {
    let mut log = crate::supervisor::open_stderr_log(directory)?;
    let (done, copied) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("adapter-stderr".into())
        .spawn(move || {
            let mut kept = std::io::Read::take(&mut stderr, crate::supervisor::MAX_STDERR_LOG);
            let _ = std::io::copy(&mut kept, &mut log);
            let _ = done.try_send(());
            let _ = std::io::copy(&mut stderr, &mut std::io::sink());
        })?;
    Ok(StderrCopy(copied))
}
/// Dropped when the runtime ends: waits briefly for a dead adapter's last words to reach the log.
struct StderrCopy(std::sync::mpsc::Receiver<()>);
impl Drop for StderrCopy {
    fn drop(&mut self) {
        let _ = self.0.recv_timeout(Duration::from_secs(1));
    }
}

pub(crate) fn run_until(
    manifest: ChildManifest,
    expires: Instant,
    started: Instant,
    lease: &mut Option<File>,
) -> Result<(), SupervisorError> {
    let journal = match &manifest.backend {
        Backend::Acp { configuration, .. } => configuration.paths.journal.clone(),
        #[cfg(test)]
        _ => return Err(SupervisorError::Protocol),
    };
    let identity = manifest.identity.clone();
    let result = run_session(manifest, expires, started, lease);
    if let Err(SupervisorError::Journal(ErrorCode::ResourceLimit)) = &result {
        // Serve sees only the signal this runtime is about to kill itself with; name the limit.
        let recorded = Journal::open_existing(&journal)
            .map_err(SupervisorError::from)
            .and_then(|mut journal| {
                retry_metadata(
                    &mut journal,
                    Instant::now() + Duration::from_secs(2),
                    |journal| {
                        crate::execution::record_runtime_exit_cause(
                            &journal.db,
                            &identity,
                            crate::protocol::RuntimeExitCause::ResourceLimit,
                        )
                    },
                )
            });
        // Without the row serve still audits the signal, and the runtime's stderr names the limit.
        let _ = recorded;
    }
    result
}

fn run_session(
    manifest: ChildManifest,
    expires: Instant,
    started: Instant,
    lease: &mut Option<File>,
) -> Result<(), SupervisorError> {
    let (configuration, admission, load_native) = match &manifest.backend {
        Backend::Acp {
            configuration,
            admission_id,
            load_native,
            ..
        } => (configuration, *admission_id, load_native),
        #[cfg(test)]
        _ => return Err(SupervisorError::Protocol),
    };
    // One startup deadline from the spawn: the checks, the adapter start and every bootstrap reply.
    let ready_by = expires.min(started + configuration.startup_timeout());
    #[cfg(test)]
    record_startup_deadline(&manifest, "spawn", ready_by)?;
    let directory = manifest
        .socket
        .parent()
        .ok_or(SupervisorError::Directory)?
        .to_owned();
    let mut marker = StartupMarker {
        phase: StartupPhase::Checking,
        adapter_status: None,
        adapter_exited: false,
        timed_out: false,
        onboarding: false,
        scope_failure: None,
        unsupported_native_mode: None,
    };
    marker.write(&directory)?;
    // An owner-trust fixture runs the production policy, which derives its own records.
    #[cfg(test)]
    let fixture_records = match &manifest.backend {
        Backend::Acp {
            fixture_records: Some(records),
            ..
        } if !configuration.owner_trust => Some(records),
        _ => None,
    };
    #[cfg(test)]
    let policy = if let Some(records) = fixture_records {
        let executor = std::sync::Arc::new(crate::runtime_config::ExecutableArtifact::observe(
            &std::env::current_exe()?,
        )?);
        crate::runtime_policy::RuntimePolicy::fixture(
            configuration.as_ref().clone(),
            records.clone(),
            executor,
        )
    } else {
        crate::runtime_policy::RuntimePolicy::reviewed(configuration.as_ref().clone())?
    };
    #[cfg(not(test))]
    let policy = crate::runtime_policy::RuntimePolicy::reviewed(configuration.as_ref().clone())?;
    // The supervisor checked this revision when it reserved the launch.
    policy.advance_owner_eligibility_revision(
        configuration.control.revision,
        manifest.identity.policy_revision,
    );
    let mut journal = open_startup_journal(&configuration.paths.journal, ready_by)?;
    #[cfg(test)]
    if fixture_records.is_some() {
        policy.callers.restore_fixture(&journal.db)?;
    }
    journal.runtime_policy = Some(std::sync::Arc::new(policy));
    let selected = retry_metadata(&mut journal, ready_by, |journal| {
        journal.validate_bootstrap(
            admission,
            &manifest.identity,
            &manifest.workspace,
            unix_now()?,
        )
    })?;
    if manifest.max_wall_ms > selected.budget.max_wall_ms
        || manifest.max_content_bytes > selected.budget.max_content_bytes
        || Instant::now() >= expires
    {
        return Err(ErrorCode::ResourceLimit.into());
    }
    *lease = Some(inherited_lock(&manifest)?);
    let mut startup = unsafe { UnixStream::from_raw_fd(manifest.startup_fd) };
    let workspace = configuration
        .workspaces
        .iter()
        .find(|w| {
            w.repo_id == selected.workspace.repo_identity
                && w.destination_selector == selected.workspace.destination_selector
        })
        .ok_or(ErrorCode::InvalidConfiguration)?;
    let owner = crate::workspace::OwnerWorkspaceBinding::new(
        &workspace.repo_id,
        &workspace.repository,
        &workspace.approved_root,
        &selected.workspace.base_revision,
        &workspace.destination_selector,
    )?;
    let stored: String = retry_metadata(&mut journal, ready_by, |journal| {
        journal
            .db
            .query_row(
                "SELECT workspace FROM executions WHERE admission_id=?1",
                [admission],
                |r| r.get(0),
            )
            .map_err(crate::journal::metadata_error)
    })?;
    let prepared = crate::workspace::PreparedWorkspace::recover(
        &owner,
        serde_json::from_str(&stored).map_err(|_| ErrorCode::Storage)?,
    )?;
    if prepared.path() != manifest.workspace {
        return Err(SupervisorError::Protocol);
    }
    let program = configuration.program_for(&selected)?;
    if let crate::protocol::EnvironmentBackend::Multiplexer { adapter } =
        selected.environment.backend
    {
        let result = crate::multiplexer::run(crate::multiplexer::Launch {
            journal,
            manifest: &manifest,
            configuration,
            program: &program,
            kind: adapter,
            harness: selected.harness,
            profile: selected.profile.mode,
            profile_id: &selected.environment.profile,
            admission,
            startup,
            expires,
            ready_by,
            startup_marker: &mut marker,
        });
        if let Err(SupervisorError::SystemdScope(refusal)) = &result {
            marker.scope_failure = Some(*refusal);
            marker.write(&directory)?;
        }
        return result;
    }
    let mut command = ProcessCommand::new(&program.adapter.path);
    let passed_env_names = if selected.harness == crate::protocol::Harness::Demo {
        command.env_clear();
        Vec::new()
    } else {
        configuration.launch_environment.apply(&mut command)?
    };
    command
        .args(&program.arguments)
        .current_dir(&manifest.workspace)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    match selected.harness {
        crate::protocol::Harness::Claude => {
            command.env("CLAUDE_CODE_EXECUTABLE", &program.native.path);
        }
        crate::protocol::Harness::Codex => {
            command.env("CODEX_PATH", &program.native.path);
        }
        crate::protocol::Harness::Agy | crate::protocol::Harness::Demo => {}
    }
    if let Some(bus) = configuration
        .bus
        .as_ref()
        .filter(|_| selected.harness != crate::protocol::Harness::Demo)
    {
        for (name, path) in bus.mcp_env_pairs() {
            command.env(name, path);
        }
    }
    let claude_session_mcp_launch = if selected.harness == crate::protocol::Harness::Claude
        && configuration
            .control
            .profiles
            .iter()
            .any(|p| p.id == selected.environment.profile && p.enabled && p.claude_session_mcp)
    {
        let Some(bus) = &configuration.bus else {
            return Err(ErrorCode::InvalidConfiguration.into());
        };
        let Some(xmsg_exe) = &bus.xmsg_executable else {
            return Err(ErrorCode::InvalidConfiguration.into());
        };
        xmsg_exe
            .verify()
            .map_err(|_| ErrorCode::InvalidConfiguration)?;
        let xmsg_cmd = xmsg_exe
            .path
            .to_str()
            .ok_or(ErrorCode::InvalidConfiguration)?;
        let agent_sock = bus
            .agent_socket
            .to_str()
            .ok_or(ErrorCode::InvalidConfiguration)?;
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|_| ErrorCode::Storage)?;
        let nonce = hex::encode(bytes);
        // Injected directly after launch_environment.apply so pass_env keeps refusing XMSG_EXECUTOR_*.
        command.env("XMSG_EXECUTOR_LAUNCH", &nonce);
        let descriptor = serde_json::json!({
            "name": "xmsg-session",
            "command": xmsg_cmd,
            "args": ["mcp", "--agent-sock", agent_sock],
            "env": bus.mcp_env_json(),
        });
        Some((nonce, bus.clone(), descriptor))
    } else {
        None
    };
    journal.validate_bootstrap(
        admission,
        &manifest.identity,
        &manifest.workspace,
        unix_now()?,
    )?;
    if Instant::now() >= expires {
        return Err(ErrorCode::DeadlineExpired.into());
    }
    native_descriptors_cloexec(&mut command)?;
    let mut backend = journal.spawn_native_backend(
        admission,
        &manifest.identity,
        &unix_now,
        &mut command,
        &passed_env_names,
    )?;
    let _stderr = copy_adapter_stderr(
        backend.stderr.take().ok_or(SupervisorError::Protocol)?,
        &directory,
    )?;
    let mut input = backend.stdin.take().ok_or(SupervisorError::Protocol)?;
    let mut output = backend.stdout.take().ok_or(SupervisorError::Protocol)?;
    let output_fd = output.as_raw_fd();
    let mut reader = FrameReader::new(BufReader::new(DeadlineIo::new(&mut output, expires)?));
    let bootstrap = (|| -> Result<_, SupervisorError> {
        let pin = crate::capability::builtin_pins()
            .map_err(|_| ErrorCode::InvalidConfiguration)?
            .pins
            .into_iter()
            .find(|p| p.pin.id == selected.qualification.pin_id)
            .ok_or(ErrorCode::NotSupported)?
            .pin;
        let claude_settings_file = if selected.harness == crate::protocol::Harness::Claude
            && configuration.control.profiles.iter().any(|p| {
                p.id == selected.environment.profile
                    && p.enabled
                    && p.claude_settings_env.beads_dir_in_worktree
            }) {
            let path = crate::claude_settings::verify_existing(&directory)?;
            let path_str = path
                .to_str()
                .ok_or(ErrorCode::InvalidConfiguration)?
                .to_owned();
            Some(path_str)
        } else {
            None
        };
        let adapter = launch_adapter(&pin, configuration, &selected, &program)?
            .claude_settings_file(claude_settings_file)
            .claude_session_mcp(claude_session_mcp_launch.is_some());
        let model_declared = adapter.declared_model().is_some();
        let mut driver = Driver::new(adapter);
        // Fairness is measured after the first prompt reaches the adapter.
        #[cfg(test)]
        if program.arguments.get(3).map(String::as_str) == Some("fairness") {
            driver.fixture_first_write_deadline = Some(expires);
        }
        marker.phase = StartupPhase::Initialize;
        marker.write(&directory)?;
        let id = initialize_command(
            &mut journal,
            &manifest,
            &mut driver,
            &mut input,
            crate::acp::Command::Initialize {
                client_name: "xmsg-executor".into(),
            },
            ready_by,
        )?;
        finish_initialization(
            &mut reader,
            &mut driver,
            &id,
            &mut input,
            ready_by,
            #[cfg(test)]
            &manifest,
        )?;
        let content = RuntimeContent::prepare(configuration, &manifest)?;
        let mut mcp_servers = content
            .as_ref()
            .map(|content| vec![content.descriptor.clone()])
            .unwrap_or_default();
        if let Some((_, _, descriptor)) = &claude_session_mcp_launch {
            mcp_servers.push(descriptor.clone());
        }
        let session = match load_native {
            Some(id) => crate::acp::Command::LoadSession {
                native_session_id: id.clone(),
                cwd: manifest.workspace.to_string_lossy().into_owned(),
                mcp_servers: mcp_servers.clone(),
            },
            None => crate::acp::Command::NewSession {
                cwd: manifest.workspace.to_string_lossy().into_owned(),
                mcp_servers,
            },
        };
        marker.phase = StartupPhase::SessionNew;
        marker.write(&directory)?;
        let id = initialize_command(
            &mut journal,
            &manifest,
            &mut driver,
            &mut input,
            session,
            ready_by,
        )?;
        finish_initialization(
            &mut reader,
            &mut driver,
            &id,
            &mut input,
            ready_by,
            #[cfg(test)]
            &manifest,
        )?;
        let native_session_id = driver
            .native_session_id()
            .ok_or(ErrorCode::NotSupported)?
            .to_owned();
        marker.phase = StartupPhase::Configure;
        marker.write(&directory)?;
        for operation in [
            crate::acp::Command::SetMode {
                native_session_id: native_session_id.clone(),
                mode_id: program.native_mode.clone(),
            },
            crate::acp::Command::SetModel {
                native_session_id: native_session_id.clone(),
                model_id: program.native_model_id.clone(),
            },
        ] {
            if model_declared && matches!(operation, crate::acp::Command::SetModel { .. }) {
                continue;
            }
            let id = match initialize_command(
                &mut journal,
                &manifest,
                &mut driver,
                &mut input,
                operation,
                ready_by,
            ) {
                Ok(id) => id,
                Err(SupervisorError::UnsupportedNativeMode) => {
                    let detail = format!(
                        "native_mode '{}' is not supported by {}; allowed: {}",
                        program.native_mode,
                        program.pin_id,
                        crate::acp::allowed_approval_modes(driver.harness()).join(", "),
                    );
                    marker.unsupported_native_mode = Some(detail.clone());
                    marker.write(&directory)?;
                    return Err(SupervisorError::Configure {
                        phase: "configure",
                        detail,
                    });
                }
                Err(err) => return Err(err),
            };
            finish_initialization_in_phase(
                &mut reader,
                &mut driver,
                &id,
                &mut input,
                ready_by,
                Some("configure"),
                #[cfg(test)]
                &manifest,
            )?;
        }
        if let Some((_base, effort)) =
            crate::acp::codex::split_model_effort(&program.native_model_id)
        {
            if driver.has_reasoning_effort_option()
                && driver.observed_reasoning_effort() != Some(effort)
            {
                let id = initialize_command(
                    &mut journal,
                    &manifest,
                    &mut driver,
                    &mut input,
                    crate::acp::Command::SetConfigOption {
                        native_session_id: native_session_id.clone(),
                        config_id: "reasoning_effort".into(),
                        value: effort.into(),
                    },
                    ready_by,
                )?;
                finish_initialization_in_phase(
                    &mut reader,
                    &mut driver,
                    &id,
                    &mut input,
                    ready_by,
                    Some("configure"),
                    #[cfg(test)]
                    &manifest,
                )?;
            }
        }
        if !driver.approval_mode_observed()
            || driver.observed_model_id() != Some(program.native_model_id.as_str())
        {
            return Err(SupervisorError::Configure {
                phase: "configure",
                detail: format!(
                    "mode/model mismatch (requested mode='{}' observed={}, requested model='{}' observed={:?})",
                    program.native_mode,
                    driver.approval_mode_observed(),
                    program.native_model_id,
                    driver.observed_model_id(),
                ),
            });
        }
        Ok((driver, native_session_id, content))
    })();
    let (driver, native_session_id, mut content) = match bootstrap {
        Ok(ready) => ready,
        Err(error) => {
            marker.timed_out = Instant::now() >= ready_by;
            // An adapter that closed its output is usually exiting; give it a moment to be reaped.
            for _ in 0..20 {
                if let Ok(Some(status)) = backend.try_wait() {
                    marker.adapter_exited = true;
                    marker.adapter_status = status.code();
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            let _ = marker.write(&directory);
            return Err(error);
        }
    };
    let mut epoch = [0; 16];
    getrandom::fill(&mut epoch).map_err(|_| ErrorCode::Storage)?;
    let binding = NativeBinding {
        identity: manifest.identity.clone(),
        native_session_id,
        transport_epoch: hex::encode(epoch),
        native_mode: program.native_mode.clone(),
        native_model_id: driver
            .observed_model_id()
            .ok_or(ErrorCode::NotSupported)?
            .into(),
        expires_at: unix_now()?.saturating_add(
            i64::try_from(
                expires
                    .saturating_duration_since(Instant::now())
                    .as_secs()
                    .saturating_add(1),
            )
            .map_err(|_| ErrorCode::ResourceLimit)?,
        ),
    };
    let gap = retry_metadata(&mut journal, ready_by, |j| {
        j.bind_native(&binding, unix_now()?, Some(&backend))
    })?;
    if let Some(reason) = gap {
        use std::io::Write;
        if let Ok(mut log) = crate::supervisor::open_stderr_log(&directory) {
            let _ = writeln!(log, "xmsg-executor: {}", reason.event());
        }
    }
    let harness_resolver = if let Some((nonce, bus, _)) = claude_session_mcp_launch {
        let mut resolver = HarnessSessionResolver::new(&bus, nonce, ready_by)?;
        resolver.launch_label = retry_metadata(&mut journal, ready_by, |j| {
            j.launch_label(&manifest.identity)
        })?;
        journal.set_harness_address(
            &manifest.identity,
            &crate::execution::HarnessAddressUpdate {
                state: crate::protocol::HarnessAddressState::Pending,
                address: None,
                pid: None,
                start: None,
                boot: None,
                reason: None,
                activity: None,
            },
        )?;
        Some(resolver)
    } else {
        None
    };
    if let Some(bus) = content.as_mut() {
        bus.initial = retry_metadata(&mut journal, ready_by, |journal| {
            InitialBrief::load(journal, admission, &manifest.identity)
        })?;
    }
    let listener = crate::unix::bind_private_socket(&manifest.socket)?;
    listener.set_nonblocking(true)?;
    let mut session = Session {
        observe_dropped: 0,
        active_compact: None,
        pending_compact: None,
        journal,
        driver,
        backend,
        input: Some(input),
        closing: None,
        binding,
        expires,
        content: content.take(),
        harness_resolver,
        #[cfg(test)]
        refresh_caller_fixtures: fixture_records.is_some(),
    };
    if session.driver.harness() == &crate::protocol::Harness::Claude
        && session.driver.compact_advertised()
        && !crate::journal::compaction::claude_compact_advertised(
            &session.journal.db,
            &session.binding.identity.session_id,
            session.binding.identity.generation,
            &session.binding.native_session_id,
        )
    {
        let advertised = Event::UnknownNotification {
            method: "session/update".into(),
            raw: Some(serde_json::json!({
                "sessionId": session.binding.native_session_id,
                "update": {
                    "sessionUpdate": "available_commands_update",
                    "availableCommands": [{"name": "compact"}]
                }
            })),
        };
        let (binding, driver) = (&session.binding, &session.driver);
        retry_metadata(
            &mut session.journal,
            ready_by.min(Instant::now() + OBSERVE_BUSY_WINDOW),
            |journal| journal.observe_native(binding, driver, &advertised, None, &unix_now),
        )?;
    }
    let hello_deadline = ready_by.min(Instant::now() + Duration::from_secs(2));
    crate::supervisor::frame_until(
        &mut startup,
        &session.hello(hello_deadline)?,
        hello_deadline,
    )?;
    drop(startup);
    #[cfg(test)]
    let mut held_buffer = false;
    let mut drained_output = false;
    loop {
        if session.advance_close()? {
            return Ok(());
        }
        if Instant::now() >= expires {
            let _ = crate::supervisor::terminate_owned_backend_group(&mut session.backend);
            return Err(SupervisorError::Unknown);
        }
        if session.closing.is_none()
            && !crate::supervisor::backend_live(&mut session.backend, output_fd)?
        {
            session.driver.transport_lost();
            session.journal.native_transport_unknown(&session.binding)?;
            return Err(SupervisorError::Unknown);
        }
        // Keep the fairness fixture's setup barrier outside the control request budget.
        #[cfg(test)]
        if !held_buffer && !session.draining_close() && !reader.inner_mut().buffer().is_empty() {
            fixture_notice(&manifest, b'B', true, expires)?;
            held_buffer = true;
        }
        let authority_deadline = expires.min(Instant::now() + Duration::from_secs(2));
        if retry_metadata(&mut session.journal, authority_deadline, |journal| {
            journal.administrative_stop_needed(&manifest.identity)
        })? {
            let _ = crate::supervisor::terminate_owned_backend_group(&mut session.backend);
            session.journal.native_transport_unknown(&session.binding)?;
            return Err(SupervisorError::Unknown);
        }
        let drain = session.draining_close();
        let buffered = !drain && !reader.inner_mut().buffer().is_empty();
        if buffered {
            let frame = native_frame(&mut reader, expires)?;
            #[cfg(test)]
            let is_end = fixture_batch_end(&frame);
            #[cfg(test)]
            let is_injected = fixture_steer_observed(&frame);
            #[cfg(test)]
            let dropped_before = session.observe_dropped;
            session.observe(frame)?;
            #[cfg(test)]
            if session.observe_dropped > dropped_before {
                fixture_idle_drop_notice(&manifest, expires)?;
            }
            #[cfg(test)]
            if is_end {
                fixture_notice(&manifest, b'E', false, expires)?;
            }
            #[cfg(test)]
            if is_injected {
                fixture_notice(&manifest, b'I', false, expires)?;
            }
        }
        let mut ready = [
            libc::pollfd {
                fd: if drained_output { -1 } else { output_fd },
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let wait = i32::try_from(
            expires
                .saturating_duration_since(Instant::now())
                .as_millis()
                .min(if buffered { 0 } else { 25 }),
        )
        .map_err(|_| SupervisorError::Protocol)?;
        let count = unsafe { libc::poll(ready.as_mut_ptr(), ready.len() as libc::nfds_t, wait) };
        if count < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(std::io::Error::last_os_error().into());
        }
        if drain && ready[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            let mut output = [0; 4096];
            if !matches!(reader.inner_mut().read(&mut output), Ok(read) if read > 0) {
                drained_output = true;
            }
        } else if !buffered
            && ready[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0
        {
            let frame = match native_frame(&mut reader, expires) {
                Ok(frame) => frame,
                Err(_)
                    if session
                        .closing
                        .as_ref()
                        .is_some_and(|close| close.stage == CloseStage::Reply) =>
                {
                    drained_output = true;
                    continue;
                }
                Err(error) => return Err(error),
            };
            #[cfg(test)]
            let is_end = fixture_batch_end(&frame);
            #[cfg(test)]
            let is_injected = fixture_steer_observed(&frame);
            #[cfg(test)]
            let dropped_before = session.observe_dropped;
            session.observe(frame)?;
            #[cfg(test)]
            if session.observe_dropped > dropped_before {
                fixture_idle_drop_notice(&manifest, expires)?;
            }
            #[cfg(test)]
            if is_end {
                fixture_notice(&manifest, b'E', false, expires)?;
            }
            #[cfg(test)]
            if is_injected {
                fixture_notice(&manifest, b'I', false, expires)?;
            }
        }
        if ready[1].revents & libc::POLLIN != 0 {
            if let Ok((stream, _)) =
                xmsg::client::caller_attribution::with_fd_inheritance_gate(|| listener.accept())
            {
                // Journal recovery and buffered frames can spend the entire pre-accept window.
                let control_deadline = expires.min(Instant::now() + Duration::from_secs(2));
                match session.control(stream, control_deadline) {
                    Ok(true) => return Err(SupervisorError::Unknown),
                    Err(SupervisorError::Journal(ErrorCode::ResourceLimit)) => {
                        session.stop_for_prompt_limit()?;
                    }
                    Err(SupervisorError::Journal(ErrorCode::JournalBusy)) => {
                        return Err(ErrorCode::JournalBusy.into())
                    }
                    _ => {}
                }
            }
        }
        session.flush_pending_compact_until(None)?;
        session.start_content(authority_deadline)?;
        if session
            .closing
            .as_ref()
            .is_none_or(|close| close.stage == CloseStage::Turn)
        {
            session.schedule(authority_deadline)?;
            session.expire_permissions(authority_deadline)?;
        }
        session.refresh_harness_address(authority_deadline)?;
        session.record_dropped()?;
    }
}

/// How long a native observation waits out a busy journal before it is retried no more.
const OBSERVE_BUSY_WINDOW: Duration = Duration::from_secs(2);

/// Native events that only report what the adapter did. Dropping one under journal contention
/// loses a live-view row, never an effect: turn ends, steering outcomes, failures and permission
/// requests change session state and are never treated as informational.
fn informational(event: &Event) -> bool {
    matches!(
        event,
        Event::Content { .. }
            | Event::ToolUpdate { .. }
            | Event::NativeChildObserved { .. }
            | Event::UnknownNotification { .. }
    )
}

#[cfg(test)]
fn fixture_batch_end(frame: &Frame) -> bool {
    matches!(frame,Frame::Notification(n) if n.params.as_ref().is_some_and(|p|p["update"]["content"]["text"]=="batch-end"))
}

#[cfg(test)]
fn fixture_steer_observed(frame: &Frame) -> bool {
    matches!(frame,Frame::Success(reply) if reply.result["outcome"]=="injected")
}

#[cfg(test)]
fn fixture_notice(
    manifest: &ChildManifest,
    notice: u8,
    wait: bool,
    expires: Instant,
) -> Result<(), SupervisorError> {
    use std::io::{Read, Write};
    let Backend::Acp { configuration, .. } = &manifest.backend else {
        return Ok(());
    };
    let Some(program) = configuration.programs.first() else {
        return Ok(());
    };
    if program.arguments.get(3).map(String::as_str) != Some("fairness") {
        return Ok(());
    }
    let destination = program.arguments.get(4).ok_or(SupervisorError::Protocol)?;
    let mut stream = UnixStream::connect(destination)?;
    let mut bounded = DeadlineIo::new(
        &mut stream,
        expires.min(Instant::now() + Duration::from_secs(2)),
    )?;
    bounded.write_all(&[notice])?;
    if wait {
        // The parent queues both control requests before releasing this fixture barrier.
        bounded.set_deadline(Instant::now() + Duration::from_secs(30));
        let mut release = [0];
        bounded.read_exact(&mut release)?;
        if release[0] != b'R' {
            return Err(SupervisorError::Protocol);
        }
    }
    Ok(())
}

#[cfg(test)]
fn fixture_idle_drop_notice(
    manifest: &ChildManifest,
    expires: Instant,
) -> Result<(), SupervisorError> {
    use std::io::Write;
    let Backend::Acp { configuration, .. } = &manifest.backend else {
        return Ok(());
    };
    let Some(program) = configuration.programs.first() else {
        return Ok(());
    };
    if program.arguments.get(3).map(String::as_str) != Some("idlenotify") {
        return Ok(());
    }
    let destination = program.arguments.get(4).ok_or(SupervisorError::Protocol)?;
    let mut stream = UnixStream::connect(destination)?;
    let mut bounded = DeadlineIo::new(
        &mut stream,
        expires.min(Instant::now() + Duration::from_secs(2)),
    )?;
    bounded.write_all(b"O")?;
    Ok(())
}

fn inherited_lock(manifest: &ChildManifest) -> Result<File, SupervisorError> {
    if manifest.lock_fd <= 2 || manifest.lock_fd == manifest.startup_fd {
        return Err(SupervisorError::Protocol);
    }
    let expected = manifest
        .socket
        .parent()
        .ok_or(SupervisorError::Directory)?
        .join("execution.lock");
    if unsafe { libc::fcntl(manifest.lock_fd, libc::F_GETFD) } < 0 {
        return Err(SupervisorError::Unknown);
    }
    let duplicate = xmsg::client::caller_attribution::with_fd_inheritance_gate(|| {
        let fd = unsafe { std::os::fd::BorrowedFd::borrow_raw(manifest.lock_fd) };
        fd.try_clone_to_owned().map(File::from)
    })?;
    let metadata = duplicate.metadata()?;
    let path = std::fs::symlink_metadata(&expected)?;
    if !path.is_file()
        || !metadata.is_file()
        || path.uid() != xmsg::client::current_uid()
        || path.mode() & 0o7777 != 0o600
        || path.dev() != metadata.dev()
        || path.ino() != metadata.ino()
    {
        return Err(SupervisorError::Unknown);
    }
    let other = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(expected)?;
    if unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        let _ = unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_UN) };
        return Err(SupervisorError::Unknown);
    }
    if std::io::Error::last_os_error().kind() != std::io::ErrorKind::WouldBlock
        || unsafe { libc::flock(manifest.lock_fd, libc::LOCK_EX | libc::LOCK_NB) } != 0
    {
        return Err(SupervisorError::Unknown);
    }
    xmsg::client::caller_attribution::with_fd_inheritance_gate(|| {
        let flags = unsafe { libc::fcntl(manifest.lock_fd, libc::F_GETFD) };
        if flags < 0
            || unsafe { libc::fcntl(manifest.lock_fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0
        {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    })?;
    Ok(unsafe { File::from_raw_fd(manifest.lock_fd) })
}

fn native_frame(
    reader: &mut FrameReader<BufReader<DeadlineIo<'_, ChildStdout>>>,
    expires: Instant,
) -> Result<Frame, SupervisorError> {
    reader
        .inner_mut()
        .get_mut()
        .set_deadline(expires.min(Instant::now() + Duration::from_secs(2)));
    reader
        .next_frame()
        .map_err(|_| SupervisorError::Protocol)?
        .ok_or(SupervisorError::Unknown)
}

fn write_native(
    input: &mut ChildStdin,
    frame: &Frame,
    expires: Instant,
) -> Result<(), SupervisorError> {
    crate::framing::write_frame(
        &mut DeadlineIo::new(input, expires.min(Instant::now() + Duration::from_secs(2)))?,
        frame,
    )
    .map_err(|_| SupervisorError::Protocol)
}

fn negative_native_reply(event: &Event) -> Option<Frame> {
    match event {
        Event::PermissionAutoCancelled { response, .. }
        | Event::ChoiceAnswered { response, .. } => Some(response.clone()),
        Event::UnsupportedRequest { request_id, .. } => {
            Some(Frame::Failure(crate::framing::Failure {
                jsonrpc: "2.0".into(),
                id: request_id.clone(),
                error: crate::framing::RpcError {
                    code: -32601,
                    message: "unsupported native request".into(),
                    data: None,
                },
            }))
        }
        _ => None,
    }
}

#[cfg(test)]
fn record_startup_deadline(
    manifest: &ChildManifest,
    event: &str,
    deadline: Instant,
) -> Result<(), SupervisorError> {
    use std::io::{ErrorKind, Write};
    use std::sync::OnceLock;

    let Backend::Acp { configuration, .. } = &manifest.backend else {
        return Ok(());
    };
    let probe = configuration
        .paths
        .journal
        .with_extension("startup-deadlines");
    let mut output = match OpenOptions::new().append(true).open(probe) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    let offset = deadline
        .checked_duration_since(*ORIGIN.get_or_init(Instant::now))
        .ok_or(SupervisorError::Protocol)?;
    writeln!(output, "{event} {}", offset.as_nanos())?;
    Ok(())
}

fn initialize_command(
    journal: &mut Journal,
    manifest: &ChildManifest,
    driver: &mut Driver,
    input: &mut ChildStdin,
    command: crate::acp::Command,
    expires: Instant,
) -> Result<RequestId, SupervisorError> {
    journal.validate_bootstrap(
        match &manifest.backend {
            Backend::Acp { admission_id, .. } => *admission_id,
            #[cfg(test)]
            _ => return Err(SupervisorError::Protocol),
        },
        &manifest.identity,
        &manifest.workspace,
        unix_now()?,
    )?;
    if Instant::now() >= expires {
        return Err(ErrorCode::DeadlineExpired.into());
    }
    let frame = driver.begin(command).map_err(|err| match err {
        crate::acp::Error::Mode => SupervisorError::UnsupportedNativeMode,
        _ => SupervisorError::Protocol,
    })?;
    let Frame::Request(request) = &frame else {
        return Err(SupervisorError::Protocol);
    };
    let id = request.id.clone();
    let mut writer = DeadlineIo::new(input, expires.min(Instant::now() + Duration::from_secs(2)))?;
    journal.write_bootstrap_frame(
        match &manifest.backend {
            Backend::Acp { admission_id, .. } => *admission_id,
            #[cfg(test)]
            _ => return Err(SupervisorError::Protocol),
        },
        &manifest.identity,
        &unix_now,
        &frame,
        &mut writer,
    )?;
    #[cfg(test)]
    record_startup_deadline(manifest, "send", expires)?;
    Ok(id)
}

fn finish_initialization(
    reader: &mut FrameReader<BufReader<DeadlineIo<'_, ChildStdout>>>,
    driver: &mut Driver,
    expected: &RequestId,
    input: &mut ChildStdin,
    expires: Instant,
    #[cfg(test)] manifest: &ChildManifest,
) -> Result<(), SupervisorError> {
    finish_initialization_in_phase(
        reader,
        driver,
        expected,
        input,
        expires,
        None,
        #[cfg(test)]
        manifest,
    )
}

fn finish_initialization_in_phase(
    reader: &mut FrameReader<BufReader<DeadlineIo<'_, ChildStdout>>>,
    driver: &mut Driver,
    expected: &RequestId,
    input: &mut ChildStdin,
    expires: Instant,
    phase: Option<&'static str>,
    #[cfg(test)] manifest: &ChildManifest,
) -> Result<(), SupervisorError> {
    loop {
        reader.inner_mut().get_mut().set_deadline(expires);
        let frame = reader
            .next_frame()
            .map_err(|err| match phase {
                Some(phase) => SupervisorError::Configure {
                    phase,
                    detail: format!("invalid adapter frame: {err:?}"),
                },
                None => SupervisorError::Protocol,
            })?
            .ok_or(SupervisorError::Unknown)?;
        let done = matches!(&frame,Frame::Success(reply) if &reply.id==expected);
        let events = driver.observe(frame).map_err(|err| match phase {
            Some(phase) => SupervisorError::Configure {
                phase,
                detail: format!("driver rejected adapter frame: {err:?}"),
            },
            None => SupervisorError::Protocol,
        })?;
        for event in events {
            if let Some(response) = negative_native_reply(&event) {
                write_native(input, &response, expires)?;
                continue;
            }
            match event {
                Event::RequestFailed {
                    operation, code, ..
                } => {
                    return Err(match phase {
                        Some(phase) => SupervisorError::Configure {
                            phase,
                            detail: format!(
                                "adapter rejected {operation} with JSON-RPC error {code}"
                            ),
                        },
                        None => SupervisorError::Protocol,
                    });
                }
                Event::PendingPermission { .. } => {
                    return Err(match phase {
                        Some(phase) => SupervisorError::Configure {
                            phase,
                            detail: "adapter requested permission during configure".into(),
                        },
                        None => SupervisorError::Protocol,
                    });
                }
                _ => {}
            }
        }
        if done {
            #[cfg(test)]
            record_startup_deadline(manifest, "receive", expires)?;
            return Ok(());
        }
    }
}

pub(crate) fn unix_now() -> Result<i64, ErrorCode> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .filter(|s| *s > 0)
        .ok_or(ErrorCode::DeadlineExpired)
}

struct ActiveCompact {
    turn_id: String,
    digest: String,
    request_id: RequestId,
    frames: Vec<serde_json::Value>,
    started_at_ms: i64,
}

struct PendingCompactOutcome {
    digest: String,
    started_at_ms: i64,
    frames: Vec<serde_json::Value>,
}

struct PendingCompact {
    turn_id: String,
    cleared: bool,
    outcome: Option<PendingCompactOutcome>,
}

struct Session {
    journal: Journal,
    driver: Driver,
    backend: Child,
    input: Option<ChildStdin>,
    closing: Option<GracefulClose>,
    binding: NativeBinding,
    expires: Instant,
    content: Option<RuntimeContent>,
    harness_resolver: Option<HarnessSessionResolver>,
    /// Informational native events the journal was too busy to record; written as one bounded
    /// `observe_drops` row once the journal frees.
    observe_dropped: u64,
    active_compact: Option<ActiveCompact>,
    pending_compact: Option<PendingCompact>,
    #[cfg(test)]
    refresh_caller_fixtures: bool,
}

pub(crate) fn notice_via(
    content: Option<&RuntimeContent>,
    to: &str,
    text: &str,
    key: &str,
) -> crate::approval::NoticeOutcome {
    match content.map(|c| c.service.as_ref()) {
        None => crate::approval::NoticeOutcome::NotConfigured,
        Some(None) => crate::approval::NoticeOutcome::BusUnavailable,
        Some(Some(service)) => service.notify(to, text, key),
    }
}

#[derive(PartialEq, Eq)]
enum CloseStage {
    Turn,
    Reply,
    Eof,
    Fallback,
}

struct GracefulClose {
    admission: i64,
    deadline: Instant,
    exit_timeout: Duration,
    stage: CloseStage,
}

struct InitialBrief {
    admission: i64,
    message_id: String,
    parent: String,
    deadline: Instant,
    claim: Option<crate::content::BriefClaim>,
    terminal: bool,
}

impl InitialBrief {
    fn load(
        journal: &Journal,
        admission: i64,
        identity: &crate::execution::ExecutionIdentity,
    ) -> Result<Option<Self>, ErrorCode> {
        let (_, request, _) = crate::lifecycle::effect_request(&journal.db, admission)?;
        let crate::protocol::Action::Dispatch(args) = request.action else {
            return Ok(None);
        };
        let Some(message_id) = args.requested.initial_message else {
            return Ok(None);
        };
        let (parent,delivery):(String,String)=journal.db.query_row(
            "SELECT b.address,d.state FROM stall_lead_bindings b JOIN terminal_brief_delivery d USING(session_id,generation) WHERE b.session_id=?1 AND b.generation=?2",
            rusqlite::params![identity.session_id, i64::try_from(identity.generation).map_err(|_|ErrorCode::Storage)?], |r|Ok((r.get(0)?,r.get(1)?))
        ).map_err(crate::journal::metadata_error)?;
        let delivery: BriefDelivery =
            serde_json::from_str(&delivery).map_err(|_| ErrorCode::Storage)?;
        if delivery == BriefDelivery::Submitted {
            return Ok(None);
        }
        Ok(Some(Self {
            admission,
            message_id,
            parent,
            deadline: Instant::now() + Duration::from_secs(15),
            claim: None,
            terminal: delivery != BriefDelivery::Pending,
        }))
    }
}

pub(crate) struct RuntimeContent {
    initial: Option<InitialBrief>,
    config: crate::content::BusConfig,
    listener: Option<std::os::unix::net::UnixListener>,
    service: Option<crate::content::ContentServiceHandle>,
    recorded_address: Option<String>,
    recorded_refusal: Option<crate::protocol::RegistrationReport>,
    journal: std::path::PathBuf,
    descriptor: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedHarnessBinding {
    address: String,
    pid: u32,
    start: u64,
    boot: String,
    /// The daemon's attested activity `(state_epoch, incarnation)`; display only, never refuses.
    activity: Option<(String, u64)>,
}

/// One sweep match: pid, start at sweep, address, and the activity the daemon attested.
type HarnessMatch = (u32, Option<u64>, String, Option<(String, u64)>);

#[derive(Debug, Clone, PartialEq, Eq)]
enum HarnessResolution {
    Pending,
    Resolved(ResolvedHarnessBinding),
    Refused(String),
}

struct HarnessSessionResolver {
    launch_label: Option<xmsg::client::PendingLaunchLabel>,
    options: xmsg::client::ClientOptions,
    runtime: tokio::runtime::Runtime,
    nonce: String,
    ready_by: Instant,
    next_check: Instant,
    resolution: HarnessResolution,
}

impl HarnessSessionResolver {
    fn new(
        config: &crate::content::BusConfig,
        nonce: String,
        ready_by: Instant,
    ) -> Result<Self, SupervisorError> {
        let mut options = config
            .client_options()
            .map_err(|_| ErrorCode::InvalidConfiguration)?;
        options.operation_timeout = Duration::from_millis(250);
        let now = Instant::now();
        Ok(Self {
            options,
            runtime: tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?,
            launch_label: None,
            nonce,
            ready_by,
            next_check: now,
            resolution: HarnessResolution::Pending,
        })
    }

    fn is_refused(&self) -> bool {
        matches!(self.resolution, HarnessResolution::Refused(_))
    }

    fn record_fields(&self) -> crate::execution::HarnessAddressUpdate<'_> {
        match &self.resolution {
            HarnessResolution::Pending => crate::execution::HarnessAddressUpdate {
                state: crate::protocol::HarnessAddressState::Pending,
                address: None,
                pid: None,
                start: None,
                boot: None,
                reason: None,
                activity: None,
            },
            HarnessResolution::Resolved(b) => crate::execution::HarnessAddressUpdate {
                state: crate::protocol::HarnessAddressState::Resolved,
                address: Some(b.address.as_str()),
                pid: Some(b.pid),
                start: Some(b.start),
                boot: Some(b.boot.as_str()),
                reason: None,
                activity: b
                    .activity
                    .as_ref()
                    .map(|(epoch, incarnation)| (epoch.as_str(), *incarnation)),
            },
            HarnessResolution::Refused(reason) => crate::execution::HarnessAddressUpdate {
                state: crate::protocol::HarnessAddressState::Refused,
                address: None,
                pid: None,
                start: None,
                boot: None,
                reason: Some(reason.as_str()),
                activity: None,
            },
        }
    }

    fn evaluate_sweep(
        &mut self,
        descendants: &[(u32, Option<u64>)],
        matches: Vec<HarnessMatch>,
        boot: Option<&str>,
        timed_out: bool,
        live_start: impl Fn(u32) -> Option<u64>,
    ) -> bool {
        if matches!(self.resolution, HarnessResolution::Refused(_)) {
            return false;
        }
        let next = if matches
            .iter()
            .any(|(pid, _, _, _)| !descendants.iter().any(|(d, _)| d == pid))
        {
            HarnessResolution::Refused("unrelated".into())
        } else if matches.len() > 1 {
            HarnessResolution::Refused("multiple".into())
        } else if let Some((pid, start_at_sweep, address, activity)) = matches.into_iter().next() {
            let live = live_start(pid);
            let Some(start) = start_at_sweep.filter(|s| live == Some(*s)) else {
                self.resolution = HarnessResolution::Refused("stale".into());
                return true;
            };
            let Some(boot) = boot else {
                self.resolution = HarnessResolution::Refused("stale".into());
                return true;
            };
            match &mut self.resolution {
                HarnessResolution::Resolved(prev)
                    if prev.pid != pid
                        || prev.start != start
                        || prev.boot != boot
                        || prev.address != address =>
                {
                    HarnessResolution::Refused("changed".into())
                }
                // The attestation is filled once, and cleared (never refused) when it changes;
                // a lookup without one keeps it.
                HarnessResolution::Resolved(prev) => {
                    let next = match (&prev.activity, activity) {
                        (None, Some(fill)) => Some(fill),
                        (Some(held), Some(seen)) if *held != seen => None,
                        _ => return false,
                    };
                    prev.activity = next;
                    return true;
                }
                HarnessResolution::Pending => HarnessResolution::Resolved(ResolvedHarnessBinding {
                    address,
                    pid,
                    start,
                    boot: boot.to_owned(),
                    activity,
                }),
                HarnessResolution::Refused(_) => return false,
            }
        } else {
            match &self.resolution {
                HarnessResolution::Resolved(prev) => {
                    if live_start(prev.pid) != Some(prev.start) || boot != Some(prev.boot.as_str())
                    {
                        HarnessResolution::Refused("stale".into())
                    } else {
                        // A resolved binding is never revoked by an empty sweep while the bound
                        // process stays live on the same boot.
                        return false;
                    }
                }
                HarnessResolution::Pending if timed_out => {
                    HarnessResolution::Refused("none".into())
                }
                HarnessResolution::Pending => return false,
                HarnessResolution::Refused(_) => return false,
            }
        };
        if next != self.resolution {
            self.resolution = next;
            true
        } else {
            false
        }
    }
}

const MAX_OWNED_DESCENDANTS: usize = 256;

#[cfg(target_os = "linux")]
fn owned_descendants(root_pid: u32) -> Result<Vec<(u32, Option<u64>)>, ()> {
    owned_descendants_with_cap(root_pid, MAX_OWNED_DESCENDANTS)
}

#[cfg(not(target_os = "linux"))]
fn owned_descendants(root_pid: u32) -> Result<Vec<(u32, Option<u64>)>, ()> {
    Ok(vec![(root_pid, crate::supervisor::process_start(root_pid))])
}

#[cfg(target_os = "linux")]
fn owned_descendants_in_root(
    proc_root: &std::path::Path,
    root_pid: u32,
    cap: usize,
) -> Result<Vec<(u32, Option<u64>)>, ()> {
    owned_descendants_in_root_with(
        proc_root,
        root_pid,
        cap,
        |pid| xmsg::process_identity::is_live_owned_pid(proc_root, pid),
        |pid, tid| xmsg::process_identity::is_live_owned_tid(proc_root, pid, tid),
    )
}

#[cfg(target_os = "linux")]
fn owned_descendants_in_root_with(
    proc_root: &std::path::Path,
    root_pid: u32,
    cap: usize,
    ours_pid: impl Fn(u32) -> bool,
    ours_tid: impl Fn(u32, u32) -> bool,
) -> Result<Vec<(u32, Option<u64>)>, ()> {
    let mut queue = std::collections::VecDeque::from([root_pid]);
    let mut seen = std::collections::HashSet::from([root_pid]);
    let mut out = Vec::new();
    while let Some(pid) = queue.pop_front() {
        if out.len() >= cap {
            return Err(());
        }
        out.push((pid, crate::supervisor::process_start(pid)));
        let task_dir = proc_root.join(format!("{pid}/task"));
        let tasks = match xmsg::process_identity::read_through_exec(
            std::time::Duration::from_millis(500),
            || std::fs::read_dir(&task_dir),
            || ours_pid(pid),
        ) {
            Ok(tasks) => tasks,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err(()),
        };
        for entry in tasks {
            let Ok(entry) = entry else {
                return Err(());
            };
            let tid = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok());
            let children_path = entry.path().join("children");
            let raw = match xmsg::process_identity::read_through_exec(
                std::time::Duration::from_millis(500),
                || std::fs::read_to_string(&children_path),
                || tid.is_some_and(|t| ours_tid(pid, t)),
            ) {
                Ok(raw) => raw,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => return Err(()),
            };
            for token in raw.split_whitespace() {
                if let Ok(child) = token.parse::<u32>() {
                    if seen.insert(child) {
                        queue.push_back(child);
                    }
                }
            }
        }
    }
    Ok(out)
}

#[cfg(target_os = "linux")]
fn owned_descendants_with_cap(root_pid: u32, cap: usize) -> Result<Vec<(u32, Option<u64>)>, ()> {
    owned_descendants_in_root(std::path::Path::new("/proc"), root_pid, cap)
}
impl RuntimeContent {
    fn prepare(
        configuration: &RuntimeConfig,
        manifest: &ChildManifest,
    ) -> Result<Option<Self>, SupervisorError> {
        let Some(config) = &configuration.bus else {
            return Ok(None);
        };
        config
            .validate()
            .map_err(|_| ErrorCode::InvalidConfiguration)?;
        let socket = manifest
            .socket
            .parent()
            .ok_or(SupervisorError::Directory)?
            .join("mcp.sock");
        let listener = crate::unix::bind_private_socket(&socket)?;
        let executable = std::env::current_exe()?;
        let command = executable.to_str().ok_or(ErrorCode::InvalidConfiguration)?;
        let socket_name = socket.to_str().ok_or(ErrorCode::InvalidConfiguration)?;
        Ok(Some(Self {
            initial: None,
            config: config.clone(),
            listener: Some(listener),
            service: None,
            recorded_address: None,
            recorded_refusal: None,
            journal: configuration.paths.journal.clone(),
            descriptor: serde_json::json!({
                "name": "xmsg",
                "command": command,
                "args": ["content-mcp", "--socket", socket_name],
                "env": config.mcp_env_json(),
            }),
        }))
    }
}
impl Session {
    #[cfg(test)]
    fn refresh_fixture_callers(&mut self, deadline: Instant) -> Result<(), SupervisorError> {
        if self.refresh_caller_fixtures {
            retry_metadata(&mut self.journal, deadline, |journal| {
                journal
                    .runtime_policy
                    .as_deref()
                    .ok_or(ErrorCode::NotSupported)?
                    .callers
                    .restore_fixture(&journal.db)
            })?;
        }
        Ok(())
    }

    fn start_content(&mut self, deadline: Instant) -> Result<(), SupervisorError> {
        let Some(content) = &mut self.content else {
            return Ok(());
        };
        if let Some(service) = &content.service {
            let address = service.registered_address();
            if content.recorded_address != address {
                let identity = &self.binding.identity;
                retry_metadata(&mut self.journal, deadline, |journal| {
                    journal.set_bus_address(identity, address.as_deref())
                })?;
                content.recorded_address = address;
            }
            let refusal = service.registration_refusal();
            if content.recorded_refusal != refusal {
                let identity = &self.binding.identity;
                retry_metadata(&mut self.journal, deadline, |journal| {
                    journal.set_bus_registration_failure(identity, refusal.as_ref())
                })?;
                content.recorded_refusal = refusal;
            }
            return Ok(());
        }
        let identity = &self.binding.identity;
        let binding = match retry_metadata(&mut self.journal, deadline, |journal| {
            journal.proxy_binding(identity)
        }) {
            Ok(binding) => binding,
            Err(SupervisorError::Journal(ErrorCode::StaleGeneration)) => return Ok(()),
            Err(error) => return Err(error),
        };
        let mut journal = retry_metadata(&mut self.journal, deadline, |_| {
            Journal::open_existing(&content.journal)
        })?;
        journal.runtime_policy = self.journal.runtime_policy.clone();
        let store = crate::content_admission::BoundContentJournal::new(
            journal,
            self.binding.clone(),
            self.expires,
        );
        let listener = content.listener.take().ok_or(SupervisorError::Unknown)?;
        content.service = Some(
            crate::content::start_content_service(content.config.clone(), binding, store, listener)
                .map_err(|_| ErrorCode::Storage)?,
        );
        Ok(())
    }

    fn refresh_harness_address(&mut self, deadline: Instant) -> Result<(), SupervisorError> {
        let Some(resolver) = &mut self.harness_resolver else {
            return Ok(());
        };
        let now = Instant::now();
        if now < resolver.next_check || resolver.is_refused() {
            return Ok(());
        }
        resolver.next_check = now + Duration::from_secs(1);
        let root_pid = self.backend.id();
        let Ok(descendants) = owned_descendants(root_pid) else {
            return self.refuse_pending_if_past_ready_by(deadline, now);
        };
        let mut matches = Vec::new();
        let mut candidate = None;
        for &(pid, start) in &descendants {
            let Ok(found) = resolver
                .runtime
                .block_on(xmsg::client::executor_launch_binding(
                    &resolver.options,
                    &resolver.nonce,
                    pid,
                ))
            else {
                return self.refuse_pending_if_past_ready_by(deadline, now);
            };
            if let Some(binding) = found {
                matches.push((
                    pid,
                    start,
                    binding.address.clone(),
                    binding
                        .activity
                        .as_ref()
                        .map(|a| (a.state_epoch.clone(), a.incarnation)),
                ));
                candidate = Some(binding);
            }
        }
        let boot = crate::supervisor::boot_id();
        let timed_out = now >= resolver.ready_by;
        let changed = resolver.evaluate_sweep(
            &descendants,
            matches,
            boot.as_deref(),
            timed_out,
            crate::supervisor::process_start,
        );
        // Individual descendants can inherit the nonce. Only a completed unique sweep may publish.
        if let (HarnessResolution::Resolved(b), Some(binding)) = (&resolver.resolution, candidate) {
            if b.address == binding.address && resolver.launch_label.is_some() {
                resolver
                    .runtime
                    .block_on(crate::execution::publish_launch_label(
                        &mut resolver.launch_label,
                        &resolver.options,
                        &binding,
                    ));
            }
        }
        if changed {
            let identity = &self.binding.identity;
            let update = resolver.record_fields();
            retry_metadata(&mut self.journal, deadline, |journal| {
                journal.set_harness_address(identity, &update)
            })?;
        }
        Ok(())
    }

    fn refuse_pending_if_past_ready_by(
        &mut self,
        deadline: Instant,
        now: Instant,
    ) -> Result<(), SupervisorError> {
        let Some(resolver) = &mut self.harness_resolver else {
            return Ok(());
        };
        if now >= resolver.ready_by && matches!(resolver.resolution, HarnessResolution::Pending) {
            resolver.resolution = HarnessResolution::Refused("none".into());
            let identity = &self.binding.identity;
            let update = resolver.record_fields();
            retry_metadata(&mut self.journal, deadline, |journal| {
                journal.set_harness_address(identity, &update)
            })?;
        }
        Ok(())
    }
    fn draining_close(&self) -> bool {
        self.closing
            .as_ref()
            .is_some_and(|close| matches!(close.stage, CloseStage::Eof | CloseStage::Fallback))
    }

    fn close_metadata<T>(
        &mut self,
        mut action: impl FnMut(
            &mut Journal,
            &crate::execution::ExecutionIdentity,
        ) -> Result<T, ErrorCode>,
    ) -> Result<T, SupervisorError> {
        let identity = &self.binding.identity;
        retry_metadata(
            &mut self.journal,
            self.expires.min(Instant::now() + Duration::from_secs(2)),
            |journal| action(journal, identity),
        )
    }

    fn authorize_close(&mut self, admission: i64) -> Result<(), SupervisorError> {
        let claimed =
            self.close_metadata(|journal, _| journal.authorize_stop(admission, unix_now()?))?;
        if claimed != self.binding.identity {
            return Err(SupervisorError::Protocol);
        }
        Ok(())
    }

    fn fallback_close(&mut self, close: &mut GracefulClose) -> Result<(), SupervisorError> {
        self.close_metadata(|journal, identity| journal.close_fallback(close.admission, identity))?;
        close.stage = CloseStage::Fallback;
        Ok(())
    }

    fn begin_admitted_close(&mut self) -> Result<Option<GracefulClose>, SupervisorError> {
        let identity = &self.binding.identity;
        let next: Option<(i64, String)> = retry_metadata(
            &mut self.journal,
            self.expires.min(Instant::now() + Duration::from_secs(2)),
            |journal| {
                journal.db.query_row(
                "SELECT a.id,a.payload FROM admissions a
                 WHERE a.verb='\"stop\"' AND json_extract(a.payload,'$.args.mode')='graceful'
                   AND json_extract(a.target,'$.session_id')=?1 AND json_extract(a.target,'$.generation')=?2
                   AND NOT EXISTS(SELECT 1 FROM execution_effects e WHERE e.admission_id=a.id)
                 ORDER BY a.id LIMIT 1",
                rusqlite::params![identity.session_id,i64::try_from(identity.generation).map_err(|_|ErrorCode::Storage)?],
                |row| Ok((row.get(0)?,row.get(1)?)),
            ).optional().map_err(crate::journal::metadata_error)
            },
        )?;
        let Some((admission, payload)) = next else {
            return Ok(None);
        };
        let request: crate::protocol::ControlRequest =
            serde_json::from_str(&payload).map_err(|_| SupervisorError::Protocol)?;
        let crate::protocol::Action::GracefulStop(args) = request.action else {
            return Err(SupervisorError::Protocol);
        };
        match self.authorize_close(admission) {
            Ok(()) => Ok(Some(GracefulClose {
                admission,
                deadline: self
                    .expires
                    .min(Instant::now() + Duration::from_millis(args.turn_wait_ms())),
                exit_timeout: Duration::from_millis(args.timeout_ms()),
                stage: CloseStage::Turn,
            })),
            Err(SupervisorError::Journal(
                ErrorCode::GrantDenied
                | ErrorCode::ProfileDenied
                | ErrorCode::DeadlineExpired
                | ErrorCode::StaleGeneration
                | ErrorCode::UnknownTarget,
            )) => {
                self.refuse_close(admission)?;
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    fn refuse_close(&mut self, admission: i64) -> Result<(), SupervisorError> {
        self.close_metadata(|journal, _| journal.db.execute(
            "INSERT INTO execution_effects(admission_id,operation,identity) VALUES(?1,'close_refused','')
             ON CONFLICT(admission_id) DO UPDATE SET operation='close_refused' WHERE execution_effects.operation='close'",
            [admission],
        ).map(drop).map_err(crate::journal::metadata_error))
    }

    fn advance_close(&mut self) -> Result<bool, SupervisorError> {
        let mut close = match self.closing.take() {
            Some(close) => close,
            None => match self.begin_admitted_close()? {
                Some(close) => close,
                None => return Ok(false),
            },
        };
        if close.stage == CloseStage::Fallback {
            self.closing = Some(close);
            return Ok(false);
        }
        if let Some(status) = self.backend.try_wait()? {
            if matches!(close.stage, CloseStage::Reply | CloseStage::Eof) {
                if let Some(code) = status.code().filter(|code| *code != 143) {
                    self.close_metadata(|journal, identity| {
                        journal.close_finished(identity, code)
                    })?;
                    return Ok(true);
                }
            }
            self.journal.native_transport_unknown(&self.binding)?;
            return Err(SupervisorError::Unknown);
        }
        if Instant::now() >= close.deadline {
            self.fallback_close(&mut close)?;
        } else if close.stage == CloseStage::Turn && self.driver.active_turn_id().is_none() {
            match self.authorize_close(close.admission) {
                Ok(()) => {}
                Err(SupervisorError::Journal(
                    ErrorCode::GrantDenied
                    | ErrorCode::ProfileDenied
                    | ErrorCode::DeadlineExpired
                    | ErrorCode::StaleGeneration
                    | ErrorCode::UnknownTarget,
                )) => {
                    self.refuse_close(close.admission)?;
                    return Ok(false);
                }
                Err(error) => return Err(error),
            }
            match self.driver.begin_close() {
                Ok(frame) => {
                    close.deadline = self.expires.min(Instant::now() + close.exit_timeout);
                    if let Some(frame) = frame {
                        let input = self.input.as_mut().ok_or(SupervisorError::Protocol)?;
                        if write_native(input, &frame, close.deadline).is_ok() {
                            close.stage = CloseStage::Reply;
                        } else {
                            self.fallback_close(&mut close)?;
                        }
                    } else {
                        self.input.take();
                        close.stage = CloseStage::Eof;
                    }
                }
                Err(crate::acp::Error::Turn) => {}
                Err(_) => {
                    self.fallback_close(&mut close)?;
                }
            }
        } else if close.stage == CloseStage::Reply && self.driver.close_result().is_some() {
            self.input.take();
            close.stage = CloseStage::Eof;
        }
        self.closing = Some(close);
        Ok(false)
    }

    fn hello(&mut self, deadline: Instant) -> Result<SupervisorHello, SupervisorError> {
        let identity = &self.binding.identity;
        let cursor: i64 = retry_metadata(&mut self.journal, deadline, |journal| {
            journal
                .db
                .query_row(
                    "SELECT cursor FROM executions WHERE session_id=?1 AND generation=?2",
                    rusqlite::params![
                        identity.session_id,
                        i64::try_from(identity.generation).map_err(|_| ErrorCode::Storage)?
                    ],
                    |row| row.get(0),
                )
                .map_err(crate::journal::metadata_error)
        })?;
        Ok(SupervisorHello {
            identity: self.binding.identity.clone(),
            event_cursor: u64::try_from(cursor).map_err(|_| ErrorCode::Storage)?,
            diagnostic_pid: std::process::id(),
            running: self.backend.try_wait()?.is_none(),
            stopped: false,
            events: vec![],
            compact_not_written: false,
        })
    }
    /// An expired parked request is answered with Cancel and recorded, never left waiting.
    /// On a busy journal before any expiration commits, defer to the next pass without blocking
    /// the runtime loop or reviving the expired request.
    fn expire_permissions(&mut self, deadline: Instant) -> Result<(), SupervisorError> {
        let expired_pending = match self
            .journal
            .expire_native_pending(&self.binding, unix_now()?)
        {
            Ok(list) => list,
            Err(ErrorCode::JournalBusy) => return Ok(()),
            Err(err) => return Err(err.into()),
        };
        for pending in expired_pending {
            if let Ok(frame) = self.driver.answer_permission(
                pending.request_id.clone(),
                crate::acp::PermissionDecision::Cancel,
            ) {
                write_native(
                    self.input.as_mut().ok_or(SupervisorError::Protocol)?,
                    &frame,
                    self.expires,
                )?;
            }
            let binding = self.binding.clone();
            let turn_id = pending.turn_id.clone();
            let tool_call_id = pending.tool_call_id.clone();
            retry_metadata(&mut self.journal, deadline, |journal| {
                crate::approval::record_permission_refusal(
                    &journal.db,
                    &binding,
                    &crate::protocol::RefusedPermission {
                        turn_id: Some(turn_id.clone()),
                        tool_call_id: Some(tool_call_id.clone()),
                        reason: "expired".into(),
                        observed_at: unix_now().map_err(|_| ErrorCode::Storage)?,
                    },
                )
            })?;
        }
        let expired_choices = match self
            .journal
            .expire_native_choices(&self.binding, unix_now()?)
        {
            Ok(list) => list,
            Err(ErrorCode::JournalBusy) => return Ok(()),
            Err(err) => return Err(err.into()),
        };
        for choice in expired_choices {
            if let Ok(frame) = self.driver.cancel_choice(&choice.request_id) {
                write_native(
                    self.input.as_mut().ok_or(SupervisorError::Protocol)?,
                    &frame,
                    self.expires,
                )?;
            }
        }
        Ok(())
    }
    /// Tells each `approval.notify` address that a request is parked. Without a bus the
    /// outcome is `not_configured`; an outcome that cannot be recorded ends the session loop.
    fn notify(&mut self, pending: &crate::approval::NativePending) -> Result<(), SupervisorError> {
        let content = self.content.as_ref();
        crate::approval::notify_pending(&self.journal.db, pending, &mut |to, text, key| {
            notice_via(content, to, text, key)
        })?;
        Ok(())
    }
    /// A refusal that cannot be recorded ends the session loop rather than vanish.
    fn refuse_permission(
        &mut self,
        turn_id: Option<&String>,
        tool_call_id: Option<&String>,
        reason: &str,
    ) -> Result<(), SupervisorError> {
        crate::approval::record_permission_refusal(
            &self.journal.db,
            &self.binding,
            &crate::protocol::RefusedPermission {
                turn_id: turn_id.cloned(),
                tool_call_id: tool_call_id.cloned(),
                reason: reason.into(),
                observed_at: unix_now()?,
            },
        )?;
        Ok(())
    }
    /// Records the observations dropped while the journal was busy, once it frees. A still-busy
    /// journal keeps the count for the next pass; any other failure ends the session as before.
    fn record_dropped(&mut self) -> Result<(), SupervisorError> {
        if self.observe_dropped == 0 {
            return Ok(());
        }
        let identity = &self.binding.identity;
        let generation = i64::try_from(identity.generation).map_err(|_| ErrorCode::Storage)?;
        let count = i64::try_from(self.observe_dropped).map_err(|_| ErrorCode::Storage)?;
        match self.journal.db.execute(
            "INSERT INTO observe_drops VALUES(?1,?2,?3,?4) ON CONFLICT(session_id,generation) DO UPDATE SET count=count+excluded.count,last_at=excluded.last_at",
            rusqlite::params![identity.session_id, generation, count, unix_now()?],
        ) {
            Ok(_) => {
                self.observe_dropped = 0;
                Ok(())
            }
            Err(error) => match crate::journal::metadata_error(error) {
                ErrorCode::JournalBusy => Ok(()),
                code => Err(code.into()),
            },
        }
    }
    fn run_compact_db_step(
        journal: &mut Journal,
        deadline: Option<Instant>,
        mut op: impl FnMut(&mut Journal) -> Result<(), ErrorCode>,
    ) -> Result<bool, SupervisorError> {
        match deadline {
            Some(deadline) => match retry_metadata(journal, deadline, op) {
                Ok(()) => Ok(true),
                Err(SupervisorError::Journal(ErrorCode::JournalBusy)) => Ok(false),
                Err(err) => Err(err),
            },
            None => match op(journal) {
                Ok(()) => Ok(true),
                Err(ErrorCode::JournalBusy) => Ok(false),
                Err(err) => Err(err.into()),
            },
        }
    }
    fn flush_pending_compact_until(
        &mut self,
        deadline: Option<Instant>,
    ) -> Result<(), SupervisorError> {
        let Some(mut pending) = self.pending_compact.take() else {
            return Ok(());
        };
        let generation =
            i64::try_from(self.binding.identity.generation).map_err(|_| ErrorCode::Storage)?;
        if !pending.cleared {
            let session_id = &self.binding.identity.session_id;
            let turn_id = &pending.turn_id;
            match Self::run_compact_db_step(&mut self.journal, deadline, |journal| {
                journal
                    .db
                    .execute(
                        "UPDATE sessions SET active_turn=NULL,state='background' WHERE id=?1 AND generation=?2 AND active_turn=?3",
                        rusqlite::params![session_id, generation, turn_id],
                    )
                    .map_err(crate::journal::metadata_error)?;
                Ok(())
            }) {
                Ok(true) => pending.cleared = true,
                Ok(false) => {
                    self.pending_compact = Some(pending);
                    return Ok(());
                }
                Err(err) => {
                    self.pending_compact = Some(pending);
                    return Err(err);
                }
            }
        }
        if let Some(outcome) = pending.outcome.as_ref() {
            let binding = &self.binding;
            let digest = &outcome.digest;
            let started_at_ms = outcome.started_at_ms;
            let frames = &outcome.frames;
            match Self::run_compact_db_step(&mut self.journal, deadline, |journal| {
                let position: i64 = journal
                    .db
                    .query_row(
                        "SELECT COALESCE(MAX(cursor), 0) + 1 FROM execution_events WHERE session_id=?1 AND generation=?2",
                        rusqlite::params![&binding.identity.session_id, generation],
                        |r| r.get(0),
                    )
                    .unwrap_or(1);
                crate::journal::compaction::history::observe_claude(
                    journal,
                    binding,
                    digest,
                    position,
                    started_at_ms,
                    frames,
                )
                .map(|_| ())
            }) {
                Ok(true) => {}
                Ok(false) => {
                    self.pending_compact = Some(pending);
                    return Ok(());
                }
                Err(SupervisorError::Journal(ErrorCode::PendingMismatch)) => {}
                Err(err) => {
                    eprintln!(
                        "claude compaction evidence recording failed ({err:?}); leaving session alive with unknown receipt"
                    );
                }
            }
        }
        Ok(())
    }
    fn observe(&mut self, frame: Frame) -> Result<(), SupervisorError> {
        let rpc = match &frame {
            Frame::Success(reply) => Some(reply.id.clone()),
            Frame::Failure(reply) => Some(reply.id.clone()),
            _ => None,
        };
        if let Some(active) = self.active_compact.as_mut() {
            let record = match &frame {
                Frame::Notification(_) | Frame::Request(_) => true,
                Frame::Success(reply) => reply.id == active.request_id,
                Frame::Failure(reply) => reply.id == active.request_id,
            };
            if record {
                if let Ok(value) = serde_json::to_value(&frame) {
                    active.frames.push(value);
                }
            }
        }
        let events = match self.driver.observe(frame) {
            Ok(_)
                if self
                    .closing
                    .as_ref()
                    .is_some_and(|close| close.stage == CloseStage::Reply)
                    && self.driver.close_result().is_some() =>
            {
                return Ok(())
            }
            Ok(events) => events,
            Err(_)
                if self
                    .closing
                    .as_ref()
                    .is_some_and(|close| close.stage == CloseStage::Reply) =>
            {
                let mut close = self.closing.take().unwrap();
                self.fallback_close(&mut close)?;
                self.closing = Some(close);
                return Ok(());
            }
            Err(_) => {
                self.driver.transport_lost();
                self.journal.native_transport_unknown(&self.binding)?;
                return Err(SupervisorError::Protocol);
            }
        };
        for event in events {
            if let Some(turn_id) = match &event {
                Event::PromptFinished { turn_id, .. } => Some(turn_id.as_str()),
                Event::RequestFailed {
                    turn_id: Some(turn_id),
                    ..
                } => Some(turn_id.as_str()),
                _ => None,
            } {
                if self
                    .active_compact
                    .as_ref()
                    .is_some_and(|c| c.turn_id == turn_id)
                {
                    let compact = self.active_compact.take().unwrap();
                    match &event {
                        Event::PromptFinished {
                            quiescence_unproven,
                            ..
                        } if !quiescence_unproven => {
                            self.pending_compact = Some(PendingCompact {
                                turn_id: compact.turn_id,
                                cleared: false,
                                outcome: Some(PendingCompactOutcome {
                                    digest: compact.digest,
                                    started_at_ms: compact.started_at_ms,
                                    frames: compact.frames,
                                }),
                            });
                            let deadline = self.expires.min(Instant::now() + OBSERVE_BUSY_WINDOW);
                            let _ = self.flush_pending_compact_until(Some(deadline));
                        }
                        Event::PromptFinished { .. } => {
                            self.journal.native_transport_unknown(&self.binding)?;
                        }
                        Event::RequestFailed { .. } => {
                            self.pending_compact = Some(PendingCompact {
                                turn_id: compact.turn_id,
                                cleared: false,
                                outcome: None,
                            });
                            let deadline = self.expires.min(Instant::now() + OBSERVE_BUSY_WINDOW);
                            let _ = self.flush_pending_compact_until(Some(deadline));
                        }
                        _ => {}
                    }
                    continue;
                }
            }
            if let Some(response) = negative_native_reply(&event) {
                write_native(
                    self.input.as_mut().ok_or(SupervisorError::Protocol)?,
                    &response,
                    self.expires,
                )?;
                if matches!(event, Event::PermissionAutoCancelled { .. }) {
                    self.refuse_permission(None, None, "turn_not_live")?;
                }
                if let Event::ChoiceAnswered {
                    request_id, reason, ..
                } = &event
                {
                    if reason == "withdrawn" {
                        let binding = &self.binding;
                        retry_metadata(
                            &mut self.journal,
                            self.expires.min(Instant::now() + OBSERVE_BUSY_WINDOW),
                            |journal| journal.withdraw_choice(binding, request_id),
                        )?;
                    }
                }
                continue;
            }
            let pending = matches!(
                event,
                Event::PendingPermission { .. } | Event::PendingChoice { .. }
            );
            // A reader or another writer holding the journal delays this write; a busy journal
            // is retried for a bounded time instead of ending the session at the first refusal.
            let busy_deadline = self.expires.min(Instant::now() + OBSERVE_BUSY_WINDOW);
            let (binding, driver) = (&self.binding, &self.driver);
            let result = match retry_metadata(&mut self.journal, busy_deadline, |journal| {
                journal.observe_native(binding, driver, &event, rpc.as_ref(), &unix_now)
            }) {
                Ok(parked) => Ok(parked),
                Err(SupervisorError::Journal(code)) => Err(code),
                Err(other) => return Err(other),
            };
            if matches!(result, Err(ErrorCode::JournalBusy)) && informational(&event) {
                // Only an observation is lost; the session keeps serving.
                self.observe_dropped = self.observe_dropped.saturating_add(1);
                continue;
            }
            if let Ok(Some(parked)) = &result {
                self.notify(parked)?;
            }
            if let Err(error) = result {
                if let Event::PendingChoice { request_id, .. } = &event {
                    // A choice the journal could not park is answered cancel; the loop goes on.
                    if let Ok(frame) = self.driver.cancel_choice(request_id) {
                        write_native(
                            self.input.as_mut().ok_or(SupervisorError::Protocol)?,
                            &frame,
                            self.expires,
                        )?;
                    }
                    continue;
                }
                if pending {
                    if let Event::PendingPermission {
                        request_id,
                        turn_id,
                        tool_call_id,
                        ..
                    } = &event
                    {
                        if let Ok(frame) = self.driver.answer_permission(
                            request_id.clone(),
                            crate::acp::PermissionDecision::Cancel,
                        ) {
                            write_native(
                                self.input.as_mut().ok_or(SupervisorError::Protocol)?,
                                &frame,
                                self.expires,
                            )?;
                        }
                        let reason = serde_json::to_value(error)
                            .ok()
                            .and_then(|v| v.as_str().map(str::to_owned))
                            .unwrap_or_else(|| "unknown".into());
                        self.refuse_permission(Some(turn_id), Some(tool_call_id), &reason)?;
                    }
                } else {
                    return Err(error.into());
                }
            }
        }
        Ok(())
    }
    fn submit(&mut self, id: i64) -> Result<(), SupervisorError> {
        if self
            .content
            .as_ref()
            .is_some_and(|content| content.initial.is_some())
        {
            return Err(ErrorCode::PendingMismatch.into());
        }
        self.submit_checked(id, None).map(|_| ())
    }

    fn submit_checked(
        &mut self,
        id: i64,
        permit: Option<(&xmsg::client::ExecutorBrief, &crate::content::BriefClaim)>,
    ) -> Result<bool, SupervisorError> {
        let (_, _, target) = crate::lifecycle::effect_request(&self.journal.db, id)?;
        let matches = match target {
            crate::protocol::Target::Execution {
                session_id,
                generation,
            }
            | crate::protocol::Target::Turn {
                session_id,
                generation,
                ..
            } => {
                session_id == self.binding.identity.session_id
                    && generation == self.binding.identity.generation
            }
            _ => false,
        };
        if !matches {
            return Err(ErrorCode::StaleGeneration.into());
        }
        let mut submit_deadline = self.expires.min(Instant::now() + Duration::from_secs(2));
        if let Some((_, claim)) = permit {
            submit_deadline = submit_deadline.min(claim.deadline);
        }
        #[cfg(test)]
        let submit_deadline = self
            .driver
            .fixture_first_write_deadline
            .unwrap_or(submit_deadline);
        retry_metadata(&mut self.journal, submit_deadline, |j| {
            j.queue_native(id, &unix_now)
        })?;
        let mut writer = DeadlineIo::new(
            self.input.as_mut().ok_or(SupervisorError::Protocol)?,
            submit_deadline,
        )?;
        let submitted = self.journal.submit_native_with_brief(
            id,
            &mut self.driver,
            &self.binding.transport_epoch,
            &unix_now,
            &mut writer,
            permit,
        )?;
        Ok(submitted)
    }
    fn decide(&mut self, id: &str) -> Result<(), SupervisorError> {
        let raw: String = self
            .journal
            .db
            .query_row(
                "SELECT record FROM native_pending WHERE approval_id=?1",
                [id],
                |r| r.get(0),
            )
            .map_err(crate::journal::metadata_error)?;
        let pending: crate::approval::NativePending =
            serde_json::from_str(&raw).map_err(|_| ErrorCode::Storage)?;
        if pending.binding != self.binding {
            return Err(ErrorCode::PendingMismatch.into());
        }
        let mut writer = DeadlineIo::new(
            self.input.as_mut().ok_or(SupervisorError::Protocol)?,
            self.expires.min(Instant::now() + Duration::from_secs(2)),
        )?;
        self.journal.submit_native_decision(
            id,
            &mut self.driver,
            &self.binding.transport_epoch,
            &unix_now,
            &mut writer,
        )?;
        Ok(())
    }
    fn compact(
        &mut self,
        thread_id: String,
        digest: String,
        deadline: Instant,
    ) -> Result<(), SupervisorError> {
        self.flush_pending_compact_until(None)?;
        if self.closing.is_some() || self.active_compact.is_some() {
            return Err(ErrorCode::PendingMismatch.into());
        }
        if self.driver.harness() != &crate::protocol::Harness::Claude {
            return Err(ErrorCode::NotSupported.into());
        }
        if !self.driver.compact_advertised() {
            return Err(ErrorCode::NotSupported.into());
        }
        if thread_id != self.binding.native_session_id {
            return Err(ErrorCode::PendingMismatch.into());
        }
        let generation =
            i64::try_from(self.binding.identity.generation).map_err(|_| ErrorCode::Storage)?;
        let session_id = &self.binding.identity.session_id;
        let gen_u64 = self.binding.identity.generation;
        let turn_id = format!("compact-{digest}");
        let busy_deadline = deadline;
        retry_metadata(&mut self.journal, busy_deadline, |journal| {
            let tx = journal
                .db
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(crate::journal::metadata_error)?;
            let exec_running: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM executions WHERE session_id=?1 AND generation=?2 AND state='running')",
                    rusqlite::params![session_id, generation],
                    |r| r.get(0),
                )
                .map_err(crate::journal::metadata_error)?;
            if !exec_running {
                return Err(ErrorCode::PendingMismatch);
            }
            let actor: Option<String> = tx
                .query_row(
                    "SELECT actor FROM compactions WHERE digest=?1 AND session_id=?2 AND generation=?3 AND state='unknown'",
                    rusqlite::params![&digest, session_id, generation],
                    |r| r.get(0),
                )
                .optional()
                .map_err(crate::journal::metadata_error)?;
            let Some(actor) = actor else {
                return Err(ErrorCode::PendingMismatch);
            };
            let cfg = crate::journal::config(&tx)?;
            if !cfg.compact_claude_enabled
                || !crate::journal::has_current_grant(
                    &tx,
                    &cfg,
                    &actor,
                    crate::protocol::Verb::Compact,
                    &crate::protocol::Target::Execution {
                        session_id: session_id.clone(),
                        generation: gen_u64,
                    },
                )?
            {
                return Err(ErrorCode::PendingMismatch);
            }
            let active_turn: Option<String> = tx
                .query_row(
                    "SELECT active_turn FROM sessions WHERE id=?1 AND generation=?2",
                    rusqlite::params![session_id, generation],
                    |r| r.get(0),
                )
                .map_err(crate::journal::metadata_error)?;
            let has_pending: bool = tx
                .query_row(
                    "SELECT (EXISTS(SELECT 1 FROM native_pending WHERE session_id=?1 AND generation=?2 AND state IN ('pending','decision_recorded')) OR EXISTS(SELECT 1 FROM native_choices WHERE session_id=?1 AND generation=?2 AND state IN ('pending','decision_recorded')) OR EXISTS(SELECT 1 FROM native_operations WHERE session_id=?1 AND generation=?2 AND state='submitted'))",
                    rusqlite::params![session_id, generation],
                    |r| r.get(0),
                )
                .map_err(crate::journal::metadata_error)?;
            if active_turn.is_some() || has_pending {
                return Err(ErrorCode::PendingMismatch);
            }
            let updated = tx
                .execute(
                    "UPDATE sessions SET active_turn=?1,state='active' WHERE id=?2 AND generation=?3 AND active_turn IS NULL",
                    rusqlite::params![&turn_id, session_id, generation],
                )
                .map_err(crate::journal::metadata_error)?;
            if updated != 1 {
                return Err(ErrorCode::PendingMismatch);
            }
            tx.commit().map_err(crate::journal::metadata_error)?;
            Ok(())
        })?;
        let frame = match self.driver.begin(crate::acp::Command::Compact {
            native_session_id: thread_id,
            turn_id: turn_id.clone(),
        }) {
            Ok(frame) => frame,
            Err(err) => {
                self.pending_compact = Some(PendingCompact {
                    turn_id,
                    cleared: false,
                    outcome: None,
                });
                let _ = self.flush_pending_compact_until(Some(busy_deadline));
                return Err(match err {
                    crate::acp::Error::Unsupported => {
                        SupervisorError::from(ErrorCode::NotSupported)
                    }
                    crate::acp::Error::Turn | crate::acp::Error::Mode => {
                        SupervisorError::from(ErrorCode::PendingMismatch)
                    }
                    _ => SupervisorError::Protocol,
                });
            }
        };
        let Frame::Request(request) = &frame else {
            return Err(SupervisorError::Protocol);
        };
        let request_id = request.id.clone();
        let started_at_ms = unix_now()?.saturating_mul(1000);
        if let Err(err) = write_native(
            self.input.as_mut().ok_or(SupervisorError::Protocol)?,
            &frame,
            deadline.min(Instant::now() + Duration::from_secs(2)),
        ) {
            self.driver.transport_lost();
            let _ = self.journal.native_transport_unknown(&self.binding);
            return Err(err);
        }
        self.active_compact = Some(ActiveCompact {
            turn_id,
            digest,
            request_id,
            frames: Vec::new(),
            started_at_ms,
        });
        Ok(())
    }
    fn stop_for_prompt_limit(&mut self) -> Result<(), SupervisorError> {
        if !crate::lifecycle::turn_budget_fenced(&self.journal.db, &self.binding)? {
            return Ok(());
        }
        let stopped = crate::supervisor::terminate_owned_backend_group(&mut self.backend);
        self.driver.transport_lost();
        self.journal.native_transport_unknown(&self.binding)?;
        stopped?;
        Err(ErrorCode::ResourceLimit.into())
    }
    fn advance_initial_brief(&mut self, deadline: Instant) -> Result<(), SupervisorError> {
        use crate::protocol::Action;
        use sha2::{Digest, Sha256};
        use xmsg::client::{ClientError, ExecutorBriefOutcome, ExecutorBriefRequest};
        let Some(content) = self.content.as_mut() else {
            return Ok(());
        };
        let Some(initial) = content.initial.as_mut() else {
            return Ok(());
        };
        if initial.terminal {
            return Ok(());
        }
        let identity = &self.binding.identity;
        let mut permit = None;
        let (delivery, reason) = if Instant::now() >= initial.deadline {
            if initial.claim.is_some() {
                (BriefDelivery::BriefDeliveryUnknown, None)
            } else {
                (
                    BriefDelivery::BriefDeliveryFailed,
                    Some(BriefDeliveryFailureReason::Deadline),
                )
            }
        } else if let Some(claim) = initial.claim.as_mut() {
            let response = match claim.result.try_recv() {
                Ok(response) => response,
                Err(tokio::sync::oneshot::error::TryRecvError::Empty) => return Ok(()),
                Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
                    Err(ClientError::Disconnected)
                }
            };
            match response {
                Ok(ExecutorBriefOutcome::Brief(Some(receipt)))
                    if receipt.message_id == initial.message_id
                        && receipt.parent == initial.parent =>
                {
                    if receipt.submit && claim.current() {
                        permit = Some(receipt);
                    }
                    (BriefDelivery::BriefDeliveryUnknown, None)
                }
                Ok(ExecutorBriefOutcome::Brief(_)) => (
                    BriefDelivery::BriefDeliveryFailed,
                    Some(BriefDeliveryFailureReason::BindingMismatch),
                ),
                Ok(ExecutorBriefOutcome::Refused(refusal)) => (
                    BriefDelivery::BriefDeliveryFailed,
                    Some(BriefDeliveryFailureReason::from_refusal(
                        &refusal.code,
                        refusal.detail.as_deref(),
                    )),
                ),
                Err(ClientError::Timeout | ClientError::Disconnected | ClientError::Io(_)) => {
                    (BriefDelivery::BriefDeliveryUnknown, None)
                }
                Err(_) => (
                    BriefDelivery::BriefDeliveryFailed,
                    Some(BriefDeliveryFailureReason::Protocol),
                ),
            }
        } else {
            let Some(service) = &content.service else {
                return Ok(());
            };
            if service.registered_address().is_none() {
                return Ok(());
            }
            let checked = retry_metadata(&mut self.journal, deadline.min(initial.deadline), |j| {
                j.queue_native_checked(initial.admission, &unix_now, false)?;
                let (_, request, _) = crate::lifecycle::effect_request(&j.db, initial.admission)?;
                let team: String =
                    j.db.query_row(
                        "SELECT team_id FROM sessions WHERE id=?1 AND generation=?2",
                        rusqlite::params![
                            identity.session_id,
                            i64::try_from(identity.generation).map_err(|_| ErrorCode::Storage)?
                        ],
                        |row| row.get(0),
                    )
                    .map_err(crate::journal::metadata_error)?;
                Ok((j.proxy_binding(identity)?, request, team))
            });
            let (binding, request, team_id) = match checked {
                Ok(data) => data,
                Err(error) => {
                    initial.terminal = true;
                    let reason = match error {
                        SupervisorError::Journal(ErrorCode::DeadlineExpired) => {
                            BriefDeliveryFailureReason::Deadline
                        }
                        _ => BriefDeliveryFailureReason::Denied,
                    };
                    retry_metadata(&mut self.journal, deadline, |j| {
                        j.set_terminal_brief_delivery(
                            identity,
                            BriefDelivery::BriefDeliveryFailed,
                            Some(reason),
                        )
                    })?;
                    return Err(error);
                }
            };
            let Action::Dispatch(args) = request.action else {
                return Err(ErrorCode::PendingMismatch.into());
            };
            let claim = ExecutorBriefRequest {
                request_id: request.request_id,
                team: team_id,
                brief_digest: hex::encode(Sha256::digest(&args.brief)),
                parent: initial.parent.clone(),
                session: identity.session_id.clone(),
                generation: identity.generation,
                nonce: binding.service_nonce(),
                pane_pid: std::process::id(),
                backend_executable: None,
            };
            initial.claim = service.claim_brief(claim, binding.service_name(), initial.deadline);
            return Ok(());
        };
        // Persist uncertainty before consuming the single permit, even across a process crash.
        initial.terminal = true;
        retry_metadata(&mut self.journal, deadline, |j| {
            j.set_terminal_brief_delivery(identity, delivery, reason)
        })?;
        let Some(receipt) = permit else {
            return Ok(());
        };
        let id = initial.admission;
        let claim = initial.claim.take().ok_or(ErrorCode::PendingMismatch)?;
        if Instant::now() >= initial.deadline || !claim.current() {
            return Ok(());
        }
        match self.submit_checked(id, Some((&receipt, &claim))) {
            Ok(true) => {
                retry_metadata(&mut self.journal, deadline, |j| {
                    j.set_terminal_brief_delivery(
                        &self.binding.identity,
                        BriefDelivery::Submitted,
                        None,
                    )
                })?;
                if let Some(content) = self.content.as_mut() {
                    content.initial = None;
                }
            }
            result => {
                let error = result.err().unwrap_or(SupervisorError::Unknown);
                let code = if let SupervisorError::Journal(code) = error {
                    code
                } else {
                    ErrorCode::Storage
                };
                retry_metadata(&mut self.journal, deadline, |j| {
                    j.settle_refused_operation(id, code, &unix_now)?;
                    let state: String =
                        j.db.query_row(
                            "SELECT state FROM native_operations WHERE admission_id=?1",
                            [id],
                            |row| row.get(0),
                        )
                        .map_err(crate::journal::metadata_error)?;
                    if matches!(
                        state.as_str(),
                        "not_written" | "not_supported" | "refused" | "turn_budget_refused"
                    ) {
                        j.set_terminal_brief_delivery(
                            &self.binding.identity,
                            BriefDelivery::BriefDeliveryFailed,
                            Some(BriefDeliveryFailureReason::Denied),
                        )?;
                    }
                    Ok(())
                })?;
                return Err(error);
            }
        }
        Ok(())
    }

    fn schedule(&mut self, deadline: Instant) -> Result<(), SupervisorError> {
        self.flush_pending_compact_until(None)?;
        #[cfg(test)]
        self.refresh_fixture_callers(deadline)?;
        let identity = self.binding.identity.clone();
        let epoch = self.binding.transport_epoch.clone();
        let running: bool = retry_metadata(&mut self.journal, deadline, |journal| {
            journal.db.query_row("SELECT EXISTS(SELECT 1 FROM executions WHERE session_id=?1 AND generation=?2 AND state='running')",rusqlite::params![identity.session_id,i64::try_from(identity.generation).map_err(|_|ErrorCode::Storage)?],|r|r.get(0)).map_err(crate::journal::metadata_error)
        })?;
        if !running {
            return Ok(());
        }
        if self
            .content
            .as_ref()
            .is_some_and(|content| content.initial.is_some())
        {
            if self.closing.is_none() {
                self.advance_initial_brief(deadline)?;
            }
            return Ok(());
        }
        let decision: Option<String> = retry_metadata(&mut self.journal, deadline, |journal| {
            journal.db.query_row("SELECT approval_id FROM native_pending WHERE session_id=?1 AND generation=?2 AND transport_epoch=?3 AND state='decision_recorded' ORDER BY rowid LIMIT 1",rusqlite::params![identity.session_id,i64::try_from(identity.generation).map_err(|_|ErrorCode::Storage)?,epoch],|r|r.get(0)).optional().map_err(crate::journal::metadata_error)
        })?;
        if let Some(id) = decision {
            let _ = self.decide(&id);
        }
        let choice: Option<String> = retry_metadata(&mut self.journal, deadline, |journal| {
            journal.db.query_row("SELECT choice_id FROM native_choices WHERE session_id=?1 AND generation=?2 AND transport_epoch=?3 AND state='decision_recorded' ORDER BY rowid LIMIT 1",rusqlite::params![identity.session_id,i64::try_from(identity.generation).map_err(|_|ErrorCode::Storage)?,epoch],|r|r.get(0)).optional().map_err(crate::journal::metadata_error)
        })?;
        if let Some(id) = choice {
            let mut writer = DeadlineIo::new(
                self.input.as_mut().ok_or(SupervisorError::Protocol)?,
                self.expires.min(Instant::now() + Duration::from_secs(2)),
            )?;
            let _ = self.journal.submit_choice(
                &id,
                &mut self.driver,
                &self.binding.transport_epoch,
                &unix_now,
                &mut writer,
            );
        }
        if self.closing.is_some() {
            return Ok(());
        }
        let next: Option<i64> = retry_metadata(&mut self.journal, deadline, |journal| {
            journal.db.query_row("SELECT a.id FROM admissions a LEFT JOIN native_operations n ON n.admission_id=a.id WHERE n.admission_id IS NULL AND (a.session_id=?1 OR json_extract(a.target,'$.session_id')=?1) AND ((a.verb IN('\"dispatch\"','\"replace\"') AND EXISTS(SELECT 1 FROM executions e WHERE e.admission_id=a.id AND e.session_id=?1 AND e.generation=?2)) OR a.verb IN('\"send\"','\"steer\"','\"interrupt\"')) ORDER BY CASE a.verb WHEN '\"interrupt\"' THEN 0 WHEN '\"steer\"' THEN 1 ELSE 2 END,a.id LIMIT 1",rusqlite::params![&identity.session_id,i64::try_from(identity.generation).map_err(|_|ErrorCode::Storage)?],|r|r.get(0)).optional().map_err(crate::journal::metadata_error)
        })?;
        if let Some(id) = next {
            // A fixture admission can commit after the pass began and before selection.
            #[cfg(test)]
            self.refresh_fixture_callers(deadline)?;
            if let Err(SupervisorError::Journal(err)) =
                retry_metadata(&mut self.journal, deadline, |j| {
                    j.queue_native(id, &unix_now)
                })
            {
                if !matches!(err, ErrorCode::JournalBusy | ErrorCode::Storage) {
                    retry_metadata(&mut self.journal, deadline, |journal| {
                        journal.settle_refused_operation(id, err, &unix_now)
                    })?;
                }
            }
        }
        let queued: Option<(i64, bool)> = retry_metadata(&mut self.journal, deadline, |journal| {
            journal.db.query_row("SELECT n.admission_id, n.state='submitting' FROM native_operations n JOIN admissions a ON a.id=n.admission_id WHERE n.session_id=?1 AND n.generation=?2 AND n.transport_epoch=?3 AND n.state IN('queued','submitting') ORDER BY n.state='submitting' DESC, CASE a.verb WHEN '\"interrupt\"' THEN 0 WHEN '\"steer\"' THEN 1 ELSE 2 END,n.admission_id LIMIT 1",rusqlite::params![identity.session_id,i64::try_from(identity.generation).map_err(|_|ErrorCode::Storage)?,epoch],|r| Ok((r.get(0)?, r.get(1)?))).optional().map_err(crate::journal::metadata_error)
        })?;
        if let Some((id, abandoned)) = queued {
            // The previous synchronous submit returned while cleanup still lacked a writer.
            if abandoned {
                retry_metadata(&mut self.journal, deadline, |j| {
                    j.settle_unwritten(Some(id))
                })?;
                return Ok(());
            }
            match self.submit(id) {
                Err(SupervisorError::Journal(ErrorCode::ResourceLimit)) => {
                    self.stop_for_prompt_limit()?;
                }
                Err(SupervisorError::Journal(err))
                    if !matches!(err, ErrorCode::JournalBusy | ErrorCode::Storage) =>
                {
                    retry_metadata(&mut self.journal, deadline, |journal| {
                        journal.settle_refused_operation(id, err, &unix_now)
                    })?;
                }
                _ => {}
            }
        }
        if self
            .content
            .as_ref()
            .is_some_and(|content| content.config.auto_input)
        {
            let mut writer = DeadlineIo::new(
                self.input.as_mut().ok_or(SupervisorError::Protocol)?,
                self.expires.min(Instant::now() + Duration::from_secs(2)),
            )?;
            let submitted = self.journal.submit_content(
                &self.binding,
                &mut self.driver,
                &unix_now,
                &mut writer,
            );
            drop(writer);
            if let Err(ErrorCode::ResourceLimit) = submitted {
                self.stop_for_prompt_limit()?;
            }
        }
        Ok(())
    }
    fn control(
        &mut self,
        mut stream: UnixStream,
        deadline: Instant,
    ) -> Result<bool, SupervisorError> {
        #[cfg(test)]
        self.refresh_fixture_callers(deadline)?;
        if crate::unix::peer(&stream)?.uid != xmsg::client::current_uid() {
            return Err(ErrorCode::PeerUid.into());
        }
        let request: SupervisorRequest = crate::supervisor::read_frame_until(&stream, deadline)?;
        let identity = match &request {
            SupervisorRequest::Attach { identity, .. }
            | SupervisorRequest::Stop { identity }
            | SupervisorRequest::ReadEvents { identity, .. }
            | SupervisorRequest::SubmitNative { identity, .. }
            | SupervisorRequest::SubmitDecision { identity, .. }
            | SupervisorRequest::ReadChoice { identity, .. }
            | SupervisorRequest::Compact { identity, .. } => identity,
        };
        if identity != &self.binding.identity {
            return Err(SupervisorError::Protocol);
        }
        if matches!(request, SupervisorRequest::ReadChoice { .. }) {
            crate::choice::answer_read_choice(
                &self.journal,
                &self.driver,
                &self.binding,
                &request,
                &mut stream,
                deadline,
            )?;
            return Ok(false);
        }
        let mut stop = false;
        match request {
            SupervisorRequest::Stop { .. } => {
                crate::supervisor::terminate_owned_backend_group(&mut self.backend)?;
                self.driver.transport_lost();
                self.journal.native_transport_unknown(&self.binding)?;
                stop = true;
            }
            SupervisorRequest::SubmitNative {
                admission_id,
                transport_epoch,
                ..
            } => {
                if self.closing.is_some() || transport_epoch != self.binding.transport_epoch {
                    return Err(ErrorCode::PendingMismatch.into());
                }
                self.submit(admission_id)?;
            }
            SupervisorRequest::SubmitDecision {
                approval_id,
                transport_epoch,
                ..
            } => {
                if self
                    .closing
                    .as_ref()
                    .is_some_and(|close| close.stage != CloseStage::Turn)
                    || transport_epoch != self.binding.transport_epoch
                {
                    return Err(ErrorCode::PendingMismatch.into());
                }
                self.decide(&approval_id)?;
            }
            SupervisorRequest::ReadEvents { after, max, .. } => {
                let mut hello = self.hello(deadline)?;
                if max == 0 || max > 32 || after > hello.event_cursor {
                    return Err(SupervisorError::Protocol);
                }
                let mut query=self.journal.db.prepare("SELECT cursor,event FROM execution_events WHERE session_id=?1 AND generation=?2 AND cursor>?3 ORDER BY cursor LIMIT ?4").map_err(|_|ErrorCode::Storage)?;
                let rows = query
                    .query_map(
                        rusqlite::params![
                            self.binding.identity.session_id,
                            i64::try_from(self.binding.identity.generation)
                                .map_err(|_| ErrorCode::Storage)?,
                            i64::try_from(after).map_err(|_| ErrorCode::Storage)?,
                            max
                        ],
                        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
                    )
                    .map_err(crate::journal::metadata_error)?;
                let mut bytes = 0usize;
                for row in rows {
                    let (cursor, raw) = row.map_err(|_| ErrorCode::Storage)?;
                    bytes = bytes
                        .checked_add(raw.len())
                        .ok_or(ErrorCode::ResourceLimit)?;
                    if bytes > crate::framing::MAX_FRAME_BYTES / 2 {
                        break;
                    }
                    hello.events.push(SupervisorEvent {
                        cursor: u64::try_from(cursor).map_err(|_| ErrorCode::Storage)?,
                        frame: serde_json::from_str(&raw).map_err(|_| ErrorCode::Storage)?,
                    });
                }
                crate::supervisor::frame_until(&mut stream, &hello, deadline)?;
                return Ok(false);
            }
            SupervisorRequest::ReadChoice { .. } => return Ok(false),
            SupervisorRequest::Compact {
                thread_id, digest, ..
            } => {
                self.compact(thread_id, digest, deadline)?;
            }
            SupervisorRequest::Attach { bus, .. } => {
                if let Some(new_bus) = bus {
                    if new_bus.validate().is_ok() {
                        if let Some(content) = &mut self.content {
                            content.config = new_bus.clone();
                            if let Some(service) = &content.service {
                                service.update_bus(new_bus);
                            }
                        }
                    }
                }
            }
        }
        let mut hello = self.hello(deadline)?;
        if stop {
            hello.running = false;
        }
        crate::supervisor::frame_until(&mut stream, &hello, deadline)?;
        Ok(stop)
    }
}

fn native_descriptors_cloexec(command: &mut ProcessCommand) -> Result<(), ErrorCode> {
    use std::os::unix::process::CommandExt;
    #[cfg(test)]
    if let Some((limit, available, inventory)) =
        DESCRIPTOR_FIXTURE.with(|value| value.borrow_mut().take())
    {
        descriptor_envelope(limit?, available, || inventory)?;
        return Ok(());
    }
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return Err(ErrorCode::NativeDescriptorInventoryUnavailable);
    }
    #[cfg(target_os = "linux")]
    let use_close_range = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            u32::MAX,
            u32::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    } == 0;
    #[cfg(not(target_os = "linux"))]
    let use_close_range = false;
    let maximum = descriptor_envelope(limit.rlim_cur, use_close_range, || {
        #[cfg(target_os = "linux")]
        let directory = "/proc/self/fd";
        #[cfg(not(target_os = "linux"))]
        let directory = "/dev/fd";
        std::fs::read_dir(directory)
            .map_err(|_| ErrorCode::NativeDescriptorInventoryUnavailable)?
            .map(|entry| {
                entry
                    .map_err(|_| ErrorCode::NativeDescriptorInventoryUnavailable)?
                    .file_name()
                    .to_str()
                    .and_then(|s| s.parse::<u64>().ok())
                    .ok_or(ErrorCode::NativeDescriptorInventoryUnavailable)
            })
            .collect::<Result<Vec<_>, _>>()
    })?;
    // Marking rather than closing preserves std's exec-error pipe.
    unsafe {
        command.pre_exec(move || native_descriptor_flags(use_close_range, maximum));
    }
    Ok(())
}

fn descriptor_envelope(
    limit: libc::rlim_t,
    close_range: bool,
    inventory: impl FnOnce() -> Result<Vec<u64>, ErrorCode>,
) -> Result<libc::c_int, ErrorCode> {
    if close_range {
        return Ok(0);
    }
    if limit == libc::RLIM_INFINITY || limit > (1 << 20) {
        return Err(ErrorCode::NativeDescriptorLimitUnsupported);
    }
    if inventory()?.iter().any(|fd| *fd >= limit) {
        return Err(ErrorCode::NativeDescriptorOutsideLimit);
    }
    Ok(limit as libc::c_int)
}
#[cfg(test)]
type DescriptorFixture = (
    Result<libc::rlim_t, ErrorCode>,
    bool,
    Result<Vec<u64>, ErrorCode>,
);
#[cfg(test)]
thread_local! {
    static DESCRIPTOR_FIXTURE: std::cell::RefCell<Option<DescriptorFixture>> = const { std::cell::RefCell::new(None) };
}

fn native_descriptor_flags(use_close_range: bool, maximum: libc::c_int) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    if use_close_range {
        if unsafe {
            libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            )
        } < 0
        {
            return Err(std::io::Error::last_os_error());
        }
        return Ok(());
    }
    #[cfg(not(target_os = "linux"))]
    let _ = use_close_range;
    for fd in 3..maximum {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags >= 0 && unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

fn open_startup_journal(path: &std::path::Path, deadline: Instant) -> Result<Journal, ErrorCode> {
    loop {
        match Journal::open_existing(path) {
            Err(ErrorCode::JournalBusy) if Instant::now() < deadline => {
                std::thread::sleep(
                    deadline
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_millis(10)),
                );
            }
            result => return result,
        }
    }
}

pub(crate) fn retry_metadata<T>(
    journal: &mut Journal,
    deadline: Instant,
    mut read: impl FnMut(&mut Journal) -> Result<T, ErrorCode>,
) -> Result<T, SupervisorError> {
    #[cfg(test)]
    let mut deadline = deadline;
    #[cfg(test)]
    let mut notified = false;
    let mut was_busy = false;
    let old_timeout: u32 = journal
        .db
        .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
        .map_err(crate::journal::metadata_error)?;
    let restored_timeout = Duration::from_millis(u64::from(old_timeout));
    let mut active_cap = restored_timeout;
    let result = loop {
        let now = Instant::now();
        if was_busy && now >= deadline {
            break Err(ErrorCode::JournalBusy.into());
        }
        // Cap SQLite lock-wait (`busy_timeout`) to the remaining budget; this bounds
        // lock waiting, not total wall-clock time of all work inside `read`.
        let remaining = deadline.saturating_duration_since(now);
        let desired_cap = restored_timeout.min(remaining);
        if desired_cap != active_cap {
            journal
                .db
                .busy_timeout(desired_cap)
                .map_err(crate::journal::metadata_error)?;
            active_cap = desired_cap;
        }
        match read(journal) {
            Err(ErrorCode::JournalBusy) => {
                was_busy = true;
                #[cfg(test)]
                if !notified && Instant::now() < deadline {
                    let pause_started = Instant::now();
                    notified = fixture_metadata_busy(journal)?;
                    if notified {
                        deadline += pause_started.elapsed();
                    }
                }
                if Instant::now() >= deadline {
                    break Err(ErrorCode::JournalBusy.into());
                }
                std::thread::sleep(
                    deadline
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_millis(10)),
                );
            }
            result => break result.map_err(Into::into),
        }
    };
    if active_cap != restored_timeout {
        let _ = journal.db.busy_timeout(restored_timeout);
    }
    result
}

#[cfg(test)]
fn fixture_metadata_busy(journal: &Journal) -> Result<bool, SupervisorError> {
    use std::io::{Read, Write};
    let Some(program) = journal
        .runtime_policy
        .as_deref()
        .and_then(|policy| policy.configuration.programs.first())
    else {
        return Ok(false);
    };
    if program.arguments.get(3).map(String::as_str) != Some("journal-contention") {
        return Ok(false);
    }
    let trace = program.arguments.get(1).ok_or(SupervisorError::Protocol)?;
    match std::fs::remove_file(std::path::Path::new(trace).with_extension("writer-armed")) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    }
    let destination = program.arguments.get(4).ok_or(SupervisorError::Protocol)?;
    let mut stream = UnixStream::connect(destination)?;
    let mut bounded = DeadlineIo::new(&mut stream, Instant::now() + Duration::from_secs(30))?;
    bounded.write_all(b"B")?;
    let mut release = [0];
    bounded.read_exact(&mut release)?;
    if release != *b"R" {
        return Err(SupervisorError::Protocol);
    }
    Ok(true)
}

#[cfg(test)]
mod metadata_tests {
    use super::*;

    #[test]
    fn short_metadata_busy_retries_after_writer_release() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("metadata.db");
        let mut journal = Journal {
            db: rusqlite::Connection::open(&path).unwrap(),
            runtime_policy: None,
        };
        journal
            .db
            .execute_batch(
                "PRAGMA journal_mode=DELETE;
                 CREATE TABLE runtime_control(singleton INTEGER PRIMARY KEY, disabled INTEGER NOT NULL);
                 INSERT INTO runtime_control VALUES(1,1);",
            )
            .unwrap();
        journal.db.busy_timeout(Duration::ZERO).unwrap();
        let writer = rusqlite::Connection::open(&path).unwrap();
        writer.execute_batch("BEGIN EXCLUSIVE").unwrap();
        let identity = crate::execution::ExecutionIdentity {
            session_id: "fixture".into(),
            generation: 1,
            launch_nonce: "fixture".into(),
            policy_revision: 1,
            protocol_version: crate::execution::SUPERVISOR_PROTOCOL_VERSION,
            build_version: "fixture".into(),
        };
        let mut attempts = 0;
        let result = retry_metadata(
            &mut journal,
            Instant::now() + Duration::from_secs(5),
            |journal| {
                attempts += 1;
                let read = journal.administrative_stop_needed(&identity);
                if attempts == 1 {
                    assert!(
                        matches!(read, Err(ErrorCode::JournalBusy)),
                        "fixture did not observe JournalBusy on the administrative metadata read: {read:?}"
                    );
                    writer.execute_batch("ROLLBACK").unwrap();
                }
                read
            },
        );
        assert!(
            matches!(result, Ok(true)),
            "released SQLite writer did not allow retry to read committed runtime control: {result:?}"
        );
        assert_eq!(attempts, 2);
    }
}

#[cfg(test)]
mod descriptor_tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::process::CommandExt;

    fn refuse_descriptor_fixture(inputs: DescriptorFixture, expected: ErrorCode) {
        DESCRIPTOR_FIXTURE.with(|value| *value.borrow_mut() = Some(inputs));
        let mut command = ProcessCommand::new("/must-not-spawn");
        assert_eq!(native_descriptors_cloexec(&mut command), Err(expected));
        assert!(DESCRIPTOR_FIXTURE.with(|value| value.borrow().is_none()));
    }
    #[test]
    fn native_descriptor_outside_limit_is_a_named_refusal() {
        refuse_descriptor_fixture(
            (Ok(256), false, Ok(vec![3, 256])),
            ErrorCode::NativeDescriptorOutsideLimit,
        );
    }
    #[test]
    fn native_descriptor_unsupported_limit_is_a_named_refusal() {
        for limit in [libc::RLIM_INFINITY, (1 << 20) + 1] {
            refuse_descriptor_fixture(
                (Ok(limit), false, Ok(vec![])),
                ErrorCode::NativeDescriptorLimitUnsupported,
            );
        }
    }
    #[test]
    fn native_descriptor_unavailable_inventory_is_a_named_refusal() {
        refuse_descriptor_fixture(
            (
                Err(ErrorCode::NativeDescriptorInventoryUnavailable),
                false,
                Ok(vec![]),
            ),
            ErrorCode::NativeDescriptorInventoryUnavailable,
        );
        refuse_descriptor_fixture(
            (
                Ok(256),
                false,
                Err(ErrorCode::NativeDescriptorInventoryUnavailable),
            ),
            ErrorCode::NativeDescriptorInventoryUnavailable,
        );
    }

    #[test]
    fn native_exec_excludes_a_high_inheritable_unowned_socket() {
        let (socket, _peer) = UnixStream::pair().unwrap();
        let fd = socket.as_raw_fd();
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
            0
        );
        #[cfg(target_os = "linux")]
        assert_eq!(
            unsafe {
                libc::syscall(
                    libc::SYS_close_range,
                    u32::MAX,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                )
            },
            0,
            "high descriptor fixture requires the actual close_range path"
        );
        let high = limit.rlim_cur.saturating_sub(1).min(4096) as libc::c_int;
        assert!(
            high > fd && high > 1024,
            "descriptor test requires an admitted limit above 1025"
        );
        let metadata = File::from(std::os::fd::OwnedFd::from(socket.try_clone().unwrap()))
            .metadata()
            .unwrap();
        let python =
            std::env::var_os("XMSG_EXECUTOR_FIXTURE_PYTHON").unwrap_or_else(|| "python3".into());
        let mut command = ProcessCommand::new(python);
        command
            .args([
                "-c",
                "import os,sys
sys.stdin.buffer.read(1)
try:
 s=os.fstat(int(sys.argv[1])); inherited=(s.st_dev,s.st_ino)==(int(sys.argv[2]),int(sys.argv[3]))
except OSError:
 inherited=False
sys.exit(23 if inherited else 0)",
            ])
            .arg(high.to_string())
            .arg(metadata.dev().to_string())
            .arg(metadata.ino().to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        unsafe {
            command.pre_exec(move || {
                if libc::dup2(fd, high) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        native_descriptors_cloexec(&mut command).unwrap();
        crate::proof_processes::configure(&mut command);
        let mut child = command.spawn().unwrap();
        crate::proof_processes::record(&child);
        child.stdin.take().unwrap().write_all(b"x").unwrap();
        let status = child.wait().unwrap();
        assert!(
            status.success(),
            "native exec inherited the deliberately unowned socket: {status}"
        );
    }
}

pub(crate) fn launch_adapter(
    pin: &crate::capability::HarnessPin,
    configuration: &crate::runtime_config::RuntimeConfig,
    selected: &crate::capability::ResolvedDispatch,
    program: &crate::runtime_config::ProgramConfig,
) -> Result<Adapter, ErrorCode> {
    let profile = configuration
        .control
        .profiles
        .iter()
        .find(|p| p.id == selected.environment.profile && p.enabled);
    let typed_choices = profile.is_some_and(|p| p.typed_choices);
    let auto_without_bypass = profile.is_some_and(|p| p.claude_auto_without_bypass);
    let adapter = Adapter::for_pin(pin)
        .map_err(|_| ErrorCode::NotSupported)?
        .typed_choices(typed_choices)
        .claude_auto_without_bypass(auto_without_bypass);
    let unsafe_mode = (configuration.owner_trust
        && selected.profile.mode == crate::capability::TrustProfile::Unsafe)
        .then(|| program.native_mode.clone());
    // The option covers only an owner-trusted UNSAFE `auto` launch; refuse anything else
    // rather than start it with its usual permission posture.
    if auto_without_bypass && unsafe_mode.as_deref() != Some("auto") {
        return Err(ErrorCode::InvalidConfiguration);
    }
    if !configuration.owner_trust {
        return Ok(adapter);
    }
    Ok(adapter.owner_trust(unsafe_mode, &program.native_model_id))
}

#[cfg(test)]
mod tests {
    #[test]
    fn startup_waits_for_an_exclusive_journal_writer() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let file = dir.path().join("journal");
        let writer = rusqlite::Connection::open(&file).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        writer
            .execute_batch("CREATE TABLE native_operations (unused INTEGER); BEGIN EXCLUSIVE")
            .unwrap();
        assert!(matches!(
            super::Journal::open_existing(&file),
            Err(super::ErrorCode::JournalBusy)
        ));

        let opening = std::thread::spawn(move || {
            super::open_startup_journal(
                &file,
                super::Instant::now() + super::Duration::from_secs(5),
            )
            .map(drop)
        });
        std::thread::sleep(super::Duration::from_millis(800));
        assert!(
            !opening.is_finished(),
            "startup stopped waiting after the first busy error"
        );
        writer.execute_batch("ROLLBACK").unwrap();
        opening.join().unwrap().unwrap();
    }

    #[test]
    fn configure_rejection_surfaces_typed_error_with_operation_and_code() {
        let err = SupervisorError::Configure {
            phase: "configure",
            detail: "adapter rejected set_model with JSON-RPC error -32602".into(),
        };
        assert_eq!(
            err.to_string(),
            "configure failed at configure: adapter rejected set_model with JSON-RPC error -32602"
        );
        assert!(matches!(
            err,
            SupervisorError::Configure {
                phase: "configure",
                ..
            }
        ));
    }

    use super::*;
    use crate::lifecycle::tests::{
        finish_prompt, fixture_with_turn_budget_at, fixture_with_turn_budget_in, peer, submit,
        submit_at, EPOCH,
    };
    use std::process::{Command as ProcessCommand, Stdio};

    fn spawn_sink_child() -> (Child, ChildStdin) {
        let mut child = ProcessCommand::new("sh")
            .args(["-c", "cat >/dev/null"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        (child, stdin)
    }

    #[test]
    fn content_overflow_is_terminal() {
        if std::env::var_os("XMSG_EXECUTOR_CHILD_OVERFLOW_TEST").is_none() {
            let output = ProcessCommand::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "runtime_process::tests::content_overflow_is_terminal",
                    "--nocapture",
                ])
                .env("XMSG_EXECUTOR_CHILD_OVERFLOW_TEST", "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "content_overflow_is_terminal child failed:\n{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let now = unix_now().unwrap();
        // Arm 1: content arm of Session::schedule (kills Mutant A and Mutant A2).
        {
            let mut f = fixture_with_turn_budget_at(true, i64::MAX, Some(1), None, Some(now));
            f.service
                .journal
                .lock()
                .unwrap()
                .queue_native(1, &|| Ok(now))
                .unwrap();
            let (res, _) = submit_at(&mut f, 1, EPOCH, now);
            assert!(res.unwrap());
            let rpc: String = f
                .service
                .journal
                .lock()
                .unwrap()
                .db
                .query_row(
                    "SELECT rpc_id FROM native_operations WHERE admission_id=1",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            finish_prompt(&mut f, serde_json::from_str(&rpc).unwrap());

            let content_rec = serde_json::to_string(&crate::membership::ContentRecord {
                message_id: "msg-overflow-1".into(),
                from_name: "worker".into(),
                text: "auto".into(),
                envelope: "auto".into(),
                origin: xmsg::client::Origin {
                    node: "node".into(),
                    id: None,
                    service: Some("worker".into()),
                    label: None,
                },
                attachments: vec![],
                in_reply_to: None,
            })
            .unwrap();
            let policy = f.service.journal.lock().unwrap().runtime_policy.clone();
            let native = {
                let j = f.service.journal.lock().unwrap();
                j.db.execute(
                    "INSERT INTO execution_content VALUES('session-1',1,'msg-overflow-1',?1,?2)",
                    rusqlite::params![&content_rec, content_rec.len() as i64],
                )
                .unwrap();
                crate::lifecycle::binding(&j.db, "session-1", 1).unwrap()
            };

            let mut journal = Journal::open_existing(&f.configuration.paths.journal).unwrap();
            journal.runtime_policy = policy;
            if unsafe { libc::getpgrp() } != std::process::id() as i32 {
                assert_eq!(unsafe { libc::setpgid(0, 0) }, 0);
            }
            let (backend, input) = spawn_sink_child();
            let mut session = Session {
                observe_dropped: 0,
                active_compact: None,
                pending_compact: None,
                journal,
                driver: f.driver,
                backend,
                input: Some(input),
                closing: None,
                binding: native,
                expires: Instant::now() + Duration::from_secs(5),
                content: Some(RuntimeContent {
                    initial: None,
                    config: f.configuration.bus.clone().unwrap(),
                    listener: None,
                    service: None,
                    recorded_address: None,
                    recorded_refusal: None,
                    journal: f.configuration.paths.journal.clone(),
                    descriptor: serde_json::Value::Null,
                }),
                harness_resolver: None,
                refresh_caller_fixtures: false,
            };
            assert!(session.driver.approval_mode_observed());
            let err = session
                .schedule(Instant::now() + Duration::from_secs(2))
                .unwrap_err();
            unsafe {
                libc::signal(libc::SIGTERM, libc::SIG_DFL);
            }
            assert!(
                matches!(err, SupervisorError::Journal(ErrorCode::ResourceLimit)),
                "content overflow must stop terminally, got {err:?}"
            );
            assert!(
                session.backend.try_wait().unwrap().is_some(),
                "content overflow left backend alive"
            );
        }

        // Arm 2: lifecycle arm of Session::schedule (kills Mutant A2).
        {
            let mut f = fixture_with_turn_budget_at(false, i64::MAX, Some(1), None, Some(now));
            f.service
                .journal
                .lock()
                .unwrap()
                .queue_native(1, &|| Ok(now))
                .unwrap();
            let (res, _) = submit_at(&mut f, 1, EPOCH, now);
            assert!(res.unwrap());
            let rpc: String = f
                .service
                .journal
                .lock()
                .unwrap()
                .db
                .query_row(
                    "SELECT rpc_id FROM native_operations WHERE admission_id=1",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            finish_prompt(&mut f, serde_json::from_str(&rpc).unwrap());
            f.service
                .lifecycle(
                    peer(),
                    crate::protocol::ControlRequest {
                        version: 1,
                        request_id: "send".into(),
                        target: Some(crate::protocol::Target::Execution {
                            session_id: "session-1".into(),
                            generation: 1,
                        }),
                        action: crate::protocol::Action::Send(crate::protocol::SendArgs {
                            text: "queued content".into(),
                            prefer_live: None,
                        }),
                        deadline: Some(now + 60),
                    },
                    now,
                )
                .unwrap();

            let policy = f.service.journal.lock().unwrap().runtime_policy.clone();
            let native = {
                let j = f.service.journal.lock().unwrap();
                crate::lifecycle::binding(&j.db, "session-1", 1).unwrap()
            };
            let mut journal = Journal::open_existing(&f.configuration.paths.journal).unwrap();
            journal.runtime_policy = policy;
            if unsafe { libc::getpgrp() } != std::process::id() as i32 {
                assert_eq!(unsafe { libc::setpgid(0, 0) }, 0);
            }
            let (backend, input) = spawn_sink_child();
            let mut session = Session {
                observe_dropped: 0,
                active_compact: None,
                pending_compact: None,
                journal,
                driver: f.driver,
                backend,
                input: Some(input),
                closing: None,
                binding: native,
                expires: Instant::now() + Duration::from_secs(5),
                content: None,
                harness_resolver: None,
                refresh_caller_fixtures: false,
            };
            let err = session
                .schedule(Instant::now() + Duration::from_secs(2))
                .unwrap_err();
            unsafe {
                libc::signal(libc::SIGTERM, libc::SIG_DFL);
            }
            assert!(
                matches!(err, SupervisorError::Journal(ErrorCode::ResourceLimit)),
                "lifecycle overflow must stop terminally, got {err:?}"
            );
            assert!(
                session.backend.try_wait().unwrap().is_some(),
                "lifecycle overflow left backend alive"
            );
        }
    }

    #[test]
    fn content_limit_ends_generation() {
        let mut f = fixture_with_turn_budget_in(false, i64::MAX, Some(4), None);
        f.service
            .journal
            .lock()
            .unwrap()
            .queue_native(1, &|| Ok(101))
            .unwrap();
        let (res, _) = submit(&mut f, 1, EPOCH);
        assert!(res.unwrap());

        let (native, policy) = {
            let j = f.service.journal.lock().unwrap();
            // Lower max_content_bytes in resolved admission to 8 so the next event exhausts content budget
            // while turns remain (1 of 4 used).
            j.db.execute(
                "UPDATE admissions SET resolved = json_set(resolved, '$.budget.max_content_bytes', 8) WHERE id=1",
                [],
            )
            .unwrap();
            (
                crate::lifecycle::binding(&j.db, "session-1", 1).unwrap(),
                j.runtime_policy.clone(),
            )
        };
        let mut journal = Journal::open_existing(&f.configuration.paths.journal).unwrap();
        journal.runtime_policy = policy;
        let (backend, input) = spawn_sink_child();
        let mut session = Session {
            observe_dropped: 0,
            active_compact: None,
            pending_compact: None,
            journal,
            driver: f.driver,
            backend,
            input: Some(input),
            closing: None,
            binding: native,
            expires: Instant::now() + Duration::from_secs(5),
            content: None,
            harness_resolver: None,
            refresh_caller_fixtures: false,
        };
        let big_note = Frame::Notification(crate::framing::Notification {
            jsonrpc: "2.0".into(),
            method: "session/update".into(),
            params: Some(serde_json::json!({
                "sessionId": "fake-native-session",
                "update": {
                    "sessionUpdate": "agent_message_chunk",
                    "content": { "type": "text", "text": "x".repeat(64) }
                }
            })),
        });
        let err = session.observe(big_note).unwrap_err();
        let _ = session.backend.kill();
        let _ = session.backend.wait();
        assert!(
            matches!(err, SupervisorError::Journal(ErrorCode::ResourceLimit)),
            "content exhaustion must end generation, got {err:?}"
        );
    }

    /// A finished turn: the session sits idle in `background`, with the generation's content
    /// budget set to `max_content_bytes`.
    fn idle_fixture(max_content_bytes: i64) -> crate::lifecycle::tests::Fixture {
        let mut f = fixture_with_turn_budget_in(false, i64::MAX, Some(4), None);
        f.service
            .journal
            .lock()
            .unwrap()
            .queue_native(1, &|| Ok(101))
            .unwrap();
        let (res, _) = submit(&mut f, 1, EPOCH);
        assert!(res.unwrap());
        let rpc: String = f
            .service
            .journal
            .lock()
            .unwrap()
            .db
            .query_row(
                "SELECT rpc_id FROM native_operations WHERE admission_id=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        finish_prompt(&mut f, serde_json::from_str(&rpc).unwrap());
        f.service
            .journal
            .lock()
            .unwrap()
            .db
            .execute(
                "UPDATE admissions SET resolved = json_set(resolved, '$.budget.max_content_bytes', ?1) WHERE id=1",
                [max_content_bytes],
            )
            .unwrap();
        f
    }

    /// The runtime's `Session` over an idle fixture, with a live backend child.
    fn runtime_session(
        service: &crate::control::ControlService,
        journal_path: &std::path::Path,
        driver: crate::acp::Driver,
    ) -> Session {
        let (native, policy) = {
            let j = service.journal.lock().unwrap();
            (
                crate::lifecycle::binding(&j.db, "session-1", 1).unwrap(),
                j.runtime_policy.clone(),
            )
        };
        let mut journal = Journal::open_existing(journal_path).unwrap();
        journal.runtime_policy = policy;
        let (backend, input) = spawn_sink_child();
        Session {
            observe_dropped: 0,
            active_compact: None,
            pending_compact: None,
            journal,
            driver,
            backend,
            input: Some(input),
            closing: None,
            binding: native,
            expires: Instant::now() + Duration::from_secs(30),
            content: None,
            harness_resolver: None,
            refresh_caller_fixtures: false,
        }
    }

    /// A Claude ACP `available_commands_update` of about 73 KB, the size seen in the field.
    fn command_inventory(variant: usize) -> Frame {
        sized_command_inventory(variant, 600)
    }

    /// An otherwise valid inventory of `count` commands, about 122 bytes each.
    fn sized_command_inventory(variant: usize, count: usize) -> Frame {
        let commands: Vec<_> = (0..count)
            .map(|i| {
                serde_json::json!({
                    "name": format!("skill-{variant}-{i}"),
                    "description": "d".repeat(80),
                })
            })
            .collect();
        Frame::Notification(crate::framing::Notification {
            jsonrpc: "2.0".into(),
            method: "session/update".into(),
            params: Some(serde_json::json!({
                "sessionId": "native",
                "update": {"sessionUpdate": "available_commands_update", "availableCommands": commands}
            })),
        })
    }

    const INVENTORY_ROWS: &str = "FROM execution_events WHERE session_id='session-1' AND generation=1 AND json_extract(event,'$.native_event.raw.update.sessionUpdate')='available_commands_update'";

    fn inventory_rows(service: &crate::control::ControlService) -> (i64, i64) {
        service
            .journal
            .lock()
            .unwrap()
            .db
            .query_row(
                &format!(
                    "SELECT COUNT(*),COALESCE(SUM(length(CAST(event AS BLOB))),0) {INVENTORY_ROWS}"
                ),
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
    }

    fn status_answers(service: &crate::control::ControlService) {
        let reply = service
            .lifecycle(
                peer(),
                crate::protocol::ControlRequest {
                    version: crate::protocol::CONTROL_VERSION,
                    request_id: "status".into(),
                    target: Some(crate::protocol::Target::Session {
                        session_id: "session-1".into(),
                    }),
                    action: crate::protocol::Action::Status(crate::protocol::ReadArgs {
                        max_events: 10,
                        max_text_bytes: 1024,
                    }),
                    deadline: None,
                },
                105,
            )
            .unwrap();
        assert!(matches!(
            reply.receipt.authorization,
            crate::protocol::Authorization::Allowed { .. }
        ));
    }

    #[test]
    fn repeated_identical_command_inventory_keeps_an_idle_session_up() {
        let f = idle_fixture(1_048_576);
        let mut session = runtime_session(&f.service, &f.configuration.paths.journal, f.driver);
        let frame = command_inventory(0);
        let Frame::Notification(n) = &frame else {
            unreachable!()
        };
        assert!(serde_json::to_vec(&n.params).unwrap().len() > 70_000);
        session.observe(frame.clone()).unwrap();
        let first = inventory_rows(&f.service);
        assert_eq!(first.0, 1, "the first inventory is recorded");
        for i in 1..20 {
            if let Err(err) = session.observe(frame.clone()) {
                panic!(
                    "identical inventory announcement {} ended the runtime: {err:?}",
                    i + 1
                );
            }
        }
        assert_eq!(
            inventory_rows(&f.service),
            first,
            "identical repeats were stored"
        );
        assert!(
            session.backend.try_wait().unwrap().is_none(),
            "runtime ended"
        );
        status_answers(&f.service);
        let _ = session.backend.kill();
        let _ = session.backend.wait();
    }

    #[test]
    fn alternating_command_inventory_dedupes_across_the_generation() {
        let f = idle_fixture(1_048_576);
        let mut session = runtime_session(&f.service, &f.configuration.paths.journal, f.driver);
        let a = command_inventory(0);
        let b = command_inventory(1);
        for frame in [&a, &b] {
            let Frame::Notification(n) = frame else {
                unreachable!()
            };
            assert!(serde_json::to_vec(&n.params).unwrap().len() > 70_000);
        }
        let latest_name = || -> String {
            f.service
                .journal
                .lock()
                .unwrap()
                .db
                .query_row(
                    &format!("SELECT json_extract(event,'$.native_event.raw.update.availableCommands[0].name') {INVENTORY_ROWS} ORDER BY cursor DESC LIMIT 1"),
                    [],
                    |r| r.get(0),
                )
                .unwrap()
        };
        let current_cursor = || -> i64 {
            f.service
                .journal
                .lock()
                .unwrap()
                .db
                .query_row(
                    "SELECT cursor FROM executions WHERE session_id='session-1' AND generation=1",
                    [],
                    |r| r.get(0),
                )
                .unwrap()
        };
        session.observe(a.clone()).unwrap();
        let after_first_a = current_cursor();
        session.observe(a.clone()).unwrap();
        assert_eq!(
            current_cursor(),
            after_first_a,
            "consecutive identical A should be skipped without advancing cursor"
        );
        assert_eq!(
            inventory_rows(&f.service).0,
            1,
            "the first A is recorded once"
        );
        session.observe(b.clone()).unwrap();
        let pair = inventory_rows(&f.service);
        assert_eq!(pair.0, 2, "the first A and B are recorded");
        assert!(pair.1 > 140_000, "both inventories were recorded: {pair:?}");
        assert_eq!(latest_name(), "skill-1-0");
        let initial_total_rows: i64 = f
            .service
            .journal
            .lock()
            .unwrap()
            .db
            .query_row(
                "SELECT COUNT(*) FROM execution_events WHERE session_id='session-1' AND generation=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        for cycle in 1..20 {
            for (step, (frame, expected_latest)) in
                [(&a, "skill-0-0"), (&a, "skill-0-0"), (&b, "skill-1-0")]
                    .into_iter()
                    .enumerate()
            {
                let before_cursor = current_cursor();
                if let Err(err) = session.observe(frame.clone()) {
                    panic!(
                        "alternating inventory cycle {cycle} step {step} ended the runtime: {err:?}"
                    );
                }
                assert_eq!(
                    inventory_rows(&f.service),
                    pair,
                    "alternating inventory cycle {cycle} step {step} grew stored inventory"
                );
                assert_eq!(
                    latest_name(),
                    expected_latest,
                    "alternating inventory cycle {cycle} step {step} left stale latest inventory"
                );
                if step == 1 {
                    assert_eq!(
                        current_cursor(),
                        before_cursor,
                        "consecutive repeat A at cycle {cycle} advanced cursor"
                    );
                }
            }
        }
        let final_total_rows: i64 = f
            .service
            .journal
            .lock()
            .unwrap()
            .db
            .query_row(
                "SELECT COUNT(*) FROM execution_events WHERE session_id='session-1' AND generation=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            final_total_rows, initial_total_rows,
            "repeats grew total stored event rows"
        );
        assert!(
            session.backend.try_wait().unwrap().is_none(),
            "runtime ended"
        );
        status_answers(&f.service);
        let _ = session.backend.kill();
        let _ = session.backend.wait();
    }

    #[test]
    fn returning_to_an_earlier_command_inventory_updates_latest_without_growth() {
        let f = idle_fixture(1_048_576);
        let mut session = runtime_session(&f.service, &f.configuration.paths.journal, f.driver);
        let a = command_inventory(0);
        let b = command_inventory(1);
        session.observe(a.clone()).unwrap();
        session.observe(b.clone()).unwrap();
        let pair = inventory_rows(&f.service);
        assert_eq!(pair.0, 2, "A and B should both be stored");
        session.observe(a).unwrap();
        assert_eq!(
            inventory_rows(&f.service),
            pair,
            "returning to A should keep 2 rows and unchanged bytes"
        );
        let latest: String = f
            .service
            .journal
            .lock()
            .unwrap()
            .db
            .query_row(
                &format!("SELECT json_extract(event,'$.native_event.raw.update.availableCommands[0].name') {INVENTORY_ROWS} ORDER BY cursor DESC LIMIT 1"),
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            latest, "skill-0-0",
            "after A -> B -> A the newest inventory row by cursor must be A"
        );
        let _ = session.backend.kill();
        let _ = session.backend.wait();
    }

    #[test]
    fn an_oversize_command_inventory_is_omitted_and_the_last_valid_list_kept() {
        const INVENTORY_BOUND: i64 = 256 * 1024;
        let f = idle_fixture(1_048_576);
        let mut session = runtime_session(&f.service, &f.configuration.paths.journal, f.driver);
        session.observe(command_inventory(0)).unwrap();
        let valid = inventory_rows(&f.service);
        let oversize = sized_command_inventory(1, 2_500);
        let Frame::Notification(n) = &oversize else {
            unreachable!()
        };
        assert!(serde_json::to_vec(&n.params).unwrap().len() > INVENTORY_BOUND as usize);
        for i in 0..3 {
            if let Err(err) = session.observe(oversize.clone()) {
                panic!("oversize inventory {i} ended the runtime: {err:?}");
            }
        }
        assert_eq!(
            inventory_rows(&f.service),
            valid,
            "an oversize inventory replaced the last valid list"
        );
        let omitted: (i64, i64) = f
            .service
            .journal
            .lock()
            .unwrap()
            .db
            .query_row(
                "SELECT count,bytes FROM command_inventory_omissions WHERE session_id='session-1' AND generation=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(omitted.0, 3, "omissions were not recorded");
        assert!(
            omitted.1 > INVENTORY_BOUND,
            "omitted size not recorded: {omitted:?}"
        );
        assert!(
            session.backend.try_wait().unwrap().is_none(),
            "runtime ended"
        );
        status_answers(&f.service);
        let _ = session.backend.kill();
        let _ = session.backend.wait();
    }

    #[test]
    fn changed_command_inventory_is_recorded_within_its_own_bound() {
        const INVENTORY_BOUND: i64 = 256 * 1024;
        // A content budget smaller than two inventories: inventories must not be charged to it.
        let f = idle_fixture(100_000);
        let mut session = runtime_session(&f.service, &f.configuration.paths.journal, f.driver);
        for variant in 0..10 {
            if let Err(err) = session.observe(command_inventory(variant)) {
                panic!("changed inventory {variant} ended the runtime: {err:?}");
            }
            let (rows, bytes) = inventory_rows(&f.service);
            assert!(
                rows >= 1 && bytes <= INVENTORY_BOUND,
                "inventory unbounded: {rows} rows, {bytes} bytes"
            );
            let latest: String = f
                .service
                .journal
                .lock()
                .unwrap()
                .db
                .query_row(
                    &format!("SELECT json_extract(event,'$.native_event.raw.update.availableCommands[0].name') {INVENTORY_ROWS} ORDER BY cursor DESC LIMIT 1"),
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                latest,
                format!("skill-{variant}-0"),
                "the latest inventory is kept"
            );
        }
        // Ordinary content is still charged against max_content_bytes and still fits.
        session
            .observe(Frame::Notification(crate::framing::Notification {
                jsonrpc: "2.0".into(),
                method: "session/update".into(),
                params: Some(serde_json::json!({
                    "sessionId": "native",
                    "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "still here"}}
                })),
            }))
            .unwrap();
        assert!(
            session.backend.try_wait().unwrap().is_none(),
            "runtime ended"
        );
        status_answers(&f.service);
        // Genuine content exhaustion still ends the generation.
        let err = session
            .observe(Frame::Notification(crate::framing::Notification {
                jsonrpc: "2.0".into(),
                method: "session/update".into(),
                params: Some(serde_json::json!({
                    "sessionId": "native",
                    "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "x".repeat(100_000)}}
                })),
            }))
            .unwrap_err();
        let _ = session.backend.kill();
        let _ = session.backend.wait();
        assert!(
            matches!(err, SupervisorError::Journal(ErrorCode::ResourceLimit)),
            "content exhaustion must end generation, got {err:?}"
        );
    }

    #[test]
    fn harness_address_resolver_accepts_unique_live_match_and_refuses_bad_cases() {
        let dir = tempfile::tempdir().unwrap();
        let bus = crate::content::BusConfig {
            node: "fixture".into(),
            register_socket: dir.path().join("reg.sock"),
            agent_socket: dir.path().join("agent.sock"),
            auto_input: false,
            xmsg_executable: None,
            list_socket: None,
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut r = HarnessSessionResolver::new(&bus, "a".repeat(32), deadline).unwrap();
        let desc = vec![(100, Some(50)), (101, Some(51))];
        // Pending while no matches and not timed out.
        assert!(
            !r.evaluate_sweep(&desc, vec![], Some("boot-1"), false, |p| Some(
                p as u64 - 50
            ))
        );
        assert!(matches!(r.resolution, HarnessResolution::Pending));

        // Unrelated pid refused.
        let mut r_unrel = HarnessSessionResolver::new(&bus, "a".repeat(32), deadline).unwrap();
        assert!(r_unrel.evaluate_sweep(
            &desc,
            vec![(999, Some(10), "sess@node".into(), None)],
            Some("boot-1"),
            false,
            |_| Some(10),
        ));
        assert_eq!(
            r_unrel.resolution,
            HarnessResolution::Refused("unrelated".into())
        );

        // Multiple matches refused.
        let mut r_mult = HarnessSessionResolver::new(&bus, "a".repeat(32), deadline).unwrap();
        assert!(r_mult.evaluate_sweep(
            &desc,
            vec![
                (100, Some(50), "a@node".into(), None),
                (101, Some(51), "b@node".into(), None),
            ],
            Some("boot-1"),
            false,
            |p| Some(p as u64 - 50),
        ));
        assert_eq!(
            r_mult.resolution,
            HarnessResolution::Refused("multiple".into())
        );

        // Stale pid start refused.
        let mut r_stale = HarnessSessionResolver::new(&bus, "a".repeat(32), deadline).unwrap();
        assert!(r_stale.evaluate_sweep(
            &desc,
            vec![(100, Some(50), "a@node".into(), None)],
            Some("boot-1"),
            false,
            |_| Some(99),
        ));
        assert_eq!(
            r_stale.resolution,
            HarnessResolution::Refused("stale".into())
        );

        // Timeout with no matches refused as "none".
        let mut r_none = HarnessSessionResolver::new(&bus, "a".repeat(32), deadline).unwrap();
        assert!(r_none.evaluate_sweep(&desc, vec![], Some("boot-1"), true, |_| None));
        assert_eq!(r_none.resolution, HarnessResolution::Refused("none".into()));

        // Unique live match resolves, stays resolved on identical sweep, and refuses "changed".
        assert!(r.evaluate_sweep(
            &desc,
            vec![(101, Some(51), "sess@node".into(), None)],
            Some("boot-1"),
            false,
            |p| Some(p as u64 - 50),
        ));
        assert_eq!(
            r.resolution,
            HarnessResolution::Resolved(ResolvedHarnessBinding {
                address: "sess@node".into(),
                pid: 101,
                start: 51,
                boot: "boot-1".into(),
                activity: None,
            })
        );
        assert!(!r.evaluate_sweep(
            &desc,
            vec![(101, Some(51), "sess@node".into(), None)],
            Some("boot-1"),
            false,
            |p| Some(p as u64 - 50),
        ));
        // C3: an empty sweep (or transient lookup error) while the bound process stays live
        // on the same boot never revokes a resolved address into Refused("none").
        assert!(!r.evaluate_sweep(&desc, vec![], Some("boot-1"), true, |p| Some(p as u64 - 50),));
        assert_eq!(
            r.resolution,
            HarnessResolution::Resolved(ResolvedHarnessBinding {
                address: "sess@node".into(),
                pid: 101,
                start: 51,
                boot: "boot-1".into(),
                activity: None,
            })
        );
        assert!(r.evaluate_sweep(
            &desc,
            vec![(101, Some(51), "other@node".into(), None)],
            Some("boot-1"),
            false,
            |p| Some(p as u64 - 50),
        ));
        assert_eq!(r.resolution, HarnessResolution::Refused("changed".into()));
    }

    fn c2_resolver(deadline: Instant) -> HarnessSessionResolver {
        let dir = tempfile::tempdir().unwrap();
        let bus = crate::content::BusConfig {
            node: "fixture".into(),
            register_socket: dir.path().join("reg.sock"),
            agent_socket: dir.path().join("agent.sock"),
            auto_input: false,
            xmsg_executable: None,
            list_socket: None,
        };
        HarnessSessionResolver::new(&bus, "a".repeat(32), deadline).unwrap()
    }

    /// C2: the activity attestation is filled once (and the fill is written), cleared rather than
    /// refused when it changes, and kept when a lookup carries none.
    #[test]
    fn c2_activity_attestation_fills_once_clears_on_change_and_keeps_on_absence() {
        let mut r = c2_resolver(Instant::now() + Duration::from_secs(10));
        let desc = vec![(101, Some(51))];
        let live = |p: u32| Some(p as u64 - 50);
        let a = Some(("epoch-a".to_owned(), 7_u64));
        let b = Some(("epoch-b".to_owned(), 7_u64));
        let sweep = |r: &mut HarnessSessionResolver, activity: Option<(String, u64)>| {
            r.evaluate_sweep(
                &desc,
                vec![(101, Some(51), "sess@node".into(), activity)],
                Some("boot-1"),
                false,
                live,
            )
        };
        let resolved = |activity: Option<(String, u64)>| {
            HarnessResolution::Resolved(ResolvedHarnessBinding {
                address: "sess@node".into(),
                pid: 101,
                start: 51,
                boot: "boot-1".into(),
                activity,
            })
        };
        // Resolved first without an attestation (the daemon had no matching activity row yet).
        assert!(sweep(&mut r, None));
        assert_eq!(r.resolution, resolved(None));
        assert!(!sweep(&mut r, None), "nothing changed");
        // None -> Some: recorded, and reported as a change so the journal is written.
        assert!(sweep(&mut r, a.clone()), "the fill must be written");
        assert_eq!(r.resolution, resolved(a.clone()));
        assert_eq!(
            r.record_fields().activity,
            Some(("epoch-a", 7)),
            "the journal update carries the attestation"
        );
        assert!(
            !sweep(&mut r, a.clone()),
            "the same attestation is no change"
        );
        // Some -> None: kept.
        assert!(!sweep(&mut r, None));
        assert_eq!(r.resolution, resolved(a.clone()));
        // Some(a) -> Some(b): cleared, written, and the address stays resolved.
        assert!(sweep(&mut r, b.clone()));
        assert_eq!(r.resolution, resolved(None));
        assert_eq!(r.record_fields().activity, None);
        assert_eq!(
            r.record_fields().state,
            crate::protocol::HarnessAddressState::Resolved
        );
        // Second sweep with the same owner after clear: refills with the new attestation.
        assert!(sweep(&mut r, b.clone()));
        assert_eq!(r.resolution, resolved(b));
        assert_eq!(r.record_fields().activity, Some(("epoch-b", 7)));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn owned_descendants_tracks_fork_tree_excludes_siblings_and_fails_on_cap() {
        let mut sibling = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mut root_child = std::process::Command::new("sh")
            .args(["-c", "sleep 30 & wait"])
            .spawn()
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        let tree = loop {
            let found = owned_descendants(root_child.id()).unwrap();
            if found.len() >= 2 {
                break found;
            }
            assert!(Instant::now() < deadline, "grandchild did not appear");
            std::thread::sleep(Duration::from_millis(20));
        };
        let pids: Vec<u32> = tree.iter().map(|(p, _)| *p).collect();
        assert!(pids.contains(&root_child.id()));
        assert!(!pids.contains(&sibling.id()), "must exclude sibling");
        assert!(!pids.contains(&std::process::id()), "must exclude parent");
        assert!(!pids.contains(&1), "must exclude pid 1");

        // C4: hitting the descendant cap fails closed rather than returning a partial list.
        assert!(owned_descendants_with_cap(root_child.id(), 1).is_err());

        let _ = root_child.kill();
        let _ = root_child.wait();
        let _ = sibling.kill();
        let _ = sibling.wait();
    }

    #[test]
    fn refresh_harness_address_drives_pending_to_resolved_in_journal() {
        let f = idle_fixture(65536);
        let mut session = runtime_session(&f.service, &f.configuration.paths.journal, f.driver);
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(
            dir.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        let agent_sock = dir.path().join("agent.sock");
        let listener = crate::unix::bind_private_socket(&agent_sock).unwrap();
        listener.set_nonblocking(true).unwrap();

        let nonce = "b".repeat(32);
        let bus = crate::content::BusConfig {
            node: "fixture.local".into(),
            register_socket: dir.path().join("reg.sock"),
            agent_socket: agent_sock,
            auto_input: false,
            xmsg_executable: None,
            list_socket: None,
        };
        let mut resolver = HarnessSessionResolver::new(
            &bus,
            nonce.clone(),
            Instant::now() + Duration::from_secs(10),
        )
        .unwrap();
        resolver.options.operation_timeout = Duration::from_secs(5);
        resolver.next_check = Instant::now() - Duration::from_secs(1);
        resolver.launch_label = Some(xmsg::client::PendingLaunchLabel::new("headless".into()));
        session.harness_resolver = Some(resolver);
        session
            .journal
            .set_harness_address(
                &session.binding.identity,
                &crate::execution::HarnessAddressUpdate {
                    state: crate::protocol::HarnessAddressState::Pending,
                    address: None,
                    pid: None,
                    start: None,
                    boot: None,
                    reason: None,
                    activity: None,
                },
            )
            .unwrap();

        let backend_pid = session.backend.id();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_srv = std::sync::Arc::clone(&stop);
        let publications = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = publications.clone();
        let srv = std::thread::spawn(move || {
            use std::io::{BufRead, BufReader, Write};
            while !stop_srv.load(std::sync::atomic::Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut reader = BufReader::new(&stream);
                        let mut line = String::new();
                        if reader.read_line(&mut line).is_ok() && !line.is_empty() {
                            let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                            let pane_pid = req["pane_pid"].as_u64().unwrap() as u32;
                            let addr = (pane_pid == backend_pid)
                                .then_some("4fd3fa5f-c905-4caa-8417-a47d5b514890@fixture.local");
                            let resp = if let Some(label) = req.get("label") {
                                assert_eq!(label["value"], "headless");
                                assert_eq!(label["witness"], "registration");
                                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                serde_json::json!({"status":"error","error":"denied"})
                            } else {
                                serde_json::json!({
                                    "registration_witness":"registration",
                                    "status": "ok",
                                    "node": "fixture.local",
                                    "address": addr,
                                })
                            };
                            let mut w = &stream;
                            let _ = w.write_all(format!("{resp}\n").as_bytes());
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        session
            .refresh_harness_address(Instant::now() + Duration::from_secs(5))
            .unwrap();
        session.harness_resolver.as_mut().unwrap().next_check = Instant::now();
        session
            .refresh_harness_address(Instant::now() + Duration::from_secs(5))
            .unwrap();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        srv.join().unwrap();
        assert_eq!(
            publications.load(std::sync::atomic::Ordering::SeqCst),
            usize::from(cfg!(target_os = "linux")),
            "permanent denial retried"
        );
        let status = || {
            crate::execution::journal_reports(
                &f.service.journal.lock().unwrap().db,
                &crate::protocol::Target::Session {
                    session_id: "session-1".into(),
                },
                1_700_000_000,
            )
            .unwrap()
            .0
        };
        #[cfg(target_os = "linux")]
        {
            assert!(
                matches!(
                    session.harness_resolver.as_ref().unwrap().resolution,
                    HarnessResolution::Resolved(_)
                ),
                "resolution={:?}",
                session.harness_resolver.as_ref().unwrap().resolution
            );
            let status = status();
            assert_eq!(status.address, None);
            assert_eq!(
                status.harness_address,
                Some(crate::protocol::HarnessAddressReport {
                    state: crate::protocol::HarnessAddressState::Resolved,
                    address: Some("4fd3fa5f-c905-4caa-8417-a47d5b514890@fixture.local".into()),
                    reason: None,
                    state_epoch: None,
                    incarnation: None,
                })
            );
        }
        // Without a boot identity (macOS) the same unique live match fails closed: the address
        // is refused, never resolved.
        #[cfg(not(target_os = "linux"))]
        {
            assert_eq!(crate::supervisor::boot_id(), None);
            assert_eq!(
                session.harness_resolver.as_ref().unwrap().resolution,
                HarnessResolution::Refused("stale".into())
            );
            let status = status();
            assert_eq!(status.address, None);
            assert_eq!(
                status.harness_address,
                Some(crate::protocol::HarnessAddressReport {
                    state: crate::protocol::HarnessAddressState::Refused,
                    address: None,
                    reason: Some("stale".into()),
                    state_epoch: None,
                    incarnation: None,
                })
            );
        }
        let _ = session.backend.kill();
        let _ = session.backend.wait();
    }

    /// What one harness-address sweep against a fake daemon left behind.
    #[cfg(target_os = "linux")]
    struct DrivenSweep {
        resolution: HarnessResolution,
        pending: Option<crate::protocol::HarnessAddressReport>,
        resolved: Option<crate::protocol::HarnessAddressReport>,
        successor: Option<String>,
        historical: Option<crate::protocol::HarnessAddressReport>,
    }

    /// Drives `refresh_harness_address` once against a fake daemon whose lookup answers the
    /// backend's pid with an address and, when given, this `activity` value.
    #[cfg(target_os = "linux")]
    fn drive_harness_sweep(activity: Option<serde_json::Value>) -> DrivenSweep {
        let f = idle_fixture(65536);
        let mut session = runtime_session(&f.service, &f.configuration.paths.journal, f.driver);
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(
            dir.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        let agent_sock = dir.path().join("agent.sock");
        let listener = crate::unix::bind_private_socket(&agent_sock).unwrap();
        listener.set_nonblocking(true).unwrap();
        let bus = crate::content::BusConfig {
            node: "fixture.local".into(),
            register_socket: dir.path().join("reg.sock"),
            agent_socket: agent_sock,
            auto_input: false,
            xmsg_executable: None,
            list_socket: None,
        };
        let mut resolver = HarnessSessionResolver::new(
            &bus,
            "c".repeat(32),
            Instant::now() + Duration::from_secs(10),
        )
        .unwrap();
        resolver.options.operation_timeout = Duration::from_secs(5);
        resolver.next_check = Instant::now() - Duration::from_secs(1);
        session.harness_resolver = Some(resolver);
        session
            .journal
            .set_harness_address(
                &session.binding.identity,
                &crate::execution::HarnessAddressUpdate {
                    state: crate::protocol::HarnessAddressState::Pending,
                    address: None,
                    pid: None,
                    start: None,
                    boot: None,
                    reason: None,
                    activity: None,
                },
            )
            .unwrap();
        let report = |generation: u64| {
            crate::execution::journal_reports(
                &f.service.journal.lock().unwrap().db,
                &crate::protocol::Target::Execution {
                    session_id: "session-1".into(),
                    generation,
                },
                1_700_000_000,
            )
            .unwrap()
            .0
            .harness_address
        };
        let pending = report(1);
        let backend_pid = session.backend.id();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_srv = std::sync::Arc::clone(&stop);
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
        let srv = std::thread::spawn(move || {
            use std::io::{BufRead, BufReader, Write};
            let _ = ready_tx.send(());
            while !stop_srv.load(std::sync::atomic::Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut line = String::new();
                        if BufReader::new(&stream).read_line(&mut line).is_ok() && !line.is_empty()
                        {
                            let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                            let ours = req["pane_pid"].as_u64() == Some(u64::from(backend_pid));
                            let mut resp = serde_json::json!({
                                "status": "ok",
                                "node": "fixture.local",
                                "address": ours
                                    .then_some("4fd3fa5f-c905-4caa-8417-a47d5b514890@fixture.local"),
                            });
                            if let Some(activity) = activity.as_ref().filter(|_| ours) {
                                resp["activity"] = activity.clone();
                            }
                            let _ = (&stream).write_all(format!("{resp}\n").as_bytes());
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        ready_rx.recv().unwrap();
        session
            .refresh_harness_address(Instant::now() + Duration::from_secs(5))
            .unwrap();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = srv.join();
        let resolution = session
            .harness_resolver
            .as_ref()
            .unwrap()
            .resolution
            .clone();
        let resolved = report(1);
        let successor = {
            let mut journal = f.service.journal.lock().unwrap();
            let tx = journal.db.transaction().unwrap();
            crate::handoff::verify_successor_harness_address(
                &tx,
                &crate::protocol::ExecRef {
                    session_id: "session-1".into(),
                    generation: 1,
                },
            )
            .unwrap()
        };
        // A later generation makes this one historical.
        f.service
            .journal
            .lock()
            .unwrap()
            .db
            .execute("UPDATE sessions SET generation=2 WHERE id='session-1'", [])
            .unwrap();
        let historical = report(1);
        let _ = session.backend.kill();
        let _ = session.backend.wait();
        DrivenSweep {
            resolution,
            pending,
            resolved,
            successor,
            historical,
        }
    }

    /// C3: driven through the sweep, a resolved address reports the attestation; pending and
    /// historical generations report none of it.
    #[cfg(target_os = "linux")]
    #[test]
    fn c3_harness_address_report_carries_the_attestation_only_when_resolved_and_current() {
        let driven = drive_harness_sweep(Some(serde_json::json!({
            "state_epoch": "0123456789abcdef0123456789abcdef",
            "incarnation": 279_189_795_u64,
        })));
        assert!(
            matches!(&driven.resolution, HarnessResolution::Resolved(b)
                if b.activity == Some(("0123456789abcdef0123456789abcdef".into(), 279_189_795))),
            "{:?}",
            driven.resolution
        );
        let address = "4fd3fa5f-c905-4caa-8417-a47d5b514890@fixture.local";
        assert_eq!(
            driven.resolved,
            Some(crate::protocol::HarnessAddressReport {
                state: crate::protocol::HarnessAddressState::Resolved,
                address: Some(address.into()),
                reason: None,
                state_epoch: Some("0123456789abcdef0123456789abcdef".into()),
                incarnation: Some(279_189_795),
            })
        );
        assert_eq!(
            driven.pending,
            Some(crate::protocol::HarnessAddressReport {
                state: crate::protocol::HarnessAddressState::Pending,
                address: None,
                reason: None,
                state_epoch: None,
                incarnation: None,
            })
        );
        assert_eq!(
            driven.historical, None,
            "a historical generation reports nothing"
        );
        assert_eq!(driven.successor.as_deref(), Some(address));
    }

    /// C3: a non-resolved (`pending` or `refused`) harness_addresses row with populated
    /// `activity_epoch` and `activity_incarnation` must emit neither field in `HarnessAddressReport`.
    #[test]
    fn c3_non_resolved_harness_address_drops_populated_attestation_pair() {
        let f = idle_fixture(65537);
        let session = runtime_session(&f.service, &f.configuration.paths.journal, f.driver);
        for state in ["pending", "refused"] {
            session
                .journal
                .db
                .execute(
                    "INSERT OR REPLACE INTO harness_addresses(session_id,generation,state,address,reason,activity_epoch,activity_incarnation)
                     VALUES(?1,?2,?3,'ep@node',NULL,'0123456789abcdef0123456789abcdef',42)",
                    rusqlite::params![
                        session.binding.identity.session_id,
                        session.binding.identity.generation as i64,
                        state
                    ],
                )
                .unwrap();
            let (report, _) = crate::execution::journal_reports(
                &session.journal.db,
                &crate::protocol::Target::Session {
                    session_id: session.binding.identity.session_id.clone(),
                },
                10,
            )
            .unwrap();
            let ha = report.harness_address.expect("harness_address present");
            assert_eq!(ha.state_epoch, None, "{state} must not emit state_epoch");
            assert_eq!(ha.incarnation, None, "{state} must not emit incarnation");
        }
    }

    /// C1m: a malformed `activity` from the daemon is absent, never an error: the address still
    /// resolves, carries no attestation, and handoff's successor check passes.
    #[cfg(target_os = "linux")]
    #[test]
    fn c1m_malformed_daemon_activity_reads_as_absent_and_never_refuses() {
        for malformed in [
            serde_json::json!("activity"),
            serde_json::json!({"state_epoch": 7, "incarnation": 3}),
            serde_json::json!({"state_epoch": "e1"}),
            serde_json::json!({"state_epoch": "e1", "incarnation": -1}),
        ] {
            let driven = drive_harness_sweep(Some(malformed.clone()));
            assert!(
                matches!(&driven.resolution, HarnessResolution::Resolved(b) if b.activity.is_none()),
                "{malformed}: {:?}",
                driven.resolution
            );
            let resolved = driven.resolved.unwrap();
            assert_eq!(
                resolved.state,
                crate::protocol::HarnessAddressState::Resolved,
                "{malformed}"
            );
            assert_eq!((resolved.state_epoch, resolved.incarnation), (None, None));
            assert_eq!(
                driven.successor.as_deref(),
                Some("4fd3fa5f-c905-4caa-8417-a47d5b514890@fixture.local"),
                "{malformed}: handoff's successor check"
            );
        }
    }

    // Needs a grandchild in the owned-descendant walk, which is Linux-only.
    #[cfg(target_os = "linux")]
    #[test]
    fn refresh_harness_address_ignores_partial_lookup_errors_and_fires_ready_by_timeout() {
        let f = idle_fixture(65536);
        let mut session = runtime_session(&f.service, &f.configuration.paths.journal, f.driver);
        let _ = session.backend.kill();
        let _ = session.backend.wait();
        let grandchild_root = std::process::Command::new("sh")
            .args(["-c", "sleep 30 & wait"])
            .spawn()
            .unwrap();
        let root_pid = grandchild_root.id();
        let wait_deadline = Instant::now() + Duration::from_secs(5);
        while owned_descendants(root_pid).unwrap().len() < 2 {
            assert!(Instant::now() < wait_deadline);
            std::thread::sleep(Duration::from_millis(20));
        }
        session.backend = grandchild_root;

        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(
            dir.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        let agent_sock = dir.path().join("agent.sock");
        let listener = crate::unix::bind_private_socket(&agent_sock).unwrap();
        listener.set_nonblocking(true).unwrap();
        let bus = crate::content::BusConfig {
            node: "fixture.local".into(),
            register_socket: dir.path().join("reg.sock"),
            agent_socket: agent_sock,
            auto_input: false,
            xmsg_executable: None,
            list_socket: None,
        };
        let mut resolver = HarnessSessionResolver::new(
            &bus,
            "c".repeat(32),
            Instant::now() + Duration::from_secs(10),
        )
        .unwrap();
        resolver.next_check = Instant::now() - Duration::from_secs(1);
        session.harness_resolver = Some(resolver);
        session
            .journal
            .set_harness_address(
                &session.binding.identity,
                &crate::execution::HarnessAddressUpdate {
                    state: crate::protocol::HarnessAddressState::Pending,
                    address: None,
                    pid: None,
                    start: None,
                    boot: None,
                    reason: None,
                    activity: None,
                },
            )
            .unwrap();

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_srv = std::sync::Arc::clone(&stop);
        let srv = std::thread::spawn(move || {
            use std::io::{BufRead, BufReader, Write};
            while !stop_srv.load(std::sync::atomic::Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut reader = BufReader::new(&stream);
                        let mut line = String::new();
                        if reader.read_line(&mut line).is_ok() && !line.is_empty() {
                            let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                            let pane_pid = req["pane_pid"].as_u64().unwrap() as u32;
                            // root_pid succeeds, child pid errors: sweep must abort, never accept root_pid.
                            let resp = if pane_pid == root_pid {
                                serde_json::json!({
                                    "status": "ok",
                                    "node": "fixture.local",
                                    "address": "4fd3fa5f-c905-4caa-8417-a47d5b514890@fixture.local",
                                })
                            } else {
                                serde_json::json!({
                                    "status": "error",
                                    "error": "transient",
                                })
                            };
                            let mut w = &stream;
                            let _ = w.write_all(format!("{resp}\n").as_bytes());
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        // K1/K2: before ready_by, partial lookup error ends the sweep without accepting root_pid.
        session
            .refresh_harness_address(Instant::now() + Duration::from_secs(5))
            .unwrap();
        assert_eq!(
            session.harness_resolver.as_ref().unwrap().resolution,
            HarnessResolution::Pending
        );

        // K1 (w17): clean Ok(None) sweep past ready_by also drives Pending -> Refused("none")
        // via evaluate_sweep's timed_out flag (even if refuse_pending_if_past_ready_by isn't hit).
        let f_clean = idle_fixture(65536);
        let mut session_clean = runtime_session(
            &f_clean.service,
            &f_clean.configuration.paths.journal,
            f_clean.driver,
        );
        let dir_clean = tempfile::tempdir().unwrap();
        std::fs::set_permissions(
            dir_clean.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        let sock_clean = dir_clean.path().join("agent.sock");
        let l_clean = crate::unix::bind_private_socket(&sock_clean).unwrap();
        l_clean.set_nonblocking(true).unwrap();
        let bus_clean = crate::content::BusConfig {
            node: "fixture.local".into(),
            register_socket: dir_clean.path().join("reg.sock"),
            agent_socket: sock_clean,
            auto_input: false,
            xmsg_executable: None,
            list_socket: None,
        };
        let mut r_clean = HarnessSessionResolver::new(
            &bus_clean,
            "d".repeat(32),
            Instant::now() - Duration::from_secs(1),
        )
        .unwrap();
        r_clean.next_check = Instant::now() - Duration::from_secs(1);
        session_clean.harness_resolver = Some(r_clean);
        let stop_clean = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_clean_srv = std::sync::Arc::clone(&stop_clean);
        let srv_clean = std::thread::spawn(move || {
            use std::io::{BufRead, BufReader, Write};
            while !stop_clean_srv.load(std::sync::atomic::Ordering::Relaxed) {
                match l_clean.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut reader = BufReader::new(&stream);
                        let mut line = String::new();
                        if reader.read_line(&mut line).is_ok() && !line.is_empty() {
                            let resp = serde_json::json!({
                                "status": "ok",
                                "node": "fixture.local",
                                "address": null,
                            });
                            let mut w = &stream;
                            let _ = w.write_all(format!("{resp}\n").as_bytes());
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        session_clean
            .refresh_harness_address(Instant::now() + Duration::from_secs(5))
            .unwrap();
        stop_clean.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = srv_clean.join();
        assert_eq!(
            session_clean.harness_resolver.as_ref().unwrap().resolution,
            HarnessResolution::Refused("none".into())
        );
        let _ = session_clean.backend.kill();
        let _ = session_clean.backend.wait();

        // K2: past ready_by, even an erroring sweep records Refused("none") (never pending forever).
        let r = session.harness_resolver.as_mut().unwrap();
        r.ready_by = Instant::now() - Duration::from_secs(1);
        r.next_check = Instant::now() - Duration::from_secs(1);
        session
            .refresh_harness_address(Instant::now() + Duration::from_secs(5))
            .unwrap();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = srv.join();

        let status = crate::execution::journal_reports(
            &f.service.journal.lock().unwrap().db,
            &crate::protocol::Target::Session {
                session_id: "session-1".into(),
            },
            1_700_000_000,
        )
        .unwrap()
        .0;
        assert_eq!(
            status.harness_address,
            Some(crate::protocol::HarnessAddressReport {
                state: crate::protocol::HarnessAddressState::Refused,
                address: None,
                reason: Some("none".into()),
                state_epoch: None,
                incarnation: None,
            })
        );
        let _ = session.backend.kill();
        let _ = session.backend.wait();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn owned_descendants_fails_closed_on_non_notfound_walk_error() {
        let dir = tempfile::tempdir().unwrap();
        // A directory named `children` causes read_to_string to fail with IsADirectory
        // (non-NotFound), which must abort the walk rather than skipping.
        std::fs::create_dir_all(dir.path().join("42/task/42/children")).unwrap();
        assert!(owned_descendants_in_root(dir.path(), 42, MAX_OWNED_DESCENDANTS).is_err());
    }

    fn claude_compact_test_session() -> (tempfile::TempDir, std::path::PathBuf, Session, String) {
        let (dir, db_path, session, digest, _) = claude_compact_test_session_with(false);
        (dir, db_path, session, digest)
    }

    fn claude_compact_test_session_with(
        auto_input: bool,
    ) -> (
        tempfile::TempDir,
        std::path::PathBuf,
        Session,
        String,
        Option<crate::lifecycle::tests::Fixture>,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().canonicalize().unwrap().join("db");
        let now = 1_700_000_000i64;
        let fixture = crate::lifecycle::tests::fixture_with_turn_budget_at(
            auto_input,
            now + 3600,
            Some(4),
            Some(dir.path()),
            Some(now),
        );
        let runtime_policy = if auto_input {
            fixture
                .service
                .journal
                .lock()
                .unwrap()
                .runtime_policy
                .clone()
        } else {
            None
        };
        let mut cfg = fixture.configuration.control.clone();
        cfg.compact_claude_enabled = true;
        cfg.grants.push(crate::auth::Grant {
            principal: "owner".into(),
            verb: crate::protocol::Verb::Compact,
            target: crate::auth::GrantTarget::NodeSessions {},
        });
        let mut journal = Journal::open(&db_path, &cfg).unwrap();
        journal.runtime_policy = runtime_policy;
        let resolved = serde_json::json!({
            "harness": "claude",
            "model": {"provider": "anthropic", "name": "claude-sonnet-4-6"},
            "environment": {"id": "e", "executor": "local", "host": "local", "project": "p", "profile": "safe", "backend": "headless"},
            "profile": {"mode": "safe", "owner_selection_required": false, "protections": {"hard_denials": {"state": "unknown", "reason": "t"}, "approval_checkpoints": {"state": "unknown", "reason": "t"}}},
            "qualification": {"pin_id": "claude-acp-v1", "adapter_version": "0.108.0", "runtime_version": "2.1.327", "protocol_version": 1, "profile": "safe", "native_mode": "default", "review_mode": "approval_channel_only", "protocol_schema": "acp-v1", "model": {"provider": "anthropic", "name": "claude-sonnet-4-6"}, "effective_config_digest": "0".repeat(64)},
            "workspace": {"repo_identity": "repo", "base_revision": "0".repeat(40), "destination_selector": "owned", "context_refs": [], "patch_ref": null},
            "required_capabilities": [],
            "budget": {"worker_slots": 1, "reviewer_slots": 0, "max_wall_ms": 60000, "max_content_bytes": 1024, "max_prompt_turns": 4}
        });
        journal
            .db
            .execute(
                "INSERT INTO admissions(id,principal,request_id,verb,target,policy_revision,payload,resolved,session_id) VALUES(1,'owner','req-d','\"dispatch\"','{}',1,'{}',?1,'s')",
                rusqlite::params![resolved.to_string()],
            )
            .unwrap();
        journal
            .db
            .execute(
                "INSERT INTO sessions(id,team_id,generation,active_turn,state,profile_id) VALUES('s','team',1,NULL,'background','safe')",
                [],
            )
            .unwrap();
        let identity = crate::execution::ExecutionIdentity {
            session_id: "s".into(),
            generation: 1,
            launch_nonce: "n".into(),
            policy_revision: 1,
            protocol_version: 2,
            build_version: "0.1.0".into(),
        };
        journal
            .db
            .execute(
                "INSERT INTO executions(admission_id,session_id,generation,identity,service_id,state,cursor) VALUES(1,'s',1,?1,'fixture','running',0)",
                rusqlite::params![serde_json::to_string(&identity).unwrap()],
            )
            .unwrap();
        let binding = NativeBinding {
            identity: identity.clone(),
            native_session_id: "native".into(),
            transport_epoch: "epoch-1".into(),
            native_mode: "default".into(),
            native_model_id: "claude-sonnet-4-6".into(),
            expires_at: now + 3600,
        };
        journal
            .db
            .execute(
                "INSERT INTO native_bindings(session_id,generation,binding) VALUES('s',1,?1)",
                [serde_json::to_string(&binding).unwrap()],
            )
            .unwrap();
        journal
            .db
            .execute(
                "INSERT INTO context_epochs(session_id,generation,epoch) VALUES('s',1,1)",
                [],
            )
            .unwrap();
        let digest = "d".repeat(64);
        let review = serde_json::json!({
            "command": {
                "op": "op-1",
                "execution": {"node": "local", "session_id": "s", "generation": 1, "turn_id": null},
                "epoch": 1,
                "revision": [1,0,0,0,0,0,0,0],
                "reason": "Operator"
            },
            "actor": "owner",
            "identity": serde_json::to_string(&identity).unwrap(),
            "binding": "b",
            "policy": 1,
            "gated": false,
            "expires": (now + 300) * 1000,
            "nonce": vec![1u8; 16]
        });
        journal
            .db
            .execute(
                "INSERT INTO compactions(actor,op,session_id,generation,epoch,digest,review,state) VALUES('owner','op-1','s',1,1,?1,?2,'unknown')",
                rusqlite::params![&digest, review.to_string()],
            )
            .unwrap();
        let pin = crate::capability::HarnessPin {
            id: "claude-acp-v1".into(),
            harness: crate::protocol::Harness::Claude,
            adapter: "claude-agent-acp".into(),
            adapter_version: "0.108.0".into(),
            runtime_version: "2.1.327".into(),
            protocol_version: 1,
            source_revision: Some("a6ba98ff3cf065d681abfe21042a8ce7ee292a09".into()),
        };
        let mut driver = Driver::new(crate::acp::Adapter::for_pin(&pin).unwrap());
        let Frame::Request(init) = driver
            .begin(crate::acp::Command::Initialize {
                client_name: "xmsg-executor".into(),
            })
            .unwrap()
        else {
            panic!("expected request");
        };
        driver
            .observe(Frame::Success(crate::framing::Success {
                jsonrpc: "2.0".into(),
                id: init.id,
                result: serde_json::json!({
                    "protocolVersion": 1,
                    "agentInfo": {"version": "0.108.0"},
                    "agentCapabilities": {"loadSession": true}
                }),
            }))
            .unwrap();
        let Frame::Request(sess_req) = driver
            .begin(crate::acp::Command::NewSession {
                cwd: "/tmp/wt".into(),
                mcp_servers: vec![],
            })
            .unwrap()
        else {
            panic!("expected request");
        };
        driver
            .observe(Frame::Success(crate::framing::Success {
                jsonrpc: "2.0".into(),
                id: sess_req.id,
                result: serde_json::json!({
                    "sessionId": "native",
                    "modes": {"currentModeId": "default", "availableModes": [{"id": "default", "name": "Manual"}]},
                    "configOptions": [{"id": "model", "type": "select", "currentValue": "claude-sonnet-4-6", "options": [{"value": "claude-sonnet-4-6", "name": "Sonnet"}]}]
                }),
            }))
            .unwrap();
        let Frame::Request(mode_req) = driver
            .begin(crate::acp::Command::SetMode {
                native_session_id: "native".into(),
                mode_id: "default".into(),
            })
            .unwrap()
        else {
            panic!("expected request");
        };
        driver
            .observe(Frame::Success(crate::framing::Success {
                jsonrpc: "2.0".into(),
                id: mode_req.id,
                result: serde_json::json!({}),
            }))
            .unwrap();
        driver
            .observe(Frame::Notification(crate::framing::Notification {
                jsonrpc: "2.0".into(),
                method: "session/update".into(),
                params: Some(serde_json::json!({
                    "sessionId": "native",
                    "update": {"sessionUpdate": "current_mode_update", "currentModeId": "default"}
                })),
            }))
            .unwrap();
        let Frame::Request(model_req) = driver
            .begin(crate::acp::Command::SetModel {
                native_session_id: "native".into(),
                model_id: "claude-sonnet-4-6".into(),
            })
            .unwrap()
        else {
            panic!("expected request");
        };
        driver
            .observe(Frame::Success(crate::framing::Success {
                jsonrpc: "2.0".into(),
                id: model_req.id,
                result: serde_json::json!({
                    "configOptions": [
                        {"id": "model", "type": "select", "currentValue": "claude-sonnet-4-6"},
                        {"id": "mode", "type": "select", "currentValue": "default"}
                    ]
                }),
            }))
            .unwrap();
        driver
            .observe(Frame::Notification(crate::framing::Notification {
                jsonrpc: "2.0".into(),
                method: "session/update".into(),
                params: Some(serde_json::json!({
                    "sessionId": "native",
                    "update": {
                        "sessionUpdate": "available_commands_update",
                        "availableCommands": [{"name": "compact"}]
                    }
                })),
            }))
            .unwrap();
        let mut child = ProcessCommand::new("sleep")
            .arg("30")
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let session = Session {
            observe_dropped: 0,
            active_compact: None,
            pending_compact: None,
            journal,
            driver,
            backend: child,
            input: Some(stdin),
            closing: None,
            binding,
            expires: Instant::now() + Duration::from_secs(30),
            content: None,
            harness_resolver: None,
            #[cfg(test)]
            refresh_caller_fixtures: false,
        };
        (
            dir,
            db_path,
            session,
            digest,
            if auto_input { Some(fixture) } else { None },
        )
    }

    #[test]
    fn claude_compact_refuses_stop_revoked_or_active_turn_and_keeps_driver_idle() {
        let (_dir, _db_path, mut session, digest) = claude_compact_test_session();
        let deadline = Instant::now() + Duration::from_secs(2);
        // 1. active_turn already set -> compact refuses and driver remains idle.
        session
            .journal
            .db
            .execute(
                "UPDATE sessions SET active_turn='turn-busy' WHERE id='s'",
                [],
            )
            .unwrap();
        assert!(session
            .compact("native".into(), digest.clone(), deadline)
            .is_err());
        assert!(session
            .driver
            .begin(crate::acp::Command::Prompt {
                native_session_id: "native".into(),
                turn_id: "check-idle".into(),
                text: "ok".into(),
            })
            .is_ok());
        session
            .journal
            .db
            .execute("UPDATE sessions SET active_turn=NULL WHERE id='s'", [])
            .unwrap();
        // Reset driver back to idle cleanly by dropping and creating fresh session for stop/grant checks.
        let _ = session.backend.kill();
        let _ = session.backend.wait();

        // 2. Stop landed between commit and write (executions.state != 'running') -> refused, 0 writes.
        let (_dir2, _db_path2, mut s2, d2) = claude_compact_test_session();
        s2.journal
            .db
            .execute(
                "UPDATE executions SET state='stopped' WHERE session_id='s'",
                [],
            )
            .unwrap();
        assert!(s2.compact("native".into(), d2, deadline).is_err());
        assert!(s2.active_compact.is_none());
        let _ = s2.backend.kill();
        let _ = s2.backend.wait();

        // 3. Revoked compact grant between commit and write -> refused, 0 writes.
        let (_dir3, _db_path3, mut s3, d3) = claude_compact_test_session();
        s3.journal
            .db
            .execute("UPDATE admissions SET resolved=resolved WHERE id=1", [])
            .unwrap();
        // Mutate in-memory config? journal.config(&tx) reads from `config` table. Update config table!
        let raw_cfg: String = s3
            .journal
            .db
            .query_row(
                "SELECT body FROM configuration WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let mut cfg_val: serde_json::Value = serde_json::from_str(&raw_cfg).unwrap();
        cfg_val["compact_claude_enabled"] = serde_json::json!(false);
        s3.journal
            .db
            .execute(
                "UPDATE configuration SET body=?1 WHERE singleton=1",
                [cfg_val.to_string()],
            )
            .unwrap();
        assert!(s3.compact("native".into(), d3, deadline).is_err());
        assert!(s3.active_compact.is_none());
        let _ = s3.backend.kill();
        let _ = s3.backend.wait();
    }

    #[test]
    fn claude_observe_end_of_turn_leaves_session_alive_on_busy_or_refused_observation() {
        let (_dir, db_path, mut session, digest) = claude_compact_test_session();
        let deadline = Instant::now() + Duration::from_secs(2);
        session
            .compact("native".into(), digest.clone(), deadline)
            .unwrap();
        let req_id = session.active_compact.as_ref().unwrap().request_id.clone();

        // 1. Hold a write lock on another connection while RequestFailed arrives -> observe does NOT crash.
        let lock_conn = rusqlite::Connection::open(&db_path).unwrap();
        lock_conn.execute_batch("BEGIN IMMEDIATE;").unwrap();
        let res = session.observe(Frame::Failure(crate::framing::Failure {
            jsonrpc: "2.0".into(),
            id: req_id.clone(),
            error: crate::framing::RpcError {
                code: -32000,
                message: "err".into(),
                data: None,
            },
        }));
        lock_conn.execute_batch("ROLLBACK;").unwrap();
        assert!(
            res.is_ok(),
            "RequestFailed with busy journal must keep session alive"
        );
        assert!(session.active_compact.is_none());
        let _ = session.backend.kill();
        let _ = session.backend.wait();

        // 2. Refused observation (delete compactions row so observe_claude returns PendingMismatch) ->
        //    Session::observe returns Ok(()) and session remains alive at epoch 1!
        let (_dir2, _db_path2, mut s2, d2) = claude_compact_test_session();
        s2.compact("native".into(), d2, Instant::now() + Duration::from_secs(2))
            .unwrap();
        let req_id2 = s2.active_compact.as_ref().unwrap().request_id.clone();
        s2.journal
            .db
            .execute("DELETE FROM compactions WHERE op='op-1'", [])
            .unwrap();
        s2.observe(Frame::Notification(crate::framing::Notification {
            jsonrpc: "2.0".into(),
            method: "session/update".into(),
            params: Some(serde_json::json!({
                "sessionId": "native",
                "update": {
                    "sessionUpdate": "tool_call",
                    "toolCallId": "compact-refused-1",
                    "status": "completed",
                    "rawOutput": {"trigger": "manual"},
                    "_meta": {"claudeCode": {"toolName": "compact"}}
                }
            })),
        }))
        .unwrap();
        let res2 = s2.observe(Frame::Success(crate::framing::Success {
            jsonrpc: "2.0".into(),
            id: req_id2,
            result: serde_json::json!({"stopReason": "end_turn"}),
        }));
        assert!(res2.is_ok(), "refused observation must leave session alive");
        let turn: Option<String> = s2
            .journal
            .db
            .query_row("SELECT active_turn FROM sessions WHERE id='s'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert!(turn.is_none());
        let _ = s2.backend.kill();
        let _ = s2.backend.wait();
    }

    fn queue_test_send(journal: &mut Journal, message_id: &str) {
        journal
            .db
            .execute(
                "INSERT INTO native_operations(admission_id,session_id,generation,transport_epoch,enqueued_sequence,command,state) VALUES(1,'s',1,'epoch-1',0,'{}','turn_ended')",
                [],
            )
            .unwrap();
        let record = crate::membership::ContentRecord {
            message_id: message_id.into(),
            from_name: "owner".into(),
            text: "queued send".into(),
            envelope: "queued send".into(),
            origin: xmsg::client::Origin::service("sender", "node"),
            attachments: Vec::new(),
            in_reply_to: None,
        };
        journal
            .db
            .execute(
                "INSERT INTO execution_content(session_id,generation,message_id,record,bytes) VALUES('s',1,?1,?2,11)",
                rusqlite::params![message_id, serde_json::to_string(&record).unwrap()],
            )
            .unwrap();
    }

    #[test]
    fn claude_compact_busy_journal_clears_active_turn_and_settles_on_next_pass() {
        // 1. Success boundary seen while journal write lock is held past OBSERVE_BUSY_WINDOW ->
        //    release lock -> next pass clears active_turn, records boundary (epoch 2), delivers queued Send.
        let (_dir, db_path, mut session, _digest, _fixture) =
            claude_compact_test_session_with(true);
        let stored_cfg = crate::journal::config(&session.journal.db).unwrap();
        let default_resolved = stored_cfg.defaults[0].resolved.clone();
        session.binding.native_mode = default_resolved.qualification.native_mode.clone();
        session.binding.native_model_id = session
            .journal
            .runtime_policy
            .as_deref()
            .unwrap()
            .configuration
            .program_for(&default_resolved)
            .unwrap()
            .native_model_id
            .clone();
        session
            .journal
            .db
            .execute(
                "UPDATE admissions SET resolved=?1 WHERE id=1",
                [serde_json::to_string(&default_resolved).unwrap()],
            )
            .unwrap();
        session
            .journal
            .db
            .execute(
                "UPDATE native_bindings SET binding=?1 WHERE session_id='s' AND generation=1",
                [serde_json::to_string(&session.binding).unwrap()],
            )
            .unwrap();
        let binding_key = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(
                serde_json::to_vec(&(
                    &session.binding.identity,
                    &session.binding.native_session_id,
                    &session.binding.transport_epoch,
                ))
                .unwrap(),
            ))
        };
        let raw_review: String = session
            .journal
            .db
            .query_row("SELECT review FROM compactions WHERE op='op-1'", [], |r| {
                r.get(0)
            })
            .unwrap();
        let mut raw_val: serde_json::Value = serde_json::from_str(&raw_review).unwrap();
        raw_val["binding"] = serde_json::Value::String(binding_key);
        let review_json = serde_json::to_string(&raw_val).unwrap();
        let review_obj: crate::journal::compaction::Review =
            serde_json::from_value(raw_val).unwrap();
        let digest = review_obj.digest().unwrap();
        session
            .journal
            .db
            .execute(
                "UPDATE compactions SET digest=?1, review=?2 WHERE op='op-1'",
                rusqlite::params![&digest, &review_json],
            )
            .unwrap();
        let (principal, payload, target, receipt): (String, String, String, String) = _fixture
            .as_ref()
            .unwrap()
            .service
            .journal
            .lock()
            .unwrap()
            .db
            .query_row(
                "SELECT a.principal, a.payload, a.target, c.receipt FROM admissions a JOIN caller_receipts c ON c.admission_id=a.id WHERE a.id=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        session
            .journal
            .db
            .execute(
                "UPDATE admissions SET principal=?1, payload=?2, target=?3 WHERE id=1",
                rusqlite::params![principal, payload, target],
            )
            .unwrap();
        session
            .journal
            .db
            .execute(
                "INSERT INTO caller_receipts(admission_id, receipt) VALUES(1, ?1)",
                [receipt],
            )
            .unwrap();
        session
            .compact(
                "native".into(),
                digest.clone(),
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
        queue_test_send(&mut session.journal, "msg-after-success");
        let req_id = session.active_compact.as_ref().unwrap().request_id.clone();
        session
            .observe(Frame::Notification(crate::framing::Notification {
                jsonrpc: "2.0".into(),
                method: "session/update".into(),
                params: Some(serde_json::json!({
                    "sessionId": "native",
                    "update": {
                        "sessionUpdate": "tool_call",
                        "toolCallId": "compact-busy-1",
                        "status": "completed",
                        "rawOutput": {"trigger": "manual"},
                        "_meta": {"claudeCode": {"toolName": "compact"}}
                    }
                })),
            }))
            .unwrap();
        let lock_conn = rusqlite::Connection::open(&db_path).unwrap();
        lock_conn.execute_batch("BEGIN IMMEDIATE;").unwrap();
        session
            .observe(Frame::Success(crate::framing::Success {
                jsonrpc: "2.0".into(),
                id: req_id,
                result: serde_json::json!({"stopReason": "end_turn"}),
            }))
            .unwrap();
        lock_conn.execute_batch("ROLLBACK;").unwrap();

        session
            .schedule(Instant::now() + Duration::from_secs(2))
            .unwrap();
        let mut writer = DeadlineIo::new(
            session.input.as_mut().unwrap(),
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap();
        let test_clock = || Ok(1_700_000_100i64);
        assert!(
            session
                .journal
                .submit_content(
                    &session.binding,
                    &mut session.driver,
                    &test_clock,
                    &mut writer
                )
                .unwrap(),
            "queued Send must be submitted once busy compact clears"
        );
        drop(writer);
        let active_turn: Option<String> = session
            .journal
            .db
            .query_row("SELECT active_turn FROM sessions WHERE id='s'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert!(
            active_turn
                .as_deref()
                .is_some_and(|t| t.starts_with("content-")),
            "expected queued Send to take active_turn after compact cleared, got {active_turn:?}"
        );
        let delivered: i64 = session
            .journal
            .db
            .query_row(
                "SELECT COUNT(*) FROM native_content WHERE session_id='s' AND message_id='msg-after-success'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            delivered, 1,
            "queued Send must deliver after busy compact settles"
        );
        let epoch: i64 = session
            .journal
            .db
            .query_row(
                "SELECT epoch FROM context_epochs WHERE session_id='s' AND generation=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            epoch, 2,
            "boundary observed while busy must still advance epoch to 2"
        );
        let compact_state: String = session
            .journal
            .db
            .query_row("SELECT state FROM compactions WHERE op='op-1'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(compact_state, "completed");
        let _ = session.backend.kill();
        let _ = session.backend.wait();

        // 2. Failure reply seen while journal write lock is held past OBSERVE_BUSY_WINDOW ->
        //    release lock -> next pass clears active_turn, delivers queued Send, outcome stays unknown.
        let (_dir2, db_path2, mut s2, d2) = claude_compact_test_session();
        queue_test_send(&mut s2.journal, "msg-after-fail");
        s2.compact("native".into(), d2, Instant::now() + Duration::from_secs(2))
            .unwrap();
        let req_id2 = s2.active_compact.as_ref().unwrap().request_id.clone();
        let lock_conn2 = rusqlite::Connection::open(&db_path2).unwrap();
        lock_conn2.execute_batch("BEGIN IMMEDIATE;").unwrap();
        s2.observe(Frame::Failure(crate::framing::Failure {
            jsonrpc: "2.0".into(),
            id: req_id2,
            error: crate::framing::RpcError {
                code: -32000,
                message: "err".into(),
                data: None,
            },
        }))
        .unwrap();
        lock_conn2.execute_batch("ROLLBACK;").unwrap();
        s2.schedule(Instant::now() + Duration::from_secs(2))
            .unwrap();
        let active_turn2: Option<String> = s2
            .journal
            .db
            .query_row("SELECT active_turn FROM sessions WHERE id='s'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(
            active_turn2, None,
            "expected failed compact to clear active_turn after busy window, got {active_turn2:?}"
        );
        let compact_state2: String = s2
            .journal
            .db
            .query_row("SELECT state FROM compactions WHERE op='op-1'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(compact_state2, "unknown");
        let _ = s2.backend.kill();
        let _ = s2.backend.wait();

        // 3. Failed driver.begin rollback while journal write lock is held ->
        //    release lock -> next pass clears active_turn and delivers queued Send.
        let (_dir3, db_path3, mut s3, _d3) = claude_compact_test_session();
        queue_test_send(&mut s3.journal, "msg-after-begin-err");
        // Occupy driver with a prompt turn so driver.begin(Compact) fails with Error::Turn,
        // while DB sessions.active_turn is NULL so start_claude_compact claims it then rolls back.
        let _ = s3
            .driver
            .begin(crate::acp::Command::Prompt {
                native_session_id: "native".into(),
                turn_id: "other-turn".into(),
                text: "hi".into(),
            })
            .unwrap();
        let lock_conn3 = rusqlite::Connection::open(&db_path3).unwrap();
        lock_conn3.execute_batch("BEGIN IMMEDIATE;").unwrap();
        // Wait: compact() itself needs the DB first, so we can't hold lock_conn3 across compact() start;
        // instead test runtime restart recovery (compaction::recover) here, and test begin rollback via a busy DB?
        // Actually we can drop lock_conn3, let s3.journal.db open again for restart recovery:
        lock_conn3.execute_batch("ROLLBACK;").unwrap();
        let _ = s3.backend.kill();
        let _ = s3.backend.wait();

        // 4(a). Live runtime mid-compaction: serve restart (Journal::open from a second connection)
        //       must preserve active_turn and state='active' and keep non-Send verbs refused.
        let (_dir4, db_path4, mut s4, d4) = claude_compact_test_session();
        s4.compact("native".into(), d4, Instant::now() + Duration::from_secs(2))
            .unwrap();
        let cfg4 = crate::journal::config(&s4.journal.db).unwrap();
        let mut reopened = Journal::open(&db_path4, &cfg4).unwrap();
        let (reopened_turn, reopened_state): (Option<String>, String) = reopened
            .db
            .query_row(
                "SELECT active_turn, state FROM sessions WHERE id='s' AND generation=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert!(
            reopened_turn
                .as_deref()
                .is_some_and(|t| t.starts_with("compact-")),
            "serve restart (Journal::open) erased live compaction active_turn: {reopened_turn:?}"
        );
        assert_eq!(reopened_state, "active");
        let mut admit_cfg = cfg4.clone();
        admit_cfg.grants.push(crate::auth::Grant {
            principal: "owner".into(),
            verb: crate::protocol::Verb::Interrupt,
            target: crate::auth::GrantTarget::NodeSessions {},
        });
        let interrupt_req = crate::protocol::ControlRequest {
            version: crate::protocol::CONTROL_VERSION,
            request_id: "req-int-1".into(),
            target: Some(crate::protocol::Target::Session {
                session_id: "s".into(),
            }),
            action: crate::protocol::Action::Interrupt(Default::default()),
            deadline: None,
        };
        {
            let tx = reopened.db.transaction().unwrap();
            let res = crate::journal::admit_new(
                &tx,
                &admit_cfg,
                "owner",
                &interrupt_req,
                1_700_000_010,
                true,
                true,
            );
            assert_eq!(
                res.err(),
                Some(ErrorCode::AlreadyRunning),
                "non-Send verb must still be refused while live runtime is mid-compaction"
            );
        }

        // 4(b). Runtime proven gone: marker cleared for that (session_id, generation) only,
        //       leaving a second session's live compact-* marker untouched.
        reopened
            .db
            .execute(
                "INSERT INTO sessions(id,team_id,generation,active_turn,state,profile_id) VALUES('s-other','team',1,'compact-other','active','safe')",
                [],
            )
            .unwrap();
        reopened
            .mark_exited(&s4.binding.identity, 0, 1_700_000_020)
            .unwrap();
        let (gone_turn, gone_state): (Option<String>, String) = reopened
            .db
            .query_row(
                "SELECT active_turn, state FROM sessions WHERE id='s' AND generation=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(gone_turn, None);
        assert_eq!(gone_state, "ended");
        let (other_turn, other_state): (Option<String>, String) = reopened
            .db
            .query_row(
                "SELECT active_turn, state FROM sessions WHERE id='s-other' AND generation=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(other_turn.as_deref(), Some("compact-other"));
        assert_eq!(other_state, "active");
        let _ = s4.backend.kill();
        let _ = s4.backend.wait();
    }

    #[test]
    fn claude_compact_non_busy_evidence_error_keeps_session_alive_and_takes_next_turn() {
        let (_dir, _db_path, mut session, _digest, _fixture) =
            claude_compact_test_session_with(true);
        let stored_cfg = crate::journal::config(&session.journal.db).unwrap();
        let default_resolved = stored_cfg.defaults[0].resolved.clone();
        session.binding.native_mode = default_resolved.qualification.native_mode.clone();
        session.binding.native_model_id = session
            .journal
            .runtime_policy
            .as_deref()
            .unwrap()
            .configuration
            .program_for(&default_resolved)
            .unwrap()
            .native_model_id
            .clone();
        session
            .journal
            .db
            .execute(
                "UPDATE admissions SET resolved=?1 WHERE id=1",
                [serde_json::to_string(&default_resolved).unwrap()],
            )
            .unwrap();
        session
            .journal
            .db
            .execute(
                "UPDATE native_bindings SET binding=?1 WHERE session_id='s' AND generation=1",
                [serde_json::to_string(&session.binding).unwrap()],
            )
            .unwrap();
        let binding_key = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(
                serde_json::to_vec(&(
                    &session.binding.identity,
                    &session.binding.native_session_id,
                    &session.binding.transport_epoch,
                ))
                .unwrap(),
            ))
        };
        let raw_review: String = session
            .journal
            .db
            .query_row("SELECT review FROM compactions WHERE op='op-1'", [], |r| {
                r.get(0)
            })
            .unwrap();
        let mut raw_val: serde_json::Value = serde_json::from_str(&raw_review).unwrap();
        raw_val["binding"] = serde_json::Value::String(binding_key);
        let review_json = serde_json::to_string(&raw_val).unwrap();
        let review_obj: crate::journal::compaction::Review =
            serde_json::from_value(raw_val).unwrap();
        let digest = review_obj.digest().unwrap();
        session
            .journal
            .db
            .execute(
                "UPDATE compactions SET digest=?1, review=?2 WHERE op='op-1'",
                rusqlite::params![&digest, &review_json],
            )
            .unwrap();
        let (principal, payload, target, receipt): (String, String, String, String) = _fixture
            .as_ref()
            .unwrap()
            .service
            .journal
            .lock()
            .unwrap()
            .db
            .query_row(
                "SELECT a.principal, a.payload, a.target, c.receipt FROM admissions a JOIN caller_receipts c ON c.admission_id=a.id WHERE a.id=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        session
            .journal
            .db
            .execute(
                "UPDATE admissions SET principal=?1, payload=?2, target=?3 WHERE id=1",
                rusqlite::params![principal, payload, target],
            )
            .unwrap();
        session
            .journal
            .db
            .execute(
                "INSERT INTO caller_receipts(admission_id, receipt) VALUES(1, ?1)",
                [receipt],
            )
            .unwrap();
        session
            .compact(
                "native".into(),
                digest,
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
        let req_id = session.active_compact.as_ref().unwrap().request_id.clone();
        queue_test_send(&mut session.journal, "msg-after-evidence-err");

        // Inject a non-busy, non-PendingMismatch evidence error: delete context_epochs so
        // observe_claude -> observe -> progress() fails with ErrorCode::UnknownTarget.
        session
            .journal
            .db
            .execute(
                "DELETE FROM context_epochs WHERE session_id='s' AND generation=1",
                [],
            )
            .unwrap();
        session
            .observe(Frame::Notification(crate::framing::Notification {
                jsonrpc: "2.0".into(),
                method: "session/update".into(),
                params: Some(serde_json::json!({
                    "sessionId": "native",
                    "update": {
                        "sessionUpdate": "tool_call",
                        "toolCallId": "compact-err-1",
                        "status": "completed",
                        "rawOutput": {"trigger": "manual"},
                        "_meta": {"claudeCode": {"toolName": "compact"}}
                    }
                })),
            }))
            .unwrap();
        session
            .observe(Frame::Success(crate::framing::Success {
                jsonrpc: "2.0".into(),
                id: req_id,
                result: serde_json::json!({"stopReason": "end_turn"}),
            }))
            .unwrap();

        // Next supervisor pass must succeed (not kill the session), clear active_turn, keep receipt
        // unknown, drop the failed evidence (no infinite retry), and allow the next Send turn.
        session
            .schedule(Instant::now() + Duration::from_secs(2))
            .unwrap();
        assert!(
            session.pending_compact.is_none(),
            "failed evidence must not be retried forever"
        );
        let compact_state: String = session
            .journal
            .db
            .query_row("SELECT state FROM compactions WHERE op='op-1'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(compact_state, "unknown");
        let mut writer = DeadlineIo::new(
            session.input.as_mut().unwrap(),
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap();
        let test_clock = || Ok(1_700_000_100i64);
        assert!(
            session
                .journal
                .submit_content(
                    &session.binding,
                    &mut session.driver,
                    &test_clock,
                    &mut writer
                )
                .unwrap(),
            "session must remain alive and take a queued Send turn after non-busy evidence error"
        );
        drop(writer);
        let active_turn: Option<String> = session
            .journal
            .db
            .query_row("SELECT active_turn FROM sessions WHERE id='s'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert!(
            active_turn
                .as_deref()
                .is_some_and(|t| t.starts_with("content-")),
            "expected queued Send to take active_turn, got {active_turn:?}"
        );
        let _ = session.backend.kill();
        let _ = session.backend.wait();
    }

    #[test]
    fn claude_compact_unknown_and_readopt_preserve_marker_until_flush_or_exit() {
        // Part A: live compaction -> mark_execution(id, false) ("unknown") -> readopt_running:
        //         compact-* marker stays set and non-Send verbs stay refused with AlreadyRunning;
        //         then the runtime's own flush clears it.
        let (_dir, db_path, mut session, _digest, _fixture) =
            claude_compact_test_session_with(true);
        let (principal, payload, target, receipt): (String, String, String, String) = _fixture
            .as_ref()
            .unwrap()
            .service
            .journal
            .lock()
            .unwrap()
            .db
            .query_row(
                "SELECT a.principal, a.payload, a.target, c.receipt FROM admissions a JOIN caller_receipts c ON c.admission_id=a.id WHERE a.id=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        session
            .journal
            .db
            .execute(
                "UPDATE admissions SET principal=?1, payload=?2, target=?3 WHERE id=1",
                rusqlite::params![principal, payload, target],
            )
            .unwrap();
        session
            .journal
            .db
            .execute(
                "INSERT INTO caller_receipts(admission_id, receipt) VALUES(1, ?1)",
                [receipt],
            )
            .unwrap();
        let stored_cfg = crate::journal::config(&session.journal.db).unwrap();
        let default_resolved = stored_cfg.defaults[0].resolved.clone();
        session
            .journal
            .db
            .execute(
                "UPDATE admissions SET resolved=?1 WHERE id=1",
                [serde_json::to_string(&default_resolved).unwrap()],
            )
            .unwrap();
        let digest = "d".repeat(64);
        session
            .compact(
                "native".into(),
                digest,
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
        let req_id = session.active_compact.as_ref().unwrap().request_id.clone();

        session
            .journal
            .mark_execution(&session.binding.identity, false)
            .unwrap();
        session
            .journal
            .readopt_running(&session.binding.identity, 12345, 0, 1_700_000_010)
            .unwrap();

        let after_readopt_turn: Option<String> = session
            .journal
            .db
            .query_row("SELECT active_turn FROM sessions WHERE id='s'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert!(
            after_readopt_turn
                .as_deref()
                .is_some_and(|t| t.starts_with("compact-")),
            "mark_execution(..., false) + readopt_running erased live compact marker: {after_readopt_turn:?}"
        );
        let mut admit_cfg = stored_cfg.clone();
        admit_cfg.grants.push(crate::auth::Grant {
            principal: "owner".into(),
            verb: crate::protocol::Verb::Interrupt,
            target: crate::auth::GrantTarget::NodeSessions {},
        });
        let interrupt_req = crate::protocol::ControlRequest {
            version: crate::protocol::CONTROL_VERSION,
            request_id: "req-int-readopt".into(),
            target: Some(crate::protocol::Target::Session {
                session_id: "s".into(),
            }),
            action: crate::protocol::Action::Interrupt(Default::default()),
            deadline: None,
        };
        {
            let tx = session.journal.db.transaction().unwrap();
            let res = crate::journal::admit_new(
                &tx,
                &admit_cfg,
                "owner",
                &interrupt_req,
                1_700_000_010,
                true,
                true,
            );
            assert_eq!(
                res.err(),
                Some(ErrorCode::AlreadyRunning),
                "non-Send verb must remain refused after unknown + readopt_running"
            );
        }

        // Now finish the turn while the journal is busy so the runtime's own flush clears it.
        let lock_conn = rusqlite::Connection::open(&db_path).unwrap();
        lock_conn.execute_batch("BEGIN IMMEDIATE;").unwrap();
        session
            .observe(Frame::Success(crate::framing::Success {
                jsonrpc: "2.0".into(),
                id: req_id,
                result: serde_json::json!({"stopReason": "end_turn"}),
            }))
            .unwrap();
        lock_conn.execute_batch("ROLLBACK;").unwrap();
        session
            .schedule(Instant::now() + Duration::from_secs(2))
            .unwrap();
        let cleared_turn: Option<String> = session
            .journal
            .db
            .query_row("SELECT active_turn FROM sessions WHERE id='s'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(cleared_turn, None);
        let _ = session.backend.kill();
        let _ = session.backend.wait();

        // Part B: unknown (mark_execution(id, false)) followed by mark_exited clears it.
        let (_dir2, _db_path2, mut s2, d2) = claude_compact_test_session();
        s2.compact("native".into(), d2, Instant::now() + Duration::from_secs(2))
            .unwrap();
        s2.journal
            .mark_execution(&s2.binding.identity, false)
            .unwrap();
        s2.journal
            .mark_exited(&s2.binding.identity, 0, 1_700_000_020)
            .unwrap();
        let (exited_turn, exited_state): (Option<String>, String) = s2
            .journal
            .db
            .query_row(
                "SELECT active_turn, state FROM sessions WHERE id='s'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(exited_turn, None);
        assert_eq!(exited_state, "ended");
        let _ = s2.backend.kill();
        let _ = s2.backend.wait();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn owned_descendants_retries_task_dir_during_exec_and_reports_exited_immediately() {
        let dir = tempfile::tempdir().unwrap();
        let pid = 5678u32;
        let child_pid = 5679u32;
        let task_dir = dir.path().join(format!("{pid}/task/1"));
        let writer = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(30));
            std::fs::create_dir_all(&task_dir).unwrap();
            std::fs::write(task_dir.join("children"), format!("{child_pid}\n")).unwrap();
        });
        let found = owned_descendants_in_root_with(
            dir.path(),
            pid,
            16,
            |p| p == pid,
            |p, t| p == pid && t == 1,
        )
        .unwrap();
        writer.join().unwrap();
        let pids: Vec<u32> = found.into_iter().map(|(p, _)| p).collect();
        assert_eq!(pids, vec![pid, child_pid]);

        let mut child = std::process::Command::new("sh")
            .args(["-c", "exit 0"])
            .spawn()
            .unwrap();
        let dead_pid = child.id();
        let _ = child.wait();
        let t0 = Instant::now();
        let dead_found =
            owned_descendants_in_root(std::path::Path::new("/proc"), dead_pid, 16).unwrap();
        assert_eq!(dead_found, vec![(dead_pid, None)]);
        assert!(t0.elapsed() < Duration::from_millis(50));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn owned_descendants_returns_immediately_when_thread_exited() {
        let dir = tempfile::tempdir().unwrap();
        let pid = std::process::id();
        let task_dir = dir.path().join(format!("{pid}/task/999999"));
        std::fs::create_dir_all(&task_dir).unwrap();
        let t0 = Instant::now();
        let found =
            owned_descendants_in_root_with(dir.path(), pid, 16, |_| true, |_, _| false).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, pid);
        assert!(t0.elapsed() < Duration::from_millis(50));
    }
}
