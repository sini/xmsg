//! The multiplexer environment: a teammate runs as its harness's own interactive TUI in a named
//! terminal-multiplexer session the owner can attach to. The runtime supervises the pane instead
//! of an ACP adapter, so this mode has no ACP events, no turns and no executor approvals: the
//! harness asks its questions in the TUI, and the owner answers them there.
use crate::{
    control::ErrorCode,
    execution::ExecutionIdentity,
    journal::Journal,
    protocol::{
        BriefDelivery, BriefDeliveryFailureReason, Harness, MultiplexerKind, OnboardingScreen,
        TerminalAttach,
    },
    runtime_config::{MultiplexerConfig, PinnedExecutable, ProgramConfig, RuntimeConfig},
    runtime_process::{retry_metadata, unix_now},
    supervisor::{
        ChildManifest, SupervisorError, SupervisorHello, SupervisorRequest, SystemdScopeFailure,
    },
};
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use std::{
    ffi::OsString,
    fs::OpenOptions,
    io::{Read, Seek, Write},
    os::{
        fd::AsRawFd,
        unix::{fs::OpenOptionsExt, net::UnixStream, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

/// The private file a launch hands its pane: the program, its arguments and its environment.
/// It keeps the launch environment off every command line, where another user could read it.
const TERMINAL_EXEC: &str = "terminal-exec.json";
/// The terminal facts the multiplexer gives the pane, kept by `terminal-exec`.
const TERMINAL_ENV: [&str; 4] = ["TERM", "COLORTERM", "TMUX", "TMUX_PANE"];
const HERDR_TERMINAL_ENV: [&str; 6] = [
    "HERDR_PANE_ID",
    "HERDR_WORKSPACE_ID",
    "HERDR_TAB_ID",
    "HERDR_SESSION",
    "HERDR_SOCKET_PATH",
    "HERDR_ENV",
];
/// Bound for ordinary commands outside the shared startup deadline.
const COMMAND_BOUND: Duration = Duration::from_secs(3);
/// How long one round of supervision waits on a busy journal, for each of its checks and for
/// recording a pane's exit. The runtime answers no supervisor call meanwhile, so a round stays
/// far inside serve's 3-second call bound; what is still busy is tried again next round.
const JOURNAL_ROUND: Duration = Duration::from_millis(200);
const BRIEF_DELIVERY_WINDOW: Duration = Duration::from_secs(15);
const TERMINAL_INPUT_BOUND: Duration = Duration::from_millis(750);
pub(crate) mod managed_codex;
#[cfg(test)]
pub(crate) use managed_codex::compact_mock;
#[path = "terminal_trust.rs"]
pub(crate) mod terminal_trust;

const STARTER_PROMPT: &str = "Reply with only READY. Do not use tools.";
/// How long a stop waits for the pane's process group after each signal.
const STOP_BOUND: Duration = Duration::from_secs(2);

fn starter_composer_ready(harness: &Harness, pane: &str) -> bool {
    if [
        "Folder access",
        "Hooks need review",
        "Quick safety check",
        "Allow external CLAUDE.md file imports?",
        "Do you want to use this API key?",
        "WARNING: Claude Code running in Bypass Permissions mode",
    ]
    .iter()
    .any(|dialog| pane.contains(dialog))
    {
        return false;
    }

    let prompt = match harness {
        Harness::Demo => return false,
        Harness::Agy => ">",
        Harness::Codex => "› Ask Codex to do anything",
        Harness::Claude => "❯",
    };
    pane.lines().any(|line| line.trim() == prompt)
        && pane.lines().any(|line| match harness {
            Harness::Demo => false,
            Harness::Agy => line.trim_start().starts_with("? for shortcuts"),
            Harness::Codex | Harness::Claude => line.contains("? for shortcuts"),
        })
}

fn starter_turn_finished(harness: &Harness, pane: &str) -> bool {
    let (answer, prompt) = match harness {
        Harness::Codex => ("• READY", "›"),
        Harness::Claude => ("● READY", "❯"),
        Harness::Agy => ("READY", ">"),
        Harness::Demo => return false,
    };
    let mut lines = pane.lines().map(str::trim);
    if !lines.by_ref().any(|line| line == answer) {
        return false;
    }
    let mut composer = false;
    let mut shortcuts = false;
    for line in lines {
        if line.contains("esc to interrupt") || line.contains("esc to cancel") {
            return false;
        }
        composer |= if *harness == Harness::Codex {
            line.starts_with(prompt)
        } else {
            line == prompt
        };
        shortcuts |= line.contains("? for shortcuts");
    }
    composer && shortcuts
}

/// agy's first-run screens, which only the owner may answer: the starter never types into them.
fn onboarding_screen(harness: &Harness, pane: &str) -> Option<OnboardingScreen> {
    if !matches!(harness, Harness::Agy) {
        return None;
    }
    [
        ("Choose your color scheme:", OnboardingScreen::Theme),
        ("Terms of Service & Data Use", OnboardingScreen::Terms),
        ("Select login method:", OnboardingScreen::Login),
        ("Waiting for you to sign in...", OnboardingScreen::Login),
    ]
    .into_iter()
    .find_map(|(text, screen)| pane.contains(text).then_some(screen))
}

/// What one capture of a starter pane shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Composer {
    Loading,
    Ready,
    Onboarding(OnboardingScreen),
}

fn starter_composer(harness: &Harness, pane: &str) -> Composer {
    match onboarding_screen(harness, pane) {
        Some(screen) => Composer::Onboarding(screen),
        None if starter_composer_ready(harness, pane) => Composer::Ready,
        None => Composer::Loading,
    }
}

/// Waits for the starter composer, recording any onboarding screen in its way and clearing it
/// once the composer appears. Sends no input. From the first onboarding screen until the composer,
/// the startup deadline is paused, bounded by `onboarding_cap`; the composer resumes it with the
/// budget that remained, by moving `ready_by` on. `Ok(false)` is the deadline in force passing.
#[allow(clippy::too_many_arguments)]
fn await_starter_composer(
    adapter: &dyn MultiplexerAdapter,
    attach: &TerminalAttach,
    harness: &Harness,
    ready_by: &mut Instant,
    onboarding_cap: Duration,
    expires: Instant,
    alive: impl Fn() -> bool,
    mut record: impl FnMut(Option<OnboardingScreen>) -> Result<(), SupervisorError>,
) -> Result<bool, SupervisorError> {
    let mut previous = false;
    let mut blocked = None;
    let mut paused_at: Option<Instant> = None;
    loop {
        let deadline = match paused_at {
            Some(at) => (at + onboarding_cap).min(expires),
            None => *ready_by,
        };
        if Instant::now() >= deadline {
            return Ok(false);
        }
        if !alive() {
            return Err(SupervisorError::BackendUnavailable);
        }
        let composer = adapter.composer(attach, harness, deadline);
        if let Composer::Onboarding(screen) = composer {
            paused_at.get_or_insert_with(Instant::now);
            if blocked != Some(screen) {
                record(Some(screen))?;
                blocked = Some(screen);
            }
        }
        if confirm_starter_composer(harness, &mut previous, composer == Composer::Ready) {
            if let Some(at) = paused_at {
                *ready_by = (*ready_by + at.elapsed()).min(expires);
                record(None)?;
            }
            return Ok(true);
        }
        std::thread::sleep(
            deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(100)),
        );
    }
}

fn confirm_starter_composer(harness: &Harness, previous: &mut bool, ready: bool) -> bool {
    // agy can paint the markers before its composer is ready to receive input.
    let consecutive = std::mem::replace(previous, ready) && ready;
    if matches!(harness, Harness::Agy) {
        consecutive
    } else {
        ready
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TerminalExec {
    program: PinnedExecutable,
    arguments: Vec<String>,
    workspace: PathBuf,
    environment: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    managed_codex_timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    managed_codex_supervisor_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    managed_codex_supervisor_start: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exit_status_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    terminal_nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    go_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    go_nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    go_timeout_ms: Option<u64>,
}

/// One multiplexer's operations on the sessions this executor launches.
pub(crate) trait MultiplexerAdapter {
    fn prepare_server(&self, directory: &Path, deadline: Instant) -> Result<(), SupervisorError>;
    fn prepare_direct_launch(
        &self,
        _name: &str,
        _workspace: &Path,
        _deadline: Instant,
    ) -> Option<Result<String, SupervisorError>> {
        None
    }
    fn launch_direct_prepared(
        &self,
        _name: &str,
        _workspace: &Path,
        _prepared: &str,
        _program: &[OsString],
        _deadline: Instant,
    ) -> Result<TerminalAttach, SupervisorError> {
        unreachable!("launch_direct_prepared only for direct adapters")
    }
    /// The command that creates session `name` running `program` in `workspace`, detached, and
    /// prints the new pane's id and process id.
    fn launch_command(&self, name: &str, workspace: &Path, program: &[OsString]) -> Command;
    /// Reads the launch command's output into the session's attach point.
    fn launched(&self, name: &str, output: &str) -> Result<TerminalAttach, SupervisorError>;
    /// The exit status of a pane whose process has exited, when the multiplexer kept it.
    fn exit_status(&self, attach: &TerminalAttach) -> Option<i32>;
    fn exit_status_in(&self, _directory: &Path, attach: &TerminalAttach) -> Option<i32> {
        self.exit_status(attach)
    }
    fn send_keys(&self, attach: &TerminalAttach, keys: &[String]) -> Result<(), SupervisorError>;
    fn composer(&self, attach: &TerminalAttach, harness: &Harness, deadline: Instant) -> Composer;
    fn starter_finished(
        &self,
        _attach: &TerminalAttach,
        _harness: &Harness,
        _deadline: Instant,
    ) -> bool {
        false
    }
    fn submit_line(
        &self,
        attach: &TerminalAttach,
        directory: &Path,
        nonce: &str,
        brief: &str,
        deadline: Instant,
    ) -> Result<(), SupervisorError>;
    /// Ends the pane's process group, then the session, and confirms the pane's process is gone.
    fn stop(&self, attach: &TerminalAttach) -> Result<(), SupervisorError>;
    fn stop_failed_startup(&self, attach: &TerminalAttach) -> Result<(), SupervisorError>;
    /// Removes session `name` after a launch whose outcome this runtime could not read.
    fn abandon(&self, name: &str) -> Result<(), SupervisorError>;
}

/// The adapter for a configured multiplexer. `tmux` and `herdr` are implemented; `zellij` is refused.
pub(crate) fn adapter(
    config: &MultiplexerConfig,
) -> Result<Box<dyn MultiplexerAdapter>, ErrorCode> {
    match config.adapter {
        MultiplexerKind::Tmux => Ok(Box::new(Tmux {
            executable: config.executable.clone(),
            socket: config.socket.clone(),
            systemd_run: config.systemd_run.clone(),
            observe_pane: config.observe_pane,
        })),
        MultiplexerKind::Herdr => Ok(Box::new(Herdr::from_config(config))),
        MultiplexerKind::Zellij => Err(ErrorCode::NotSupported),
    }
}

/// `<prefix>-<team>-<session>-g<generation>`, the same for every launch of that generation.
pub(crate) fn session_name(
    prefix: &str,
    team: &str,
    session: &str,
    generation: u64,
) -> Result<String, ErrorCode> {
    use crate::runtime_config::session_name_part;
    if !(session_name_part(prefix) && session_name_part(team) && session_name_part(session)) {
        return Err(ErrorCode::InvalidConfiguration);
    }
    Ok(format!("{prefix}-{team}-{session}-g{generation}"))
}

struct Tmux {
    executable: PinnedExecutable,
    socket: Option<PathBuf>,
    systemd_run: Option<PinnedExecutable>,
    observe_pane: bool,
}

impl Tmux {
    fn command(&self) -> Command {
        let mut command = Command::new(&self.executable.path);
        // A server this command starts keeps the environment it was started with, and every
        // window the owner opens there inherits it; the pane gets its own from `terminal-exec`.
        command.env_clear().arg("-u");
        if self.systemd_run.is_some() {
            command.arg("-N");
        }
        if let Some(socket) = &self.socket {
            command.arg("-S").arg(socket);
        }
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        command
    }

    fn run(&self, args: &[&str]) -> Result<String, SupervisorError> {
        self.run_before(args, Instant::now() + COMMAND_BOUND)
    }

    fn run_before(&self, args: &[&str], deadline: Instant) -> Result<String, SupervisorError> {
        let mut command = self.command();
        command.args(args);
        let child = xmsg::client::caller_attribution::with_fd_inheritance_gate(|| command.spawn())?;
        let (success, output) = finish(child, deadline)?;
        if !success {
            return Err(SupervisorError::BackendUnavailable);
        }
        Ok(output)
    }
}

impl MultiplexerAdapter for Tmux {
    fn prepare_server(&self, directory: &Path, deadline: Instant) -> Result<(), SupervisorError> {
        use sha2::{Digest, Sha256};
        let Some(systemd) = &self.systemd_run else {
            return Ok(());
        };
        systemd.verify()?;
        let default_socket =
            PathBuf::from(format!("/tmp/tmux-{}/default", xmsg::client::current_uid()));
        let socket = self.socket.as_deref().unwrap_or(&default_socket);
        let unit = format!(
            "xmsg-tmux-{}.scope",
            hex::encode(&Sha256::digest(socket.as_os_str().as_encoded_bytes())[..6])
        );
        let expected = format!("/{unit}");
        let server_in_scope = || -> Result<bool, SupervisorError> {
            let pid = match self.run_before(&["display-message", "-p", "#{pid}"], deadline) {
                Ok(pid) => pid,
                Err(SupervisorError::BackendUnavailable) => return Ok(false),
                Err(error) => return Err(error),
            };
            let pid: u32 = pid.trim().parse().map_err(|_| SupervisorError::Protocol)?;
            if std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
                .is_ok_and(|cgroup| cgroup.lines().any(|line| line.ends_with(&expected)))
            {
                Ok(true)
            } else {
                Err(SystemdScopeFailure::ServerOutsideScope.into())
            }
        };
        if server_in_scope()? {
            return Ok(());
        }

        let mut command = Command::new(&systemd.path);
        command
            .env_clear()
            .env("LC_ALL", "C")
            .env("XDG_RUNTIME_DIR", crate::supervisor::systemd_runtime_dir())
            .args(["--user", "--scope", "--quiet", "--collect", "--unit"])
            .arg(&unit)
            .arg("--")
            .arg(&self.executable.path)
            .arg("-u");
        if let Some(socket) = &self.socket {
            command.arg("-S").arg(socket);
        }
        command
            .args(["start-server", ";", "set-option", "-s", "exit-empty", "off"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(crate::supervisor::open_stderr_log(directory)?));
        let child = xmsg::client::caller_attribution::with_fd_inheritance_gate(|| command.spawn())?;
        let (success, _) = finish(child, deadline)?;
        let refusal = if success {
            SystemdScopeFailure::Refused
        } else {
            SystemdScopeFailure::from_log(directory).unwrap_or(SystemdScopeFailure::Refused)
        };
        // The unit name also arbitrates simultaneous launches against the same socket.
        if success || matches!(refusal, SystemdScopeFailure::UnitExists) {
            while Instant::now() < deadline {
                if server_in_scope()? {
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        Err(refusal.into())
    }

    fn launch_command(&self, name: &str, workspace: &Path, program: &[OsString]) -> Command {
        let mut command = self.command();
        let format = if self.observe_pane {
            "#{pane_id} #{pane_pid} #{socket_path}\n#{session_id} #{window_id} #{pid} #{start_time}"
        } else {
            "#{pane_id} #{pane_pid} #{socket_path}"
        };
        command
            .args(["new-session", "-d", "-s", name, "-c"])
            .arg(workspace)
            .args(["-P", "-F", format, "--"])
            .args(program)
            // The pane stays after its process exits, so its exit status can be read.
            .args([";", "set-option", "-w", "-t", name, "remain-on-exit", "on"]);
        command
    }

    fn launched(&self, name: &str, output: &str) -> Result<TerminalAttach, SupervisorError> {
        let mut fields = output.trim_end_matches('\n').splitn(3, ' ');
        let (Some(pane), Some(pid), Some(socket)) = (fields.next(), fields.next(), fields.next())
        else {
            return Err(SupervisorError::Protocol);
        };
        let socket = PathBuf::from(socket);
        if !socket.is_absolute() || socket.as_os_str().as_encoded_bytes().contains(&b'\n') {
            return Err(SupervisorError::Protocol);
        }
        let pid: u32 = pid.parse().map_err(|_| SupervisorError::Protocol)?;
        if pid <= 1
            || pane.len() > 16
            || !pane.starts_with('%')
            || !pane[1..].bytes().all(|b| b.is_ascii_digit())
        {
            return Err(SupervisorError::Protocol);
        }
        // Always the server's own socket: the owner's shell may resolve the default elsewhere
        // (its TMUX_TMPDIR), and the executor launches with a cleared environment.
        let command = format!("tmux -S {} attach -t {name}", shell_word(&socket));
        Ok(TerminalAttach {
            kind: MultiplexerKind::Tmux,
            session: name.into(),
            pane: pane.into(),
            pid,
            socket: Some(socket),
            command,
        })
    }

    fn exit_status(&self, attach: &TerminalAttach) -> Option<i32> {
        self.run(&[
            "display-message",
            "-p",
            "-t",
            &attach.pane,
            "#{pane_dead_status}",
        ])
        .ok()?
        .trim()
        .parse()
        .ok()
    }

    fn send_keys(&self, attach: &TerminalAttach, keys: &[String]) -> Result<(), SupervisorError> {
        let mut args = vec!["send-keys", "-t", attach.pane.as_str()];
        args.extend(keys.iter().map(String::as_str));
        self.run(&args).map(drop)
    }

    fn composer(&self, attach: &TerminalAttach, harness: &Harness, deadline: Instant) -> Composer {
        self.run_before(
            &["capture-pane", "-p", "-t", &attach.pane],
            deadline.min(Instant::now() + TERMINAL_INPUT_BOUND),
        )
        .map_or(Composer::Loading, |pane| starter_composer(harness, &pane))
    }

    fn starter_finished(
        &self,
        attach: &TerminalAttach,
        harness: &Harness,
        deadline: Instant,
    ) -> bool {
        self.run_before(
            &["capture-pane", "-p", "-t", &attach.pane],
            deadline.min(Instant::now() + TERMINAL_INPUT_BOUND),
        )
        .is_ok_and(|pane| starter_turn_finished(harness, &pane))
    }

    fn submit_line(
        &self,
        attach: &TerminalAttach,
        directory: &Path,
        nonce: &str,
        brief: &str,
        deadline: Instant,
    ) -> Result<(), SupervisorError> {
        let path = directory.join("terminal-brief");
        let mut input = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        std::fs::remove_file(&path)?;
        // A single line prevents embedded terminal keys from submitting or editing the prompt.
        let line: String = brief
            .chars()
            .map(|character| {
                if character.is_control() {
                    ' '
                } else {
                    character
                }
            })
            .collect();
        input.write_all(line.as_bytes())?;
        input.rewind()?;
        let mut command = self.command();
        command.stdin(Stdio::from(input)).args([
            "load-buffer",
            "-b",
            nonce,
            "-",
            ";",
            "paste-buffer",
            "-d",
            "-p",
            "-b",
            nonce,
            "-t",
            attach.pane.as_str(),
            ";",
            "send-keys",
            "-t",
            attach.pane.as_str(),
            "Enter",
        ]);
        if Instant::now() >= deadline {
            return Err(ErrorCode::DeadlineExpired.into());
        }
        let child = xmsg::client::caller_attribution::with_fd_inheritance_gate(|| command.spawn())?;
        if finish(child, deadline.min(Instant::now() + TERMINAL_INPUT_BOUND))?.0 {
            Ok(())
        } else {
            Err(SupervisorError::BackendUnavailable)
        }
    }

    fn abandon(&self, name: &str) -> Result<(), SupervisorError> {
        // Exact match only; a duplicate name fails at once, so this never meets another session.
        if let Err(error) = self.run(&["kill-session", "-t", &format!("={name}")]) {
            eprintln!("executor: terminal launch cleanup unconfirmed: {error}");
            return Err(error);
        }
        Ok(())
    }

    fn stop_failed_startup(&self, attach: &TerminalAttach) -> Result<(), SupervisorError> {
        let current = self.run(&[
            "display-message",
            "-p",
            "-t",
            &attach.pane,
            "#{session_name} #{pane_pid} #{pane_dead}",
        ])?;
        let expected = format!("{} {}", attach.session, attach.pid);
        if current.trim() == format!("{expected} 0") {
            self.stop(attach)?;
        } else if current.trim() == format!("{expected} 1") {
            self.run(&["kill-session", "-t", &format!("={}", attach.session)])?;
        }
        Ok(())
    }

    fn stop(&self, attach: &TerminalAttach) -> Result<(), SupervisorError> {
        // Signal the group only while the pane still runs the recorded process.
        let current = match self.run(&["display-message", "-p", "-t", &attach.pane, "#{pane_pid}"])
        {
            Ok(pid) => Some(pid),
            Err(SupervisorError::BackendUnavailable) => None,
            Err(error) => return Err(error),
        };
        if current.as_deref().map(str::trim) == Some(attach.pid.to_string().as_str()) {
            end_group(attach.pid)?;
        }
        let target = format!("={}", attach.session);
        match self.run(&["kill-session", "-t", &target]) {
            Ok(_) => (),
            Err(SupervisorError::BackendUnavailable) => {
                // A pane can disappear between the identity check and exact-session cleanup.
                match self.run(&["has-session", "-t", &target]) {
                    Err(SupervisorError::BackendUnavailable) => (),
                    Ok(_) => return Err(SupervisorError::Unknown),
                    Err(error) => return Err(error),
                }
            }
            Err(error) => return Err(error),
        }
        if !gone(attach.pid, STOP_BOUND) {
            return Err(SupervisorError::Unknown);
        }
        Ok(())
    }
}

/// Adapter for `herdr` (protocol >= 22, newline-delimited JSON-RPC over `herdr.sock`).
struct Herdr {
    executable: PinnedExecutable,
    socket: PathBuf,
    session: String,
    workspace: Option<String>,
    systemd_run: Option<PinnedExecutable>,
    env: Vec<(OsString, OsString)>,
}

const HERDR_MIN_PROTOCOL: u64 = 22;
const HERDR_RPC_MAX_LINE: usize = 4 * 1024 * 1024;
const TERMINAL_WORKER_FILE: &str = "terminal-worker.json";

#[derive(Serialize, Deserialize)]
struct TerminalWorkerIdentity {
    pid: u32,
    start: u64,
    boot: String,
    nonce: String,
}

fn herdr_worker_pid(directory: &Path, nonce: &str) -> Option<u32> {
    let raw = std::fs::read_to_string(directory.join(TERMINAL_WORKER_FILE)).ok()?;
    let id: TerminalWorkerIdentity = serde_json::from_str(&raw).ok()?;
    if id.nonce != nonce {
        return None;
    }
    let boot = crate::supervisor::launch_boot_id()?;
    if id.boot != boot {
        return None;
    }
    let start = crate::supervisor::process_start(id.pid)?;
    (start == id.start).then_some(id.pid)
}

fn is_herdr_key_name(key: &str) -> bool {
    if matches!(
        key,
        "Enter"
            | "Return"
            | "Escape"
            | "Esc"
            | "Tab"
            | "BTab"
            | "Space"
            | "BSpace"
            | "Backspace"
            | "Up"
            | "Down"
            | "Left"
            | "Right"
            | "Home"
            | "End"
            | "PageUp"
            | "PageDown"
            | "PPage"
            | "NPage"
            | "Insert"
            | "IC"
            | "Delete"
            | "DC"
    ) {
        return true;
    }
    if let Some(rest) = key.strip_prefix('F') {
        if let Ok(n) = rest.parse::<u8>() {
            return (1..=12).contains(&n);
        }
    }
    (key.starts_with("C-") || key.starts_with("M-")) && key.len() == 3
}

pub(crate) fn connect_unix_before(
    socket: &Path,
    deadline: Instant,
) -> Result<UnixStream, ErrorCode> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::FromRawFd;

    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(ErrorCode::DeadlineExpired);
    }
    let Ok(c_path) = CString::new(socket.as_os_str().as_bytes()) else {
        return Err(ErrorCode::InvalidConfiguration);
    };
    let bytes = c_path.as_bytes_with_nul();
    let max_sun = std::mem::size_of::<libc::sockaddr_un>()
        - std::mem::offset_of!(libc::sockaddr_un, sun_path);
    if bytes.len() > max_sun {
        return Err(ErrorCode::InvalidConfiguration);
    }
    let (fd, stream) = xmsg::client::caller_attribution::with_fd_inheritance_gate(|| {
        #[cfg(target_os = "linux")]
        let sock_type = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
        #[cfg(not(target_os = "linux"))]
        let sock_type = libc::SOCK_STREAM;
        let fd = unsafe { libc::socket(libc::AF_UNIX, sock_type, 0) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let stream = unsafe { UnixStream::from_raw_fd(fd) };
        let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if fd_flags < 0
            || unsafe { libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) } < 0
        {
            return Err(std::io::Error::last_os_error());
        }
        Ok((fd, stream))
    })
    .map_err(|_| ErrorCode::SocketUnavailable)?;
    let fl_flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if fl_flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, fl_flags | libc::O_NONBLOCK) } < 0 {
        return Err(ErrorCode::SocketUnavailable);
    }
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    unsafe {
        std::ptr::copy_nonoverlapping(
            bytes.as_ptr().cast::<libc::c_char>(),
            addr.sun_path.as_mut_ptr(),
            bytes.len(),
        );
    }
    let addr_len =
        (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len()) as libc::socklen_t;
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(ErrorCode::DeadlineExpired);
        }
        let rc = unsafe { libc::connect(fd, (&raw const addr).cast::<libc::sockaddr>(), addr_len) };
        if rc == 0 {
            break;
        }
        let err = std::io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(libc::EAGAIN) => {
                std::thread::sleep(rem.min(Duration::from_millis(5)));
                continue;
            }
            Some(libc::EINPROGRESS) => {
                loop {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return Err(ErrorCode::DeadlineExpired);
                    }
                    let ms = rem.as_millis().min(i32::MAX as u128) as i32;
                    let mut pfd = libc::pollfd {
                        fd,
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    let prc = unsafe { libc::poll(&raw mut pfd, 1, ms) };
                    if prc < 0 {
                        let pe = std::io::Error::last_os_error();
                        if pe.kind() == std::io::ErrorKind::Interrupted {
                            continue;
                        }
                        return Err(ErrorCode::SocketUnavailable);
                    }
                    if prc == 0 {
                        return Err(ErrorCode::DeadlineExpired);
                    }
                    let mut so_err: libc::c_int = 0;
                    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                    let grc = unsafe {
                        libc::getsockopt(
                            fd,
                            libc::SOL_SOCKET,
                            libc::SO_ERROR,
                            (&raw mut so_err).cast::<libc::c_void>(),
                            &raw mut len,
                        )
                    };
                    if grc != 0 || so_err != 0 {
                        return Err(ErrorCode::SocketUnavailable);
                    }
                    break;
                }
                break;
            }
            _ => return Err(ErrorCode::SocketUnavailable),
        }
    }
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0 {
        return Err(ErrorCode::SocketUnavailable);
    }
    Ok(stream)
}

pub(crate) fn herdr_rpc(
    socket: &Path,
    method: &str,
    params: serde_json::Value,
    deadline: Instant,
) -> Result<serde_json::Value, ErrorCode> {
    use std::io::{ErrorKind, Read};

    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(ErrorCode::DeadlineExpired);
    }
    let mut stream = connect_unix_before(socket, deadline)?;
    let _ = stream.set_write_timeout(Some(remaining.min(Duration::from_secs(1))));
    let req = serde_json::json!({
        "id": "1",
        "method": method,
        "params": params,
    });
    writeln!(stream, "{req}").map_err(|_| ErrorCode::SocketUnavailable)?;

    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(ErrorCode::DeadlineExpired);
        }
        let _ = stream.set_read_timeout(Some(rem.min(Duration::from_millis(50))));
        match stream.read(&mut chunk) {
            Ok(0) => {
                if buf.is_empty() {
                    return Err(ErrorCode::SocketUnavailable);
                }
                break;
            }
            Ok(n) => {
                let slice = &chunk[..n];
                if let Some(pos) = slice.iter().position(|&b| b == b'\n') {
                    if buf.len() + pos + 1 > HERDR_RPC_MAX_LINE {
                        return Err(ErrorCode::MalformedFrame);
                    }
                    buf.extend_from_slice(&slice[..=pos]);
                    break;
                }
                if buf.len() + n > HERDR_RPC_MAX_LINE {
                    return Err(ErrorCode::MalformedFrame);
                }
                buf.extend_from_slice(slice);
            }
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                if Instant::now() >= deadline {
                    return Err(ErrorCode::DeadlineExpired);
                }
            }
            Err(_) => return Err(ErrorCode::SocketUnavailable),
        }
    }
    if buf.len() > HERDR_RPC_MAX_LINE {
        return Err(ErrorCode::MalformedFrame);
    }
    let resp: serde_json::Value =
        serde_json::from_slice(&buf).map_err(|_| ErrorCode::MalformedFrame)?;
    if resp.get("error").is_some_and(|e| !e.is_null()) {
        return Err(ErrorCode::SocketUnavailable);
    }
    Ok(resp["result"].clone())
}

fn default_herdr_socket(session: &str) -> PathBuf {
    let cfg_dir = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    cfg_dir
        .join("herdr")
        .join("sessions")
        .join(session)
        .join("herdr.sock")
}

fn herdr_agent_name(harness: &Harness) -> Option<&'static str> {
    match harness {
        Harness::Claude => Some("claude"),
        Harness::Codex => Some("codex"),
        Harness::Agy => Some("agy"),
        Harness::Demo => None,
    }
}
fn session_from_herdr_socket(socket: &Path) -> Option<String> {
    if socket.file_name().and_then(|n| n.to_str()) != Some("herdr.sock") {
        return None;
    }
    let sess_dir = socket.parent()?;
    if sess_dir.parent()?.file_name().and_then(|n| n.to_str()) != Some("sessions") {
        return None;
    }
    sess_dir.file_name()?.to_str().map(str::to_owned)
}

fn canonical_socket_path(path: &Path) -> PathBuf {
    if let Ok(canon) = path.canonicalize() {
        return canon;
    }
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        if let Ok(canon_parent) = parent.canonicalize() {
            return canon_parent.join(name);
        }
    }
    path.to_path_buf()
}

impl Herdr {
    fn from_config(config: &MultiplexerConfig) -> Self {
        let session = config
            .session
            .clone()
            .or_else(|| config.socket.as_deref().and_then(session_from_herdr_socket))
            .unwrap_or_else(|| "xmsg".to_owned());
        let socket = config
            .socket
            .clone()
            .unwrap_or_else(|| default_herdr_socket(&session));
        Self {
            executable: config.executable.clone(),
            socket,
            session,
            workspace: config.workspace.clone(),
            systemd_run: config.systemd_run.clone(),
            env: Vec::new(),
        }
    }

    fn home_dir(&self) -> OsString {
        if let Some((_, val)) = self.env.iter().find(|(k, _)| k == "HOME") {
            return val.clone();
        }
        if let Some(val) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return val;
        }
        // Runtime processes run under env_clear(); recover HOME only when socket matches `<home>/.config/herdr/sessions/<session>/herdr.sock`.
        if session_from_herdr_socket(&self.socket).is_some() {
            if let Some(cfg_dir) = self
                .socket
                .parent()
                .and_then(|p| p.parent())
                .and_then(|p| p.parent())
                .and_then(|p| p.parent())
            {
                if cfg_dir.file_name().and_then(|n| n.to_str()) == Some(".config") {
                    if let Some(home) = cfg_dir.parent() {
                        return home.as_os_str().to_os_string();
                    }
                }
            }
        }
        OsString::from("/")
    }

    fn status_server(
        &self,
        deadline: Instant,
    ) -> Result<Option<serde_json::Value>, SupervisorError> {
        let mut command = Command::new(&self.executable.path);
        command.env("HOME", self.home_dir());
        for (k, v) in &self.env {
            command.env(k, v);
        }
        command
            .args(["--session", &self.session, "status", "server", "--json"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let child = xmsg::client::caller_attribution::with_fd_inheritance_gate(|| command.spawn())?;
        let (ok, output) = finish(child, deadline)?;
        if !ok {
            return Err(SupervisorError::BackendUnavailable);
        }
        let val: serde_json::Value =
            serde_json::from_str(&output).map_err(|_| SupervisorError::Protocol)?;
        if let Some(reported_sess) = val["session"].as_str() {
            if reported_sess != self.session {
                return Err(SupervisorError::Protocol);
            }
        }
        if let Some(reported_sock) = val["socket"].as_str() {
            let rep_canon = canonical_socket_path(Path::new(reported_sock));
            let cfg_canon = canonical_socket_path(&self.socket);
            if rep_canon != cfg_canon {
                return Err(SupervisorError::Protocol);
            }
        }
        if !val["running"].as_bool().unwrap_or(false) {
            return Ok(None);
        }
        let compatible = val["compatible"].as_bool().unwrap_or(false)
            && val["endpoint_compatible"].as_bool().unwrap_or(false);
        let protocol = val["protocol"].as_u64().unwrap_or(0);
        if !compatible || protocol < HERDR_MIN_PROTOCOL {
            return Err(SupervisorError::Protocol);
        }
        Ok(Some(val))
    }

    fn rpc_before(
        &self,
        method: &str,
        params: serde_json::Value,
        deadline: Instant,
    ) -> Result<serde_json::Value, SupervisorError> {
        herdr_rpc(&self.socket, method, params, deadline).map_err(|code| match code {
            ErrorCode::DeadlineExpired => SupervisorError::from(code),
            ErrorCode::MalformedFrame => SupervisorError::Protocol,
            _ => SupervisorError::BackendUnavailable,
        })
    }

    fn pane_text(&self, pane_id: &str, deadline: Instant) -> Result<String, SupervisorError> {
        let res = self.rpc_before(
            "pane.read",
            serde_json::json!({
                "pane_id": pane_id,
                "source": "visible",
            }),
            deadline,
        )?;
        res["read"]["text"]
            .as_str()
            .map(str::to_owned)
            .ok_or(SupervisorError::Protocol)
    }

    fn verify_pane_pid(
        &self,
        attach: &TerminalAttach,
        deadline: Instant,
    ) -> Result<(), SupervisorError> {
        let socket = attach
            .socket
            .as_deref()
            .map(Path::new)
            .unwrap_or(&self.socket);
        let info = herdr_rpc(
            socket,
            "pane.process_info",
            serde_json::json!({ "pane_id": attach.pane }),
            deadline,
        )
        .map_err(|code| match code {
            ErrorCode::DeadlineExpired => SupervisorError::from(code),
            _ => SupervisorError::BackendUnavailable,
        })?;
        let shell_pid = info["process_info"]["shell_pid"]
            .as_u64()
            .and_then(|v| u32::try_from(v).ok());
        if shell_pid == Some(attach.pid) {
            Ok(())
        } else {
            Err(SupervisorError::BackendUnavailable)
        }
    }

    fn ensure_workspace(
        &self,
        cwd: &Path,
        label: &str,
        deadline: Instant,
    ) -> Result<String, SupervisorError> {
        let list = self.rpc_before("workspace.list", serde_json::json!({}), deadline)?;
        if let Some(ref ws) = self.workspace {
            if let Some(items) = list["workspaces"].as_array() {
                if let Some(found) = items.iter().find(|w| {
                    w["workspace_id"].as_str() == Some(ws.as_str())
                        || w["label"].as_str() == Some(ws.as_str())
                }) {
                    if let Some(id) = found["workspace_id"].as_str() {
                        return Ok(id.to_owned());
                    }
                }
            }
            let created = self.rpc_before(
                "workspace.create",
                serde_json::json!({
                    "cwd": cwd.to_string_lossy(),
                    "focus": false,
                    "label": ws,
                }),
                deadline,
            )?;
            return created["workspace"]["workspace_id"]
                .as_str()
                .map(str::to_owned)
                .ok_or(SupervisorError::Protocol);
        }
        if let Some(first) = list["workspaces"]
            .as_array()
            .and_then(|a| a.first())
            .and_then(|w| w["workspace_id"].as_str())
        {
            return Ok(first.to_owned());
        }
        let created = self.rpc_before(
            "workspace.create",
            serde_json::json!({
                "cwd": cwd.to_string_lossy(),
                "focus": false,
                "label": label,
            }),
            deadline,
        )?;
        created["workspace"]["workspace_id"]
            .as_str()
            .map(str::to_owned)
            .ok_or(SupervisorError::Protocol)
    }
}

impl MultiplexerAdapter for Herdr {
    fn prepare_server(&self, directory: &Path, deadline: Instant) -> Result<(), SupervisorError> {
        use sha2::{Digest, Sha256};
        if self.status_server(deadline)?.is_some() {
            return Ok(());
        }
        if let Some(systemd) = &self.systemd_run {
            systemd.verify()?;
            let unit = format!(
                "xmsg-herdr-{}.scope",
                hex::encode(&Sha256::digest(self.socket.as_os_str().as_encoded_bytes())[..6])
            );
            let mut command = Command::new(&systemd.path);
            command
                .env_clear()
                .env("LC_ALL", "C")
                .env("PATH", std::env::var_os("PATH").unwrap_or_default())
                .env("HOME", self.home_dir())
                .env("XDG_RUNTIME_DIR", crate::supervisor::systemd_runtime_dir());
            for var in ["XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME"] {
                if let Some(val) = std::env::var_os(var) {
                    command.env(var, val);
                }
            }
            for (k, v) in &self.env {
                command.env(k, v);
            }
            command
                .args(["--user", "--scope", "--quiet", "--collect", "--unit"])
                .arg(&unit)
                .arg("--")
                .arg(&self.executable.path)
                .args(["--session", &self.session, "server"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::from(crate::supervisor::open_stderr_log(directory)?));
            unsafe {
                use std::os::unix::process::CommandExt;
                command.pre_exec(|| {
                    if libc::setsid() == -1 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let _child =
                xmsg::client::caller_attribution::with_fd_inheritance_gate(|| command.spawn())?;
        } else {
            let mut command = Command::new(&self.executable.path);
            command
                .env_clear()
                .env("LC_ALL", "C")
                .env("PATH", std::env::var_os("PATH").unwrap_or_default())
                .env("HOME", self.home_dir())
                .env("XDG_RUNTIME_DIR", crate::supervisor::systemd_runtime_dir());
            for var in ["XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME"] {
                if let Some(val) = std::env::var_os(var) {
                    command.env(var, val);
                }
            }
            for (k, v) in &self.env {
                command.env(k, v);
            }
            command
                .args(["--session", &self.session, "server"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::from(crate::supervisor::open_stderr_log(directory)?));
            unsafe {
                use std::os::unix::process::CommandExt;
                command.pre_exec(|| {
                    if libc::setsid() == -1 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let _child =
                xmsg::client::caller_attribution::with_fd_inheritance_gate(|| command.spawn())?;
        }
        let mut backoff =
            xmsg::backoff::Backoff::new(Duration::from_millis(25), Duration::from_millis(250));
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.status_server(deadline) {
                if self
                    .rpc_before("workspace.list", serde_json::json!({}), deadline)
                    .is_ok()
                {
                    return Ok(());
                }
            }
            std::thread::sleep(backoff.delay());
        }
        Err(SupervisorError::BackendUnavailable)
    }

    fn prepare_direct_launch(
        &self,
        name: &str,
        workspace: &Path,
        deadline: Instant,
    ) -> Option<Result<String, SupervisorError>> {
        Some(self.ensure_workspace(workspace, name, deadline))
    }

    fn launch_direct_prepared(
        &self,
        name: &str,
        workspace: &Path,
        ws_id: &str,
        program: &[OsString],
        deadline: Instant,
    ) -> Result<TerminalAttach, SupervisorError> {
        let argv: Vec<String> = program
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let layout = serde_json::json!({
            "workspace_id": ws_id,
            "focus": false,
            "tab_label": name,
            "root": {
                "type": "pane",
                "label": name,
                "cwd": workspace.to_string_lossy(),
                "command": argv,
            }
        });
        let applied = self.rpc_before("layout.apply", layout, deadline)?;
        let pane_id = applied["layout"]["root"]["pane_id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or(SupervisorError::Protocol)?
            .to_owned();
        let mut pid = 0u32;
        while Instant::now() < deadline {
            if let Ok(info) = self.rpc_before(
                "pane.process_info",
                serde_json::json!({ "pane_id": pane_id }),
                deadline,
            ) {
                if let Some(p) = info["process_info"]["shell_pid"]
                    .as_u64()
                    .and_then(|v| u32::try_from(v).ok())
                    .filter(|&v| v > 0)
                {
                    pid = p;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        if pid == 0 {
            let _ = self.rpc_before(
                "pane.close",
                serde_json::json!({ "pane_id": pane_id }),
                Instant::now() + COMMAND_BOUND,
            );
            return Err(SupervisorError::BackendUnavailable);
        }
        Ok(TerminalAttach {
            kind: MultiplexerKind::Herdr,
            session: self.session.clone(),
            pane: pane_id,
            pid,
            socket: Some(self.socket.clone()),
            command: format!(
                "{} session attach {}",
                shell_word(&self.executable.path),
                self.session
            ),
        })
    }

    fn launch_command(&self, _name: &str, _workspace: &Path, _program: &[OsString]) -> Command {
        unreachable!("Herdr uses launch_direct")
    }

    fn launched(&self, _name: &str, _output: &str) -> Result<TerminalAttach, SupervisorError> {
        unreachable!("Herdr uses launch_direct")
    }

    fn exit_status(&self, _attach: &TerminalAttach) -> Option<i32> {
        None
    }

    fn exit_status_in(&self, directory: &Path, _attach: &TerminalAttach) -> Option<i32> {
        std::fs::read_to_string(directory.join("terminal-exit-status"))
            .ok()
            .and_then(|s| s.trim().parse::<i32>().ok())
    }

    fn send_keys(&self, attach: &TerminalAttach, keys: &[String]) -> Result<(), SupervisorError> {
        let deadline = Instant::now() + COMMAND_BOUND;
        self.verify_pane_pid(attach, deadline)?;
        let flush = |text: &str, key_list: &[&str]| -> Result<(), SupervisorError> {
            if text.is_empty() && key_list.is_empty() {
                return Ok(());
            }
            let mut params = serde_json::Map::new();
            params.insert("pane_id".into(), serde_json::json!(attach.pane));
            if !text.is_empty() {
                params.insert("text".into(), serde_json::json!(text));
            }
            if !key_list.is_empty() {
                params.insert("keys".into(), serde_json::json!(key_list));
            }
            self.rpc_before(
                "pane.send_input",
                serde_json::Value::Object(params),
                deadline,
            )?;
            Ok(())
        };
        let mut pending_text = String::new();
        let mut pending_keys: Vec<&str> = Vec::new();
        for key in keys {
            if is_herdr_key_name(key) {
                pending_keys.push(key.as_str());
            } else {
                if !pending_keys.is_empty() || !pending_text.is_empty() {
                    flush(&pending_text, &pending_keys)?;
                    pending_text.clear();
                    pending_keys.clear();
                }
                pending_text.push_str(key);
            }
        }
        flush(&pending_text, &pending_keys)
    }

    fn composer(&self, attach: &TerminalAttach, harness: &Harness, deadline: Instant) -> Composer {
        let bound = deadline.min(Instant::now() + Duration::from_millis(750));
        let Ok(screen) = self.pane_text(&attach.pane, bound) else {
            return Composer::Loading;
        };
        let state = starter_composer(harness, &screen);
        if let Some(agent) = herdr_agent_name(harness) {
            match state {
                Composer::Onboarding(_) => {
                    let _ = self.rpc_before(
                        "pane.report_agent",
                        serde_json::json!({
                            "pane_id": attach.pane,
                            "source": "xmsg",
                            "agent": agent,
                            "state": "blocked",
                        }),
                        bound,
                    );
                }
                Composer::Ready => {
                    let _ = self.rpc_before(
                        "pane.release_agent",
                        serde_json::json!({
                            "pane_id": attach.pane,
                            "source": "xmsg",
                            "agent": agent,
                        }),
                        bound,
                    );
                }
                Composer::Loading => {}
            }
        }
        state
    }

    fn starter_finished(
        &self,
        attach: &TerminalAttach,
        harness: &Harness,
        deadline: Instant,
    ) -> bool {
        let bound = deadline.min(Instant::now() + Duration::from_millis(750));
        self.pane_text(&attach.pane, bound)
            .is_ok_and(|screen| starter_turn_finished(harness, &screen))
    }

    fn submit_line(
        &self,
        attach: &TerminalAttach,
        _directory: &Path,
        _nonce: &str,
        brief: &str,
        deadline: Instant,
    ) -> Result<(), SupervisorError> {
        let bound = deadline.min(Instant::now() + TERMINAL_INPUT_BOUND);
        self.verify_pane_pid(attach, bound)?;
        let line: String = brief
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        self.rpc_before(
            "pane.send_input",
            serde_json::json!({
                "pane_id": attach.pane,
                "text": line,
                "keys": ["Enter"],
            }),
            bound,
        )?;
        Ok(())
    }

    fn stop(&self, attach: &TerminalAttach) -> Result<(), SupervisorError> {
        // Signal and close the pane only while it still runs the recorded process.
        if self
            .verify_pane_pid(attach, Instant::now() + COMMAND_BOUND)
            .is_ok()
        {
            end_group(attach.pid)?;
            let socket = attach
                .socket
                .as_deref()
                .map(Path::new)
                .unwrap_or(&self.socket);
            let _ = herdr_rpc(
                socket,
                "pane.close",
                serde_json::json!({ "pane_id": attach.pane }),
                Instant::now() + COMMAND_BOUND,
            );
        }
        if !gone(attach.pid, STOP_BOUND) {
            return Err(SupervisorError::Unknown);
        }
        Ok(())
    }

    fn stop_failed_startup(&self, attach: &TerminalAttach) -> Result<(), SupervisorError> {
        self.stop(attach)
    }

    fn abandon(&self, name: &str) -> Result<(), SupervisorError> {
        let list = self.rpc_before(
            "tab.list",
            serde_json::json!({}),
            Instant::now() + COMMAND_BOUND,
        )?;
        let Some(tabs) = list["tabs"].as_array() else {
            return Err(SupervisorError::Protocol);
        };
        for tab in tabs {
            if tab["label"].as_str() == Some(name) {
                if let Some(tab_id) = tab["tab_id"].as_str() {
                    self.rpc_before(
                        "tab.close",
                        serde_json::json!({ "tab_id": tab_id }),
                        Instant::now() + COMMAND_BOUND,
                    )?;
                }
            }
        }
        let check = self.rpc_before(
            "tab.list",
            serde_json::json!({}),
            Instant::now() + COMMAND_BOUND,
        )?;
        if check["tabs"]
            .as_array()
            .is_some_and(|tabs| tabs.iter().any(|t| t["label"].as_str() == Some(name)))
        {
            return Err(SupervisorError::BackendUnavailable);
        }
        Ok(())
    }
}

/// A path as one shell word: bare when it needs no quoting, single-quoted otherwise.
fn shell_word(path: &Path) -> String {
    let text = path.to_string_lossy();
    if text
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
    {
        text.into_owned()
    } else {
        format!("'{}'", text.replace('\'', "'\\''"))
    }
}

/// Waits for a short-lived command and returns whether it succeeded and its output; a command
/// still running at the deadline is killed and reported as `TimedOut`.
fn finish(mut child: Child, deadline: Instant) -> Result<(bool, String), SupervisorError> {
    loop {
        if let Some(status) = child.try_wait()? {
            let mut output = String::new();
            if let Some(stdout) = child.stdout.take() {
                stdout
                    .take(4096)
                    .read_to_string(&mut output)
                    .map_err(|_| SupervisorError::Protocol)?;
            }
            return Ok((status.success(), output));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(std::io::Error::from(std::io::ErrorKind::TimedOut).into());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn alive(pid: u32) -> bool {
    let Ok(pid) = i32::try_from(pid) else {
        return false;
    };
    let signalled = unsafe { libc::kill(pid, 0) } == 0;
    signalled || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

fn gone(pid: u32, wait: Duration) -> bool {
    let until = Instant::now() + wait;
    loop {
        if !alive(pid) {
            return true;
        }
        if Instant::now() >= until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn end_group_with(
    pid: u32,
    stop_bound: Duration,
    poll_interval: Duration,
    mut signal_group: impl FnMut(i32, libc::c_int) -> Result<(), Option<i32>>,
) -> Result<(), SupervisorError> {
    let group = i32::try_from(pid)
        .ok()
        .filter(|pid| *pid > 1)
        .ok_or(SupervisorError::Unknown)?;
    for signal in [libc::SIGTERM, libc::SIGKILL] {
        // Only ESRCH means the group is gone; Darwin returns EPERM while launchd reaps.
        if signal_group(group, signal) == Err(Some(libc::ESRCH)) {
            return Ok(());
        }
        let until = Instant::now() + stop_bound;
        while Instant::now() < until {
            if signal_group(group, 0) == Err(Some(libc::ESRCH)) {
                return Ok(());
            }
            std::thread::sleep(poll_interval);
        }
    }
    Ok(())
}

/// The pane's process leads its own process group: SIGTERM it, then SIGKILL what remains.
fn end_group(pid: u32) -> Result<(), SupervisorError> {
    end_group_with(
        pid,
        STOP_BOUND,
        Duration::from_millis(20),
        |group, signal| {
            if unsafe { libc::kill(-group, signal) } == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error().raw_os_error())
            }
        },
    )
}

struct InitialBrief {
    message_id: String,
    request_id: String,
    team: String,
    parent: String,
}

type ClaimResponse = Result<xmsg::client::ExecutorBriefOutcome, xmsg::client::ClientError>;

struct BriefClaim {
    worker_pid: u32,
    address: String,
    exchange: std::pin::Pin<Box<dyn std::future::Future<Output = ClaimResponse> + Send>>,
    response: Option<ClaimResponse>,
}

impl BriefClaim {
    // A supervision slice borrows the exchange. Dropping the slice must not drop the permit.
    fn advance(&mut self, runtime: &tokio::runtime::Runtime, deadline: Instant) -> bool {
        if self.response.is_some() {
            return false;
        }
        let slice = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(25));
        self.response =
            runtime.block_on(async { tokio::time::timeout(slice, &mut self.exchange).await.ok() });
        self.response.is_some()
    }
}

struct TerminalBus {
    launch_label: Option<xmsg::client::PendingLaunchLabel>,
    options: xmsg::client::ClientOptions,
    runtime: tokio::runtime::Runtime,
    nonce: String,
    brief: Option<String>,
    initial: Option<InitialBrief>,
    starter_harness: Option<Harness>,
    managed_codex: Option<PathBuf>,
    delivery: Option<BriefDelivery>,
    delivery_failure: Option<BriefDeliveryFailureReason>,
    recorded_delivery: Option<BriefDelivery>,
    delivery_deadline: Option<Instant>,
    claim: Option<BriefClaim>,
    brief_backoff: xmsg::backoff::Backoff,
    next_check: Instant,
    address: Option<String>,
    recorded_registration: Option<crate::protocol::RegistrationReport>,
}

impl TerminalBus {
    fn new(
        config: &crate::content::BusConfig,
        brief: Option<String>,
        initial: Option<InitialBrief>,
        starter_harness: Option<Harness>,
    ) -> Result<Self, SupervisorError> {
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes).map_err(std::io::Error::other)?;
        let mut options = config
            .client_options()
            .map_err(|_| ErrorCode::InvalidConfiguration)?;
        options.operation_timeout = Duration::from_millis(250);
        Ok(Self {
            options,
            runtime: tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?,
            launch_label: None,
            nonce: hex::encode(bytes),
            brief,
            delivery: initial.as_ref().map(|_| BriefDelivery::Pending),
            delivery_failure: None,
            managed_codex: None,
            starter_harness,
            initial,
            recorded_delivery: None,
            delivery_deadline: None,
            claim: None,
            brief_backoff: xmsg::backoff::Backoff::new(
                Duration::from_millis(250),
                Duration::from_secs(2),
            ),
            next_check: Instant::now(),
            address: None,
            recorded_registration: None,
        })
    }

    fn refresh(
        &mut self,
        journal: &mut Journal,
        identity: &ExecutionIdentity,
        adapter: &dyn MultiplexerAdapter,
        attach: &TerminalAttach,
        directory: &Path,
        busy: &mut BusyJournal,
    ) -> Result<(), SupervisorError> {
        if let (Some(claim), Some(deadline)) = (&mut self.claim, self.delivery_deadline) {
            if Instant::now() >= deadline || claim.advance(&self.runtime, deadline) {
                self.next_check = Instant::now();
            }
        }
        let now = Instant::now();
        if now < self.next_check {
            return Ok(());
        }
        self.next_check = now + Duration::from_secs(1);
        if !self.record_delivery(journal, identity, busy)? {
            return Ok(());
        }
        if self.delivery == Some(BriefDelivery::Pending) {
            let deadline = self
                .delivery_deadline
                .get_or_insert(now + BRIEF_DELIVERY_WINDOW);
            if now >= *deadline {
                self.brief = None;
                let in_flight = self.claim.take().is_some();
                self.delivery = Some(if in_flight {
                    BriefDelivery::BriefDeliveryUnknown
                } else {
                    self.delivery_failure = Some(BriefDeliveryFailureReason::Deadline);
                    BriefDelivery::BriefDeliveryFailed
                });
                self.record_delivery(journal, identity, busy)?;
            }
        }
        let worker_pid = if self.managed_codex.is_some() {
            let Some(pid) = managed_codex::backend_pid(directory, &self.nonce) else {
                return Ok(());
            };
            pid
        } else if attach.kind == MultiplexerKind::Herdr {
            let Some(pid) = herdr_worker_pid(directory, &self.nonce) else {
                return Ok(());
            };
            pid
        } else {
            attach.pid
        };
        let address = match self.runtime.block_on(xmsg::client::executor_launch_binding(
            &self.options,
            &self.nonce,
            worker_pid,
        )) {
            Ok(binding) => {
                if self.recorded_registration.is_some() {
                    let deadline = Instant::now();
                    if busy
                        .later(retry_metadata(journal, deadline, |journal| {
                            journal.set_bus_registration_failure(identity, None)
                        }))?
                        .is_none()
                    {
                        return Ok(());
                    }
                    self.recorded_registration = None;
                }
                if let Some(found) = binding.as_ref().filter(|_| self.launch_label.is_some()) {
                    self.runtime
                        .block_on(crate::execution::publish_launch_label(
                            &mut self.launch_label,
                            &self.options,
                            found,
                        ));
                }
                binding.map(|b| b.address)
            }
            Err(error) => {
                if let Some(report) = persistent_lookup_failure(&error) {
                    if self.recorded_registration.as_ref() != Some(&report) {
                        let deadline = Instant::now();
                        if busy
                            .later(retry_metadata(journal, deadline, |journal| {
                                journal.set_bus_registration_failure(identity, Some(&report))
                            }))?
                            .is_none()
                        {
                            return Ok(());
                        }
                        self.recorded_registration = Some(report);
                    }
                }
                None
            }
        };
        if self.address != address {
            let deadline = Instant::now();
            if busy
                .later(retry_metadata(journal, deadline, |journal| {
                    journal.set_bus_address(identity, address.as_deref())
                }))?
                .is_none()
            {
                return Ok(());
            }
            self.address = address;
        }
        if self.address.is_some() {
            if self.initial.is_some() {
                if let Some(harness) = &self.starter_harness {
                    let Some(deadline) = self.delivery_deadline.filter(|_| self.brief.is_some())
                    else {
                        return Ok(());
                    };
                    if !adapter.starter_finished(attach, harness, deadline) {
                        return Ok(());
                    }
                    self.starter_harness = None;
                }
                self.submit_initial(identity, adapter, attach, directory, worker_pid);
                self.record_delivery(journal, identity, busy)?;
            } else if let Some(brief) = self.brief.take() {
                if adapter
                    .submit_line(
                        attach,
                        directory,
                        &self.nonce,
                        &brief,
                        Instant::now() + TERMINAL_INPUT_BOUND,
                    )
                    .is_err()
                {
                    eprintln!(
                        "executor: terminal dispatch brief submission could not be confirmed"
                    );
                }
            }
        }
        Ok(())
    }

    fn record_delivery(
        &mut self,
        journal: &mut Journal,
        identity: &ExecutionIdentity,
        busy: &mut BusyJournal,
    ) -> Result<bool, SupervisorError> {
        let Some(delivery) = self
            .delivery
            .filter(|state| Some(*state) != self.recorded_delivery)
        else {
            return Ok(true);
        };
        let delivery_failure = self.delivery_failure;
        if busy
            .later(retry_metadata(
                journal,
                Instant::now() + JOURNAL_ROUND,
                |journal| journal.set_terminal_brief_delivery(identity, delivery, delivery_failure),
            ))?
            .is_none()
        {
            return Ok(false);
        }
        self.recorded_delivery = Some(delivery);
        Ok(true)
    }

    fn submit_initial(
        &mut self,
        identity: &ExecutionIdentity,
        adapter: &dyn MultiplexerAdapter,
        attach: &TerminalAttach,
        directory: &Path,
        worker_pid: u32,
    ) {
        use sha2::{Digest, Sha256};
        use xmsg::client::{ClientError, ExecutorBriefOutcome};
        let (Some(initial), Some(brief)) = (&self.initial, &self.brief) else {
            return;
        };
        let Some(deadline) = self.delivery_deadline else {
            return;
        };
        let Some(address) = self.address.as_ref() else {
            return;
        };
        if Instant::now() >= deadline {
            return;
        }
        if self.claim.is_none() {
            let request = xmsg::client::ExecutorBriefRequest {
                request_id: initial.request_id.clone(),
                team: initial.team.clone(),
                brief_digest: hex::encode(Sha256::digest(brief)),
                parent: initial.parent.clone(),
                session: identity.session_id.clone(),
                generation: identity.generation,
                nonce: self.nonce.clone(),
                pane_pid: worker_pid,
                backend_executable: self.managed_codex.clone(),
            };
            let mut options = self.options.clone();
            options.operation_timeout = deadline.saturating_duration_since(Instant::now());
            self.claim = Some(BriefClaim {
                worker_pid,
                address: address.clone(),
                exchange: Box::pin(async move {
                    xmsg::client::materialize_executor_brief_detailed(&options, &request).await
                }),
                response: None,
            });
            return;
        }
        let claim = self.claim.as_mut().unwrap();
        if claim.worker_pid != worker_pid || claim.address != *address {
            self.claim = None;
            self.brief = None;
            self.delivery = Some(BriefDelivery::BriefDeliveryUnknown);
            return;
        }
        let Some(response) = claim.response.take() else {
            return;
        };
        self.claim = None;
        let (delivery, failure) = match response {
            Err(ClientError::Timeout) => (BriefDelivery::BriefDeliveryUnknown, None),
            Err(ClientError::Io(_) | ClientError::Disconnected) => {
                let next = Instant::now() + self.brief_backoff.delay();
                self.next_check = self
                    .delivery_deadline
                    .map_or(next, |deadline| next.min(deadline));
                return;
            }
            Ok(ExecutorBriefOutcome::Brief(Some(receipt)))
                if receipt.message_id == initial.message_id
                    && receipt.parent == initial.parent
                    && receipt.submit =>
            {
                let prompt = format!(
                    "xmsg message {} from {} for execution {}/g{}. {} When done, reply to this message ID using xmsg Reply with completes=true.",
                    receipt.message_id, receipt.parent, identity.session_id, identity.generation, brief,
                );
                self.brief = None;
                if adapter
                    .submit_line(
                        attach,
                        directory,
                        &self.nonce,
                        &prompt,
                        Instant::now() + TERMINAL_INPUT_BOUND,
                    )
                    .is_ok()
                {
                    (BriefDelivery::Submitted, None)
                } else {
                    (BriefDelivery::BriefDeliveryUnknown, None)
                }
            }
            Ok(ExecutorBriefOutcome::Brief(Some(receipt)))
                if receipt.message_id == initial.message_id
                    && receipt.parent == initial.parent
                    && !receipt.submit =>
            {
                (BriefDelivery::BriefDeliveryUnknown, None)
            }
            Ok(ExecutorBriefOutcome::Brief(_)) => (
                BriefDelivery::BriefDeliveryFailed,
                Some(BriefDeliveryFailureReason::Protocol),
            ),
            Ok(ExecutorBriefOutcome::Refused(refusal)) => (
                BriefDelivery::BriefDeliveryFailed,
                Some(BriefDeliveryFailureReason::from_refusal(
                    &refusal.code,
                    refusal.detail.as_deref(),
                )),
            ),
            Err(_) => (
                BriefDelivery::BriefDeliveryFailed,
                Some(BriefDeliveryFailureReason::Protocol),
            ),
        };
        self.brief = None;
        self.delivery = Some(delivery);
        self.delivery_failure = failure;
    }
}

/// What the runtime hands over once the admitted dispatch selects a multiplexer environment.
pub(crate) struct Launch<'a> {
    pub(crate) journal: Journal,
    pub(crate) manifest: &'a ChildManifest,
    pub(crate) configuration: &'a RuntimeConfig,
    pub(crate) program: &'a ProgramConfig,
    pub(crate) kind: MultiplexerKind,
    pub(crate) harness: Harness,
    pub(crate) profile: crate::capability::TrustProfile,
    pub(crate) profile_id: &'a str,
    pub(crate) admission: i64,
    pub(crate) startup: UnixStream,
    pub(crate) expires: Instant,
    pub(crate) ready_by: Instant,
    pub(crate) startup_marker: &'a mut crate::runtime_process::StartupMarker,
}

fn persistent_lookup_failure(
    error: &xmsg::client::ClientError,
) -> Option<crate::protocol::RegistrationReport> {
    use crate::protocol::{RegistrationReport, RegistrationState};
    use xmsg::client::ClientError;
    match error {
        ClientError::Peer => Some(RegistrationReport {
            state: RegistrationState::Unavailable,
            code: "untrusted_socket".into(),
        }),
        ClientError::Configuration => Some(RegistrationReport {
            state: RegistrationState::Unavailable,
            code: "invalid_configuration".into(),
        }),
        ClientError::Protocol => Some(RegistrationReport {
            state: RegistrationState::Unavailable,
            code: "protocol".into(),
        }),
        ClientError::Refused { code } => Some(RegistrationReport {
            state: RegistrationState::Refused,
            code: code.clone(),
        }),
        ClientError::Io(_) | ClientError::Timeout | ClientError::Disconnected => None,
    }
}

fn inject_bus_env(
    environment: &mut Vec<(OsString, OsString)>,
    cfg_bus: Option<&crate::content::BusConfig>,
    nonce: &str,
) {
    environment.retain(|(name, _)| {
        name != "XMSG_AGENT_SOCK" && name != "XMSG_REGISTER_SOCK" && name != "XMSG_HTTP_SOCK"
    });
    if let Some(cfg_bus) = cfg_bus {
        environment.push((
            "XMSG_AGENT_SOCK".into(),
            cfg_bus.agent_socket.as_os_str().to_os_string(),
        ));
        environment.push((
            "XMSG_REGISTER_SOCK".into(),
            cfg_bus.register_socket.as_os_str().to_os_string(),
        ));
        if let Some(list_socket) = &cfg_bus.list_socket {
            environment.push((
                "XMSG_HTTP_SOCK".into(),
                list_socket.as_os_str().to_os_string(),
            ));
        }
    }
    environment.push(("XMSG_EXECUTOR_LAUNCH".into(), nonce.into()));
}

/// Launches the pane, reports ready, then supervises it until it exits or is stopped.
pub(crate) fn run(launch: Launch<'_>) -> Result<(), SupervisorError> {
    let Launch {
        mut journal,
        manifest,
        configuration,
        program,
        kind,
        harness,
        profile,
        profile_id,
        admission,
        mut startup,
        expires,
        mut ready_by,
        startup_marker,
    } = launch;
    let identity = &manifest.identity;
    let config = configuration.multiplexer(kind)?;
    let terminal = program
        .terminal
        .as_ref()
        .ok_or(ErrorCode::InvalidConfiguration)?;
    let adapter = adapter(config)?;
    config.executable.verify()?;
    let team: String = retry_metadata(&mut journal, ready_by, |journal| {
        journal
            .db
            .query_row(
                "SELECT team_id FROM sessions WHERE id=?1",
                [&identity.session_id],
                |r| r.get(0),
            )
            .map_err(crate::journal::metadata_error)
    })?;
    let name = session_name(
        &config.session_prefix,
        &team,
        &identity.session_id,
        identity.generation,
    )?;
    let directory = manifest.socket.parent().ok_or(SupervisorError::Directory)?;
    let mut environment = if harness == Harness::Demo {
        Vec::new()
    } else {
        configuration.launch_environment.snapshot()?
    };
    // The reserved variable cannot be inherited or overridden through pass_env.
    environment.retain(|(name, _)| {
        name != "XMSG_EXECUTOR_LAUNCH" && name != xmsg::client::MANAGED_CONTROL_SOCKET_ENV
    });
    let mut terminal_bus = if let Some(bus) = configuration
        .bus
        .as_ref()
        .filter(|_| harness != Harness::Demo)
    {
        let (_, request, _) = retry_metadata(&mut journal, ready_by, |journal| {
            crate::lifecycle::effect_request(&journal.db, admission)
        })?;
        let (brief, initial) = match request.action {
            crate::protocol::Action::Dispatch(args) => {
                let initial = if let Some(message_id) = args.requested.initial_message {
                    let parent = retry_metadata(&mut journal, ready_by, |journal| {
                        journal.db.query_row(
                            "SELECT address FROM stall_lead_bindings WHERE session_id=?1 AND generation=?2",
                            rusqlite::params![identity.session_id, i64::try_from(identity.generation).map_err(|_| ErrorCode::InvalidConfiguration)?],
                            |row| row.get(0),
                        ).map_err(crate::journal::metadata_error)
                    })?;
                    Some(InitialBrief {
                        message_id,
                        request_id: request.request_id,
                        team: team.clone(),
                        parent,
                    })
                } else {
                    None
                };
                (Some(args.brief), initial)
            }
            _ => (None, None),
        };
        let starter_harness = (terminal.starter && initial.is_some()).then(|| harness.clone());
        Some(TerminalBus::new(bus, brief, initial, starter_harness)?)
    } else {
        None
    };
    if let Some(bus) = terminal_bus
        .as_mut()
        .filter(|bus| bus.starter_harness == Some(Harness::Codex))
    {
        bus.managed_codex = Some(program.native.path.clone());
    }
    if terminal_bus
        .as_ref()
        .is_some_and(|bus| bus.initial.is_some())
    {
        environment.retain(|(name, _)| name != "XMSG_REPLY_ONLY");
        environment.push(("XMSG_REPLY_ONLY".into(), "true".into()));
    }
    let passed: Vec<String> = environment
        .iter()
        .filter_map(|(name, _)| name.to_str())
        .filter(|name| !matches!(*name, "PATH" | "HOME"))
        .map(str::to_owned)
        .collect();
    if let Some(bus) = &terminal_bus {
        inject_bus_env(&mut environment, configuration.bus.as_ref(), &bus.nonce);
    }
    let mut arguments = terminal.arguments.clone();
    let beads_settings =
        if harness == Harness::Claude
            && configuration.control.profiles.iter().any(|p| {
                p.id == profile_id && p.enabled && p.claude_settings_env.beads_dir_in_worktree
            })
        {
            Some(crate::claude_settings::verify_existing(directory)?)
        } else {
            None
        };
    let _claude_profile = terminal_trust::prepare(
        &harness,
        profile,
        &manifest.workspace,
        directory,
        beads_settings.as_deref(),
        &mut arguments,
        &mut environment,
    )?;
    if terminal_bus.is_some()
        && harness == Harness::Codex
        && !arguments.iter().any(|arg| arg == "--no-daemon")
    {
        arguments.insert(0, "--no-daemon".into());
    }
    if terminal_bus.is_some() && harness == Harness::Codex {
        if let Some(bus) = configuration.bus.as_ref() {
            arguments.extend(crate::content::codex_mcp_env_args(bus));
        }
    }
    if terminal.starter && harness == Harness::Agy {
        let settings = agy_starter_settings(
            &manifest.workspace,
            profile,
            &arguments,
            terminal.agy_xmsg_mcp_allow,
        );
        arguments.splice(0..0, ["--settings".into(), settings.to_string()]);
    }
    let herdr_go_nonce = (config.adapter == MultiplexerKind::Herdr).then(|| {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).expect("getrandom");
        hex::encode(bytes)
    });
    let herdr_go_path = herdr_go_nonce
        .as_ref()
        .map(|_| directory.join("terminal-go"));
    let herdr_go_timeout_ms = (config.adapter == MultiplexerKind::Herdr).then(|| {
        u64::try_from(
            ready_by
                .saturating_duration_since(Instant::now())
                .as_millis(),
        )
        .unwrap_or(30_000)
        .max(5_000)
    });
    let handoff = directory.join(TERMINAL_EXEC);
    write_handoff(
        &handoff,
        &TerminalExec {
            program: program.native.clone(),
            arguments,
            workspace: manifest.workspace.clone(),
            managed_codex_timeout_ms: terminal_bus
                .as_ref()
                .filter(|bus| bus.managed_codex.is_some())
                .map(|_| {
                    u64::try_from(
                        ready_by
                            .saturating_duration_since(Instant::now())
                            .as_millis(),
                    )
                    .unwrap_or(u64::MAX)
                }),
            managed_codex_supervisor_pid: terminal_bus
                .as_ref()
                .filter(|bus| bus.managed_codex.is_some())
                .map(|_| std::process::id()),
            managed_codex_supervisor_start: terminal_bus
                .as_ref()
                .filter(|bus| bus.managed_codex.is_some())
                .and_then(|_| crate::supervisor::process_start(std::process::id())),
            environment: environment
                .into_iter()
                .map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
                .collect::<Option<_>>()
                .ok_or(ErrorCode::InvalidConfiguration)?,
            exit_status_path: (config.adapter == MultiplexerKind::Herdr)
                .then(|| directory.join("terminal-exit-status")),
            terminal_nonce: (config.adapter == MultiplexerKind::Herdr)
                .then(|| terminal_bus.as_ref().map(|bus| bus.nonce.clone()))
                .flatten(),
            go_path: herdr_go_path.clone(),
            go_nonce: herdr_go_nonce.clone(),
            go_timeout_ms: herdr_go_timeout_ms,
        },
    )?;
    let launched = (|| {
        retry_metadata(&mut journal, ready_by, |j| {
            j.validate_bootstrap(admission, identity, &manifest.workspace, unix_now()?)
        })?;
        if Instant::now() >= ready_by {
            return Err(ErrorCode::DeadlineExpired.into());
        }
        // Reserve one cleanup command, or half of what remains on a short startup budget.
        let remaining = ready_by.saturating_duration_since(Instant::now());
        let launch_by = ready_by - COMMAND_BOUND.min(remaining / 2);
        adapter.prepare_server(directory, launch_by)?;
        let executable = std::env::current_exe()?;
        let program_argv = [
            executable.into_os_string(),
            "terminal-exec".into(),
            "--manifest".into(),
            handoff.clone().into_os_string(),
        ];
        retry_metadata(&mut journal, launch_by, |j| {
            j.validate_bootstrap(admission, identity, &manifest.workspace, unix_now()?)
        })?;
        if Instant::now() >= launch_by {
            return Err(ErrorCode::DeadlineExpired.into());
        }
        let clock = || {
            if Instant::now() >= launch_by {
                return Err(ErrorCode::DeadlineExpired);
            }
            unix_now()
        };
        if let Some(ws_res) = adapter.prepare_direct_launch(&name, &manifest.workspace, launch_by) {
            // Step (a) outside any transaction: open pane with terminal-exec waiting on go file.
            let ws_id = ws_res?;
            let go_nonce = herdr_go_nonce.as_deref().unwrap_or("");
            let tab_label = format!("{name}-{}", &go_nonce[..go_nonce.len().min(8)]);
            let attach = adapter
                .launch_direct_prepared(
                    &tab_label,
                    &manifest.workspace,
                    &ws_id,
                    &program_argv,
                    launch_by,
                )
                .inspect_err(|_| {
                    if let Err(err) = adapter.abandon(&tab_label) {
                        eprintln!("executor: herdr abandon failed for {tab_label}: {err}");
                    }
                })?;
            let binding = crate::pane_view::record(config, &attach, "");
            // Step (b) short DB transaction: authorize only, so a SQLite retry never re-applies layout.
            if let Err(err) = retry_metadata(&mut journal, launch_by, |j| {
                clock()?;
                j.spawn_native_in_tx(admission, identity, &clock, &passed, || Ok(()))
                    .and_then(|res| res.map_err(|_| ErrorCode::RequestConflict))
            }) {
                let _ = adapter.stop_failed_startup(&attach).inspect_err(|_| {
                    if let Err(a_err) = adapter.abandon(&tab_label) {
                        eprintln!("executor: herdr abandon failed for {tab_label}: {a_err}");
                    }
                });
                return Err(err);
            }
            Ok((attach, binding, Some(tab_label)))
        } else {
            let mut command = adapter.launch_command(&name, &manifest.workspace, &program_argv);
            let child = retry_metadata(&mut journal, launch_by, |j| {
                clock()?;
                j.spawn_native_backend(admission, identity, &clock, &mut command, &passed)
            })?;
            // A failed `new-session` (a duplicate name included) created nothing. A late or
            // unreadable one may have created our session, which nothing would supervise.
            match finish(child, launch_by) {
                Ok((false, _)) => Err(SupervisorError::BackendUnavailable),
                Ok((true, output)) => {
                    let (terminal, launched_binding) = if config.observe_pane {
                        output
                            .trim_end_matches('\n')
                            .split_once('\n')
                            .unwrap_or((&output, ""))
                    } else {
                        (output.as_str(), "")
                    };
                    adapter
                        .launched(&name, terminal)
                        .map(|attach| {
                            let binding =
                                crate::pane_view::record(config, &attach, launched_binding);
                            (attach, binding, None)
                        })
                        .inspect_err(|_| {
                            let _ = adapter.abandon(&name);
                        })
                }
                Err(error) => {
                    let _ = adapter.abandon(&name);
                    Err(error)
                }
            }
        }
    })();
    let (attach, pane_binding, direct_tab_label) = match launched {
        Ok(launch) => launch,
        Err(error) => {
            // A pane that never started leaves its environment behind; remove it.
            let _ = std::fs::remove_file(&handoff);
            return Err(error);
        }
    };
    let proc_start = crate::supervisor::process_start(attach.pid);
    let supervised = (|| {
        if let Err(err) = retry_metadata(&mut journal, ready_by, |j| {
            j.record_terminal(identity, &attach, pane_binding.as_ref(), proc_start)
        }) {
            if let Some(ref label) = direct_tab_label {
                let _ = adapter.stop_failed_startup(&attach).inspect_err(|_| {
                    let _ = adapter.abandon(label);
                });
            }
            return Err(err);
        }
        // Step (c) after commit: release terminal-exec by writing the private go file.
        if let (Some(go_path), Some(go_nonce)) = (&herdr_go_path, &herdr_go_nonce) {
            write_private_go_file(go_path, go_nonce)?;
        }
        if let Some(bus) = terminal_bus.as_mut() {
            bus.launch_label =
                retry_metadata(&mut journal, ready_by, |j| j.launch_label(identity))?;
        }
        if terminal.starter {
            startup_marker.phase = crate::protocol::StartupPhase::TerminalComposer;
            startup_marker.write(directory)?;
            let ready = await_starter_composer(
                adapter.as_ref(),
                &attach,
                &harness,
                &mut ready_by,
                configuration.onboarding_timeout(),
                expires,
                || alive(attach.pid),
                |screen| {
                    if screen.is_some() && !startup_marker.onboarding {
                        // Serve reads this to keep waiting past the paused startup deadline.
                        startup_marker.onboarding = true;
                        startup_marker.write(directory)?;
                    }
                    retry_metadata(&mut journal, Instant::now() + COMMAND_BOUND, |j| {
                        j.set_terminal_onboarding(identity, screen)
                    })
                },
            )
            .map_err(|err| {
                if matches!(err, SupervisorError::BackendUnavailable) {
                    managed_codex::read_backend_failure(directory).unwrap_or(err)
                } else {
                    err
                }
            })?;
            if !ready {
                startup_marker.timed_out = true;
                startup_marker.write(directory)?;
                return Err(ErrorCode::DeadlineExpired.into());
            }
            retry_metadata(&mut journal, ready_by, |j| {
                j.validate_bootstrap(admission, identity, &manifest.workspace, unix_now()?)
            })?;
            let bus = terminal_bus
                .as_ref()
                .ok_or(ErrorCode::InvalidConfiguration)?;
            let starter = bus.initial.as_ref().map(|initial| {
                format!(
                    "Reply with only READY to this startup prompt. Your executor-managed assignment will follow as xmsg message {} from {}. This one assignment is from your user's managed launch. After READY, do that task and reply to that message ID with completes=true. Other messages and tool approvals retain their normal rules.",
                    initial.message_id, initial.parent,
                )
            });
            adapter.submit_line(
                &attach,
                directory,
                &bus.nonce,
                starter.as_deref().unwrap_or(STARTER_PROMPT),
                ready_by,
            )?;
        }
        let listener = crate::unix::bind_private_socket(&manifest.socket)?;
        listener.set_nonblocking(true)?;
        let hello_deadline = ready_by.min(Instant::now() + Duration::from_secs(2));
        let ready = hello(&mut journal, identity, alive(attach.pid), hello_deadline)?;
        crate::supervisor::frame_until(&mut startup, &ready, hello_deadline)?;
        supervise(
            &mut journal,
            identity,
            &listener,
            adapter.as_ref(),
            &attach,
            &terminal.quit_keys,
            terminal_bus,
            directory,
            expires,
            ready_by,
        )
    })();
    if !matches!(supervised, Ok(Ended::Settled | Ended::Stopped)) {
        if let Err(error) = adapter.stop(&attach) {
            eprintln!("executor: terminal cleanup unconfirmed: {error}");
        }
    }
    supervised.and_then(|ended| match ended {
        Ended::Settled | Ended::Stopped => Ok(()),
        Ended::Abandoned => Err(SupervisorError::Unknown),
    })
}

pub(crate) fn cleanup_failed_startup(
    service: &crate::control::ControlService,
    identity: &ExecutionIdentity,
) -> Result<(), SupervisorError> {
    let (attach, mut config) = {
        let journal = service.journal.lock().map_err(|_| ErrorCode::Storage)?;
        let Some(attach) = journal.terminal_attach(identity)? else {
            return Ok(());
        };
        let config = journal
            .runtime_policy
            .as_ref()
            .ok_or(ErrorCode::NotSupported)?
            .configuration
            .multiplexer(attach.kind)?
            .clone();
        (attach, config)
    };
    if let Some(ref sock) = attach.socket {
        config.socket = Some(PathBuf::from(sock));
    }
    config.executable.verify()?;
    adapter(&config)?.stop_failed_startup(&attach)
}

fn write_handoff(path: &Path, handoff: &TerminalExec) -> Result<(), SupervisorError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    file.write_all(&serde_json::to_vec(handoff).map_err(|_| SupervisorError::Protocol)?)?;
    file.sync_all()?;
    Ok(())
}

enum Ended {
    /// The pane exited and the journal records it.
    Settled,
    /// An owner stop ended the pane; serve records it.
    Stopped,
    /// The wall clock or an administrative stop ended it; the pane is killed on the way out.
    Abandoned,
}

struct Close {
    admission: i64,
    deadline: Instant,
    fallback: bool,
}

#[allow(clippy::too_many_arguments)]
fn supervise(
    journal: &mut Journal,
    identity: &ExecutionIdentity,
    listener: &std::os::unix::net::UnixListener,
    adapter: &dyn MultiplexerAdapter,
    attach: &TerminalAttach,
    quit_keys: &[String],
    mut terminal_bus: Option<TerminalBus>,
    directory: &Path,
    expires: Instant,
    ready_by: Instant,
) -> Result<Ended, SupervisorError> {
    journal
        .db
        .busy_timeout(Duration::ZERO)
        .map_err(crate::journal::metadata_error)?;
    let mut busy = BusyJournal::default();
    let mut close: Option<Close> = None;
    let mut startup_recovery_checked = false;
    // The pane's exit status, once its process is gone and until the journal records it.
    let mut exited: Option<Option<i32>> = None;
    loop {
        busy.next_round();
        if Instant::now() >= expires {
            return Ok(Ended::Abandoned);
        }
        if exited.is_none() && !alive(attach.pid) {
            exited = Some(adapter.exit_status_in(directory, attach));
            adapter.stop(attach)?;
        }
        if terminal_bus
            .as_ref()
            .is_some_and(|b| b.managed_codex.is_some())
        {
            let _ = busy.later(drain_managed_codex_telemetry(journal, identity, directory))?;
            if !startup_recovery_checked {
                if let Ok(true) = busy
                    .later(request_startup_codex_recovery_if_open(
                        journal, identity, directory,
                    ))
                    .map(|opt| opt.unwrap_or(false))
                {
                    startup_recovery_checked = true;
                }
            }
        }
        if let Some(status) = exited {
            let round = Instant::now();
            if busy
                .later(settle(
                    journal,
                    identity,
                    status,
                    close.as_ref(),
                    ready_by,
                    round,
                ))?
                .is_some()
            {
                return Ok(Ended::Settled);
            }
        }
        let deadline = Instant::now();
        // A journal busy past this round's bound is read again next round: ending the runtime
        // over it would take the owner's TUI with it.
        if exited.is_none()
            && busy
                .later(retry_metadata(journal, deadline, |j| {
                    j.administrative_stop_needed(identity)
                }))?
                .unwrap_or(false)
        {
            return Ok(Ended::Abandoned);
        }
        match &mut close {
            _ if exited.is_some() => {}
            None => {
                close = busy
                    .later(begin_close(
                        journal, identity, adapter, attach, quit_keys, expires,
                    ))?
                    .flatten()
            }
            Some(c) if !c.fallback && Instant::now() >= c.deadline => {
                // The TUI did not quit in time: serve's stop takes over through this socket.
                let admission = c.admission;
                if busy
                    .later(retry_metadata(journal, deadline, |j| {
                        j.close_fallback(admission, identity)
                    }))?
                    .is_some()
                {
                    c.fallback = true;
                }
            }
            Some(_) => {}
        }
        if exited.is_none() && close.is_none() {
            if let Some(bus) = &mut terminal_bus {
                bus.refresh(journal, identity, adapter, attach, directory, &mut busy)?;
            }
        }
        let mut ready = libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let count = unsafe { libc::poll(&mut ready, 1, 100) };
        if count < 0 && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return Err(std::io::Error::last_os_error().into());
        }
        if count > 0 && ready.revents & libc::POLLIN != 0 {
            if let Ok((stream, _)) =
                xmsg::client::caller_attribution::with_fd_inheritance_gate(|| listener.accept())
            {
                let io = Instant::now() + Duration::from_secs(2);
                if let Ok(true) = control(journal, identity, adapter, attach, directory, stream, io)
                {
                    return Ok(Ended::Stopped);
                }
            }
        }
    }
}

#[derive(Default)]
struct BusyJournal {
    report_after: Option<Instant>,
    busy_this_round: bool,
}

impl BusyJournal {
    fn next_round(&mut self) {
        if !std::mem::take(&mut self.busy_this_round) {
            self.report_after = None;
        }
    }

    fn later<T>(
        &mut self,
        result: Result<T, SupervisorError>,
    ) -> Result<Option<T>, SupervisorError> {
        match result {
            Ok(value) => Ok(Some(value)),
            Err(SupervisorError::Journal(ErrorCode::JournalBusy)) => {
                self.busy_this_round = true;
                let now = Instant::now();
                let report_after = self
                    .report_after
                    .get_or_insert(now + Duration::from_secs(5));
                if now >= *report_after {
                    eprintln!("executor: tmux supervision is waiting for a busy execution journal");
                    *report_after = now + Duration::from_secs(30);
                }
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }
}

pub(crate) enum ManagedCodexTelemetryEvent {
    ThreadStarted(String),
    CommitPath(bool),
    TokenUsage(i64, serde_json::Value),
    CompactFrame(serde_json::Value),
    CompactBaseline {
        thread_id: String,
        baseline_turn_id: Option<String>,
    },
    CompactRecoveryMatch {
        thread_id: String,
        turn_id: String,
        item_id: String,
    },
    CompactRecoveryExhausted,
}

fn request_startup_codex_recovery_if_open(
    journal: &Journal,
    identity: &ExecutionIdentity,
    directory: &Path,
) -> Result<bool, SupervisorError> {
    if !journal.execution_running(identity)? {
        return Ok(false);
    }
    let req_path = directory.join(managed_codex::COMPACT_RECOVERY_REQ);
    if journal.open_codex_compaction_thread_id(identity)?.is_some() && !req_path.exists() {
        let _ = std::fs::write(&req_path, b"1");
    }
    Ok(true)
}

pub(crate) fn drain_managed_codex_telemetry(
    journal: &mut Journal,
    identity: &ExecutionIdentity,
    directory: &Path,
) -> Result<(), SupervisorError> {
    // An unreadable file is tried again next round: ending supervision would take the TUI with it.
    if let Ok(Some(raw)) = managed_codex::rotated_telemetry(directory) {
        let mut events: Vec<ManagedCodexTelemetryEvent> = Vec::new();
        for line in raw.lines() {
            let Ok(item) = serde_json::from_str::<serde_json::Value>(line) else {
                continue;
            };
            if let Some(tid) = item["thread_id"].as_str().filter(|s| !s.is_empty()) {
                if item["kind"] == "thread_started" {
                    events.push(ManagedCodexTelemetryEvent::ThreadStarted(tid.to_owned()));
                }
            }
            if item["kind"] == "commit_path" {
                if let Some(live) = item["live"].as_bool() {
                    events.push(ManagedCodexTelemetryEvent::CommitPath(live));
                }
            } else if item["kind"] == "token_usage" {
                let observed = item["observed_at_ms"].as_i64().unwrap_or(0);
                if let Some(frame) = item.get("frame").cloned() {
                    events.push(ManagedCodexTelemetryEvent::TokenUsage(observed, frame));
                }
            } else if item["kind"] == "compact_turn" {
                if let Some(frames) = item["frames"].as_array() {
                    events.extend(
                        frames
                            .iter()
                            .cloned()
                            .map(ManagedCodexTelemetryEvent::CompactFrame),
                    );
                }
            } else if item["kind"] == "compact_baseline" {
                if let Some(tid) = item["thread_id"].as_str().filter(|s| !s.is_empty()) {
                    let baseline_turn_id = item["baseline_turn_id"]
                        .as_str()
                        .filter(|s| !s.is_empty() && *s != "none")
                        .map(str::to_owned);
                    events.push(ManagedCodexTelemetryEvent::CompactBaseline {
                        thread_id: tid.to_owned(),
                        baseline_turn_id,
                    });
                }
            } else if item["kind"] == "compact_recovery_match" {
                if let (Some(tid), Some(turn_id), Some(item_id)) = (
                    item["thread_id"].as_str().filter(|s| !s.is_empty()),
                    item["turn_id"].as_str().filter(|s| !s.is_empty()),
                    item["item_id"].as_str().filter(|s| !s.is_empty()),
                ) {
                    events.push(ManagedCodexTelemetryEvent::CompactRecoveryMatch {
                        thread_id: tid.to_owned(),
                        turn_id: turn_id.to_owned(),
                        item_id: item_id.to_owned(),
                    });
                }
            } else if item["kind"] == "compact_recovery_exhausted" {
                events.push(ManagedCodexTelemetryEvent::CompactRecoveryExhausted);
            }
        }
        if !events.is_empty() {
            // Serve marks the execution running only after it reads our hello: keep the file until then.
            if !journal.execution_running(identity)? {
                return Ok(());
            }
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
                .unwrap_or(0);
            journal.ingest_managed_codex_telemetry_events(identity, &events, now_ms)?;
        }
        let _ = std::fs::remove_file(directory.join(managed_codex::INGEST_FILE));
    }

    let req_path = directory.join(managed_codex::COMPACT_RECOVERY_REQ);
    if journal.open_codex_compaction_thread_id(identity)?.is_none() && req_path.exists() {
        let _ = std::fs::remove_file(&req_path);
    }
    Ok(())
}

/// Answers one supervisor request. Returns true once a stop has ended the pane.
fn control(
    journal: &mut Journal,
    identity: &ExecutionIdentity,
    adapter: &dyn MultiplexerAdapter,
    attach: &TerminalAttach,
    directory: &Path,
    mut stream: UnixStream,
    deadline: Instant,
) -> Result<bool, SupervisorError> {
    if crate::unix::peer(&stream)?.uid != xmsg::client::current_uid() {
        return Err(ErrorCode::PeerUid.into());
    }
    let request: SupervisorRequest = crate::supervisor::read_frame_until(&stream, deadline)?;
    let (SupervisorRequest::Attach {
        identity: asked, ..
    }
    | SupervisorRequest::Stop { identity: asked }
    | SupervisorRequest::ReadEvents {
        identity: asked, ..
    }
    | SupervisorRequest::SubmitNative {
        identity: asked, ..
    }
    | SupervisorRequest::SubmitDecision {
        identity: asked, ..
    }
    | SupervisorRequest::ReadChoice {
        identity: asked, ..
    }
    | SupervisorRequest::Compact {
        identity: asked, ..
    }) = &request;
    if asked != identity {
        return Err(SupervisorError::Protocol);
    }
    let mut reply = hello(journal, identity, alive(attach.pid), deadline)?;
    let stopped = match request {
        SupervisorRequest::Stop { .. } => {
            adapter.stop(attach)?;
            reply.running = false;
            true
        }
        // A pane has no ACP event stream: the page is always empty.
        SupervisorRequest::ReadEvents { after, max, .. } => {
            if max == 0 || max > 32 || after > reply.event_cursor {
                return Err(SupervisorError::Protocol);
            }
            false
        }
        SupervisorRequest::Attach { .. } => false,
        // No ACP prompt or approval reaches a TUI; the owner types and answers in the pane.
        SupervisorRequest::SubmitNative { .. }
        | SupervisorRequest::SubmitDecision { .. }
        | SupervisorRequest::ReadChoice { .. } => return Err(ErrorCode::NotSupported.into()),
        SupervisorRequest::Compact {
            thread_id, digest, ..
        } => {
            let compact_budget = Duration::from_millis(2500);
            let compact_deadline = Instant::now() + compact_budget;
            let deadline_mono_ms =
                managed_codex::now_monotonic_ms().saturating_add(compact_budget.as_millis() as u64);
            let compact_sock = directory.join(managed_codex::COMPACT_SOCKET);
            let mut cs = UnixStream::connect(&compact_sock)
                .map_err(|_| SupervisorError::BackendUnavailable)?;
            let remaining = compact_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(SupervisorError::BackendUnavailable);
            }
            let _ = cs.set_read_timeout(Some(remaining));
            let _ = cs.set_write_timeout(Some(remaining.min(Duration::from_secs(1))));
            let req = serde_json::json!({
                "thread_id": thread_id,
                "digest": digest,
                "deadline_mono_ms": deadline_mono_ms,
            });
            writeln!(cs, "{req}").map_err(|_| SupervisorError::BackendUnavailable)?;
            let mut line = String::new();
            let n = {
                use std::io::BufRead;
                std::io::BufReader::new(&cs).read_line(&mut line)
            }
            .map_err(|_| SupervisorError::BackendUnavailable)?;
            if n == 0 {
                return Err(SupervisorError::BackendUnavailable);
            }
            let parsed = serde_json::from_str::<serde_json::Value>(&line).ok();
            let ack = parsed
                .as_ref()
                .and_then(|v| v["ack"].as_bool())
                .unwrap_or(false);
            if !ack {
                let not_written =
                    parsed.as_ref().and_then(|v| v["reason"].as_str()) == Some("not_written");
                if not_written {
                    reply.compact_not_written = true;
                } else {
                    return Err(SupervisorError::BackendUnavailable);
                }
            }
            let reply_deadline = deadline.max(compact_deadline);
            let replied = crate::supervisor::frame_until(&mut stream, &reply, reply_deadline);
            return replied.map(|()| false);
        }
    };
    // A stop has happened whether or not its caller is still there to read the reply.
    let replied = crate::supervisor::frame_until(&mut stream, &reply, deadline);
    if stopped {
        return Ok(true);
    }
    replied.map(|()| false)
}

fn hello(
    journal: &mut Journal,
    identity: &ExecutionIdentity,
    running: bool,
    deadline: Instant,
) -> Result<SupervisorHello, SupervisorError> {
    let generation = i64::try_from(identity.generation).map_err(|_| ErrorCode::Storage)?;
    let cursor: i64 = retry_metadata(journal, deadline, |j| {
        j.db.query_row(
            "SELECT cursor FROM executions WHERE session_id=?1 AND generation=?2",
            rusqlite::params![identity.session_id, generation],
            |row| row.get(0),
        )
        .map_err(crate::journal::metadata_error)
    })?;
    Ok(SupervisorHello {
        identity: identity.clone(),
        event_cursor: u64::try_from(cursor).map_err(|_| ErrorCode::Storage)?,
        diagnostic_pid: std::process::id(),
        stopped: false,
        running,
        events: vec![],
        compact_not_written: false,
    })
}

/// Starts the oldest admitted graceful stop for this generation: the harness's quit keys go to
/// the pane, and the TUI has the stop's `timeout_ms` to exit on its own.
fn begin_close(
    journal: &mut Journal,
    identity: &ExecutionIdentity,
    adapter: &dyn MultiplexerAdapter,
    attach: &TerminalAttach,
    quit_keys: &[String],
    expires: Instant,
) -> Result<Option<Close>, SupervisorError> {
    let deadline = Instant::now();
    let generation = i64::try_from(identity.generation).map_err(|_| ErrorCode::Storage)?;
    let next: Option<(i64, String)> = retry_metadata(journal, deadline, |j| {
        j.db.query_row(
            "SELECT a.id,a.payload FROM admissions a
             WHERE a.verb='\"stop\"' AND json_extract(a.payload,'$.args.mode')='graceful'
               AND json_extract(a.target,'$.session_id')=?1 AND json_extract(a.target,'$.generation')=?2
               AND NOT EXISTS(SELECT 1 FROM execution_effects e WHERE e.admission_id=a.id)
             ORDER BY a.id LIMIT 1",
            rusqlite::params![identity.session_id, generation],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(crate::journal::metadata_error)
    })?;
    let Some((admission, payload)) = next else {
        return Ok(None);
    };
    let request: crate::protocol::ControlRequest =
        serde_json::from_str(&payload).map_err(|_| SupervisorError::Protocol)?;
    let crate::protocol::Action::GracefulStop(args) = request.action else {
        return Err(SupervisorError::Protocol);
    };
    match retry_metadata(journal, deadline, |j| {
        j.authorize_stop(admission, unix_now()?)
    }) {
        Ok(claimed) if claimed == *identity => {}
        Ok(_) => return Err(SupervisorError::Protocol),
        Err(SupervisorError::Journal(
            ErrorCode::GrantDenied
            | ErrorCode::ProfileDenied
            | ErrorCode::DeadlineExpired
            | ErrorCode::StaleGeneration
            | ErrorCode::UnknownTarget,
        )) => {
            retry_metadata(journal, deadline, |j| {
                j.db.execute(
                    "INSERT INTO execution_effects(admission_id,operation,identity) VALUES(?1,'close_refused','')
                     ON CONFLICT(admission_id) DO UPDATE SET operation='close_refused' WHERE execution_effects.operation='close'",
                    [admission],
                )
                .map(drop)
                .map_err(crate::journal::metadata_error)
            })?;
            return Ok(None);
        }
        Err(error) => return Err(error),
    }
    // No quit keys, or keys the multiplexer refused: fall back to the stop at once.
    let sent = !quit_keys.is_empty() && adapter.send_keys(attach, quit_keys).is_ok();
    Ok(Some(Close {
        admission,
        deadline: if sent {
            expires.min(Instant::now() + Duration::from_millis(args.timeout_ms()))
        } else {
            Instant::now()
        },
        fallback: false,
    }))
}

/// Records a pane that exited. Within a graceful stop that it answered, the generation is
/// `closed` with the TUI's exit status; otherwise it is `stopped`, and the audit names the exit.
fn settle(
    journal: &mut Journal,
    identity: &ExecutionIdentity,
    status: Option<i32>,
    close: Option<&Close>,
    ready_by: Instant,
    deadline: Instant,
) -> Result<(), SupervisorError> {
    let generation = i64::try_from(identity.generation).map_err(|_| ErrorCode::Storage)?;
    // A pane that exits at once can beat serve's running record; settle after it.
    loop {
        let state: String = persist(journal, deadline, |j| {
            j.db.query_row(
                "SELECT state FROM executions WHERE session_id=?1 AND generation=?2",
                rusqlite::params![identity.session_id, generation],
                |row| row.get(0),
            )
            .map_err(crate::journal::metadata_error)
        })?;
        if state != "spawn_intent" || Instant::now() >= ready_by {
            break;
        }
        if Instant::now() >= deadline {
            // Not this round: the caller answers its socket and comes back.
            return Err(ErrorCode::JournalBusy.into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    if let (Some(code), Some(_)) = (status, close.filter(|c| !c.fallback)) {
        return persist(journal, deadline, |j| j.close_finished(identity, code));
    }
    let reason = match status {
        Some(code) => format!("terminal_exited: exit status {code}"),
        None => "terminal_exited".into(),
    };
    persist(journal, deadline, |j| {
        let cursor: i64 =
            j.db.query_row(
                "SELECT cursor FROM executions WHERE session_id=?1 AND generation=?2",
                rusqlite::params![identity.session_id, generation],
                |row| row.get(0),
            )
            .map_err(crate::journal::metadata_error)?;
        let cursor = u64::try_from(cursor).map_err(|_| ErrorCode::Storage)?;
        if close.is_some() {
            j.mark_stopped(identity, cursor)?;
        } else {
            j.mark_exited(identity, cursor, unix_now()?)?;
        }
        j.db.execute(
            "INSERT INTO audit(principal,request_id,event,at) SELECT a.principal,a.request_id,?3,?4 FROM executions e JOIN admissions a ON a.id=e.admission_id WHERE e.session_id=?1 AND e.generation=?2",
            rusqlite::params![identity.session_id, generation, reason, unix_now()?],
        )
        .map(drop)
        .map_err(crate::journal::metadata_error)
    })
}

/// Runs a journal operation until it lands or `deadline` passes, waiting out only a busy
/// journal; any other fault, storage included, ends it at once.
fn persist<T>(
    journal: &mut Journal,
    deadline: Instant,
    mut write: impl FnMut(&mut Journal) -> Result<T, ErrorCode>,
) -> Result<T, SupervisorError> {
    loop {
        match write(journal) {
            Err(ErrorCode::JournalBusy) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50));
            }
            result => return result.map_err(Into::into),
        }
    }
}

/// `terminal-exec --manifest <file>`: the pane's first process. It reads and removes the
/// private hand-off, checks the program against its pin, and replaces itself with it, so the
/// pane's process is the harness and the environment never appears on a command line.
fn write_exit_status(exit_path: &Path, code: i32) {
    let tmp = exit_path.with_extension("tmp");
    if let Ok(mut f) = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
    {
        let _ = writeln!(f, "{code}");
        let _ = f.sync_all();
        let _ = std::fs::rename(&tmp, exit_path);
    }
}

fn write_private_go_file(go_path: &Path, nonce: &str) -> Result<(), SupervisorError> {
    let tmp = go_path.with_extension("tmp");
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(nonce.as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&tmp, go_path)?;
    Ok(())
}

fn await_go_file(go_path: &Path, go_nonce: &str, timeout_ms: u64) -> Result<(), ErrorCode> {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        if let Ok(bytes) = crate::runtime_config::private_bytes(go_path, 4096) {
            let _ = std::fs::remove_file(go_path);
            if bytes == go_nonce.as_bytes() {
                return Ok(());
            }
            return Err(ErrorCode::InvalidConfiguration);
        }
        if Instant::now() >= deadline {
            return Err(ErrorCode::DeadlineExpired);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn write_terminal_worker(directory: &Path, pid: u32, nonce: &str) {
    let (Some(start), Some(boot)) = (
        crate::supervisor::process_start(pid),
        crate::supervisor::launch_boot_id(),
    ) else {
        return;
    };
    let identity = TerminalWorkerIdentity {
        pid,
        start,
        boot,
        nonce: nonce.to_owned(),
    };
    let Ok(bytes) = serde_json::to_vec(&identity) else {
        return;
    };
    let path = directory.join(TERMINAL_WORKER_FILE);
    let tmp = path.with_extension("tmp");
    if let Ok(mut f) = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
    {
        let _ = f.write_all(&bytes);
        let _ = f.sync_all();
        let _ = std::fs::rename(&tmp, &path);
    }
}

pub(crate) fn exec(manifest: &Path) -> ErrorCode {
    let handoff = crate::runtime_config::private_bytes(manifest, 1024 * 1024);
    // Removed whatever the read found: an unreadable hand-off still holds the environment.
    let _ = std::fs::remove_file(manifest);
    let handoff = match handoff {
        Ok(bytes) => bytes,
        Err(code) => return code,
    };
    let Ok(handoff) = serde_json::from_slice::<TerminalExec>(&handoff) else {
        return ErrorCode::InvalidConfiguration;
    };
    if let Err(code) = handoff.program.verify() {
        return code;
    }
    if let (Some(go_path), Some(go_nonce)) =
        (handoff.go_path.as_deref(), handoff.go_nonce.as_deref())
    {
        if let Err(code) = await_go_file(go_path, go_nonce, handoff.go_timeout_ms.unwrap_or(30_000))
        {
            return code;
        }
        if let Err(code) = handoff.program.verify() {
            return code;
        }
    }
    if let Some(timeout_ms) = handoff.managed_codex_timeout_ms {
        let Some(directory) = manifest.parent() else {
            return ErrorCode::InvalidConfiguration;
        };
        let exit_status_path = handoff.exit_status_path.clone();
        return match managed_codex::run(handoff, directory, timeout_ms) {
            Ok(code) => {
                if let Some(ref exit_path) = exit_status_path {
                    write_exit_status(exit_path, code);
                }
                std::process::exit(code)
            }
            Err(error) => {
                eprintln!("executor: managed Codex backend: {error}");
                if let Some(ref exit_path) = exit_status_path {
                    write_exit_status(exit_path, 1);
                }
                ErrorCode::NotSupported
            }
        };
    }
    let mut command = Command::new(&handoff.program.path);
    command.env_clear();
    for name in TERMINAL_ENV {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    if handoff.exit_status_path.is_some() {
        for name in HERDR_TERMINAL_ENV {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
    }
    command
        .envs(handoff.environment)
        .args(handoff.arguments)
        .current_dir(handoff.workspace);
    if let Some(exit_path) = handoff.exit_status_path {
        use std::os::unix::process::{CommandExt, ExitStatusExt};
        static CHILD_PID: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
        extern "C" fn forward_signal(sig: libc::c_int) {
            let pid = CHILD_PID.load(std::sync::atomic::Ordering::Acquire);
            if pid > 0 {
                unsafe {
                    libc::kill(pid, sig);
                }
            }
        }
        let mut mask: libc::sigset_t = unsafe { std::mem::zeroed() };
        let mut old_mask: libc::sigset_t = unsafe { std::mem::zeroed() };
        unsafe {
            libc::sigemptyset(&mut mask);
            for sig in [libc::SIGTERM, libc::SIGHUP, libc::SIGINT, libc::SIGQUIT] {
                libc::sigaddset(&mut mask, sig);
            }
            libc::pthread_sigmask(libc::SIG_BLOCK, &mask, &mut old_mask);
            command.pre_exec(move || {
                libc::pthread_sigmask(libc::SIG_SETMASK, &old_mask, std::ptr::null_mut());
                Ok(())
            });
        }
        let Ok(mut child) = command.spawn() else {
            unsafe {
                libc::pthread_sigmask(libc::SIG_SETMASK, &old_mask, std::ptr::null_mut());
            }
            return ErrorCode::NotSupported;
        };
        if let (Some(dir), Some(nonce)) = (exit_path.parent(), handoff.terminal_nonce.as_deref()) {
            write_terminal_worker(dir, child.id(), nonce);
        }
        CHILD_PID.store(
            child.id() as libc::pid_t,
            std::sync::atomic::Ordering::Release,
        );
        unsafe {
            let mut sa_fwd: libc::sigaction = std::mem::zeroed();
            sa_fwd.sa_sigaction = forward_signal as *const () as usize;
            sa_fwd.sa_flags = libc::SA_RESTART;
            libc::sigemptyset(&mut sa_fwd.sa_mask);
            libc::sigaction(libc::SIGTERM, &sa_fwd, std::ptr::null_mut());
            libc::sigaction(libc::SIGHUP, &sa_fwd, std::ptr::null_mut());

            let mut sa_ign: libc::sigaction = std::mem::zeroed();
            sa_ign.sa_sigaction = libc::SIG_IGN;
            libc::sigemptyset(&mut sa_ign.sa_mask);
            libc::sigaction(libc::SIGINT, &sa_ign, std::ptr::null_mut());
            libc::sigaction(libc::SIGQUIT, &sa_ign, std::ptr::null_mut());

            libc::pthread_sigmask(libc::SIG_SETMASK, &old_mask, std::ptr::null_mut());
        }
        let code = match child.wait() {
            Ok(status) => status
                .code()
                .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)),
            Err(_) => 1,
        };
        CHILD_PID.store(0, std::sync::atomic::Ordering::Release);
        write_exit_status(&exit_path, code);
        std::process::exit(code);
    }
    let _ = command.exec();
    ErrorCode::NotSupported
}

fn agy_starter_settings(
    workspace: &Path,
    profile: crate::capability::TrustProfile,
    arguments: &[String],
    agy_xmsg_mcp_allow: bool,
) -> serde_json::Value {
    let full_access = profile == crate::capability::TrustProfile::Unsafe
        && arguments
            .iter()
            .any(|arg| arg == "--dangerously-skip-permissions");
    let mut settings = serde_json::json!({
        "trustedWorkspaces": [workspace],
        "agentMode": "",
        "toolPermission": if full_access { "always-proceed" } else { "request-review" },
    });
    if agy_xmsg_mcp_allow && !full_access {
        settings["permissions"] = serde_json::json!({
            "allow": ["mcp(xmsg/*)"]
        });
    }
    settings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_starter_waits_through_a_transient_agy_paint() {
        let harness = Harness::Agy;
        let composer = ">\n? for shortcuts";
        let captures = ["", composer, ">\n", composer, composer, composer];
        let mut previous = false;
        let submission = captures.iter().position(|pane| {
            let ready = starter_composer_ready(&harness, pane);
            confirm_starter_composer(&harness, &mut previous, ready)
        });
        assert_eq!(
            submission,
            Some(4),
            "starter submitted before the stable agy composer"
        );
    }

    #[test]
    fn terminal_starter_requires_its_harness_composer_and_no_dialog() {
        let composer = "› Explain this codebase\n← for agents · ? for shortcuts";
        assert!(!starter_turn_finished(
            &Harness::Codex,
            &format!("› {STARTER_PROMPT}\n{composer}"),
        ));
        assert!(!starter_turn_finished(
            &Harness::Codex,
            &format!("• READY\nWorking (esc to interrupt)\n{composer}"),
        ));
        assert!(starter_turn_finished(
            &Harness::Codex,
            &format!("• READY\n{composer}"),
        ));

        let codex = "› Ask Codex to do anything\n← for agents · ? for shortcuts";
        let claude = "❯\n⏸ manual mode on · ? for shortcuts · ← for agents";
        let agy = ">\n? for shortcuts";
        for (harness, composer) in [
            (Harness::Codex, codex),
            (Harness::Claude, claude),
            (Harness::Agy, agy),
        ] {
            assert!(starter_composer_ready(&harness, composer), "{harness:?}");
            assert!(!starter_composer_ready(&harness, "? for shortcuts"));
        }
        assert!(!starter_composer_ready(&Harness::Codex, agy));
        assert!(!starter_composer_ready(&Harness::Claude, codex));
        for dialog in ["Folder access", "Hooks need review"] {
            assert!(!starter_composer_ready(
                &Harness::Codex,
                &format!("{codex}\n{dialog}")
            ));
        }
        for dialog in [
            "Quick safety check",
            "Allow external CLAUDE.md file imports?",
            "WARNING: Claude Code running in Bypass Permissions mode",
        ] {
            assert!(!starter_composer_ready(
                &Harness::Claude,
                &format!("{claude}\n{dialog}")
            ));
        }
    }

    #[test]
    fn terminal_starter_reads_captured_codex_banners_and_claude_imports_dialog() {
        // Real 80x24 panes: Codex 0.169.1 with its update banner and an MCP warning in the
        // footer, and Claude Code 2.1.327 at its external-imports dialog.
        for pane in [
            include_str!("../fixtures/panes/codex-update-banner-prompting.txt"),
            include_str!("../fixtures/panes/codex-update-banner-full-access.txt"),
        ] {
            assert!(pane.contains("Update available!") && pane.contains("1 warning"));
            assert!(starter_composer_ready(&Harness::Codex, pane));
        }
        let imports = include_str!("../fixtures/panes/claude-external-imports.txt");
        assert!(imports.contains("❯ No, disable external imports"));
        assert!(!starter_composer_ready(&Harness::Claude, imports));
    }

    /// Replays captured panes, repeating the last, and counts any input sent to the pane.
    struct Panes {
        panes: std::cell::RefCell<std::collections::VecDeque<&'static str>>,
        inputs: std::cell::Cell<usize>,
    }

    impl Panes {
        fn new(panes: &[&'static str]) -> Self {
            Self {
                panes: std::cell::RefCell::new(panes.iter().copied().collect()),
                inputs: std::cell::Cell::new(0),
            }
        }
    }

    impl MultiplexerAdapter for Panes {
        fn prepare_server(&self, _: &Path, _: Instant) -> Result<(), SupervisorError> {
            unreachable!()
        }
        fn launch_command(&self, _: &str, _: &Path, _: &[OsString]) -> Command {
            unreachable!()
        }
        fn launched(&self, _: &str, _: &str) -> Result<TerminalAttach, SupervisorError> {
            unreachable!()
        }
        fn exit_status(&self, _: &TerminalAttach) -> Option<i32> {
            unreachable!()
        }
        fn send_keys(&self, _: &TerminalAttach, _: &[String]) -> Result<(), SupervisorError> {
            self.inputs.set(self.inputs.get() + 1);
            Ok(())
        }
        fn composer(&self, _: &TerminalAttach, harness: &Harness, _: Instant) -> Composer {
            let mut panes = self.panes.borrow_mut();
            let pane = if panes.len() > 1 {
                panes.pop_front().unwrap()
            } else {
                panes[0]
            };
            starter_composer(harness, pane)
        }
        fn submit_line(
            &self,
            _: &TerminalAttach,
            _: &Path,
            _: &str,
            _: &str,
            _: Instant,
        ) -> Result<(), SupervisorError> {
            self.inputs.set(self.inputs.get() + 1);
            Ok(())
        }
        fn stop(&self, _: &TerminalAttach) -> Result<(), SupervisorError> {
            unreachable!()
        }
        fn stop_failed_startup(&self, _: &TerminalAttach) -> Result<(), SupervisorError> {
            unreachable!()
        }
        fn abandon(&self, _: &str) -> Result<(), SupervisorError> {
            unreachable!()
        }
    }

    struct Wait {
        outcome: Result<bool, SupervisorError>,
        records: Vec<Option<OnboardingScreen>>,
        inputs: usize,
        elapsed: Duration,
        /// How far the startup deadline moved on.
        resumed_by: Duration,
    }

    /// Runs the starter wait over `panes` with a `startup` deadline and an `onboarding` cap,
    /// returning its outcome, the onboarding records it made and the input it sent.
    fn starter_wait(
        harness: Harness,
        panes: &[&'static str],
        startup: Duration,
        onboarding: Duration,
    ) -> Wait {
        let adapter = Panes::new(panes);
        let attach = TerminalAttach {
            kind: MultiplexerKind::Tmux,
            session: "fixture".into(),
            pane: "%0".into(),
            pid: 1,
            socket: None,
            command: "tmux -S /fixture attach -t fixture".into(),
        };
        let mut records = Vec::new();
        let started = Instant::now();
        let initial = started + startup;
        let mut ready_by = initial;
        let outcome = await_starter_composer(
            &adapter,
            &attach,
            &harness,
            &mut ready_by,
            onboarding,
            started + Duration::from_secs(3600),
            || true,
            |screen| {
                records.push(screen);
                Ok(())
            },
        );
        Wait {
            outcome,
            records,
            inputs: adapter.inputs.get(),
            elapsed: started.elapsed(),
            resumed_by: ready_by - initial,
        }
    }

    const AGY_THEME: &str = include_str!("../fixtures/panes/agy-onboarding-theme.txt");
    const AGY_TERMS: &str = include_str!("../fixtures/panes/agy-onboarding-terms.txt");
    // Reconstructed from agy 1.5.10's own strings: the login screen lies behind the terms screen,
    // which the capture did not accept.
    const AGY_LOGIN: &str = include_str!("../fixtures/panes/agy-onboarding-login.txt");
    const AGY_COMPOSER: &str = ">\n? for shortcuts";

    #[test]
    fn terminal_starter_holds_back_at_each_agy_onboarding_screen() {
        // Captured 80x24 panes from agy 1.5.10 in an empty profile, theme then terms.
        for (pane, screen) in [
            (AGY_THEME, OnboardingScreen::Theme),
            (AGY_TERMS, OnboardingScreen::Terms),
            (AGY_LOGIN, OnboardingScreen::Login),
        ] {
            assert_eq!(
                starter_composer(&Harness::Agy, pane),
                Composer::Onboarding(screen)
            );
            let wait = starter_wait(
                Harness::Agy,
                &[pane],
                Duration::from_millis(300),
                Duration::from_millis(300),
            );
            assert!(
                matches!(wait.outcome, Ok(false)),
                "{screen:?} did not time out"
            );
            assert_eq!(wait.records, [Some(screen)], "{screen:?}");
            assert_eq!(wait.inputs, 0, "input was sent to the {screen:?} screen");
        }
    }

    #[test]
    fn terminal_starter_clears_onboarding_once_the_agy_composer_appears() {
        let wait = starter_wait(
            Harness::Agy,
            &[AGY_THEME, AGY_THEME, AGY_TERMS, AGY_LOGIN, "", AGY_COMPOSER],
            Duration::from_secs(5),
            Duration::from_secs(5),
        );
        assert!(matches!(wait.outcome, Ok(true)));
        assert_eq!(
            wait.records,
            [
                Some(OnboardingScreen::Theme),
                Some(OnboardingScreen::Terms),
                Some(OnboardingScreen::Login),
                None
            ]
        );
        assert_eq!(wait.inputs, 0);
    }

    #[test]
    fn terminal_starter_composers_still_become_ready_without_onboarding() {
        let codex = "› Ask Codex to do anything\n← for agents · ? for shortcuts";
        let claude = "❯\n⏸ manual mode on · ? for shortcuts · ← for agents";
        for (harness, panes) in [
            (Harness::Agy, ["", AGY_COMPOSER]),
            (Harness::Codex, ["", codex]),
            (Harness::Claude, ["", claude]),
        ] {
            let wait = starter_wait(
                harness.clone(),
                &panes,
                Duration::from_secs(5),
                Duration::from_secs(5),
            );
            assert!(matches!(wait.outcome, Ok(true)), "{harness:?}");
            assert!(wait.records.is_empty(), "{harness:?}");
            assert_eq!(wait.inputs, 0, "{harness:?}");
            assert_eq!(wait.resumed_by, Duration::ZERO, "{harness:?}");
        }
        // The agy screens' text is no onboarding block for another harness, and the Codex and
        // Claude dialogs stay a plain wait.
        for harness in [Harness::Codex, Harness::Claude] {
            for pane in [AGY_THEME, AGY_TERMS, AGY_LOGIN] {
                assert_eq!(starter_composer(&harness, pane), Composer::Loading);
            }
        }
        for (harness, pane) in [
            (Harness::Codex, format!("{codex}\nFolder access")),
            (Harness::Claude, format!("{claude}\nQuick safety check")),
            (
                Harness::Claude,
                include_str!("../fixtures/panes/claude-external-imports.txt").into(),
            ),
        ] {
            assert_eq!(starter_composer(&harness, &pane), Composer::Loading);
        }
    }

    #[test]
    fn terminal_starter_onboarding_pauses_the_startup_deadline_until_the_composer() {
        // About 800 ms at the theme screen against a 300 ms startup deadline.
        let mut panes = vec![AGY_THEME; 8];
        panes.extend(["", AGY_COMPOSER]);
        let wait = starter_wait(
            Harness::Agy,
            &panes,
            Duration::from_millis(300),
            Duration::from_secs(5),
        );
        assert!(
            matches!(wait.outcome, Ok(true)),
            "the startup deadline ran while the owner was onboarding"
        );
        assert!(wait.elapsed > Duration::from_millis(300));
        assert_eq!(wait.records, [Some(OnboardingScreen::Theme), None]);
        assert_eq!(wait.inputs, 0, "input was sent before the composer");
        // The composer resumes the deadline with the budget that remained.
        assert!(
            wait.resumed_by >= Duration::from_millis(600),
            "{:?}",
            wait.resumed_by
        );
    }

    #[test]
    fn terminal_starter_onboarding_wait_is_capped() {
        let wait = starter_wait(
            Harness::Agy,
            &[AGY_TERMS],
            Duration::from_millis(200),
            Duration::from_millis(700),
        );
        assert!(matches!(wait.outcome, Ok(false)));
        assert!(
            wait.elapsed >= Duration::from_millis(700),
            "gave up before the onboarding cap: {:?}",
            wait.elapsed
        );
        assert!(
            wait.elapsed < Duration::from_millis(1_500),
            "waited past the onboarding cap: {:?}",
            wait.elapsed
        );
        // The reason stays recorded for the generation that timed out.
        assert_eq!(wait.records, [Some(OnboardingScreen::Terms)]);
        assert_eq!(wait.inputs, 0);
    }

    #[test]
    fn terminal_starter_without_onboarding_keeps_its_startup_deadline() {
        for harness in [Harness::Agy, Harness::Codex, Harness::Claude] {
            let wait = starter_wait(
                harness.clone(),
                &[""],
                Duration::from_millis(300),
                Duration::from_secs(5),
            );
            assert!(matches!(wait.outcome, Ok(false)), "{harness:?}");
            assert!(
                wait.elapsed >= Duration::from_millis(300)
                    && wait.elapsed < Duration::from_millis(1_000),
                "{harness:?} {:?}",
                wait.elapsed
            );
            assert!(wait.records.is_empty(), "{harness:?}");
            assert_eq!(wait.resumed_by, Duration::ZERO, "{harness:?}");
        }
    }

    #[test]
    fn agy_starter_settings_inert_by_default_and_narrows_only_mcp_xmsg_server() {
        let ws = Path::new("/tmp/ws");
        let safe_args = vec!["--model".to_string(), "gemini".into(), "--sandbox".into()];

        // Default (inert): no permissions key emitted.
        let inert =
            agy_starter_settings(ws, crate::capability::TrustProfile::Safe, &safe_args, false);
        assert_eq!(inert["toolPermission"], "request-review");
        assert!(inert.get("permissions").is_none());

        // Enabled on safe agy-tmux: keeps request-review and allows ONLY mcp(xmsg/*).
        let scoped =
            agy_starter_settings(ws, crate::capability::TrustProfile::Safe, &safe_args, true);
        assert_eq!(scoped["toolPermission"], "request-review");
        let allow = scoped["permissions"]["allow"].as_array().unwrap();
        assert_eq!(allow, &vec![serde_json::json!("mcp(xmsg/*)")]);
        let allow_strs: Vec<&str> = allow.iter().filter_map(|v| v.as_str()).collect();
        for forbidden in [
            "mcp(*)",
            "mcp(chrome-devtools/*)",
            "mcp(github/*)",
            "command(",
        ] {
            assert!(
                !allow_strs.iter().any(|rule| rule.contains(forbidden)),
                "unexpected broad rule matching {forbidden} in {allow_strs:?}"
            );
        }

        // Unsafe + bypass: always-proceed, no permissions override.
        let unsafe_args = vec!["--dangerously-skip-permissions".into()];
        let full = agy_starter_settings(
            ws,
            crate::capability::TrustProfile::Unsafe,
            &unsafe_args,
            true,
        );
        assert_eq!(full["toolPermission"], "always-proceed");
        assert!(full.get("permissions").is_none());
    }

    fn tmux(socket: Option<&str>) -> Tmux {
        Tmux {
            executable: PinnedExecutable {
                path: "/fixture/tmux".into(),
                sha256: "a".repeat(64),
            },
            socket: socket.map(PathBuf::from),
            systemd_run: None,
            observe_pane: false,
        }
    }

    #[test]
    fn session_names_are_deterministic_and_refuse_separators() {
        assert_eq!(
            session_name("xmsg", "team_a", "session-3", 2).unwrap(),
            "xmsg-team_a-session-3-g2"
        );
        for (prefix, team) in [("xmsg", "a:b"), ("xmsg", "a.b"), ("", "t"), ("x y", "t")] {
            assert_eq!(
                session_name(prefix, team, "session-1", 1),
                Err(ErrorCode::InvalidConfiguration),
                "{prefix} {team}"
            );
        }
    }

    #[test]
    fn tmux_launch_output_becomes_the_attach_point() {
        // The attach command always names the server's socket, as tmux reported it.
        let attach = tmux(None)
            .launched("xmsg-t-s-g1", "%12 4242 /tmp/tmux-1000/default\n")
            .unwrap();
        assert_eq!(
            attach.command,
            "tmux -S /tmp/tmux-1000/default attach -t xmsg-t-s-g1"
        );
        assert_eq!((attach.pane.as_str(), attach.pid), ("%12", 4242));
        assert_eq!(
            attach.socket.as_deref(),
            Some(Path::new("/tmp/tmux-1000/default"))
        );
        let attach = tmux(Some("/run/t/s"))
            .launched("xmsg-t-s-g1", "%1 9 /run/t/it's here\n")
            .unwrap();
        assert_eq!(
            attach.command,
            "tmux -S '/run/t/it'\\''s here' attach -t xmsg-t-s-g1"
        );
        for bad in [
            "",
            "%1",
            "%1 42",
            "%1 1 /s",
            "1 42 /s",
            "%x 42 /s",
            "%1 -3 /s",
            "%1 42 relative",
        ] {
            assert!(tmux(None).launched("n", bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn persist_does_not_retry_storage_errors() {
        let mut journal = Journal {
            db: rusqlite::Connection::open_in_memory().unwrap(),
            runtime_policy: None,
        };
        let mut attempts = 0;
        let result: Result<(), _> = persist(
            &mut journal,
            Instant::now() + Duration::from_millis(250),
            |_| {
                attempts += 1;
                Err(ErrorCode::Storage)
            },
        );
        assert!(matches!(
            result,
            Err(SupervisorError::Journal(ErrorCode::Storage))
        ));
        assert_eq!(attempts, 1, "a non-busy storage error was retried");
    }

    /// A real tmux on a private socket, or `None` to skip where tmux is absent (the nix check
    /// sets `XMSG_EXECUTOR_REQUIRE_TMUX`, which makes absence a failure).
    fn live_tmux() -> Option<(tempfile::TempDir, Tmux, PathBuf)> {
        let find = |program: &str| {
            std::env::var_os("PATH").and_then(|paths| {
                std::env::split_paths(&paths)
                    .map(|dir| dir.join(program))
                    .find(|candidate| candidate.is_file())
            })
        };
        let Some(path) = find("tmux") else {
            assert!(
                std::env::var_os("XMSG_EXECUTOR_REQUIRE_TMUX").is_none(),
                "tmux is required here (XMSG_EXECUTOR_REQUIRE_TMUX) but is not on PATH"
            );
            eprintln!("skipped: tmux is not on PATH");
            return None;
        };
        let sleep = find("sleep").expect("sleep on PATH");
        let dir = tempfile::Builder::new()
            .prefix("xt-")
            .tempdir_in("/tmp")
            .unwrap();
        let socket = dir.path().join("s");
        let tmux = Tmux {
            executable: PinnedExecutable {
                path,
                sha256: "a".repeat(64),
            },
            socket: Some(socket),
            systemd_run: None,
            observe_pane: false,
        };
        Some((dir, tmux, sleep))
    }

    fn live_session(tmux: &Tmux, name: &str, sleep: &Path) -> TerminalAttach {
        let sleep = sleep.to_str().unwrap();
        // Cold server startup is fixture setup. The stop under test keeps its command deadline.
        let output = tmux
            .run_before(
                &[
                    "new-session",
                    "-d",
                    "-s",
                    name,
                    "-P",
                    "-F",
                    "#{pane_id} #{pane_pid} #{socket_path}",
                    "--",
                    sleep,
                    "300",
                ],
                Instant::now() + Duration::from_secs(30),
            )
            .unwrap();
        tmux.launched(name, &output).unwrap()
    }

    fn has_session(tmux: &Tmux, name: &str) -> bool {
        tmux.run(&["has-session", "-t", &format!("={name}")])
            .is_ok()
    }

    #[test]
    fn tmux_stop_of_a_gone_session_leaves_a_prefix_sibling_alone() {
        let Some((_dir, tmux, sleep)) = live_tmux() else {
            return;
        };
        let own = live_session(&tmux, "xmsg-t-session-1-g1", &sleep);
        live_session(&tmux, "xmsg-t-session-1-g10", &sleep);
        // The owner ends the session first; the stop that follows names it by an exact target.
        tmux.run(&["kill-session", "-t", "=xmsg-t-session-1-g1"])
            .unwrap();
        assert!(gone(own.pid, Duration::from_secs(5)));
        assert!(tmux.stop(&own).is_ok());
        assert!(has_session(&tmux, "xmsg-t-session-1-g10"));
        let _ = tmux.run(&["kill-server"]);
    }

    #[test]
    fn tmux_stop_reports_timed_out_cleanup_even_after_pane_exit() {
        use std::os::unix::fs::PermissionsExt;
        let Some((dir, mut tmux, sleep)) = live_tmux() else {
            return;
        };
        let attach = live_session(&tmux, "xmsg-t-session-3-g1", &sleep);
        tmux.run(&[
            "set-option",
            "-w",
            "-t",
            &attach.pane,
            "remain-on-exit",
            "on",
        ])
        .unwrap();
        let real = tmux.executable.path.clone();
        let wrapper = dir.path().join("delayed-kill");
        std::fs::write(&wrapper, format!(
            "#!/bin/sh\ncase \" $* \" in *' kill-session '*) exec \"{}\" 6 ;; esac\nexec \"{}\" \"$@\"\n",
            sleep.display(), real.display()
        )).unwrap();
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o700)).unwrap();
        tmux.executable.path = wrapper;
        let stopped = tmux.stop(&attach);
        tmux.executable.path = real;
        let remains = has_session(&tmux, &attach.session);
        let _ = tmux.run(&["kill-server"]);
        assert!(remains, "the delayed cleanup must leave a retained pane");
        assert!(
            matches!(&stopped, Err(SupervisorError::Io(e)) if e.kind() == std::io::ErrorKind::TimedOut),
            "cleanup was not confirmed: {stopped:?}"
        );
    }

    #[test]
    fn tmux_stop_signals_only_the_recorded_pane_process_and_reports_a_survivor() {
        let Some((_dir, tmux, sleep)) = live_tmux() else {
            return;
        };
        let mut attach = live_session(&tmux, "xmsg-t-session-2-g1", &sleep);
        // A process that is not the pane's, in its own group, recorded in place of the pane pid.
        let mut decoy = Command::new(&sleep)
            .arg("300")
            .process_group(0)
            .spawn()
            .unwrap();
        attach.pid = decoy.id();
        let stopped = tmux.stop(&attach);
        let survived = decoy.try_wait().unwrap().is_none();
        let _ = decoy.kill();
        let _ = decoy.wait();
        let _ = tmux.run(&["kill-server"]);
        assert!(survived, "stop signalled a process the pane no longer runs");
        assert!(
            matches!(stopped, Err(SupervisorError::Unknown)),
            "stop reported success while the recorded process lives: {stopped:?}"
        );
    }

    #[test]
    fn only_tmux_and_herdr_have_adapters() {
        let config = |adapter| MultiplexerConfig {
            adapter,
            observe_pane: false,
            executable: PinnedExecutable {
                path: "/fixture/m".into(),
                sha256: "a".repeat(64),
            },
            socket: None,
            session: None,
            workspace: None,
            session_prefix: "xmsg".into(),
            systemd_run: None,
        };
        assert!(adapter(&config(MultiplexerKind::Tmux)).is_ok());
        assert!(adapter(&config(MultiplexerKind::Herdr)).is_ok());
        assert_eq!(
            adapter(&config(MultiplexerKind::Zellij)).err(),
            Some(ErrorCode::NotSupported)
        );
    }

    #[test]
    fn end_group_does_not_treat_eperm_as_gone_and_waits_for_esrch() {
        // Case 1: Darwin EPERM on kill(-group, 0) while launchd reaps must keep waiting for ESRCH.
        let mut calls = Vec::new();
        let mut polls = 0usize;
        end_group_with(42, Duration::from_secs(1), Duration::ZERO, |group, sig| {
            assert_eq!(group, 42);
            calls.push(sig);
            if sig == libc::SIGTERM {
                return Ok(());
            }
            polls += 1;
            if polls < 3 {
                Err(Some(libc::EPERM))
            } else {
                Err(Some(libc::ESRCH))
            }
        })
        .unwrap();
        assert_eq!(
            calls,
            vec![libc::SIGTERM, 0, 0, 0],
            "end_group returned early on EPERM instead of waiting for ESRCH"
        );

        // Case 2: persistent EPERM through the SIGTERM bound escalates to SIGKILL and waits for ESRCH.
        let mut escalated = Vec::new();
        let mut seen_kill = false;
        end_group_with(
            42,
            Duration::from_millis(5),
            Duration::from_millis(1),
            |_, sig| {
                escalated.push(sig);
                if sig == libc::SIGKILL {
                    seen_kill = true;
                    return Ok(());
                }
                if seen_kill && sig == 0 {
                    Err(Some(libc::ESRCH))
                } else {
                    Err(Some(libc::EPERM))
                }
            },
        )
        .unwrap();
        assert!(
            escalated.contains(&libc::SIGKILL),
            "end_group did not escalate to SIGKILL after persistent EPERM: {escalated:?}"
        );
        assert_eq!(escalated.last().copied(), Some(0));
    }

    #[test]
    fn inject_bus_env_sets_configured_bus_sockets_and_launch_nonce() {
        let mut env = vec![
            ("HOME".into(), "/home/owner".into()),
            (
                "XMSG_AGENT_SOCK".into(),
                "/run/user/1000/xmsg/agent.sock".into(),
            ),
            (
                "XMSG_REGISTER_SOCK".into(),
                "/run/user/1000/xmsg/register.sock".into(),
            ),
            (
                "XMSG_HTTP_SOCK".into(),
                "/run/user/1000/xmsg/http.sock".into(),
            ),
        ];
        let cfg_bus = crate::content::BusConfig {
            node: "pilot.cortex".into(),
            register_socket: PathBuf::from("/pilot/bus/register.sock"),
            agent_socket: PathBuf::from("/pilot/bus/agent.sock"),
            auto_input: false,
            xmsg_executable: None,
            list_socket: Some(PathBuf::from("/pilot/bus/http.sock")),
        };
        inject_bus_env(&mut env, Some(&cfg_bus), "0123456789abcdef0123456789abcdef");
        let map: std::collections::BTreeMap<_, _> = env
            .into_iter()
            .map(|(k, v)| (k.into_string().unwrap(), v.into_string().unwrap()))
            .collect();
        assert_eq!(map["XMSG_AGENT_SOCK"], "/pilot/bus/agent.sock");
        assert_eq!(map["XMSG_REGISTER_SOCK"], "/pilot/bus/register.sock");
        assert_eq!(map["XMSG_HTTP_SOCK"], "/pilot/bus/http.sock");
        assert_eq!(
            map["XMSG_EXECUTOR_LAUNCH"],
            "0123456789abcdef0123456789abcdef"
        );
    }

    #[test]
    fn codex_mcp_env_args_forwards_non_default_bus_sockets_and_acp_env() {
        let cfg_bus = crate::content::BusConfig {
            node: "pilot.cortex".into(),
            register_socket: PathBuf::from("/pilot/bus/register.sock"),
            agent_socket: PathBuf::from("/pilot/bus/agent.sock"),
            auto_input: false,
            xmsg_executable: None,
            list_socket: Some(PathBuf::from("/pilot/bus/http.sock")),
        };
        assert_eq!(
            crate::content::codex_mcp_env_args(&cfg_bus),
            vec![
                "-c",
                r#"mcp_servers.xmsg.env.XMSG_AGENT_SOCK="/pilot/bus/agent.sock""#,
                "-c",
                r#"mcp_servers.xmsg.env.XMSG_REGISTER_SOCK="/pilot/bus/register.sock""#,
                "-c",
                r#"mcp_servers.xmsg.env.XMSG_HTTP_SOCK="/pilot/bus/http.sock""#,
            ]
        );
        assert_eq!(
            serde_json::Value::Array(cfg_bus.mcp_env_json()),
            serde_json::json!([
                {"name": "XMSG_AGENT_SOCK", "value": "/pilot/bus/agent.sock"},
                {"name": "XMSG_REGISTER_SOCK", "value": "/pilot/bus/register.sock"},
                {"name": "XMSG_HTTP_SOCK", "value": "/pilot/bus/http.sock"},
            ])
        );
        let without_http = crate::content::BusConfig {
            list_socket: None,
            ..cfg_bus
        };
        assert_eq!(
            crate::content::codex_mcp_env_args(&without_http),
            vec![
                "-c",
                r#"mcp_servers.xmsg.env.XMSG_AGENT_SOCK="/pilot/bus/agent.sock""#,
                "-c",
                r#"mcp_servers.xmsg.env.XMSG_REGISTER_SOCK="/pilot/bus/register.sock""#,
            ]
        );
    }

    #[test]
    fn codex_mcp_env_args_forwards_into_scrubbed_mcp_child_and_negative_control_fails() {
        let cfg_bus = crate::content::BusConfig {
            node: "pilot.cortex".into(),
            register_socket: PathBuf::from("/pilot/bus/register.sock"),
            agent_socket: PathBuf::from("/pilot/bus/agent.sock"),
            auto_input: false,
            xmsg_executable: None,
            list_socket: Some(PathBuf::from("/pilot/bus/http.sock")),
        };
        // Simulate Codex scrubbing XMSG_* from the MCP child's inherited environment and only
        // re-injecting keys passed via `-c mcp_servers.xmsg.env.<KEY>=<VALUE>`.
        let resolve_mcp_child = |args: &[String]| -> (String, String) {
            let script = r#"
import json, os, sys
child_env = {"PATH": os.environ.get("PATH", ""), "XDG_RUNTIME_DIR": "/run/user/1000"}
it = iter(sys.argv[1:])
for a in it:
    if a == "-c":
        kv = next(it, "")
        if kv.startswith("mcp_servers.xmsg.env."):
            k, v = kv.removeprefix("mcp_servers.xmsg.env.").split("=", 1)
            child_env[k] = json.loads(v)
print(json.dumps({
    "agent": child_env.get("XMSG_AGENT_SOCK", "/run/user/1000/xmsg/agent.sock"),
    "register": child_env.get("XMSG_REGISTER_SOCK", "/run/user/1000/xmsg/register.sock"),
}))
"#;
            let out = std::process::Command::new("python3")
                .arg("-c")
                .arg(script)
                .args(args)
                .env("XMSG_AGENT_SOCK", &cfg_bus.agent_socket)
                .env("XMSG_REGISTER_SOCK", &cfg_bus.register_socket)
                .output()
                .unwrap();
            assert!(out.status.success());
            let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
            (
                parsed["agent"].as_str().unwrap().to_owned(),
                parsed["register"].as_str().unwrap().to_owned(),
            )
        };

        // Positive: forwarding sends the MCP child to the executor's non-default bus.
        let forwarded = crate::content::codex_mcp_env_args(&cfg_bus);
        assert_eq!(
            resolve_mcp_child(&forwarded),
            (
                "/pilot/bus/agent.sock".to_owned(),
                "/pilot/bus/register.sock".to_owned()
            )
        );
        // Negative control: without forwarding, a scrubbed MCP child falls back to the default bus.
        assert_ne!(
            resolve_mcp_child(&[]),
            (
                "/pilot/bus/agent.sock".to_owned(),
                "/pilot/bus/register.sock".to_owned()
            )
        );
    }

    #[test]
    fn persistent_lookup_failure_maps_persistent_errors_and_skips_transient() {
        use crate::protocol::{RegistrationReport, RegistrationState};
        use xmsg::client::ClientError;
        assert_eq!(
            persistent_lookup_failure(&ClientError::Protocol),
            Some(RegistrationReport {
                state: RegistrationState::Unavailable,
                code: "protocol".into(),
            })
        );
        assert_eq!(
            persistent_lookup_failure(&ClientError::Peer),
            Some(RegistrationReport {
                state: RegistrationState::Unavailable,
                code: "untrusted_socket".into(),
            })
        );
        assert_eq!(
            persistent_lookup_failure(&ClientError::Configuration),
            Some(RegistrationReport {
                state: RegistrationState::Unavailable,
                code: "invalid_configuration".into(),
            })
        );
        assert_eq!(
            persistent_lookup_failure(&ClientError::Refused {
                code: "bad_request".into()
            }),
            Some(RegistrationReport {
                state: RegistrationState::Refused,
                code: "bad_request".into(),
            })
        );
        assert_eq!(persistent_lookup_failure(&ClientError::Timeout), None);
        assert_eq!(persistent_lookup_failure(&ClientError::Disconnected), None);
        assert_eq!(
            persistent_lookup_failure(&ClientError::Io(std::io::Error::other("transient"))),
            None
        );
    }

    #[test]
    fn herdr_stop_checks_pid_before_signaling_and_ignores_reused_pane() {
        use std::io::BufRead;
        use std::os::unix::net::UnixListener;
        let dir = tempfile::Builder::new()
            .prefix("herdr-stop-")
            .tempdir_in("/tmp")
            .unwrap();
        let sock = dir.path().join("herdr.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        use std::os::unix::process::CommandExt;
        let mut sleep_cmd = Command::new("sleep");
        sleep_cmd.arg("30");
        unsafe {
            sleep_cmd.pre_exec(|| {
                libc::setpgid(0, 0);
                Ok(())
            });
        }
        let mut child = sleep_cmd.spawn().unwrap();
        let child_pid = child.id();
        let other_pane_pid = child_pid + 999_999;
        let stopped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stopped_srv = stopped.clone();
        let sock_srv = sock.clone();
        let srv = std::thread::spawn(move || {
            for conn in listener.incoming() {
                if stopped_srv.load(std::sync::atomic::Ordering::Acquire) {
                    break;
                }
                let stream = conn.unwrap();
                let mut reader = std::io::BufReader::new(&stream);
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 {
                    continue;
                }
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                let id = req["id"].as_str().unwrap_or("1");
                let resp = match req["method"].as_str().unwrap_or("") {
                    "pane.process_info" => serde_json::json!({
                        "id": id,
                        "result": {
                            "type": "pane_process_info",
                            "process_info": { "pane_id": "w1:p2", "shell_pid": other_pane_pid }
                        }
                    }),
                    other => unreachable!("unexpected method {other}"),
                };
                let mut w = &stream;
                writeln!(w, "{resp}").unwrap();
            }
        });
        let herdr = Herdr {
            executable: PinnedExecutable {
                path: "/bin/true".into(),
                sha256: "a".repeat(64),
            },
            socket: sock.clone(),
            session: "stop-test".into(),
            workspace: None,
            systemd_run: None,
            env: Vec::new(),
        };
        let attach = TerminalAttach {
            kind: MultiplexerKind::Herdr,
            session: "stop-test".into(),
            pane: "w1:p2".into(),
            pid: child_pid,
            socket: Some(sock),
            command: "herdr".into(),
        };
        assert!(matches!(herdr.stop(&attach), Err(SupervisorError::Unknown)));
        stopped.store(true, std::sync::atomic::Ordering::Release);
        let _ = UnixStream::connect(&sock_srv);
        srv.join().unwrap();
        // Mismatched shell_pid (reused pane id) must NOT have been signaled/killed.
        assert!(child.try_wait().unwrap().is_none());
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn herdr_send_keys_and_submit_line_refuse_on_pid_mismatch() {
        use std::io::BufRead;
        use std::os::unix::net::UnixListener;
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("herdr.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let stopped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stopped_srv = stopped.clone();
        let sock_srv = sock.clone();
        let srv = std::thread::spawn(move || {
            for conn in listener.incoming() {
                if stopped_srv.load(std::sync::atomic::Ordering::Acquire) {
                    break;
                }
                let stream = conn.unwrap();
                let mut reader = std::io::BufReader::new(&stream);
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 {
                    continue;
                }
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                let id = req["id"].as_str().unwrap_or("1");
                let resp = match req["method"].as_str().unwrap_or("") {
                    "pane.process_info" => serde_json::json!({
                        "id": id,
                        "result": {
                            "type": "pane_process_info",
                            "process_info": { "pane_id": "w1:p2", "shell_pid": 999_999 }
                        }
                    }),
                    other => unreachable!("unexpected method {other}"),
                };
                let mut w = &stream;
                writeln!(w, "{resp}").unwrap();
            }
        });
        let herdr = Herdr {
            executable: PinnedExecutable {
                path: "/bin/true".into(),
                sha256: "a".repeat(64),
            },
            socket: sock.clone(),
            session: "input-test".into(),
            workspace: None,
            systemd_run: None,
            env: Vec::new(),
        };
        let attach = TerminalAttach {
            kind: MultiplexerKind::Herdr,
            session: "input-test".into(),
            pane: "w1:p2".into(),
            pid: 1234,
            socket: Some(sock),
            command: "herdr".into(),
        };
        assert!(matches!(
            herdr.send_keys(&attach, &["Enter".into()]),
            Err(SupervisorError::BackendUnavailable)
        ));
        assert!(matches!(
            herdr.submit_line(
                &attach,
                dir.path(),
                "nonce",
                "hello",
                Instant::now() + Duration::from_secs(2)
            ),
            Err(SupervisorError::BackendUnavailable)
        ));
        stopped.store(true, std::sync::atomic::Ordering::Release);
        let _ = UnixStream::connect(&sock_srv);
        srv.join().unwrap();
    }

    #[test]
    fn herdr_abandon_closes_tab_by_label_on_dropped_reply() {
        use std::io::BufRead;
        use std::os::unix::net::UnixListener;
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("herdr.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let closed = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let closed_srv = closed.clone();
        let stopped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stopped_srv = stopped.clone();
        let sock_srv = sock.clone();
        let srv = std::thread::spawn(move || {
            let mut open = true;
            for conn in listener.incoming() {
                if stopped_srv.load(std::sync::atomic::Ordering::Acquire) {
                    break;
                }
                let stream = conn.unwrap();
                let mut reader = std::io::BufReader::new(&stream);
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 {
                    continue;
                }
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                let id = req["id"].as_str().unwrap_or("1");
                let resp = match req["method"].as_str().unwrap_or("") {
                    "layout.apply" => {
                        // Drop the connection without replying after creating the pane/tab.
                        drop(stream);
                        continue;
                    }
                    "tab.list" => {
                        let tabs = if open {
                            serde_json::json!([{ "tab_id": "t-orphan", "label": "agent-drop" }])
                        } else {
                            serde_json::json!([])
                        };
                        serde_json::json!({ "id": id, "result": { "tabs": tabs } })
                    }
                    "tab.close" => {
                        let tab_id = req["params"]["tab_id"].as_str().unwrap_or("").to_owned();
                        closed_srv.lock().unwrap().push(tab_id);
                        open = false;
                        serde_json::json!({ "id": id, "result": { "type": "ok" } })
                    }
                    other => unreachable!("unexpected method {other}"),
                };
                let mut w = &stream;
                writeln!(w, "{resp}").unwrap();
            }
        });
        let herdr = Herdr {
            executable: PinnedExecutable {
                path: "/bin/true".into(),
                sha256: "a".repeat(64),
            },
            socket: sock,
            session: "abandon-test".into(),
            workspace: None,
            systemd_run: None,
            env: Vec::new(),
        };
        assert!(herdr
            .launch_direct_prepared(
                "agent-drop",
                dir.path(),
                "ws-1",
                &[OsString::from("true")],
                Instant::now() + Duration::from_secs(2),
            )
            .is_err());
        herdr.abandon("agent-drop").unwrap();
        stopped.store(true, std::sync::atomic::Ordering::Release);
        let _ = UnixStream::connect(&sock_srv);
        srv.join().unwrap();
        assert_eq!(*closed.lock().unwrap(), vec!["t-orphan".to_owned()]);
    }

    #[test]
    fn herdr_worker_pid_reads_valid_identity_and_rejects_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let pid = std::process::id();
        write_terminal_worker(dir.path(), pid, "nonce-a");
        assert_eq!(herdr_worker_pid(dir.path(), "nonce-a"), Some(pid));
        assert_eq!(herdr_worker_pid(dir.path(), "nonce-b"), None);
    }

    #[test]
    fn herdr_exit_status_reads_terminal_exit_status_file() {
        let dir = tempfile::tempdir().unwrap();
        let herdr = Herdr {
            executable: PinnedExecutable {
                path: "/bin/true".into(),
                sha256: "a".repeat(64),
            },
            socket: dir.path().join("herdr.sock"),
            session: "exit-test".into(),
            workspace: None,
            systemd_run: None,
            env: Vec::new(),
        };
        let attach = TerminalAttach {
            kind: MultiplexerKind::Herdr,
            session: "exit-test".into(),
            pane: "w1:p2".into(),
            pid: 1234,
            socket: Some(dir.path().join("herdr.sock")),
            command: "herdr".into(),
        };
        assert_eq!(herdr.exit_status_in(dir.path(), &attach), None);
        std::fs::write(dir.path().join("terminal-exit-status"), "7\n").unwrap();
        assert_eq!(herdr.exit_status_in(dir.path(), &attach), Some(7));
    }

    #[test]
    fn herdr_version_or_protocol_mismatch_refuses_cleanly() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("fake-herdr");
        std::fs::write(
            &script,
            "#!/bin/sh\necho '{\"running\":true,\"compatible\":false,\"endpoint_compatible\":true,\"protocol\":21}'\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        let herdr = Herdr {
            executable: PinnedExecutable {
                path: script,
                sha256: "a".repeat(64),
            },
            socket: dir.path().join("herdr.sock"),
            session: "compat-test".into(),
            workspace: None,
            systemd_run: None,
            env: Vec::new(),
        };
        let res = herdr.status_server(Instant::now() + Duration::from_secs(2));
        assert!(matches!(res, Err(SupervisorError::Protocol)), "{res:?}");
    }

    #[test]
    fn dual_backend_contract_suite_tmux_and_herdr() {
        use std::os::unix::fs::PermissionsExt;
        let find_bin = |name: &str| -> Option<PathBuf> {
            let path = std::env::var_os("PATH")?;
            std::env::split_paths(&path)
                .map(|d| d.join(name))
                .find(|p| p.is_file())
                .and_then(|p| p.canonicalize().ok())
        };

        struct BackendGuard(
            MultiplexerKind,
            PathBuf,
            PathBuf,
            String,
            Vec<(OsString, OsString)>,
        );
        impl Drop for BackendGuard {
            fn drop(&mut self) {
                let mut cmd = std::process::Command::new(&self.1);
                match self.0 {
                    MultiplexerKind::Tmux => {
                        cmd.args(["-S"]).arg(&self.2).arg("kill-server");
                    }
                    MultiplexerKind::Herdr => {
                        for (k, v) in &self.4 {
                            cmd.env(k, v);
                        }
                        cmd.args(["--session", &self.3, "server", "stop"]);
                    }
                    MultiplexerKind::Zellij => unreachable!(),
                }
                let _ = cmd.output();
            }
        }

        let launch_any = |ad: &dyn MultiplexerAdapter,
                          name: &str,
                          root: &Path,
                          argv: &[OsString],
                          deadline: Instant|
         -> Result<TerminalAttach, SupervisorError> {
            if let Some(ws_res) = ad.prepare_direct_launch(name, root, deadline) {
                let ws_id = ws_res?;
                ad.launch_direct_prepared(name, root, &ws_id, argv, deadline)
            } else {
                let mut cmd = ad.launch_command(name, root, argv);
                let out = cmd
                    .output()
                    .map_err(|_| SupervisorError::BackendUnavailable)?;
                if !out.status.success() {
                    return Err(SupervisorError::BackendUnavailable);
                }
                ad.launched(name, &String::from_utf8_lossy(&out.stdout))
            }
        };

        for kind in [MultiplexerKind::Tmux, MultiplexerKind::Herdr] {
            let bin_name = match kind {
                MultiplexerKind::Tmux => "tmux",
                MultiplexerKind::Herdr => "herdr",
                MultiplexerKind::Zellij => unreachable!(),
            };
            let Some(exe) = find_bin(bin_name) else {
                if kind == MultiplexerKind::Tmux
                    && std::env::var_os("XMSG_EXECUTOR_REQUIRE_TMUX").as_deref()
                        == Some("1".as_ref())
                {
                    panic!("tmux is required");
                }
                if kind == MultiplexerKind::Herdr
                    && std::env::var_os("XMSG_EXECUTOR_REQUIRE_HERDR").as_deref()
                        == Some("1".as_ref())
                {
                    panic!("herdr is required");
                }
                eprintln!(
                    "skipped {bin_name} arm of dual_backend_contract_suite: {bin_name} not on PATH"
                );
                continue;
            };

            let dir = tempfile::Builder::new()
                .prefix(&format!("xmsg-dual-{bin_name}-"))
                .tempdir_in("/tmp")
                .unwrap();
            let root = dir.path().canonicalize().unwrap();
            let sha = crate::runtime_config::ExecutableArtifact::observe(&exe)
                .unwrap()
                .sha256;
            let rt_dir = root.join("rt");
            std::fs::create_dir_all(&rt_dir).unwrap();

            let (ad, _guard, sock_path, sess_name, env_vars) = match kind {
                MultiplexerKind::Tmux => {
                    let sock = root.join("tmux.sock");
                    let cfg = MultiplexerConfig {
                        adapter: MultiplexerKind::Tmux,
                        observe_pane: false,
                        executable: PinnedExecutable {
                            path: exe.clone(),
                            sha256: sha,
                        },
                        socket: Some(sock.clone()),
                        session: None,
                        workspace: None,
                        session_prefix: "dual".into(),
                        systemd_run: None,
                    };
                    let ad = adapter(&cfg).unwrap();
                    let guard =
                        BackendGuard(kind, exe.clone(), sock.clone(), String::new(), Vec::new());
                    (ad, guard, sock, String::new(), Vec::new())
                }
                MultiplexerKind::Herdr => {
                    let home = root.join("home");
                    let xdg_rt = root.join("xdg-rt");
                    let xdg_cfg = root.join("xdg-cfg");
                    let xdg_state = root.join("xdg-state");
                    let xdg_data = root.join("xdg-data");
                    for p in [&home, &xdg_rt, &xdg_cfg, &xdg_state, &xdg_data] {
                        std::fs::create_dir_all(p).unwrap();
                    }
                    let sess = format!("dual-herdr-{}", std::process::id());
                    let sock = xdg_cfg
                        .join("herdr")
                        .join("sessions")
                        .join(&sess)
                        .join("herdr.sock");
                    let env = vec![
                        (OsString::from("HOME"), home.into_os_string()),
                        (OsString::from("XDG_RUNTIME_DIR"), xdg_rt.into_os_string()),
                        (OsString::from("XDG_CONFIG_HOME"), xdg_cfg.into_os_string()),
                        (OsString::from("XDG_STATE_HOME"), xdg_state.into_os_string()),
                        (OsString::from("XDG_DATA_HOME"), xdg_data.into_os_string()),
                    ];
                    let ad: Box<dyn MultiplexerAdapter> = Box::new(Herdr {
                        executable: PinnedExecutable {
                            path: exe.clone(),
                            sha256: sha,
                        },
                        socket: sock.clone(),
                        session: sess.clone(),
                        workspace: Some("dual-ws".into()),
                        systemd_run: None,
                        env: env.clone(),
                    });
                    let guard =
                        BackendGuard(kind, exe.clone(), sock.clone(), sess.clone(), env.clone());
                    (ad, guard, sock, sess, env)
                }
                MultiplexerKind::Zellij => unreachable!(),
            };

            let deadline = Instant::now() + Duration::from_secs(10);
            ad.prepare_server(&rt_dir, deadline).unwrap();

            // 1. launch + composer + brief once + stop
            let log = root.join("brief.log");
            let prog = root.join("prog.sh");
            std::fs::write(
                &prog,
                format!(
                    "#!/bin/sh\nprintf '› Ask Codex to do anything\\n? for shortcuts\\n'\nIFS= read -r line\nprintf '%s\\n' \"$line\" >> {}\nsleep 30\n",
                    log.display()
                ),
            )
            .unwrap();
            std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o700)).unwrap();
            let attach = launch_any(
                ad.as_ref(),
                "dual-1",
                &root,
                &[OsString::from("/bin/sh"), prog.into_os_string()],
                deadline,
            )
            .unwrap();
            assert_eq!(attach.kind, kind);
            let comp_deadline = Instant::now() + Duration::from_secs(5);
            let mut ready = false;
            let mut last_state = Composer::Loading;
            while Instant::now() < comp_deadline {
                last_state = ad.composer(&attach, &Harness::Codex, comp_deadline);
                if last_state == Composer::Ready {
                    ready = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            if !ready {
                let diag = match kind {
                    MultiplexerKind::Tmux => String::from_utf8_lossy(
                        &std::process::Command::new(&exe)
                            .args(["-S"])
                            .arg(&sock_path)
                            .args(["capture-pane", "-p", "-t", &attach.pane])
                            .output()
                            .map(|o| o.stdout)
                            .unwrap_or_default(),
                    )
                    .into_owned(),
                    MultiplexerKind::Herdr => format!(
                        "{:?}",
                        herdr_rpc(
                            &sock_path,
                            "pane.read",
                            serde_json::json!({ "pane_id": attach.pane, "source": "visible" }),
                            Instant::now() + Duration::from_secs(2),
                        )
                    ),
                    MultiplexerKind::Zellij => String::new(),
                };
                panic!(
                    "composer never became Ready for {kind:?} (last_state={last_state:?}): {diag}"
                );
            }
            ad.submit_line(&attach, &rt_dir, "n1", "hello-dual", comp_deadline)
                .unwrap();
            let wait_brief = Instant::now() + Duration::from_secs(3);
            // The shell creates the file before it writes the line.
            while Instant::now() < wait_brief
                && !std::fs::read_to_string(&log).is_ok_and(|text| text.ends_with('\n'))
            {
                std::thread::sleep(Duration::from_millis(30));
            }
            assert_eq!(std::fs::read_to_string(&log).unwrap().trim(), "hello-dual");
            ad.stop(&attach).unwrap();

            // 2. exit status (tmux keeps pane exit; herdr reads terminal-exit-status)
            if kind == MultiplexerKind::Tmux {
                let exit_prog = root.join("exit7.sh");
                std::fs::write(&exit_prog, "#!/bin/sh\nexit 7\n").unwrap();
                std::fs::set_permissions(&exit_prog, std::fs::Permissions::from_mode(0o700))
                    .unwrap();
                let attach2 = launch_any(
                    ad.as_ref(),
                    "dual-exit",
                    &root,
                    &[OsString::from("/bin/sh"), exit_prog.into_os_string()],
                    deadline,
                )
                .unwrap();
                let wait_exit = Instant::now() + Duration::from_secs(5);
                let mut code = None;
                while Instant::now() < wait_exit {
                    code = ad.exit_status_in(&rt_dir, &attach2);
                    if code.is_some() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(30));
                }
                assert_eq!(code, Some(7));
                ad.stop(&attach2).unwrap();
            } else {
                std::fs::write(rt_dir.join("terminal-exit-status"), "7\n").unwrap();
                assert_eq!(ad.exit_status_in(&rt_dir, &attach), Some(7));
            }

            // 3. failed start & 4. gone session
            let sleep_attach = launch_any(
                ad.as_ref(),
                "dual-gone",
                &root,
                &[OsString::from("sleep"), "30".into()],
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap();
            let expired = Instant::now() - Duration::from_millis(1);
            if kind == MultiplexerKind::Herdr {
                assert!(launch_any(
                    ad.as_ref(),
                    "dual-fail",
                    &root,
                    &[OsString::from("true")],
                    expired
                )
                .is_err());
            } else {
                // Duplicate live tmux session name fails new-session cleanly.
                assert!(launch_any(
                    ad.as_ref(),
                    "dual-gone",
                    &root,
                    &[OsString::from("true")],
                    deadline
                )
                .is_err());
            }

            let mut stop_cmd = std::process::Command::new(&exe);
            match kind {
                MultiplexerKind::Tmux => {
                    stop_cmd.args(["-S"]).arg(&sock_path).arg("kill-server");
                }
                MultiplexerKind::Herdr => {
                    for (k, v) in &env_vars {
                        stop_cmd.env(k, v);
                    }
                    stop_cmd.args(["--session", &sess_name, "server", "stop"]);
                }
                MultiplexerKind::Zellij => unreachable!(),
            }
            let _ = stop_cmd.output();
            let wait_gone = Instant::now() + Duration::from_secs(3);
            while Instant::now() < wait_gone
                && PathBuf::from(format!("/proc/{}", sleep_attach.pid)).exists()
            {
                std::thread::sleep(Duration::from_millis(30));
            }
            assert!(!PathBuf::from(format!("/proc/{}", sleep_attach.pid)).exists());
            ad.stop(&sleep_attach).unwrap();
        }
    }

    #[test]
    fn rv_rpc_deadline_holds_against_a_stream_without_newline() {
        use std::os::unix::net::UnixListener;
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("s");
        let l = UnixListener::bind(&sock).unwrap();
        std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let end = Instant::now() + Duration::from_secs(5);
            while Instant::now() < end {
                if c.write_all(b"x").is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let t = Instant::now();
        let r = herdr_rpc(
            &sock,
            "m",
            serde_json::json!({}),
            t + Duration::from_millis(300),
        );
        assert!(matches!(r, Err(ErrorCode::DeadlineExpired)));
        assert!(
            t.elapsed() < Duration::from_secs(1),
            "deadline 300ms, returned after {:?}",
            t.elapsed()
        );
    }

    #[test]
    fn rv_rpc_size_is_bounded() {
        use std::os::unix::net::UnixListener;
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("s");
        let l = UnixListener::bind(&sock).unwrap();
        let h = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let chunk = vec![b'x'; 1 << 20];
            let mut n = 0;
            for _ in 0..64 {
                if c.write_all(&chunk).is_err() {
                    break;
                }
                n += 1;
            }
            n
        });
        let r = herdr_rpc(
            &sock,
            "m",
            serde_json::json!({}),
            Instant::now() + Duration::from_secs(20),
        );
        let n = h.join().unwrap();
        assert!(matches!(r, Err(ErrorCode::MalformedFrame)));
        assert!(n < 16, "accepted {n} MiB against a 4 MiB limit");
    }

    #[test]
    fn herdr_attach_command_and_status_mismatch_checks() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("sessions").join("s1").join("herdr.sock");
        std::fs::create_dir_all(sock.parent().unwrap()).unwrap();
        let script = dir.path().join("fake-herdr");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\necho '{{\"running\":true,\"compatible\":true,\"endpoint_compatible\":true,\"protocol\":22,\"session\":\"other\",\"socket\":\"{}\"}}'\n",
                sock.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        let herdr = Herdr {
            executable: PinnedExecutable {
                path: script,
                sha256: "a".repeat(64),
            },
            socket: sock,
            session: "s1".into(),
            workspace: None,
            systemd_run: None,
            env: Vec::new(),
        };
        let res = herdr.status_server(Instant::now() + Duration::from_secs(2));
        assert!(matches!(res, Err(SupervisorError::Protocol)), "{res:?}");

        let derived = Herdr::from_config(&MultiplexerConfig {
            adapter: MultiplexerKind::Herdr,
            observe_pane: false,
            executable: PinnedExecutable {
                path: PathBuf::from("/usr/bin/herdr"),
                sha256: "a".repeat(64),
            },
            socket: Some(PathBuf::from(
                "/tmp/u/.config/herdr/sessions/my-sess/herdr.sock",
            )),
            session: None,
            workspace: None,
            session_prefix: "xmsg".into(),
            systemd_run: None,
        });
        assert_eq!(derived.session, "my-sess");
    }

    #[test]
    fn herdr_abandon_reports_failure() {
        let dir = tempfile::tempdir().unwrap();
        let herdr = Herdr {
            executable: PinnedExecutable {
                path: "/bin/true".into(),
                sha256: "a".repeat(64),
            },
            socket: dir.path().join("missing.sock"),
            session: "abandon-fail".into(),
            workspace: None,
            systemd_run: None,
            env: Vec::new(),
        };
        assert!(herdr.abandon("missing").is_err());
    }

    #[test]
    fn herdr_exec_waits_for_go_file_and_exits_without_harness_on_timeout() {
        use sha2::{Digest, Sha256};
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("harness-started");
        let harness = dir.path().join("harness.sh");
        std::fs::write(&harness, format!("#!/bin/sh\ntouch {}\n", marker.display())).unwrap();
        std::fs::set_permissions(&harness, std::fs::Permissions::from_mode(0o700)).unwrap();
        let program = crate::runtime_config::PinnedExecutable {
            path: harness.clone(),
            sha256: hex::encode(Sha256::digest(std::fs::read(&harness).unwrap())),
        };
        let go_path = dir.path().join("terminal-go");
        let manifest = dir.path().join("terminal-exec.json");
        let handoff = TerminalExec {
            program: program.clone(),
            arguments: Vec::new(),
            workspace: dir.path().to_path_buf(),
            environment: Vec::new(),
            managed_codex_timeout_ms: None,
            managed_codex_supervisor_pid: None,
            managed_codex_supervisor_start: None,
            exit_status_path: None,
            terminal_nonce: None,
            go_path: Some(go_path.clone()),
            go_nonce: Some("nonce-123".to_owned()),
            go_timeout_ms: Some(40),
        };
        write_handoff(&manifest, &handoff).unwrap();
        assert!(matches!(exec(&manifest), ErrorCode::DeadlineExpired));
        assert!(!manifest.exists());
        assert!(!marker.exists());

        // Re-verifies the pinned program after the go file arrives.
        write_private_go_file(&go_path, "nonce-123").unwrap();
        std::fs::write(&harness, "#!/bin/sh\necho tampered\n").unwrap();
        let handoff_tampered = TerminalExec {
            go_timeout_ms: Some(200),
            ..handoff
        };
        write_handoff(&manifest, &handoff_tampered).unwrap();
        assert!(matches!(exec(&manifest), ErrorCode::InvalidConfiguration));
        assert!(!marker.exists());
    }

    #[test]
    fn tmux_strips_herdr_env_vars() {
        assert!(!TERMINAL_ENV.iter().any(|k| k.starts_with("HERDR_")));
        assert!(HERDR_TERMINAL_ENV.contains(&"HERDR_SOCKET_PATH"));
        assert!(HERDR_TERMINAL_ENV.contains(&"HERDR_ENV"));
    }

    #[test]
    fn herdr_status_server_rejects_mismatched_socket_when_stopped() {
        use sha2::{Digest, Sha256};
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("fake-herdr");
        let reported_sock = dir.path().join("default.sock");
        let configured_sock = dir.path().join("elsewhere.sock");
        std::fs::write(
            &fake,
            format!(
                "#!/bin/sh\nprintf '{{\"running\":false,\"session\":\"s1\",\"socket\":\"{}\"}}\\n'\n",
                reported_sock.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o700)).unwrap();
        let herdr = Herdr {
            executable: crate::runtime_config::PinnedExecutable {
                path: fake.clone(),
                sha256: hex::encode(Sha256::digest(std::fs::read(&fake).unwrap())),
            },
            socket: configured_sock,
            session: "s1".to_owned(),
            workspace: None,
            systemd_run: None,
            env: Vec::new(),
        };
        assert!(matches!(
            herdr.status_server(Instant::now() + Duration::from_secs(2)),
            Err(SupervisorError::Protocol)
        ));
    }

    #[test]
    fn herdr_send_keys_sends_non_key_entries_as_text() {
        use sha2::{Digest, Sha256};
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("herdr.sock");
        let fake = dir.path().join("fake-herdr");
        std::fs::write(&fake, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o700)).unwrap();
        let herdr = Herdr {
            executable: crate::runtime_config::PinnedExecutable {
                path: fake.clone(),
                sha256: hex::encode(Sha256::digest(std::fs::read(&fake).unwrap())),
            },
            socket: sock.clone(),
            session: "s1".to_owned(),
            workspace: None,
            systemd_run: None,
            env: Vec::new(),
        };
        let listener = UnixListener::bind(&sock).unwrap();
        let my_pid = std::process::id();
        let srv = std::thread::spawn(move || {
            let mut calls = Vec::new();
            for _ in 0..4 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                let method = req["method"].as_str().unwrap().to_owned();
                let resp = if method == "pane.process_info" {
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": req["id"],
                        "result": {"process_info": {"shell_pid": my_pid}}
                    })
                } else {
                    calls.push(req["params"].clone());
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": req["id"],
                        "result": {}
                    })
                };
                writeln!(stream, "{resp}").unwrap();
            }
            calls
        });
        let attach = TerminalAttach {
            kind: MultiplexerKind::Herdr,
            socket: Some(sock),
            session: "s1".to_owned(),
            pane: "pane-1".to_owned(),
            pid: my_pid,
            command: String::new(),
        };
        herdr
            .send_keys(&attach, &["/exit".to_owned(), "Enter".to_owned()])
            .unwrap();
        herdr
            .send_keys(&attach, &["C-c".to_owned(), "C-c".to_owned()])
            .unwrap();
        let calls = srv.join().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(
            calls[0],
            serde_json::json!({"pane_id": "pane-1", "text": "/exit", "keys": ["Enter"]})
        );
        assert_eq!(
            calls[1],
            serde_json::json!({"pane_id": "pane-1", "keys": ["C-c", "C-c"]})
        );
    }

    #[test]
    fn herdr_exec_rechecks_pin_after_go_file_during_wait() {
        use sha2::{Digest, Sha256};
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("harness-started");
        let harness = dir.path().join("harness.sh");
        std::fs::write(&harness, format!("#!/bin/sh\ntouch {}\n", marker.display())).unwrap();
        std::fs::set_permissions(&harness, std::fs::Permissions::from_mode(0o700)).unwrap();
        let program = crate::runtime_config::PinnedExecutable {
            path: harness.clone(),
            sha256: hex::encode(Sha256::digest(std::fs::read(&harness).unwrap())),
        };
        let go_path = dir.path().join("terminal-go");
        let manifest = dir.path().join("terminal-exec.json");
        let handoff = TerminalExec {
            program,
            arguments: Vec::new(),
            workspace: dir.path().to_path_buf(),
            environment: Vec::new(),
            managed_codex_timeout_ms: None,
            managed_codex_supervisor_pid: None,
            managed_codex_supervisor_start: None,
            exit_status_path: None,
            terminal_nonce: None,
            go_path: Some(go_path.clone()),
            go_nonce: Some("nonce-during-wait".to_owned()),
            go_timeout_ms: Some(1500),
        };
        write_handoff(&manifest, &handoff).unwrap();
        let h_clone = harness.clone();
        let g_clone = go_path.clone();
        let tamper = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            std::fs::write(&h_clone, "#!/bin/sh\necho tampered\n").unwrap();
            write_private_go_file(&g_clone, "nonce-during-wait").unwrap();
        });
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            let code = exec(&manifest);
            unsafe {
                libc::_exit(if matches!(code, ErrorCode::InvalidConfiguration) {
                    42
                } else {
                    1
                })
            };
        }
        let mut status: libc::c_int = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &raw mut status, 0) }, pid);
        tamper.join().unwrap();
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 42);
        assert!(!marker.exists());
    }

    #[test]
    fn herdr_attach_socket_used_in_verify_pane_pid_and_cleanup() {
        use sha2::{Digest, Sha256};
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let attach_sock = dir.path().join("attach.sock");
        let fake = dir.path().join("fake-herdr");
        std::fs::write(&fake, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o700)).unwrap();
        let herdr = Herdr {
            executable: crate::runtime_config::PinnedExecutable {
                path: fake.clone(),
                sha256: hex::encode(Sha256::digest(std::fs::read(&fake).unwrap())),
            },
            socket: dir.path().join("dead-configured.sock"),
            session: "s1".to_owned(),
            workspace: None,
            systemd_run: None,
            env: Vec::new(),
        };
        let listener = UnixListener::bind(&attach_sock).unwrap();
        use std::os::unix::process::CommandExt;
        let mut victim = unsafe {
            std::process::Command::new("sleep")
                .arg("30")
                .pre_exec(|| {
                    libc::setpgid(0, 0);
                    Ok(())
                })
                .spawn()
                .unwrap()
        };
        let victim_pid = victim.id();
        let reaper = std::thread::spawn(move || victim.wait());
        let srv = std::thread::spawn(move || {
            let mut methods = Vec::new();
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                let method = req["method"].as_str().unwrap().to_owned();
                methods.push(method.clone());
                let resp = if method == "pane.process_info" {
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": req["id"],
                        "result": {"process_info": {"shell_pid": victim_pid}}
                    })
                } else {
                    serde_json::json!({"jsonrpc": "2.0", "id": req["id"], "result": {}})
                };
                writeln!(stream, "{resp}").unwrap();
            }
            methods
        });
        let attach = TerminalAttach {
            kind: MultiplexerKind::Herdr,
            socket: Some(attach_sock),
            session: "s1".to_owned(),
            pane: "pane-attach".to_owned(),
            pid: victim_pid,
            command: String::new(),
        };
        herdr
            .verify_pane_pid(&attach, Instant::now() + Duration::from_secs(2))
            .unwrap();
        herdr.stop(&attach).unwrap();
        let _ = reaper.join().unwrap();
        let methods = srv.join().unwrap();
        assert_eq!(
            methods,
            vec!["pane.process_info", "pane.process_info", "pane.close"]
        );
    }

    #[test]
    fn ordinary_pane_strips_herdr_env_without_exit_status_path() {
        use sha2::{Digest, Sha256};
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let dump = dir.path().join("env.txt");
        let prog = dir.path().join("dump-env.sh");
        std::fs::write(
            &prog,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"HERDR_SESSION=${{HERDR_SESSION:-}}\" > {}\n",
                dump.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o700)).unwrap();
        let program = crate::runtime_config::PinnedExecutable {
            path: prog.clone(),
            sha256: hex::encode(Sha256::digest(std::fs::read(&prog).unwrap())),
        };
        let manifest = dir.path().join("terminal-exec.json");
        let handoff = TerminalExec {
            program,
            arguments: Vec::new(),
            workspace: dir.path().to_path_buf(),
            environment: Vec::new(),
            managed_codex_timeout_ms: None,
            managed_codex_supervisor_pid: None,
            managed_codex_supervisor_start: None,
            exit_status_path: None,
            terminal_nonce: None,
            go_path: None,
            go_nonce: None,
            go_timeout_ms: None,
        };
        write_handoff(&manifest, &handoff).unwrap();
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            unsafe { std::env::set_var("HERDR_SESSION", "ordinary-leak-test") };
            let _ = exec(&manifest);
            unsafe { libc::_exit(1) };
        }
        let mut status: libc::c_int = 0;
        let waited = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        assert_eq!(waited, pid);
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
        let dumped = std::fs::read_to_string(&dump).unwrap();
        assert!(
            !dumped.contains("HERDR_SESSION=ordinary"),
            "unexpected HERDR_ in {dumped}"
        );
    }

    #[cfg(target_os = "linux")]
    fn np_full_listener(
        dir: &Path,
    ) -> (std::os::unix::net::UnixListener, Vec<UnixStream>, PathBuf) {
        use std::os::fd::AsRawFd;
        let sock = dir.join("s");
        let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        assert_eq!(unsafe { libc::listen(l.as_raw_fd(), 0) }, 0);
        let mut held = Vec::new();
        while let Ok(s) = connect_unix_before(&sock, Instant::now() + Duration::from_millis(50)) {
            held.push(s);
            assert!(held.len() < 50);
        }
        (l, held, sock)
    }

    #[cfg(target_os = "linux")]
    fn np_cpu() -> Duration {
        let mut t: libc::timespec = unsafe { std::mem::zeroed() };
        unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t) };
        Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn np_eagain_bounded_and_idle() {
        let d = tempfile::tempdir().unwrap();
        let (_l, _held, sock) = np_full_listener(d.path());
        let (t, c) = (Instant::now(), np_cpu());
        let r = herdr_rpc(
            &sock,
            "ping",
            serde_json::json!({}),
            t + Duration::from_millis(600),
        );
        let wall = t.elapsed();
        let cpu = np_cpu() - c;
        assert!(matches!(r, Err(ErrorCode::DeadlineExpired)));
        assert!(
            wall >= Duration::from_millis(550) && wall < Duration::from_secs(5),
            "wall={wall:?}"
        );
        assert!(cpu < Duration::from_millis(100), "busy loop cpu={cpu:?}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn np_eagain_recovers() {
        let d = tempfile::tempdir().unwrap();
        let (l, _held, sock) = np_full_listener(d.path());
        let h = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            let c = l.accept().unwrap();
            (l, c)
        });
        let r = connect_unix_before(&sock, Instant::now() + Duration::from_secs(2));
        assert!(r.is_ok());
        h.join().unwrap();
    }
}
