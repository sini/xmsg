use crate::{
    auth::ProvisionedCredentials,
    capability::builtin_pins,
    control::{ErrorCode, OwnerConfig},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::Read,
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

const MAX_CONFIG: u64 = 1024 * 1024;
const MAX_PROGRAM: u64 = 1024 * 1024 * 1024;
/// The default and the bounds of [`RuntimeConfig::startup_timeout_ms`].
pub const DEFAULT_STARTUP_TIMEOUT_MS: u64 = 30_000;
const STARTUP_TIMEOUT_MS: std::ops::RangeInclusive<u64> = 1_000..=600_000;
/// The default and the bounds of [`RuntimeConfig::onboarding_timeout_ms`].
pub const DEFAULT_ONBOARDING_TIMEOUT_MS: u64 = 30 * 60 * 1000;
const ONBOARDING_TIMEOUT_MS: std::ops::RangeInclusive<u64> = 1_000..=86_400_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedExecutable {
    pub path: PathBuf,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProgramConfig {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub modes: BTreeMap<String, ProgramMode>,
    pub pin_id: String,
    pub adapter: PinnedExecutable,
    pub native: PinnedExecutable,
    pub arguments: Vec<String>,
    pub native_mode: String,
    pub model: crate::protocol::Model,
    pub native_model_id: String,
    /// How the native program runs as an interactive TUI; required by a multiplexer template.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal: Option<TerminalProgram>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProgramMode {
    pub native_mode: String,
    pub profile: crate::capability::TrustProfile,
    pub terminal: TerminalProgram,
}

/// The native program's own interactive command line, launched in a multiplexer pane.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalProgram {
    pub arguments: Vec<String>,
    /// Keys a graceful stop sends to the pane, in the multiplexer's key syntax (for tmux,
    /// `send-keys` names such as `C-c`, or literal text such as `/exit` followed by `Enter`).
    /// Empty means a graceful stop falls back to the hard stop at once.
    #[serde(default)]
    pub quit_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub starter: bool,
    /// Inert until enabled on a team's `terminal` config: when `true` on a non-`Unsafe`
    /// `agy` starter profile, allows ONLY `mcp(xmsg/*)` in `--settings` while keeping
    /// `toolPermission: "request-review"` for everything else.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub agy_xmsg_mcp_allow: bool,
}

/// A terminal multiplexer this executor launches sessions into.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MultiplexerConfig {
    pub adapter: crate::protocol::MultiplexerKind,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub observe_pane: bool,
    pub executable: PinnedExecutable,
    /// The server socket; absent means the owner's default server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket: Option<PathBuf>,
    /// Optional herdr session name (defaults to `xmsg` when omitted for herdr).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// Optional herdr workspace id or label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
    /// The first part of every session name, `<prefix>-<team>-<session>-g<generation>`.
    #[serde(default = "default_session_prefix")]
    pub session_prefix: String,
    /// Pinned `systemd-run`. Teammate runtimes and their shared tmux server run in
    /// separate user scopes so the restarted executor service can re-adopt the runtimes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub systemd_run: Option<PinnedExecutable>,
}

fn default_session_prefix() -> String {
    "xmsg".into()
}

/// A session-name part: ASCII letters, digits, `_` and `-`, 1 to 64 bytes, so the name needs
/// no quoting in an attach command and holds none of the separators tmux targets use.
pub(crate) fn session_name_part(part: &str) -> bool {
    (1..=64).contains(&part.len())
        && part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// A socket path shown in an attach command must need no quoting either.
fn plain_socket_path(path: &Path) -> bool {
    path.is_absolute()
        && path.as_os_str().len() < 100
        && path
            .as_os_str()
            .as_bytes()
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(b))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceConfig {
    pub repo_id: String,
    pub repository: PathBuf,
    pub approved_root: PathBuf,
    pub base_revision: String,
    pub destination_selector: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServicePaths {
    pub journal: PathBuf,
    pub lifecycle_socket: PathBuf,
    pub owner_socket: PathBuf,
    #[serde(alias = "human_socket")]
    pub approval_socket: PathBuf,
    pub attribution_socket: PathBuf,
    pub runtime_root: PathBuf,
    pub owner_credential_file: PathBuf,
    #[serde(alias = "human_credential_file")]
    pub approval_credential_file: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeConfig {
    pub version: u16,
    pub control: OwnerConfig,
    pub paths: ServicePaths,
    pub programs: Vec<ProgramConfig>,
    pub workspaces: Vec<WorkspaceConfig>,
    #[serde(default)]
    pub launch_environment: crate::launch_environment::LaunchEnvironment,
    #[serde(default)]
    pub bus: Option<crate::content::BusConfig>,
    /// Trusts every same-UID caller as the owner and qualifies the configured programs from
    /// this file, the way Claude Code trusts its own subagents. Off unless set.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub owner_trust: bool,
    /// How long `serve` waits for a launched runtime to report ready: its own checks, the
    /// adapter's `initialize` and `session/new`, and the mode and model selection. Defaults to
    /// [`DEFAULT_STARTUP_TIMEOUT_MS`]; a cold native start can take several seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_timeout_ms: Option<u64>,
    /// How long a terminal starter waits for the owner at a harness's first-run onboarding
    /// screen. The startup deadline is paused meanwhile. Defaults to
    /// [`DEFAULT_ONBOARDING_TIMEOUT_MS`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub onboarding_timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_request_max_age_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_clock_skew_secs: Option<u64>,
    /// Multiplexers a template's `multiplexer` environment launches into.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub multiplexers: Vec<MultiplexerConfig>,
}

fn retired_approval_setting(value: &serde_json::Value) -> Option<(&'static str, &'static str)> {
    let paths = &value["paths"];
    for (retired, replacement) in [
        ("human_socket", "approval_socket"),
        ("human_credential_file", "approval_credential_file"),
    ] {
        if paths.get(retired).is_some() {
            return Some((retired, replacement));
        }
    }
    for (key, retired, replacement) in [
        ("approval_socket", "human.sock", "approval.sock"),
        ("approval_credential_file", "human-proof", "approval-proof"),
    ] {
        if paths[key]
            .as_str()
            .and_then(|path| Path::new(path).file_name())
            == Some(retired.as_ref())
        {
            return Some((retired, replacement));
        }
    }
    let control = &value["control"];
    if control["approval"]["approvers"]
        .as_array()
        .is_some_and(|approvers| approvers.iter().any(|approver| approver["kind"] == "human"))
    {
        return Some(("approvers[].kind = human", "approvers[].kind = operator"));
    }
    for default in control["defaults"].as_array().into_iter().flatten() {
        let resolved = &default["resolved"];
        if resolved["qualification"]["review_mode"] == "human_only" {
            return Some((
                "review_mode = human_only",
                "review_mode = approval_channel_only",
            ));
        }
        if resolved["profile"]["protections"]
            .get("human_checkpoints")
            .is_some()
        {
            return Some(("human_checkpoints", "approval_checkpoints"));
        }
        if resolved["required_capabilities"]
            .as_array()
            .is_some_and(|caps| caps.iter().any(|cap| cap == "human_mandatory_provenance"))
        {
            return Some(("human_mandatory_provenance", "approval_required_provenance"));
        }
    }
    None
}

impl PinnedExecutable {
    pub fn verify(&self) -> Result<(), ErrorCode> {
        self.observe_verified().map(|_| ())
    }

    pub(crate) fn observe_verified(&self) -> Result<ExecutableArtifact, ErrorCode> {
        if self.sha256.len() != 64
            || !self
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(ErrorCode::InvalidConfiguration);
        }
        let observed = ExecutableArtifact::observe(&self.path)?;
        if observed.sha256 != self.sha256 {
            return Err(ErrorCode::InvalidConfiguration);
        }
        Ok(observed)
    }
}

pub(crate) struct ExecutableArtifact {
    file: File,
    path: PathBuf,
    stamp: FileStamp,
    pub(crate) sha256: String,
}

impl ExecutableArtifact {
    pub(crate) fn observe(path: &Path) -> Result<Self, ErrorCode> {
        let mut file = regular_file(path)?;
        let before = file.metadata().map_err(invalid)?;
        if before.len() > MAX_PROGRAM || before.mode() & 0o111 == 0 || before.mode() & 0o022 != 0 {
            return Err(ErrorCode::InvalidConfiguration);
        }
        let mut hash = Sha256::new();
        let mut bounded = (&mut file).take(before.len() + 1);
        let mut copied = 0u64;
        let mut buffer = [0u8; 65536];
        loop {
            let count = bounded.read(&mut buffer).map_err(invalid)?;
            if count == 0 {
                break;
            }
            copied += count as u64;
            hash.update(&buffer[..count]);
        }
        let after = file.metadata().map_err(invalid)?;
        if copied != before.len() || identity(&before) != identity(&after) {
            return Err(ErrorCode::InvalidConfiguration);
        }
        Ok(Self {
            file,
            path: path.to_owned(),
            stamp: identity(&after),
            sha256: hex::encode(hash.finalize()),
        })
    }

    pub(crate) fn unchanged(&self) -> Result<(), ErrorCode> {
        let held = self.file.metadata().map_err(invalid)?;
        let current = std::fs::symlink_metadata(&self.path).map_err(invalid)?;
        if !current.is_file() || identity(&held) != self.stamp || identity(&current) != self.stamp {
            return Err(ErrorCode::InvalidConfiguration);
        }
        Ok(())
    }
}

impl RuntimeConfig {
    fn program_mode_refusal(&self) -> Option<String> {
        use crate::protocol::Harness;
        let pins = builtin_pins().ok()?;
        for (index, program) in self.programs.iter().enumerate() {
            let Some(pin) = pins.pins.iter().find(|pin| pin.pin.id == program.pin_id) else {
                return Some(format!(
                    "programs[{index}].pin_id: expected a qualified pin"
                ));
            };
            let allows_unsafe = self.owner_trust
                && self
                    .control
                    .profiles
                    .iter()
                    .any(|p| p.mode == crate::capability::TrustProfile::Unsafe);
            let has_headless_safe_default = self.control.defaults.iter().any(|d| {
                d.resolved.qualification.pin_id == program.pin_id
                    && d.resolved.environment.backend
                        == crate::protocol::EnvironmentBackend::Headless
                    && d.resolved.profile.mode != crate::capability::TrustProfile::Unsafe
            });
            let has_any_default = self
                .control
                .defaults
                .iter()
                .any(|d| d.resolved.qualification.pin_id == program.pin_id);
            let allowed = crate::acp::allowed_approval_modes(&pin.pin.harness);
            if (has_headless_safe_default || (!has_any_default && !allows_unsafe))
                && !allowed.contains(&program.native_mode.as_str())
            {
                return Some(format!(
                    "programs[{index}].native_mode: native_mode '{}' is not supported by {}; allowed: {}",
                    program.native_mode,
                    program.pin_id,
                    allowed.join(", "),
                ));
            }
            let foreign: &[&str] = match pin.pin.harness {
                Harness::Codex => &[
                    "--permission-mode",
                    "--dangerously-skip-permissions",
                    "--allow-dangerously-skip-permissions",
                ],
                Harness::Claude => &[
                    "--sandbox",
                    "-s",
                    "--ask-for-approval",
                    "-a",
                    "--no-daemon",
                    "--full-auto",
                    "--dangerously-bypass-approvals-and-sandbox",
                ],
                Harness::Agy | Harness::Demo => &[],
            };
            for (name, mode) in &program.modes {
                if !session_name_part(name) {
                    return Some(format!("programs[{index}].modes: invalid mode name"));
                }
                let field = format!("programs[{index}].modes.{name}");
                if mode.native_mode.is_empty()
                    || mode.native_mode.len() > 128
                    || mode.native_mode.chars().any(char::is_control)
                {
                    return Some(format!(
                        "{field}.native_mode: expected 1 to 128 bytes without control characters"
                    ));
                }
                if mode.terminal.arguments.len() > 256
                    || mode.terminal.arguments.iter().any(|arg| arg.contains('\0'))
                    || mode
                        .terminal
                        .arguments
                        .iter()
                        .map(String::len)
                        .sum::<usize>()
                        > 16384
                {
                    return Some(format!(
                        "{field}.terminal.arguments: exceeds bounds or contains a NUL"
                    ));
                }
                if mode.terminal.quit_keys.len() > 16
                    || mode
                        .terminal
                        .quit_keys
                        .iter()
                        .any(|key| key.is_empty() || key.len() > 256 || key.contains('\0'))
                {
                    return Some(format!("{field}.terminal.quit_keys: expected at most 16 nonempty keys of up to 256 bytes without NUL"));
                }
                if mode
                    .terminal
                    .arguments
                    .iter()
                    .any(|arg| foreign.contains(&arg.split('=').next().unwrap_or(arg)))
                {
                    return Some(format!(
                        "{field}.terminal.arguments: contains a flag for another harness"
                    ));
                }
            }
        }
        for (index, template) in self.control.defaults.iter().enumerate() {
            if template.resolved.program_mode.is_some()
                && self.program_for(&template.resolved).is_err()
            {
                return Some(format!("control.defaults[{index}].resolved.program_mode: expected a configured pin and a mode matching the selected profile"));
            }
        }
        None
    }

    pub(crate) fn program_for(
        &self,
        resolved: &crate::capability::ResolvedDispatch,
    ) -> Result<Cow<'_, ProgramConfig>, ErrorCode> {
        let program = self
            .programs
            .iter()
            .find(|p| p.pin_id == resolved.qualification.pin_id)
            .ok_or(ErrorCode::InvalidConfiguration)?;
        if program.modes.is_empty() && resolved.program_mode.is_none() {
            return Ok(Cow::Borrowed(program));
        }
        let mut selected = program.clone();
        selected.modes.clear();
        if let Some(name) = &resolved.program_mode {
            let mode = program
                .modes
                .get(name)
                .ok_or(ErrorCode::InvalidConfiguration)?;
            if mode.profile != resolved.profile.mode {
                return Err(ErrorCode::InvalidConfiguration);
            }
            selected.native_mode.clone_from(&mode.native_mode);
            selected.terminal = Some(mode.terminal.clone());
        }
        Ok(Cow::Owned(selected))
    }

    pub(crate) fn multiplexer(
        &self,
        adapter: crate::protocol::MultiplexerKind,
    ) -> Result<&MultiplexerConfig, ErrorCode> {
        self.multiplexers
            .iter()
            .find(|m| m.adapter == adapter)
            .ok_or(ErrorCode::InvalidConfiguration)
    }

    /// Why the multiplexer settings are refused, named for `check-config`; `None` when valid.
    pub fn is_dangerously_skip_permissions_flag(arg: &str) -> bool {
        arg.trim_start_matches('-').split('=').next() == Some("dangerously-skip-permissions")
    }

    fn multiplexer_refusal(&self) -> Option<String> {
        use crate::protocol::{EnvironmentBackend, MultiplexerKind};
        let mut seen = std::collections::HashSet::new();
        for m in &self.multiplexers {
            let name = m.adapter.name();
            if !seen.insert(m.adapter) {
                return Some(format!("multiplexer {name} is configured twice"));
            }
            if !matches!(m.adapter, MultiplexerKind::Tmux | MultiplexerKind::Herdr) {
                return Some(format!(
                    "multiplexer adapter {name} is not implemented; only tmux and herdr are"
                ));
            }
            if m.adapter == MultiplexerKind::Herdr {
                if m.socket.is_none() && self.launch_environment.account_home.is_none() {
                    return Some(format!(
                        "multiplexer {name} without socket requires launch_environment.account_home"
                    ));
                }
                if let (Some(sock), Some(sess)) = (m.socket.as_deref(), m.session.as_deref()) {
                    let expected_suffix = format!("/sessions/{sess}/herdr.sock");
                    if !sock.to_string_lossy().ends_with(&expected_suffix) {
                        return Some(format!(
                            "multiplexer {name} socket and session disagree: socket must end with {expected_suffix}"
                        ));
                    }
                }
            }
            if m.session.as_deref().is_some_and(|s| !session_name_part(s)) {
                return Some(format!(
                    "multiplexer {name} session must be 1 to 64 letters, digits, _ or -"
                ));
            }
            if m.workspace
                .as_deref()
                .is_some_and(|w| w.is_empty() || w.chars().any(char::is_control))
            {
                return Some(format!(
                    "multiplexer {name} workspace must be a non-empty string without control characters"
                ));
            }
            if !m.executable.path.is_absolute() || !valid_sha256(&m.executable.sha256) {
                return Some(format!(
                    "multiplexer {name} needs an absolute executable path and its sha256"
                ));
            }
            if m.systemd_run
                .as_ref()
                .is_some_and(|p| !p.path.is_absolute() || !valid_sha256(&p.sha256))
            {
                return Some(format!(
                    "multiplexer {name} systemd_run needs an absolute path and its sha256"
                ));
            }
            if m.socket.as_deref().is_some_and(|s| !plain_socket_path(s)) {
                return Some(format!(
                    "multiplexer {name} socket must be an absolute path under 100 bytes of letters, digits and /._-"
                ));
            }
            if m.observe_pane && m.socket.is_none() {
                return Some(format!(
                    "multiplexer {name} observe_pane needs an explicit private socket"
                ));
            }
            if !session_name_part(&m.session_prefix) {
                return Some(format!(
                    "multiplexer {name} session_prefix must be 1 to 64 letters, digits, _ or -"
                ));
            }
        }
        for d in &self.control.defaults {
            if d.resolved.harness == crate::protocol::Harness::Agy
                && d.resolved.profile.mode != crate::capability::TrustProfile::Unsafe
                && self.program_for(&d.resolved).ok().is_some_and(|p| {
                    p.arguments
                        .iter()
                        .any(|arg| Self::is_dangerously_skip_permissions_flag(arg))
                })
            {
                return Some(format!(
                    "team {} needs an owner-selected unsafe profile to skip agy permissions",
                    d.team_id
                ));
            }
            let EnvironmentBackend::Multiplexer { adapter } = d.resolved.environment.backend else {
                continue;
            };
            let name = adapter.name();
            if !matches!(adapter, MultiplexerKind::Tmux | MultiplexerKind::Herdr) {
                return Some(format!(
                    "team {} selects multiplexer adapter {name}, which is not implemented; only tmux and herdr are",
                    d.team_id
                ));
            }
            if self.multiplexer(adapter).is_err() {
                return Some(format!(
                    "team {} selects multiplexer {name}, which is not configured",
                    d.team_id
                ));
            }
            if !session_name_part(&d.team_id) {
                return Some(format!(
                    "team {} cannot name a multiplexer session: use 1 to 64 letters, digits, _ or -",
                    d.team_id
                ));
            }
            let program = self.program_for(&d.resolved).ok();
            let terminal = program.as_ref().and_then(|p| p.terminal.as_ref());
            match terminal {
                None => {
                    return Some(format!(
                        "team {} selects a multiplexer but program {} has no terminal command",
                        d.team_id, d.resolved.qualification.pin_id
                    ))
                }
                Some(t)
                    if t.arguments.len() > 256
                        || t.quit_keys.len() > 16
                        || t.arguments
                            .iter()
                            .chain(&t.quit_keys)
                            .any(|a| a.contains('\0'))
                        || t.arguments.iter().map(String::len).sum::<usize>() > 16384
                        || t.quit_keys.iter().any(|k| k.is_empty() || k.len() > 256) =>
                {
                    return Some(format!(
                        "program {} terminal command or quit keys are out of bounds",
                        d.resolved.qualification.pin_id
                    ))
                }
                Some(t)
                    if self.bus.is_some()
                        && d.resolved.harness == crate::protocol::Harness::Codex
                        && t.arguments
                            .iter()
                            .any(|arg| arg == "--remote" || arg.starts_with("--remote=")) =>
                {
                    return Some(format!(
                        "team {} cannot use --remote for a bus-enabled Codex multiplexer",
                        d.team_id
                    ));
                }
                Some(t) if t.starter && self.bus.is_none() => {
                    return Some(format!(
                        "team {} needs a bus for its terminal starter",
                        d.team_id
                    ));
                }
                Some(t)
                    if t.starter
                        && d.resolved.harness == crate::protocol::Harness::Agy
                        && t.arguments
                            .iter()
                            .any(|arg| arg == "--settings" || arg.starts_with("--settings=")) =>
                {
                    return Some(format!(
                        "team {} cannot combine --settings with the agy terminal starter",
                        d.team_id
                    ));
                }
                Some(t)
                    if t.agy_xmsg_mcp_allow
                        && (!t.starter
                            || d.resolved.harness != crate::protocol::Harness::Agy
                            || d.resolved.profile.mode
                                == crate::capability::TrustProfile::Unsafe) =>
                {
                    return Some(format!(
                        "team {} cannot enable agy_xmsg_mcp_allow outside a safe agy terminal starter",
                        d.team_id
                    ));
                }
                Some(t)
                    if d.resolved.harness == crate::protocol::Harness::Agy
                        && d.resolved.profile.mode != crate::capability::TrustProfile::Unsafe
                        && t.arguments
                            .iter()
                            .any(|arg| Self::is_dangerously_skip_permissions_flag(arg)) =>
                {
                    return Some(format!(
                        "team {} needs an owner-selected unsafe profile to skip agy permissions",
                        d.team_id
                    ));
                }
                Some(t)
                    if d.resolved.harness == crate::protocol::Harness::Claude
                        && self.control.profiles.iter().any(|p| {
                            p.id == d.profile_id && p.claude_settings_env.beads_dir_in_worktree
                        })
                        && (t
                            .arguments
                            .iter()
                            .any(|arg| arg == "--settings" || arg.starts_with("--settings="))
                            || (d.resolved.profile.mode
                                == crate::capability::TrustProfile::Unsafe
                                && crate::multiplexer::terminal_trust::bypass_permissions(
                                    &t.arguments,
                                ))) =>
                {
                    return Some(format!(
                        "team {} cannot combine --settings or unsafe bypass prompt suppression with claude_settings_env.beads_dir_in_worktree",
                        d.team_id
                    ));
                }
                Some(_) => {}
            }
        }
        None
    }

    fn claude_session_mcp_refusal(&self) -> Option<String> {
        let enabled_profiles: std::collections::HashSet<&str> = self
            .control
            .profiles
            .iter()
            .filter(|p| p.claude_session_mcp)
            .map(|p| p.id.as_str())
            .collect();
        if enabled_profiles.is_empty() {
            return None;
        }
        let Some(bus) = &self.bus else {
            return Some("claude_session_mcp requires a configured bus".into());
        };
        if bus.xmsg_executable.is_none() {
            return Some("claude_session_mcp requires bus.xmsg_executable".into());
        }
        for d in &self.control.defaults {
            if enabled_profiles.contains(d.profile_id.as_str())
                && (d.resolved.harness != crate::protocol::Harness::Claude
                    || d.resolved.environment.backend
                        != crate::protocol::EnvironmentBackend::Headless)
            {
                return Some(format!(
                    "team {} cannot enable claude_session_mcp: only supported for headless claude ACP profiles",
                    d.team_id
                ));
            }
        }
        None
    }

    /// What `check-config` adds to [`Self::validate`]: each configured multiplexer is present
    /// at its pinned path with its pinned bytes.
    pub fn check_multiplexers(&self) -> Result<(), String> {
        if let Some(xmsg_exe) = self
            .bus
            .as_ref()
            .and_then(|bus| bus.xmsg_executable.as_ref())
        {
            xmsg_exe.verify().map_err(|_| {
                format!(
                    "bus.xmsg_executable is unavailable: {} is missing, not executable or not the pinned sha256",
                    xmsg_exe.path.display()
                )
            })?;
        }
        for m in &self.multiplexers {
            m.executable.verify().map_err(|_| {
                format!(
                    "multiplexer {} is unavailable: {} is missing, not executable or not the pinned sha256",
                    m.adapter.name(),
                    m.executable.path.display()
                )
            })?;
            if let Some(scope) = &m.systemd_run {
                scope.verify().map_err(|_| {
                    format!(
                        "multiplexer {} systemd_run is unavailable: {} is missing, not executable or not the pinned sha256",
                        m.adapter.name(),
                        scope.path.display()
                    )
                })?;
            }
        }
        Ok(())
    }

    pub(crate) fn startup_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_millis(
            self.startup_timeout_ms
                .unwrap_or(DEFAULT_STARTUP_TIMEOUT_MS),
        )
    }

    pub(crate) fn onboarding_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_millis(
            self.onboarding_timeout_ms
                .unwrap_or(DEFAULT_ONBOARDING_TIMEOUT_MS),
        )
    }

    /// Hashes owner launch settings; native effective inventory needs separate evidence.
    pub fn effective_digest(
        &self,
        resolved: &crate::capability::ResolvedDispatch,
    ) -> Result<String, ErrorCode> {
        let program = self.program_for(resolved)?;
        let workspace = self
            .workspaces
            .iter()
            // No base match: the requested base is hashed below, so a reviewed record binds it.
            .find(|w| {
                w.repo_id == resolved.workspace.repo_identity
                    && w.destination_selector == resolved.workspace.destination_selector
            })
            .ok_or(ErrorCode::InvalidConfiguration)?;
        let preimage = serde_json::to_string(&(
            &self.paths,
            &self.launch_environment,
            &self.bus,
            &*program,
            workspace,
            &resolved.harness,
            &resolved.model,
            &resolved.environment,
            &resolved.profile,
            &resolved.workspace,
            &resolved.budget,
        ))
        .map_err(invalid)?
        // The stored qualification hashes the original key spellings.
        .replace("\"approval_socket\":", "\"human_socket\":")
        .replace(
            "\"approval_credential_file\":",
            "\"human_credential_file\":",
        )
        .replace("\"approval_checkpoints\":", "\"human_checkpoints\":");
        let mut digest = Sha256::new();
        digest.update(preimage);
        if let Some(name) = &resolved.program_mode {
            digest.update(b"program_mode=");
            digest.update(serde_json::to_vec(name).map_err(invalid)?);
        }
        // A multiplexer launch also binds its multiplexer; headless digests are unchanged.
        if let crate::protocol::EnvironmentBackend::Multiplexer { adapter } =
            resolved.environment.backend
        {
            digest.update(serde_json::to_vec(&self.multiplexer(adapter)?).map_err(invalid)?);
        }
        Ok(hex::encode(digest.finalize()))
    }

    /// A dispatch's own base must be a commit in the configured repository, checked as the launch will.
    pub(crate) fn require_base(
        &self,
        requested: &crate::protocol::WorkspaceSpec,
    ) -> Result<(), ErrorCode> {
        let w = self
            .workspaces
            .iter()
            .find(|w| {
                w.repo_id == requested.repo_identity
                    && w.destination_selector == requested.destination_selector
            })
            .ok_or(ErrorCode::InvalidConfiguration)?;
        crate::workspace::OwnerWorkspaceBinding::new(
            &w.repo_id,
            &w.repository,
            &w.approved_root,
            &requested.base_revision,
            &w.destination_selector,
        )
        .map(drop)
        .map_err(|_| ErrorCode::InvalidConfiguration)
    }

    fn demo_refusal(&self) -> Option<String> {
        use crate::protocol::{EnvironmentBackend, Harness, MultiplexerKind};
        let program = self.programs.iter().find(|p| p.pin_id == "demo-v1")?;
        let same_binary = program.adapter.path == program.native.path
            && program.adapter.sha256 == program.native.sha256
            && program
                .native
                .path
                .file_name()
                .is_some_and(|n| n == "xmsg-executor-demo");
        if !same_binary
            || program.arguments != ["acp"]
            || !program.modes.is_empty()
            || program.native_mode != "review"
            || program.native_model_id != "demo-v1"
            || program.model.provider != "xmsg"
            || program.model.name != "demo-v1"
            || !self.launch_environment.pass_env.is_empty()
            || program.terminal.as_ref().is_some_and(|terminal| {
                terminal.starter || terminal.arguments != ["tmux"] || terminal.quit_keys != ["C-c"]
            })
        {
            return Some("demo-v1 requires its pinned binary, fixed ACP/tmux arguments, and no inherited environment".into());
        }
        for template in &self.control.defaults {
            let resolved = &template.resolved;
            if resolved.qualification.pin_id != "demo-v1" {
                continue;
            }
            if resolved.harness != Harness::Demo
                || resolved.profile.mode != crate::capability::TrustProfile::Safe
                || resolved.program_mode.is_some()
                || !matches!(
                    resolved.environment.backend,
                    EnvironmentBackend::Headless
                        | EnvironmentBackend::Multiplexer {
                            adapter: MultiplexerKind::Tmux
                        }
                )
                || resolved.workspace.repo_identity != "xmsg-demo"
                || !resolved.workspace.context_refs.is_empty()
                || resolved.workspace.patch_ref.is_some()
                || resolved.budget.max_wall_ms > 120_000
                || resolved.budget.max_prompt_turns != Some(1)
            {
                return Some(format!("team {} requires the safe demo-v1 profile, empty xmsg-demo workspace and a lifetime of at most 120 seconds", template.team_id));
            }
            let empty_base = self
                .workspaces
                .iter()
                .find(|workspace| {
                    workspace.repo_id == resolved.workspace.repo_identity
                        && workspace.base_revision == resolved.workspace.base_revision
                        && workspace.destination_selector == resolved.workspace.destination_selector
                })
                .is_some_and(|workspace| {
                    crate::workspace::OwnerWorkspaceBinding::new(
                        &workspace.repo_id,
                        &workspace.repository,
                        &workspace.approved_root,
                        &workspace.base_revision,
                        &workspace.destination_selector,
                    )
                    .and_then(|binding| binding.require_empty_base())
                    .is_ok()
                });
            if !empty_base {
                return Some(format!(
                    "team {} needs an empty base commit in the xmsg-demo repository",
                    template.team_id
                ));
            }
        }
        None
    }

    pub fn validate(&self) -> Result<(), ErrorCode> {
        self.validate_detailed().map_err(invalid)
    }

    fn validate_detailed(&self) -> Result<(), String> {
        if self
            .remote_request_max_age_secs
            .is_some_and(|secs| secs == 0 || secs > i64::MAX as u64 / 1000)
            || self
                .remote_clock_skew_secs
                .is_some_and(|secs| secs > i64::MAX as u64 / 1000)
        {
            return Err("invalid remote request freshness limits".into());
        }

        self.launch_environment.validate_config()?;
        if let Some(reason) = self.multiplexer_refusal() {
            return Err(format!("multiplexers / control.defaults: {reason}"));
        }
        if let Some(reason) = self.claude_session_mcp_refusal() {
            return Err(reason);
        }
        if self
            .startup_timeout_ms
            .is_some_and(|ms| !STARTUP_TIMEOUT_MS.contains(&ms))
        {
            return Err("startup_timeout_ms: expected 1000 through 600000".into());
        }
        if self
            .onboarding_timeout_ms
            .is_some_and(|ms| !ONBOARDING_TIMEOUT_MS.contains(&ms))
        {
            return Err("onboarding_timeout_ms: expected 1000 through 86400000".into());
        }
        if let Some(bus) = &self.bus {
            bus.validate()
                .map_err(|_| "bus: invalid node or socket paths")?;
        }
        self.control
            .validate_config_with_owner_trust(!self.owner_trust, self.owner_trust)?;
        if let Some(reason) = self.program_mode_refusal() {
            return Err(reason);
        }
        if let Some(reason) = self.demo_refusal() {
            return Err(reason);
        }
        if self.version != 1 {
            return Err("version: expected 1".into());
        }
        let paths = [
            ("journal", &self.paths.journal),
            ("lifecycle_socket", &self.paths.lifecycle_socket),
            ("owner_socket", &self.paths.owner_socket),
            ("approval_socket", &self.paths.approval_socket),
            ("attribution_socket", &self.paths.attribution_socket),
            ("runtime_root", &self.paths.runtime_root),
            ("owner_credential_file", &self.paths.owner_credential_file),
            (
                "approval_credential_file",
                &self.paths.approval_credential_file,
            ),
        ];
        let mut distinct = std::collections::HashSet::new();
        for (field, path) in paths {
            if !path.is_absolute() || !distinct.insert(path) {
                return Err(format!("paths.{field}: expected a distinct absolute path"));
            }
        }
        let pins =
            builtin_pins().map_err(|_| "programs: bundled qualification manifest is invalid")?;
        let mut programs = std::collections::HashSet::new();
        for (index, p) in self.programs.iter().enumerate() {
            if !programs.insert(&p.pin_id)
                || !pins.pins.iter().any(|pin| pin.pin.id == p.pin_id)
                || p.native_mode.is_empty()
                || p.native_mode.len() > 128
                || p.native_mode.chars().any(char::is_control)
                || p.native_model_id.is_empty()
                || p.native_model_id.len() > 128
                || p.native_model_id.chars().any(char::is_control)
                || p.model.provider.is_empty()
                || p.model.name.is_empty()
                || p.arguments.len() > 256
                || p.arguments.iter().any(|s| s.contains('\0'))
                || p.arguments.iter().map(String::len).sum::<usize>() > 16384
            {
                return Err(format!(
                    "programs[{index}]: invalid pin, native mode, model or adapter arguments"
                ));
            }
            for (field, executable) in [("adapter", &p.adapter), ("native", &p.native)] {
                if !executable.path.is_absolute()
                    || executable.sha256.len() != 64
                    || !executable
                        .sha256
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    return Err(format!("programs[{index}].{field}: expected an absolute path and lowercase SHA-256"));
                }
            }
        }
        let mut workspaces = std::collections::HashSet::new();
        for (index, w) in self.workspaces.iter().enumerate() {
            if w.repo_id.is_empty()
                || w.destination_selector.is_empty()
                || !w.repository.is_absolute()
                || !w.approved_root.is_absolute()
                || !matches!(w.base_revision.len(), 40 | 64)
                || !w.base_revision.bytes().all(|b| b.is_ascii_hexdigit())
                || !workspaces.insert((&w.repo_id, &w.destination_selector))
            {
                return Err(format!(
                    "workspaces[{index}]: invalid identity, destination, path, or base revision"
                ));
            }
        }
        for (index, d) in self.control.defaults.iter().enumerate() {
            let q = &d.resolved.qualification;
            let p = self.program_for(&d.resolved).map_err(|_| format!("control.defaults[{index}].resolved.qualification.pin_id: no configured program for the selected pin"))?;
            let pin = &pins
                .pins
                .iter()
                .find(|pin| pin.pin.id == p.pin_id)
                .ok_or_else(|| format!("control.defaults[{index}].resolved.qualification.pin_id: expected a qualified pin"))?
                .pin;
            if pin.harness != d.resolved.harness
                || pin.adapter_version != q.adapter_version
                || pin.runtime_version != q.runtime_version
                || pin.protocol_version != q.protocol_version
                || p.native_mode != q.native_mode
                || p.model != d.resolved.model
                || q.model != d.resolved.model
                || q.profile != d.resolved.profile.mode
                || q.review_mode != crate::capability::ReviewMode::ApprovalChannelOnly
                || !self.workspaces.iter().any(|w| {
                    w.repo_id == d.resolved.workspace.repo_identity
                        && w.base_revision == d.resolved.workspace.base_revision
                        && w.destination_selector == d.resolved.workspace.destination_selector
                })
            {
                return Err(format!("control.defaults[{index}].resolved: qualification, program, profile, or workspace do not match"));
            }
            let bypass_argument = |arg: &String| {
                arg.contains("bypassPermissions")
                    || arg
                        .trim_start_matches('-')
                        .split('=')
                        .next()
                        .is_some_and(|name| name.ends_with("dangerously-skip-permissions"))
            };
            if self
                .control
                .profiles
                .iter()
                .any(|profile| profile.id == d.profile_id && profile.claude_auto_without_bypass)
                && (p.native_mode != "auto" || p.arguments.iter().any(bypass_argument))
            {
                return Err(format!("control.defaults[{index}]: claude_auto_without_bypass needs native_mode auto and no bypass argument"));
            }
        }
        Ok(())
    }

    pub fn read(path: &Path) -> Result<Self, ErrorCode> {
        let bytes = private_bytes(path, MAX_CONFIG).inspect_err(|_| {
            eprintln!("xmsg-executor: --config: expected a readable private regular file within the size limit");
        })?;
        let raw = serde_json::from_slice(&bytes).map_err(|error| {
            eprintln!(
                "xmsg-executor: --config: invalid JSON at line {} column {}",
                error.line(),
                error.column()
            );
            ErrorCode::InvalidConfiguration
        })?;
        if let Some((old, new)) = retired_approval_setting(&raw) {
            eprintln!("xmsg-executor: {old} was replaced by {new}");
            return Err(ErrorCode::InvalidConfiguration);
        }
        let config: Self =
            serde_path_to_error::deserialize(&mut serde_json::Deserializer::from_slice(&bytes))
                .map_err(|error| {
                    eprintln!(
                "xmsg-executor: {}: missing, unknown, or invalid field at line {} column {}",
                error.path(),
                error.inner().line(),
                error.inner().column()
            );
                    ErrorCode::InvalidConfiguration
                })?;
        config.validate_detailed().map_err(|reason| {
            eprintln!("xmsg-executor: {reason}");
            ErrorCode::InvalidConfiguration
        })?;
        // serve and check-config refuse up front a root whose runtime sockets cannot be bound.
        if let Err(error) = crate::supervisor::check_runtime_root(&config.paths.runtime_root) {
            eprintln!(
                "xmsg-executor: paths.runtime_root {}: {error}",
                config.paths.runtime_root.display()
            );
            return Err(ErrorCode::InvalidConfiguration);
        }
        Ok(config)
    }

    pub fn credentials(&self) -> Result<ProvisionedCredentials, ErrorCode> {
        let owner = private_bytes(&self.paths.owner_credential_file, 128)?;
        let approval = private_bytes(&self.paths.approval_credential_file, 128)?;
        ProvisionedCredentials::from_bytes(&owner, &approval)
    }
    pub(crate) fn approval_proof(&self) -> Result<Vec<u8>, ErrorCode> {
        credential_proof(&self.paths.approval_credential_file)
    }
    pub(crate) fn owner_proof(&self) -> Result<Vec<u8>, ErrorCode> {
        credential_proof(&self.paths.owner_credential_file)
    }
}

fn credential_proof(path: &Path) -> Result<Vec<u8>, ErrorCode> {
    let proof = private_bytes(path, 128)?;
    if !(32..=128).contains(&proof.len()) || proof.iter().any(|byte| matches!(byte, b'\r' | b'\n'))
    {
        return Err(ErrorCode::InvalidConfiguration);
    }
    Ok(proof)
}

pub(crate) fn private_bytes(path: &Path, limit: u64) -> Result<Vec<u8>, ErrorCode> {
    let mut file = regular_file(path)?;
    let before = file.metadata().map_err(invalid)?;
    if before.uid() != xmsg::client::current_uid()
        || before.mode() & 0o7777 != 0o600
        || before.len() > limit
    {
        return Err(ErrorCode::InvalidConfiguration);
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(invalid)?;
    let after = file.metadata().map_err(invalid)?;
    if bytes.len() as u64 != before.len() || identity(&before) != identity(&after) {
        return Err(ErrorCode::InvalidConfiguration);
    }
    Ok(bytes)
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn invalid(_: impl std::fmt::Debug) -> ErrorCode {
    ErrorCode::InvalidConfiguration
}

fn regular_file(path: &Path) -> Result<File, ErrorCode> {
    if !path.is_absolute() {
        return Err(ErrorCode::InvalidConfiguration);
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(invalid)?;
    if !file.metadata().map_err(invalid)?.is_file() {
        return Err(ErrorCode::InvalidConfiguration);
    }
    Ok(file)
}

type FileStamp = (u64, u64, u64, u32, u32, i64, i64, i64, i64);
fn identity(m: &std::fs::Metadata) -> FileStamp {
    (
        m.dev(),
        m.ino(),
        m.len(),
        m.uid(),
        m.mode(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn artifact(root: &Path, name: &str) -> PinnedExecutable {
        let path = root.join(name);
        std::fs::write(&path, b"fixture program; never executed").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        PinnedExecutable {
            path,
            sha256: hex::encode(Sha256::digest(b"fixture program; never executed")),
        }
    }

    #[test]
    fn executable_pin_checks_actual_bytes_without_execution() {
        let root = tempfile::tempdir().unwrap();
        let program = artifact(root.path(), "adapter");
        assert_eq!(program.verify(), Ok(()));
        let held = program.observe_verified().unwrap();
        assert_eq!(held.unchanged(), Ok(()));
        std::fs::write(&program.path, b"changed").unwrap();
        assert_eq!(held.unchanged(), Err(ErrorCode::InvalidConfiguration));
        assert_eq!(program.verify(), Err(ErrorCode::InvalidConfiguration));
    }

    #[test]
    fn private_configuration_reads_refuse_permissions_symlink_and_oversize() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("private");
        std::fs::write(&path, b"bounded").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(private_bytes(&path, 7).unwrap(), b"bounded");
        assert!(private_bytes(&path, 6).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(private_bytes(&path, 7).is_err());
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(private_bytes(&link, 7).is_err());
    }

    fn minimal(root: &Path) -> RuntimeConfig {
        let path = |name: &str| root.join(name);
        let program = ProgramConfig {
            modes: Default::default(),
            pin_id: "claude-acp-v1".into(),
            adapter: artifact(root, "adapter"),
            native: artifact(root, "native"),
            arguments: vec![],
            native_mode: "default".into(),
            model: crate::protocol::Model {
                provider: "fixture".into(),
                name: "no-model".into(),
            },
            native_model_id: "fixture-native-model".into(),
            terminal: None,
        };
        RuntimeConfig {
            bus: None,
            version: 1,
            control: OwnerConfig {
                stall_leads: Default::default(),
                stall_notice_limits: Default::default(),
                approval: None,
                compact_codex_enabled: false,
                compact_claude_enabled: false,
                revision: 1,
                local_host: "local".into(),
                grants: vec![],
                profiles: vec![],
                defaults: vec![],
            },
            paths: ServicePaths {
                journal: path("journal"),
                lifecycle_socket: path("lifecycle"),
                owner_socket: path("owner"),
                approval_socket: path("approval.sock"),
                attribution_socket: path("attribution"),
                runtime_root: path("runtime"),
                owner_credential_file: path("owner-proof"),
                approval_credential_file: path("approval-proof"),
            },
            programs: vec![program.clone()],
            workspaces: vec![],
            launch_environment: Default::default(),
            owner_trust: false,
            startup_timeout_ms: None,
            onboarding_timeout_ms: None,
            remote_request_max_age_secs: None,
            remote_clock_skew_secs: None,
            multiplexers: vec![],
        }
    }

    #[test]
    fn startup_refuses_retired_approval_config_with_replacements() {
        for (value, replacement) in [
            (
                serde_json::json!({"paths":{"human_socket":"/tmp/a"}}),
                "approval_socket",
            ),
            (
                serde_json::json!({"paths":{"human_credential_file":"/tmp/a"}}),
                "approval_credential_file",
            ),
            (
                serde_json::json!({"paths":{"approval_socket":"/tmp/human.sock"}}),
                "approval.sock",
            ),
            (
                serde_json::json!({"paths":{"approval_credential_file":"/tmp/human-proof"}}),
                "approval-proof",
            ),
            (
                serde_json::json!({"control":{"approval":{"approvers":[{"kind":"human"}]}}}),
                "approvers[].kind = operator",
            ),
            (
                serde_json::json!({"control":{"defaults":[{"resolved":{"qualification":{"review_mode":"human_only"}}}]}}),
                "review_mode = approval_channel_only",
            ),
        ] {
            assert_eq!(retired_approval_setting(&value).unwrap().1, replacement);
        }
        let root = tempfile::tempdir().unwrap();
        let mut config = serde_json::to_value(minimal(root.path())).unwrap();
        assert_eq!(retired_approval_setting(&config), None);
        // Journal decoding accepts this selector, but the service config path refuses it.
        config["control"]["approval"] = serde_json::json!({"approvers":[{"kind":"human"}]});
        assert!(serde_json::from_value::<RuntimeConfig>(config.clone()).is_ok());
        let file = root.path().join("config.json");
        std::fs::write(&file, serde_json::to_vec(&config).unwrap()).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(
            RuntimeConfig::read(&file),
            Err(ErrorCode::InvalidConfiguration)
        ));
    }

    #[test]
    fn configuration_is_strict_and_keeps_programs_owner_selected() {
        let root = tempfile::tempdir().unwrap();
        let path = |name: &str| root.path().join(name);
        let mut config = minimal(root.path());
        let program = config.programs[0].clone();
        assert_eq!(config.validate(), Ok(()));
        assert_eq!(config.startup_timeout().as_millis(), 30_000);
        for (ms, valid) in [
            (999, false),
            (1_000, true),
            (600_000, true),
            (600_001, false),
        ] {
            config.startup_timeout_ms = Some(ms);
            assert_eq!(config.validate().is_ok(), valid, "startup_timeout_ms {ms}");
        }
        config.startup_timeout_ms = None;
        assert_eq!(config.onboarding_timeout().as_secs(), 30 * 60);
        for (ms, valid) in [
            (999, false),
            (1_000, true),
            (86_400_000, true),
            (86_400_001, false),
        ] {
            config.onboarding_timeout_ms = Some(ms);
            assert_eq!(
                config.validate().is_ok(),
                valid,
                "onboarding_timeout_ms {ms}"
            );
        }
        config.onboarding_timeout_ms = None;
        let mut old = serde_json::to_value(&config).unwrap();
        old.as_object_mut().unwrap().remove("bus");
        assert!(serde_json::from_value::<RuntimeConfig>(old)
            .unwrap()
            .bus
            .is_none());
        config.bus = Some(crate::content::BusConfig {
            node: "fixture".into(),
            register_socket: path("register"),
            agent_socket: path("agent"),
            auto_input: false,
            xmsg_executable: None,
            list_socket: None,
        });
        assert_eq!(config.validate(), Ok(()));
        config.bus.as_mut().unwrap().agent_socket = PathBuf::from("relative");
        assert_eq!(config.validate(), Err(ErrorCode::InvalidConfiguration));
        config.bus = None;
        config.programs.push(program);
        assert_eq!(config.validate(), Err(ErrorCode::InvalidConfiguration));
        config.programs.pop();
        config.paths.owner_socket = config.paths.lifecycle_socket.clone();
        assert!(config.validate().is_err());
        let mut encoded = serde_json::to_value(&config).unwrap();
        encoded["enable_unqualified"] = serde_json::json!(true);
        assert!(serde_json::from_value::<RuntimeConfig>(encoded).is_err());
    }

    #[test]
    fn a_runtime_root_too_long_for_its_sockets_is_refused_at_read() {
        let root = tempfile::tempdir_in("/tmp").unwrap();
        let file = root.path().join("config.json");
        let read = |runtime_root: PathBuf| {
            let mut config = minimal(root.path());
            config.paths.runtime_root = runtime_root;
            std::fs::write(&file, serde_json::to_vec(&config).unwrap()).unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
            RuntimeConfig::read(&file).map(drop)
        };
        assert_eq!(read(root.path().join("runtime")), Ok(()));
        assert_eq!(
            read(root.path().join("r".repeat(100))),
            Err(ErrorCode::InvalidConfiguration)
        );
    }

    #[test]
    fn check_admits_only_the_approval_approver_and_names_each_refusal() {
        use crate::approval::ApprovalPolicy;
        use serde_json::{json, Value};
        let root = tempfile::tempdir_in("/tmp").unwrap();
        let file = root.path().join("config.json");
        let check = |approval: &Value| {
            let mut config = serde_json::to_value(minimal(root.path())).unwrap();
            if !approval.is_null() {
                config["control"]["approval"] = approval.clone();
            }
            std::fs::write(&file, serde_json::to_vec(&config).unwrap()).unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
            RuntimeConfig::read(&file).map(drop)
        };
        assert_eq!(check(&Value::Null), Ok(()));
        assert_eq!(check(&json!({"approvers":[{"kind":"operator"}]})), Ok(()));
        assert_eq!(
            check(&json!({"approvers":[{"kind":"operator"}],"notify":["orchestrator@node"]})),
            Ok(())
        );
        assert_eq!(
            check(
                &json!({"approvers":[{"kind":"operator"},{"kind":"agent","principal":"team_a@node"}]})
            ),
            Ok(())
        );
        let mut owner_trust_cfg = serde_json::to_value(minimal(root.path())).unwrap();
        owner_trust_cfg["owner_trust"] = json!(true);
        owner_trust_cfg["control"]["approval"] =
            json!({"approvers":[{"kind":"operator"},{"kind":"agent","principal":"team_a@node"}]});
        std::fs::write(&file, serde_json::to_vec(&owner_trust_cfg).unwrap()).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            RuntimeConfig::read(&file).map(drop),
            Err(ErrorCode::InvalidConfiguration)
        );
        assert_eq!(
            ApprovalPolicy {
                approvers: vec![
                    crate::approval::ApproverSelector::Operator {},
                    crate::approval::ApproverSelector::Agent {
                        principal: "team_a@node".into()
                    }
                ],
                notify: vec![],
            }
            .refusal_with_bridge(false),
            Some("agent_approver_unavailable")
        );

        let refused = [
            (json!({"approvers":[]}), Some("empty_approvers")),
            (
                json!({"approvers":[{"kind":"operator"},{"kind":"operator"}]}),
                Some("duplicate_approver"),
            ),
            (
                json!({"approvers":[{"kind":"agent","principal":"*"}]}),
                Some("wildcard_approver"),
            ),
            (
                json!({"approvers":[{"kind":"operator"},{"kind":"agent","principal":"owner"}]}),
                Some("owner_is_never_an_agent_approver"),
            ),
            (
                json!({"approvers":[{"kind":"user","user":"vic","node":"cortex"}]}),
                Some("remote_user_unavailable"),
            ),
            (
                json!({"approvers":[{"kind":"operator"}],"notify":["a@node","a@node"]}),
                Some("invalid_notify_address"),
            ),
            // Refused at parse: an unknown kind, a bare wildcard, remote-user fields elsewhere.
            (json!({"approvers":[{"kind":"group"}]}), None),
            (json!({"approvers":["*"]}), None),
            (
                json!({"approvers":[{"kind":"operator","user":"vic"}]}),
                None,
            ),
            (
                json!({"approvers":[{"kind":"operator"}],"user":"vic"}),
                None,
            ),
        ];
        for (approval, reason) in refused {
            assert_eq!(
                check(&approval),
                Err(ErrorCode::InvalidConfiguration),
                "{approval}"
            );
            let parsed = serde_json::from_value::<ApprovalPolicy>(approval.clone()).ok();
            assert_eq!(
                parsed.and_then(|p| p.refusal_with_bridge(false)),
                reason,
                "{approval}"
            );
        }
    }

    #[test]
    fn safe_agy_acp_profile_refuses_dangerously_skip_permissions() {
        let root = tempfile::tempdir().unwrap();
        let mut config = minimal(root.path());
        config.programs[0].pin_id = "agy-acp-v1".into();
        config.programs[0].arguments = vec!["acp".into(), "--dangerously-skip-permissions".into()];
        config.programs[0].native_mode = "default".into();
        config.programs[0].model = crate::protocol::Model {
            provider: "google".into(),
            name: "gemini-4-neon-high".into(),
        };
        config.programs[0].native_model_id = "gemini-4-neon-high".into();
        let mut default_team: crate::control::DispatchTemplate = serde_json::from_value(serde_json::json!({
            "team_id": "agy-safe",
            "profile_id": "agy-safe-profile",
            "lifecycle_verbs": ["stop", "status", "result"],
            "resolved": {
                "harness": "agy",
                "model": {"provider": "google", "name": "gemini-4-neon-high"},
                "environment": {
                    "id": "agy-safe",
                    "executor": "local",
                    "host": "local",
                    "project": "repo",
                    "profile": "agy-safe-profile",
                    "backend": "headless"
                },
                "profile": {
                    "mode": "safe",
                    "owner_selection_required": false,
                    "protections": {
                        "hard_denials": {"state": "unknown", "reason": "unproven"},
                        "approval_checkpoints": {"state": "unknown", "reason": "unproven"}
                    }
                },
                "qualification": {
                    "pin_id": "agy-acp-v1",
                    "adapter_version": "1.5.10",
                    "runtime_version": "1.5.10",
                    "protocol_version": 1,
                    "profile": "safe",
                    "native_mode": "default",
                    "review_mode": "approval_channel_only",
                    "protocol_schema": "1",
                    "model": {"provider": "google", "name": "gemini-4-neon-high"},
                    "effective_config_digest": "sha256:test"
                },
                "workspace": {
                    "repo_identity": "repo",
                    "destination_selector": "dest",
                    "base_revision": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "context_refs": []
                },
                "required_capabilities": [],
                "budget": {"worker_slots": 1, "reviewer_slots": 0, "max_wall_ms": 60000, "max_content_bytes": 65536, "max_prompt_turns": 1}
            }
        }))
        .unwrap();
        let ws_path = root.path().join("ws");
        std::fs::create_dir_all(&ws_path).unwrap();
        config.workspaces.push(WorkspaceConfig {
            repo_id: "repo".into(),
            destination_selector: "dest".into(),
            repository: ws_path.clone(),
            approved_root: ws_path,
            base_revision: "a".repeat(40),
        });
        config.control.profiles = serde_json::from_value(serde_json::json!([
            {
                "id": "agy-safe-profile",
                "revision": "1",
                "project": "repo",
                "harness": "agy",
                "environment": "agy-safe",
                "mode": "safe",
                "enabled": true,
                "owner_selected": false
            },
            {
                "id": "agy-unsafe-profile",
                "revision": "1",
                "project": "repo",
                "harness": "agy",
                "environment": "agy-safe",
                "mode": "unsafe",
                "enabled": true,
                "owner_selected": true
            }
        ]))
        .unwrap();
        config.control.defaults = vec![default_team.clone()];
        for flag in [
            "--dangerously-skip-permissions",
            "-dangerously-skip-permissions",
            "--dangerously-skip-permissions=true",
            "-dangerously-skip-permissions=true",
        ] {
            config.programs[0].arguments = vec!["acp".into(), flag.into()];
            let err = config.validate_detailed().unwrap_err();
            assert!(
                err.contains("needs an owner-selected unsafe profile to skip agy permissions"),
                "flag {flag} got: {err}"
            );
            assert_eq!(
                config.validate(),
                Err(ErrorCode::InvalidConfiguration),
                "flag {flag}"
            );
        }

        // Removing --dangerously-skip-permissions from the SAFE profile validates cleanly.
        config.programs[0].arguments = vec!["acp".into()];
        assert_eq!(config.validate_detailed(), Ok(()));
        assert_eq!(config.validate(), Ok(()));

        // An UNSAFE profile may pass --dangerously-skip-permissions.
        default_team.profile_id = "agy-unsafe-profile".into();
        default_team.resolved.environment.profile = "agy-unsafe-profile".into();
        default_team.resolved.profile.mode = crate::capability::TrustProfile::Unsafe;
        default_team.resolved.profile.owner_selection_required = true;
        default_team.resolved.qualification.profile = crate::capability::TrustProfile::Unsafe;
        config.owner_trust = true;
        config.programs[0].arguments = vec!["acp".into(), "--dangerously-skip-permissions".into()];
        config.control.defaults = vec![default_team];
        assert_eq!(config.validate_detailed(), Ok(()));
    }

    #[test]
    fn check_config_refuses_explicit_settings_combined_with_beads_dir_in_worktree() {
        let root = tempfile::tempdir().unwrap();
        let mut config = minimal(root.path());
        let ws_path = root.path().join("ws");
        std::fs::create_dir_all(&ws_path).unwrap();
        config.workspaces.push(WorkspaceConfig {
            repo_id: "repo".into(),
            destination_selector: "dest".into(),
            repository: ws_path.clone(),
            approved_root: ws_path,
            base_revision: "a".repeat(40),
        });
        config.control.profiles = serde_json::from_value(serde_json::json!([
            {
                "id": "claude-beads-profile",
                "revision": "1",
                "project": "repo",
                "harness": "claude",
                "environment": "claude-tmux",
                "mode": "safe",
                "enabled": true,
                "owner_selected": false,
                "claude_settings_env": { "beads_dir_in_worktree": true }
            }
        ]))
        .unwrap();
        let default_team: crate::control::DispatchTemplate = serde_json::from_value(serde_json::json!({
            "team_id": "claude-team",
            "profile_id": "claude-beads-profile",
            "lifecycle_verbs": ["stop", "status", "result"],
            "resolved": {
                "harness": "claude",
                "model": config.programs[0].model,
                "environment": {
                    "id": "claude-tmux",
                    "executor": "local",
                    "host": "local",
                    "project": "repo",
                    "profile": "claude-beads-profile",
                    "backend": { "multiplexer": { "adapter": "tmux" } }
                },
                "profile": {
                    "mode": "safe",
                    "owner_selection_required": false,
                    "protections": {
                        "hard_denials": {"state": "unknown", "reason": "unproven"},
                        "approval_checkpoints": {"state": "unknown", "reason": "unproven"}
                    }
                },
                "qualification": {
                    "pin_id": config.programs[0].pin_id,
                    "adapter_version": "0.108.0",
                    "runtime_version": "2.1.327",
                    "protocol_version": 1,
                    "profile": "safe",
                    "native_mode": config.programs[0].native_mode,
                    "review_mode": "approval_channel_only",
                    "protocol_schema": "1",
                    "model": config.programs[0].model,
                    "effective_config_digest": "sha256:test"
                },
                "workspace": {
                    "repo_identity": "repo",
                    "destination_selector": "dest",
                    "base_revision": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "context_refs": []
                },
                "required_capabilities": [],
                "budget": {"worker_slots": 1, "reviewer_slots": 0, "max_wall_ms": 60000, "max_content_bytes": 65536, "max_prompt_turns": 1}
            }
        }))
        .unwrap();
        config.control.defaults = vec![default_team];
        config.multiplexers = vec![MultiplexerConfig {
            adapter: crate::protocol::MultiplexerKind::Tmux,
            observe_pane: false,
            executable: config.programs[0].adapter.clone(),
            socket: None,
            session: None,
            workspace: None,
            session_prefix: "xmsg".into(),
            systemd_run: None,
        }];
        config.programs[0].terminal = Some(TerminalProgram {
            arguments: vec!["--settings".into(), "explicit.json".into()],
            quit_keys: vec![],
            starter: false,
            agy_xmsg_mcp_allow: false,
        });
        let err = config.validate_detailed().unwrap_err();
        assert!(err.contains("beads_dir_in_worktree"), "got: {err}");
        assert_eq!(config.validate(), Err(ErrorCode::InvalidConfiguration));

        // F1: unsafe + bypass terminal launch also needs skipDangerousModePermissionPrompt,
        // so check-config must refuse combining it with beads_dir_in_worktree.
        config.owner_trust = true;
        config.control.profiles[0].mode = crate::capability::TrustProfile::Unsafe;
        config.control.profiles[0].owner_selected = true;
        config.control.defaults[0].resolved.profile.mode = crate::capability::TrustProfile::Unsafe;
        config.control.defaults[0]
            .resolved
            .profile
            .owner_selection_required = true;
        config.control.defaults[0].resolved.qualification.profile =
            crate::capability::TrustProfile::Unsafe;
        config.programs[0].terminal = Some(TerminalProgram {
            arguments: vec!["--permission-mode".into(), "bypassPermissions".into()],
            quit_keys: vec![],
            starter: false,
            agy_xmsg_mcp_allow: false,
        });
        let err_unsafe = config.validate_detailed().unwrap_err();
        assert!(
            err_unsafe.contains("beads_dir_in_worktree"),
            "got: {err_unsafe}"
        );
        assert_eq!(config.validate(), Err(ErrorCode::InvalidConfiguration));
    }

    fn auto_without_bypass_config(root: &Path) -> RuntimeConfig {
        let mut config = minimal(root);
        let ws_path = root.join("ws");
        std::fs::create_dir_all(&ws_path).unwrap();
        config.workspaces.push(WorkspaceConfig {
            repo_id: "repo".into(),
            destination_selector: "dest".into(),
            repository: ws_path.clone(),
            approved_root: ws_path,
            base_revision: "a".repeat(40),
        });
        config.owner_trust = true;
        config.programs[0].native_mode = "auto".into();
        config.control.profiles = serde_json::from_value(serde_json::json!([{
            "id": "claude-writer",
            "revision": "1",
            "project": "repo",
            "harness": "claude",
            "environment": "claude-headless",
            "mode": "unsafe",
            "enabled": true,
            "owner_selected": true,
            "claude_auto_without_bypass": true
        }]))
        .unwrap();
        config.control.defaults = vec![serde_json::from_value(serde_json::json!({
            "team_id": "writers",
            "profile_id": "claude-writer",
            "lifecycle_verbs": ["stop", "status", "result"],
            "resolved": {
                "harness": "claude",
                "model": config.programs[0].model,
                "environment": {
                    "id": "claude-headless",
                    "executor": "local",
                    "host": "local",
                    "project": "repo",
                    "profile": "claude-writer",
                    "backend": "headless"
                },
                "profile": {
                    "mode": "unsafe",
                    "owner_selection_required": true,
                    "protections": {
                        "hard_denials": {"state": "unknown", "reason": "unproven"},
                        "approval_checkpoints": {"state": "unknown", "reason": "unproven"}
                    }
                },
                "qualification": {
                    "pin_id": config.programs[0].pin_id,
                    "adapter_version": "0.108.0",
                    "runtime_version": "2.1.327",
                    "protocol_version": 1,
                    "profile": "unsafe",
                    "native_mode": "auto",
                    "review_mode": "approval_channel_only",
                    "protocol_schema": "1",
                    "model": config.programs[0].model,
                    "effective_config_digest": "sha256:test"
                },
                "workspace": {
                    "repo_identity": "repo",
                    "destination_selector": "dest",
                    "base_revision": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "context_refs": []
                },
                "required_capabilities": [],
                "budget": {"worker_slots": 1, "reviewer_slots": 0, "max_wall_ms": 60000, "max_content_bytes": 65536, "max_prompt_turns": 1}
            }
        }))
        .unwrap()];
        config
    }

    #[test]
    fn check_config_admits_claude_auto_without_bypass_only_on_an_unsafe_claude_acp_auto_profile() {
        let root = tempfile::tempdir().unwrap();
        let accepted = auto_without_bypass_config(root.path());
        assert_eq!(accepted.validate_detailed(), Ok(()));
        let refused = |config: &RuntimeConfig, case: &str| {
            let err = config.validate_detailed().unwrap_err();
            assert!(err.contains("claude_auto_without_bypass"), "{case}: {err}");
            assert_eq!(
                config.validate(),
                Err(ErrorCode::InvalidConfiguration),
                "{case}"
            );
        };

        let mut safe = accepted.clone();
        safe.control.profiles[0].mode = crate::capability::TrustProfile::Safe;
        safe.control.profiles[0].owner_selected = false;
        let d = &mut safe.control.defaults[0].resolved;
        d.profile.mode = crate::capability::TrustProfile::Safe;
        d.profile.owner_selection_required = false;
        d.qualification.profile = crate::capability::TrustProfile::Safe;
        refused(&safe, "safe");

        let mut non_auto = accepted.clone();
        non_auto.programs[0].native_mode = "acceptEdits".into();
        non_auto.control.defaults[0]
            .resolved
            .qualification
            .native_mode = "acceptEdits".into();
        refused(&non_auto, "non-auto");

        let mut codex = accepted.clone();
        codex.control.profiles[0].harness = crate::protocol::Harness::Codex;
        refused(&codex, "non-claude");

        let mut terminal = accepted.clone();
        terminal.control.defaults[0].resolved.environment.backend =
            crate::protocol::EnvironmentBackend::Multiplexer {
                adapter: crate::protocol::MultiplexerKind::Tmux,
            };
        terminal.multiplexers = vec![MultiplexerConfig {
            adapter: crate::protocol::MultiplexerKind::Tmux,
            observe_pane: false,
            executable: terminal.programs[0].adapter.clone(),
            socket: None,
            session: None,
            workspace: None,
            session_prefix: "xmsg".into(),
            systemd_run: None,
        }];
        terminal.programs[0].terminal = Some(TerminalProgram {
            arguments: vec![],
            quit_keys: vec![],
            starter: false,
            agy_xmsg_mcp_allow: false,
        });
        refused(&terminal, "non-acp");

        for flag in [
            "--dangerously-skip-permissions",
            "--allow-dangerously-skip-permissions",
            "--permission-mode=bypassPermissions",
        ] {
            let mut flagged = accepted.clone();
            flagged.programs[0].arguments = vec![flag.into()];
            refused(&flagged, flag);
        }

        // Off by default, and an unset option serializes no field.
        let mut off = accepted.clone();
        off.control.profiles[0].claude_auto_without_bypass = false;
        off.programs[0].native_mode = "bypassPermissions".into();
        off.control.defaults[0].resolved.qualification.native_mode = "bypassPermissions".into();
        assert_eq!(off.validate_detailed(), Ok(()));
        assert!(serde_json::to_value(&off.control.profiles[0])
            .unwrap()
            .get("claude_auto_without_bypass")
            .is_none());
    }

    // The admin ReplacePolicy path validates only the owner policy, so the terminal refusal
    // must hold there and not only in the file's check-config.
    #[test]
    fn owner_policy_layer_refuses_claude_auto_without_bypass_on_a_terminal_template() {
        let root = tempfile::tempdir().unwrap();
        let mut config = auto_without_bypass_config(root.path());
        assert_eq!(config.control.validate(), Ok(()));
        config.control.defaults[0].resolved.environment.backend =
            crate::protocol::EnvironmentBackend::Multiplexer {
                adapter: crate::protocol::MultiplexerKind::Tmux,
            };
        assert_eq!(
            config.control.validate(),
            Err(ErrorCode::InvalidConfiguration)
        );
        let err = config.control.validate_config(false).unwrap_err();
        assert!(err.contains("claude_auto_without_bypass"), "{err}");
        config.control.profiles[0].claude_auto_without_bypass = false;
        assert_eq!(config.control.validate(), Ok(()));
    }

    #[test]
    fn claude_session_mcp_default_off_and_config_refusals() {
        let root = tempfile::tempdir().unwrap();
        let mut config = minimal(root.path());
        let ws_path = root.path().join("ws");
        std::fs::create_dir_all(&ws_path).unwrap();
        config.workspaces.push(WorkspaceConfig {
            repo_id: "repo".into(),
            destination_selector: "dest".into(),
            repository: ws_path.clone(),
            approved_root: ws_path,
            base_revision: "a".repeat(40),
        });
        config.control.profiles = serde_json::from_value(serde_json::json!([
            {
                "id": "claude-profile",
                "revision": "1",
                "project": "repo",
                "harness": "claude",
                "environment": "claude-safe",
                "mode": "safe",
                "enabled": true,
                "owner_selected": false
            }
        ]))
        .unwrap();
        let profile_json = serde_json::to_value(&config.control.profiles[0]).unwrap();
        assert!(!config.control.profiles[0].claude_session_mcp);
        assert!(profile_json.get("claude_session_mcp").is_none());

        // Enabling claude_session_mcp without a bus is refused.
        config.control.profiles[0].claude_session_mcp = true;
        let err = config.validate_detailed().unwrap_err();
        assert!(err.contains("requires a configured bus"), "got: {err}");

        // Enabling claude_session_mcp with bus but without bus.xmsg_executable is refused.
        config.bus = Some(crate::content::BusConfig {
            node: "fixture".into(),
            register_socket: root.path().join("register.sock"),
            agent_socket: root.path().join("agent.sock"),
            auto_input: false,
            xmsg_executable: None,
            list_socket: None,
        });
        let err = config.validate_detailed().unwrap_err();
        assert!(err.contains("bus.xmsg_executable"), "got: {err}");

        // Pinning bus.xmsg_executable validates cleanly, and check_multiplexers verifies it.
        let fake_xmsg = root.path().join("xmsg");
        std::fs::write(&fake_xmsg, b"#!/bin/sh\nexit 0\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake_xmsg, std::fs::Permissions::from_mode(0o755)).unwrap();
        let digest = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(std::fs::read(&fake_xmsg).unwrap()))
        };
        config.bus.as_mut().unwrap().xmsg_executable = Some(PinnedExecutable {
            path: fake_xmsg.clone(),
            sha256: digest,
        });
        assert_eq!(config.validate_detailed(), Ok(()));
        assert_eq!(config.check_multiplexers(), Ok(()));

        // Corrupting the pinned xmsg_executable is caught by check-config.
        std::fs::write(&fake_xmsg, b"#!/bin/sh\nexit 1\n").unwrap();
        let err = config.check_multiplexers().unwrap_err();
        assert!(err.contains("bus.xmsg_executable"), "got: {err}");

        // Non-Claude profiles refuse claude_session_mcp.
        config.control.profiles[0].harness = crate::protocol::Harness::Codex;
        let err = config.control.validate_config(true).unwrap_err();
        assert!(err.contains("claude_session_mcp"), "got: {err}");

        // Non-headless (multiplexer) profiles refuse claude_session_mcp.
        config.control.profiles[0].harness = crate::protocol::Harness::Claude;
        config.control.defaults = serde_json::from_value(serde_json::json!([
            {
                "team_id": "team-mux",
                "profile_id": "claude-profile",
                "resolved": {
                    "harness": "claude",
                    "model": { "provider": "anthropic", "name": "claude-sonnet" },
                    "environment": {
                        "id": "claude-safe",
                        "executor": "local",
                        "host": "localhost",
                        "backend": { "multiplexer": { "adapter": "tmux" } },
                        "project": "repo",
                        "profile": "claude-profile"
                    },
                    "profile": {
                        "mode": "safe",
                        "owner_selection_required": false,
                        "protections": {
                            "hard_denials": { "state": "unknown", "reason": "fixture" },
                            "approval_checkpoints": { "state": "unknown", "reason": "fixture" }
                        }
                    },
                    "qualification": {
                        "pin_id": config.programs[0].pin_id,
                        "adapter_version": "1",
                        "runtime_version": "1",
                        "protocol_version": 1,
                        "profile": "safe",
                        "native_mode": "default",
                        "review_mode": "approval_channel_only",
                        "protocol_schema": "acp-v1",
                        "model": { "provider": "anthropic", "name": "claude-sonnet" },
                        "effective_config_digest": "a".repeat(64)
                    },
                    "workspace": {
                        "repo_identity": "repo",
                        "base_revision": "a".repeat(40),
                        "destination_selector": "dest",
                        "context_refs": []
                    },
                    "required_capabilities": [],
                    "budget": {
                        "worker_slots": 1,
                        "reviewer_slots": 0,
                        "max_wall_ms": 60000,
                        "max_content_bytes": 65536,
                        "max_prompt_turns": 4
                    }
                },
                "lifecycle_verbs": ["send"]
            }
        ]))
        .unwrap();
        let err = config.claude_session_mcp_refusal().unwrap();
        assert!(
            err.contains("only supported for headless claude ACP profiles"),
            "got: {err}"
        );

        // XMSG_EXECUTOR_LAUNCH remains refused in launch_environment.pass_env.
        config.launch_environment.pass_env = vec!["XMSG_EXECUTOR_LAUNCH".into()];
        assert!(config.launch_environment.validate_config().is_err());
    }

    #[test]
    fn program_native_mode_is_validated_against_adapter_at_config_load() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = minimal(dir.path());
        config.programs[0].pin_id = "codex-acp-v1".into();
        config.programs[0].native_mode = "agent".into();
        assert_eq!(
            config.program_mode_refusal().as_deref(),
            Some("programs[0].native_mode: native_mode 'agent' is not supported by codex-acp-v1; allowed: read-only, workspace-write")
        );
        assert_eq!(config.validate(), Err(ErrorCode::InvalidConfiguration));

        config.programs[0].native_mode = "workspace-write".into();
        assert_eq!(config.program_mode_refusal(), None);
        assert!(config.validate().is_ok());
    }

    #[test]
    fn every_adapter_allowed_approval_mode_passes_config_validation() {
        let dir = tempfile::tempdir().unwrap();
        let pins = builtin_pins().unwrap();
        for pin in &pins.pins {
            let adapter = crate::acp::Adapter::for_pin(&pin.pin).unwrap();
            let allowed = crate::acp::allowed_approval_modes(&pin.pin.harness);
            assert!(!allowed.is_empty(), "empty modes for {}", pin.pin.id);
            for &mode in allowed {
                assert!(
                    adapter.approval_mode(mode),
                    "adapter {} rejected allowed mode {mode}",
                    pin.pin.id
                );
                let mut config = minimal(dir.path());
                config.programs[0].pin_id = pin.pin.id.clone();
                config.programs[0].native_mode = mode.into();
                assert_eq!(
                    config.program_mode_refusal(),
                    None,
                    "pin {} mode {mode} refused at config load",
                    pin.pin.id
                );
                if pin.pin.harness != crate::protocol::Harness::Demo {
                    assert!(
                        config.validate().is_ok(),
                        "pin {} mode {mode} failed validate(): {:?}",
                        pin.pin.id,
                        config.validate_detailed()
                    );
                }
            }
        }
    }

    #[test]
    fn deployed_owner_unsafe_configs_validate_and_pass_runtime_approval_mode() {
        let dir = tempfile::tempdir().unwrap();
        let pins = builtin_pins().unwrap();

        let make_default = |team_id: &str,
                            pin_id: &str,
                            harness: &str,
                            backend: serde_json::Value,
                            profile_mode: &str,
                            native_mode: &str| {
            serde_json::json!({
                "team_id": team_id,
                "profile_id": format!("{team_id}-prof"),
                "resolved": {
                    "harness": harness,
                    "model": { "provider": "fixture", "name": "model" },
                    "environment": {
                        "id": "env",
                        "executor": "local",
                        "host": "localhost",
                        "backend": backend,
                        "project": "repo",
                        "profile": format!("{team_id}-prof")
                    },
                    "profile": {
                        "mode": profile_mode,
                        "owner_selection_required": false,
                        "protections": {
                            "hard_denials": { "state": "unknown", "reason": "fixture" },
                            "approval_checkpoints": { "state": "unknown", "reason": "fixture" }
                        }
                    },
                    "qualification": {
                        "pin_id": pin_id,
                        "adapter_version": "1",
                        "runtime_version": "1",
                        "protocol_version": 1,
                        "profile": profile_mode,
                        "native_mode": native_mode,
                        "review_mode": "approval_channel_only",
                        "protocol_schema": "acp-v1",
                        "model": { "provider": "fixture", "name": "model" },
                        "effective_config_digest": "a".repeat(64)
                    },
                    "workspace": {
                        "repo_identity": "repo",
                        "base_revision": "a".repeat(40),
                        "destination_selector": "dest",
                        "context_refs": []
                    },
                    "required_capabilities": [],
                    "budget": {
                        "worker_slots": 1,
                        "reviewer_slots": 0,
                        "max_wall_ms": 60000,
                        "max_content_bytes": 65536,
                        "max_prompt_turns": 1
                    }
                },
                "lifecycle_verbs": ["send"]
            })
        };

        // cortex / blade shape: owner_trust=true, codex-acp-v1 native_mode="agent-full-access"
        // with headless Unsafe owner default (+ multiplexer Safe default).
        let mut cortex = minimal(dir.path());
        cortex.owner_trust = true;
        cortex.programs[0].pin_id = "codex-acp-v1".into();
        cortex.programs[0].native_mode = "agent-full-access".into();
        cortex.control.defaults = serde_json::from_value(serde_json::json!([
            make_default(
                "owner",
                "codex-acp-v1",
                "codex",
                serde_json::json!("headless"),
                "unsafe",
                "agent-full-access"
            ),
            make_default(
                "codex-tmux",
                "codex-acp-v1",
                "codex",
                serde_json::json!({ "multiplexer": { "adapter": "tmux" } }),
                "safe",
                "agent"
            ),
        ]))
        .unwrap();
        assert_eq!(cortex.program_mode_refusal(), None);
        let codex_pin = pins
            .pins
            .iter()
            .find(|p| p.pin.id == "codex-acp-v1")
            .unwrap();
        let codex_adapter = crate::runtime_process::launch_adapter(
            &codex_pin.pin,
            &cortex,
            &cortex.control.defaults[0].resolved,
            &cortex.programs[0],
        )
        .unwrap();
        assert!(codex_adapter.approval_mode("agent-full-access"));

        // bitstream shape: owner_trust=true, claude-acp-v1 native_mode="auto"
        // with headless Unsafe owner default.
        let mut bitstream = minimal(dir.path());
        bitstream.owner_trust = true;
        bitstream.programs[0].pin_id = "claude-acp-v1".into();
        bitstream.programs[0].native_mode = "auto".into();
        bitstream.control.defaults = serde_json::from_value(serde_json::json!([make_default(
            "owner",
            "claude-acp-v1",
            "claude",
            serde_json::json!("headless"),
            "unsafe",
            "auto"
        )]))
        .unwrap();
        assert_eq!(bitstream.program_mode_refusal(), None);
        let claude_pin = pins
            .pins
            .iter()
            .find(|p| p.pin.id == "claude-acp-v1")
            .unwrap();
        let claude_adapter = crate::runtime_process::launch_adapter(
            &claude_pin.pin,
            &bitstream,
            &bitstream.control.defaults[0].resolved,
            &bitstream.programs[0],
        )
        .unwrap();
        assert!(claude_adapter.approval_mode("auto"));
    }
}
