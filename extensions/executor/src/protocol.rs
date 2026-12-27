use serde::{de::Error as _, Deserialize, Deserializer, Serialize, Serializer};

pub const CONTROL_VERSION: u16 = 1;
pub const MAX_TEXT_BYTES: usize = 256 * 1024;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ContractError {
    #[error("unsupported control version {0}")]
    Version(u16),
    #[error("invalid {0}")]
    Invalid(&'static str),
    #[error("verb and target do not match")]
    Target,
    #[error("receipt layers contradict each other")]
    Receipt,
}

pub(crate) fn token(value: &str, field: &'static str) -> Result<(), ContractError> {
    if value.is_empty() || value.len() > 128 || value.chars().any(char::is_control) {
        return Err(ContractError::Invalid(field));
    }
    Ok(())
}

fn text(value: &str) -> Result<(), ContractError> {
    if value.is_empty() || value.len() > MAX_TEXT_BYTES {
        return Err(ContractError::Invalid("text"));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Harness {
    Claude,
    Codex,
    Agy,
    Demo,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Model {
    pub provider: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum EnvironmentBackend {
    Headless,
    /// The harness's own interactive TUI in a named multiplexer session the owner can attach to.
    Multiplexer {
        adapter: MultiplexerKind,
    },
}

impl EnvironmentBackend {
    pub(crate) fn multiplexer_kind(&self) -> Option<MultiplexerKind> {
        match self {
            Self::Headless => None,
            Self::Multiplexer { adapter } => Some(*adapter),
        }
    }
}

/// The terminal multiplexers an environment can name. Only tmux has an adapter; the others are
/// refused by `check-config` until theirs exists.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum MultiplexerKind {
    Tmux,
    Zellij,
    Herdr,
}

impl MultiplexerKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Tmux => "tmux",
            Self::Zellij => "zellij",
            Self::Herdr => "herdr",
        }
    }
}

/// Where a multiplexer session runs and how the owner attaches to it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TerminalAttach {
    pub kind: MultiplexerKind,
    pub session: String,
    pub pane: String,
    pub pid: u32,
    /// Absent for the multiplexer's default server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket: Option<std::path::PathBuf>,
    pub command: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentDescriptor {
    pub id: String,
    pub executor: String,
    pub host: String,
    pub backend: EnvironmentBackend,
    pub project: String,
    pub profile: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Target {
    Team {
        team_id: String,
    },
    Session {
        session_id: String,
    },
    Execution {
        session_id: String,
        generation: u64,
    },
    Turn {
        session_id: String,
        generation: u64,
        turn_id: String,
    },
}

impl Target {
    fn validate(&self) -> Result<(), ContractError> {
        match self {
            Self::Team { team_id } => token(team_id, "team_id"),
            Self::Session { session_id } => token(session_id, "session_id"),
            Self::Execution {
                session_id,
                generation,
            } => {
                token(session_id, "session_id")?;
                if *generation == 0 {
                    return Err(ContractError::Invalid("generation"));
                }
                Ok(())
            }
            Self::Turn {
                session_id,
                generation,
                turn_id,
            } => {
                token(session_id, "session_id")?;
                token(turn_id, "turn_id")?;
                if *generation == 0 {
                    return Err(ContractError::Invalid("generation"));
                }
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DigestRef {
    pub reference: String,
    pub sha256: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceSpec {
    pub repo_identity: String,
    pub base_revision: String,
    pub destination_selector: String,
    pub context_refs: Vec<DigestRef>,
    pub patch_ref: Option<DigestRef>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ResourceBudget {
    pub worker_slots: u16,
    pub reviewer_slots: u16,
    pub max_wall_ms: u64,
    pub max_content_bytes: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_prompt_turns: Option<u32>,
}
impl ResourceBudget {
    pub(crate) fn valid_turn_cap(&self) -> bool {
        self.max_prompt_turns
            .is_none_or(|cap| (1..=16).contains(&cap))
    }

    pub(crate) fn exceeds_turn_cap(&self, approved: &Self) -> bool {
        approved.max_prompt_turns.is_some_and(|cap| {
            self.max_prompt_turns
                .is_none_or(|requested| requested > cap)
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct DispatchOptions {
    pub executor_selector: Option<String>,
    pub harness: Option<Harness>,
    pub model: Option<Model>,
    pub environment_selector: Option<String>,
    pub workspace: Option<WorkspaceSpec>,
    #[serde(default)]
    pub required_capabilities: Vec<crate::capability::Capability>,
    pub budget: Option<ResourceBudget>,
    /// A full commit in the configured repository; overrides the configured base for this dispatch.
    pub base_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_identity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_message: Option<String>,
    /// Executors without the replyable-brief contract reject this wire field.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub replyable_brief_required: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DispatchArgs {
    pub brief: String,
    #[serde(default)]
    pub requested: DispatchOptions,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PreferLive {
    pub expected_generation: u64,
    pub deadline: i64,
    pub next_turn_allowance: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SendArgs {
    pub text: String,
    pub prefer_live: Option<PreferLive>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SteerArgs {
    pub text: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct EmptyArgs {}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GracefulStopArgs {
    pub turn_wait_ms: Option<u64>,
    pub timeout_ms: Option<u64>,
}

impl GracefulStopArgs {
    pub fn turn_wait_ms(&self) -> u64 {
        self.turn_wait_ms.unwrap_or(120_000)
    }

    pub fn timeout_ms(&self) -> u64 {
        self.timeout_ms.unwrap_or(5_000)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
enum GracefulStopWire {
    Graceful {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        turn_wait_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
    },
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StopWire {
    Immediate(EmptyArgs),
    Graceful(GracefulStopWire),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ResumeKind {
    Reconnect,
    LoadStoredConversation,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ResumeArgs {
    pub kind: ResumeKind,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReadArgs {
    pub max_events: u16,
    pub max_text_bytes: u32,
}
/// A read-only page of one generation's journaled ACP events, rendered as live rows.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EventsArgs {
    pub after: u64,
    pub max_events: u16,
    pub max_text_bytes: u32,
}
pub const MAX_EVENTS_PAGE: u16 = 32;
pub const MAX_EVENTS_TEXT_BYTES: u32 = 64 * 1024;
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    AllowOnce,
    Deny,
    Escalate,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ApproveArgs {
    pub approval_id: String,
    pub operation_digest: String,
    pub policy_revision: String,
    pub expires_at: i64,
    pub option_id: String,
    pub decision: Decision,
}

/// Answers one parked typed choice: `answers` maps each picked select to its values.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ChooseArgs {
    pub choice_id: String,
    pub request_digest: String,
    pub policy_revision: String,
    pub expires_at: i64,
    pub answers: std::collections::BTreeMap<String, Vec<String>>,
}

/// Reads one parked typed choice's form from the live runtime; writes nothing.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ChoiceArgs {
    pub choice_id: String,
}

/// The `choice` read's reply: the live runtime's form for a pending choice, never stored.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ChoiceView {
    pub choice_id: String,
    pub expires_at: i64,
    pub message: String,
    pub selects: Vec<crate::acp::form::Select>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReplaceReason {
    ContextExhausted,
    Operator,
    /// Continue after an interrupt: the new generation's first prompt omits the brief.
    Interrupted,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReplaceArgs {
    pub reason: ReplaceReason,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Verb {
    Dispatch,
    Send,
    Steer,
    Interrupt,
    Resume,
    Stop,
    Compact,
    Replace,
    Status,
    Result,
    Approve,
    List,
    Events,
    Pane,
    Choose,
    Choice,
    VerifyHandoff,
    Lookup,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Dispatch(Box<DispatchArgs>),
    Send(SendArgs),
    Steer(SteerArgs),
    Interrupt(EmptyArgs),
    Resume(ResumeArgs),
    Stop(EmptyArgs),
    GracefulStop(GracefulStopArgs),
    Replace(ReplaceArgs),
    Status(ReadArgs),
    Result(ReadArgs),
    Approve(ApproveArgs),
    List(ListArgs),
    Events(EventsArgs),
    Choose(ChooseArgs),
    Choice(ChoiceArgs),
    VerifyHandoff(VerifyHandoffArgs),
    Lookup(LookupArgs),
}

impl Action {
    pub fn verb(&self) -> Verb {
        match self {
            Self::Dispatch(_) => Verb::Dispatch,
            Self::Send(_) => Verb::Send,
            Self::Steer(_) => Verb::Steer,
            Self::Interrupt(_) => Verb::Interrupt,
            Self::Resume(_) => Verb::Resume,
            Self::Stop(_) | Self::GracefulStop(_) => Verb::Stop,
            Self::Replace(_) => Verb::Replace,
            Self::Status(_) => Verb::Status,
            Self::Result(_) => Verb::Result,
            Self::Approve(_) => Verb::Approve,
            Self::List(_) => Verb::List,
            Self::Events(_) => Verb::Events,
            Self::Choose(_) => Verb::Choose,
            Self::Choice(_) => Verb::Choice,
            Self::VerifyHandoff(_) => Verb::VerifyHandoff,
            Self::Lookup(_) => Verb::Lookup,
        }
    }
    fn args(&self) -> Result<Box<serde_json::value::RawValue>, serde_json::Error> {
        match self {
            Self::Dispatch(a) => serde_json::value::to_raw_value(a),
            Self::Send(a) => serde_json::value::to_raw_value(a),
            Self::Steer(a) => serde_json::value::to_raw_value(a),
            Self::Interrupt(a) | Self::Stop(a) => serde_json::value::to_raw_value(a),
            Self::GracefulStop(a) => serde_json::value::to_raw_value(&GracefulStopWire::Graceful {
                turn_wait_ms: a.turn_wait_ms,
                timeout_ms: a.timeout_ms,
            }),
            Self::Resume(a) => serde_json::value::to_raw_value(a),
            Self::Replace(a) => serde_json::value::to_raw_value(a),
            Self::Status(a) | Self::Result(a) => serde_json::value::to_raw_value(a),
            Self::Approve(a) => serde_json::value::to_raw_value(a),
            Self::List(a) => serde_json::value::to_raw_value(a),
            Self::Events(a) => serde_json::value::to_raw_value(a),
            Self::Choose(a) => serde_json::value::to_raw_value(a),
            Self::Choice(a) => serde_json::value::to_raw_value(a),
            Self::VerifyHandoff(a) => serde_json::value::to_raw_value(a),
            Self::Lookup(a) => serde_json::value::to_raw_value(a),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LookupArgs {
    pub request_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spawn: Option<SpawnLookup>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SpawnLookup {
    pub team_id: String,
    pub brief: String,
    pub initial_message_id: String,
}

impl SpawnLookup {
    pub(crate) fn dispatch(&self, request_id: &str) -> ControlRequest {
        ControlRequest {
            version: 1,
            request_id: request_id.into(),
            target: Some(Target::Team {
                team_id: self.team_id.clone(),
            }),
            action: Action::Dispatch(Box::new(DispatchArgs {
                brief: self.brief.clone(),
                requested: DispatchOptions {
                    initial_message: Some(self.initial_message_id.clone()),
                    replyable_brief_required: true,
                    ..DispatchOptions::default()
                },
            })),
            deadline: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VerifyHandoffPhase {
    PreExit,
    AfterExit,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExecRef {
    pub session_id: String,
    pub generation: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VerifyHandoffArgs {
    pub handoff_id: String,
    pub predecessor: ExecRef,
    pub successor: ExecRef,
    pub expected_base: String,
    pub phase: VerifyHandoffPhase,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ListArgs {
    pub max_sessions: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlRequest {
    pub version: u16,
    pub request_id: String,
    pub target: Option<Target>,
    pub action: Action,
    pub deadline: Option<i64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRequest {
    version: u16,
    request_id: String,
    verb: Verb,
    target: Option<Target>,
    args: Box<serde_json::value::RawValue>,
    deadline: Option<i64>,
}

impl ControlRequest {
    pub fn dispatch(request_id: String, brief: String) -> Self {
        Self {
            version: CONTROL_VERSION,
            request_id,
            target: None,
            action: Action::Dispatch(Box::new(DispatchArgs {
                brief,
                requested: DispatchOptions::default(),
            })),
            deadline: None,
        }
    }
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.version != CONTROL_VERSION {
            return Err(ContractError::Version(self.version));
        }
        token(&self.request_id, "request_id")?;
        if let Some(t) = &self.target {
            t.validate()?;
        }
        if self.deadline.is_some_and(|d| d <= 0) {
            return Err(ContractError::Invalid("deadline"));
        }
        match &self.action {
            Action::Dispatch(a) => {
                text(&a.brief)?;
                if a.requested.replyable_brief_required && a.requested.initial_message.is_none() {
                    return Err(ContractError::Invalid("initial_message"));
                }
                if let Some(id) = &a.requested.initial_message {
                    let Some(hash) = id.strip_prefix("team-brief-") else {
                        return Err(ContractError::Invalid("initial_message"));
                    };
                    if hash.len() != 32 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(ContractError::Invalid("initial_message"));
                    }
                }
                if let Some(w) = &a.requested.workspace {
                    token(&w.repo_identity, "repo_identity")?;
                    token(&w.destination_selector, "destination_selector")?;
                    if !matches!(w.base_revision.len(), 40 | 64)
                        || !w.base_revision.bytes().all(|b| b.is_ascii_hexdigit())
                    {
                        return Err(ContractError::Invalid("base_revision"));
                    }
                    for r in w.context_refs.iter().chain(w.patch_ref.iter()) {
                        token(&r.reference, "context_ref")?;
                        if r.sha256.len() != 64 || !r.sha256.bytes().all(|b| b.is_ascii_hexdigit())
                        {
                            return Err(ContractError::Invalid("context_digest"));
                        }
                    }
                }
                // Lowercase only: the launch compares it byte for byte with `git rev-parse` output.
                if a.requested.base_revision.as_ref().is_some_and(|b| {
                    !matches!(b.len(), 40 | 64)
                        || !b
                            .bytes()
                            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
                }) {
                    return Err(ContractError::Invalid("base_revision"));
                }
                if a.requested
                    .template_identity
                    .as_ref()
                    .is_some_and(|identity| {
                        identity.len() != 64
                            || !identity
                                .bytes()
                                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    })
                {
                    return Err(ContractError::Invalid("template_identity"));
                }
                if let Some(b) = &a.requested.budget {
                    if b.worker_slots == 0
                        || b.max_wall_ms == 0
                        || b.max_content_bytes == 0
                        || !b.valid_turn_cap()
                    {
                        return Err(ContractError::Invalid("budget"));
                    }
                }
                if self
                    .target
                    .as_ref()
                    .is_some_and(|t| !matches!(t, Target::Team { .. }))
                {
                    return Err(ContractError::Target);
                }
            }
            Action::Send(a) => {
                text(&a.text)?;
                if !matches!(
                    self.target,
                    Some(Target::Session { .. } | Target::Execution { .. })
                ) {
                    return Err(ContractError::Target);
                }
                if let Some(live) = &a.prefer_live {
                    if let Some(Target::Execution { generation, .. }) = &self.target {
                        if *generation != live.expected_generation {
                            return Err(ContractError::Invalid("prefer_live_generation"));
                        }
                    }
                    if self.deadline.is_some_and(|d| live.deadline > d) {
                        return Err(ContractError::Invalid("prefer_live_deadline"));
                    }
                    if live.expected_generation == 0
                        || live.deadline <= 0
                        || live.next_turn_allowance == 0
                    {
                        return Err(ContractError::Invalid("prefer_live"));
                    }
                }
            }
            Action::Steer(a) => {
                text(&a.text)?;
                if !matches!(self.target, Some(Target::Turn { .. })) {
                    return Err(ContractError::Target);
                }
            }
            Action::Interrupt(_) | Action::Approve(_) | Action::Choose(_) => {
                if !matches!(self.target, Some(Target::Turn { .. })) {
                    return Err(ContractError::Target);
                }
            }
            Action::Resume(_) => {
                if !matches!(
                    self.target,
                    Some(Target::Session { .. } | Target::Execution { .. })
                ) {
                    return Err(ContractError::Target);
                }
            }
            Action::Stop(_) => {
                if !matches!(self.target, Some(Target::Execution { .. })) {
                    return Err(ContractError::Target);
                }
            }
            Action::GracefulStop(a) => {
                if !matches!(self.target, Some(Target::Execution { .. })) {
                    return Err(ContractError::Target);
                }
                if !(1..=3_600_000).contains(&a.turn_wait_ms()) {
                    return Err(ContractError::Invalid("turn_wait_ms"));
                }
                if !(1..=30_000).contains(&a.timeout_ms()) {
                    return Err(ContractError::Invalid("timeout_ms"));
                }
            }
            Action::Replace(a) => {
                if !matches!(self.target, Some(Target::Execution { .. })) {
                    return Err(ContractError::Target);
                }
                if let Some(note) = &a.note {
                    text(note)?;
                }
            }
            Action::Status(a) | Action::Result(a) => {
                if self.target.is_none() {
                    return Err(ContractError::Target);
                }
                if a.max_events == 0
                    || a.max_events > 1000
                    || a.max_text_bytes == 0
                    || a.max_text_bytes as usize > MAX_TEXT_BYTES
                {
                    return Err(ContractError::Invalid("read_limit"));
                }
            }
            Action::List(a) => {
                if self.target.is_some() {
                    return Err(ContractError::Target);
                }
                if !(1..=256).contains(&a.max_sessions) {
                    return Err(ContractError::Invalid("max_sessions"));
                }
            }
            Action::Events(a) => {
                if !matches!(self.target, Some(Target::Execution { .. })) {
                    return Err(ContractError::Target);
                }
                if !(1..=MAX_EVENTS_PAGE).contains(&a.max_events)
                    || !(1..=MAX_EVENTS_TEXT_BYTES).contains(&a.max_text_bytes)
                {
                    return Err(ContractError::Invalid("read_limit"));
                }
            }
            Action::VerifyHandoff(a) => {
                token(&a.handoff_id, "handoff_id")?;
                token(&a.predecessor.session_id, "session_id")?;
                token(&a.successor.session_id, "session_id")?;
                if a.predecessor.generation == 0 || a.successor.generation == 0 {
                    return Err(ContractError::Invalid("generation"));
                }
                if a.predecessor.session_id == a.successor.session_id {
                    return Err(ContractError::Invalid("predecessor"));
                }
                if a.expected_base.len() != 40
                    || !a
                        .expected_base
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    return Err(ContractError::Invalid("expected_base"));
                }
                if !matches!(
                    &self.target,
                    Some(Target::Execution {
                        session_id,
                        generation,
                    }) if session_id == &a.successor.session_id && *generation == a.successor.generation
                ) {
                    return Err(ContractError::Target);
                }
            }
            Action::Choice(a) => {
                if !matches!(self.target, Some(Target::Turn { .. })) {
                    return Err(ContractError::Target);
                }
                token(&a.choice_id, "choice_id")?;
            }
            Action::Lookup(a) => {
                if self.target.is_some() {
                    return Err(ContractError::Target);
                }
                token(&a.request_id, "request_id")?;
                if let Some(spawn) = &a.spawn {
                    spawn.dispatch(&a.request_id).validate()?;
                }
            }
        }
        if let Action::Choose(a) = &self.action {
            token(&a.choice_id, "choice_id")?;
            token(&a.request_digest, "request_digest")?;
            token(&a.policy_revision, "policy_revision")?;
            if a.expires_at <= 0
                || a.answers.is_empty()
                || a.answers.len() > crate::acp::form::MAX_FORM_SELECTS
                || a.answers.iter().any(|(name, values)| {
                    token(name, "answers").is_err()
                        || values.is_empty()
                        || values.len() > crate::acp::form::MAX_SELECT_OPTIONS
                        || values.iter().any(|value| {
                            value.is_empty() || value.len() > 4096 || value.contains('\0')
                        })
                })
            {
                return Err(ContractError::Invalid("answers"));
            }
        }
        if let Action::Approve(a) = &self.action {
            token(&a.approval_id, "approval_id")?;
            token(&a.operation_digest, "operation_digest")?;
            token(&a.policy_revision, "policy_revision")?;
            token(&a.option_id, "option_id")?;
            if a.expires_at <= 0 {
                return Err(ContractError::Invalid("expires_at"));
            }
        }
        Ok(())
    }
}

impl Serialize for ControlRequest {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.validate().map_err(serde::ser::Error::custom)?;
        RawRequest {
            version: self.version,
            request_id: self.request_id.clone(),
            verb: self.action.verb(),
            target: self.target.clone(),
            args: self.action.args().map_err(serde::ser::Error::custom)?,
            deadline: self.deadline,
        }
        .serialize(s)
    }
}
impl<'de> Deserialize<'de> for ControlRequest {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let r = RawRequest::deserialize(d)?;
        let action = match r.verb {
            Verb::Compact => {
                return Err(D::Error::custom(
                    "compact requires reviewed session controls",
                ))
            }
            Verb::Dispatch => {
                Action::Dispatch(serde_json::from_str(r.args.get()).map_err(D::Error::custom)?)
            }
            Verb::Send => {
                Action::Send(serde_json::from_str(r.args.get()).map_err(D::Error::custom)?)
            }
            Verb::Steer => {
                Action::Steer(serde_json::from_str(r.args.get()).map_err(D::Error::custom)?)
            }
            Verb::Interrupt => {
                Action::Interrupt(serde_json::from_str(r.args.get()).map_err(D::Error::custom)?)
            }
            Verb::Resume => {
                Action::Resume(serde_json::from_str(r.args.get()).map_err(D::Error::custom)?)
            }
            Verb::Stop => match serde_json::from_str(r.args.get()).map_err(D::Error::custom)? {
                StopWire::Immediate(args) => Action::Stop(args),
                StopWire::Graceful(GracefulStopWire::Graceful {
                    turn_wait_ms,
                    timeout_ms,
                }) => Action::GracefulStop(GracefulStopArgs {
                    turn_wait_ms,
                    timeout_ms,
                }),
            },
            Verb::Replace => {
                Action::Replace(serde_json::from_str(r.args.get()).map_err(D::Error::custom)?)
            }
            Verb::Status => {
                Action::Status(serde_json::from_str(r.args.get()).map_err(D::Error::custom)?)
            }
            Verb::Result => {
                Action::Result(serde_json::from_str(r.args.get()).map_err(D::Error::custom)?)
            }
            Verb::Approve => {
                Action::Approve(serde_json::from_str(r.args.get()).map_err(D::Error::custom)?)
            }
            Verb::List => {
                Action::List(serde_json::from_str(r.args.get()).map_err(D::Error::custom)?)
            }
            Verb::Events => {
                Action::Events(serde_json::from_str(r.args.get()).map_err(D::Error::custom)?)
            }
            Verb::Choose => {
                Action::Choose(serde_json::from_str(r.args.get()).map_err(D::Error::custom)?)
            }
            Verb::Choice => {
                Action::Choice(serde_json::from_str(r.args.get()).map_err(D::Error::custom)?)
            }
            Verb::VerifyHandoff => {
                Action::VerifyHandoff(serde_json::from_str(r.args.get()).map_err(D::Error::custom)?)
            }
            Verb::Lookup => {
                Action::Lookup(serde_json::from_str(r.args.get()).map_err(D::Error::custom)?)
            }
            Verb::Pane => return Err(D::Error::custom("pane requires a dedicated frame")),
        };
        let request = Self {
            version: r.version,
            request_id: r.request_id,
            target: r.target,
            action,
            deadline: r.deadline,
        };
        request.validate().map_err(D::Error::custom)?;
        Ok(request)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum Authorization {
    Unassessed,
    Allowed { policy_revision: String },
    Denied { code: String },
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum Admission {
    NotAdmitted,
    Durable {
        admission_id: String,
        generation: u64,
    },
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Submission {
    NotWritten,
    NotAttempted,
    Submitted,
    Unknown,
    NotSupported,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum ObservedEffect {
    NotObserved,
    Injected { turn_id: String },
    Interrupted { turn_id: String },
    Ended,
    Unknown { reason: String },
    NotSupported { reason: String },
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OperationReceipt {
    pub request_id: String,
    pub target: Option<Target>,
    pub authorization: Authorization,
    pub admission: Admission,
    pub submission: Submission,
    pub observed_effect: ObservedEffect,
}
impl OperationReceipt {
    pub fn validate(&self) -> Result<(), ContractError> {
        token(&self.request_id, "request_id")?;
        if let Some(t) = &self.target {
            t.validate()?;
        }
        if !matches!(self.authorization, Authorization::Allowed { .. })
            && (!matches!(self.admission, Admission::NotAdmitted)
                || self.submission != Submission::NotAttempted
                || self.observed_effect != ObservedEffect::NotObserved)
        {
            return Err(ContractError::Receipt);
        }
        if matches!(self.admission, Admission::NotAdmitted)
            && (self.submission != Submission::NotAttempted
                || self.observed_effect != ObservedEffect::NotObserved)
        {
            return Err(ContractError::Receipt);
        }
        if let Admission::Durable {
            admission_id,
            generation,
        } = &self.admission
        {
            token(admission_id, "admission_id")?;
            if *generation == 0 {
                return Err(ContractError::Invalid("generation"));
            }
        }
        if let (
            Some(Target::Execution { generation, .. } | Target::Turn { generation, .. }),
            Admission::Durable {
                generation: admitted,
                ..
            },
        ) = (&self.target, &self.admission)
        {
            if generation != admitted {
                return Err(ContractError::Receipt);
            }
        }
        match &self.observed_effect {
            ObservedEffect::Injected { turn_id } => {
                token(turn_id, "observed_turn_id")?;
                if self.submission != Submission::Submitted {
                    return Err(ContractError::Receipt);
                }
                match &self.target {
                    Some(Target::Turn {
                        turn_id: addressed, ..
                    }) if addressed == turn_id => {}
                    Some(Target::Session { .. } | Target::Execution { .. }) => {}
                    _ => return Err(ContractError::Receipt),
                }
            }
            ObservedEffect::Interrupted { turn_id }
                if !matches!(&self.target,Some(Target::Turn {turn_id:addressed,..}) if turn_id==addressed)
                    || self.submission != Submission::Submitted =>
            {
                return Err(ContractError::Receipt);
            }
            _ => {}
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ContentEnvelope {
    pub message_id: String,
    pub origin: xmsg::client::Origin,
    pub text: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Completed,
    Failed,
    Cancelled,
    Working,
    #[serde(alias = "needs_human")]
    AwaitingApproval,
    Unknown,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReplacementState {
    Admitted,
    Stopped,
    StopUnknown,
    RecordFailed,
    Recorded,
    Launched,
    LaunchFailed,
    LaunchUnknown,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StatusReplacement {
    pub from_generation: u64,
    pub to_generation: u64,
    pub state: ReplacementState,
    pub reason: ReplaceReason,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReplacementTask {
    /// Empty for an `interrupted` replacement, which keeps only the brief's digest.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub brief: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReplacementRecord {
    pub repo_identity: String,
    pub worktree: String,
    pub base_revision: String,
    pub result_revision: String,
    pub dirty: bool,
    pub task: ReplacementTask,
    pub last_result: Box<NormalizedResult>,
    pub last_stop_reason: Option<String>,
    pub reason: ReplaceReason,
    pub note: Option<String>,
    pub from_generation: u64,
    pub to_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior_generation: Option<u64>,
    pub recorded_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NormalizedResult {
    pub session_id: String,
    pub generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_profile: Option<crate::capability::TrustProfile>,
    pub turn_id: Option<String>,
    pub outcome: Outcome,
    pub summary: String,
    pub evidence_refs: Vec<String>,
    pub artifact_refs: Vec<String>,
    pub base_revision: Option<String>,
    pub result_revision: Option<String>,
    pub remaining_work: Vec<String>,
    pub provenance: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement: Option<ReplacementRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    Starting,
    Working,
    Background,
    #[serde(alias = "needs_human")]
    AwaitingApproval,
    Stopped,
    Closed,
    /// The launch failed before any process ran; `pre_launch_failure` names why.
    Failed,
    Unknown,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CloseFallback {
    Stop,
}
/// Why a runtime ended itself, when it ended on a limit it enforces.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeExitCause {
    /// A generation budget was exhausted (`max_content_bytes`, or a fenced turn budget).
    ResourceLimit,
}
impl RuntimeExitCause {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ResourceLimit => "resource_limit",
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ObservationSource {
    Supervisor,
    NativeFrame,
    Journal,
    Unknown,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BriefDelivery {
    Pending,
    Submitted,
    BriefDeliveryUnknown,
    BriefDeliveryFailed,
}

/// Allowlisted stable reason recorded in the executor journal when initial brief delivery fails.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BriefDeliveryFailureReason {
    NoTrustedTeamExecutor,
    BindingMismatch,
    Denied,
    Deadline,
    Transport,
    Protocol,
}

impl BriefDeliveryFailureReason {
    pub fn from_refusal(code: &str, detail: Option<&str>) -> Self {
        let detail = detail.unwrap_or_default();
        match code {
            "denied" if detail.contains("no trusted team executor") => Self::NoTrustedTeamExecutor,
            "denied" => Self::Denied,
            "bad_request" | "not_found" | "not_recipient" => Self::BindingMismatch,
            _ => Self::Protocol,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoTrustedTeamExecutor => "no_trusted_team_executor",
            Self::BindingMismatch => "binding_mismatch",
            Self::Denied => "denied",
            Self::Deadline => "deadline",
            Self::Transport => "transport",
            Self::Protocol => "protocol",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct StatusReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<xmsg::client::session_controls::ContextProgress>,
    pub session_id: String,
    pub generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_profile: Option<crate::capability::TrustProfile>,
    pub turn_id: Option<String>,
    pub state: SessionState,
    pub observed_at: i64,
    pub source: ObservationSource,
    pub attention: Attention,
    /// True only while the supervisor runs and the teammate is registered on the bus at `address`.
    pub ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brief_delivery: Option<BriefDelivery>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brief_delivery_failure: Option<BriefDeliveryFailureReason>,
    pub address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_fallback: Option<CloseFallback>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement: Option<StatusReplacement>,
    /// Why the runtime never reported ready, when its launch failed after the spawn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_failure: Option<StartupFailure>,
    /// Why the running teammate is not registered on the bus, while its last attempt failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration: Option<RegistrationReport>,
    /// How many informational native events this generation's runtime dropped because the
    /// journal stayed busy; absent when none were dropped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observe_drops: Option<u64>,
    /// Why the runtime ended itself, when it ended on a limit; absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_cause: Option<RuntimeExitCause>,
    /// A running multiplexer session's attach point; absent for headless sessions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attach: Option<TerminalAttach>,
    /// The last interrupt of this generation and what became of it; absent when none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interrupt: Option<InterruptStatus>,
    /// Ready for new work: `ready`, state background, no active turn and no open interrupt.
    /// Distinct from `ready`, which is bus registration only. Absent when false, so a status
    /// without it reads as not ready for work.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ready_for_work: bool,
    /// State of the §2.4a harness-owned `xmsg-session` address resolution, when active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness_address: Option<HarnessAddressReport>,
    /// The newest typed choice of this generation past `pending`, and its state; metadata only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_choice: Option<LastChoice>,
}

/// A settled typed choice: its id and what became of it, never its labels or answer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LastChoice {
    pub choice_id: String,
    pub state: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HarnessAddressState {
    Pending,
    Resolved,
    Refused,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HarnessAddressReport {
    pub state: HarnessAddressState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The daemon's activity `state_epoch` attested for the resolved address; only with `incarnation`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_epoch: Option<String>,
    /// The session's activity incarnation attested for the resolved address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incarnation: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InterruptStatus {
    pub turn_id: String,
    pub state: InterruptState,
}

/// What became of an interrupt, from the durable `interrupts` record.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum InterruptState {
    /// Admitted; the cancel frame may not be written yet.
    Requested,
    /// The turn stopped `cancelled`; quiescence is unproven.
    ProtocolCancelled,
    /// The turn won the race and stopped with a qualified reason.
    TurnFinished,
    /// The turn stopped with a non-cancelled reason that could not be qualified.
    StopUnqualified,
    /// The prompt failed with an error reply.
    PromptFailed,
    /// The transport was lost.
    TransportLost,
    /// A fenced `interrupted` replacement stopped this generation and recorded the next.
    Replaced,
}
impl InterruptState {
    /// True while the interrupt blocks `ready_for_work`.
    pub fn open(self) -> bool {
        !matches!(self, Self::TurnFinished | Self::Replaced)
    }
}

/// A launch that spawned its runtime but never got its ready report, recorded by the journal.
/// It carries no runtime output; the execution's local `stderr.log` holds that for the owner.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StartupFailure {
    pub code: StartupFailureCode,
    /// The adapter's exit status for `adapter_exited`, or the runtime's for `runtime_exited`.
    pub exit_status: Option<i32>,
    /// The last startup step the runtime began; `null` when it recorded none.
    pub phase: Option<StartupPhase>,
    pub timeout_ms: u64,
    pub elapsed_ms: u64,
    /// True when the execution's local `stderr.log` under the runtime root is not empty.
    pub local_log: bool,
    /// Typed failure detail when available (for example `frame_too_large: ...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StartupFailureCode {
    /// The single startup deadline, counted from the spawn, passed before the ready report.
    StartupTimeout,
    /// The adapter exited during startup.
    AdapterExited,
    /// The runtime exited during startup with its adapter still running or never started.
    RuntimeExited,
    /// The runtime answered, but not with a valid ready report.
    BootstrapProtocolError,
    /// Configured `native_mode` is not supported by the pinned adapter.
    UnsupportedNativeMode,
}

/// The startup steps a runtime records, in order.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StartupPhase {
    /// Policy and pinned-program checks, including hashing the native executable.
    Checking,
    Initialize,
    SessionNew,
    /// Mode and model selection.
    Configure,
    /// Waiting for the interactive terminal composer.
    TerminalComposer,
}

/// A failed bus registration attempt; the supervisor keeps retrying.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RegistrationReport {
    pub state: RegistrationState,
    /// The daemon's error code for `refused` (`bad_request` when it trusts no executable for the
    /// name); `timeout`, `untrusted_socket`, `protocol` or `transport` for `unavailable`.
    pub code: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RegistrationState {
    /// The daemon answered and refused the registration.
    Refused,
    /// The daemon could not be asked.
    Unavailable,
}

/// Why a teammate is or is not waiting, derived from the journal only.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Attention {
    pub state: AttentionState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stall: Option<crate::teammate_stall::Stall>,
    /// The ACP `stopReason` of the turn that ended, when the state rests on one.
    pub stop_reason: Option<String>,
    /// Signals the executor's adapters cannot observe, so they are never reported.
    pub not_supported: Vec<AttentionSignal>,
    pub refused_permissions: u64,
    pub last_refused_permission: Option<RefusedPermission>,
    /// The newest decision recorded for this generation, with who decided it.
    #[serde(default)]
    pub last_decision: Option<crate::approval::LastDecision>,
    /// Coarse summary of the active parked permission request when `state == AwaitingApproval`.
    /// Never carries `operation_digest`, `options`, or tool arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_approval: Option<PendingApprovalSummary>,
    /// The newest unexpired pending typed choice of this generation: journal metadata only
    /// (ids, binding, digests and select shapes), never its message, labels or values.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_choice: Option<PendingChoiceSummary>,
    /// A terminal starter held back before the composer; carries the screen kind, never its text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked: Option<AttentionBlock>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AttentionBlock {
    pub reason: BlockReason,
    pub screen: OnboardingScreen,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BlockReason {
    /// The harness is at a first-run screen only the owner may answer.
    OwnerOnboardingRequired,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OnboardingScreen {
    Theme,
    Terms,
    Login,
}

/// A pending typed choice as the journal holds it. `selects` carries each select's name, shape
/// and salted option digests, so a reader holding `request_digest` can confirm a guessed option.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PendingChoiceSummary {
    pub choice_id: String,
    pub turn_id: String,
    pub expires_at: i64,
    pub request_digest: String,
    pub policy_revision: String,
    pub selects: Vec<crate::acp::form::SelectShape>,
}

/// Coarse summary of a parked permission request for Mission Control's owner-only Requests view.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PendingApprovalSummary {
    pub tool_label: String,
    pub expires_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_ref: Option<String>,
    /// One allowlisted token from a fixed position of the request, never free text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<xmsg::approval_action::ActionSummary>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AttentionState {
    Working,
    AwaitingApproval,
    TurnEnded,
    ContextExhausted,
    Ended,
    Unknown,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AttentionSignal {
    AwaitingAnswer,
    ScheduledWake,
}
/// A native permission request the executor answered with Cancel instead of parking it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RefusedPermission {
    pub turn_id: Option<String>,
    pub tool_call_id: Option<String>,
    pub reason: String,
    pub observed_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReconnectState {
    SameOwnedExecution,
    Unknown,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReconnectReport {
    pub session_id: String,
    pub generation: u64,
    pub native_session_id: String,
    pub transport_epoch: String,
    pub state: ReconnectState,
    pub observed_at: i64,
    pub source: ObservationSource,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ListReport {
    pub observed_at: i64,
    pub truncated: bool,
    pub sessions: Vec<SessionSummary>,
    pub templates: Vec<TemplateSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SessionSummary {
    pub team_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<MultiplexerKind>,
    pub harness: Harness,
    pub repo_identity: String,
    pub base_revision: String,
    pub status: StatusReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_launch_failure: Option<crate::control::PreLaunchFailure>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TemplateSummary {
    pub team_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<MultiplexerKind>,
    pub harness: Harness,
    pub model: Model,
    pub repo_identity: String,
    pub base_revision: String,
    pub profile_mode: crate::capability::TrustProfile,
    pub profile_id: String,
    pub policy_revision: String,
    pub template_identity: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LiveKind {
    Message,
    User,
    Tool,
    Permission,
    Turn,
    Status,
    Unsupported,
}

/// One user-visible row of a live view. `text` is a bounded summary, never a raw payload.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LiveRow {
    pub cursor: u64,
    pub kind: LiveKind,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EventsPage {
    pub session_id: String,
    pub generation: u64,
    pub rows: Vec<LiveRow>,
    pub next_after: u64,
    pub more: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HandoffVerdict {
    Pass,
    Fail,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HandoffListCoverage {
    pub complete: bool,
    pub unanswered: Vec<String>,
    pub tag_incapable: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HandoffListEntry {
    pub address: String,
    pub node: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HandoffProcessIdentity {
    pub pid: Option<i64>,
    pub start: Option<u64>,
    pub boot: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HandoffReceipt {
    pub handoff_id: String,
    pub predecessor: ExecRef,
    pub successor: ExecRef,
    pub expected_base: String,
    pub phase: VerifyHandoffPhase,
    pub observed_at: i64,
    pub verdict: HandoffVerdict,
    pub failed_check: Option<String>,
    pub successor_base: Option<String>,
    pub successor_harness_address: Option<String>,
    pub list_total: Option<u64>,
    pub list_truncated: Option<bool>,
    pub list_coverage: Option<HandoffListCoverage>,
    pub list_entry: Option<HandoffListEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predecessor_identity: Option<HandoffProcessIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_row: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_kind: Option<String>,
}
