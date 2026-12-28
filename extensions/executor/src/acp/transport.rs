use super::*;
use crate::{
    framing::{Failure, Frame, Notification, Request, Success, MAX_FRAME_BYTES},
    protocol::MAX_TEXT_BYTES,
};

#[derive(Clone)]
enum Operation {
    Initialize,
    NewSession,
    LoadSession(String),
    SetMode(String),
    SetModel(String),
    SetConfigOption {
        #[allow(dead_code)]
        config_id: String,
    },
    Prompt(String),
    Steer(String),
    Close,
}
impl Operation {
    fn name(&self) -> &'static str {
        match self {
            Self::Initialize => "initialize",
            Self::NewSession => "new_session",
            Self::LoadSession(_) => "load_session",
            Self::SetMode(_) => "set_mode",
            Self::SetModel(_) => "set_model",
            Self::SetConfigOption { .. } => "set_config_option",
            Self::Prompt(_) => "prompt",
            Self::Steer(_) => "steer",
            Self::Close => "close",
        }
    }
    fn turn(&self) -> Option<String> {
        match self {
            Self::Prompt(t) | Self::Steer(t) => Some(t.clone()),
            _ => None,
        }
    }
}
#[derive(Clone)]
struct Pending {
    id: RequestId,
    operation: Operation,
}
#[derive(Clone)]
struct Permission {
    id: RequestId,
    options: Vec<PermissionOption>,
    event: Event,
}
#[derive(Clone)]
struct Choice {
    id: RequestId,
    form: form::Form,
    event: Event,
}

/// A single-session mapping state machine; it never reads, writes, spawns or grants authority.
#[derive(Clone)]
pub struct Driver {
    adapter: Adapter,
    initialized: bool,
    unavailable: bool,
    next_id: i64,
    pending: Vec<Pending>,
    permissions: Vec<Permission>,
    choices: Vec<Choice>,
    session: Option<String>,
    active_turn: Option<String>,
    turn_unknown: bool,
    cancelling: bool,
    requested_mode: Option<String>,
    mode_observed: bool,
    requested_model: Option<String>,
    observed_model: Option<String>,
    config_model_values: Option<Vec<String>>,
    has_reasoning_effort: bool,
    observed_reasoning_effort: Option<String>,
    steering_advertised: bool,
    load_advertised: bool,
    close_advertised: bool,
    compact_advertised: bool,
    agent_version_matches: bool,
    close_requested: bool,
    close_result: Option<bool>,
    #[cfg(test)]
    pub(crate) fixture_first_write_deadline: Option<std::time::Instant>,
}

impl Driver {
    pub fn new(adapter: Adapter) -> Self {
        Self {
            adapter,
            initialized: false,
            unavailable: false,
            next_id: 1,
            pending: Vec::new(),
            permissions: Vec::new(),
            choices: Vec::new(),
            session: None,
            active_turn: None,
            turn_unknown: false,
            cancelling: false,
            requested_mode: None,
            mode_observed: false,
            requested_model: None,
            observed_model: None,
            config_model_values: None,
            has_reasoning_effort: false,
            observed_reasoning_effort: None,
            steering_advertised: false,
            load_advertised: false,
            close_advertised: false,
            compact_advertised: false,
            agent_version_matches: false,
            close_requested: false,
            close_result: None,
            #[cfg(test)]
            fixture_first_write_deadline: None,
        }
    }
    #[cfg(test)]
    pub(crate) fn fixture_typed_choices(&mut self) {
        self.adapter.typed_choices = true;
    }
    pub fn native_session_id(&self) -> Option<&str> {
        self.session.as_deref()
    }
    pub fn active_turn_id(&self) -> Option<&str> {
        self.active_turn.as_deref()
    }
    pub fn turn_is_unknown(&self) -> bool {
        self.turn_unknown
    }
    pub(crate) fn close_result(&self) -> Option<bool> {
        self.close_result
    }
    pub(crate) fn begin_close(&mut self) -> Result<Option<Frame>, Error> {
        if self.unavailable || self.close_requested {
            return Err(Error::Unavailable);
        }
        if self.active_turn.is_some() || self.turn_unknown || !self.pending.is_empty() {
            return Err(Error::Turn);
        }
        let session = self.session.as_ref().ok_or(Error::Session)?;
        let frame = if self.close_advertised {
            Some(self.begin_request(
                "session/close",
                json!({"sessionId": session}),
                Operation::Close,
            )?)
        } else {
            None
        };
        self.close_requested = true;
        Ok(frame)
    }
    /// The host supplies a separately qualified quiescence witness, never a caller RPC.
    pub fn confirm_turn_quiescent(&mut self, session: &str, turn: &str) -> Result<(), Error> {
        if self.unavailable {
            return Err(Error::Unavailable);
        }
        self.session_matches(session)?;
        if !self.turn_unknown
            || self.active_turn.as_deref() != Some(turn)
            || self
                .pending
                .iter()
                .any(|pending| pending.operation.turn().as_deref() == Some(turn))
        {
            return Err(Error::Turn);
        }
        self.active_turn = None;
        self.turn_unknown = false;
        self.cancelling = false;
        Ok(())
    }
    pub fn approval_mode_observed(&self) -> bool {
        self.mode_observed
    }
    pub(crate) fn harness(&self) -> &Harness {
        self.adapter.harness()
    }
    pub fn observed_model_id(&self) -> Option<&str> {
        self.requested_model.as_ref()?;
        self.observed_model.as_deref()
    }
    pub fn has_reasoning_effort_option(&self) -> bool {
        self.has_reasoning_effort
    }
    pub fn observed_reasoning_effort(&self) -> Option<&str> {
        self.observed_reasoning_effort.as_deref()
    }
    pub fn outstanding_permission(&self, id: &RequestId) -> Option<Event> {
        if self.unavailable || self.turn_unknown || self.cancelling || self.active_turn.is_none() {
            return None;
        }
        self.permissions
            .iter()
            .find(|permission| permission.id == *id)
            .map(|permission| permission.event.clone())
    }

    /// A parked typed choice's metadata event, while its turn is live.
    pub fn outstanding_choice(&self, id: &RequestId) -> Option<Event> {
        if self.unavailable || self.turn_unknown || self.cancelling || self.active_turn.is_none() {
            return None;
        }
        self.choices
            .iter()
            .find(|choice| choice.id == *id)
            .map(|choice| choice.event.clone())
    }
    /// What a caller is shown for a parked choice: the message, the selects and their options.
    pub fn choice_view(&self, id: &RequestId) -> Option<form::Form> {
        self.outstanding_choice(id)?;
        self.choices
            .iter()
            .find(|choice| choice.id == *id)
            .map(|choice| choice.form.clone())
    }
    /// The one accept frame for a parked choice, holding only the picked select values.
    pub fn answer_choice(
        &mut self,
        id: &RequestId,
        answers: &std::collections::BTreeMap<String, Vec<String>>,
    ) -> Result<Frame, Error> {
        if self.unavailable {
            return Err(Error::Unavailable);
        }
        let position = self
            .choices
            .iter()
            .position(|choice| choice.id == *id)
            .ok_or(Error::Protocol)?;
        let content = self.choices[position].form.accept_content(answers)?;
        let frame = choice_response(id.clone(), json!({"action":"accept","content":content}));
        bounded(&frame)?;
        self.choices.remove(position);
        Ok(frame)
    }
    /// Answers a parked choice `cancel` (expiry, or a journal that could not park it).
    pub fn cancel_choice(&mut self, id: &RequestId) -> Result<Frame, Error> {
        if self.unavailable {
            return Err(Error::Unavailable);
        }
        let position = self
            .choices
            .iter()
            .position(|choice| choice.id == *id)
            .ok_or(Error::Protocol)?;
        self.choices.remove(position);
        Ok(choice_response(id.clone(), json!({"action":"cancel"})))
    }

    /// An uncertain transport cannot be reused or replayed through this state machine.
    pub fn transport_lost(&mut self) {
        self.unavailable = true;
        self.permissions.clear();
        self.choices.clear();
        self.pending.clear();
        self.requested_mode = None;
        self.mode_observed = false;
        self.requested_model = None;
        self.observed_model = None;
    }

    /// One frame per command. A Cancel that must also answer parked requests needs
    /// `begin_frames`, and is refused here before anything changes.
    pub fn begin(&mut self, command: Command) -> Result<Frame, Error> {
        if matches!(command, Command::Cancel { .. })
            && (!self.permissions.is_empty() || !self.choices.is_empty())
        {
            return Err(Error::Protocol);
        }
        let mut frames = self.begin_frames(command)?;
        frames.pop().ok_or(Error::Protocol)
    }

    /// The frames for a command, in write order. Cancel answers every parked permission
    /// `cancelled` and every parked choice `cancel` before `session/cancel` (ACP v1 requires the
    /// permission answers).
    pub fn begin_frames(&mut self, command: Command) -> Result<Vec<Frame>, Error> {
        if self.unavailable || self.close_requested {
            return Err(Error::Unavailable);
        }
        if !matches!(command, Command::Initialize { .. }) && !self.initialized {
            return Err(Error::NotInitialized);
        }
        let (method, params, operation) = match command {
            Command::Initialize { client_name } => {
                if self.initialized || !self.pending.is_empty() || !field(&client_name) {
                    return Err(Error::Protocol);
                }
                (
                    "initialize",
                    json!({"protocolVersion":1,"clientInfo":{"name":client_name,"version":env!("CARGO_PKG_VERSION")},
                    "clientCapabilities":client_capabilities(self.adapter.typed_choices_enabled())}),
                    Operation::Initialize,
                )
            }
            Command::NewSession { cwd, mcp_servers } => {
                self.session_start(&cwd, &mcp_servers)?;
                (
                    "session/new",
                    self.adapter.session_params(None, &cwd, &mcp_servers),
                    Operation::NewSession,
                )
            }
            Command::LoadSession {
                native_session_id,
                cwd,
                mcp_servers,
            } => {
                self.session_start(&cwd, &mcp_servers)?;
                if !field(&native_session_id) || !self.load_advertised {
                    return Err(Error::Session);
                }
                (
                    "session/load",
                    self.adapter
                        .session_params(Some(&native_session_id), &cwd, &mcp_servers),
                    Operation::LoadSession(native_session_id),
                )
            }
            Command::SetMode {
                native_session_id,
                mode_id,
            } => {
                self.session_matches(&native_session_id)?;
                if self.active_turn.is_some()
                    || !self.adapter.approval_mode(&mode_id)
                    || self.pending.iter().any(|p| {
                        matches!(p.operation, Operation::SetMode(_) | Operation::SetModel(_))
                    })
                {
                    return Err(Error::Mode);
                }
                (
                    "session/set_mode",
                    json!({"sessionId":native_session_id,"modeId":mode_id}),
                    Operation::SetMode(mode_id),
                )
            }
            Command::SetModel {
                native_session_id,
                model_id,
            } => {
                self.session_matches(&native_session_id)?;
                if self.adapter.harness() == &Harness::Agy {
                    return Err(Error::Unsupported);
                }
                if self.active_turn.is_some()
                    || !field(&model_id)
                    || self.pending.iter().any(|p| {
                        matches!(p.operation, Operation::SetMode(_) | Operation::SetModel(_))
                    })
                {
                    return Err(Error::Model);
                }
                let wire_value = self.negotiate_model_wire_value(&model_id);
                (
                    "session/set_config_option",
                    json!({"sessionId":native_session_id,"configId":"model","value":wire_value}),
                    Operation::SetModel(model_id),
                )
            }
            Command::SetConfigOption {
                native_session_id,
                config_id,
                value,
            } => {
                self.session_matches(&native_session_id)?;
                if self.active_turn.is_some()
                    || !field(&config_id)
                    || !field(&value)
                    || self.pending.iter().any(|p| {
                        matches!(
                            p.operation,
                            Operation::SetMode(_)
                                | Operation::SetModel(_)
                                | Operation::SetConfigOption { .. }
                        )
                    })
                {
                    return Err(Error::Model);
                }
                (
                    "session/set_config_option",
                    json!({"sessionId":native_session_id,"configId":config_id,"value":value}),
                    Operation::SetConfigOption { config_id },
                )
            }
            Command::Prompt {
                native_session_id,
                turn_id,
                text,
            } => {
                self.session_matches(&native_session_id)?;
                if !self.mode_observed {
                    return Err(Error::Mode);
                }
                if self.requested_model.is_none()
                    || self.observed_model != self.requested_model
                    || self.pending.iter().any(|p| {
                        matches!(p.operation, Operation::SetMode(_) | Operation::SetModel(_))
                    })
                {
                    return Err(Error::Model);
                }
                if self.active_turn.is_some()
                    || !field(&turn_id)
                    || self
                        .pending
                        .iter()
                        .any(|p| matches!(p.operation, Operation::Steer(_)))
                {
                    return Err(Error::Turn);
                }
                text_field(&text)?;
                (
                    "session/prompt",
                    json!({"sessionId":native_session_id,"prompt":[{"type":"text","text":text}]}),
                    Operation::Prompt(turn_id),
                )
            }
            Command::Compact {
                native_session_id,
                turn_id,
            } => {
                self.session_matches(&native_session_id)?;
                if self.adapter.harness() != &Harness::Claude || !self.compact_advertised() {
                    return Err(Error::Unsupported);
                }
                self.prompt_preconditions(&native_session_id, &turn_id)?;
                (
                    "session/prompt",
                    json!({"sessionId":native_session_id,"prompt":[{"type":"text","text":crate::journal::compaction::history::CLAUDE_COMPACT_COMMAND}]}),
                    Operation::Prompt(turn_id),
                )
            }
            Command::Steer {
                native_session_id,
                turn_id,
                text,
            } => {
                self.turn_matches(&native_session_id, &turn_id)?;
                if !self.mode_observed
                    || !self.steering_advertised
                    || !matches!(self.adapter.harness(), Harness::Claude | Harness::Codex)
                {
                    return Err(Error::Turn);
                }
                text_field(&text)?;
                (
                    "_session/steering",
                    json!({"sessionId":native_session_id,"prompt":[{"type":"text","text":text}],
                    "_meta":{"steering":{"idleBehavior":"promptRequired"}}}),
                    Operation::Steer(turn_id),
                )
            }
            Command::Cancel {
                native_session_id,
                turn_id,
            } => {
                self.turn_matches(&native_session_id, &turn_id)?;
                let frame = Frame::Notification(Notification {
                    jsonrpc: "2.0".into(),
                    method: "session/cancel".into(),
                    params: Some(json!({"sessionId":native_session_id})),
                });
                bounded(&frame)?;
                let mut frames: Vec<Frame> = self
                    .permissions
                    .iter()
                    .map(|permission| {
                        Frame::Success(Success {
                            jsonrpc: "2.0".into(),
                            id: permission.id.clone(),
                            result: json!({"outcome":{"outcome":"cancelled"}}),
                        })
                    })
                    .chain(self.choices.iter().map(|choice| {
                        choice_response(choice.id.clone(), json!({"action":"cancel"}))
                    }))
                    .collect();
                frames.push(frame);
                self.permissions.clear();
                self.choices.clear();
                self.cancelling = true;
                return Ok(frames);
            }
        };
        Ok(vec![self.begin_request(method, params, operation)?])
    }

    fn begin_request(
        &mut self,
        method: &str,
        params: Value,
        operation: Operation,
    ) -> Result<Frame, Error> {
        if self.pending.len() >= MAX_PENDING_REQUESTS {
            return Err(Error::PendingLimit);
        }
        let id = RequestId::Number(self.next_id);
        let frame = Frame::Request(Request {
            jsonrpc: "2.0".into(),
            id: id.clone(),
            method: method.into(),
            params: Some(params),
        });
        bounded(&frame)?;
        self.next_id = self.next_id.checked_add(1).ok_or(Error::PendingLimit)?;
        match &operation {
            Operation::Prompt(turn) => self.active_turn = Some(turn.clone()),
            Operation::SetMode(mode) => {
                self.requested_mode = Some(mode.clone());
                self.mode_observed = false;
            }
            Operation::SetModel(model) => {
                self.requested_model = Some(model.clone());
                self.observed_model = None;
                self.mode_observed = false;
            }
            _ => {}
        }
        self.pending.push(Pending { id, operation });
        Ok(frame)
    }

    pub fn observe(&mut self, frame: Frame) -> Result<Vec<Event>, Error> {
        if self.unavailable {
            return Err(Error::Unavailable);
        }
        if frame.validate().is_err() || bounded(&frame).is_err() {
            self.transport_lost();
            return Err(Error::Protocol);
        }
        let result = match frame {
            Frame::Success(reply) => self.success(reply),
            Frame::Failure(reply) => self.failure(reply),
            Frame::Request(request) => self.request(request),
            Frame::Notification(notification) => self.notification(notification),
        };
        if result.is_err() {
            self.transport_lost();
        }
        result
    }

    pub fn answer_permission(
        &mut self,
        id: RequestId,
        decision: PermissionDecision,
    ) -> Result<Frame, Error> {
        if self.unavailable {
            return Err(Error::Unavailable);
        }
        let position = self
            .permissions
            .iter()
            .position(|p| p.id == id)
            .ok_or(Error::Protocol)?;
        let permission = &self.permissions[position];
        let outcome = match decision {
            PermissionDecision::Cancel => json!({"outcome":"cancelled"}),
            PermissionDecision::SelectOnce { option_id } => {
                if !permission.options.iter().any(|p| {
                    p.option_id == option_id
                        && matches!(
                            p.kind,
                            PermissionKind::AllowOnce | PermissionKind::RejectOnce
                        )
                }) {
                    return Err(Error::Protocol);
                }
                json!({"outcome":"selected","optionId":option_id})
            }
        };
        let frame = Frame::Success(Success {
            jsonrpc: "2.0".into(),
            id,
            result: json!({"outcome":outcome}),
        });
        bounded(&frame)?;
        self.permissions.remove(position);
        Ok(frame)
    }

    pub fn compact_advertised(&self) -> bool {
        self.compact_advertised && self.agent_version_matches
    }

    fn prompt_preconditions(&self, native_session_id: &str, turn_id: &str) -> Result<(), Error> {
        self.session_matches(native_session_id)?;
        if !self.mode_observed {
            return Err(Error::Mode);
        }
        if self.requested_model.is_none()
            || self.observed_model != self.requested_model
            || self
                .pending
                .iter()
                .any(|p| matches!(p.operation, Operation::SetMode(_) | Operation::SetModel(_)))
        {
            return Err(Error::Model);
        }
        if self.active_turn.is_some()
            || !field(turn_id)
            || self
                .pending
                .iter()
                .any(|p| matches!(p.operation, Operation::Steer(_)))
        {
            return Err(Error::Turn);
        }
        Ok(())
    }

    fn session_start(&self, cwd: &str, servers: &[Value]) -> Result<(), Error> {
        if self.session.is_some()
            || !self.pending.is_empty()
            || !std::path::Path::new(cwd).is_absolute()
            || cwd.contains('\0')
            || servers.len() > 16
        {
            return Err(Error::Session);
        }
        Ok(())
    }
    fn session_matches(&self, session: &str) -> Result<(), Error> {
        if self.session.as_deref() == Some(session) {
            Ok(())
        } else {
            Err(Error::Session)
        }
    }
    fn turn_matches(&self, session: &str, turn: &str) -> Result<(), Error> {
        self.session_matches(session)?;
        if !self.turn_unknown && !self.cancelling && self.active_turn.as_deref() == Some(turn) {
            Ok(())
        } else {
            Err(Error::Turn)
        }
    }
    fn take(&mut self, id: &RequestId) -> Result<Operation, Error> {
        let position = self
            .pending
            .iter()
            .position(|p| p.id == *id)
            .ok_or(Error::Protocol)?;
        Ok(self.pending.remove(position).operation)
    }
    fn success(&mut self, reply: Success) -> Result<Vec<Event>, Error> {
        let operation = self.take(&reply.id)?;
        Ok(vec![match operation {
            Operation::Initialize => {
                if reply.result.get("protocolVersion").and_then(Value::as_u64) != Some(1) {
                    return Err(Error::Protocol);
                }
                let capabilities = reply
                    .result
                    .get("agentCapabilities")
                    .filter(|v| v.is_object())
                    .ok_or(Error::Protocol)?
                    .clone();
                self.steering_advertised = reply
                    .result
                    .pointer("/_meta/steering/supported")
                    .and_then(Value::as_bool)
                    == Some(true);
                self.load_advertised =
                    capabilities.get("loadSession").and_then(Value::as_bool) == Some(true);
                self.close_advertised = capabilities
                    .pointer("/sessionCapabilities/close")
                    .is_some_and(Value::is_object);
                self.agent_version_matches =
                    self.adapter
                        .pinned_adapter_version()
                        .is_some_and(|expected| {
                            reply
                                .result
                                .pointer("/agentInfo/version")
                                .and_then(Value::as_str)
                                == Some(expected)
                        });
                self.initialized = true;
                Event::Initialized {
                    advertised_capabilities: reply.result,
                }
            }
            Operation::NewSession | Operation::LoadSession(_) => {
                let session = match operation {
                    Operation::LoadSession(session) => session,
                    _ => string(&reply.result, "sessionId")?,
                };
                if let Some(echo) = reply.result.get("sessionId") {
                    if echo.as_str() != Some(session.as_str()) {
                        return Err(Error::Session);
                    }
                }
                self.refuse_bypass_offer(&reply.result)?;
                let current_mode = reply
                    .result
                    .pointer("/modes/currentModeId")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                self.session = Some(session.clone());
                self.compact_advertised = false;
                self.requested_mode = None;
                self.mode_observed = false;
                self.requested_model = self.adapter.declared_model().map(str::to_owned);
                self.observed_model = self.requested_model.clone();
                self.record_config_catalog(&reply.result);
                Event::SessionReady {
                    native_session_id: session,
                    current_mode,
                    raw: reply.result,
                }
            }
            Operation::SetMode(mode_id) => Event::ModeRequested {
                native_session_id: self.session.clone().ok_or(Error::Session)?,
                mode_id,
            },
            Operation::SetModel(_) | Operation::SetConfigOption { .. } => {
                if let Some(options) = reply.result.get("configOptions") {
                    return self.observe_config_options(options);
                }
                return Ok(Vec::new());
            }
            Operation::Prompt(turn_id) => {
                if self.active_turn.as_deref() != Some(&turn_id) {
                    return Err(Error::Turn);
                }
                let stop_reason = string(&reply.result, "stopReason")?;
                if !matches!(
                    stop_reason.as_str(),
                    "end_turn" | "max_tokens" | "max_turn_requests" | "refusal" | "cancelled"
                ) {
                    return Err(Error::Protocol);
                }
                let quiescence_unproven = stop_reason == "cancelled";
                if quiescence_unproven {
                    self.turn_unknown = true;
                } else {
                    self.active_turn = None;
                    self.cancelling = false;
                }
                self.permissions.clear();
                self.choices.clear();
                Event::PromptFinished {
                    turn_id,
                    stop_reason,
                    quiescence_unproven,
                }
            }
            Operation::Steer(turn_id) => {
                if self.turn_unknown || self.active_turn.as_deref() != Some(&turn_id) {
                    return Err(Error::Turn);
                }
                let outcome = match string(&reply.result, "outcome")?.as_str() {
                    "injected" => SteeringOutcome::Injected,
                    "promptRequired" => SteeringOutcome::PromptRequired,
                    "startedNewTurn" => return Err(Error::Protocol),
                    _ => SteeringOutcome::Unknown,
                };
                Event::SteeringOutcome {
                    turn_id,
                    outcome,
                    raw: reply.result,
                }
            }
            Operation::Close => {
                if !reply
                    .result
                    .as_object()
                    .is_some_and(|fields| fields.is_empty())
                {
                    return Err(Error::Protocol);
                }
                self.close_result = Some(true);
                return Ok(Vec::new());
            }
        }])
    }
    fn failure(&mut self, reply: Failure) -> Result<Vec<Event>, Error> {
        let operation = self.take(&reply.id)?;
        if let Operation::Prompt(turn) = &operation {
            if self.active_turn.as_ref() == Some(turn) {
                self.permissions.clear();
                self.choices.clear();
                self.turn_unknown = true;
            }
        }
        if matches!(operation, Operation::SetMode(_)) {
            self.mode_observed = false;
            self.requested_mode = None;
        }
        if matches!(operation, Operation::SetModel(_)) {
            self.requested_model = None;
            self.observed_model = None;
        }
        if matches!(operation, Operation::Close) {
            self.close_result = Some(false);
        }
        Ok(vec![Event::RequestFailed {
            operation: operation.name().into(),
            turn_id: operation.turn(),
            code: reply.error.code,
        }])
    }
    fn request(&mut self, request: Request) -> Result<Vec<Event>, Error> {
        if matches!(request.id, RequestId::Null(())) {
            return Err(Error::Protocol);
        }
        if request.method == "elicitation/create" {
            return self.elicitation(request);
        }
        if request.method != "session/request_permission" {
            return Ok(vec![Event::UnsupportedRequest {
                request_id: request.id,
                method: request.method,
            }]);
        }
        let params = request.params.ok_or(Error::Protocol)?;
        let session = string(&params, "sessionId")?;
        self.session_matches(&session)?;
        let turn = self.active_turn.clone().ok_or(Error::Turn)?;
        if self.cancelling || self.turn_unknown {
            let response = Frame::Success(Success {
                jsonrpc: "2.0".into(),
                id: request.id.clone(),
                result: json!({"outcome":{"outcome":"cancelled"}}),
            });
            return Ok(vec![Event::PermissionAutoCancelled {
                request_id: request.id,
                response,
            }]);
        }
        let call = params
            .get("toolCall")
            .filter(|v| v.is_object())
            .ok_or(Error::Protocol)?;
        let tool_call_id = string(call, "toolCallId")?;
        let options = params
            .get("options")
            .and_then(Value::as_array)
            .ok_or(Error::Protocol)?;
        if options.is_empty() || options.len() > 16 {
            return Err(Error::Protocol);
        }
        let mut selected = Vec::<PermissionOption>::new();
        for value in options {
            let option_id = string(value, "optionId")?;
            if selected.iter().any(|p| p.option_id == option_id) {
                return Err(Error::Protocol);
            }
            let kind = match string(value, "kind")?.as_str() {
                "allow_once" => PermissionKind::AllowOnce,
                "reject_once" => PermissionKind::RejectOnce,
                "allow_always" => PermissionKind::AllowAlways,
                "reject_always" => PermissionKind::RejectAlways,
                _ => return Err(Error::Protocol),
            };
            selected.push(PermissionOption {
                option_id,
                kind,
                name: string(value, "name")?,
            });
        }
        if let Some(prior) = self.permissions.iter().find(|p| p.id == request.id) {
            let Event::PendingPermission { raw, .. } = &prior.event else {
                return Err(Error::Protocol);
            };
            return if *raw == params {
                Ok(Vec::new())
            } else {
                Err(Error::Protocol)
            };
        }
        if self.permissions.len() >= MAX_PENDING_PERMISSIONS {
            return Err(Error::PendingLimit);
        }
        let event = Event::PendingPermission {
            request_id: request.id.clone(),
            native_session_id: session,
            turn_id: turn,
            tool_call_id,
            options: selected.clone(),
            raw: params.clone(),
            approval_required_provenance: ApprovalRequiredProvenance::Unproven,
        };
        self.permissions.push(Permission {
            id: request.id.clone(),
            options: selected.clone(),
            event: event.clone(),
        });
        Ok(vec![event])
    }
    fn elicitation(&mut self, request: Request) -> Result<Vec<Event>, Error> {
        let answered = |reason: &str, response: Frame| {
            Ok(vec![Event::ChoiceAnswered {
                request_id: request.id.clone(),
                reason: reason.into(),
                response,
            }])
        };
        let params = request.params.clone().unwrap_or(Value::Null);
        // Only an advertised mode is routed: form, and only with the profile flag on (ACP v1).
        if !self.adapter.typed_choices_enabled()
            || params.get("mode").and_then(Value::as_str) != Some("form")
        {
            return answered(
                "unadvertised_mode",
                Frame::Failure(Failure {
                    jsonrpc: "2.0".into(),
                    id: request.id.clone(),
                    error: crate::framing::RpcError {
                        code: -32602,
                        message: "elicitation mode not advertised".into(),
                        data: None,
                    },
                }),
            );
        }
        let cancel = choice_response(request.id.clone(), json!({"action":"cancel"}));
        // A request-scoped form has no session to park it in.
        if params.get("sessionId").is_none() {
            return answered("request_scoped", cancel);
        }
        let session = string(&params, "sessionId")?;
        self.session_matches(&session)?;
        let turn = self.active_turn.clone().ok_or(Error::Turn)?;
        if self.cancelling || self.turn_unknown {
            return answered("turn_not_live", cancel);
        }
        let form = match form::admit(self.adapter.harness(), &params) {
            Ok(form) => form,
            Err(reason) => return answered(reason, cancel),
        };
        let request_digest =
            form::sha256_hex(&serde_json::to_vec(&params).map_err(|_| Error::Protocol)?);
        if let Some(prior) = self.choices.iter().find(|choice| choice.id == request.id) {
            let Event::PendingChoice {
                request_digest: prior_digest,
                ..
            } = &prior.event
            else {
                return Err(Error::Protocol);
            };
            return if *prior_digest == request_digest {
                Ok(Vec::new())
            } else {
                Err(Error::Protocol)
            };
        }
        if self.choices.len() >= MAX_PENDING_PERMISSIONS {
            return Err(Error::PendingLimit);
        }
        let tool_call_id = match params.get("toolCallId") {
            Some(_) => Some(string(&params, "toolCallId")?),
            None => None,
        };
        let event = Event::PendingChoice {
            request_id: request.id.clone(),
            native_session_id: session,
            turn_id: turn,
            tool_call_id,
            selects: form.shapes(&request_digest),
            request_digest,
        };
        self.choices.push(Choice {
            id: request.id,
            form,
            event: event.clone(),
        });
        Ok(vec![event])
    }
    fn notification(&mut self, notification: Notification) -> Result<Vec<Event>, Error> {
        if notification.method == "$/cancel_request" {
            let withdrawn = notification
                .params
                .as_ref()
                .and_then(|params| params.get("requestId"))
                .and_then(|id| serde_json::from_value::<RequestId>(id.clone()).ok())
                .and_then(|id| self.choices.iter().position(|choice| choice.id == id));
            if let Some(position) = withdrawn {
                let choice = self.choices.remove(position);
                return Ok(vec![Event::ChoiceAnswered {
                    response: choice_response(choice.id.clone(), json!({"action":"cancel"})),
                    request_id: choice.id,
                    reason: "withdrawn".into(),
                }]);
            }
        }
        let Some(params) = notification.params else {
            return Ok(vec![Event::UnknownNotification {
                method: notification.method,
                raw: None,
            }]);
        };
        if notification.method != "session/update" {
            return Ok(vec![Event::UnknownNotification {
                method: notification.method,
                raw: Some(params),
            }]);
        }
        let session = string(&params, "sessionId")?;
        if self.session.is_none() {
            return Ok(vec![Event::UnknownNotification {
                method: notification.method,
                raw: Some(params),
            }]);
        }
        let update = params
            .get("update")
            .filter(|v| v.is_object())
            .ok_or(Error::Protocol)?;
        let kind = string(update, "sessionUpdate")?;
        if self.session.as_deref() != Some(&session) {
            return Ok(vec![Event::NativeChildObserved { raw: params }]);
        }
        self.session_matches(&session)?;
        if kind == "current_mode_update" {
            self.refuse_bypass_offer(update)?;
        }
        let event = match kind.as_str() {
            "current_mode_update" => {
                let mode_id = string(update, "currentModeId")?;
                self.mode_observed = self.requested_mode.as_ref() == Some(&mode_id)
                    && self.adapter.approval_mode(&mode_id);
                Event::ModeObserved {
                    native_session_id: session,
                    mode_id,
                }
            }
            "config_option_update" => {
                return self
                    .observe_config_options(update.get("configOptions").ok_or(Error::Protocol)?)
            }
            "tool_call" | "tool_call_update" => Event::ToolUpdate {
                native_session_id: session,
                raw: params,
            },
            "agent_message_chunk" | "agent_thought_chunk" | "user_message_chunk" => {
                Event::Content {
                    native_session_id: session,
                    raw: params,
                }
            }
            "session_message" | "session_info_update" => Event::NativeChildObserved { raw: params },
            "available_commands_update" => {
                self.compact_advertised = update
                    .get("availableCommands")
                    .and_then(Value::as_array)
                    .is_some_and(|cmds| {
                        cmds.iter()
                            .any(|c| c.get("name").and_then(Value::as_str) == Some("compact"))
                    });
                Event::UnknownNotification {
                    method: notification.method,
                    raw: Some(params),
                }
            }
            _ => Event::UnknownNotification {
                method: notification.method,
                raw: Some(params),
            },
        };
        Ok(vec![event])
    }

    /// Under `claude_auto_without_bypass`, a mode catalog or mode update that names
    /// `bypassPermissions` anywhere fails the driver closed, so no prompt can follow.
    fn refuse_bypass_offer(&self, value: &Value) -> Result<(), Error> {
        fn names(value: &Value) -> bool {
            match value {
                Value::String(text) => text == "bypassPermissions",
                Value::Array(items) => items.iter().any(names),
                Value::Object(fields) => fields.values().any(names),
                _ => false,
            }
        }
        if self.adapter.bypass_must_be_unavailable() && names(value) {
            return Err(Error::Mode);
        }
        Ok(())
    }
    fn record_config_catalog(&mut self, result: &Value) {
        self.config_model_values = None;
        self.has_reasoning_effort = false;
        self.observed_reasoning_effort = None;
        let Some(options) = result.get("configOptions").and_then(Value::as_array) else {
            return;
        };
        for option in options {
            let Some(id) = option.get("id").and_then(Value::as_str) else {
                continue;
            };
            if id == "model" {
                if let Some(choices) = option.get("options").and_then(Value::as_array) {
                    let values: Vec<String> = choices
                        .iter()
                        .filter_map(|c| c.get("value").and_then(Value::as_str).map(str::to_owned))
                        .collect();
                    if !values.is_empty() {
                        self.config_model_values = Some(values);
                    }
                }
            } else if id == "reasoning_effort" {
                self.has_reasoning_effort = true;
                self.observed_reasoning_effort = option
                    .get("currentValue")
                    .and_then(Value::as_str)
                    .filter(|s| field(s))
                    .map(str::to_owned);
            }
        }
    }

    fn negotiate_model_wire_value(&self, model_id: &str) -> String {
        if self.adapter.harness() == &Harness::Codex {
            if let Some(values) = &self.config_model_values {
                if values.iter().any(|v| v == model_id) {
                    return model_id.to_owned();
                }
                if let Some((base, _effort)) = super::codex::split_model_effort(model_id) {
                    if values.iter().any(|v| v == base) {
                        return base.to_owned();
                    }
                }
            }
        }
        model_id.to_owned()
    }

    fn observe_config_options(&mut self, value: &Value) -> Result<Vec<Event>, Error> {
        self.refuse_bypass_offer(value)?;
        let options = value.as_array().ok_or(Error::Protocol)?;
        if options.len() > 64 {
            return Err(Error::Protocol);
        }
        let session = self.session.clone().ok_or(Error::Session)?;
        let mut events = Vec::new();
        for key in ["mode", "reasoning_effort", "model"] {
            let matching: Vec<_> = options
                .iter()
                .filter(|option| option.get("id").and_then(Value::as_str) == Some(key))
                .collect();
            if matching.len() > 1 {
                return Err(Error::Protocol);
            }
            let Some(option) = matching.first() else {
                continue;
            };
            if option.get("type").and_then(Value::as_str) != Some("select") {
                return Err(Error::Protocol);
            }
            let selected = string(option, "currentValue")?;
            if key == "mode" {
                self.mode_observed = self.requested_mode.as_ref() == Some(&selected)
                    && self.adapter.approval_mode(&selected);
                events.push(Event::ModeObserved {
                    native_session_id: session.clone(),
                    mode_id: selected,
                });
            } else if key == "reasoning_effort" {
                self.has_reasoning_effort = true;
                self.observed_reasoning_effort = Some(selected.clone());
                if let Some(req) = self.requested_model.as_deref() {
                    if let (Some((req_base, _)), Some(obs)) = (
                        super::codex::split_model_effort(req),
                        self.observed_model.as_deref(),
                    ) {
                        let obs_base = super::codex::split_model_effort(obs)
                            .map(|(b, _)| b)
                            .unwrap_or(obs);
                        if obs_base == req_base {
                            let combined = format!("{obs_base}[{selected}]");
                            self.observed_model = Some(combined.clone());
                            events.push(Event::ModelObserved {
                                native_session_id: session.clone(),
                                model_id: combined,
                            });
                        }
                    }
                }
            } else {
                let effective = if self.adapter.harness() == &Harness::Codex {
                    match (
                        self.requested_model
                            .as_deref()
                            .and_then(super::codex::split_model_effort),
                        self.observed_reasoning_effort.as_deref(),
                    ) {
                        (Some((req_base, _)), Some(effort)) if selected == req_base => {
                            format!("{selected}[{effort}]")
                        }
                        _ => selected.clone(),
                    }
                } else {
                    selected.clone()
                };
                self.observed_model = Some(effective.clone());
                events.push(Event::ModelObserved {
                    native_session_id: session.clone(),
                    model_id: effective,
                });
            }
        }
        Ok(events)
    }
}

fn client_capabilities(typed_choices: bool) -> Value {
    let mut capabilities =
        json!({"fs":{"readTextFile":false,"writeTextFile":false},"terminal":false});
    if typed_choices {
        capabilities["elicitation"] = json!({"form":{}});
    }
    capabilities
}
fn choice_response(id: RequestId, result: Value) -> Frame {
    Frame::Success(Success {
        jsonrpc: "2.0".into(),
        id,
        result,
    })
}
fn field(value: &str) -> bool {
    !value.is_empty() && value.len() <= 4096 && !value.contains('\0')
}
fn string(value: &Value, key: &str) -> Result<String, Error> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| field(s))
        .map(str::to_owned)
        .ok_or(Error::Protocol)
}
fn text_field(value: &str) -> Result<(), Error> {
    if value.is_empty() || value.len() > MAX_TEXT_BYTES || value.contains('\0') {
        Err(Error::Protocol)
    } else {
        Ok(())
    }
}
fn bounded(frame: &Frame) -> Result<(), Error> {
    if serde_json::to_vec(frame)
        .map_err(|_| Error::Protocol)?
        .len()
        + 1
        > MAX_FRAME_BYTES
    {
        Err(Error::Protocol)
    } else {
        Ok(())
    }
}
