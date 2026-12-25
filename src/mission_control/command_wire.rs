use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::authority;
use super::request::{bounded_json, Code, RequestError};

const MAX_EXECUTOR_TEXT_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Carrier {
    WebSocket,
    Http,
}

#[derive(Debug)]
pub(super) enum CommandRequest {
    LabelSet {
        id: Option<u32>,
        edit: crate::labels::management::Edit,
    },
    Prepare {
        id: Option<u32>,
        request: PreparedRequest,
    },
    Commit {
        id: Option<u32>,
        request_id: String,
        intent: String,
        digest: String,
    },
    Lookup {
        id: Option<u32>,
        request_id: String,
    },
    /// Reads a pending choice's live form to render it; nothing is prepared or kept.
    ChoiceView {
        id: Option<u32>,
        node: String,
        session_id: String,
        generation: u64,
        turn_id: String,
        choice_id: String,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum DecideChoice {
    Approve,
    Deny,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Verb {
    Send,
    Dispatch,
    Stop,
    Interrupt,
    Replace,
    Choose,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum SelectorKind {
    Execution,
}

// These closed structs declare their ASCII keys in RFC 8785 order.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Selector {
    pub generation: u64,
    pub kind: SelectorKind,
    pub session_id: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Target {
    pub endpoint: String,
    pub incarnation: u64,
    pub node: String,
    /// Optional for a plane-A send only; executor commands always carry one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<Selector>,
    pub state_epoch: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Params {
    pub text: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum ExecutorSelector {
    Team {
        team_id: String,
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

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ExecutorTarget {
    pub node: String,
    pub selector: ExecutorSelector,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DispatchParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_revision: Option<String>,
    pub brief: String,
    pub harness: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StopParams {}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ReplaceReason {
    Interrupted,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReplaceParams {
    pub reason: ReplaceReason,
}

/// A `choose` answer: `answers` maps each picked select to its offered values. There is no
/// free-text field. Stored, `answer_digest` replaces `answers` once the command settles.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ChooseParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answers: Option<std::collections::BTreeMap<String, Vec<String>>>,
    pub choice_id: String,
}

/// The executor's bounds on a `choose` answer set.
pub(super) const MAX_CHOICE_SELECTS: usize = 4;
pub(super) const MAX_CHOICE_VALUES: usize = 16;
pub(super) const MAX_CHOICE_VALUE_BYTES: usize = 4096;

fn valid_answers(answers: &std::collections::BTreeMap<String, Vec<String>>) -> bool {
    (1..=MAX_CHOICE_SELECTS).contains(&answers.len())
        && answers.iter().all(|(name, values)| {
            bounded_id(name)
                && (1..=MAX_CHOICE_VALUES).contains(&values.len())
                && values.iter().all(|value| {
                    !value.is_empty()
                        && value.len() <= MAX_CHOICE_VALUE_BYTES
                        && !value.contains('\0')
                })
        })
}

/// The pending choice a `choose` was prepared against, frozen at prepare and compared at commit.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FrozenChoice {
    pub choice_id: String,
    pub expires_at: i64,
    pub policy_revision: String,
    pub request_digest: String,
    pub turn_id: String,
}

/// `sha256(request_digest ‖ 0 ‖ canonical answers)`, salted as the executor salts an option.
pub(super) fn answer_digest(
    request_digest: &str,
    answers: &std::collections::BTreeMap<String, Vec<String>>,
) -> String {
    let mut digest = Sha256::new();
    digest.update(request_digest.as_bytes());
    digest.update([0]);
    digest.update(serde_json::to_vec(answers).expect("answers are plain JSON"));
    hex::encode(digest.finalize())
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub(super) enum ExecutorParams {
    Dispatch(DispatchParams),
    Replace(ReplaceParams),
    Choose(ChooseParams),
    Stop(StopParams),
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ExecutorRequest {
    pub target: ExecutorTarget,
    pub params: ExecutorParams,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<super::executor_wire::TemplateSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_backend: Option<super::executor_wire::ExecutorBackend>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub choice: Option<FrozenChoice>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecutorPrepare {
    params: ExecutorParams,
    request_id: String,
    requested_at: u64,
    target: ExecutorTarget,
    verb: Verb,
}

fn bounded_id(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128 && !value.chars().any(char::is_control)
}

impl ExecutorPrepare {
    fn into_request(self) -> Option<PreparedRequest> {
        if !valid_request_id(&self.request_id) || !authority::valid_node(&self.target.node) {
            return None;
        }
        let (session_id, generation) = match (&self.verb, &self.target.selector, &self.params) {
            (
                Verb::Dispatch,
                ExecutorSelector::Team { team_id },
                ExecutorParams::Dispatch(params),
            ) if bounded_id(team_id)
                && bounded_id(&params.harness)
                && !params.brief.trim().is_empty()
                && params.brief.len() <= MAX_EXECUTOR_TEXT_BYTES
                && params.base_revision.as_deref().is_none_or(|base| {
                    matches!(base.len(), 40 | 64)
                        && base
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                }) =>
            {
                (team_id.clone(), 0)
            }
            (
                Verb::Stop,
                ExecutorSelector::Execution {
                    session_id,
                    generation,
                },
                ExecutorParams::Stop(_),
            ) if bounded_id(session_id) && *generation != 0 => (session_id.clone(), *generation),
            // `{}` decodes as `StopParams` (the params are untagged), so the verb and the
            // `turn` selector, not the params, pick interrupt.
            (
                Verb::Interrupt,
                ExecutorSelector::Turn {
                    session_id,
                    generation,
                    turn_id,
                },
                ExecutorParams::Stop(_),
            ) if bounded_id(session_id) && bounded_id(turn_id) && *generation != 0 => {
                (session_id.clone(), *generation)
            }
            (
                Verb::Replace,
                ExecutorSelector::Execution {
                    session_id,
                    generation,
                },
                ExecutorParams::Replace(_),
            ) if bounded_id(session_id) && *generation != 0 => (session_id.clone(), *generation),
            // The answers are required on the wire; only the stored request drops them.
            (
                Verb::Choose,
                ExecutorSelector::Turn {
                    session_id,
                    generation,
                    turn_id,
                },
                ExecutorParams::Choose(ChooseParams {
                    answer_digest: None,
                    answers: Some(answers),
                    choice_id,
                }),
            ) if bounded_id(session_id)
                && bounded_id(turn_id)
                && bounded_id(choice_id)
                && *generation != 0
                && valid_answers(answers) =>
            {
                (session_id.clone(), *generation)
            }
            _ => return None,
        };
        let inner = SendPreparedRequest {
            target: Target {
                node: self.target.node.clone(),
                endpoint: String::new(),
                incarnation: 0,
                state_epoch: String::new(),
                selector: Some(Selector {
                    generation,
                    kind: SelectorKind::Execution,
                    session_id,
                }),
            },
            params: Params {
                text: String::new(),
            },
            request_id: self.request_id,
            requested_at: self.requested_at,
            executor: Some(Box::new(ExecutorRequest {
                target: self.target,
                params: self.params,
                template: None,
                stop_backend: None,
                choice: None,
            })),
        };
        Some(match self.verb {
            Verb::Dispatch => PreparedRequest::Dispatch(inner),
            Verb::Stop => PreparedRequest::Stop(inner),
            Verb::Interrupt => PreparedRequest::Interrupt(inner),
            Verb::Replace => PreparedRequest::Replace(inner),
            Verb::Choose => PreparedRequest::Choose(inner),
            Verb::Send => return None,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "verb", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum PreparedRequest {
    Send(SendPreparedRequest),
    Dispatch(SendPreparedRequest),
    Stop(SendPreparedRequest),
    Interrupt(SendPreparedRequest),
    Replace(SendPreparedRequest),
    Choose(SendPreparedRequest),
    Decide(DecidePreparedRequest),
}

impl PreparedRequest {
    pub(super) fn canonical_bytes(&self) -> Vec<u8> {
        StoredCommandRequest::from_prepared_unfrozen(self).canonical_bytes()
    }
    pub(super) fn client_digest(&self) -> String {
        let ex = match self {
            Self::Send(s)
            | Self::Dispatch(s)
            | Self::Stop(s)
            | Self::Interrupt(s)
            | Self::Replace(s)
            | Self::Choose(s) => s.executor.as_ref(),
            Self::Decide(_) => None,
        };
        if ex.is_none_or(|executor| executor.template.is_none()) {
            return self.digest();
        }
        let mut unbound = self.clone();
        match &mut unbound {
            Self::Send(s)
            | Self::Dispatch(s)
            | Self::Stop(s)
            | Self::Interrupt(s)
            | Self::Replace(s)
            | Self::Choose(s) => {
                s.executor.as_mut().unwrap().template = None;
            }
            Self::Decide(_) => {}
        }
        unbound.digest()
    }
    pub(super) fn digest(&self) -> String {
        format!(
            "sha256:{}",
            hex::encode(Sha256::digest(self.canonical_bytes()))
        )
    }

    pub(super) fn request_id(&self) -> &str {
        match self {
            Self::Send(r)
            | Self::Dispatch(r)
            | Self::Stop(r)
            | Self::Interrupt(r)
            | Self::Replace(r)
            | Self::Choose(r) => &r.request_id,
            Self::Decide(r) => &r.request_id,
        }
    }

    pub(super) fn requested_at(&self) -> u64 {
        match self {
            Self::Send(r)
            | Self::Dispatch(r)
            | Self::Stop(r)
            | Self::Interrupt(r)
            | Self::Replace(r)
            | Self::Choose(r) => r.requested_at,
            Self::Decide(r) => r.requested_at,
        }
    }
    pub(super) fn node(&self) -> &str {
        match self {
            Self::Send(r)
            | Self::Dispatch(r)
            | Self::Stop(r)
            | Self::Interrupt(r)
            | Self::Replace(r)
            | Self::Choose(r) => &r.target.node,
            Self::Decide(r) => &r.target.node,
        }
    }
    pub(super) fn endpoint(&self) -> Option<&str> {
        match self {
            Self::Send(r)
            | Self::Dispatch(r)
            | Self::Stop(r)
            | Self::Interrupt(r)
            | Self::Replace(r)
            | Self::Choose(r) => Some(&r.target.endpoint),
            Self::Decide(_) => None,
        }
    }
    pub(super) fn verb_str(&self) -> &'static str {
        match self {
            Self::Send(_) => "send",
            Self::Dispatch(_) => "dispatch",
            Self::Stop(_) => "stop",
            Self::Interrupt(_) => "interrupt",
            Self::Replace(_) => "replace",
            Self::Choose(_) => "choose",
            Self::Decide(_) => "decide",
        }
    }
    pub(super) fn valid(&self) -> bool {
        match self {
            Self::Send(r) => {
                r.executor.is_none()
                    && valid_request_id(&r.request_id)
                    && authority::valid_endpoint(&r.target.node, &r.target.endpoint)
                    && valid_request_id(&r.target.state_epoch)
                    && r.target.selector.as_ref().is_none_or(valid_selector)
                    && !r.params.text.is_empty()
                    && r.params.text.len() <= MAX_EXECUTOR_TEXT_BYTES
            }
            Self::Dispatch(r)
            | Self::Stop(r)
            | Self::Interrupt(r)
            | Self::Replace(r)
            | Self::Choose(r) => {
                valid_request_id(&r.request_id)
                    && authority::valid_endpoint(&r.target.node, &r.target.endpoint)
                    && valid_request_id(&r.target.state_epoch)
                    && r.target.selector.as_ref().is_some_and(|selector| {
                        !selector.session_id.is_empty()
                            && selector.session_id.len() <= 128
                            && !selector.session_id.chars().any(char::is_control)
                    })
            }
            Self::Decide(r) => {
                valid_request_id(&r.request_id)
                    && authority::valid_node(&r.target.node)
                    && valid_selector(&r.target.selector)
                    && !r.params.approval_ref.is_empty()
                    && r.params.approval_ref.len() <= 128
                    && !r.params.approval_ref.chars().any(char::is_control)
                    && !r.params.tool_label.is_empty()
                    && r.params.tool_label.len() <= 32
                    && r.params.expires_at >= 0
            }
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SendPreparedRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executor: Option<Box<ExecutorRequest>>,
    pub params: Params,
    pub request_id: String,
    pub requested_at: u64,
    pub target: Target,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DecideParams {
    pub approval_ref: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub review_detail: bool,
    pub decision: DecideChoice,
    pub expires_at: i64,
    pub tool_label: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DecideTarget {
    pub node: String,
    pub selector: Selector,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DecidePreparedRequest {
    pub params: DecideParams,
    pub request_id: String,
    pub requested_at: u64,
    pub target: DecideTarget,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FrozenApproval {
    pub approval_id: String,
    pub expires_at: i64,
    pub generation: u64,
    pub operation_digest: String,
    pub option_id: String,
    pub policy_revision: String,
    pub session_id: String,
    pub turn_id: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FrozenDecide {
    pub approval: FrozenApproval,
    pub request: DecidePreparedRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_actor: Option<super::executor_wire::DecideActor>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "verb", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum StoredCommandRequest {
    Send(SendPreparedRequest),
    Dispatch(SendPreparedRequest),
    Stop(SendPreparedRequest),
    Interrupt(SendPreparedRequest),
    Replace(SendPreparedRequest),
    Choose(SendPreparedRequest),
    Decide(FrozenDecide),
}

impl StoredCommandRequest {
    fn from_prepared_unfrozen(p: &PreparedRequest) -> Self {
        match p {
            PreparedRequest::Send(s) => Self::Send(s.clone()),
            PreparedRequest::Dispatch(s) => Self::Dispatch(s.clone()),
            PreparedRequest::Stop(s) => Self::Stop(s.clone()),
            PreparedRequest::Interrupt(s) => Self::Interrupt(s.clone()),
            PreparedRequest::Replace(s) => Self::Replace(s.clone()),
            PreparedRequest::Choose(s) => Self::Choose(s.clone()),
            PreparedRequest::Decide(d) => Self::Decide(FrozenDecide {
                remote_actor: None,
                approval: FrozenApproval {
                    approval_id: String::new(),
                    expires_at: 0,
                    generation: 0,
                    operation_digest: String::new(),
                    option_id: String::new(),
                    policy_revision: String::new(),
                    session_id: String::new(),
                    turn_id: String::new(),
                },
                request: d.clone(),
            }),
        }
    }

    pub(super) fn canonical_bytes(&self) -> Vec<u8> {
        self.serialized(false)
    }

    /// What the store keeps: the canonical form, plus a `choose`'s answers until it settles.
    pub(super) fn storage_bytes(&self) -> Vec<u8> {
        self.serialized(true)
    }

    fn serialized(&self, keep_answers: bool) -> Vec<u8> {
        #[derive(Serialize)]
        struct CanonicalSend<'a> {
            #[serde(skip_serializing_if = "Option::is_none")]
            executor: &'a Option<Box<ExecutorRequest>>,
            params: &'a Params,
            request_id: &'a str,
            requested_at: u64,
            target: &'a Target,
            verb: &'static str,
        }
        #[derive(Serialize)]
        struct CanonicalDecide<'a> {
            approval: &'a FrozenApproval,
            #[serde(skip_serializing_if = "Option::is_none")]
            remote_actor: &'a Option<super::executor_wire::DecideActor>,
            request: &'a DecidePreparedRequest,
            verb: &'static str,
        }
        match self {
            Self::Send(s)
            | Self::Dispatch(s)
            | Self::Stop(s)
            | Self::Interrupt(s)
            | Self::Replace(s)
            | Self::Choose(s) => serde_json::to_vec(&CanonicalSend {
                // A choose digest covers `answer_digest`, never the raw answers, so dropping
                // them once the command settles leaves every digest unchanged.
                executor: &s.executor.as_ref().map(|executor| {
                    let mut executor = executor.clone();
                    if let ExecutorParams::Choose(params) = &mut executor.params {
                        if !keep_answers {
                            params.answers = None;
                        }
                    }
                    executor
                }),
                params: &s.params,
                request_id: &s.request_id,
                requested_at: s.requested_at,
                target: &s.target,
                verb: self.verb_str(),
            })
            .expect("canonical send request contains only safe JSON"),
            Self::Decide(f) => serde_json::to_vec(&CanonicalDecide {
                approval: &f.approval,
                remote_actor: &f.remote_actor,
                request: &f.request,
                verb: "decide",
            })
            .expect("stored decide request contains only safe JSON"),
        }
    }

    pub(super) fn digest(&self) -> String {
        format!(
            "sha256:{}",
            hex::encode(Sha256::digest(self.canonical_bytes()))
        )
    }

    pub(super) fn client_digest(&self) -> String {
        let ex = match self {
            Self::Send(s)
            | Self::Dispatch(s)
            | Self::Stop(s)
            | Self::Interrupt(s)
            | Self::Replace(s)
            | Self::Choose(s) => s.executor.as_ref(),
            Self::Decide(_) => None,
        };
        if ex.is_none_or(|executor| executor.template.is_none()) {
            return self.digest();
        }
        let mut unbound = self.clone();
        match &mut unbound {
            Self::Send(s)
            | Self::Dispatch(s)
            | Self::Stop(s)
            | Self::Interrupt(s)
            | Self::Replace(s)
            | Self::Choose(s) => {
                s.executor.as_mut().unwrap().template = None;
            }
            Self::Decide(_) => {}
        }
        unbound.digest()
    }

    pub(super) fn request_id(&self) -> &str {
        match self {
            Self::Send(r)
            | Self::Dispatch(r)
            | Self::Stop(r)
            | Self::Interrupt(r)
            | Self::Replace(r)
            | Self::Choose(r) => &r.request_id,
            Self::Decide(f) => &f.request.request_id,
        }
    }

    pub(super) fn requested_at(&self) -> u64 {
        match self {
            Self::Send(r)
            | Self::Dispatch(r)
            | Self::Stop(r)
            | Self::Interrupt(r)
            | Self::Replace(r)
            | Self::Choose(r) => r.requested_at,
            Self::Decide(f) => f.request.requested_at,
        }
    }

    pub(super) fn node(&self) -> &str {
        match self {
            Self::Send(r)
            | Self::Dispatch(r)
            | Self::Stop(r)
            | Self::Interrupt(r)
            | Self::Replace(r)
            | Self::Choose(r) => &r.target.node,
            Self::Decide(f) => &f.request.target.node,
        }
    }

    pub(super) fn endpoint(&self) -> Option<&str> {
        match self {
            Self::Send(r)
            | Self::Dispatch(r)
            | Self::Stop(r)
            | Self::Interrupt(r)
            | Self::Replace(r)
            | Self::Choose(r) => Some(&r.target.endpoint),
            Self::Decide(_) => None,
        }
    }

    pub(super) fn verb_str(&self) -> &'static str {
        match self {
            Self::Send(_) => "send",
            Self::Dispatch(_) => "dispatch",
            Self::Stop(_) => "stop",
            Self::Interrupt(_) => "interrupt",
            Self::Replace(_) => "replace",
            Self::Choose(_) => "choose",
            Self::Decide(_) => "decide",
        }
    }

    pub(super) fn is_executor(&self) -> bool {
        matches!(
            self,
            Self::Dispatch(_)
                | Self::Stop(_)
                | Self::Interrupt(_)
                | Self::Replace(_)
                | Self::Choose(_)
        )
    }
}

fn valid_selector(selector: &Selector) -> bool {
    selector.generation != 0
        && !selector.session_id.is_empty()
        && selector.session_id.len() <= 128
        && !selector.session_id.chars().any(char::is_control)
}

pub(super) fn valid_request_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommitFields {
    request_id: String,
    intent: String,
    digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LookupFields {
    request_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChoiceViewFields {
    node: String,
    session_id: String,
    generation: u64,
    turn_id: String,
    choice_id: String,
}

pub(super) fn decode(
    bytes: &[u8],
    depth: usize,
    strings: usize,
    carrier: Carrier,
) -> Result<CommandRequest, RequestError> {
    let bad = |reply| RequestError {
        code: Code::BadMessage,
        reply,
    };
    // serde_json rejects malformed UTF-8 and lone surrogates. The bounded
    // visitor also rejects signed or floating-point numeric token spellings.
    let Value::Object(mut fields) = bounded_json(bytes, depth, strings).map_err(|_| bad(None))?
    else {
        return Err(bad(None));
    };
    let id = match (carrier, fields.remove("id")) {
        (Carrier::Http, None) => None,
        (Carrier::WebSocket, Some(id)) => Some(
            id.as_u64()
                .filter(|id| (1..=i32::MAX as u64).contains(id))
                .ok_or_else(|| bad(None))? as u32,
        ),
        _ => return Err(bad(None)),
    };
    if fields.remove("v").and_then(|v| v.as_u64()) != Some(1) {
        return Err(bad(id));
    }
    let kind = fields.remove("type").ok_or_else(|| bad(id))?;
    let value = Value::Object(fields);
    match kind.as_str() {
        Some("prepare") => {
            let request = if matches!(
                value["verb"].as_str(),
                Some("dispatch" | "stop" | "interrupt" | "replace" | "choose")
            ) {
                serde_json::from_value::<ExecutorPrepare>(value)
                    .map_err(|_| bad(id))?
                    .into_request()
                    .ok_or_else(|| bad(id))?
            } else {
                if value.get("executor").is_some() {
                    return Err(bad(id));
                }
                let request: PreparedRequest =
                    serde_json::from_value(value).map_err(|_| bad(id))?;
                if !request.valid() {
                    return Err(bad(id));
                }
                request
            };
            Ok(CommandRequest::Prepare { id, request })
        }
        Some("commit") => {
            let fields: CommitFields = serde_json::from_value(value).map_err(|_| bad(id))?;
            if !valid_request_id(&fields.request_id) {
                return Err(bad(id));
            }
            Ok(CommandRequest::Commit {
                id,
                request_id: fields.request_id,
                intent: fields.intent,
                digest: fields.digest,
            })
        }
        Some("label_set") if carrier == Carrier::WebSocket => {
            let edit: crate::labels::management::Edit =
                serde_json::from_value(value).map_err(|_| bad(id))?;
            if !edit.valid() || !authority::valid_endpoint(&edit.node, &edit.endpoint) {
                return Err(bad(id));
            }
            Ok(CommandRequest::LabelSet { id, edit })
        }
        Some("choice_view") if carrier == Carrier::WebSocket => {
            let fields: ChoiceViewFields = serde_json::from_value(value).map_err(|_| bad(id))?;
            if !authority::valid_node(&fields.node)
                || !bounded_id(&fields.session_id)
                || !bounded_id(&fields.turn_id)
                || !bounded_id(&fields.choice_id)
                || fields.generation == 0
            {
                return Err(bad(id));
            }
            Ok(CommandRequest::ChoiceView {
                id,
                node: fields.node,
                session_id: fields.session_id,
                generation: fields.generation,
                turn_id: fields.turn_id,
                choice_id: fields.choice_id,
            })
        }
        Some("lookup") if carrier == Carrier::WebSocket => {
            let fields: LookupFields = serde_json::from_value(value).map_err(|_| bad(id))?;
            if !valid_request_id(&fields.request_id) {
                return Err(bad(id));
            }
            Ok(CommandRequest::Lookup {
                id,
                request_id: fields.request_id,
            })
        }
        _ => Err(bad(id)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PREPARE: &str = r#"{"v":1,"type":"prepare","id":6,"request_id":"6f1e2d3c4b5a69788796a5b4c3d2e1f0","requested_at":1795000000500,"verb":"send","target":{"node":"laptop","endpoint":"claude-1@laptop","state_epoch":"0a1b2c3d4e5f60718293a4b5c6d7e8f9","incarnation":3,"selector":{"kind":"execution","session_id":"exec-alpha","generation":7}},"params":{"text":"Check the task status."}}"#;

    fn parse(bytes: &[u8]) -> Result<CommandRequest, RequestError> {
        decode(bytes, 16, 4096, Carrier::WebSocket)
    }

    fn prep(bytes: &[u8]) -> SendPreparedRequest {
        let CommandRequest::Prepare {
            id: Some(6),
            request: PreparedRequest::Send(request),
        } = parse(bytes).unwrap()
        else {
            panic!("expected correlated send prepare")
        };
        request
    }

    #[test]
    fn oq13_generation_spellings_and_range() {
        for invalid in [
            "7.0",
            "7e0",
            "-0",
            "0",
            "-1",
            "1.5",
            "\"7\"",
            "9007199254740992",
        ] {
            let raw = PREPARE.replace("\"generation\":7", &format!("\"generation\":{invalid}"));
            assert_eq!(
                parse(raw.as_bytes()).err().map(|error| error.code),
                Some(Code::BadMessage),
                "accepted invalid generation {invalid}"
            );
        }
        for generation in [1_u64, (1 << 53) - 1] {
            let raw = PREPARE.replace("\"generation\":7", &format!("\"generation\":{generation}"));
            let request = prep(raw.as_bytes());
            assert_eq!(
                request.target.selector.as_ref().unwrap().generation,
                generation
            );
            assert!(String::from_utf8(
                StoredCommandRequest::Send(request.clone()).canonical_bytes()
            )
            .unwrap()
            .contains(&format!("\"generation\":{generation}")));
        }
    }

    #[test]
    fn oq13_unsigned_fields_reject_noncanonical_zero() {
        for original in [r#""incarnation":3"#, r#""requested_at":1795000000500"#] {
            let field = original.split(':').next().unwrap();
            let zero = PREPARE.replace(original, &format!("{field}:0"));
            assert!(parse(zero.as_bytes()).is_ok(), "canonical zero {field}");
            for invalid in ["-0", "0.0"] {
                let raw = PREPARE.replace(original, &format!("{field}:{invalid}"));
                assert_eq!(
                    parse(raw.as_bytes()).err().map(|error| error.code),
                    Some(Code::BadMessage),
                    "accepted noncanonical zero spelling {field}:{invalid}"
                );
            }
        }
    }

    #[test]
    fn oq13_executor_text_limit_applies_with_raised_string_limit() {
        let at_limit = "é".repeat(MAX_EXECUTOR_TEXT_BYTES / 2);
        let raw = PREPARE.replace("Check the task status.", &at_limit);
        let raised_limit = MAX_EXECUTOR_TEXT_BYTES + 1;
        let CommandRequest::Prepare {
            request: PreparedRequest::Send(request),
            ..
        } = decode(raw.as_bytes(), 16, raised_limit, Carrier::WebSocket).unwrap()
        else {
            panic!("expected prepare at the executor text limit");
        };
        assert_eq!(request.params.text.len(), MAX_EXECUTOR_TEXT_BYTES);

        let over_limit = PREPARE.replace("Check the task status.", &(at_limit + "x"));
        assert_eq!(
            decode(over_limit.as_bytes(), 16, raised_limit, Carrier::WebSocket)
                .err()
                .map(|error| error.code),
            Some(Code::BadMessage),
            "accepted text one byte over the executor limit"
        );
    }

    #[test]
    fn oq13_session_id_limits_utf8_bytes() {
        let at_limit = "é".repeat(64);
        let raw = PREPARE.replace("exec-alpha", &at_limit);
        assert_eq!(
            prep(raw.as_bytes()).target.selector.unwrap().session_id,
            at_limit
        );
        let over_limit = PREPARE.replace("exec-alpha", &(at_limit + "x"));
        assert_eq!(
            parse(over_limit.as_bytes()).err().map(|error| error.code),
            Some(Code::BadMessage),
            "accepted a 129-byte executor session ID"
        );
    }

    #[test]
    fn oq13_decoder_rejects_lone_surrogates() {
        for invalid in [r#"\uD800"#, r#"\uDC00"#] {
            let raw = PREPARE.replace("Check the task status.", invalid);
            assert_eq!(parse(raw.as_bytes()).unwrap_err().code, Code::BadMessage);
        }
        let marker = "Check the task status.";
        let start = PREPARE.find(marker).unwrap();
        let mut raw = PREPARE.as_bytes().to_vec();
        raw.splice(start..start + marker.len(), [0xed, 0xa0, 0x80]);
        assert_eq!(parse(&raw).unwrap_err().code, Code::BadMessage);
        let pair = PREPARE.replace(marker, r#"\uD83D\uDE00"#);
        assert_eq!(prep(pair.as_bytes()).params.text, "😀");
    }

    #[test]
    fn oq13_closed_send_schema() {
        for verb in [
            "dispatch",
            "steer",
            "interrupt",
            "replace",
            "resume",
            "stop",
            "status",
            "result",
            "approve",
            "invalid",
        ] {
            let raw = PREPARE.replace("\"verb\":\"send\"", &format!("\"verb\":\"{verb}\""));
            assert_eq!(parse(raw.as_bytes()).unwrap_err().code, Code::BadMessage);
        }
        for raw in [
            PREPARE.replace("\"text\":\"Check the task status.\"", "\"text\":\"\""),
            PREPARE.replace(
                "\"text\":\"Check the task status.\"",
                "\"prefer_live\":true",
            ),
            PREPARE.replace("\"text\":", "\"prefer_live\":false,\"text\":"),
            PREPARE.replace("\"params\":", "\"deadline\":1,\"params\":"),
            PREPARE.replace("\"kind\":\"execution\"", "\"kind\":\"session\""),
            PREPARE.replace("\"generation\":7", "\"generation\":7,\"extra\":true"),
            PREPARE.replace("\"generation\":7", "\"generation\":7,\"generation\":8"),
        ] {
            assert_eq!(parse(raw.as_bytes()).unwrap_err().code, Code::BadMessage);
        }
    }

    #[test]
    fn command_carriers_bind_their_own_correlations() {
        let commit = br#"{"v":1,"type":"commit","request_id":"6f1e2d3c4b5a69788796a5b4c3d2e1f0","intent":"bound","digest":"digest"}"#;
        assert!(matches!(
            decode(commit, 16, 4096, Carrier::Http).unwrap(),
            CommandRequest::Commit { id: None, intent, digest, .. }
                if intent == "bound" && digest == "digest"
        ));
        let lookup =
            r#"{"v":1,"type":"lookup","id":1,"request_id":"6f1e2d3c4b5a69788796a5b4c3d2e1f0"}"#;
        assert!(matches!(
            parse(lookup.as_bytes()).unwrap(),
            CommandRequest::Lookup { id: Some(1), request_id }
                if valid_request_id(&request_id)
        ));
        let lookup = lookup.replace(r#""id":1,"#, "");
        assert_eq!(
            decode(lookup.as_bytes(), 16, 4096, Carrier::Http)
                .unwrap_err()
                .code,
            Code::BadMessage
        );
    }

    #[test]
    fn oq13_digest_matches_frozen_selector_and_http_prepare() {
        let ws = prep(PREPARE.as_bytes());
        let http = PREPARE.replace("\"id\":6,", "");
        let CommandRequest::Prepare {
            id: None,
            request: PreparedRequest::Send(request),
        } = decode(http.as_bytes(), 16, 4096, Carrier::Http).unwrap()
        else {
            panic!("expected uncorrelated prepare")
        };
        assert_eq!(ws, request);
        let expected = "sha256:b7143a78da92c0e677f539819c4faf4342bd612b0448e18b5d3c5ebe1585e5a5";
        assert_eq!(
            PreparedRequest::Send(request.clone()).digest(),
            expected,
            "canonical digest lost its selector"
        );
        let rebound = PREPARE.replace("\"generation\":7", "\"generation\":8");
        assert_ne!(
            PreparedRequest::Send(prep(rebound.as_bytes())).digest(),
            expected
        );
        assert_eq!(
            decode(PREPARE.as_bytes(), 16, 4096, Carrier::Http)
                .unwrap_err()
                .code,
            Code::BadMessage
        );
        assert_eq!(parse(http.as_bytes()).unwrap_err().code, Code::BadMessage);

        let vectors: Value = serde_json::from_slice(include_bytes!(
            "../../tests/vectors/mission-control/v1/OQ13.json"
        ))
        .unwrap();
        for (input, output, carrier) in [
            ("c1_prepare", "c2_prepared", Carrier::WebSocket),
            (
                "c6_prepare_alternate",
                "c6_prepared_alternate",
                Carrier::WebSocket,
            ),
            ("c7_prepare", "c7_prepared", Carrier::Http),
        ] {
            let raw = serde_json::to_vec(&vectors[input]).unwrap();
            let CommandRequest::Prepare { request, .. } = decode(&raw, 16, 4096, carrier).unwrap()
            else {
                panic!("vector must be a prepare");
            };
            assert_eq!(
                request.digest(),
                vectors[output]["digest"],
                "canonical digest lost its selector"
            );
            let selector = match &request {
                PreparedRequest::Send(s)
                | PreparedRequest::Dispatch(s)
                | PreparedRequest::Stop(s)
                | PreparedRequest::Interrupt(s)
                | PreparedRequest::Replace(s)
                | PreparedRequest::Choose(s) => s.target.selector.as_ref().unwrap(),
                PreparedRequest::Decide(d) => &d.target.selector,
            };
            assert_eq!(
                serde_json::to_value(selector).unwrap(),
                vectors[output]["presentation"]["selector"]
            );
        }
        for (input, prepared, carrier) in [
            ("c6_commit", "c6_prepared_alternate", Carrier::WebSocket),
            ("c8_commit", "c7_prepared", Carrier::Http),
        ] {
            let raw = serde_json::to_vec(&vectors[input]).unwrap();
            let CommandRequest::Commit {
                intent,
                digest,
                request_id,
                ..
            } = decode(&raw, 16, 4096, carrier).unwrap()
            else {
                panic!("vector must be a commit");
            };
            assert_eq!(intent, vectors[prepared]["intent"]);
            assert_eq!(digest, vectors[prepared]["digest"]);
            assert_eq!(request_id, vectors[prepared]["request_id"]);
        }
        for (key, code) in [("c6_conflict", "conflict"), ("c9_conflict", "conflict")] {
            assert_eq!(vectors[key]["code"], code);
            assert!(vectors[key].get("target").is_none());
        }
        assert_eq!(vectors["c8_held"]["outcome"], "held");
    }

    // A2: interrupt decodes only with a `turn` selector and empty params, and its verb is the
    // stored request's tag; every other pairing is `bad_message`.
    #[test]
    fn lc_interrupt_decode_pairs_the_verb_with_the_turn_selector() {
        let turn = serde_json::json!({"kind":"turn","session_id":"s","generation":1,"turn_id":"t"});
        let execution = serde_json::json!({"kind":"execution","session_id":"s","generation":1});
        let prepare = |verb: &str, selector: &Value, params: Value| {
            let wire = serde_json::json!({
                "v":1,"type":"prepare","verb":verb,"request_id":"0".repeat(32),"requested_at":1,
                "target":{"node":"fixture.node","selector":selector},"params":params
            });
            decode(&serde_json::to_vec(&wire).unwrap(), 16, 4096, Carrier::Http)
        };
        let Ok(CommandRequest::Prepare {
            request: PreparedRequest::Interrupt(request),
            ..
        }) = prepare("interrupt", &turn, serde_json::json!({}))
        else {
            panic!("interrupt with a turn selector did not decode as interrupt")
        };
        let executor = request.executor.as_ref().unwrap();
        assert_eq!(
            serde_json::to_value(&executor.target.selector).unwrap(),
            turn
        );
        let stored = StoredCommandRequest::Interrupt(request);
        assert_eq!(stored.verb_str(), "interrupt");
        assert!(stored.is_executor());
        assert!(String::from_utf8(stored.canonical_bytes())
            .unwrap()
            .contains("\"verb\":\"interrupt\""));
        for (verb, selector, params) in [
            ("interrupt", &execution, serde_json::json!({})),
            ("stop", &turn, serde_json::json!({})),
            ("interrupt", &turn, serde_json::json!({"mode":"graceful"})),
            ("interrupt", &turn, serde_json::json!({"text":"x"})),
        ] {
            assert_eq!(
                prepare(verb, selector, params.clone())
                    .err()
                    .map(|e| e.code),
                Some(Code::BadMessage),
                "{verb} {selector} {params}"
            );
        }
        let empty_turn =
            serde_json::json!({"kind":"turn","session_id":"s","generation":1,"turn_id":""});
        assert_eq!(
            prepare("interrupt", &empty_turn, serde_json::json!({}))
                .err()
                .map(|e| e.code),
            Some(Code::BadMessage)
        );
        assert!(prepare("stop", &execution, serde_json::json!({})).is_ok());
    }

    #[test]
    fn lc_b2_replace_decode_requires_execution_selector_and_interrupted_reason() {
        let execution = serde_json::json!({"kind":"execution","session_id":"s","generation":1});
        let turn = serde_json::json!({"kind":"turn","session_id":"s","generation":1,"turn_id":"t"});
        let prepare = |selector: &serde_json::Value, params: serde_json::Value| {
            let raw = serde_json::json!({
                "id": 1,
                "v": 1, "type": "prepare", "verb": "replace",
                "request_id": "0102030405060708090a0b0c0d0e0f10",
                "requested_at": 1_700_000_000_000_u64,
                "target": {"node": "cortex.example", "selector": selector},
                "params": params,
            });
            parse(raw.to_string().as_bytes())
        };
        let Ok(CommandRequest::Prepare {
            request: PreparedRequest::Replace(request),
            ..
        }) = prepare(&execution, serde_json::json!({"reason":"interrupted"}))
        else {
            panic!("replace with execution selector and interrupted reason did not decode")
        };
        let stored = StoredCommandRequest::Replace(request);
        assert_eq!(stored.verb_str(), "replace");
        assert!(stored.is_executor());
        assert!(String::from_utf8(stored.canonical_bytes())
            .unwrap()
            .contains("\"verb\":\"replace\""));
        for (selector, params) in [
            (&turn, serde_json::json!({"reason":"interrupted"})),
            (&execution, serde_json::json!({"reason":"operator"})),
            (
                &execution,
                serde_json::json!({"reason":"context_exhausted"}),
            ),
            (&execution, serde_json::json!({})),
            (
                &execution,
                serde_json::json!({"reason":"interrupted","note":"x"}),
            ),
        ] {
            assert_eq!(
                prepare(selector, params.clone()).err().map(|e| e.code),
                Some(Code::BadMessage),
                "{selector} {params}"
            );
        }
    }

    // K2: choose decodes only with a `turn` selector and a bounded `{choice_id, answers}`;
    // every other pairing, a missing `answers`, a text field, a client `answer_digest`, more
    // than four selects, an empty value list and an oversized or NUL value are `bad_message`.
    #[test]
    fn mc_choose_decode_pairs_the_verb_with_the_turn_selector_and_bounded_answers() {
        let turn = serde_json::json!({"kind":"turn","session_id":"s","generation":1,"turn_id":"t"});
        let execution = serde_json::json!({"kind":"execution","session_id":"s","generation":1});
        let prepare = |verb: &str, selector: &Value, params: Value| {
            let wire = serde_json::json!({
                "v":1,"type":"prepare","verb":verb,"request_id":"0".repeat(32),"requested_at":1,
                "target":{"node":"fixture.node","selector":selector},"params":params
            });
            decode(&serde_json::to_vec(&wire).unwrap(), 16, 8192, Carrier::Http)
        };
        let ok = serde_json::json!({"choice_id":"c","answers":{"q":["v"]}});
        let Ok(CommandRequest::Prepare {
            request: PreparedRequest::Choose(request),
            ..
        }) = prepare("choose", &turn, ok.clone())
        else {
            panic!("choose with a turn selector did not decode as choose")
        };
        let stored = StoredCommandRequest::Choose(request);
        assert_eq!(stored.verb_str(), "choose");
        assert!(stored.is_executor());
        let canonical = String::from_utf8(stored.canonical_bytes()).unwrap();
        assert!(canonical.contains("\"verb\":\"choose\""));
        assert!(!canonical.contains("\"answers\""), "{canonical}");
        assert!(String::from_utf8(stored.storage_bytes())
            .unwrap()
            .contains("\"answers\":{\"q\":[\"v\"]}"));
        let five: serde_json::Map<String, Value> = (0..5)
            .map(|i| (format!("q{i}"), serde_json::json!(["v"])))
            .collect();
        for (verb, selector, params) in [
            ("choose", &execution, ok.clone()),
            ("interrupt", &turn, ok.clone()),
            ("choose", &turn, serde_json::json!({})),
            ("choose", &turn, serde_json::json!({"choice_id":"c"})),
            (
                "choose",
                &turn,
                serde_json::json!({"choice_id":"c","answers":{"q":["v"]},"text":"x"}),
            ),
            (
                "choose",
                &turn,
                serde_json::json!({"choice_id":"c","answers":{"q":["v"]},"answer_digest":"d"}),
            ),
            (
                "choose",
                &turn,
                serde_json::json!({"choice_id":"c","answers":five}),
            ),
            (
                "choose",
                &turn,
                serde_json::json!({"choice_id":"c","answers":{"q":[]}}),
            ),
            (
                "choose",
                &turn,
                serde_json::json!({"choice_id":"c","answers":{}}),
            ),
            (
                "choose",
                &turn,
                serde_json::json!({"choice_id":"c","answers":{"q":["x".repeat(4097)]}}),
            ),
            (
                "choose",
                &turn,
                serde_json::json!({"choice_id":"c","answers":{"q":["a\u{0}b"]}}),
            ),
            (
                "choose",
                &turn,
                serde_json::json!({"choice_id":"","answers":{"q":["v"]}}),
            ),
        ] {
            assert_eq!(
                prepare(verb, selector, params.clone())
                    .err()
                    .map(|e| e.code),
                Some(Code::BadMessage),
                "{verb} {selector} {params}"
            );
        }
        let at_bound: Vec<String> = (0..16)
            .map(|i| format!("{i}{}", "x".repeat(4094)))
            .collect();
        assert!(prepare(
            "choose",
            &turn,
            serde_json::json!({"choice_id":"c","answers":{"q":at_bound}})
        )
        .is_ok());
        assert!(prepare("interrupt", &turn, serde_json::json!({})).is_ok());
    }
}
