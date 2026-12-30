use crate::{
    acp::{ApprovalRequiredProvenance, PermissionOption},
    control::ErrorCode,
    framing::RequestId,
    lifecycle::NativeBinding,
    protocol::{Action, ControlRequest, Target},
};
use rusqlite::{params, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use sha2::Digest;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalChannelConfirmation {
    pub approval_id: String,
    pub operation_digest: String,
    pub confirmed_at: i64,
}
impl ApprovalChannelConfirmation {
    pub(crate) fn validate(&self, request: &ControlRequest, now: i64) -> Result<(), ErrorCode> {
        let Action::Approve(args) = &request.action else {
            return Err(ErrorCode::ApprovalChannelRequired);
        };
        if self.approval_id != args.approval_id || self.operation_digest != args.operation_digest {
            return Err(ErrorCode::ApprovalChannelRequired);
        }
        match now.checked_sub(self.confirmed_at) {
            Some(0..=30) => Ok(()),
            Some(31..) => Err(ErrorCode::DeadlineExpired),
            _ => Err(ErrorCode::ApprovalChannelRequired),
        }
    }
}

/// Who may answer a parked native permission request, and who is told that one waits.
/// Absent from the owner configuration, it is approval-channel-only with nobody notified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalPolicy {
    pub approvers: Vec<ApproverSelector>,
    #[serde(default)]
    pub notify: Vec<String>,
}
impl Default for ApprovalPolicy {
    fn default() -> Self {
        Self {
            approvers: vec![ApproverSelector::Operator {}],
            notify: vec![],
        }
    }
}
/// An exact-match approver selector; there is no wildcard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ApproverSelector {
    /// The approval channel: the approval socket, the approval credential and a fresh confirmation.
    #[serde(alias = "human")]
    Operator {},
    /// A verified, named xmsg principal on the lifecycle door. Not admissible yet.
    Agent { principal: String },
    /// An owner-authorized role held by a daemon-verified main session.
    Role { name: String },
    /// Another user's decision. Reserved: no verified remote decision path exists.
    User {
        user: String,
        #[serde(default)]
        node: Option<String>,
    },
}
// Each address costs one bounded send while the session loop waits, so the list stays short.
pub(crate) const MAX_NOTIFY: usize = 8;
impl ApprovalPolicy {
    /// Why `check` refuses this policy, or `None`. Each named refusal is checked before the
    /// blanket refusal of agent selectors, so a test can tell them apart.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn refusal_with_bridge(&self, bridge_configured: bool) -> Option<&'static str> {
        self.refusal_with_bridge_and_owner_trust(bridge_configured, false)
    }

    pub(crate) fn refusal_with_bridge_and_owner_trust(
        &self,
        bridge_configured: bool,
        owner_trust: bool,
    ) -> Option<&'static str> {
        if self.approvers.is_empty() {
            return Some("empty_approvers");
        }
        for (index, selector) in self.approvers.iter().enumerate() {
            if self.approvers[..index].contains(selector) {
                return Some("duplicate_approver");
            }
            match selector {
                ApproverSelector::Operator {} => {}
                ApproverSelector::Agent { principal } if principal == "*" => {
                    return Some("wildcard_approver")
                }
                ApproverSelector::Agent { principal }
                    if principal == crate::auth::OWNER_PRINCIPAL =>
                {
                    return Some("owner_is_never_an_agent_approver")
                }
                ApproverSelector::Agent { .. } => {
                    if !bridge_configured {
                        return Some("agent_approver_unavailable");
                    }
                }
                ApproverSelector::Role { name } if name == "*" => return Some("wildcard_approver"),
                ApproverSelector::Role { name } if name == crate::auth::OWNER_PRINCIPAL => {
                    return Some("owner_is_never_a_role_approver")
                }
                ApproverSelector::Role { name }
                    if name.trim().is_empty()
                        || name.len() > 128
                        || name.chars().any(char::is_control) =>
                {
                    return Some("invalid_role_approver")
                }
                ApproverSelector::Role { .. } => {
                    if !owner_trust {
                        return Some("role_approver_requires_owner_trust");
                    }
                }
                ApproverSelector::User { .. } => return Some("remote_user_unavailable"),
            }
        }
        if self.notify.len() > MAX_NOTIFY {
            return Some("notify_limit");
        }
        for (index, address) in self.notify.iter().enumerate() {
            if address.is_empty()
                || address.len() > 256
                || address.chars().any(char::is_control)
                || self.notify[..index].contains(address)
            {
                return Some("invalid_notify_address");
            }
        }
        None
    }
}

pub(crate) fn require_remote_approve(
    db: &Transaction<'_>,
    actor: &str,
    target: &Target,
) -> Result<(), ErrorCode> {
    crate::caller_admission::require_record_not_revoked(
        db,
        crate::caller_policy::REMOTE_RECORD,
        1,
    )?;
    let configuration = crate::journal::config(db)?;
    if !crate::journal::has_current_grant(
        db,
        &configuration,
        actor,
        crate::protocol::Verb::Approve,
        target,
    )? {
        return Err(ErrorCode::GrantDenied);
    }
    Ok(())
}

/// Who recorded a decision. Provenance is approval or agent; one is never written as the other.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DecisionAuthority {
    #[serde(alias = "human")]
    ApprovalChannel {
        door: DecisionDoor,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        carrier: Option<ApprovalChannelCarrier>,
    },
    Agent {
        door: DecisionDoor,
        principal: String,
        attestor_epoch: String,
    },
    Role {
        door: DecisionDoor,
        role: String,
        session: String,
        epoch: u64,
    },
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionDoor {
    #[serde(alias = "human")]
    ApprovalChannel,
    Lifecycle,
}
pub(crate) const APPROVAL_CHANNEL_DECIDER: DecisionAuthority = DecisionAuthority::ApprovalChannel {
    door: DecisionDoor::ApprovalChannel,
    carrier: None,
};
/// The newest recorded decision of a generation, as Status shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LastDecision {
    pub approval_id: String,
    pub decision: crate::protocol::Decision,
    pub decider: DecisionAuthority,
    /// `None` only for a decision recorded before the decision audit event existed.
    pub decided_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<ApprovalDelivery>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDelivery {
    Submitted,
    Unknown,
    NotSubmitted,
}

// A missing epoch is valid only after the exact execution's writer is confirmed gone.
pub(crate) fn settle_lost_approvals(
    tx: &Transaction<'_>,
    session_id: &str,
    generation: i64,
    transport_epoch: Option<&str>,
) -> Result<(), ErrorCode> {
    let scope = "session_id=?1 AND generation=?2 AND (?3 IS NULL OR transport_epoch=?3)
                 AND state IN('pending','decision_recorded','response_submitting','unknown')";
    let args = params![session_id, generation, transport_epoch];
    tx.execute(
        &format!("UPDATE approvals SET consumed=1 WHERE id IN(SELECT approval_id FROM native_pending WHERE {scope})"),
        args,
    )
    .map_err(crate::journal::metadata_error)?;
    tx.execute(
        &format!("UPDATE decisions SET payload='{{}}' WHERE approval_id IN(SELECT approval_id FROM native_pending WHERE {scope})"),
        args,
    )
    .map_err(crate::journal::metadata_error)?;
    tx.execute(
        &format!(
            "UPDATE native_pending
                  SET state=CASE WHEN ?3 IS NULL AND state IN('pending','decision_recorded')
                                 THEN 'cancelled' ELSE 'unknown' END,
                      record=json_set(record,'$.raw',NULL)
                  WHERE {scope}"
        ),
        args,
    )
    .map_err(crate::journal::metadata_error)?;
    Ok(())
}

/// What became of one notification address for one parked request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoticeOutcome {
    Sent,
    Unknown,
    BusUnavailable,
    NotConfigured,
}

/// The notification body: a pointer to review, never the ask. It names no tool title,
/// option, digest or call shape, so nothing in it can be acted on as a decision.
pub(crate) fn notice_text(pending: &NativePending) -> String {
    format!(
        "xmsg-executor: a permission request waits for review. session={} generation={} approval_id={} expires_at={}. Review it through the executor's approval channel (`xmsg-executor approval`), or Mission Control's Requests view where deployed. This message carries no authority: a reply to it decides nothing.",
        pending.binding.identity.session_id,
        pending.binding.identity.generation,
        pending.approval_id,
        pending.expires_at,
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalChannelDecisionCall {
    pub request: ControlRequest,
    pub confirmation: ApprovalChannelConfirmation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carrier: Option<ApprovalChannelCarrier>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ApprovalChannelCarrier {
    MissionControl {
        issuer: String,
        subject: String,
        actor: String,
    },
    Session {
        address: String,
        pid: u32,
        start_time: String,
    },
}

pub(crate) fn is_valid_main_session_address(address: &str) -> bool {
    if address.trim().is_empty()
        || address.len() > 512
        || address.contains('/')
        || address.chars().any(|ch| {
            ch.is_control()
                || ch.is_whitespace()
                || unicode_general_category::get_general_category(ch)
                    == unicode_general_category::GeneralCategory::Format
        })
    {
        return false;
    }
    let Some((id, node)) = address.split_once('@') else {
        return false;
    };
    !id.is_empty() && !node.is_empty() && !node.contains('@')
}

impl ApprovalChannelCarrier {
    pub(crate) fn validate(&self) -> Result<&str, ErrorCode> {
        match self {
            Self::MissionControl {
                issuer,
                subject,
                actor,
            } => {
                for (value, max) in [(issuer, 2048), (subject, 512), (actor, 512)] {
                    if value.trim().is_empty()
                        || value.len() > max
                        || value.chars().any(|ch| {
                            ch.is_control()
                                || unicode_general_category::get_general_category(ch)
                                    == unicode_general_category::GeneralCategory::Format
                        })
                    {
                        return Err(ErrorCode::MalformedFrame);
                    }
                }
                Ok(actor)
            }
            Self::Session {
                address,
                pid,
                start_time,
            } => {
                if *pid == 0
                    || !is_valid_main_session_address(address)
                    || start_time.trim().is_empty()
                    || start_time.len() > 128
                    || start_time.chars().any(|ch| {
                        ch.is_control()
                            || unicode_general_category::get_general_category(ch)
                                == unicode_general_category::GeneralCategory::Format
                    })
                {
                    return Err(ErrorCode::MalformedFrame);
                }
                Ok(address)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentAuthorization {
    pub approval_id: String,
    pub operation_digest: String,
    pub principal: String,
    pub attestor_epoch: String,
    pub registration_digest: String,
    pub authorized_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_record_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_record_revision: Option<u64>,
}

impl AgentAuthorization {
    pub(crate) fn validate(&self, request: &ControlRequest, now: i64) -> Result<(), ErrorCode> {
        let Action::Approve(args) = &request.action else {
            return Err(ErrorCode::ApprovalChannelRequired);
        };
        if args.approval_id != self.approval_id
            || args.operation_digest != self.operation_digest
            || self.principal.is_empty()
            || self.attestor_epoch.is_empty()
            || self.registration_digest.is_empty()
            || !now
                .checked_sub(self.authorized_at)
                .is_some_and(|age| (0..=30).contains(&age))
        {
            return Err(ErrorCode::GrantDenied);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AgentDecisionCall {
    pub(crate) request: ControlRequest,
    pub(crate) authorization: AgentAuthorization,
}

#[derive(Debug, Clone)]
pub(crate) enum StoredDecisionCall {
    ApprovalChannel(ApprovalChannelDecisionCall),
    Agent(AgentDecisionCall),
}

impl StoredDecisionCall {
    fn remote_actor(&self) -> Option<&str> {
        let Self::ApprovalChannel(call) = self else {
            return None;
        };
        let Some(ApprovalChannelCarrier::MissionControl { actor, .. }) = &call.carrier else {
            return None;
        };
        (crate::control::forwarded_namespace(actor)
            == Some(crate::control::ForwardedNamespace::Human))
        .then_some(actor.as_str())
    }

    pub(crate) fn response_authority(
        &self,
        tx: &Transaction<'_>,
        clock: &dyn Fn() -> Result<i64, ErrorCode>,
        policy: Option<&crate::runtime_policy::RuntimePolicy>,
    ) -> Result<bool, ErrorCode> {
        if let Self::ApprovalChannel(call) = self {
            match &call.carrier {
                Some(ApprovalChannelCarrier::MissionControl { actor, .. }) => {
                    if crate::control::forwarded_namespace(actor)
                        == Some(crate::control::ForwardedNamespace::Agent)
                    {
                        return Err(ErrorCode::GrantDenied);
                    }
                }
                Some(ApprovalChannelCarrier::Session { address, .. }) => {
                    if !policy.is_some_and(|p| p.configuration.owner_trust) {
                        return Err(ErrorCode::GrantDenied);
                    }
                    let crate::protocol::Action::Approve(args) = &call.request.action else {
                        return Err(ErrorCode::ApprovalChannelRequired);
                    };
                    let side: Option<(String, String, i64)> = tx
                        .query_row(
                            "SELECT role,session_address,epoch FROM role_decisions WHERE approval_id=?1",
                            [&args.approval_id],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                        )
                        .optional()
                        .map_err(crate::journal::metadata_error)?;
                    let (role, session, epoch) = if let Some((role, session, epoch)) = side {
                        let epoch = u64::try_from(epoch).map_err(|_| ErrorCode::Storage)?;
                        (role, session, epoch)
                    } else {
                        let decider_raw: Option<String> = tx
                            .query_row(
                                "SELECT decider FROM decisions WHERE approval_id=?1",
                                [&args.approval_id],
                                |r| r.get(0),
                            )
                            .optional()
                            .map_err(crate::journal::metadata_error)?;
                        let Some(decider_raw) = decider_raw else {
                            return Err(ErrorCode::PendingMismatch);
                        };
                        let DecisionAuthority::Role {
                            role,
                            session,
                            epoch,
                            ..
                        } = serde_json::from_str::<DecisionAuthority>(&decider_raw)
                            .map_err(|_| ErrorCode::Storage)?
                        else {
                            return Err(ErrorCode::GrantDenied);
                        };
                        (role, session, epoch)
                    };
                    if session != *address {
                        return Err(ErrorCode::GrantDenied);
                    }
                    let cfg = crate::journal::config(tx)?;
                    let listed = cfg.approval.as_ref().is_some_and(|p| {
                        p.approvers
                            .iter()
                            .any(|s| matches!(s, ApproverSelector::Role { name } if name == &role))
                    });
                    if !listed {
                        return Err(ErrorCode::GrantDenied);
                    }
                    let current = crate::journal::role_holder_in_tx(tx, &role)?;
                    if current != Some((session, epoch)) {
                        return Err(ErrorCode::GrantDenied);
                    }
                }
                None => {}
            }
        }
        let (request, authority) = match self {
            Self::ApprovalChannel(call) => (
                &call.request,
                DecisionCallAuthority::ApprovalChannel(Some(&call.confirmation)),
            ),
            Self::Agent(call) => (
                &call.request,
                DecisionCallAuthority::Agent(&call.authorization),
            ),
        };
        if let Some(actor) = self.remote_actor() {
            require_remote_approve(
                tx,
                actor,
                request.target.as_ref().ok_or(ErrorCode::PendingMismatch)?,
            )?;
        }
        prepare_decision(
            tx,
            request,
            authority,
            clock,
            policy,
            DecisionPhase::Response,
        )
    }

    pub(crate) fn from_json(payload: &str) -> Result<Self, ErrorCode> {
        let probe: serde_json::Value =
            serde_json::from_str(payload).map_err(|_| ErrorCode::Storage)?;
        if probe.get("confirmation").is_some() {
            serde_json::from_str::<ApprovalChannelDecisionCall>(payload)
                .map(Self::ApprovalChannel)
                .map_err(|_| ErrorCode::Storage)
        } else if probe.get("authorization").is_some() {
            serde_json::from_str::<AgentDecisionCall>(payload)
                .map(Self::Agent)
                .map_err(|_| ErrorCode::Storage)
        } else {
            Err(ErrorCode::Storage)
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum DecisionCallAuthority<'a> {
    ApprovalChannel(Option<&'a ApprovalChannelConfirmation>),
    Agent(&'a AgentAuthorization),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ApprovalChannelQueryKind {
    Pending,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ApprovalChannelPendingQuery {
    pub(crate) operation: ApprovalChannelQueryKind,
    pub(crate) session_id: String,
    pub(crate) generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) review_ref: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RoleOperation {
    Handover,
    Withdraw,
    Accept,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ApprovalChannelRoleCall {
    pub(crate) operation: RoleOperation,
    pub(crate) role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) successor: Option<String>,
    pub(crate) carrier: ApprovalChannelCarrier,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ApprovalChannelReviewKind {
    ApprovalReview,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ApprovalChannelReviewQuery {
    #[serde(rename = "operation")]
    _operation: ApprovalChannelReviewKind,
    session_id: String,
    generation: u64,
    approval_id: String,
    carrier: ApprovalChannelCarrier,
    #[serde(default)]
    pub(crate) review_detail: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NativePending {
    pub(crate) approval_id: String,
    pub(crate) admission_id: i64,
    pub(crate) request_id: RequestId,
    pub(crate) binding: NativeBinding,
    pub(crate) turn_id: String,
    pub(crate) tool_call_id: String,
    pub(crate) operation_digest: String,
    pub(crate) policy_revision: u64,
    pub(crate) expires_at: i64,
    pub(crate) options: Vec<PermissionOption>,
    pub(crate) raw: serde_json::Value,
    #[serde(alias = "human_mandatory_provenance")]
    pub(crate) approval_required_provenance: ApprovalRequiredProvenance,
}

pub(crate) fn initialize(db: &rusqlite::Connection) -> Result<(), ErrorCode> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS native_pending(approval_id TEXT PRIMARY KEY,session_id TEXT NOT NULL,generation INTEGER NOT NULL,transport_epoch TEXT NOT NULL,turn_id TEXT NOT NULL,native_request_id TEXT NOT NULL,tool_call_id TEXT NOT NULL,record TEXT NOT NULL,state TEXT NOT NULL,UNIQUE(session_id,generation,transport_epoch,turn_id,native_request_id,tool_call_id));
      CREATE TABLE IF NOT EXISTS permission_refusals(session_id TEXT NOT NULL,generation INTEGER NOT NULL,count INTEGER NOT NULL,last TEXT NOT NULL,PRIMARY KEY(session_id,generation));
      CREATE TABLE IF NOT EXISTS native_notices(approval_id TEXT NOT NULL,address TEXT NOT NULL,outcome TEXT NOT NULL,PRIMARY KEY(approval_id,address));
      CREATE TABLE IF NOT EXISTS verified_callers(principal TEXT PRIMARY KEY,attestor_epoch TEXT NOT NULL,registration_digest TEXT NOT NULL,updated_at INTEGER NOT NULL);").map_err(|_|ErrorCode::Storage)?;
    let has_decider: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('decisions') WHERE name='decider')",
            [],
            |r| r.get(0),
        )
        .map_err(crate::journal::metadata_error)?;
    if !has_decider {
        // Only the approval channel existed before the column, so every older decision is approval.
        // The decision insert is positional, so a writer cannot fall back on this default.
        let approval =
            serde_json::to_string(&APPROVAL_CHANNEL_DECIDER).map_err(|_| ErrorCode::Storage)?;
        db.execute_batch(&format!(
            "ALTER TABLE decisions ADD COLUMN decider TEXT NOT NULL DEFAULT '{approval}'"
        ))
        .map_err(crate::journal::metadata_error)?;
    }
    Ok(())
}

/// Sends one pointer to each `approval.notify` address and records each outcome. One attempt
/// per address; a failed send never changes the parked request.
pub(crate) fn notify_pending(
    db: &rusqlite::Connection,
    pending: &NativePending,
    send: &mut dyn FnMut(&str, &str, &str) -> NoticeOutcome,
) -> Result<(), ErrorCode> {
    let configuration = crate::journal::config(db)?;
    let text = notice_text(pending);
    for address in configuration.approval.unwrap_or_default().notify {
        // A re-observed request returns its existing record; it is not announced twice.
        let attempted: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM native_notices WHERE approval_id=?1 AND address=?2)",
                params![pending.approval_id, address],
                |r| r.get(0),
            )
            .map_err(crate::journal::metadata_error)?;
        if attempted {
            continue;
        }
        let key = hex::encode(sha2::Sha256::digest(
            serde_json::to_vec(&(
                "executor-approval-notice-v1",
                &pending.approval_id,
                &address,
            ))
            .map_err(|_| ErrorCode::Storage)?,
        ));
        let outcome = send(&address, &text, &key);
        let outcome = serde_json::to_value(outcome).map_err(|_| ErrorCode::Storage)?;
        db.execute(
            "INSERT OR IGNORE INTO native_notices VALUES(?1,?2,?3)",
            params![
                pending.approval_id,
                address,
                outcome.as_str().ok_or(ErrorCode::Storage)?
            ],
        )
        .map_err(crate::journal::metadata_error)?;
    }
    Ok(())
}

/// Counts every native permission request the executor answered with Cancel and keeps the
/// latest, so Status shows a refusal instead of the agent being denied silently. One row per
/// generation keeps the record bounded however often an agent asks.
pub(crate) fn record_permission_refusal(
    db: &rusqlite::Connection,
    native: &NativeBinding,
    refusal: &crate::protocol::RefusedPermission,
) -> Result<(), ErrorCode> {
    let last = serde_json::to_string(refusal).map_err(|_| ErrorCode::Storage)?;
    let generation = i64::try_from(native.identity.generation).map_err(|_| ErrorCode::Storage)?;
    db.execute("INSERT INTO permission_refusals VALUES(?1,?2,1,?3) ON CONFLICT(session_id,generation) DO UPDATE SET count=count+1,last=excluded.last",params![native.identity.session_id,generation,last]).map_err(crate::journal::metadata_error)?;
    Ok(())
}

pub(crate) fn cancel_turn(
    tx: &Transaction<'_>,
    target: &crate::protocol::Target,
    now: i64,
) -> Result<(), ErrorCode> {
    let crate::protocol::Target::Turn {
        session_id,
        generation,
        turn_id,
    } = target
    else {
        return Err(ErrorCode::StaleTurn);
    };
    let generation = i64::try_from(*generation).map_err(|_| ErrorCode::Storage)?;
    tx.execute(
        "UPDATE approvals SET consumed=1 WHERE session_id=?1 AND generation=?2 AND turn_id=?3",
        params![session_id, generation, turn_id],
    )
    .map_err(crate::journal::metadata_error)?;
    tx.execute("UPDATE native_pending SET state='cancelled' WHERE session_id=?1 AND generation=?2 AND turn_id=?3 AND state IN('pending','decision_recorded')",params![session_id,generation,turn_id]).map_err(|_|ErrorCode::Storage)?;
    tx.execute("UPDATE native_choices SET state='cancelled' WHERE session_id=?1 AND generation=?2 AND turn_id=?3 AND state IN('pending','decision_recorded')",params![session_id,generation,turn_id]).map_err(|_|ErrorCode::Storage)?;
    tx.execute("INSERT INTO interrupts VALUES(?1,?2,?3,'requested',?4) ON CONFLICT(session_id,generation) DO UPDATE SET turn_id=excluded.turn_id,state='requested',updated_at=excluded.updated_at",params![session_id,generation,turn_id,now]).map_err(|_|ErrorCode::Storage)?;
    let changed=tx.execute("UPDATE sessions SET state='cancelling' WHERE id=?1 AND generation=?2 AND active_turn=?3",params![session_id,generation,turn_id]).map_err(|_|ErrorCode::Storage)?;
    if changed != 1 {
        return Err(ErrorCode::StaleTurn);
    }
    Ok(())
}

pub(crate) fn disable_pending(tx: &Transaction<'_>) -> Result<(), ErrorCode> {
    tx.execute("UPDATE approvals SET consumed=1 WHERE consumed=0", [])
        .map_err(crate::journal::metadata_error)?;
    tx.execute(
        "UPDATE native_pending SET state='cancelled' WHERE state IN('pending','decision_recorded')",
        [],
    )
    .map_err(crate::journal::metadata_error)?;
    tx.execute(
        "UPDATE native_choices SET state='cancelled' WHERE state IN('pending','decision_recorded')",
        [],
    )
    .map_err(crate::journal::metadata_error)?;
    Ok(())
}

pub(crate) fn disable_pending_for_execution(
    tx: &Transaction<'_>,
    session_id: &str,
    generation: u64,
) -> Result<(), ErrorCode> {
    let generation = i64::try_from(generation).map_err(|_| ErrorCode::Storage)?;
    tx.execute(
        "UPDATE approvals SET consumed=1 WHERE session_id=?1 AND generation=?2 AND consumed=0",
        params![session_id, generation],
    )
    .map_err(crate::journal::metadata_error)?;
    tx.execute(
        "UPDATE native_pending SET state='cancelled' WHERE session_id=?1 AND generation=?2 AND state IN('pending','decision_recorded')",
        params![session_id, generation],
    )
    .map_err(crate::journal::metadata_error)?;
    tx.execute(
        "UPDATE native_choices SET state='cancelled' WHERE session_id=?1 AND generation=?2 AND state IN('pending','decision_recorded')",
        params![session_id, generation],
    )
    .map_err(crate::journal::metadata_error)?;
    Ok(())
}

#[derive(Clone, Copy)]
pub(crate) enum DecisionPhase {
    ApprovalChannel,
    Response,
}

pub(crate) fn prepare_decision(
    tx: &Transaction<'_>,
    request: &ControlRequest,
    authority: DecisionCallAuthority<'_>,
    clock: &dyn Fn() -> Result<i64, ErrorCode>,
    policy: Option<&crate::runtime_policy::RuntimePolicy>,
    phase: DecisionPhase,
) -> Result<bool, ErrorCode> {
    let now = clock()?;
    let Action::Approve(args) = &request.action else {
        return Err(ErrorCode::ApprovalChannelRequired);
    };
    let stored: Option<(String, String)> = tx
        .query_row(
            "SELECT record,state FROM native_pending WHERE approval_id=?1",
            [&args.approval_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(crate::journal::metadata_error)?;
    let Some((raw, state)) = stored else {
        return if matches!(authority, DecisionCallAuthority::ApprovalChannel(Some(_))) {
            Err(ErrorCode::PendingMismatch)
        } else {
            if let DecisionCallAuthority::Agent(auth) = authority {
                auth.validate(request, now)?;
            }
            Ok(false)
        };
    };
    match authority {
        DecisionCallAuthority::ApprovalChannel(confirmation) => {
            confirmation
                .ok_or(ErrorCode::ApprovalChannelRequired)?
                .validate(request, now)?;
        }
        DecisionCallAuthority::Agent(auth) => {
            auth.validate(request, now)?;
            let cfg = crate::journal::config(tx)?;
            let listed = cfg
                .approval
                .as_ref()
                .is_some_and(|p| {
                    p.approvers.iter().any(|s| {
                        matches!(s, ApproverSelector::Agent { principal } if principal == &auth.principal)
                    })
                });
            if !listed {
                return Err(ErrorCode::GrantDenied);
            }
            if policy.is_some() {
                let (Some(rec_id), Some(rec_rev)) =
                    (&auth.caller_record_id, auth.caller_record_revision)
                else {
                    return Err(ErrorCode::GrantDenied);
                };
                let rec_rev_i64 = i64::try_from(rec_rev).map_err(|_| ErrorCode::Storage)?;
                let revoked: bool = tx
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM caller_revocations WHERE record_id=?1 AND record_revision=?2)",
                        params![rec_id, rec_rev_i64],
                        |r| r.get(0),
                    )
                    .map_err(crate::journal::metadata_error)?;
                if revoked {
                    return Err(ErrorCode::GrantDenied);
                }
            }
            let current_caller: Option<(String, String)> = tx
                .query_row(
                    "SELECT attestor_epoch,registration_digest FROM verified_callers WHERE principal=?1",
                    [&auth.principal],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(crate::journal::metadata_error)?;
            if let Some((cur_epoch, cur_reg)) = current_caller {
                if cur_epoch != auth.attestor_epoch || cur_reg != auth.registration_digest {
                    return Err(ErrorCode::GrantDenied);
                }
            } else {
                return Err(ErrorCode::AttestationUnavailable);
            }
        }
    }
    let expected = match phase {
        DecisionPhase::ApprovalChannel => state == "pending",
        DecisionPhase::Response => {
            matches!(state.as_str(), "decision_recorded" | "response_submitting")
        }
    };
    if !expected {
        return Err(ErrorCode::AlreadyConsumed);
    }
    let pending: NativePending = serde_json::from_str(&raw).map_err(|_| ErrorCode::Storage)?;
    let Some(crate::protocol::Target::Turn {
        session_id,
        generation,
        turn_id,
    }) = &request.target
    else {
        return Err(ErrorCode::PendingMismatch);
    };
    require_current_pending(tx, &pending, policy, clock)?;
    if pending.binding.identity.session_id != *session_id
        || pending.binding.identity.generation != *generation
        || pending.turn_id != *turn_id
        || pending.approval_id != args.approval_id
        || pending.operation_digest != args.operation_digest
        || pending.expires_at != args.expires_at
        || pending.expires_at <= now
        || pending.policy_revision.to_string() != args.policy_revision
    {
        return Err(ErrorCode::PendingMismatch);
    }
    let valid = match args.decision {
        crate::protocol::Decision::AllowOnce => pending.options.iter().any(|p| {
            p.option_id == args.option_id && p.kind == crate::acp::PermissionKind::AllowOnce
        }),
        crate::protocol::Decision::Deny => {
            args.option_id == "@cancel"
                || pending.options.iter().any(|p| {
                    p.option_id == args.option_id
                        && p.kind == crate::acp::PermissionKind::RejectOnce
                })
        }
        crate::protocol::Decision::Escalate => false,
    };
    if !valid {
        return Err(ErrorCode::PendingMismatch);
    }
    if matches!(phase, DecisionPhase::Response) {
        let valid:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM approvals a JOIN decisions d ON d.approval_id=a.id WHERE a.id=?1 AND a.consumed=1 AND a.option_id=?2 AND d.request_id=?3)",params![args.approval_id,args.option_id,request.request_id],|r|r.get(0)).map_err(|_|ErrorCode::Storage)?;
        if !valid {
            return Err(ErrorCode::PendingMismatch);
        }
        return Ok(true);
    }
    let changed = tx
        .execute(
            "UPDATE approvals SET option_id=?1 WHERE id=?2 AND consumed=0",
            params![args.option_id, args.approval_id],
        )
        .map_err(crate::journal::metadata_error)?;
    if changed != 1 {
        return Err(ErrorCode::AlreadyConsumed);
    }
    Ok(true)
}

fn require_current_pending(
    tx: &Transaction<'_>,
    pending: &NativePending,
    policy: Option<&crate::runtime_policy::RuntimePolicy>,
    clock: &dyn Fn() -> Result<i64, ErrorCode>,
) -> Result<(), ErrorCode> {
    let session = &pending.binding.identity.session_id;
    let generation =
        i64::try_from(pending.binding.identity.generation).map_err(|_| ErrorCode::Storage)?;
    let current = crate::lifecycle::binding(tx, session, pending.binding.identity.generation)?;
    let active:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM sessions WHERE id=?1 AND generation=?2 AND active_turn=?3 AND state NOT IN('unknown','cancelling','ended','failed'))",params![session,generation,pending.turn_id],|r|r.get(0)).map_err(|_|ErrorCode::Storage)?;
    if !active {
        return Err(ErrorCode::StaleTurn);
    }
    if current != pending.binding || pending.expires_at <= clock()? {
        return Err(ErrorCode::PendingMismatch);
    }
    let (principal, original, target) = crate::lifecycle::effect_request(tx, pending.admission_id)?;
    let mut selected = crate::journal::Journal::require_native_effect(
        policy,
        tx,
        &principal,
        &original,
        &target,
        pending.admission_id,
        clock,
    )?;
    if !selected
        .required_capabilities
        .contains(&crate::capability::Capability::PendingApproval)
    {
        selected
            .required_capabilities
            .push(crate::capability::Capability::PendingApproval);
    }
    let configuration = crate::journal::config(tx)?;
    if pending.policy_revision != configuration.revision {
        return Err(ErrorCode::PendingMismatch);
    }
    policy.ok_or(ErrorCode::NotSupported)?.require_at(
        &selected,
        configuration.revision,
        clock,
        crate::journal::runtime_disabled(tx)?,
    )
}

impl crate::journal::Journal {
    pub(crate) fn review_approval(
        &mut self,
        query: &ApprovalChannelReviewQuery,
        clock: &dyn Fn() -> Result<i64, ErrorCode>,
    ) -> Result<Option<NativePending>, ErrorCode> {
        query.carrier.validate()?;
        let generation = i64::try_from(query.generation).map_err(|_| ErrorCode::MalformedFrame)?;
        let valid_actor = match &query.carrier {
            ApprovalChannelCarrier::MissionControl {
                issuer,
                subject,
                actor,
            } => actor == &format!("remote:{issuer}/{subject}"),
            ApprovalChannelCarrier::Session { .. } => true,
        };
        if !valid_actor
            || query.session_id.is_empty()
            || query.session_id.len() > 256
            || query.session_id.chars().any(char::is_control)
            || generation == 0
            || query.approval_id.is_empty()
            || query.approval_id.len() > 512
            || query.approval_id.chars().any(char::is_control)
        {
            return Err(ErrorCode::MalformedFrame);
        }
        let policy = self.runtime_policy.clone();
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Deferred)
            .map_err(crate::journal::metadata_error)?;
        crate::caller_admission::require_record_not_revoked(
            &tx,
            crate::caller_policy::REMOTE_RECORD,
            1,
        )?;
        let raw: Option<String> = tx
            .query_row(
                "SELECT p.record FROM native_pending p JOIN approvals a ON a.id=p.approval_id
                 WHERE p.approval_id=?1 AND p.session_id=?2 AND p.generation=?3
                   AND p.state='pending' AND a.consumed=0 AND a.expires_at>?4",
                params![query.approval_id, query.session_id, generation, clock()?],
                |r| r.get(0),
            )
            .optional()
            .map_err(crate::journal::metadata_error)?;
        let pending = match raw {
            Some(raw) => {
                let pending: NativePending =
                    serde_json::from_str(&raw).map_err(|_| ErrorCode::Storage)?;
                if pending.binding.identity.session_id != query.session_id
                    || pending.binding.identity.generation != query.generation
                    || pending.approval_id != query.approval_id
                {
                    return Err(ErrorCode::PendingMismatch);
                }
                pending
            }
            None => {
                let now_ms = clock()?.saturating_mul(1000);
                let Some(pending) = crate::journal::compaction::pending_for_approval(
                    &tx,
                    &query.session_id,
                    query.generation,
                    Some(&query.approval_id),
                    now_ms,
                )?
                else {
                    return Ok(None);
                };
                pending
            }
        };
        let configuration = crate::journal::config(&tx)?;
        if let ApprovalChannelCarrier::Session {
            address,
            pid,
            start_time,
        } = &query.carrier
        {
            if !policy
                .as_deref()
                .is_some_and(|p| p.configuration.owner_trust)
            {
                return Err(ErrorCode::GrantDenied);
            }
            crate::journal::resolve_role_holder_in_tx(
                &tx,
                &configuration,
                address,
                *pid,
                start_time,
                Some((&query.session_id, query.generation)),
            )?;
        } else {
            if configuration.approval.as_ref().is_some_and(|policy| {
                !policy
                    .approvers
                    .iter()
                    .any(|selector| matches!(selector, ApproverSelector::Operator {}))
            }) {
                return Err(ErrorCode::ApprovalChannelRequired);
            }
            let target = Target::Turn {
                session_id: query.session_id.clone(),
                generation: query.generation,
                turn_id: pending.turn_id.clone(),
            };
            let actor = match &query.carrier {
                ApprovalChannelCarrier::MissionControl { actor, .. } => actor.as_str(),
                ApprovalChannelCarrier::Session { address, .. } => address.as_str(),
            };
            if !crate::journal::has_current_grant(
                &tx,
                &configuration,
                actor,
                crate::protocol::Verb::Approve,
                &target,
            )? {
                return Err(ErrorCode::GrantDenied);
            }
        }
        match require_current_pending(&tx, &pending, policy.as_deref(), clock) {
            Ok(()) => Ok(Some(pending)),
            Err(ErrorCode::PendingMismatch | ErrorCode::StaleTurn | ErrorCode::AlreadyConsumed) => {
                Ok(None)
            }
            Err(code) => Err(code),
        }
    }

    pub(crate) fn pending_approval(
        &mut self,
        query: &ApprovalChannelPendingQuery,
        clock: &dyn Fn() -> Result<i64, ErrorCode>,
    ) -> Result<Option<NativePending>, ErrorCode> {
        if query.session_id.is_empty()
            || query.session_id.len() > 256
            || query.session_id.chars().any(char::is_control)
            || query.generation == 0
        {
            return Err(ErrorCode::MalformedFrame);
        }
        let policy = self.runtime_policy.clone();
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Deferred)
            .map_err(crate::journal::metadata_error)?;
        let now = clock()?;
        let records = {
            let mut statement = tx
                .prepare("SELECT p.record FROM native_pending p JOIN approvals a ON a.id=p.approval_id WHERE p.session_id=?1 AND p.generation=?2 AND p.state='pending' AND a.expires_at>?3 ORDER BY p.rowid ASC LIMIT 32")
                .map_err(crate::journal::metadata_error)?;
            let records = statement
                .query_map(
                    params![
                        query.session_id,
                        i64::try_from(query.generation).map_err(|_| ErrorCode::Storage)?,
                        now
                    ],
                    |r| r.get::<_, String>(0),
                )
                .map_err(crate::journal::metadata_error)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(crate::journal::metadata_error)?;
            records
        };
        let mut result = None;
        for raw in records {
            let pending: NativePending =
                serde_json::from_str(&raw).map_err(|_| ErrorCode::Storage)?;
            if pending.binding.identity.session_id != query.session_id
                || pending.binding.identity.generation != query.generation
            {
                return Err(ErrorCode::PendingMismatch);
            }
            match require_current_pending(&tx, &pending, policy.as_deref(), clock) {
                Ok(()) => {
                    result = Some(pending);
                    break;
                }
                Err(
                    ErrorCode::PendingMismatch | ErrorCode::StaleTurn | ErrorCode::AlreadyConsumed,
                ) => {}
                Err(code) => return Err(code),
            }
        }
        if result.is_none() {
            let now_ms = now.saturating_mul(1000);
            result = crate::journal::compaction::pending_for_approval(
                &tx,
                &query.session_id,
                query.generation,
                query.review_ref.as_deref(),
                now_ms,
            )?;
        }
        tx.commit().map_err(crate::journal::metadata_error)?;
        Ok(result)
    }
}

// Callback ingress stays internal until the supervisor pump is wired.
#[allow(dead_code)]
impl crate::journal::Journal {
    pub(crate) fn submit_native_decision(
        &mut self,
        approval_id: &str,
        driver: &mut crate::acp::Driver,
        epoch: &str,
        clock: &dyn Fn() -> Result<i64, ErrorCode>,
        writer: &mut crate::supervisor::DeadlineIo<'_, impl std::io::Write + std::os::fd::AsRawFd>,
    ) -> Result<(), ErrorCode> {
        let policy = self.runtime_policy.clone();
        let (pending, call) = {
            let tx = self
                .db
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(crate::journal::metadata_error)?;
            let (raw,payload,state):(String,String,String)=tx.query_row("SELECT p.record,d.payload,p.state FROM native_pending p JOIN decisions d ON d.approval_id=p.approval_id WHERE p.approval_id=?1",[approval_id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(crate::journal::metadata_error)?.ok_or(ErrorCode::PendingMismatch)?;
            if state != "decision_recorded" {
                return Err(ErrorCode::AlreadyConsumed);
            }
            let pending: NativePending =
                serde_json::from_str(&raw).map_err(|_| ErrorCode::Storage)?;
            let stored_call = StoredDecisionCall::from_json(&payload)?;
            if pending.binding.transport_epoch != epoch {
                return Err(ErrorCode::PendingMismatch);
            }
            let Some(crate::acp::Event::PendingPermission {
                raw,
                turn_id,
                tool_call_id,
                ..
            }) = driver.outstanding_permission(&pending.request_id)
            else {
                return Err(ErrorCode::PendingMismatch);
            };
            if raw != pending.raw
                || turn_id != pending.turn_id
                || tool_call_id != pending.tool_call_id
            {
                return Err(ErrorCode::PendingMismatch);
            }
            if let Err(err) = stored_call.response_authority(&tx, clock, policy.as_deref()) {
                let actor = match &stored_call {
                    StoredDecisionCall::Agent(call) => Some(call.authorization.principal.as_str()),
                    StoredDecisionCall::ApprovalChannel(call) => match call.carrier.as_ref() {
                        Some(ApprovalChannelCarrier::Session { address, .. }) => {
                            Some(address.as_str())
                        }
                        _ => stored_call.remote_actor(),
                    },
                };
                if let Some(actor) = actor {
                    let now = clock().unwrap_or(0);
                    let role_row: Option<String> = tx
                        .query_row(
                            "SELECT role FROM role_decisions WHERE approval_id=?1",
                            [approval_id],
                            |r| r.get(0),
                        )
                        .optional()
                        .map_err(crate::journal::metadata_error)?;
                    let audit_principal = role_row
                        .as_deref()
                        .map(|r| format!("role:{r}"))
                        .unwrap_or_else(|| actor.to_owned());
                    let request_id = match &stored_call {
                        StoredDecisionCall::Agent(call) => call.request.request_id.as_str(),
                        StoredDecisionCall::ApprovalChannel(call) => {
                            call.request.request_id.as_str()
                        }
                    };
                    let changed = tx
                        .execute(
                            "UPDATE native_pending SET state='pending' WHERE approval_id=?1 AND state='decision_recorded'",
                            [approval_id],
                        )
                        .map_err(crate::journal::metadata_error)?;
                    if changed == 1 {
                        tx.execute("UPDATE approvals SET consumed=0 WHERE id=?1", [approval_id])
                            .map_err(crate::journal::metadata_error)?;
                        tx.execute(
                            "UPDATE decisions SET decision='\"refused\"' WHERE approval_id=?1",
                            [approval_id],
                        )
                        .map_err(crate::journal::metadata_error)?;
                        tx.execute(
                            "DELETE FROM role_decisions WHERE approval_id=?1",
                            [approval_id],
                        )
                        .map_err(crate::journal::metadata_error)?;
                        tx.execute(
                            "DELETE FROM requests WHERE principal=?1 AND request_id=?2",
                            params![&audit_principal, request_id],
                        )
                        .map_err(crate::journal::metadata_error)?;
                        tx.execute(
                            "INSERT INTO audit(principal,request_id,event,at,carrier_asserted_actor) VALUES(?1,?2,?3,?4,?5)",
                            params![
                                &audit_principal,
                                request_id,
                                format!("native_decision_refused: {err}"),
                                now,
                                if role_row.is_some() { Some(actor) } else { None }
                            ],
                        )
                        .map_err(|_| ErrorCode::Storage)?;
                        tx.commit().map_err(crate::journal::metadata_error)?;
                    }
                }
                return Err(err);
            }
            let changed=tx.execute("UPDATE native_pending SET state='response_submitting' WHERE approval_id=?1 AND state='decision_recorded'",[approval_id]).map_err(crate::journal::metadata_error)?;
            if changed != 1 {
                return Err(ErrorCode::AlreadyConsumed);
            }
            tx.commit().map_err(crate::journal::metadata_error)?;
            (pending, stored_call)
        };
        let call_request = match &call {
            StoredDecisionCall::ApprovalChannel(c) => &c.request,
            StoredDecisionCall::Agent(c) => &c.request,
        };
        let Action::Approve(args) = &call_request.action else {
            return Err(ErrorCode::ApprovalChannelRequired);
        };
        let choice =
            if args.decision == crate::protocol::Decision::Deny && args.option_id == "@cancel" {
                crate::acp::PermissionDecision::Cancel
            } else {
                crate::acp::PermissionDecision::SelectOnce {
                    option_id: args.option_id.clone(),
                }
            };
        let frame = match driver.answer_permission(pending.request_id.clone(), choice) {
            Ok(frame) => frame,
            Err(_) => {
                self.db
                    .execute(
                        "UPDATE native_pending SET state='unknown' WHERE approval_id=?1",
                        [approval_id],
                    )
                    .map_err(crate::journal::metadata_error)?;
                return Err(ErrorCode::PendingMismatch);
            }
        };
        let tx2_deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut write_attempted;
        let result = loop {
            write_attempted = false;
            let attempt = (|| {
                let tx = self
                    .db
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                    .map_err(crate::journal::metadata_error)?;
                let current: String = tx
                    .query_row(
                        "SELECT state FROM native_pending WHERE approval_id=?1",
                        [approval_id],
                        |r| r.get(0),
                    )
                    .map_err(crate::journal::metadata_error)?;
                if current != "response_submitting" {
                    return Err(ErrorCode::AlreadyConsumed);
                }
                call.response_authority(&tx, clock, policy.as_deref())?;
                tx.execute(
                    "UPDATE native_pending SET state='unknown' WHERE approval_id=?1 AND state='response_submitting'",
                    [approval_id],
                )
                .map_err(crate::journal::metadata_error)?;
                tx.commit().map_err(crate::journal::metadata_error)
            })();
            match attempt {
                Err(ErrorCode::JournalBusy) if std::time::Instant::now() < tx2_deadline => {
                    std::thread::sleep(
                        tx2_deadline
                            .saturating_duration_since(std::time::Instant::now())
                            .min(std::time::Duration::from_millis(10)),
                    );
                }
                other => break other,
            }
        };
        let result = match result {
            Ok(()) => {
                write_attempted = true;
                writer.limit_to(std::time::Instant::now() + std::time::Duration::from_secs(2));
                crate::framing::write_frame(writer, &frame).map_err(|_| ErrorCode::Storage)?;
                let tx3 = self
                    .db
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                    .map_err(crate::journal::metadata_error)?;
                tx3.execute(
                    "UPDATE native_pending SET state='response_submitted' WHERE approval_id=?1 AND state='unknown'",
                    [approval_id],
                )
                .map_err(crate::journal::metadata_error)?;
                tx3.commit().map_err(crate::journal::metadata_error)
            }
            Err(err) => Err(err),
        };
        if let Err(error) = result {
            if write_attempted {
                driver.transport_lost();
            }
            let _ = self.db.execute(
                "UPDATE native_pending SET state='unknown' WHERE approval_id=?1 AND state='response_submitting'",
                [approval_id],
            );
            if write_attempted {
                let _ = self.native_transport_unknown(&pending.binding);
            }
            return Err(error);
        }
        Ok(())
    }

    pub(crate) fn permission_event(
        &mut self,
        native: &NativeBinding,
        driver: &crate::acp::Driver,
        event: &crate::acp::Event,
        clock: &dyn Fn() -> Result<i64, ErrorCode>,
    ) -> Result<Option<NativePending>, ErrorCode> {
        if let crate::acp::Event::PendingPermission { request_id, .. } = event {
            self.record_native_pending(native, driver, request_id, clock)
                .map(Some)
        } else {
            Ok(None)
        }
    }
    /// Takes this transport's parked requests whose expiry has passed out of review, so the
    /// caller can answer each with Cancel instead of leaving the harness waiting on it.
    pub(crate) fn expire_native_pending(
        &mut self,
        native: &NativeBinding,
        now: i64,
    ) -> Result<Vec<NativePending>, ErrorCode> {
        let generation =
            i64::try_from(native.identity.generation).map_err(|_| ErrorCode::Storage)?;
        // Runs every loop pass: only a read unless something has expired, so it never
        // competes for the journal's write lock.
        let due: bool = self.db.query_row("SELECT EXISTS(SELECT 1 FROM native_pending p JOIN approvals a ON a.id=p.approval_id WHERE p.session_id=?1 AND p.generation=?2 AND p.transport_epoch=?3 AND p.state IN('pending','decision_recorded') AND a.expires_at<=?4)",params![native.identity.session_id,generation,native.transport_epoch,now],|r|r.get(0)).map_err(crate::journal::metadata_error)?;
        if !due {
            return Ok(Vec::new());
        }
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(crate::journal::metadata_error)?;
        let records = {
            let mut statement=tx.prepare("SELECT record FROM native_pending WHERE session_id=?1 AND generation=?2 AND transport_epoch=?3 AND state IN('pending','decision_recorded')").map_err(crate::journal::metadata_error)?;
            let records = statement
                .query_map(
                    params![
                        native.identity.session_id,
                        generation,
                        native.transport_epoch
                    ],
                    |r| r.get::<_, String>(0),
                )
                .map_err(crate::journal::metadata_error)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(crate::journal::metadata_error)?;
            records
        };
        let mut expired = Vec::new();
        for raw in records {
            let pending: NativePending =
                serde_json::from_str(&raw).map_err(|_| ErrorCode::Storage)?;
            if pending.expires_at > now {
                continue;
            }
            tx.execute("UPDATE native_pending SET state='expired' WHERE approval_id=?1 AND state IN('pending','decision_recorded')",[&pending.approval_id]).map_err(crate::journal::metadata_error)?;
            tx.execute(
                "UPDATE approvals SET consumed=1 WHERE id=?1",
                [&pending.approval_id],
            )
            .map_err(crate::journal::metadata_error)?;
            expired.push(pending);
        }
        tx.commit().map_err(crate::journal::metadata_error)?;
        Ok(expired)
    }
    pub(crate) fn record_native_pending(
        &mut self,
        native: &NativeBinding,
        driver: &crate::acp::Driver,
        id: &RequestId,
        clock: &dyn Fn() -> Result<i64, ErrorCode>,
    ) -> Result<NativePending, ErrorCode> {
        let Some(crate::acp::Event::PendingPermission {
            request_id,
            native_session_id,
            turn_id,
            tool_call_id,
            options,
            raw,
            approval_required_provenance,
        }) = driver.outstanding_permission(id)
        else {
            return Err(ErrorCode::PendingMismatch);
        };
        if native_session_id != native.native_session_id
            || driver.observed_model_id() != Some(native.native_model_id.as_str())
            || !driver.approval_mode_observed()
        {
            return Err(ErrorCode::PendingMismatch);
        }
        let policy = self.runtime_policy.clone();
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(crate::journal::metadata_error)?;
        if crate::lifecycle::binding(&tx, &native.identity.session_id, native.identity.generation)?
            != *native
        {
            return Err(ErrorCode::PendingMismatch);
        }
        let generation =
            i64::try_from(native.identity.generation).map_err(|_| ErrorCode::Storage)?;
        let (state, active): (String, Option<String>) = tx
            .query_row(
                "SELECT state,active_turn FROM sessions WHERE id=?1 AND generation=?2",
                params![native.identity.session_id, generation],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(crate::journal::metadata_error)?
            .ok_or(ErrorCode::StaleGeneration)?;
        if matches!(state.as_str(), "cancelling" | "unknown" | "ended")
            || active.as_deref() != Some(turn_id.as_str())
        {
            return Err(ErrorCode::StaleTurn);
        }
        let admission = crate::content_delivery::prompt_admission(&tx, native, &turn_id)?;
        let (principal, original, target) = crate::lifecycle::effect_request(&tx, admission)?;
        let mut selected = crate::journal::Journal::require_native_effect(
            policy.as_deref(),
            &tx,
            &principal,
            &original,
            &target,
            admission,
            clock,
        )?;
        if !selected
            .required_capabilities
            .contains(&crate::capability::Capability::PendingApproval)
        {
            selected
                .required_capabilities
                .push(crate::capability::Capability::PendingApproval);
        }
        let configuration = crate::journal::config(&tx)?;
        policy
            .as_deref()
            .ok_or(ErrorCode::NotSupported)?
            .require_at(
                &selected,
                configuration.revision,
                clock,
                crate::journal::runtime_disabled(&tx)?,
            )?;
        let now = clock()?;
        let expires_at = original
            .deadline
            .unwrap_or(native.expires_at)
            .min(native.expires_at);
        if expires_at <= now {
            return Err(ErrorCode::DeadlineExpired);
        }
        let operation_digest = hex::encode(sha2::Sha256::digest(
            serde_json::to_vec(&raw).map_err(|_| ErrorCode::Storage)?,
        ));
        let rpc = serde_json::to_string(&request_id).map_err(|_| ErrorCode::Storage)?;
        let prior:Option<(String,String)>=tx.query_row("SELECT record,state FROM native_pending WHERE session_id=?1 AND generation=?2 AND transport_epoch=?3 AND turn_id=?4 AND native_request_id=?5 AND tool_call_id=?6",params![native.identity.session_id,generation,native.transport_epoch,turn_id,rpc,tool_call_id],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(|_|ErrorCode::Storage)?;
        if let Some((record, state)) = prior {
            let previous: NativePending =
                serde_json::from_str(&record).map_err(|_| ErrorCode::Storage)?;
            if previous.operation_digest != operation_digest {
                return Err(ErrorCode::RequestConflict);
            }
            if state != "pending" {
                return Err(ErrorCode::AlreadyConsumed);
            }
            return Ok(previous);
        }
        let (count,prior_bytes):(i64,i64)=tx.query_row("SELECT COALESCE(SUM(CASE WHEN state IN('pending','decision_recorded') THEN 1 ELSE 0 END),0),COALESCE(SUM(length(CAST(record AS BLOB))),0) FROM native_pending WHERE session_id=?1 AND generation=?2",params![native.identity.session_id,generation],|r|Ok((r.get(0)?,r.get(1)?))).map_err(|_|ErrorCode::Storage)?;
        if count >= 32 {
            return Err(ErrorCode::ResourceLimit);
        }
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|_| ErrorCode::Storage)?;
        let pending = NativePending {
            approval_id: hex::encode(random),
            admission_id: admission,
            request_id,
            binding: native.clone(),
            turn_id,
            tool_call_id,
            operation_digest,
            policy_revision: configuration.revision,
            expires_at,
            options,
            raw,
            approval_required_provenance,
        };
        let encoded = serde_json::to_string(&pending).map_err(|_| ErrorCode::Storage)?;
        if encoded.len() > crate::framing::MAX_FRAME_BYTES / 2
            || prior_bytes
                .checked_add(i64::try_from(encoded.len()).map_err(|_| ErrorCode::Storage)?)
                .is_none_or(|n| n > i64::from(selected.budget.max_content_bytes))
        {
            return Err(ErrorCode::ResourceLimit);
        }
        tx.execute(
            "INSERT INTO native_pending VALUES(?1,?2,?3,?4,?5,?6,?7,?8,'pending')",
            params![
                pending.approval_id,
                native.identity.session_id,
                generation,
                native.transport_epoch,
                pending.turn_id,
                rpc,
                pending.tool_call_id,
                encoded
            ],
        )
        .map_err(|_| ErrorCode::Storage)?;
        tx.execute(
            "INSERT INTO approvals VALUES(?1,?2,?3,?4,?5,?6,?7,'',0)",
            params![
                pending.approval_id,
                native.identity.session_id,
                generation,
                pending.turn_id,
                pending.operation_digest,
                configuration.revision.to_string(),
                expires_at
            ],
        )
        .map_err(|_| ErrorCode::Storage)?;
        tx.execute(
            "UPDATE sessions SET state='awaiting_approval' WHERE id=?1 AND generation=?2",
            params![native.identity.session_id, generation],
        )
        .map_err(crate::journal::metadata_error)?;
        tx.execute("INSERT INTO audit(principal,request_id,event,at) VALUES(?1,?2,'native_pending_created',?3)",params![principal,pending.approval_id,now]).map_err(|_|ErrorCode::Storage)?;
        crate::teammate_stall::record(
            &tx,
            &native.identity,
            crate::teammate_stall::Reason::AwaitingApproval,
            &pending.approval_id,
            now,
        )?;
        tx.commit().map_err(crate::journal::metadata_error)?;
        Ok(pending)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{ApproveArgs, Decision, Target};
    #[test]
    fn confirmation_is_exact_fresh_and_not_an_optional_yes_flag() {
        let request = ControlRequest {
            version: 1,
            request_id: "decision".into(),
            target: Some(Target::Turn {
                session_id: "session".into(),
                generation: 1,
                turn_id: "turn".into(),
            }),
            action: Action::Approve(ApproveArgs {
                approval_id: "approval".into(),
                operation_digest: "digest".into(),
                policy_revision: "1".into(),
                expires_at: 200,
                option_id: "once".into(),
                decision: Decision::AllowOnce,
            }),
            deadline: Some(200),
        };
        let mut confirmation = ApprovalChannelConfirmation {
            approval_id: "approval".into(),
            operation_digest: "digest".into(),
            confirmed_at: 100,
        };
        assert_eq!(confirmation.validate(&request, 100), Ok(()));
        confirmation.operation_digest = "other".into();
        assert_eq!(
            confirmation.validate(&request, 100),
            Err(ErrorCode::ApprovalChannelRequired)
        );
        confirmation.operation_digest = "digest".into();
        assert_eq!(confirmation.validate(&request, 130), Ok(()));
        assert_eq!(
            confirmation.validate(&request, 131),
            Err(ErrorCode::DeadlineExpired)
        );
        assert_eq!(
            confirmation.validate(&request, 99),
            Err(ErrorCode::ApprovalChannelRequired)
        );
        confirmation.operation_digest = "other".into();
        assert_eq!(
            confirmation.validate(&request, 131),
            Err(ErrorCode::ApprovalChannelRequired)
        );
        assert!(serde_json::from_value::<ApprovalChannelDecisionCall>(
            serde_json::json!({"request":request,"yes":true})
        )
        .is_err());
    }
}
