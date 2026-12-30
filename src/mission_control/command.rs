use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::watch;

use super::admission::Refusal;
use super::authority::{Class, Grants, Record, Scope, State};
use super::command_store::{self as store, Intent, Reservation, State as Phase};
use super::command_wire::{
    CommandRequest, DecideChoice, DecidePreparedRequest, ExecutorParams, ExecutorSelector,
    FrozenApproval, FrozenDecide, PreparedRequest, SendPreparedRequest, StoredCommandRequest,
    Target,
};
use super::executor_wire::{
    self, ApprovalChannelConfig, ApprovalChannelError, DecideActor, DecideActorClass,
    ExecutorAction, ExecutorAvailability, ExecutorConfig, ExecutorOutcome, ExecutorView,
    LocalExecutorSubmitter, RemoteActorConfig, RemoteExecutorConfig, TransportPhase,
};
use super::send::{self as plane_a, SendOutcome};
#[cfg(feature = "mc-contracts")]
mod destination;
#[cfg(feature = "mc-contracts")]
pub(super) mod held_decline;
mod label;
use super::Issuer;

pub(super) struct UnattestedSubmitter;
const _: () = assert!(std::mem::size_of::<UnattestedSubmitter>() == 0);

struct DecideReview {
    approval: FrozenApproval,
    tool_label: String,
    /// Computed from the live pending, never from the view, so the echo describes the approval frozen.
    action: Option<crate::approval_action::ActionSummary>,
    option_available: bool,
    review_detail: Option<crate::approval_action::review_detail::ReviewDetail>,
}

impl DecideReview {
    fn local(pending: executor_wire::NativePendingView, choice: DecideChoice) -> Self {
        let tool_label = pending.tool_label().to_owned();
        let action = pending.action();
        let option_id = match choice {
            DecideChoice::Approve => pending
                .options
                .into_iter()
                .find(|option| option.kind == "allow_once")
                .map(|option| option.option_id),
            DecideChoice::Deny => Some(
                pending
                    .options
                    .into_iter()
                    .find(|option| option.kind == "reject_once")
                    .map_or_else(|| "@cancel".to_owned(), |option| option.option_id),
            ),
        };
        Self {
            tool_label,
            action,
            option_available: option_id.is_some(),
            review_detail: pending
                .review_detail
                .and_then(|detail| detail.revalidated()),
            approval: FrozenApproval {
                approval_id: pending.approval_id,
                expires_at: pending.expires_at,
                generation: pending.binding.identity.generation,
                operation_digest: pending.operation_digest,
                option_id: option_id.unwrap_or_default(),
                policy_revision: pending.policy_revision.to_string(),
                session_id: pending.binding.identity.session_id,
                turn_id: pending.turn_id,
            },
        }
    }

    fn remote(pending: executor_wire::RemoteApprovalReview, choice: DecideChoice) -> Self {
        let option_id = match choice {
            DecideChoice::Approve => pending.allow_once_option_id,
            DecideChoice::Deny => Some(
                pending
                    .reject_once_option_id
                    .unwrap_or_else(|| "@cancel".to_owned()),
            ),
        };
        Self {
            tool_label: pending.tool_label,
            action: pending
                .action
                .and_then(crate::approval_action::ActionSummary::revalidated),
            option_available: option_id.is_some(),
            review_detail: pending
                .review_detail
                .and_then(|detail| detail.revalidated()),
            approval: FrozenApproval {
                approval_id: pending.approval_id,
                expires_at: pending.expires_at,
                generation: pending.generation,
                operation_digest: pending.operation_digest,
                option_id: option_id.unwrap_or_default(),
                // The node binds the policy revision from its pending approval at the decide site.
                policy_revision: String::new(),
                session_id: pending.session_id,
                turn_id: pending.turn_id,
            },
        }
    }
}

pub(super) struct Commands {
    local: UnattestedSubmitter,
    executor: Option<ExecutorConfig>,
    executor_view: Mutex<HashMap<String, ExecutorView>>,
    remotes: Vec<RemoteExecutorConfig>,
    remote_client: std::sync::OnceLock<Arc<crate::observe_collector_net::Client>>,
    transport_phases: Arc<Mutex<HashMap<String, watch::Sender<TransportPhase>>>>,
    executor_refreshes: Arc<Mutex<std::collections::HashSet<(String, String)>>>,
    #[cfg(test)]
    executor_refresh_timing: Mutex<
        Option<(
            std::time::Duration,
            std::time::Duration,
            std::time::Duration,
        )>,
    >,
    approval_channel: Option<ApprovalChannelConfig>,
    send: Option<plane_a::SendConfig>,
    leaf: plane_a::LeafRouter,
    send_view: std::sync::OnceLock<Arc<super::upstream::ReadHub>>,
    #[cfg(test)]
    before_decide_handoff: Mutex<
        Option<(
            tokio::sync::oneshot::Sender<()>,
            std::sync::mpsc::Receiver<()>,
        )>,
    >,
    work: Arc<Mutex<HashMap<String, usize>>>,
    rate: Mutex<HashMap<String, CommandRate>>,
    #[cfg(test)]
    double: Option<Arc<CommandDouble>>,
    tasks: Mutex<tokio::task::JoinSet<()>>,
    #[cfg(test)]
    fixture: Option<Arc<ExactCommandAuthorityFixture>>,
}

const OUTSTANDING_INTENTS: usize = 4;
const PREPARES_PER_MINUTE: usize = 10;
const COMMITS_PER_MINUTE: usize = 5;
const RATE_WINDOW_MS: i64 = 60_000;

#[derive(Default)]
struct CommandRate {
    prepares: VecDeque<i64>,
    commits: VecDeque<i64>,
}

#[derive(Clone, Copy)]
enum Charge {
    Prepare,
    Commit,
}

struct WorkSlot {
    work: Arc<Mutex<HashMap<String, usize>>>,
    record: String,
}

struct TrackedRemoteSubmission {
    receipts: Arc<Mutex<HashMap<String, watch::Sender<TransportPhase>>>>,
    receipt_id: String,
    phase: watch::Sender<TransportPhase>,
}

impl Drop for TrackedRemoteSubmission {
    fn drop(&mut self) {
        if let Ok(mut receipts) = self.receipts.lock() {
            receipts.remove(&self.receipt_id);
        }
    }
}

impl Drop for WorkSlot {
    fn drop(&mut self) {
        if let Ok(mut work) = self.work.lock() {
            if let Some(count) = work.get_mut(&self.record) {
                *count -= 1;
                if *count == 0 {
                    work.remove(&self.record);
                }
            }
        }
    }
}

#[cfg(test)]
pub(crate) struct CommandDouble {
    pub(crate) submitted: tokio::sync::Semaphore,
    pub(super) requests: Mutex<Vec<PreparedRequest>>,
    pub(crate) outcome: Mutex<Option<DoubleOutcome>>,
    pub(crate) release: tokio::sync::Notify,
}

#[cfg(test)]
#[allow(dead_code)]
#[derive(Clone, Copy)]
pub(crate) enum DoubleOutcome {
    Admitted,
    Unattested,
    Lost,
    Unreachable,
}

#[cfg(test)]
impl Default for CommandDouble {
    fn default() -> Self {
        Self {
            submitted: tokio::sync::Semaphore::new(0),
            requests: Mutex::default(),
            outcome: Mutex::new(None),
            release: tokio::sync::Notify::new(),
        }
    }
}

#[cfg(test)]
#[derive(Default)]
pub(crate) struct ExactCommandAuthorityFixture {
    at: std::sync::atomic::AtomicI64,
    sequence: std::sync::atomic::AtomicU64,
    pub(super) abandon: std::sync::atomic::AtomicBool,
    pub(super) data_send_pause: DataSendPause,
    pub(super) permits: std::sync::atomic::AtomicUsize,
    pub(super) writes: Mutex<Vec<Phase>>,
    before_submit: Mutex<Option<(Arc<std::sync::Barrier>, Arc<std::sync::Barrier>)>>,
    handoff: Mutex<Option<Arc<CommandHandoffGate>>>,
    pub(super) bindings: std::sync::Mutex<Vec<Target>>,
}

#[cfg(test)]
#[derive(Default)]
pub(crate) struct CommandHandoffGate {
    pub(crate) entered: tokio::sync::Notify,
    pub(crate) release: tokio::sync::Notify,
    pub(crate) drop_reply: std::sync::atomic::AtomicBool,
}

#[cfg(test)]
pub(super) struct DataSendPause {
    pub(super) armed: std::sync::atomic::AtomicBool,
    pub(super) entered: tokio::sync::Semaphore,
    pub(super) release: tokio::sync::Semaphore,
}

#[cfg(test)]
impl Default for DataSendPause {
    fn default() -> Self {
        Self {
            armed: std::sync::atomic::AtomicBool::new(false),
            entered: tokio::sync::Semaphore::new(0),
            release: tokio::sync::Semaphore::new(0),
        }
    }
}

#[cfg(test)]
impl ExactCommandAuthorityFixture {
    pub(crate) fn arm_command_handoff(&self) -> Arc<CommandHandoffGate> {
        let gate = Arc::new(CommandHandoffGate::default());
        *self.handoff.lock().unwrap() = Some(gate.clone());
        gate
    }

    pub(crate) fn freeze_clock(&self, at: i64) {
        self.at.store(at, std::sync::atomic::Ordering::SeqCst);
    }

    pub(crate) fn enable_deterministic_ids(&self) {
        self.sequence.store(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// A current binding for `target`; entitlement comes from the record's own grants.
    pub(crate) fn bind(&self, target: Value) {
        let target: Target = serde_json::from_value(target).unwrap();
        self.bindings.lock().unwrap().push(target);
    }

    pub(crate) fn clear_bindings(&self) {
        self.bindings.lock().unwrap().clear();
    }
}

impl Commands {
    pub(super) fn withheld() -> Self {
        Self {
            local: UnattestedSubmitter,
            executor: None,
            executor_view: Mutex::default(),
            remotes: Vec::new(),
            remote_client: std::sync::OnceLock::new(),
            transport_phases: Arc::default(),
            executor_refreshes: Arc::default(),
            #[cfg(test)]
            executor_refresh_timing: Mutex::default(),
            approval_channel: None,
            send: None,
            leaf: plane_a::LeafRouter::default(),
            send_view: std::sync::OnceLock::new(),
            #[cfg(test)]
            before_decide_handoff: Mutex::default(),
            work: Arc::default(),
            rate: Mutex::default(),
            #[cfg(test)]
            double: None,
            tasks: Mutex::new(tokio::task::JoinSet::new()),
            #[cfg(test)]
            fixture: None,
        }
    }

    #[cfg(test)]
    pub(super) fn exact(fixture: Arc<ExactCommandAuthorityFixture>) -> Self {
        Self {
            fixture: Some(fixture),
            ..Self::withheld()
        }
    }

    #[cfg(test)]
    pub(super) fn with_double(
        fixture: Arc<ExactCommandAuthorityFixture>,
        double: Arc<CommandDouble>,
    ) -> Self {
        Self {
            double: Some(double),
            ..Self::exact(fixture)
        }
    }

    fn now(&self) -> i64 {
        #[cfg(test)]
        if let Some(fixture) = &self.fixture {
            let at = fixture.at.load(std::sync::atomic::Ordering::SeqCst);
            if at != 0 {
                return at;
            }
        }
        now_ms()
    }

    fn random_id(&self) -> Result<[u8; 16], Refusal> {
        #[cfg(test)]
        if let Some(fixture) = &self.fixture {
            use std::sync::atomic::Ordering;
            if fixture.sequence.load(Ordering::SeqCst) != 0 {
                return Ok(
                    u128::from(fixture.sequence.fetch_add(1, Ordering::SeqCst)).to_be_bytes()
                );
            }
        }
        super::random::<16>().map_err(|_| Refusal::UNAVAILABLE)
    }

    fn receipt_id(&self) -> Result<String, Refusal> {
        self.random_id()
            .map(|bytes| format!("r_{}", hex::encode(bytes)))
    }

    fn charge(&self, record: &Record, at: i64) -> Result<(), Refusal> {
        self.charge_action(record, at, Charge::Commit)
    }

    fn charge_action(&self, record: &Record, at: i64, action: Charge) -> Result<(), Refusal> {
        let mut budgets = self.rate.lock().map_err(|_| Refusal::UNAVAILABLE)?;
        let live = |time: &i64| at.saturating_sub(*time) < RATE_WINDOW_MS;
        budgets.retain(|_, budget| {
            budget.prepares.retain(live);
            budget.commits.retain(live);
            !budget.prepares.is_empty() || !budget.commits.is_empty()
        });
        let budget = budgets.entry(record.principal.clone()).or_default();
        let (events, ceiling) = match action {
            Charge::Prepare => (&mut budget.prepares, PREPARES_PER_MINUTE),
            Charge::Commit => (&mut budget.commits, COMMITS_PER_MINUTE),
        };
        let ceiling = match &record.grants {
            Grants::Delegated { grant } => ceiling.min(grant.rate as usize),
            _ => ceiling,
        };
        if events.len() >= ceiling {
            return Err(Refusal::RATE_LIMIT);
        }
        events.push_back(at);
        Ok(())
    }

    #[cfg(test)]
    pub(super) async fn pause_data_send_for_test(&self) {
        use std::sync::atomic::Ordering;
        if let Some(fixture) = &self.fixture {
            if fixture.data_send_pause.armed.swap(false, Ordering::SeqCst) {
                fixture.data_send_pause.entered.add_permits(1);
                fixture
                    .data_send_pause
                    .release
                    .acquire()
                    .await
                    .unwrap()
                    .forget();
            }
        }
    }

    #[cfg(test)]
    fn record_phase(&self, phase: Phase) {
        if let Some(fixture) = &self.fixture {
            fixture.writes.lock().unwrap().push(phase);
        }
    }

    fn work_slot(&self, record: &str, config: &super::Config) -> Result<WorkSlot, Refusal> {
        let mut work = self.work.lock().map_err(|_| Refusal::UNAVAILABLE)?;
        if work.values().sum::<usize>() >= config.command_work_max_global
            || work.get(record).copied().unwrap_or_default() >= config.command_work_max_per_record
        {
            return Err(Refusal::UNAVAILABLE);
        }
        *work.entry(record.to_owned()).or_default() += 1;
        Ok(WorkSlot {
            work: self.work.clone(),
            record: record.to_owned(),
        })
    }

    pub(super) fn configured(executor: Option<ExecutorConfig>) -> Self {
        let approval_channel = executor.as_ref().and_then(|e| e.approval_channel());
        Self {
            executor: executor.filter(|config| config.observe && !config.commands.is_empty()),
            approval_channel,
            ..Self::withheld()
        }
    }

    pub(super) fn with_send(mut self, send: Option<plane_a::SendConfig>) -> Self {
        self.send = send;
        self
    }

    /// The collector's current node records, the one source a plane-A send binds against.
    pub(super) fn set_send_view(&self, hub: Arc<super::upstream::ReadHub>) {
        let _ = self.send_view.set(hub);
    }

    /// The embedded leaf's configuration and the slot its router is published in, when send goes
    /// through the leaf.
    pub(super) fn send_leaf(&self) -> Option<(plane_a::LeafSendConfig, plane_a::LeafRouter)> {
        match &self.send {
            Some(plane_a::SendConfig::Leaf(config)) => Some((config.clone(), self.leaf.clone())),
            _ => None,
        }
    }

    fn leaf_router(&self) -> Option<axum::Router> {
        self.leaf.read().ok().and_then(|router| router.clone())
    }

    pub(super) fn contracts(&self) -> bool {
        #[cfg(feature = "mc-contracts")]
        {
            matches!(self.send, Some(plane_a::SendConfig::Contracts(_)))
        }
        #[cfg(not(feature = "mc-contracts"))]
        {
            false
        }
    }

    pub(super) fn send_ready(&self) -> bool {
        match &self.send {
            #[cfg(feature = "mc-contracts")]
            Some(plane_a::SendConfig::Contracts(nodes)) => {
                !nodes.is_empty() && self.remote_client.get().is_some()
            }
            Some(plane_a::SendConfig::HttpSocket(_)) => true,
            Some(plane_a::SendConfig::Leaf(_)) => self.leaf_router().is_some(),
            None => false,
        }
    }

    fn send_available(&self) -> bool {
        #[cfg(test)]
        if self.fixture.is_some() {
            return true;
        }
        self.send.is_some()
    }

    /// Plane-A sends go to the daemon unless a test double owns submission.
    fn submits_sends(&self) -> bool {
        #[cfg(test)]
        if self.double.is_some() {
            return false;
        }
        self.send.is_some()
    }

    pub(super) fn with_remotes(mut self, configs: &[RemoteExecutorConfig]) -> Self {
        self.remotes = configs
            .iter()
            .filter(|config| config.observe && !config.commands.is_empty())
            .cloned()
            .collect();
        self
    }

    pub(super) fn set_remote_client(&self, client: Arc<crate::observe_collector_net::Client>) {
        let _ = self.remote_client.set(client);
    }

    pub(super) fn remote_client(&self) -> Option<Arc<crate::observe_collector_net::Client>> {
        self.remote_client.get().cloned()
    }

    fn track_remote_submission(
        &self,
        receipt_id: &str,
    ) -> Result<TrackedRemoteSubmission, Refusal> {
        let phase = watch::channel(TransportPhase::Connecting).0;
        self.transport_phases
            .lock()
            .map_err(|_| Refusal::UNAVAILABLE)?
            .insert(receipt_id.to_owned(), phase.clone());
        Ok(TrackedRemoteSubmission {
            receipts: self.transport_phases.clone(),
            receipt_id: receipt_id.to_owned(),
            phase,
        })
    }

    pub(super) fn is_remote(&self, node: &str) -> bool {
        self.remotes.iter().any(|config| config.node == node)
    }

    fn verbs(&self, node: &str) -> Option<(&[String], u64)> {
        self.executor
            .as_ref()
            .filter(|config| config.node == node)
            .map(|config| (config.commands.as_slice(), config.poll_ms))
            .or_else(|| {
                self.remotes
                    .iter()
                    .find(|config| config.node == node)
                    .map(|config| (config.commands.as_slice(), config.poll_ms))
            })
    }

    pub(super) fn bind_executor_view(&self, view: &mut ExecutorView) {
        if let Some(hub) = self.send_view.get() {
            hub.bind_executor(view);
        }
    }

    pub(crate) fn observe_executor(&self, view: &mut ExecutorView) {
        if let Some(hub) = self.send_view.get() {
            hub.bind_executor(view);
        }
        if let Some((commands, _)) = self.verbs(&view.node) {
            view.commands = if view.available == ExecutorAvailability::Ok {
                commands
                    .iter()
                    .filter(|verb| {
                        *verb != "dispatch"
                            || view
                                .templates
                                .iter()
                                .any(|template| template.command_identity_present())
                    })
                    .cloned()
                    .collect()
            } else {
                Vec::new()
            };
            if let Ok(mut current) = self.executor_view.lock() {
                current.insert(view.node.clone(), view.clone());
            }
        }
    }

    pub(super) fn enabled(&self) -> bool {
        #[cfg(test)]
        if self.fixture.is_some() {
            return true;
        }
        self.executor.is_some()
            || self.approval_channel.is_some()
            || !self.remotes.is_empty()
            || self.send.is_some()
    }

    pub(super) fn advertises_to(&self, record: &Record) -> bool {
        #[cfg(test)]
        if self.fixture.is_some() {
            return record.class != Class::Viewer
                && (record.class == Class::Delegated
                    || record
                        .grants
                        .has_permission(super::authority::Permission::Operate)
                    || record
                        .grants
                        .has_permission(super::authority::Permission::Send));
        }
        if self
            .approval_channel
            .as_ref()
            .is_some_and(|door| self.decide_allowed(record, &door.node, None))
        {
            return true;
        }
        if self
            .remotes
            .iter()
            .any(|remote| Self::remote_owner(record, &remote.node))
        {
            return true;
        }
        // decide alone is browser-only through the approval channel, so it does not advertise to native owners.
        self.executor.as_ref().is_some_and(|config| {
            config.commands.iter().any(|verb| verb != "decide")
                && Self::executor_command_entitled(record, &config.node)
        })
    }

    fn remote_decide(&self, node: &str) -> bool {
        self.remotes.iter().any(|remote| {
            remote.node == node && remote.commands.iter().any(|verb| verb == "decide")
        })
    }

    pub(super) fn decide_allowed(
        &self,
        record: &Record,
        node: &str,
        target: Option<(&str, u64)>,
    ) -> bool {
        if self.remote_decide(node) {
            return Self::remote_owner(record, node);
        }
        if !Self::can_approve(record)
            || !self
                .approval_channel
                .as_ref()
                .is_some_and(|door| door.node == node)
        {
            return false;
        }
        self.approval_scope(record, node, target)
    }

    fn approval_scope(&self, record: &Record, node: &str, target: Option<(&str, u64)>) -> bool {
        if record.grants.allows_executor_node(node) {
            return true;
        }
        let Grants::Granted { scope, .. } = &record.grants else {
            return false;
        };
        self.executor_view.lock().is_ok_and(|view| view.get(node).is_some_and(|view| {
            view.node == node && self.view_is_fresh(view) && view.available == ExecutorAvailability::Ok
                && view.sessions.iter().any(|session| {
                    target.is_none_or(|(id, generation)| session.session_id == id && session.generation == generation)
                        && scope.iter().any(|allowed| {
                            matches!(allowed, Scope::Session { node: allowed_node, endpoint }
                                if allowed_node == node && session.address.as_deref() == Some(endpoint.as_str()))
                        })
                })
        }))
    }

    fn can_approve(record: &Record) -> bool {
        record.class == Class::Browser
            && record
                .grants
                .has_permission(super::authority::Permission::Approve)
    }

    /// `operate` on the executor's node entitles a non-viewer record to executor commands.
    fn executor_command_entitled(record: &Record, node: &str) -> bool {
        record.class != Class::Viewer
            && record
                .grants
                .has_permission(super::authority::Permission::Operate)
            && record.grants.allows_executor_node(node)
    }

    pub(super) fn unsafe_launch_entitled(record: &Record, node: &str) -> bool {
        Self::executor_command_entitled(record, node)
            && record
                .grants
                .has_permission(super::authority::Permission::LaunchUnsafe)
    }

    fn remote_owner(record: &Record, node: &str) -> bool {
        record.class == Class::Browser
            && record.grants == Grants::Owner
            && record.on_behalf_of.is_none()
            && Self::executor_command_entitled(record, node)
    }

    pub(super) fn executor_command_allowed(&self, record: &Record, verb: &str, node: &str) -> bool {
        let entitled = if self.is_remote(node) {
            Self::remote_owner(record, node)
        } else {
            Self::executor_command_entitled(record, node)
        };
        entitled
            && self
                .verbs(node)
                .is_some_and(|(commands, _)| commands.iter().any(|configured| configured == verb))
    }

    fn view_is_fresh(&self, view: &ExecutorView) -> bool {
        self.verbs(&view.node).is_some_and(|(_, poll_ms)| {
            self.now().saturating_sub(view.observed_at)
                <= poll_ms.saturating_mul(2).min(i64::MAX as u64) as i64
        })
    }

    fn bind_executor(
        &self,
        request: &mut SendPreparedRequest,
        verb: &str,
    ) -> Result<Value, &'static str> {
        let executor = request.executor.as_mut().ok_or("denied")?;
        let current = self
            .executor_view
            .lock()
            .map_err(|_| "executor_unreachable")?;
        let view = current
            .get(&executor.target.node)
            .filter(|view| self.view_is_fresh(view))
            .ok_or("executor_unreachable")?;
        match &view.available {
            ExecutorAvailability::Ok => {}
            ExecutorAvailability::Unreachable => return Err("executor_unreachable"),
            ExecutorAvailability::Refused { code }
                if super::executor_wire::is_attestation_refusal(code) =>
            {
                return Err("unattested");
            }
            ExecutorAvailability::Refused { .. } => return Err("executor_refused"),
        }
        if view.node != executor.target.node || !view.commands.iter().any(|v| v == verb) {
            return Err("denied");
        }
        let mut presentation = json!({
            "verb":verb, "node":view.node, "selector":executor.target.selector, "params":[]
        });
        match (&executor.target.selector, &executor.params) {
            (ExecutorSelector::Team { team_id }, ExecutorParams::Dispatch(params)) => {
                let template = view
                    .templates
                    .iter()
                    .find(|template| template.team_id == *team_id)
                    .filter(|template| template.command_identity_present())
                    .ok_or("denied")?;
                if params.harness != template.harness
                    || executor
                        .template
                        .as_ref()
                        .is_some_and(|frozen| frozen != template)
                {
                    return Err("target_changed");
                }
                presentation["params"] = json!([
                    {"name":"brief","value":params.brief},
                    {"name":"base","value":params.base_revision.as_deref().unwrap_or(&template.base_revision)}
                ]);
                presentation["template"] = json!(template);
                executor.template = Some(template.clone());
            }
            (
                ExecutorSelector::Execution {
                    session_id,
                    generation,
                },
                ExecutorParams::Stop(_),
            ) => {
                let row = view
                    .sessions
                    .iter()
                    .find(|row| row.session_id == *session_id)
                    .ok_or("denied")?;
                if row.generation != *generation {
                    return Err("target_changed");
                }
                if row.pre_launch_failure.is_some() {
                    return Err("denied");
                }
                use super::executor_wire::ExecutorBackend;
                let backend = row.backend.unwrap_or(ExecutorBackend::Headless);
                if executor
                    .stop_backend
                    .is_some_and(|frozen| frozen != backend)
                {
                    return Err("target_changed");
                }
                executor.stop_backend = Some(backend);
                if backend == ExecutorBackend::Tmux {
                    presentation["params"] = json!([{"name":"mode","value":"graceful"}]);
                }
                presentation["attention"] = review_attention(row);
            }
            (
                ExecutorSelector::Turn {
                    session_id,
                    generation,
                    turn_id,
                },
                ExecutorParams::Stop(_),
            ) => {
                let row = view
                    .sessions
                    .iter()
                    .find(|row| row.session_id == *session_id)
                    .ok_or("denied")?;
                if row.generation != *generation || row.turn_id.as_ref() != Some(turn_id) {
                    return Err("target_changed");
                }
                // The executor refuses pane sessions `not_supported`; never offer them.
                if row.pre_launch_failure.is_some()
                    || row.backend == Some(super::executor_wire::ExecutorBackend::Tmux)
                {
                    return Err("denied");
                }
                presentation["attention"] = review_attention(row);
            }
            (
                ExecutorSelector::Execution {
                    session_id,
                    generation,
                },
                ExecutorParams::Replace(_),
            ) => {
                let row = view
                    .sessions
                    .iter()
                    .find(|row| row.session_id == *session_id)
                    .ok_or("denied")?;
                if row.generation != *generation {
                    return Err("target_changed");
                }
                if row.pre_launch_failure.is_some()
                    || row.backend == Some(super::executor_wire::ExecutorBackend::Tmux)
                    || !row
                        .interrupt
                        .as_ref()
                        .is_some_and(|interrupt| interrupt.state.is_restartable())
                {
                    return Err("denied");
                }
                presentation["params"] = json!([{"name":"reason","value":"interrupted"}]);
                presentation["attention"] = review_attention(row);
            }
            (
                ExecutorSelector::Turn {
                    session_id,
                    generation,
                    turn_id,
                },
                ExecutorParams::Choose(params),
            ) => {
                let row = view
                    .sessions
                    .iter()
                    .find(|row| row.session_id == *session_id)
                    .ok_or("denied")?;
                if row.generation != *generation || row.turn_id.as_ref() != Some(turn_id) {
                    return Err("target_changed");
                }
                if row.pre_launch_failure.is_some()
                    || row.backend == Some(super::executor_wire::ExecutorBackend::Tmux)
                {
                    return Err("denied");
                }
                let pending = row
                    .pending_choice
                    .as_ref()
                    .filter(|pending| pending.choice_id == params.choice_id)
                    .ok_or("target_changed")?;
                let binding = pending.binding.as_ref().ok_or("denied")?;
                let current = super::command_wire::FrozenChoice {
                    choice_id: pending.choice_id.clone(),
                    expires_at: pending.expires_at,
                    policy_revision: binding.policy_revision.clone(),
                    request_digest: binding.request_digest.clone(),
                    turn_id: binding.turn_id.clone(),
                };
                if current.turn_id != *turn_id
                    || executor
                        .choice
                        .as_ref()
                        .is_some_and(|frozen| *frozen != current)
                {
                    return Err("target_changed");
                }
                // Executor seconds against Mission Control milliseconds.
                if self.now() / 1000 >= current.expires_at {
                    return Err("expired");
                }
                let answers = params.answers.as_ref().ok_or("denied")?;
                if !answers_offered(&binding.selects, &binding.request_digest, answers) {
                    return Err("bad_message");
                }
                let digest = super::command_wire::answer_digest(&binding.request_digest, answers);
                if params
                    .answer_digest
                    .as_ref()
                    .is_some_and(|frozen| *frozen != digest)
                {
                    return Err("target_changed");
                }
                presentation["params"] = answers
                    .iter()
                    .map(|(name, values)| json!({"name":name,"value":values}))
                    .collect();
                presentation["expires_at"] = json!(current.expires_at);
                let ExecutorParams::Choose(params) = &mut executor.params else {
                    return Err("denied");
                };
                params.answer_digest = Some(digest);
                executor.choice = Some(current);
            }
            _ => return Err("denied"),
        }
        Ok(presentation)
    }

    fn bind(&self, request: &StoredCommandRequest) -> Result<(), &'static str> {
        match request {
            StoredCommandRequest::Send(s)
            | StoredCommandRequest::Dispatch(s)
            | StoredCommandRequest::Stop(s)
            | StoredCommandRequest::Interrupt(s)
            | StoredCommandRequest::Replace(s)
            | StoredCommandRequest::Choose(s) => {
                if s.executor.is_some() {
                    self.bind_executor(&mut s.clone(), request.verb_str())
                        .map(drop)
                } else {
                    self.binding(&s.target).map(drop)
                }
            }
            StoredCommandRequest::Decide(_) => Ok(()),
        }
    }

    #[cfg(test)]
    pub(super) async fn before_handoff(&self) -> bool {
        let gate = self
            .fixture
            .as_ref()
            .and_then(|fixture| fixture.handoff.lock().unwrap().take());
        if let Some(gate) = gate {
            gate.entered.notify_one();
            gate.release.notified().await;
            gate.drop_reply.load(std::sync::atomic::Ordering::SeqCst)
        } else {
            false
        }
    }

    /// The plane-A binding: `Ok` is the resolved address the message goes to.
    fn binding(&self, target: &Target) -> Result<String, &'static str> {
        #[cfg(test)]
        if let Some(fixture) = &self.fixture {
            let bindings = fixture.bindings.lock().map_err(|_| "denied")?;
            let mut candidates = bindings.iter().filter(|binding| {
                binding.node == target.node && binding.endpoint == target.endpoint
            });
            let binding = candidates.next().ok_or("denied")?;
            let session = |target: &Target| {
                target
                    .selector
                    .as_ref()
                    .map(|selector| selector.session_id.clone())
            };
            if candidates.next().is_some() || session(binding) != session(target) {
                return Err("denied");
            }
            if binding != target {
                return Err("target_changed");
            }
            return Ok(binding.endpoint.clone());
        }
        let hub = self.send_view.get().ok_or("denied")?;
        hub.with_node(&target.node, |node| plane_a::resolve(node, target))
            .unwrap_or(Err("denied"))
    }
}

/// The executor's `form::check_answers`, mirrored: known selects only, every required select
/// answered, one value for a single select, no repeats, offered values only.
fn answers_offered(
    selects: &[super::executor_wire::SelectShape],
    request_digest: &str,
    answers: &std::collections::BTreeMap<String, Vec<String>>,
) -> bool {
    let offered = |value: &str| {
        hex::encode(Sha256::digest(
            format!("{request_digest}\0{value}").as_bytes(),
        ))
    };
    !answers.is_empty()
        && answers.iter().all(|(name, values)| {
            selects
                .iter()
                .find(|shape| shape.name == *name)
                .is_some_and(|shape| {
                    !values.is_empty()
                        && (shape.multi || values.len() == 1)
                        && values.iter().enumerate().all(|(i, value)| {
                            !values[..i].contains(value) && shape.options.contains(&offered(value))
                        })
                })
        })
        && selects
            .iter()
            .all(|shape| !shape.required || answers.contains_key(&shape.name))
}

/// A repeated `choose` prepare is the stored one when it names the same target and choice and
/// its answers digest, under the stored request digest, to the stored `answer_digest`.
fn same_choose(stored: &SendPreparedRequest, incoming: &SendPreparedRequest) -> bool {
    let (Some(stored_executor), Some(incoming_executor)) = (&stored.executor, &incoming.executor)
    else {
        return false;
    };
    let (
        Some(choice),
        ExecutorParams::Choose(stored_params),
        ExecutorParams::Choose(incoming_params),
    ) = (
        &stored_executor.choice,
        &stored_executor.params,
        &incoming_executor.params,
    )
    else {
        return false;
    };
    let Some(answers) = &incoming_params.answers else {
        return false;
    };
    stored.request_id == incoming.request_id
        && stored.requested_at == incoming.requested_at
        && stored_executor.target == incoming_executor.target
        && stored_params.choice_id == incoming_params.choice_id
        && stored_params.answer_digest.as_deref()
            == Some(super::command_wire::answer_digest(&choice.request_digest, answers).as_str())
}

impl UnattestedSubmitter {
    fn refusal(&self) -> &'static str {
        "unattested"
    }
}

pub(super) struct CommandLane {
    sender: tokio::sync::mpsc::Sender<Reply>,
    overloaded: Arc<tokio::sync::Notify>,
}

impl CommandLane {
    pub(super) fn new(
        sender: tokio::sync::mpsc::Sender<Reply>,
        overloaded: Arc<tokio::sync::Notify>,
    ) -> Self {
        Self { sender, overloaded }
    }

    pub(super) fn deliver(&self, reply: Reply) {
        if let Err(tokio::sync::mpsc::error::TrySendError::Full(_)) = self.sender.try_send(reply) {
            self.overloaded.notify_one();
        }
    }
}

#[derive(Clone)]
pub(super) struct Reply {
    pub(super) body: Value,
    pub(super) request: Option<StoredCommandRequest>,
    commit_audited: bool,
}

impl Reply {
    fn new(mut body: Value, id: Option<u32>, request: Option<StoredCommandRequest>) -> Self {
        body["v"] = json!(1);
        if let Some(id) = id {
            body["re"] = json!(id);
        }
        Self {
            body,
            request,
            commit_audited: false,
        }
    }
}

/// A lifecycle review is not an approval review: its attention never carries the action summary.
fn review_attention(row: &super::executor_wire::ExecutorSessionRow) -> Value {
    let mut attention = row.attention.clone();
    if let Some(approval) = attention.pending_approval.as_mut() {
        approval.action = None;
    }
    json!(attention)
}

pub(super) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |now| now.as_millis().min(i64::MAX as u128) as i64)
}

fn executor_request_id(principal: &str, request_id: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(principal.as_bytes());
    digest.update(b":");
    digest.update(request_id.as_bytes());
    format!("mc-{}", hex::encode(&digest.finalize()[..16]))
}

fn executor_receipt_needs_refresh(executor_json: Option<&str>) -> bool {
    executor_json
        .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
        .is_some_and(|value| value["receipt"]["submission"].as_str() == Some("not_attempted"))
}

fn executor_value_can_settle(value: &Value) -> bool {
    value["receipt"]["submission"].as_str() == Some("unknown")
}

fn executor_target_and_dispatch(
    request: &StoredCommandRequest,
) -> Option<(super::executor_wire::LifecycleTarget, bool, &str)> {
    use super::executor_wire::LifecycleTarget;
    let executor = match request {
        StoredCommandRequest::Send(s)
        | StoredCommandRequest::Dispatch(s)
        | StoredCommandRequest::Stop(s)
        | StoredCommandRequest::Interrupt(s)
        | StoredCommandRequest::Replace(s)
        | StoredCommandRequest::Choose(s) => s.executor.as_ref()?,
        StoredCommandRequest::Decide(_) => return None,
    };
    let target = match &executor.target.selector {
        ExecutorSelector::Team { team_id } => LifecycleTarget::Team {
            team_id: team_id.clone(),
        },
        ExecutorSelector::Execution {
            session_id,
            generation,
        } => LifecycleTarget::Execution {
            session_id: session_id.clone(),
            generation: *generation,
        },
        ExecutorSelector::Turn {
            session_id,
            generation,
            turn_id,
        } => LifecycleTarget::Turn {
            session_id: session_id.clone(),
            generation: *generation,
            turn_id: turn_id.clone(),
        },
    };
    let is_dispatch = matches!(request, StoredCommandRequest::Dispatch(_));
    Some((target, is_dispatch, &executor.target.node))
}

fn store_error(_: rusqlite::Error) -> Refusal {
    Refusal::UNAVAILABLE
}

fn encode(request: &StoredCommandRequest) -> String {
    String::from_utf8(request.storage_bytes()).expect("canonical JSON is UTF-8")
}

fn decode(json: &str) -> Result<StoredCommandRequest, Refusal> {
    serde_json::from_str(json).map_err(|_| Refusal::UNAVAILABLE)
}

fn refused(
    commands: &Commands,
    id: Option<u32>,
    request_id: &str,
    code: &str,
    at: i64,
    request: Option<StoredCommandRequest>,
) -> Result<Reply, Refusal> {
    Ok(Reply::new(
        json!({
            "type":"receipt", "request_id":request_id, "receipt_id":commands.receipt_id()?,
            "outcome":"refused", "code":code, "at":at
        }),
        id,
        request,
    ))
}

fn stored(
    commands: &Commands,
    id: Option<u32>,
    item: &Reservation,
    lookup: bool,
    request: StoredCommandRequest,
) -> Reply {
    let outcome = match item.state {
        Phase::Reserved | Phase::Submitting | Phase::EffectUnknown => "effect_unknown",
        Phase::Held => "held",
        Phase::Refused => "refused",
        Phase::Admitted => "admitted",
    };
    let mut body = json!({
        "type":"receipt", "request_id":item.request_id, "receipt_id":item.receipt_id,
        "outcome":outcome,"at":item.at
    });
    if item.state == Phase::Submitting {
        let phase = commands
            .transport_phases
            .lock()
            .ok()
            .and_then(|receipts| receipts.get(&item.receipt_id).map(|phase| *phase.borrow()));
        if let Some(phase) = phase {
            body["transport_phase"] = json!(phase);
        }
    }
    if let Some(code) = &item.code {
        body["code"] = json!(code);
    } else if matches!(request, StoredCommandRequest::Send(_)) {
        match item.state {
            Phase::Reserved | Phase::Submitting => body["code"] = json!("pending"),
            Phase::EffectUnknown => body["code"] = json!("outcome_unknown"),
            _ => {}
        }
    }
    if let Some(executor) = &item.executor_json {
        if let Ok(mut value) = serde_json::from_str::<Value>(executor) {
            // A plane-A send stores the daemon's `{id, address}`; executor bodies never carry it.
            match value.get_mut("message").map(Value::take) {
                Some(message) => body["message"] = message,
                None => body["executor"] = value,
            }
        }
    }
    if lookup {
        body["lookup"] = json!(true);
    }
    Reply::new(body, id, Some(request))
}

#[allow(dead_code, reason = "internal owner decision awaits management panel")]
#[derive(PartialEq, Eq)]
enum HeldDecision {
    Confirm,
    Decline,
}

impl Issuer {
    pub(super) fn command_entitled(
        &self,
        state: &State,
        record_id: &str,
        request: &PreparedRequest,
    ) -> Result<Record, Refusal> {
        let record = state.command_record(record_id)?;
        match request {
            PreparedRequest::Send(send)
            | PreparedRequest::Dispatch(send)
            | PreparedRequest::Stop(send)
            | PreparedRequest::Interrupt(send)
            | PreparedRequest::Replace(send)
            | PreparedRequest::Choose(send) => {
                let target = &send.target;
                if let Some(executor) = &send.executor {
                    if executor
                        .template
                        .as_ref()
                        .is_some_and(|template| template.is_unsafe())
                        && !Commands::unsafe_launch_entitled(&record, &target.node)
                    {
                        return Err(Refusal::NOT_FOUND);
                    }
                    return if self.commands.executor_command_allowed(
                        &record,
                        request.verb_str(),
                        &target.node,
                    ) {
                        Ok(record)
                    } else {
                        Err(Refusal::NOT_FOUND)
                    };
                }
                let scope_allows = |scope: &[Scope]| {
                    scope.iter().any(|allowed| match allowed {
                        Scope::Fleet => true,
                        Scope::Node { node } => node == &target.node,
                        Scope::Session { node, endpoint } => {
                            node == &target.node && endpoint == &target.endpoint
                        }
                        Scope::Attention | Scope::Executor { .. } | Scope::LiveView { .. } => false,
                    })
                };
                let wildcards = self.authority.delegated_wildcards();
                let in_grant = match &record.grants {
                    Grants::Owner => true,
                    Grants::Delegated { grant } => {
                        grant.expires_at > crate::storage::now_epoch_secs()
                            && self.authority.delegated_rate_allowed(grant.rate)
                            && grant
                                .verbs
                                .iter()
                                .any(|verb| verb == "send" || (wildcards && verb == "*"))
                            && grant.targets.iter().any(|allowed| {
                                (allowed.node == target.node || (wildcards && allowed.node == "*"))
                                    && (allowed.endpoint == target.endpoint
                                        || (wildcards && allowed.endpoint == "*"))
                            })
                    }
                    Grants::Granted { scope, .. }
                        if record
                            .grants
                            .has_permission(super::authority::Permission::Send) =>
                    {
                        scope_allows(scope)
                    }
                    Grants::Machine { scope, .. }
                        if record
                            .grants
                            .has_permission(super::authority::Permission::Send) =>
                    {
                        scope_allows(scope)
                    }
                    Grants::Machine { .. } | Grants::Granted { .. } | Grants::Community => false,
                };
                if !in_grant || state.node_masked(&target.node) {
                    return Err(Refusal::NOT_FOUND);
                }
                Ok(record)
            }
            PreparedRequest::Decide(decide) => {
                if self.commands.remote_decide(&decide.target.node) {
                    return self
                        .remote_decide_actor(
                            state,
                            &record.record_id,
                            &decide.target.node,
                            Some((
                                &decide.target.selector.session_id,
                                decide.target.selector.generation,
                            )),
                        )
                        .map(|_| record)
                        .ok_or(Refusal::NOT_FOUND);
                }
                if !Commands::can_approve(&record) {
                    return Err(Refusal::FORBIDDEN);
                }
                if self.commands.approval_channel.is_none() {
                    return Err(Refusal::UNAVAILABLE);
                }
                let selector = &decide.target.selector;
                if !self.commands.decide_allowed(
                    &record,
                    &decide.target.node,
                    Some((&selector.session_id, selector.generation)),
                ) {
                    return Err(Refusal::NOT_FOUND);
                }
                Ok(record)
            }
        }
    }

    pub(super) fn command_entitled_stored(
        &self,
        state: &State,
        record_id: &str,
        request: &StoredCommandRequest,
    ) -> Result<Record, Refusal> {
        match request {
            StoredCommandRequest::Send(send) => {
                self.command_entitled(state, record_id, &PreparedRequest::Send(send.clone()))
            }
            StoredCommandRequest::Dispatch(send) => {
                self.command_entitled(state, record_id, &PreparedRequest::Dispatch(send.clone()))
            }
            StoredCommandRequest::Stop(send) => {
                self.command_entitled(state, record_id, &PreparedRequest::Stop(send.clone()))
            }
            StoredCommandRequest::Interrupt(send) => {
                self.command_entitled(state, record_id, &PreparedRequest::Interrupt(send.clone()))
            }
            StoredCommandRequest::Replace(send) => {
                self.command_entitled(state, record_id, &PreparedRequest::Replace(send.clone()))
            }
            StoredCommandRequest::Choose(send) => {
                self.command_entitled(state, record_id, &PreparedRequest::Choose(send.clone()))
            }
            StoredCommandRequest::Decide(frozen) => {
                let record = self.command_entitled(
                    state,
                    record_id,
                    &PreparedRequest::Decide(frozen.request.clone()),
                )?;
                let target = &frozen.request.target;
                if let Some(expected) = &frozen.remote_actor {
                    if self
                        .remote_decide_actor(
                            state,
                            record_id,
                            &target.node,
                            Some((&target.selector.session_id, target.selector.generation)),
                        )
                        .as_ref()
                        != Some(expected)
                    {
                        return Err(Refusal::NOT_FOUND);
                    }
                } else if self.commands.remote_decide(&target.node)
                    && !Commands::remote_owner(&record, &target.node)
                {
                    return Err(Refusal::NOT_FOUND);
                }
                Ok(record)
            }
        }
    }

    fn remote_decide_prepare(&self, message: &CommandRequest) -> bool {
        matches!(message, CommandRequest::Prepare { request: PreparedRequest::Decide(decide), .. }
            if self.commands.remote_decide(&decide.target.node))
    }

    pub(super) async fn command_network(
        self: &Arc<Self>,
        record: &Record,
        carrier: &str,
        message: CommandRequest,
    ) -> Result<Reply, Refusal> {
        if let CommandRequest::LabelSet { id, edit } = message {
            return self.manage_label(record, id, edit).await;
        }
        if let CommandRequest::ChoiceView {
            id,
            node,
            session_id,
            generation,
            turn_id,
            choice_id,
        } = message
        {
            return self
                .choice_view(record, id, node, session_id, generation, turn_id, choice_id)
                .await;
        }
        let is_lookup = matches!(message, CommandRequest::Lookup { .. });
        #[cfg(feature = "mc-contracts")]
        let refresh = self.commands.contracts() && is_lookup;
        let io = self.authority_io().map_err(|_| Refusal::UNAVAILABLE)?;
        let issuer = Arc::clone(self);
        let owned_record = record.clone();
        let carrier = carrier.to_owned();
        let reply = tokio::task::spawn_blocking(move || {
            let _slot = io;
            issuer.command(&owned_record, &carrier, message)
        })
        .await
        .map_err(|_| Refusal::UNAVAILABLE)?;
        #[cfg(feature = "mc-contracts")]
        if refresh {
            let mut reply = reply?;
            self.refresh_destination(record, &mut reply).await?;
            return Ok(reply);
        }
        if is_lookup {
            if let Ok(mut reply) = reply {
                self.refresh_executor_lookup(record, &mut reply).await;
                return Ok(reply);
            }
        }
        reply
    }

    /// Reads a pending choice's live form for an entitled record, checked before any executor
    /// I/O. The form is forwarded in the reply and kept nowhere, the live view's rule.
    #[allow(clippy::too_many_arguments)]
    async fn choice_view(
        self: &Arc<Self>,
        record: &Record,
        id: Option<u32>,
        node: String,
        session_id: String,
        generation: u64,
        turn_id: String,
        choice_id: String,
    ) -> Result<Reply, Refusal> {
        if !self.commands.enabled() {
            return Err(Refusal::UNAVAILABLE);
        }
        {
            let state = self.authority.locked()?;
            let current = state.command_record(&record.record_id)?;
            if self.commands.is_remote(&node)
                || state.node_masked(&node)
                || !self
                    .commands
                    .executor_command_allowed(&current, "choose", &node)
            {
                return Err(Refusal::NOT_FOUND);
            }
        }
        let socket = self
            .commands
            .executor
            .as_ref()
            .filter(|config| config.node == node)
            .ok_or(Refusal::NOT_FOUND)?
            .lifecycle_socket
            .clone();
        let read = {
            let (session_id, turn_id, choice_id) =
                (session_id.clone(), turn_id.clone(), choice_id.clone());
            tokio::task::spawn_blocking(move || {
                executor_wire::read_choice(&socket, &session_id, generation, &turn_id, &choice_id)
            })
            .await
            .unwrap_or(executor_wire::ChoiceRead::Unavailable)
        };
        let mut body = json!({
            "type":"choice_view", "node":node, "session_id":session_id,
            "generation":generation, "turn_id":turn_id, "choice_id":choice_id,
        });
        match read {
            executor_wire::ChoiceRead::View(view) => {
                body["outcome"] = json!("pending");
                body["choice"] = json!(view);
            }
            executor_wire::ChoiceRead::Closed(code) => {
                body["outcome"] = json!("closed");
                body["code"] = json!(code);
            }
            executor_wire::ChoiceRead::Unavailable => body["outcome"] = json!("unavailable"),
        }
        Ok(Reply::new(body, id, None))
    }

    pub(super) fn command(
        self: &Arc<Self>,
        record: &Record,
        carrier: &str,
        message: CommandRequest,
    ) -> Result<Reply, Refusal> {
        let (action, id, supplied) = match &message {
            CommandRequest::Prepare { request, .. } => (
                "command_prepare",
                request.request_id().to_owned(),
                Some(request.clone()),
            ),
            CommandRequest::Commit { request_id, .. } => {
                ("command_commit", request_id.clone(), None)
            }
            CommandRequest::Lookup { request_id, .. } => {
                ("command_lookup", request_id.clone(), None)
            }
            // Served by `choice_view` before here; never audited as a command.
            CommandRequest::ChoiceView { .. } | CommandRequest::LabelSet { .. } => {
                return Err(Refusal::NOT_FOUND)
            }
        };
        let result = if carrier == "http" && self.remote_decide_prepare(&message) {
            Err(Refusal::FORBIDDEN)
        } else {
            self.command_inner(record, carrier, message)
        };
        if result.as_ref().is_ok_and(|reply| reply.commit_audited) {
            return result;
        }
        let state = self.authority.locked()?;
        let grant_name = state.grant_name(&record.record_id)?;
        self.audit_command(
            &state.conn,
            record,
            action,
            &id,
            supplied.as_ref(),
            &result,
            grant_name,
        )?;
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn audit_command(
        &self,
        conn: &rusqlite::Connection,
        record: &Record,
        action: &str,
        id: &str,
        supplied: Option<&PreparedRequest>,
        result: &Result<Reply, Refusal>,
        grant_name: Option<String>,
    ) -> Result<(), Refusal> {
        let stored_req = result
            .as_ref()
            .ok()
            .and_then(|reply| reply.request.as_ref());
        let (node, endpoint, verb) = match (stored_req, supplied) {
            (Some(r), _) => (Some(r.node()), r.endpoint(), Some(r.verb_str())),
            (None, Some(r)) => (Some(r.node()), r.endpoint(), Some(r.verb_str())),
            (None, None) => (None, None, None),
        };
        let (actor, owner) = match &record.grants {
            Grants::Delegated { grant } => (grant.holder.as_str(), record.on_behalf_of.as_deref()),
            _ => (record.principal.as_str(), None),
        };
        let outcome = match result {
            Ok(reply) => reply.body["outcome"].as_str().unwrap_or("prepared"),
            Err(refusal) if *refusal == Refusal::RATE_LIMIT => "rate_limited",
            Err(refusal) if *refusal == Refusal::UNAVAILABLE => "unavailable",
            Err(_) => "denied",
        };
        let executor_id = stored_req
            .filter(|r| r.is_executor())
            .map(|r| executor_request_id(&record.principal, r.request_id()))
            .or_else(|| {
                supplied
                    .filter(|r| {
                        matches!(
                            r,
                            PreparedRequest::Dispatch(_)
                                | PreparedRequest::Stop(_)
                                | PreparedRequest::Interrupt(_)
                                | PreparedRequest::Replace(_)
                                | PreparedRequest::Choose(_)
                        )
                    })
                    .map(|r| executor_request_id(&record.principal, r.request_id()))
            });
        let receipt_id = result
            .as_ref()
            .ok()
            .and_then(|reply| reply.body["receipt_id"].as_str());
        let code = result
            .as_ref()
            .ok()
            .and_then(|reply| reply.body["code"].as_str());
        conn.execute(
            "INSERT INTO audit(at, action, principal, record_id, actor, on_behalf_of, node, endpoint, verb, request_id, outcome, executor_request_id, grant_name, receipt_id, code)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            rusqlite::params![self.commands.now() / 1_000, action, record.principal, record.record_id,
                actor, owner, node, endpoint, verb, id, outcome, executor_id, grant_name, receipt_id, code],
        ).map_err(store_error)?;
        Ok(())
    }

    fn command_inner(
        self: &Arc<Self>,
        record: &Record,
        carrier: &str,
        message: CommandRequest,
    ) -> Result<Reply, Refusal> {
        if !self.commands.enabled() {
            return Err(Refusal::UNAVAILABLE);
        }

        let mut state = self.authority.locked()?;
        let at = self.commands.now();
        match message {
            CommandRequest::Prepare { id, mut request } => {
                let review_requested = match &mut request {
                    PreparedRequest::Decide(decide) => {
                        std::mem::take(&mut decide.params.review_detail)
                    }
                    _ => false,
                };
                let record = self.command_entitled(&state, &record.record_id, &request)?;
                let client_digest = request.client_digest();
                let request_id = request.request_id().to_owned();
                let requested = request.requested_at() as i64;
                if let Some(row) = store::reservation(&state.conn, &record.principal, &request_id)
                    .map_err(store_error)?
                {
                    let incumbent = decode(&row.request_json)?;
                    self.command_entitled_stored(&state, &record.record_id, &incumbent)?;
                    let same_request = match (&incumbent, &request) {
                        (StoredCommandRequest::Decide(a), PreparedRequest::Decide(b)) => {
                            a.request == *b
                        }
                        (StoredCommandRequest::Choose(a), PreparedRequest::Choose(b)) => {
                            same_choose(a, b)
                        }
                        _ => incumbent.client_digest() == client_digest,
                    };
                    if same_request {
                        return Ok(stored(&self.commands, id, &row, true, incumbent));
                    }
                    return refused(
                        &self.commands,
                        id,
                        &request_id,
                        "conflict",
                        at,
                        Some(incumbent),
                    );
                }
                if requested < at.saturating_sub(self.config.request_max_age_secs as i64 * 1000)
                    || requested > at.saturating_add(self.config.clock_skew_secs as i64 * 1000)
                {
                    let stored_for_audit = match request {
                        PreparedRequest::Send(s) => Some(StoredCommandRequest::Send(s)),
                        PreparedRequest::Dispatch(s) => Some(StoredCommandRequest::Dispatch(s)),
                        PreparedRequest::Stop(s) => Some(StoredCommandRequest::Stop(s)),
                        PreparedRequest::Interrupt(s) => Some(StoredCommandRequest::Interrupt(s)),
                        PreparedRequest::Replace(s) => Some(StoredCommandRequest::Replace(s)),
                        PreparedRequest::Choose(s) => Some(StoredCommandRequest::Choose(s)),
                        PreparedRequest::Decide(_) => None,
                    };
                    return refused(
                        &self.commands,
                        id,
                        &request_id,
                        "expired_request",
                        at,
                        stored_for_audit,
                    );
                }
                if store::count_unused_intents(&state.conn, None).map_err(store_error)?
                    >= self.config.command_intents_max_global
                    || store::count_unused_intents(&state.conn, Some(&record.record_id))
                        .map_err(store_error)?
                        >= self.config.command_intents_max_per_record
                {
                    return Err(Refusal::UNAVAILABLE);
                }
                if store::count_active_intents_for_principal(&state.conn, &record.principal, at)
                    .map_err(store_error)?
                    >= OUTSTANDING_INTENTS
                {
                    return Err(Refusal::RATE_LIMIT);
                }
                self.commands.charge_action(&record, at, Charge::Prepare)?;

                let mut review_detail = None;
                let (stored_req, presentation) = match request {
                    PreparedRequest::Send(mut send) => {
                        if send.executor.is_some() {
                            match self.commands.bind_executor(&mut send, "send") {
                                Ok(presentation) => {
                                    (StoredCommandRequest::Send(send), presentation)
                                }
                                Err(code @ ("target_changed" | "unattested")) => {
                                    return refused(
                                        &self.commands,
                                        id,
                                        &request_id,
                                        code,
                                        at,
                                        Some(StoredCommandRequest::Send(send)),
                                    );
                                }
                                Err("executor_unreachable" | "executor_refused") => {
                                    return Err(Refusal::UNAVAILABLE)
                                }
                                Err(_) => return Err(Refusal::NOT_FOUND),
                            }
                        } else {
                            // Without a submitter a prepared send could only settle `unattested`.
                            if !self.commands.send_available() {
                                return Err(Refusal::UNAVAILABLE);
                            }
                            if !plane_a::text_fits(&send.params.text) {
                                return Err(Refusal::INVALID);
                            }
                            let to = match self.commands.binding(&send.target) {
                                Ok(to) => to,
                                Err(code @ "target_changed") => {
                                    return refused(
                                        &self.commands,
                                        id,
                                        &request_id,
                                        code,
                                        at,
                                        Some(StoredCommandRequest::Send(send)),
                                    );
                                }
                                Err(_) => return Err(Refusal::NOT_FOUND),
                            };
                            let target = &send.target;
                            let mut presentation = json!({
                                "verb":"send","node":target.node,"endpoint":to,
                                "incarnation":target.incarnation,"state_epoch":target.state_epoch,
                                "params":[{"name":"text","value":send.params.text}]
                            });
                            if let Some(selector) = &target.selector {
                                presentation["selector"] = json!(selector);
                            }
                            (StoredCommandRequest::Send(send), presentation)
                        }
                    }
                    PreparedRequest::Dispatch(mut send) => {
                        match self.commands.bind_executor(&mut send, "dispatch") {
                            Ok(_)
                                if send
                                    .executor
                                    .as_ref()
                                    .and_then(|executor| executor.template.as_ref())
                                    .is_some_and(|template| template.is_unsafe())
                                    && !Commands::unsafe_launch_entitled(
                                        &record,
                                        &send.target.node,
                                    ) =>
                            {
                                return refused(
                                    &self.commands,
                                    id,
                                    &request_id,
                                    "launch_unsafe_required",
                                    at,
                                    Some(StoredCommandRequest::Dispatch(send)),
                                );
                            }
                            Ok(presentation) => {
                                (StoredCommandRequest::Dispatch(send), presentation)
                            }
                            Err(code @ ("target_changed" | "unattested")) => {
                                return refused(
                                    &self.commands,
                                    id,
                                    &request_id,
                                    code,
                                    at,
                                    Some(StoredCommandRequest::Dispatch(send)),
                                );
                            }
                            Err("executor_unreachable" | "executor_refused") => {
                                return Err(Refusal::UNAVAILABLE)
                            }
                            Err(_) => return Err(Refusal::NOT_FOUND),
                        }
                    }
                    PreparedRequest::Stop(mut send) => {
                        match self.commands.bind_executor(&mut send, "stop") {
                            Ok(presentation) => (StoredCommandRequest::Stop(send), presentation),
                            Err(code @ ("target_changed" | "unattested")) => {
                                return refused(
                                    &self.commands,
                                    id,
                                    &request_id,
                                    code,
                                    at,
                                    Some(StoredCommandRequest::Stop(send)),
                                );
                            }
                            Err("executor_unreachable" | "executor_refused") => {
                                return Err(Refusal::UNAVAILABLE)
                            }
                            Err(_) => return Err(Refusal::NOT_FOUND),
                        }
                    }
                    PreparedRequest::Interrupt(mut send) => {
                        match self.commands.bind_executor(&mut send, "interrupt") {
                            Ok(presentation) => {
                                (StoredCommandRequest::Interrupt(send), presentation)
                            }
                            Err(code @ ("target_changed" | "unattested")) => {
                                return refused(
                                    &self.commands,
                                    id,
                                    &request_id,
                                    code,
                                    at,
                                    Some(StoredCommandRequest::Interrupt(send)),
                                );
                            }
                            Err("executor_unreachable" | "executor_refused") => {
                                return Err(Refusal::UNAVAILABLE)
                            }
                            Err(_) => return Err(Refusal::NOT_FOUND),
                        }
                    }
                    PreparedRequest::Choose(mut send) => {
                        match self.commands.bind_executor(&mut send, "choose") {
                            Ok(presentation) => (StoredCommandRequest::Choose(send), presentation),
                            Err(code @ ("target_changed" | "unattested" | "expired")) => {
                                return refused(
                                    &self.commands,
                                    id,
                                    &request_id,
                                    code,
                                    at,
                                    Some(StoredCommandRequest::Choose(send)),
                                );
                            }
                            Err("bad_message") => return Err(Refusal::INVALID),
                            Err("executor_unreachable" | "executor_refused") => {
                                return Err(Refusal::UNAVAILABLE)
                            }
                            Err(_) => return Err(Refusal::NOT_FOUND),
                        }
                    }
                    PreparedRequest::Replace(mut send) => {
                        match self.commands.bind_executor(&mut send, "replace") {
                            Ok(presentation) => (StoredCommandRequest::Replace(send), presentation),
                            Err(code @ ("target_changed" | "unattested")) => {
                                return refused(
                                    &self.commands,
                                    id,
                                    &request_id,
                                    code,
                                    at,
                                    Some(StoredCommandRequest::Replace(send)),
                                );
                            }
                            Err("executor_unreachable" | "executor_refused") => {
                                return Err(Refusal::UNAVAILABLE)
                            }
                            Err(_) => return Err(Refusal::NOT_FOUND),
                        }
                    }
                    PreparedRequest::Decide(decide) => {
                        let node = &decide.target.node;
                        let remote_actor = if self.commands.remote_decide(node) {
                            Some(
                                self.remote_decide_actor(
                                    &state,
                                    &record.record_id,
                                    node,
                                    Some((
                                        &decide.target.selector.session_id,
                                        decide.target.selector.generation,
                                    )),
                                )
                                .ok_or(Refusal::NOT_FOUND)?,
                            )
                        } else {
                            None
                        };
                        drop(state);
                        let pending = if let Some(actor) = &remote_actor {
                            let runtime = tokio::runtime::Handle::try_current()
                                .map_err(|_| Refusal::UNAVAILABLE)?;
                            runtime
                                .block_on(self.lookup_remote_approval(
                                    &record,
                                    actor,
                                    &decide,
                                    review_requested,
                                ))
                                .map(|pending| {
                                    pending.map(|pending| {
                                        DecideReview::remote(pending, decide.params.decision)
                                    })
                                })
                        } else {
                            let door = self
                                .commands
                                .approval_channel
                                .as_ref()
                                .ok_or(Refusal::UNAVAILABLE)?;
                            let session = &decide.target.selector.session_id;
                            let generation = decide.target.selector.generation;
                            let pending = if review_requested {
                                executor_wire::approval_pending_review(
                                    door,
                                    session,
                                    generation,
                                    &decide.params.approval_ref,
                                )
                            } else {
                                executor_wire::approval_pending(door, session, generation)
                            };
                            pending.map(|pending| {
                                pending.map(|pending| {
                                    DecideReview::local(pending, decide.params.decision)
                                })
                            })
                        };
                        state = self.authority.locked()?;
                        let _ = self.command_entitled(
                            &state,
                            &record.record_id,
                            &PreparedRequest::Decide(decide.clone()),
                        )?;
                        if let Some(actor) = &remote_actor {
                            if self
                                .remote_decide_actor(
                                    &state,
                                    &record.record_id,
                                    node,
                                    Some((
                                        &decide.target.selector.session_id,
                                        decide.target.selector.generation,
                                    )),
                                )
                                .as_ref()
                                != Some(actor)
                            {
                                return Err(Refusal::NOT_FOUND);
                            }
                        }
                        let pending = match pending {
                            Ok(Some(pending)) => pending,
                            Ok(None) => {
                                return refused(
                                    &self.commands,
                                    id,
                                    &request_id,
                                    "not_pending",
                                    at,
                                    None,
                                );
                            }
                            Err(ApprovalChannelError::Refused(code)) => {
                                return refused(&self.commands, id, &request_id, code, at, None);
                            }
                            Err(
                                ApprovalChannelError::Unreachable
                                | ApprovalChannelError::EffectUnknown,
                            ) => {
                                return Err(Refusal::UNAVAILABLE);
                            }
                        };
                        if pending.approval.expires_at <= at / 1000 {
                            return refused(&self.commands, id, &request_id, "expired", at, None);
                        }
                        if pending.approval.session_id != decide.target.selector.session_id
                            || pending.approval.generation != decide.target.selector.generation
                            || pending.approval.approval_id != decide.params.approval_ref
                            || pending.approval.expires_at != decide.params.expires_at
                            || pending.tool_label != decide.params.tool_label
                        {
                            return refused(
                                &self.commands,
                                id,
                                &request_id,
                                "stale_approval",
                                at,
                                None,
                            );
                        }
                        if !pending.option_available {
                            return refused(
                                &self.commands,
                                id,
                                &request_id,
                                "option_unavailable",
                                at,
                                None,
                            );
                        }
                        let target_node = decide.target.node.clone();
                        let target_selector = decide.target.selector.clone();
                        let decision_str = match decide.params.decision {
                            DecideChoice::Approve => "approve",
                            DecideChoice::Deny => "deny",
                        };
                        let tool_label = decide.params.tool_label.clone();
                        let shown_expires_at = decide.params.expires_at;
                        let mut params = vec![
                            json!({"name":"decision","value":decision_str}),
                            json!({"name":"tool_label","value":tool_label}),
                            json!({"name":"expires_at","value":shown_expires_at}),
                            json!({"name":"approval_ref","value":pending.approval.approval_id}),
                        ];
                        if let Some(action) = &pending.action {
                            params.push(json!({"name":"action","value":action}));
                        }
                        // The binding of the frozen approval's row, only for the owner and only
                        // while that row still shows this exact approval and the node record still
                        // matches; otherwise none, and the client commits none.
                        let binding = matches!(record.grants, super::authority::Grants::Owner)
                            .then(|| {
                                self.commands.executor_view.lock().ok().and_then(|views| {
                                    let row =
                                        views.get(&target_node)?.sessions.iter().find(|row| {
                                            row.session_id == pending.approval.session_id
                                                && row.generation == pending.approval.generation
                                                && row
                                                    .attention
                                                    .pending_approval
                                                    .as_ref()
                                                    .and_then(|p| p.approval_ref.as_deref())
                                                    == Some(pending.approval.approval_id.as_str())
                                        })?;
                                    let cached = row.binding.as_ref()?;
                                    if let Some(hub) = self.commands.send_view.get() {
                                        let current = hub.executor_binding(
                                            &target_node,
                                            row.harness_address.as_ref(),
                                        );
                                        (current.as_ref() == Some(cached)).then(|| cached.clone())
                                    } else {
                                        Some(cached.clone())
                                    }
                                })
                            })
                            .flatten();
                        if let Some(binding) = binding {
                            params.push(json!({"name":"binding","value":binding}));
                        }
                        if review_requested {
                            review_detail = pending.review_detail;
                        }
                        let frozen = FrozenDecide {
                            approval: pending.approval,
                            request: decide,
                            remote_actor,
                        };
                        let presentation = json!({
                            "verb":"decide","node":target_node,
                            "selector":target_selector,
                            "params":params
                        });
                        (StoredCommandRequest::Decide(frozen), presentation)
                    }
                };

                let digest = stored_req.digest();
                let raw = self.commands.random_id()?;
                use base64::Engine;
                let intent = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
                let expires_at = at.saturating_add(self.config.intent_ttl_ms as i64);
                store::insert_intent(
                    &state.conn,
                    &Intent {
                        hash: Sha256::digest(intent.as_bytes()).into(),
                        principal: record.principal,
                        record_id: record.record_id,
                        transport: carrier.to_owned(),
                        request_id: request_id.clone(),
                        request_json: encode(&stored_req),
                        digest: digest.clone(),
                        expires_at,
                        consumed: false,
                    },
                )
                .map_err(store_error)?;
                let mut prepared = json!({
                    "type":"prepared", "request_id":request_id,
                    "intent":intent,"expires_at":expires_at,"digest":digest,
                    "presentation":presentation
                });
                if let Some(detail) = review_detail {
                    prepared["review_detail"] = json!(detail);
                }
                Ok(Reply::new(prepared, id, Some(stored_req)))
            }
            CommandRequest::Lookup { id, request_id } => {
                state.command_record(&record.record_id)?;
                let row = store::reservation(&state.conn, &record.principal, &request_id)
                    .map_err(store_error)?
                    .ok_or(Refusal::NOT_FOUND)?;
                let request = decode(&row.request_json)?;
                self.command_entitled_stored(&state, &record.record_id, &request)?;
                let mut row = row;
                if matches!(row.state, Phase::Reserved | Phase::Submitting)
                    && self
                        .commands
                        .work
                        .lock()
                        .is_ok_and(|work| !work.contains_key(&row.record_id))
                {
                    let tx = state.conn.transaction().map_err(store_error)?;
                    let recovered = store::transition(
                        &tx,
                        &row.principal,
                        &row.request_id,
                        store::Transition {
                            from: row.state,
                            to: Phase::EffectUnknown,
                            code: None,
                            now: at,
                            held_at: None,
                        },
                    )
                    .map_err(store_error)?;
                    store::scrub_choice_answers(&tx, Some((&row.principal, &row.request_id)))
                        .map_err(store_error)?;
                    tx.commit().map_err(store_error)?;
                    if recovered {
                        row.state = Phase::EffectUnknown;
                        row.code = None;
                        row.at = at;
                    }
                }
                Ok(stored(&self.commands, id, &row, true, request))
            }
            CommandRequest::Commit {
                id,
                request_id,
                intent,
                digest,
            } => self.command_commit(
                state,
                record,
                carrier,
                id,
                &request_id,
                &intent,
                &digest,
                at,
            ),
            CommandRequest::ChoiceView { .. } | CommandRequest::LabelSet { .. } => {
                Err(Refusal::NOT_FOUND)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn command_commit(
        self: &Arc<Self>,
        mut state: std::sync::MutexGuard<'_, State>,
        record: &Record,
        carrier: &str,
        id: Option<u32>,
        request_id: &str,
        intent: &str,
        digest: &str,
        at: i64,
    ) -> Result<Reply, Refusal> {
        let hash: [u8; 32] = Sha256::digest(intent.as_bytes()).into();
        let Some(binding) = store::intent(&state.conn, &hash)
            .map_err(store_error)?
            .filter(|row| {
                row.principal == record.principal
                    && row.record_id == record.record_id
                    && row.transport == carrier
                    && row.request_id == request_id
                    && row.digest == digest
                    && (row.consumed || row.expires_at > at)
            })
        else {
            return refused(&self.commands, id, request_id, "intent_invalid", at, None);
        };
        let request = decode(&binding.request_json)?;
        let current = self.command_entitled_stored(&state, &record.record_id, &request)?;
        let incumbent =
            store::reservation(&state.conn, &record.principal, request_id).map_err(store_error)?;
        if let Some(row) = incumbent {
            let frozen = decode(&row.request_json)?;
            self.command_entitled_stored(&state, &record.record_id, &frozen)?;
            if !binding.consumed {
                let tx = state.conn.transaction().map_err(store_error)?;
                store::consume_intent(&tx, &hash).map_err(store_error)?;
                // A second intent for a settled choose keeps metadata only, as its first did.
                store::scrub_choice_answers(&tx, Some((&record.principal, request_id)))
                    .map_err(store_error)?;
                tx.commit().map_err(store_error)?;
            }
            return if row.digest == digest {
                Ok(stored(&self.commands, id, &row, true, frozen))
            } else {
                refused(&self.commands, id, request_id, "conflict", at, Some(frozen))
            };
        }
        // Old owner outcomes can be read, but an unbound intent must be prepared again.
        if let StoredCommandRequest::Decide(frozen) = &request {
            if self.commands.remote_decide(&frozen.request.target.node)
                && frozen.remote_actor.is_none()
            {
                return refused(
                    &self.commands,
                    id,
                    request_id,
                    "target_changed",
                    at,
                    Some(request),
                );
            }
        }
        if binding.consumed {
            return refused(&self.commands, id, request_id, "intent_invalid", at, None);
        }
        if store::count_reserved(&state.conn, None).map_err(store_error)?
            >= self.config.command_reserved_max_global
            || store::count_reserved(&state.conn, Some(&record.record_id)).map_err(store_error)?
                >= self.config.command_reserved_max_per_record
        {
            return Err(Refusal::UNAVAILABLE);
        }
        let pending_hold = matches!(&request, StoredCommandRequest::Send(_))
            && matches!(&current.grants, Grants::Delegated { grant }
                if grant.confirm_verbs.iter().any(|verb| verb == "send"));
        if pending_hold
            && (store::count_holds(&state.conn, None).map_err(store_error)?
                >= self.config.command_holds_max_global
                || store::count_holds(&state.conn, Some(&record.record_id)).map_err(store_error)?
                    >= self.config.command_holds_max_per_record)
        {
            return Err(Refusal::UNAVAILABLE);
        }
        let slot = self.commands.work_slot(&record.record_id, &self.config)?;
        match self.commands.charge(&current, at) {
            Ok(()) => {}
            Err(Refusal::RATE_LIMIT) => {
                return refused(
                    &self.commands,
                    id,
                    request_id,
                    "budget_exceeded",
                    at,
                    Some(request),
                );
            }
            Err(error) => return Err(error),
        }
        let row = Reservation {
            principal: record.principal.clone(),
            record_id: record.record_id.clone(),
            request_id: request_id.to_owned(),
            request_json: binding.request_json,
            digest: binding.digest,
            receipt_id: self.commands.receipt_id()?,
            requested_at: request.requested_at() as i64,
            state: Phase::Reserved,
            code: None,
            at,
            held_at: None,
            pending_hold,
            executor_json: None,
        };
        let grant_name = state.grant_name(&record.record_id)?;
        let mut pending = stored(&self.commands, id, &row, false, request.clone());
        pending.commit_audited = true;
        {
            let tx = state.conn.transaction().map_err(store_error)?;
            if !store::insert_reservation(&tx, &row).map_err(store_error)?
                || !store::consume_intent(&tx, &hash).map_err(store_error)?
            {
                return Err(Refusal::UNAVAILABLE);
            }
            self.audit_command(
                &tx,
                record,
                "command_commit",
                request_id,
                None,
                &Ok(pending.clone()),
                grant_name,
            )?;
            tx.commit().map_err(store_error)?;
        }

        let handoff = self.handoff_reserved(state, row, request, slot, id);
        match handoff {
            Ok(mut reply) => {
                reply.commit_audited = true;
                Ok(reply)
            }
            Err(error) => {
                tracing::warn!(?error, "command handoff interrupted after reservation");
                Ok(pending)
            }
        }
    }

    fn handoff_reserved(
        self: &Arc<Self>,
        state: std::sync::MutexGuard<'_, State>,
        row: Reservation,
        request: StoredCommandRequest,
        slot: WorkSlot,
        id: Option<u32>,
    ) -> Result<Reply, Refusal> {
        #[cfg(test)]
        {
            self.commands.record_phase(Phase::Reserved);
            if let Some(fixture) = &self.commands.fixture {
                use std::sync::atomic::Ordering;
                fixture.permits.fetch_add(1, Ordering::SeqCst);
                if fixture.abandon.load(Ordering::SeqCst) {
                    return Ok(stored(&self.commands, id, &row, false, request));
                }
            }
        }
        drop(state);
        #[cfg(test)]
        if let Some((entered, release)) = self
            .commands
            .fixture
            .as_ref()
            .and_then(|fixture| fixture.before_submit.lock().unwrap().take())
        {
            entered.wait();
            release.wait();
        }
        let state = self.authority.locked()?;
        let checked = self
            .command_entitled_stored(&state, &row.record_id, &request)
            .map_err(|_| "denied")
            .and_then(|_| match &request {
                StoredCommandRequest::Decide(_) => Ok(()),
                _ => self.commands.bind(&request),
            });
        let is_decide = matches!(&request, StoredCommandRequest::Decide(_));
        let is_executor = request.is_executor();
        let (to, code) = match checked {
            Err(code) => (Phase::Refused, Some(code)),
            Ok(()) if row.pending_hold => (Phase::Held, None),
            Ok(()) if is_executor || is_decide => (Phase::Submitting, None),
            #[cfg(test)]
            Ok(()) if self.commands.double.is_some() => (Phase::Submitting, None),
            Ok(()) if self.commands.submits_sends() => (Phase::Submitting, None),
            Ok(()) => (Phase::Refused, Some(self.commands.local.refusal())),
        };
        let transport =
            if to == Phase::Submitting && is_executor && self.commands.is_remote(request.node()) {
                Some(self.commands.track_remote_submission(&row.receipt_id)?)
            } else {
                None
            };
        Self::move_reserved(&state, &row, to, code, row.at)?;
        #[cfg(test)]
        self.commands.record_phase(to);
        let row = store::reservation(&state.conn, &row.principal, &row.request_id)
            .map_err(store_error)?
            .ok_or(Refusal::UNAVAILABLE)?;
        if to == Phase::Submitting && is_executor {
            drop(state);
            let reply = stored(&self.commands, id, &row, false, request.clone());
            self.spawn_executor_submission(row, request, slot, transport);
            return Ok(reply);
        }
        if let StoredCommandRequest::Decide(frozen) = &request {
            if to == Phase::Submitting {
                self.spawn_decide(row.clone(), frozen.clone(), slot);
                return Ok(stored(&self.commands, id, &row, false, request));
            }
        }
        if to == Phase::Submitting && self.commands.submits_sends() {
            drop(state);
            let reply = stored(&self.commands, id, &row, false, request.clone());
            self.spawn_send_submission(row, request, slot);
            return Ok(reply);
        }
        #[cfg(test)]
        if to == Phase::Submitting {
            self.spawn_command_double(row.clone(), request.clone(), slot);
            return Ok(stored(&self.commands, id, &row, false, request));
        }
        drop(slot);
        Ok(stored(&self.commands, id, &row, false, request))
    }

    fn spawn_executor_submission(
        self: &Arc<Self>,
        row: Reservation,
        request: StoredCommandRequest,
        slot: WorkSlot,
        transport: Option<TrackedRemoteSubmission>,
    ) {
        let issuer = self.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let request_id = executor_request_id(&row.principal, &row.request_id);
            let eligible = {
                let Ok(state) = issuer.authority.locked() else {
                    return;
                };
                issuer
                    .command_entitled_stored(&state, &row.record_id, &request)
                    .map_err(|_| "denied")
                    .and_then(|_| issuer.commands.bind(&request))
            };
            let outcome = match eligible {
                Err(code) => ExecutorOutcome::Refused {
                    code,
                    executor_code: None,
                },
                Ok(()) => {
                    let progress = transport.as_ref().map(|tracking| tracking.phase.clone());
                    let submit = issuer.submit_executor(&row, &request_id, &request, progress);
                    tokio::pin!(submit);
                    if let Some(tracking) = &transport {
                        let mut phase = tracking.phase.subscribe();
                        tokio::select! {
                            result = &mut submit => result,
                            changed = phase.changed() => {
                                if changed.is_ok() && *phase.borrow_and_update() == TransportPhase::Sent {
                                    issuer.publish_transport_phase(&row, &request);
                                }
                                submit.await
                            }
                        }
                    } else {
                        submit.await
                    }
                }
            };
            issuer.settle_executor(row, request, request_id, outcome);
        });
    }

    /// Plane A: one `POST /v1/messages` to the daemon, after a last entitlement and binding check.
    fn spawn_send_submission(
        self: &Arc<Self>,
        row: Reservation,
        request: StoredCommandRequest,
        slot: WorkSlot,
    ) {
        let issuer = self.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let key = executor_request_id(&row.principal, &row.request_id);
            let StoredCommandRequest::Send(send) = &request else {
                return;
            };
            let to = {
                let Ok(state) = issuer.authority.locked() else {
                    return;
                };
                issuer
                    .command_entitled_stored(&state, &row.record_id, &request)
                    .map_err(|_| "denied")
                    .and_then(|record| {
                        let to = issuer.commands.binding(&send.target)?;
                        let actor = state.send_actor(&record).ok().flatten();
                        let author = state.owner_send_actor(&record).ok().flatten().map(|actor| {
                            crate::owner_attested_send::Author {
                                actor,
                                node: send.target.node.clone(),
                                endpoint: to.clone(),
                                state_epoch: send.target.state_epoch.clone(),
                                incarnation: send.target.incarnation,
                            }
                        });
                        Ok((to, author, actor))
                    })
            };
            let (to, display) = match to {
                Ok((address, author, actor)) => {
                    let display = serde_json::to_string(&plane_a::SendAttribution {
                        actor: actor
                            .as_ref()
                            .and_then(|actor| plane_a::display_actor(&row.principal, actor)),
                        state_epoch: send.target.state_epoch.clone(),
                        incarnation: send.target.incarnation,
                    })
                    .ok();
                    (Ok((address, author)), display)
                }
                Err(code) => (Err(code), None),
            };
            let outcome = match (to, issuer.commands.send.as_ref()) {
                (Err(code), _) => SendOutcome::Refused(code),
                (Ok(_), None) => SendOutcome::Refused("unattested"),
                #[cfg(feature = "mc-contracts")]
                (Ok((_, Some(author))), Some(plane_a::SendConfig::Contracts(_))) => {
                    issuer
                        .commands
                        .destination(&key, author, Some(&send.params.text))
                        .await
                }
                #[cfg(feature = "mc-contracts")]
                (Ok((_, None)), Some(plane_a::SendConfig::Contracts(_))) => {
                    SendOutcome::Refused("denied")
                }
                (Ok((to, author)), Some(plane_a::SendConfig::HttpSocket(socket))) => {
                    let socket = socket.clone();
                    let (text, key) = (send.params.text.clone(), key.clone());
                    tokio::task::spawn_blocking(move || {
                        plane_a::post(&socket, &to, &text, &key, author.as_ref())
                    })
                    .await
                    .unwrap_or(SendOutcome::EffectUnknown)
                }
                // Starting, failed or exited: nothing is called.
                (Ok((to, author)), Some(plane_a::SendConfig::Leaf(_))) => {
                    match issuer.commands.leaf_router() {
                        None => SendOutcome::Refused("executor_unreachable"),
                        Some(router) => {
                            plane_a::post_leaf(router, &to, &send.params.text, &key, author).await
                        }
                    }
                }
            };
            issuer.settle_send(row, request, key, outcome, display);
        });
    }

    fn settle_send(
        &self,
        row: Reservation,
        request: StoredCommandRequest,
        key: String,
        outcome: SendOutcome,
        display: Option<String>,
    ) {
        let Ok(mut state) = self.authority.locked() else {
            return;
        };
        let (phase, code, message) = match outcome {
            SendOutcome::Admitted { id, address } => (
                Phase::Admitted,
                None,
                Some(json!({"id": id, "address": address})),
            ),
            #[cfg(feature = "mc-contracts")]
            SendOutcome::Destination(message) => (Phase::Admitted, None, Some(message)),
            #[cfg(feature = "mc-contracts")]
            SendOutcome::Gap => (Phase::EffectUnknown, Some("destination_gap"), None),
            SendOutcome::Refused(code) => (Phase::Refused, Some(code), None),
            SendOutcome::EffectUnknown => (Phase::EffectUnknown, None, None),
        };
        let now = self.commands.now();
        let grant_name = state.grant_name(&row.record_id).ok().flatten();
        let Ok(tx) = state.conn.transaction() else {
            return;
        };
        let transitioned = store::transition(
            &tx,
            &row.principal,
            &row.request_id,
            store::Transition {
                from: Phase::Submitting,
                to: phase,
                code,
                now,
                held_at: None,
            },
        );
        if !matches!(transitioned, Ok(true))
            || message.as_ref().is_some_and(|message| {
                tx.execute(
                    "INSERT INTO command_executor_receipts (receipt_id, body) VALUES (?1, ?2)",
                    rusqlite::params![row.receipt_id, json!({"message": message}).to_string()],
                )
                .is_err()
            })
            || tx
                .execute(
                    "INSERT INTO audit(at, action, principal, record_id, node, endpoint, verb, request_id, executor_request_id, receipt_id, outcome, code, grant_name, message_id, send_display)
                     VALUES (?1, 'command_settle', ?2, ?3, ?4, ?5, 'send', ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                    rusqlite::params![
                        now / 1_000,
                        row.principal,
                        row.record_id,
                        request.node(),
                        request.endpoint(),
                        row.request_id,
                        key,
                        row.receipt_id,
                        match phase {
                            Phase::Admitted => "admitted",
                            Phase::Refused => "refused",
                            _ => "effect_unknown",
                        },
                        code,
                        grant_name,
                        message.as_ref().and_then(|message| message["id"].as_str()),
                        display,
                    ],
                )
                .is_err()
            || tx.commit().is_err()
        {
            return;
        }
        if let Ok(Some(settled)) = store::reservation(&state.conn, &row.principal, &row.request_id)
        {
            state.publish_command(
                &row.record_id,
                stored(&self.commands, None, &settled, false, request.clone()),
            );
        }
        drop(state);
        if let Some(((hub, id), endpoint)) = self
            .commands
            .send_view
            .get()
            .zip(message.as_ref().and_then(|message| message["id"].as_str()))
            .zip(request.endpoint())
        {
            hub.repeat_send_exchange(id, endpoint, now);
        }
    }

    fn publish_transport_phase(&self, row: &Reservation, request: &StoredCommandRequest) {
        let Ok(state) = self.authority.locked() else {
            return;
        };
        if self
            .command_entitled_stored(&state, &row.record_id, request)
            .is_err()
        {
            return;
        }
        if let Ok(Some(current)) = store::reservation(&state.conn, &row.principal, &row.request_id)
        {
            if current.state == Phase::Submitting {
                state.publish_command(
                    &row.record_id,
                    stored(&self.commands, None, &current, false, request.clone()),
                );
            }
        }
    }

    async fn submit_executor(
        self: &Arc<Self>,
        row: &Reservation,
        request_id: &str,
        request: &StoredCommandRequest,
        progress: Option<watch::Sender<TransportPhase>>,
    ) -> ExecutorOutcome {
        let denied = ExecutorOutcome::Refused {
            code: "unattested",
            executor_code: None,
        };
        let executor = match request {
            StoredCommandRequest::Send(s)
            | StoredCommandRequest::Dispatch(s)
            | StoredCommandRequest::Stop(s)
            | StoredCommandRequest::Interrupt(s)
            | StoredCommandRequest::Replace(s)
            | StoredCommandRequest::Choose(s) => s.executor.as_ref(),
            StoredCommandRequest::Decide(_) => None,
        };
        let Some(executor) = executor else {
            return denied;
        };
        let action = match (
            &executor.target.selector,
            &executor.params,
            &executor.template,
        ) {
            (ExecutorSelector::Team { .. }, ExecutorParams::Dispatch(params), Some(template)) => {
                ExecutorAction::Dispatch {
                    template,
                    brief: &params.brief,
                    base_revision: params.base_revision.as_deref(),
                }
            }
            (
                ExecutorSelector::Execution {
                    session_id,
                    generation,
                },
                ExecutorParams::Stop(_),
                None,
            ) => ExecutorAction::Stop {
                session_id,
                generation: *generation,
                graceful: executor.stop_backend
                    == Some(super::executor_wire::ExecutorBackend::Tmux),
            },
            (
                ExecutorSelector::Turn {
                    session_id,
                    generation,
                    turn_id,
                },
                ExecutorParams::Stop(_),
                None,
            ) => ExecutorAction::Interrupt {
                session_id,
                generation: *generation,
                turn_id,
            },
            (
                ExecutorSelector::Execution {
                    session_id,
                    generation,
                },
                ExecutorParams::Replace(_),
                None,
            ) => ExecutorAction::Replace {
                session_id,
                generation: *generation,
            },
            (
                ExecutorSelector::Turn {
                    session_id,
                    generation,
                    turn_id,
                },
                ExecutorParams::Choose(super::command_wire::ChooseParams {
                    answers: Some(answers),
                    ..
                }),
                None,
            ) => match &executor.choice {
                Some(choice) => ExecutorAction::Choose {
                    session_id,
                    generation: *generation,
                    turn_id,
                    choice,
                    answers,
                },
                None => return denied,
            },
            _ => return denied,
        };
        let node = &executor.target.node;
        if self.commands.is_remote(node) {
            return self
                .submit_remote_executor(row, request_id, request, action, node, progress)
                .await;
        }
        let Some(config) = self
            .commands
            .executor
            .as_ref()
            .filter(|config| config.node == *node)
        else {
            return denied;
        };
        LocalExecutorSubmitter::new(config.lifecycle_socket.clone())
            .submit(request_id, action)
            .await
    }

    fn remote_actor(
        &self,
        state: &State,
        record_id: &str,
        request: &StoredCommandRequest,
    ) -> Option<RemoteActorConfig> {
        let record = self
            .command_entitled_stored(state, record_id, request)
            .ok()?;
        if !Commands::remote_owner(&record, request.node()) || state.node_masked(request.node()) {
            return None;
        }
        self.commands.bind(request).ok()?;
        let super::executor_wire::ApprovalChannelDecisionCarrier::MissionControl {
            issuer,
            subject,
            ..
        } = state.approval_decision_carrier(record_id).ok()??
        else {
            return None;
        };
        Some(RemoteActorConfig {
            iss: issuer,
            sub: subject,
        })
    }

    fn remote_decide_actor(
        &self,
        state: &State,
        record_id: &str,
        node: &str,
        target: Option<(&str, u64)>,
    ) -> Option<DecideActor> {
        let record = state.command_record(record_id).ok()?;
        let remote = self.commands.remotes.iter().find(|remote| {
            remote.node == node && remote.commands.iter().any(|verb| verb == "decide")
        })?;
        if state.node_masked(node)
            || record.class != Class::Browser
            || record.on_behalf_of.is_some()
        {
            return None;
        }
        if Commands::remote_owner(&record, node) {
            let super::executor_wire::ApprovalChannelDecisionCarrier::MissionControl {
                issuer,
                subject,
                ..
            } = state.approval_decision_carrier(record_id).ok()??
            else {
                return None;
            };
            return Some(DecideActor {
                identity: RemoteActorConfig {
                    iss: issuer,
                    sub: subject,
                },
                class: DecideActorClass::Owner,
            });
        }
        if !matches!(record.grants, Grants::Granted { .. })
            || !Commands::can_approve(&record)
            || !self.commands.approval_scope(&record, node, target)
        {
            return None;
        }
        let identity = state.oidc_granted_identity(&record.principal).ok()??;
        remote
            .approve_identities
            .contains(&identity)
            .then_some(DecideActor {
                identity,
                class: DecideActorClass::ScopedHuman,
            })
    }

    pub(super) fn decide_allowed(
        &self,
        record: &Record,
        node: &str,
        target: Option<(&str, u64)>,
    ) -> bool {
        if !self.commands.remote_decide(node) {
            return self.commands.decide_allowed(record, node, target);
        }
        if record.class != Class::Browser || record.on_behalf_of.is_some() {
            return false;
        }
        if Commands::remote_owner(record, node) {
            return true;
        }
        self.authority.locked().is_ok_and(|state| {
            self.remote_decide_actor(&state, &record.record_id, node, target)
                .is_some()
        })
    }

    /// UX only: the hello `send` capability. Authority stays with `command_entitled`.
    pub(super) fn advertises_send(&self, record: &Record) -> bool {
        if !self.commands.send_ready() || matches!(record.class, Class::Viewer | Class::Community) {
            return false;
        }
        let scoped = |scope: &[Scope]| {
            scope.iter().any(|allowed| {
                matches!(
                    allowed,
                    Scope::Fleet | Scope::Node { .. } | Scope::Session { .. }
                )
            })
        };
        let send = record
            .grants
            .has_permission(super::authority::Permission::Send);
        match &record.grants {
            Grants::Owner => true,
            Grants::Delegated { grant } => {
                grant.expires_at > crate::storage::now_epoch_secs()
                    && self.authority.delegated_rate_allowed(grant.rate)
                    && grant.verbs.iter().any(|verb| {
                        verb == "send" || (self.authority.delegated_wildcards() && verb == "*")
                    })
            }
            Grants::Granted { scope, .. } | Grants::Machine { scope, .. } => send && scoped(scope),
            Grants::Community => false,
        }
    }

    pub(super) fn advertises_commands(&self, record: &Record) -> bool {
        self.advertises_send(record)
            || self.commands.advertises_to(record)
            || self.commands.remotes.iter().any(|remote| {
                !remote.approve_identities.is_empty()
                    && self.decide_allowed(record, &remote.node, None)
            })
    }

    async fn lookup_remote_approval(
        self: &Arc<Self>,
        record: &Record,
        actor: &DecideActor,
        decide: &DecidePreparedRequest,
        review_requested: bool,
    ) -> Result<Option<executor_wire::RemoteApprovalReview>, ApprovalChannelError> {
        let client = self
            .commands
            .remote_client
            .get()
            .ok_or(ApprovalChannelError::Unreachable)?;
        let node = &decide.target.node;
        let request_id = executor_request_id(&record.principal, &decide.request_id);
        let mut body = json!({
            "actor": actor.wire(),
            "call": {"request": {
                "version": 1, "request_id": format!("{request_id}-review"), "verb": "approval_review",
                "target": {
                    "kind": "execution",
                    "session_id": decide.target.selector.session_id,
                    "generation": decide.target.selector.generation,
                },
                "args": {"approval_id": decide.params.approval_ref},
            }},
        });
        let issuer = Arc::clone(self);
        let record_id = record.record_id.clone();
        let guard_node = node.clone();
        let guard_selector = decide.target.selector.clone();
        let guard_actor = actor.clone();
        let recheck = move || {
            issuer.authority.locked().is_ok_and(|state| {
                issuer
                    .remote_decide_actor(
                        &state,
                        &record_id,
                        &guard_node,
                        Some((&guard_selector.session_id, guard_selector.generation)),
                    )
                    .as_ref()
                    == Some(&guard_actor)
            })
        };
        if review_requested {
            body["call"]["request"]["args"]["review_detail"] = Value::Bool(true);
            let result = executor_wire::remote_approval_review_reply(
                client
                    .executor_guarded_read(node, &body, recheck.clone())
                    .await,
            );
            if !matches!(result, Err(ApprovalChannelError::Refused("approval_shape"))) {
                return result;
            }
            body["call"]["request"]["args"] = json!({"approval_id": decide.params.approval_ref});
        }
        executor_wire::remote_approval_review_reply(
            client.executor_guarded_read(node, &body, recheck).await,
        )
    }

    async fn submit_remote_decide(
        self: &Arc<Self>,
        row: &Reservation,
        request_id: &str,
        frozen: &FrozenDecide,
    ) -> Result<(), ApprovalChannelError> {
        let denied = ApprovalChannelError::Refused("denied");
        let node = &frozen.request.target.node;
        let client = self
            .commands
            .remote_client
            .get()
            .ok_or(ApprovalChannelError::Unreachable)?;
        let approval = &frozen.approval;
        let actor = {
            let io = self.authority_io().map_err(|_| denied.clone())?;
            let issuer = Arc::clone(self);
            let record_id = row.record_id.clone();
            let principal = row.principal.clone();
            let row_request_id = row.request_id.clone();
            let request_id = request_id.to_owned();
            let node = node.to_owned();
            let session_id = approval.session_id.clone();
            let generation = approval.generation;
            let expires_at = approval.expires_at;
            let actor = frozen.remote_actor.clone().ok_or_else(|| denied.clone())?;
            tokio::task::spawn_blocking(move || -> Result<_, ApprovalChannelError> {
                let _slot = io;
                let state = issuer.authority.locked().map_err(|_| denied.clone())?;
                if issuer
                    .remote_decide_actor(&state, &record_id, &node, Some((&session_id, generation)))
                    .as_ref()
                    != Some(&actor)
                {
                    return Err(denied);
                }
                let now = issuer.commands.now() / 1000;
                if now >= expires_at {
                    return Err(ApprovalChannelError::Refused("expired"));
                }
                state
                    .conn
                    .execute(
                        "INSERT INTO audit(at,action,principal,record_id,node,verb,request_id,executor_request_id,outcome)
                         VALUES (?1,'remote_executor_intent',?2,?3,?4,'decide',?5,?6,'started')",
                        rusqlite::params![now, principal, record_id, node, row_request_id, request_id],
                    )
                    .map_err(|_| denied)?;
                Ok(actor)
            })
            .await
            .map_err(|_| ApprovalChannelError::Refused("denied"))??
        };
        let mut args = json!({
            "approval_id": approval.approval_id,
            "operation_digest": approval.operation_digest,
            "option_id": approval.option_id,
        });
        if frozen.request.params.decision == DecideChoice::Deny {
            args["decision"] = json!("deny");
        }
        let body = json!({
            "actor": actor.wire(),
            "requested_at": row.requested_at,
            "call": {"request": {
                "version": 1, "request_id": request_id, "verb": "approve",
                "target": {
                    "kind": "turn",
                    "session_id": approval.session_id,
                    "generation": approval.generation,
                    "turn_id": approval.turn_id,
                },
                "args": args,
            }},
        });
        let issuer = Arc::clone(self);
        let record_id = row.record_id.clone();
        let guard_node = node.clone();
        let expires_at = approval.expires_at;
        let guard_session = approval.session_id.clone();
        let guard_generation = approval.generation;
        let recheck = move || {
            issuer.authority.locked().is_ok_and(|state| {
                issuer.commands.now() / 1000 < expires_at
                    && issuer
                        .remote_decide_actor(
                            &state,
                            &record_id,
                            &guard_node,
                            Some((&guard_session, guard_generation)),
                        )
                        .as_ref()
                        == Some(&actor)
            })
        };
        let reply = client.executor_effect(node, &body, recheck).await;
        if matches!(reply, Err(executor_wire::ExchangeError::Withdrawn))
            && self.commands.now() / 1000 >= expires_at
        {
            return Err(ApprovalChannelError::Refused("expired"));
        }
        executor_wire::remote_approval_decision_reply(reply, request_id, approval)
    }

    async fn submit_remote_executor(
        self: &Arc<Self>,
        row: &Reservation,
        request_id: &str,
        request: &StoredCommandRequest,
        action: ExecutorAction<'_>,
        node: &str,
        progress: Option<watch::Sender<TransportPhase>>,
    ) -> ExecutorOutcome {
        let denied = ExecutorOutcome::Refused {
            code: "denied",
            executor_code: None,
        };
        let Some(client) = self.commands.remote_client.get() else {
            return ExecutorOutcome::Refused {
                code: "executor_unreachable",
                executor_code: None,
            };
        };
        let actor = {
            let Ok(io) = self.authority_io() else {
                return denied;
            };
            let issuer = Arc::clone(self);
            let record_id = row.record_id.clone();
            let principal = row.principal.clone();
            let row_request_id = row.request_id.clone();
            let request_id = request_id.to_owned();
            let node = node.to_owned();
            let frozen = request.clone();
            let Ok(Ok(actor)) = tokio::task::spawn_blocking(move || -> Result<_, ()> {
                let _slot = io;
                let state = issuer.authority.locked().map_err(|_| ())?;
                let actor = issuer
                    .remote_actor(&state, &record_id, &frozen)
                    .ok_or(())?;
                state
                    .conn
                    .execute(
                        "INSERT INTO audit(at,action,principal,record_id,node,verb,request_id,executor_request_id,outcome)
                         VALUES (?1,'remote_executor_intent',?2,?3,?4,?5,?6,?7,'started')",
                        rusqlite::params![
                            issuer.commands.now() / 1000,
                            principal,
                            record_id,
                            node,
                            frozen.verb_str(),
                            row_request_id,
                            request_id
                        ],
                    )
                    .map_err(|_| ())?;
                Ok(actor)
            })
            .await
            else {
                return denied;
            };
            actor
        };
        let issuer = self.clone();
        let record_id = row.record_id.clone();
        let frozen = request.clone();
        let guard_actor = actor.clone();
        let recheck = move || {
            issuer.authority.locked().is_ok_and(|state| {
                issuer.remote_actor(&state, &record_id, &frozen).as_ref() == Some(&guard_actor)
            })
        };
        super::executor_wire::submit_executor_action(request_id, action, |call| {
            let actor = actor.clone();
            let client = client.clone();
            let recheck = recheck.clone();
            let progress = progress.clone();
            async move {
                let body = json!({
                    "actor":{"iss":actor.iss,"sub":actor.sub,"class":"owner","grant":"execute"},
                    "requested_at":row.requested_at,
                    "call":call,
                });
                let reply = if let Some(phase) = progress {
                    client
                        .executor_effect_tracked(node, &body, phase, recheck)
                        .await
                } else {
                    client.executor_effect(node, &body, recheck).await
                };
                super::executor_wire::remote_effect_reply(reply)
            }
        })
        .await
    }

    fn settle_executor(
        self: &Arc<Self>,
        row: Reservation,
        request: StoredCommandRequest,
        request_id: String,
        outcome: ExecutorOutcome,
    ) {
        let Ok(mut state) = self.authority.locked() else {
            return;
        };
        let (phase, code, executor) = match outcome {
            ExecutorOutcome::Admitted {
                receipt,
                session_id,
            } => {
                let mut body = json!({"request_id": request_id, "receipt": receipt});
                if let Some(session_id) = session_id {
                    body["session_id"] = json!(session_id);
                }
                (Phase::Admitted, None, body)
            }
            ExecutorOutcome::Refused {
                code,
                executor_code,
            } => {
                let mut body = json!({"request_id": request_id});
                if let Some(executor_code) = executor_code {
                    body["code"] = json!(executor_code);
                }
                (Phase::Refused, Some(code), body)
            }
            ExecutorOutcome::EffectUnknown => (
                Phase::EffectUnknown,
                None,
                json!({"request_id": request_id}),
            ),
        };
        let Ok(tx) = state.conn.transaction() else {
            return;
        };
        let transitioned = store::transition(
            &tx,
            &row.principal,
            &row.request_id,
            store::Transition {
                from: Phase::Submitting,
                to: phase,
                code,
                now: self.commands.now(),
                held_at: None,
            },
        );
        let choose_fact = match &request {
            StoredCommandRequest::Choose(send) => {
                let fact_outcome = match phase {
                    Phase::Admitted => Some("selected"),
                    Phase::Refused if code == Some("expired") => Some("expired"),
                    Phase::Refused if matches!(code, Some("cancelled" | "declined")) => {
                        Some("declined")
                    }
                    _ => None,
                };
                match (
                    send.executor.as_ref().map(|ex| &ex.target.selector),
                    fact_outcome,
                ) {
                    (
                        Some(super::command_wire::ExecutorSelector::Turn {
                            session_id,
                            generation,
                            turn_id,
                        }),
                        Some(outcome),
                    ) => Some(
                        json!({
                            "kind": "choice",
                            "outcome": outcome,
                            "node": send.target.node,
                            "session_id": session_id,
                            "generation": generation,
                            "turn_id": turn_id,
                            "settled_unix_ms": self.commands.now(),
                            "actor": row.principal,
                        })
                        .to_string(),
                    ),
                    _ => None,
                }
            }
            _ => None,
        };
        if self.commands.is_remote(request.node()) && tx.execute(
            "INSERT INTO audit(at,action,principal,record_id,node,verb,request_id,executor_request_id,receipt_id,outcome,code,decision_fact)
             VALUES (?1,'remote_executor_outcome',?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
            rusqlite::params![self.commands.now()/1000,row.principal,row.record_id,request.node(),request.verb_str(),row.request_id,
                executor["request_id"].as_str(),row.receipt_id,
                match phase { Phase::Admitted => "admitted", Phase::Refused => "refused", _ => "effect_unknown" },
                code,
                choose_fact],
        ).is_err() {
            return;
        }
        if !self.commands.is_remote(request.node()) {
            if let Some(fact) = choose_fact {
                if matches!(transitioned, Ok(true))
                    && tx
                        .execute(
                            "INSERT INTO audit(at,action,principal,record_id,node,verb,request_id,executor_request_id,receipt_id,outcome,code,decision_fact)
                             VALUES (?1,'command_choose',?2,?3,?4,'choose',?5,?6,?7,?8,?9,?10)",
                            rusqlite::params![
                                self.commands.now() / 1000,
                                row.principal,
                                row.record_id,
                                request.node(),
                                row.request_id,
                                executor["request_id"].as_str(),
                                row.receipt_id,
                                match phase {
                                    Phase::Admitted => "admitted",
                                    Phase::Refused => "refused",
                                    _ => "effect_unknown",
                                },
                                code,
                                fact
                            ],
                        )
                        .is_err()
                {
                    return;
                }
            }
        }
        if !matches!(transitioned, Ok(true))
            || tx
                .execute(
                    "INSERT INTO command_executor_receipts (receipt_id, body) VALUES (?1, ?2)",
                    rusqlite::params![row.receipt_id, executor.to_string()],
                )
                .is_err()
            || tx.commit().is_err()
        {
            return;
        }
        if let Ok(Some(settled)) = store::reservation(&state.conn, &row.principal, &row.request_id)
        {
            let needs_refresh = phase == Phase::Admitted
                && executor_receipt_needs_refresh(settled.executor_json.as_deref());
            state.publish_command(
                &row.record_id,
                stored(&self.commands, None, &settled, false, request.clone()),
            );
            drop(state);
            if needs_refresh && tokio::runtime::Handle::try_current().is_ok() {
                self.spawn_executor_refresh(settled, request, request_id);
            }
        }
    }

    pub(crate) fn resume_admitted_refreshes(self: &Arc<Self>) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let rows = {
            let Ok(state) = self.authority.locked() else {
                return;
            };
            store::admitted_reservations(&state.conn).unwrap_or_default()
        };
        for row in rows {
            let Ok(request) = decode(&row.request_json) else {
                continue;
            };
            if request.is_executor() && executor_receipt_needs_refresh(row.executor_json.as_deref())
            {
                let request_id = executor_request_id(&row.principal, &row.request_id);
                self.spawn_executor_refresh(row, request, request_id);
            }
        }
    }

    async fn refresh_executor_lookup(self: &Arc<Self>, record: &Record, reply: &mut Reply) {
        let Some(request) = reply
            .request
            .as_ref()
            .filter(|request| request.is_executor())
            .cloned()
        else {
            return;
        };
        if reply.body["outcome"] != "admitted"
            || !executor_value_can_settle(&reply.body["executor"])
        {
            return;
        }
        let row = {
            let Ok(state) = self.authority.locked() else {
                return;
            };
            let Ok(Some(row)) =
                store::reservation(&state.conn, &record.principal, request.request_id())
            else {
                return;
            };
            row
        };
        let request_id = executor_request_id(&row.principal, &row.request_id);
        let ExecutorOutcome::Admitted {
            receipt,
            session_id,
        } = self.lookup_executor_once(&row, &request_id, &request).await
        else {
            return;
        };
        if receipt["submission"].as_str() == Some("not_attempted") {
            return;
        }
        let mut body = json!({"request_id": request_id, "receipt": receipt});
        if let Some(session_id) = session_id {
            body["session_id"] = json!(session_id);
        }
        if let Some(updated) = self.publish_refreshed_executor(&row, &request, &body) {
            let lookup = reply.body["lookup"] == true;
            let id = reply.body["re"]
                .as_u64()
                .and_then(|value| u32::try_from(value).ok());
            *reply = stored(&self.commands, id, &updated, lookup, request);
        }
    }

    fn spawn_executor_refresh(
        self: &Arc<Self>,
        row: Reservation,
        request: StoredCommandRequest,
        request_id: String,
    ) {
        let key = (row.principal.clone(), row.request_id.clone());
        {
            let Ok(mut active) = self.commands.executor_refreshes.lock() else {
                return;
            };
            if !active.insert(key.clone()) {
                return;
            }
        }
        let issuer = Arc::clone(self);
        tokio::spawn(async move {
            struct RefreshGuard {
                active: Arc<Mutex<std::collections::HashSet<(String, String)>>>,
                key: (String, String),
            }
            impl Drop for RefreshGuard {
                fn drop(&mut self) {
                    if let Ok(mut active) = self.active.lock() {
                        active.remove(&self.key);
                    }
                }
            }
            let _guard = RefreshGuard {
                active: Arc::clone(&issuer.commands.executor_refreshes),
                key,
            };
            let (base, cap, max_age) = issuer.executor_refresh_timing();
            let elapsed_ms = issuer.commands.now().saturating_sub(row.at).max(0) as u64;
            let remaining = max_age.saturating_sub(std::time::Duration::from_millis(elapsed_ms));
            let deadline = tokio::time::Instant::now() + remaining;
            let mut attempt: usize = 0;
            loop {
                attempt = attempt.saturating_add(1);
                let now = tokio::time::Instant::now();
                if now < deadline {
                    let delay = crate::backoff::jittered_backoff(base, cap, attempt)
                        .min(deadline.saturating_duration_since(now));
                    tokio::time::sleep(delay).await;
                }
                match issuer
                    .lookup_executor_once(&row, &request_id, &request)
                    .await
                {
                    ExecutorOutcome::Admitted {
                        receipt,
                        session_id,
                    } if receipt["submission"].as_str() != Some("not_attempted") => {
                        let mut body = json!({"request_id": request_id, "receipt": receipt});
                        if let Some(session_id) = session_id {
                            body["session_id"] = json!(session_id);
                        }
                        issuer.publish_refreshed_executor(&row, &request, &body);
                        return;
                    }
                    ExecutorOutcome::Admitted { .. }
                    | ExecutorOutcome::Refused {
                        code: "executor_unreachable" | "executor_busy",
                        ..
                    }
                    | ExecutorOutcome::EffectUnknown => {}
                    ExecutorOutcome::Refused { .. } => {}
                }
                if tokio::time::Instant::now() >= deadline {
                    if let Some(mut body) = row
                        .executor_json
                        .as_deref()
                        .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
                    {
                        if body["receipt"]["submission"].as_str() == Some("not_attempted") {
                            body["receipt"]["submission"] = json!("unknown");
                            issuer.publish_refreshed_executor(&row, &request, &body);
                        }
                    }
                    return;
                }
            }
        });
    }

    fn executor_refresh_timing(
        &self,
    ) -> (
        std::time::Duration,
        std::time::Duration,
        std::time::Duration,
    ) {
        #[cfg(test)]
        if let Ok(guard) = self.commands.executor_refresh_timing.lock() {
            if let Some(timing) = *guard {
                return timing;
            }
        }
        (
            std::time::Duration::from_secs(5),
            std::time::Duration::from_secs(10),
            std::time::Duration::from_secs(120),
        )
    }

    fn publish_refreshed_executor(
        &self,
        row: &Reservation,
        request: &StoredCommandRequest,
        body: &Value,
    ) -> Option<Reservation> {
        let state = self.authority.locked().ok()?;
        let updated = store::update_executor_receipt(
            &state.conn,
            &row.receipt_id,
            &body.to_string(),
            self.commands.now(),
        )
        .ok()?;
        if !updated {
            return None;
        }
        let settled = store::reservation(&state.conn, &row.principal, &row.request_id)
            .ok()
            .flatten()?;
        state.publish_command(
            &row.record_id,
            stored(&self.commands, None, &settled, false, request.clone()),
        );
        Some(settled)
    }

    async fn lookup_executor_once(
        self: &Arc<Self>,
        row: &Reservation,
        request_id: &str,
        request: &StoredCommandRequest,
    ) -> ExecutorOutcome {
        let Some((target, is_dispatch, node)) = executor_target_and_dispatch(request) else {
            return ExecutorOutcome::Refused {
                code: "unattested",
                executor_code: None,
            };
        };
        if self.commands.is_remote(node) {
            let Some(client) = self.commands.remote_client.get() else {
                return ExecutorOutcome::Refused {
                    code: "executor_unreachable",
                    executor_code: None,
                };
            };
            let actor = {
                let Ok(state) = self.authority.locked() else {
                    return ExecutorOutcome::Refused {
                        code: "executor_unreachable",
                        executor_code: None,
                    };
                };
                let Some(actor) = self.remote_actor(&state, &row.record_id, request) else {
                    return ExecutorOutcome::Refused {
                        code: "denied",
                        executor_code: None,
                    };
                };
                actor
            };
            let issuer = Arc::clone(self);
            let record_id = row.record_id.clone();
            let frozen = request.clone();
            let guard_actor = actor.clone();
            let recheck = move || {
                issuer.authority.locked().is_ok_and(|state| {
                    issuer.remote_actor(&state, &record_id, &frozen).as_ref() == Some(&guard_actor)
                })
            };
            return super::executor_wire::lookup_executor_action(
                request_id,
                &target,
                is_dispatch,
                |call| {
                    let actor = actor.clone();
                    let client = client.clone();
                    let recheck = recheck.clone();
                    async move {
                        let body = json!({
                            "actor":{"iss":actor.iss,"sub":actor.sub,"class":"owner","grant":"execute"},
                            "requested_at":row.requested_at,
                            "call":call,
                        });
                        let reply = client.executor_guarded_read(node, &body, recheck).await;
                        super::executor_wire::remote_effect_reply(reply)
                    }
                },
            )
            .await;
        }
        let Some(config) = self
            .commands
            .executor
            .as_ref()
            .filter(|config| config.node == node)
        else {
            return ExecutorOutcome::Refused {
                code: "unattested",
                executor_code: None,
            };
        };
        LocalExecutorSubmitter::new(config.lifecycle_socket.clone())
            .lookup(request_id, &target, is_dispatch)
            .await
    }

    pub(super) async fn await_executor_receipt(
        &self,
        record: &Record,
        reply: Reply,
    ) -> Result<Reply, Refusal> {
        let Some(request) = reply
            .request
            .as_ref()
            .filter(|request| request.is_executor())
        else {
            return Ok(reply);
        };
        if reply.body["outcome"] != "effect_unknown" {
            return Ok(reply);
        }
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            let current = (|| {
                let state = self.authority.locked()?;
                self.command_entitled_stored(&state, &record.record_id, request)?;
                store::reservation(&state.conn, &record.principal, request.request_id())
                    .map_err(store_error)?
                    .ok_or(Refusal::NOT_FOUND)
            })();
            match current {
                Ok(row) if row.state != Phase::Submitting => {
                    return Ok(stored(
                        &self.commands,
                        None,
                        &row,
                        reply.body["lookup"] == true,
                        request.clone(),
                    ));
                }
                Ok(_) => {}
                Err(Refusal::UNAVAILABLE) if reply.commit_audited => return Ok(reply),
                Err(error) => return Err(error),
            }
            if tokio::time::Instant::now() >= deadline {
                return Ok(reply);
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    fn move_reserved(
        state: &State,
        row: &Reservation,
        to: Phase,
        code: Option<&str>,
        at: i64,
    ) -> Result<(), Refusal> {
        if !store::transition(
            &state.conn,
            &row.principal,
            &row.request_id,
            store::Transition {
                from: Phase::Reserved,
                to,
                code,
                now: at,
                held_at: (to == Phase::Held).then_some(at),
            },
        )
        .map_err(store_error)?
        {
            return Err(Refusal::UNAVAILABLE);
        }
        Ok(())
    }

    pub(super) fn sweep_command_holds(
        self: &Arc<Self>,
        cursor: &mut i64,
        at: i64,
    ) -> Result<(), Refusal> {
        let candidates = {
            let state = self.authority.locked()?;
            store::held_candidates(&state.conn, *cursor).map_err(store_error)?
        };
        *cursor = if candidates.len() < 256 {
            0
        } else {
            candidates.last().unwrap().0
        };
        for (_, row) in candidates {
            self.expire_hold(&row, at)?;
        }
        Ok(())
    }

    fn expire_hold(&self, candidate: &Reservation, at: i64) -> Result<(), Refusal> {
        let state = self.authority.locked()?;
        let deadline = candidate
            .held_at
            .ok_or(Refusal::UNAVAILABLE)?
            .saturating_add(self.config.confirm_ttl_secs as i64 * 1_000);
        if at < deadline {
            return Ok(());
        }
        let changed = store::transition(
            &state.conn,
            &candidate.principal,
            &candidate.request_id,
            store::Transition {
                from: Phase::Held,
                to: Phase::Refused,
                code: Some("confirmation_expired"),
                now: at,
                held_at: None,
            },
        )
        .map_err(store_error)?;
        #[cfg(test)]
        if changed {
            self.commands.record_phase(Phase::Refused);
            let request = decode(&candidate.request_json)?;
            if let Some(row) =
                store::reservation(&state.conn, &candidate.principal, &candidate.request_id)
                    .map_err(store_error)?
            {
                state.publish_command(
                    &row.record_id,
                    stored(&self.commands, None, &row, false, request),
                );
            }
        }
        #[cfg(not(test))]
        let _ = changed;
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn decide_command_for_test(
        self: &Arc<Self>,
        principal: &str,
        request_id: &str,
        confirm: bool,
    ) -> Result<(), Refusal> {
        self.settle_hold(
            principal,
            request_id,
            if confirm {
                HeldDecision::Confirm
            } else {
                HeldDecision::Decline
            },
        )
    }

    #[allow(dead_code, reason = "internal owner decision awaits management panel")]
    fn settle_hold(
        self: &Arc<Self>,
        principal: &str,
        request_id: &str,
        decision: HeldDecision,
    ) -> Result<(), Refusal> {
        let state = self.authority.locked()?;
        let at = self.commands.now();
        let Some(row) = store::reservation(&state.conn, principal, request_id)
            .map_err(store_error)?
            .filter(|row| row.state == Phase::Held)
        else {
            return Ok(());
        };
        let deadline = row
            .held_at
            .ok_or(Refusal::UNAVAILABLE)?
            .saturating_add(self.config.confirm_ttl_secs as i64 * 1_000);
        let request = decode(&row.request_json)?;
        let mut slot = None;
        let (to, code) = if at >= deadline {
            (Phase::Refused, Some("confirmation_expired"))
        } else {
            let checked = self
                .command_entitled_stored(&state, &row.record_id, &request)
                .map_err(|_| "denied")
                .and_then(|_| match &request {
                    StoredCommandRequest::Decide(_) => Ok(()),
                    _ => self.commands.bind(&request),
                });
            match checked {
                Err(code) => (Phase::Refused, Some(code)),
                Ok(()) if decision == HeldDecision::Decline => (Phase::Refused, Some("declined")),
                Ok(()) => {
                    slot = Some(self.commands.work_slot(&row.record_id, &self.config)?);
                    let submits = self.commands.submits_sends();
                    #[cfg(test)]
                    let submits = submits || self.commands.double.is_some();
                    if submits {
                        (Phase::Submitting, None)
                    } else {
                        (Phase::Refused, Some(self.commands.local.refusal()))
                    }
                }
            }
        };
        if store::transition(
            &state.conn,
            principal,
            request_id,
            store::Transition {
                from: Phase::Held,
                to,
                code,
                now: at,
                held_at: None,
            },
        )
        .map_err(store_error)?
        {
            #[cfg(test)]
            self.commands.record_phase(to);
            if to == Phase::Submitting {
                let settled = store::reservation(&state.conn, principal, request_id)
                    .map_err(store_error)?
                    .ok_or(Refusal::UNAVAILABLE)?;
                let slot = slot.take().expect("submit owns a slot");
                #[cfg(test)]
                if self.commands.double.is_some() {
                    self.spawn_command_double(settled, request, slot);
                    return Ok(());
                }
                drop(state);
                self.spawn_send_submission(settled, request, slot);
                return Ok(());
            }
            #[cfg(test)]
            if let Some(settled) =
                store::reservation(&state.conn, principal, request_id).map_err(store_error)?
            {
                state.publish_command(
                    &row.record_id,
                    stored(&self.commands, None, &settled, false, request),
                );
            }
        }
        drop(slot);
        Ok(())
    }

    fn spawn_decide(self: &Arc<Self>, row: Reservation, frozen: FrozenDecide, slot: WorkSlot) {
        let remote = self.commands.remote_decide(&frozen.request.target.node);
        let door = self.commands.approval_channel.clone();
        let issuer = Arc::downgrade(self);
        let mut tasks = self.commands.tasks.lock().unwrap();
        while tasks.try_join_next().is_some() {}
        tasks.spawn(async move {
            let _slot = slot;
            let confirmed_at = issuer
                .upgrade()
                .map_or_else(now_ms, |i| i.commands.now())
                / 1_000;
            let request_id = row.request_id.clone();
            let frozen_for_io = frozen.clone();
            let effect_issuer = issuer.clone();
            let record_id = row.record_id.clone();
            let executor_id = remote.then(|| executor_request_id(&row.principal, &request_id));
            let outcome = if let Some(id) = &executor_id {
                let Some(issuer) = issuer.upgrade() else { return };
                Ok(issuer.submit_remote_decide(&row, id, &frozen).await)
            } else {
                let Some(door) = door else { return };
                tokio::task::spawn_blocking(move || {
                use std::io::Write;
                let issuer = effect_issuer.upgrade().ok_or(ApprovalChannelError::Refused("denied"))?;
                let request = PreparedRequest::Decide(frozen_for_io.request.clone());
                let carrier = {
                    let state = issuer.authority.locked().map_err(|_| ApprovalChannelError::Refused("denied"))?;
                    issuer.command_entitled(&state, &record_id, &request)
                        .map_err(|_| ApprovalChannelError::Refused("denied"))?;
                    state.approval_decision_carrier(&record_id)
                        .map_err(|_| ApprovalChannelError::Refused("denied"))?
                };
                let decision = match frozen_for_io.request.params.decision {
                    DecideChoice::Approve => "allow_once",
                    DecideChoice::Deny => "deny",
                };
                executor_wire::approval_decide(
                    &door,
                    &executor_wire::ApprovalChannelDecideParams {
                        request_id: &request_id,
                        session_id: &frozen_for_io.approval.session_id,
                        generation: frozen_for_io.approval.generation,
                        turn_id: &frozen_for_io.approval.turn_id,
                        approval_id: &frozen_for_io.approval.approval_id,
                        operation_digest: &frozen_for_io.approval.operation_digest,
                        policy_revision: &frozen_for_io.approval.policy_revision,
                        expires_at: frozen_for_io.approval.expires_at,
                        option_id: &frozen_for_io.approval.option_id,
                        decision,
                        confirmed_at,
                        carrier: carrier.as_ref(),
                    },
                    |stream, frame| {
                        #[cfg(test)]
                        if let Some((entered, release)) = issuer.commands.before_decide_handoff.lock().unwrap().take() {
                            entered.send(()).map_err(|_| ApprovalChannelError::Refused("fixture_timeout"))?;
                            release.recv_timeout(std::time::Duration::from_secs(3))
                                .map_err(|_| ApprovalChannelError::Refused("fixture_timeout"))?;
                        }
                        stream.set_nonblocking(true).map_err(|_| ApprovalChannelError::Unreachable)?;
                        let sent = {
                            let state = issuer.authority.locked().map_err(|_| ApprovalChannelError::Refused("denied"))?;
                            issuer.command_entitled(&state, &record_id, &request)
                                .map_err(|_| ApprovalChannelError::Refused("denied"))?;
                            if state.approval_decision_carrier(&record_id)
                                .map_err(|_| ApprovalChannelError::Refused("denied"))? != carrier
                            {
                                return Err(ApprovalChannelError::Refused("denied"));
                            }
                            if issuer.commands.now() / 1_000 >= frozen_for_io.approval.expires_at {
                                return Err(ApprovalChannelError::Refused("expired"));
                            }
                            stream.write(frame).map_err(|_| ApprovalChannelError::Unreachable)?
                        };
                        if sent != frame.len() {
                            return Err(ApprovalChannelError::Unreachable);
                        }
                        stream.set_nonblocking(false).map_err(|_| ApprovalChannelError::EffectUnknown)?;
                        Ok(())
                    },
                )
                })
                .await
            };

            let (to, code) = match outcome {
                Ok(Ok(())) => (Phase::Admitted, None),
                Ok(Err(ApprovalChannelError::Refused(code))) => {
                    let now_secs = issuer
                        .upgrade()
                        .map_or_else(now_ms, |i| i.commands.now())
                        / 1_000;
                    let code = if code == "stale_approval" && frozen.approval.expires_at <= now_secs
                    {
                        "expired"
                    } else {
                        code
                    };
                    (Phase::Refused, Some(code))
                }
                Ok(Err(ApprovalChannelError::Unreachable)) => (Phase::Refused, Some("executor_unreachable")),
                Ok(Err(ApprovalChannelError::EffectUnknown)) | Err(_) => (Phase::EffectUnknown, None),
            };
            let Some(issuer) = issuer.upgrade() else {
                return;
            };
            let Ok(state) = issuer.authority.locked() else {
                return;
            };
            let now = issuer.commands.now();
            let result = store::transition(
                &state.conn,
                &row.principal,
                &row.request_id,
                store::Transition {
                    from: Phase::Submitting,
                    to,
                    code,
                    now,
                    held_at: None,
                },
            );
            if matches!(result, Ok(true)) {
                let outcome_str = match to {
                    Phase::Admitted => "admitted",
                    Phase::Refused if !remote => code.unwrap_or("refused"),
                    Phase::Refused => "refused",
                    _ => "effect_unknown",
                };
                let decision_fact = match to {
                    Phase::Admitted => Some(match frozen.request.params.decision {
                        super::command_wire::DecideChoice::Deny => "denied",
                        super::command_wire::DecideChoice::Approve => "allowed_once",
                    }),
                    Phase::Refused if code == Some("expired") => Some("expired"),
                    Phase::Refused if matches!(code, Some("denied" | "declined")) => Some("denied"),
                    _ => None,
                }
                .map(|fact_outcome| {
                    serde_json::json!({
                        "kind": "permission",
                        "outcome": fact_outcome,
                        "node": frozen.request.target.node,
                        "session_id": frozen.request.target.selector.session_id,
                        "generation": frozen.request.target.selector.generation,
                        "turn_id": frozen.approval.turn_id,
                        "settled_unix_ms": now,
                        "actor": row.principal,
                    })
                    .to_string()
                });
                let grant_name = state.grant_name(&row.record_id).ok().flatten();
                let action = if remote { "remote_executor_outcome" } else { "command_decide" };
                let _ = state.conn.execute(
                    "INSERT INTO audit(at, action, principal, record_id, actor, on_behalf_of, node, endpoint, verb, request_id, outcome, grant_name, receipt_id, executor_request_id, code, decision_fact)
                     VALUES (?, ?, ?, ?, ?, NULL, ?, NULL, 'decide', ?, ?, ?, ?, ?, ?, ?)",
                    rusqlite::params![
                        now / 1_000,
                        action,
                        row.principal,
                        row.record_id,
                        row.principal,
                        frozen.request.target.node,
                        row.request_id,
                        outcome_str,
                        grant_name,
                        row.receipt_id,
                        executor_id,
                        if remote { code } else { None },
                        decision_fact
                    ],
                );
                if let Ok(Some(settled)) =
                    store::reservation(&state.conn, &row.principal, &row.request_id)
                {
                    state.publish_command(
                        &row.record_id,
                        stored(&issuer.commands, None, &settled, false, StoredCommandRequest::Decide(frozen)),
                    );
                }
            }
        });
    }

    #[cfg(test)]
    fn spawn_command_double(
        self: &Arc<Self>,
        row: Reservation,
        request: StoredCommandRequest,
        slot: WorkSlot,
    ) {
        let double = self
            .commands
            .double
            .as_ref()
            .expect("submitting requires a test double")
            .clone();
        let issuer = Arc::downgrade(self);
        let mut tasks = self.commands.tasks.lock().unwrap();
        while tasks.try_join_next().is_some() {}
        tasks.spawn(async move {
            let _slot = slot;
            let StoredCommandRequest::Send(send_req) = request.clone() else {
                return;
            };
            double
                .requests
                .lock()
                .unwrap()
                .push(PreparedRequest::Send(send_req));
            double.submitted.add_permits(1);
            let outcome = loop {
                let wake = double.release.notified();
                if let Some(outcome) = *double.outcome.lock().unwrap() {
                    break outcome;
                }
                wake.await;
            };
            let (to, code) = match outcome {
                DoubleOutcome::Admitted => (Phase::Admitted, None),
                DoubleOutcome::Unattested => (Phase::Refused, Some("unattested")),
                DoubleOutcome::Lost => (Phase::EffectUnknown, None),
                DoubleOutcome::Unreachable => (Phase::Refused, Some("executor_unreachable")),
            };
            let Some(issuer) = issuer.upgrade() else {
                return;
            };
            let Ok(state) = issuer.authority.locked() else {
                return;
            };
            let result = store::transition(
                &state.conn,
                &row.principal,
                &row.request_id,
                store::Transition {
                    from: Phase::Submitting,
                    to,
                    code,
                    now: issuer.commands.now(),
                    held_at: None,
                },
            );
            if matches!(result, Ok(true)) {
                issuer.commands.record_phase(to);
                if let Ok(Some(settled)) =
                    store::reservation(&state.conn, &row.principal, &row.request_id)
                {
                    state.publish_command(
                        &row.record_id,
                        stored(&issuer.commands, None, &settled, false, request),
                    );
                }
            }
        });
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::enroll_oidc::signed_fixture::Fixture;
    use std::sync::atomic::Ordering;

    fn target() -> Value {
        json!({
            "node":"fixture.node","endpoint":"claude-1@fixture.node",
            "state_epoch":"0a1b2c3d4e5f60718293a4b5c6d7e8f9","incarnation":3,
            "selector":{"kind":"execution","session_id":"exec-alpha","generation":7}
        })
    }

    fn request(id: u128, at: i64, text: &str) -> PreparedRequest {
        serde_json::from_value(json!({
            "request_id":format!("{id:032x}"),"requested_at":at,
            "verb":"send","target":target(),"params":{"text":text}
        }))
        .unwrap()
    }

    fn prepare(
        issuer: &Arc<Issuer>,
        record: &Record,
        carrier: &str,
        request: PreparedRequest,
    ) -> Result<Reply, Refusal> {
        issuer.command(
            record,
            carrier,
            CommandRequest::Prepare { id: None, request },
        )
    }

    fn commit(
        issuer: &Arc<Issuer>,
        record: &Record,
        carrier: &str,
        prepared: &Reply,
    ) -> Result<Reply, Refusal> {
        issuer.command(
            record,
            carrier,
            CommandRequest::Commit {
                id: None,
                request_id: prepared.body["request_id"].as_str().unwrap().into(),
                intent: prepared.body["intent"].as_str().unwrap().into(),
                digest: prepared.body["digest"].as_str().unwrap().into(),
            },
        )
    }

    fn lookup(
        issuer: &Arc<Issuer>,
        record: &Record,
        carrier: &str,
        id: &str,
    ) -> Result<Reply, Refusal> {
        issuer.command(
            record,
            carrier,
            CommandRequest::Lookup {
                id: None,
                request_id: id.into(),
            },
        )
    }

    fn executor_dispatch(id: u128, at: i64) -> PreparedRequest {
        let wire = json!({
            "v":1, "type":"prepare", "verb":"dispatch",
            "request_id":format!("{id:032x}"),"requested_at":at,
            "target":{"node":"fixture.node","selector":{"kind":"team","team_id":"team-a"}},
            "params":{"harness":"codex","brief":"Review <b>this</b>\u{202e}"}
        });
        let CommandRequest::Prepare { request, .. } = super::super::command_wire::decode(
            &serde_json::to_vec(&wire).unwrap(),
            16,
            4096,
            super::super::command_wire::Carrier::Http,
        )
        .unwrap() else {
            panic!("expected prepare")
        };
        request
    }

    fn executor_stop(id: u128, at: i64) -> PreparedRequest {
        let stop_id = format!("{id:032x}");
        let stop = json!({
            "v":1,"type":"prepare","verb":"stop","request_id":stop_id,"requested_at":at,
            "target":{"node":"fixture.node","selector":{"kind":"execution","session_id":"session-1","generation":2}},
            "params":{}
        });
        let CommandRequest::Prepare { request: stop, .. } = super::super::command_wire::decode(
            &serde_json::to_vec(&stop).unwrap(),
            16,
            4096,
            super::super::command_wire::Carrier::Http,
        )
        .unwrap() else {
            panic!("expected stop")
        };
        stop
    }

    pub(crate) fn attested_view() -> ExecutorView {
        serde_json::from_value(json!({
            "node":"fixture.node","delivery":"delayed","observed_at":now_ms(),
            "available":{"state":"ok"},"truncated":false,"sessions":[],
            "templates":[{
                "team_id":"team-a","harness":"codex","model":{"provider":"fixture","name":"fixture"},
                "repo_identity":"approved-repo","base_revision":"a".repeat(40),"profile_mode":"safe",
                "template_identity":"b".repeat(64),"policy_revision":"1","profile_id":"safe"
            }]
        })).unwrap()
    }

    fn attested_executor_session() -> super::super::executor_wire::ExecutorSessionRow {
        serde_json::from_value(json!({
            "backend":"tmux","session_id":"session-1","generation":2,"team_id":"team-a",
            "harness":"codex","repo_identity":"approved-repo","base_revision":"a".repeat(40),
            "state":"unknown","attention":{"state":"unknown","stop_reason":null,"not_supported":[],"refused_permissions":0},
            "ready":false,"address":null,"observed_at":now_ms()
        })).unwrap()
    }

    /// The stop review is not an approval review, so it never carries the action summary.
    #[tokio::test]
    async fn stop_review_never_carries_the_action_summary() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (mut issuer, _) = super::super::tests::transport_fixture(&oidc, &dir).await;
        let (owner, _, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        let remote: RemoteExecutorConfig = serde_json::from_value(json!({
            "node":"fixture.node","observe":true,"commands":["stop"],
            "actor":{"iss":"https://poll.fixture","sub":"poller"}
        }))
        .unwrap();
        Arc::get_mut(&mut issuer).unwrap().commands =
            Commands::configured(None).with_remotes(std::slice::from_ref(&remote));
        let mut view = attested_view();
        let mut row = attested_executor_session();
        row.attention = serde_json::from_value(json!({
            "state":"awaiting_approval","stop_reason":null,"not_supported":[],"refused_permissions":0,
            "pending_approval":{"tool_label":"execute","expires_at":4_000_000_000_i64,
                "approval_ref":"appr-1","action":{"subject":"curl","more":1}}
        }))
        .unwrap();
        view.sessions.push(row);
        issuer.observe_executor(&mut view);
        assert_eq!(json!(view).to_string().matches("\"action\"").count(), 1);
        let stop = prepare(&issuer, &owner.record, "ws", executor_stop(400, now_ms())).unwrap();
        assert_eq!(stop.body["type"], "prepared");
        let attention = &stop.body["presentation"]["attention"];
        assert_eq!(attention["pending_approval"]["approval_ref"], "appr-1");
        assert!(
            attention["pending_approval"].get("action").is_none(),
            "{attention}"
        );
    }

    #[tokio::test]
    async fn remote_executor_requires_an_owner_browser_and_an_unmasked_node() {
        use super::super::authority::{GrantPreset, Permission};
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (mut issuer, _) = super::super::tests::transport_fixture(&oidc, &dir).await;
        let (owner, native, delegated) =
            super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        let node_scope = vec![Scope::Node {
            node: "fixture.node".into(),
        }];
        let machine = issuer
            .authority
            .mint_machine_with_permissions(
                &owner.record.principal,
                "probe",
                node_scope.clone(),
                None,
                3,
                Some(vec![Permission::Operate, Permission::LaunchUnsafe]),
            )
            .unwrap();
        let remote: RemoteExecutorConfig = serde_json::from_value(json!({
            "node":"fixture.node","observe":true,"commands":["dispatch","stop"],
            "actor":{"iss":"https://poll.fixture","sub":"poller"}
        }))
        .unwrap();
        Arc::get_mut(&mut issuer).unwrap().commands =
            Commands::configured(None).with_remotes(std::slice::from_ref(&remote));
        let mut view = attested_view();
        view.sessions.push(attested_executor_session());
        issuer.observe_executor(&mut view);
        let project = |record: &Record| {
            let mut projected = view.clone();
            super::super::transport::project_executor_view(&issuer, record, &mut projected);
            (projected.commands, projected.allow_unsafe_launch)
        };
        let prepare_both = |record: &Record, carrier: &str, id: u128| {
            let at = now_ms();
            [
                prepare(&issuer, record, carrier, executor_dispatch(id, at)),
                prepare(&issuer, record, carrier, executor_stop(id + 100, at)),
            ]
        };
        assert_eq!(
            project(&owner.record),
            (vec!["dispatch".into(), "stop".into()], true),
            "owner command projection"
        );
        let [dispatch, stop] = prepare_both(&owner.record, "ws", 300);
        let dispatch = dispatch.unwrap();
        assert_eq!(dispatch.body["type"], "prepared", "owner dispatch");
        assert_eq!(stop.unwrap().body["type"], "prepared", "owner stop");

        let request = dispatch.request.unwrap();
        {
            let state = issuer.authority.locked().unwrap();
            assert!(
                issuer
                    .remote_actor(&state, &owner.record.record_id, &request)
                    .is_some(),
                "unmasked owner actor control"
            );
        }
        issuer
            .authority
            .set_node_masked("fixture.node", true)
            .unwrap();
        {
            let state = issuer.authority.locked().unwrap();
            assert!(
                issuer
                    .remote_actor(&state, &owner.record.record_id, &request)
                    .is_none(),
                "masked node retained a remote actor"
            );
        }
        issuer
            .authority
            .set_node_masked("fixture.node", false)
            .unwrap();

        let assert_denied = |name: &str, record: &Record, carrier: &str, id: u128| {
            let refusal = if record.class == super::super::authority::Class::Viewer {
                Refusal::UNAUTHENTICATED
            } else {
                Refusal::NOT_FOUND
            };
            let [dispatch, stop] = prepare_both(record, carrier, id);
            assert_eq!(
                dispatch.err(),
                Some(refusal),
                "{name} was not denied remote dispatch"
            );
            assert_eq!(
                stop.err(),
                Some(refusal),
                "{name} was not denied remote stop"
            );
            assert_eq!(
                project(record),
                (Vec::new(), false),
                "{name} can see remote commands or launch permissions"
            );
        };
        assert_denied("native", &native.record, "http", 301);
        assert_denied("machine", &machine.record, "http", 302);
        assert_denied("delegated", &delegated.record, "http", 303);
        let mut viewer = owner.record.clone();
        viewer.class = super::super::authority::Class::Viewer;
        issuer
            .authority
            .edit_fixture_record(&viewer.record_id, |r| *r = viewer.clone());
        assert_denied("viewer", &viewer, "ws", 304);
        for (name, preset, permissions, id) in [
            (
                "granted-operator",
                Some(GrantPreset::Operator),
                GrantPreset::Operator.permissions(),
                305u128,
            ),
            (
                "granted-explicit",
                None,
                vec![Permission::Operate, Permission::LaunchUnsafe],
                306,
            ),
        ] {
            let mut record = owner.record.clone();
            record.grants = Grants::Granted {
                preset,
                permissions,
                scope: node_scope.clone(),
                grant_name: "probe".into(),
            };
            issuer
                .authority
                .edit_fixture_record(&record.record_id, |r| *r = record.clone());
            assert_denied(name, &record, "ws", id);
        }
    }

    #[tokio::test]
    async fn remote_approval_review_and_decision_require_the_owner_browser() {
        use super::super::authority::Permission;

        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (issuer, _) = super::super::tests::transport_fixture(&oidc, &dir).await;
        let (owner, native, delegated) =
            super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        let mut granted = owner.record.clone();
        granted.grants = Grants::Granted {
            preset: None,
            permissions: vec![Permission::Operate, Permission::Approve],
            scope: vec![Scope::Node {
                node: "fixture.node".into(),
            }],
            grant_name: "review-fixture".into(),
        };
        let remote: RemoteExecutorConfig = serde_json::from_value(json!({
            "node":"fixture.node","observe":true,"commands":["decide"],
            "actor":{"iss":"https://poll.fixture","sub":"poller"}
        }))
        .unwrap();
        let commands = Commands::configured(None).with_remotes(std::slice::from_ref(&remote));
        for target in [None, Some(("session-1", 2))] {
            assert!(commands.decide_allowed(&owner.record, "fixture.node", target));
            for record in [&granted, &native.record, &delegated.record] {
                assert!(!commands.decide_allowed(record, "fixture.node", target));
            }
        }
        let mut off = remote;
        off.commands.clear();
        let commands = Commands::configured(None).with_remotes(&[off]);
        assert!(!commands.decide_allowed(&owner.record, "fixture.node", None));
    }

    #[tokio::test]
    async fn gate_r3c_probe_decide_unset_with_other_commands_is_off() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (issuer, _) = super::super::tests::transport_fixture(&oidc, &dir).await;
        let (owner, _, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        let mk = |commands: serde_json::Value| -> RemoteExecutorConfig {
            serde_json::from_value(json!({
                "node":"fixture.node","observe":true,"commands":commands,
                "actor":{"iss":"https://poll.fixture","sub":"poller"}
            }))
            .unwrap()
        };
        let on =
            Commands::configured(None).with_remotes(&[mk(json!(["dispatch", "stop", "decide"]))]);
        let off = Commands::configured(None).with_remotes(&[mk(json!(["dispatch", "stop"]))]);
        let control = on.decide_allowed(&owner.record, "fixture.node", None);
        let unset = off.decide_allowed(&owner.record, "fixture.node", None);
        println!("GATE Q7 control_with_decide={control} decide_unset={unset}");
        assert!(control);
        assert!(!unset);
    }

    #[tokio::test]
    async fn gate_r3c_http_remote_decide_refuses_before_blocking() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (mut issuer, _) = super::super::tests::transport_fixture(&oidc, &dir).await;
        let (owner, _, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        let remote: RemoteExecutorConfig = serde_json::from_value(json!({
            "node":"fixture.node","observe":true,"commands":["decide"],
            "actor":{"iss":"https://poll.fixture","sub":"poller"}
        }))
        .unwrap();
        Arc::get_mut(&mut issuer).unwrap().commands =
            Commands::configured(None).with_remotes(&[remote]);
        let at = now_ms();
        let prepare = super::super::command_wire::decode(
            &serde_json::to_vec(&json!({
                "v":1,"type":"prepare","id":2,"verb":"decide","request_id":"0123456789abcdef0123456789abcdef",
                "requested_at":at,
                "target":{"node":"fixture.node","selector":{"kind":"execution","session_id":"session-1","generation":1}},
                "params":{"approval_ref":"approval-1","decision":"approve","tool_label":"execute","expires_at":at/1000+30}
            })).unwrap(),
            16,
            4096,
            super::super::command_wire::Carrier::WebSocket,
        ).unwrap();
        assert_eq!(
            issuer.command(&owner.record, "http", prepare).err(),
            Some(Refusal::FORBIDDEN)
        );
    }

    #[tokio::test]
    async fn launch_unsafe_requires_explicit_permission_and_an_allowed_node() {
        use super::super::authority::{GrantPreset, Permission};

        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (mut issuer, _) = super::super::tests::transport_fixture(&oidc, &dir).await;
        let (owner, native, delegated) =
            super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        let node_scope = vec![Scope::Node {
            node: "fixture.node".into(),
        }];
        let machine = issuer
            .authority
            .mint_machine_with_permissions(
                &owner.record.principal,
                "unsafe-probe",
                node_scope.clone(),
                None,
                3,
                Some(vec![Permission::Operate, Permission::LaunchUnsafe]),
            )
            .unwrap();
        Arc::get_mut(&mut issuer).unwrap().commands = Commands::configured(Some(ExecutorConfig {
            lifecycle_socket: dir.path().join("missing.sock"),
            node: "fixture.node".into(),
            observe: true,
            commands: vec!["dispatch".into()],
            poll_ms: 5_000,
            approval_socket: None,
            approval_credential_file: None,
        }));
        let mut view = attested_view();
        view.templates[0].profile_mode = "unsafe".into();
        let fixture = Arc::new(ExactCommandAuthorityFixture::default());
        Arc::get_mut(&mut issuer).unwrap().commands.fixture = Some(fixture.clone());
        issuer.observe_executor(&mut view);
        for (id, record, carrier) in [
            (90, &owner.record, "ws"),
            (91, &native.record, "http"),
            (92, &machine.record, "http"),
        ] {
            let mut projected = view.clone();
            super::super::transport::project_executor_view(&issuer, record, &mut projected);
            assert!(projected.allow_unsafe_launch);
            assert_eq!(
                prepare(&issuer, record, carrier, executor_dispatch(id, now_ms()))
                    .unwrap()
                    .body["type"],
                "prepared"
            );
        }
        let denied = prepare(
            &issuer,
            &delegated.record,
            "http",
            executor_dispatch(93, now_ms()),
        );
        assert!(matches!(denied, Err(Refusal::NOT_FOUND)));
        let mut viewer = owner.record.clone();
        viewer.class = super::super::authority::Class::Viewer;
        issuer
            .authority
            .edit_fixture_record(&viewer.record_id, |record| {
                *record = viewer.clone();
            });
        let denied = prepare(&issuer, &viewer, "ws", executor_dispatch(94, now_ms()));
        assert!(denied.is_err());

        let set_grant = |preset, permissions, scope| {
            let grants = Grants::Granted {
                preset,
                permissions,
                scope,
                grant_name: "fixture".into(),
            };
            issuer
                .authority
                .edit_fixture_record(&owner.record.record_id, |record| {
                    record.class = owner.record.class;
                    record.grants = grants.clone();
                });
            let mut record = owner.record.clone();
            record.grants = grants;
            record
        };
        for preset in [
            GrantPreset::Owner,
            GrantPreset::Operator,
            GrantPreset::Approver,
            GrantPreset::Viewer,
        ] {
            assert_eq!(
                preset.permissions().contains(&Permission::LaunchUnsafe),
                preset == GrantPreset::Owner
            );
        }
        let mut unknown = view.clone();
        unknown.templates[0].profile_mode = "full_access".into();
        issuer.observe_executor(&mut unknown);
        let operator = set_grant(
            Some(GrantPreset::Operator),
            GrantPreset::Operator.permissions(),
            node_scope.clone(),
        );
        let denied = prepare(&issuer, &operator, "ws", executor_dispatch(102, now_ms())).unwrap();
        assert_eq!(denied.body["code"], "launch_unsafe_required");
        issuer.observe_executor(&mut view);
        let mut projected = view.clone();
        super::super::transport::project_executor_view(&issuer, &operator, &mut projected);
        assert!(!projected.allow_unsafe_launch);
        let denied = prepare(&issuer, &operator, "ws", executor_dispatch(95, now_ms())).unwrap();
        assert_eq!(denied.body["code"], "launch_unsafe_required");
        {
            let state = issuer.authority.locked().unwrap();
            assert_eq!(state.conn.query_row(
                "SELECT outcome, code FROM audit WHERE action='command_prepare' AND request_id=?1 AND verb='dispatch'",
                [format!("{:032x}", 95)], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            ).unwrap(), ("refused".into(), "launch_unsafe_required".into()));
        }

        let explicit = vec![Permission::Operate, Permission::LaunchUnsafe];
        let outside = set_grant(
            None,
            explicit.clone(),
            vec![Scope::Node {
                node: "elsewhere".into(),
            }],
        );
        assert!(matches!(
            prepare(&issuer, &outside, "ws", executor_dispatch(96, now_ms())),
            Err(Refusal::NOT_FOUND)
        ));
        let alone = set_grant(None, vec![Permission::LaunchUnsafe], node_scope.clone());
        assert!(matches!(
            prepare(&issuer, &alone, "ws", executor_dispatch(97, now_ms())),
            Err(Refusal::NOT_FOUND)
        ));
        let allowed = set_grant(None, explicit, node_scope.clone());
        let prepared = prepare(&issuer, &allowed, "ws", executor_dispatch(98, now_ms())).unwrap();
        assert_eq!(prepared.body["type"], "prepared");

        let lost = set_grant(None, vec![Permission::Operate], node_scope.clone());
        assert!(matches!(
            commit(&issuer, &lost, "ws", &prepared),
            Err(Refusal::NOT_FOUND)
        ));
        assert!(store::reservation(
            &issuer.authority.locked().unwrap().conn,
            &lost.principal,
            prepared.body["request_id"].as_str().unwrap()
        )
        .unwrap()
        .is_none());
        let allowed = set_grant(
            None,
            vec![Permission::Operate, Permission::LaunchUnsafe],
            node_scope.clone(),
        );
        let prepared = prepare(&issuer, &allowed, "ws", executor_dispatch(100, now_ms())).unwrap();
        let entered = Arc::new(std::sync::Barrier::new(2));
        let release = Arc::new(std::sync::Barrier::new(2));
        *fixture.before_submit.lock().unwrap() = Some((entered.clone(), release.clone()));
        let commit_issuer = issuer.clone();
        let pending =
            tokio::task::spawn_blocking(move || commit(&commit_issuer, &allowed, "ws", &prepared));
        entered.wait();
        set_grant(None, vec![Permission::Operate], node_scope);
        release.wait();
        let receipt = pending.await.unwrap().unwrap();
        assert_eq!(receipt.body["outcome"], "refused");
        assert_eq!(receipt.body["code"], "denied");
        assert!(receipt.body.get("executor").is_none());

        issuer.observe_executor(&mut attested_view());
        assert_eq!(
            prepare(&issuer, &lost, "ws", executor_dispatch(99, now_ms()))
                .unwrap()
                .body["type"],
            "prepared"
        );
    }

    #[tokio::test]
    async fn lifecycle_prepare_binds_complete_template_and_refuses_drift_before_io() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (mut issuer, _) = super::super::tests::transport_fixture(&oidc, &dir).await;
        let (_, native, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        Arc::get_mut(&mut issuer).unwrap().commands = Commands::configured(Some(ExecutorConfig {
            lifecycle_socket: dir.path().join("missing.sock"),
            node: "fixture.node".into(),
            observe: true,
            commands: vec!["dispatch".into()],
            poll_ms: 5000,
            approval_socket: None,
            approval_credential_file: None,
        }));
        assert!(issuer.commands.advertises_to(&native.record));
        issuer.observe_executor(&mut attested_view());
        let approved = prepare(
            &issuer,
            &native.record,
            "http",
            executor_dispatch(1, now_ms()),
        )
        .unwrap();
        assert_eq!(
            approved.body["presentation"]["template"]["repo_identity"],
            "approved-repo"
        );
        assert_eq!(
            approved.body["presentation"]["params"][0]["value"],
            "Review <b>this</b>\u{202e}"
        );
        let mut changed = attested_view();
        changed.templates[0].repo_identity = "changed-repo".into();
        issuer.observe_executor(&mut changed);
        let denied = commit(&issuer, &native.record, "http", &approved).unwrap();
        assert_eq!(denied.body["outcome"], "refused");
        assert_eq!(denied.body["code"], "target_changed");
        assert!(denied.body.get("executor").is_none());
        issuer.observe_executor(&mut attested_view());
        let approved = prepare(
            &issuer,
            &native.record,
            "http",
            executor_dispatch(2, now_ms()),
        )
        .unwrap();
        let mut changed = attested_view();
        changed.templates[0].backend = Some(super::super::executor_wire::ExecutorBackend::Tmux);
        issuer.observe_executor(&mut changed);
        let denied = commit(&issuer, &native.record, "http", &approved).unwrap();
        assert_eq!(denied.body["code"], "target_changed");
        assert!(denied.body.get("executor").is_none());
        issuer.observe_executor(&mut attested_view());
        let approved = prepare(
            &issuer,
            &native.record,
            "http",
            executor_dispatch(3, now_ms()),
        )
        .unwrap();
        let mut changed = attested_view();
        changed.templates[0].profile_mode = "unsafe".into();
        issuer.observe_executor(&mut changed);
        let denied = commit(&issuer, &native.record, "http", &approved).unwrap();
        assert_eq!(denied.body["code"], "target_changed");
        assert!(denied.body.get("executor").is_none());
        let mut unknown = attested_view();
        unknown.templates[0].profile_mode = "full_access".into();
        issuer.observe_executor(&mut unknown);
        let prepared = prepare(
            &issuer,
            &native.record,
            "http",
            executor_dispatch(4, now_ms()),
        )
        .unwrap();
        assert_eq!(prepared.body["type"], "prepared");
    }

    #[tokio::test]
    async fn lifecycle_failed_launch_and_stale_prepare_do_not_submit() {
        use std::os::unix::fs::PermissionsExt;
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (mut issuer, _) = super::super::tests::transport_fixture(&oidc, &dir).await;
        let (_, native, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        let socket = dir.path().canonicalize().unwrap().join("executor.sock");
        let _listener = tokio::net::UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        Arc::get_mut(&mut issuer).unwrap().commands = Commands::configured(Some(ExecutorConfig {
            lifecycle_socket: socket,
            node: "fixture.node".into(),
            observe: true,
            commands: vec!["dispatch".into(), "stop".into()],
            poll_ms: 5000,
            approval_socket: None,
            approval_credential_file: None,
        }));
        let mut view = attested_view();
        view.sessions.push(serde_json::from_value(json!({
            "session_id":"failed","generation":1,"team_id":"team-a","harness":"codex",
            "repo_identity":"approved-repo","base_revision":"a".repeat(40),"state":"unknown",
            "attention":{"state":"unknown","stop_reason":null,"not_supported":[],"refused_permissions":0},
            "ready":false,"address":null,"observed_at":now_ms(),"pre_launch_failure":"invalid_configuration"
        })).unwrap());
        issuer.observe_executor(&mut view);
        let stop = json!({
            "v":1,"type":"prepare","verb":"stop","request_id":format!("{:032x}",2),"requested_at":now_ms(),
            "target":{"node":"fixture.node","selector":{"kind":"execution","session_id":"failed","generation":1}},
            "params":{}
        });
        let CommandRequest::Prepare { request: stop, .. } = super::super::command_wire::decode(
            &serde_json::to_vec(&stop).unwrap(),
            16,
            4096,
            super::super::command_wire::Carrier::Http,
        )
        .unwrap() else {
            panic!("expected stop")
        };
        assert_eq!(
            prepare(&issuer, &native.record, "http", stop).err(),
            Some(Refusal::NOT_FOUND),
            "server prepared Stop for a pre-launch failure"
        );

        view.observed_at = now_ms() - 50_000;
        issuer.observe_executor(&mut view);
        let dispatch = executor_dispatch(1, now_ms());
        assert_eq!(
            prepare(&issuer, &native.record, "http", dispatch.clone()).err(),
            Some(Refusal::UNAVAILABLE)
        );
        assert_eq!(super::super::tests::command_rows_for_test(&issuer), (0, 0));
        view.observed_at = now_ms();
        issuer.observe_executor(&mut view);
        let retry = prepare(&issuer, &native.record, "http", dispatch).unwrap();
        assert_eq!(retry.body["type"], "prepared");
    }

    #[tokio::test]
    async fn lifecycle_submission_keeps_one_socket_call_across_recovery_and_replay() {
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::{AsyncBufReadExt, BufReader};

        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (mut issuer, _) = super::super::tests::transport_fixture(&oidc, &dir).await;
        let (_, native, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        let socket = dir.path().canonicalize().unwrap().join("executor.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        Arc::get_mut(&mut issuer).unwrap().commands = Commands::configured(Some(ExecutorConfig {
            lifecycle_socket: socket,
            node: "fixture.node".into(),
            observe: true,
            commands: vec!["dispatch".into()],
            poll_ms: 5000,
            approval_socket: None,
            approval_credential_file: None,
        }));
        issuer.observe_executor(&mut attested_view());
        let approved = prepare(
            &issuer,
            &native.record,
            "http",
            executor_dispatch(1, now_ms()),
        )
        .unwrap();
        let submitted = commit(&issuer, &native.record, "http", &approved).unwrap();
        let (stream, _) =
            tokio::time::timeout(std::time::Duration::from_secs(3), listener.accept())
                .await
                .unwrap()
                .unwrap();
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            stream.read_line(&mut line),
        )
        .await
        .unwrap()
        .unwrap();
        let call: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(call["request"]["verb"], "dispatch");
        assert_eq!(
            call["request"]["request_id"],
            executor_request_id(&native.record.principal, &format!("{:032x}", 1))
        );
        assert_eq!(
            call["request"]["args"]["requested"]["template_identity"],
            "b".repeat(64)
        );
        issuer.recover_commands().unwrap();
        issuer.resume_admitted_refreshes();
        drop(stream);
        let replay = commit(&issuer, &native.record, "http", &approved).unwrap();
        assert_eq!(replay.body["receipt_id"], submitted.body["receipt_id"]);
        assert_eq!(replay.body["outcome"], "effect_unknown");
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), listener.accept())
                .await
                .is_err()
        );
    }

    fn mock_admitted_dispatch_reply(exec_req_id: &str, submission: &str) -> String {
        serde_json::json!({
            "status": "ok",
            "result": {
                "request_id": exec_req_id,
                "replayed": submission != "not_attempted",
                "historical": submission != "not_attempted",
                "receipt": {
                    "request_id": exec_req_id,
                    "target": {"kind": "team", "team_id": "team-a"},
                    "authorization": {"state": "allowed", "policy_revision": "rev-1"},
                    "admission": {"state": "durable", "admission_id": "adm-1", "generation": 1},
                    "submission": submission,
                    "observed_effect": {"state": "not_observed"}
                },
                "dispatch": {
                    "session_id": "session-1",
                    "resolved": {
                        "harness": "codex",
                        "model": {"provider": "openai", "name": "gpt-5"},
                        "environment": {},
                        "profile": {},
                        "qualification": {},
                        "workspace": {},
                        "required_capabilities": [],
                        "budget": {}
                    }
                }
            }
        })
        .to_string()
    }

    #[tokio::test]
    async fn admitted_executor_action_refreshes_by_same_id_to_not_written_and_never_replays() {
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (mut issuer, _) = super::super::tests::transport_fixture(&oidc, &dir).await;
        let (_, native, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        let socket = dir.path().canonicalize().unwrap().join("executor.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        let commands = Commands::configured(Some(ExecutorConfig {
            lifecycle_socket: socket.clone(),
            node: "fixture.node".into(),
            observe: true,
            commands: vec!["dispatch".into()],
            poll_ms: 5000,
            approval_socket: None,
            approval_credential_file: None,
        }));
        *commands.executor_refresh_timing.lock().unwrap() = Some((
            std::time::Duration::from_millis(5),
            std::time::Duration::from_millis(10),
            std::time::Duration::from_secs(5),
        ));
        Arc::get_mut(&mut issuer).unwrap().commands = commands;
        issuer.observe_executor(&mut attested_view());
        let req_id = format!("{:032x}", 101);
        let exec_req_id = executor_request_id(&native.record.principal, &req_id);
        let seen_verbs = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
        let seen_clone = Arc::clone(&seen_verbs);
        drop(listener);
        let _ = std::fs::remove_file(&socket);
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        let exec_id_clone = exec_req_id.clone();
        let server = tokio::spawn(async move {
            for idx in 0..2 {
                let (stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let call: Value = serde_json::from_str(&line).unwrap();
                let verb = call["request"]["verb"].as_str().unwrap().to_owned();
                let rid = call["request"]["request_id"].as_str().unwrap().to_owned();
                seen_clone.lock().unwrap().push((verb, rid));
                let reply = if idx == 0 {
                    mock_admitted_dispatch_reply(&exec_id_clone, "not_attempted")
                } else {
                    mock_admitted_dispatch_reply(&exec_id_clone, "not_written")
                };
                let mut stream = reader.into_inner();
                stream.write_all(reply.as_bytes()).await.unwrap();
                stream.write_all(b"\n").await.unwrap();
                crate::test_socket::shutdown_async_quietly(&mut stream).await;
            }
        });
        let approved = prepare(
            &issuer,
            &native.record,
            "http",
            executor_dispatch(101, now_ms()),
        )
        .unwrap();
        let _submitted = commit(&issuer, &native.record, "http", &approved).unwrap();
        server.await.unwrap();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            let current = lookup(&issuer, &native.record, "http", &req_id).unwrap();
            if current.body["executor"]["receipt"]["submission"] == "not_written" {
                assert_eq!(current.body["outcome"], "admitted");
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "expected not_written, got {}",
                current.body
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let verbs = seen_verbs.lock().unwrap();
        assert_eq!(
            *verbs,
            vec![
                ("dispatch".into(), exec_req_id.clone()),
                ("lookup".into(), exec_req_id),
            ]
        );
    }

    #[tokio::test]
    async fn admitted_executor_refresh_stays_pending_when_unreachable_then_resolves_after_reconnect(
    ) {
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (mut issuer, _) = super::super::tests::transport_fixture(&oidc, &dir).await;
        let (_, native, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        let socket = dir.path().canonicalize().unwrap().join("executor.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        let commands = Commands::configured(Some(ExecutorConfig {
            lifecycle_socket: socket.clone(),
            node: "fixture.node".into(),
            observe: true,
            commands: vec!["dispatch".into()],
            poll_ms: 5000,
            approval_socket: None,
            approval_credential_file: None,
        }));
        *commands.executor_refresh_timing.lock().unwrap() = Some((
            std::time::Duration::from_millis(10),
            std::time::Duration::from_millis(20),
            std::time::Duration::from_secs(5),
        ));
        Arc::get_mut(&mut issuer).unwrap().commands = commands;
        issuer.observe_executor(&mut attested_view());
        let req_id = format!("{:032x}", 102);
        let exec_req_id = executor_request_id(&native.record.principal, &req_id);
        let approved = prepare(
            &issuer,
            &native.record,
            "http",
            executor_dispatch(102, now_ms()),
        )
        .unwrap();
        let _submitted = commit(&issuer, &native.record, "http", &approved).unwrap();
        {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let mut stream = reader.into_inner();
            stream
                .write_all(mock_admitted_dispatch_reply(&exec_req_id, "not_attempted").as_bytes())
                .await
                .unwrap();
            stream.write_all(b"\n").await.unwrap();
            crate::test_socket::shutdown_async_quietly(&mut stream).await;
        }
        drop(listener);
        std::fs::remove_file(&socket).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        let while_down = lookup(&issuer, &native.record, "http", &req_id).unwrap();
        assert_eq!(while_down.body["outcome"], "admitted");
        assert_eq!(
            while_down.body["executor"]["receipt"]["submission"],
            "not_attempted"
        );
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let call: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(call["request"]["verb"], "lookup");
        let mut stream = reader.into_inner();
        stream
            .write_all(mock_admitted_dispatch_reply(&exec_req_id, "not_written").as_bytes())
            .await
            .unwrap();
        stream.write_all(b"\n").await.unwrap();
        crate::test_socket::shutdown_async_quietly(&mut stream).await;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            let settled = lookup(&issuer, &native.record, "http", &req_id).unwrap();
            if settled.body["executor"]["receipt"]["submission"] == "not_written" {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn admitted_executor_refresh_rearms_after_restart_and_marks_unknown_at_deadline() {
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (mut issuer, _) = super::super::tests::transport_fixture(&oidc, &dir).await;
        let (_, native, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        let socket = dir.path().canonicalize().unwrap().join("executor.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        let commands = Commands::configured(Some(ExecutorConfig {
            lifecycle_socket: socket.clone(),
            node: "fixture.node".into(),
            observe: true,
            commands: vec!["dispatch".into()],
            poll_ms: 5000,
            approval_socket: None,
            approval_credential_file: None,
        }));
        *commands.executor_refresh_timing.lock().unwrap() = Some((
            std::time::Duration::from_millis(5),
            std::time::Duration::from_millis(10),
            std::time::Duration::from_millis(40),
        ));
        Arc::get_mut(&mut issuer).unwrap().commands = commands;
        issuer.observe_executor(&mut attested_view());
        let req_id = format!("{:032x}", 103);
        let exec_req_id = executor_request_id(&native.record.principal, &req_id);
        let approved = prepare(
            &issuer,
            &native.record,
            "http",
            executor_dispatch(103, now_ms()),
        )
        .unwrap();
        let _submitted = commit(&issuer, &native.record, "http", &approved).unwrap();
        {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let mut stream = reader.into_inner();
            stream
                .write_all(mock_admitted_dispatch_reply(&exec_req_id, "not_attempted").as_bytes())
                .await
                .unwrap();
            stream.write_all(b"\n").await.unwrap();
            crate::test_socket::shutdown_async_quietly(&mut stream).await;
        }
        // Wait for deadline expiry -> "unknown", then simulate restart by resetting to not_attempted
        // and calling recover_commands(), and verify re-arming + eventual explicit Lookup settlement.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            let current = lookup(&issuer, &native.record, "http", &req_id).unwrap();
            if current.body["executor"]["receipt"]["submission"] == "unknown" {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        {
            let state = issuer.authority.locked().unwrap();
            let receipt_id: String = state
                .conn
                .query_row(
                    "SELECT receipt_id FROM command_reservations WHERE request_id = ?1",
                    [&req_id],
                    |r| r.get(0),
                )
                .unwrap();
            let reset_body = json!({
                "request_id": exec_req_id,
                "receipt": serde_json::from_str::<Value>(&mock_admitted_dispatch_reply(&exec_req_id, "not_attempted")).unwrap()["result"]["receipt"],
            });
            store::update_executor_receipt(
                &state.conn,
                &receipt_id,
                &reset_body.to_string(),
                now_ms(),
            )
            .unwrap();
        }
        drop(listener);
        let _ = std::fs::remove_file(&socket);
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        let exec_id_clone = exec_req_id.clone();
        let responder = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let call: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(call["request"]["verb"], "lookup");
            let mut stream = reader.into_inner();
            stream
                .write_all(mock_admitted_dispatch_reply(&exec_id_clone, "not_written").as_bytes())
                .await
                .unwrap();
            stream.write_all(b"\n").await.unwrap();
            crate::test_socket::shutdown_async_quietly(&mut stream).await;
        });
        issuer.recover_commands().unwrap();
        issuer.resume_admitted_refreshes();
        responder.await.unwrap();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            let current = lookup(&issuer, &native.record, "http", &req_id).unwrap();
            if current.body["executor"]["receipt"]["submission"] == "not_written" {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    fn fail_commit_audit(issuer: &Issuer) {
        issuer
            .authority
            .locked()
            .unwrap()
            .conn
            .execute_batch(
                "CREATE TEMP TRIGGER fail_commit_audit BEFORE INSERT ON audit
             WHEN NEW.action = 'command_commit'
             BEGIN SELECT RAISE(ABORT, 'injected commit audit failure'); END;",
            )
            .unwrap();
    }

    fn restore_commit_audit(issuer: &Issuer) {
        issuer
            .authority
            .locked()
            .unwrap()
            .conn
            .execute_batch("DROP TRIGGER fail_commit_audit")
            .unwrap();
    }

    #[tokio::test]
    async fn send_reservation_rolls_back_on_audit_fault_and_recovers_interrupted_handoff() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (issuer, fixture, double) =
            super::super::tests::command_double_transport_fixture(&oidc, &dir).await;
        let (_, native, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        fixture.bind(target());
        let record = &native.record;
        let approved = prepare(&issuer, record, "http", request(1, now_ms(), "fixture")).unwrap();
        let id = approved.body["request_id"].as_str().unwrap();

        fail_commit_audit(&issuer);
        assert_eq!(
            commit(&issuer, record, "http", &approved).err(),
            Some(Refusal::UNAVAILABLE)
        );
        assert_eq!(
            lookup(&issuer, record, "http", id).err(),
            Some(Refusal::NOT_FOUND)
        );
        assert!(double.requests.lock().unwrap().is_empty());
        restore_commit_audit(&issuer);

        {
            let state = issuer.authority.locked().unwrap();
            state.conn.execute_batch(
                "CREATE TEMP TRIGGER fail_handoff BEFORE UPDATE OF state ON command_reservations
                 WHEN NEW.state = 'submitting'
                 BEGIN SELECT RAISE(ABORT, 'injected handoff failure'); END;",
            ).unwrap();
        }
        let pending = commit(&issuer, record, "http", &approved).unwrap();
        assert_eq!(pending.body["request_id"], id);
        assert_eq!(pending.body["code"], "pending");
        let recovered = lookup(&issuer, record, "http", id).unwrap();
        assert_eq!(recovered.body["receipt_id"], pending.body["receipt_id"]);
        assert_eq!(recovered.body["code"], "outcome_unknown");
        let replay = commit(&issuer, record, "http", &approved).unwrap();
        assert_eq!(replay.body["receipt_id"], pending.body["receipt_id"]);
        assert_eq!(replay.body["code"], "outcome_unknown");
        assert!(double.requests.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn lifecycle_real_reply_shapes_settle_and_persist_dispatch_and_stop_receipts() {
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let mut config = super::super::tests::config(&oidc.issuer());
        config.grants = serde_json::from_value(json!([{
            "name":"launch-test-approver", "match":{"subject":{"iss":oidc.issuer(),"sub":"launch-test-limited"}},
            "preset":"approver", "scope":[{"kind":"node","node":"fixture.node"}], "expires_at":"never"
        }]))
        .unwrap();
        let mut issuer = super::super::tests::issuer_with_config(&oidc, &dir, false, config).await;
        let (browser, native, _) =
            super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        let limited = issuer
            .authority
            .login_with_grants(
                &crate::enroll_ca::VerifiedClaims {
                    provider: oidc.issuer(),
                    iss: oidc.issuer(),
                    sub: "launch-test-limited".into(),
                    email: None,
                    email_verified: false,
                    hd: None,
                    groups: vec![],
                    display_name: None,
                    preferred_username: None,
                },
                &oidc.issuer(),
                None,
                None,
                &[],
                None,
            )
            .unwrap();
        assert_ne!(browser.record.principal, limited.record.principal);
        let socket = dir.path().canonicalize().unwrap().join("executor.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        Arc::get_mut(&mut issuer).unwrap().commands = Commands::configured(Some(ExecutorConfig {
            lifecycle_socket: socket,
            node: "fixture.node".into(),
            observe: true,
            commands: vec!["dispatch".into(), "stop".into()],
            poll_ms: 5000,
            approval_socket: None,
            approval_credential_file: None,
        }));
        let mut view = attested_view();
        view.templates[0].backend = Some(super::super::executor_wire::ExecutorBackend::Tmux);
        view.sessions.push(attested_executor_session());
        issuer.observe_executor(&mut view);
        let declared = executor_dispatch(3, now_ms());
        assert!(matches!(
            prepare(
                &issuer,
                &limited.record,
                "ws",
                executor_dispatch(3, now_ms())
            ),
            Err(Refusal::NOT_FOUND | Refusal::FORBIDDEN)
        ));
        let stop = executor_stop(2, now_ms());
        for (request, vector, outcome, record, carrier) in [
            (
                executor_dispatch(1, now_ms()),
                include_bytes!(
                    "../../tests/vectors/executor-lifecycle/v1/dispatch_admitted_reply.json"
                )
                .as_slice(),
                "admitted",
                &native.record,
                "http",
            ),
            (
                declared,
                include_bytes!(
                    "../../tests/vectors/executor-lifecycle/v1/dispatch_admitted_reply.json"
                )
                .as_slice(),
                "admitted",
                &browser.record,
                "ws",
            ),
            (
                stop,
                include_bytes!(
                    "../../tests/vectors/executor-lifecycle/v1/stop_stale_generation_reply.json"
                )
                .as_slice(),
                "refused",
                &native.record,
                "http",
            ),
        ] {
            let expected_verb = request.verb_str();
            let approved = prepare(&issuer, record, carrier, request).unwrap();
            if expected_verb == "stop" {
                assert_eq!(
                    approved.body["presentation"]["params"][0]["value"],
                    "graceful"
                );
            } else {
                assert_eq!(approved.body["presentation"]["template"]["backend"], "tmux");
            }
            if expected_verb == "dispatch" {
                fail_commit_audit(&issuer);
                let id = approved.body["request_id"].as_str().unwrap();
                assert_eq!(
                    commit(&issuer, record, carrier, &approved).err(),
                    Some(Refusal::UNAVAILABLE)
                );
                assert_eq!(
                    lookup(&issuer, record, carrier, id).err(),
                    Some(Refusal::NOT_FOUND)
                );
                assert!(tokio::time::timeout(
                    std::time::Duration::from_millis(100),
                    listener.accept()
                )
                .await
                .is_err());
                restore_commit_audit(&issuer);
            }
            let pending = commit(&issuer, record, carrier, &approved).unwrap();
            let (stream, _) =
                tokio::time::timeout(std::time::Duration::from_secs(3), listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
            let mut stream = BufReader::new(stream);
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            let call: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(call["request"]["verb"], expected_verb);
            if expected_verb == "stop" {
                assert_eq!(call["request"]["args"], json!({"mode":"graceful"}));
            } else {
                assert_eq!(
                    call["request"]["args"]["requested"]["template_identity"],
                    "b".repeat(64)
                );
            }
            let id = &call["request"]["request_id"];
            let mut response: Value = serde_json::from_slice(vector).unwrap();
            response["result"]["request_id"] = id.clone();
            response["result"]["receipt"]["request_id"] = id.clone();
            response["result"]["receipt"]["target"] = call["request"]["target"].clone();
            let mut bytes = serde_json::to_vec(&response).unwrap();
            bytes.push(b'\n');
            stream.get_mut().write_all(&bytes).await.unwrap();
            let receipt = issuer
                .await_executor_receipt(record, pending)
                .await
                .unwrap();
            assert_eq!(receipt.body["outcome"], outcome);
            assert_eq!(receipt.body["executor"]["request_id"], *id);
            let audit_id: String = issuer.authority.locked().unwrap().conn.query_row(
                "SELECT executor_request_id FROM audit WHERE action='command_commit' ORDER BY sequence DESC LIMIT 1",
                [], |row| row.get(0)
            ).unwrap();
            assert_eq!(id.as_str(), Some(audit_id.as_str()));
            if expected_verb == "stop" {
                assert_eq!(receipt.body["code"], "target_changed");
            } else {
                assert!(
                    receipt.body["executor"]["session_id"].is_string(),
                    "{:?}",
                    receipt.body
                );
                assert_eq!(
                    receipt.body["executor"]["receipt"]["admission"]["state"],
                    "durable"
                );
            }
            let replay = commit(&issuer, record, carrier, &approved).unwrap();
            assert_eq!(receipt.body["executor"], replay.body["executor"]);
            assert_eq!(receipt.body["receipt_id"], replay.body["receipt_id"]);
            let recovered = lookup(
                &issuer,
                record,
                carrier,
                approved.body["request_id"].as_str().unwrap(),
            )
            .unwrap();
            assert_eq!(receipt.body["receipt_id"], recovered.body["receipt_id"]);
            assert!(
                no_connection(&listener).await,
                "same request submitted a second command"
            );
        }
    }

    fn executor_interrupt(id: u128, generation: u64, turn: &str) -> PreparedRequest {
        let wire = json!({
            "v":1,"type":"prepare","verb":"interrupt","request_id":format!("{id:032x}"),
            "requested_at":now_ms(),"params":{},
            "target":{"node":"fixture.node","selector":{
                "kind":"turn","session_id":"session-1","generation":generation,"turn_id":turn}}
        });
        let CommandRequest::Prepare { request, .. } = super::super::command_wire::decode(
            &serde_json::to_vec(&wire).unwrap(),
            16,
            4096,
            super::super::command_wire::Carrier::Http,
        )
        .unwrap() else {
            panic!("expected interrupt")
        };
        request
    }

    /// An issuer whose local executor node lists `commands`, its socket's listener, and a way to
    /// publish one session row (generation, turn, backend) as the node's fresh scope.
    async fn interrupt_issuer(
        oidc: &Fixture,
        dir: &tempfile::TempDir,
        commands: &[&str],
    ) -> (Arc<Issuer>, tokio::net::UnixListener) {
        use std::os::unix::fs::PermissionsExt;
        let (mut issuer, _) = super::super::tests::transport_fixture(oidc, dir).await;
        let socket = dir.path().canonicalize().unwrap().join("executor.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        Arc::get_mut(&mut issuer).unwrap().commands = Commands::configured(Some(ExecutorConfig {
            lifecycle_socket: socket,
            node: "fixture.node".into(),
            observe: true,
            commands: commands.iter().map(|verb| (*verb).to_owned()).collect(),
            poll_ms: 5000,
            approval_socket: None,
            approval_credential_file: None,
        }));
        (issuer, listener)
    }

    fn observe_turn(issuer: &Issuer, generation: u64, turn: &str, backend: Option<&str>) {
        let mut row = json!({
            "session_id":"session-1","generation":generation,"turn_id":turn,"team_id":"team-a",
            "harness":"codex","repo_identity":"approved-repo","base_revision":"a".repeat(40),
            "state":"working","attention":{"state":"working","stop_reason":null,"not_supported":[],"refused_permissions":0},
            "ready":true,"address":"worker@fixture.node","observed_at":now_ms()
        });
        if let Some(backend) = backend {
            row["backend"] = json!(backend);
        }
        let mut view = attested_view();
        view.sessions.push(serde_json::from_value(row).unwrap());
        issuer.observe_executor(&mut view);
    }

    async fn no_connection(listener: &tokio::net::UnixListener) -> bool {
        tokio::time::timeout(std::time::Duration::from_millis(100), listener.accept())
            .await
            .is_err()
    }

    // A4 and A5: interrupt binds the shown generation and turn at prepare and again at commit,
    // never offers a terminal-backed row, and writes one call carrying the turn and the
    // executor request ID derived from the principal and request ID.
    #[tokio::test]
    async fn lc_interrupt_binds_the_shown_turn_and_submits_once() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (issuer, listener) = interrupt_issuer(&oidc, &dir, &["interrupt"]).await;
        let (_, native, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        observe_turn(&issuer, 1, "turn-2", Some("tmux"));
        assert_eq!(
            prepare(
                &issuer,
                &native.record,
                "http",
                executor_interrupt(1, 1, "turn-2")
            )
            .err(),
            Some(Refusal::NOT_FOUND),
            "a terminal-backed session was offered an interrupt"
        );
        for (id, generation, turn) in [(2, 1, "turn-3"), (3, 2, "turn-2")] {
            observe_turn(&issuer, 1, "turn-2", None);
            let approved = prepare(
                &issuer,
                &native.record,
                "http",
                executor_interrupt(id, 1, "turn-2"),
            )
            .unwrap();
            assert_eq!(
                approved.body["presentation"]["selector"],
                json!({"kind":"turn","session_id":"session-1","generation":1,"turn_id":"turn-2"})
            );
            observe_turn(&issuer, generation, turn, None);
            let moved = commit(&issuer, &native.record, "http", &approved).unwrap();
            assert_eq!(moved.body["code"], "target_changed", "{}", moved.body);
        }
        assert!(
            no_connection(&listener).await,
            "a moved target reached the executor"
        );

        observe_turn(&issuer, 1, "turn-2", None);
        let approved = prepare(
            &issuer,
            &native.record,
            "http",
            executor_interrupt(4, 1, "turn-2"),
        )
        .unwrap();
        let pending = commit(&issuer, &native.record, "http", &approved).unwrap();
        let (stream, _) =
            tokio::time::timeout(std::time::Duration::from_secs(3), listener.accept())
                .await
                .unwrap()
                .unwrap();
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        let call: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(call["request"]["verb"], "interrupt");
        assert_eq!(call["request"]["args"], json!({}));
        assert_eq!(
            call["request"]["target"],
            json!({"kind":"turn","session_id":"session-1","generation":1,"turn_id":"turn-2"})
        );
        let id = executor_request_id(&native.record.principal, &format!("{:032x}", 4));
        assert_eq!(call["request"]["request_id"], id);
        let vector =
            include_str!("../../tests/vectors/executor-lifecycle/v1/interrupt_admitted_reply.json");
        let reply = vector.replace("\"vec-interrupt-ok\"", &format!("\"{id}\""));
        assert_ne!(reply, vector);
        stream.get_mut().write_all(reply.as_bytes()).await.unwrap();
        let receipt = issuer
            .await_executor_receipt(&native.record, pending)
            .await
            .unwrap();
        assert_eq!(receipt.body["outcome"], "admitted", "{}", receipt.body);
        assert_eq!(receipt.body["executor"]["request_id"], id);
        let replay = commit(&issuer, &native.record, "http", &approved).unwrap();
        assert_eq!(replay.body["executor"], receipt.body["executor"]);
        assert!(
            no_connection(&listener).await,
            "a repeated commit resubmitted"
        );
    }

    // A7: interrupt is exactly as narrow as stop: refused before any executor I/O for viewers,
    // community observers, delegated records, a machine record without `operate`, a node whose
    // commands lack it, and a record revoked between prepare and commit.
    #[tokio::test]
    async fn lc_interrupt_entitlement_is_checked_before_io() {
        use super::super::authority::Permission;
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let (stop_only, _stop_listener) = interrupt_issuer(&oidc, &other, &["stop"]).await;
        let (owner, _, _) =
            super::super::tests::transport_owner_records(&stop_only, &oidc.issuer());
        observe_turn(&stop_only, 1, "turn-2", None);
        assert_eq!(
            prepare(
                &stop_only,
                &owner.record,
                "ws",
                executor_interrupt(9, 1, "turn-2")
            )
            .err(),
            Some(Refusal::NOT_FOUND),
            "a node whose commands lack interrupt prepared one"
        );

        let (issuer, listener) = interrupt_issuer(&oidc, &dir, &["interrupt"]).await;
        let (owner, native, delegated) =
            super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        observe_turn(&issuer, 1, "turn-2", None);
        let node_scope = vec![Scope::Node {
            node: "fixture.node".into(),
        }];
        let machine = |name: &str, permissions: Vec<Permission>| {
            issuer
                .authority
                .mint_machine_with_permissions(
                    &owner.record.principal,
                    name,
                    node_scope.clone(),
                    None,
                    3,
                    Some(permissions),
                )
                .unwrap()
                .record
        };
        let operator = machine("interrupt-operate", vec![Permission::Operate]);
        assert_eq!(
            prepare(
                &issuer,
                &operator,
                "http",
                executor_interrupt(10, 1, "turn-2")
            )
            .unwrap()
            .body["type"],
            "prepared",
            "a machine record with operate on the node is entitled, as for stop"
        );
        let observer = machine("interrupt-observe", vec![Permission::ExecutorObserve]);
        assert!(prepare(
            &issuer,
            &observer,
            "http",
            executor_interrupt(11, 1, "turn-2")
        )
        .is_err());
        assert!(prepare(
            &issuer,
            &delegated.record,
            "http",
            executor_interrupt(12, 1, "turn-2")
        )
        .is_err());
        for (id, class) in [
            (13, super::super::authority::Class::Viewer),
            (14, super::super::authority::Class::Community),
        ] {
            let mut record = owner.record.clone();
            record.class = class;
            issuer
                .authority
                .edit_fixture_record(&record.record_id, |stored| *stored = record.clone());
            assert!(
                prepare(&issuer, &record, "ws", executor_interrupt(id, 1, "turn-2")).is_err(),
                "{class:?} prepared an interrupt"
            );
        }
        issuer
            .authority
            .edit_fixture_record(&owner.record.record_id, |stored| {
                *stored = owner.record.clone()
            });
        let approved = prepare(
            &issuer,
            &native.record,
            "http",
            executor_interrupt(15, 1, "turn-2"),
        )
        .unwrap();
        issuer.authority.revoke(&native.record.record_id).unwrap();
        assert!(
            commit(&issuer, &native.record, "http", &approved)
                .map(|reply| reply.body["outcome"] != "admitted")
                .unwrap_or(true),
            "a revoked record committed an interrupt"
        );
        assert!(
            no_connection(&listener).await,
            "a refused interrupt reached the executor"
        );
    }

    const CHOICE: &str = "cccccccccccccccccccccccccccccccc";

    fn executor_choose(
        id: u128,
        generation: u64,
        turn: &str,
        choice: &str,
        answers: Value,
    ) -> PreparedRequest {
        executor_choose_at(id, now_ms(), generation, turn, choice, answers)
    }

    fn executor_choose_at(
        id: u128,
        at: i64,
        generation: u64,
        turn: &str,
        choice: &str,
        answers: Value,
    ) -> PreparedRequest {
        let wire = json!({
            "v":1,"type":"prepare","verb":"choose","request_id":format!("{id:032x}"),
            "requested_at":at,"params":{"choice_id":choice,"answers":answers},
            "target":{"node":"fixture.node","selector":{
                "kind":"turn","session_id":"session-1","generation":generation,"turn_id":turn}}
        });
        let CommandRequest::Prepare { request, .. } = super::super::command_wire::decode(
            &serde_json::to_vec(&wire).unwrap(),
            16,
            8192,
            super::super::command_wire::Carrier::Http,
        )
        .unwrap() else {
            panic!("expected choose")
        };
        request
    }

    /// The executor's own list with one parked choice, decoded by the poller as the collector
    /// decodes it, made fresh (expiring in ten minutes) and edited, then observed.
    fn observe_choice(
        issuer: &Issuer,
        edit: impl FnOnce(&mut super::super::executor_wire::ExecutorSessionRow),
    ) {
        use super::super::executor_wire::{ControlReply, ExecutorPoller, WireReply};
        let reply: ControlReply = serde_json::from_str(include_str!(
            "../../tests/vectors/executor-lifecycle/v1/list_reply_pending_choice.json"
        ))
        .unwrap();
        let mut poller = ExecutorPoller::new("fixture.node".into(), "/run/x.sock".into());
        let mut view = poller.view(
            "vec-list-pending-choice",
            Ok(WireReply::Ok { result: reply }),
            now_ms(),
        );
        assert_eq!(view.available, ExecutorAvailability::Ok);
        view.observed_at = now_ms();
        let row = &mut view.sessions[0];
        let pending = row
            .pending_choice
            .as_mut()
            .expect("the vector parks a choice");
        assert!(pending.binding.is_some());
        pending.expires_at = now_ms() / 1000 + 600;
        edit(row);
        issuer.observe_executor(&mut view);
    }

    fn alpha() -> Value {
        json!({"question_0":["Alpha 1"]})
    }

    // K7: choose binds the shown session, generation, turn and choice at prepare and again at
    // commit, with no executor I/O on any mismatch. The moved choice is an identical re-ask, so
    // only its id differs; past the expiry is `expired`; an unoffered value or a missing
    // required select is `bad_message` at prepare.
    #[tokio::test]
    async fn mc_choose_binds_the_shown_choice_and_refuses_moves_before_io() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (issuer, listener) = interrupt_issuer(&oidc, &dir, &["choose"]).await;
        let (_, native, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        type Move = Box<dyn Fn(&mut super::super::executor_wire::ExecutorSessionRow)>;
        let moves: Vec<(&str, Move, &str)> = vec![
            (
                "re-asked",
                Box::new(|row| row.pending_choice.as_mut().unwrap().choice_id = "d".repeat(32)),
                "target_changed",
            ),
            (
                "turn",
                Box::new(|row| {
                    row.turn_id = Some("turn-3".into());
                    let pending = row.pending_choice.as_mut().unwrap();
                    pending.binding.as_mut().unwrap().turn_id = "turn-3".into();
                }),
                "target_changed",
            ),
            (
                "generation",
                Box::new(|row| row.generation = 2),
                "target_changed",
            ),
        ];
        for (id, (name, change, code)) in (1u128..).zip(moves) {
            observe_choice(&issuer, |_| {});
            let approved = prepare(
                &issuer,
                &native.record,
                "http",
                executor_choose(id, 1, "turn-2", CHOICE, alpha()),
            )
            .unwrap();
            assert_eq!(approved.body["type"], "prepared", "{}", approved.body);
            assert_eq!(
                approved.body["presentation"]["params"],
                json!([{"name":"question_0","value":["Alpha 1"]}])
            );
            observe_choice(&issuer, change);
            let moved = commit(&issuer, &native.record, "http", &approved).unwrap();
            assert_eq!(moved.body["code"], code, "{name}: {}", moved.body);
        }
        // The row moved to an identical re-ask before the prepare: refused, nothing frozen.
        observe_choice(&issuer, |row| {
            row.pending_choice.as_mut().unwrap().choice_id = "d".repeat(32)
        });
        let moved = prepare(
            &issuer,
            &native.record,
            "http",
            executor_choose(8, 1, "turn-2", CHOICE, alpha()),
        )
        .unwrap();
        assert_eq!(moved.body["code"], "target_changed", "{}", moved.body);
        // The same choice, unchanged, whose expiry passes between prepare and commit.
        let expires = now_ms() / 1000 + 1;
        let soon = move |row: &mut super::super::executor_wire::ExecutorSessionRow| {
            row.pending_choice.as_mut().unwrap().expires_at = expires;
        };
        observe_choice(&issuer, soon);
        let approved = prepare(
            &issuer,
            &native.record,
            "http",
            executor_choose(9, 1, "turn-2", CHOICE, alpha()),
        )
        .unwrap();
        assert_eq!(approved.body["type"], "prepared", "{}", approved.body);
        while now_ms() / 1000 < expires {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        observe_choice(&issuer, soon);
        let expired = commit(&issuer, &native.record, "http", &approved).unwrap();
        assert_eq!(expired.body["code"], "expired", "{}", expired.body);
        observe_choice(&issuer, |row| {
            row.pending_choice.as_mut().unwrap().expires_at = now_ms() / 1000;
        });
        let late = prepare(
            &issuer,
            &native.record,
            "http",
            executor_choose(10, 1, "turn-2", CHOICE, alpha()),
        )
        .unwrap();
        assert_eq!(late.body["code"], "expired", "{}", late.body);
        observe_choice(&issuer, |_| {});
        assert_eq!(
            prepare(
                &issuer,
                &native.record,
                "http",
                executor_choose(11, 1, "turn-2", CHOICE, json!({"question_0":["Delta"]})),
            )
            .err(),
            Some(Refusal::INVALID),
            "an unoffered value was prepared"
        );
        observe_choice(&issuer, |row| {
            let binding = row
                .pending_choice
                .as_mut()
                .unwrap()
                .binding
                .as_mut()
                .unwrap();
            let mut second = binding.selects[0].clone();
            second.name = "question_1".into();
            second.required = true;
            binding.selects.push(second);
        });
        assert_eq!(
            prepare(
                &issuer,
                &native.record,
                "http",
                executor_choose(12, 1, "turn-2", CHOICE, alpha()),
            )
            .err(),
            Some(Refusal::INVALID),
            "a choose missing a required select was prepared"
        );
        assert!(
            no_connection(&listener).await,
            "a refused choose reached the executor"
        );
    }

    // K8: commit writes one lifecycle call with the frozen binding plus the answers, under the
    // executor request ID derived from the principal and request ID; a repeated commit replays.
    #[tokio::test]
    async fn mc_choose_submits_the_frozen_binding_once() {
        assert_choice_submits_once(false).await;
    }

    #[tokio::test]
    async fn mc_browser_choose_submits_the_frozen_binding_once() {
        assert_choice_submits_once(true).await;
    }

    async fn assert_choice_submits_once(browser_ws: bool) {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (issuer, listener) = interrupt_issuer(&oidc, &dir, &["choose"]).await;
        let (browser, native, _) =
            super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        let (record, carrier) = if browser_ws {
            (&browser.record, "ws")
        } else {
            (&native.record, "http")
        };
        let mut expires = 0;
        let mut digest = String::new();
        observe_choice(&issuer, |row| {
            let pending = row.pending_choice.as_ref().unwrap();
            expires = pending.expires_at;
            digest = pending.binding.as_ref().unwrap().request_digest.clone();
        });
        let approved = prepare(
            &issuer,
            record,
            carrier,
            executor_choose(20, 1, "turn-2", CHOICE, alpha()),
        )
        .unwrap();
        let pending = commit(&issuer, record, carrier, &approved).unwrap();
        let (stream, _) =
            tokio::time::timeout(std::time::Duration::from_secs(3), listener.accept())
                .await
                .unwrap()
                .unwrap();
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        let call: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(call["request"]["verb"], "choose");
        assert_eq!(
            call["request"]["target"],
            json!({"kind":"turn","session_id":"session-1","generation":1,"turn_id":"turn-2"})
        );
        assert_eq!(
            call["request"]["args"],
            json!({"choice_id":CHOICE,"request_digest":digest,"policy_revision":"1",
                   "expires_at":expires,"answers":{"question_0":["Alpha 1"]}})
        );
        let id = executor_request_id(&record.principal, &format!("{:032x}", 20));
        assert_eq!(call["request"]["request_id"], id);
        let vector =
            include_str!("../../tests/vectors/executor-lifecycle/v1/choose_admitted_reply.json");
        let reply = vector.replace("\"vec-choose-ok\"", &format!("\"{id}\""));
        assert_ne!(reply, vector);
        stream.get_mut().write_all(reply.as_bytes()).await.unwrap();
        let receipt = issuer
            .await_executor_receipt(record, pending)
            .await
            .unwrap();
        assert_eq!(receipt.body["outcome"], "admitted", "{}", receipt.body);
        let replay = commit(&issuer, record, carrier, &approved).unwrap();
        assert_eq!(replay.body["executor"], receipt.body["executor"]);
        assert!(
            no_connection(&listener).await,
            "a repeated commit resubmitted"
        );
    }

    fn choice_view(id: u32) -> CommandRequest {
        CommandRequest::ChoiceView {
            id: Some(id),
            node: "fixture.node".into(),
            session_id: "session-1".into(),
            generation: 1,
            turn_id: "turn-2".into(),
            choice_id: CHOICE.into(),
        }
    }

    // K11: who may read and answer a choice is who may interrupt: refused with no executor I/O
    // for viewers, community observers, delegated records, a machine record without `operate`,
    // a node whose commands lack `choose`, and a record revoked between prepare and commit.
    #[tokio::test]
    async fn mc_choose_entitlement_is_checked_before_io_for_the_read_and_the_answer() {
        use super::super::authority::Permission;
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let (stop_only, stop_listener) = interrupt_issuer(&oidc, &other, &["interrupt"]).await;
        let (owner, _, _) =
            super::super::tests::transport_owner_records(&stop_only, &oidc.issuer());
        observe_choice(&stop_only, |_| {});
        assert_eq!(
            prepare(
                &stop_only,
                &owner.record,
                "ws",
                executor_choose(30, 1, "turn-2", CHOICE, alpha())
            )
            .err(),
            Some(Refusal::NOT_FOUND),
            "a node whose commands lack choose prepared one"
        );
        assert_eq!(
            stop_only
                .command_network(&owner.record, "ws", choice_view(1))
                .await
                .err(),
            Some(Refusal::NOT_FOUND)
        );
        assert!(no_connection(&stop_listener).await);

        let (issuer, listener) = interrupt_issuer(&oidc, &dir, &["choose"]).await;
        let (owner, native, delegated) =
            super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        observe_choice(&issuer, |_| {});
        let node_scope = vec![Scope::Node {
            node: "fixture.node".into(),
        }];
        let machine = |name: &str, permissions: Vec<Permission>| {
            issuer
                .authority
                .mint_machine_with_permissions(
                    &owner.record.principal,
                    name,
                    node_scope.clone(),
                    None,
                    3,
                    Some(permissions),
                )
                .unwrap()
                .record
        };
        let operator = machine("choose-operate", vec![Permission::Operate]);
        assert_eq!(
            prepare(
                &issuer,
                &operator,
                "http",
                executor_choose(31, 1, "turn-2", CHOICE, alpha())
            )
            .unwrap()
            .body["type"],
            "prepared",
            "a machine record with operate on the node is entitled (grants are general)"
        );
        let observer = machine("choose-observe", vec![Permission::ExecutorObserve]);
        let mut refused: Vec<(String, Record)> = vec![
            ("observer".into(), observer),
            ("delegated".into(), delegated.record.clone()),
        ];
        for class in [
            super::super::authority::Class::Viewer,
            super::super::authority::Class::Community,
        ] {
            let mut record = owner.record.clone();
            record.class = class;
            refused.push((format!("{class:?}"), record));
        }
        for (id, (name, record)) in (32u128..).zip(refused) {
            issuer
                .authority
                .edit_fixture_record(&owner.record.record_id, |stored| {
                    if record.record_id == stored.record_id {
                        *stored = record.clone();
                    }
                });
            assert!(
                prepare(
                    &issuer,
                    &record,
                    "ws",
                    executor_choose(id, 1, "turn-2", CHOICE, alpha())
                )
                .is_err(),
                "{name} prepared a choose"
            );
            assert!(
                issuer
                    .command_network(&record, "ws", choice_view(2))
                    .await
                    .is_err(),
                "{name} read a choice"
            );
        }
        issuer
            .authority
            .edit_fixture_record(&owner.record.record_id, |stored| {
                *stored = owner.record.clone()
            });
        assert!(
            no_connection(&listener).await,
            "a refused read or prepare reached the executor"
        );
        let approved = prepare(
            &issuer,
            &native.record,
            "http",
            executor_choose(40, 1, "turn-2", CHOICE, alpha()),
        )
        .unwrap();
        issuer.authority.revoke(&native.record.record_id).unwrap();
        assert!(
            commit(&issuer, &native.record, "http", &approved)
                .map(|reply| reply.body["outcome"] != "admitted")
                .unwrap_or(true),
            "a revoked record committed a choose"
        );
        assert!(
            no_connection(&listener).await,
            "a refused choose reached the executor"
        );
    }

    // C2 and K5 on Mission Control's side: an entitled read forwards the executor's form; a
    // terminal code reads `closed`; anything else (a runtime that is gone or silent reads
    // `not_found`) reads `unavailable`, with no form.
    #[tokio::test]
    async fn mc_choose_choice_view_forwards_the_form_or_reads_unavailable() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (issuer, listener) = interrupt_issuer(&oidc, &dir, &["choose"]).await;
        let (owner, _, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        observe_choice(&issuer, |_| {});
        let form = json!({"choice_id":CHOICE,"expires_at":170,"message":"Pick one",
            "selects":[{"name":"question_0","title":"Q1","multi":false,"required":true,
                "options":[{"value":"Alpha 1","title":"Alpha"}]}]});
        for (reply, outcome) in [
            (
                Some(json!({"status":"ok","result":{"request_id":"{id}","choice":form}})),
                "pending",
            ),
            (
                Some(json!({"status":"error","code":"already_consumed"})),
                "closed",
            ),
            (
                Some(json!({"status":"error","code":"not_found"})),
                "unavailable",
            ),
            (None, "unavailable"),
        ] {
            let server = async {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(stream);
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                let call: Value = serde_json::from_str(&line).unwrap();
                assert_eq!(call["request"]["verb"], "choice");
                assert_eq!(call["request"]["args"], json!({"choice_id":CHOICE}));
                if let Some(reply) = &reply {
                    let id = call["request"]["request_id"].as_str().unwrap();
                    let bytes = reply.to_string().replace("{id}", id) + "\n";
                    stream.get_mut().write_all(bytes.as_bytes()).await.unwrap();
                }
            };
            let (read, ()) = tokio::join!(
                issuer.command_network(&owner.record, "ws", choice_view(3)),
                server
            );
            let body = read.unwrap().body;
            assert_eq!(body["outcome"], outcome, "{body}");
            assert_eq!(body["type"], "choice_view");
            assert_eq!(body["choice"].is_object(), outcome == "pending", "{body}");
            if outcome == "pending" {
                assert_eq!(body["choice"], form);
            }
        }
    }

    // K6: only a record that may choose on the node sees a choice, and then only its id, expiry
    // and question count; no request or option digest reaches any frame. Viewers, the public
    // observer and records without `choose` get neither `pending_choice` nor `last_choice`.
    #[tokio::test]
    async fn mc_choose_projection_keeps_digests_server_side_and_hides_choices_from_non_choosers() {
        use super::super::authority::Permission;
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (issuer, _listener) = interrupt_issuer(&oidc, &dir, &["choose"]).await;
        let (owner, _, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        observe_choice(&issuer, |row| {
            row.last_choice = Some(super::super::executor_wire::LastChoice {
                choice_id: "e".repeat(32),
                state: "response_submitted".into(),
            });
        });
        let view = issuer
            .commands
            .executor_view
            .lock()
            .unwrap()
            .get("fixture.node")
            .cloned()
            .unwrap();
        let digests: Vec<String> = {
            let binding = view.sessions[0]
                .pending_choice
                .as_ref()
                .unwrap()
                .binding
                .clone()
                .unwrap();
            std::iter::once(binding.request_digest)
                .chain(binding.selects.into_iter().flat_map(|s| s.options))
                .collect()
        };
        let project = |record: &Record| {
            let mut projected = view.clone();
            super::super::transport::project_executor_view(&issuer, record, &mut projected);
            serde_json::to_value(&projected).unwrap()
        };
        let shown = project(&owner.record);
        assert_eq!(
            shown["sessions"][0]["pending_choice"],
            json!({"choice_id":CHOICE,"expires_at":view.sessions[0].pending_choice.as_ref().unwrap().expires_at,"selects":1})
        );
        assert_eq!(
            shown["sessions"][0]["last_choice"]["state"],
            "response_submitted"
        );
        let wire = shown.to_string();
        for digest in &digests {
            assert!(
                !wire.contains(digest.as_str()),
                "a digest reached the browser row"
            );
        }
        let without = issuer
            .authority
            .mint_machine_with_permissions(
                &owner.record.principal,
                "choose-observer",
                vec![Scope::Node {
                    node: "fixture.node".into(),
                }],
                None,
                3,
                Some(vec![Permission::ExecutorObserve]),
            )
            .unwrap()
            .record;
        let mut hidden = vec![("observe-only", without)];
        for (name, class) in [
            ("viewer", super::super::authority::Class::Viewer),
            ("public observer", super::super::authority::Class::Community),
        ] {
            let mut record = owner.record.clone();
            record.class = class;
            hidden.push((name, record));
        }
        for (name, record) in hidden {
            let row = &project(&record)["sessions"][0];
            assert!(
                row.get("pending_choice").is_none(),
                "{name} saw a pending choice"
            );
            assert!(row.get("last_choice").is_none(), "{name} saw a last choice");
        }
        let (stop_only, _stop) =
            interrupt_issuer(&oidc, &tempfile::tempdir().unwrap(), &["interrupt"]).await;
        let mut projected = view.clone();
        super::super::transport::project_executor_view(&stop_only, &owner.record, &mut projected);
        assert!(
            projected.sessions[0].pending_choice.is_none(),
            "a node without choose showed a choice"
        );
    }

    /// Every byte of the authority database file and its rollback journal, as one lossy string.
    fn authority_bytes(dir: &tempfile::TempDir) -> String {
        let mut bytes = Vec::new();
        for entry in walk(dir.path()) {
            let name = entry.file_name().unwrap().to_string_lossy().into_owned();
            if name.ends_with(".sqlite")
                || name.ends_with(".sqlite-journal")
                || name.ends_with(".sqlite-wal")
            {
                bytes.extend(std::fs::read(&entry).unwrap());
            }
        }
        String::from_utf8_lossy(&bytes).into_owned()
    }
    fn walk(root: &std::path::Path) -> Vec<std::path::PathBuf> {
        let mut found = Vec::new();
        for entry in std::fs::read_dir(root).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                found.extend(walk(&path));
            } else {
                found.push(path);
            }
        }
        found
    }

    // K12: a picked value is held only until the command settles. Sixteen ~4000-byte canary
    // values (past one page, so freed overflow pages are covered), generated per run, are in the
    // reservation while it submits and in no byte of the database after each final state:
    // admitted, refused at commit, effect_unknown, and effect_unknown from `recover()` after a
    // crash while submitting. Replay is unchanged by the scrub.
    #[tokio::test]
    async fn mc_choose_settled_answers_leave_no_byte_at_rest_and_replay_holds() {
        use super::super::executor_wire::{ChoiceBinding, SelectShape};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (issuer, listener) = interrupt_issuer(&oidc, &dir, &["choose"]).await;
        let (_, native, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        let mut random = [0u8; 12];
        getrandom::fill(&mut random).unwrap();
        let token = hex::encode(random);
        let values: Vec<String> = (0..16)
            .map(|i| format!("{token}-{i:02}-{}", "v".repeat(3960)))
            .collect();
        let big = move |row: &mut super::super::executor_wire::ExecutorSessionRow| {
            let pending = row.pending_choice.as_mut().unwrap();
            let binding: &mut ChoiceBinding = pending.binding.as_mut().unwrap();
            let salt = binding.request_digest.clone();
            binding.selects = vec![SelectShape {
                name: "question_0".into(),
                multi: true,
                required: true,
                options: values
                    .iter()
                    .map(|v| hex::encode(Sha256::digest(format!("{salt}\0{v}").as_bytes())))
                    .collect(),
            }];
        };
        let picks = {
            let values: Vec<String> = (0..16)
                .map(|i| format!("{token}-{i:02}-{}", "v".repeat(3960)))
                .collect();
            json!({"question_0": values})
        };
        let count = || authority_bytes(&dir).matches(&token).count();
        let accept_call = || async {
            let (stream, _) =
                tokio::time::timeout(std::time::Duration::from_secs(3), listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
            let mut stream = BufReader::new(stream);
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            (stream, serde_json::from_str::<Value>(&line).unwrap())
        };
        let negative = format!(
            "{:x}",
            u128::from_le_bytes(std::array::from_fn(|i| random[i % 12] ^ 0x5a))
        );
        assert_eq!(authority_bytes(&dir).matches(&negative).count(), 0);

        // Admitted.
        observe_choice(&issuer, big.clone());
        let at = now_ms();
        let approved = prepare(
            &issuer,
            &native.record,
            "http",
            executor_choose_at(50, at, 1, "turn-2", CHOICE, picks.clone()),
        )
        .unwrap();
        let pending = commit(&issuer, &native.record, "http", &approved).unwrap();
        let (mut stream, call) = accept_call().await;
        // Positive control: while it submits, the reservation and the database hold the values.
        assert_eq!(call["request"]["args"]["answers"], picks);
        assert!(
            count() >= 16,
            "the canary is not in the store while submitting"
        );
        let id = call["request"]["request_id"].as_str().unwrap().to_owned();
        let reply =
            include_str!("../../tests/vectors/executor-lifecycle/v1/choose_admitted_reply.json")
                .replace("\"vec-choose-ok\"", &format!("\"{id}\""));
        stream.get_mut().write_all(reply.as_bytes()).await.unwrap();
        let receipt = issuer
            .await_executor_receipt(&native.record, pending)
            .await
            .unwrap();
        assert_eq!(receipt.body["outcome"], "admitted", "{}", receipt.body);
        assert_eq!(count(), 0, "admitted: picked values at rest");
        // The scrub is digest-neutral: the commit replays with the same digest, and the same
        // prepare replays the stored outcome.
        let replay = commit(&issuer, &native.record, "http", &approved).unwrap();
        assert_eq!(replay.body["outcome"], "admitted");
        assert_eq!(replay.body["receipt_id"], receipt.body["receipt_id"]);
        let again = prepare(
            &issuer,
            &native.record,
            "http",
            executor_choose_at(50, at, 1, "turn-2", CHOICE, picks.clone()),
        )
        .unwrap();
        assert_eq!(
            (
                again.body["outcome"].as_str(),
                again.body["lookup"].as_bool()
            ),
            (Some("admitted"), Some(true)),
            "{}",
            again.body
        );
        let mut other = picks.clone();
        other["question_0"].as_array_mut().unwrap().pop();
        let changed = prepare(
            &issuer,
            &native.record,
            "http",
            executor_choose_at(50, at, 1, "turn-2", CHOICE, other),
        )
        .unwrap();
        assert_eq!(changed.body["code"], "conflict", "{}", changed.body);
        assert_eq!(count(), 0);

        // Refused at commit: the choice moved after prepare.
        observe_choice(&issuer, big.clone());
        let approved = prepare(
            &issuer,
            &native.record,
            "http",
            executor_choose(51, 1, "turn-2", CHOICE, picks.clone()),
        )
        .unwrap();
        assert!(
            count() >= 16,
            "the prepared intent holds the values until it is used"
        );
        let moved = big.clone();
        observe_choice(&issuer, move |row| {
            moved(row);
            row.generation = 2;
        });
        let refused = commit(&issuer, &native.record, "http", &approved).unwrap();
        assert_eq!(refused.body["code"], "target_changed", "{}", refused.body);
        assert_eq!(count(), 0, "refused: picked values at rest");

        // Effect unknown: the reply is lost after the write.
        observe_choice(&issuer, big.clone());
        let approved = prepare(
            &issuer,
            &native.record,
            "http",
            executor_choose(52, 1, "turn-2", CHOICE, picks.clone()),
        )
        .unwrap();
        let pending = commit(&issuer, &native.record, "http", &approved).unwrap();
        let (stream, _) = accept_call().await;
        drop(stream);
        let receipt = issuer
            .await_executor_receipt(&native.record, pending)
            .await
            .unwrap();
        assert_eq!(
            receipt.body["outcome"], "effect_unknown",
            "{}",
            receipt.body
        );
        assert_eq!(count(), 0, "effect_unknown: picked values at rest");

        // A crash while submitting: startup recovery settles it effect_unknown and scrubs it.
        observe_choice(&issuer, big.clone());
        let approved = prepare(
            &issuer,
            &native.record,
            "http",
            executor_choose(53, 1, "turn-2", CHOICE, picks.clone()),
        )
        .unwrap();
        let _pending = commit(&issuer, &native.record, "http", &approved).unwrap();
        let (held, _) = accept_call().await;
        assert!(
            count() >= 16,
            "the canary is not in the store while submitting"
        );
        {
            let mut state = issuer.authority.locked().unwrap();
            let recovered = store::recover(&mut state.conn, now_ms()).unwrap();
            assert_eq!(recovered.submitting, 1);
        }
        assert_eq!(count(), 0, "recovered: picked values at rest");
        drop(held);

        // Intents prepared twice before the first commit: the later commits reach the settled
        // reservation (a replay, and a conflict with other picks) and keep no picked value.
        observe_choice(&issuer, big.clone());
        let at = now_ms();
        let mut other = picks.clone();
        other["question_0"].as_array_mut().unwrap().pop();
        let first = prepare(
            &issuer,
            &native.record,
            "http",
            executor_choose_at(55, at, 1, "turn-2", CHOICE, picks.clone()),
        )
        .unwrap();
        let again = prepare(
            &issuer,
            &native.record,
            "http",
            executor_choose_at(55, at, 1, "turn-2", CHOICE, picks.clone()),
        )
        .unwrap();
        let changed = prepare(
            &issuer,
            &native.record,
            "http",
            executor_choose_at(55, at, 1, "turn-2", CHOICE, other),
        )
        .unwrap();
        assert_eq!(
            (again.body["type"].as_str(), changed.body["type"].as_str()),
            (Some("prepared"), Some("prepared"))
        );
        let pending = commit(&issuer, &native.record, "http", &first).unwrap();
        let (mut stream, call) = accept_call().await;
        let id = call["request"]["request_id"].as_str().unwrap().to_owned();
        let reply =
            include_str!("../../tests/vectors/executor-lifecycle/v1/choose_admitted_reply.json")
                .replace("\"vec-choose-ok\"", &format!("\"{id}\""));
        stream.get_mut().write_all(reply.as_bytes()).await.unwrap();
        let receipt = issuer
            .await_executor_receipt(&native.record, pending)
            .await
            .unwrap();
        assert_eq!(receipt.body["outcome"], "admitted", "{}", receipt.body);
        // Positive control: the unused intents still hold the values until they are committed.
        assert!(
            count() >= 16,
            "the second and third intents hold no canary before commit"
        );
        let replay = commit(&issuer, &native.record, "http", &again).unwrap();
        assert_eq!(replay.body["outcome"], "admitted", "{}", replay.body);
        let conflict = commit(&issuer, &native.record, "http", &changed).unwrap();
        assert_eq!(conflict.body["code"], "conflict", "{}", conflict.body);
        let consumed: i64 = issuer
            .authority
            .locked()
            .unwrap()
            .conn
            .query_row(
                "SELECT count(*) FROM command_intents WHERE consumed = 1 AND json_type(request_json, '$.executor.params.answers') IS NOT NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            (count(), consumed),
            (0, 0),
            "second intents: picked values at rest"
        );
        assert!(no_connection(&listener).await, "a later intent resubmitted");
    }

    /// One awaiting-approval row whose pending approval carries an action summary.
    fn observe_with_action(issuer: &Issuer, commands: &[&str], interrupted: bool) {
        let mut row = json!({
            "session_id":"session-1","generation":1,"turn_id":"turn-2","team_id":"team-a",
            "harness":"codex","repo_identity":"approved-repo","base_revision":"a".repeat(40),
            "state":"working","ready":true,"address":"worker@fixture.node","observed_at":now_ms(),
            "attention":{"state":"awaiting_approval","stop_reason":null,"not_supported":[],
                "refused_permissions":0,
                "pending_approval":{"tool_label":"execute","expires_at":4_000_000_000_i64,
                    "approval_ref":"appr-1","action":{"subject":"curl","more":1}}}
        });
        if interrupted {
            row["interrupt"] = json!({"turn_id":"turn-2","state":"protocol_cancelled"});
        }
        let mut view = attested_view();
        view.commands = commands.iter().map(|verb| (*verb).to_owned()).collect();
        view.sessions.push(serde_json::from_value(row).unwrap());
        issuer.observe_executor(&mut view);
        assert_eq!(json!(view).to_string().matches("\"action\"").count(), 1);
    }

    fn assert_review_without_action(prepared: &Reply) {
        assert_eq!(prepared.body["type"], "prepared", "{}", prepared.body);
        let approval = &prepared.body["presentation"]["attention"]["pending_approval"];
        assert_eq!(
            approval["approval_ref"], "appr-1",
            "the review was not read"
        );
        assert!(approval.get("action").is_none(), "{approval}");
    }

    /// The interrupt review is not an approval review, so it never carries the action summary.
    #[tokio::test]
    async fn interrupt_review_never_carries_the_action_summary() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (issuer, _listener) = interrupt_issuer(&oidc, &dir, &["interrupt"]).await;
        let (_, native, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        observe_with_action(&issuer, &["interrupt"], false);
        let prepared = prepare(
            &issuer,
            &native.record,
            "http",
            executor_interrupt(11, 1, "turn-2"),
        );
        assert_review_without_action(&prepared.unwrap());
    }

    /// The restart review is not an approval review, so it never carries the action summary.
    #[tokio::test]
    async fn restart_review_never_carries_the_action_summary() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (issuer, _listener) = interrupt_issuer(&oidc, &dir, &["replace"]).await;
        let (_, native, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        observe_with_action(&issuer, &["replace"], true);
        let prepared = prepare(&issuer, &native.record, "http", executor_replace(12, 1));
        assert_review_without_action(&prepared.unwrap());
    }

    fn executor_replace(id: u128, generation: u64) -> PreparedRequest {
        let raw = json!({
            "v":1,"type":"prepare","verb":"replace","request_id":format!("{id:032x}"),
            "requested_at":now_ms(),
            "target":{"node":"fixture.node","selector":{"kind":"execution","session_id":"session-1","generation":generation}},
            "params":{"reason":"interrupted"}
        });
        let CommandRequest::Prepare { request, .. } = super::super::command_wire::decode(
            &serde_json::to_vec(&raw).unwrap(),
            16,
            4096,
            super::super::command_wire::Carrier::Http,
        )
        .unwrap() else {
            panic!("expected replace")
        };
        request
    }

    fn observe_interrupt(
        issuer: &Issuer,
        generation: u64,
        interrupt: Option<super::super::executor_wire::InterruptState>,
        backend: Option<&str>,
    ) {
        let mut row = json!({
            "session_id":"session-1","generation":generation,"turn_id":"turn-2","team_id":"team-a",
            "harness":"codex","repo_identity":"approved-repo","base_revision":"a".repeat(40),
            "state":"working","attention":{"state":"working","stop_reason":null,"not_supported":[],"refused_permissions":0},
            "ready":true,"address":"worker@fixture.node","observed_at":now_ms()
        });
        if let Some(backend) = backend {
            row["backend"] = json!(backend);
        }
        if let Some(state) = interrupt {
            row["interrupt"] = json!({"turn_id":"turn-2","state":state});
        }
        let mut view = attested_view();
        view.commands = vec!["replace".into()];
        view.sessions.push(serde_json::from_value(row).unwrap());
        issuer.observe_executor(&mut view);
    }

    // B2 and Fix 7: restart requires an open interrupt (allowlist, so unknown/closed states are
    // denied before any I/O), binds the exact generation, and submits replace{interrupted} once.
    #[tokio::test]
    async fn lc_b2_restart_requires_open_interrupt_and_exact_generation() {
        use super::super::executor_wire::InterruptState;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (issuer, listener) = interrupt_issuer(&oidc, &dir, &["replace"]).await;
        let (_, native, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());

        // Healthy session (no interrupt) -> denied before I/O.
        observe_interrupt(&issuer, 1, None, None);
        assert_eq!(
            prepare(&issuer, &native.record, "ws", executor_replace(1, 1)).err(),
            Some(Refusal::NOT_FOUND),
            "healthy session was offered a restart"
        );
        // Closed and unknown interrupt states -> denied before I/O.
        for state in [
            InterruptState::TurnFinished,
            InterruptState::Replaced,
            InterruptState::Unknown,
        ] {
            observe_interrupt(&issuer, 1, Some(state), None);
            assert_eq!(
                prepare(&issuer, &native.record, "ws", executor_replace(2, 1)).err(),
                Some(Refusal::NOT_FOUND),
                "{state:?} was offered a restart"
            );
        }
        // Tmux backend -> denied before I/O.
        observe_interrupt(
            &issuer,
            1,
            Some(InterruptState::ProtocolCancelled),
            Some("tmux"),
        );
        assert_eq!(
            prepare(&issuer, &native.record, "ws", executor_replace(3, 1)).err(),
            Some(Refusal::NOT_FOUND),
            "tmux session was offered a restart"
        );
        // Unknown state deserialized from wire -> Unknown -> denied.
        let unknown_status: super::super::executor_wire::InterruptStatus =
            serde_json::from_value(json!({"turn_id":"turn-2","state":"future_state"})).unwrap();
        assert_eq!(unknown_status.state, InterruptState::Unknown);
        assert!(!unknown_status.state.is_restartable());
        assert!(no_connection(&listener).await);

        // Open interrupt on generation 1 -> prepare + commit on generation 1 -> admitted once.
        observe_interrupt(&issuer, 1, Some(InterruptState::ProtocolCancelled), None);
        let prepared = prepare(&issuer, &native.record, "http", executor_replace(4, 1)).unwrap();
        assert_eq!(prepared.body["presentation"]["verb"], "replace");
        assert_eq!(
            prepared.body["presentation"]["params"],
            json!([{"name":"reason","value":"interrupted"}])
        );

        // Generation bumped before commit -> target_changed with 0 socket I/O.
        observe_interrupt(&issuer, 2, Some(InterruptState::ProtocolCancelled), None);
        let stale = commit(&issuer, &native.record, "http", &prepared).unwrap();
        assert_eq!(stale.body["code"], "target_changed");
        assert!(no_connection(&listener).await);

        // Fresh prepare on generation 2 -> commit reaches executor once with replace{interrupted}.
        let approved = prepare(&issuer, &native.record, "http", executor_replace(5, 2)).unwrap();
        let pending = commit(&issuer, &native.record, "http", &approved).unwrap();

        let (stream, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), listener.accept())
                .await
                .expect("executor never received replace")
                .unwrap();
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        let call: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(call["request"]["verb"], "replace");
        assert_eq!(
            call["request"]["target"],
            json!({"kind":"execution","session_id":"session-1","generation":2})
        );
        assert_eq!(call["request"]["args"], json!({"reason":"interrupted"}));
        let expected_id = executor_request_id(&native.record.principal, &format!("{:032x}", 5));
        assert_eq!(call["request"]["request_id"], expected_id);

        let vector =
            include_str!("../../tests/vectors/executor-lifecycle/v1/replace_admitted_reply.json");
        let mut response: Value = serde_json::from_str(vector).unwrap();
        response["result"]["request_id"] = call["request"]["request_id"].clone();
        response["result"]["receipt"]["request_id"] = call["request"]["request_id"].clone();
        response["result"]["receipt"]["target"] = call["request"]["target"].clone();
        response["result"]["receipt"]["admission"]["generation"] = json!(2);
        let mut bytes = serde_json::to_vec(&response).unwrap();
        bytes.push(b'\n');
        stream.get_mut().write_all(&bytes).await.unwrap();

        let receipt = issuer
            .await_executor_receipt(&native.record, pending)
            .await
            .unwrap();
        assert_eq!(receipt.body["outcome"], "admitted");
        let replay = commit(&issuer, &native.record, "http", &approved).unwrap();
        assert_eq!(receipt.body["executor"], replay.body["executor"]);
        let request_id = format!("{:032x}", 5);
        let recovered = lookup(&issuer, &native.record, "http", &request_id).unwrap();
        assert_eq!(receipt.body["receipt_id"], replay.body["receipt_id"]);
        assert_eq!(receipt.body["receipt_id"], recovered.body["receipt_id"]);
        assert_eq!(receipt.body["executor"], recovered.body["executor"]);
        assert!(no_connection(&listener).await);
    }

    // B2 entitlement: replace uses the same Operate predicate as stop/interrupt, before any I/O.
    #[tokio::test]
    async fn lc_b2_restart_entitlement_is_checked_before_io() {
        use super::super::authority::{Permission, Scope};
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (stop_only, _stop_listener) =
            interrupt_issuer(&oidc, &dir, &["stop", "interrupt"]).await;
        let (_, native_stop, _) =
            super::super::tests::transport_owner_records(&stop_only, &oidc.issuer());
        observe_interrupt(
            &stop_only,
            1,
            Some(super::super::executor_wire::InterruptState::ProtocolCancelled),
            None,
        );
        assert_eq!(
            prepare(
                &stop_only,
                &native_stop.record,
                "ws",
                executor_replace(10, 1)
            )
            .err(),
            Some(Refusal::NOT_FOUND),
            "a node whose commands lack replace prepared one"
        );

        let dir2 = tempfile::tempdir().unwrap();
        let (issuer, listener) = interrupt_issuer(&oidc, &dir2, &["replace"]).await;
        let (owner, native, delegated) =
            super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        observe_interrupt(
            &issuer,
            1,
            Some(super::super::executor_wire::InterruptState::ProtocolCancelled),
            None,
        );
        let node_scope = vec![Scope::Node {
            node: "fixture.node".into(),
        }];
        let machine = |name: &str, permissions: Vec<Permission>| {
            issuer
                .authority
                .mint_machine_with_permissions(
                    &owner.record.principal,
                    name,
                    node_scope.clone(),
                    None,
                    3,
                    Some(permissions),
                )
                .unwrap()
                .record
        };
        let operator = machine("replace-operate", vec![Permission::Operate]);
        assert_eq!(
            prepare(&issuer, &operator, "http", executor_replace(11, 1))
                .unwrap()
                .body["type"],
            "prepared",
            "a machine record with operate on the node is entitled"
        );
        let observer = machine("replace-observe", vec![Permission::ExecutorObserve]);
        assert_eq!(
            prepare(&issuer, &observer, "http", executor_replace(12, 1)).err(),
            Some(Refusal::NOT_FOUND),
            "a machine record without operate prepared a replace"
        );
        assert!(prepare(&issuer, &delegated.record, "http", executor_replace(13, 1)).is_err());
        for (id, class) in [
            (14, super::super::authority::Class::Viewer),
            (15, super::super::authority::Class::Community),
        ] {
            let mut record = owner.record.clone();
            record.class = class;
            issuer
                .authority
                .edit_fixture_record(&record.record_id, |stored| *stored = record.clone());
            assert!(
                prepare(&issuer, &record, "ws", executor_replace(id, 1)).is_err(),
                "{class:?} prepared a replace"
            );
        }
        issuer
            .authority
            .edit_fixture_record(&owner.record.record_id, |stored| {
                *stored = owner.record.clone()
            });
        let approved = prepare(&issuer, &native.record, "http", executor_replace(16, 1)).unwrap();
        issuer.authority.revoke(&native.record.record_id).unwrap();
        assert!(
            commit(&issuer, &native.record, "http", &approved)
                .map(|reply| reply.body["outcome"] != "admitted")
                .unwrap_or(true),
            "a revoked record committed a replace"
        );
        assert!(
            no_connection(&listener).await,
            "a refused replace reached the executor"
        );
    }

    #[tokio::test]
    async fn sc2_sc4_one_submit_owner_for_same_and_independent_intents() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (issuer, fixture, double) =
            super::super::tests::command_double_transport_fixture(&oidc, &dir).await;
        let (_, native, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        fixture.bind(target());
        let at = now_ms();
        fixture.freeze_clock(at);
        for (case, separate, differs) in [(1, false, false), (2, true, false), (3, true, true)] {
            let a = prepare(&issuer, &native.record, "ws", request(case, at, "first")).unwrap();
            let b = if separate {
                prepare(
                    &issuer,
                    &native.record,
                    "ws",
                    request(case, at, if differs { "second" } else { "first" }),
                )
                .unwrap()
            } else {
                a.clone()
            };
            let gate = Arc::new(std::sync::Barrier::new(2));
            let race = |prepared| {
                let gate = gate.clone();
                let issuer = issuer.clone();
                let record = native.record.clone();
                tokio::task::spawn_blocking(move || {
                    let _ = tokio::runtime::Handle::current();
                    gate.wait();
                    commit(&issuer, &record, "ws", &prepared).unwrap()
                })
            };
            let first = race(a.clone());
            let second = race(b);
            let (first, second) = tokio::join!(first, second);
            let replies = [first.unwrap(), second.unwrap()];
            let winner = replies
                .iter()
                .find(|reply| reply.body["lookup"].is_null() && reply.body["code"] == "pending")
                .unwrap();
            assert_eq!(winner.body["outcome"], "effect_unknown");
            if differs {
                assert!(replies.iter().any(|reply| reply.body["code"] == "conflict"));
            } else {
                let loser = replies
                    .iter()
                    .find(|reply| reply.body["lookup"] == true)
                    .expect("matching race loser did not receive the incumbent receipt");
                assert_eq!(loser.body["receipt_id"], winner.body["receipt_id"]);
                assert_eq!(loser.body["request_id"], winner.body["request_id"]);
                assert_eq!(loser.body["code"], "pending");
            }
            double.submitted.acquire().await.unwrap().forget();
            assert_eq!(double.submitted.available_permits(), 0);
            assert_eq!(fixture.permits.load(Ordering::SeqCst), case as usize);
            if !differs {
                fixture.freeze_clock(at + issuer.config.intent_ttl_ms as i64 + 1);
                let writes = fixture.writes.lock().unwrap().len();
                let replay = commit(&issuer, &native.record, "ws", &a).unwrap();
                assert_eq!(replay.body["receipt_id"], winner.body["receipt_id"]);
                assert_eq!(replay.body["lookup"], true);
                assert_eq!(replay.body["request_id"], winner.body["request_id"]);
                assert_eq!(replay.body["code"], "pending");
                assert_eq!(fixture.writes.lock().unwrap().len(), writes);
                fixture.freeze_clock(at);
            }
        }
        assert_eq!(fixture.permits.load(Ordering::SeqCst), 3);
    }

    #[cfg(feature = "mc-contracts")]
    #[tokio::test]
    async fn typed_held_decline_is_exact_carrier_independent_and_history_is_scoped() {
        use crate::session_reads::wire::{
            command::Action, command_result::Result as Output, DecisionPageRequest,
            DecisionPageStatus, DeclineHeldIntent, Effect, OperationKey,
        };
        use prost::Message;

        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (issuer, fixture, double) =
            super::super::tests::command_double_transport_fixture(&oidc, &dir).await;
        let (owner, native, delegated) =
            super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        issuer.authority.allow_synthetic_for_test(&delegated.handle);
        issuer
            .authority
            .edit_fixture_record(&delegated.record.record_id, |record| {
                if let Grants::Delegated { grant } = &mut record.grants {
                    grant.rate = 5;
                    grant.confirm_verbs = vec!["send".into()];
                    grant.targets = vec![super::super::authority::Target {
                        node: "fixture.node".into(),
                        endpoint: "claude-1@fixture.node".into(),
                    }];
                }
            });
        fixture.bind(target());
        let at = now_ms();
        fixture.freeze_clock(at);
        let send = request(51, at, "never submit this held fixture");
        let id = send.request_id().to_owned();
        let prepared = prepare(&issuer, &delegated.record, "http", send).unwrap();
        assert_eq!(
            commit(&issuer, &delegated.record, "http", &prepared)
                .unwrap()
                .body["outcome"],
            "held"
        );
        let held = {
            let state = issuer.authority.locked().unwrap();
            store::reservation(&state.conn, &delegated.record.principal, &id)
                .unwrap()
                .unwrap()
        };
        let key = OperationKey {
            operation_id: "decline-1".into(),
        };
        let command = crate::session_reads::wire::Command {
            key: Some(key.clone()),
            action: Some(Action::DeclineHeldIntent(DeclineHeldIntent {
                authority_id: issuer.config.public_origin.clone(),
                hold_id: held.receipt_id.as_bytes().to_vec(),
                hold_revision: held_decline::revision(&held).unwrap().to_vec(),
            })),
        };
        assert!(issuer
            .prepare_held_decline(&delegated.record.record_id, command.clone())
            .is_err());
        let mut stale = command.clone();
        let Some(Action::DeclineHeldIntent(ref mut hold)) = stale.action else {
            unreachable!()
        };
        hold.hold_revision[0] ^= 1;
        assert!(matches!(
            issuer.prepare_held_decline(&owner.record.record_id, stale).unwrap().result,
            Some(Output::Failure(code)) if code == i32::from(crate::session_reads::wire::CommandFailure::Stale)
        ));
        let prepared = issuer
            .prepare_held_decline(&owner.record.record_id, command.clone())
            .unwrap();
        assert!(prepared.review_detail.is_none());
        let Some(Output::Prepared(approval)) = prepared.result else {
            panic!("{prepared:?}")
        };
        assert_eq!(approval.command.as_ref(), Some(&command));

        // The verified Native record has the same effective owner and scope as the preparer.
        let collector =
            crate::observe_collector::tests::Fixture::command_fixture(issuer.clone()).await;
        let read_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let read_address = read_listener.local_addr().unwrap();
        let read_store = Arc::new(
            crate::observe_collector_store::Store::open(
                dir.path(),
                vec![crate::observe_collector_store::NodePolicy {
                    node: "fixture.node".into(),
                    labels: true,
                    supported: true,
                    relay: None,
                }],
                Arc::new(crate::storage::now_epoch_secs),
            )
            .unwrap(),
        );
        let reading = tokio::spawn(super::super::grpc_read::serve(
            read_listener,
            issuer.clone(),
            collector.command_read_hub().clone(),
            read_store,
        ));
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut pythonpath: Vec<_> = std::env::var_os("PYTHONPATH")
            .map(|value| std::env::split_paths(&value).collect())
            .unwrap_or_default();
        pythonpath.push(root.join("proto/client"));
        let mut generated = tokio::process::Command::new(
            std::env::var_os("XMSG_READ_PYTHON").expect("run with the pinned Python bindings"),
        );
        generated
            .arg(root.join("tests/support/held_decisions_client.py"))
            .arg(&collector.url)
            .env("PYTHONPATH", std::env::join_paths(pythonpath).unwrap())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let mut child = generated.spawn().unwrap();
        let mut stdin = child.stdin.take().unwrap();
        tokio::io::AsyncWriteExt::write_all(
            &mut stdin,
            json!({
                "command": hex::encode(command.encode_to_vec()),
                "handle": native.handle,
                "read_address": read_address.to_string(),
                "source": issuer.config.public_origin,
            })
            .to_string()
            .as_bytes(),
        )
        .await
        .unwrap();
        drop(stdin);
        let python =
            tokio::time::timeout(std::time::Duration::from_secs(15), child.wait_with_output())
                .await
                .unwrap()
                .unwrap();
        reading.abort();
        let _ = reading.await;
        assert!(
            python.status.success(),
            "{}",
            String::from_utf8_lossy(&python.stderr)
        );
        let bytes = hex::decode(String::from_utf8_lossy(&python.stdout).trim()).unwrap();
        let committed =
            crate::session_reads::wire::CommandResult::decode(bytes.as_slice()).unwrap();
        assert!(matches!(&committed.result, Some(Output::Receipt(receipt))
            if receipt.effect == i32::from(Effect::Confirmed) && receipt.command.as_ref() == Some(&command)));
        assert!(committed.review_detail.is_none());
        assert_eq!(
            issuer
                .lookup_held_decline(&owner.record.record_id, key.clone())
                .unwrap(),
            committed
        );
        assert_eq!(
            issuer
                .commit_held_decline(&owner.record.record_id, approval)
                .unwrap(),
            committed
        );
        assert_eq!(
            lookup(&issuer, &delegated.record, "http", &id)
                .unwrap()
                .body["code"],
            "declined"
        );
        assert_eq!(double.submitted.available_permits(), 0);

        let page_request = DecisionPageRequest {
            source_id: issuer.config.public_origin.clone(),
            filter: None,
            page_size: 8,
            cursor: Vec::new(),
            from_unix_ms: Some(at - 1_000),
            until_unix_ms: Some(at + 1_000),
        };
        let page = issuer
            .held_decision_history(&native.record.record_id, page_request.clone())
            .unwrap();
        assert_eq!(page.status, i32::from(DecisionPageStatus::Complete));
        assert_eq!(page.facts.len(), 1);
        assert_eq!(page.facts[0].settled_unix_ms, at);
        assert!(page.facts[0].display_actor.is_none());
        let denied = issuer
            .held_decision_history(&delegated.record.record_id, page_request)
            .unwrap();
        assert_eq!(denied.status, i32::from(DecisionPageStatus::Denied));
        assert!(denied.source_id.is_empty() && denied.facts.is_empty());
        let before_revoke = request(52, at, "ownership change fixture");
        let second_id = before_revoke.request_id().to_owned();
        let pending = prepare(&issuer, &delegated.record, "http", before_revoke).unwrap();
        assert_eq!(
            commit(&issuer, &delegated.record, "http", &pending)
                .unwrap()
                .body["outcome"],
            "held"
        );
        let second = {
            let state = issuer.authority.locked().unwrap();
            store::reservation(&state.conn, &delegated.record.principal, &second_id)
                .unwrap()
                .unwrap()
        };
        let before_revoke = crate::session_reads::wire::Command {
            key: Some(OperationKey {
                operation_id: "decline-2".into(),
            }),
            action: Some(Action::DeclineHeldIntent(DeclineHeldIntent {
                authority_id: issuer.config.public_origin.clone(),
                hold_id: second.receipt_id.as_bytes().to_vec(),
                hold_revision: held_decline::revision(&second).unwrap().to_vec(),
            })),
        };
        let prepared = issuer
            .prepare_held_decline(&native.record.record_id, before_revoke)
            .unwrap();
        let Some(Output::Prepared(pending_decline)) = prepared.result else {
            panic!("{prepared:?}")
        };
        issuer.authority.revoke(&owner.record.record_id).unwrap();
        assert!(issuer
            .commit_held_decline(&native.record.record_id, pending_decline)
            .is_err());
        assert!(issuer
            .lookup_held_decline(&native.record.record_id, key)
            .is_err());
        let state = issuer.authority.locked().unwrap();
        let unchanged = store::reservation(&state.conn, &delegated.record.principal, &second_id)
            .unwrap()
            .unwrap();
        assert_eq!(unchanged.state, Phase::Held);
        let facts: i64 = state
            .conn
            .query_row(
                "SELECT count(*) FROM audit WHERE action = 'held_intent_declined'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(facts, 1);
    }

    #[tokio::test]
    async fn sc12_held_confirm_and_decline_each_settle_once() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (issuer, fixture, double) =
            super::super::tests::command_double_transport_fixture(&oidc, &dir).await;
        let (_, _, delegated) =
            super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        issuer.authority.allow_synthetic_for_test(&delegated.handle);
        issuer
            .authority
            .edit_fixture_record(&delegated.record.record_id, |record| {
                if let Grants::Delegated { grant } = &mut record.grants {
                    grant.rate = 5;
                    grant.verbs = vec!["send".to_owned()];
                    grant.confirm_verbs = vec!["send".to_owned()];
                    grant.targets = vec![super::super::authority::Target {
                        node: "fixture.node".to_owned(),
                        endpoint: "claude-1@fixture.node".to_owned(),
                    }];
                }
            });
        fixture.bind(target());
        let at = now_ms();
        fixture.freeze_clock(at);
        for (case, confirm) in [(10, false), (11, true)] {
            let frozen = request(case, at, "hold");
            let id = frozen.request_id().to_owned();
            let prepared = prepare(&issuer, &delegated.record, "http", frozen).unwrap();
            let held = commit(&issuer, &delegated.record, "http", &prepared).unwrap();
            assert_eq!(held.body["outcome"], "held");
            assert_eq!(double.submitted.available_permits(), 0);
            issuer
                .decide_command_for_test(&delegated.record.principal, &id, confirm)
                .unwrap();
            issuer
                .decide_command_for_test(&delegated.record.principal, &id, !confirm)
                .unwrap();
            if confirm {
                double.submitted.acquire().await.unwrap().forget();
                assert_eq!(
                    lookup(&issuer, &delegated.record, "http", &id)
                        .unwrap()
                        .body["outcome"],
                    "effect_unknown"
                );
            } else {
                assert_eq!(
                    lookup(&issuer, &delegated.record, "http", &id)
                        .unwrap()
                        .body["code"],
                    "declined"
                );
            }
        }

        let next = |case, label| {
            let frozen = request(case, at, label);
            let id = frozen.request_id().to_owned();
            let prepared = prepare(&issuer, &delegated.record, "http", frozen).unwrap();
            assert_eq!(
                commit(&issuer, &delegated.record, "http", &prepared)
                    .unwrap()
                    .body["outcome"],
                "held"
            );
            id
        };
        let unswept = next(12, "unswept");
        let sweeping = next(13, "sweep-race");
        let stale = {
            let state = issuer.authority.locked().unwrap();
            store::held_candidates(&state.conn, 0)
                .unwrap()
                .into_iter()
                .find(|(_, row)| row.request_id == sweeping)
                .unwrap()
                .1
        };
        issuer
            .decide_command_for_test(&delegated.record.principal, &sweeping, true)
            .unwrap();
        double.submitted.acquire().await.unwrap().forget();

        let after = at + issuer.config.confirm_ttl_secs as i64 * 1_000;
        fixture.freeze_clock(after);
        issuer.expire_hold(&stale, after).unwrap();
        assert_eq!(
            lookup(&issuer, &delegated.record, "http", &sweeping)
                .unwrap()
                .body["outcome"],
            "effect_unknown",
            "stale expiry sweep overwrote a submitting reservation"
        );
        issuer
            .decide_command_for_test(&delegated.record.principal, &unswept, true)
            .unwrap();
        assert_eq!(
            lookup(&issuer, &delegated.record, "http", &unswept)
                .unwrap()
                .body["code"],
            "confirmation_expired",
            "expired unswept reservation accepted confirmation"
        );
        assert_eq!(double.submitted.available_permits(), 0);

        fixture.freeze_clock(at);
        let changed = next(14, "changed");
        let mut changed_target = target();
        changed_target["incarnation"] = json!(4);
        fixture.clear_bindings();
        fixture.bind(changed_target);
        issuer
            .decide_command_for_test(&delegated.record.principal, &changed, true)
            .unwrap();
        assert_eq!(
            lookup(&issuer, &delegated.record, "http", &changed)
                .unwrap()
                .body["code"],
            "target_changed",
            "changed target lost the target_changed refusal"
        );
        assert_eq!(double.submitted.available_permits(), 0);

        fixture.freeze_clock(at + RATE_WINDOW_MS);
        let mut pending_request = request(15, at + RATE_WINDOW_MS, "revocation-first");
        if let PreparedRequest::Send(ref mut send) = pending_request {
            send.target.incarnation = 4;
        }
        let pending_id = pending_request.request_id().to_owned();
        let pending = prepare(&issuer, &delegated.record, "http", pending_request).unwrap();
        assert_eq!(
            commit(&issuer, &delegated.record, "http", &pending)
                .unwrap()
                .body["outcome"],
            "held"
        );
        issuer
            .authority
            .revoke(&delegated.record.record_id)
            .unwrap();
        issuer
            .decide_command_for_test(&delegated.record.principal, &pending_id, true)
            .unwrap();
        {
            let state = issuer.authority.locked().unwrap();
            let row = store::reservation(&state.conn, &delegated.record.principal, &pending_id)
                .unwrap()
                .unwrap();
            assert_eq!(row.code.as_deref(), Some("denied"));
        }
        assert_eq!(
            double.submitted.available_permits(),
            0,
            "revocation-first hold submitted"
        );
        *double.outcome.lock().unwrap() = Some(DoubleOutcome::Admitted);
        double.release.notify_waiters();
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            loop {
                {
                    let state = issuer.authority.locked().unwrap();
                    let row =
                        store::reservation(&state.conn, &delegated.record.principal, &sweeping)
                            .unwrap()
                            .unwrap();
                    if row.state != Phase::Submitting {
                        assert_eq!(
                            row.state,
                            Phase::Admitted,
                            "post-confirm revocation rewrote the executor disposition"
                        );
                        break;
                    }
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn sc14_abandoned_reservations_stay_charged_until_recovery() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (issuer, fixture, double) =
            super::super::tests::command_double_transport_fixture(&oidc, &dir).await;
        let (_, native, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        fixture.bind(target());
        fixture.abandon.store(true, Ordering::SeqCst);
        let at = now_ms();
        let maximum = issuer.config.command_reserved_max_per_record as u128;
        let mut earlier = Vec::new();
        for case in 1..=maximum {
            let at = at + (case as i64 - 1) / COMMITS_PER_MINUTE as i64 * RATE_WINDOW_MS;
            fixture.freeze_clock(at);
            let frozen = request(case, at, "abandon");
            let id = frozen.request_id().to_owned();
            let prepared = prepare(&issuer, &native.record, "http", frozen).unwrap();
            let answer = commit(&issuer, &native.record, "http", &prepared).unwrap();
            assert_eq!(answer.body["outcome"], "effect_unknown");
            earlier.push((id, answer.body["receipt_id"].clone()));
        }
        let excess = prepare(
            &issuer,
            &native.record,
            "http",
            request(maximum + 1, at, "excess"),
        )
        .unwrap();
        assert_eq!(
            commit(&issuer, &native.record, "http", &excess).err(),
            Some(Refusal::UNAVAILABLE)
        );
        assert_eq!(fixture.permits.load(Ordering::SeqCst), maximum as usize);
        for (id, receipt) in &earlier {
            let answer = lookup(&issuer, &native.record, "http", id).unwrap();
            assert_eq!(&answer.body["receipt_id"], receipt);
            assert_eq!(answer.body["outcome"], "effect_unknown");
        }
        issuer.recover_commands().unwrap();
        issuer.resume_admitted_refreshes();
        issuer.recover_commands().unwrap();
        issuer.resume_admitted_refreshes();
        assert_eq!(double.submitted.available_permits(), 0);
        for (id, receipt) in earlier {
            let answer = lookup(&issuer, &native.record, "http", &id).unwrap();
            assert_eq!(answer.body["receipt_id"], receipt);
            assert_eq!(answer.body["code"], "outcome_unknown");
        }
        assert_eq!(
            commit(&issuer, &native.record, "http", &excess)
                .unwrap()
                .body["outcome"],
            "effect_unknown"
        );
    }

    #[tokio::test]
    async fn sc1_revocation_is_ordered_by_the_submit_cas() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        for revoke_first in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let (issuer, fixture, double) =
                super::super::tests::command_double_transport_fixture(&oidc, &dir).await;
            let (_, native, _) =
                super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
            fixture.bind(target());
            let frozen = request(1, now_ms(), "ordered");
            let id = frozen.request_id().to_owned();
            let prepared = prepare(&issuer, &native.record, "http", frozen).unwrap();
            if revoke_first {
                let entered = Arc::new(std::sync::Barrier::new(2));
                let release = Arc::new(std::sync::Barrier::new(2));
                *fixture.before_submit.lock().unwrap() = Some((entered.clone(), release.clone()));
                let owner = issuer.clone();
                let record = native.record.clone();
                let task =
                    tokio::task::spawn_blocking(move || commit(&owner, &record, "http", &prepared));
                let revoke = issuer.clone();
                let record_id = native.record.record_id.clone();
                tokio::task::spawn_blocking(move || {
                    entered.wait();
                    revoke.authority.revoke(&record_id).unwrap();
                    release.wait();
                })
                .await
                .unwrap();
                assert_eq!(task.await.unwrap().unwrap().body["code"], "denied");
                assert_eq!(
                    double.submitted.available_permits(),
                    0,
                    "revoked before CAS reached executor"
                );
                assert_eq!(
                    *fixture.writes.lock().unwrap(),
                    [Phase::Reserved, Phase::Refused]
                );
            } else {
                commit(&issuer, &native.record, "http", &prepared).unwrap();
                double.submitted.acquire().await.unwrap().forget();
                issuer.authority.revoke(&native.record.record_id).unwrap();
                *double.outcome.lock().unwrap() = Some(DoubleOutcome::Admitted);
                double.release.notify_waiters();
                tokio::time::timeout(std::time::Duration::from_secs(3), async {
                    loop {
                        if fixture.writes.lock().unwrap().last() == Some(&Phase::Admitted) {
                            break;
                        }
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("post-CAS revocation rewrote the outcome");
            }
            assert_eq!(
                lookup(&issuer, &native.record, "http", &id).err(),
                Some(Refusal::UNAUTHENTICATED),
            );
        }
    }

    #[tokio::test]
    async fn sc15_unchanged_retry_uses_reservation_before_age_and_expires_after_compaction() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (issuer, fixture) =
            super::super::tests::exact_command_transport_fixture(&oidc, &dir).await;
        let (_, native, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        fixture.bind(target());
        let at = now_ms();
        fixture.freeze_clock(at);
        let command = request(2, at, "historical");
        let prepared = prepare(&issuer, &native.record, "http", command.clone()).unwrap();
        let receipt = commit(&issuer, &native.record, "http", &prepared).unwrap();
        for advance in [121_000, 172_800_000] {
            fixture.freeze_clock(at + advance);
            {
                let state = issuer.authority.locked().unwrap();
                let cutoff = (at + advance)
                    .saturating_sub(issuer.config.receipt_retention_secs as i64 * 1_000);
                store::compact(&state.conn, cutoff, at + advance).unwrap();
            }
            let restored = prepare(&issuer, &native.record, "http", command.clone()).unwrap();
            assert_eq!(
                restored.body["receipt_id"], receipt.body["receipt_id"],
                "reservation was not checked before request age"
            );
            assert_eq!(restored.body["lookup"], true);
            assert_eq!(
                commit(&issuer, &native.record, "http", &prepared)
                    .unwrap()
                    .body["receipt_id"],
                receipt.body["receipt_id"],
                "consumed binding disappeared during receipt retention"
            );
        }
        let after = at + issuer.config.receipt_retention_secs as i64 * 1000 + 1;
        fixture.freeze_clock(after);
        {
            let state = issuer.authority.locked().unwrap();
            store::compact(&state.conn, at + 1, after).unwrap();
        }
        assert_eq!(
            prepare(&issuer, &native.record, "http", command)
                .unwrap()
                .body["code"],
            "expired_request"
        );
        assert_eq!(
            commit(&issuer, &native.record, "http", &prepared)
                .unwrap()
                .body["code"],
            "intent_invalid"
        );
        let fresh = prepare(
            &issuer,
            &native.record,
            "http",
            request(2, after, "historical"),
        )
        .unwrap();
        assert_eq!(fresh.body["type"], "prepared");
        assert_ne!(
            commit(&issuer, &native.record, "http", &fresh)
                .unwrap()
                .body["receipt_id"],
            receipt.body["receipt_id"]
        );
    }

    #[tokio::test]
    async fn sc2_in_flight_owner_recovers_after_intent_deadline() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (issuer, fixture, double) =
            super::super::tests::command_double_transport_fixture(&oidc, &dir).await;
        let (_, native, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        fixture.bind(target());
        let at = now_ms();
        fixture.freeze_clock(at);
        let prepared =
            prepare(&issuer, &native.record, "http", request(1, at, "in flight")).unwrap();
        let initial = commit(&issuer, &native.record, "http", &prepared).unwrap();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            double.submitted.acquire(),
        )
        .await
        .unwrap()
        .unwrap()
        .forget();
        fixture.freeze_clock(at + issuer.config.intent_ttl_ms as i64 + 1);
        let replay = commit(&issuer, &native.record, "http", &prepared).unwrap();
        assert_eq!(
            replay.body["receipt_id"], initial.body["receipt_id"],
            "in-flight owner lost receipt after intent TTL"
        );
        assert_eq!(replay.body["lookup"], true);
        assert_eq!(replay.body["outcome"], "effect_unknown");
        assert_eq!(fixture.permits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn sc3_each_generation_component_fences_a_prepared_intent() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        for transport in ["http", "ws-fixture"] {
            let dir = tempfile::tempdir().unwrap();
            let (issuer, fixture) =
                super::super::tests::exact_command_transport_fixture(&oidc, &dir).await;
            let (_, native, _) =
                super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
            for change in 0..3 {
                fixture.clear_bindings();
                fixture.bind(target());
                let frozen = request(50 + change, now_ms(), "generation");
                let prepared = prepare(&issuer, &native.record, transport, frozen).unwrap();
                let mut updated = target();
                match change {
                    0 => updated["incarnation"] = json!(4),
                    1 => updated["state_epoch"] = json!("1a1b2c3d4e5f60718293a4b5c6d7e8f9"),
                    _ => updated["selector"]["generation"] = json!(8),
                }
                fixture.clear_bindings();
                fixture.bind(updated);
                let answer = commit(&issuer, &native.record, transport, &prepared).unwrap();
                assert_eq!(
                    answer.body["code"], "target_changed",
                    "generation check was lost before submit"
                );
                assert_eq!(fixture.writes.lock().unwrap().last(), Some(&Phase::Refused));
            }
        }
    }

    #[tokio::test]
    async fn sc4_changed_prepare_conflicts_with_an_existing_reservation() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (issuer, fixture) =
            super::super::tests::exact_command_transport_fixture(&oidc, &dir).await;
        let (_, native, delegated) =
            super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        fixture.bind(target());
        let at = now_ms();
        for (id, carrier) in [(1, "http"), (2, "ws-fixture")] {
            let original = request(id, at, "original");
            let prepared = prepare(&issuer, &native.record, carrier, original.clone()).unwrap();
            let initial = commit(&issuer, &native.record, carrier, &prepared).unwrap();
            let conflict =
                prepare(&issuer, &native.record, carrier, request(id, at, "changed")).unwrap();
            assert_eq!(
                conflict.body["code"], "conflict",
                "changed prepare disclosed the incumbent receipt"
            );
            assert!(conflict.body.get("intent").is_none());
            assert_ne!(conflict.body["receipt_id"], initial.body["receipt_id"]);
            let recovered = prepare(&issuer, &native.record, carrier, original).unwrap();
            assert_eq!(recovered.body["receipt_id"], initial.body["receipt_id"]);
        }
        issuer.authority.allow_synthetic_for_test(&delegated.handle);
        issuer
            .authority
            .edit_fixture_record(&delegated.record.record_id, |record| {
                if let Grants::Delegated { grant } = &mut record.grants {
                    grant.targets = vec![super::super::authority::Target {
                        node: "fixture.node".to_owned(),
                        endpoint: "claude-1@fixture.node".to_owned(),
                    }];
                }
            });
        let other = prepare(
            &issuer,
            &delegated.record,
            "http",
            request(1, at, "original"),
        )
        .unwrap();
        let own = lookup(&issuer, &native.record, "http", &format!("{:032x}", 1)).unwrap();
        let other = commit(&issuer, &delegated.record, "http", &other)
            .unwrap_or_else(|_| panic!("request ID collision incorrectly crossed principals"));
        assert_ne!(
            own.body["receipt_id"], other.body["receipt_id"],
            "request ID collision incorrectly crossed principals"
        );
        assert_eq!(fixture.permits.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn command_budget_counts_outstanding_intents_across_records() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (issuer, fixture) =
            super::super::tests::exact_command_transport_fixture(&oidc, &dir).await;
        let (browser, native, _) =
            super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        fixture.bind(target());
        let at = now_ms();
        fixture.freeze_clock(at);
        for case in 1..=4 {
            let record = if case % 2 == 0 {
                &browser.record
            } else {
                &native.record
            };
            assert_eq!(
                prepare(&issuer, record, "ws", request(case, at, "outstanding"))
                    .unwrap()
                    .body["type"],
                "prepared"
            );
        }
        assert_eq!(
            prepare(
                &issuer,
                &native.record,
                "http",
                request(5, at, "outstanding")
            )
            .err(),
            Some(Refusal::RATE_LIMIT)
        );
        let fresh = at + issuer.config.intent_ttl_ms as i64;
        fixture.freeze_clock(fresh);
        assert_eq!(
            prepare(
                &issuer,
                &native.record,
                "http",
                request(5, fresh, "new window")
            )
            .unwrap()
            .body["type"],
            "prepared"
        );
    }

    #[tokio::test]
    async fn command_budget_limits_prepares_and_commits_per_minute() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (issuer, fixture) =
            super::super::tests::exact_command_transport_fixture(&oidc, &dir).await;
        let (browser, native, _) =
            super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        assert_eq!(browser.record.principal, native.record.principal);
        assert_ne!(browser.record.record_id, native.record.record_id);
        fixture.bind(target());
        let at = now_ms();
        fixture.freeze_clock(at);

        for (id, count) in [(1, 4), (2, 4), (3, 2)] {
            let prepared: Vec<_> = (0..count)
                .map(|index| {
                    let (record, carrier) = if index % 2 == 0 {
                        (&native.record, "http")
                    } else {
                        (&browser.record, "ws")
                    };
                    (
                        record,
                        carrier,
                        prepare(&issuer, record, carrier, request(id, at, "prepare budget"))
                            .unwrap(),
                    )
                })
                .collect();
            for (record, carrier, intent) in prepared {
                assert_eq!(
                    commit(&issuer, record, carrier, &intent).unwrap().body["code"],
                    "unattested"
                );
            }
        }
        assert_eq!(
            prepare(
                &issuer,
                &native.record,
                "http",
                request(4, at, "eleventh prepare")
            )
            .err(),
            Some(Refusal::RATE_LIMIT),
            "the combined prepare budget must apply across credential records"
        );
        let repeated = prepare(
            &issuer,
            &native.record,
            "http",
            request(1, at, "prepare budget"),
        )
        .unwrap_or_else(|_| panic!("reserved prepare replay charged the exhausted budget"));
        assert_eq!(repeated.body["lookup"], true);
        assert_eq!(repeated.body["code"], "unattested");
        let original = lookup(&issuer, &native.record, "http", &format!("{:032x}", 1)).unwrap();
        assert_eq!(repeated.body["receipt_id"], original.body["receipt_id"]);

        let fresh = at + RATE_WINDOW_MS;
        fixture.freeze_clock(fresh);
        for id in 10..=15 {
            let (record, carrier) = if id % 2 == 0 {
                (&native.record, "http")
            } else {
                (&browser.record, "ws")
            };
            let prepared = prepare(
                &issuer,
                record,
                carrier,
                request(id, fresh, "commit budget"),
            )
            .unwrap();
            let answer = commit(&issuer, record, carrier, &prepared).unwrap();
            if id == 15 {
                assert_eq!(
                    answer.body["code"], "budget_exceeded",
                    "sixth commit was not budget_refused"
                );
                let state = issuer.authority.locked().unwrap();
                let hash: [u8; 32] =
                    Sha256::digest(prepared.body["intent"].as_str().unwrap().as_bytes()).into();
                assert!(!store::intent(&state.conn, &hash).unwrap().unwrap().consumed);
                assert!(store::reservation(
                    &state.conn,
                    &native.record.principal,
                    prepared.body["request_id"].as_str().unwrap()
                )
                .unwrap()
                .is_none());
            } else {
                assert_eq!(answer.body["code"], "unattested");
            }
        }
    }

    #[tokio::test]
    async fn matching_delegated_commit_replay_does_not_charge_command_budget() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (issuer, fixture) =
            super::super::tests::exact_command_transport_fixture(&oidc, &dir).await;
        let (_, _, delegated) =
            super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        issuer.authority.allow_synthetic_for_test(&delegated.handle);
        issuer
            .authority
            .edit_fixture_record(&delegated.record.record_id, |record| {
                if let Grants::Delegated { grant } = &mut record.grants {
                    grant.targets = vec![super::super::authority::Target {
                        node: "fixture.node".to_owned(),
                        endpoint: "claude-1@fixture.node".to_owned(),
                    }];
                }
            });
        fixture.bind(target());
        let at = now_ms();
        fixture.freeze_clock(at);
        let prepared = prepare(
            &issuer,
            &delegated.record,
            "http",
            request(1, at, "delegated rate one"),
        )
        .unwrap();
        let first = commit(&issuer, &delegated.record, "http", &prepared).unwrap();
        assert_eq!(first.body["code"], "unattested");
        let replay = commit(&issuer, &delegated.record, "http", &prepared)
            .unwrap_or_else(|_| panic!("matching replay charged the exhausted commit budget"));
        assert_eq!(replay.body["receipt_id"], first.body["receipt_id"]);
        assert_eq!(replay.body["lookup"], true);
        assert_eq!(fixture.permits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn concurrent_commits_charge_exactly_one_remaining_budget_slot() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (issuer, fixture, double) =
            super::super::tests::command_double_transport_fixture(&oidc, &dir).await;
        let (_, native, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        fixture.bind(target());
        let at = now_ms();
        fixture.freeze_clock(at);

        for id in 1..=4 {
            let prepared =
                prepare(&issuer, &native.record, "http", request(id, at, "warmup")).unwrap();
            assert_eq!(
                commit(&issuer, &native.record, "http", &prepared)
                    .unwrap()
                    .body["outcome"],
                "effect_unknown"
            );
        }
        let count = || {
            issuer.commands.rate.lock().unwrap()[&native.record.principal]
                .commits
                .len()
        };
        assert_eq!(count(), 4);
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let race = |id| {
            let prepared =
                prepare(&issuer, &native.record, "http", request(id, at, "race")).unwrap();
            let barrier = barrier.clone();
            let issuer = issuer.clone();
            let record = native.record.clone();
            tokio::task::spawn_blocking(move || {
                barrier.wait();
                commit(&issuer, &record, "http", &prepared).unwrap()
            })
        };
        let (first, second) = tokio::join!(race(5), race(6));
        let replies = [first.unwrap(), second.unwrap()];
        let winner = replies
            .iter()
            .find(|reply| reply.body["outcome"] == "effect_unknown")
            .expect("exactly one racing commit must claim the remaining slot");
        let refused = replies
            .iter()
            .find(|reply| reply.body["code"] == "budget_exceeded")
            .expect("the other racing commit must exhaust the budget");
        assert_eq!(refused.body["outcome"], "refused");
        assert_eq!(count(), 5, "the race must charge exactly one slot");
        assert_eq!(fixture.permits.load(Ordering::SeqCst), 5);

        let submissions = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            double.submitted.acquire_many(5),
        )
        .await
        .unwrap()
        .unwrap();
        submissions.forget();
        *double.outcome.lock().unwrap() = Some(DoubleOutcome::Admitted);
        double.release.notify_waiters();
        let id = winner.body["request_id"].as_str().unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let settled = lookup(&issuer, &native.record, "http", id).unwrap();
                if settled.body["outcome"] == "admitted" {
                    assert_eq!(settled.body["receipt_id"], winner.body["receipt_id"]);
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(double.requests.lock().unwrap().len(), 5);
        assert_eq!(count(), 5);
    }

    struct FakeApprovalChannel {
        _dir: tempfile::TempDir,
        door: ApprovalChannelConfig,
        received: Arc<Mutex<Vec<Value>>>,
        next_decide_error: Arc<Mutex<Option<&'static str>>>,
        pending_expires_at: Arc<std::sync::atomic::AtomicI64>,
        pending_override: Arc<Mutex<Option<Value>>>,
        decide_reply_override: Arc<Mutex<Option<String>>>,
    }

    fn spawn_fake_approval_channel(node: &str) -> FakeApprovalChannel {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let root = dir.path().canonicalize().unwrap();
        let sock = root.join("approval.sock");
        let cred = root.join("approval-proof");
        std::fs::write(&cred, b"synthetic-approval-proof\n").unwrap();
        std::fs::set_permissions(&cred, std::fs::Permissions::from_mode(0o600)).unwrap();
        let listener = UnixListener::bind(&sock).unwrap();
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).unwrap();

        let received = Arc::new(Mutex::new(Vec::new()));
        let next_decide_error = Arc::new(Mutex::new(None::<&'static str>));
        let pending_expires_at = Arc::new(std::sync::atomic::AtomicI64::new(
            crate::storage::now_epoch_secs() + 300,
        ));
        let pending_override = Arc::new(Mutex::new(None::<Value>));
        let decide_reply_override = Arc::new(Mutex::new(None::<String>));
        let rec = received.clone();
        let err_slot = next_decide_error.clone();
        let exp_slot = pending_expires_at.clone();
        let pend_slot = pending_override.clone();
        let dec_raw_slot = decide_reply_override.clone();

        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut proof = String::new();
                if reader.read_line(&mut proof).unwrap_or(0) == 0 {
                    continue;
                }
                let mut body = String::new();
                if reader.read_line(&mut body).unwrap_or(0) == 0 {
                    continue;
                }
                let val: Value = serde_json::from_str(&body).unwrap();
                if val.get("operation").and_then(|v| v.as_str()) == Some("pending") {
                    let exp = exp_slot.load(std::sync::atomic::Ordering::SeqCst);
                    let result = pend_slot.lock().unwrap().clone().unwrap_or_else(|| {
                        json!({
                            "approval_id": "appr-u5-1",
                            "binding": { "identity": { "session_id": "session-1", "generation": 1 } },
                            "turn_id": "turn-1",
                            "operation_digest": "a".repeat(64),
                            "policy_revision": 1,
                            "expires_at": exp,
                            "options": [
                                { "option_id": "opt-allow", "kind": "allow_once", "name": "Allow once" },
                                { "option_id": "opt-deny", "kind": "reject_once", "name": "Deny once" }
                            ],
                            "raw": { "toolCall": { "kind": "execute" }, "secret_arg": "should-never-reach-browser" }
                        })
                    });
                    let reply = json!({
                        "status": "ok",
                        "result": result,
                    });
                    let mut out = serde_json::to_vec(&reply).unwrap();
                    out.push(b'\n');
                    let _ = stream.write_all(&out);
                } else {
                    rec.lock().unwrap().push(val);
                    if let Some(raw_reply) = dec_raw_slot.lock().unwrap().take() {
                        let mut out = raw_reply.into_bytes();
                        if !out.ends_with(b"\n") {
                            out.push(b'\n');
                        }
                        let _ = stream.write_all(&out);
                        continue;
                    }
                    let maybe_err = err_slot.lock().unwrap().take();
                    let reply = match maybe_err {
                        Some(code) => json!({ "status": "error", "code": code }),
                        None => json!({
                            "status": "ok",
                            "result": {
                                "receipt": { "authorization": { "state": "allowed", "policy_revision": "1" } }
                            }
                        }),
                    };
                    let mut out = serde_json::to_vec(&reply).unwrap();
                    out.push(b'\n');
                    let _ = stream.write_all(&out);
                }
            }
        });

        FakeApprovalChannel {
            _dir: dir,
            door: ApprovalChannelConfig {
                node: node.to_owned(),
                approval_socket: sock,
                approval_credential_file: cred,
            },
            received,
            next_decide_error,
            pending_expires_at,
            pending_override,
            decide_reply_override,
        }
    }

    async fn u5_issuer(
        oidc: &Fixture,
        dir: &tempfile::TempDir,
        door: ApprovalChannelConfig,
    ) -> Arc<Issuer> {
        let mut cfg = super::super::tests::config(&oidc.issuer());
        cfg.executor = Some(executor_wire::ExecutorConfig {
            lifecycle_socket: door.approval_socket.with_file_name("lifecycle.sock"),
            node: door.node.clone(),
            observe: true,
            commands: vec!["decide".into()],
            poll_ms: 5000,
            approval_socket: Some(door.approval_socket.clone()),
            approval_credential_file: Some(door.approval_credential_file.clone()),
        });
        super::super::tests::issuer_with_config(oidc, dir, false, cfg).await
    }

    fn decide_req_ref(
        id: u128,
        at: i64,
        node: &str,
        decision: &str,
        approval_ref: &str,
        tool_label: &str,
        expires_at: i64,
    ) -> PreparedRequest {
        serde_json::from_value(json!({
            "request_id": format!("{id:032x}"),
            "requested_at": at,
            "verb": "decide",
            "target": {
                "node": node,
                "selector": { "kind": "execution", "session_id": "session-1", "generation": 1 }
            },
            "params": {
                "approval_ref": approval_ref,
                "decision": decision,
                "tool_label": tool_label,
                "expires_at": expires_at,
            }
        }))
        .unwrap()
    }

    fn decide_req_with(
        id: u128,
        at: i64,
        node: &str,
        decision: &str,
        tool_label: &str,
        expires_at: i64,
    ) -> PreparedRequest {
        decide_req_ref(id, at, node, decision, "appr-u5-1", tool_label, expires_at)
    }

    fn decide_req(
        id: u128,
        at: i64,
        node: &str,
        decision: &str,
        expires_at: i64,
    ) -> PreparedRequest {
        decide_req_with(id, at, node, decision, "execute", expires_at)
    }

    #[tokio::test]
    async fn invited_approver_uses_its_own_command_and_carrier_identity() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let fake = spawn_fake_approval_channel("fixture.node");
        let directory = tempfile::tempdir().unwrap();
        let mut config = super::super::tests::config(&oidc.issuer());
        config.executor = Some(executor_wire::ExecutorConfig {
            lifecycle_socket: fake.door.approval_socket.with_file_name("lifecycle.sock"),
            node: fake.door.node.clone(),
            observe: true,
            commands: vec!["decide".into()],
            poll_ms: 5_000,
            approval_socket: Some(fake.door.approval_socket.clone()),
            approval_credential_file: Some(fake.door.approval_credential_file.clone()),
        });
        config.grants = serde_json::from_value(json!([{
            "name":"invited-approver","match":{"reviewer":"fixture-approver"},
            "preset":"approver","scope":[{"kind":"node","node":"fixture.node"}],
            "expires_at":crate::storage::now_epoch_secs()+300
        }]))
        .unwrap();
        let issuer =
            super::super::tests::issuer_with_config(&oidc, &directory, false, config).await;
        let owner = issuer
            .authority
            .login("alice@example.org", &oidc.issuer(), "fixture-owner", None)
            .unwrap();
        let token = issuer
            .authority
            .mint_invite(&owner.record.record_id, "invited-approver", 900, 16)
            .unwrap();
        let reviewer = issuer.authority.redeem_invite(&token).unwrap().record;
        let expires = fake
            .pending_expires_at
            .load(std::sync::atomic::Ordering::SeqCst);
        let id = 7219_u128;
        let prepared = prepare(
            &issuer,
            &reviewer,
            "ws",
            decide_req(id, now_ms(), "fixture.node", "approve", expires),
        )
        .unwrap();
        commit(&issuer, &reviewer, "ws", &prepared).unwrap();
        let request_id = format!("{id:032x}");
        let result = settle_decide(&issuer, &reviewer, &request_id).await;
        assert_eq!(result["outcome"], "admitted", "{result}");
        let calls = fake.received.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0]["carrier"],
            json!({
                "kind":"mission_control","issuer":super::super::authority::REVIEWER_ISSUER,
                "subject":"fixture-approver","actor":reviewer.principal
            })
        );
        let state = issuer.authority.locked().unwrap();
        let actor: String = state
            .conn
            .query_row(
                "SELECT principal FROM command_reservations WHERE request_id=?1",
                [&request_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(actor, reviewer.principal);
        assert_ne!(actor, owner.record.principal);
    }

    #[tokio::test]
    async fn g3_approval_permission_is_distinct_and_scoped() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let fake = spawn_fake_approval_channel("fixture.node");
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = super::super::tests::config(&oidc.issuer());
        cfg.executor = Some(executor_wire::ExecutorConfig {
            lifecycle_socket: fake.door.approval_socket.with_file_name("lifecycle.sock"),
            node: fake.door.node.clone(),
            observe: true,
            commands: vec!["decide".into()],
            poll_ms: 5000,
            approval_socket: Some(fake.door.approval_socket.clone()),
            approval_credential_file: Some(fake.door.approval_credential_file.clone()),
        });
        cfg.grants = serde_json::from_value(json!([
            {"name":"reviewer","match":{"email":"reviewer@example.test"},"preset":"approver",
             "scope":[{"kind":"node","node":"fixture.node"}],"expires_at":"never"},
            {"name":"operator","match":{"email":"operate@example.test"},"permissions":["operate"],
             "scope":[{"kind":"fleet"}],"expires_at":"never"},
            {"name":"scoped-owner","match":{"email":"scoped-owner@example.test"},"preset":"owner",
             "scope":[{"kind":"node","node":"fixture.node"}],"expires_at":"never"}
        ]))
        .unwrap();
        let mut issuer = super::super::tests::issuer_with_config(&oidc, &dir, false, cfg).await;
        let clock = Arc::new(ExactCommandAuthorityFixture::default());
        Arc::get_mut(&mut issuer).unwrap().commands.fixture = Some(clock.clone());
        let login = |email: &str, subject: &str| {
            issuer
                .authority
                .login_with_grants(
                    &crate::enroll_ca::VerifiedClaims {
                        provider: oidc.issuer(),
                        iss: oidc.issuer(),
                        sub: subject.into(),
                        email: Some(email.into()),
                        email_verified: true,
                        hd: None,
                        groups: Vec::new(),
                        display_name: None,
                        preferred_username: None,
                    },
                    &oidc.issuer(),
                    None,
                    None,
                    &[],
                    None,
                )
                .unwrap()
                .record
        };
        let reviewer = login("reviewer@example.test", "reviewer");
        let operator = login("operate@example.test", "operator");
        let expires = fake
            .pending_expires_at
            .load(std::sync::atomic::Ordering::SeqCst);
        let refused = prepare(
            &issuer,
            &operator,
            "ws",
            decide_req(7101, now_ms(), "fixture.node", "approve", expires),
        );
        assert_eq!(refused.err(), Some(Refusal::FORBIDDEN));
        assert!(prepare(
            &issuer,
            &reviewer,
            "ws",
            decide_req(7102, now_ms(), "elsewhere", "approve", expires)
        )
        .is_err());
        assert!(fake.received.lock().unwrap().is_empty());

        let scoped_owner = login("scoped-owner@example.test", "scoped-owner");
        prepare(
            &issuer,
            &scoped_owner,
            "ws",
            decide_req(7104, now_ms(), "fixture.node", "approve", expires),
        )
        .expect("a scoped owner can prepare an approval");
        let prepared = prepare(
            &issuer,
            &reviewer,
            "ws",
            decide_req(7103, now_ms(), "fixture.node", "approve", expires),
        )
        .expect("a scoped approver can prepare");
        commit(&issuer, &reviewer, "ws", &prepared).unwrap();
        let id = format!("{:032x}", 7103_u128);
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            loop {
                if lookup(&issuer, &reviewer, "ws", &id).unwrap().body["outcome"] == "admitted" {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        {
            let calls = fake.received.lock().unwrap();
            assert_eq!(calls.len(), 1);
            assert_eq!(
                calls[0]["carrier"],
                json!({
                    "kind":"mission_control","issuer":oidc.issuer(),"subject":"reviewer","actor":reviewer.principal
                })
            );
        }
        issuer
            .commands
            .rate
            .lock()
            .unwrap()
            .remove(&reviewer.principal);
        for (attempt, change) in ["carrier", "expiry", "permission", "scope", "revocation"]
            .into_iter()
            .enumerate()
        {
            let id = 7200 + attempt as u128;
            let prepared = prepare(
                &issuer,
                &reviewer,
                "ws",
                decide_req(id, now_ms(), "fixture.node", "approve", expires),
            )
            .unwrap();
            let (entered, entered_wait) = tokio::sync::oneshot::channel();
            let (release, release_wait) = std::sync::mpsc::channel();
            *issuer.commands.before_decide_handoff.lock().unwrap() = Some((entered, release_wait));
            let committed = commit(&issuer, &reviewer, "ws", &prepared).unwrap();
            assert_eq!(committed.body["outcome"], "effect_unknown", "{change}");
            tokio::time::timeout(std::time::Duration::from_secs(3), entered_wait)
                .await
                .unwrap()
                .unwrap();
            if change == "carrier" {
                let state = issuer.authority.locked().unwrap();
                state
                    .conn
                    .execute(
                        "UPDATE general_principals SET subject='new-subject' WHERE principal=?1",
                        [&reviewer.principal],
                    )
                    .unwrap();
                state.conn.execute("UPDATE general_records SET decision=json_set(decision,'$.proof.subject','new-subject') WHERE record_id=?1",
                    [&reviewer.record_id]).unwrap();
            } else if change == "expiry" {
                clock.freeze_clock(expires * 1_000);
            } else if change == "revocation" {
                issuer.authority.revoke(&reviewer.record_id).unwrap();
            } else {
                issuer
                    .authority
                    .edit_fixture_record(&reviewer.record_id, |current| {
                        let Grants::Granted {
                            permissions, scope, ..
                        } = &mut current.grants
                        else {
                            panic!("the reviewer must carry a scoped grant");
                        };
                        if change == "permission" {
                            *permissions = vec![super::super::authority::Permission::Operate];
                        } else {
                            *scope = vec![Scope::Node {
                                node: "elsewhere".into(),
                            }];
                        }
                    });
            }
            release.send(()).unwrap();
            let request_id = format!("{id:032x}");
            tokio::time::timeout(std::time::Duration::from_secs(3), async {
                loop {
                    let receipt = {
                        let state = issuer.authority.locked().unwrap();
                        store::reservation(&state.conn, &reviewer.principal, &request_id)
                            .unwrap()
                            .unwrap()
                    };
                    if receipt.state != Phase::Submitting {
                        assert_eq!(receipt.state, Phase::Refused, "{change}");
                        assert_eq!(
                            receipt.code.as_deref(),
                            Some(if change == "expiry" {
                                "expired"
                            } else {
                                "denied"
                            }),
                            "{change}"
                        );
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert_eq!(
                fake.received.lock().unwrap().len(),
                1,
                "{change} crossed the approval channel"
            );
            if change == "carrier" {
                let state = issuer.authority.locked().unwrap();
                state
                    .conn
                    .execute(
                        "UPDATE general_principals SET subject='reviewer' WHERE principal=?1",
                        [&reviewer.principal],
                    )
                    .unwrap();
                state.conn.execute("UPDATE general_records SET decision=json_set(decision,'$.proof.subject','reviewer') WHERE record_id=?1",
                    [&reviewer.record_id]).unwrap();
            } else if change == "expiry" {
                clock.freeze_clock(0);
            } else if change != "revocation" {
                issuer
                    .authority
                    .edit_fixture_record(&reviewer.record_id, |current| {
                        current.grants = reviewer.grants.clone();
                    });
            }
        }
    }

    /// The client's presentation check (`receiveExecutor`): the echoed `approval_ref` equals the
    /// card's, and the echoed `action` equals what the card showed (absent equals absent).
    fn client_commits(prepared: &Reply, approval_ref: &str, shown_action: &Value) -> bool {
        let params = prepared.body["presentation"]["params"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let param = |name: &str| {
            params
                .iter()
                .find(|param| param["name"] == name)
                .map_or(Value::Null, |param| param["value"].clone())
        };
        param("approval_ref") == json!(approval_ref) && param("action") == *shown_action
    }

    /// C7a: prepare echoes `approval_ref` and an `action` computed from the live pending.
    #[tokio::test]
    async fn c7a_prepare_echoes_approval_ref_and_the_live_action() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let fake = spawn_fake_approval_channel("laptop-a");
        let dir = tempfile::tempdir().unwrap();
        let issuer = u5_issuer(&oidc, &dir, fake.door.clone()).await;
        let (owner, _, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        let owner = owner.record;
        let exp = fake
            .pending_expires_at
            .load(std::sync::atomic::Ordering::SeqCst);
        let live = |raw: Value| {
            json!({
                "approval_id": "appr-u5-1",
                "binding": { "identity": { "session_id": "session-1", "generation": 1 } },
                "turn_id": "turn-1",
                "operation_digest": "a".repeat(64),
                "policy_revision": 1,
                "expires_at": exp,
                "options": [
                    { "option_id": "opt-allow", "kind": "allow_once", "name": "Allow once" },
                    { "option_id": "opt-deny", "kind": "reject_once", "name": "Deny once" }
                ],
                "raw": raw,
            })
        };
        let curl = json!({"subject":"curl","more":2});
        let mut id = 7300_u128;
        let mut prepare_now = || {
            id += 1;
            prepare(
                &issuer,
                &owner,
                "ws",
                decide_req(id, now_ms(), "laptop-a", "approve", exp),
            )
            .unwrap()
        };
        // A live request with no summary echoes approval_ref and no action.
        let prepared = prepare_now();
        assert!(
            client_commits(&prepared, "appr-u5-1", &Value::Null),
            "{}",
            prepared.body["presentation"]
        );
        *fake.pending_override.lock().unwrap() = Some(live(json!({
            "toolCall": {"kind":"execute","title":"t","rawInput":{"command":"curl -sS https://h.example/x"}}
        })));
        // S1: the card matches the live request; a stale view row for another approval exists.
        let view_row = |approval_ref: &str, action: Value| {
            let now = crate::storage::now_epoch_secs();
            serde_json::from_value::<ExecutorView>(json!({
                "node":"laptop-a","delivery":"live","observed_at":now*1000,
                "available":{"state":"ok"},"truncated":false,"templates":[],
                "sessions":[{
                    "session_id":"session-1","generation":1,"team_id":"t","harness":"claude",
                    "repo_identity":"r","base_revision":"a".repeat(40),"state":"awaiting_approval",
                    "ready":true,"address":null,"observed_at":now*1000,
                    "attention":{"state":"awaiting_approval","stop_reason":null,"not_supported":[],
                        "refused_permissions":0,
                        "pending_approval":{"tool_label":"execute","expires_at":exp,
                            "approval_ref":approval_ref,"action":action}},
                }],
            }))
            .unwrap()
        };
        issuer.commands.executor_view.lock().unwrap().insert(
            "laptop-a".into(),
            view_row("appr-old", json!({"subject":"ls","more":0})),
        );
        let prepared = prepare_now();
        assert!(
            client_commits(&prepared, "appr-u5-1", &curl),
            "{}",
            prepared.body["presentation"]
        );
        // S2: the view lags for the same approval; a card built from it must not commit.
        issuer.commands.executor_view.lock().unwrap().insert(
            "laptop-a".into(),
            view_row("appr-u5-1", json!({"subject":"ls","more":0})),
        );
        let prepared = prepare_now();
        assert!(!client_commits(
            &prepared,
            "appr-u5-1",
            &json!({"subject":"ls","more":0})
        ));
        assert!(client_commits(&prepared, "appr-u5-1", &curl));
        assert!(prepared.body.get("review_detail").is_none());
    }

    #[tokio::test]
    async fn review_detail_is_furnished_only_for_the_current_preparation() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let fake = spawn_fake_approval_channel("laptop-a");
        let dir = tempfile::tempdir().unwrap();
        let issuer = u5_issuer(&oidc, &dir, fake.door.clone()).await;
        let (owner, _, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        let owner = owner.record;
        let exp = fake.pending_expires_at.load(Ordering::SeqCst);
        let detail = json!({"action":"execute","items":[{"kind":"command","withholding":"redacted"}],"counts":null});
        let mut supplied = json!({
            "approval_id": "appr-u5-1",
            "binding": { "identity": { "session_id": "session-1", "generation": 1 } },
            "turn_id": "turn-1",
            "operation_digest": "a".repeat(64),
            "policy_revision": 1,
            "expires_at": exp,
            "options": [{ "option_id": "opt-allow", "kind": "allow_once", "name": "Allow once" }],
            "raw": {"toolCall":{"kind":"execute","rawInput":{"command":"printf private-arguments"}}}
        });
        supplied["review_detail"] = detail.clone();
        *fake.pending_override.lock().unwrap() = Some(supplied);
        let PreparedRequest::Decide(mut request) =
            decide_req(7340, now_ms(), "laptop-a", "approve", exp)
        else {
            unreachable!()
        };
        request.params.review_detail = true;
        let prepared = prepare(
            &issuer,
            &owner,
            "ws",
            PreparedRequest::Decide(request.clone()),
        )
        .unwrap();
        assert_eq!(prepared.body["review_detail"], detail);
        assert!(!prepared.body.to_string().contains("private-arguments"));
        let replay = prepare(
            &issuer,
            &owner,
            "ws",
            PreparedRequest::Decide(request.clone()),
        )
        .unwrap();
        assert_eq!(replay.body["review_detail"], detail);
        *fake.pending_override.lock().unwrap() = Some(Value::Null);
        let stale = prepare(&issuer, &owner, "ws", PreparedRequest::Decide(request)).unwrap();
        assert_eq!(stale.body["code"], "not_pending");
        assert!(stale.body.get("review_detail").is_none());
        let settled = commit(&issuer, &owner, "ws", &prepared).unwrap();
        assert!(settled.body.get("review_detail").is_none());
        let receipt = lookup(
            &issuer,
            &owner,
            "ws",
            prepared.body["request_id"].as_str().unwrap(),
        )
        .unwrap();
        assert!(receipt.body.get("review_detail").is_none());
    }

    /// The client's binding check (`receiveExecutor`, M5): the echoed `binding` equals the
    /// conversation the card was shown in; an absent echo never commits.
    fn client_commits_bound(prepared: &Reply, approval_ref: &str, shown: &Value) -> bool {
        let echoed = prepared.body["presentation"]["params"]
            .as_array()
            .and_then(|params| params.iter().find(|param| param["name"] == "binding"))
            .map(|param| param["value"].clone());
        client_commits(prepared, approval_ref, &Value::Null) && echoed.as_ref() == Some(shown)
    }

    /// C7b: prepare echoes the binding of the frozen approval's own row, and nothing when that
    /// row is gone or shows another approval.
    #[tokio::test]
    async fn c7b_prepare_echoes_the_frozen_rows_binding_or_nothing() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let fake = spawn_fake_approval_channel("laptop-a");
        let dir = tempfile::tempdir().unwrap();
        let issuer = u5_issuer(&oidc, &dir, fake.door.clone()).await;
        let (owner, _, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        let owner = owner.record;
        let exp = fake
            .pending_expires_at
            .load(std::sync::atomic::Ordering::SeqCst);
        let binding = |incarnation: u64| {
            json!({"endpoint":"0199cecf-0123-7000-8000-000000000123@laptop-a",
                "state_epoch":"0a1b2c3d4e5f60718293a4b5c6d7e8f9","incarnation":incarnation})
        };
        let row = |session: &str, generation: u64, approval_ref: &str, incarnation: u64| {
            let now = crate::storage::now_epoch_secs();
            json!({
                "session_id":session,"generation":generation,"team_id":"t","harness":"claude",
                "repo_identity":"r","base_revision":"a".repeat(40),"state":"awaiting_approval",
                "ready":true,"address":null,"observed_at":now*1000,
                "attention":{"state":"awaiting_approval","stop_reason":null,"not_supported":[],
                    "refused_permissions":0,
                    "pending_approval":{"tool_label":"execute","expires_at":exp,"approval_ref":approval_ref}},
                "binding":binding(incarnation),
            })
        };
        let set_view = |rows: Vec<Value>| {
            let now = crate::storage::now_epoch_secs();
            let view: ExecutorView = serde_json::from_value(json!({
                "node":"laptop-a","delivery":"live","observed_at":now*1000,
                "available":{"state":"ok"},"truncated":false,"templates":[],"sessions":rows,
            }))
            .unwrap();
            issuer
                .commands
                .executor_view
                .lock()
                .unwrap()
                .insert("laptop-a".into(), view);
        };
        let mut id = 7400_u128;
        let mut prepare_now = || {
            id += 1;
            prepare(
                &issuer,
                &owner,
                "ws",
                decide_req(id, now_ms(), "laptop-a", "approve", exp),
            )
            .unwrap()
        };
        // Another (session_id, generation) showing the same approval_ref is listed first; the echo
        // is the frozen row's own binding.
        set_view(vec![
            row("session-9", 4, "appr-u5-1", 9),
            row("session-1", 1, "appr-u5-1", 3),
        ]);
        let prepared = prepare_now();
        assert!(
            client_commits_bound(&prepared, "appr-u5-1", &binding(3)),
            "{}",
            prepared.body["presentation"]
        );
        assert!(!client_commits_bound(&prepared, "appr-u5-1", &binding(9)));
        // The frozen row now shows another approval: nothing echoed, nothing committed.
        set_view(vec![row("session-1", 1, "appr-old", 3)]);
        let prepared = prepare_now();
        assert!(client_commits(&prepared, "appr-u5-1", &Value::Null));
        assert!(
            !client_commits_bound(&prepared, "appr-u5-1", &binding(3)),
            "{}",
            prepared.body["presentation"]
        );
        // The row is gone: nothing echoed.
        set_view(vec![row("session-9", 4, "appr-u5-1", 9)]);
        let prepared = prepare_now();
        assert!(!client_commits_bound(&prepared, "appr-u5-1", &binding(3)));
        assert!(!client_commits_bound(&prepared, "appr-u5-1", &binding(9)));
    }

    /// C7b (stale-node arm): replacing only the node record in ReadHub while the executor row and
    /// approval reference remain fixed drops the cached binding from both projection and prepare.
    #[tokio::test]
    async fn c7b_prepare_and_projection_drop_binding_on_node_replacement() {
        const EP_ID: &str = "0199cecf-0123-7000-8000-000000000123";
        const EPOCH: &str = "0a1b2c3d4e5f60718293a4b5c6d7e8f9";
        let address = format!("{EP_ID}@laptop-a");
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let fake = spawn_fake_approval_channel("laptop-a");
        let dir = tempfile::tempdir().unwrap();
        let issuer = u5_issuer(&oidc, &dir, fake.door.clone()).await;
        let hub = Arc::new(
            super::super::upstream::ReadHub::new(&super::super::limits::ReadLimits::default())
                .unwrap(),
        );
        issuer.commands.set_send_view(Arc::clone(&hub));
        let (owner, _, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        let owner = owner.record;
        let exp = fake
            .pending_expires_at
            .load(std::sync::atomic::Ordering::SeqCst);

        let make_node = |incarnation: u64| -> super::super::protocol::Node {
            serde_json::from_value(json!({
                "node":"laptop-a","status":"healthy","delivery":"live","history_hidden":false,
                "endpoints":[{
                    "descriptor":{"id":address,"node":"laptop-a","kind":"instance","harness":"claude",
                        "state":"registered"},
                    "activity":{"state":"idle","state_epoch":EPOCH,"incarnation":incarnation,
                        "revision":1,"changed_at":1,"fresh_at":1},
                    "activity_stale":false
                }],
                "endpoints_truncated":false,"exchanges":[],"source_gaps":[]
            }))
            .unwrap()
        };
        hub.apply_node(make_node(3), 1);

        let now = crate::storage::now_epoch_secs();
        let mut view: ExecutorView = serde_json::from_value(json!({
            "node":"laptop-a","delivery":"live","observed_at":now*1000,
            "available":{"state":"ok"},"truncated":false,"templates":[],
            "sessions":[{
                "session_id":"session-1","generation":1,"team_id":"t","harness":"claude",
                "repo_identity":"r","base_revision":"a".repeat(40),"state":"awaiting_approval",
                "ready":true,"address":null,"observed_at":now*1000,
                "attention":{"state":"awaiting_approval","stop_reason":null,"not_supported":[],
                    "refused_permissions":0,
                    "pending_approval":{"tool_label":"execute","expires_at":exp,"approval_ref":"appr-u5-1"}},
            }]
        }))
        .unwrap();
        view.sessions[0].harness_address = Some(
            serde_json::from_value(json!({
                "state":"resolved","address":address,"state_epoch":EPOCH,"incarnation":3
            }))
            .unwrap(),
        );
        issuer.commands.observe_executor(&mut view);
        let expected_binding = json!({"endpoint":address,"state_epoch":EPOCH,"incarnation":3});
        assert!(view.sessions[0].binding.is_some());

        let prepared = prepare(
            &issuer,
            &owner,
            "ws",
            decide_req(7501, now_ms(), "laptop-a", "approve", exp),
        )
        .unwrap();
        assert!(client_commits_bound(
            &prepared,
            "appr-u5-1",
            &expected_binding
        ));

        // Replace ONLY the node record (incarnation 3 -> 4); executor row & approval_ref stay fixed.
        hub.apply_node(make_node(4), 2);

        let mut projected = view.clone();
        super::super::transport::project_executor_view(&issuer, &owner, &mut projected);
        assert!(
            projected.sessions[0].binding.is_none(),
            "projection must drop stale binding after node replacement"
        );
        let prepared = prepare(
            &issuer,
            &owner,
            "ws",
            decide_req(7502, now_ms(), "laptop-a", "approve", exp),
        )
        .unwrap();
        assert!(
            !client_commits_bound(&prepared, "appr-u5-1", &expected_binding),
            "prepare must not echo stale binding after node replacement: {}",
            prepared.body["presentation"]
        );
    }

    /// C7b (scoped approver arm): a non-owner browser with a scoped Approve grant can prepare
    /// Decide, but must never receive the owner-only conversation `binding`.
    #[tokio::test]
    async fn c7b_scoped_approver_prepare_omits_owner_only_binding() {
        const EP_ID: &str = "0199cecf-0123-7000-8000-000000000123";
        const EPOCH: &str = "0a1b2c3d4e5f60718293a4b5c6d7e8f9";
        let address = format!("{EP_ID}@fixture.node");
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let fake = spawn_fake_approval_channel("fixture.node");
        let dir = tempfile::tempdir().unwrap();
        let mut config = super::super::tests::config(&oidc.issuer());
        config.executor = Some(executor_wire::ExecutorConfig {
            lifecycle_socket: fake.door.approval_socket.with_file_name("lifecycle.sock"),
            node: fake.door.node.clone(),
            observe: true,
            commands: vec!["decide".into()],
            poll_ms: 5_000,
            approval_socket: Some(fake.door.approval_socket.clone()),
            approval_credential_file: Some(fake.door.approval_credential_file.clone()),
        });
        config.grants = serde_json::from_value(json!([{
            "name":"invited-approver","match":{"reviewer":"fixture-approver"},
            "preset":"approver","scope":[{"kind":"node","node":"fixture.node"}],
            "expires_at":crate::storage::now_epoch_secs()+300
        }]))
        .unwrap();
        let issuer = super::super::tests::issuer_with_config(&oidc, &dir, false, config).await;
        let hub = Arc::new(
            super::super::upstream::ReadHub::new(&super::super::limits::ReadLimits::default())
                .unwrap(),
        );
        issuer.commands.set_send_view(Arc::clone(&hub));
        let owner = issuer
            .authority
            .login("alice@example.org", &oidc.issuer(), "fixture-owner", None)
            .unwrap()
            .record;
        let token = issuer
            .authority
            .mint_invite(&owner.record_id, "invited-approver", 900, 16)
            .unwrap();
        let approver = issuer.authority.redeem_invite(&token).unwrap().record;

        let exp = fake
            .pending_expires_at
            .load(std::sync::atomic::Ordering::SeqCst);
        let node: super::super::protocol::Node = serde_json::from_value(json!({
            "node":"fixture.node","status":"healthy","delivery":"live","history_hidden":false,
            "endpoints":[{
                "descriptor":{"id":address,"node":"fixture.node","kind":"instance","harness":"claude",
                    "state":"registered"},
                "activity":{"state":"idle","state_epoch":EPOCH,"incarnation":3,
                    "revision":1,"changed_at":1,"fresh_at":1},
                "activity_stale":false
            }],
            "endpoints_truncated":false,"exchanges":[],"source_gaps":[]
        }))
        .unwrap();
        hub.apply_node(node, 1);

        let now = crate::storage::now_epoch_secs();
        let mut view: ExecutorView = serde_json::from_value(json!({
            "node":"fixture.node","delivery":"live","observed_at":now*1000,
            "available":{"state":"ok"},"truncated":false,"templates":[],
            "sessions":[{
                "session_id":"session-1","generation":1,"team_id":"t","harness":"claude",
                "repo_identity":"r","base_revision":"a".repeat(40),"state":"awaiting_approval",
                "ready":true,"address":null,"observed_at":now*1000,
                "attention":{"state":"awaiting_approval","stop_reason":null,"not_supported":[],
                    "refused_permissions":0,
                    "pending_approval":{"tool_label":"execute","expires_at":exp,"approval_ref":"appr-u5-1"}},
            }]
        }))
        .unwrap();
        view.sessions[0].harness_address = Some(
            serde_json::from_value(json!({
                "state":"resolved","address":address,"state_epoch":EPOCH,"incarnation":3
            }))
            .unwrap(),
        );
        issuer.commands.observe_executor(&mut view);
        let expected_binding = json!({"endpoint":address,"state_epoch":EPOCH,"incarnation":3});

        // Owner control: receives binding.
        let owner_prepared = prepare(
            &issuer,
            &owner,
            "ws",
            decide_req(7601, now_ms(), "fixture.node", "approve", exp),
        )
        .unwrap();
        assert!(client_commits_bound(
            &owner_prepared,
            "appr-u5-1",
            &expected_binding
        ));

        // Scoped approver: prepare succeeds, but omits owner-only `binding`.
        let approver_prepared = prepare(
            &issuer,
            &approver,
            "ws",
            decide_req(7602, now_ms(), "fixture.node", "approve", exp),
        )
        .unwrap();
        assert!(
            !client_commits_bound(&approver_prepared, "appr-u5-1", &expected_binding),
            "scoped approver received owner-only conversation binding: {}",
            approver_prepared.body["presentation"]
        );
    }

    /// The prepared `decide` presentation, exactly: the browser preview's test fixture
    /// (tests/mc_next_browser.py) answers from the same golden file, so the two cannot drift.
    #[tokio::test]
    async fn decide_presentation_matches_the_shared_golden() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let fake = spawn_fake_approval_channel("laptop-a");
        let dir = tempfile::tempdir().unwrap();
        let issuer = u5_issuer(&oidc, &dir, fake.door.clone()).await;
        let (owner_browser, _, _) =
            super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        let exp = fake
            .pending_expires_at
            .load(std::sync::atomic::Ordering::SeqCst);
        let prepared = prepare(
            &issuer,
            &owner_browser.record,
            "ws",
            decide_req(1002, now_ms(), "laptop-a", "approve", exp),
        )
        .unwrap();
        let mut golden: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/mc-decide-presentation.json"
        ))
        .unwrap();
        golden["params"][2]["value"] = json!(exp);
        assert_eq!(prepared.body["presentation"], golden);
    }

    #[tokio::test]
    #[ignore = "requires the real previous xmsg binary"]
    async fn new_send_attribution_survives_old_collector_history() {
        use crate::observe_collector_store::{NodePolicy, Store};
        use base64::Engine as _;
        use futures_util::{SinkExt, StreamExt};
        use std::time::Duration;
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        use tokio_tungstenite::tungstenite::Message;

        let binary = std::env::var_os("XMSG_OWNER_ATTESTED_OLD_BIN").unwrap();
        let now = crate::storage::now_epoch_secs();
        let oidc = Fixture::new_at(now).await;
        let source = crate::observe_collector_net::tests::Fixture::new().await;
        let node = source.config["sources"][0]["node"].as_str().unwrap();
        let resolved = source.load().unwrap();
        let source_scope = crate::observe_collector_net::Client::new(&resolved)
            .unwrap()
            .snapshot(0)
            .await
            .unwrap()
            .scope;
        let endpoint = format!("worker@{node}");
        let epoch = "0a1b2c3d4e5f60718293a4b5c6d7e8f9";
        let directory = tempfile::tempdir().unwrap();
        let (issuer, _) = super::super::tests::transport_with_settings(
            &oidc,
            &directory,
            900,
            None,
            None,
            &[node],
        )
        .await;
        let claims = crate::enroll_ca::VerifiedClaims {
            provider: oidc.issuer(),
            iss: oidc.issuer(),
            sub: "transport-owner".into(),
            email: Some("alice@example.org".into()),
            email_verified: true,
            hd: None,
            groups: vec![],
            preferred_username: None,
            display_name: Some("Ada".into()),
        };
        let owner = issuer
            .authority
            .login_verified(&claims, &oidc.issuer(), None, None)
            .unwrap();
        let request = StoredCommandRequest::Send(serde_json::from_value(json!({
            "request_id": "fixture-request", "requested_at": now * 1000,
            "params": {"text": "synthetic body"},
            "target": {"node": node, "endpoint": endpoint, "state_epoch": epoch, "incarnation": 9}
        })).unwrap());
        let row = Reservation {
            principal: owner.record.principal.clone(),
            record_id: owner.record.record_id.clone(),
            request_id: "fixture-request".into(),
            request_json: serde_json::to_string(&request).unwrap(),
            digest: "fixture-digest".into(),
            receipt_id: "fixture-receipt".into(),
            requested_at: now * 1000,
            state: Phase::Submitting,
            code: None,
            at: now * 1000,
            held_at: None,
            pending_hold: false,
            executor_json: None,
        };
        let actor = {
            let state = issuer.authority.locked().unwrap();
            assert!(store::insert_reservation(&state.conn, &row).unwrap());
            let verified = state.send_actor(&owner.record).unwrap().unwrap();
            plane_a::display_actor(&row.principal, &verified).unwrap()
        };
        let snapshot = serde_json::to_string(&plane_a::SendAttribution {
            actor: Some(plane_a::DisplayActor {
                key: actor.key.clone(),
                name: actor.name.clone(),
            }),
            state_epoch: epoch.into(),
            incarnation: 9,
        })
        .unwrap();
        let message_id = "0199cecf-0123-7000-8000-000000000123";
        issuer.settle_send(
            row,
            request,
            "fixture-key".into(),
            SendOutcome::Admitted {
                id: message_id.into(),
                address: endpoint.clone(),
            },
            Some(snapshot),
        );
        drop(issuer);

        let store = Store::open(
            directory.path(),
            vec![NodePolicy {
                node: node.into(),
                labels: false,
                supported: true,
                relay: None,
            }],
            Arc::new(crate::storage::now_epoch_secs),
        )
        .unwrap();
        let page = serde_json::from_value(json!({
            "v": 2, "node": node, "epoch": "fixture-epoch", "scope": source_scope,
            "events": [{
                "sequence": 1, "observed_at": now, "persisted_at": now,
                "kind": "message_recorded", "available": "not_recorded",
                "from": format!("mission-control@{node}"), "to": endpoint, "message_id": message_id
            }],
            "next": 1, "has_more": false, "gaps": [], "available": true
        }))
        .unwrap();
        assert!(store
            .ingest_page(node, &store.cursor(node).unwrap(), page)
            .is_ok());
        drop(store);

        let config_path = directory.path().join("legacy-collector.json");
        let mut config = source.config.clone();
        config["client_cert"] = json!(resolved.client_cert);
        config["client_key"] = json!(resolved.client_key);
        config.as_object_mut().unwrap().remove("auth");
        config["mission_control"] = json!({
            "public_origin": "https://collector.example", "issuer": oidc.issuer(),
            "client_id": "web-client",
            "redirect_uri": "https://collector.example/login/callback",
            "allowlist": ["alice@example.org"], "native_client_id": "tui-client"
        });
        std::fs::write(&config_path, config.to_string()).unwrap();
        let certificate = directory.path().join("provider.pem");
        std::fs::write(
            &certificate,
            format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                base64::engine::general_purpose::STANDARD.encode(oidc.certificate_der())
            ),
        )
        .unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let mut child = tokio::process::Command::new(binary)
            .arg("observe-collector")
            .arg("--listen")
            .arg(address.to_string())
            .arg("--config")
            .arg(config_path)
            .arg("--state-dir")
            .arg(directory.path())
            .env("SSL_CERT_FILE", certificate)
            .env("NO_PROXY", "127.0.0.1")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut request = format!("ws://{address}/v1/mission-control/session")
            .into_client_request()
            .unwrap();
        request.headers_mut().insert(
            "Sec-WebSocket-Protocol",
            "xmsg.mission-control.v1".parse().unwrap(),
        );
        request
            .headers_mut()
            .insert("Origin", "https://collector.example".parse().unwrap());
        request.headers_mut().insert(
            "Cookie",
            format!("__Host-mc_session={}", owner.handle)
                .parse()
                .unwrap(),
        );
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if tokio::net::TcpStream::connect(address).await.is_ok() {
                    break;
                }
                assert!(child.try_wait().unwrap().is_none(), "old collector exited");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let (mut socket, _) = tokio_tungstenite::connect_async(request).await.unwrap();
            socket
                .send(Message::Text(
                    json!({
                        "v":1, "type":"hello", "id":1, "protocol":1,
                        "capabilities":["observe", "send_attribution"]
                    })
                    .to_string()
                    .into(),
                ))
                .await
                .unwrap();
            let hello: Value =
                serde_json::from_str(socket.next().await.unwrap().unwrap().to_text().unwrap())
                    .unwrap();
            assert_eq!(hello["type"], "hello");
            loop {
                socket
                    .send(Message::Text(
                        json!({
                            "v":1, "type":"history", "id":2, "scope":{"kind":"fleet"}
                        })
                        .to_string()
                        .into(),
                    ))
                    .await
                    .unwrap();
                while let Some(frame) = socket.next().await {
                    let frame = frame.unwrap();
                    let Ok(text) = frame.to_text() else { continue };
                    let reply: Value = serde_json::from_str(text).unwrap();
                    if reply["re"] != 2 {
                        continue;
                    }
                    assert_eq!(reply["type"], "history_page", "{reply}");
                    let Some(item) = reply["items"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .find(|item| item["event"]["message_id"] == message_id)
                    else {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        break;
                    };
                    assert_eq!(
                        item["outgoing"],
                        json!({
                            "mine": true, "actor":{"name":"Ada", "key":actor.key},
                            "request_id":"fixture-request", "state_epoch":epoch, "incarnation":9
                        })
                    );
                    return;
                }
                assert!(
                    child.try_wait().unwrap().is_none(),
                    "old collector closed without a history page"
                );
            }
        })
        .await
        .unwrap();
        child.kill().await.unwrap();
    }

    /// The prepared presentation of a browser send: the target the current client and the preview
    /// (web/mc-roster, web/mc-next) send, with no selector. The preview's browser fixture
    /// (tests/mc_next_browser.py) answers from the same golden file, so the two cannot drift.
    #[tokio::test]
    async fn send_presentation_matches_the_shared_golden() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let dir = tempfile::tempdir().unwrap();
        let (issuer, fixture, _double) =
            super::super::tests::command_double_transport_fixture(&oidc, &dir).await;
        let (owner_browser, _, _) =
            super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        let golden: Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/mc-send-presentation.json"
        ))
        .unwrap();
        let target = json!({
            "node": golden["node"], "endpoint": golden["endpoint"],
            "state_epoch": golden["state_epoch"], "incarnation": golden["incarnation"]
        });
        fixture.bind(target.clone());
        let at = now_ms();
        fixture.freeze_clock(at);
        let request: PreparedRequest = serde_json::from_value(json!({
            "request_id": format!("{:032x}", 2001_u128), "requested_at": at,
            "verb": "send", "target": target, "params": {"text": golden["params"][0]["value"]}
        }))
        .unwrap();
        let prepared = prepare(&issuer, &owner_browser.record, "ws", request).unwrap();
        assert_eq!(prepared.body["presentation"], golden);
    }

    #[tokio::test]
    async fn u5_owner_browser_decides_through_executor_approval_channel() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let fake = spawn_fake_approval_channel("laptop-a");
        let dir = tempfile::tempdir().unwrap();
        let issuer = u5_issuer(&oidc, &dir, fake.door.clone()).await;
        let (owner_browser, _, _) =
            super::super::tests::transport_owner_records(&issuer, &oidc.issuer());

        assert!(issuer.commands.advertises_to(&owner_browser.record));

        let at = now_ms();
        let exp = fake
            .pending_expires_at
            .load(std::sync::atomic::Ordering::SeqCst);
        let req_id = format!("{:032x}", 1001_u128);
        let prepared = prepare(
            &issuer,
            &owner_browser.record,
            "ws",
            decide_req(1001, at, "laptop-a", "approve", exp),
        )
        .unwrap();
        let serialized_prepared = serde_json::to_string(&prepared.body).unwrap();
        // The approval_ref the request named is echoed back for the client's check; nothing else of the pending.
        assert_eq!(
            prepared.body["presentation"]["params"][3],
            json!({"name":"approval_ref","value":"appr-u5-1"})
        );
        assert_eq!(serialized_prepared.matches("appr-u5-1").count(), 1);
        assert!(!serialized_prepared.contains("opt-allow"));
        assert!(!serialized_prepared.contains("should-never-reach-browser"));
        assert!(!serialized_prepared.contains(&"a".repeat(64)));

        // Idempotent prepare retry returns the same digest.
        let prepared_again = prepare(
            &issuer,
            &owner_browser.record,
            "ws",
            decide_req(1001, at, "laptop-a", "approve", exp),
        )
        .unwrap();
        assert_eq!(prepared.body["digest"], prepared_again.body["digest"]);

        let committed = commit(&issuer, &owner_browser.record, "ws", &prepared).unwrap();
        assert_eq!(committed.body["outcome"], "effect_unknown");

        // Idempotent commit retry returns the same receipt_id.
        let committed_again = commit(&issuer, &owner_browser.record, "ws", &prepared).unwrap();
        assert_eq!(
            committed.body["receipt_id"],
            committed_again.body["receipt_id"]
        );

        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            loop {
                let state = lookup(&issuer, &owner_browser.record, "ws", &req_id).unwrap();
                if state.body["outcome"] == "admitted" {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        let calls = fake.received.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0]["request"]["request_id"], req_id);
        assert_eq!(calls[0]["request"]["verb"], "approve");
        assert_eq!(calls[0]["request"]["args"]["approval_id"], "appr-u5-1");
        assert_eq!(calls[0]["request"]["args"]["option_id"], "opt-allow");
        assert_eq!(calls[0]["request"]["args"]["decision"], "allow_once");

        let state = issuer.authority.locked().unwrap();
        let audited: i64 = state
            .conn
            .query_row(
                "SELECT COUNT(*) FROM audit WHERE action='command_decide' AND request_id=?1 AND outcome='admitted'",
                [&req_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(audited, 1);
    }

    #[tokio::test]
    async fn u5_non_owner_classes_refused_server_side_for_decide() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let fake = spawn_fake_approval_channel("laptop-a");
        let dir = tempfile::tempdir().unwrap();
        let issuer = u5_issuer(&oidc, &dir, fake.door.clone()).await;
        let (owner_browser, native_owner, delegated) =
            super::super::tests::transport_owner_records(&issuer, &oidc.issuer());

        assert!(issuer.commands.advertises_to(&owner_browser.record));
        assert!(!issuer.commands.advertises_to(&native_owner.record));
        assert!(!issuer.commands.advertises_to(&delegated.record));

        let at = now_ms();
        let exp = fake
            .pending_expires_at
            .load(std::sync::atomic::Ordering::SeqCst);
        for (label, record) in [
            ("native", &native_owner.record),
            ("delegated", &delegated.record),
        ] {
            let err = prepare(
                &issuer,
                record,
                "ws",
                decide_req(2001, at, "laptop-a", "approve", exp),
            )
            .err()
            .expect(label);
            assert_eq!(err, Refusal::FORBIDDEN, "{label} must be forbidden");
        }
        assert!(fake.received.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn u5_point_of_effect_recheck_refuses_expired_and_already_decided() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let fake = spawn_fake_approval_channel("laptop-a");
        let dir = tempfile::tempdir().unwrap();
        let issuer = u5_issuer(&oidc, &dir, fake.door.clone()).await;
        let (owner_browser, _, _) =
            super::super::tests::transport_owner_records(&issuer, &oidc.issuer());

        let probe = executor_wire::approval_pending(&fake.door, "session-1", 1);
        assert!(probe.is_ok(), "approval_pending probe failed: {probe:?}");
        let at = now_ms();
        let exp = fake
            .pending_expires_at
            .load(std::sync::atomic::Ordering::SeqCst);

        // 1. Point-of-effect refusal: already_consumed -> already_decided.
        *fake.next_decide_error.lock().unwrap() = Some("already_consumed");
        let req_id_1 = format!("{:032x}", 3001_u128);
        let p1 = prepare(
            &issuer,
            &owner_browser.record,
            "ws",
            decide_req(3001, at, "laptop-a", "deny", exp),
        )
        .unwrap();
        commit(&issuer, &owner_browser.record, "ws", &p1).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            loop {
                let s = lookup(&issuer, &owner_browser.record, "ws", &req_id_1).unwrap();
                if s.body["outcome"] == "refused" {
                    assert_eq!(s.body["code"], "already_decided");
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        // 2. Point-of-effect refusal: deadline_expired -> expired.
        *fake.next_decide_error.lock().unwrap() = Some("deadline_expired");
        let req_id_2 = format!("{:032x}", 3002_u128);
        let p2 = prepare(
            &issuer,
            &owner_browser.record,
            "ws",
            decide_req(3002, at, "laptop-a", "approve", exp),
        )
        .unwrap();
        commit(&issuer, &owner_browser.record, "ws", &p2).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            loop {
                let s = lookup(&issuer, &owner_browser.record, "ws", &req_id_2).unwrap();
                if s.body["outcome"] == "refused" {
                    assert_eq!(s.body["code"], "expired");
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        // 3. Prepare-time expiry refusal when pending_expires_at is in the past.
        fake.pending_expires_at.store(
            crate::storage::now_epoch_secs() - 10,
            std::sync::atomic::Ordering::SeqCst,
        );
        let p3 = prepare(
            &issuer,
            &owner_browser.record,
            "ws",
            decide_req(3003, at, "laptop-a", "approve", exp),
        )
        .unwrap();
        assert_eq!(p3.body["outcome"], "refused");
        assert_eq!(p3.body["code"], "expired");
    }

    async fn settle_decide(
        issuer: &Arc<Issuer>,
        record: &crate::mission_control::authority::Record,
        req_id: &str,
    ) -> Value {
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            loop {
                let s = lookup(issuer, record, "ws", req_id).unwrap();
                if s.body["outcome"] != "effect_unknown" {
                    return s.body;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap()
    }

    // F1: feed real executor WireReply bytes from handle_native_approval_connection.
    #[tokio::test]
    async fn f1_real_executor_approval_channel_reply_bytes_parse_and_settle() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let fake = spawn_fake_approval_channel("laptop-a");
        let future_exp = crate::storage::now_epoch_secs() + 300;
        let real_pending = json!({
            "approval_id": "d4c655b0e2002fabf79c5d5c297c97b7",
            "admission_id": 2,
            "request_id": 77,
            "binding": {
                "identity": {
                    "session_id": "session-1",
                    "generation": 1,
                    "launch_nonce": "be9088f6cf869e7df8081932496a3218",
                    "policy_revision": 1,
                    "protocol_version": 2,
                    "build_version": "0.1.0"
                },
                "native_session_id": "native",
                "transport_epoch": "a".repeat(32),
                "native_mode": "default",
                "native_model_id": "fixture-native-model",
                "expires_at": future_exp + 10
            },
            "turn_id": "turn-2",
            "tool_call_id": "tool",
            "operation_digest": "278cc0124896a12fed2a3d10f75917d7322a1694e1de39a5d128faebeb2a83dc",
            "policy_revision": 1,
            "expires_at": future_exp,
            "options": [
                {"option_id": "once", "kind": "allow_once", "name": "Once"},
                {"option_id": "always", "kind": "allow_always", "name": "Persistent"}
            ],
            "raw": {
                "options": [
                    {"kind": "allow_once", "name": "Once", "optionId": "once"},
                    {"kind": "allow_always", "name": "Persistent", "optionId": "always"}
                ],
                "sessionId": "native",
                "toolCall": {
                    "rawInput": {"command": "untrusted data"},
                    "title": "untrusted tool title",
                    "toolCallId": "tool"
                }
            },
            "approval_required_provenance": "unproven"
        });
        *fake.pending_override.lock().unwrap() = Some(real_pending);
        let req_id = format!("{:032x}", 4101_u128);
        *fake.decide_reply_override.lock().unwrap() = Some(format!(
            r#"{{"status":"ok","result":{{"request_id":"{req_id}","replayed":false,"historical":false,"receipt":{{"request_id":"{req_id}","target":{{"kind":"turn","session_id":"session-1","generation":1,"turn_id":"turn-2"}},"authorization":{{"state":"allowed","policy_revision":"1"}},"admission":{{"state":"durable","admission_id":"decision-d4c655b0e2002fabf79c5d5c297c97b7","generation":1}},"submission":"not_attempted","observed_effect":{{"state":"not_observed"}}}},"dispatch":null,"decision":{{"approval_id":"d4c655b0e2002fabf79c5d5c297c97b7","operation_digest":"278cc0124896a12fed2a3d10f75917d7322a1694e1de39a5d128faebeb2a83dc","policy_revision":"1","expires_at":{future_exp},"option_id":"once","decision":"allow_once"}}}}}}"#
        ));

        let dir = tempfile::tempdir().unwrap();
        let issuer = u5_issuer(&oidc, &dir, fake.door.clone()).await;
        let (owner, _, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        let p = prepare(
            &issuer,
            &owner.record,
            "ws",
            decide_req_ref(
                4101,
                now_ms(),
                "laptop-a",
                "approve",
                "d4c655b0e2002fabf79c5d5c297c97b7",
                "permission",
                future_exp,
            ),
        )
        .unwrap();
        assert_eq!(p.body["type"], "prepared");
        commit(&issuer, &owner.record, "ws", &p).unwrap();
        let s = settle_decide(&issuer, &owner.record, &req_id).await;
        assert_eq!(s["outcome"], "admitted");
    }

    // F2 / G2: shown approval replaced by a different approval on same session/generation -> stale_approval, 0 executor calls.
    #[tokio::test]
    async fn g2_shown_approval_mismatch_refused_stale_approval() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let fake = spawn_fake_approval_channel("laptop-a");
        let shown_exp = fake
            .pending_expires_at
            .load(std::sync::atomic::Ordering::SeqCst);
        // Simulate A1 replaced by A2 with a different expiry before prepare.
        fake.pending_expires_at
            .store(shown_exp - 10, std::sync::atomic::Ordering::SeqCst);
        let dir = tempfile::tempdir().unwrap();
        let issuer = u5_issuer(&oidc, &dir, fake.door.clone()).await;
        let (owner, _, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        let p = prepare(
            &issuer,
            &owner.record,
            "ws",
            decide_req_with(4201, now_ms(), "laptop-a", "approve", "execute", shown_exp),
        )
        .unwrap();
        assert_eq!(p.body["outcome"], "refused");
        assert_eq!(p.body["code"], "stale_approval");
        assert!(fake.received.lock().unwrap().is_empty());
    }

    // F3 / G4: configuring approval_socket + approval_credential_file without "decide" in commands keeps door disabled.
    #[tokio::test]
    async fn g4_decide_disabled_unless_commands_lists_decide() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let fake = spawn_fake_approval_channel("laptop-a");
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = super::super::tests::config(&oidc.issuer());
        cfg.executor = Some(executor_wire::ExecutorConfig {
            lifecycle_socket: fake.door.approval_socket.with_file_name("lifecycle.sock"),
            node: "laptop-a".into(),
            observe: false,
            commands: vec![],
            poll_ms: 5000,
            approval_socket: Some(fake.door.approval_socket.clone()),
            approval_credential_file: Some(fake.door.approval_credential_file.clone()),
        });
        assert!(cfg
            .executor
            .as_ref()
            .unwrap()
            .validate(Some("laptop-a"))
            .is_ok());
        assert!(cfg.executor.as_ref().unwrap().approval_channel().is_none());
        let issuer = super::super::tests::issuer_with_config(&oidc, &dir, false, cfg).await;
        let (owner, _, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        assert!(!issuer.commands.advertises_to(&owner.record));
        let exp = fake
            .pending_expires_at
            .load(std::sync::atomic::Ordering::SeqCst);
        let res = prepare(
            &issuer,
            &owner.record,
            "ws",
            decide_req(4401, now_ms(), "laptop-a", "approve", exp),
        );
        assert_eq!(res.err(), Some(Refusal::UNAVAILABLE));
        assert!(fake.received.lock().unwrap().is_empty());
    }

    // F4 / G5: Deny without reject_once option falls back to "@cancel".
    #[tokio::test]
    async fn g5_deny_without_reject_once_falls_back_to_cancel() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let fake = spawn_fake_approval_channel("laptop-a");
        let exp = fake
            .pending_expires_at
            .load(std::sync::atomic::Ordering::SeqCst);
        *fake.pending_override.lock().unwrap() = Some(json!({
            "approval_id": "appr-no-reject",
            "binding": { "identity": { "session_id": "session-1", "generation": 1 } },
            "turn_id": "turn-1",
            "operation_digest": "a".repeat(64),
            "policy_revision": 1,
            "expires_at": exp,
            "options": [
                { "option_id": "once", "kind": "allow_once", "name": "Once" },
                { "option_id": "always", "kind": "allow_always", "name": "Always" }
            ],
            "raw": { "toolCall": { "kind": "execute" } }
        }));
        let dir = tempfile::tempdir().unwrap();
        let issuer = u5_issuer(&oidc, &dir, fake.door.clone()).await;
        let (owner, _, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        let req_id = format!("{:032x}", 4501_u128);
        let p = prepare(
            &issuer,
            &owner.record,
            "ws",
            decide_req_ref(
                4501,
                now_ms(),
                "laptop-a",
                "deny",
                "appr-no-reject",
                "execute",
                exp,
            ),
        )
        .unwrap();
        assert_eq!(p.body["type"], "prepared");
        commit(&issuer, &owner.record, "ws", &p).unwrap();
        let s = settle_decide(&issuer, &owner.record, &req_id).await;
        assert_eq!(s["outcome"], "admitted");
        assert_eq!(
            fake.received.lock().unwrap()[0]["request"]["args"]["option_id"],
            "@cancel"
        );
    }

    // P2: pending_mismatch from executor after expiry maps to "expired", not "stale_approval".
    #[tokio::test]
    async fn p2_expiry_race_at_commit_maps_to_expired() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let fake = spawn_fake_approval_channel("laptop-a");
        let dir = tempfile::tempdir().unwrap();
        let issuer = u5_issuer(&oidc, &dir, fake.door.clone()).await;
        let (owner, _, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        let exp = crate::storage::now_epoch_secs() + 1;
        fake.pending_expires_at
            .store(exp, std::sync::atomic::Ordering::SeqCst);
        let req_id = format!("{:032x}", 4601_u128);
        let p = prepare(
            &issuer,
            &owner.record,
            "ws",
            decide_req(4601, now_ms(), "laptop-a", "approve", exp),
        )
        .unwrap();
        // Wait for exp to pass, then have executor return pending_mismatch.
        tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
        *fake.next_decide_error.lock().unwrap() = Some("pending_mismatch");
        commit(&issuer, &owner.record, "ws", &p).unwrap();
        let s = settle_decide(&issuer, &owner.record, &req_id).await;
        assert_eq!(s["outcome"], "refused");
        assert_eq!(s["code"], "expired");
    }

    // Adopted gate401 asserting probes (M3, M5, M6, M10, M12, M13).
    #[tokio::test]
    async fn gate401_a3_other_node_refused() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let fake = spawn_fake_approval_channel("laptop-a");
        let dir = tempfile::tempdir().unwrap();
        let issuer = u5_issuer(&oidc, &dir, fake.door.clone()).await;
        let (owner, _, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        let exp = fake
            .pending_expires_at
            .load(std::sync::atomic::Ordering::SeqCst);
        let r = prepare(
            &issuer,
            &owner.record,
            "ws",
            decide_req(4701, now_ms(), "laptop-b", "approve", exp),
        );
        assert_eq!(r.err(), Some(Refusal::NOT_FOUND));
    }

    #[tokio::test]
    async fn gate401_a5_pending_for_other_session_refused() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let fake = spawn_fake_approval_channel("laptop-a");
        let exp = fake
            .pending_expires_at
            .load(std::sync::atomic::Ordering::SeqCst);
        *fake.pending_override.lock().unwrap() = Some(json!({
            "approval_id": "appr-other",
            "binding": { "identity": { "session_id": "session-OTHER", "generation": 1 } },
            "turn_id": "turn-1",
            "operation_digest": "a".repeat(64),
            "policy_revision": 1,
            "expires_at": exp,
            "options": [
                { "option_id": "opt-allow", "kind": "allow_once", "name": "Once" },
                { "option_id": "opt-deny", "kind": "reject_once", "name": "Deny" }
            ],
            "raw": { "toolCall": { "kind": "execute" } }
        }));
        let dir = tempfile::tempdir().unwrap();
        let issuer = u5_issuer(&oidc, &dir, fake.door.clone()).await;
        let (owner, _, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        let r = prepare(
            &issuer,
            &owner.record,
            "ws",
            decide_req_ref(
                4702,
                now_ms(),
                "laptop-a",
                "approve",
                "appr-other",
                "execute",
                exp,
            ),
        )
        .unwrap();
        assert_eq!(r.body["code"], "stale_approval");
    }

    #[tokio::test]
    async fn gate401_a6_deny_carries_reject_option() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let fake = spawn_fake_approval_channel("laptop-a");
        let dir = tempfile::tempdir().unwrap();
        let issuer = u5_issuer(&oidc, &dir, fake.door.clone()).await;
        let (owner, _, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        let exp = fake
            .pending_expires_at
            .load(std::sync::atomic::Ordering::SeqCst);
        let p = prepare(
            &issuer,
            &owner.record,
            "ws",
            decide_req(4703, now_ms(), "laptop-a", "deny", exp),
        )
        .unwrap();
        commit(&issuer, &owner.record, "ws", &p).unwrap();
        let _ = settle_decide(&issuer, &owner.record, &format!("{:032x}", 4703_u128)).await;
        assert_eq!(
            fake.received.lock().unwrap()[0]["request"]["args"]["option_id"],
            "opt-deny"
        );
    }

    #[tokio::test]
    async fn gate401_a10_replay_with_other_decision_conflicts() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let fake = spawn_fake_approval_channel("laptop-a");
        let dir = tempfile::tempdir().unwrap();
        let issuer = u5_issuer(&oidc, &dir, fake.door.clone()).await;
        let (owner, _, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        let at = now_ms();
        let exp = fake
            .pending_expires_at
            .load(std::sync::atomic::Ordering::SeqCst);
        let p = prepare(
            &issuer,
            &owner.record,
            "ws",
            decide_req(4704, at, "laptop-a", "approve", exp),
        )
        .unwrap();
        commit(&issuer, &owner.record, "ws", &p).unwrap();
        let _ = settle_decide(&issuer, &owner.record, &format!("{:032x}", 4704_u128)).await;
        let r = prepare(
            &issuer,
            &owner.record,
            "ws",
            decide_req(4704, at, "laptop-a", "deny", exp),
        )
        .unwrap();
        assert_eq!(r.body["code"], "conflict");
    }

    #[tokio::test]
    async fn gate401_a12_unreachable_not_admitted() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let fake = spawn_fake_approval_channel("laptop-a");
        let dir = tempfile::tempdir().unwrap();
        let issuer = u5_issuer(&oidc, &dir, fake.door.clone()).await;
        let (owner, _, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        let exp = fake
            .pending_expires_at
            .load(std::sync::atomic::Ordering::SeqCst);
        let p = prepare(
            &issuer,
            &owner.record,
            "ws",
            decide_req(4705, now_ms(), "laptop-a", "approve", exp),
        )
        .unwrap();
        std::fs::remove_file(&fake.door.approval_socket).unwrap();
        commit(&issuer, &owner.record, "ws", &p).unwrap();
        let s = settle_decide(&issuer, &owner.record, &format!("{:032x}", 4705_u128)).await;
        assert_eq!(s["code"], "executor_unreachable");
    }

    #[tokio::test]
    async fn gate401_a13_revoked_at_commit_never_reaches_door() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let fake = spawn_fake_approval_channel("laptop-a");
        let dir = tempfile::tempdir().unwrap();
        let issuer = u5_issuer(&oidc, &dir, fake.door.clone()).await;
        let (owner, _, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        let exp = fake
            .pending_expires_at
            .load(std::sync::atomic::Ordering::SeqCst);
        let p = prepare(
            &issuer,
            &owner.record,
            "ws",
            decide_req(4706, now_ms(), "laptop-a", "approve", exp),
        )
        .unwrap();
        issuer.authority.revoke(&owner.record.record_id).unwrap();
        let _ = commit(&issuer, &owner.record, "ws", &p);
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert_eq!(fake.received.lock().unwrap().len(), 0);
    }

    // C1: same tool_label AND same expires_at, different approval_ref -> stale_approval, 0 executor calls.
    #[tokio::test]
    async fn c1_same_label_and_expiry_different_approval_ref_refused() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let fake = spawn_fake_approval_channel("laptop-a");
        let exp = fake
            .pending_expires_at
            .load(std::sync::atomic::Ordering::SeqCst);
        let dir = tempfile::tempdir().unwrap();
        let issuer = u5_issuer(&oidc, &dir, fake.door.clone()).await;
        let (owner, _, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        // Browser saw appr-A1 (execute, exp); appr-u5-1 (execute, exp) is now pending.
        let p = prepare(
            &issuer,
            &owner.record,
            "ws",
            decide_req_ref(
                4801,
                now_ms(),
                "laptop-a",
                "approve",
                "appr-A1",
                "execute",
                exp,
            ),
        )
        .unwrap();
        assert_eq!(p.body["outcome"], "refused");
        assert_eq!(p.body["code"], "stale_approval");
        assert!(fake.received.lock().unwrap().is_empty());
    }

    // P6 N2: vary only tool_label (same approval_ref and expires_at) -> stale_approval.
    #[tokio::test]
    async fn n2_vary_only_tool_label_refused_stale_approval() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let fake = spawn_fake_approval_channel("laptop-a");
        let exp = fake
            .pending_expires_at
            .load(std::sync::atomic::Ordering::SeqCst);
        let dir = tempfile::tempdir().unwrap();
        let issuer = u5_issuer(&oidc, &dir, fake.door.clone()).await;
        let (owner, _, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        let p = prepare(
            &issuer,
            &owner.record,
            "ws",
            decide_req_ref(
                4802,
                now_ms(),
                "laptop-a",
                "approve",
                "appr-u5-1",
                "read",
                exp,
            ),
        )
        .unwrap();
        assert_eq!(p.body["outcome"], "refused");
        assert_eq!(p.body["code"], "stale_approval");
        assert!(fake.received.lock().unwrap().is_empty());
    }

    // P6 N3/N4: observe off alone (with commands: ["decide"]) and commands without decide alone (with observe: true).
    #[tokio::test]
    async fn n3_n4_observe_off_or_commands_without_decide_disables_decide() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let fake = spawn_fake_approval_channel("laptop-a");
        let exp = fake
            .pending_expires_at
            .load(std::sync::atomic::Ordering::SeqCst);

        // N3: observe = false alone with commands = ["decide"].
        let observe_off = executor_wire::ExecutorConfig {
            lifecycle_socket: fake.door.approval_socket.with_file_name("lifecycle.sock"),
            node: "laptop-a".into(),
            observe: false,
            commands: vec!["decide".into()],
            poll_ms: 5000,
            approval_socket: Some(fake.door.approval_socket.clone()),
            approval_credential_file: Some(fake.door.approval_credential_file.clone()),
        };
        assert!(observe_off.validate(Some("laptop-a")).is_err());
        assert!(observe_off.approval_channel().is_none());

        // N4: observe = true with commands = ["dispatch"] (without "decide").
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = super::super::tests::config(&oidc.issuer());
        cfg.executor = Some(executor_wire::ExecutorConfig {
            lifecycle_socket: fake.door.approval_socket.with_file_name("lifecycle.sock"),
            node: "laptop-a".into(),
            observe: true,
            commands: vec!["dispatch".into()],
            poll_ms: 5000,
            approval_socket: Some(fake.door.approval_socket.clone()),
            approval_credential_file: Some(fake.door.approval_credential_file.clone()),
        });
        assert!(cfg
            .executor
            .as_ref()
            .unwrap()
            .validate(Some("laptop-a"))
            .is_ok());
        assert!(cfg.executor.as_ref().unwrap().approval_channel().is_none());
        let issuer = super::super::tests::issuer_with_config(&oidc, &dir, false, cfg).await;
        let (owner, _, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        let res = prepare(
            &issuer,
            &owner.record,
            "ws",
            decide_req(4803, now_ms(), "laptop-a", "approve", exp),
        );
        assert_eq!(res.err(), Some(Refusal::UNAVAILABLE));
        assert!(fake.received.lock().unwrap().is_empty());
    }

    // P6 D13: revocation between commit's two entitlement checks never reaches the approval channel.
    #[tokio::test]
    async fn d13_revocation_between_commit_checks_never_reaches_door() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let fake = spawn_fake_approval_channel("laptop-a");
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = super::super::tests::config(&oidc.issuer());
        cfg.executor = Some(executor_wire::ExecutorConfig {
            lifecycle_socket: fake.door.approval_socket.with_file_name("lifecycle.sock"),
            node: "laptop-a".into(),
            observe: true,
            commands: vec!["decide".into()],
            poll_ms: 5000,
            approval_socket: Some(fake.door.approval_socket.clone()),
            approval_credential_file: Some(fake.door.approval_credential_file.clone()),
        });
        let mut issuer = super::super::tests::issuer_with_config(&oidc, &dir, false, cfg).await;
        let (owner, _, _) = super::super::tests::transport_owner_records(&issuer, &oidc.issuer());
        let fixture = Arc::new(ExactCommandAuthorityFixture::default());
        let entered = Arc::new(std::sync::Barrier::new(2));
        let release = Arc::new(std::sync::Barrier::new(2));
        *fixture.before_submit.lock().unwrap() = Some((entered.clone(), release.clone()));
        let exp = fake
            .pending_expires_at
            .load(std::sync::atomic::Ordering::SeqCst);
        let p = prepare(
            &issuer,
            &owner.record,
            "ws",
            decide_req(4804, now_ms(), "laptop-a", "approve", exp),
        )
        .unwrap();
        // Install fixture on Commands while keeping approval_channel active.
        Arc::get_mut(&mut issuer).unwrap().commands.fixture = Some(fixture);
        let issuer_for_commit = issuer.clone();
        let owner_record = owner.record.clone();
        let handle = tokio::task::spawn_blocking(move || {
            commit(&issuer_for_commit, &owner_record, "ws", &p)
        });
        entered.wait();
        issuer.authority.revoke(&owner.record.record_id).unwrap();
        release.wait();
        let reply = handle.await.unwrap().unwrap();
        assert_eq!(reply.body["outcome"], "refused");
        assert_eq!(reply.body["code"], "denied");
        assert!(fake.received.lock().unwrap().is_empty());
    }

    // Gate #548 probe P4: a reviewer-invite record with an approver grant over the node never
    // reaches remote Decide, while a listed OIDC human on the same node does (positive control).
    #[tokio::test]
    async fn gate548_probe_reviewer_invite_never_reaches_remote_decide() {
        let oidc = Fixture::new_at(crate::storage::now_epoch_secs()).await;
        let directory = tempfile::tempdir().unwrap();
        let now = crate::storage::now_epoch_secs();
        let mut config = super::super::tests::config(&oidc.issuer());
        config.remote_executors = vec![serde_json::from_value(json!({
            "node":"fixture.node","observe":true,"commands":["decide"],
            "actor":{"iss":"https://poll.fixture","sub":"poller"},
            "approve_identities":[{"iss":oidc.issuer(),"sub":"human-two"}]
        }))
        .unwrap()];
        config.grants = serde_json::from_value(json!([
            {"name":"invited-approver","match":{"reviewer":"reviewer-probe"},"preset":"approver",
             "scope":[{"kind":"node","node":"fixture.node"}],"expires_at":now+300},
            {"name":"named-approver","match":{"subject":{"iss":oidc.issuer(),"sub":"human-two"}},
             "preset":"approver","scope":[{"kind":"node","node":"fixture.node"}],"expires_at":"never"}
        ]))
        .unwrap();
        let (issuer, authority, owner) = super::super::tests::remote_command_fixture(
            &oidc,
            &directory,
            config,
            "fixture.node",
            "fixture-owner",
        )
        .await;
        let human = authority
            .login_with_grants(
                &crate::enroll_ca::VerifiedClaims {
                    provider: oidc.issuer(),
                    iss: oidc.issuer(),
                    sub: "human-two".into(),
                    email: None,
                    email_verified: false,
                    hd: None,
                    groups: vec![],
                    display_name: None,
                    preferred_username: None,
                },
                &oidc.issuer(),
                None,
                None,
                &[],
                None,
            )
            .unwrap();
        let token = authority
            .mint_invite(&owner.record.record_id, "invited-approver", 900, 16)
            .unwrap();
        let reviewer = authority.redeem_invite(&token).unwrap().record;
        assert_eq!(reviewer.class, Class::Browser);
        assert!(
            issuer.decide_allowed(&human.record, "fixture.node", None),
            "positive control"
        );
        assert!(
            issuer.advertises_commands(&human.record),
            "positive control"
        );
        let actor = issuer
            .remote_decide_actor(
                &authority.locked().unwrap(),
                &human.record.record_id,
                "fixture.node",
                None,
            )
            .unwrap();
        assert_eq!(
            actor.wire(),
            json!({"iss":oidc.issuer(),"sub":"human-two","class":"scoped_human","grant":"approve"})
        );
        assert!(!issuer.decide_allowed(&reviewer, "fixture.node", None));
        assert!(!issuer.advertises_commands(&reviewer));
        let refused = prepare(
            &issuer,
            &reviewer,
            "ws",
            decide_req(7548, now_ms(), "fixture.node", "approve", now + 60),
        );
        if let Ok(reply) = refused {
            assert!(reply.body.get("intent").is_none(), "{}", reply.body);
        }
    }
}
