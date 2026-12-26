//! Staged endpoint codec only. Opening a call confers no executor authority.
use super::wire::{
    control_input::Operation, ControlCall, ControlCapabilities, ControlInput, ControlOutput,
    ControlPhase, ControlProbe, ControlResult, ControlRoute,
};
use super::{
    canonical, check_peer_source, denied, now_ms, open, seal, unavailable, Active,
    AuthenticatedPeer, EnvelopeKind, FedState, Keys, Protected,
};
use crate::client::remote_caller::{RemoteCaller, REMOTE_PRINCIPAL_PREFIX};
use crate::client::session_controls as sc;
use crate::session_reads::wire::{
    command, command_result::Result as Outcome, Approval as WireApproval, Command, CommandFailure,
    CommandReceipt, CommandResult, Effect as WireEffect, ExecutionRef as WireExecutionRef,
    OperationKey, SessionRef as WireSessionRef,
};
use prost::Message;
use tonic::Status;

const MAX_PLAINTEXT: usize = 1024 * 1024;

// The authenticated hop is local to the transport. Never serialize it into the command.
fn check_hop(state: &FedState, expected: &str, actual: &AuthenticatedPeer) -> Result<(), Status> {
    let peers = state.current_peers();
    let cfg = peers
        .get_authenticated_peer_config(actual)
        .map_err(|_| denied())?;
    check_peer_source(&cfg, &actual.remote_ip).map_err(|_| denied())?;
    let hop_ok = actual.name == expected || peers.canonical_name(&actual.name) == Some(expected);
    if !hop_ok || actual.pin != actual.leaf_authority.pin {
        return Err(denied());
    }
    Ok(())
}

fn binding(route: &ControlRoute, request: Option<&Protected>) -> Vec<u8> {
    let mut aad = b"xmsg.federation.v1/controls\0".to_vec();
    aad.push(u8::from(request.is_some()));
    for name in [&route.origin, &route.destination] {
        aad.extend_from_slice(&(name.len() as u32).to_be_bytes());
        aad.extend_from_slice(name.as_bytes());
    }
    aad.extend_from_slice(&route.incarnation);
    aad.extend_from_slice(&route.call_id.to_be_bytes());
    aad.extend_from_slice(&route.version.to_be_bytes());
    aad.extend_from_slice(&route.expires_unix_ms.to_be_bytes());
    aad.extend_from_slice(&route.source_generation.to_be_bytes());
    aad.extend_from_slice(&route.destination_generation.to_be_bytes());
    if let Some(call) = request {
        aad.extend_from_slice(&call.signature);
    }
    aad
}

fn checked(sealed: Option<&Protected>) -> Result<&Protected, Status> {
    sealed
        .filter(|p| {
            p.encapsulated_key.len() == 32
                && p.signature.len() == 64
                && (16..=MAX_PLAINTEXT + 16).contains(&p.ciphertext.len())
        })
        .ok_or_else(denied)
}

pub(super) fn validate_call(call: &ControlCall) -> Result<(&ControlRoute, &Protected), Status> {
    let route = call.route.as_ref().ok_or_else(denied)?;
    let request = checked(call.request.as_ref())?;
    if route.version != 1
        || route.incarnation.len() != 16
        || route.call_id == 0
        || route.source_generation == 0
        || route.destination_generation == 0
        || !(1..=10_000).contains(&route.expires_unix_ms.saturating_sub(now_ms()))
    {
        return Err(denied());
    }
    Ok((route, request))
}

fn active(
    state: &FedState,
    keys: &Keys,
    route: &ControlRoute,
    at_origin: bool,
) -> Result<Active, Status> {
    if route.version != 1
        || route.incarnation.len() != 16
        || route.call_id == 0
        || route.source_generation == 0
        || route.destination_generation == 0
        || !(1..=10_000).contains(&route.expires_unix_ms.saturating_sub(now_ms()))
    {
        return Err(denied());
    }
    let (local, remote, own, other) = if at_origin {
        (
            route.source_generation,
            route.destination_generation,
            &route.origin,
            &route.destination,
        )
    } else {
        (
            route.destination_generation,
            route.source_generation,
            &route.destination,
            &route.origin,
        )
    };
    if *own != canonical(&state.cert_chain()[0])? {
        return Err(denied());
    }
    let active = keys.active(state, Some(local), Some(remote))?;
    if *other != canonical(&active.remote.cert_chain[0])? {
        return Err(denied());
    }
    Ok(active)
}

fn validate_probe(probe: &ControlProbe, route: &ControlRoute) -> Result<(), Status> {
    if !(16..=64).contains(&probe.challenge.len())
        || probe.min_version == 0
        || probe.max_version < probe.min_version
        || probe.min_version > 1
        || probe.max_version < 1
        || !(1..=10_000).contains(&probe.expires_unix_ms.saturating_sub(now_ms()))
        || probe.expires_unix_ms > route.expires_unix_ms
    {
        return Err(denied());
    }
    Ok(())
}

fn correlation(
    input: &ControlInput,
) -> Result<(ControlPhase, &OperationKey, Option<&Command>), Status> {
    let actor = input.actor.as_ref().ok_or_else(denied)?;
    if actor.issuer.is_empty()
        || actor.subject.is_empty()
        || actor.presenter.is_empty()
        || actor.delegation_ref.as_ref().is_some_and(String::is_empty)
        || actor.requested_at_unix_ms <= 0
        || actor.deadline_unix_ms <= actor.requested_at_unix_ms
    {
        return Err(denied());
    }
    let (phase, command) = match input.operation.as_ref().ok_or_else(denied)? {
        Operation::Prepare(command) => (ControlPhase::Prepare, command),
        Operation::Commit(approval)
            if !approval.intent.is_empty() && approval.expires_unix_ms > 0 =>
        {
            (
                ControlPhase::Commit,
                approval.command.as_ref().ok_or_else(denied)?,
            )
        }
        Operation::Lookup(key) if !key.operation_id.is_empty() => {
            return Ok((ControlPhase::Lookup, key, None))
        }
        _ => return Err(denied()),
    };
    let key = command
        .key
        .as_ref()
        .filter(|k| !k.operation_id.is_empty())
        .ok_or_else(denied)?;
    if command.action.is_none() {
        return Err(denied());
    }
    Ok((phase, key, Some(command)))
}

fn match_result(input: &ControlInput, result: &CommandResult) -> Result<(), Status> {
    let (phase, key, command) = correlation(input)?;
    let returned = match result.result.as_ref().ok_or_else(denied)? {
        Outcome::Failure(code)
            if CommandFailure::try_from(*code).is_ok_and(|f| f != CommandFailure::Unspecified) =>
        {
            return Ok(())
        }
        Outcome::Prepared(a)
            if phase == ControlPhase::Prepare && !a.intent.is_empty() && a.expires_unix_ms > 0 =>
        {
            &a.command
        }
        Outcome::Receipt(r) if r.effect() != WireEffect::Unspecified => &r.command,
        _ => return Err(denied()),
    };
    let actual = returned.as_ref().ok_or_else(denied)?;
    if actual.action.is_none()
        || actual.key.as_ref() != Some(key)
        || command.is_some_and(|c| c != actual)
    {
        return Err(denied());
    }
    Ok(())
}

pub struct Attempt {
    call: ControlCall,
    input: ControlInput,
    hop: String,
}

impl Attempt {
    pub fn new(
        state: &FedState,
        keys: &Keys,
        hop: &str,
        input: ControlInput,
    ) -> Result<Self, Status> {
        Self::build(state, keys, hop, input, None)
    }

    /// Seal a different request under an existing route, to prove a result cannot answer it.
    #[doc(hidden)]
    pub fn with_route(
        state: &FedState,
        keys: &Keys,
        hop: &str,
        input: ControlInput,
        route: ControlRoute,
    ) -> Result<Self, Status> {
        Self::build(state, keys, hop, input, Some(route))
    }

    fn build(
        state: &FedState,
        keys: &Keys,
        hop: &str,
        input: ControlInput,
        fixed: Option<ControlRoute>,
    ) -> Result<Self, Status> {
        if input.encoded_len() > MAX_PLAINTEXT {
            return Err(denied());
        }
        correlation(&input)?;
        let keys = keys.active(state, None, None)?;
        let mut incarnation = vec![0; 16];
        getrandom::fill(&mut incarnation).map_err(|_| unavailable())?;
        let route = fixed.unwrap_or(ControlRoute {
            origin: canonical(&state.cert_chain()[0])?,
            destination: canonical(&keys.remote.cert_chain[0])?,
            incarnation,
            call_id: 1,
            version: 1,
            expires_unix_ms: now_ms() + 5000,
            source_generation: keys.local.gen,
            destination_generation: keys.remote.gen,
        });
        let request = seal(
            &keys,
            EnvelopeKind::ControlRequest,
            &binding(&route, None),
            &input,
        )?;
        Ok(Self {
            call: ControlCall {
                route: Some(route),
                request: Some(request),
            },
            input,
            hop: hop.to_owned(),
        })
    }

    pub fn call(&self) -> &ControlCall {
        &self.call
    }

    pub fn verify(
        &self,
        state: &FedState,
        keys: &Keys,
        carrier: &AuthenticatedPeer,
        result: &ControlResult,
    ) -> Result<CommandResult, Status> {
        check_hop(state, &self.hop, carrier)?;
        let route = self.call.route.as_ref().ok_or_else(denied)?;
        if result.route.as_ref() != Some(route) {
            return Err(denied());
        }
        let keys = active(state, keys, route, true)?;
        let output: ControlOutput = open(
            &keys,
            EnvelopeKind::ControlResult,
            &binding(route, self.call.request.as_ref()),
            checked(result.response.as_ref())?,
        )?;
        let (phase, key, _) = correlation(&self.input)?;
        if output.phase() != phase || output.key.as_ref() != Some(key) {
            return Err(denied());
        }
        let result = output.result.ok_or_else(denied)?;
        match_result(&self.input, &result)?;
        Ok(result)
    }
}

/// Endpoint-authenticated input. The owning authority must still authorize the operation.
pub struct Opened<'a> {
    route: &'a ControlRoute,
    request: &'a Protected,
    input: ControlInput,
}

impl<'a> Opened<'a> {
    pub fn receive(
        state: &FedState,
        keys: &Keys,
        expected_hop: &str,
        carrier: &AuthenticatedPeer,
        call: &'a ControlCall,
    ) -> Result<Self, Status> {
        check_hop(state, expected_hop, carrier)?;
        let route = call.route.as_ref().ok_or_else(denied)?;
        let request = checked(call.request.as_ref())?;
        let keys = active(state, keys, route, false)?;
        let input: ControlInput = open(
            &keys,
            EnvelopeKind::ControlRequest,
            &binding(route, None),
            request,
        )?;
        match input.operation.as_ref() {
            Some(Operation::Probe(probe)) if input.actor.is_none() => {
                validate_probe(probe, route)?;
            }
            _ => {
                correlation(&input)?;
            }
        }
        Ok(Self {
            route,
            request,
            input,
        })
    }

    pub fn route(&self) -> &ControlRoute {
        self.route
    }
    pub fn origin(&self) -> &str {
        &self.route.origin
    }
    pub fn input(&self) -> &ControlInput {
        &self.input
    }

    pub fn remote_caller(&self) -> Result<RemoteCaller, Status> {
        let actor = self.input.actor.as_ref().ok_or_else(denied)?;
        if actor.deadline_unix_ms <= now_ms() {
            return Err(denied());
        }
        let origin = self.route.origin.clone();
        let remote = RemoteCaller {
            principal: format!(
                "{REMOTE_PRINCIPAL_PREFIX}{origin}/{}#{}",
                actor.issuer, actor.subject
            ),
            peer: origin,
            requested_at: actor.requested_at_unix_ms,
        };
        if !remote.valid() {
            return Err(denied());
        }
        Ok(remote)
    }

    pub fn target_session(&self) -> Option<&str> {
        let cmd = match self.input.operation.as_ref()? {
            Operation::Prepare(cmd) => cmd,
            Operation::Commit(approval) => approval.command.as_ref()?,
            Operation::Lookup(_) | Operation::Probe(_) => return None,
        };
        match cmd.action.as_ref()? {
            command::Action::Stop(r) | command::Action::Interrupt(r) => {
                r.session.as_ref().map(|s| s.session_id.as_str())
            }
            command::Action::DecidePermission(d) => d
                .execution
                .as_ref()
                .and_then(|r| r.session.as_ref())
                .map(|s| s.session_id.as_str()),
            command::Action::Compact(_)
            | command::Action::DecideRequest(_)
            | command::Action::DeclineHeldIntent(_) => None,
        }
    }

    pub fn session_control_op(
        &self,
    ) -> Result<Result<sc::SessionControlOp, CommandResult>, Status> {
        let op = match self.input.operation.as_ref().ok_or_else(denied)? {
            Operation::Prepare(cmd) => match wire_command_to_sc(cmd)? {
                Ok(cmd) => sc::SessionControlOp::Prepare(cmd),
                Err(failure) => return Ok(Err(failure)),
            },
            Operation::Commit(approval) => {
                let cmd = approval.command.as_ref().ok_or_else(denied)?;
                match wire_command_to_sc(cmd)? {
                    Ok(cmd) => sc::SessionControlOp::Commit(sc::Approval {
                        command: cmd,
                        intent: approval.intent.clone(),
                        expires_unix_ms: approval.expires_unix_ms,
                    }),
                    Err(failure) => return Ok(Err(failure)),
                }
            }
            Operation::Lookup(key) => {
                if key.operation_id.is_empty() {
                    return Err(denied());
                }
                sc::SessionControlOp::Lookup {
                    operation_id: key.operation_id.clone(),
                }
            }
            Operation::Probe(_) => return Err(denied()),
        };
        Ok(Ok(op))
    }

    pub fn respond(
        self,
        state: &FedState,
        keys: &Keys,
        result: CommandResult,
    ) -> Result<ControlResult, Status> {
        match_result(&self.input, &result)?;
        let (phase, key, _) = correlation(&self.input)?;
        let output = ControlOutput {
            phase: phase.into(),
            key: Some(key.clone()),
            result: Some(result),
            capabilities: None,
        };
        if output.encoded_len() > MAX_PLAINTEXT {
            return Err(denied());
        }
        let keys = active(state, keys, self.route, false)?;
        let response = seal(
            &keys,
            EnvelopeKind::ControlResult,
            &binding(self.route, Some(self.request)),
            &output,
        )?;
        Ok(ControlResult {
            route: Some(self.route.clone()),
            response: Some(response),
        })
    }

    pub fn respond_probe(
        self,
        state: &FedState,
        keys: &Keys,
        probe: &ControlProbe,
    ) -> Result<ControlResult, Status> {
        validate_probe(probe, self.route)?;
        let output = ControlOutput {
            phase: ControlPhase::Probe.into(),
            key: None,
            result: None,
            capabilities: Some(ControlCapabilities {
                challenge: probe.challenge.clone(),
                version: 1,
                supported_actions: vec!["stop".to_owned()],
                expires_unix_ms: probe.expires_unix_ms,
            }),
        };
        if output.encoded_len() > MAX_PLAINTEXT {
            return Err(denied());
        }
        let keys = active(state, keys, self.route, false)?;
        let response = seal(
            &keys,
            EnvelopeKind::ControlResult,
            &binding(self.route, Some(self.request)),
            &output,
        )?;
        Ok(ControlResult {
            route: Some(self.route.clone()),
            response: Some(response),
        })
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ProbeOps {
    pub seals: usize,
    pub opens: usize,
    pub key_exchanges: usize,
    pub journal_writes: usize,
}

pub struct ProbeAttempt {
    call: ControlCall,
    probe: ControlProbe,
    hop: String,
    ops: ProbeOps,
}

impl ProbeAttempt {
    pub fn new(state: &FedState, keys: &Keys, hop: &str) -> Result<Self, Status> {
        let mut challenge = vec![0; 16];
        getrandom::fill(&mut challenge).map_err(|_| unavailable())?;
        let expires_unix_ms = now_ms() + 5000;
        Self::with_probe(
            state,
            keys,
            hop,
            ControlProbe {
                challenge,
                min_version: 1,
                max_version: 1,
                expires_unix_ms,
            },
            None,
        )
    }

    #[doc(hidden)]
    pub fn with_probe(
        state: &FedState,
        keys: &Keys,
        hop: &str,
        probe: ControlProbe,
        fixed: Option<ControlRoute>,
    ) -> Result<Self, Status> {
        let active_keys = keys.active(state, None, None)?;
        let mut incarnation = vec![0; 16];
        getrandom::fill(&mut incarnation).map_err(|_| unavailable())?;
        let route = fixed.unwrap_or(ControlRoute {
            origin: canonical(&state.cert_chain()[0])?,
            destination: canonical(&active_keys.remote.cert_chain[0])?,
            incarnation,
            call_id: 1,
            version: 1,
            expires_unix_ms: now_ms() + 5000,
            source_generation: active_keys.local.gen,
            destination_generation: active_keys.remote.gen,
        });
        let input = ControlInput {
            actor: None,
            operation: Some(Operation::Probe(probe.clone())),
        };
        if input.encoded_len() > MAX_PLAINTEXT {
            return Err(denied());
        }
        let request = seal(
            &active_keys,
            EnvelopeKind::ControlRequest,
            &binding(&route, None),
            &input,
        )?;
        Ok(Self {
            call: ControlCall {
                route: Some(route),
                request: Some(request),
            },
            probe,
            hop: hop.to_owned(),
            ops: ProbeOps {
                seals: 1,
                opens: 0,
                key_exchanges: 0,
                journal_writes: 0,
            },
        })
    }

    pub fn call(&self) -> &ControlCall {
        &self.call
    }

    pub fn verify_with_ops(
        mut self,
        state: &FedState,
        keys: &Keys,
        carrier: Option<&AuthenticatedPeer>,
        result: &ControlResult,
    ) -> Result<(ControlCapabilities, ProbeOps), Status> {
        if let Some(carrier) = carrier {
            check_hop(state, &self.hop, carrier)?;
        }
        let route = self.call.route.as_ref().ok_or_else(denied)?;
        if result.route.as_ref() != Some(route) {
            return Err(denied());
        }
        let active_keys = active(state, keys, route, true)?;
        let output: ControlOutput = open(
            &active_keys,
            EnvelopeKind::ControlResult,
            &binding(route, self.call.request.as_ref()),
            checked(result.response.as_ref())?,
        )?;
        self.ops.opens += 1;
        if output.phase() != ControlPhase::Probe || output.key.is_some() || output.result.is_some()
        {
            return Err(denied());
        }
        let caps = output.capabilities.ok_or_else(denied)?;
        if caps.challenge != self.probe.challenge
            || caps.version < self.probe.min_version
            || caps.version > self.probe.max_version
            || caps.version != 1
            || caps.expires_unix_ms != self.probe.expires_unix_ms
            || caps.expires_unix_ms <= now_ms()
        {
            return Err(denied());
        }
        Ok((caps, self.ops))
    }
}

/// Effect-free, fail-closed capability probe over Link.AttachControl.
/// Never falls back to mail, relayed List, JSON, direct retry, or hub identity.
pub async fn probe_with_ops(
    state: &FedState,
    hub: &str,
    keys: &Keys,
) -> Result<(ControlCapabilities, ProbeOps), Status> {
    let attempt = ProbeAttempt::new(state, keys, hub)?;
    let call = attempt.call().clone();
    let route = call.route.as_ref().ok_or_else(denied)?;
    let reply = tokio::time::timeout(super::ATTEMPT, async {
        let mut client = super::dial(state, hub).await?;
        let mut stream = client
            .attach_control(tokio_stream::once(call.clone()))
            .await?
            .into_inner();
        stream.message().await?.ok_or_else(unavailable)
    })
    .await
    .map_err(|_| unavailable())??;
    let latest = keys.active(state, None, None)?;
    if latest.local.gen != route.source_generation
        || latest.remote.gen != route.destination_generation
    {
        return Err(unavailable());
    }
    attempt.verify_with_ops(state, keys, None, &reply)
}

pub async fn probe(
    state: &FedState,
    hub: &str,
    keys: &Keys,
) -> Result<ControlCapabilities, Status> {
    probe_with_ops(state, hub, keys).await.map(|(caps, _)| caps)
}

pub(in crate::fed) fn wire_command_to_sc(
    cmd: &Command,
) -> Result<Result<sc::Command, CommandResult>, Status> {
    let key = cmd
        .key
        .as_ref()
        .filter(|k| !k.operation_id.is_empty())
        .ok_or_else(denied)?;
    let action = match cmd.action.as_ref().ok_or_else(denied)? {
        command::Action::Stop(exec_ref) => {
            if exec_ref.generation == 0 || exec_ref.turn_id.is_some() {
                return Ok(Err(CommandResult {
                    review_detail: None,
                    compaction: None,
                    result: Some(Outcome::Failure(CommandFailure::Invalid.into())),
                }));
            }
            let session = exec_ref.session.as_ref().ok_or_else(denied)?;
            if session.node.is_empty() || session.session_id.is_empty() {
                return Ok(Err(CommandResult {
                    review_detail: None,
                    compaction: None,
                    result: Some(Outcome::Failure(CommandFailure::Invalid.into())),
                }));
            }
            sc::CommandAction::Stop(sc::ExecutionRef {
                node: session.node.clone(),
                session_id: session.session_id.clone(),
                generation: exec_ref.generation,
                turn_id: None,
            })
        }
        command::Action::Compact(_)
        | command::Action::Interrupt(_)
        | command::Action::DecidePermission(_)
        | command::Action::DeclineHeldIntent(_)
        | command::Action::DecideRequest(_) => {
            return Ok(Err(CommandResult {
                review_detail: None,
                compaction: None,
                result: Some(Outcome::Failure(CommandFailure::Unsupported.into())),
            }));
        }
    };
    Ok(Ok(sc::Command {
        operation_id: key.operation_id.clone(),
        action,
    }))
}

fn sc_command_to_wire(cmd: sc::Command) -> Command {
    let action = match cmd.action {
        sc::CommandAction::Stop(r) => command::Action::Stop(WireExecutionRef {
            session: Some(WireSessionRef {
                node: r.node,
                session_id: r.session_id,
            }),
            generation: r.generation,
            turn_id: r.turn_id,
        }),
        sc::CommandAction::Interrupt(r) => command::Action::Interrupt(WireExecutionRef {
            session: Some(WireSessionRef {
                node: r.node,
                session_id: r.session_id,
            }),
            generation: r.generation,
            turn_id: r.turn_id,
        }),
        sc::CommandAction::Compact(c) => {
            command::Action::Compact(crate::session_reads::wire::CompactArgs {
                execution: Some(WireExecutionRef {
                    session: Some(WireSessionRef {
                        node: c.execution.node,
                        session_id: c.execution.session_id,
                    }),
                    generation: c.execution.generation,
                    turn_id: c.execution.turn_id,
                }),
                expected_context_epoch: c.expected_context_epoch,
                capability_revision: c.capability_revision,
                reason: 0,
            })
        }
    };
    Command {
        key: Some(OperationKey {
            operation_id: cmd.operation_id,
        }),
        action: Some(action),
    }
}

pub(crate) fn command_result_from_client(res: sc::CommandResult) -> CommandResult {
    let outcome = match res {
        sc::CommandResult::Prepared(approval) => Outcome::Prepared(WireApproval {
            command: Some(sc_command_to_wire(approval.command)),
            intent: approval.intent,
            expires_unix_ms: approval.expires_unix_ms,
        }),
        sc::CommandResult::Receipt { command, effect } => Outcome::Receipt(CommandReceipt {
            command: Some(sc_command_to_wire(command)),
            effect: match effect {
                sc::Effect::Unknown => WireEffect::Unknown,
                sc::Effect::Admitted | sc::Effect::Submitted => WireEffect::Admitted,
                sc::Effect::Confirmed => WireEffect::Confirmed,
                sc::Effect::Refused => WireEffect::Refused,
            }
            .into(),
        }),
        sc::CommandResult::Compaction {
            command, effect, ..
        } => Outcome::Receipt(CommandReceipt {
            command: Some(sc_command_to_wire(command)),
            effect: match effect {
                sc::Effect::Unknown => WireEffect::Unknown,
                sc::Effect::Admitted | sc::Effect::Submitted => WireEffect::Admitted,
                sc::Effect::Confirmed => WireEffect::Confirmed,
                sc::Effect::Refused => WireEffect::Refused,
            }
            .into(),
        }),
        sc::CommandResult::Failure(failure) => Outcome::Failure(
            match failure {
                sc::Failure::NotFound => CommandFailure::NotFound,
                sc::Failure::Conflict => CommandFailure::Conflict,
                sc::Failure::Stale => CommandFailure::Stale,
                sc::Failure::Expired => CommandFailure::Expired,
                sc::Failure::Denied => CommandFailure::Denied,
                sc::Failure::Unsupported => CommandFailure::Unsupported,
                sc::Failure::Invalid => CommandFailure::Invalid,
            }
            .into(),
        ),
    };
    CommandResult {
        review_detail: None,
        compaction: None,
        result: Some(outcome),
    }
}
