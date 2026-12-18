//! Staged endpoint codec only. Opening a call confers no executor authority.
use super::wire::{
    control_input::Operation, ControlCall, ControlInput, ControlOutput, ControlPhase,
    ControlResult, ControlRoute,
};
use super::{
    canonical, check_peer_source, denied, now_ms, open, seal, unavailable, Active,
    AuthenticatedPeer, EnvelopeKind, FedState, Keys, Protected,
};
use crate::session_reads::wire::{
    command_result::Result as Outcome, Command, CommandFailure, CommandResult, Effect, OperationKey,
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
    if actual.name != expected || actual.pin != actual.leaf_authority.pin {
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
        Outcome::Receipt(r) if r.effect() != Effect::Unspecified => &r.command,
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
        correlation(&input)?;
        Ok(Self {
            route,
            request,
            input,
        })
    }

    pub fn origin(&self) -> &str {
        &self.route.origin
    }
    pub fn input(&self) -> &ControlInput {
        &self.input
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
