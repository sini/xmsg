use super::{messaging, FedState};
use crate::{
    executor_forward::session_control_socket,
    session_launches,
    session_reads::wire::{self, command, command_result, CommandFailure},
    storage::now_epoch_secs,
    team_brief,
    teams::control_rpc::controls_server::Controls,
};
use serde_json::{json, Value};
use std::sync::Arc;
use tonic::{Request, Response, Status};

pub(super) const BRIEF_HEADER: &str = "xmsg-teams-brief";
pub(super) struct DirectControls(pub(super) Arc<FedState>);

fn failure(failure: CommandFailure) -> wire::CommandResult {
    wire::CommandResult {
        result: Some(command_result::Result::Failure(failure.into())),
    }
}

pub(super) async fn available(state: &FedState) -> bool {
    let Some(socket) = session_control_socket(&state.db) else {
        return false;
    };
    tokio::task::spawn_blocking(move || {
        session_launches::executor_exchange_checked(
            &socket,
            json!({"teams_capabilities":true}),
            session_launches::TEAMS_EXECUTOR_TIMEOUT,
            || true,
        )
        .is_ok_and(|reply| reply["result"]["remote_session_controls"] == true)
    })
    .await
    .unwrap_or(false)
}

fn parse_command(command: &wire::Command) -> Option<(&str, &wire::ExecutionRef)> {
    let key = command.key.as_ref()?;
    let command::Action::Stop(target) = command.action.as_ref()? else {
        return None;
    };
    target.session.as_ref()?;
    (target.generation > 0 && target.turn_id.is_none()).then_some((&key.operation_id, target))
}

fn encode_command(command: &wire::Command) -> Option<Value> {
    let (operation, target) = parse_command(command)?;
    let session = target.session.as_ref()?;
    Some(json!({
        "operation_id": operation,
        "action": {"stop":{
            "node": session.node,
            "session_id": session.session_id,
            "generation": target.generation,
            "turn_id": null,
        }},
    }))
}

fn decode_command(value: &Value) -> Option<wire::Command> {
    let stop = value["action"].get("stop")?;
    Some(wire::Command {
        key: Some(wire::OperationKey {
            operation_id: value["operation_id"].as_str()?.into(),
        }),
        action: Some(command::Action::Stop(wire::ExecutionRef {
            session: Some(wire::SessionRef {
                node: stop["node"].as_str()?.into(),
                session_id: stop["session_id"].as_str()?.into(),
            }),
            generation: stop["generation"].as_u64()?,
            turn_id: None,
        })),
    })
}

fn decode_reply(value: &Value) -> Option<wire::CommandResult> {
    let result = value.get("result")?;
    let typed = if let Some(prepared) = result.get("prepared") {
        command_result::Result::Prepared(wire::Approval {
            command: Some(decode_command(prepared.get("command")?)?),
            intent: serde_json::from_value(prepared.get("intent")?.clone()).ok()?,
            expires_unix_ms: prepared.get("expires_unix_ms")?.as_u64()?,
        })
    } else if let Some(receipt) = result.get("receipt") {
        let effect = match receipt["effect"].as_str()? {
            "confirmed" => wire::Effect::Confirmed,
            "admitted" => wire::Effect::Admitted,
            "refused" => wire::Effect::Refused,
            "unknown" => wire::Effect::Unknown,
            _ => return None,
        };
        command_result::Result::Receipt(wire::CommandReceipt {
            command: Some(decode_command(receipt.get("command")?)?),
            effect: effect.into(),
        })
    } else {
        let code = match result["failure"].as_str()? {
            "not_found" => CommandFailure::NotFound,
            "conflict" => CommandFailure::Conflict,
            "stale" => CommandFailure::Stale,
            "expired" => CommandFailure::Expired,
            "denied" => CommandFailure::Denied,
            "unsupported" => CommandFailure::Unsupported,
            "invalid" => CommandFailure::Invalid,
            _ => return None,
        };
        return Some(failure(code));
    };
    Some(wire::CommandResult {
        result: Some(typed),
    })
}

impl DirectControls {
    async fn call<T>(
        &self,
        request: &Request<T>,
        expected: Option<&wire::ExecutionRef>,
        call: Value,
    ) -> Result<Response<wire::CommandResult>, Status> {
        let not_found = || Ok(Response::new(failure(CommandFailure::NotFound)));
        let peer = messaging::peer(&self.0, request)?;
        let policy = self.0.current_peers();
        let Some(origin) = policy.canonical_name(&peer.name) else {
            return not_found();
        };
        if !self.0.rate_limiter.check_control(origin) {
            return Err(Status::resource_exhausted("Teams peer control budget"));
        }
        let origin = origin.to_owned();
        let Some(brief) = request
            .metadata()
            .get(BRIEF_HEADER)
            .and_then(|id| id.to_str().ok())
        else {
            return not_found();
        };
        let binding = {
            let db = self
                .0
                .db
                .lock()
                .map_err(|_| Status::unavailable("brief store unavailable"))?;
            team_brief::remote_binding(&db, brief, now_epoch_secs())
                .map_err(|_| Status::unavailable("brief store unavailable"))?
        };
        let Some((lead, route)) = binding else {
            return not_found();
        };
        if route.origin != origin || route.destination != self.0.node_name {
            return not_found();
        }
        let actor = format!("agent:{}@{origin}", lead.session);
        let receipt = session_launches::lookup_launch(
            &self.0.db,
            &actor,
            &wire::OperationKey {
                operation_id: route.operation,
            },
        );
        let Some(wire::launch_result::Result::Receipt(launch)) = receipt.result else {
            return not_found();
        };
        let Some(exact) = launch.execution else {
            return not_found();
        };
        let Some(target) = exact.session.as_ref() else {
            return not_found();
        };
        let permitted = |policy: &crate::fed::PeersMap| {
            policy
                .get_authenticated_peer_config(&peer)
                .is_ok_and(|config| {
                    config.allow.iter().any(|right| right == "execute")
                        && config
                            .targets
                            .as_ref()
                            .is_none_or(|targets| targets.contains(&target.session_id))
                })
        };
        if !permitted(&policy) {
            return not_found();
        }
        if expected.is_some_and(|requested| requested != &exact) {
            return Ok(Response::new(failure(CommandFailure::Stale)));
        }
        let Some(socket) = session_control_socket(&self.0.db) else {
            return Ok(Response::new(failure(CommandFailure::Unsupported)));
        };
        if !permitted(&self.0.current_peers()) {
            return not_found();
        }
        let frame = json!({
            "session_control": call,
            "remote": {
                "principal": actor,
                "peer": origin,
                "requested_at": chrono::Utc::now().timestamp_millis(),
            },
        });
        let state = self.0.clone();
        let actor_peer = peer.clone();
        let target_id = target.session_id.clone();
        let reply = tokio::task::spawn_blocking(move || {
            session_launches::executor_exchange_checked(
                &socket,
                frame,
                session_launches::TEAMS_EXECUTOR_TIMEOUT,
                || {
                    state
                        .current_peers()
                        .get_authenticated_peer_config(&actor_peer)
                        .is_ok_and(|config| {
                            config.allow.iter().any(|right| right == "execute")
                                && config
                                    .targets
                                    .as_ref()
                                    .is_none_or(|targets| targets.contains(&target_id))
                        })
                },
            )
        })
        .await
        .map_err(|_| Status::unavailable("executor receipt unavailable"))?
        .map_err(|_| Status::unavailable("executor receipt unavailable"))?;
        if !permitted(&self.0.current_peers()) {
            return not_found();
        }
        let reply = decode_reply(&reply)
            .ok_or_else(|| Status::unavailable("executor receipt unavailable"))?;
        let projected = match reply.result.as_ref() {
            Some(command_result::Result::Prepared(prepared)) => prepared.command.as_ref(),
            Some(command_result::Result::Receipt(receipt)) => receipt.command.as_ref(),
            _ => None,
        };
        if projected.is_some_and(|command| {
            parse_command(command).is_none_or(|(_, target)| target != &exact)
        }) {
            return not_found();
        }
        Ok(Response::new(reply))
    }
}

#[tonic::async_trait]
impl Controls for DirectControls {
    async fn prepare(
        &self,
        request: Request<wire::Command>,
    ) -> Result<Response<wire::CommandResult>, Status> {
        let Some((_, target)) = parse_command(request.get_ref()) else {
            return Ok(Response::new(failure(CommandFailure::Invalid)));
        };
        self.call(
            &request,
            Some(target),
            json!({"prepare":encode_command(request.get_ref())}),
        )
        .await
    }

    async fn commit(
        &self,
        request: Request<wire::Approval>,
    ) -> Result<Response<wire::CommandResult>, Status> {
        let Some(command) = request.get_ref().command.as_ref() else {
            return Ok(Response::new(failure(CommandFailure::Invalid)));
        };
        let Some((_, target)) = parse_command(command) else {
            return Ok(Response::new(failure(CommandFailure::Invalid)));
        };
        let approval = request.get_ref();
        self.call(
            &request,
            Some(target),
            json!({"commit":{
                "command":encode_command(command),
                "intent":approval.intent,
                "expires_unix_ms":approval.expires_unix_ms,
            }}),
        )
        .await
    }

    async fn lookup(
        &self,
        request: Request<wire::OperationKey>,
    ) -> Result<Response<wire::CommandResult>, Status> {
        self.call(
            &request,
            None,
            json!({"lookup":{"operation_id":request.get_ref().operation_id}}),
        )
        .await
    }
}
