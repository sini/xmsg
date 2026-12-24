use super::{messaging, FedState};
use crate::{
    client::{remote_caller::RemoteCaller, session_controls as sc},
    executor_forward::session_control_socket,
    fed::link::controls::{command_result_from_client, wire_command_to_sc},
    session_launches,
    session_reads::wire::{self, command, command_result, CommandFailure},
    storage::now_epoch_secs,
    team_brief,
    teams::control_rpc::controls_server::Controls,
};
use serde_json::json;
use std::sync::Arc;
use tonic::{Request, Response, Status};

pub(super) const BRIEF_HEADER: &str = "xmsg-teams-brief";
pub(super) struct DirectControls(pub(super) Arc<FedState>);

fn failure(failure: CommandFailure) -> wire::CommandResult {
    wire::CommandResult {
        result: Some(command_result::Result::Failure(failure.into())),
        review_detail: None,
        compaction: None,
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

fn permits_stop(
    policy: &super::PeersMap,
    peer: &super::AuthenticatedPeer,
    origin: &str,
    lead: &str,
    target: &str,
) -> bool {
    policy
        .get_authenticated_peer_config(peer)
        .is_ok_and(|config| {
            crate::executor_forward::permitted_scope(&config, "execute", Some(target)).is_ok()
                && super::teams::permits_agent(&config, origin, lead)
        })
}

impl DirectControls {
    async fn call<T>(
        &self,
        request: &Request<T>,
        expected: Option<&wire::ExecutionRef>,
        call: sc::SessionControlOp,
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
            permits_stop(policy, &peer, &origin, &lead.session, &target.session_id)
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
        let operation = match &call {
            sc::SessionControlOp::Prepare(cmd) => cmd.operation_id.clone(),
            sc::SessionControlOp::Commit(approval) => approval.command.operation_id.clone(),
            sc::SessionControlOp::Lookup { operation_id } => operation_id.clone(),
        };
        if operation.is_empty() || operation.len() > 256 || operation.chars().any(char::is_control)
        {
            return Ok(Response::new(failure(CommandFailure::Invalid)));
        }
        let frame = serde_json::to_value(sc::SessionControlFrame {
            session_control: call,
            caller_context: None,
            remote: Some(RemoteCaller {
                principal: actor,
                peer: origin.clone(),
                requested_at: chrono::Utc::now().timestamp_millis(),
            }),
        })
        .map_err(|_| Status::internal("invalid executor frame"))?;
        let state = self.0.clone();
        let actor_peer = peer.clone();
        let target_id = target.session_id.clone();
        let node_id = origin.clone();
        let lead_id = lead.session.clone();
        let reply = tokio::task::spawn_blocking(move || {
            session_launches::executor_exchange_checked(
                &socket,
                frame,
                session_launches::TEAMS_EXECUTOR_TIMEOUT,
                || {
                    permits_stop(
                        &state.current_peers(),
                        &actor_peer,
                        &node_id,
                        &lead_id,
                        &target_id,
                    )
                },
            )
        })
        .await
        .map_err(|_| Status::unavailable("executor receipt unavailable"))?
        .map_err(|_| Status::unavailable("executor receipt unavailable"))?;
        if !permitted(&self.0.current_peers()) {
            return Err(Status::unavailable(
                "authority changed after executor submission",
            ));
        }
        let reply = match serde_json::from_value::<sc::SessionControlReply>(reply) {
            Ok(sc::SessionControlReply::Ok { result }) => command_result_from_client(result),
            _ => return Err(Status::unavailable("executor receipt unavailable")),
        };
        let projected = match reply.result.as_ref() {
            Some(command_result::Result::Prepared(prepared)) => prepared.command.as_ref(),
            Some(command_result::Result::Receipt(receipt)) => receipt.command.as_ref(),
            _ => None,
        };
        if projected.is_some_and(|command| {
            parse_command(command).is_none_or(|(id, target)| id != operation || target != &exact)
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
            if let Some(result) = crate::session_reads::unsupported_compaction(request.get_ref()) {
                return Ok(Response::new(result));
            }
            return Ok(Response::new(failure(CommandFailure::Invalid)));
        };
        self.call(
            &request,
            Some(target),
            sc::SessionControlOp::Prepare(match wire_command_to_sc(request.get_ref())? {
                Ok(cmd) => cmd,
                Err(error) => return Ok(Response::new(error)),
            }),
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
            if let Some(result) = crate::session_reads::unsupported_compaction(command) {
                return Ok(Response::new(result));
            }
            return Ok(Response::new(failure(CommandFailure::Invalid)));
        };
        let approval = request.get_ref();
        self.call(
            &request,
            Some(target),
            sc::SessionControlOp::Commit(sc::Approval {
                command: match wire_command_to_sc(command)? {
                    Ok(cmd) => cmd,
                    Err(error) => return Ok(Response::new(error)),
                },
                intent: approval.intent.clone(),
                expires_unix_ms: approval.expires_unix_ms,
            }),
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
            sc::SessionControlOp::Lookup {
                operation_id: request.get_ref().operation_id.clone(),
            },
        )
        .await
    }
}
