use super::{messaging, FedState, PeerConfig};
use crate::{
    discovery::dial::connect_grpc,
    error::AppError,
    session_launches::{self, TeamsBinding},
    session_reads::wire::{self, LaunchFailure},
    storage::now_epoch_secs,
    team_brief::{self, Endpoint, RemoteBinding},
    teams::{rpc::teams_server::Teams, v1},
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{sync::Arc, time::Duration};
use tonic::{Request, Response, Status};
use v1::{handback_result, launch_result, HandbackFailure};

pub(super) struct DirectTeams(Arc<FedState>);

fn launch_failure(failure: LaunchFailure) -> v1::LaunchResult {
    v1::LaunchResult {
        result: Some(launch_result::Result::Failure(failure.into())),
    }
}

fn handback_failure(failure: HandbackFailure) -> v1::HandbackResult {
    v1::HandbackResult {
        result: Some(handback_result::Result::Failure(failure.into())),
    }
}

fn handback_completion(completion: v1::Handback) -> v1::HandbackResult {
    v1::HandbackResult {
        result: Some(handback_result::Result::Completion(completion)),
    }
}

type Client = crate::teams::rpc::teams_client::TeamsClient<tonic::transport::Channel>;

async fn client(state: &FedState, node: &str) -> Result<(Client, super::CurrentLeaf), Status> {
    let (channel, authority) = channel(state, node).await?;
    Ok((
        Client::new(channel).max_decoding_message_size(crate::teams::MAX_TEXT_BYTES + 8192),
        authority,
    ))
}

pub(super) async fn channel(
    state: &FedState,
    node: &str,
) -> Result<(tonic::transport::Channel, super::CurrentLeaf), Status> {
    let direct = connect_grpc(state, node)
        .await
        .map_err(|_| Status::unavailable("direct gRPC peer unavailable"))?;
    let stream = Arc::new(std::sync::Mutex::new(Some(direct.stream)));
    let channel = tonic::transport::Endpoint::from_static("http://teams.invalid")
        .timeout(Duration::from_secs(5))
        .connect_with_connector(tower::service_fn(move |_| {
            let stream = stream.clone();
            async move {
                stream
                    .lock()
                    .ok()
                    .and_then(|mut stream| stream.take())
                    .map(hyper_util::rt::TokioIo::new)
                    .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotConnected))
            }
        }))
        .await
        .map_err(|_| Status::unavailable("direct gRPC peer unavailable"))?;
    Ok((channel, direct.authority))
}

pub(crate) async fn publish(state: &FedState, node: &str, completion: v1::Handback) {
    let Ok((mut client, authority)) = client(state, node).await else {
        return;
    };
    let permitted = state.db.lock().ok().is_some_and(|db| {
        let policy = state.current_peers();
        let Some(peer) = policy.get(node) else {
            return false;
        };
        matches!(team_brief::remote_completion(
            &db, &completion.lookup(), node, &state.node_name, now_epoch_secs(),
            |template, lead| permits_launch(peer, template) && permits_agent(peer, node, lead)
        ), Ok(Ok(stored)) if stored == completion)
    });
    if permitted && authority.check().is_ok() {
        let _ = client.publish_handback(completion).await;
    }
}

fn permits_result(peer: &PeerConfig, parent: &Endpoint) -> bool {
    peer.allow.iter().any(|right| right == "reply")
        && peer
            .targets
            .as_ref()
            .is_none_or(|targets| targets.contains(&parent.session))
}

pub(crate) fn can_receive(state: &FedState, destination: &str, parent: &Endpoint) -> bool {
    state
        .current_peers()
        .get(destination)
        .is_some_and(|peer| permits_result(peer, parent))
}

pub(crate) async fn launch(
    state: &FedState,
    target: &str,
    parent: Endpoint,
    operation: &str,
    intent: Option<(String, String)>,
) -> Result<Value, AppError> {
    let unsupported = || json!({"status":"refused","code":"cross_host_teams_unsupported"});
    let peers = state.current_peers();
    let target_node = match peers.resolve_local_alias(target) {
        crate::fed::LocalAliasResolution::DeviceId(id_str) => id_str,
        crate::fed::LocalAliasResolution::Refused(_) => return Ok(unsupported()),
        crate::fed::LocalAliasResolution::NotLocalAlias => match peers.canonical_name(target) {
            Some(name) => name.to_owned(),
            None => return Ok(unsupported()),
        },
    };
    if !can_receive(state, &target_node, &parent) {
        return Err(AppError::Denied("Teams return path unavailable".into()));
    }
    let address = format!("{}@{}", parent.session, state.node_name);
    let operation = team_brief::scoped_request(&address, operation);
    let id = team_brief::message_id(&team_brief::remote_request(&state.node_name, &operation));
    let route = RemoteBinding {
        origin: state.node_name.clone(),
        destination: target_node.clone(),
        operation: operation.clone(),
    };
    let digest = if let Some((_, text)) = &intent {
        Sha256::digest(text).to_vec()
    } else {
        let db = state
            .db
            .lock()
            .map_err(|_| AppError::Unavailable("brief store unavailable".into()))?;
        team_brief::remote_launch_digest(&db, &id, &parent, &route, now_epoch_secs())?
    };
    let lookup = v1::LaunchLookup {
        key: Some(wire::OperationKey {
            operation_id: operation.clone(),
        }),
        brief: Some(v1::BriefRef {
            authority_node: state.node_name.clone(),
            message_id: id.clone(),
            body_digest: digest,
        }),
        lead: Some(v1::LeadRef {
            session: Some(wire::SessionRef {
                node: state.node_name.clone(),
                session_id: parent.session.clone(),
            }),
            registration_binding: Sha256::digest(&parent.registration).to_vec(),
        }),
    };
    let (mut client, authority) = match client(state, &target_node).await {
        Ok(client) => client,
        Err(_) if intent.is_none() => {
            return Ok(
                json!({"status":"effect_unknown","request_id":operation,"initial_message_id":id}),
            )
        }
        Err(_) => return Ok(unsupported()),
    };
    if intent.is_some() {
        authority.check()?;
        let described = client.describe(v1::DescribeRequest {}).await;
        authority.check()?;
        if !described.is_ok_and(|reply| reply.into_inner().supports_cross_host_teams()) {
            return Ok(unsupported());
        }
    }
    if !refresh_lead(state, &parent).await {
        return Err(AppError::Denied("lead registration changed".into()));
    }
    let submission = {
        let now = now_epoch_secs();
        let mut db = state
            .db
            .lock()
            .map_err(|_| AppError::Unavailable("brief store unavailable".into()))?;
        if !current_lead(state, &db, &parent) || !can_receive(state, &target_node, &parent) {
            return Err(AppError::Denied(
                "lead registration or scope changed".into(),
            ));
        }
        if let Some((template, text)) = intent {
            let request = v1::LaunchRequest {
                key: lookup.key.clone(),
                node: target_node.clone(),
                template_id: template.clone(),
                brief: lookup.brief.clone(),
                lead: lookup.lead.clone(),
                text,
            };
            request
                .validate()
                .map_err(|_| AppError::BadRequest("invalid Teams launch".into()))?;
            let seen = team_brief::remote_binding(&db, &id, now)?.is_some();
            team_brief::reserve_remote(
                &mut db,
                parent.clone(),
                template,
                route,
                &request.text,
                now,
                state.reply_ttl.as_secs().min(i64::MAX as u64) as i64,
            )?;
            (!seen).then_some(request)
        } else {
            None
        }
    };
    let unknown = || {
        json!({
            "status":"effect_unknown",
            "code":"executor_reply_unconfirmed",
            "request_id":operation,
            "initial_message_id":id,
        })
    };
    authority.check()?;
    let replay = submission.is_none();
    let result = match submission {
        Some(request) => client.launch(request).await,
        None => client.lookup_launch(lookup.clone()).await,
    };
    if !refresh_lead(state, &parent).await
        || authority.check().is_err()
        || !can_receive(state, &target_node, &parent)
    {
        return Ok(unknown());
    }
    let Ok(result) = result else {
        return Ok(unknown());
    };
    let receipt = match result.into_inner().result {
        Some(launch_result::Result::Receipt(receipt)) => receipt,
        Some(launch_result::Result::Failure(code))
            if !replay || code != i32::from(LaunchFailure::NotFound) =>
        {
            return Ok(json!({
                "status":"refused",
                "code":LaunchFailure::try_from(code)
                    .unwrap_or(LaunchFailure::Invalid).as_str_name()
                    .trim_start_matches("LAUNCH_FAILURE_").to_ascii_lowercase(),
            }));
        }
        _ => return Ok(unknown()),
    };
    let Some(launch) = receipt.launch else {
        return Ok(unknown());
    };
    if launch.key != lookup.key || launch.node != target_node || receipt.brief != lookup.brief {
        return Ok(unknown());
    }
    if launch.state() == wire::LaunchState::Refused {
        return Ok(json!({"status":"refused","code":"executor_refused","request_id":operation}));
    }
    if launch.state() != wire::LaunchState::Admitted {
        return Ok(unknown());
    }
    let Some(execution) = launch.execution else {
        return Ok(unknown());
    };
    let selected = v1::HandbackLookup {
        launch_key: lookup.key,
        brief: lookup.brief,
        execution: Some(execution.clone()),
    };
    {
        let mut db = state
            .db
            .lock()
            .map_err(|_| AppError::Unavailable("brief store unavailable".into()))?;
        if !current_lead(state, &db, &parent) {
            return Err(AppError::Denied("lead registration changed".into()));
        }
        if team_brief::record_remote_execution(
            &mut db,
            &state.node_name,
            &target_node,
            &parent,
            &selected,
            now_epoch_secs(),
        )?
        .is_err()
        {
            return Ok(unknown());
        }
    }
    Ok(json!({
        "status":"ok", "disposition":"admitted", "request_id":operation, "initial_message_id":id,
        "execution":{
            "executor": target_node,
            "session_id": execution.session.map(|session| session.session_id),
            "generation": execution.generation,
        },
    }))
}

pub(crate) async fn read(
    state: &FedState,
    node: &str,
    parent: &Endpoint,
    session_id: String,
    generation: u64,
    result: bool,
) -> Result<Value, AppError> {
    let not_found = || AppError::NotFound("Teams execution not found".into());
    let policy = state.current_peers();
    let destination = policy
        .canonical_name(node)
        .ok_or_else(not_found)?
        .to_owned();
    if !can_receive(state, &destination, parent) {
        return Err(not_found());
    }
    let exact = wire::ExecutionRef {
        session: Some(wire::SessionRef {
            node: destination.clone(),
            session_id: session_id.clone(),
        }),
        generation,
        turn_id: None,
    };
    let execution = json!({
        "executor": destination, "session_id": session_id, "generation": generation,
    });
    let (selection, mut records) = {
        let now = now_epoch_secs();
        let db = state
            .db
            .lock()
            .map_err(|_| AppError::Unavailable("brief store unavailable".into()))?;
        if !current_lead(state, &db, parent) {
            return Err(not_found());
        }
        let selection = team_brief::remote_selection(&db, parent, &state.node_name, exact, now)?
            .ok_or_else(not_found)?;
        let id = &selection.brief.as_ref().ok_or_else(not_found)?.message_id;
        let records = team_brief::replies(&db, id, parent, 0, now)?;
        (selection, records)
    };
    let id = &selection.brief.as_ref().ok_or_else(not_found)?.message_id;
    if !result {
        let mut observed = crate::agent::remote_execution_status(
            state,
            destination.clone(),
            session_id,
            generation,
        )
        .await?;
        if !refresh_lead(state, parent).await {
            return Err(not_found());
        }
        let db = state
            .db
            .lock()
            .map_err(|_| AppError::Unavailable("brief store unavailable".into()))?;
        if !current_lead(state, &db, parent) || !can_receive(state, &destination, parent) {
            return Err(not_found());
        }
        if observed["status"] == "ok" {
            observed["initial_message_id"] = json!(id);
        }
        return Ok(observed);
    }
    if records.is_empty() {
        let (mut client, authority) = client(state, &destination)
            .await
            .map_err(|_| AppError::Unavailable("handback recovery unavailable".into()))?;
        authority.check()?;
        let reply = client
            .lookup_handback(selection.clone())
            .await
            .map_err(|_| AppError::Unavailable("handback recovery unavailable".into()))?;
        authority.check()?;
        match reply.into_inner().result {
            Some(handback_result::Result::Completion(completion))
                if completion.lookup() == selection =>
            {
                let policy = state.current_peers();
                let peer = policy.get(&destination).ok_or_else(not_found)?;
                DirectTeams::join(state, &destination, peer, &completion, None)
                    .await
                    .map_err(|_| AppError::Unavailable("handback persistence unavailable".into()))?
                    .map_err(|_| not_found())?;
                let db = state
                    .db
                    .lock()
                    .map_err(|_| AppError::Unavailable("brief store unavailable".into()))?;
                if !current_lead(state, &db, parent) || !can_receive(state, &destination, parent) {
                    return Err(not_found());
                }
                records = team_brief::replies(&db, id, parent, 0, now_epoch_secs())?;
            }
            Some(handback_result::Result::Failure(code))
                if code == i32::from(HandbackFailure::NotFound) => {}
            _ => return Err(AppError::Unavailable("handback recovery refused".into())),
        }
    }
    Ok(json!({
        "status":"ok", "execution":execution, "initial_message_id":id, "replies":records,
    }))
}

pub(crate) async fn stop(
    state: &FedState,
    node: &str,
    parent: &Endpoint,
    session_id: String,
    generation: u64,
    request_key: &str,
) -> Result<Value, AppError> {
    let not_found = || AppError::NotFound("Teams execution not found".into());
    let policy = state.current_peers();
    let destination = policy
        .canonical_name(node)
        .ok_or_else(not_found)?
        .to_owned();
    let exact = wire::ExecutionRef {
        session: Some(wire::SessionRef {
            node: destination,
            session_id,
        }),
        generation,
        turn_id: None,
    };
    let selection = {
        let db = state
            .db
            .lock()
            .map_err(|_| AppError::Unavailable("brief store unavailable".into()))?;
        if !current_lead(state, &db, parent) {
            return Err(not_found());
        }
        team_brief::remote_selection(
            &db,
            parent,
            &state.node_name,
            exact.clone(),
            now_epoch_secs(),
        )?
        .ok_or_else(not_found)?
    };
    let brief = &selection.brief.as_ref().ok_or_else(not_found)?.message_id;
    let operation = team_brief::scoped_request(&format!("stop:{brief}"), request_key);
    let key = wire::OperationKey {
        operation_id: operation.clone(),
    };
    let command = wire::Command {
        key: Some(key.clone()),
        action: Some(wire::command::Action::Stop(exact)),
    };
    let unknown = || json!({"status":"effect_unknown","request_id":operation});
    let (channel, authority) = channel(state, node)
        .await
        .map_err(|_| AppError::Unavailable("executor unavailable".into()))?;
    let mut client = crate::teams::control_rpc::controls_client::ControlsClient::new(channel);
    let metadata = tonic::metadata::MetadataValue::try_from(brief.as_str())
        .map_err(|_| AppError::BadRequest("invalid initial brief ID".into()))?;
    use wire::command_result::Result as Output;
    let check = || {
        let db = state
            .db
            .lock()
            .map_err(|_| AppError::Unavailable("brief store unavailable".into()))?;
        if !current_lead(state, &db, parent) || !can_receive(state, node, parent) {
            return Err(not_found());
        }
        team_brief::stop_submitted(&db, brief, &operation)
    };
    authority.check()?;
    let mut commit = None;
    if !refresh_lead(state, parent).await {
        return Err(not_found());
    }
    if !check()? {
        let mut request = Request::new(command.clone());
        request
            .metadata_mut()
            .insert(super::teams_control::BRIEF_HEADER, metadata.clone());
        let prepared = client
            .prepare(request)
            .await
            .map_err(|_| AppError::Unavailable("stop preparation unavailable".into()))?
            .into_inner();
        authority.check()?;
        if !refresh_lead(state, parent).await {
            return Err(not_found());
        }
        match prepared.result {
            Some(Output::Prepared(approval)) if approval.command.as_ref() == Some(&command) => {
                let db = state
                    .db
                    .lock()
                    .map_err(|_| AppError::Unavailable("brief store unavailable".into()))?;
                if !current_lead(state, &db, parent) || !can_receive(state, node, parent) {
                    return Err(not_found());
                }
                if team_brief::reserve_stop_commit(&db, brief, &operation)? {
                    commit = Some(approval);
                } else if !team_brief::stop_submitted(&db, brief, &operation)? {
                    return Err(AppError::ServiceUnavailable(
                        "stop receipt capacity reached".into(),
                    ));
                }
            }
            Some(Output::Failure(code)) => {
                return Ok(json!({
                    "status":"refused", "request_id":operation,
                    "code":wire::CommandFailure::try_from(code).unwrap_or(wire::CommandFailure::Invalid)
                        .as_str_name().trim_start_matches("COMMAND_FAILURE_").to_ascii_lowercase(),
                }))
            }
            _ => return Ok(unknown()),
        }
    }
    let lookup = commit.is_none();
    let response = if let Some(approval) = commit {
        let mut request = Request::new(approval);
        request
            .metadata_mut()
            .insert(super::teams_control::BRIEF_HEADER, metadata);
        client.commit(request).await
    } else {
        let mut request = Request::new(key);
        request
            .metadata_mut()
            .insert(super::teams_control::BRIEF_HEADER, metadata);
        client.lookup(request).await
    };
    let Ok(response) = response else {
        return Ok(unknown());
    };
    if !refresh_lead(state, parent).await
        || authority.check().is_err()
        || !matches!(check(), Ok(true))
    {
        return Ok(unknown());
    }
    let reply = response.into_inner();
    Ok(match reply.result {
        Some(Output::Receipt(receipt)) if receipt.command.as_ref() == Some(&command) => {
            json!({
                "status":"ok", "request_id":operation,
                "effect":receipt.effect().as_str_name()
                    .trim_start_matches("EFFECT_").to_ascii_lowercase(),
            })
        }
        Some(Output::Failure(_)) if lookup => unknown(),
        Some(Output::Failure(code)) => json!({
            "status":"refused", "request_id":operation,
            "code":wire::CommandFailure::try_from(code).unwrap_or(wire::CommandFailure::Invalid)
                .as_str_name().trim_start_matches("COMMAND_FAILURE_").to_ascii_lowercase(),
        }),
        _ => unknown(),
    })
}

fn launch_receipt(source: wire::LaunchResult, brief: &v1::BriefRef) -> v1::LaunchResult {
    use wire::launch_result::Result as Source;
    match source.result {
        Some(Source::Receipt(launch)) => v1::LaunchResult {
            result: Some(launch_result::Result::Receipt(v1::LaunchReceipt {
                launch: Some(launch),
                brief: Some(brief.clone()),
            })),
        },
        Some(Source::Failure(code)) => v1::LaunchResult {
            result: Some(launch_result::Result::Failure(code)),
        },
        None => launch_failure(LaunchFailure::Invalid),
    }
}

impl DirectTeams {
    pub(super) fn new(state: Arc<FedState>) -> Self {
        Self(state)
    }

    fn peer<T>(
        &self,
        request: &Request<T>,
    ) -> Result<(String, PeerConfig, Arc<super::AuthenticatedPeer>), Status> {
        let peer = messaging::peer(&self.0, request)?;
        let policies = self.0.current_peers();
        let config = policies
            .get_authenticated_peer_config(&peer)
            .map_err(|_| Status::permission_denied("peer not admitted"))?;
        let canonical = policies
            .canonical_name(&peer.name)
            .ok_or_else(|| Status::permission_denied("peer has no canonical identity"))?;
        if !self.0.rate_limiter.check_control(canonical) {
            return Err(Status::resource_exhausted("Teams peer control budget"));
        }
        Ok((canonical.to_owned(), config, peer))
    }

    fn lead_address(origin: &str, lead: &v1::LeadRef) -> Result<String, LaunchFailure> {
        let session = lead.session.as_ref().ok_or(LaunchFailure::Invalid)?;
        if session.node != origin || !crate::claim::is_instance_ref(&session.session_id) {
            return Err(LaunchFailure::Denied);
        }
        Ok(format!("{}@{origin}", session.session_id))
    }

    fn reserve_launch(
        &self,
        origin: &str,
        req: &v1::LaunchRequest,
    ) -> Result<String, LaunchFailure> {
        let lead = req.lead.as_ref().ok_or(LaunchFailure::Invalid)?;
        let key = req.key.as_ref().ok_or(LaunchFailure::Invalid)?;
        let brief = req.brief.as_ref().ok_or(LaunchFailure::Invalid)?;
        let address = Self::lead_address(origin, lead)?;
        if brief.authority_node != origin
            || req.node != self.0.node_name
            || req.node == origin
            || brief.message_id
                != team_brief::message_id(&team_brief::remote_request(origin, &key.operation_id))
        {
            return Err(LaunchFailure::Denied);
        }
        let parent = Endpoint {
            session: lead.session.as_ref().unwrap().session_id.clone(),
            harness: "remote".into(),
            registration: hex::encode(&lead.registration_binding),
        };
        let mut db = self.0.db.lock().map_err(|_| LaunchFailure::Invalid)?;
        team_brief::reserve_remote(
            &mut db,
            parent,
            req.template_id.clone(),
            RemoteBinding {
                origin: origin.into(),
                destination: req.node.clone(),
                operation: key.operation_id.clone(),
            },
            &req.text,
            now_epoch_secs(),
            self.0.reply_ttl.as_secs().min(i64::MAX as u64) as i64,
        )
        .map_err(|error| match error {
            crate::error::AppError::Conflict(_) => LaunchFailure::Conflict,
            crate::error::AppError::NotRecipient(_) => LaunchFailure::Denied,
            _ => LaunchFailure::Invalid,
        })?;
        Ok(address)
    }

    async fn join(
        state: &FedState,
        destination: &str,
        peer: &PeerConfig,
        completion: &v1::Handback,
        receipt: Option<&v1::HandbackLookup>,
    ) -> Result<Result<(), HandbackFailure>, Status> {
        let id = &completion.brief.as_ref().unwrap().message_id;
        let now = now_epoch_secs();
        let unavailable = |_| Status::unavailable("brief store unavailable");
        let binding = {
            let db = state
                .db
                .lock()
                .map_err(|_| Status::unavailable("brief store unavailable"))?;
            team_brief::remote_binding(&db, id, now).map_err(unavailable)?
        };
        let Some((parent, route)) = binding else {
            return Ok(Err(HandbackFailure::Denied));
        };
        if route.origin != state.node_name
            || route.destination != destination
            || !refresh_lead(state, &parent).await
        {
            return Ok(Err(HandbackFailure::Denied));
        }
        let now = now_epoch_secs();
        let mut db = state
            .db
            .lock()
            .map_err(|_| Status::unavailable("brief store unavailable"))?;
        if !permits_result(peer, &parent) || !can_receive(state, destination, &parent) {
            return Ok(Err(HandbackFailure::Denied));
        }
        if !current_lead(state, &db, &parent) {
            return Ok(Err(HandbackFailure::Denied));
        }
        if let Some(receipt) = receipt {
            if let Err(failure) = team_brief::record_remote_execution(
                &mut db,
                &state.node_name,
                destination,
                &parent,
                receipt,
                now,
            )
            .map_err(unavailable)?
            {
                return Ok(Err(failure));
            }
        }
        let joined = team_brief::join_remote_completion(
            &mut db,
            &state.node_name,
            destination,
            &parent,
            completion,
            now,
        )
        .map_err(unavailable)?;
        drop(db);
        Ok(joined.map(|fresh| {
            if fresh {
                let _ = state.notify_tx.send(id.clone());
            }
        }))
    }

    async fn reconcile(
        &self,
        destination: &str,
        completion: &v1::Handback,
    ) -> Result<Option<v1::HandbackLookup>, Status> {
        let id = &completion.brief.as_ref().unwrap().message_id;
        let binding = {
            let db = self
                .0
                .db
                .lock()
                .map_err(|_| Status::unavailable("brief store unavailable"))?;
            team_brief::remote_binding(&db, id, now_epoch_secs())
                .map_err(|_| Status::unavailable("brief store unavailable"))?
        };
        let Some((parent, binding)) = binding else {
            return Ok(None);
        };
        if binding.origin != self.0.node_name || binding.destination != destination {
            return Ok(None);
        }
        let lookup = v1::LaunchLookup {
            key: completion.launch_key.clone(),
            brief: completion.brief.clone(),
            lead: Some(v1::LeadRef {
                session: Some(wire::SessionRef {
                    node: binding.origin,
                    session_id: parent.session,
                }),
                registration_binding: Sha256::digest(parent.registration).to_vec(),
            }),
        };
        let (mut client, authority) = client(&self.0, destination).await?;
        authority
            .check()
            .map_err(|_| Status::permission_denied("destination withdrawn"))?;
        let reply = client.lookup_launch(lookup).await?.into_inner();
        authority
            .check()
            .map_err(|_| Status::permission_denied("destination withdrawn"))?;
        let Some(launch_result::Result::Receipt(receipt)) = reply.result else {
            return Ok(None);
        };
        let Some(launch) = receipt.launch else {
            return Ok(None);
        };
        if launch.state() != wire::LaunchState::Admitted
            || launch.node != destination
            || launch.key != completion.launch_key
            || receipt.brief != completion.brief
        {
            return Ok(None);
        }
        Ok(Some(v1::HandbackLookup {
            launch_key: launch.key,
            brief: receipt.brief,
            execution: launch.execution,
        }))
    }
}

fn permits_launch(config: &PeerConfig, template: &str) -> bool {
    crate::executor_forward::permitted_scope(config, "execute", Some(template)).is_ok()
}

fn permits_lead(peer: &PeerConfig, lead: &v1::LeadRef) -> bool {
    let Some(session) = lead.session.as_ref() else {
        return false;
    };
    permits_agent(peer, &session.node, &session.session_id)
}

pub(super) fn permits_agent(peer: &PeerConfig, node: &str, instance: &str) -> bool {
    peer.principals.is_empty()
        || super::principal_allowed(
            &crate::storage::Origin {
                id: Some(instance.to_owned()),
                service: None,
                label: None,
                node: node.to_owned(),
            },
            &peer.principals,
        )
}

// A live process can switch sessions or release its writer lease during an RPC.
async fn refresh_lead(state: &FedState, parent: &Endpoint) -> bool {
    match parent.harness.as_str() {
        "claude" => crate::claim::sync_claims(
            &state.db,
            &state.agy_config.proc_root,
            &state.sessions_dirs,
            &state.node_name,
        )
        .await
        .is_ok_and(|pairs| {
            pairs.iter().any(|(claim, _)| {
                claim.address() == parent.session && claim.reg() == parent.registration
            })
        }),
        "codex" => {
            let db = state.db.clone();
            let id = parent.session.clone();
            tokio::task::spawn_blocking(move || crate::codex::resolve_codex_root(&db, &id))
                .await
                .is_ok_and(|root| {
                    root.is_some_and(|root| {
                        parent.registration == format!("codex:{}", root.generation)
                    })
                })
        }
        "agy" | "pi" => true,
        _ => false,
    }
}

fn current_lead(state: &FedState, db: &rusqlite::Connection, parent: &Endpoint) -> bool {
    let root = &state.agy_config.proc_root;
    let live = |pid, start: &str| {
        crate::process::starttime(root, pid).is_ok_and(|observed| observed == start)
    };
    match parent.harness.as_str() {
        "claude" => {
            let base = parent.session.split('~').next().unwrap_or_default();
            crate::claim::get_active_claims_for_id(db, base).is_ok_and(|claims| {
                claims.iter().any(|claim| {
                    claim.address() == parent.session
                        && claim.reg() == parent.registration
                        && crate::process::starttime(root, claim.pid).is_ok_and(|start| {
                            crate::process::claude_start_token_matches(
                                root,
                                &start,
                                &claim.proc_start,
                            )
                        })
                        && matches!(crate::claim::is_claim_uncertain(db, claim), Ok(false))
                })
            })
        }
        "codex" => db
            .query_row(
                "SELECT generation,owner_pid,owner_starttime FROM codex_roots
                 WHERE root_id=?1 AND active=1 AND revoked=0",
                [&parent.session],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, u32>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .is_ok_and(|(generation, pid, start)| {
                generation > 0
                    && parent.registration == format!("codex:{generation}")
                    && live(pid, &start)
            }),
        "agy" => state.agy_store.read().is_ok_and(|store| {
            store.get(&parent.session).is_some_and(|entry| {
                entry.reg == parent.registration && live(entry.pid, &entry.starttime)
            })
        }),
        "pi" => state.pi_store.read().is_ok_and(|store| {
            store.get(&parent.session).is_some_and(|entry| {
                entry.reg == parent.registration && live(entry.pid, &entry.starttime)
            })
        }),
        _ => false,
    }
}

#[tonic::async_trait]
impl Teams for DirectTeams {
    async fn describe(
        &self,
        request: Request<v1::DescribeRequest>,
    ) -> Result<Response<v1::Capabilities>, Status> {
        let (origin, peer, _) = self.peer(&request)?;
        let configured = session_launches::for_db(&self.0.db).is_some();
        Ok(Response::new(v1::Capabilities {
            replyable_launch: configured && peer.allow.iter().any(|right| right == "execute"),
            durable_handback: self.0.current_peers().grpc_address(&origin).is_some(),
            exact_stop: super::teams_control::available(&self.0).await,
        }))
    }

    async fn launch(
        &self,
        request: Request<v1::LaunchRequest>,
    ) -> Result<Response<v1::LaunchResult>, Status> {
        let (origin, peer, attested) = self.peer(&request)?;
        let req = request.into_inner();
        if let Err(failure) = req.validate() {
            return Ok(Response::new(launch_failure(failure)));
        }
        if !permits_launch(&peer, &req.template_id)
            || !req
                .lead
                .as_ref()
                .is_some_and(|lead| permits_lead(&peer, lead))
        {
            return Ok(Response::new(launch_failure(LaunchFailure::Denied)));
        }
        if self.0.current_peers().grpc_address(&origin).is_none()
            || !super::teams_control::available(&self.0).await
        {
            return Ok(Response::new(launch_failure(LaunchFailure::Unsupported)));
        }
        let Some(config) = session_launches::for_db(&self.0.db) else {
            return Ok(Response::new(launch_failure(LaunchFailure::Unsupported)));
        };
        let lead = match self.reserve_launch(&origin, &req) {
            Ok(lead) => lead,
            Err(failure) => return Ok(Response::new(launch_failure(failure))),
        };
        let state = self.0.clone();
        let result = tokio::task::spawn_blocking(move || {
            let brief = req.brief.unwrap();
            let lead_ref = req.lead.unwrap();
            let launch = wire::LaunchRequest {
                key: req.key,
                node: req.node,
                template_id: req.template_id,
                brief: Some(req.text),
                lead_address: Some(lead.clone()),
            };
            launch_receipt(
                session_launches::create_with_binding(
                    &state.db,
                    &state.node_name,
                    &format!("agent:{lead}"),
                    Some(&config.lifecycle_socket),
                    true,
                    &launch,
                    Some(TeamsBinding {
                        peer: &origin,
                        brief: &brief.message_id,
                        recheck: &|| {
                            let policy = state.current_peers();
                            policy.grpc_address(&origin).is_some()
                                && policy.get_authenticated_peer_config(&attested).is_ok_and(
                                    |peer| {
                                        permits_launch(&peer, &launch.template_id)
                                            && permits_lead(&peer, &lead_ref)
                                    },
                                )
                        },
                    }),
                ),
                &brief,
            )
        })
        .await
        .map_err(|_| Status::unavailable("executor receipt unavailable"))?;
        Ok(Response::new(result))
    }

    async fn lookup_launch(
        &self,
        request: Request<v1::LaunchLookup>,
    ) -> Result<Response<v1::LaunchResult>, Status> {
        let (origin, peer, attested) = self.peer(&request)?;
        let req = request.get_ref();
        if let Err(failure) = req.validate() {
            return Ok(Response::new(launch_failure(failure)));
        }
        let brief = req.brief.as_ref().unwrap();
        let key = req.key.as_ref().unwrap();
        let lead = req.lead.as_ref().unwrap();
        let Ok(address) = Self::lead_address(&origin, lead) else {
            return Ok(Response::new(launch_failure(LaunchFailure::Denied)));
        };
        if brief.authority_node != origin
            || brief.message_id
                != team_brief::message_id(&team_brief::remote_request(&origin, &key.operation_id))
        {
            return Ok(Response::new(launch_failure(LaunchFailure::Denied)));
        }
        let team = {
            let db = self
                .0
                .db
                .lock()
                .map_err(|_| Status::unavailable("brief store unavailable"))?;
            team_brief::remote_launch_team(&db, req, &origin, &self.0.node_name, now_epoch_secs())
                .map_err(|_| Status::unavailable("brief store unavailable"))?
        };
        let Some(team) =
            team.filter(|team| permits_launch(&peer, team) && permits_lead(&peer, lead))
        else {
            return Ok(Response::new(launch_failure(LaunchFailure::NotFound)));
        };
        let state = self.0.clone();
        let saved = (brief.clone(), lead.clone(), key.clone());
        let result = tokio::task::spawn_blocking(move || {
            let (brief, lead, key) = saved;
            session_launches::recover_teams_launch(
                &state.db,
                &format!("agent:{address}"),
                &key,
                TeamsBinding {
                    peer: &origin,
                    brief: &brief.message_id,
                    recheck: &|| {
                        state
                            .current_peers()
                            .get_authenticated_peer_config(&attested)
                            .is_ok_and(|peer| {
                                permits_launch(&peer, &team) && permits_lead(&peer, &lead)
                            })
                    },
                },
            )
        })
        .await
        .map_err(|_| Status::unavailable("executor receipt unavailable"))?;
        let (_, peer, _) = self.peer(&request)?;
        if let Some(wire::launch_result::Result::Receipt(receipt)) = &result.result {
            if !permits_launch(&peer, &receipt.template_id) || !permits_lead(&peer, lead) {
                return Ok(Response::new(launch_failure(LaunchFailure::NotFound)));
            }
        }
        Ok(Response::new(launch_receipt(result, brief)))
    }

    async fn publish_handback(
        &self,
        request: Request<v1::Handback>,
    ) -> Result<Response<v1::HandbackResult>, Status> {
        let (destination, peer, _) = self.peer(&request)?;
        let result = request.get_ref();
        if let Err(failure) = result.validate() {
            return Ok(Response::new(handback_failure(failure)));
        }
        let mut join = Self::join(&self.0, &destination, &peer, result, None).await?;
        if join == Err(HandbackFailure::Stale) {
            if let Some(receipt) = self.reconcile(&destination, result).await? {
                let (current, policy, _) = self.peer(&request)?;
                if current != destination {
                    return Ok(Response::new(handback_failure(HandbackFailure::Denied)));
                }
                join = Self::join(&self.0, &destination, &policy, result, Some(&receipt)).await?;
            }
        }
        match join {
            Ok(()) => Ok(Response::new(handback_completion(request.into_inner()))),
            Err(failure) => Ok(Response::new(handback_failure(failure))),
        }
    }

    async fn lookup_handback(
        &self,
        request: Request<v1::HandbackLookup>,
    ) -> Result<Response<v1::HandbackResult>, Status> {
        let (origin, peer, _) = self.peer(&request)?;
        let req = request.into_inner();
        if !peer.allow.iter().any(|right| right == "execute") {
            return Ok(Response::new(handback_failure(HandbackFailure::Denied)));
        }
        let db = self
            .0
            .db
            .lock()
            .map_err(|_| Status::unavailable("brief store unavailable"))?;
        let result = team_brief::remote_completion(
            &db,
            &req,
            &origin,
            &self.0.node_name,
            now_epoch_secs(),
            |template, lead| permits_launch(&peer, template) && permits_agent(&peer, &origin, lead),
        )
        .map_err(|_| Status::unavailable("brief store unavailable"))?;
        Ok(Response::new(match result {
            Ok(completion) => handback_completion(completion),
            Err(failure) => handback_failure(failure),
        }))
    }
}
