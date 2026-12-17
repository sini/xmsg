use std::{io, sync::Arc};

use http_body_util::{BodyExt, Limited};
use hyper::{body::Incoming, Method, Request, StatusCode};

use super::admission::{self, Refusal, Route};
use super::authority::Class;
use super::command_wire::{self, Carrier, CommandRequest, StoredCommandRequest};
use super::stream::Fence;
use super::{transport, Issuer, WebResponse};

const PREPARE: &str = "/v1/mission-control/commands/prepare";
const COMMIT: &str = "/v1/mission-control/commands/commit";
const RECEIPTS: &str = "/v1/receipts/";

pub(super) struct ReceiptFence {
    issuer: Arc<Issuer>,
    record_id: String,
    request: Option<StoredCommandRequest>,
    #[cfg(feature = "mc-contracts")]
    held_scope: Option<super::authority::Target>,
}

impl ReceiptFence {
    pub(super) fn handoff<T>(&self, write: impl FnOnce() -> T) -> io::Result<T> {
        fn denied() -> io::Error {
            io::Error::new(io::ErrorKind::PermissionDenied, "command receipt fenced")
        }

        let state = self.issuer.authority.locked().map_err(|_| denied())?;
        #[cfg(feature = "mc-contracts")]
        if let Some(target) = &self.held_scope {
            state
                .command_decline_record(&self.record_id, target)
                .map_err(|_| denied())?;
        }
        if let Some(request) = &self.request {
            self.issuer
                .command_entitled_stored(&state, &self.record_id, request)
                .map_err(|_| denied())?;
        } else {
            state
                .command_record(&self.record_id)
                .map_err(|_| denied())?;
        }
        Ok(write())
    }
}

pub(crate) fn is_command(path: &str) -> bool {
    matches!(path, PREPARE | COMMIT) || path.starts_with(RECEIPTS)
}

pub(crate) async fn response(
    issuer: &Arc<Issuer>,
    request: Request<Incoming>,
    fence: Arc<Fence>,
) -> WebResponse {
    inner(issuer, request, fence)
        .await
        .unwrap_or_else(transport::error)
}

async fn inner(
    issuer: &Arc<Issuer>,
    request: Request<Incoming>,
    fence: Arc<Fence>,
) -> Result<WebResponse, Refusal> {
    let record = admission::authenticate(issuer, Route::Command, request.headers()).await?;
    #[cfg(feature = "mc-contracts")]
    if [hyper::header::CONTENT_TYPE, hyper::header::ACCEPT]
        .iter()
        .any(|name| {
            request
                .headers()
                .get(name)
                .is_some_and(|value| value == "application/x-protobuf")
        })
    {
        return held_decline(issuer, &record, request, fence).await;
    }
    if matches!(record.class, Class::Viewer | Class::Community)
        || (record.class == Class::Machine
            && !record
                .grants
                .has_permission(super::authority::Permission::Send)
            && !record
                .grants
                .has_permission(super::authority::Permission::Operate))
    {
        return Err(Refusal::FORBIDDEN);
    }
    let path = request.uri().path();
    let method = if matches!(path, PREPARE | COMMIT) {
        Method::POST
    } else {
        Method::GET
    };
    if request.method() != method || request.uri().query().is_some() {
        return Err(Refusal::INVALID);
    }
    if !issuer.commands.enabled() {
        return Err(Refusal::UNAVAILABLE);
    }
    let command = if let Some(request_id) = path.strip_prefix(RECEIPTS) {
        if !command_wire::valid_request_id(request_id) {
            return Err(Refusal::INVALID);
        }
        CommandRequest::Lookup {
            id: None,
            request_id: request_id.to_owned(),
        }
    } else {
        let prepare = path == PREPARE;
        let limits = &issuer.config.session_limits;
        let body = Limited::new(request.into_body(), limits.max_client_message_bytes)
            .collect()
            .await
            .map_err(|_| Refusal::INVALID)?
            .to_bytes();
        let command = command_wire::decode(
            &body,
            limits.max_json_depth,
            limits.max_string_bytes,
            Carrier::Http,
        )
        .map_err(|_| Refusal::INVALID)?;
        match (&command, prepare) {
            (CommandRequest::Prepare { .. }, true) | (CommandRequest::Commit { .. }, false) => {
                command
            }
            _ => return Err(Refusal::INVALID),
        }
    };
    let reply = issuer.command_network(&record, "http", command).await?;
    let reply = issuer.await_executor_receipt(&record, reply).await?;
    {
        let state = issuer.authority.locked()?;
        if let Some(request) = &reply.request {
            issuer.command_entitled_stored(&state, &record.record_id, request)?;
        } else {
            state.command_record(&record.record_id)?;
        }
    }
    fence.set_command(ReceiptFence {
        issuer: issuer.clone(),
        record_id: record.record_id,
        request: reply.request,
        #[cfg(feature = "mc-contracts")]
        held_scope: None,
    })?;
    #[cfg(test)]
    let _ = issuer.commands.before_handoff().await;
    Ok(super::response(
        StatusCode::OK,
        "application/json",
        reply.body.to_string(),
    ))
}

#[cfg(feature = "mc-contracts")]
async fn held_decline(
    issuer: &Arc<Issuer>,
    record: &super::authority::Record,
    request: Request<Incoming>,
    fence: Arc<Fence>,
) -> Result<WebResponse, Refusal> {
    use crate::session_reads::wire::{
        command_result::Result as Output, Approval, Command, OperationKey,
    };
    use prost::Message;

    if !issuer.commands.enabled() || request.uri().query().is_some() {
        return Err(Refusal::INVALID);
    }
    enum RequestKind {
        Prepare(Command),
        Commit(Approval),
        Lookup(OperationKey),
    }
    let path = request.uri().path().to_owned();
    let kind = match (request.method(), path.as_str()) {
        (&Method::POST, PREPARE | COMMIT) => {
            let bytes = Limited::new(
                request.into_body(),
                issuer.config.session_limits.max_client_message_bytes,
            )
            .collect()
            .await
            .map_err(|_| Refusal::INVALID)?
            .to_bytes();
            if path == PREPARE {
                RequestKind::Prepare(Command::decode(bytes).map_err(|_| Refusal::INVALID)?)
            } else {
                RequestKind::Commit(Approval::decode(bytes).map_err(|_| Refusal::INVALID)?)
            }
        }
        (&Method::GET, path) => RequestKind::Lookup(OperationKey {
            operation_id: path
                .strip_prefix(RECEIPTS)
                .ok_or(Refusal::INVALID)?
                .to_owned(),
        }),
        _ => return Err(Refusal::INVALID),
    };

    let io = issuer.authority_io()?;
    let owner = issuer.clone();
    let record_id = record.record_id.clone();
    let reply = io
        .run(move |_| {
            Ok(match kind {
                RequestKind::Prepare(command) => owner.prepare_held_decline(&record_id, command),
                RequestKind::Commit(approval) => owner.commit_held_decline(&record_id, approval),
                RequestKind::Lookup(key) => owner.lookup_held_decline(&record_id, key),
            })
        })
        .await??;
    let command = match reply.result.as_ref() {
        Some(Output::Prepared(value)) => value.command.as_ref(),
        Some(Output::Receipt(value)) => value.command.as_ref(),
        _ => None,
    };
    let held_scope = command
        .map(|command| issuer.held_decline_receipt_scope(command))
        .transpose()?;
    fence.set_command(ReceiptFence {
        issuer: issuer.clone(),
        record_id: record.record_id.clone(),
        request: None,
        held_scope,
    })?;
    Ok(super::response(
        StatusCode::OK,
        "application/x-protobuf",
        reply.encode_to_vec(),
    ))
}
