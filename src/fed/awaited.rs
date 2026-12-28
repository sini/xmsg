//! Direct watched mail. Only the authenticated origin may read or release its stream.
use super::{
    messaging::{self, wire::*},
    *,
};
use crate::{
    awaited_stream as stream,
    pairing::auth::{Operation, Resource},
};
use rusqlite::{params, OptionalExtension};
use tonic::{Request, Response, Status};

fn denied() -> Status {
    Status::permission_denied("watch not authorized")
}
fn busy<T>(_: T) -> Status {
    Status::unavailable("watch storage")
}
fn unavailable<T>(_: T) -> AppError {
    AppError::Unavailable("watched delivery unknown".into())
}
pub(super) struct Direct(pub Arc<FedState>);

fn allowed(
    state: &FedState,
    peers: &PeersMap,
    peer: &AuthenticatedPeer,
    principal: &str,
    target: &str,
    bytes: u64,
) -> bool {
    let Ok(config) = peers.get_authenticated_peer_config(peer) else {
        return false;
    };
    let Some(raw) = principal
        .strip_prefix("i:")
        .or_else(|| principal.strip_prefix("s:"))
    else {
        return false;
    };
    !raw.is_empty()
        && !config.leaf
        && !config.is_outbound()
        && (config.principals.is_empty() || config.principals.iter().any(|p| p == raw))
        && config
            .targets
            .as_ref()
            .is_none_or(|ts| ts.iter().any(|t| t == target))
        && state
            .authorize_peer_op(
                peers,
                peer,
                Operation::Send,
                &Resource {
                    target: Some(target),
                    principal: Some(raw),
                    body_bytes: bytes,
                    attachment_bytes: 0,
                },
            )
            .is_ok()
}

pub(super) fn binding(
    state: &FedState,
    peer: &AuthenticatedPeer,
    mut receipt: CommitReceipt,
) -> Result<CommitReceipt, Status> {
    if receipt.acceptance() == Acceptance::Committed {
        let db = state.db.lock().map_err(busy)?;
        if let Some((recipient, registration)) = db
            .query_row(
                "SELECT recipient,registration FROM awaited_bindings WHERE message_id=? AND node=?",
                params![receipt.intent_id, peer.name],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(busy)?
        {
            receipt.watched_recipient = recipient;
            receipt.watch_registration = registration;
        }
    }
    Ok(receipt)
}

pub(super) async fn submit_awaited(
    state: Arc<FedState>,
    req: Request<SubmitAwaitedRequest>,
) -> Result<Response<CommitReceipt>, Status> {
    let peer = messaging::peer(&state, &req)?;
    let mut metadata = req
        .metadata()
        .get_all_bin(messaging::SELECTION_METADATA)
        .iter();
    let selection = metadata.next().map(|value| {
        let raw = value.to_bytes().ok()?;
        if raw.len() > 1024 || metadata.next().is_some() {
            return None;
        }
        let selection = serde_json::from_slice::<LabelSelection>(&raw).ok()?;
        (crate::claim::is_instance_ref(&selection.id)
            && selection.witness.len() == 64
            && selection
                .witness
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit()))
        .then_some(selection)
    });
    let intent = req
        .into_inner()
        .intent
        .ok_or_else(|| Status::invalid_argument("missing intent"))?;
    if intent.owner.is_some()
        || intent.exact_target.is_some()
        || intent.service_only
        || intent.thread_id != intent.intent_id
        || !matches!(
            intent.principal,
            Some(submit_request::Principal::InstanceId(_) | submit_request::Principal::Service(_))
        )
    {
        return Err(Status::invalid_argument("invalid watch intent"));
    }
    let selection = match selection {
        Some(Some(selection)) if crate::labels::valid(&intent.target) => Some(selection),
        None => None,
        Some(_) => return Err(Status::invalid_argument("invalid label selection")),
    };
    let receipt = messaging::submit_watched(state.clone(), peer.clone(), intent, selection).await?;
    binding(&state, &peer, receipt).map(Response::new)
}

#[tonic::async_trait]
impl awaited_replies_server::AwaitedReplies for Direct {
    async fn reconcile_awaited(
        &self,
        req: Request<AwaitedCursor>,
    ) -> Result<Response<AwaitedPage>, Status> {
        let peer = messaging::peer(&self.0, &req)?;
        let cursor = req.into_inner();
        let db = self.0.db.lock().map_err(busy)?;
        let tx = db.unchecked_transaction().map_err(busy)?;
        let peers = self.0.current_peers();
        let grant = |t: &str, n| allowed(&self.0, &peers, &peer, &cursor.principal, t, n);
        let mut targets = tx
            .prepare(
                "SELECT target_key,bytes FROM awaited_bindings b
             JOIN mail_acceptance a ON a.intent_id=b.message_id
             WHERE node=? AND principal=? AND a.origin=?",
            )
            .map_err(busy)?;
        if !targets
            .query_map(
                params![
                    peer.name,
                    cursor.principal,
                    peers.canonical_name(&peer.name).unwrap_or(&peer.name)
                ],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64)),
            )
            .map_err(busy)?
            .any(|r| r.is_ok_and(|(t, n)| grant(&t, n)))
        {
            return Err(denied());
        }
        drop(targets);
        stream::authorize(&tx, &peer.name, &cursor.principal, &peers).map_err(busy)?;
        let page = match stream::page(&tx, &peer.name, &cursor, grant) {
            // A narrowed target must not block the remaining authorized watches.
            Err(rusqlite::Error::InvalidQuery) => stream::snapshot(&tx, &peer.name, &cursor, grant),
            other => other,
        }
        .map_err(busy)?;
        if !Arc::ptr_eq(&peers, &self.0.current_peers()) {
            return Err(denied());
        }
        tx.commit().map_err(busy)?;
        Ok(Response::new(page))
    }

    async fn release_awaited(
        &self,
        req: Request<AwaitedRelease>,
    ) -> Result<Response<AwaitedAck>, Status> {
        let peer = messaging::peer(&self.0, &req)?;
        let release = req.into_inner();
        let db = self.0.db.lock().map_err(busy)?;
        let tx = db.unchecked_transaction().map_err(busy)?;
        let peers = self.0.current_peers();
        let (target, n): (String, i64) = tx
            .query_row(
                "SELECT target_key,bytes FROM awaited_bindings b
             JOIN mail_acceptance a ON a.intent_id=b.message_id
             WHERE node=? AND principal=? AND message_id=? AND a.origin=?",
                params![
                    peer.name,
                    release.principal,
                    release.message_id,
                    peers.canonical_name(&peer.name).unwrap_or(&peer.name)
                ],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|_| denied())?;
        if !allowed(
            &self.0,
            &peers,
            &peer,
            &release.principal,
            &target,
            n as u64,
        ) {
            return Err(denied());
        }
        stream::authorize(&tx, &peer.name, &release.principal, &peers).map_err(busy)?;
        let terminal = stream::release(&tx, &release.message_id, &peer.name, &release.principal)
            .map_err(busy)?;
        if !Arc::ptr_eq(&peers, &self.0.current_peers()) {
            return Err(denied());
        }
        tx.commit().map_err(busy)?;
        Ok(Response::new(AwaitedAck { terminal }))
    }
}

use crate::{awaited_sender as sender, http::AppState, registry::Session};
type Client = messaging_client::MessagingClient<tonic::transport::Channel>;
fn unsupported() -> AppError {
    AppError::Unsupported(
        "nothing was sent: direct watched mail (awaits_reply) is unavailable for this peer or recipient (requires a direct gRPC peer and a Claude, Codex, or Antigravity session); send again without awaits_reply, and the reply still arrives".into(),
    )
}
fn endpoint(state: &FedState, node: &str) -> Result<Arc<PeersMap>, AppError> {
    let peers = state.current_peers();
    let peer = peers.get(node).ok_or_else(unsupported)?;
    if state.is_leaf
        || peer.leaf
        || peer.is_outbound()
        || peers.grpc_address(node).is_none()
        || !crate::discovery::dial::is_direct(state, peer)
    {
        return Err(unsupported());
    }
    state.authorize_peer_config_op(
        &peers,
        &peer.name,
        peer,
        Operation::Reply,
        &Resource::default(),
    )?;
    Ok(peers)
}

fn origin(state: &FedState) -> Result<String, AppError> {
    crate::node::node_name_from_cert(&state.cert_chain()[0]).map_err(unavailable)
}
async fn lookup(
    state: &FedState,
    node: &str,
    id: &str,
    principal: &str,
) -> Result<CommitReceipt, AppError> {
    endpoint(state, node)?;
    let (channel, authority) = teams::channel(state, node).await.map_err(unavailable)?;
    let who = if let Some(service) = principal.strip_prefix("s:") {
        lookup_request::Principal::Service(service.into())
    } else {
        lookup_request::Principal::InstanceId(
            principal.strip_prefix("i:").ok_or_else(unsupported)?.into(),
        )
    };
    authority.check()?;
    let receipt = Client::new(channel)
        .lookup(LookupRequest {
            asserted_origin: origin(state)?,
            intent_id: id.into(),
            principal: Some(who),
            ..Default::default()
        })
        .await
        .map_err(unavailable)?
        .into_inner();
    authority.check()?;
    Ok(receipt)
}
fn confirmed(
    state: &FedState,
    node: &str,
    id: &str,
    r: &CommitReceipt,
) -> Result<(String, String), AppError> {
    if r.intent_id != id
        || r.origin != origin(state)?
        || r.resolution_failure.is_some()
        || r.acceptance() != Acceptance::Committed
        || r.commit_id.is_empty()
        || r.watched_recipient.is_empty()
        || r.watch_registration.is_empty()
    {
        return Err(unavailable(()));
    }
    let address = format!(
        "{}@{}",
        r.watched_recipient,
        state.current_peers().display_name(node)
    );
    let outcome = match r.delivery() {
        Delivery::Delivered => "delivered",
        Delivery::Failed => "delivery_failed",
        Delivery::Queued => "queued",
        _ => "delivery_unknown",
    };
    let db = state.db.lock().map_err(unavailable)?;
    let tx = crate::observe_effects::transaction(&state.db, &db).map_err(unavailable)?;
    let updated = tx
        .execute(
            "UPDATE awaited_sender_records SET recipient=?1,registration=?2,
         state=CASE WHEN state='pending' THEN 'open' ELSE state END
         WHERE message_id=?3 AND node=?4
         AND (registration='' OR (registration=?2 AND recipient=?1))",
            params![r.watched_recipient, r.watch_registration, id, node],
        )
        .map_err(unavailable)?;
    if updated != 1 {
        return Err(unavailable(()));
    }
    storage::record_message_recipient(&tx, id, &r.watched_recipient, "fed").map_err(unavailable)?;
    storage::update_outbound_target(&tx, id, &address).map_err(unavailable)?;
    storage::update_outbound_outcome(&tx, id, outcome).map_err(unavailable)?;
    storage::complete_message(&tx, id, outcome, Some(&state.node_name)).map_err(unavailable)?;
    tx.execute(
        "UPDATE idempotency_keys SET session_id=?,outcome=? WHERE message_id=?",
        params![address, outcome, id],
    )
    .map_err(unavailable)?;
    tx.commit().map_err(unavailable)?;
    Ok((address, outcome.into()))
}

fn record_refusal(
    state: &FedState,
    node: &str,
    id: &str,
    principal: &str,
    receipt: &CommitReceipt,
) -> Result<Option<AppError>, AppError> {
    if receipt.intent_id != id
        || receipt.origin != origin(state)?
        || receipt.acceptance() != Acceptance::Refused
        || !receipt.commit_id.is_empty()
        || receipt.resolution_failure.is_none()
    {
        return Ok(None);
    }
    let db = state.db.lock().map_err(unavailable)?;
    let tx = crate::observe_effects::transaction(&state.db, &db).map_err(unavailable)?;
    let target = tx.query_row("SELECT target FROM awaited_sender_records WHERE message_id=? AND node=? AND principal=? AND registration=''",
        params![id, node, principal], |row| row.get::<_,String>(0)).optional().map_err(unavailable)?;
    let Some(error) = target.and_then(|key| messaging::refused_resolution(receipt, &key, node))
    else {
        return Ok(None);
    };
    tx.execute(
        "DELETE FROM awaited_sender_records WHERE message_id=?",
        [id],
    )
    .map_err(unavailable)?;
    let code = error.code().1;
    storage::update_outbound_outcome(&tx, id, code).map_err(unavailable)?;
    storage::complete_message(&tx, id, code, Some(&state.node_name)).map_err(unavailable)?;
    tx.commit().map_err(unavailable)?;
    Ok(Some(error))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn send(
    state: &FedState,
    node: &str,
    key: &str,
    session: &Session,
    id: &str,
    text: &str,
    now: i64,
    selection: Option<&LabelSelection>,
) -> Result<(String, String), AppError> {
    let peers = endpoint(state, node)?;
    let alias = node;
    let node = peers.canonical_name(alias).ok_or_else(unsupported)?;
    let (channel, authority) = teams::channel(state, node).await.map_err(unavailable)?;
    let mut client = Client::new(channel);
    authority.check()?;
    match client.probe_awaited(SubmitAwaitedRequest::default()).await {
        Ok(r)
            if r.get_ref().supported
                && (selection.is_none()
                    || r.metadata()
                        .get(messaging::SELECTION_CAPABILITY)
                        .is_some_and(|v| v == "1")) =>
        {
            ()
        }
        Ok(_) => return Err(unsupported()),
        Err(e) if e.code() == tonic::Code::Unimplemented => return Err(unsupported()),
        Err(e) if e.code() == tonic::Code::PermissionDenied => {
            return Err(AppError::OpDenied("watch probe denied".into()))
        }
        Err(e) => return Err(unavailable(e)),
    }
    let (principal, who) = if session.harness == "svc" {
        (
            format!("s:{}", session.session_id),
            submit_request::Principal::Service(session.session_id.clone()),
        )
    } else {
        (
            format!("i:{}", session.session_id),
            submit_request::Principal::InstanceId(session.session_id.clone()),
        )
    };
    let request = SubmitRequest {
        asserted_origin: origin(state)?,
        intent_id: id.into(),
        target: key.into(),
        principal: Some(who),
        body: text.as_bytes().to_vec(),
        thread_id: id.into(),
        created_at: now,
        ..Default::default()
    };
    authority.check()?;
    if !Arc::ptr_eq(&peers, &state.current_peers()) {
        return Err(AppError::OpDenied("watch policy changed".into()));
    }
    {
        let db = state.db.lock().map_err(unavailable)?;
        let tx = crate::observe_effects::transaction(&state.db, &db).map_err(unavailable)?;
        sender::reserve(
            &tx,
            id,
            node,
            &principal,
            &session.harness,
            &session.session_id,
        )
        .map_err(unavailable)?;
        tx.execute(
            "UPDATE awaited_sender_records SET target=?,created_at=? WHERE message_id=?",
            params![key, now, id],
        )
        .map_err(unavailable)?;
        storage::record_message_recipient(&tx, id, key, "fed").map_err(unavailable)?;
        // Startup reconciliation must keep this key even if the receipt never arrives.
        storage::complete_message(&tx, id, "delivery_unknown", Some(&state.node_name))
            .map_err(unavailable)?;
        storage::insert_outbound(
            &tx,
            id,
            alias,
            &format!("{key}@{alias}"),
            "delivery_unknown",
            now,
        )
        .map_err(unavailable)?;
        tx.commit().map_err(unavailable)?;
    }
    let mut rpc = Request::new(SubmitAwaitedRequest {
        intent: Some(request),
    });
    if let Some(selection) = selection {
        let bytes = serde_json::to_vec(selection).map_err(unavailable)?;
        rpc.metadata_mut().insert_bin(
            messaging::SELECTION_METADATA,
            tonic::metadata::MetadataValue::from_bytes(&bytes),
        );
    }
    let response = client.submit_awaited(rpc).await;
    if let Ok(response) = response {
        let r = response.into_inner();
        if authority.check().is_ok()
            && r.intent_id == id
            && r.origin == origin(state).unwrap_or_default()
        {
            match r.acceptance() {
                Acceptance::Unsupported if r.commit_id.is_empty() => return Err(unsupported()),
                Acceptance::Refused if r.commit_id.is_empty() => {
                    if let Some(error) = record_refusal(state, node, id, &principal, &r)? {
                        return Err(error);
                    }
                    return Err(AppError::OpDenied(
                        "nothing was sent: watched mail (awaits_reply) was refused by the peer; an ordinary send without awaits_reply is only worth trying if the peer allows sends to this target".into(),
                    ));
                }
                _ => {
                    if let Ok(done) = confirmed(state, node, id, &r) {
                        return Ok(done);
                    }
                }
            }
        }
    }
    if let Ok(r) = lookup(state, node, id, &principal).await {
        if let Some(error) = record_refusal(state, node, id, &principal, &r)? {
            return Err(error);
        }
        if let Ok(done) = confirmed(state, node, id, &r) {
            return Ok(done);
        }
    }
    Ok((format!("{key}@{node}"), "delivery_unknown".into()))
}

async fn sync(
    state: &FedState,
    node: &str,
    principal: &str,
    epoch: &str,
    seq: u64,
    continuation: String,
) -> Result<(), AppError> {
    let peers = endpoint(state, node)?;
    if peers
        .key_for(node)
        .and_then(|key| peers.canonical_name(key))
        != Some(node)
    {
        return Err(unsupported());
    }
    let jobs = {
        let db = state.db.lock().map_err(unavailable)?;
        let mut stmt = db
            .prepare(
                "SELECT message_id,state,registration FROM awaited_sender_records
             WHERE node=? AND principal=? AND state IN ('pending','releasing')",
            )
            .map_err(unavailable)?;
        let jobs = stmt
            .query_map(params![node, principal], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(unavailable)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(unavailable)?;
        jobs
    };
    for (id, status, reg) in jobs {
        if reg.is_empty() {
            if let Ok(r) = lookup(state, node, &id, principal).await {
                if record_refusal(state, node, &id, principal, &r)?.is_some() {
                    continue;
                }
                let _ = confirmed(state, node, &id, &r);
            }
        }
        if status == "releasing" {
            let (ch, authority) = teams::channel(state, node).await.map_err(unavailable)?;
            authority.check()?;
            let Ok(response) = awaited_replies_client::AwaitedRepliesClient::new(ch)
                .release_awaited(AwaitedRelease {
                    principal: principal.into(),
                    message_id: id.clone(),
                })
                .await
            else {
                continue;
            };
            let ack = response.into_inner();
            authority.check()?;
            if ack.terminal == "released" {
                state
                    .db
                    .lock()
                    .map_err(unavailable)?
                    .execute(
                        "UPDATE awaited_sender_records SET state='released'
                     WHERE message_id=? AND node=? AND principal=? AND state='releasing'",
                        params![id, node, principal],
                    )
                    .map_err(unavailable)?;
            }
        }
    }
    let (ch, authority) = teams::channel(state, node).await.map_err(unavailable)?;
    authority.check()?;
    let page = awaited_replies_client::AwaitedRepliesClient::new(ch)
        .reconcile_awaited(AwaitedCursor {
            principal: principal.into(),
            epoch: epoch.into(),
            seq,
            continuation,
        })
        .await
        .map_err(unavailable)?
        .into_inner();
    let db = state.db.lock().map_err(unavailable)?;
    authority.check()?;
    if !Arc::ptr_eq(&peers, &state.current_peers()) {
        return Err(unavailable(()));
    }
    sender::apply(&db, node, principal, epoch, seq, &page).map_err(unavailable)
}

fn pending_streams(db: &rusqlite::Connection) -> rusqlite::Result<Vec<(String, AwaitedCursor)>> {
    let mut stmt = db.prepare(
        "SELECT node,principal,epoch,seq,continuation FROM awaited_peer_cursors c
         WHERE continuation<>'' OR EXISTS(
             SELECT 1 FROM awaited_sender_records s
             WHERE s.node=c.node AND s.principal=c.principal
             AND s.state IN ('pending','open','releasing'))",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get(0)?,
            AwaitedCursor {
                principal: r.get(1)?,
                epoch: r.get(2)?,
                seq: r.get::<_, i64>(3)? as u64,
                continuation: r.get(4)?,
            },
        ))
    })?;
    rows.collect()
}

pub async fn recover(state: Arc<AppState>) {
    let Some(fs) = &state.fed_state else { return };
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let work = state
            .db
            .lock()
            .ok()
            .and_then(|db| pending_streams(&db).ok())
            .unwrap_or_default();
        for (node, cursor) in work {
            let _ = sync(
                fs,
                &node,
                &cursor.principal,
                &cursor.epoch,
                cursor.seq,
                cursor.continuation,
            )
            .await;
        }
        sender::deliver(&state).await;
    }
}
