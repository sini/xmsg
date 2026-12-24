use super::*;
use crate::pairing::auth::{Operation, Resource};
use rusqlite::{params, OptionalExtension};
use wire::{lookup_request::Principal, LookupRequest};

pub(super) fn lookup(
    state: &FedState,
    peer: &AuthenticatedPeer,
    req: LookupRequest,
) -> Result<CommitReceipt, Status> {
    let peers = state.current_peers();
    let cfg = peers.get_authenticated_peer_config(peer).map_err(denied)?;
    let node = peers.canonical_name(&peer.name).unwrap_or(&peer.name);
    if node != req.asserted_origin || req.intent_id.is_empty() || req.intent_id.len() > 128 {
        return Err(Status::permission_denied("invalid receipt identity"));
    }
    let origin = match req.principal {
        Some(Principal::InstanceId(id)) => storage::Origin::instance(&id, node, None),
        Some(Principal::Service(service)) => storage::Origin::service(&service, node),
        Some(Principal::Anonymous(name)) => storage::Origin::anonymous(&name, node),
        None => return Err(Status::invalid_argument("principal required")),
    };
    check_origin(&origin).map_err(denied)?;
    let mut receipt = CommitReceipt {
        origin: node.to_owned(),
        intent_id: req.intent_id,
        acceptance: Acceptance::Refused.into(),
        delivery: Delivery::Unknown.into(),
        ..Default::default()
    };
    let actor = match (&req.actor, &req.exact_target) {
        (None, None) => None,
        (Some(a), Some(t))
            if crate::owner_attested_send::permits_actor(
                &peers,
                peer,
                origin.service.as_deref(),
                &a.issuer,
                &a.subject,
            ) =>
        {
            Some((
                a.issuer.as_str(),
                a.subject.as_str(),
                t.node.as_str(),
                t.endpoint.as_str(),
                t.state_epoch.as_str(),
                t.incarnation,
            ))
        }
        _ => return Ok(receipt),
    };
    if !cfg.principals.is_empty() && !principal_allowed(&origin, &cfg.principals) {
        return Ok(receipt);
    }
    let holder = mail::holder(&origin, actor).map_err(|_| Status::internal("receipt binding"))?;
    let grant = |target: Option<&str>, body_bytes: u64| {
        let resource = Resource {
            target,
            principal: origin.key().or(Some("anon")),
            body_bytes,
            attachment_bytes: 0,
        };
        state
            .authorize_peer_op(&peers, peer, Operation::Send, &resource)
            .is_ok()
    };
    if req.exact_target.is_none() {
        let refusal = state
            .db
            .lock()
            .map_err(|_| Status::unavailable("receipt storage"))?
            .query_row(
                "SELECT target_key,bytes,failure FROM mail_resolution_failures
              WHERE intent_id=? AND origin=? AND holder=?",
                params![receipt.intent_id, node, holder.as_slice()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| Status::unavailable("receipt storage"))?;
        if let Some((target, bytes, body)) = refusal {
            if !grant(Some(&target), bytes as u64)
                || cfg
                    .targets
                    .as_ref()
                    .is_some_and(|targets| !targets.contains(&target))
            {
                return Ok(receipt);
            }
            let mut failure = mail::decode_failure(&body, &target)
                .map_err(|_| Status::internal("invalid stored resolution failure"))?;
            mail::restrict_failure(&mut failure, state, peer, false);
            if !Arc::ptr_eq(&peers, &state.current_peers()) {
                return Err(Status::permission_denied("receipt policy changed"));
            }
            receipt.resolution_failure = Some(wire_failure(failure)?);
            return Ok(receipt);
        }
    }
    // Refuse an unauthorized selection before looking for the intent.
    // Bind a restricted watched lookup to its recorded target before testing the grant.
    let watch_target: Option<String> = if req.exact_target.is_none() && cfg.targets.is_some() {
        let principal = if let Some(id) = &origin.id {
            format!("i:{id}")
        } else if let Some(name) = &origin.service {
            format!("s:{name}")
        } else {
            return Ok(receipt);
        };
        let db = state
            .db
            .lock()
            .map_err(|_| Status::unavailable("watch storage"))?;
        db.query_row("SELECT target_key FROM awaited_bindings b JOIN mail_acceptance a ON a.intent_id=b.message_id
          WHERE b.message_id=? AND b.node=? AND b.principal=? AND a.origin=?",
          params![receipt.intent_id,peer.name,principal,node],|r|r.get(0)).optional().map_err(|_| Status::unavailable("watch storage"))?
    } else {
        None
    };
    let requested = match &req.exact_target {
        Some(t) => match t.endpoint.rsplit_once('@') {
            Some((key, node)) if node == state.node_name && node == t.node && !key.is_empty() => {
                Some(key)
            }
            _ => return Ok(receipt),
        },
        None if cfg.targets.is_some() => match watch_target.as_deref() {
            Some(target)
                if cfg
                    .targets
                    .as_ref()
                    .is_some_and(|ts| ts.iter().any(|t| t == target)) =>
            {
                Some(target)
            }
            _ => return Ok(receipt),
        },
        None => None,
    };
    if !grant(requested, 0) {
        return Ok(receipt);
    }
    receipt.acceptance = Acceptance::Gap.into();
    let db = state
        .db
        .lock()
        .map_err(|_| Status::unavailable("receipt storage"))?;
    let row = db
        .query_row(
            "SELECT a.commit_id,a.target_key,a.bytes,h.holder FROM mail_acceptance a
         LEFT JOIN mail_receipt_holders h ON h.intent_id=a.intent_id
         WHERE a.intent_id=? AND a.origin=?",
            params![receipt.intent_id, node],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Option<Vec<u8>>>(3)?,
                ))
            },
        )
        .optional();
    let (commit, target, bytes, stored) = match row {
        Ok(Some(row)) => row,
        Ok(None) => return Ok(receipt),
        Err(_) => {
            receipt.acceptance = Acceptance::Unknown.into();
            return Ok(receipt);
        }
    };
    if stored.as_deref() != Some(holder.as_slice()) || requested.is_some_and(|key| key != target) {
        return Ok(receipt);
    }
    let outcome = mail::outcome(&db, &receipt.intent_id, &commit);
    drop(db);
    if !grant(Some(&target), bytes as u64)
        || cfg
            .targets
            .as_ref()
            .is_some_and(|targets| !targets.contains(&target))
    {
        receipt.acceptance = Acceptance::Refused.into();
        return Ok(receipt);
    }
    receipt.commit_id = commit;
    receipt.acceptance = Acceptance::Committed.into();
    receipt.delivery = delivery(outcome.as_deref().ok()).into();
    receipt.actor = req.actor.map(|mut actor| {
        actor.display_name = None;
        actor
    });
    receipt.exact_target = req.exact_target;
    receipt.workload = origin.service;
    Ok(receipt)
}
