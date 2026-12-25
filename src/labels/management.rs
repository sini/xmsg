//! Label management is a separate authenticated collector operation.
use super::{
    directory::{self, wire::LabelError},
    writes::{self, Authority, Target},
};
use crate::{
    fed::{AuthenticatedPeer, FedState, PeersMap},
    owner_attested_send::Actor,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Edit {
    pub request_id: String,
    pub node: String,
    pub endpoint: String,
    pub witness: String,
    pub expected_revision: u64,
    pub label: String,
}
impl Edit {
    pub fn valid(&self) -> bool {
        self.request_id.len() == 32
            && self
                .request_id
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
            && self
                .endpoint
                .split_once('@')
                .is_some_and(|(id, node)| crate::claim::is_instance_ref(id) && node == self.node)
            && self.witness.len() == 64
            && self.witness.bytes().all(|c| c.is_ascii_hexdigit())
            && super::valid(&self.label)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub edit: Edit,
    pub actor: Actor,
    pub issued_at: i64,
}

pub(crate) async fn apply(
    fed: &Arc<FedState>,
    peers: &Arc<PeersMap>,
    peer: &AuthenticatedPeer,
    request: Request,
) -> Result<Value, LabelError> {
    let Request {
        actor,
        edit,
        issued_at,
    } = request;
    let current = || {
        let now = crate::storage::now_epoch_secs();
        (now.saturating_sub(300)..=now.saturating_add(30)).contains(&issued_at)
            && Arc::ptr_eq(&fed.current_peers(), peers)
            && crate::owner_attested_send::permits_label_manager(peers, peer, &actor)
    };
    if !current() || edit.node != fed.node_name {
        return Err(LabelError::Denied);
    }
    if !edit.valid() {
        return Err(LabelError::Invalid);
    }
    let (id, _) = edit.endpoint.split_once('@').ok_or(LabelError::Invalid)?;
    let cfg = peers
        .get_authenticated_peer_config(peer)
        .map_err(|_| LabelError::Denied)?;
    if !cfg.observe_labels
        || cfg
            .targets
            .as_ref()
            .is_some_and(|list| !list.iter().any(|t| t == id))
    {
        return Err(LabelError::Denied);
    }
    let local = fed.local();
    let resolved = crate::http::resolve_target(
        local.sessions_dirs,
        local.agy_config,
        local.agy_store,
        local.pi_store,
        local.svc_store,
        local.db,
        local.node_name,
        id,
        local.reply_ttl,
    )
    .await
    .map_err(|_| LabelError::StaleRegistration)?;
    let session = resolved.session();
    if resolved.is_parked() || session.session_id != id {
        return Err(LabelError::StaleRegistration);
    }
    let codex_owner = match &resolved {
        crate::http::ResolvedTarget::Codex(s, _) => {
            Some((i64::from(s.owner_pid), s.owner_starttime.as_str()))
        }
        _ => None,
    };
    let registration = {
        let db = fed.db.lock().map_err(|_| LabelError::Unavailable)?;
        crate::agent::lookup_local_reg(&local, &db, session, codex_owner)
            .map_err(|_| LabelError::Unavailable)?
            .filter(|reg| crate::mesh::witness(&session.harness, id, reg) == edit.witness)
            .ok_or(LabelError::StaleRegistration)?
    };
    let principal = serde_json::to_string(&(&actor.issuer, &actor.subject))
        .map_err(|_| LabelError::Unavailable)?;
    let result = writes::commit(
        &local,
        fed.reply_ttl,
        Target {
            session,
            registration: &registration,
            codex_owner,
        },
        Authority::Owner {
            principal: &principal,
            expected: edit.expected_revision,
        },
        &edit.request_id,
        &edit.label,
        current,
    )?;
    let mut reply = directory::receipt(result.into());
    let name = actor
        .display_name
        .as_deref()
        .filter(|name| crate::owner_attested_send::valid_display_name(name))
        .unwrap_or(&actor.subject);
    reply["actor"] = format!("{name} via Mission Control").into();
    Ok(reply)
}
