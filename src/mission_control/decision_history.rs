//! One owning authority's bounded DecisionHistory pages.
use std::collections::HashMap;
use std::sync::Mutex;

use prost::Message;
use serde_json::json;
use sha2::{Digest, Sha256};

use super::{
    admission::Refusal,
    authority::{scope_contained, Grants, Permission, Scope},
    command_store::{held_decline_page, HeldDeclineWindow},
    Issuer,
};
use crate::session_reads::wire::{
    decision_target::Selector, DecisionEndpoint, DecisionFact, DecisionKind, DecisionOutcome,
    DecisionPage, DecisionPageRequest, DecisionPageStatus as Status, DecisionTarget,
};

const DAY_MS: i64 = 86_400_000;
const QUERY_WINDOW: i64 = 30 * DAY_MS;
const CURSOR_TTL: i64 = 600_000;
const MAX_CURSORS: usize = 256;

#[derive(Clone, Copy)]
struct Cursor {
    binding: [u8; 32],
    from_ms: i64,
    until_ms: i64,
    after: i64,
    through: i64,
    expires_at: i64,
}

#[derive(Default)]
pub(super) struct Cursors(Mutex<HashMap<[u8; 16], Cursor>>);

fn status(code: Status) -> DecisionPage {
    DecisionPage {
        status: code.into(),
        ..Default::default()
    }
}

impl Issuer {
    pub(super) fn held_decision_history(
        &self,
        record_id: &str,
        request: DecisionPageRequest,
    ) -> Result<DecisionPage, Refusal> {
        let state = self.authority.locked()?;
        let record = state.command_record(record_id)?;
        if !record.grants.has_permission(Permission::History)
            || !record.grants.has_permission(Permission::ObserveFull)
            || request.source_id != self.config.public_origin
        {
            return Ok(status(Status::Denied));
        }
        let scopes = match &record.grants {
            Grants::Owner => vec![Scope::Fleet],
            Grants::Granted { scope, .. } | Grants::Machine { scope, .. } => scope.clone(),
            Grants::Delegated { .. } | Grants::Community => return Ok(status(Status::Denied)),
        };
        if !(1..=50).contains(&request.page_size) || request.cursor.len() > 4096 {
            return Ok(status(Status::Invalid));
        }
        let filter = match request
            .filter
            .as_ref()
            .and_then(|filter| filter.selector.as_ref())
        {
            Some(Selector::Endpoint(endpoint)) => {
                if endpoint.incarnation == 0
                    || !super::authority::valid_node(&endpoint.node)
                    || !super::authority::valid_endpoint(&endpoint.node, &endpoint.endpoint)
                    || endpoint.state_epoch.is_empty()
                    || endpoint.state_epoch.len() > 128
                    || endpoint.state_epoch.chars().any(char::is_control)
                {
                    return Ok(status(Status::Invalid));
                }
                let target = Scope::Session {
                    node: endpoint.node.clone(),
                    endpoint: endpoint.endpoint.clone(),
                };
                if state.node_masked(&endpoint.node) || !scope_contained(&target, &scopes) {
                    return Ok(status(Status::Denied));
                }
                json!({
                    "node": endpoint.node,
                    "endpoint": endpoint.endpoint,
                    "state_epoch": endpoint.state_epoch,
                    "incarnation": endpoint.incarnation,
                })
            }
            Some(Selector::Execution(_)) => return Ok(status(Status::Unsupported)),
            None if request.filter.is_some() => return Ok(status(Status::Invalid)),
            None => serde_json::Value::Null,
        };
        let now = super::command::now_ms();
        let requested_window = match (request.from_unix_ms, request.until_unix_ms) {
            (Some(from), Some(until))
                if from >= 0 && from < until && until - from <= QUERY_WINDOW =>
            {
                Some((from, until))
            }
            (None, None) => None,
            _ => return Ok(status(Status::Invalid)),
        };
        let masks = state.decision_history_masks();
        let grant = serde_json::to_vec(&(
            &record.principal,
            &record.grants,
            record.policy_generation,
            &request.source_id,
            &masks,
            &filter,
            request.page_size,
        ))
        .map_err(|_| Refusal::UNAVAILABLE)?;
        let binding = Sha256::digest(grant).into();
        let mut cursors = self
            .decision_history_cursors
            .0
            .lock()
            .map_err(|_| Refusal::UNAVAILABLE)?;
        cursors.retain(|_, cursor| cursor.expires_at > now);
        let (from_ms, until_ms, after, through) = if request.cursor.is_empty() {
            let (from, until) =
                requested_window.unwrap_or((now.saturating_sub(QUERY_WINDOW).max(0), now));
            (from, until, 0, None)
        } else {
            let Ok(key) = <[u8; 16]>::try_from(request.cursor.as_slice()) else {
                return Ok(status(Status::ResetRequired));
            };
            let Some(cursor) = cursors.get(&key).filter(|cursor| {
                cursor.binding == binding
                    && requested_window
                        .is_none_or(|window| window == (cursor.from_ms, cursor.until_ms))
            }) else {
                return Ok(status(Status::ResetRequired));
            };
            (
                cursor.from_ms,
                cursor.until_ms,
                cursor.after,
                Some(cursor.through),
            )
        };
        let scope_json = serde_json::to_string(&scopes).map_err(|_| Refusal::UNAVAILABLE)?;
        let masks_json = serde_json::to_string(&masks).map_err(|_| Refusal::UNAVAILABLE)?;
        let filter_json = filter.to_string();
        let page = held_decline_page(
            &state.conn,
            HeldDeclineWindow {
                scopes_json: &scope_json,
                masks_json: &masks_json,
                filter_json: &filter_json,
                from_ms,
                until_ms,
                after,
                through,
                limit: request.page_size,
            },
        )
        .map_err(|_| Refusal::UNAVAILABLE)?;
        if page.gap {
            return Ok(DecisionPage {
                source_id: request.source_id,
                ..status(Status::Gap)
            });
        }
        let mut response = DecisionPage {
            source_id: request.source_id,
            status: Status::Complete.into(),
            ..Default::default()
        };
        let after = page.facts.last().map(|fact| fact.sequence);
        response.facts = page
            .facts
            .into_iter()
            .map(|fact| {
                let id = Sha256::digest(fact.receipt_id.as_bytes()).to_vec();
                DecisionFact {
                    event_id: id,
                    target: Some(DecisionTarget {
                        selector: Some(Selector::Endpoint(DecisionEndpoint {
                            node: fact.node,
                            endpoint: fact.endpoint,
                            state_epoch: fact.state_epoch,
                            incarnation: fact.incarnation,
                        })),
                    }),
                    kind: DecisionKind::HeldSend.into(),
                    outcome: DecisionOutcome::Declined.into(),
                    settled_unix_ms: fact.settled_at,
                    display_actor: None,
                    evidence: None,
                }
            })
            .collect();
        if page.has_more {
            if cursors.len() >= MAX_CURSORS {
                return Ok(status(Status::Unavailable));
            }
            let token = super::random::<16>().map_err(|_| Refusal::UNAVAILABLE)?;
            cursors.insert(
                token,
                Cursor {
                    binding,
                    from_ms,
                    until_ms,
                    after: after.ok_or(Refusal::UNAVAILABLE)?,
                    through: page.through,
                    expires_at: now.saturating_add(CURSOR_TTL),
                },
            );
            response.status = Status::More.into();
            response.next_cursor = token.to_vec();
        }
        if response.encoded_len() > 65_536 {
            return Ok(status(Status::Unavailable));
        }
        Ok(response)
    }
}
