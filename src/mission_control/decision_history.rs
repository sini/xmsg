//! Bounded single-authority and cross-source DecisionHistory pages.
use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use prost::Message;
use serde_json::json;
use sha2::{Digest, Sha256};

use super::{
    admission::Refusal,
    authority::{scope_contained, Grants, Permission, Scope},
    command_store::{
        executor_decision_page, held_decline_page, ExecutorDecisionWindow, HeldDeclineWindow,
    },
    Issuer,
};
use crate::session_reads::{
    rpc::decision_history_client::DecisionHistoryClient,
    wire::{
        decision_target::Selector, DecisionEndpoint, DecisionEvidence, DecisionFact, DecisionKind,
        DecisionOutcome, DecisionPage, DecisionPageRequest, DecisionPageStatus as Status,
        DecisionTarget, ExecutionRef, RequestRef, SessionRef,
    },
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
    before: Option<i64>,
    through: i64,
    expires_at: i64,
}

#[derive(Default)]
pub(super) struct Cursors(Mutex<HashMap<[u8; 16], Cursor>>);

pub(super) struct SourceQuery<'a> {
    pub source_id: &'a str,
    pub scopes_json: &'a str,
    pub masks_json: &'a str,
    pub filter_json: &'a str,
    pub from_ms: i64,
    pub until_ms: i64,
    pub before: Option<i64>,
    pub through: Option<i64>,
    pub limit: u32,
}

pub(super) struct SourcePage {
    pub facts: Vec<DecisionFact>,
    pub next_before: Option<i64>,
    pub through: i64,
    pub has_more: bool,
    pub gap: bool,
    pub retained_from_unix_ms: Option<i64>,
}

pub(super) trait DecisionSource {
    fn page(&self, query: &SourceQuery<'_>) -> Result<SourcePage, Refusal>;
}

struct HeldDeclineSource<'a> {
    conn: &'a rusqlite::Connection,
}

impl DecisionSource for HeldDeclineSource<'_> {
    fn page(&self, query: &SourceQuery<'_>) -> Result<SourcePage, Refusal> {
        let page = held_decline_page(
            self.conn,
            HeldDeclineWindow {
                scopes_json: query.scopes_json,
                masks_json: query.masks_json,
                filter_json: query.filter_json,
                from_ms: query.from_ms,
                until_ms: query.until_ms,
                before: query.before,
                through: query.through,
                limit: query.limit,
            },
        )
        .map_err(|_| Refusal::UNAVAILABLE)?;
        let next_before = page.facts.last().map(|fact| fact.sequence);
        let facts = page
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
        Ok(SourcePage {
            facts,
            next_before,
            through: page.through,
            has_more: page.has_more,
            gap: page.gap,
            retained_from_unix_ms: None,
        })
    }
}

pub(super) struct ExecutorDecisionSource<'a> {
    pub conn: &'a rusqlite::Connection,
}

impl DecisionSource for ExecutorDecisionSource<'_> {
    fn page(&self, query: &SourceQuery<'_>) -> Result<SourcePage, Refusal> {
        let page = executor_decision_page(
            self.conn,
            ExecutorDecisionWindow {
                scopes_json: query.scopes_json,
                masks_json: query.masks_json,
                filter_json: query.filter_json,
                from_ms: query.from_ms,
                until_ms: query.until_ms,
                before: query.before,
                through: query.through,
                limit: query.limit,
            },
        )
        .map_err(|_| Refusal::UNAVAILABLE)?;
        let next_before = page.facts.last().map(|fact| fact.sequence);
        let facts = page
            .facts
            .into_iter()
            .filter_map(|fact| {
                let kind = match fact.kind.as_str() {
                    "permission" => DecisionKind::Permission,
                    "choice" => DecisionKind::Choice,
                    _ => return None,
                };
                let outcome = match fact.outcome.as_str() {
                    "allowed_once" => DecisionOutcome::AllowedOnce,
                    "denied" => DecisionOutcome::Denied,
                    "selected" => DecisionOutcome::Selected,
                    "declined" => DecisionOutcome::Declined,
                    "expired" => DecisionOutcome::Expired,
                    "released" => DecisionOutcome::Released,
                    _ => return None,
                };
                let target = DecisionTarget {
                    selector: Some(Selector::Execution(ExecutionRef {
                        session: Some(SessionRef {
                            node: fact.node,
                            session_id: fact.session_id,
                        }),
                        generation: fact.generation,
                        turn_id: fact.turn_id,
                    })),
                };
                let event_id = Sha256::digest(fact.receipt_id.as_bytes()).to_vec();
                let actor_ref =
                    Sha256::digest(format!("actor:{}:{}", query.source_id, fact.actor).as_bytes())
                        .to_vec();
                let delegation_ref = fact.delegation_ref.map(|d| d.into_bytes());
                Some(DecisionFact {
                    event_id,
                    target: Some(target.clone()),
                    kind: kind.into(),
                    outcome: outcome.into(),
                    settled_unix_ms: fact.settled_at,
                    display_actor: None,
                    evidence: Some(DecisionEvidence {
                        request: Some(RequestRef {
                            source_id: query.source_id.to_owned(),
                            target: Some(target),
                            request_id: fact.request_id.into_bytes(),
                            revision: fact.receipt_id.into_bytes(),
                        }),
                        actor_ref,
                        delegation_ref,
                    }),
                })
            })
            .collect();
        Ok(SourcePage {
            facts,
            next_before,
            through: page.through,
            has_more: page.has_more,
            gap: page.gap,
            retained_from_unix_ms: None,
        })
    }
}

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
        let (filter, is_execution) = match request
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
                (
                    json!({
                        "node": endpoint.node,
                        "endpoint": endpoint.endpoint,
                        "state_epoch": endpoint.state_epoch,
                        "incarnation": endpoint.incarnation,
                    }),
                    false,
                )
            }
            Some(Selector::Execution(execution)) => {
                let Some(session) = execution.session.as_ref() else {
                    return Ok(status(Status::Invalid));
                };
                if execution.generation == 0
                    || !super::authority::valid_node(&session.node)
                    || !super::authority::valid_endpoint(&session.node, &session.session_id)
                    || execution.turn_id.as_deref().is_some_and(|t| {
                        t.is_empty() || t.len() > 128 || t.chars().any(char::is_control)
                    })
                {
                    return Ok(status(Status::Invalid));
                }
                let target = Scope::Session {
                    node: session.node.clone(),
                    endpoint: session.session_id.clone(),
                };
                if state.node_masked(&session.node) || !scope_contained(&target, &scopes) {
                    return Ok(status(Status::Denied));
                }
                (
                    json!({
                        "node": session.node,
                        "session_id": session.session_id,
                        "generation": execution.generation,
                        "turn_id": execution.turn_id,
                    }),
                    true,
                )
            }
            None if request.filter.is_some() => return Ok(status(Status::Invalid)),
            None => (serde_json::Value::Null, false),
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
        let (from_ms, until_ms, before, through) = if request.cursor.is_empty() {
            let (from, until) =
                requested_window.unwrap_or((now.saturating_sub(QUERY_WINDOW).max(0), now));
            (from, until, None, None)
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
                cursor.before,
                Some(cursor.through),
            )
        };
        let scope_json = serde_json::to_string(&scopes).map_err(|_| Refusal::UNAVAILABLE)?;
        let masks_json = serde_json::to_string(&masks).map_err(|_| Refusal::UNAVAILABLE)?;
        let filter_json = filter.to_string();
        let query = SourceQuery {
            source_id: &request.source_id,
            scopes_json: &scope_json,
            masks_json: &masks_json,
            filter_json: &filter_json,
            from_ms,
            until_ms,
            before,
            through,
            limit: request.page_size,
        };
        let page = if is_execution {
            ExecutorDecisionSource { conn: &state.conn }.page(&query)?
        } else {
            HeldDeclineSource { conn: &state.conn }.page(&query)?
        };
        if page.gap {
            return Ok(DecisionPage {
                source_id: request.source_id,
                ..status(Status::Gap)
            });
        }
        let mut response = DecisionPage {
            source_id: request.source_id,
            status: Status::Complete.into(),
            retained_from_unix_ms: page.retained_from_unix_ms,
            ..Default::default()
        };
        response.facts = page.facts;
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
                    before: Some(page.next_before.ok_or(Refusal::UNAVAILABLE)?),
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

    pub(super) async fn fleet_decision_history(
        self: &Arc<Self>,
        record_id: &str,
        remote_sources: &[Arc<dyn FanoutSource>],
        request: FleetDecisionRequest,
    ) -> Result<FleetDecisionResponse, Refusal> {
        let masked_nodes: HashSet<String> = {
            let state = self.authority.locked()?;
            let record = state.command_record(record_id)?;
            if !record.grants.has_permission(Permission::History)
                || !record.grants.has_permission(Permission::ObserveFull)
            {
                return Err(Refusal::FORBIDDEN);
            }
            let scopes = match &record.grants {
                Grants::Owner => vec![Scope::Fleet],
                Grants::Granted { scope, .. } | Grants::Machine { scope, .. } => scope.clone(),
                Grants::Delegated { .. } | Grants::Community => return Err(Refusal::FORBIDDEN),
            };
            if let Some(selector) = request.filter.as_ref().and_then(|f| f.selector.as_ref()) {
                let (node, endpoint) = match selector {
                    Selector::Endpoint(ep) => (&ep.node, &ep.endpoint),
                    Selector::Execution(ex) => match ex.session.as_ref() {
                        Some(s) => (&s.node, &s.session_id),
                        None => return Err(Refusal::INVALID),
                    },
                };
                let target = Scope::Session {
                    node: node.clone(),
                    endpoint: endpoint.clone(),
                };
                if state.node_masked(node) || !scope_contained(&target, &scopes) {
                    return Err(Refusal::FORBIDDEN);
                }
            }
            state
                .decision_history_masks()
                .into_iter()
                .map(str::to_owned)
                .collect()
        };

        let mut sources: Vec<Arc<dyn FanoutSource>> = Vec::with_capacity(1 + remote_sources.len());
        sources.push(Arc::new(LocalAuthoritySource {
            issuer: Arc::clone(self),
            record_id: record_id.to_owned(),
        }));
        for remote in remote_sources {
            if masked_nodes.contains(remote.source_id()) {
                sources.push(Arc::new(DeniedSource(remote.source_id().to_owned())));
            } else {
                sources.push(Arc::clone(remote));
            }
        }

        let response = fan_out_decision_history(&sources, request).await;

        // Post-read recheck: fail closed if the caller's grant was revoked or downgraded during fan-out.
        {
            let state = self.authority.locked()?;
            let record = state.command_record(record_id)?;
            if !record.grants.has_permission(Permission::History)
                || !record.grants.has_permission(Permission::ObserveFull)
            {
                return Err(Refusal::FORBIDDEN);
            }
        }

        Ok(response)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CoverageStatus {
    Complete,
    More,
    Gap,
    RetentionFloor,
    ResetRequired,
    Unavailable,
    Denied,
    Unsupported,
    Invalid,
}

impl CoverageStatus {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::More => "more",
            Self::Gap => "gap",
            Self::RetentionFloor => "retention_floor",
            Self::ResetRequired => "reset_required",
            Self::Unavailable => "unavailable",
            Self::Denied => "denied",
            Self::Unsupported => "unsupported",
            Self::Invalid => "invalid",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct FleetDecisionRequest {
    pub filter: Option<DecisionTarget>,
    pub page_size: u32,
    pub cursors: BTreeMap<String, Vec<u8>>,
    pub sources: Option<Vec<String>>,
    pub from_unix_ms: Option<i64>,
    pub until_unix_ms: Option<i64>,
}

#[derive(Clone, Debug, PartialEq)]
pub(super) struct SourceDecisionPage {
    pub source_id: String,
    pub status: CoverageStatus,
    pub facts: Vec<DecisionFact>,
    pub next_cursor: Option<Vec<u8>>,
    pub retained_from_unix_ms: Option<i64>,
}

#[derive(Clone, Debug, PartialEq)]
pub(super) struct FleetDecisionResponse {
    pub sources: Vec<SourceDecisionPage>,
}

pub(super) trait FanoutSource: Send + Sync {
    fn source_id(&self) -> &str;
    fn page(
        &self,
        request: DecisionPageRequest,
    ) -> Pin<Box<dyn Future<Output = Result<DecisionPage, Refusal>> + Send + '_>>;
}

pub(super) struct LocalAuthoritySource {
    pub issuer: Arc<Issuer>,
    pub record_id: String,
}

impl FanoutSource for LocalAuthoritySource {
    fn source_id(&self) -> &str {
        &self.issuer.config.public_origin
    }

    fn page(
        &self,
        request: DecisionPageRequest,
    ) -> Pin<Box<dyn Future<Output = Result<DecisionPage, Refusal>> + Send + '_>> {
        Box::pin(async move { self.issuer.held_decision_history(&self.record_id, request) })
    }
}

struct DeniedSource(String);

impl FanoutSource for DeniedSource {
    fn source_id(&self) -> &str {
        &self.0
    }

    fn page(
        &self,
        _request: DecisionPageRequest,
    ) -> Pin<Box<dyn Future<Output = Result<DecisionPage, Refusal>> + Send + '_>> {
        Box::pin(async move { Ok(status(Status::Denied)) })
    }
}

#[allow(dead_code)]
pub(super) struct GrpcDecisionSource {
    pub source_id: String,
    pub channel: tonic::transport::Channel,
    pub timeout: Duration,
}

impl FanoutSource for GrpcDecisionSource {
    fn source_id(&self) -> &str {
        &self.source_id
    }

    fn page(
        &self,
        request: DecisionPageRequest,
    ) -> Pin<Box<dyn Future<Output = Result<DecisionPage, Refusal>> + Send + '_>> {
        Box::pin(async move {
            let mut client = DecisionHistoryClient::new(self.channel.clone());
            match tokio::time::timeout(self.timeout, client.page(tonic::Request::new(request)))
                .await
            {
                Ok(Ok(resp)) => Ok(resp.into_inner()),
                Ok(Err(err)) => match err.code() {
                    tonic::Code::PermissionDenied | tonic::Code::Unauthenticated => {
                        Ok(status(Status::Denied))
                    }
                    tonic::Code::Unimplemented => Ok(status(Status::Unsupported)),
                    tonic::Code::InvalidArgument => Ok(status(Status::Invalid)),
                    _ => Err(Refusal::UNAVAILABLE),
                },
                Err(_) => Err(Refusal::UNAVAILABLE),
            }
        })
    }
}

pub(super) async fn fan_out_decision_history(
    sources: &[Arc<dyn FanoutSource>],
    request: FleetDecisionRequest,
) -> FleetDecisionResponse {
    let invalid_window = match (request.from_unix_ms, request.until_unix_ms) {
        (Some(from), Some(until)) => from < 0 || from >= until || until - from > QUERY_WINDOW,
        (None, None) => false,
        _ => true,
    };
    let invalid_request = !(1..=50).contains(&request.page_size)
        || invalid_window
        || request.cursors.values().any(|c| c.len() > 4096);

    let by_id: BTreeMap<String, Arc<dyn FanoutSource>> = sources
        .iter()
        .map(|src| (src.source_id().to_owned(), Arc::clone(src)))
        .collect();

    let requested_ids: Vec<String> = match &request.sources {
        Some(list) => {
            let mut seen = HashSet::new();
            let mut ids = Vec::new();
            for id in list {
                if seen.insert(id.clone()) {
                    ids.push(id.clone());
                }
            }
            ids.sort();
            ids
        }
        None => by_id.keys().cloned().collect(),
    };

    if invalid_request {
        return FleetDecisionResponse {
            sources: requested_ids
                .into_iter()
                .map(|source_id| SourceDecisionPage {
                    source_id,
                    status: CoverageStatus::Invalid,
                    facts: Vec::new(),
                    next_cursor: None,
                    retained_from_unix_ms: None,
                })
                .collect(),
        };
    }

    let futures = requested_ids.into_iter().map(|source_id| {
        let src = by_id.get(&source_id).cloned();
        let prev_cursor = request.cursors.get(&source_id).cloned().unwrap_or_default();
        let page_req = DecisionPageRequest {
            source_id: source_id.clone(),
            filter: request.filter.clone(),
            page_size: request.page_size,
            cursor: prev_cursor.clone(),
            from_unix_ms: request.from_unix_ms,
            until_unix_ms: request.until_unix_ms,
        };
        let requested_from = request.from_unix_ms;
        async move {
            let Some(src) = src else {
                return SourceDecisionPage {
                    source_id,
                    status: CoverageStatus::Unavailable,
                    facts: Vec::new(),
                    next_cursor: (!prev_cursor.is_empty()).then_some(prev_cursor),
                    retained_from_unix_ms: None,
                };
            };
            match src.page(page_req).await {
                Ok(page) => {
                    let parsed = Status::try_from(page.status).unwrap_or(Status::Unavailable);
                    match parsed {
                        Status::Denied => SourceDecisionPage {
                            source_id,
                            status: CoverageStatus::Denied,
                            facts: Vec::new(),
                            next_cursor: None,
                            retained_from_unix_ms: None,
                        },
                        Status::Unavailable | Status::Unspecified => SourceDecisionPage {
                            source_id,
                            status: CoverageStatus::Unavailable,
                            facts: Vec::new(),
                            next_cursor: (!prev_cursor.is_empty()).then_some(prev_cursor),
                            retained_from_unix_ms: None,
                        },
                        Status::ResetRequired => SourceDecisionPage {
                            source_id,
                            status: CoverageStatus::ResetRequired,
                            facts: Vec::new(),
                            next_cursor: None,
                            retained_from_unix_ms: None,
                        },
                        Status::Unsupported => SourceDecisionPage {
                            source_id,
                            status: CoverageStatus::Unsupported,
                            facts: Vec::new(),
                            next_cursor: None,
                            retained_from_unix_ms: None,
                        },
                        Status::Invalid => SourceDecisionPage {
                            source_id,
                            status: CoverageStatus::Invalid,
                            facts: Vec::new(),
                            next_cursor: None,
                            retained_from_unix_ms: None,
                        },
                        Status::Gap => SourceDecisionPage {
                            source_id,
                            status: CoverageStatus::Gap,
                            facts: page.facts,
                            next_cursor: (!page.next_cursor.is_empty()).then_some(page.next_cursor),
                            retained_from_unix_ms: page.retained_from_unix_ms,
                        },
                        Status::More => SourceDecisionPage {
                            source_id,
                            status: CoverageStatus::More,
                            facts: page.facts,
                            next_cursor: (!page.next_cursor.is_empty()).then_some(page.next_cursor),
                            retained_from_unix_ms: page.retained_from_unix_ms,
                        },
                        Status::Complete => {
                            let hit_floor = page.retained_from_unix_ms.is_some_and(|floor| {
                                requested_from.is_some_and(|from| from < floor)
                            });
                            SourceDecisionPage {
                                source_id,
                                status: if hit_floor {
                                    CoverageStatus::RetentionFloor
                                } else {
                                    CoverageStatus::Complete
                                },
                                facts: page.facts,
                                next_cursor: None,
                                retained_from_unix_ms: page.retained_from_unix_ms,
                            }
                        }
                    }
                }
                Err(err) if err == Refusal::FORBIDDEN || err == Refusal::UNAUTHENTICATED => {
                    SourceDecisionPage {
                        source_id,
                        status: CoverageStatus::Denied,
                        facts: Vec::new(),
                        next_cursor: None,
                        retained_from_unix_ms: None,
                    }
                }
                Err(_) => SourceDecisionPage {
                    source_id,
                    status: CoverageStatus::Unavailable,
                    facts: Vec::new(),
                    next_cursor: (!prev_cursor.is_empty()).then_some(prev_cursor),
                    retained_from_unix_ms: None,
                },
            }
        }
    });

    let mut pages = futures_util::future::join_all(futures).await;
    pages.sort_by(|a, b| a.source_id.cmp(&b.source_id));
    FleetDecisionResponse { sources: pages }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct MeteredMemorySource {
        rows: Vec<(i64, i64, String, String, u64)>,
        inspections: AtomicUsize,
        bytes_read: AtomicUsize,
    }

    impl MeteredMemorySource {
        fn new(n: usize) -> Self {
            let rows = (1..=n as i64)
                .map(|seq| {
                    (
                        seq,
                        1_700_000_000_000 + seq * 1000,
                        "node-a".to_owned(),
                        "sess-1".to_owned(),
                        1,
                    )
                })
                .collect();
            Self {
                rows,
                inspections: AtomicUsize::new(0),
                bytes_read: AtomicUsize::new(0),
            }
        }
    }

    impl DecisionSource for MeteredMemorySource {
        fn page(&self, query: &SourceQuery<'_>) -> Result<SourcePage, Refusal> {
            let through = query.through.unwrap_or(self.rows.len() as i64);
            let upper = query.before.unwrap_or(through.saturating_add(1));
            // Direct newest-first indexed slice by `seq < upper` (never scans older rows).
            let end_idx = self
                .rows
                .partition_point(|(seq, _, _, _, _)| *seq < upper && *seq <= through);
            let limit = query.limit.clamp(1, 50) as usize;
            let mut facts = Vec::with_capacity(limit);
            let mut has_more = false;
            let mut next_before = None;
            for (seq, settled, node, sess, gen_num) in self.rows[..end_idx].iter().rev() {
                self.inspections.fetch_add(1, Ordering::Relaxed);
                self.bytes_read
                    .fetch_add(node.len() + sess.len() + 32, Ordering::Relaxed);
                if facts.len() == limit {
                    has_more = true;
                    break;
                }
                next_before = Some(*seq);
                facts.push(DecisionFact {
                    event_id: seq.to_be_bytes().to_vec(),
                    target: Some(DecisionTarget {
                        selector: Some(Selector::Execution(ExecutionRef {
                            session: Some(SessionRef {
                                node: node.clone(),
                                session_id: sess.clone(),
                            }),
                            generation: *gen_num,
                            turn_id: Some("turn-1".into()),
                        })),
                    }),
                    kind: DecisionKind::Permission.into(),
                    outcome: DecisionOutcome::AllowedOnce.into(),
                    settled_unix_ms: *settled,
                    display_actor: None,
                    evidence: None,
                });
            }
            Ok(SourcePage {
                facts,
                next_before,
                through,
                has_more,
                gap: false,
                retained_from_unix_ms: None,
            })
        }
    }

    #[test]
    fn size_agnostic_newest_first_before_cursor_is_constant_cost_across_history_lengths() {
        let trace = |n: usize| {
            let src = MeteredMemorySource::new(n);
            let p1 = src
                .page(&SourceQuery {
                    source_id: "src-1",
                    scopes_json: r#"[{"kind":"fleet"}]"#,
                    masks_json: "[]",
                    filter_json: "null",
                    from_ms: 0,
                    until_ms: i64::MAX,
                    before: None,
                    through: None,
                    limit: 5,
                })
                .unwrap();
            let p2 = src
                .page(&SourceQuery {
                    source_id: "src-1",
                    scopes_json: r#"[{"kind":"fleet"}]"#,
                    masks_json: "[]",
                    filter_json: "null",
                    from_ms: 0,
                    until_ms: i64::MAX,
                    before: p1.next_before,
                    through: Some(p1.through),
                    limit: 5,
                })
                .unwrap();
            assert_eq!(p1.facts.len(), 5);
            assert_eq!(p2.facts.len(), 5);
            assert!(
                p1.facts[0].settled_unix_ms > p2.facts[0].settled_unix_ms,
                "pages must be newest-first"
            );
            (
                src.inspections.load(Ordering::Relaxed),
                src.bytes_read.load(Ordering::Relaxed),
            )
        };
        assert_eq!(trace(64), trace(50_000));
    }

    #[test]
    fn executor_decision_source_enforces_scope_masks_newest_first_and_no_review_detail() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE audit(sequence INTEGER PRIMARY KEY, receipt_id TEXT, request_id TEXT, at INTEGER,
                action TEXT, node TEXT, endpoint TEXT, decision_fact TEXT);",
        )
        .unwrap();
        let insert = |seq: i64,
                      action: &str,
                      node: &str,
                      session_id: &str,
                      kind: &str,
                      outcome: &str,
                      at: i64| {
            let fact = serde_json::json!({
                "kind": kind,
                "outcome": outcome,
                "node": node,
                "session_id": session_id,
                "generation": 1,
                "turn_id": "turn-1",
                "settled_unix_ms": at,
                "actor": "owner-1",
            })
            .to_string();
            conn.execute(
                "INSERT INTO audit VALUES (?1,?2,?3,?4,?5,?6,NULL,?7)",
                rusqlite::params![
                    seq,
                    format!("r-{seq}"),
                    format!("req-{seq}"),
                    at / 1000,
                    action,
                    node,
                    fact
                ],
            )
            .unwrap();
        };
        insert(
            1,
            "command_decide",
            "node-a",
            "sess-1",
            "permission",
            "allowed_once",
            10_000,
        );
        insert(
            2,
            "remote_executor_outcome",
            "node-b",
            "sess-2",
            "permission",
            "denied",
            20_000,
        );
        insert(
            3,
            "command_choose",
            "node-a",
            "sess-1",
            "choice",
            "selected",
            30_000,
        );
        insert(
            4,
            "command_choose",
            "node-a",
            "sess-other",
            "choice",
            "expired",
            40_000,
        );

        let src = ExecutorDecisionSource { conn: &conn };
        let scopes = r#"[{"kind":"session","node":"node-a","endpoint":"sess-1"}]"#;
        let p1 = src
            .page(&SourceQuery {
                source_id: "https://mc.test",
                scopes_json: scopes,
                masks_json: "[]",
                filter_json: "null",
                from_ms: 0,
                until_ms: 100_000,
                before: None,
                through: None,
                limit: 1,
            })
            .unwrap();
        assert_eq!(p1.facts.len(), 1);
        assert!(p1.has_more);
        assert_eq!(p1.facts[0].kind, i32::from(DecisionKind::Choice));
        assert_eq!(p1.facts[0].outcome, i32::from(DecisionOutcome::Selected));
        assert_eq!(p1.facts[0].settled_unix_ms, 30_000);
        assert!(p1.facts[0].display_actor.is_none());
        let ev = p1.facts[0].evidence.as_ref().unwrap();
        assert_eq!(ev.request.as_ref().unwrap().source_id, "https://mc.test");

        let p2 = src
            .page(&SourceQuery {
                source_id: "https://mc.test",
                scopes_json: scopes,
                masks_json: "[]",
                filter_json: "null",
                from_ms: 0,
                until_ms: 100_000,
                before: p1.next_before,
                through: Some(p1.through),
                limit: 1,
            })
            .unwrap();
        assert_eq!(p2.facts.len(), 1);
        assert!(!p2.has_more);
        assert_eq!(p2.facts[0].kind, i32::from(DecisionKind::Permission));
        assert_eq!(p2.facts[0].outcome, i32::from(DecisionOutcome::AllowedOnce));
        assert_eq!(p2.facts[0].settled_unix_ms, 10_000);

        // Node masking hides node-a completely.
        let masked = src
            .page(&SourceQuery {
                source_id: "https://mc.test",
                scopes_json: r#"[{"kind":"fleet"}]"#,
                masks_json: r#"["node-a"]"#,
                filter_json: "null",
                from_ms: 0,
                until_ms: 100_000,
                before: None,
                through: None,
                limit: 10,
            })
            .unwrap();
        assert_eq!(masked.facts.len(), 1);
        assert_eq!(masked.facts[0].settled_unix_ms, 20_000);
    }

    #[tokio::test]
    async fn issuer_held_decision_history_enforces_permissions_scope_masks_and_cursor_binding() {
        let oidc =
            crate::enroll_oidc::signed_fixture::Fixture::new_at(crate::storage::now_epoch_secs())
                .await;
        let dir = tempfile::tempdir().unwrap();
        let (issuer, _fixture, _double) =
            crate::mission_control::tests::command_double_transport_fixture(&oidc, &dir).await;
        let (owner, native, delegated) =
            crate::mission_control::tests::transport_owner_records(&issuer, &oidc.issuer());
        let at = super::super::command::now_ms();
        {
            let state = issuer.authority.locked().unwrap();
            let insert = |seq: i64,
                          action: &str,
                          node: &str,
                          session_id: &str,
                          kind: &str,
                          outcome: &str,
                          settled: i64| {
                let fact = serde_json::json!({
                    "kind": kind,
                    "outcome": outcome,
                    "node": node,
                    "session_id": session_id,
                    "generation": 1,
                    "turn_id": "turn-1",
                    "settled_unix_ms": settled,
                    "actor": "owner-1",
                })
                .to_string();
                state
                    .conn
                    .execute(
                        "INSERT INTO audit(sequence, receipt_id, request_id, at, action, node, endpoint, decision_fact)
                         VALUES (?1,?2,?3,?4,?5,?6,NULL,?7)",
                        rusqlite::params![
                            seq,
                            format!("rcpt-{seq}"),
                            format!("req-{seq}"),
                            settled / 1000,
                            action,
                            node,
                            fact
                        ],
                    )
                    .unwrap();
            };
            insert(
                101,
                "command_decide",
                "fixture.node",
                "claude-1@fixture.node",
                "permission",
                "allowed_once",
                at - 500,
            );
            insert(
                102,
                "command_choose",
                "fixture.node",
                "claude-1@fixture.node",
                "choice",
                "selected",
                at - 100,
            );
            insert(
                103,
                "command_decide",
                "other.node",
                "other@other.node",
                "permission",
                "denied",
                at - 50,
            );
        }

        let exec_req =
            |node: &str, session_id: &str, cursor: Vec<u8>, page_size: u32| DecisionPageRequest {
                source_id: issuer.config.public_origin.clone(),
                filter: Some(DecisionTarget {
                    selector: Some(Selector::Execution(ExecutionRef {
                        session: Some(SessionRef {
                            node: node.into(),
                            session_id: session_id.into(),
                        }),
                        generation: 1,
                        turn_id: None,
                    })),
                }),
                page_size,
                cursor,
                from_unix_ms: Some(at - 10_000),
                until_unix_ms: Some(at + 10_000),
            };

        // Missing History (Delegated) -> Denied without metadata.
        let denied = issuer
            .held_decision_history(
                &delegated.record.record_id,
                exec_req("fixture.node", "claude-1@fixture.node", vec![], 10),
            )
            .unwrap();
        assert_eq!(denied.status, i32::from(Status::Denied));
        assert!(denied.source_id.is_empty() && denied.facts.is_empty());

        // History without ObserveFull -> Denied without metadata.
        issuer
            .authority
            .edit_fixture_record(&delegated.record.record_id, |record| {
                record.grants = Grants::Granted {
                    preset: None,
                    permissions: vec![Permission::History],
                    scope: vec![Scope::Fleet],
                    grant_name: "hist-only".into(),
                };
            });
        let denied = issuer
            .held_decision_history(
                &delegated.record.record_id,
                exec_req("fixture.node", "claude-1@fixture.node", vec![], 10),
            )
            .unwrap();
        assert_eq!(denied.status, i32::from(Status::Denied));
        assert!(denied.source_id.is_empty() && denied.facts.is_empty());

        // History + ObserveFull scoped to fixture.node/claude-1@fixture.node, querying other.node -> Denied without metadata.
        issuer
            .authority
            .edit_fixture_record(&delegated.record.record_id, |record| {
                record.grants = Grants::Granted {
                    preset: None,
                    permissions: vec![Permission::History, Permission::ObserveFull],
                    scope: vec![Scope::Session {
                        node: "fixture.node".into(),
                        endpoint: "claude-1@fixture.node".into(),
                    }],
                    grant_name: "scoped".into(),
                };
            });
        let out_of_scope = issuer
            .held_decision_history(
                &delegated.record.record_id,
                exec_req("other.node", "other@other.node", vec![], 10),
            )
            .unwrap();
        assert_eq!(out_of_scope.status, i32::from(Status::Denied));
        assert!(out_of_scope.source_id.is_empty() && out_of_scope.facts.is_empty());

        // Native (Owner) pages newest-first across ExecutionRef facts.
        let p1 = issuer
            .held_decision_history(
                &native.record.record_id,
                exec_req("fixture.node", "claude-1@fixture.node", vec![], 1),
            )
            .unwrap();
        assert_eq!(p1.status, i32::from(Status::More));
        assert_eq!(p1.source_id, issuer.config.public_origin);
        assert_eq!(p1.facts.len(), 1);
        assert_eq!(p1.facts[0].kind, i32::from(DecisionKind::Choice));
        assert_eq!(p1.facts[0].outcome, i32::from(DecisionOutcome::Selected));
        assert!(p1.facts[0].display_actor.is_none());
        assert!(!p1.next_cursor.is_empty());

        // Policy generation change invalidates cursor -> ResetRequired without metadata.
        issuer
            .authority
            .edit_fixture_record(&native.record.record_id, |record| {
                record.policy_generation += 1;
            });
        let reset = issuer
            .held_decision_history(
                &native.record.record_id,
                exec_req(
                    "fixture.node",
                    "claude-1@fixture.node",
                    p1.next_cursor.clone(),
                    1,
                ),
            )
            .unwrap();
        assert_eq!(reset.status, i32::from(Status::ResetRequired));
        assert!(reset.source_id.is_empty() && reset.facts.is_empty());

        // Re-start from page 1 and advance to page 2 -> Complete with older Permission fact.
        let p1 = issuer
            .held_decision_history(
                &native.record.record_id,
                exec_req("fixture.node", "claude-1@fixture.node", vec![], 1),
            )
            .unwrap();
        assert_eq!(p1.status, i32::from(Status::More));
        let p2 = issuer
            .held_decision_history(
                &native.record.record_id,
                exec_req("fixture.node", "claude-1@fixture.node", p1.next_cursor, 1),
            )
            .unwrap();
        assert_eq!(p2.status, i32::from(Status::Complete));
        assert_eq!(p2.facts.len(), 1);
        assert_eq!(p2.facts[0].kind, i32::from(DecisionKind::Permission));
        assert_eq!(p2.facts[0].outcome, i32::from(DecisionOutcome::AllowedOnce));
        assert!(p2.facts[0].settled_unix_ms < p1.facts[0].settled_unix_ms);

        // Node masking fails closed -> Denied without metadata.
        issuer
            .authority
            .set_node_masked("fixture.node", true)
            .unwrap();
        let masked = issuer
            .held_decision_history(
                &native.record.record_id,
                exec_req("fixture.node", "claude-1@fixture.node", vec![], 10),
            )
            .unwrap();
        assert_eq!(masked.status, i32::from(Status::Denied));
        assert!(masked.source_id.is_empty() && masked.facts.is_empty());

        // Revocation fails closed -> Unauthenticated refusal (mapped to Denied at gRPC layer).
        issuer.authority.revoke(&owner.record.record_id).unwrap();
        let revoked = issuer.held_decision_history(
            &native.record.record_id,
            exec_req("fixture.node", "claude-1@fixture.node", vec![], 10),
        );
        assert!(revoked.is_err());
    }

    struct ScriptedFanoutSource {
        id: String,
        handler: Box<dyn Fn(DecisionPageRequest) -> Result<DecisionPage, Refusal> + Send + Sync>,
    }

    impl FanoutSource for ScriptedFanoutSource {
        fn source_id(&self) -> &str {
            &self.id
        }

        fn page(
            &self,
            request: DecisionPageRequest,
        ) -> Pin<Box<dyn Future<Output = Result<DecisionPage, Refusal>> + Send + '_>> {
            let res = (self.handler)(request);
            Box::pin(async move { res })
        }
    }

    struct MeteredFanoutSource {
        id: String,
        inner: MeteredMemorySource,
    }

    impl FanoutSource for MeteredFanoutSource {
        fn source_id(&self) -> &str {
            &self.id
        }

        fn page(
            &self,
            request: DecisionPageRequest,
        ) -> Pin<Box<dyn Future<Output = Result<DecisionPage, Refusal>> + Send + '_>> {
            Box::pin(async move {
                let before = if request.cursor.is_empty() {
                    None
                } else {
                    Some(i64::from_be_bytes(
                        request
                            .cursor
                            .as_slice()
                            .try_into()
                            .map_err(|_| Refusal::INVALID)?,
                    ))
                };
                let page = self.inner.page(&SourceQuery {
                    source_id: &self.id,
                    scopes_json: r#"[{"kind":"fleet"}]"#,
                    masks_json: "[]",
                    filter_json: "null",
                    from_ms: request.from_unix_ms.unwrap_or(0),
                    until_ms: request.until_unix_ms.unwrap_or(i64::MAX),
                    before,
                    through: Some(self.inner.rows.len() as i64),
                    limit: request.page_size,
                })?;
                Ok(DecisionPage {
                    source_id: self.id.clone(),
                    status: if page.has_more {
                        Status::More.into()
                    } else {
                        Status::Complete.into()
                    },
                    facts: page.facts,
                    next_cursor: page
                        .next_before
                        .filter(|_| page.has_more)
                        .map(|seq| seq.to_be_bytes().to_vec())
                        .unwrap_or_default(),
                    retained_from_unix_ms: page.retained_from_unix_ms,
                })
            })
        }
    }

    fn test_fact(id: &[u8], settled_unix_ms: i64) -> DecisionFact {
        DecisionFact {
            event_id: id.to_vec(),
            target: Some(DecisionTarget {
                selector: Some(Selector::Execution(ExecutionRef {
                    session: Some(SessionRef {
                        node: "node-a".into(),
                        session_id: "sess-1".into(),
                    }),
                    generation: 1,
                    turn_id: Some("turn-1".into()),
                })),
            }),
            kind: DecisionKind::Permission.into(),
            outcome: DecisionOutcome::AllowedOnce.into(),
            settled_unix_ms,
            display_actor: None,
            evidence: None,
        }
    }

    #[tokio::test]
    async fn cross_source_fanout_surfaces_explicit_coverage_without_global_order() {
        let src_a: Arc<dyn FanoutSource> = Arc::new(ScriptedFanoutSource {
            id: "src-a".into(),
            handler: Box::new(|req| {
                if req.cursor.is_empty() {
                    Ok(DecisionPage {
                        source_id: "src-a".into(),
                        status: Status::More.into(),
                        facts: vec![test_fact(b"a-2", 5_000)],
                        next_cursor: b"cur-a1".to_vec(),
                        retained_from_unix_ms: Some(1_000),
                    })
                } else {
                    Ok(DecisionPage {
                        source_id: "src-a".into(),
                        status: Status::Complete.into(),
                        facts: vec![test_fact(b"a-1", 1_500)],
                        next_cursor: Vec::new(),
                        retained_from_unix_ms: Some(1_000),
                    })
                }
            }),
        });
        let src_b: Arc<dyn FanoutSource> = Arc::new(ScriptedFanoutSource {
            id: "src-b".into(),
            handler: Box::new(|_| {
                Ok(DecisionPage {
                    source_id: "src-b".into(),
                    status: Status::Complete.into(),
                    facts: vec![test_fact(b"b-1", 9_000)],
                    next_cursor: Vec::new(),
                    retained_from_unix_ms: Some(4_000),
                })
            }),
        });
        let src_c: Arc<dyn FanoutSource> = Arc::new(ScriptedFanoutSource {
            id: "src-c".into(),
            handler: Box::new(|_| {
                Ok(DecisionPage {
                    source_id: "src-c".into(),
                    status: Status::Gap.into(),
                    facts: Vec::new(),
                    next_cursor: Vec::new(),
                    retained_from_unix_ms: Some(3_000),
                })
            }),
        });
        let src_d: Arc<dyn FanoutSource> = Arc::new(ScriptedFanoutSource {
            id: "src-d".into(),
            handler: Box::new(|_| Ok(status(Status::ResetRequired))),
        });
        let src_e: Arc<dyn FanoutSource> = Arc::new(ScriptedFanoutSource {
            id: "src-e".into(),
            handler: Box::new(|_| {
                Ok(DecisionPage {
                    source_id: "secret-leak".into(),
                    status: Status::Denied.into(),
                    facts: vec![test_fact(b"secret", 99_999)],
                    next_cursor: b"leak".to_vec(),
                    retained_from_unix_ms: Some(123),
                })
            }),
        });

        let resp = fan_out_decision_history(
            &[src_e, src_c, src_a.clone(), src_d, src_b],
            FleetDecisionRequest {
                page_size: 10,
                from_unix_ms: Some(1_000),
                until_unix_ms: Some(10_000),
                ..Default::default()
            },
        )
        .await;

        assert_eq!(resp.sources.len(), 5);
        // Deterministic per-source grouping, never merged into a fake global order.
        assert_eq!(resp.sources[0].source_id, "src-a");
        assert_eq!(resp.sources[0].status, CoverageStatus::More);
        assert_eq!(resp.sources[0].facts.len(), 1);
        assert_eq!(resp.sources[0].facts[0].settled_unix_ms, 5_000);
        assert_eq!(
            resp.sources[0].next_cursor.as_deref(),
            Some(b"cur-a1".as_slice())
        );

        assert_eq!(resp.sources[1].source_id, "src-b");
        assert_eq!(resp.sources[1].status, CoverageStatus::RetentionFloor);
        assert_eq!(resp.sources[1].retained_from_unix_ms, Some(4_000));
        assert_eq!(resp.sources[1].facts[0].settled_unix_ms, 9_000);

        assert_eq!(resp.sources[2].source_id, "src-c");
        assert_eq!(resp.sources[2].status, CoverageStatus::Gap);
        assert_eq!(resp.sources[2].retained_from_unix_ms, Some(3_000));

        assert_eq!(resp.sources[3].source_id, "src-d");
        assert_eq!(resp.sources[3].status, CoverageStatus::ResetRequired);
        assert!(resp.sources[3].facts.is_empty());

        // Denied discloses zero facts, zero cursors, zero retention metadata.
        assert_eq!(resp.sources[4].source_id, "src-e");
        assert_eq!(resp.sources[4].status, CoverageStatus::Denied);
        assert!(resp.sources[4].facts.is_empty());
        assert!(resp.sources[4].next_cursor.is_none());
        assert!(resp.sources[4].retained_from_unix_ms.is_none());

        // Advancing src-a using its opaque cursor finishes src-a cleanly.
        let mut cursors = BTreeMap::new();
        cursors.insert("src-a".into(), resp.sources[0].next_cursor.clone().unwrap());
        let p2 = fan_out_decision_history(
            &[src_a],
            FleetDecisionRequest {
                page_size: 10,
                cursors,
                from_unix_ms: Some(1_000),
                until_unix_ms: Some(10_000),
                ..Default::default()
            },
        )
        .await;
        assert_eq!(p2.sources[0].status, CoverageStatus::Complete);
        assert_eq!(p2.sources[0].facts[0].settled_unix_ms, 1_500);
        assert!(p2.sources[0].next_cursor.is_none());
    }

    #[tokio::test]
    async fn cross_source_fanout_preserves_cursor_across_outage_and_rejoin() {
        let b_online = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let src_a: Arc<dyn FanoutSource> = Arc::new(ScriptedFanoutSource {
            id: "src-a".into(),
            handler: Box::new(|req| {
                if req.cursor.is_empty() {
                    Ok(DecisionPage {
                        source_id: "src-a".into(),
                        status: Status::More.into(),
                        facts: vec![test_fact(b"a-2", 20_000)],
                        next_cursor: b"a-cur-1".to_vec(),
                        retained_from_unix_ms: None,
                    })
                } else {
                    Ok(DecisionPage {
                        source_id: "src-a".into(),
                        status: Status::Complete.into(),
                        facts: vec![test_fact(b"a-1", 10_000)],
                        next_cursor: Vec::new(),
                        retained_from_unix_ms: None,
                    })
                }
            }),
        });
        let b_flag = Arc::clone(&b_online);
        let src_b: Arc<dyn FanoutSource> = Arc::new(ScriptedFanoutSource {
            id: "src-b".into(),
            handler: Box::new(move |req| {
                if !b_flag.load(Ordering::SeqCst) {
                    return Err(Refusal::UNAVAILABLE);
                }
                if req.cursor.is_empty() {
                    Ok(DecisionPage {
                        source_id: "src-b".into(),
                        status: Status::More.into(),
                        facts: vec![test_fact(b"b-2", 25_000)],
                        next_cursor: b"b-cur-1".to_vec(),
                        retained_from_unix_ms: None,
                    })
                } else {
                    assert_eq!(req.cursor, b"b-cur-1");
                    Ok(DecisionPage {
                        source_id: "src-b".into(),
                        status: Status::Complete.into(),
                        facts: vec![test_fact(b"b-1", 15_000)],
                        next_cursor: Vec::new(),
                        retained_from_unix_ms: None,
                    })
                }
            }),
        });

        let sources = vec![src_a, src_b];
        let p1 = fan_out_decision_history(
            &sources,
            FleetDecisionRequest {
                page_size: 1,
                ..Default::default()
            },
        )
        .await;
        assert_eq!(p1.sources[0].status, CoverageStatus::More);
        assert_eq!(p1.sources[1].status, CoverageStatus::More);

        // Outage on src-b: src-a completes while src-b surfaces Unavailable and preserves its cursor.
        b_online.store(false, Ordering::SeqCst);
        let mut c2 = BTreeMap::new();
        c2.insert("src-a".into(), p1.sources[0].next_cursor.clone().unwrap());
        c2.insert("src-b".into(), p1.sources[1].next_cursor.clone().unwrap());
        let p2 = fan_out_decision_history(
            &sources,
            FleetDecisionRequest {
                page_size: 1,
                cursors: c2,
                ..Default::default()
            },
        )
        .await;
        assert_eq!(p2.sources[0].status, CoverageStatus::Complete);
        assert_eq!(p2.sources[0].facts[0].settled_unix_ms, 10_000);
        assert_eq!(p2.sources[1].status, CoverageStatus::Unavailable);
        assert!(p2.sources[1].facts.is_empty());
        assert_eq!(
            p2.sources[1].next_cursor.as_deref(),
            Some(b"b-cur-1".as_slice())
        );

        // Rejoin: querying src-b with its preserved cursor resumes cleanly.
        b_online.store(true, Ordering::SeqCst);
        let mut c3 = BTreeMap::new();
        c3.insert("src-b".into(), p2.sources[1].next_cursor.clone().unwrap());
        let p3 = fan_out_decision_history(
            &sources,
            FleetDecisionRequest {
                page_size: 1,
                cursors: c3,
                sources: Some(vec!["src-b".into()]),
                ..Default::default()
            },
        )
        .await;
        assert_eq!(p3.sources.len(), 1);
        assert_eq!(p3.sources[0].status, CoverageStatus::Complete);
        assert_eq!(p3.sources[0].facts[0].settled_unix_ms, 15_000);
        assert!(p3.sources[0].next_cursor.is_none());
    }

    #[tokio::test]
    async fn cross_source_fanout_size_agnostic_across_different_source_lengths() {
        let trace = |n_a: usize, n_b: usize| async move {
            let a = Arc::new(MeteredFanoutSource {
                id: "src-a".into(),
                inner: MeteredMemorySource::new(n_a),
            });
            let b = Arc::new(MeteredFanoutSource {
                id: "src-b".into(),
                inner: MeteredMemorySource::new(n_b),
            });
            let sources: Vec<Arc<dyn FanoutSource>> = vec![a.clone(), b.clone()];
            let p1 = fan_out_decision_history(
                &sources,
                FleetDecisionRequest {
                    page_size: 5,
                    ..Default::default()
                },
            )
            .await;
            let mut cursors = BTreeMap::new();
            cursors.insert("src-a".into(), p1.sources[0].next_cursor.clone().unwrap());
            cursors.insert("src-b".into(), p1.sources[1].next_cursor.clone().unwrap());
            let p2 = fan_out_decision_history(
                &sources,
                FleetDecisionRequest {
                    page_size: 5,
                    cursors,
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(p1.sources[0].facts.len(), 5);
            assert_eq!(p2.sources[1].facts.len(), 5);
            assert!(
                p1.sources[0].facts[0].settled_unix_ms > p2.sources[0].facts[0].settled_unix_ms
            );
            assert!(
                p1.sources[1].facts[0].settled_unix_ms > p2.sources[1].facts[0].settled_unix_ms
            );
            (
                a.inner.inspections.load(Ordering::Relaxed),
                a.inner.bytes_read.load(Ordering::Relaxed),
                b.inner.inspections.load(Ordering::Relaxed),
                b.inner.bytes_read.load(Ordering::Relaxed),
            )
        };
        assert_eq!(trace(64, 64).await, trace(64, 50_000).await);
    }

    struct LoopbackGrpcDecisionServer {
        page_response: DecisionPage,
    }

    #[tonic::async_trait]
    impl crate::session_reads::rpc::decision_history_server::DecisionHistory
        for LoopbackGrpcDecisionServer
    {
        async fn page(
            &self,
            _request: tonic::Request<DecisionPageRequest>,
        ) -> Result<tonic::Response<DecisionPage>, tonic::Status> {
            Ok(tonic::Response::new(self.page_response.clone()))
        }
    }

    #[tokio::test]
    async fn issuer_fleet_decision_history_fans_out_local_and_grpc_sources_and_enforces_revocation()
    {
        let oidc =
            crate::enroll_oidc::signed_fixture::Fixture::new_at(crate::storage::now_epoch_secs())
                .await;
        let dir = tempfile::tempdir().unwrap();
        let (issuer, _fixture, _double) =
            crate::mission_control::tests::command_double_transport_fixture(&oidc, &dir).await;
        let (owner, native, delegated) =
            crate::mission_control::tests::transport_owner_records(&issuer, &oidc.issuer());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        let at = super::super::command::now_ms();
        let server_task = tokio::spawn(async move {
            let svc =
                crate::session_reads::rpc::decision_history_server::DecisionHistoryServer::new(
                    LoopbackGrpcDecisionServer {
                        page_response: DecisionPage {
                            source_id: "remote.node".into(),
                            status: Status::Complete.into(),
                            facts: vec![test_fact(b"remote-1", at - 200)],
                            next_cursor: Vec::new(),
                            retained_from_unix_ms: Some(at - 60_000),
                        },
                    },
                );
            tonic::transport::Server::builder()
                .add_service(svc)
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        });

        let endpoint = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let remote: Arc<dyn FanoutSource> = Arc::new(GrpcDecisionSource {
            source_id: "remote.node".into(),
            channel: endpoint,
            timeout: Duration::from_secs(5),
        });

        // Delegated lacks History -> Denied upfront.
        let denied = issuer
            .fleet_decision_history(
                &delegated.record.record_id,
                &[Arc::clone(&remote)],
                FleetDecisionRequest {
                    page_size: 10,
                    ..Default::default()
                },
            )
            .await;
        assert_eq!(denied.unwrap_err(), Refusal::FORBIDDEN);

        // Native (Owner) fans out across local MC authority + remote gRPC source.
        let resp = issuer
            .fleet_decision_history(
                &native.record.record_id,
                &[Arc::clone(&remote)],
                FleetDecisionRequest {
                    page_size: 10,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(resp.sources.len(), 2);
        let remote_page = resp
            .sources
            .iter()
            .find(|s| s.source_id == "remote.node")
            .unwrap();
        assert_eq!(remote_page.status, CoverageStatus::Complete);
        assert_eq!(remote_page.facts.len(), 1);
        assert_eq!(remote_page.retained_from_unix_ms, Some(at - 60_000));

        // Revocation fails closed.
        issuer.authority.revoke(&owner.record.record_id).unwrap();
        let revoked = issuer
            .fleet_decision_history(
                &native.record.record_id,
                &[remote],
                FleetDecisionRequest {
                    page_size: 10,
                    ..Default::default()
                },
            )
            .await;
        assert!(revoked.is_err());

        server_task.abort();
        let _ = server_task.await;
    }
}
