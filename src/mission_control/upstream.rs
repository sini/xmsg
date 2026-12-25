use std::collections::{BTreeMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::attention::{self, ObservedCondition};
use super::cursor::Partition;
use super::hub::{Batch, Frozen, Hub, ReplayLimits, Reset, Sequenced, Snapshot};
use super::protocol::{
    ActivityAuthority, Delivery, Delta, Endpoint, Exchange, Node, Projection, Status,
};
use crate::activity::{reconcile::CollectorActivityReconciler, ActivityStatus};
use crate::observe_collector_store::{NodeStatus, NodeView, UnavailableKind};
use crate::observe_export::{
    EventKind, ExportGap, RegistrationState, SnapshotAvailability, MAX_EVENTS,
};

use base64::Engine as _;

#[derive(Clone, Debug, serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(super) enum HistoryItem {
    Exchange {
        node: String,
        event: crate::observe_export::ExportEvent,
    },
}

#[derive(Clone, Debug)]
pub(super) struct HistoryPageOutput {
    pub items: Vec<HistoryItem>,
    pub before: Option<String>,
    pub retained_from: Option<i64>,
    pub truncated: bool,
}

pub(crate) type PublicMessageBodyFuture<'a> = std::pin::Pin<
    Box<
        dyn std::future::Future<
                Output = Result<
                    crate::message_body::PublicMessageBodyResponse,
                    crate::observe_collector_net::Error,
                >,
            > + Send
            + 'a,
    >,
>;

pub(crate) type MessageBodyFuture<'a> = std::pin::Pin<
    Box<
        dyn std::future::Future<
                Output = Result<
                    crate::message_body::ExportMessageBodyResponse,
                    crate::observe_collector_net::Error,
                >,
            > + Send
            + 'a,
    >,
>;

pub(crate) type TextsFuture<'a> = std::pin::Pin<
    Box<
        dyn std::future::Future<
                Output = Result<
                    Vec<crate::observe_texts::TextResult>,
                    crate::observe_collector_net::Error,
                >,
            > + Send
            + 'a,
    >,
>;

pub(crate) trait TranscriptFetcher: Send + Sync {
    /// One origin's bodies and exact replies, answered per item in request order. The default
    /// reads them one at a time through the single-id reads, for a node without the batch read.
    fn fetch_texts<'a>(
        &'a self,
        node: &'a str,
        items: &'a [crate::observe_texts::TextQuery],
    ) -> TextsFuture<'a> {
        let _ = (node, items);
        Box::pin(async { Err(crate::observe_collector_net::Error::Unsupported) })
    }

    fn fetch_message_body<'a>(
        &'a self,
        node: &'a str,
        message_id: &'a str,
    ) -> MessageBodyFuture<'a>;

    fn fetch_replies<'a>(
        &'a self,
        node: &'a str,
        message_id: &'a str,
        after: Option<i64>,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<
                        crate::observe_export::ExportRepliesResponse,
                        crate::observe_collector_net::Error,
                    >,
                > + Send
                + 'a,
        >,
    >;

    fn fetch_public_message_body<'a>(
        &'a self,
        _node: &'a str,
        _message_id: &'a str,
    ) -> PublicMessageBodyFuture<'a> {
        Box::pin(async { Err(crate::observe_collector_net::Error::Configuration) })
    }

    fn fetch_public_replies<'a>(
        &'a self,
        _node: &'a str,
        _message_id: &'a str,
        _after: Option<i64>,
        _private_counterparty: super::public_projection::PrivateCounterparty,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<
                        crate::observe_export::PublicRepliesResponse,
                        crate::observe_collector_net::Error,
                    >,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async { Err(crate::observe_collector_net::Error::Configuration) })
    }
}

pub(super) fn fetch_code(err: crate::observe_collector_net::Error) -> super::request::Code {
    match err {
        crate::observe_collector_net::Error::CaptureDisabled => {
            super::request::Code::CaptureDisabled
        }
        crate::observe_collector_net::Error::Configuration
        | crate::observe_collector_net::Error::Denied => super::request::Code::NotFoundOrDenied,
        crate::observe_collector_net::Error::Unsupported
        | crate::observe_collector_net::Error::EndpointNotFound => {
            super::request::Code::Unsupported
        }
        crate::observe_collector_net::Error::RateLimited(_)
        | crate::observe_collector_net::Error::Pending => super::request::Code::RateLimited,
        _ => super::request::Code::Unavailable,
    }
}

fn single_text_code(error: crate::observe_collector_net::Error) -> super::request::Code {
    match error {
        crate::observe_collector_net::Error::EndpointNotFound
        | crate::observe_collector_net::Error::Unsupported => {
            super::request::Code::NotFoundOrDenied
        }
        other => fetch_code(other),
    }
}

#[derive(PartialEq, Eq, Clone)]
pub(super) struct HarnessRegistration {
    pub(super) harness: crate::observe_export::Harness,
    pub(super) source_at: Option<i64>,
    pub(super) context: Option<u64>,
    pub(super) activity: Option<crate::observe::harness_live::ActivityWitness>,
}

type HarnessRefresh = dyn Fn(
        String,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<(), crate::observe_collector_net::Error>>
                + Send,
        >,
    > + Send
    + Sync;

pub(crate) struct ReadHub {
    state: Mutex<ReadState>,
    changed: tokio::sync::watch::Sender<u64>,
    pub(super) public_poll:
        tokio::sync::watch::Sender<std::sync::Arc<super::public_projection::Poll>>,
    pub(super) budgets: std::sync::Arc<super::budgets::Budgets>,
    pub(super) history_store: Mutex<Option<std::sync::Arc<crate::observe_collector_store::Store>>>,
    transcript_fetcher: Mutex<Option<std::sync::Arc<dyn TranscriptFetcher>>>,
    local_leaf: Mutex<Option<LocalLeafStore>>,
    harness_client: Mutex<Option<std::sync::Arc<crate::observe_collector_net::Client>>>,
    harness_refresh: Mutex<Option<std::sync::Arc<HarnessRefresh>>>,
    pub(super) harness_pages: super::harness_transcript::Pages,
    pub(crate) text_cache: super::text_batch::TextCache,
    #[cfg(test)]
    snapshot_hold: Mutex<Option<Duration>>,
    #[cfg(test)]
    history_lock_probe: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    #[cfg(test)]
    pub(super) live_open_lock_probe:
        Mutex<Option<std::sync::Arc<(std::sync::Barrier, std::sync::Barrier)>>>,
}

struct LocalLeafStore {
    node: String,
    db_path: std::path::PathBuf,
}

struct ReadState {
    hub: Hub,
    poll: BTreeMap<String, PollSource>,
}

impl ReadHub {
    pub(crate) fn new(
        limits: &super::limits::ReadLimits,
    ) -> Result<Self, ring::error::Unspecified> {
        Ok(Self {
            changed: tokio::sync::watch::channel(0).0,
            public_poll: tokio::sync::watch::channel(Default::default()).0,
            budgets: std::sync::Arc::default(),
            history_store: Mutex::new(None),
            transcript_fetcher: Mutex::new(None),
            local_leaf: Mutex::new(None),
            harness_client: Mutex::new(None),
            harness_refresh: Mutex::new(None),
            harness_pages: Default::default(),
            text_cache: super::text_batch::TextCache::new(),
            #[cfg(test)]
            snapshot_hold: Mutex::new(None),
            #[cfg(test)]
            history_lock_probe: Mutex::new(None),
            #[cfg(test)]
            live_open_lock_probe: Mutex::new(None),
            state: Mutex::new(ReadState {
                hub: Hub::new(ReplayLimits {
                    events: limits.replay_events,
                    bytes: limits.replay_bytes,
                    window: Duration::from_secs(limits.replay_window_secs),
                    queue_bytes: limits.queue_max_bytes,
                    queue_messages: limits.queue_max_messages,
                })?,
                poll: BTreeMap::new(),
            }),
        })
    }

    pub(super) fn update_public_poll(
        &self,
        authority: &super::authority::Authority,
        next: std::sync::Arc<super::public_projection::Poll>,
    ) {
        let prev = self.public_poll.borrow().clone();
        for src in &prev.nodes {
            for ep in &src.endpoints {
                if !ep.verdict.is_public() {
                    continue;
                }
                let still_public = next.nodes.iter().any(|n| {
                    n.node == src.node
                        && n.endpoints
                            .iter()
                            .any(|ne| ne.verdict.is_public() && ne.key == ep.key)
                });
                if !still_public {
                    let _ = authority.audit_public_withdrawal(
                        &src.node,
                        &ep.key.session_id,
                        &ep.key.generation,
                    );
                }
            }
        }
        self.public_poll.send_replace(next);
    }

    pub(crate) fn accept_poll(
        &self,
        view: NodeView,
        success_at: Option<i64>,
        stale: bool,
        now: i64,
    ) -> Result<(), ()> {
        let mut state = self.state.lock().map_err(|_| ())?;
        let update = state
            .poll
            .entry(view.node.clone())
            .or_default()
            .update(view, success_at, stale);
        update
            .apply(&mut state.hub, milliseconds(now), Instant::now())
            .map_err(|_| ())?;
        self.changed.send_if_modified(|seq| {
            if *seq == state.hub.watermark() {
                false
            } else {
                *seq = state.hub.watermark();
                true
            }
        });
        Ok(())
    }

    /// Reads the current record of one node, as the projection holds it.
    pub(super) fn with_node<T>(
        &self,
        node: &str,
        read: impl FnOnce(Option<&Node>) -> T,
    ) -> Option<T> {
        let state = self.state.lock().ok()?;
        Some(read(
            state.hub.nodes_ref().get(node).map(|node| node.as_ref()),
        ))
    }

    pub(crate) fn mask_poll(&self, node: &str, denied: bool, now: i64) -> Result<(), ()> {
        let mut state = self.state.lock().map_err(|_| ())?;
        state.poll.remove(node);
        state
            .hub
            .hide(node, denied, milliseconds(now), Instant::now())
            .map_err(|_| ())?;
        self.changed.send_replace(state.hub.watermark());
        Ok(())
    }

    /// Binds each row of an executor view to the conversation its harness address attests,
    /// against this hub's current node records.
    pub(super) fn bind_executor(&self, view: &mut super::executor_wire::ExecutorView) {
        let state = self.state.lock().ok();
        for row in &mut view.sessions {
            row.binding = state.as_ref().and_then(|state| {
                super::send::executor_binding(
                    state.hub.nodes_ref(),
                    &view.node,
                    row.harness_address.as_ref(),
                )
            });
        }
    }

    /// Revalidates one row's harness address against this hub's current node records.
    pub(super) fn executor_binding(
        &self,
        node: &str,
        harness: Option<&super::executor_wire::HarnessAddressMirror>,
    ) -> Option<super::executor_wire::ExecutorBinding> {
        let state = self.state.lock().ok()?;
        super::send::executor_binding(state.hub.nodes_ref(), node, harness)
    }

    #[cfg(test)]
    pub(super) fn apply_node(&self, node: super::protocol::Node, at: i64) {
        self.state
            .lock()
            .unwrap()
            .hub
            .apply(node, Vec::new(), Vec::new(), at, Instant::now())
            .unwrap();
    }

    pub(crate) fn accept_executor(
        &self,
        view: super::executor_wire::ExecutorView,
        now: i64,
    ) -> Result<(), ()> {
        let mut state = self.state.lock().map_err(|_| ())?;
        state
            .hub
            .apply_executor(view, milliseconds(now), Instant::now())
            .map_err(|_| ())?;
        self.changed.send_if_modified(|seq| {
            if *seq == state.hub.watermark() {
                false
            } else {
                *seq = state.hub.watermark();
                true
            }
        });
        Ok(())
    }

    pub(super) fn snapshot(
        &self,
        projection: &Projection<'_>,
    ) -> Result<Option<(Snapshot, String)>, ()> {
        let state = self.state.lock().map_err(|_| ())?;
        Ok(state
            .hub
            .scope_available(projection)
            .then(|| (state.hub.snapshot(projection), state.hub.epoch())))
    }

    pub(super) fn frozen(
        &self,
        projection: &Projection<'_>,
        require_available: bool,
    ) -> Result<Option<(Frozen, String)>, ()> {
        let state = self.state.lock().map_err(|_| ())?;
        if require_available && !state.hub.scope_available(projection) {
            return Ok(None);
        }
        Ok(Some((state.hub.frozen(projection), state.hub.epoch())))
    }

    pub(super) fn subscribed_snapshot(
        &self,
        projection: &Projection<'_>,
    ) -> Result<(Snapshot, String), ()> {
        let state = self.state.lock().map_err(|_| ())?;
        Ok((state.hub.snapshot(projection), state.hub.epoch()))
    }

    pub(super) fn cursor(&self, seq: u64, partition: &Partition) -> Result<String, ()> {
        let state = self.state.lock().map_err(|_| ())?;
        state.hub.cursor(seq, partition).map_err(|_| ())
    }

    pub(super) fn resume(&self, cursor: &str, partition: &Partition) -> Result<u64, Reset> {
        let mut state = self.state.lock().map_err(|_| Reset::EpochChanged)?;
        state.hub.resume(cursor, partition, Instant::now())
    }

    pub(super) fn after(
        &self,
        seq: u64,
        projection: &Projection<'_>,
        cap: usize,
        replaying: bool,
    ) -> Result<Batch, Reset> {
        let mut state = self.state.lock().map_err(|_| Reset::EpochChanged)?;
        state
            .hub
            .project_after(seq, projection, cap, replaying, Instant::now())
    }

    pub(super) fn current(&self, event: &Sequenced) -> bool {
        self.state
            .lock()
            .is_ok_and(|state| state.hub.current(event))
    }

    pub(super) fn repeat_send_exchange(&self, message_id: &str, endpoint: &str, at: i64) {
        if let Ok(mut state) = self.state.lock() {
            if state
                .hub
                .repeat_send_exchange(message_id, endpoint, at, Instant::now())
                .is_ok()
            {
                self.changed.send_if_modified(|seq| {
                    let next = state.hub.watermark();
                    if *seq == next {
                        return false;
                    }
                    *seq = next;
                    true
                });
            }
        }
    }

    pub(crate) fn wake(&self) {
        self.changed.send_modify(|_| {});
    }

    pub(crate) fn set_history_store(
        &self,
        store: std::sync::Arc<crate::observe_collector_store::Store>,
    ) {
        if let Ok(mut guard) = self.history_store.lock() {
            *guard = Some(store);
        }
    }

    pub(super) fn history_page(
        &self,
        grants: &[super::authority::Scope],
        scope: &super::authority::Scope,
        before: Option<&str>,
        limit: usize,
        masked: &HashSet<String>,
    ) -> Result<HistoryPageOutput, super::request::Code> {
        use super::authority::Scope;
        use super::request::Code;

        if matches!(
            scope,
            Scope::Attention | Scope::Executor { .. } | Scope::LiveView { .. }
        ) {
            return Err(Code::NotFoundOrDenied);
        }
        let session = match scope {
            Scope::Session { node, endpoint } => Some((node.as_str(), endpoint.as_str())),
            _ => None,
        };
        // Row disclosure is the same as fleet history. The session narrows the
        // query by endpoint, not by the node that happened to report an exchange.
        let proj = Projection {
            reply_transport_ids: true,
            endpoint_pages: false,
            endpoint_custom_title: false,
            endpoint_session_metadata: false,
            transcript_grant: false,
            viewer: false,
            scope: if session.is_some() {
                &Scope::Fleet
            } else {
                scope
            },
            grants,
            masked: &|node| masked.contains(node),
            activity: false,
        };
        let parsed_before = match before {
            Some(raw) => {
                let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(raw.as_bytes())
                    .map_err(|_| Code::BadMessage)?;
                let cur: crate::observe_collector_store::HistoryCursor =
                    serde_json::from_slice(&bytes).map_err(|_| Code::BadMessage)?;
                Some(cur)
            }
            None => None,
        };
        let allowed_nodes = {
            let state = self.state.lock().map_err(|_| Code::Internal)?;
            #[cfg(test)]
            {
                let probe = self.history_lock_probe.lock().unwrap().take();
                if let Some(probe) = probe {
                    probe();
                }
            }
            let nodes = state.hub.nodes_ref();
            if let Some((node, endpoint)) = session {
                if !proj.endpoint_allowed(node, endpoint) {
                    return Err(Code::NotFoundOrDenied);
                }
            }
            if let Scope::Node { node } | Scope::Session { node, .. } = scope {
                let Some(nv) = nodes.get(node) else {
                    return Err(Code::NotFoundOrDenied);
                };
                if nv.status == Status::RemovedRetained
                    || nv.history_hidden
                    || masked.contains(node)
                    || !proj.node_allowed(node)
                {
                    return Err(Code::NotFoundOrDenied);
                }
            }
            let mut allowed = std::collections::BTreeSet::new();
            for (name, nv) in nodes {
                if nv.status != Status::RemovedRetained
                    && !nv.history_hidden
                    && !masked.contains(name)
                    && proj.node_allowed(name)
                {
                    allowed.insert(name.clone());
                }
            }
            allowed
        };
        let store = self
            .history_store
            .lock()
            .map_err(|_| Code::Internal)?
            .clone();
        let Some(store) = store else {
            return Ok(HistoryPageOutput {
                items: Vec::new(),
                before: None,
                retained_from: None,
                truncated: false,
            });
        };
        let raw = store
            .history_events(
                &allowed_nodes,
                session.map(|(_, endpoint)| endpoint),
                parsed_before.as_ref(),
                limit,
            )
            .map_err(|_| Code::Unavailable)?;
        let mut items = Vec::with_capacity(raw.items.len());
        for row in raw.items {
            if let Some(event) = proj.project_exchange(&row.node, &row.event) {
                items.push(HistoryItem::Exchange {
                    node: row.node,
                    event,
                });
            }
        }
        let next_before = raw.next_before.and_then(|c| {
            serde_json::to_vec(&c)
                .ok()
                .map(|b| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b))
        });
        Ok(HistoryPageOutput {
            items,
            before: next_before,
            retained_from: raw.retained_from_ms,
            truncated: raw.truncated,
        })
    }

    pub(crate) fn set_transcript_fetcher(&self, fetcher: std::sync::Arc<dyn TranscriptFetcher>) {
        *self.transcript_fetcher.lock().unwrap() = Some(fetcher);
    }

    pub(crate) fn set_harness_transcript_client(
        &self,
        client: std::sync::Arc<crate::observe_collector_net::Client>,
    ) {
        *self.harness_client.lock().unwrap() = Some(client);
    }

    pub(super) fn peer_client(
        &self,
    ) -> Option<std::sync::Arc<crate::observe_collector_net::Client>> {
        self.harness_client.lock().ok()?.clone()
    }

    pub(crate) fn set_harness_refresh(&self, refresh: std::sync::Arc<HarnessRefresh>) {
        *self.harness_refresh.lock().unwrap() = Some(refresh);
    }

    pub(super) async fn refresh_harness_projection(
        &self,
        node: &str,
    ) -> Result<(), crate::observe_collector_net::Error> {
        use crate::observe_collector_net::Error;
        let refresh = self
            .harness_refresh
            .lock()
            .map_err(|_| Error::Unavailable)?
            .clone()
            .ok_or(Error::Unavailable)?;
        refresh(node.to_owned()).await
    }

    pub(super) fn harness_source(
        &self,
        node: &str,
        session: &str,
        live: bool,
    ) -> Option<(
        std::sync::Arc<crate::observe_collector_net::Client>,
        String,
        HarnessRegistration,
    )> {
        use crate::observe_export::{EndpointKind, Harness, RegistrationState};
        let state = self.state.lock().ok()?;
        let view = state.hub.nodes_ref().get(node)?;
        let address = format!("{session}@{node}");
        if view.status != Status::Healthy || view.history_hidden {
            return None;
        }
        let entry = view.endpoints.iter().find(|entry| {
            let d = &entry.descriptor;
            d.id == address
                && d.kind == EndpointKind::Instance
                && if live {
                    (d.harness == Harness::Codex
                        && matches!(
                            d.state,
                            RegistrationState::Registered | RegistrationState::Seen
                        ))
                        || (d.harness == Harness::Claude
                            && d.state == RegistrationState::Registered)
                } else {
                    d.state == RegistrationState::Registered
                        && d.transcript_page
                            != Some(crate::observe_export::TranscriptPageCapability::Unavailable)
                }
        })?;
        let endpoint = &entry.descriptor;
        let registration = HarnessRegistration {
            harness: endpoint.harness.clone(),
            source_at: endpoint.source_at,
            context: endpoint
                .context
                .as_ref()
                .filter(|ctx| !ctx.stale)
                .map(|ctx| ctx.generation),
            activity: entry
                .activity
                .as_ref()
                .or(endpoint.activity.as_ref())
                .and_then(crate::observe::harness_live::ActivityWitness::from_activity),
        };
        let client = self.harness_client.lock().ok()?.clone()?;
        let route = client.harness_route(node)?;
        Some((client, route, registration))
    }

    pub(super) fn public_harness_transcript_client(
        &self,
        node: &str,
        session: &str,
    ) -> Option<(std::sync::Arc<crate::observe_collector_net::Client>, String)> {
        let has_public = self.public_poll.borrow().nodes.iter().any(|s| {
            s.node == node
                && s.endpoints
                    .iter()
                    .any(|e| e.verdict.is_public() && e.key.session_id == session)
        });
        if !has_public {
            return None;
        }
        let client = self.harness_client.lock().ok()?.clone()?;
        let route = client.harness_route(node)?;
        Some((client, route))
    }

    pub(super) async fn fetch_transcript(
        &self,
        grants: &[super::authority::Scope],
        node: &str,
        message_id: &str,
        after: Option<i64>,
        masked: &HashSet<String>,
    ) -> Result<crate::observe_export::ExportRepliesResponse, super::request::Code> {
        self.transcript_fetcher_for(grants, node, masked)?
            .fetch_replies(node, message_id, after)
            .await
            .map_err(single_text_code)
    }

    pub(super) async fn fetch_public_transcript(
        &self,
        node: &str,
        message_id: &str,
        after: Option<i64>,
        private_counterparty: super::public_projection::PrivateCounterparty,
        masked: &HashSet<String>,
    ) -> Result<crate::observe_export::PublicRepliesResponse, super::request::Code> {
        use super::request::Code;
        let has_public = self
            .public_poll
            .borrow()
            .nodes
            .iter()
            .any(|s| s.node == node && s.endpoints.iter().any(|e| e.verdict.is_public()));
        if masked.contains(node) || !has_public {
            return Err(Code::NotFoundOrDenied);
        }
        let fetcher = self
            .transcript_fetcher
            .lock()
            .map_err(|_| Code::Internal)?
            .clone()
            .ok_or(Code::Unavailable)?;
        fetcher
            .fetch_public_replies(node, message_id, after, private_counterparty)
            .await
            .map_err(|err| match err {
                crate::observe_collector_net::Error::Configuration
                | crate::observe_collector_net::Error::EndpointNotFound
                | crate::observe_collector_net::Error::Denied => Code::NotFoundOrDenied,
                other => fetch_code(other),
            })
    }

    pub(super) async fn fetch_public_message_body(
        &self,
        node: &str,
        message_id: &str,
    ) -> Option<crate::message_body::PublicMessageBodyResponse> {
        let fetcher = self.transcript_fetcher.lock().ok()?.clone()?;
        fetcher
            .fetch_public_message_body(node, message_id)
            .await
            .ok()
    }

    pub(super) async fn fetch_message_body(
        &self,
        grants: &[super::authority::Scope],
        node: &str,
        message_id: &str,
        masked: &HashSet<String>,
    ) -> Result<crate::message_body::ExportMessageBodyResponse, super::request::Code> {
        self.transcript_fetcher_for(grants, node, masked)?
            .fetch_message_body(node, message_id)
            .await
            .map_err(single_text_code)
    }

    pub(crate) fn set_local_leaf(&self, node: String, db_path: std::path::PathBuf) {
        if let Ok(mut slot) = self.local_leaf.lock() {
            *slot = Some(LocalLeafStore { node, db_path });
        }
    }

    pub(super) fn is_local_leaf(&self, node: &str) -> bool {
        self.local_leaf
            .lock()
            .ok()
            .and_then(|slot| slot.as_ref().map(|leaf| leaf.node == node))
            .unwrap_or(false)
    }

    pub(super) async fn fetch_sender_message_body(
        &self,
        peer: &str,
        sender_issuer: &str,
        sender_subject: &str,
        node: &str,
        message_id: &str,
        route: &str,
    ) -> Result<crate::message_body::ExportMessageBodyResponse, super::request::Code> {
        use super::request::Code;
        use crate::message_body::{export_sender_readback, ReadError};
        let db_path = self
            .local_leaf
            .lock()
            .map_err(|_| Code::Internal)?
            .as_ref()
            .filter(|leaf| leaf.node == node)
            .map(|leaf| leaf.db_path.clone())
            .ok_or(Code::NotFoundOrDenied)?;
        let peer = peer.to_owned();
        let issuer = sender_issuer.to_owned();
        let subject = sender_subject.to_owned();
        let node = node.to_owned();
        let message_id = message_id.to_owned();
        let route = route.to_owned();
        tokio::task::spawn_blocking(move || {
            let conn = rusqlite::Connection::open(&db_path).map_err(|_| Code::Unavailable)?;
            let _ = conn.busy_timeout(Duration::from_secs(5));
            export_sender_readback(&conn, &node, &peer, &route, &message_id, &issuer, &subject)
                .map_err(|err| match err {
                    ReadError::Disabled => Code::CaptureDisabled,
                    ReadError::Unavailable => Code::Unavailable,
                })
        })
        .await
        .map_err(|_| Code::Unavailable)?
    }

    pub(super) fn transcript_fetcher_for(
        &self,
        grants: &[super::authority::Scope],
        node: &str,
        masked: &HashSet<String>,
    ) -> Result<std::sync::Arc<dyn TranscriptFetcher>, super::request::Code> {
        use super::request::Code;
        let scope = super::authority::Scope::Node {
            node: node.to_owned(),
        };
        let proj = Projection {
            reply_transport_ids: false,
            endpoint_pages: false,
            endpoint_custom_title: false,
            endpoint_session_metadata: false,
            transcript_grant: false,
            viewer: false,
            scope: &scope,
            grants,
            masked: &|node| masked.contains(node),
            activity: false,
        };
        {
            let state = self.state.lock().map_err(|_| Code::Internal)?;
            let Some(nv) = state.hub.nodes_ref().get(node) else {
                return Err(Code::NotFoundOrDenied);
            };
            if nv.status == Status::RemovedRetained
                || nv.history_hidden
                || masked.contains(node)
                || !proj.node_allowed(node)
            {
                return Err(Code::NotFoundOrDenied);
            }
        }
        self.transcript_fetcher
            .lock()
            .map_err(|_| Code::Internal)?
            .clone()
            .ok_or(Code::Unavailable)
    }

    #[cfg(test)]
    pub(crate) fn hold_snapshot_for_test(&self, delay: Duration) {
        *self.snapshot_hold.lock().unwrap() = Some(delay);
    }

    #[cfg(test)]
    pub(crate) fn snapshot_hold(&self) -> Option<Duration> {
        *self.snapshot_hold.lock().unwrap()
    }

    #[cfg(test)]
    pub(crate) fn force_backlog_for_test(&self, name: &str) {
        let mut state = self.state.lock().unwrap();
        let now = Instant::now();
        for id in 0..120 {
            let delta = Delta::NodeStatus(super::protocol::NodeStatus {
                status: Status::Healthy,
                node: name.to_owned(),
                delivery: Delivery::Delayed,
                last_success_at: Some(1000),
                last_source_at: Some(1000),
                via_hub: Some(format!("{id}{}", "x".repeat(4000))),
                history_hidden: false,
            });
            state.hub.append(delta, 1000, now).unwrap();
        }
        self.changed.send_replace(state.hub.watermark());
    }

    #[cfg(test)]
    pub(crate) fn fill_snapshot_for_test(&self) {
        use crate::observe_export::{EndpointDescriptor, EndpointKind, Harness, RegistrationState};
        let mut state = self.state.lock().unwrap();
        let now = Instant::now();
        for index in 0..64 {
            let name = if index == 0 {
                "fixture.node".to_owned()
            } else {
                format!("node-{index:02}")
            };
            let endpoints = (0..200)
                .map(|index| Endpoint {
                    descriptor: EndpointDescriptor {
                        label_source: None,
                        label_revision: None,
                        label_shadowed: None,
                        label_witness: None,
                        transcript_page: None,
                        id: format!("agent-{index:03}@{name}"),
                        node: name.clone(),
                        kind: EndpointKind::Instance,
                        harness: Harness::Claude,
                        state: RegistrationState::Registered,
                        source_at: Some(1),
                        label: Some("synthetic label ".repeat(5)),
                        custom_title: None,
                        summary_title: None,
                        model: None,
                        effort: None,
                        terminal: None,
                        started_at: None,
                        last_active_at: None,
                        context: None,
                        activity: None,
                    },
                    activity: None,
                    activity_stale: None,
                })
                .collect();
            let view = Node {
                node: name,
                status: Status::Healthy,
                delivery: Delivery::Delayed,
                last_success_at: Some(1000),
                last_source_at: Some(1000),
                via_hub: None,
                history_hidden: false,
                last_activity_at: None,
                activity_authority: Some(ActivityAuthority::Disabled),
                endpoints,
                endpoints_truncated: false,
                exchanges: Vec::new(),
                source_gaps: Vec::new(),
                no_listener_alerts: vec![],
            };
            state
                .hub
                .apply(view, Vec::new(), Vec::new(), 1000, now)
                .unwrap();
        }
        self.changed.send_replace(state.hub.watermark());
    }

    #[cfg(test)]
    pub(super) fn seed_nodes_for_test(&self, nodes: Vec<Node>) {
        let mut state = self.state.lock().unwrap();
        let now = Instant::now();
        for view in nodes {
            state
                .hub
                .apply(view, Vec::new(), Vec::new(), 1000, now)
                .unwrap();
        }
        self.changed.send_replace(state.hub.watermark());
    }

    #[cfg(test)]
    pub(crate) fn witness_activity_for_test(
        &self,
        node: &str,
    ) -> crate::observe_export::ExportEvent {
        let vector: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../../tests/vectors/mission-control/v1/V-E2.json"
        ))
        .unwrap();
        let mut event: crate::observe_export::ExportEvent =
            serde_json::from_value(vector["delta"]["event"].clone()).unwrap();
        event.from = Some(format!("agent@{node}"));
        let mut state = self.state.lock().unwrap();
        state
            .hub
            .append(
                Delta::ActivityChanged {
                    node: node.to_owned(),
                    event: event.clone(),
                },
                1000,
                Instant::now(),
            )
            .unwrap();
        self.changed.send_replace(state.hub.watermark());
        event
    }

    #[cfg(test)]
    pub(crate) fn queue_mask_canaries(&self, node: &str) {
        self.queue_counterpart_canaries(node, node);
    }

    #[cfg(test)]
    pub(crate) fn queue_counterpart_canaries(&self, node: &str, counterpart: &str) {
        let vector: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../../tests/vectors/mission-control/v1/V-E2.json"
        ))
        .unwrap();
        let mut event: crate::observe_export::ExportEvent =
            serde_json::from_value(vector["delta"]["event"].clone()).unwrap();
        event.kind = EventKind::MessageRecorded;
        event.activity = None;
        event.from = Some(format!("planted-counterpart@{counterpart}"));
        event.to = Some(format!("target@{node}"));
        let mut state = self.state.lock().unwrap();
        for n in 1..=520 {
            event.sequence = n;
            state
                .hub
                .append(
                    Delta::Exchange {
                        node: node.to_owned(),
                        event: event.clone(),
                    },
                    1000,
                    Instant::now(),
                )
                .unwrap();
        }
        self.changed.send_replace(state.hub.watermark());
    }

    #[cfg(test)]
    pub(crate) fn inject_source_gap_for_test(&self, node: &str) {
        let vector: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../../tests/vectors/mission-control/v1/V-E3.json"
        ))
        .unwrap();
        let gap = serde_json::from_value(vector["delta"]["gap"].clone()).unwrap();
        let mut state = self.state.lock().unwrap();
        state
            .hub
            .append(
                Delta::SourceGap {
                    node: node.to_owned(),
                    gap,
                },
                1000,
                Instant::now(),
            )
            .unwrap();
        self.changed.send_replace(state.hub.watermark());
    }

    pub(super) fn watch(&self) -> tokio::sync::watch::Receiver<u64> {
        self.changed.subscribe()
    }
}

pub(super) struct Update {
    pub node: Node,
    pub unreachable: bool,
    pub events: Vec<Delta>,
}

impl Update {
    pub(super) fn apply(
        self,
        hub: &mut Hub,
        at: i64,
        now: Instant,
    ) -> Result<(), serde_json::Error> {
        let (status_since, coverage_since) = hub.condition_since(&self.node, self.unreachable, at);
        let condition = ObservedCondition {
            status_since,
            coverage_since,
            unreachable: self.unreachable,
        };
        let items = attention::derive(&self.node, &condition);
        hub.apply(self.node, items, self.events, at, now)
    }
}

#[derive(Default)]
pub(super) struct PollSource {
    seen_scope: Option<String>,
    seen_origin_hub: Option<String>,
    snapshot_at: Option<i64>,
    journal_epoch: Option<String>,
    sequence: i64,
    gaps: Vec<ExportGap>,
    reconciler: CollectorActivityReconciler,
    inventory: BTreeMap<String, (Endpoint, i64)>,
}

impl PollSource {
    pub(super) fn update(
        &mut self,
        view: NodeView,
        success_at: Option<i64>,
        stale: bool,
    ) -> Update {
        let status = match view.status {
            NodeStatus::Loading => Status::Loading,
            NodeStatus::HiddenPendingRevalidation => Status::PendingRevalidation,
            NodeStatus::Healthy if stale => Status::Stale,
            NodeStatus::Healthy => Status::Healthy,
            NodeStatus::Stale => Status::Stale,
            NodeStatus::Denied => Status::Denied,
            NodeStatus::Unsupported if view.origin_hub.is_none() => Status::UnsupportedOutboundOnly,
            NodeStatus::Unsupported => Status::UnsupportedTransport,
            NodeStatus::StorageFull => Status::StorageFull,
            NodeStatus::RemovedRetained => Status::RemovedRetained,
        };
        let unreachable = view.failure == Some(UnavailableKind::Unreachable);
        let mut node = Node {
            node: view.node,
            status,
            // A poll is live while its last success is fresh; `Healthy` already folds in `stale`.
            delivery: if status == Status::Healthy {
                Delivery::Live
            } else {
                Delivery::Delayed
            },
            last_success_at: success_at.map(milliseconds),
            last_source_at: None,
            via_hub: view.origin_hub,
            history_hidden: view.history_hidden,
            last_activity_at: view.last_activity.map(|(at, _)| milliseconds(at)),
            activity_authority: None,
            endpoints: Vec::new(),
            endpoints_truncated: false,
            exchanges: Vec::new(),
            source_gaps: Vec::new(),
            no_listener_alerts: Vec::new(),
        };
        if node.history_hidden || matches!(status, Status::Denied | Status::RemovedRetained) {
            self.reconciler.revoke_node(&node.node);
            self.inventory.clear();
            self.seen_scope = None;
            self.seen_origin_hub = None;
            self.snapshot_at = None;
            self.gaps.clear();
            return Update {
                node,
                unreachable,
                events: Vec::new(),
            };
        }
        let scope = view
            .cursor
            .as_ref()
            .and_then(|cursor| cursor.scope.as_deref());
        if self.seen_scope.as_deref() != scope || self.seen_origin_hub != node.via_hub {
            self.seen_scope = scope.map(str::to_owned);
            self.seen_origin_hub.clone_from(&node.via_hub);
            self.reconciler.revoke_node(&node.node);
            self.inventory.clear();
            self.snapshot_at = None;
            self.journal_epoch = None;
            self.sequence = 0;
            self.gaps.clear();
        }
        let epoch = view
            .cursor
            .as_ref()
            .and_then(|cursor| cursor.epoch.as_deref());
        if self.journal_epoch.as_deref() != epoch {
            self.journal_epoch = epoch.map(str::to_owned);
            self.sequence = 0;
        }
        if let Some(cached) = view.latest_snapshot {
            let mut snapshot = cached.snapshot;
            node.last_source_at = Some(milliseconds(snapshot.observed_at));
            let complete =
                snapshot.available == SnapshotAvailability::Available && !snapshot.truncated;
            snapshot.activity.complete &= complete;
            node.activity_authority = Some(match snapshot.activity.status {
                ActivityStatus::Disabled => ActivityAuthority::Disabled,
                ActivityStatus::Enabled if snapshot.activity.complete && complete => {
                    ActivityAuthority::Complete
                }
                ActivityStatus::Enabled => ActivityAuthority::Incomplete,
            });
            if self.snapshot_at != Some(cached.received_at) {
                self.reconciler
                    .apply_snapshot(&snapshot, cached.received_at);
                self.snapshot_at = Some(cached.received_at);
            }
            node.endpoints_truncated = snapshot.truncated;
            node.no_listener_alerts = snapshot.no_listener_alerts;
            if complete {
                self.inventory.clear();
            } else {
                for (endpoint, _) in self.inventory.values_mut() {
                    endpoint.activity_stale = Some(true);
                }
            }
            for descriptor in snapshot.endpoints {
                // Retain earlier rows at the cap until a complete source reports absence.
                if self.inventory.len() >= 2 * MAX_EVENTS
                    && !self.inventory.contains_key(&descriptor.id)
                {
                    node.endpoints_truncated = true;
                    continue;
                }
                self.inventory.insert(
                    descriptor.id.clone(),
                    (
                        Endpoint {
                            descriptor,
                            activity: None,
                            activity_stale: None,
                        },
                        snapshot.observed_at.min(cached.received_at),
                    ),
                );
            }
            // Two normal snapshot intervals tolerate one partial inventory without
            // treating an unconfirmed registration as live indefinitely.
            const REGISTRATION_FRESH_SECS: i64 = 60;
            let now = success_at
                .unwrap_or(cached.received_at)
                .max(cached.received_at);
            node.endpoints = self
                .inventory
                .values()
                .map(|(endpoint, seen_at)| {
                    let mut endpoint = endpoint.clone();
                    if endpoint.descriptor.state == RegistrationState::Registered
                        && endpoint.activity_stale == Some(true)
                        && now.saturating_sub(*seen_at) >= REGISTRATION_FRESH_SECS
                    {
                        endpoint.descriptor.state = RegistrationState::Seen;
                    }
                    endpoint
                })
                .collect();
        }
        let mut deltas = Vec::new();
        for cached in view.events.into_iter().rev() {
            let event = cached.event;
            let observed_at = milliseconds(event.observed_at);
            node.last_source_at = Some(
                node.last_source_at
                    .map_or(observed_at, |at| at.max(observed_at)),
            );
            let new = epoch == Some(cached.epoch.as_str()) && event.sequence > self.sequence;
            if new {
                self.sequence = event.sequence;
            }
            if event.kind == EventKind::ActivityChanged {
                if new {
                    if let Some(scope) = scope {
                        self.reconciler.apply_event(
                            &node.node,
                            scope,
                            &cached.epoch,
                            &event,
                            cached.received_at,
                        );
                    }
                    if node.activity_authority != Some(ActivityAuthority::Disabled) {
                        deltas.push(Delta::ActivityChanged {
                            node: node.node.clone(),
                            event,
                        });
                    }
                }
            } else {
                if new {
                    deltas.push(Delta::Exchange {
                        node: node.node.clone(),
                        event: event.clone(),
                    });
                }
                node.exchanges.push(Exchange { event });
            }
        }
        if let Some(activity) = self.reconciler.nodes.get(&node.node) {
            for endpoint in &mut node.endpoints {
                if let Some(value) = activity.endpoints.get(&endpoint.descriptor.id) {
                    endpoint.activity = Some(value.descriptor.clone());
                    endpoint.activity_stale =
                        Some(value.stale || endpoint.activity_stale == Some(true));
                }
            }
        }
        for gap in &view.gaps {
            if !self.gaps.contains(gap) {
                deltas.push(Delta::SourceGap {
                    node: node.node.clone(),
                    gap: gap.clone(),
                });
            }
        }
        self.gaps.clone_from(&view.gaps);
        node.source_gaps = view.gaps;
        Update {
            node,
            unreachable,
            events: deltas,
        }
    }
}

fn milliseconds(seconds: i64) -> i64 {
    seconds.saturating_mul(1000)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mission_control::authority::Scope;

    /// C9 wiring: the hub binds an executor view's rows against its own current node records.
    #[test]
    fn c9_read_hub_binds_executor_rows_against_its_current_node() {
        const ID: &str = "0199cecf-0123-7000-8000-000000000123";
        const EPOCH: &str = "0a1b2c3d4e5f60718293a4b5c6d7e8f9";
        let address = format!("{ID}@n1");
        let hub = ReadHub::new(&super::super::limits::ReadLimits::default()).unwrap();
        let node: Node = serde_json::from_value(serde_json::json!({
            "node":"n1","status":"healthy","delivery":"live","history_hidden":false,
            "endpoints":[{
                "descriptor":{"id":address,"node":"n1","kind":"instance","harness":"claude",
                    "state":"registered"},
                "activity":{"state":"idle","state_epoch":EPOCH,"incarnation":3,"revision":1,
                    "changed_at":1,"fresh_at":1},
                "activity_stale":false
            }],
            "endpoints_truncated":false,"exchanges":[],"source_gaps":[]
        }))
        .unwrap();
        hub.state
            .lock()
            .unwrap()
            .hub
            .apply(node, Vec::new(), Vec::new(), 1, Instant::now())
            .unwrap();
        let mut view: super::super::executor_wire::ExecutorView =
            serde_json::from_value(serde_json::json!({
                "node":"n1","delivery":"live","observed_at":1,"available":{"state":"ok"},
                "truncated":false,"templates":[],"sessions":[{
                    "session_id":"s-1","generation":1,"team_id":"t","harness":"claude",
                    "repo_identity":"r","base_revision":"a".repeat(40),"state":"working",
                    "ready":true,"address":null,"observed_at":1,
                    "attention":{"state":"working","stop_reason":null,"not_supported":[],
                        "refused_permissions":0}
                }]
            }))
            .unwrap();
        view.sessions[0].harness_address = Some(
            serde_json::from_value(serde_json::json!({
                "state":"resolved","address":address,"state_epoch":EPOCH,"incarnation":3
            }))
            .unwrap(),
        );
        hub.bind_executor(&mut view);
        let bound = serde_json::to_value(&view.sessions[0]).unwrap();
        assert_eq!(
            bound["binding"],
            serde_json::json!({"endpoint":address,"state_epoch":EPOCH,"incarnation":3})
        );
        assert!(bound.get("harness_address").is_none(), "{bound}");
        view.sessions[0]
            .harness_address
            .as_mut()
            .unwrap()
            .incarnation = Some(2);
        hub.bind_executor(&mut view);
        assert_eq!(view.sessions[0].binding, None, "a stale binding is dropped");
    }

    #[test]
    fn live_and_delayed_sources_produce_the_same_view_shape() {
        let limits = super::super::limits::ReadLimits::default();
        let mut hub = Hub::new(ReplayLimits {
            events: limits.replay_events,
            bytes: limits.replay_bytes,
            window: Duration::from_secs(limits.replay_window_secs),
            queue_bytes: limits.queue_max_bytes,
            queue_messages: limits.queue_max_messages,
        })
        .unwrap();
        let mut poll_source = PollSource::default();
        let known = NodeView {
            failure: None,
            origin_hub: None,
            history_hidden: false,
            has_stored_history: false,
            node: "laptop".to_owned(),
            status: NodeStatus::Healthy,
            events: Vec::new(),
            latest_snapshot: None,
            cursor: None,
            gaps: Vec::new(),
            truncated: false,
            backfill: false,
            last_activity: None,
        };
        let live = poll_source.update(known.clone(), Some(1), false);
        assert_eq!(live.node.delivery, Delivery::Live, "a fresh poll is live");
        assert_eq!(live.node.last_success_at, Some(1000));
        let aged = PollSource::default().update(known.clone(), Some(1), true);
        assert_eq!(
            aged.node.delivery,
            Delivery::Delayed,
            "an aged poll is delayed"
        );
        assert_eq!(aged.node.status, Status::Stale);
        assert_eq!(aged.node.last_success_at, Some(1000));
        let delayed = Update {
            node: Node {
                delivery: Delivery::Delayed,
                ..live.node.clone()
            },
            unreachable: false,
            events: Vec::new(),
        };
        let projection = Projection {
            reply_transport_ids: false,
            endpoint_pages: false,
            endpoint_custom_title: false,
            endpoint_session_metadata: false,
            transcript_grant: false,
            viewer: false,
            scope: &Scope::Fleet,
            grants: &[Scope::Fleet],
            masked: &|_| false,
            activity: true,
        };
        delayed.apply(&mut hub, 1000, Instant::now()).unwrap();
        let mut delayed = serde_json::to_value(&hub.snapshot(&projection).nodes[0]).unwrap();
        assert_eq!(delayed["delivery"], "delayed");
        live.apply(&mut hub, 1000, Instant::now()).unwrap();
        let mut live = serde_json::to_value(&hub.snapshot(&projection).nodes[0]).unwrap();
        assert_eq!(live["delivery"], "live");
        for item in [&mut delayed, &mut live] {
            item.as_object_mut().unwrap().remove("delivery");
        }
        assert_eq!(delayed, live);
        let retained = poll_source.update(
            NodeView {
                status: NodeStatus::RemovedRetained,
                last_activity: Some((1, 0)),
                ..known
            },
            None,
            false,
        );
        retained.apply(&mut hub, 1000, Instant::now()).unwrap();
        let fleet = hub.snapshot(&projection);
        assert_eq!(fleet.nodes[0].status, Status::RemovedRetained);
        assert_eq!(fleet.nodes[0].last_activity_at, Some(1000));
        assert_eq!(fleet.nodes[0].delivery, Delivery::Delayed);
        assert!(fleet.nodes[0].endpoints.is_empty());
        assert!(fleet.nodes[0].exchanges.is_empty());
        let node = Scope::Node {
            node: "laptop".to_owned(),
        };
        assert!(!hub.scope_available(&Projection {
            scope: &node,
            ..projection
        }));
        let attention = hub.snapshot(&Projection {
            scope: &Scope::Attention,
            ..projection
        });
        assert!(attention.attention.unwrap().is_empty());
    }

    #[test]
    fn history_and_live_release_finish_without_reverse_authority_locking() {
        use super::super::authority::{Authority, AuthorityConfig, Scope};
        use super::super::protocol::NodeStatus as WireStatus;
        use std::{
            net::{TcpListener, TcpStream},
            sync::{Arc, Barrier},
        };

        if let Some(mode) = std::env::var_os(LOCK_PROBE_MODE) {
            record_probe_phase("setup-start");
            use std::os::unix::fs::PermissionsExt;
            let directory = tempfile::tempdir().unwrap();
            std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
                .unwrap();
            let authority = Authority::open(
                directory.path(),
                AuthorityConfig {
                    allowlist: vec!["owner@example.test".into()],
                    nodes: vec!["here".into()],
                    ..AuthorityConfig::default()
                },
            )
            .unwrap();
            let owner = authority
                .login(
                    "owner@example.test",
                    "https://issuer.example.test",
                    "owner",
                    None,
                )
                .unwrap();
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let _runtime = runtime.enter();
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (socket, _) = listener.accept().unwrap();
            let live = Arc::new(
                authority
                    .register(
                        &owner.record,
                        Instant::now() + Duration::from_secs(30),
                        socket,
                    )
                    .unwrap(),
            );
            let hub = Arc::new(ReadHub::new(&super::super::limits::ReadLimits::default()).unwrap());
            hub.seed_nodes_for_test(
                (0..200)
                    .map(|i| Node {
                        node: format!("worker-{i}.fixture"),
                        status: Status::Healthy,
                        delivery: Delivery::Live,
                        last_success_at: Some(1000),
                        last_source_at: Some(1000),
                        via_hub: None,
                        history_hidden: false,
                        last_activity_at: None,
                        activity_authority: None,
                        endpoints: vec![],
                        endpoints_truncated: false,
                        exchanges: vec![],
                        source_gaps: vec![],
                        no_listener_alerts: vec![],
                    })
                    .collect(),
            );
            let hub_locked = Arc::new(Barrier::new(2));
            let authority_locked = Arc::new(Barrier::new(2));
            let marker = std::env::var_os(LOCK_PROBE_MARKER).unwrap();
            *hub.history_lock_probe.lock().unwrap() = Some(Box::new({
                let hub_locked = hub_locked.clone();
                let authority_locked = authority_locked.clone();
                let authority = authority.clone();
                move || {
                    hub_locked.wait();
                    authority_locked.wait();
                    std::fs::write(&marker, b"both locks held").unwrap();
                    if mode == "reverse" {
                        let _ = authority.masked_nodes().unwrap();
                    }
                }
            }));
            record_probe_phase("setup-done");
            std::thread::scope(|scope| {
                let history = scope.spawn(|| {
                    for _ in 0..64 {
                        let masked = authority.masked_nodes().unwrap();
                        hub.history_page(&[Scope::Fleet], &Scope::Fleet, None, 1, &masked)
                            .unwrap();
                    }
                });
                let writer = scope.spawn(|| {
                    hub_locked.wait();
                    let sequence = Sequenced {
                        seq: 1,
                        at: 1000,
                        delta: Delta::NodeStatus(WireStatus {
                            node: "here".into(),
                            status: Status::Healthy,
                            delivery: Delivery::Live,
                            last_success_at: Some(1000),
                            last_source_at: Some(1000),
                            via_hub: None,
                            history_hidden: false,
                        }),
                        repeated_exchange: false,
                    };
                    for i in 0..64 {
                        live.authorize_payload(
                            ["here"],
                            || {
                                if i == 0 {
                                    authority_locked.wait();
                                }
                                hub.current(&sequence)
                            },
                            || (),
                        )
                        .unwrap();
                    }
                });
                history.join().unwrap();
                writer.join().unwrap();
            });
            authority.set_node_masked("here", true).unwrap();
            assert!(live
                .authorize_send(Some("here"), || panic!("masked release"))
                .is_err());
            record_probe_phase("completed");
            return;
        }

        let name = "mission_control::upstream::tests::history_and_live_release_finish_without_reverse_authority_locking";
        run_lock_probe(name, "normal");
        run_lock_probe(name, "reverse");
    }

    const LOCK_PROBE_MODE: &str = "XMSG_READ_LOCK_PROBE";

    const LOCK_PROBE_MARKER: &str = "XMSG_READ_LOCK_MARKER";

    const LOCK_PROBE_PHASE: &str = "XMSG_READ_LOCK_PHASE";

    fn record_probe_phase(phase: &str) {
        if let Some(path) = std::env::var_os(LOCK_PROBE_PHASE) {
            let _ = std::fs::write(path, phase.as_bytes());
        }
    }

    fn run_lock_probe(name: &str, mode: &str) {
        let directory = tempfile::tempdir().unwrap();
        let marker = directory.path().join("both-locked");
        let phase_path = directory.path().join("phase");
        std::fs::write(&phase_path, b"spawning").unwrap();
        let log_path = directory.path().join("probe.log");
        let log = std::fs::File::create(&log_path).unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name])
            .env(LOCK_PROBE_MODE, mode)
            .env(LOCK_PROBE_MARKER, &marker)
            .env(LOCK_PROBE_PHASE, &phase_path)
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        let setup_deadline = Instant::now() + Duration::from_secs(60);
        let mut post_setup_deadline: Option<Instant> = None;
        let mut both_locked = None;
        loop {
            let phase = std::fs::read_to_string(&phase_path).unwrap_or_default();
            if post_setup_deadline.is_none()
                && (matches!(phase.as_str(), "setup-done" | "completed") || marker.exists())
            {
                post_setup_deadline = Some(Instant::now() + Duration::from_secs(15));
            }
            if marker.exists() && both_locked.is_none() {
                both_locked = Some(Instant::now());
            }
            if let Some(status) = child.try_wait().unwrap() {
                assert!(
                    status.success() && mode != "reverse" && both_locked.is_some(),
                    "{mode} probe exited (phase={phase}): {status}: {}",
                    std::fs::read_to_string(&log_path).unwrap_or_default()
                );
                break;
            }
            if mode == "reverse"
                && both_locked.is_some_and(|at| at.elapsed() >= Duration::from_millis(250))
            {
                child.kill().unwrap();
                child.wait().unwrap();
                break;
            }
            if let Some(deadline) = post_setup_deadline {
                if Instant::now() >= deadline {
                    child.kill().unwrap();
                    child.wait().unwrap();
                    let log_text = std::fs::read_to_string(&log_path).unwrap_or_default();
                    panic!(
                        "{mode} lock-order probe timed out after setup (phase={phase}, both_locked={}): {log_text}",
                        both_locked.is_some()
                    );
                }
            } else if Instant::now() >= setup_deadline {
                child.kill().unwrap();
                child.wait().unwrap();
                let log_text = std::fs::read_to_string(&log_path).unwrap_or_default();
                panic!(
                    "{mode} lock-order probe timed out during setup (phase={phase}): {log_text}"
                );
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn history_and_harness_live_open_finish_with_both_locks_in_use() {
        let name = "mission_control::upstream::tests::history_and_harness_live_open_finish_with_both_locks_in_use";
        if std::env::var_os(LOCK_PROBE_MODE).is_none() {
            run_lock_probe(name, "open");
            return;
        }

        use super::super::authority::Scope;
        use crate::observe::harness_live::Selection;
        use crate::observe_collector_net::{tests::Fixture as Source, Client};
        use std::sync::{Arc, Barrier};
        const SESSION: &str = "33333333-3333-4333-8333-333333333333";

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            record_probe_phase("setup-start");
            let source = Source::new().await;
            let config = source.load().unwrap();
            let node = config.sources[0].node.clone();
            let client = Arc::new(Client::new(&config).unwrap());
            source.set_response("200 OK", "Content-Type: application/x-ndjson\r\n", b"");
            let oidc = crate::enroll_oidc::signed_fixture::Fixture::new_at(
                crate::storage::now_epoch_secs(),
            )
            .await;
            let directory = tempfile::tempdir().unwrap();
            let (issuer, _) = super::super::tests::transport_with_settings(
                &oidc,
                &directory,
                900,
                None,
                None,
                &[&node],
            )
            .await;
            let owner = issuer
                .authority
                .login("alice@example.org", &oidc.issuer(), "transport-owner", None)
                .unwrap();
            let hub = Arc::new(ReadHub::new(&super::super::limits::ReadLimits::default()).unwrap());
            hub.seed_nodes_for_test(vec![Node {
                node: node.clone(),
                status: Status::Healthy,
                delivery: Delivery::Live,
                last_success_at: Some(1000),
                last_source_at: Some(1000),
                via_hub: None,
                history_hidden: false,
                last_activity_at: None,
                activity_authority: None,
                endpoints: vec![serde_json::from_value(serde_json::json!({
                    "descriptor":{"id":format!("{SESSION}@{node}"),"node":node,
                        "kind":"instance","harness":"codex","state":"registered"},
                    "activity":{"state_epoch":"a".repeat(32),"incarnation":1,"revision":1,
                        "state":"idle","changed_at":1000,"fresh_at":1000},
                    "activity_stale":false,
                }))
                .unwrap()],
                endpoints_truncated: false,
                exchanges: vec![],
                source_gaps: vec![],
                no_listener_alerts: vec![],
            }]);
            hub.set_harness_transcript_client(client);
            let barriers = Arc::new((Barrier::new(2), Barrier::new(2)));
            *hub.live_open_lock_probe.lock().unwrap() = Some(barriers.clone());
            *hub.history_lock_probe.lock().unwrap() = Some(Box::new({
                let barriers = barriers.clone();
                move || {
                    barriers.1.wait();
                    std::fs::write(
                        std::env::var_os(LOCK_PROBE_MARKER).unwrap(),
                        b"both locks held",
                    )
                    .unwrap();
                }
            }));
            let masks = issuer.authority.masked_nodes().unwrap();
            record_probe_phase("setup-done");
            let history = std::thread::spawn({
                let hub = hub.clone();
                move || {
                    barriers.0.wait();
                    hub.history_page(&[Scope::Fleet], &Scope::Fleet, None, 1, &masks)
                        .unwrap();
                }
            });
            let selection = Selection {
                session: SESSION.into(),
                checkpoint: None,
                timestamps: false,
            };
            let opened = super::super::harness_transcript::open_live(
                &issuer,
                &hub,
                &owner.record,
                node,
                selection,
            )
            .await;
            history.join().unwrap();
            assert!(opened.is_ok(), "live open failed: {:?}", opened.err());
            assert!(issuer
                .authority
                .audit_records()
                .unwrap()
                .iter()
                .any(|row| row.action == "harness_live_open"));
            record_probe_phase("completed");
        });
    }

    #[test]
    fn partial_inventory_keeps_only_previous_same_scope_rows_stale_until_complete() {
        use crate::observe_collector_store::{CachedSnapshot, Cursor};
        const A: &str = "00000000-0000-4000-8000-000000000001";
        const B: &str = "00000000-0000-4000-8000-000000000002";
        const EPOCH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let view = |scope: &str, at: i64, complete: bool, names: &[&str]| {
            let endpoints: Vec<_> = names
                .iter()
                .map(|name| {
                    serde_json::json!({
                        "id":format!("{name}@laptop"),"node":"laptop","kind":"instance",
                        "harness":"claude","state":"registered",
                        "activity":{"state":"idle","state_epoch":EPOCH,"incarnation":1,
                            "revision":at,"changed_at":at,"fresh_at":at}

                    })
                })
                .collect();
            NodeView {
                node: "laptop".into(),
                status: NodeStatus::Healthy,
                failure: None,
                origin_hub: None,
                history_hidden: false,
                has_stored_history: true,
                events: vec![],
                latest_snapshot: Some(CachedSnapshot {
                    origin_hub: None,
                    received_at: at,
                    source_age_seconds: 0,
                    receipt_age_seconds: 0,
                    snapshot: serde_json::from_value(serde_json::json!({
                        "v":2,"node":"laptop","scope":scope,"observed_at":at,
                        "endpoints":endpoints,"truncated":false,
                        "activity":{"status":"enabled","complete":complete},
                        "available":if complete {"available"} else {"partial"},
                    }))
                    .unwrap(),
                }),
                cursor: Some(Cursor {
                    epoch: None,
                    scope: Some(scope.into()),
                    next: 0,
                }),
                gaps: vec![],
                truncated: false,
                backfill: false,
                last_activity: None,
            }
        };
        let target = |id| super::super::command_wire::Target {
            node: "laptop".into(),
            endpoint: format!("{id}@laptop"),
            incarnation: 1,
            state_epoch: EPOCH.into(),
            selector: None,
        };
        let mut source = PollSource::default();
        let mut update = |at, complete, names: &[&str]| {
            source.update(view("first", at, complete, names), Some(at), false)
        };
        let state = |update: &Update, id| {
            update
                .node
                .endpoints
                .iter()
                .find(|ep| ep.descriptor.id == format!("{id}@laptop"))
                .map(|ep| ep.descriptor.state)
        };
        let send =
            |update: &Update, id| super::super::send::resolve(Some(&update.node), &target(id));

        let current = update(1000, true, &[A, B]);
        assert_eq!(state(&current, A), Some(RegistrationState::Registered));
        assert!(send(&current, A).is_ok());

        let partial = update(1030, false, &[B]);
        assert_eq!(state(&partial, A), Some(RegistrationState::Registered));
        assert_eq!(send(&partial, A), Err("denied"));
        assert!(send(&partial, B).is_ok());

        let still_recent = update(1059, false, &[]);
        assert_eq!(state(&still_recent, A), Some(RegistrationState::Registered));
        assert_eq!(send(&still_recent, A), Err("denied"));
        let expired = update(1060, false, &[]);
        assert_eq!(
            state(&expired, A),
            Some(RegistrationState::Seen),
            "partial polls did not enumerate A and cannot refresh its registration"
        );
        assert_eq!(send(&expired, A), Err("denied"));
        assert_eq!(
            state(&expired, B),
            Some(RegistrationState::Registered),
            "the prior partial poll positively enumerated B and refreshed its registration"
        );
        assert_eq!(send(&expired, B), Err("denied"));

        let recovered = update(1061, false, &[A, B]);
        assert_eq!(state(&recovered, A), Some(RegistrationState::Registered));
        assert!(send(&recovered, A).is_ok());
        let removed = update(1062, true, &[B]);
        assert_eq!(
            state(&removed, A),
            None,
            "complete inventory removes A immediately"
        );
        assert_eq!(send(&removed, A), Err("denied"));

        let narrowed = source.update(view("narrowed", 1063, false, &[]), Some(1063), false);
        assert_eq!(
            state(&narrowed, B),
            None,
            "scope change clears the old inventory"
        );
    }
}
