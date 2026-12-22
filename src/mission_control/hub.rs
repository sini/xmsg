use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::authority::Scope;
use super::cursor::{CursorKey, Partition, ResumeFailure};
use super::protocol::{Attention, Delta, Node, Projection, Status};

const MAX_SEQUENCE: u64 = (1 << 53) - 1;

pub(super) struct ReplayLimits {
    pub events: usize,
    pub bytes: usize,
    pub window: Duration,
    pub queue_bytes: usize,
    pub queue_messages: usize,
}

pub(super) struct Snapshot {
    pub nodes: Vec<Node>,
    pub attention: Option<Vec<Attention>>,
    pub executor: Option<super::executor_wire::ExecutorView>,
    pub watermark: u64,
}

pub(super) struct Frozen {
    pub nodes: Vec<Arc<Node>>,
    pub attention: Option<Vec<Attention>>,
    pub executor: Option<super::executor_wire::ExecutorView>,
    pub watermark: u64,
}

#[derive(Clone)]
pub(super) struct Sequenced {
    pub seq: u64,
    pub at: i64,
    pub delta: Delta,
    pub repeated_exchange: bool,
}

struct Entry {
    update: Arc<Sequenced>,
    inserted: Instant,
    bytes: usize,
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum Reset {
    CursorInvalid,
    CursorExpired,
    EpochChanged,
    ScopeChanged,
    SlowConsumer,
}

pub(super) struct Batch {
    pub events: Vec<Sequenced>,
    pub through: u64,
    pub coalesced: bool,
}

pub(super) struct Hub {
    key: CursorKey,
    limits: ReplayLimits,
    seq: u64,
    bytes: usize,
    replay: VecDeque<Entry>,
    nodes: BTreeMap<String, Arc<Node>>,
    history_barriers: BTreeMap<String, u64>,
    attention: BTreeMap<String, Attention>,
    executors: BTreeMap<String, super::executor_wire::ExecutorView>,
}

impl Hub {
    pub(super) fn new(limits: ReplayLimits) -> Result<Self, ring::error::Unspecified> {
        Ok(Self {
            key: CursorKey::new()?,
            limits,
            seq: 0,
            bytes: 0,
            replay: VecDeque::new(),
            nodes: BTreeMap::new(),
            history_barriers: BTreeMap::new(),
            attention: BTreeMap::new(),
            executors: BTreeMap::new(),
        })
    }

    pub(super) fn nodes_ref(&self) -> &BTreeMap<String, Arc<Node>> {
        &self.nodes
    }

    pub(super) fn apply_executor(
        &mut self,
        view: super::executor_wire::ExecutorView,
        at: i64,
        now: Instant,
    ) -> Result<(), serde_json::Error> {
        let changed = self.executors.get(&view.node) != Some(&view);
        self.executors.insert(view.node.clone(), view.clone());
        if changed {
            self.append(Delta::ExecutorChanged { view }, at, now)?;
        }
        Ok(())
    }

    pub(super) fn watermark(&self) -> u64 {
        self.seq
    }

    pub(super) fn epoch(&self) -> String {
        self.key.epoch()
    }

    pub(super) fn cursor(
        &self,
        seq: u64,
        partition: &Partition,
    ) -> Result<String, ring::error::Unspecified> {
        self.key.issue(seq, partition)
    }

    pub(super) fn hide(
        &mut self,
        name: &str,
        denied: bool,
        at: i64,
        now: Instant,
    ) -> Result<(), serde_json::Error> {
        let Some(mut node) = self.nodes.get(name).map(|node| (**node).clone()) else {
            return Ok(());
        };
        node.history_hidden = true;
        node.status = if denied {
            Status::Denied
        } else {
            Status::PendingRevalidation
        };
        node.endpoints.clear();
        node.exchanges.clear();
        node.source_gaps.clear();
        node.endpoints_truncated = false;
        node.activity_authority = None;
        let (status_since, coverage_since) = self.condition_since(&node, false, at);
        let items = super::attention::derive(
            &node,
            &super::attention::ObservedCondition {
                status_since,
                coverage_since,
                unreachable: false,
            },
        );
        self.apply(node, items, Vec::new(), at, now)
    }

    pub(super) fn apply(
        &mut self,
        node: Node,
        items: Vec<Attention>,
        mut deltas: Vec<Delta>,
        at: i64,
        now: Instant,
    ) -> Result<(), serde_json::Error> {
        let next_status = node.wire_status();
        let previous = self.nodes.get(&node.node);
        if previous.is_none_or(|old| old.wire_status() != next_status) {
            deltas.insert(0, Delta::NodeStatus(next_status));
        }
        if !node.history_hidden && node.status != Status::RemovedRetained {
            let previous = previous
                .map(|old| {
                    old.endpoints
                        .iter()
                        .map(|ep| (ep.descriptor.id.as_str(), ep))
                        .collect::<BTreeMap<_, _>>()
                })
                .unwrap_or_default();
            for ep in &node.endpoints {
                let unchanged = match previous.get(ep.descriptor.id.as_str()) {
                    Some(old) => serde_json::to_vec(old)? == serde_json::to_vec(ep)?,
                    None => false,
                };
                if !unchanged {
                    deltas.push(Delta::EndpointUpserted {
                        node: node.node.clone(),
                        endpoint: Box::new(ep.clone()),
                    });
                }
            }
            for id in previous.keys() {
                if !node.endpoints.iter().any(|ep| ep.descriptor.id == *id) {
                    deltas.push(Delta::EndpointRemoved {
                        node: node.node.clone(),
                        id: (*id).to_owned(),
                    });
                }
            }
        }
        let next_items: BTreeMap<_, _> = items
            .into_iter()
            .map(|item| (item.id.clone(), item))
            .collect();
        for (id, old) in &self.attention {
            if old.node == node.node && !next_items.contains_key(id) {
                deltas.push(Delta::AttentionCleared {
                    id: id.clone(),
                    cleared_at: at,
                    removed: old.clone(),
                });
            }
        }
        for (id, item) in &next_items {
            if self.attention.get(id) != Some(item) {
                deltas.push(Delta::AttentionUpserted { item: item.clone() });
            }
        }
        let entries = deltas
            .into_iter()
            .map(|delta| {
                let bytes = serde_json::to_vec(&delta)?.len();
                Ok((delta, bytes))
            })
            .collect::<Result<Vec<_>, serde_json::Error>>()?;
        if self.seq.saturating_add(entries.len() as u64) > MAX_SEQUENCE {
            return Err(<serde_json::Error as serde::ser::Error>::custom(
                "sequence exhausted",
            ));
        }
        if previous.is_some_and(|old| old.history_hidden != node.history_hidden)
            || node.status == Status::RemovedRetained
        {
            self.history_barriers.insert(node.node.clone(), self.seq);
        }
        for (delta, _) in &entries {
            let (item, cleared_at) = match delta {
                Delta::AttentionUpserted { item } if !self.attention.contains_key(&item.id) => {
                    (item, None)
                }
                Delta::AttentionCleared {
                    removed,
                    cleared_at,
                    ..
                } => (removed, Some(*cleared_at)),
                _ => continue,
            };
            if let Some(subject) = &item.endpoint {
                tracing::info!(
                    target: "xmsg::attention_audit",
                    source_kind = "activity",
                    source = %item.node,
                    subject = %subject,
                    transition = if cleared_at.is_some() { "clear" } else { "raise" },
                    kind = ?item.kind,
                    source_changed_at_ms = item.since,
                    observed_at_ms = at,
                    cleared_at_ms = ?cleared_at,
                    "attention transition"
                );
            }
        }
        self.attention.retain(|_, item| item.node != node.node);
        self.attention.extend(next_items);
        self.nodes.insert(node.node.clone(), Arc::new(node));
        for (delta, bytes) in entries {
            self.append_encoded(delta, bytes, at, now, false);
        }
        Ok(())
    }

    pub(super) fn condition_since(&self, node: &Node, unreachable: bool, now: i64) -> (i64, i64) {
        use super::protocol::AttentionKind;
        let wanted_status = if node.status == Status::Denied {
            AttentionKind::NodeDenied
        } else if unreachable {
            AttentionKind::NodeUnreachable
        } else {
            AttentionKind::NodeStale
        };
        let since = |kind| {
            self.attention
                .values()
                .find(|item| item.node == node.node && item.kind == kind)
                .map_or(now, |item| item.since)
        };
        (since(wanted_status), since(AttentionKind::CoverageGap))
    }

    pub(super) fn scope_available(&self, projection: &Projection<'_>) -> bool {
        match projection.scope {
            Scope::LiveView { .. } => false,
            Scope::Fleet | Scope::Attention => !projection.grants.is_empty(),
            Scope::Node { node } => self.nodes.get(node).is_some_and(|view| {
                view.status != Status::RemovedRetained
                    && !view.history_hidden
                    && !(projection.masked)(node)
                    && projection.node_allowed(node)
            }),
            Scope::Session { node, endpoint } => self.nodes.get(node).is_some_and(|view| {
                view.status != Status::RemovedRetained
                    && !view.history_hidden
                    && projection.endpoint_allowed(node, endpoint)
                    && view
                        .endpoints
                        .iter()
                        .any(|entry| entry.descriptor.id == *endpoint)
            }),
            Scope::Executor { node } => {
                self.executors.contains_key(node)
                    && !(projection.masked)(node)
                    && projection.node_allowed(node)
            }
        }
    }

    pub(super) fn frozen(&self, projection: &Projection<'_>) -> Frozen {
        let attention = (projection.scope == &Scope::Attention).then(|| {
            let mut items: Vec<_> = self
                .attention
                .values()
                .filter_map(|item| projection.project_attention(item))
                .collect();
            items.sort_by(|a, b| (a.since, &a.id).cmp(&(b.since, &b.id)));
            items
        });
        let executor = match projection.scope {
            Scope::Executor { node }
                if projection.node_allowed(node) && !(projection.masked)(node) =>
            {
                self.executors.get(node).cloned()
            }
            _ => None,
        };
        Frozen {
            nodes: self
                .nodes
                .values()
                .filter(|node| projection.node_allowed(&node.node))
                .cloned()
                .collect(),
            attention,
            executor,
            watermark: self.seq,
        }
    }

    pub(super) fn snapshot(&self, projection: &Projection<'_>) -> Snapshot {
        let frozen = self.frozen(projection);
        Snapshot {
            nodes: frozen
                .nodes
                .iter()
                .filter_map(|node| projection.project_node(node))
                .collect(),
            attention: frozen.attention,
            executor: frozen.executor,
            watermark: frozen.watermark,
        }
    }

    pub(super) fn append(
        &mut self,
        delta: Delta,
        at: i64,
        now: Instant,
    ) -> Result<(), serde_json::Error> {
        let seq = self
            .seq
            .checked_add(1)
            .filter(|&seq| seq <= MAX_SEQUENCE)
            .ok_or_else(|| {
                <serde_json::Error as serde::ser::Error>::custom("sequence exhausted")
            })?;
        let bytes = serde_json::to_vec(&delta)?.len();
        debug_assert_eq!(seq, self.seq + 1);
        self.append_encoded(delta, bytes, at, now, false);
        Ok(())
    }

    pub(super) fn repeat_send_exchange(
        &mut self,
        message_id: &str,
        endpoint: &str,
        at: i64,
        now: Instant,
    ) -> Result<(), serde_json::Error> {
        self.expire(now);
        let mut nodes = std::collections::HashSet::new();
        let corrections: Vec<_> = self
            .replay
            .iter()
            .rev()
            .filter_map(|entry| {
                let update = &entry.update;
                let Delta::Exchange { node, event } = &update.delta else {
                    return None;
                };
                if update.repeated_exchange
                    || !self.current(update)
                    || event.message_id.as_deref() != Some(message_id)
                    || event.to.as_deref() != Some(endpoint)
                    || event.reply_id.is_some()
                    || !event
                        .from
                        .as_deref()
                        .and_then(|address| address.rsplit_once('@'))
                        .is_some_and(|(sender, _)| {
                            matches!(sender, super::send::SENDER | super::send::LEAF_PRINCIPAL)
                        })
                    || !nodes.insert(node)
                {
                    return None;
                }
                Some((update.delta.clone(), entry.bytes))
            })
            .collect();
        if self.seq.saturating_add(corrections.len() as u64) > MAX_SEQUENCE {
            return Err(<serde_json::Error as serde::ser::Error>::custom(
                "sequence exhausted",
            ));
        }
        for (delta, bytes) in corrections {
            self.append_encoded(delta, bytes, at, now, true);
        }
        Ok(())
    }

    fn append_encoded(
        &mut self,
        delta: Delta,
        bytes: usize,
        at: i64,
        now: Instant,
        repeated_exchange: bool,
    ) {
        self.seq += 1;
        if bytes <= self.limits.bytes {
            self.bytes += bytes;
            self.replay.push_back(Entry {
                update: Arc::new(Sequenced {
                    seq: self.seq,
                    at,
                    delta,
                    repeated_exchange,
                }),
                inserted: now,
                bytes,
            });
            self.expire(now);
        } else {
            self.bytes = 0;
            self.replay.clear();
        }
    }

    pub(super) fn resume(
        &mut self,
        cursor: &str,
        partition: &Partition,
        now: Instant,
    ) -> Result<u64, Reset> {
        let seq = self
            .key
            .verify(cursor, partition)
            .map_err(|error| match error {
                ResumeFailure::Invalid => Reset::CursorInvalid,
                ResumeFailure::EpochChanged => Reset::EpochChanged,
            })?;
        self.check_sequence(seq, now)?;
        Ok(seq)
    }

    pub(super) fn after(
        &mut self,
        seq: u64,
        now: Instant,
    ) -> Result<impl Iterator<Item = &Sequenced>, Reset> {
        self.check_sequence(seq, now)?;
        let view: &Self = self;
        Ok(view
            .replay
            .iter()
            .filter(move |entry| entry.update.seq > seq && view.current(&entry.update))
            .map(|entry| entry.update.as_ref()))
    }

    pub(super) fn project_after(
        &mut self,
        seq: u64,
        projection: &Projection<'_>,
        cap: usize,
        replaying: bool,
        now: Instant,
    ) -> Result<Batch, Reset> {
        self.check_sequence(seq, now)?;
        let mut history = Vec::new();
        let mut bytes: usize = 0;
        for entry in self
            .replay
            .iter()
            .filter(|entry| entry.update.seq > seq && self.current(&entry.update))
        {
            let Some(delta) = projection.project_delta(&entry.update.delta) else {
                continue;
            };
            let projected_bytes = if projection.viewer {
                serde_json::to_vec(&delta)
                    .map_err(|_| Reset::SlowConsumer)?
                    .len()
            } else {
                entry.bytes
            };
            bytes = bytes.saturating_add(projected_bytes);
            history.push((entry, projected_bytes));
        }
        let original = history.len();
        if !replaying
            && (bytes > self.limits.queue_bytes / 2
                || history.len() > self.limits.queue_messages / 2)
        {
            let mut keys = std::collections::HashSet::new();
            history.reverse();
            history.retain(|&(entry, projected_bytes)| {
                let keep = entry
                    .update
                    .delta
                    .coalesce_key()
                    .is_none_or(|key| keys.insert(key));
                if !keep {
                    bytes -= projected_bytes;
                }
                keep
            });
            history.reverse();
        }
        if !replaying
            && (bytes > self.limits.queue_bytes || history.len() > self.limits.queue_messages)
        {
            return Err(Reset::SlowConsumer);
        }
        let retained = history.len();
        let mut events = Vec::new();
        let mut through = seq;
        let mut queued_bytes = 0usize;
        for (entry, projected_bytes) in history {
            if events.len() == cap
                || (!events.is_empty()
                    && queued_bytes.saturating_add(projected_bytes) > self.limits.queue_bytes)
            {
                break;
            }
            queued_bytes = queued_bytes.saturating_add(projected_bytes);
            through = entry.update.seq;
            let Some(delta) = projection.project_delta(&entry.update.delta) else {
                continue;
            };
            events.push(Sequenced {
                delta,
                seq: entry.update.seq,
                at: entry.update.at,
                repeated_exchange: entry.update.repeated_exchange,
            });
        }
        if events.len() == retained {
            through = self.seq;
        }
        Ok(Batch {
            events,
            through,
            coalesced: original != retained,
        })
    }

    pub(super) fn current(&self, event: &Sequenced) -> bool {
        !event.delta.contains_history()
            || self
                .history_barriers
                .get(event.delta.node())
                .is_none_or(|&barrier| event.seq > barrier)
    }

    fn check_sequence(&mut self, seq: u64, now: Instant) -> Result<(), Reset> {
        self.expire(now);
        let floor = self
            .replay
            .front()
            .map_or(self.seq, |entry| entry.update.seq - 1);
        if seq < floor {
            return Err(Reset::CursorExpired);
        }
        if seq > self.seq {
            return Err(Reset::CursorInvalid);
        }
        Ok(())
    }

    fn expire(&mut self, now: Instant) {
        while self.replay.front().is_some_and(|entry| {
            self.replay.len() > self.limits.events
                || self.bytes > self.limits.bytes
                || now.saturating_duration_since(entry.inserted) > self.limits.window
        }) {
            self.bytes -= self.replay.pop_front().expect("nonempty replay").bytes;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn late_attribution_repeats_only_the_current_exact_exchange() {
        let mut hub = Hub::new(ReplayLimits {
            events: 8,
            bytes: 32 * 1024,
            window: Duration::from_secs(120),
            queue_bytes: 32 * 1024,
            queue_messages: 8,
        })
        .unwrap();
        let now = Instant::now();
        let event = serde_json::from_value(serde_json::json!({
            "sequence": 17, "observed_at": 1, "persisted_at": 1,
            "kind": "message_recorded", "from": "mission-control@collector",
            "to": "session@n1", "message_id": "msg", "available": "not_recorded"
        }))
        .unwrap();
        hub.append(
            Delta::Exchange {
                node: "n1".into(),
                event,
            },
            1,
            now,
        )
        .unwrap();
        hub.repeat_send_exchange("msg", "sibling@n1", 2, now)
            .unwrap();
        hub.repeat_send_exchange("other", "session@n1", 2, now)
            .unwrap();
        assert_eq!(hub.seq, 1);
        hub.repeat_send_exchange("msg", "session@n1", 2, now)
            .unwrap();
        assert_eq!(hub.seq, 2);
        let repeated = &hub.replay.back().unwrap().update;
        assert!(repeated.repeated_exchange);
        assert!(matches!(&repeated.delta, Delta::Exchange { event, .. } if event.sequence == 17));
        hub.history_barriers.insert("n1".into(), hub.seq);
        hub.repeat_send_exchange("msg", "session@n1", 3, now)
            .unwrap();
        assert_eq!(hub.seq, 2);
    }

    #[test]
    fn vr3_viewer_projection_filters_snapshot_attention_live_and_replay() {
        use serde_json::json;

        let mut hub = Hub::new(ReplayLimits {
            events: 128,
            bytes: 256 * 1024,
            window: Duration::from_secs(120),
            queue_bytes: 256 * 1024,
            queue_messages: 128,
        })
        .unwrap();
        let now = Instant::now();
        let node: Node = serde_json::from_value(json!({
            "node": "a", "status": "healthy", "delivery": "live", "history_hidden": false,
            "via_hub": "private-peer", "endpoints_truncated": true,
            "endpoints": [{
                "descriptor": {
                    "id": "runner@a", "node": "a", "kind": "instance",
                    "harness": "claude", "state": "registered", "label": "private-label",
                    "context": {"worktree": "/private/worktree", "generation": 1,
                        "updated_at": 3, "stale": false}
                },
                "activity": {
                    "state": "blocked", "block": "input", "reason": "contradictory",
                    "state_epoch": "0123456789abcdef0123456789abcdef",
                    "incarnation": 2, "revision": 17, "changed_at": 3, "fresh_at": 4
                }
            }],
            "exchanges": [{"event": {
                "sequence": 1, "observed_at": 5, "persisted_at": 5,
                "kind": "message_recorded", "available": "not_recorded",
                "from": "runner@a", "to": "peer@b", "message_id": "private-message"
            }}],
            "source_gaps": []
        }))
        .unwrap();
        let other = Node {
            node: "b".into(),
            endpoints: vec![],
            exchanges: vec![],
            ..node.clone()
        };
        let item: Attention = serde_json::from_value(json!({
            "id": "first", "kind": "blocked_input", "node": "a", "endpoint": "runner@a",
            "since": 3, "detail": {"reason": "contradictory", "delivery": "live"}
        }))
        .unwrap();
        let hidden = Attention {
            id: "private-attention".into(),
            node: "b".into(),
            endpoint: Some("peer@b".into()),
            ..item.clone()
        };
        let exchange = Delta::Exchange {
            node: "a".into(),
            event: node.exchanges[0].event.clone(),
        };
        hub.apply(node, vec![item], vec![exchange], 5, now).unwrap();
        hub.apply(other, vec![hidden], vec![], 5, now).unwrap();

        let grants = [Scope::Node { node: "a".into() }];
        let fleet = Projection {
            reply_transport_ids: false,
            endpoint_pages: false,
            endpoint_custom_title: false,
            endpoint_session_metadata: false,
            transcript_grant: false,
            viewer: true,
            scope: &Scope::Fleet,
            grants: &grants,
            masked: &|_| false,
            activity: true,
        };
        let detail = Projection {
            scope: &grants[0],
            ..fleet
        };
        let attention = Projection {
            scope: &Scope::Attention,
            ..fleet
        };
        let assert_safe = |wire: String| {
            for canary in ["private-", "/private/", "peer@b", "contradictory"] {
                assert!(!wire.contains(canary), "viewer leaked {canary}: {wire}");
            }
        };
        for projection in [&fleet, &detail] {
            let snapshot = hub.snapshot(projection);
            assert_eq!(snapshot.nodes.len(), 1);
            assert_eq!(snapshot.nodes[0].endpoints.len(), 1);
            assert!(!snapshot.nodes[0].endpoints_truncated);
            assert!(snapshot.nodes[0].exchanges.is_empty());
            assert_safe(serde_json::to_string(&snapshot.nodes).unwrap());
        }
        let requests = hub.snapshot(&attention).attention.unwrap();
        assert_eq!(requests.len(), 1);
        assert_safe(serde_json::to_string(&requests).unwrap());
        for projection in [&detail, &attention] {
            for replaying in [false, true] {
                let batch = hub
                    .project_after(0, projection, 10, replaying, now)
                    .unwrap();
                assert!(!batch.events.is_empty());
                for event in batch.events {
                    assert_eq!(event.delta.node(), "a");
                    assert_safe(serde_json::to_string(&event.delta).unwrap());
                }
            }
        }
        for node in ["b", "missing"] {
            let denied = Projection {
                scope: &Scope::Node { node: node.into() },
                ..fleet
            };
            assert!(!hub.scope_available(&denied));
        }
        let mut cleared = (*hub.nodes["a"]).clone();
        cleared.endpoints[0].activity = None;
        let before_clear = hub.watermark();
        hub.apply(cleared, vec![], vec![], 6, now).unwrap();
        let batch = hub
            .project_after(before_clear, &attention, 10, false, now)
            .unwrap();
        assert!(batch.events.iter().any(|entry| matches!(
            &entry.delta, Delta::AttentionCleared { id, cleared_at: 6, .. } if id == "first"
        )));
        assert!(hub.snapshot(&attention).attention.unwrap().is_empty());
    }

    #[test]
    fn snapshot_watermark_is_followed_by_ordered_replay_or_reset() {
        let mut hub = Hub::new(ReplayLimits {
            events: 2,
            bytes: 1024,
            window: Duration::from_secs(2),
            queue_bytes: 1024 * 1024,
            queue_messages: 1024,
        })
        .unwrap();
        let partition = Partition::new(b"fleet", b"local-record", 1);
        let now = Instant::now();
        let event = || Delta::EndpointRemoved {
            node: "laptop".to_owned(),
            id: "endpoint@laptop".to_owned(),
        };
        hub.append(event(), 12, now).unwrap();
        let snapshot = hub.snapshot(&Projection {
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
        });
        let cursor = hub.cursor(snapshot.watermark, &partition).unwrap();
        hub.append(event(), 13, now).unwrap();
        hub.append(event(), 14, now).unwrap();
        let after = hub.resume(&cursor, &partition, now).unwrap();
        assert_eq!(
            hub.after(after, now)
                .unwrap()
                .map(|event| event.seq)
                .collect::<Vec<_>>(),
            [2, 3]
        );
        hub.append(event(), 15, now).unwrap();
        assert_eq!(
            hub.resume(&cursor, &partition, now),
            Err(Reset::CursorExpired)
        );
    }
    #[test]
    fn sustained_backlog_coalesces_state_and_resets_history_without_silent_loss() {
        use crate::observe_export::{Availability, EventKind, ExportEvent};
        let mut hub = Hub::new(ReplayLimits {
            events: 4096,
            bytes: 8 * 1024 * 1024,
            window: Duration::from_secs(120),
            queue_bytes: 1024 * 1024,
            queue_messages: 1024,
        })
        .unwrap();
        let now = Instant::now();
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
        let state = || Delta::EndpointRemoved {
            node: "laptop".into(),
            id: "agent@laptop".into(),
        };
        let exchange = |seq| Delta::Exchange {
            node: "laptop".into(),
            event: ExportEvent {
                recipient_receipt: None,
                sequence: seq,
                kind: EventKind::MessageRecorded,
                source_at: None,
                observed_at: 100,
                persisted_at: 100,
                from: Some("agent@laptop".into()),
                to: Some("worker@laptop".into()),
                message_id: None,
                reply_id: None,
                pushed_id: None,
                thread_id: None,
                outcome: None,
                reason: None,
                available: Availability::NotRecorded,
                activity: None,
            },
        };
        for _ in 0..550 {
            hub.append(state(), 100, now).unwrap();
        }
        hub.append(exchange(1), 100, now).unwrap();
        hub.append(exchange(2), 100, now).unwrap();
        let batch = hub.project_after(0, &projection, 8, false, now).unwrap();
        assert!(batch.coalesced);
        assert_eq!(
            batch
                .events
                .iter()
                .map(|event| event.seq)
                .collect::<Vec<_>>(),
            [550, 551, 552],
            "history events cannot coalesce"
        );
        let restricted = Scope::Session {
            node: "laptop".into(),
            endpoint: "agent@laptop".into(),
        };
        let scoped = Projection {
            reply_transport_ids: false,
            endpoint_pages: false,
            endpoint_custom_title: false,
            endpoint_session_metadata: false,
            transcript_grant: false,
            viewer: false,
            scope: &Scope::Fleet,
            grants: std::slice::from_ref(&restricted),
            masked: &|_| false,
            activity: true,
        };
        let owner = hub.project_after(550, &projection, 8, true, now).unwrap();
        let machine = hub.project_after(550, &scoped, 8, true, now).unwrap();
        assert_eq!(owner.events.len(), 2);
        assert!(
            machine.events.is_empty(),
            "replay disclosed an out-of-scope exchange counterpart"
        );
        let mut cross_node = exchange(3);
        if let Delta::Exchange { event, .. } = &mut cross_node {
            event.to = Some("private@remote".into());
        }
        hub.append(cross_node, 100, now).unwrap();
        let replay = hub.project_after(552, &scoped, 8, true, now).unwrap();
        assert_eq!(replay.events.len(), 1);
        let wire = serde_json::to_string(&replay.events[0].delta).unwrap();
        assert!(wire.contains("other node"));
        assert!(!wire.contains("private@remote"));
        let owner_replay = hub.project_after(552, &projection, 8, true, now).unwrap();
        assert!(serde_json::to_string(&owner_replay.events[0].delta)
            .unwrap()
            .contains("private@remote"));
        for seq in 0..1024 {
            hub.append(exchange(seq), 100, now).unwrap();
        }
        assert!(
            matches!(
                hub.project_after(0, &projection, 8, false, now),
                Err(Reset::SlowConsumer)
            ),
            "overflow must reset instead of silently dropping history"
        );
    }
}
