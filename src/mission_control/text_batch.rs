//! `text_batch`: one browser request for a page of message bodies and exact replies.
//!
//! Each item is authorized, masked and audited exactly as the single-id `message_body` and
//! `transcript` reads are. Items left to read are grouped by origin node and fetched with one
//! batch request per origin (`fetch_texts`), at most `ORIGINS_AT_ONCE` origins at a time, in a task
//! outside the WebSocket loop; each origin's answers stream back as soon as that origin answers,
//! so a slow or offline origin delays only its own rows. Successful reads are kept briefly in
//! memory, keyed by the reader's record, principal, grants and grant epoch.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use serde_json::{json, Value};
use tokio::sync::mpsc;

use super::authority::{Class, Record, TextAudit};
use super::limits::ReadLimits;
use super::request::{Code, TextItem};
use super::upstream::ReadHub;
use super::Issuer;
use crate::observe_texts::{TextQuery, TextStatus};

/// Origins one batch reads at once.
pub(super) const ORIGINS_AT_ONCE: usize = 8;
const READ_WINDOW: std::time::Duration = std::time::Duration::from_secs(12);
/// Batches one connection may have in flight; another is refused `rate_limited`.
pub(super) const BATCHES_PER_CONNECTION: usize = 2;
const CACHE_TTL: Duration = Duration::from_secs(30);
const CACHE_ENTRIES: usize = 4096;

/// A frame for the WebSocket loop to send: the node it discloses (checked against the mask at
/// handoff), or `None` for the closing `text_batch_done`, plus any internal local-leaf target
/// binding for the final writer fence.
pub(super) type Frame = (
    Option<String>,
    Value,
    Option<crate::recipient_body::Receipt>,
    Option<super::upstream::LocalTargetBinding>,
);

type BatchAnswer = (
    TextItem,
    Outcome,
    Option<super::upstream::LocalTargetBinding>,
);

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct Key {
    record_id: String,
    principal: String,
    grants: String,
    epoch: i64,
    node: String,
    message_id: String,
    seq: Option<i64>,
    receipt: Option<crate::recipient_body::Receipt>,
}

/// Successful text reads, in memory only, for `CACHE_TTL`, at most `CACHE_ENTRIES`, oldest
/// evicted first. A read is served only to the record, principal, grants and grant epoch that
/// made it; a record's entries are dropped when its session is invalidated.
pub(crate) struct TextCache {
    inner: Mutex<Inner>,
    ttl: Mutex<Duration>,
}

#[derive(Default)]
struct Inner {
    map: HashMap<Key, (Instant, Value)>,
    order: VecDeque<(Instant, Key)>,
}

impl Inner {
    fn pop_oldest(&mut self) -> bool {
        let Some((at, key)) = self.order.pop_front() else {
            return false;
        };
        if self.map.get(&key).is_some_and(|(stored, _)| *stored == at) {
            self.map.remove(&key);
        }
        true
    }
}

impl TextCache {
    pub(crate) fn new() -> Self {
        Self {
            inner: Mutex::default(),
            ttl: Mutex::new(CACHE_TTL),
        }
    }

    fn ttl(&self) -> Duration {
        self.ttl.lock().map_or(Duration::ZERO, |ttl| *ttl)
    }

    fn get(&self, key: &Key) -> Option<Value> {
        let ttl = self.ttl();
        let mut inner = self.inner.lock().ok()?;
        match inner.map.get(key) {
            Some((at, value)) if at.elapsed() < ttl => Some(value.clone()),
            Some(_) => {
                inner.map.remove(key);
                None
            }
            None => None,
        }
    }

    fn put(&self, key: Key, value: Value) {
        let ttl = self.ttl();
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        while inner
            .order
            .front()
            .is_some_and(|(at, _)| at.elapsed() >= ttl)
        {
            inner.pop_oldest();
        }
        while inner.map.len() >= CACHE_ENTRIES && inner.pop_oldest() {}
        let now = Instant::now();
        inner.order.push_back((now, key.clone()));
        inner.map.insert(key, (now, value));
    }

    /// Drops every read made under `record_id` (its session was revoked or its grant changed).
    pub(crate) fn forget_record(&self, record_id: &str) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.map.retain(|key, _| key.record_id != record_id);
            inner.order.retain(|(_, key)| key.record_id != record_id);
        }
    }

    #[cfg(test)]
    pub(crate) fn set_ttl_for_test(&self, ttl: Duration) {
        *self.ttl.lock().unwrap() = ttl;
    }

    #[cfg(test)]
    pub(crate) fn len_for_test(&self, record_id: &str) -> usize {
        let inner = self.inner.lock().unwrap();
        inner
            .map
            .keys()
            .filter(|key| key.record_id == record_id)
            .count()
    }
}

type Outcome = Result<Value, Code>;

fn outcome_name(code: Code) -> &'static str {
    match code {
        Code::Forbidden => "forbidden",
        Code::CaptureDisabled => "capture_disabled",
        Code::RateLimited => "rate_limited",
        Code::NotFoundOrDenied => "not_found_or_denied",
        Code::Internal => "internal",
        Code::Deferred => "deferred",
        Code::Unsupported => "unsupported",
        _ => "unavailable",
    }
}

fn frame(id: u32, item: &TextItem, outcome: &Outcome) -> Value {
    let mut frame = json!({
        "v": 1, "type": "text_item", "re": id,
        "node": item.node, "message_id": item.message_id,
    });
    if let Some(receipt) = &item.receipt {
        frame["receipt"] = json!(receipt);
    }
    if let Some(seq) = item.seq {
        frame["seq"] = json!(seq);
    }
    match outcome {
        Ok(text) => frame[if item.seq.is_some() { "reply" } else { "body" }] = text.clone(),
        Err(code) => frame["code"] = json!(code),
    }
    frame
}

/// Commits the audit rows, then queues the frames; an audit that fails releases no text.
async fn emit(
    issuer: &Issuer,
    record: &Record,
    id: u32,
    node: Option<&str>,
    answers: Vec<BatchAnswer>,
    out: &mpsc::Sender<Frame>,
) -> Result<(), ()> {
    if answers.is_empty() {
        return Ok(());
    }
    let rows: Vec<_> = answers
        .iter()
        .map(|(item, outcome, _)| TextAudit {
            body: item.seq.is_none(),
            recipient_copy: item.receipt.is_some(),
            node: &item.node,
            message_id: &item.message_id,
            after: item.seq.map(|seq| seq - 1),
            outcome: outcome
                .as_ref()
                .map_or_else(|code| outcome_name(*code), |_| "ok"),
        })
        .collect();
    let audited = issuer.authority.audit_text_fetches(record, &rows).is_ok();
    for (item, outcome, binding) in &answers {
        let (outcome, binding) = match outcome {
            Ok(_) if !audited => (Err(Code::Internal), None),
            other => (other.clone(), binding.clone()),
        };
        let node = node.map(str::to_owned).or_else(|| Some(item.node.clone()));
        out.send((
            node,
            frame(id, item, &outcome),
            item.receipt.clone(),
            binding,
        ))
        .await
        .map_err(|_| ())?;
    }
    Ok(())
}

/// Answer each item from one bounded request to its origin.
async fn read_origin(
    fetcher: Arc<dyn super::upstream::TranscriptFetcher>,
    node: String,
    items: Vec<TextItem>,
    deadline: tokio::time::Instant,
) -> (String, Vec<BatchAnswer>) {
    let queries: Vec<TextQuery> = items
        .iter()
        .map(|item| TextQuery {
            message_id: item.message_id.clone(),
            seq: item.seq,
            receipt: item.receipt.clone(),
        })
        .collect();
    use crate::observe_collector_net::Error;
    let read = if tokio::time::Instant::now() >= deadline {
        Err(Error::Pending)
    } else {
        tokio::time::timeout_at(deadline, fetcher.fetch_texts(&node, &queries))
            .await
            .unwrap_or(Err(Error::Pending))
    }
    .and_then(|results| {
        if results.len() == items.len() {
            Ok(results)
        } else {
            Err(crate::observe_collector_net::Error::Malformed)
        }
    });
    let answers = match read {
        Ok(results) => items
            .into_iter()
            .zip(results)
            .map(|(item, result)| {
                let outcome = match result.status {
                    TextStatus::Ok if item.seq.is_some() => Ok(json!(result.reply)),
                    TextStatus::Ok => Ok(json!(result.body)),
                    TextStatus::Deferred => Err(Code::Deferred),
                    TextStatus::Denied => Err(Code::NotFoundOrDenied),
                    TextStatus::CaptureDisabled => Err(Code::CaptureDisabled),
                    TextStatus::Unavailable => Err(Code::Unavailable),
                };
                (item, outcome, None)
            })
            .collect(),
        Err(error) => {
            let code = if error == crate::observe_collector_net::Error::Pending {
                Code::Deferred
            } else {
                super::upstream::fetch_code(error)
            };
            items
                .into_iter()
                .map(|item| (item, Err(code), None))
                .collect()
        }
    };
    (node, answers)
}

pub(super) fn recipient_current(
    hub: &ReadHub,
    node: &str,
    message_id: &str,
    receipt: &crate::recipient_body::Receipt,
) -> bool {
    let Some((recipient, origin)) = receipt.recipient.rsplit_once('@') else {
        return false;
    };
    origin == node
        && receipt.valid()
        && hub
            .harness_source(node, recipient, false)
            .is_some_and(|(_, route, _)| route.starts_with("direct:"))
        && hub
            .with_node(node, |view| {
                view.is_some_and(|view| {
                    view.endpoints.iter().any(|endpoint| {
                        endpoint.descriptor.id == receipt.recipient
                            && endpoint.activity_stale == Some(false)
                            && endpoint.activity.as_ref().is_some_and(|activity| {
                                activity.state_epoch == receipt.state_epoch
                                    && activity.incarnation == receipt.incarnation
                            })
                    }) && view.exchanges.iter().any(|row| {
                        row.event.message_id.as_deref() == Some(message_id)
                            && row.event.recipient_receipt.as_ref() == Some(receipt)
                    })
                })
            })
            .unwrap_or(false)
}

/// Runs one `text_batch` to completion, sending each answer as it is ready and then
/// `text_batch_done`. Runs as its own task; the WebSocket loop only forwards the frames.
pub(super) async fn run(
    issuer: Arc<Issuer>,
    hub: Arc<ReadHub>,
    record: Record,
    limits: ReadLimits,
    id: u32,
    items: Vec<TextItem>,
    out: mpsc::Sender<Frame>,
) {
    let mut seen = HashSet::new();
    let items: Vec<TextItem> = items
        .into_iter()
        .filter(|item| {
            seen.insert((
                item.node.clone(),
                item.message_id.clone(),
                item.seq,
                item.receipt.clone(),
            ))
        })
        .collect();
    let mask = issuer.authority.masked_nodes();
    let masked = |node: &str| mask.as_ref().is_ok_and(|mask| mask.contains(node));
    let epoch = issuer.authority.grant_epoch(&record);
    let grants = serde_json::to_string(&record.grants).unwrap_or_default();
    let key = |item: &TextItem, epoch: i64| Key {
        record_id: record.record_id.clone(),
        principal: record.principal.clone(),
        grants: grants.clone(),
        epoch,
        node: item.node.clone(),
        message_id: item.message_id.clone(),
        seq: item.seq,
        receipt: item.receipt.clone(),
    };

    let mut now = Vec::new();
    let mut local_misses = Vec::new();
    let mut misses = Vec::new();
    for item in items {
        let is_local_body = item.seq.is_none() && hub.is_local_leaf(&item.node);
        let allowed = if item.seq.is_none() {
            issuer
                .authority
                .allows_message_body(&record, Some(&item.node))
        } else {
            record.class != Class::Viewer && record.grants.allows_transcript_node(&item.node)
        };
        if !allowed {
            now.push((item, Err(Code::Forbidden), None));
        } else if masked(&item.node)
            || (!is_local_body
                && item.receipt.as_ref().is_some_and(|receipt| {
                    mask.is_err() || !recipient_current(&hub, &item.node, &item.message_id, receipt)
                }))
        {
            now.push((item, Err(Code::NotFoundOrDenied), None));
        } else if is_local_body {
            local_misses.push(item);
        } else if let Some(text) = epoch.and_then(|epoch| hub.text_cache.get(&key(&item, epoch))) {
            now.push((item, Ok(text), None));
        } else {
            misses.push(item);
        }
    }
    // Cache hits are free: the batch is charged once, and only when something is read.
    if (!misses.is_empty() || !local_misses.is_empty())
        && hub
            .budgets
            .take(&record, super::budgets::Mode::Transcript, &limits)
            .is_err()
    {
        now.extend(
            misses
                .drain(..)
                .map(|item| (item, Err(Code::RateLimited), None)),
        );
        now.extend(
            local_misses
                .drain(..)
                .map(|item| (item, Err(Code::RateLimited), None)),
        );
    }
    let mut origins = BTreeMap::<String, Vec<TextItem>>::new();
    for item in misses {
        origins.entry(item.node.clone()).or_default().push(item);
    }
    type OriginRead =
        std::pin::Pin<Box<dyn std::future::Future<Output = (String, Vec<BatchAnswer>)> + Send>>;
    let mut reads: Vec<OriginRead> = Vec::new();
    let deadline = tokio::time::Instant::now() + READ_WINDOW;
    if !local_misses.is_empty() {
        let sender = issuer
            .authority
            .locked()
            .ok()
            .and_then(|s| s.owner_send_identity(&record).ok().flatten());
        let hub_local = hub.clone();
        let issuer_local = issuer.clone();
        let record_local = record.clone();
        let masked_local = mask.as_ref().ok().cloned();
        reads.push(Box::pin(async move {
            let node = local_misses
                .first()
                .map(|i| i.node.clone())
                .unwrap_or_default();
            let mut answers = Vec::with_capacity(local_misses.len());
            for item in local_misses {
                let outcome = if tokio::time::Instant::now() >= deadline {
                    (Err(Code::Deferred), None)
                } else {
                    match (&sender, &masked_local) {
                        (Some((sender_issuer, sender_subject)), Some(masked_nodes)) => {
                            match tokio::time::timeout_at(
                                deadline,
                                hub_local.fetch_local_mc_message_body(
                                    &record_local.principal,
                                    sender_issuer,
                                    sender_subject,
                                    super::transport::grants(&record_local),
                                    &item.node,
                                    &item.message_id,
                                    masked_nodes,
                                    "mc_local_batch",
                                    item.receipt.as_ref().map(|r| r.recipient.as_str()),
                                ),
                            )
                            .await
                            {
                                Ok(Ok(local)) => match issuer_local.authority.masked_nodes() {
                                    Ok(fresh)
                                        if hub_local.local_recipient_still_in_scope(
                                            &local.target_node,
                                            &local.recipient,
                                            local.state_epoch.as_deref(),
                                            local.incarnation,
                                            super::transport::grants(&record_local),
                                            &fresh,
                                            item.receipt.as_ref().map(|r| r.recipient.as_str()),
                                        ) =>
                                    {
                                        (
                                            Ok(json!(local.response.body)),
                                            Some(local.target_binding()),
                                        )
                                    }
                                    _ => (Err(Code::NotFoundOrDenied), None),
                                },
                                Ok(Err(code)) => (Err(code), None),
                                Err(_) => (Err(Code::Deferred), None),
                            }
                        }
                        _ => (Err(Code::NotFoundOrDenied), None),
                    }
                };
                answers.push((item, outcome.0, outcome.1));
            }
            (node, answers)
        }));
    }
    for (node, items) in origins {
        let fetcher = mask.as_ref().map_err(|_| Code::Internal).and_then(|mask| {
            hub.transcript_fetcher_for(super::transport::grants(&record), &node, mask)
        });
        match fetcher {
            Ok(fetcher) => reads.push(Box::pin(read_origin(fetcher, node, items, deadline))),
            Err(code) => now.extend(items.into_iter().map(|item| (item, Err(code), None))),
        }
    }
    if emit(&issuer, &record, id, None, now, &out).await.is_err() {
        return;
    }
    let mut reads = futures_util::stream::iter(reads).buffer_unordered(ORIGINS_AT_ONCE);
    while let Some((node, answers)) = reads.next().await {
        if let Some(epoch) = epoch {
            if !hub.is_local_leaf(&node) {
                for (item, outcome, _) in &answers {
                    if let (None, Ok(text)) = (&item.receipt, outcome) {
                        hub.text_cache.put(key(item, epoch), text.clone());
                    }
                }
            }
        }
        if emit(&issuer, &record, id, Some(&node), answers, &out)
            .await
            .is_err()
        {
            return;
        }
    }
    let _ = out
        .send((
            None,
            json!({"v": 1, "type": "text_batch_done", "re": id}),
            None,
            None,
        ))
        .await;
}
