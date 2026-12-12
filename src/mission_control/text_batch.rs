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
use crate::observe_texts::{TextQuery, TextStatus, MAX_ITEMS};

/// Origins one batch reads at once.
pub(super) const ORIGINS_AT_ONCE: usize = 8;
/// Batches one connection may have in flight; another is refused `rate_limited`.
pub(super) const BATCHES_PER_CONNECTION: usize = 2;
const CACHE_TTL: Duration = Duration::from_secs(30);
const CACHE_ENTRIES: usize = 4096;

/// A frame for the WebSocket loop to send: the node it discloses (checked against the mask at
/// handoff), or `None` for the closing `text_batch_done`.
pub(super) type Frame = (Option<String>, Value);

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct Key {
    record_id: String,
    principal: String,
    grants: String,
    epoch: i64,
    node: String,
    message_id: String,
    seq: Option<i64>,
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
        Code::RateLimited => "rate_limited",
        Code::NotFoundOrDenied => "not_found_or_denied",
        Code::Internal => "internal",
        _ => "unavailable",
    }
}

fn frame(id: u32, item: &TextItem, outcome: &Outcome) -> Value {
    let mut frame = json!({
        "v": 1, "type": "text_item", "re": id,
        "node": item.node, "message_id": item.message_id,
    });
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
    answers: Vec<(TextItem, Outcome)>,
    out: &mpsc::Sender<Frame>,
) -> Result<(), ()> {
    if answers.is_empty() {
        return Ok(());
    }
    let rows: Vec<_> = answers
        .iter()
        .map(|(item, outcome)| TextAudit {
            body: item.seq.is_none(),
            node: &item.node,
            message_id: &item.message_id,
            after: item.seq.map(|seq| seq - 1),
            outcome: outcome
                .as_ref()
                .map_or_else(|code| outcome_name(*code), |_| "ok"),
        })
        .collect();
    let audited = issuer.authority.audit_text_fetches(record, &rows).is_ok();
    for (item, outcome) in &answers {
        let outcome = match outcome {
            Ok(_) if !audited => Err(Code::Internal),
            other => other.clone(),
        };
        let node = node.map(str::to_owned).or_else(|| Some(item.node.clone()));
        out.send((node, frame(id, item, &outcome)))
            .await
            .map_err(|_| ())?;
    }
    Ok(())
}

/// One origin's items, read with one batch request per `MAX_ITEMS` (items a node defers for its
/// size budget are asked again while each request makes progress). A failed request answers
/// every item left on that origin; nothing is retried.
async fn read_origin(
    fetcher: Arc<dyn super::upstream::TranscriptFetcher>,
    node: String,
    items: Vec<TextItem>,
) -> (String, Vec<(TextItem, Outcome)>) {
    let mut answers = Vec::with_capacity(items.len());
    let mut left: VecDeque<TextItem> = items.into();
    while !left.is_empty() {
        let chunk: Vec<TextItem> = left.drain(..left.len().min(MAX_ITEMS)).collect();
        let queries: Vec<TextQuery> = chunk
            .iter()
            .map(|item| TextQuery {
                message_id: item.message_id.clone(),
                seq: item.seq,
            })
            .collect();
        let read = fetcher
            .fetch_texts(&node, &queries)
            .await
            .and_then(|results| {
                if results.len() == chunk.len() {
                    Ok(results)
                } else {
                    Err(crate::observe_collector_net::Error::Malformed)
                }
            });
        let results = match read {
            Ok(results) => results,
            Err(error) => {
                let code = super::upstream::fetch_code(error);
                answers.extend(
                    chunk
                        .into_iter()
                        .chain(left.drain(..))
                        .map(|i| (i, Err(code))),
                );
                break;
            }
        };
        let mut deferred = Vec::new();
        for (item, result) in chunk.into_iter().zip(results) {
            let outcome = match result.status {
                TextStatus::Ok if item.seq.is_some() => Ok(json!(result.reply)),
                TextStatus::Ok => Ok(json!(result.body)),
                TextStatus::Deferred => {
                    deferred.push(item);
                    continue;
                }
                TextStatus::Denied | TextStatus::Unavailable => Err(Code::Unavailable),
            };
            answers.push((item, outcome));
        }
        if deferred.len() == queries.len() {
            answers.extend(deferred.into_iter().map(|i| (i, Err(Code::Unavailable))));
        } else {
            for item in deferred.into_iter().rev() {
                left.push_front(item);
            }
        }
    }
    (node, answers)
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
        .filter(|item| seen.insert((item.node.clone(), item.message_id.clone(), item.seq)))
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
    };

    let mut now = Vec::new();
    let mut misses = Vec::new();
    for item in items {
        let allowed = if item.seq.is_none() {
            super::authority::allows_message_body(&record, Some(&item.node))
        } else {
            record.class != Class::Viewer && record.grants.allows_transcript_node(&item.node)
        };
        if !allowed {
            now.push((item, Err(Code::Forbidden)));
        } else if masked(&item.node) {
            now.push((item, Err(Code::NotFoundOrDenied)));
        } else if let Some(text) = epoch.and_then(|epoch| hub.text_cache.get(&key(&item, epoch))) {
            now.push((item, Ok(text)));
        } else {
            misses.push(item);
        }
    }
    // Cache hits are free: the batch is charged once, and only when something is read.
    if !misses.is_empty()
        && hub
            .budgets
            .take(&record, super::budgets::Mode::Transcript, &limits)
            .is_err()
    {
        now.extend(misses.drain(..).map(|item| (item, Err(Code::RateLimited))));
    }
    let mut origins = BTreeMap::<String, Vec<TextItem>>::new();
    for item in misses {
        origins.entry(item.node.clone()).or_default().push(item);
    }
    let mut reads = Vec::new();
    for (node, items) in origins {
        match hub.transcript_fetcher_for(super::transport::grants(&record), &node, &masked) {
            Ok(fetcher) => reads.push(read_origin(fetcher, node, items)),
            Err(code) => now.extend(items.into_iter().map(|item| (item, Err(code)))),
        }
    }
    if emit(&issuer, &record, id, None, now, &out).await.is_err() {
        return;
    }
    let mut reads = futures_util::stream::iter(reads).buffer_unordered(ORIGINS_AT_ONCE);
    while let Some((node, answers)) = reads.next().await {
        if let Some(epoch) = epoch {
            for (item, outcome) in &answers {
                if let Ok(text) = outcome {
                    hub.text_cache.put(key(item, epoch), text.clone());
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
        .send((None, json!({"v": 1, "type": "text_batch_done", "re": id})))
        .await;
}
