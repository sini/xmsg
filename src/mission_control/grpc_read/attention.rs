#[cfg(test)]
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Mutex,
    },
};
use std::{future::Future, pin::Pin, sync::Arc};

#[cfg(test)]
use prost::Message;
use sha2::{Digest, Sha256};
#[cfg(test)]
use tokio::sync::{broadcast, mpsc};
#[cfg(test)]
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::Stream;
use tonic::{Request, Response, Status};

#[cfg(test)]
use super::{
    super::protocol::{Attention as DomainAttention, AttentionKind as DomainKind, Projection},
    attention_proto::{
        watch_frame::Result as WatchResult, AttentionCleared, AttentionDelta, AttentionDetail,
        AttentionGap, AttentionItem, AttentionKind, PageStatus,
    },
};
use super::{
    super::{
        admission::{self, Route},
        authority::Scope,
        budgets::Mode,
        writer::SessionWriter,
    },
    attention_proto::{
        Capabilities, Operation, Order as ProtoOrder, PageRequest, PageResponse, Selection,
        WatchFrame, WatchRequest,
    },
    denied, refusal, unavailable, Access, Reads,
};
#[cfg(test)]
use crate::transcript_contract::{BoundCursor, CursorBinding};
use crate::transcript_contract::{Order, MAX_CURSOR_BYTES};

pub(crate) const MAX_PAGE_ITEMS: usize = 64;
#[cfg(test)]
pub(crate) const MAX_PAGE_BYTES: usize = 256 * 1024;
#[cfg(test)]
pub(crate) const MAX_ITEM_DETAIL_BYTES: usize = 16 * 1024;
#[cfg(test)]
pub(crate) const MAX_WATCH_FRAME_BYTES: usize = 64 * 1024;
#[cfg(test)]
pub(crate) const MAX_WATCH_REPLAY: usize = 256;
#[cfg(test)]
pub(crate) const MAX_SNAPSHOTS: usize = 64;

pub(crate) type AttentionStream = Pin<Box<dyn Stream<Item = Result<WatchFrame, Status>> + Send>>;

pub(super) trait AttentionSource: Send + Sync {
    fn page<'a>(
        &'a self,
        reads: &'a Reads,
        access: &'a Access,
        selection: Selection,
        cursor: Vec<u8>,
        limit: usize,
        order: Order,
    ) -> Pin<Box<dyn Future<Output = Result<PageResponse, Status>> + Send + 'a>>;

    fn watch<'a>(
        &'a self,
        reads: &'a Reads,
        access: &'a Access,
        selection: Selection,
        after: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<AttentionStream, Status>> + Send + 'a>>;
}

fn to_proto_order(order: i32) -> Result<Order, Status> {
    match ProtoOrder::try_from(order) {
        Ok(ProtoOrder::Unspecified) | Ok(ProtoOrder::NewestFirst) => Ok(Order::NewestFirst),
        Ok(ProtoOrder::OldestFirst) => Ok(Order::OldestFirst),
        Err(_) => Err(Status::invalid_argument("invalid order")),
    }
}

#[cfg(test)]
fn to_proto_kind(kind: DomainKind) -> i32 {
    match kind {
        DomainKind::BlockedInput => AttentionKind::BlockedInput,
        DomainKind::BlockedPermission => AttentionKind::BlockedPermission,
        DomainKind::NodeStale => AttentionKind::NodeStale,
        DomainKind::NodeUnreachable => AttentionKind::NodeUnreachable,
        DomainKind::NodeDenied => AttentionKind::NodeDenied,
        DomainKind::CoverageGap => AttentionKind::CoverageGap,
        DomainKind::NoListener => AttentionKind::NoListener,
        DomainKind::ToolsDenied => AttentionKind::ToolsDenied,
    }
    .into()
}

#[cfg(test)]
fn to_proto_item(item: &DomainAttention) -> AttentionItem {
    let delivery = serde_json::to_value(item.detail.delivery)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| "unknown".to_owned());
    let reason = item
        .detail
        .reason
        .and_then(|r| serde_json::to_value(r).ok())
        .and_then(|v| v.as_str().map(str::to_owned));
    let mut proto = AttentionItem {
        id: item.id.clone(),
        kind: to_proto_kind(item.kind),
        node: item.node.clone(),
        endpoint: item.endpoint.clone(),
        since: item.since,
        detail: Some(AttentionDetail {
            reason,
            unknown_loss: item.detail.unknown_loss,
            delivery,
            label: item.detail.label.clone(),
            message_id: item.detail.message_id.clone(),
            sender: item.detail.sender.clone(),
        }),
        oversized: false,
    };
    if proto.encoded_len() > MAX_ITEM_DETAIL_BYTES {
        proto.detail = None;
        proto.oversized = true;
    }
    proto
}

async fn access_attention<T>(
    reads: &Reads,
    req: &Request<T>,
    selection: &Selection,
    mode: Mode,
) -> Result<Arc<Access>, Status> {
    if selection.scope_id != "attention" {
        return Err(denied());
    }
    if !selection.source_id.is_empty() {
        return reads
            .access(req, &selection.source_id, "node", false, mode)
            .await;
    }
    // Fleet attention (`source_id == ""`): authenticate and bind to Scope::Attention.
    let record = if let Some((record, _)) = &reads.session {
        record.clone()
    } else {
        let headers = req.metadata().clone().into_headers();
        if !headers.contains_key(hyper::header::AUTHORIZATION) {
            return Err(Status::unauthenticated("bearer required"));
        }
        admission::authenticate(&reads.issuer, Route::Upgrade, &headers)
            .await
            .map_err(refusal)?
    };
    if record.grants.is_coarse_projection(record.class) {
        // Viewers/community may still see coarsened attention only when their grants are non-empty,
        // matching `Hub::scope_available` (`!projection.grants.is_empty()`).
    }
    let limits = &reads.issuer.config.session_limits;
    let (slot, live) = if let Some((_, live)) = &reads.session {
        (None, live.clone())
    } else {
        let slot = reads
            .hub
            .budgets
            .take(&record, mode, limits)
            .map_err(refusal)?;
        let abort = req
            .extensions()
            .get::<Arc<std::net::TcpStream>>()
            .ok_or_else(unavailable)?
            .try_clone()
            .map_err(|_| unavailable())?;
        let writer = SessionWriter::register(
            &reads.issuer,
            &record,
            abort,
            std::time::Duration::from_secs(limits.lease_max_secs),
        )
        .await
        .map_err(refusal)?;
        (Some(slot), writer.live)
    };
    let masks = reads
        .issuer
        .authority
        .masked_nodes()
        .map_err(|_| unavailable())?;
    let mut ordered: Vec<_> = masks.iter().collect();
    ordered.sort();
    let binding: [u8; 32] = Sha256::digest(
        serde_json::to_vec(&(
            false,
            "",
            "attention",
            &record.record_id,
            &record.principal,
            record.policy_generation,
            &record.grants,
            ordered,
        ))
        .map_err(|_| unavailable())?,
    )
    .into();
    let a = Arc::new(Access {
        _slot: slot,
        live,
        record,
        masks,
        node: String::new(),
        scope: Scope::Attention,
        binding,
    });
    if super::super::transport::grants(&a.record).is_empty() {
        return Err(denied());
    }
    a.release(a.clone())
}

pub(super) fn still_authorized(reads: &Reads, access: &Access) -> bool {
    if access.release(()).is_err() {
        return false;
    }
    let Ok(state) = reads.issuer.authority.locked() else {
        return false;
    };
    let Ok(current) = state.command_record(&access.record.record_id) else {
        return false;
    };
    if current.revoked || current.policy_generation != access.record.policy_generation {
        return false;
    }
    if !access.node.is_empty() && state.node_masked(&access.node) {
        return false;
    }
    true
}

pub(super) async fn handle_describe(
    reads: &Reads,
    req: Request<Selection>,
) -> Result<Response<Capabilities>, Status> {
    let selection = req.get_ref();
    let access = access_attention(reads, &req, selection, Mode::Snapshot).await?;
    let mut supported = Vec::new();
    if reads.attention.is_some() {
        supported.push(Operation::Page.into());
        supported.push(Operation::Watch.into());
    }
    access.release(Response::new(Capabilities { supported }))
}

pub(super) async fn handle_page(
    reads: &Reads,
    req: Request<PageRequest>,
) -> Result<Response<PageResponse>, Status> {
    let Some(source) = reads.attention.as_ref() else {
        return Err(Status::unimplemented("Attention is disabled"));
    };
    let inner = req.get_ref();
    let selection = inner
        .selection
        .as_ref()
        .ok_or_else(|| Status::invalid_argument("selection required"))?
        .clone();
    if inner.cursor.len() > MAX_CURSOR_BYTES {
        return Err(Status::invalid_argument("cursor exceeds 4 KiB"));
    }
    let order = to_proto_order(inner.order)?;
    let limit = if inner.limit == 0 {
        MAX_PAGE_ITEMS
    } else {
        (inner.limit as usize).clamp(1, MAX_PAGE_ITEMS)
    };
    let access = access_attention(reads, &req, &selection, Mode::Snapshot).await?;
    let resp = source
        .page(
            reads,
            &access,
            selection,
            inner.cursor.clone(),
            limit,
            order,
        )
        .await?;
    if !still_authorized(reads, &access) {
        return Err(denied());
    }
    access.release(Response::new(resp))
}

pub(super) async fn handle_watch(
    reads: &Reads,
    req: Request<WatchRequest>,
) -> Result<Response<AttentionStream>, Status> {
    let Some(source) = reads.attention.as_ref() else {
        return Err(Status::unimplemented("Attention is disabled"));
    };
    let inner = req.get_ref();
    let selection = inner
        .selection
        .as_ref()
        .ok_or_else(|| Status::invalid_argument("selection required"))?
        .clone();
    if inner.after.len() > MAX_CURSOR_BYTES {
        return Err(Status::invalid_argument("after cursor exceeds 4 KiB"));
    }
    let access = access_attention(reads, &req, &selection, Mode::Stream).await?;
    let stream = source
        .watch(reads, &access, selection, inner.after.clone())
        .await?;
    if !still_authorized(reads, &access) {
        return Err(denied());
    }
    access.release(Response::new(stream))
}

#[cfg(test)]
#[derive(Clone, Debug)]
enum DeltaKind {
    Upsert(DomainAttention),
    Clear { id: String, cleared_at: i64 },
}

#[cfg(test)]
#[derive(Clone, Debug)]
struct DeltaEntry {
    seq: u64,
    epoch: String,
    kind: DeltaKind,
}

#[cfg(test)]
struct SnapshotEntry {
    watermark: u64,
    epoch: String,
    items: Vec<DomainAttention>,
}

#[cfg(test)]
struct MemoryState {
    epoch: String,
    seq: u64,
    items: BTreeMap<String, DomainAttention>,
    deltas: VecDeque<DeltaEntry>,
    next_snapshot_id: u64,
    snapshots: HashMap<u64, SnapshotEntry>,
    snapshot_order: VecDeque<u64>,
}

/// Synthetic/test attention source supporting consistent snapshot+watermark paging,
/// atomic applied-cursor deltas, multi-source fleet reads, and sparse-subset metering.
#[cfg(test)]
pub(crate) struct MemoryAttentionSource {
    state: Mutex<MemoryState>,
    tx: broadcast::Sender<DeltaEntry>,
    visited_items: AtomicUsize,
    projected_items: AtomicUsize,
    snapshots_taken: AtomicU64,
}

#[cfg(test)]
impl MemoryAttentionSource {
    pub(crate) fn new(epoch: impl Into<String>) -> Self {
        let (tx, _) = broadcast::channel(512);
        Self {
            state: Mutex::new(MemoryState {
                epoch: epoch.into(),
                seq: 0,
                items: BTreeMap::new(),
                deltas: VecDeque::new(),
                next_snapshot_id: 1,
                snapshots: HashMap::new(),
                snapshot_order: VecDeque::new(),
            }),
            tx,
            visited_items: AtomicUsize::new(0),
            projected_items: AtomicUsize::new(0),
            snapshots_taken: AtomicU64::new(0),
        }
    }

    pub(crate) fn upsert(&self, item: DomainAttention) {
        let mut s = self.state.lock().unwrap();
        s.seq += 1;
        let seq = s.seq;
        s.items.insert(item.id.clone(), item.clone());
        let entry = DeltaEntry {
            seq,
            epoch: s.epoch.clone(),
            kind: DeltaKind::Upsert(item),
        };
        s.deltas.push_back(entry.clone());
        while s.deltas.len() > MAX_WATCH_REPLAY * 2 {
            s.deltas.pop_front();
        }
        let _ = self.tx.send(entry);
    }

    pub(crate) fn clear(&self, id: &str, cleared_at: i64) {
        let mut s = self.state.lock().unwrap();
        s.seq += 1;
        let seq = s.seq;
        s.items.remove(id);
        let entry = DeltaEntry {
            seq,
            epoch: s.epoch.clone(),
            kind: DeltaKind::Clear {
                id: id.to_owned(),
                cleared_at,
            },
        };
        s.deltas.push_back(entry.clone());
        while s.deltas.len() > MAX_WATCH_REPLAY * 2 {
            s.deltas.pop_front();
        }
        let _ = self.tx.send(entry);
    }

    pub(crate) fn rotate_epoch(&self, next_epoch: impl Into<String>) {
        let mut s = self.state.lock().unwrap();
        s.epoch = next_epoch.into();
        s.seq += 1;
        s.snapshots.clear();
        s.snapshot_order.clear();
        let entry = DeltaEntry {
            seq: s.seq,
            epoch: s.epoch.clone(),
            kind: DeltaKind::Clear {
                id: String::new(),
                cleared_at: 0,
            },
        };
        let _ = self.tx.send(entry);
    }

    pub(crate) fn evict_snapshots(&self) {
        let mut s = self.state.lock().unwrap();
        s.snapshots.clear();
        s.snapshot_order.clear();
    }

    pub(crate) fn reset_meters(&self) {
        self.visited_items.store(0, Ordering::Relaxed);
        self.projected_items.store(0, Ordering::Relaxed);
    }

    pub(crate) fn meters(&self) -> (usize, usize) {
        (
            self.visited_items.load(Ordering::Relaxed),
            self.projected_items.load(Ordering::Relaxed),
        )
    }
}

#[cfg(test)]
fn build_cursor_binding(
    selection: &Selection,
    access: &Access,
    epoch: &str,
    order: Order,
) -> CursorBinding {
    CursorBinding {
        source: if selection.source_id.is_empty() {
            "fleet".to_owned()
        } else {
            selection.source_id.clone()
        },
        actor: format!("{}:{}", access.record.record_id, access.record.principal),
        scope: selection.scope_id.clone(),
        projection_digest: access.binding,
        epoch: epoch.to_owned(),
        order,
    }
}

#[cfg(test)]
fn build_watch_binding(selection: &Selection, access: &Access, epoch: &str) -> CursorBinding {
    build_cursor_binding(selection, access, epoch, Order::Unspecified)
}

#[cfg(test)]
fn project_item(
    access: &Access,
    selection: &Selection,
    item: &DomainAttention,
) -> Option<DomainAttention> {
    if !selection.source_id.is_empty() && item.node != selection.source_id {
        return None;
    }
    let masked = |node: &str| access.masks.contains(node);
    let proj = Projection {
        scope: &Scope::Attention,
        grants: super::super::transport::grants(&access.record),
        masked: &masked,
        viewer: access
            .record
            .grants
            .is_coarse_projection(access.record.class),
        activity: true,
        endpoint_pages: true,
        endpoint_session_metadata: false,
        endpoint_custom_title: false,
        transcript_grant: false,
        reply_transport_ids: false,
    };
    proj.project_attention(item)
}

#[cfg(test)]
impl AttentionSource for MemoryAttentionSource {
    fn page<'a>(
        &'a self,
        reads: &'a Reads,
        access: &'a Access,
        selection: Selection,
        cursor: Vec<u8>,
        limit: usize,
        order: Order,
    ) -> Pin<Box<dyn Future<Output = Result<PageResponse, Status>> + Send + 'a>> {
        Box::pin(async move {
            let mut s = self.state.lock().unwrap();
            let page_binding = build_cursor_binding(&selection, access, &s.epoch, order);
            let (snapshot_id, watermark, position, snapshot_items) = if cursor.is_empty() {
                let mut ordered: Vec<DomainAttention> = s.items.values().cloned().collect();
                ordered.sort_by(|a, b| {
                    if order.is_newest_first() {
                        (b.since, &b.id).cmp(&(a.since, &a.id))
                    } else {
                        (a.since, &a.id).cmp(&(b.since, &b.id))
                    }
                });
                let sid = s.next_snapshot_id;
                s.next_snapshot_id += 1;
                if s.snapshots.len() >= MAX_SNAPSHOTS {
                    if let Some(old) = s.snapshot_order.pop_front() {
                        s.snapshots.remove(&old);
                    }
                }
                let watermark = s.seq;
                let epoch = s.epoch.clone();
                s.snapshots.insert(
                    sid,
                    SnapshotEntry {
                        watermark,
                        epoch,
                        items: ordered.clone(),
                    },
                );
                s.snapshot_order.push_back(sid);
                self.snapshots_taken.fetch_add(1, Ordering::Relaxed);
                (sid, watermark, 0usize, ordered)
            } else {
                let Some(decoded) = BoundCursor::decode_verified(&cursor, &page_binding) else {
                    return Ok(PageResponse {
                        items: Vec::new(),
                        next_cursor: Vec::new(),
                        watch_cursor: Vec::new(),
                        has_more: false,
                        status: PageStatus::StaleCursor.into(),
                        gap: Some(AttentionGap::GapResetRequired.into()),
                    });
                };
                let Some(entry) = s.snapshots.get(&decoded.snapshot_id) else {
                    return Ok(PageResponse {
                        items: Vec::new(),
                        next_cursor: Vec::new(),
                        watch_cursor: Vec::new(),
                        has_more: false,
                        status: PageStatus::StaleCursor.into(),
                        gap: Some(AttentionGap::GapResetRequired.into()),
                    });
                };
                if entry.epoch != s.epoch {
                    return Ok(PageResponse {
                        items: Vec::new(),
                        next_cursor: Vec::new(),
                        watch_cursor: Vec::new(),
                        has_more: false,
                        status: PageStatus::ResetRequired.into(),
                        gap: Some(AttentionGap::GapEpochChanged.into()),
                    });
                }
                (
                    decoded.snapshot_id,
                    entry.watermark,
                    decoded.position,
                    entry.items.clone(),
                )
            };
            let epoch = s.epoch.clone();
            drop(s);

            let watch_binding = build_watch_binding(&selection, access, &epoch);
            let watch_cursor = BoundCursor {
                binding_digest: watch_binding.aad(),
                snapshot_id: 0,
                watermark,
                position: 0,
            }
            .encode(&watch_binding);

            let mut out = Vec::new();
            let mut next_pos = position;
            let mut truncated = false;
            let mut had_oversized = false;
            let mut has_remaining_visible = false;

            let mut idx = position;
            while idx < snapshot_items.len() {
                if !still_authorized(reads, access) {
                    return Err(denied());
                }
                self.visited_items.fetch_add(1, Ordering::Relaxed);
                let raw = &snapshot_items[idx];
                idx += 1;
                let Some(projected) = project_item(access, &selection, raw) else {
                    next_pos = idx;
                    continue;
                };
                self.projected_items.fetch_add(1, Ordering::Relaxed);
                if out.len() >= limit {
                    has_remaining_visible = true;
                    break;
                }
                let mut proto_item = to_proto_item(&projected);
                if proto_item.oversized {
                    had_oversized = true;
                }
                out.push(proto_item.clone());
                let candidate = PageResponse {
                    items: out.clone(),
                    next_cursor: Vec::new(),
                    watch_cursor: watch_cursor.clone(),
                    has_more: true,
                    status: PageStatus::Ok.into(),
                    gap: None,
                };
                if candidate.encoded_len() > MAX_PAGE_BYTES {
                    out.pop();
                    if out.is_empty() {
                        // Never return an empty TRUNCATED page with an unchanged cursor.
                        proto_item.detail = None;
                        proto_item.oversized = true;
                        out.push(proto_item);
                        had_oversized = true;
                        next_pos = idx;
                    } else {
                        truncated = true;
                        has_remaining_visible = true;
                    }
                    break;
                }
                next_pos = idx;
            }

            let has_more = has_remaining_visible && next_pos < snapshot_items.len();
            let next_cursor = if has_more {
                BoundCursor {
                    binding_digest: page_binding.aad(),
                    snapshot_id,
                    watermark,
                    position: next_pos,
                }
                .encode(&page_binding)
            } else {
                Vec::new()
            };
            let status = if truncated {
                PageStatus::Truncated
            } else if had_oversized {
                PageStatus::Oversized
            } else {
                PageStatus::Ok
            };
            Ok(PageResponse {
                items: out,
                next_cursor,
                watch_cursor,
                has_more,
                status: status.into(),
                gap: None,
            })
        })
    }

    fn watch<'a>(
        &'a self,
        reads: &'a Reads,
        access: &'a Access,
        selection: Selection,
        after: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<AttentionStream, Status>> + Send + 'a>> {
        Box::pin(async move {
            let mut rx = self.tx.subscribe();
            let prep = {
                let s = self.state.lock().unwrap();
                let watch_binding = build_watch_binding(&selection, access, &s.epoch);
                let after_seq = if after.is_empty() {
                    Some(s.seq)
                } else {
                    BoundCursor::decode_verified(&after, &watch_binding).map(|d| d.watermark)
                };
                match after_seq {
                    None => Err(AttentionGap::GapResetRequired),
                    Some(after_seq)
                        if !after.is_empty()
                            && s.deltas
                                .front()
                                .is_some_and(|first| after_seq + 1 < first.seq) =>
                    {
                        Err(AttentionGap::GapSlowConsumer)
                    }
                    Some(after_seq) => {
                        let pending: Vec<DeltaEntry> = s
                            .deltas
                            .iter()
                            .filter(|d| d.seq > after_seq && d.seq <= s.seq)
                            .cloned()
                            .collect();
                        if pending.len() > MAX_WATCH_REPLAY {
                            Err(AttentionGap::GapSlowConsumer)
                        } else {
                            Ok((s.epoch.clone(), s.seq, pending))
                        }
                    }
                }
            };
            let (epoch, ceiling, replay) = match prep {
                Ok(v) => v,
                Err(gap) => {
                    let (tx_out, rx_out) = mpsc::channel(4);
                    let _ = tx_out
                        .send(Ok(WatchFrame {
                            result: Some(WatchResult::Gap(gap.into())),
                        }))
                        .await;
                    return Ok(Box::pin(ReceiverStream::new(rx_out)) as AttentionStream);
                }
            };

            let watch_binding = build_watch_binding(&selection, access, &epoch);
            let (tx_out, rx_out) = mpsc::channel(64);
            let reads_cloned = reads.clone();
            let access_cloned = Arc::new(Access {
                _slot: None,
                live: access.live.clone(),
                record: access.record.clone(),
                masks: access.masks.clone(),
                node: access.node.clone(),
                scope: access.scope.clone(),
                binding: access.binding,
            });
            tokio::spawn(async move {
                let make_resume = |seq: u64| {
                    BoundCursor {
                        binding_digest: watch_binding.aad(),
                        snapshot_id: 0,
                        watermark: seq,
                        position: 0,
                    }
                    .encode(&watch_binding)
                };
                for d in replay {
                    if !still_authorized(&reads_cloned, &access_cloned) {
                        let _ = tx_out.send(Err(denied())).await;
                        return;
                    }
                    if let Some(frame) =
                        delta_to_frame(&access_cloned, &selection, &d, make_resume(d.seq))
                    {
                        if frame.encoded_len() <= MAX_WATCH_FRAME_BYTES
                            && tx_out.send(Ok(frame)).await.is_err()
                        {
                            return;
                        }
                    }
                }
                if !still_authorized(&reads_cloned, &access_cloned) {
                    let _ = tx_out.send(Err(denied())).await;
                    return;
                }
                if tx_out
                    .send(Ok(WatchFrame {
                        result: Some(WatchResult::Ready(make_resume(ceiling))),
                    }))
                    .await
                    .is_err()
                {
                    return;
                }
                loop {
                    match rx.recv().await {
                        Ok(d) => {
                            if !still_authorized(&reads_cloned, &access_cloned) {
                                let _ = tx_out.send(Err(denied())).await;
                                return;
                            }
                            if d.epoch != epoch {
                                let _ = tx_out
                                    .send(Ok(WatchFrame {
                                        result: Some(WatchResult::Gap(
                                            AttentionGap::GapEpochChanged.into(),
                                        )),
                                    }))
                                    .await;
                                return;
                            }
                            if d.seq <= ceiling {
                                continue;
                            }
                            if let Some(frame) =
                                delta_to_frame(&access_cloned, &selection, &d, make_resume(d.seq))
                            {
                                if frame.encoded_len() <= MAX_WATCH_FRAME_BYTES
                                    && tx_out.send(Ok(frame)).await.is_err()
                                {
                                    return;
                                }
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => {
                            let _ = tx_out
                                .send(Ok(WatchFrame {
                                    result: Some(WatchResult::Gap(
                                        AttentionGap::GapSlowConsumer.into(),
                                    )),
                                }))
                                .await;
                            return;
                        }
                        Err(broadcast::error::RecvError::Closed) => return,
                    }
                }
            });

            Ok(Box::pin(ReceiverStream::new(rx_out)) as AttentionStream)
        })
    }
}

#[cfg(test)]
fn delta_to_frame(
    access: &Access,
    selection: &Selection,
    entry: &DeltaEntry,
    resume_cursor: Vec<u8>,
) -> Option<WatchFrame> {
    use super::attention_proto::attention_delta::Change;
    match &entry.kind {
        DeltaKind::Upsert(item) => {
            let projected = project_item(access, selection, item)?;
            let mut proto_item = to_proto_item(&projected);
            let mut frame = WatchFrame {
                result: Some(WatchResult::Delta(AttentionDelta {
                    change: Some(Change::Upsert(proto_item.clone())),
                    resume_cursor: resume_cursor.clone(),
                })),
            };
            if frame.encoded_len() > MAX_WATCH_FRAME_BYTES {
                proto_item.detail = None;
                proto_item.oversized = true;
                frame = WatchFrame {
                    result: Some(WatchResult::Delta(AttentionDelta {
                        change: Some(Change::Upsert(proto_item)),
                        resume_cursor,
                    })),
                };
            }
            Some(frame)
        }
        DeltaKind::Clear { id, cleared_at } => {
            if id.is_empty() {
                return None;
            }
            Some(WatchFrame {
                result: Some(WatchResult::Delta(AttentionDelta {
                    change: Some(Change::Clear(AttentionCleared {
                        id: id.clone(),
                        cleared_at: *cleared_at,
                    })),
                    resume_cursor,
                })),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_stream::StreamExt;

    use super::super::super::{
        authority::{GrantPreset, Grants, Issued, Permission},
        protocol::{AttentionDetail as DomainDetail, Delivery, Node, Status as NodeStatus},
        upstream::ReadHub,
    };
    use super::super::attention_proto::attention_server::Attention as AttentionTrait;
    use crate::activity::ActivityReason;

    fn seed_node(hub: &ReadHub, node: &str) {
        hub.apply_node(
            Node {
                node: node.into(),
                via_hub: None,
                status: NodeStatus::Healthy,
                delivery: Delivery::Live,
                last_activity_at: Some(1_700_000_000_000),
                last_success_at: Some(1_700_000_000_000),
                last_source_at: Some(1_700_000_000_000),
                endpoints: vec![],
                endpoints_truncated: false,
                exchanges: vec![],
                source_gaps: vec![],
                activity_authority: Default::default(),
                history_hidden: false,
                no_listener_alerts: vec![],
            },
            1_700_000_000_000,
        );
    }

    async fn test_live(
        issuer: &crate::mission_control::Issuer,
        record: &crate::mission_control::authority::Record,
    ) -> Arc<crate::mission_control::authority::Live> {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let abort = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        SessionWriter::register(issuer, record, abort, std::time::Duration::from_secs(60))
            .await
            .unwrap()
            .live
    }

    fn make_item(id: &str, node: &str, since: i64, kind: DomainKind) -> DomainAttention {
        DomainAttention {
            id: id.into(),
            kind,
            node: node.into(),
            endpoint: Some(format!("ep-1@{node}")),
            since,
            detail: DomainDetail {
                reason: Some(ActivityReason::Background),
                unknown_loss: None,
                delivery: Delivery::Live,
                label: None,
                message_id: None,
                sender: None,
            },
        }
    }

    async fn setup_fixture() -> (
        tempfile::TempDir,
        Arc<crate::mission_control::Issuer>,
        Arc<ReadHub>,
        Arc<crate::observe_collector_store::Store>,
        Issued,
        Issued,
        Issued,
    ) {
        let oidc =
            crate::enroll_oidc::signed_fixture::Fixture::new_at(crate::storage::now_epoch_secs())
                .await;
        let dir = tempfile::tempdir().unwrap();
        let (issuer, _fixture, _double) =
            crate::mission_control::tests::command_double_transport_fixture_for_nodes(
                &oidc,
                &dir,
                &["fixture.node", "second.node", "masked.node", "unauth.node"],
            )
            .await;
        let (browser, native, delegated) =
            crate::mission_control::tests::transport_owner_records(&issuer, &oidc.issuer());
        issuer.authority.allow_synthetic_for_test(&delegated.handle);
        let viewer = issuer
            .authority
            .issue_native(&browser.record.record_id)
            .unwrap();
        issuer
            .authority
            .edit_fixture_record(&viewer.record.record_id, |r| {
                r.grants = Grants::Granted {
                    preset: Some(GrantPreset::Viewer),
                    permissions: vec![Permission::Observe],
                    scope: vec![Scope::Node {
                        node: "fixture.node".into(),
                    }],
                    grant_name: "viewer".into(),
                };
            });
        issuer
            .authority
            .set_node_masked("masked.node", true)
            .unwrap();
        let hub = Arc::new(ReadHub::new(&Default::default()).unwrap());
        seed_node(&hub, "fixture.node");
        seed_node(&hub, "second.node");
        seed_node(&hub, "masked.node");
        seed_node(&hub, "unauth.node");
        let store = Arc::new(
            crate::observe_collector_store::Store::open(
                dir.path(),
                vec![
                    crate::observe_collector_store::NodePolicy {
                        node: "fixture.node".into(),
                        labels: true,
                        supported: true,
                        relay: None,
                    },
                    crate::observe_collector_store::NodePolicy {
                        node: "second.node".into(),
                        labels: true,
                        supported: true,
                        relay: None,
                    },
                ],
                Arc::new(crate::storage::now_epoch_secs),
            )
            .unwrap(),
        );
        (dir, issuer, hub, store, native, delegated, viewer)
    }

    #[tokio::test]
    async fn attention_default_off_returns_unimplemented_and_omits_capabilities() {
        let (_dir, issuer, hub, store, native, _delegated, _viewer) = setup_fixture().await;
        let live = test_live(&issuer, &native.record).await;
        let reads = Reads {
            issuer,
            hub,
            store,
            session: Some((native.record, live)),
            bodies: None,
            transcripts: None,
            attention: None,
            directory: None,
            observe_export: None,
        };
        let caps = AttentionTrait::describe(
            &reads,
            Request::new(Selection {
                source_id: "fixture.node".into(),
                scope_id: "attention".into(),
            }),
        )
        .await
        .unwrap()
        .into_inner();
        assert!(!caps.supported.contains(&(Operation::Page as i32)));
        assert!(!caps.supported.contains(&(Operation::Watch as i32)));

        let page_err = AttentionTrait::page(
            &reads,
            Request::new(PageRequest {
                selection: Some(Selection {
                    source_id: "fixture.node".into(),
                    scope_id: "attention".into(),
                }),
                cursor: Vec::new(),
                limit: 10,
                order: ProtoOrder::NewestFirst as i32,
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(page_err.code(), tonic::Code::Unimplemented);

        let watch_err = AttentionTrait::watch(
            &reads,
            Request::new(WatchRequest {
                selection: Some(Selection {
                    source_id: "fixture.node".into(),
                    scope_id: "attention".into(),
                }),
                after: Vec::new(),
            }),
        )
        .await
        .err()
        .expect("expected UNIMPLEMENTED when attention is default-off");
        assert_eq!(watch_err.code(), tonic::Code::Unimplemented);
    }

    #[tokio::test]
    async fn attention_sparse_subset_and_size_agnostic_metered_cost() {
        let (_dir, issuer, hub, store, native, _delegated, _viewer) = setup_fixture().await;
        let live = test_live(&issuer, &native.record).await;
        let source = Arc::new(MemoryAttentionSource::new("ep-1"));

        // 500 newer masked/other-node entries before 10 visible fixture.node entries.
        for i in 0..500 {
            source.upsert(make_item(
                &format!("masked-{i:04}"),
                "masked.node",
                2_000_000 + i as i64,
                DomainKind::BlockedInput,
            ));
        }
        for i in 0..10 {
            source.upsert(make_item(
                &format!("vis-{i:02}"),
                "fixture.node",
                1_000_000 + i as i64,
                DomainKind::BlockedInput,
            ));
        }

        let reads = Reads {
            issuer: issuer.clone(),
            hub: hub.clone(),
            store: store.clone(),
            session: Some((native.record.clone(), live.clone())),
            bodies: None,
            transcripts: None,
            attention: Some(source.clone()),
            directory: None,
            observe_export: None,
        };

        source.reset_meters();
        let resp = AttentionTrait::page(
            &reads,
            Request::new(PageRequest {
                selection: Some(Selection {
                    source_id: "fixture.node".into(),
                    scope_id: "attention".into(),
                }),
                cursor: Vec::new(),
                limit: 10,
                order: ProtoOrder::NewestFirst as i32,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        assert_eq!(resp.items.len(), 10);
        let (visited_small, projected_small) = source.meters();
        assert!(
            visited_small >= 510,
            "expected sparse scan across masked entries"
        );
        assert_eq!(projected_small, 10);

        // Size-agnostic follow-up page cost: N = 64 vs N = 50_000 visible items.
        let src_small = Arc::new(MemoryAttentionSource::new("ep-small"));
        for i in 0..64 {
            src_small.upsert(make_item(
                &format!("s-{i:05}"),
                "fixture.node",
                100_000 + i as i64,
                DomainKind::BlockedInput,
            ));
        }
        let reads_small = Reads {
            issuer: issuer.clone(),
            hub: hub.clone(),
            store: store.clone(),
            session: Some((native.record.clone(), live.clone())),
            bodies: None,
            transcripts: None,
            attention: Some(src_small.clone()),
            directory: None,
            observe_export: None,
        };
        let p1_small = AttentionTrait::page(
            &reads_small,
            Request::new(PageRequest {
                selection: Some(Selection {
                    source_id: "fixture.node".into(),
                    scope_id: "attention".into(),
                }),
                cursor: Vec::new(),
                limit: 16,
                order: ProtoOrder::NewestFirst as i32,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        src_small.reset_meters();
        let _p2_small = AttentionTrait::page(
            &reads_small,
            Request::new(PageRequest {
                selection: Some(Selection {
                    source_id: "fixture.node".into(),
                    scope_id: "attention".into(),
                }),
                cursor: p1_small.next_cursor,
                limit: 16,
                order: ProtoOrder::NewestFirst as i32,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        let (small_p2_visited, small_p2_projected) = src_small.meters();

        let src_large = Arc::new(MemoryAttentionSource::new("ep-large"));
        for i in 0..50_000 {
            src_large.upsert(make_item(
                &format!("l-{i:05}"),
                "fixture.node",
                100_000 + i as i64,
                DomainKind::BlockedInput,
            ));
        }
        let reads_large = Reads {
            issuer,
            hub,
            store,
            session: Some((native.record, live)),
            bodies: None,
            transcripts: None,
            attention: Some(src_large.clone()),
            directory: None,
            observe_export: None,
        };
        let p1_large = AttentionTrait::page(
            &reads_large,
            Request::new(PageRequest {
                selection: Some(Selection {
                    source_id: "fixture.node".into(),
                    scope_id: "attention".into(),
                }),
                cursor: Vec::new(),
                limit: 16,
                order: ProtoOrder::NewestFirst as i32,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        src_large.reset_meters();
        let _p2_large = AttentionTrait::page(
            &reads_large,
            Request::new(PageRequest {
                selection: Some(Selection {
                    source_id: "fixture.node".into(),
                    scope_id: "attention".into(),
                }),
                cursor: p1_large.next_cursor,
                limit: 16,
                order: ProtoOrder::NewestFirst as i32,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        let (large_p2_visited, large_p2_projected) = src_large.meters();
        assert_eq!(small_p2_visited, large_p2_visited);
        assert_eq!(small_p2_projected, large_p2_projected);
        assert_eq!(large_p2_projected, 17);
    }

    #[tokio::test]
    async fn attention_revocation_and_buffered_frames_release_nothing() {
        let (_dir, issuer, hub, store, native, _delegated, _viewer) = setup_fixture().await;
        let live = test_live(&issuer, &native.record).await;
        let source = Arc::new(MemoryAttentionSource::new("ep-rev"));
        source.upsert(make_item(
            "a-1",
            "fixture.node",
            100,
            DomainKind::BlockedInput,
        ));

        let reads = Reads {
            issuer: issuer.clone(),
            hub,
            store,
            session: Some((native.record.clone(), live)),
            bodies: None,
            transcripts: None,
            attention: Some(source.clone()),
            directory: None,
            observe_export: None,
        };

        let mut stream = AttentionTrait::watch(
            &reads,
            Request::new(WatchRequest {
                selection: Some(Selection {
                    source_id: "fixture.node".into(),
                    scope_id: "attention".into(),
                }),
                after: Vec::new(),
            }),
        )
        .await
        .unwrap()
        .into_inner();

        let ready = stream.next().await.unwrap().unwrap();
        assert!(matches!(ready.result, Some(WatchResult::Ready(_))));

        // Revoke actor, then push new deltas into the source broadcast buffer.
        issuer.authority.revoke(&native.record.record_id).unwrap();
        source.upsert(make_item(
            "a-2",
            "fixture.node",
            200,
            DomainKind::BlockedInput,
        ));

        let next = stream.next().await.unwrap();
        let err = next.expect_err("revoked stream must not release buffered delta");
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
    }

    #[tokio::test]
    async fn attention_viewer_and_node_grant_projection() {
        let (_dir, issuer, hub, store, native, _delegated, _viewer) = setup_fixture().await;
        let live = test_live(&issuer, &native.record).await;
        let source = Arc::new(MemoryAttentionSource::new("ep-view"));
        source.upsert(make_item(
            "vis-1",
            "fixture.node",
            100,
            DomainKind::BlockedInput,
        ));
        source.upsert(make_item(
            "gap-1",
            "fixture.node",
            200,
            DomainKind::CoverageGap,
        ));
        source.upsert(make_item(
            "other-1",
            "second.node",
            300,
            DomainKind::BlockedInput,
        ));

        let mut viewer_record = native.record.clone();
        viewer_record.grants = Grants::Granted {
            preset: Some(GrantPreset::Viewer),
            permissions: vec![Permission::Observe],
            scope: vec![Scope::Node {
                node: "fixture.node".into(),
            }],
            grant_name: "viewer".into(),
        };

        let reads = Reads {
            issuer: issuer.clone(),
            hub: hub.clone(),
            store: store.clone(),
            session: Some((viewer_record, live.clone())),
            bodies: None,
            transcripts: None,
            attention: Some(source.clone()),
            directory: None,
            observe_export: None,
        };
        let resp = AttentionTrait::page(
            &reads,
            Request::new(PageRequest {
                selection: Some(Selection {
                    source_id: "fixture.node".into(),
                    scope_id: "attention".into(),
                }),
                cursor: Vec::new(),
                limit: 10,
                order: ProtoOrder::NewestFirst as i32,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        assert_eq!(resp.items.len(), 2);
        for item in &resp.items {
            assert_eq!(item.node, "fixture.node");
            let detail = item.detail.as_ref().expect("detail summary");
            assert!(detail.reason.is_none(), "viewer must strip reason detail");
            assert!(
                detail.unknown_loss.is_none(),
                "viewer must strip unknown_loss"
            );
        }

        // Session-scoped viewer must not see CoverageGap.
        let mut session_viewer = native.record;
        session_viewer.grants = Grants::Granted {
            preset: Some(GrantPreset::Viewer),
            permissions: vec![Permission::Observe],
            scope: vec![Scope::Session {
                node: "fixture.node".into(),
                endpoint: "ep-1@fixture.node".into(),
            }],
            grant_name: "session-viewer".into(),
        };
        let reads_session = Reads {
            issuer,
            hub,
            store,
            session: Some((session_viewer, live)),
            bodies: None,
            transcripts: None,
            attention: Some(source),
            directory: None,
            observe_export: None,
        };
        let resp_session = AttentionTrait::page(
            &reads_session,
            Request::new(PageRequest {
                selection: Some(Selection {
                    source_id: "fixture.node".into(),
                    scope_id: "attention".into(),
                }),
                cursor: Vec::new(),
                limit: 10,
                order: ProtoOrder::NewestFirst as i32,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        assert_eq!(resp_session.items.len(), 1);
        assert_eq!(resp_session.items[0].id, "vis-1");
    }

    #[tokio::test]
    async fn attention_page_fence_survives_upsert_clear_rerank() {
        let (_dir, issuer, hub, store, native, _delegated, _viewer) = setup_fixture().await;
        let live = test_live(&issuer, &native.record).await;
        let source = Arc::new(MemoryAttentionSource::new("ep-fence"));
        source.upsert(make_item(
            "a-1",
            "fixture.node",
            100,
            DomainKind::BlockedInput,
        ));
        source.upsert(make_item(
            "a-2",
            "fixture.node",
            200,
            DomainKind::BlockedInput,
        ));
        source.upsert(make_item(
            "a-3",
            "fixture.node",
            300,
            DomainKind::BlockedInput,
        ));
        source.upsert(make_item(
            "a-4",
            "fixture.node",
            400,
            DomainKind::BlockedInput,
        ));

        let reads = Reads {
            issuer,
            hub,
            store,
            session: Some((native.record, live)),
            bodies: None,
            transcripts: None,
            attention: Some(source.clone()),
            directory: None,
            observe_export: None,
        };

        let p1 = AttentionTrait::page(
            &reads,
            Request::new(PageRequest {
                selection: Some(Selection {
                    source_id: "fixture.node".into(),
                    scope_id: "attention".into(),
                }),
                cursor: Vec::new(),
                limit: 2,
                order: ProtoOrder::NewestFirst as i32,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        let p1_ids: Vec<&str> = p1.items.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(p1_ids, vec!["a-4", "a-3"]);
        assert!(p1.has_more);

        // Mutate between Page 1 and Page 2: upsert newer item, clear a-2, re-rank a-1 above a-4.
        source.upsert(make_item(
            "a-5",
            "fixture.node",
            500,
            DomainKind::BlockedInput,
        ));
        source.clear("a-2", 550);
        source.upsert(make_item(
            "a-1",
            "fixture.node",
            600,
            DomainKind::BlockedInput,
        ));

        // Page 2 must still reflect Page 1's snapshot/watermark, not current mutated rows.
        let p2 = AttentionTrait::page(
            &reads,
            Request::new(PageRequest {
                selection: Some(Selection {
                    source_id: "fixture.node".into(),
                    scope_id: "attention".into(),
                }),
                cursor: p1.next_cursor,
                limit: 2,
                order: ProtoOrder::NewestFirst as i32,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        let p2_ids: Vec<&str> = p2.items.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(p2_ids, vec!["a-2", "a-1"]);
        assert!(!p2.has_more);
    }

    #[tokio::test]
    async fn attention_watch_ready_never_advances_applied_cursor() {
        let (_dir, issuer, hub, store, native, _delegated, _viewer) = setup_fixture().await;
        let live = test_live(&issuer, &native.record).await;
        let source = Arc::new(MemoryAttentionSource::new("ep-ready"));
        source.upsert(make_item(
            "r-1",
            "fixture.node",
            100,
            DomainKind::BlockedInput,
        ));

        let reads = Reads {
            issuer,
            hub,
            store,
            session: Some((native.record, live)),
            bodies: None,
            transcripts: None,
            attention: Some(source.clone()),
            directory: None,
            observe_export: None,
        };

        let p1 = AttentionTrait::page(
            &reads,
            Request::new(PageRequest {
                selection: Some(Selection {
                    source_id: "fixture.node".into(),
                    scope_id: "attention".into(),
                }),
                cursor: Vec::new(),
                limit: 10,
                order: ProtoOrder::NewestFirst as i32,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        let applied_cursor = p1.watch_cursor.clone();

        // Upsert r-2 after snapshot, then open Watch from applied_cursor.
        source.upsert(make_item(
            "r-2",
            "fixture.node",
            200,
            DomainKind::BlockedInput,
        ));
        let mut s1 = AttentionTrait::watch(
            &reads,
            Request::new(WatchRequest {
                selection: Some(Selection {
                    source_id: "fixture.node".into(),
                    scope_id: "attention".into(),
                }),
                after: applied_cursor.clone(),
            }),
        )
        .await
        .unwrap()
        .into_inner();

        let f1 = s1.next().await.unwrap().unwrap();
        let d1 = match f1.result.unwrap() {
            WatchResult::Delta(d) => d,
            other => panic!("expected delta r-2, got {other:?}"),
        };
        let f_ready = s1.next().await.unwrap().unwrap();
        assert!(matches!(f_ready.result, Some(WatchResult::Ready(_))));
        drop(s1);

        // Simulate client crash BEFORE persisting d1.resume_cursor: reconnect using applied_cursor,
        // NOT ready cursor. Must replay r-2 plus any newer delta r-3.
        source.upsert(make_item(
            "r-3",
            "fixture.node",
            300,
            DomainKind::BlockedInput,
        ));
        let mut s2 = AttentionTrait::watch(
            &reads,
            Request::new(WatchRequest {
                selection: Some(Selection {
                    source_id: "fixture.node".into(),
                    scope_id: "attention".into(),
                }),
                after: applied_cursor,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        let mut replayed = Vec::new();
        while let Some(Ok(frame)) = s2.next().await {
            match frame.result.unwrap() {
                WatchResult::Delta(d) => {
                    if let Some(super::super::attention_proto::attention_delta::Change::Upsert(u)) =
                        d.change
                    {
                        replayed.push(u.id);
                    }
                }
                WatchResult::Ready(_) => break,
                WatchResult::Gap(g) => panic!("unexpected gap {g}"),
            }
        }
        assert_eq!(replayed, vec!["r-2", "r-3"]);
        assert!(!d1.resume_cursor.is_empty());
    }

    #[tokio::test]
    async fn attention_sealed_cursor_rejects_forgery_key_rotation_and_cross_actor() {
        use crate::transcript_contract::CursorKey;

        let (_dir, issuer, hub, store, native, delegated, _viewer) = setup_fixture().await;
        let live_a = test_live(&issuer, &native.record).await;
        let source = Arc::new(MemoryAttentionSource::new("ep-seal"));
        source.upsert(make_item(
            "s-1",
            "fixture.node",
            100,
            DomainKind::BlockedInput,
        ));
        source.upsert(make_item(
            "s-2",
            "fixture.node",
            200,
            DomainKind::BlockedInput,
        ));

        let reads_a = Reads {
            issuer: issuer.clone(),
            hub: hub.clone(),
            store: store.clone(),
            session: Some((native.record.clone(), live_a)),
            bodies: None,
            transcripts: None,
            attention: Some(source.clone()),
            directory: None,
            observe_export: None,
        };

        let p1 = AttentionTrait::page(
            &reads_a,
            Request::new(PageRequest {
                selection: Some(Selection {
                    source_id: "fixture.node".into(),
                    scope_id: "attention".into(),
                }),
                cursor: Vec::new(),
                limit: 1,
                order: ProtoOrder::NewestFirst as i32,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        assert!(!p1.next_cursor.is_empty());

        // 1. Unkeyed/forged cursor must be rejected as STALE_CURSOR.
        let forged = b"v1:0000:1:0:1".to_vec();
        let forged_resp = AttentionTrait::page(
            &reads_a,
            Request::new(PageRequest {
                selection: Some(Selection {
                    source_id: "fixture.node".into(),
                    scope_id: "attention".into(),
                }),
                cursor: forged,
                limit: 1,
                order: ProtoOrder::NewestFirst as i32,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        assert_eq!(forged_resp.status, PageStatus::StaleCursor as i32);

        // 2. Cursor sealed under a previous process key (key rotation) must be rejected.
        let old_key = CursorKey::random();
        let binding = CursorBinding {
            source: "fixture.node".into(),
            actor: format!("{}:{}", native.record.record_id, native.record.principal),
            scope: "attention".into(),
            projection_digest: [7u8; 32],
            epoch: "ep-seal".into(),
            order: Order::NewestFirst,
        };
        let old_sealed = BoundCursor {
            binding_digest: binding.aad(),
            snapshot_id: 1,
            watermark: 1,
            position: 1,
        }
        .encode_with_key(&old_key, &binding);
        assert!(BoundCursor::decode_verified(&old_sealed, &binding).is_none());

        // 3. Cursor from actor A replayed by actor B must be rejected.
        let mut binding_b = binding.clone();
        binding_b.actor = format!(
            "{}:{}",
            delegated.record.record_id, delegated.record.principal
        );
        let sealed_a = BoundCursor {
            binding_digest: binding.aad(),
            snapshot_id: 1,
            watermark: 1,
            position: 1,
        }
        .encode(&binding);
        assert!(BoundCursor::decode_verified(&sealed_a, &binding_b).is_none());
    }

    #[cfg(feature = "mc-contracts")]
    #[tokio::test]
    async fn attention_independent_python_client_contract() {
        let (_dir, issuer, hub, store, native, delegated, _viewer) = setup_fixture().await;

        async fn run_py(
            mode: &str,
            addr: std::net::SocketAddr,
            input: serde_json::Value,
        ) -> String {
            let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
            let mut pythonpath: Vec<_> = std::env::var_os("PYTHONPATH")
                .map(|value| std::env::split_paths(&value).collect())
                .unwrap_or_default();
            pythonpath.push(root.join("proto/client"));
            let mut cmd = tokio::process::Command::new(
                std::env::var_os("XMSG_READ_PYTHON").expect("run with the pinned Python bindings"),
            );
            cmd.arg(root.join("tests/support/attention_client.py"))
                .arg(mode)
                .arg(addr.to_string())
                .env("PYTHONPATH", std::env::join_paths(pythonpath).unwrap())
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true);
            let mut child = cmd.spawn().unwrap();
            let mut stdin = child.stdin.take().unwrap();
            tokio::io::AsyncWriteExt::write_all(&mut stdin, input.to_string().as_bytes())
                .await
                .unwrap();
            drop(stdin);
            let out =
                tokio::time::timeout(std::time::Duration::from_secs(15), child.wait_with_output())
                    .await
                    .expect("python client timed out")
                    .unwrap();
            assert!(
                out.status.success(),
                "python {mode} failed: stdout={} stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        }

        // 1. Default-off server omits capabilities and returns UNIMPLEMENTED.
        let off_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let off_addr = off_listener.local_addr().unwrap();
        let off_task = tokio::spawn(super::super::serve(
            off_listener,
            issuer.clone(),
            hub.clone(),
            store.clone(),
        ));
        assert_eq!(
            run_py(
                "default_off",
                off_addr,
                serde_json::json!({ "bearer": native.handle, "node": "fixture.node" }),
            )
            .await,
            "DEFAULT_OFF_OK"
        );
        off_task.abort();

        // 2. Opt-in server with MemoryAttentionSource.
        let source = Arc::new(MemoryAttentionSource::new("ep-py"));
        source.upsert(make_item(
            "att-1",
            "fixture.node",
            100,
            DomainKind::BlockedInput,
        ));
        source.upsert(make_item(
            "att-2",
            "fixture.node",
            200,
            DomainKind::BlockedPermission,
        ));
        // Oversized item (> 16 KiB detail) must still project as summary with oversized=true.
        source.upsert(DomainAttention {
            id: "att-3-oversized".into(),
            kind: DomainKind::NodeStale,
            node: "fixture.node".into(),
            endpoint: Some(format!(
                "ep-{}@fixture.node",
                "x".repeat(MAX_ITEM_DETAIL_BYTES + 256)
            )),
            since: 300,
            detail: DomainDetail {
                reason: Some(ActivityReason::Background),
                unknown_loss: None,
                delivery: Delivery::Live,
                label: None,
                message_id: None,
                sender: None,
            },
        });
        source.upsert(make_item(
            "sec-1",
            "second.node",
            150,
            DomainKind::BlockedInput,
        ));
        source.upsert(make_item(
            "sec-2",
            "second.node",
            250,
            DomainKind::NodeStale,
        ));
        source.upsert(make_item(
            "sec-3",
            "second.node",
            350,
            DomainKind::BlockedInput,
        ));

        let on_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let on_addr = on_listener.local_addr().unwrap();
        let on_task = tokio::spawn(super::super::serve_with_attention(
            on_listener,
            issuer.clone(),
            hub.clone(),
            store.clone(),
            source.clone(),
        ));

        // 2a. Paging & oversized item summary & fence
        assert_eq!(
            run_py(
                "paging_and_fence",
                on_addr,
                serde_json::json!({
                    "bearer": native.handle,
                    "node": "fixture.node",
                    "expected_ids": ["att-3-oversized", "att-2", "att-1"],
                    "oversized_id": "att-3-oversized",
                }),
            )
            .await,
            "PAGING_AND_FENCE_OK"
        );

        // 2b. Two-source fleet & cross-source cursor rejection
        assert_eq!(
            run_py(
                "two_source_fleet",
                on_addr,
                serde_json::json!({
                    "bearer": native.handle,
                    "sources": [
                        { "node": "fixture.node", "expected_ids": ["att-3-oversized", "att-2", "att-1"] },
                        { "node": "second.node", "expected_ids": ["sec-3", "sec-2", "sec-1"] },
                    ],
                }),
            )
            .await,
            "TWO_SOURCE_FLEET_OK"
        );

        // 2c. Scope/actor/order/tamper cursor checks
        assert_eq!(
            run_py(
                "scope_and_resume_mutation",
                on_addr,
                serde_json::json!({
                    "bearer": native.handle,
                    "other_bearer": delegated.handle,
                    "node": "fixture.node",
                }),
            )
            .await,
            "SCOPE_AND_RESUME_MUTATION_OK"
        );

        // 2d. Stale cursor after snapshot eviction / epoch rotation
        let live = test_live(&issuer, &native.record).await;
        let reads = Reads {
            issuer: issuer.clone(),
            hub: hub.clone(),
            store: store.clone(),
            session: Some((native.record.clone(), live)),
            bodies: None,
            transcripts: None,
            attention: Some(source.clone()),
            directory: None,
            observe_export: None,
        };
        let page1 = AttentionTrait::page(
            &reads,
            Request::new(PageRequest {
                selection: Some(Selection {
                    source_id: "fixture.node".into(),
                    scope_id: "attention".into(),
                }),
                cursor: Vec::new(),
                limit: 1,
                order: ProtoOrder::NewestFirst as i32,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        let watch_hex = page1
            .watch_cursor
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let page_hex = page1
            .next_cursor
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        source.evict_snapshots();
        assert_eq!(
            run_py(
                "stale_after_mutation",
                on_addr,
                serde_json::json!({
                    "bearer": native.handle,
                    "node": "fixture.node",
                    "cursor_hex": page_hex,
                }),
            )
            .await,
            "STALE_FENCE_OK"
        );

        // 2e. Watch applied-cursor resume & idempotent replay across disconnect
        source.upsert(make_item(
            "att-4",
            "fixture.node",
            400,
            DomainKind::BlockedInput,
        ));
        let w1 = run_py(
            "watch_applied_resume",
            on_addr,
            serde_json::json!({
                "bearer": native.handle,
                "node": "fixture.node",
                "after_hex": watch_hex,
                "max_frames": 1,
            }),
        )
        .await;
        let resumed_hex = w1.rsplit(':').next().unwrap().to_owned();
        assert!(w1.starts_with("WATCH_OK:1:"), "unexpected w1={w1}");
        source.upsert(make_item(
            "att-5",
            "fixture.node",
            500,
            DomainKind::BlockedInput,
        ));
        source.clear("att-4", 550);
        let w2 = run_py(
            "watch_applied_resume",
            on_addr,
            serde_json::json!({
                "bearer": native.handle,
                "node": "fixture.node",
                "after_hex": resumed_hex,
                "max_frames": 2,
            }),
        )
        .await;
        assert!(w2.starts_with("WATCH_OK:2:"), "unexpected w2={w2}");

        // 2e-bis. Epoch rotation invalidates old cursor
        source.rotate_epoch("ep-py-2");
        assert_eq!(
            run_py(
                "stale_after_mutation",
                on_addr,
                serde_json::json!({
                    "bearer": native.handle,
                    "node": "fixture.node",
                    "cursor_hex": page_hex,
                }),
            )
            .await,
            "STALE_FENCE_OK"
        );

        // 2f. Uniform Describe refusal (denied vs absent)
        assert_eq!(
            run_py(
                "describe_uniform",
                on_addr,
                serde_json::json!({
                    "bearer": native.handle,
                    "denied_node": "masked.node",
                    "absent_node": "no-such.node",
                }),
            )
            .await,
            "DESCRIBE_UNIFORM_OK"
        );

        // 2g. Revocation with buffered frames releases no fresh data
        let rev_id = native.record.record_id.clone();
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut pythonpath: Vec<_> = std::env::var_os("PYTHONPATH")
            .map(|value| std::env::split_paths(&value).collect())
            .unwrap_or_default();
        pythonpath.push(root.join("proto/client"));
        let mut cmd = tokio::process::Command::new(
            std::env::var_os("XMSG_READ_PYTHON").expect("run with the pinned Python bindings"),
        );
        cmd.arg(root.join("tests/support/attention_client.py"))
            .arg("revocation_buffered")
            .arg(on_addr.to_string())
            .env("PYTHONPATH", std::env::join_paths(&pythonpath).unwrap())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd.spawn().unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let rev_input = serde_json::json!({
            "bearer": native.handle,
            "node": "fixture.node",
            "forbidden_id": "att-post-revoke",
        });
        tokio::io::AsyncWriteExt::write_all(&mut stdin, rev_input.to_string().as_bytes())
            .await
            .unwrap();
        drop(stdin);
        let mut stdout_lines = tokio::io::AsyncBufReadExt::lines(tokio::io::BufReader::new(
            child.stdout.take().unwrap(),
        ));
        let ready_line =
            tokio::time::timeout(std::time::Duration::from_secs(10), stdout_lines.next_line())
                .await
                .expect("timed out waiting for WATCH_READY")
                .unwrap()
                .expect("python exited before WATCH_READY");
        assert_eq!(ready_line.trim(), "WATCH_READY");
        let _ = issuer.authority.revoke(&rev_id);
        source.upsert(make_item(
            "att-post-revoke",
            "fixture.node",
            600,
            DomainKind::BlockedInput,
        ));
        let done_line =
            tokio::time::timeout(std::time::Duration::from_secs(10), stdout_lines.next_line())
                .await
                .expect("python client timed out after revoke")
                .unwrap()
                .expect("python exited without REVOCATION_BUFFERED_OK");
        let status = tokio::time::timeout(std::time::Duration::from_secs(5), child.wait())
            .await
            .expect("python wait timed out")
            .unwrap();
        assert!(status.success(), "python revocation_buffered failed");
        assert_eq!(done_line.trim(), "REVOCATION_BUFFERED_OK");

        // 2h. Delegated-grant mid-stream revocation on fleet attention (Scope::Attention)
        let del_rev_id = delegated.record.record_id.clone();
        let mut del_cmd = tokio::process::Command::new(
            std::env::var_os("XMSG_READ_PYTHON").expect("run with the pinned Python bindings"),
        );
        del_cmd
            .arg(root.join("tests/support/attention_client.py"))
            .arg("revocation_buffered")
            .arg(on_addr.to_string())
            .env("PYTHONPATH", std::env::join_paths(pythonpath).unwrap())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let mut del_child = del_cmd.spawn().unwrap();
        let mut del_stdin = del_child.stdin.take().unwrap();
        let del_input = serde_json::json!({
            "bearer": delegated.handle,
            "node": "",
            "forbidden_id": "att-post-revoke-delegated",
        });
        tokio::io::AsyncWriteExt::write_all(&mut del_stdin, del_input.to_string().as_bytes())
            .await
            .unwrap();
        drop(del_stdin);
        let mut del_lines = tokio::io::AsyncBufReadExt::lines(tokio::io::BufReader::new(
            del_child.stdout.take().unwrap(),
        ));
        let del_ready =
            tokio::time::timeout(std::time::Duration::from_secs(10), del_lines.next_line())
                .await
                .expect("timed out waiting for delegated WATCH_READY")
                .unwrap()
                .expect("python exited before delegated WATCH_READY");
        assert_eq!(del_ready.trim(), "WATCH_READY");
        let _ = issuer.authority.revoke(&del_rev_id);
        source.upsert(make_item(
            "att-post-revoke-delegated",
            "fixture.node",
            650,
            DomainKind::BlockedInput,
        ));
        let del_done =
            tokio::time::timeout(std::time::Duration::from_secs(10), del_lines.next_line())
                .await
                .expect("python delegated client timed out after revoke")
                .unwrap()
                .expect("python exited without delegated REVOCATION_BUFFERED_OK");
        let del_status = tokio::time::timeout(std::time::Duration::from_secs(5), del_child.wait())
            .await
            .expect("python delegated wait timed out")
            .unwrap();
        assert!(
            del_status.success(),
            "python delegated revocation_buffered failed"
        );
        assert_eq!(del_done.trim(), "REVOCATION_BUFFERED_OK");

        on_task.abort();
    }

    #[cfg(all(feature = "mc-contracts", target_os = "linux"))]
    #[tokio::test]
    async fn attention_independent_runner_contract() {
        let (dir, issuer, hub, store, native, delegated, _viewer) = setup_fixture().await;
        let db_path = dir.path().join("independent_attention.sqlite");
        let control_db = dir.path().join("control_attention.sqlite");

        async fn run_runner(
            mode: &str,
            addr: std::net::SocketAddr,
            db_path: &std::path::Path,
            input: serde_json::Value,
            expected_codes: &[i32],
        ) -> String {
            let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
            let mut cmd = tokio::process::Command::new(
                std::env::var_os("XMSG_READ_PYTHON").expect("run with the pinned Python bindings"),
            );
            cmd.arg(root.join("tests/support/independent_read_client.py"))
                .arg(mode)
                .arg(addr.to_string())
                .arg(db_path)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true);
            let mut child = cmd.spawn().unwrap();
            let mut stdin = child.stdin.take().unwrap();
            tokio::io::AsyncWriteExt::write_all(&mut stdin, input.to_string().as_bytes())
                .await
                .unwrap();
            drop(stdin);
            let out =
                tokio::time::timeout(std::time::Duration::from_secs(15), child.wait_with_output())
                    .await
                    .expect("python client timed out")
                    .unwrap();
            assert!(
                out.status
                    .code()
                    .is_some_and(|c| expected_codes.contains(&c)),
                "python {mode} failed ({:?}): stdout={} stderr={}",
                out.status.code(),
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        }

        // 1. Default-off UNIMPLEMENTED.
        let off_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let off_addr = off_listener.local_addr().unwrap();
        let off_task = tokio::spawn(super::super::serve(
            off_listener,
            issuer.clone(),
            hub.clone(),
            store.clone(),
        ));
        assert_eq!(
            run_runner(
                "attention-default-off",
                off_addr,
                &db_path,
                serde_json::json!({ "bearer": native.handle, "node": "fixture.node" }),
                &[0],
            )
            .await,
            "DEFAULT_OFF_OK"
        );
        off_task.abort();

        // 2. Enabled + denied + real second source + uninterrupted control DB.
        let source = Arc::new(MemoryAttentionSource::new("ep-py"));
        source.upsert(make_item(
            "att-1",
            "fixture.node",
            100,
            DomainKind::BlockedInput,
        ));
        source.upsert(make_item(
            "sec-1",
            "second.node",
            150,
            DomainKind::BlockedInput,
        ));
        let on_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let on_addr = on_listener.local_addr().unwrap();
        let on_task = tokio::spawn(super::super::serve_with_attention(
            on_listener,
            issuer,
            hub,
            store,
            source.clone(),
        ));

        assert_eq!(
            run_runner(
                "attention-denied",
                on_addr,
                &db_path,
                serde_json::json!({ "bearer": delegated.handle, "node": "unauth.node" }),
                &[0],
            )
            .await,
            "DENIED_OK"
        );

        assert_eq!(
            run_runner(
                "attention-page",
                on_addr,
                &control_db,
                serde_json::json!({ "bearer": native.handle, "node": "fixture.node" }),
                &[0],
            )
            .await,
            "ATTENTION_PAGE_OK"
        );

        assert_eq!(
            run_runner(
                "attention-page",
                on_addr,
                &db_path,
                serde_json::json!({ "bearer": native.handle, "node": "fixture.node" }),
                &[0],
            )
            .await,
            "ATTENTION_PAGE_OK"
        );
        assert_eq!(
            run_runner(
                "attention-page",
                on_addr,
                &db_path,
                serde_json::json!({ "bearer": native.handle, "node": "second.node" }),
                &[0],
            )
            .await,
            "ATTENTION_PAGE_OK"
        );

        source.upsert(make_item(
            "att-A",
            "fixture.node",
            200,
            DomainKind::BlockedInput,
        ));
        source.upsert(make_item(
            "att-B",
            "fixture.node",
            210,
            DomainKind::BlockedInput,
        ));
        source.clear("att-A", 220);

        assert_eq!(
            run_runner(
                "attention-watch",
                on_addr,
                &control_db,
                serde_json::json!({ "bearer": native.handle, "node": "fixture.node", "stop_after": 3 }),
                &[0],
            )
            .await,
            "ATTENTION_WATCH_OK"
        );

        let crash_out = run_runner(
            "attention-watch",
            on_addr,
            &db_path,
            serde_json::json!({ "bearer": native.handle, "node": "fixture.node", "crash_on_id": "att-B" }),
            &[70],
        )
        .await;
        assert_eq!(crash_out, "RECEIVED_BEFORE_COMMIT att-B");

        assert_eq!(
            run_runner(
                "attention-watch",
                on_addr,
                &db_path,
                serde_json::json!({ "bearer": native.handle, "node": "fixture.node", "stop_after": 2 }),
                &[0],
            )
            .await,
            "ATTENTION_WATCH_OK"
        );

        assert_eq!(
            run_runner(
                "attention-verify",
                on_addr,
                &db_path,
                serde_json::json!({
                    "bearer": native.handle,
                    "node": "fixture.node",
                    "expected": ["att-1", "att-B"],
                    "expected_changes": [["page", "att-1"], ["upsert", "att-A"], ["upsert", "att-B"], ["clear", "att-A"]],
                    "control_db": control_db.to_string_lossy(),
                }),
                &[0],
            )
            .await,
            "EXACT"
        );
        assert_eq!(
            run_runner(
                "attention-verify",
                on_addr,
                &db_path,
                serde_json::json!({
                    "bearer": native.handle,
                    "node": "second.node",
                    "expected": ["sec-1"],
                    "expected_changes": [["page", "sec-1"]],
                }),
                &[0],
            )
            .await,
            "EXACT"
        );
        on_task.abort();
    }
}
