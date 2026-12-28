#[cfg(test)]
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    ops::Bound,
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
    super::protocol::{Endpoint as DomainEndpoint, Projection},
    attention::{
        MAX_ITEM_DETAIL_BYTES as MAX_ENDPOINT_DETAIL_BYTES, MAX_PAGE_BYTES, MAX_PAGE_ITEMS,
        MAX_SNAPSHOTS, MAX_WATCH_FRAME_BYTES, MAX_WATCH_REPLAY,
    },
    descriptor,
    directory::{
        directory_delta::Change, update::Gap as DirectoryGap, watch_frame::Result as WatchResult,
        DirectoryDelta, Endpoint as ProtoEndpoint, EndpointRemoved, PageStatus,
    },
};
use super::{
    super::{
        admission::{self, Route},
        authority::Scope,
        budgets::Mode,
        writer::SessionWriter,
    },
    attention::still_authorized,
    denied,
    directory::{
        Capabilities, Operation, Order as ProtoOrder, PageRequest, PageResponse, Selection,
        WatchFrame, WatchRequest,
    },
    refusal, unavailable, Access, Reads,
};
#[cfg(test)]
use crate::transcript_contract::{BoundCursor, CursorBinding};
use crate::transcript_contract::{Order, MAX_CURSOR_BYTES};

pub(super) const MAX_ID_BYTES: usize = 256;

pub(crate) type DirectoryWatchStream =
    Pin<Box<dyn Stream<Item = Result<WatchFrame, Status>> + Send>>;

pub(super) trait DirectorySource: Send + Sync {
    fn page<'a>(
        &'a self,
        reads: &'a Reads,
        access: &'a Access,
        selection: Selection,
        cursor: Vec<u8>,
        limit: usize,
        order: Order,
    ) -> Pin<Box<dyn Future<Output = Result<PageResponse, Status>> + Send + 'a>>;

    fn watch_deltas<'a>(
        &'a self,
        reads: &'a Reads,
        access: &'a Access,
        selection: Selection,
        after: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<DirectoryWatchStream, Status>> + Send + 'a>>;
}

fn validate_selection(selection: &Selection) -> Result<(), Status> {
    if selection.source_id.len() > MAX_ID_BYTES || selection.scope_id.len() > MAX_ID_BYTES {
        return Err(Status::invalid_argument("selection id exceeds 256 bytes"));
    }
    Ok(())
}

fn to_proto_order(order: i32) -> Result<Order, Status> {
    match ProtoOrder::try_from(order) {
        Ok(ProtoOrder::Unspecified) | Ok(ProtoOrder::NewestFirst) => Ok(Order::NewestFirst),
        Ok(ProtoOrder::OldestFirst) => Ok(Order::OldestFirst),
        Err(_) => Err(Status::invalid_argument("invalid order")),
    }
}

async fn access_directory<T>(
    reads: &Reads,
    req: &Request<T>,
    selection: &Selection,
    mode: Mode,
) -> Result<Arc<Access>, Status> {
    validate_selection(selection)?;
    if !matches!(selection.scope_id.as_str(), "directory" | "node" | "public") {
        return Err(denied());
    }
    if !selection.source_id.is_empty() {
        return reads
            .access(req, &selection.source_id, "node", false, mode)
            .await;
    }
    // Fleet directory (`source_id == ""`): authenticate and bind to Scope::Fleet.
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
            "directory",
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
        scope: Scope::Fleet,
        binding,
    });
    if super::super::transport::grants(&a.record).is_empty() {
        return Err(denied());
    }
    a.release(a.clone())
}

pub(super) async fn handle_describe(
    reads: &Reads,
    req: Request<Selection>,
) -> Result<Response<Capabilities>, Status> {
    let selection = req.get_ref();
    let access = access_directory(reads, &req, selection, Mode::Snapshot).await?;
    let mut supported = vec![Operation::Snapshot.into()];
    if reads.directory.is_some() {
        supported.push(Operation::Page.into());
        supported.push(Operation::WatchDeltas.into());
    }
    access.release(Response::new(Capabilities { supported }))
}

pub(super) async fn handle_page(
    reads: &Reads,
    req: Request<PageRequest>,
) -> Result<Response<PageResponse>, Status> {
    let Some(source) = reads.directory.as_ref() else {
        return Err(Status::unimplemented("Directory.Page is disabled"));
    };
    let inner = req.get_ref();
    let selection = inner
        .selection
        .as_ref()
        .ok_or_else(|| Status::invalid_argument("selection required"))?
        .clone();
    validate_selection(&selection)?;
    if inner.cursor.len() > MAX_CURSOR_BYTES {
        return Err(Status::invalid_argument("cursor exceeds 4 KiB"));
    }
    let order = to_proto_order(inner.order)?;
    let limit = if inner.limit == 0 {
        64
    } else {
        (inner.limit as usize).clamp(1, 64)
    };
    let access = access_directory(reads, &req, &selection, Mode::Snapshot).await?;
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

pub(super) async fn handle_watch_deltas(
    reads: &Reads,
    req: Request<WatchRequest>,
) -> Result<Response<DirectoryWatchStream>, Status> {
    let Some(source) = reads.directory.as_ref() else {
        return Err(Status::unimplemented("Directory.WatchDeltas is disabled"));
    };
    let inner = req.get_ref();
    let selection = inner
        .selection
        .as_ref()
        .ok_or_else(|| Status::invalid_argument("selection required"))?
        .clone();
    validate_selection(&selection)?;
    if inner.after.len() > MAX_CURSOR_BYTES {
        return Err(Status::invalid_argument("after cursor exceeds 4 KiB"));
    }
    let access = access_directory(reads, &req, &selection, Mode::Stream).await?;
    let stream = source
        .watch_deltas(reads, &access, selection, inner.after.clone())
        .await?;
    if !still_authorized(reads, &access) {
        return Err(denied());
    }
    access.release(Response::new(stream))
}

#[cfg(test)]
fn sort_key_for(ep: &DomainEndpoint) -> i64 {
    ep.descriptor
        .source_at
        .or_else(|| ep.activity.as_ref().map(|a| a.changed_at))
        .unwrap_or(0)
}

#[cfg(test)]
fn project_endpoint(
    access: &Access,
    selection: &Selection,
    ep: &DomainEndpoint,
) -> Option<ProtoEndpoint> {
    let node = &ep.descriptor.node;
    if !selection.source_id.is_empty() && node != &selection.source_id {
        return None;
    }
    let masked = |n: &str| access.masks.contains(n);
    let proj = Projection {
        scope: &access.scope,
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
    if !proj.endpoint_allowed(node, &ep.descriptor.id) {
        return None;
    }
    let projected = proj.project_endpoint(node, ep);
    let mut desc = projected.descriptor;
    desc.activity = projected.activity;
    let mut proto = descriptor::project(desc);
    proto.activity_stale = projected.activity_stale;
    if proto.encoded_len() > MAX_ENDPOINT_DETAIL_BYTES {
        proto.activity = None;
        proto.label = None;
        proto.oversized = true;
    }
    if proto.encoded_len() > MAX_WATCH_FRAME_BYTES {
        return None;
    }
    Some(proto)
}

#[cfg(test)]
#[derive(Clone, Debug)]
enum DeltaKind {
    Upsert(Arc<DomainEndpoint>),
    Remove {
        id: String,
        node: String,
        removed_at: i64,
    },
    EpochRotated,
}

#[cfg(test)]
#[derive(Clone, Debug)]
struct DeltaEntry {
    seq: u64,
    epoch: String,
    kind: DeltaKind,
}

#[cfg(test)]
struct MemoryDirectoryState {
    epoch: String,
    seq: u64,
    version: u64,
    endpoints: BTreeMap<String, Arc<DomainEndpoint>>,
    order_index: BTreeMap<(i64, String), String>,
    deltas: VecDeque<DeltaEntry>,
    next_cursor_id: u64,
    cursor_keys: HashMap<u64, (i64, String)>,
    cursor_order: VecDeque<u64>,
}

/// Synthetic/test directory source backed by a single shared `(sort_key, id)` index
/// and `Arc<DomainEndpoint>` map (zero full clones on writes or per viewer), with
/// explicit `RESET_REQUIRED` on version invalidation and Page 1 + Page k metering.
#[cfg(test)]
pub(crate) struct MemoryDirectorySource {
    state: Mutex<MemoryDirectoryState>,
    tx: broadcast::Sender<DeltaEntry>,
    visited_index_entries: AtomicUsize,
    projected_items: AtomicUsize,
    size_work_bytes: AtomicUsize,
    index_maint_ops: AtomicU64,
}

#[cfg(test)]
impl MemoryDirectorySource {
    pub(crate) fn new(epoch: impl Into<String>) -> Self {
        let (tx, _) = broadcast::channel(512);
        Self {
            state: Mutex::new(MemoryDirectoryState {
                epoch: epoch.into(),
                seq: 0,
                version: 1,
                endpoints: BTreeMap::new(),
                order_index: BTreeMap::new(),
                deltas: VecDeque::new(),
                next_cursor_id: 1,
                cursor_keys: HashMap::new(),
                cursor_order: VecDeque::new(),
            }),
            tx,
            visited_index_entries: AtomicUsize::new(0),
            projected_items: AtomicUsize::new(0),
            size_work_bytes: AtomicUsize::new(0),
            index_maint_ops: AtomicU64::new(0),
        }
    }

    pub(crate) fn upsert(&self, ep: DomainEndpoint) {
        let ep = Arc::new(ep);
        let mut s = self.state.lock().unwrap();
        if let Some(old) = s.endpoints.get(&ep.descriptor.id) {
            let old_key = (sort_key_for(old), old.descriptor.id.clone());
            s.order_index.remove(&old_key);
            self.index_maint_ops.fetch_add(1, Ordering::Relaxed);
        }
        let key = (sort_key_for(&ep), ep.descriptor.id.clone());
        s.order_index.insert(key, ep.descriptor.id.clone());
        s.endpoints.insert(ep.descriptor.id.clone(), ep.clone());
        self.index_maint_ops.fetch_add(1, Ordering::Relaxed);
        s.seq += 1;
        s.version += 1;
        let entry = DeltaEntry {
            seq: s.seq,
            epoch: s.epoch.clone(),
            kind: DeltaKind::Upsert(ep),
        };
        s.deltas.push_back(entry.clone());
        while s.deltas.len() > MAX_WATCH_REPLAY * 2 {
            s.deltas.pop_front();
        }
        let _ = self.tx.send(entry);
    }

    pub(crate) fn remove(&self, id: &str, removed_at: i64) {
        let mut s = self.state.lock().unwrap();
        let Some(old) = s.endpoints.remove(id) else {
            return;
        };
        let old_key = (sort_key_for(&old), old.descriptor.id.clone());
        s.order_index.remove(&old_key);
        self.index_maint_ops.fetch_add(1, Ordering::Relaxed);
        s.seq += 1;
        s.version += 1;
        let entry = DeltaEntry {
            seq: s.seq,
            epoch: s.epoch.clone(),
            kind: DeltaKind::Remove {
                id: id.to_owned(),
                node: old.descriptor.node.clone(),
                removed_at,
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
        s.version += 1;
        s.cursor_keys.clear();
        s.cursor_order.clear();
        let entry = DeltaEntry {
            seq: s.seq,
            epoch: s.epoch.clone(),
            kind: DeltaKind::EpochRotated,
        };
        let _ = self.tx.send(entry);
    }

    pub(crate) fn reset_meters(&self) {
        self.visited_index_entries.store(0, Ordering::Relaxed);
        self.projected_items.store(0, Ordering::Relaxed);
        self.size_work_bytes.store(0, Ordering::Relaxed);
    }

    pub(crate) fn meters(&self) -> (usize, usize, usize, u64, usize) {
        let s = self.state.lock().unwrap();
        let retained_version_bytes = s.cursor_keys.len() * 64;
        (
            self.visited_index_entries.load(Ordering::Relaxed),
            self.projected_items.load(Ordering::Relaxed),
            self.size_work_bytes.load(Ordering::Relaxed),
            self.index_maint_ops.load(Ordering::Relaxed),
            retained_version_bytes,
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
impl DirectorySource for MemoryDirectorySource {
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
            let limit = limit.clamp(1, MAX_PAGE_ITEMS);
            let mut s = self.state.lock().unwrap();
            let page_binding = build_cursor_binding(&selection, access, &s.epoch, order);
            let (version, watermark_seq, resume_after_key) = if cursor.is_empty() {
                (s.version, s.seq, None)
            } else {
                let Some(decoded) = BoundCursor::decode_verified(&cursor, &page_binding) else {
                    return Ok(PageResponse {
                        endpoints: Vec::new(),
                        next_cursor: Vec::new(),
                        watch_cursor: Vec::new(),
                        has_more: false,
                        status: PageStatus::StaleCursor.into(),
                        gap: Some(DirectoryGap::ResetRequired.into()),
                    });
                };
                if decoded.watermark != s.version {
                    return Ok(PageResponse {
                        endpoints: Vec::new(),
                        next_cursor: Vec::new(),
                        watch_cursor: Vec::new(),
                        has_more: false,
                        status: PageStatus::ResetRequired.into(),
                        gap: Some(DirectoryGap::ResetRequired.into()),
                    });
                }
                let Some(last_key) = s.cursor_keys.get(&decoded.snapshot_id).cloned() else {
                    return Ok(PageResponse {
                        endpoints: Vec::new(),
                        next_cursor: Vec::new(),
                        watch_cursor: Vec::new(),
                        has_more: false,
                        status: PageStatus::StaleCursor.into(),
                        gap: Some(DirectoryGap::ResetRequired.into()),
                    });
                };
                (s.version, decoded.position as u64, Some(last_key))
            };

            let mut out = Vec::new();
            let mut total_bytes = 0usize;
            let mut truncated = false;
            let mut has_remaining_visible = false;
            let mut last_emitted_key: Option<(i64, String)> = None;

            let iter_keys: Vec<(i64, String)> = match (&resume_after_key, order.is_newest_first()) {
                (None, true) => s
                    .order_index
                    .keys()
                    .rev()
                    .take(limit * 4 + 128)
                    .cloned()
                    .collect(),
                (None, false) => s
                    .order_index
                    .keys()
                    .take(limit * 4 + 128)
                    .cloned()
                    .collect(),
                (Some(k), true) => s
                    .order_index
                    .range((Bound::Unbounded, Bound::Excluded(k.clone())))
                    .rev()
                    .map(|(key, _)| key.clone())
                    .take(limit * 4 + 128)
                    .collect(),
                (Some(k), false) => s
                    .order_index
                    .range((Bound::Excluded(k.clone()), Bound::Unbounded))
                    .map(|(key, _)| key.clone())
                    .take(limit * 4 + 128)
                    .collect(),
            };

            let mut visited_this_page = 0usize;
            for key in iter_keys {
                if !still_authorized(reads, access) {
                    return Err(denied());
                }
                visited_this_page += 1;
                self.visited_index_entries.fetch_add(1, Ordering::Relaxed);
                let Some(ep) = s.endpoints.get(&key.1) else {
                    continue;
                };
                let Some(proto) = project_endpoint(access, &selection, ep) else {
                    continue;
                };
                let item_len = proto.encoded_len();
                self.projected_items.fetch_add(1, Ordering::Relaxed);
                self.size_work_bytes.fetch_add(item_len, Ordering::Relaxed);
                if out.len() >= limit {
                    has_remaining_visible = true;
                    break;
                }
                if !out.is_empty() && total_bytes + item_len > MAX_PAGE_BYTES {
                    truncated = true;
                    has_remaining_visible = true;
                    break;
                }
                total_bytes += item_len;
                last_emitted_key = Some(key);
                out.push(proto);
            }
            // If there might be more beyond our bounded lookahead chunk:
            if !has_remaining_visible && visited_this_page == limit * 4 + 128 {
                has_remaining_visible = true;
            }

            let next_cursor = if has_remaining_visible {
                let Some(last_key) = last_emitted_key else {
                    return Ok(PageResponse {
                        endpoints: Vec::new(),
                        next_cursor: Vec::new(),
                        watch_cursor: Vec::new(),
                        has_more: false,
                        status: PageStatus::ResetRequired.into(),
                        gap: Some(DirectoryGap::ResetRequired.into()),
                    });
                };
                let cid = s.next_cursor_id;
                s.next_cursor_id += 1;
                if s.cursor_keys.len() >= MAX_SNAPSHOTS {
                    if let Some(old) = s.cursor_order.pop_front() {
                        s.cursor_keys.remove(&old);
                    }
                }
                s.cursor_keys.insert(cid, last_key);
                s.cursor_order.push_back(cid);
                BoundCursor {
                    binding_digest: page_binding.aad(),
                    snapshot_id: cid,
                    watermark: version,
                    position: watermark_seq as usize,
                }
                .encode(&page_binding)
            } else {
                Vec::new()
            };

            let watch_binding = build_watch_binding(&selection, access, &s.epoch);
            let watch_cursor = BoundCursor {
                binding_digest: watch_binding.aad(),
                snapshot_id: 0,
                watermark: watermark_seq,
                position: 0,
            }
            .encode(&watch_binding);

            let has_more = !next_cursor.is_empty();
            let status = if truncated {
                PageStatus::Truncated
            } else {
                PageStatus::Ok
            };
            Ok(PageResponse {
                endpoints: out,
                next_cursor,
                watch_cursor,
                has_more,
                status: status.into(),
                gap: None,
            })
        })
    }

    fn watch_deltas<'a>(
        &'a self,
        reads: &'a Reads,
        access: &'a Access,
        selection: Selection,
        after: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<DirectoryWatchStream, Status>> + Send + 'a>> {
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
                    None => Err(DirectoryGap::ResetRequired),
                    Some(after_seq)
                        if !after.is_empty()
                            && s.deltas
                                .front()
                                .is_some_and(|first| after_seq + 1 < first.seq) =>
                    {
                        Err(DirectoryGap::Lagged)
                    }
                    Some(after_seq) => {
                        let pending: Vec<DeltaEntry> = s
                            .deltas
                            .iter()
                            .filter(|d| d.seq > after_seq && d.seq <= s.seq)
                            .cloned()
                            .collect();
                        if pending.len() > MAX_WATCH_REPLAY {
                            Err(DirectoryGap::Lagged)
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
                    return Ok(Box::pin(ReceiverStream::new(rx_out)) as DirectoryWatchStream);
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
                    if matches!(d.kind, DeltaKind::EpochRotated) {
                        let _ = tx_out
                            .send(Ok(WatchFrame {
                                result: Some(WatchResult::Gap(DirectoryGap::EpochChanged.into())),
                            }))
                            .await;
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
                            if d.epoch != epoch || matches!(d.kind, DeltaKind::EpochRotated) {
                                let _ = tx_out
                                    .send(Ok(WatchFrame {
                                        result: Some(WatchResult::Gap(
                                            DirectoryGap::EpochChanged.into(),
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
                                    result: Some(WatchResult::Gap(DirectoryGap::Lagged.into())),
                                }))
                                .await;
                            return;
                        }
                        Err(broadcast::error::RecvError::Closed) => return,
                    }
                }
            });

            Ok(Box::pin(ReceiverStream::new(rx_out)) as DirectoryWatchStream)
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
    match &entry.kind {
        DeltaKind::Upsert(ep) => {
            let proto = project_endpoint(access, selection, ep)?;
            let frame = WatchFrame {
                result: Some(WatchResult::Delta(DirectoryDelta {
                    change: Some(Change::Upsert(proto)),
                    resume_cursor,
                })),
            };
            (frame.encoded_len() <= MAX_WATCH_FRAME_BYTES).then_some(frame)
        }
        DeltaKind::Remove {
            id,
            node,
            removed_at,
        } => {
            if !selection.source_id.is_empty() && node != &selection.source_id {
                return None;
            }
            let masked = |n: &str| access.masks.contains(n);
            let proj = Projection {
                scope: &access.scope,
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
            if !proj.endpoint_allowed(node, id) {
                return None;
            }
            Some(WatchFrame {
                result: Some(WatchResult::Delta(DirectoryDelta {
                    change: Some(Change::Remove(EndpointRemoved {
                        id: id.clone(),
                        node: node.clone(),
                        removed_at: *removed_at,
                    })),
                    resume_cursor,
                })),
            })
        }
        DeltaKind::EpochRotated => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_stream::StreamExt;

    use super::super::super::{
        authority::{GrantPreset, Grants, Issued, Permission},
        protocol::{Delivery, Node, Status as NodeStatus},
        upstream::ReadHub,
    };
    use super::super::directory::directory_server::Directory as DirectoryTrait;
    use crate::activity::{ActivityDescriptor, ActivityState};
    use crate::observe_export::{EndpointDescriptor, EndpointKind, Harness, RegistrationState};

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

    fn make_endpoint(
        id: &str,
        node: &str,
        source_at: i64,
        label: Option<String>,
    ) -> DomainEndpoint {
        let full_id = if id.contains('@') {
            id.to_owned()
        } else {
            format!("{id}@{node}")
        };
        DomainEndpoint {
            descriptor: EndpointDescriptor {
                label_source: None,
                label_revision: None,
                label_shadowed: None,
                label_witness: None,
                id: full_id,
                node: node.into(),
                kind: EndpointKind::Instance,
                harness: Harness::Codex,
                state: RegistrationState::Registered,
                transcript_page: None,
                activity: None,
                source_at: Some(source_at),
                label,
                custom_title: None,
                summary_title: None,
                model: None,
                effort: None,
                terminal: None,
                started_at: None,
                last_active_at: None,
                context: None,
            },
            activity: Some(ActivityDescriptor {
                state: ActivityState::Idle,
                state_epoch: "0123456789abcdef0123456789abcdef".into(),
                incarnation: 1,
                revision: 1,
                changed_at: source_at,
                fresh_at: source_at,
                block: None,
                reason: None,
            }),
            activity_stale: None,
        }
    }

    async fn setup_fixture() -> (
        tempfile::TempDir,
        Arc<crate::mission_control::Issuer>,
        Arc<ReadHub>,
        Arc<crate::observe_collector_store::Store>,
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
        let (_browser, native, delegated) =
            crate::mission_control::tests::transport_owner_records(&issuer, &oidc.issuer());
        issuer.authority.allow_synthetic_for_test(&delegated.handle);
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
        (dir, issuer, hub, store, native, delegated)
    }

    #[tokio::test]
    async fn directory_default_off_returns_unimplemented_and_omits_capabilities() {
        let (_dir, issuer, hub, store, native, _delegated) = setup_fixture().await;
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
        let caps = DirectoryTrait::describe(
            &reads,
            Request::new(Selection {
                source_id: "fixture.node".into(),
                scope_id: "directory".into(),
            }),
        )
        .await
        .unwrap()
        .into_inner();
        assert!(caps.supported.contains(&(Operation::Snapshot as i32)));
        assert!(!caps.supported.contains(&(Operation::Page as i32)));
        assert!(!caps.supported.contains(&(Operation::WatchDeltas as i32)));
        assert!(!caps.supported.contains(&(Operation::SetSelfLabel as i32)));

        let page_err = DirectoryTrait::page(
            &reads,
            Request::new(PageRequest {
                selection: Some(Selection {
                    source_id: "fixture.node".into(),
                    scope_id: "directory".into(),
                }),
                cursor: Vec::new(),
                limit: 10,
                order: ProtoOrder::NewestFirst as i32,
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(page_err.code(), tonic::Code::Unimplemented);

        let watch_err = DirectoryTrait::watch_deltas(
            &reads,
            Request::new(WatchRequest {
                selection: Some(Selection {
                    source_id: "fixture.node".into(),
                    scope_id: "directory".into(),
                }),
                after: Vec::new(),
            }),
        )
        .await
        .err()
        .expect("expected UNIMPLEMENTED when directory WatchDeltas is default-off");
        assert_eq!(watch_err.code(), tonic::Code::Unimplemented);
    }

    #[tokio::test]
    async fn directory_page1_and_pagek_metered_indexed_seek() {
        let (_dir, issuer, hub, store, native, _delegated) = setup_fixture().await;
        let live = test_live(&issuer, &native.record).await;

        let src_small = Arc::new(MemoryDirectorySource::new("ep-small"));
        for i in 0..64 {
            src_small.upsert(make_endpoint(
                &format!("s-{i:05}"),
                "fixture.node",
                100_000 + i as i64,
                None,
            ));
        }
        let reads_small = Reads {
            issuer: issuer.clone(),
            hub: hub.clone(),
            store: store.clone(),
            session: Some((native.record.clone(), live.clone())),
            bodies: None,
            transcripts: None,
            attention: None,
            directory: Some(src_small.clone()),
            observe_export: None,
        };

        src_small.reset_meters();
        let p1_small = DirectoryTrait::page(
            &reads_small,
            Request::new(PageRequest {
                selection: Some(Selection {
                    source_id: "fixture.node".into(),
                    scope_id: "directory".into(),
                }),
                cursor: Vec::new(),
                limit: 16,
                order: ProtoOrder::NewestFirst as i32,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        let (s_p1_visited, s_p1_proj, _s_p1_bytes, _s_maint, s_p1_retained) = src_small.meters();

        src_small.reset_meters();
        let _p2_small = DirectoryTrait::page(
            &reads_small,
            Request::new(PageRequest {
                selection: Some(Selection {
                    source_id: "fixture.node".into(),
                    scope_id: "directory".into(),
                }),
                cursor: p1_small.next_cursor,
                limit: 16,
                order: ProtoOrder::NewestFirst as i32,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        let (s_p2_visited, s_p2_proj, _s_p2_bytes, _, s_p2_retained) = src_small.meters();

        let src_large = Arc::new(MemoryDirectorySource::new("ep-large"));
        for i in 0..50_000 {
            src_large.upsert(make_endpoint(
                &format!("l-{i:05}"),
                "fixture.node",
                100_000 + i as i64,
                None,
            ));
        }
        let reads_large = Reads {
            issuer,
            hub,
            store,
            session: Some((native.record, live)),
            bodies: None,
            transcripts: None,
            attention: None,
            directory: Some(src_large.clone()),
            observe_export: None,
        };

        src_large.reset_meters();
        let p1_large = DirectoryTrait::page(
            &reads_large,
            Request::new(PageRequest {
                selection: Some(Selection {
                    source_id: "fixture.node".into(),
                    scope_id: "directory".into(),
                }),
                cursor: Vec::new(),
                limit: 16,
                order: ProtoOrder::NewestFirst as i32,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        let (l_p1_visited, l_p1_proj, _l_p1_bytes, _l_maint, l_p1_retained) = src_large.meters();

        src_large.reset_meters();
        let _p2_large = DirectoryTrait::page(
            &reads_large,
            Request::new(PageRequest {
                selection: Some(Selection {
                    source_id: "fixture.node".into(),
                    scope_id: "directory".into(),
                }),
                cursor: p1_large.next_cursor,
                limit: 16,
                order: ProtoOrder::NewestFirst as i32,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        let (l_p2_visited, l_p2_proj, _l_p2_bytes, _, l_p2_retained) = src_large.meters();

        // Both Page 1 and Page 2 must have identical O(limit) indexed-seek cost at N=64 vs N=50_000.
        assert_eq!(s_p1_visited, l_p1_visited);
        assert_eq!(s_p1_proj, l_p1_proj);
        assert_eq!(s_p1_retained, l_p1_retained);
        assert_eq!(s_p2_visited, l_p2_visited);
        assert_eq!(s_p2_proj, l_p2_proj);
        assert_eq!(s_p2_retained, l_p2_retained);
        assert!(l_p1_visited <= 17);
        assert!(l_p2_visited <= 17);
        assert!(l_p1_retained <= 128);
    }

    #[tokio::test]
    async fn directory_busy_roster_several_views_metered() {
        let (_dir, issuer, hub, store, native, _delegated) = setup_fixture().await;
        let live = test_live(&issuer, &native.record).await;
        let source = Arc::new(MemoryDirectorySource::new("ep-busy"));

        // Seed initial roster and exercise 200 churn writes across fixture.node and second.node.
        for i in 0..200 {
            let node = if i % 2 == 0 {
                "fixture.node"
            } else {
                "second.node"
            };
            source.upsert(make_endpoint(
                &format!("ep-{}", i % 40),
                node,
                1_000 + i as i64,
                Some("lbl".into()),
            ));
        }

        // Distinct authorized views: Owner (fleet), Node1, Node2, Viewer (Node1).
        let mut node1_rec = native.record.clone();
        node1_rec.grants = Grants::Granted {
            preset: Some(GrantPreset::Owner),
            permissions: vec![Permission::ObserveFull],
            scope: vec![Scope::Node {
                node: "fixture.node".into(),
            }],
            grant_name: "node1".into(),
        };
        let mut node2_rec = native.record.clone();
        node2_rec.grants = Grants::Granted {
            preset: Some(GrantPreset::Owner),
            permissions: vec![Permission::ObserveFull],
            scope: vec![Scope::Node {
                node: "second.node".into(),
            }],
            grant_name: "node2".into(),
        };
        let mut viewer_rec = native.record.clone();
        viewer_rec.grants = Grants::Granted {
            preset: Some(GrantPreset::Viewer),
            permissions: vec![Permission::Observe],
            scope: vec![Scope::Node {
                node: "fixture.node".into(),
            }],
            grant_name: "viewer".into(),
        };

        let make_reads = |rec| Reads {
            issuer: issuer.clone(),
            hub: hub.clone(),
            store: store.clone(),
            session: Some((rec, live.clone())),
            bodies: None,
            transcripts: None,
            attention: None,
            directory: Some(source.clone()),
            observe_export: None,
        };

        for (reads, src_id) in [
            (make_reads(native.record), ""),
            (make_reads(node1_rec), "fixture.node"),
            (make_reads(node2_rec), "second.node"),
            (make_reads(viewer_rec), "fixture.node"),
        ] {
            source.reset_meters();
            let resp = DirectoryTrait::page(
                &reads,
                Request::new(PageRequest {
                    selection: Some(Selection {
                        source_id: src_id.into(),
                        scope_id: "directory".into(),
                    }),
                    cursor: Vec::new(),
                    limit: 10,
                    order: ProtoOrder::NewestFirst as i32,
                }),
            )
            .await
            .unwrap()
            .into_inner();
            assert_eq!(resp.endpoints.len(), 10);
            let (visited, _proj, _bytes, maint_ops, retained_bytes) = source.meters();
            assert!(visited <= 40 * 4 + 128);
            // Index maintenance ops stay bounded O(writes) with zero full-roster clones per viewer.
            assert!(maint_ops <= 400, "unexpected index maint ops: {maint_ops}");
            assert!(
                retained_bytes <= 512,
                "unexpected retained version bytes: {retained_bytes}"
            );
        }
    }

    #[tokio::test]
    async fn directory_tombstone_vs_scope_change_invalidation() {
        let (_dir, issuer, hub, store, native, _delegated) = setup_fixture().await;
        let live = test_live(&issuer, &native.record).await;
        let source = Arc::new(MemoryDirectorySource::new("ep-tomb"));
        source.upsert(make_endpoint("d-1", "fixture.node", 100, None));

        let reads = Reads {
            issuer: issuer.clone(),
            hub,
            store,
            session: Some((native.record, live)),
            bodies: None,
            transcripts: None,
            attention: None,
            directory: Some(source.clone()),
            observe_export: None,
        };

        let mut stream = DirectoryTrait::watch_deltas(
            &reads,
            Request::new(WatchRequest {
                selection: Some(Selection {
                    source_id: "fixture.node".into(),
                    scope_id: "directory".into(),
                }),
                after: Vec::new(),
            }),
        )
        .await
        .unwrap()
        .into_inner();

        let ready = stream.next().await.unwrap().unwrap();
        assert!(matches!(ready.result, Some(WatchResult::Ready(_))));

        // Legitimate remove emits DirectoryDelta.remove tombstone.
        source.remove("d-1@fixture.node", 200);
        let f_rem = stream.next().await.unwrap().unwrap();
        match f_rem.result.unwrap() {
            WatchResult::Delta(d) => match d.change.unwrap() {
                Change::Remove(r) => assert_eq!(r.id, "d-1@fixture.node"),
                other => panic!("expected remove tombstone, got {other:?}"),
            },
            other => panic!("expected delta, got {other:?}"),
        }

        // Masking the node is a permission-scope change: must invalidate with PermissionDenied,
        // never synthesize a remove tombstone for d-2.
        source.upsert(make_endpoint("d-2", "fixture.node", 300, None));
        let _ = stream.next().await.unwrap().unwrap();
        issuer
            .authority
            .set_node_masked("fixture.node", true)
            .unwrap();
        source.upsert(make_endpoint("d-3", "fixture.node", 400, None));
        let err = stream
            .next()
            .await
            .unwrap()
            .expect_err("scope change must invalidate stream with PermissionDenied");
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
    }

    #[cfg(feature = "mc-contracts")]
    #[tokio::test]
    async fn directory_independent_python_client_contract() {
        let (_dir, issuer, hub, store, native, delegated) = setup_fixture().await;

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
            cmd.arg(root.join("tests/support/directory_client.py"))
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

        // 1. Default-off server omits Page/WatchDeltas and returns UNIMPLEMENTED.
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

        // 2. Opt-in server with MemoryDirectorySource.
        let source = Arc::new(MemoryDirectorySource::new("ep-py"));
        source.upsert(make_endpoint("ep-1", "fixture.node", 100, None));
        source.upsert(make_endpoint("ep-2", "fixture.node", 200, None));
        source.upsert(make_endpoint(
            "ep-3-oversized",
            "fixture.node",
            300,
            Some("x".repeat(MAX_ENDPOINT_DETAIL_BYTES + 256)),
        ));
        source.upsert(make_endpoint("sec-1", "second.node", 150, None));
        source.upsert(make_endpoint("sec-2", "second.node", 250, None));

        let on_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let on_addr = on_listener.local_addr().unwrap();
        let on_task = tokio::spawn(super::super::serve_with_directory(
            on_listener,
            issuer.clone(),
            hub.clone(),
            store.clone(),
            source.clone(),
        ));

        // 2a. Paging & oversized summary
        assert_eq!(
            run_py(
                "paging_and_fence",
                on_addr,
                serde_json::json!({
                    "bearer": native.handle,
                    "node": "fixture.node",
                    "expected_ids": ["ep-3-oversized@fixture.node", "ep-2@fixture.node", "ep-1@fixture.node"],
                    "oversized_id": "ep-3-oversized@fixture.node",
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
                        { "node": "fixture.node", "expected_ids": ["ep-3-oversized@fixture.node", "ep-2@fixture.node", "ep-1@fixture.node"] },
                        { "node": "second.node", "expected_ids": ["sec-2@second.node", "sec-1@second.node"] },
                    ],
                }),
            )
            .await,
            "TWO_SOURCE_FLEET_OK"
        );

        // 2c. Scope/actor/order/tamper/oversized ID cursor checks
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

        // 2d. Removal & reorder during pagination -> explicit RESET_REQUIRED
        let live = test_live(&issuer, &native.record).await;
        let reads = Reads {
            issuer: issuer.clone(),
            hub: hub.clone(),
            store: store.clone(),
            session: Some((native.record.clone(), live)),
            bodies: None,
            transcripts: None,
            attention: None,
            directory: Some(source.clone()),
            observe_export: None,
        };
        let p1 = DirectoryTrait::page(
            &reads,
            Request::new(PageRequest {
                selection: Some(Selection {
                    source_id: "fixture.node".into(),
                    scope_id: "directory".into(),
                }),
                cursor: Vec::new(),
                limit: 1,
                order: ProtoOrder::NewestFirst as i32,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        let watch_hex = p1
            .watch_cursor
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let page_hex = p1
            .next_cursor
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        source.remove("ep-2@fixture.node", 350);
        source.upsert(make_endpoint("ep-1", "fixture.node", 450, None));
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

        // 2e. Watch applied-cursor resume & reconnect + independent source restart
        source.upsert(make_endpoint("ep-4", "fixture.node", 500, None));
        let w1 = run_py(
            "watch_applied_resume",
            on_addr,
            serde_json::json!({
                "bearer": native.handle,
                "node": "fixture.node",
                "after_hex": watch_hex,
                "max_deltas": 3,
            }),
        )
        .await;
        let resumed_hex = w1.rsplit(':').next().unwrap().to_owned();
        assert!(w1.starts_with("WATCH_OK:3:"), "unexpected w1={w1}");
        source.rotate_epoch("ep-py-restarted");
        let w_restart = run_py(
            "watch_applied_resume",
            on_addr,
            serde_json::json!({
                "bearer": native.handle,
                "node": "fixture.node",
                "after_hex": resumed_hex,
                "max_deltas": 1,
            }),
        )
        .await;
        assert!(
            w_restart.starts_with("GAP:"),
            "expected gap on source restart, got {w_restart}"
        );

        // 2f. Uniform Describe refusal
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

        // 2g. Busy roster churn: normal churn converges cleanly
        assert!(run_py(
            "busy_roster_churn",
            on_addr,
            serde_json::json!({
                "bearer": native.handle,
                "node": "fixture.node",
                "expect_complete": true,
            }),
        )
        .await
        .starts_with("BUSY_CHURN_COMPLETE:"));

        // 2h. Revocation with buffered frames releases no fresh data
        let rev_id = native.record.record_id.clone();
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut pythonpath: Vec<_> = std::env::var_os("PYTHONPATH")
            .map(|value| std::env::split_paths(&value).collect())
            .unwrap_or_default();
        pythonpath.push(root.join("proto/client"));
        let mut cmd = tokio::process::Command::new(
            std::env::var_os("XMSG_READ_PYTHON").expect("run with the pinned Python bindings"),
        );
        cmd.arg(root.join("tests/support/directory_client.py"))
            .arg("revocation_and_scope_change")
            .arg(on_addr.to_string())
            .env("PYTHONPATH", std::env::join_paths(pythonpath).unwrap())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd.spawn().unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let rev_input = serde_json::json!({
            "bearer": native.handle,
            "node": "fixture.node",
            "forbidden_id": "ep-post-revoke@fixture.node",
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
        source.upsert(make_endpoint("ep-post-revoke", "fixture.node", 600, None));
        let done_line =
            tokio::time::timeout(std::time::Duration::from_secs(10), stdout_lines.next_line())
                .await
                .expect("python client timed out after revoke")
                .unwrap()
                .expect("python exited without REVOCATION_SCOPE_CHANGE_OK");
        let status = tokio::time::timeout(std::time::Duration::from_secs(5), child.wait())
            .await
            .expect("python wait timed out")
            .unwrap();
        assert!(
            status.success(),
            "python revocation_and_scope_change failed"
        );
        assert_eq!(done_line.trim(), "REVOCATION_SCOPE_CHANGE_OK");

        on_task.abort();
    }

    #[cfg(all(feature = "mc-contracts", target_os = "linux"))]
    #[tokio::test]
    async fn directory_independent_runner_contract() {
        let (dir, issuer, hub, store, native, delegated) = setup_fixture().await;
        let db_path = dir.path().join("independent_directory.sqlite");
        let control_db = dir.path().join("control_directory.sqlite");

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
                "directory-default-off",
                off_addr,
                &db_path,
                serde_json::json!({ "bearer": native.handle, "node": "fixture.node" }),
                &[0],
            )
            .await,
            "DEFAULT_OFF_OK"
        );
        off_task.abort();

        // 2. Enabled: Page baseline + WatchDeltas crash-before-commit on ep-B -> resume -> verify exact snapshot.
        let source = Arc::new(MemoryDirectorySource::new("ep-py"));
        source.upsert(make_endpoint("ep-1", "fixture.node", 100, None));
        let on_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let on_addr = on_listener.local_addr().unwrap();
        let on_task = tokio::spawn(super::super::serve_with_directory(
            on_listener,
            issuer,
            hub,
            store,
            source.clone(),
        ));
        assert_eq!(
            run_runner(
                "directory-denied",
                on_addr,
                &db_path,
                serde_json::json!({ "bearer": delegated.handle, "node": "fixture.node" }),
                &[0],
            )
            .await,
            "DENIED_OK"
        );
        assert_eq!(
            run_runner(
                "directory-page",
                on_addr,
                &control_db,
                serde_json::json!({ "bearer": native.handle, "node": "fixture.node" }),
                &[0],
            )
            .await,
            "DIRECTORY_PAGE_OK"
        );
        assert_eq!(
            run_runner(
                "directory-page",
                on_addr,
                &db_path,
                serde_json::json!({ "bearer": native.handle, "node": "fixture.node" }),
                &[0],
            )
            .await,
            "DIRECTORY_PAGE_OK"
        );

        source.upsert(make_endpoint("ep-A", "fixture.node", 200, None));
        source.upsert(make_endpoint("ep-B", "fixture.node", 210, None));
        source.remove("ep-A@fixture.node", 220);

        assert_eq!(
            run_runner(
                "directory-watch-deltas",
                on_addr,
                &control_db,
                serde_json::json!({ "bearer": native.handle, "node": "fixture.node", "stop_after": 3 }),
                &[0],
            )
            .await,
            "DIRECTORY_WATCH_OK"
        );

        let crash_out = run_runner(
            "directory-watch-deltas",
            on_addr,
            &db_path,
            serde_json::json!({ "bearer": native.handle, "node": "fixture.node", "crash_on_id": "ep-B@fixture.node" }),
            &[70],
        )
        .await;
        assert_eq!(crash_out, "RECEIVED_BEFORE_COMMIT ep-B@fixture.node");

        assert_eq!(
            run_runner(
                "directory-watch-deltas",
                on_addr,
                &db_path,
                serde_json::json!({ "bearer": native.handle, "node": "fixture.node", "stop_after": 2 }),
                &[0],
            )
            .await,
            "DIRECTORY_WATCH_OK"
        );

        assert_eq!(
            run_runner(
                "directory-verify",
                on_addr,
                &db_path,
                serde_json::json!({
                    "bearer": native.handle,
                    "node": "fixture.node",
                    "expected": ["ep-1@fixture.node", "ep-B@fixture.node"],
                    "expected_changes": [["page", "ep-1@fixture.node"], ["upsert", "ep-A@fixture.node"], ["upsert", "ep-B@fixture.node"], ["remove", "ep-A@fixture.node"]],
                    "control_db": control_db.to_string_lossy(),
                }),
                &[0],
            )
            .await,
            "EXACT"
        );
        on_task.abort();
    }
}
