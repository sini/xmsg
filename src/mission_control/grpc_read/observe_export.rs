use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use prost::Message;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use tokio_stream::{wrappers::ReceiverStream, Stream};
use tonic::{Request, Response, Status};

use super::super::authority::Record;
use super::{
    denied,
    observe_proto::{
        ExportCapabilities, ExportFrame, ExportOperation, ExportOrder, ExportPageRequest,
        ExportPageResponse, ExportProjection, ExportSnapshotRequest, ExportSnapshotResponse,
        ExportSource, WatchExportRequest,
    },
    Access, Mode, Reads,
};
use crate::transcript_contract::{
    CursorBinding, CursorKey, Order, MAX_PAGE_BYTES, MAX_PAGE_ROWS, MAX_WATCH_QUEUE_ROWS,
};

const MAX_OPAQUE_TOKEN_BYTES: usize = 512;
#[allow(dead_code)]
pub(super) const DEFAULT_SCAN_CAP: usize = 64;

pub(super) type ExportStream = Pin<Box<dyn Stream<Item = Result<ExportFrame, Status>> + Send>>;

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TokenKind {
    Watermark = 1,
    PageCursor = 2,
    WatchResume = 3,
}

#[allow(dead_code)]
fn export_binding(
    kind: TokenKind,
    access: &Access,
    proj: &ExportProjection,
    epoch: &str,
    newest_first: bool,
) -> CursorBinding {
    let mut h = Sha256::new();
    h.update([
        kind as u8,
        (proj.labels as u8)
            | ((proj.include_transcript_page as u8) << 1)
            | ((proj.include_session_metadata as u8) << 2),
    ]);
    h.update(access.binding);
    CursorBinding {
        source: access.node.clone(),
        actor: access.record.principal.clone(),
        scope: format!("{:?}", access.scope),
        projection_digest: h.finalize().into(),
        epoch: epoch.to_owned(),
        order: if newest_first {
            Order::NewestFirst
        } else {
            Order::OldestFirst
        },
    }
}

#[allow(dead_code)]
pub(super) fn seal_token(
    kind: TokenKind,
    access: &Access,
    proj: &ExportProjection,
    epoch: &str,
    newest_first: bool,
    seq: u64,
) -> Vec<u8> {
    let aad = export_binding(kind, access, proj, epoch, newest_first).aad();
    CursorKey::process()
        .seal(&aad, &seq.to_le_bytes())
        .expect("sealed export token fits cursor limit")
}

#[allow(dead_code)]
pub(super) fn open_token(
    token: &[u8],
    kind: TokenKind,
    access: &Access,
    proj: &ExportProjection,
    epoch: &str,
    newest_first: bool,
) -> Option<u64> {
    let aad = export_binding(kind, access, proj, epoch, newest_first).aad();
    let plain = CursorKey::process().open(&aad, token)?;
    let bytes: [u8; 8] = plain.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

#[allow(dead_code)]
pub(super) struct SnapshotQuery<'a> {
    pub(super) access: &'a Access,
    pub(super) projection: ExportProjection,
}

#[allow(dead_code)]
pub(super) struct PageQuery<'a> {
    pub(super) access: &'a Access,
    pub(super) cursor: Option<&'a [u8]>,
    pub(super) limit: usize,
    pub(super) newest_first: bool,
    pub(super) live_before: Option<&'a [u8]>,
    pub(super) projection: ExportProjection,
}

#[allow(dead_code)]
pub(super) struct WatchQuery<'a> {
    pub(super) access: &'a Access,
    pub(super) after: Option<&'a [u8]>,
    pub(super) projection: ExportProjection,
}

pub(super) trait ObserveExportSource: Send + Sync {
    fn snapshot<'a>(
        &'a self,
        reads: &'a Reads,
        query: SnapshotQuery<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<ExportSnapshotResponse, Status>> + Send + 'a>>;

    fn page<'a>(
        &'a self,
        reads: &'a Reads,
        query: PageQuery<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<ExportPageResponse, Status>> + Send + 'a>>;

    fn watch<'a>(
        &'a self,
        reads: &'a Reads,
        query: WatchQuery<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<ExportStream, Status>> + Send + 'a>>;
}

fn still_entitled(reads: &Reads, record: &Record, node: &str) -> bool {
    if record.revoked {
        return false;
    }
    reads
        .issuer
        .authority
        .masked_nodes()
        .is_ok_and(|masks| !masks.contains(node))
}

async fn authorize_export<T>(
    reads: &Reads,
    req: &Request<T>,
    src: Option<&ExportSource>,
    mode: Mode,
) -> Result<Arc<Access>, Status> {
    let Some(src) = src else {
        return Err(Status::invalid_argument("source is required"));
    };
    let access = match reads
        .access(req, &src.source_id, &src.scope_id, false, mode)
        .await
    {
        Ok(access) => access,
        Err(status) if status.code() == tonic::Code::Unauthenticated => return Err(status),
        Err(_) => return Err(denied()),
    };
    if access.masks.contains(&access.node) || !still_entitled(reads, &access.record, &access.node) {
        return Err(denied());
    }
    Ok(access)
}

pub(super) async fn handle_describe(
    reads: &Reads,
    req: Request<ExportSource>,
) -> Result<Response<ExportCapabilities>, Status> {
    let access = authorize_export(reads, &req, Some(req.get_ref()), Mode::Snapshot).await?;
    let mut supported = Vec::new();
    if reads.observe_export.is_some() {
        supported.push(ExportOperation::Snapshot.into());
        supported.push(ExportOperation::Page.into());
        supported.push(ExportOperation::Watch.into());
    }
    access.release(Response::new(ExportCapabilities { supported }))
}

pub(super) async fn handle_snapshot(
    reads: &Reads,
    req: Request<ExportSnapshotRequest>,
) -> Result<Response<ExportSnapshotResponse>, Status> {
    let snap_req = req.get_ref();
    let access = authorize_export(reads, &req, snap_req.source.as_ref(), Mode::Snapshot).await?;
    let Some(source) = reads.observe_export.as_ref() else {
        return Err(Status::unimplemented(
            "ObserveExport.ExportSnapshot is disabled",
        ));
    };
    let projection = snap_req.projection.unwrap_or_default();
    let resp = source
        .snapshot(
            reads,
            SnapshotQuery {
                access: &access,
                projection,
            },
        )
        .await?;
    access.release(Response::new(resp))
}

pub(super) async fn handle_page(
    reads: &Reads,
    req: Request<ExportPageRequest>,
) -> Result<Response<ExportPageResponse>, Status> {
    let page_req = req.get_ref();
    if page_req.cursor.len() > MAX_OPAQUE_TOKEN_BYTES
        || page_req.live_before.len() > MAX_OPAQUE_TOKEN_BYTES
    {
        return Err(Status::invalid_argument("opaque token exceeds 512 bytes"));
    }
    let limit = if page_req.limit == 0 {
        MAX_PAGE_ROWS
    } else if page_req.limit as usize > MAX_PAGE_ROWS {
        return Err(Status::invalid_argument("limit exceeds 50 rows"));
    } else {
        page_req.limit as usize
    };
    let order = ExportOrder::try_from(page_req.order)
        .map_err(|_| Status::invalid_argument("unknown export order"))?;
    let newest_first = !matches!(order, ExportOrder::OldestFirst);

    let access = authorize_export(reads, &req, page_req.source.as_ref(), Mode::Snapshot).await?;
    let Some(source) = reads.observe_export.as_ref() else {
        return Err(Status::unimplemented(
            "ObserveExport.ExportPage is disabled",
        ));
    };
    let projection = page_req.projection.unwrap_or_default();
    let cursor = (!page_req.cursor.is_empty()).then_some(page_req.cursor.as_slice());
    let live_before = (!page_req.live_before.is_empty()).then_some(page_req.live_before.as_slice());

    let mut resp = source
        .page(
            reads,
            PageQuery {
                access: &access,
                cursor,
                limit,
                newest_first,
                live_before,
                projection,
            },
        )
        .await?;
    // Enforce encoded byte cap on the response envelope.
    while resp.events.len() > 1 && resp.encoded_len() > MAX_PAGE_BYTES {
        resp.events.pop();
        resp.has_more = true;
    }
    access.release(Response::new(resp))
}

pub(super) async fn handle_watch(
    reads: &Reads,
    req: Request<WatchExportRequest>,
) -> Result<Response<ExportStream>, Status> {
    let watch_req = req.get_ref();
    if watch_req.after.len() > MAX_OPAQUE_TOKEN_BYTES {
        return Err(Status::invalid_argument("opaque token exceeds 512 bytes"));
    }
    let access = authorize_export(reads, &req, watch_req.source.as_ref(), Mode::Stream).await?;
    let Some(source) = reads.observe_export.as_ref() else {
        return Err(Status::unimplemented(
            "ObserveExport.WatchExport is disabled",
        ));
    };
    let projection = watch_req.projection.unwrap_or_default();
    let after = (!watch_req.after.is_empty()).then_some(watch_req.after.as_slice());

    let inner = source
        .watch(
            reads,
            WatchQuery {
                access: &access,
                after,
                projection,
            },
        )
        .await?;

    // Wrap stream with immediate open-stream revocation drop.
    let (tx, rx) = mpsc::channel::<Result<ExportFrame, Status>>(MAX_WATCH_QUEUE_ROWS);
    let reads_clone = reads.clone();
    let access_clone = access.clone();
    tokio::spawn(async move {
        use tokio_stream::StreamExt;
        let mut inner = inner;
        loop {
            let next = tokio::select! {
                biased;
                _ = access_clone.live.change() => {
                    let _ = tx.send(Err(denied())).await;
                    return;
                }
                item = inner.next() => item,
            };
            match next {
                Some(Ok(frame)) => {
                    if !still_entitled(&reads_clone, &access_clone.record, &access_clone.node) {
                        let _ = tx.send(Err(denied())).await;
                        return;
                    }
                    if tx.send(Ok(frame)).await.is_err() {
                        return;
                    }
                }
                Some(Err(err)) => {
                    let _ = tx.send(Err(err)).await;
                    return;
                }
                None => return,
            }
        }
    });

    Ok(Response::new(
        Box::pin(ReceiverStream::new(rx)) as ExportStream
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio_stream::StreamExt;

    use super::super::super::protocol::{Delivery, Node, Status as NodeStatus};
    use super::super::super::upstream::ReadHub;
    use super::super::observe_proto::{
        export_frame, observe_export_server::ObserveExport, ExportAvailability, ExportEndpoint,
        ExportEvent, ExportGapReason, ExportRow, ExportStatus,
    };
    use super::super::SessionWriter;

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

    struct StoredJournalRow {
        seq: u64,
        visible: bool,
        truncated: bool,
        kind: &'static str,
    }

    struct MeteredExportSource {
        epoch: std::sync::Mutex<String>,
        rows: std::sync::Mutex<Vec<StoredJournalRow>>,
        scan_cap: usize,
        visited_entries: AtomicUsize,
        retained_snapshot_bytes: AtomicUsize,
        scope_changed: AtomicBool,
        revoke_after_first: Option<(Arc<crate::mission_control::Issuer>, String)>,
    }

    impl MeteredExportSource {
        fn with_sparse_history(total_masked_newer: usize, scan_cap: usize) -> Self {
            let mut rows = Vec::with_capacity(total_masked_newer + 2);
            // Older visible rows (including one oversized/truncated row).
            rows.push(StoredJournalRow {
                seq: 1,
                visible: true,
                truncated: true,
                kind: "message",
            });
            rows.push(StoredJournalRow {
                seq: 2,
                visible: true,
                truncated: false,
                kind: "status",
            });
            // Newer unauthorized/masked rows ahead of visible ones.
            for i in 0..total_masked_newer {
                rows.push(StoredJournalRow {
                    seq: (i + 3) as u64,
                    visible: false,
                    truncated: false,
                    kind: "masked",
                });
            }
            Self {
                epoch: std::sync::Mutex::new("epoch-alpha".into()),
                rows: std::sync::Mutex::new(rows),
                scan_cap,
                visited_entries: AtomicUsize::new(0),
                retained_snapshot_bytes: AtomicUsize::new(0),
                scope_changed: AtomicBool::new(false),
                revoke_after_first: None,
            }
        }
    }

    impl ObserveExportSource for MeteredExportSource {
        fn snapshot<'a>(
            &'a self,
            _reads: &'a Reads,
            query: SnapshotQuery<'a>,
        ) -> Pin<Box<dyn Future<Output = Result<ExportSnapshotResponse, Status>> + Send + 'a>>
        {
            let epoch = self.epoch.lock().unwrap().clone();
            let watermark_seq = self.rows.lock().unwrap().last().map_or(0, |r| r.seq);
            let watermark_token = seal_token(
                TokenKind::Watermark,
                query.access,
                &query.projection,
                &epoch,
                true,
                watermark_seq,
            );
            let ep = ExportEndpoint {
                id: format!("11111111-1111-4111-8111-111111111111@{}", query.access.node),
                node: query.access.node.clone(),
                kind: "instance".into(),
                harness: "codex".into(),
                state: "registered".into(),
                label: query.projection.labels.then(|| "worker-1".into()),
                summary_title: None,
            };
            let resp = ExportSnapshotResponse {
                source_id: query.access.node.clone(),
                status: ExportStatus::Ok.into(),
                available: ExportAvailability::Available.into(),
                truncated: false,
                endpoints: vec![ep],
                watermark_token,
                gap: None,
            };
            self.retained_snapshot_bytes
                .store(resp.encoded_len(), Ordering::SeqCst);
            Box::pin(async move { Ok(resp) })
        }

        fn page<'a>(
            &'a self,
            _reads: &'a Reads,
            query: PageQuery<'a>,
        ) -> Pin<Box<dyn Future<Output = Result<ExportPageResponse, Status>> + Send + 'a>> {
            let epoch = self.epoch.lock().unwrap().clone();
            let rows = self.rows.lock().unwrap();
            let ceiling = match query.live_before {
                Some(tok) => match open_token(
                    tok,
                    TokenKind::Watermark,
                    query.access,
                    &query.projection,
                    &epoch,
                    query.newest_first,
                ) {
                    Some(seq) => seq,
                    None => {
                        return Box::pin(async move {
                            Ok(ExportPageResponse {
                                source_id: query.access.node.clone(),
                                status: ExportStatus::ResetRequired.into(),
                                events: Vec::new(),
                                next_cursor: Vec::new(),
                                has_more: false,
                                oversized_records: 0,
                                gap: Some(ExportGapReason::ExportGapResetRequired.into()),
                            })
                        });
                    }
                },
                None => rows.last().map_or(0, |r| r.seq),
            };
            let start_before = match query.cursor {
                Some(tok) => match open_token(
                    tok,
                    TokenKind::PageCursor,
                    query.access,
                    &query.projection,
                    &epoch,
                    query.newest_first,
                ) {
                    Some(seq) => seq,
                    None => {
                        return Box::pin(async move {
                            Ok(ExportPageResponse {
                                source_id: query.access.node.clone(),
                                status: ExportStatus::StaleCursor.into(),
                                events: Vec::new(),
                                next_cursor: Vec::new(),
                                has_more: false,
                                oversized_records: 0,
                                gap: Some(ExportGapReason::ExportGapResetRequired.into()),
                            })
                        });
                    }
                },
                None => ceiling.saturating_add(1),
            };

            let mut events = Vec::new();
            let mut examined = 0usize;
            let mut lowest_examined = start_before;
            let mut oversized = 0u32;
            for row in rows.iter().rev() {
                if row.seq >= start_before || row.seq > ceiling {
                    continue;
                }
                if examined >= self.scan_cap || events.len() >= query.limit {
                    break;
                }
                examined += 1;
                lowest_examined = row.seq;
                self.visited_entries.fetch_add(1, Ordering::SeqCst);
                if !row.visible {
                    continue;
                }
                if row.truncated {
                    oversized += 1;
                }
                events.push(ExportEvent {
                    observed_at: 1_700_000_000 + row.seq as i64,
                    kind: row.kind.into(),
                    from: None,
                    to: None,
                    message_id: Some(format!("m-{}", row.seq)),
                    outcome: None,
                    reason: None,
                    available: ExportAvailability::Available.into(),
                    truncated: row.truncated,
                });
            }

            let has_more = rows.iter().any(|r| r.seq < lowest_examined);
            let next_cursor = if has_more {
                seal_token(
                    TokenKind::PageCursor,
                    query.access,
                    &query.projection,
                    &epoch,
                    query.newest_first,
                    lowest_examined,
                )
            } else {
                Vec::new()
            };
            let status = if events.is_empty() && has_more {
                ExportStatus::PartialProgress
            } else {
                ExportStatus::Ok
            };
            let resp = ExportPageResponse {
                source_id: query.access.node.clone(),
                status: status.into(),
                events,
                next_cursor,
                has_more,
                oversized_records: oversized,
                gap: None,
            };
            Box::pin(async move { Ok(resp) })
        }

        fn watch<'a>(
            &'a self,
            _reads: &'a Reads,
            query: WatchQuery<'a>,
        ) -> Pin<Box<dyn Future<Output = Result<ExportStream, Status>> + Send + 'a>> {
            let epoch = self.epoch.lock().unwrap().clone();
            if let Some(after) = query.after {
                let valid = open_token(
                    after,
                    TokenKind::Watermark,
                    query.access,
                    &query.projection,
                    &epoch,
                    true,
                )
                .or_else(|| {
                    open_token(
                        after,
                        TokenKind::WatchResume,
                        query.access,
                        &query.projection,
                        &epoch,
                        true,
                    )
                })
                .is_some();
                if !valid {
                    let (tx, rx) = mpsc::channel(2);
                    let _ = tx.try_send(Ok(ExportFrame {
                        result: Some(export_frame::Result::Gap(
                            ExportGapReason::ExportGapResetRequired.into(),
                        )),
                    }));
                    return Box::pin(async move {
                        Ok(Box::pin(ReceiverStream::new(rx)) as ExportStream)
                    });
                }
            }

            let scope_changed = self.scope_changed.load(Ordering::SeqCst);
            let row_token = seal_token(
                TokenKind::WatchResume,
                query.access,
                &query.projection,
                &epoch,
                true,
                999,
            );
            let ready_token = seal_token(
                TokenKind::Watermark,
                query.access,
                &query.projection,
                &epoch,
                true,
                999,
            );
            let revoke = self.revoke_after_first.clone();
            Box::pin(async move {
                let (tx, rx) = mpsc::channel(4);
                tokio::spawn(async move {
                    if scope_changed {
                        let _ = tx
                            .send(Ok(ExportFrame {
                                result: Some(export_frame::Result::Gap(
                                    ExportGapReason::ExportGapScopeChanged.into(),
                                )),
                            }))
                            .await;
                        return;
                    }
                    let _ = tx
                        .send(Ok(ExportFrame {
                            result: Some(export_frame::Result::Row(ExportRow {
                                resume_token: row_token,
                                event: Some(ExportEvent {
                                    observed_at: 1_700_000_999,
                                    kind: "message".into(),
                                    from: None,
                                    to: None,
                                    message_id: Some("live-999".into()),
                                    outcome: None,
                                    reason: None,
                                    available: ExportAvailability::Available.into(),
                                    truncated: false,
                                }),
                            })),
                        }))
                        .await;
                    if let Some((issuer, record_id)) = revoke {
                        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                        let _ = issuer.authority.revoke(&record_id);
                    }
                    let _ = tx
                        .send(Ok(ExportFrame {
                            result: Some(export_frame::Result::ReadyToken(ready_token)),
                        }))
                        .await;
                });
                Ok(Box::pin(ReceiverStream::new(rx)) as ExportStream)
            })
        }
    }

    async fn setup_fixture() -> (
        tempfile::TempDir,
        Arc<crate::mission_control::Issuer>,
        Arc<ReadHub>,
        Arc<crate::observe_collector_store::Store>,
        crate::mission_control::authority::Issued,
        crate::mission_control::authority::Issued,
        crate::mission_control::authority::Issued,
    ) {
        let oidc =
            crate::enroll_oidc::signed_fixture::Fixture::new_at(crate::storage::now_epoch_secs())
                .await;
        let dir = tempfile::tempdir().unwrap();
        let (issuer, _fixture, _double) =
            crate::mission_control::tests::command_double_transport_fixture_for_nodes(
                &oidc,
                &dir,
                &["fixture.node", "masked.node", "unauth.node"],
            )
            .await;
        let (owner, native, delegated) =
            crate::mission_control::tests::transport_owner_records(&issuer, &oidc.issuer());
        let second_native = issuer
            .authority
            .issue_native(&owner.record.record_id)
            .unwrap();
        issuer.authority.allow_synthetic_for_test(&delegated.handle);
        issuer
            .authority
            .set_node_masked("masked.node", true)
            .unwrap();
        let hub = Arc::new(ReadHub::new(&Default::default()).unwrap());
        seed_node(&hub, "fixture.node");
        seed_node(&hub, "masked.node");
        seed_node(&hub, "unauth.node");
        let store = Arc::new(
            crate::observe_collector_store::Store::open(
                dir.path(),
                vec![crate::observe_collector_store::NodePolicy {
                    node: "fixture.node".into(),
                    labels: true,
                    supported: true,
                    relay: None,
                }],
                Arc::new(crate::storage::now_epoch_secs),
            )
            .unwrap(),
        );
        (dir, issuer, hub, store, native, delegated, second_native)
    }

    #[tokio::test]
    async fn observe_export_default_off_omits_capabilities_and_returns_unimplemented() {
        let (_dir, issuer, hub, store, native, _delegated, _) = setup_fixture().await;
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
        let caps = ObserveExport::describe(
            &reads,
            Request::new(ExportSource {
                source_id: "fixture.node".into(),
                scope_id: "node".into(),
            }),
        )
        .await
        .unwrap()
        .into_inner();
        assert!(caps.supported.is_empty());

        let err = ObserveExport::export_page(
            &reads,
            Request::new(ExportPageRequest {
                source: Some(ExportSource {
                    source_id: "fixture.node".into(),
                    scope_id: "node".into(),
                }),
                cursor: Vec::new(),
                limit: 10,
                order: ExportOrder::NewestFirst.into(),
                live_before: Vec::new(),
                projection: None,
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unimplemented);
    }

    #[tokio::test]
    async fn observe_export_sparse_authorized_partial_progress_and_metered_bounds() {
        let (_dir, issuer, hub, store, native, _delegated, _) = setup_fixture().await;
        let live = test_live(&issuer, &native.record).await;
        // 150 newer masked events ahead of 2 visible events, scan_cap = 50 -> 3 partial batches + visible.
        let src = Arc::new(MeteredExportSource::with_sparse_history(150, 50));
        let reads = Reads {
            issuer,
            hub,
            store,
            session: Some((native.record, live)),
            bodies: None,
            transcripts: None,
            attention: None,
            directory: None,
            observe_export: Some(src.clone()),
        };

        let snap = ObserveExport::export_snapshot(
            &reads,
            Request::new(ExportSnapshotRequest {
                source: Some(ExportSource {
                    source_id: "fixture.node".into(),
                    scope_id: "node".into(),
                }),
                projection: Some(ExportProjection {
                    labels: true,
                    include_transcript_page: false,
                    include_session_metadata: false,
                }),
            }),
        )
        .await
        .unwrap()
        .into_inner();
        assert!(src.retained_snapshot_bytes.load(Ordering::SeqCst) > 0);
        assert_eq!(snap.watermark_token.len(), 36);

        let mut cursor = Vec::new();
        let mut partial_batches = 0usize;
        let mut visible = Vec::new();
        loop {
            let page = ObserveExport::export_page(
                &reads,
                Request::new(ExportPageRequest {
                    source: Some(ExportSource {
                        source_id: "fixture.node".into(),
                        scope_id: "node".into(),
                    }),
                    cursor: cursor.clone(),
                    limit: 10,
                    order: ExportOrder::NewestFirst.into(),
                    live_before: snap.watermark_token.clone(),
                    projection: Some(ExportProjection {
                        labels: true,
                        include_transcript_page: false,
                        include_session_metadata: false,
                    }),
                }),
            )
            .await
            .unwrap()
            .into_inner();
            if page.status == i32::from(ExportStatus::PartialProgress) {
                assert!(page.events.is_empty());
                assert!(page.has_more);
                assert_ne!(page.next_cursor, cursor);
                partial_batches += 1;
                cursor = page.next_cursor;
            } else {
                assert_eq!(page.status, i32::from(ExportStatus::Ok));
                visible.extend(page.events);
                if !page.has_more {
                    break;
                }
                cursor = page.next_cursor;
            }
        }
        assert_eq!(partial_batches, 3);
        assert_eq!(visible.len(), 2);
        assert_eq!(src.visited_entries.load(Ordering::SeqCst), 152);
    }

    #[tokio::test]
    async fn observe_export_open_stream_revocation_and_scope_change() {
        let (_dir, issuer, hub, store, native, _delegated, _) = setup_fixture().await;
        let live = test_live(&issuer, &native.record).await;
        let mut src = MeteredExportSource::with_sparse_history(0, 50);
        src.revoke_after_first = Some((issuer.clone(), native.record.record_id.clone()));
        let reads = Reads {
            issuer,
            hub,
            store,
            session: Some((native.record, live)),
            bodies: None,
            transcripts: None,
            attention: None,
            directory: None,
            observe_export: Some(Arc::new(src)),
        };

        let mut stream = ObserveExport::watch_export(
            &reads,
            Request::new(WatchExportRequest {
                source: Some(ExportSource {
                    source_id: "fixture.node".into(),
                    scope_id: "node".into(),
                }),
                after: Vec::new(),
                projection: None,
            }),
        )
        .await
        .unwrap()
        .into_inner();
        let first = stream.next().await.unwrap().unwrap();
        assert!(matches!(first.result, Some(export_frame::Result::Row(_))));
        let second = stream.next().await.unwrap().unwrap_err();
        assert_eq!(second.code(), tonic::Code::PermissionDenied);
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn observe_export_token_binding_projection_and_restart_guarantees() {
        let (_dir, issuer, hub, store, native, _delegated, second_native) = setup_fixture().await;
        let live_alice = test_live(&issuer, &native.record).await;
        let live_bob = test_live(&issuer, &second_native.record).await;
        let src = Arc::new(MeteredExportSource::with_sparse_history(5, 50));

        let reads_alice = Reads {
            issuer: issuer.clone(),
            hub: hub.clone(),
            store: store.clone(),
            session: Some((native.record, live_alice)),
            bodies: None,
            transcripts: None,
            attention: None,
            directory: None,
            observe_export: Some(src.clone()),
        };
        let reads_bob = Reads {
            issuer,
            hub,
            store,
            session: Some((second_native.record, live_bob)),
            bodies: None,
            transcripts: None,
            attention: None,
            directory: None,
            observe_export: Some(src.clone()),
        };

        let proj_narrow = ExportProjection {
            labels: false,
            include_transcript_page: false,
            include_session_metadata: false,
        };
        let proj_wide = ExportProjection {
            labels: true,
            include_transcript_page: true,
            include_session_metadata: true,
        };

        // 1. Alice takes a narrow snapshot -> opaque watermark token.
        let snap = ObserveExport::export_snapshot(
            &reads_alice,
            Request::new(ExportSnapshotRequest {
                source: Some(ExportSource {
                    source_id: "fixture.node".into(),
                    scope_id: "node".into(),
                }),
                projection: Some(proj_narrow),
            }),
        )
        .await
        .unwrap()
        .into_inner();

        // 2. Cross-actor replay: Bob cannot use Alice's watermark token.
        let bob_page = ObserveExport::export_page(
            &reads_bob,
            Request::new(ExportPageRequest {
                source: Some(ExportSource {
                    source_id: "fixture.node".into(),
                    scope_id: "node".into(),
                }),
                cursor: Vec::new(),
                limit: 5,
                order: ExportOrder::NewestFirst.into(),
                live_before: snap.watermark_token.clone(),
                projection: Some(proj_narrow),
            }),
        )
        .await
        .unwrap()
        .into_inner();
        assert_eq!(bob_page.status, i32::from(ExportStatus::ResetRequired));

        // 3. Projection widening between snapshot and WatchExport stream is rejected (RESET_REQUIRED).
        let mut wide_watch = ObserveExport::watch_export(
            &reads_alice,
            Request::new(WatchExportRequest {
                source: Some(ExportSource {
                    source_id: "fixture.node".into(),
                    scope_id: "node".into(),
                }),
                after: snap.watermark_token.clone(),
                projection: Some(proj_wide),
            }),
        )
        .await
        .unwrap()
        .into_inner();
        let wide_frame = wide_watch.next().await.unwrap().unwrap();
        assert!(matches!(
            wide_frame.result,
            Some(export_frame::Result::Gap(g)) if g == i32::from(ExportGapReason::ExportGapResetRequired)
        ));

        // 4. Tampered token rejected.
        let mut tampered = snap.watermark_token.clone();
        tampered[20] ^= 0xff;
        let tampered_page = ObserveExport::export_page(
            &reads_alice,
            Request::new(ExportPageRequest {
                source: Some(ExportSource {
                    source_id: "fixture.node".into(),
                    scope_id: "node".into(),
                }),
                cursor: Vec::new(),
                limit: 5,
                order: ExportOrder::NewestFirst.into(),
                live_before: tampered,
                projection: Some(proj_narrow),
            }),
        )
        .await
        .unwrap()
        .into_inner();
        assert_eq!(tampered_page.status, i32::from(ExportStatus::ResetRequired));

        // 5. Independent source restart (new epoch) invalidates old watermark -> RESET_REQUIRED.
        *src.epoch.lock().unwrap() = "epoch-beta".into();
        let restarted_page = ObserveExport::export_page(
            &reads_alice,
            Request::new(ExportPageRequest {
                source: Some(ExportSource {
                    source_id: "fixture.node".into(),
                    scope_id: "node".into(),
                }),
                cursor: Vec::new(),
                limit: 5,
                order: ExportOrder::NewestFirst.into(),
                live_before: snap.watermark_token,
                projection: Some(proj_narrow),
            }),
        )
        .await
        .unwrap()
        .into_inner();
        assert_eq!(
            restarted_page.status,
            i32::from(ExportStatus::ResetRequired)
        );
    }

    #[cfg(feature = "mc-contracts")]
    #[tokio::test]
    async fn observe_export_independent_python_client_contract() {
        let (_dir, issuer, hub, store, native, delegated, _) = setup_fixture().await;

        async fn run_py(
            mode: &str,
            addr: std::net::SocketAddr,
            bearer: &str,
            unauth_bearer: &str,
        ) -> String {
            let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
            let mut pythonpath: Vec<_> = std::env::var_os("PYTHONPATH")
                .map(|value| std::env::split_paths(&value).collect())
                .unwrap_or_default();
            pythonpath.push(root.join("proto/client"));
            let mut cmd = tokio::process::Command::new(
                std::env::var_os("XMSG_READ_PYTHON").expect("run with the pinned Python bindings"),
            );
            cmd.arg(root.join("tests/support/observe_export_client.py"))
                .arg(mode)
                .arg(addr.to_string())
                .env("PYTHONPATH", std::env::join_paths(pythonpath).unwrap())
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true);
            let input = serde_json::json!({
                "bearer": bearer,
                "unauth_bearer": unauth_bearer,
                "node": "fixture.node",
                "masked_node": "masked.node",
                "unauth_node": "unauth.node",
            })
            .to_string();
            let mut child = cmd.spawn().unwrap();
            let mut stdin = child.stdin.take().unwrap();
            tokio::io::AsyncWriteExt::write_all(&mut stdin, input.as_bytes())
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
            run_py("default_off", off_addr, &native.handle, &delegated.handle).await,
            "DEFAULT_OFF_OK"
        );
        off_task.abort();

        // 2. Opt-in server with sparse all-filtered batches + disconnect/resume + WatchExport.
        let on_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let on_addr = on_listener.local_addr().unwrap();
        let on_task = tokio::spawn(super::super::serve_with_observe_export(
            on_listener,
            issuer.clone(),
            hub.clone(),
            store.clone(),
            Arc::new(MeteredExportSource::with_sparse_history(120, 50)),
        ));
        assert_eq!(
            run_py("on", on_addr, &native.handle, &delegated.handle).await,
            "ON_OK"
        );
        on_task.abort();

        // 3. Open-stream revocation stops release immediately.
        let rev_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rev_addr = rev_listener.local_addr().unwrap();
        let mut rev_src = MeteredExportSource::with_sparse_history(0, 50);
        rev_src.revoke_after_first = Some((issuer.clone(), native.record.record_id.clone()));
        let rev_task = tokio::spawn(super::super::serve_with_observe_export(
            rev_listener,
            issuer,
            hub,
            store,
            Arc::new(rev_src),
        ));
        assert_eq!(
            run_py("revoked", rev_addr, &native.handle, &delegated.handle).await,
            "REVOKED_OK"
        );
        rev_task.abort();
    }

    #[cfg(all(feature = "mc-contracts", target_os = "linux"))]
    #[tokio::test]
    async fn observe_export_independent_runner_contract() {
        let (dir, issuer, hub, store, native, delegated, _) = setup_fixture().await;
        let db_path = dir.path().join("independent_export.sqlite");
        let control_db = dir.path().join("control_export.sqlite");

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

        let base_input = |extra: serde_json::Value| {
            let mut v = serde_json::json!({
                "bearer": native.handle,
                "unauth_bearer": delegated.handle,
                "node": "fixture.node",
                "masked_node": "masked.node",
                "unauth_node": "unauth.node",
            });
            if let (Some(dst), Some(src)) = (v.as_object_mut(), extra.as_object()) {
                for (k, val) in src {
                    dst.insert(k.clone(), val.clone());
                }
            }
            v
        };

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
                "export-default-off",
                off_addr,
                &db_path,
                base_input(serde_json::json!({})),
                &[0],
            )
            .await,
            "DEFAULT_OFF_OK"
        );
        off_task.abort();

        // 2. Enabled: Snapshot + ExportPage PARTIAL_PROGRESS + crash-before-commit -> resume; WatchExport crash-before-commit -> resume.
        let on_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let on_addr = on_listener.local_addr().unwrap();
        let on_task = tokio::spawn(super::super::serve_with_observe_export(
            on_listener,
            issuer.clone(),
            hub.clone(),
            store.clone(),
            Arc::new(MeteredExportSource::with_sparse_history(120, 50)),
        ));
        let ctrl_page_ok = run_runner(
            "export-page",
            on_addr,
            &control_db,
            base_input(serde_json::json!({})),
            &[0],
        )
        .await;
        assert!(
            ctrl_page_ok.starts_with("EXPORT_PAGE_OK "),
            "{ctrl_page_ok}"
        );
        assert_eq!(
            run_runner(
                "export-watch",
                on_addr,
                &control_db,
                base_input(serde_json::json!({})),
                &[0],
            )
            .await,
            "EXPORT_WATCH_OK"
        );

        let page_crash = run_runner(
            "export-page",
            on_addr,
            &db_path,
            base_input(serde_json::json!({"crash_on_visible": true})),
            &[70],
        )
        .await;
        assert_eq!(page_crash, "RECEIVED_BEFORE_COMMIT_EXPORT_PAGE");
        let page_ok = run_runner(
            "export-page",
            on_addr,
            &db_path,
            base_input(serde_json::json!({})),
            &[0],
        )
        .await;
        assert!(page_ok.starts_with("EXPORT_PAGE_OK "), "{page_ok}");

        let watch_crash = run_runner(
            "export-watch",
            on_addr,
            &db_path,
            base_input(serde_json::json!({"crash_before_commit": true})),
            &[70],
        )
        .await;
        assert_eq!(watch_crash, "RECEIVED_BEFORE_COMMIT_EXPORT_WATCH");
        assert_eq!(
            run_runner(
                "export-watch",
                on_addr,
                &db_path,
                base_input(serde_json::json!({})),
                &[0],
            )
            .await,
            "EXPORT_WATCH_OK"
        );
        assert_eq!(
            run_runner(
                "export-verify",
                on_addr,
                &db_path,
                base_input(serde_json::json!({"control_db": control_db.to_string_lossy()})),
                &[0],
            )
            .await,
            "EXACT"
        );
        on_task.abort();

        // 3. Open-stream revocation stops release.
        let rev_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rev_addr = rev_listener.local_addr().unwrap();
        let mut rev_src = MeteredExportSource::with_sparse_history(0, 50);
        rev_src.revoke_after_first = Some((issuer.clone(), native.record.record_id.clone()));
        let rev_task = tokio::spawn(super::super::serve_with_observe_export(
            rev_listener,
            issuer,
            hub,
            store,
            Arc::new(rev_src),
        ));
        assert_eq!(
            run_runner(
                "export-revoked",
                rev_addr,
                &db_path,
                base_input(serde_json::json!({})),
                &[0],
            )
            .await,
            "REVOKED_OK"
        );
        rev_task.abort();
    }
}
