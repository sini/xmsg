use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use prost::Message;
use tokio::sync::mpsc;
use tokio_stream::{wrappers::ReceiverStream, Stream};
use tonic::{Request, Response, Status};

use super::super::{
    authority::{Record, Scope},
    harness_transcript as mc_transcript,
    request::Code,
};
use super::{
    denied,
    history::{
        transcript_frame, TranscriptCheckpoint, TranscriptEvent, TranscriptEventKind,
        TranscriptFrame, TranscriptGapReason, TranscriptOrder, TranscriptPageRequest,
        TranscriptPageResponse, TranscriptRole, TranscriptRow, TranscriptStatus, TranscriptText,
        WatchTranscriptRequest,
    },
    Access, Mode, Reads,
};
use crate::observe::harness_live::{Checkpoint as LiveCheckpoint, DisplayEvent, Selection};
use crate::transcript::{Event as TranscriptRecord, EventKind, Role};
use crate::transcript_contract::{MAX_PAGE_BYTES, MAX_PAGE_ROWS, MAX_WATCH_QUEUE_ROWS};

const MAX_CURSOR_BYTES: usize = 512;

pub(crate) type TranscriptStream =
    Pin<Box<dyn Stream<Item = Result<TranscriptFrame, Status>> + Send>>;

#[allow(dead_code)]
pub(super) struct TranscriptPageQuery<'a> {
    pub(super) access: &'a Access,
    pub(super) session: &'a str,
    pub(super) cursor: Option<String>,
    pub(super) limit: usize,
    pub(super) newest_first: bool,
    pub(super) live_before: Option<LiveCheckpoint>,
}

#[allow(dead_code)]
pub(super) struct TranscriptWatchQuery<'a> {
    pub(super) access: &'a Access,
    pub(super) session: &'a str,
    pub(super) after: Option<LiveCheckpoint>,
    pub(super) timestamps: bool,
}

pub(super) trait TranscriptSource: Send + Sync {
    fn page<'a>(
        &'a self,
        reads: &'a Reads,
        query: TranscriptPageQuery<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<TranscriptPageResponse, Status>> + Send + 'a>>;

    fn watch<'a>(
        &'a self,
        reads: &'a Reads,
        query: TranscriptWatchQuery<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<TranscriptStream, Status>> + Send + 'a>>;
}

#[allow(dead_code)]
fn lease_deadline_ms(record: &Record) -> i64 {
    record
        .absolute_expires_at
        .min(record.idle_expires_at)
        .saturating_mul(1000)
}

/// Production adapter backed by the existing `harness_transcript` / `observe::harness_live`
/// reader path (`capture` + `open_live`).
#[allow(dead_code)]
pub(crate) struct HarnessTranscriptSource;

impl TranscriptSource for HarnessTranscriptSource {
    fn page<'a>(
        &'a self,
        reads: &'a Reads,
        query: TranscriptPageQuery<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<TranscriptPageResponse, Status>> + Send + 'a>> {
        Box::pin(async move {
            let result = mc_transcript::capture(
                &reads.issuer,
                &reads.hub,
                &query.access.record,
                lease_deadline_ms(&query.access.record),
                query.access.node.clone(),
                query.session.to_owned(),
                query.cursor,
                query.newest_first,
                query.live_before,
            )
            .await;

            if !still_entitled(reads, query.access) {
                return Err(denied());
            }

            match result {
                Ok(captured) => Ok(build_page_response(
                    &query.access.node,
                    captured.page,
                    query.limit,
                )),
                Err(Code::Unsupported) => Ok(status_response(
                    &query.access.node,
                    TranscriptStatus::Unsupported,
                    None,
                )),
                Err(Code::StaleCursor) => Ok(status_response(
                    &query.access.node,
                    TranscriptStatus::StaleCursor,
                    Some(TranscriptGapReason::TranscriptGapResetRequired),
                )),
                Err(Code::RateLimited) => Ok(status_response(
                    &query.access.node,
                    TranscriptStatus::RateLimited,
                    None,
                )),
                Err(Code::Forbidden | Code::NotFoundOrDenied) => Err(denied()),
                Err(_) => Ok(status_response(
                    &query.access.node,
                    TranscriptStatus::Unavailable,
                    None,
                )),
            }
        })
    }

    fn watch<'a>(
        &'a self,
        reads: &'a Reads,
        query: TranscriptWatchQuery<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<TranscriptStream, Status>> + Send + 'a>> {
        Box::pin(async move {
            let selection = Selection {
                session: query.session.to_owned(),
                timestamps: query.timestamps,
                checkpoint: query.after,
            };
            let opened = mc_transcript::open_live(
                &reads.issuer,
                &reads.hub,
                &query.access.record,
                query.access.node.clone(),
                selection,
            )
            .await;

            let (binding, mut conn) = match opened {
                Ok(ok) => ok,
                Err(Code::Unsupported) => {
                    return Err(Status::unimplemented(
                        "peer does not support live transcript watch",
                    ));
                }
                Err(Code::Forbidden | Code::NotFoundOrDenied) => return Err(denied()),
                Err(Code::RateLimited) => return Err(Status::resource_exhausted("rate limited")),
                Err(_) => return Err(Status::unavailable("transcript source unavailable")),
            };

            let (tx, rx) = mpsc::channel::<Result<TranscriptFrame, Status>>(MAX_WATCH_QUEUE_ROWS);
            let reads = reads.clone();
            let access = AccessSnapshot::from(query.access);
            tokio::spawn(async move {
                let _binding = binding;
                while still_entitled_snapshot(&reads, &access) {
                    let next_frame = tokio::select! {
                        biased;
                        _ = access.live.change() => {
                            let _ = tx.send(Err(denied())).await;
                            return;
                        }
                        res = conn.next() => res,
                    };
                    match next_frame {
                        Ok(Some(frame)) => {
                            if !still_entitled_snapshot(&reads, &access) {
                                let _ = tx.send(Err(denied())).await;
                                return;
                            }
                            let proto_frames = live_frame_to_proto(frame);
                            for proto_frame in proto_frames {
                                if !still_entitled_snapshot(&reads, &access) {
                                    let _ = tx.send(Err(denied())).await;
                                    return;
                                }
                                if tx.send(Ok(proto_frame)).await.is_err() {
                                    return;
                                }
                            }
                        }
                        Ok(None) => return,
                        Err(crate::observe_collector_net::Error::StaleCursor) => {
                            let _ = tx
                                .send(Ok(TranscriptFrame {
                                    result: Some(transcript_frame::Result::Gap(
                                        TranscriptGapReason::TranscriptGapResetRequired.into(),
                                    )),
                                }))
                                .await;
                            return;
                        }
                        Err(crate::observe_collector_net::Error::LiveReplacement) => {
                            let _ = tx
                                .send(Ok(TranscriptFrame {
                                    result: Some(transcript_frame::Result::Gap(
                                        TranscriptGapReason::TranscriptGapEpochChanged.into(),
                                    )),
                                }))
                                .await;
                            return;
                        }
                        Err(crate::observe_collector_net::Error::Denied) => {
                            let _ = tx.send(Err(denied())).await;
                            return;
                        }
                        Err(_) => {
                            let _ = tx
                                .send(Err(Status::unavailable("transcript stream interrupted")))
                                .await;
                            return;
                        }
                    }
                }
                let _ = tx.send(Err(denied())).await;
            });

            Ok(Box::pin(ReceiverStream::new(rx)) as TranscriptStream)
        })
    }
}

#[allow(dead_code)]
#[derive(Clone)]
struct AccessSnapshot {
    record: Record,
    node: String,
    live: Arc<super::super::authority::Live>,
}

impl AccessSnapshot {
    #[allow(dead_code)]
    fn from(access: &Access) -> Self {
        Self {
            record: access.record.clone(),
            node: access.node.clone(),
            live: access.live.clone(),
        }
    }
}

fn still_entitled(reads: &Reads, access: &Access) -> bool {
    still_entitled_parts(reads, &access.record, &access.node, &access.live)
}

#[allow(dead_code)]
fn still_entitled_snapshot(reads: &Reads, access: &AccessSnapshot) -> bool {
    still_entitled_parts(reads, &access.record, &access.node, &access.live)
}

fn still_entitled_parts(
    reads: &Reads,
    record: &Record,
    node: &str,
    live: &super::super::authority::Live,
) -> bool {
    if !live.is_current() || !mc_transcript::entitled(record, node) {
        return false;
    }
    reads
        .issuer
        .authority
        .masked_nodes()
        .is_ok_and(|masks| !masks.contains(node))
}

#[allow(dead_code)]
fn status_response(
    source_id: &str,
    status: TranscriptStatus,
    gap: Option<TranscriptGapReason>,
) -> TranscriptPageResponse {
    TranscriptPageResponse {
        source_id: source_id.to_owned(),
        status: status.into(),
        events: Vec::new(),
        next_cursor: Vec::new(),
        has_more: false,
        earlier_window_omitted: false,
        incomplete_tail: false,
        ignored_records: 0,
        oversized_records: 0,
        malformed_records: 0,
        gap: gap.map(Into::into),
    }
}

#[allow(dead_code)]
fn build_page_response(
    source_id: &str,
    page: crate::transcript::Page,
    limit: usize,
) -> TranscriptPageResponse {
    let row_cap = limit.clamp(1, MAX_PAGE_ROWS);
    let mut events = Vec::with_capacity(page.events.len().min(row_cap));
    let mut byte_budget = 0usize;
    let mut truncated_by_budget = false;

    for ev in page.events {
        if events.len() >= row_cap {
            truncated_by_budget = true;
            break;
        }
        let proto_ev = record_to_proto(ev);
        let ev_len = proto_ev.encoded_len();
        if !events.is_empty() && byte_budget + ev_len > MAX_PAGE_BYTES {
            truncated_by_budget = true;
            break;
        }
        byte_budget += ev_len;
        events.push(proto_ev);
    }

    let next_cursor = page.next_cursor.map(String::into_bytes).unwrap_or_default();
    let has_more = !next_cursor.is_empty() || truncated_by_budget;

    TranscriptPageResponse {
        source_id: source_id.to_owned(),
        status: TranscriptStatus::Ok.into(),
        events,
        next_cursor,
        has_more,
        earlier_window_omitted: page.earlier_window_omitted,
        incomplete_tail: page.incomplete_tail,
        ignored_records: page.ignored_records as u32,
        oversized_records: page.oversized_records as u32,
        malformed_records: page.malformed_records as u32,
        gap: None,
    }
}

#[allow(dead_code)]
fn role_to_proto(role: Role) -> i32 {
    match role {
        Role::User => TranscriptRole::User.into(),
        Role::Assistant => TranscriptRole::Assistant.into(),
    }
}

impl TryFrom<crate::client::session_controls::ContextCompacted> for TranscriptEvent {
    type Error = Status;
    fn try_from(marker: crate::client::session_controls::ContextCompacted) -> Result<Self, Status> {
        use super::history::{
            context_compacted::{Cause, ExecutorSource},
            ContextCompacted,
        };
        use crate::client::session_controls::CompactionCause;
        let e = marker.execution;
        if e.node.is_empty()
            || e.session_id.is_empty()
            || e.generation == 0
            || e.turn_id.is_some()
            || marker.before == 0
            || marker.before.checked_add(1) != Some(marker.after)
            || marker.at_ms <= 0
            || marker.position <= 0
        {
            return Err(Status::data_loss("invalid executor boundary"));
        }
        Ok(Self {
            kind: TranscriptEventKind::Message.into(),
            role: TranscriptRole::Assistant.into(),
            content: Some(TranscriptText {
                text: format!("context compacted (epoch {})", marker.after),
                truncated: false,
            }),
            context_compacted: Some(ContextCompacted {
                executor: Some(ExecutorSource {
                    node: e.node,
                    session_id: e.session_id,
                    generation: e.generation,
                }),
                marker_id: marker.marker_id.to_vec(),
                previous_context_epoch: marker.before,
                context_epoch: marker.after,
                source_position: marker.position,
                observed_unix_ms: marker.at_ms as u64,
                cause: match marker.cause {
                    CompactionCause::Manual => Cause::Manual,
                    CompactionCause::Automatic => Cause::Automatic,
                }
                .into(),
            }),
            ..Default::default()
        })
    }
}

#[allow(dead_code)]
fn record_to_proto(event: TranscriptRecord) -> TranscriptEvent {
    let timestamp = event.timestamp;
    match event.kind {
        EventKind::TurnStarted => TranscriptEvent {
            context_compacted: None,
            timestamp,
            kind: TranscriptEventKind::TurnStarted.into(),
            role: TranscriptRole::Unspecified.into(),
            content: None,
            tool_name: String::new(),
            turn_id: String::new(),
            turn_error: false,
            transport_id: None,
        },
        EventKind::TurnCompleted { error, turn_id } => TranscriptEvent {
            context_compacted: None,
            timestamp,
            kind: TranscriptEventKind::TurnCompleted.into(),
            role: TranscriptRole::Unspecified.into(),
            content: None,
            tool_name: String::new(),
            turn_id: turn_id.unwrap_or_default(),
            turn_error: error,
            transport_id: None,
        },
        EventKind::TurnAborted => TranscriptEvent {
            context_compacted: None,
            timestamp,
            kind: TranscriptEventKind::TurnAborted.into(),
            role: TranscriptRole::Unspecified.into(),
            content: None,
            tool_name: String::new(),
            turn_id: String::new(),
            turn_error: false,
            transport_id: None,
        },
        EventKind::Message {
            role,
            content,
            transport_id,
        } => TranscriptEvent {
            context_compacted: None,
            timestamp,
            kind: TranscriptEventKind::Message.into(),
            role: role_to_proto(role),
            content: Some(TranscriptText {
                text: content.text,
                truncated: content.truncated,
            }),
            tool_name: String::new(),
            turn_id: String::new(),
            turn_error: false,
            transport_id,
        },
        EventKind::ToolCall { name, arguments } => TranscriptEvent {
            context_compacted: None,
            timestamp,
            kind: TranscriptEventKind::ToolCall.into(),
            role: TranscriptRole::Unspecified.into(),
            content: Some(TranscriptText {
                text: arguments.text,
                truncated: arguments.truncated,
            }),
            tool_name: name,
            turn_id: String::new(),
            turn_error: false,
            transport_id: None,
        },
        EventKind::ToolResult { output } => TranscriptEvent {
            context_compacted: None,
            timestamp,
            kind: TranscriptEventKind::ToolResult.into(),
            role: TranscriptRole::Unspecified.into(),
            content: Some(TranscriptText {
                text: output.text,
                truncated: output.truncated,
            }),
            tool_name: String::new(),
            turn_id: String::new(),
            turn_error: false,
            transport_id: None,
        },
    }
}

#[allow(dead_code)]
fn display_to_proto(event: DisplayEvent, timestamp: Option<String>) -> TranscriptEvent {
    match event {
        DisplayEvent::Message {
            role,
            content,
            transport_id,
        } => TranscriptEvent {
            context_compacted: None,
            timestamp,
            kind: TranscriptEventKind::Message.into(),
            role: role_to_proto(role),
            content: Some(TranscriptText {
                text: content.text,
                truncated: content.truncated,
            }),
            tool_name: String::new(),
            turn_id: String::new(),
            turn_error: false,
            transport_id,
        },
        DisplayEvent::TurnStarted => TranscriptEvent {
            context_compacted: None,
            timestamp,
            kind: TranscriptEventKind::TurnStarted.into(),
            role: TranscriptRole::Unspecified.into(),
            content: None,
            tool_name: String::new(),
            turn_id: String::new(),
            turn_error: false,
            transport_id: None,
        },
        DisplayEvent::TurnCompleted { error } => TranscriptEvent {
            context_compacted: None,
            timestamp,
            kind: TranscriptEventKind::TurnCompleted.into(),
            role: TranscriptRole::Unspecified.into(),
            content: None,
            tool_name: String::new(),
            turn_id: String::new(),
            turn_error: error,
            transport_id: None,
        },
        DisplayEvent::TurnAborted => TranscriptEvent {
            context_compacted: None,
            timestamp,
            kind: TranscriptEventKind::TurnAborted.into(),
            role: TranscriptRole::Unspecified.into(),
            content: None,
            tool_name: String::new(),
            turn_id: String::new(),
            turn_error: false,
            transport_id: None,
        },
    }
}

#[allow(dead_code)]
fn live_frame_to_proto(frame: crate::observe::harness_live::Frame) -> Vec<TranscriptFrame> {
    let incarnation = frame.page.incarnation;
    let watermark = frame.page.watermark;
    let mut out = Vec::with_capacity(frame.page.rows.len() + 1);
    for row in frame.page.rows {
        let offset = row.offset;
        let ts = row.timestamp;
        out.push(TranscriptFrame {
            result: Some(transcript_frame::Result::Row(TranscriptRow {
                checkpoint: Some(TranscriptCheckpoint {
                    incarnation: incarnation.clone(),
                    offset,
                }),
                timestamp: ts.clone(),
                event: Some(display_to_proto(row.display, ts)),
            })),
        });
    }
    if frame.snapshot {
        out.push(TranscriptFrame {
            result: Some(transcript_frame::Result::Ready(TranscriptCheckpoint {
                incarnation,
                offset: watermark,
            })),
        });
    }
    out
}

fn parse_checkpoint(cp: &TranscriptCheckpoint) -> Result<LiveCheckpoint, Status> {
    if ulid::Ulid::from_string(&cp.incarnation).is_err() {
        return Err(Status::invalid_argument(
            "checkpoint incarnation must be a valid ULID",
        ));
    }
    let offset = i64::try_from(cp.offset)
        .map_err(|_| Status::invalid_argument("checkpoint offset out of range"))?;
    Ok(LiveCheckpoint {
        incarnation: cp.incarnation.clone(),
        offset,
    })
}

pub(super) async fn handle_transcript_page(
    reads: &Reads,
    req: Request<TranscriptPageRequest>,
) -> Result<Response<TranscriptPageResponse>, Status> {
    let Some(source) = reads.transcripts.as_ref() else {
        return Err(Status::unimplemented("History.TranscriptPage is disabled"));
    };
    let page_req = req.get_ref();
    let Some(src) = page_req.source.as_ref() else {
        return Err(Status::invalid_argument("source is required"));
    };
    if page_req.cursor.len() > MAX_CURSOR_BYTES {
        return Err(Status::invalid_argument("cursor exceeds 512 bytes"));
    }
    let cursor = if page_req.cursor.is_empty() {
        None
    } else {
        Some(
            String::from_utf8(page_req.cursor.clone())
                .map_err(|_| Status::invalid_argument("cursor must be valid UTF-8"))?,
        )
    };
    let limit = if page_req.limit == 0 {
        MAX_PAGE_ROWS
    } else if page_req.limit as usize > MAX_PAGE_ROWS {
        return Err(Status::invalid_argument("limit exceeds 50 rows"));
    } else {
        page_req.limit as usize
    };
    let order = TranscriptOrder::try_from(page_req.order)
        .map_err(|_| Status::invalid_argument("unknown transcript order"))?;
    let newest_first = !matches!(order, TranscriptOrder::OldestFirst);
    let live_before = page_req
        .live_before
        .as_ref()
        .map(parse_checkpoint)
        .transpose()?;

    // Entitlement & source pinning before capability/source details.
    let access = match reads
        .access(&req, &src.source_id, &src.scope_id, false, Mode::Transcript)
        .await
    {
        Ok(access) => access,
        Err(status) if status.code() == tonic::Code::Unauthenticated => return Err(status),
        Err(_) => return Err(denied()),
    };
    let Scope::Session { endpoint, .. } = &access.scope else {
        return Err(denied());
    };
    let session = endpoint
        .strip_suffix(&format!("@{}", access.node))
        .unwrap_or(endpoint);
    if access.masks.contains(&access.node)
        || !mc_transcript::entitled(&access.record, &access.node)
        || !still_entitled(reads, &access)
    {
        return Err(denied());
    }

    let response = source
        .page(
            reads,
            TranscriptPageQuery {
                access: &access,
                session,
                cursor,
                limit,
                newest_first,
                live_before,
            },
        )
        .await?;

    Ok(Response::new(response))
}

pub(super) async fn handle_watch_transcript(
    reads: &Reads,
    req: Request<WatchTranscriptRequest>,
) -> Result<Response<TranscriptStream>, Status> {
    let Some(source) = reads.transcripts.as_ref() else {
        return Err(Status::unimplemented("History.WatchTranscript is disabled"));
    };
    let watch_req = req.get_ref();
    let Some(src) = watch_req.source.as_ref() else {
        return Err(Status::invalid_argument("source is required"));
    };
    let after = watch_req.after.as_ref().map(parse_checkpoint).transpose()?;

    // Entitlement & source pinning before capability/source details.
    let access = match reads
        .access(&req, &src.source_id, &src.scope_id, false, Mode::Stream)
        .await
    {
        Ok(access) => access,
        Err(status) if status.code() == tonic::Code::Unauthenticated => return Err(status),
        Err(_) => return Err(denied()),
    };
    let Scope::Session { endpoint, .. } = &access.scope else {
        return Err(denied());
    };
    let session = endpoint
        .strip_suffix(&format!("@{}", access.node))
        .unwrap_or(endpoint);
    if access.masks.contains(&access.node)
        || !mc_transcript::entitled(&access.record, &access.node)
        || !still_entitled(reads, &access)
    {
        return Err(denied());
    }

    let stream = source
        .watch(
            reads,
            TranscriptWatchQuery {
                access: &access,
                session,
                after,
                timestamps: watch_req.timestamps,
            },
        )
        .await?;

    Ok(Response::new(stream))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio_stream::StreamExt;

    use super::super::super::authority::Issued;
    use super::super::super::protocol::{Delivery, Node, Status as NodeStatus};
    use super::super::super::upstream::ReadHub;
    #[cfg(feature = "mc-contracts")]
    use super::super::edge::Edge;
    use super::super::history::history_server::History;
    use super::super::SessionWriter;
    use crate::transcript::{Event as TranscriptRecord, EventKind, Page, Role, TextField};

    const SESSION_ID: &str = "11111111-1111-4111-8111-111111111111";
    const INCARNATION: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";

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

    struct StubTranscriptSource {
        calls: AtomicUsize,
        unsupported: AtomicBool,
        rows: usize,
        revoke_after_first: Option<Arc<crate::mission_control::Issuer>>,
        revoke_handle: Option<String>,
    }

    impl StubTranscriptSource {
        fn ok(rows: usize) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                unsupported: AtomicBool::new(false),
                rows,
                revoke_after_first: None,
                revoke_handle: None,
            }
        }
    }

    impl TranscriptSource for StubTranscriptSource {
        fn page<'a>(
            &'a self,
            _reads: &'a Reads,
            query: TranscriptPageQuery<'a>,
        ) -> Pin<Box<dyn Future<Output = Result<TranscriptPageResponse, Status>> + Send + 'a>>
        {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let unsupported = self.unsupported.load(Ordering::SeqCst);
            let count = self.rows;
            let node = query.access.node.clone();
            let limit = query.limit;
            let newest_first = query.newest_first;
            Box::pin(async move {
                if unsupported {
                    return Ok(status_response(&node, TranscriptStatus::Unsupported, None));
                }
                let mut events = Vec::with_capacity(count);
                for i in 0..count {
                    events.push(TranscriptRecord {
                        timestamp: Some(format!("2026-12-21T00:00:{i:02}Z")),
                        kind: EventKind::Message {
                            role: if i % 2 == 0 {
                                Role::User
                            } else {
                                Role::Assistant
                            },
                            content: TextField::new(&format!("msg-{i}")),
                            transport_id: None,
                        },
                    });
                }
                if newest_first {
                    events.reverse();
                }
                let page = Page {
                    events,
                    ignored_records: 0,
                    oversized_records: 0,
                    malformed_records: 0,
                    earlier_window_omitted: false,
                    incomplete_tail: false,
                    newest_first,
                    next_cursor: Some("page-2".into()),
                };
                Ok(build_page_response(&node, page, limit))
            })
        }

        fn watch<'a>(
            &'a self,
            reads: &'a Reads,
            query: TranscriptWatchQuery<'a>,
        ) -> Pin<Box<dyn Future<Output = Result<TranscriptStream, Status>> + Send + 'a>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let unsupported = self.unsupported.load(Ordering::SeqCst);
            let reads = reads.clone();
            let access = AccessSnapshot::from(query.access);
            let revoke_issuer = self.revoke_after_first.clone();
            let revoke_handle = self.revoke_handle.clone();
            Box::pin(async move {
                if unsupported {
                    return Err(Status::unimplemented("unsupported"));
                }
                let (tx, rx) = mpsc::channel::<Result<TranscriptFrame, Status>>(8);
                tokio::spawn(async move {
                    let frames = vec![
                        TranscriptFrame {
                            result: Some(transcript_frame::Result::Row(TranscriptRow {
                                checkpoint: Some(TranscriptCheckpoint {
                                    incarnation: INCARNATION.into(),
                                    offset: 200,
                                }),
                                timestamp: Some("2026-12-21T00:00:01Z".into()),
                                event: Some(TranscriptEvent {
                                    context_compacted: None,
                                    timestamp: Some("2026-12-21T00:00:01Z".into()),
                                    kind: TranscriptEventKind::Message.into(),
                                    role: TranscriptRole::Assistant.into(),
                                    content: Some(TranscriptText {
                                        text: "live-row-1".into(),
                                        truncated: false,
                                    }),
                                    tool_name: String::new(),
                                    turn_id: String::new(),
                                    turn_error: false,
                                    transport_id: None,
                                }),
                            })),
                        },
                        TranscriptFrame {
                            result: Some(transcript_frame::Result::Ready(TranscriptCheckpoint {
                                incarnation: INCARNATION.into(),
                                offset: 200,
                            })),
                        },
                    ];
                    for (idx, frame) in frames.into_iter().enumerate() {
                        if !still_entitled_snapshot(&reads, &access) {
                            let _ = tx.send(Err(denied())).await;
                            return;
                        }
                        if tx.send(Ok(frame)).await.is_err() {
                            return;
                        }
                        if idx == 0 {
                            if let (Some(issuer), Some(record_id)) =
                                (revoke_issuer.as_ref(), revoke_handle.as_ref())
                            {
                                let _ = issuer.authority.revoke(record_id);
                            }
                        }
                    }
                });
                Ok(Box::pin(ReceiverStream::new(rx)) as TranscriptStream)
            })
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
                &["fixture.node", "masked.node", "unauth.node"],
            )
            .await;
        let (_owner, native, delegated) =
            crate::mission_control::tests::transport_owner_records(&issuer, &oidc.issuer());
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
        (dir, issuer, hub, store, native, delegated)
    }

    #[tokio::test]
    async fn history_transcripts_default_off_returns_unimplemented_and_omits_capability() {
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
        let caps = reads
            .describe(Request::new(super::super::history::Source {
                source_id: "fixture.node".into(),
                scope_id: "node".into(),
            }))
            .await
            .unwrap()
            .into_inner();
        assert!(!caps
            .supported
            .contains(&i32::from(super::super::history::Operation::TranscriptPage)));
        assert!(!caps.supported.contains(&i32::from(
            super::super::history::Operation::WatchTranscript
        )));

        let err = reads
            .transcript_page(Request::new(TranscriptPageRequest {
                source: Some(super::super::history::Source {
                    source_id: "fixture.node".into(),
                    scope_id: format!("session/{SESSION_ID}@fixture.node"),
                }),
                cursor: Vec::new(),
                limit: 10,
                order: TranscriptOrder::NewestFirst.into(),
                live_before: None,
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unimplemented);

        let watch_err = match reads
            .watch_transcript(Request::new(WatchTranscriptRequest {
                source: Some(super::super::history::Source {
                    source_id: "fixture.node".into(),
                    scope_id: format!("session/{SESSION_ID}@fixture.node"),
                }),
                after: None,
                timestamps: false,
            }))
            .await
        {
            Ok(_) => panic!("expected Unimplemented"),
            Err(err) => err,
        };
        assert_eq!(watch_err.code(), tonic::Code::Unimplemented);
    }

    #[tokio::test]
    async fn history_transcripts_refuses_unauthorized_before_unsupported_or_source_details() {
        let (_dir, issuer, hub, store, _native, delegated) = setup_fixture().await;
        let live = test_live(&issuer, &delegated.record).await;
        let stub = Arc::new(StubTranscriptSource::ok(2));
        stub.unsupported.store(true, Ordering::SeqCst);
        let reads = Reads {
            issuer,
            hub,
            store,
            session: Some((delegated.record, live)),
            bodies: None,
            transcripts: Some(stub.clone()),
            attention: None,
            directory: None,
            observe_export: None,
        };

        let err = reads
            .transcript_page(Request::new(TranscriptPageRequest {
                source: Some(super::super::history::Source {
                    source_id: "unauth.node".into(),
                    scope_id: format!("session/{SESSION_ID}@unauth.node"),
                }),
                cursor: Vec::new(),
                limit: 5,
                order: TranscriptOrder::NewestFirst.into(),
                live_before: None,
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
        assert_eq!(
            stub.calls.load(Ordering::SeqCst),
            0,
            "backend must not be called before authorization succeeds"
        );
    }

    #[tokio::test]
    async fn history_transcripts_open_stream_revocation_stops_release_and_drops_buffered_rows() {
        let (_dir, issuer, hub, store, native, _delegated) = setup_fixture().await;
        let live = test_live(&issuer, &native.record).await;
        let stub = Arc::new(StubTranscriptSource {
            calls: AtomicUsize::new(0),
            unsupported: AtomicBool::new(false),
            rows: 2,
            revoke_after_first: Some(issuer.clone()),
            revoke_handle: Some(native.record.record_id.clone()),
        });
        let reads = Reads {
            issuer,
            hub,
            store,
            session: Some((native.record, live)),
            bodies: None,
            transcripts: Some(stub),
            attention: None,
            directory: None,
            observe_export: None,
        };
        let mut stream = reads
            .watch_transcript(Request::new(WatchTranscriptRequest {
                source: Some(super::super::history::Source {
                    source_id: "fixture.node".into(),
                    scope_id: format!("session/{SESSION_ID}@fixture.node"),
                }),
                after: None,
                timestamps: true,
            }))
            .await
            .unwrap()
            .into_inner();

        let first = stream.next().await.unwrap().unwrap();
        assert!(matches!(
            first.result,
            Some(transcript_frame::Result::Row(_))
        ));
        let second = stream.next().await.unwrap().unwrap_err();
        assert_eq!(second.code(), tonic::Code::PermissionDenied);
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn history_transcripts_page_caps_order_and_edge_parity() {
        use crate::client::session_controls::{CompactionCause, ContextCompacted, ExecutionRef};
        let marker = ContextCompacted {
            execution: ExecutionRef {
                node: "fixture.node".into(),
                session_id: SESSION_ID.into(),
                generation: 7,
                turn_id: None,
            },
            before: 1,
            after: 2,
            position: 3,
            at_ms: 1000,
            cause: CompactionCause::Manual,
            marker_id: [4; 16],
        };
        let event = TranscriptEvent::try_from(marker.clone()).unwrap();
        assert_eq!(event.kind(), TranscriptEventKind::Message);
        assert_eq!(event.content.unwrap().text, "context compacted (epoch 2)");
        let typed = event.context_compacted.unwrap();
        assert_eq!(typed.executor.unwrap().generation, 7);
        assert_eq!(typed.marker_id, marker.marker_id);
        assert!(TranscriptEvent::try_from(ContextCompacted { after: 4, ..marker }).is_err());
        let (_dir, issuer, hub, store, native, _delegated) = setup_fixture().await;
        let live = test_live(&issuer, &native.record).await;
        let stub = Arc::new(StubTranscriptSource::ok(5));
        let reads = Reads {
            issuer,
            hub,
            store,
            session: Some((native.record, live)),
            bodies: None,
            transcripts: Some(stub),
            attention: None,
            directory: None,
            observe_export: None,
        };
        let req = TranscriptPageRequest {
            source: Some(super::super::history::Source {
                source_id: "fixture.node".into(),
                scope_id: format!("session/{SESSION_ID}@fixture.node"),
            }),
            cursor: Vec::new(),
            limit: 2,
            order: TranscriptOrder::NewestFirst.into(),
            live_before: Some(TranscriptCheckpoint {
                incarnation: INCARNATION.into(),
                offset: 200,
            }),
        };
        let grpc_resp = reads
            .transcript_page(Request::new(req.clone()))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(grpc_resp.events.len(), 2);
        assert!(grpc_resp.has_more);
        assert_eq!(grpc_resp.events[0].content.as_ref().unwrap().text, "msg-4");

        #[cfg(feature = "mc-contracts")]
        {
            let edge = Edge::from_reads(reads);
            let edge_resp = edge.transcript_page(req).await.unwrap();
            assert_eq!(edge_resp, grpc_resp);
        }
    }

    #[cfg(feature = "mc-contracts")]
    #[tokio::test]
    async fn history_transcripts_independent_python_client_contract() {
        let (_dir, issuer, hub, store, native, delegated) = setup_fixture().await;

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
            cmd.arg(root.join("tests/support/history_transcripts_client.py"))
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
                "session": SESSION_ID,
                "incarnation": INCARNATION,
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

        // 2. Opt-in server with transcripts enabled: Describe, TranscriptPage, WatchTranscript, authz.
        let on_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let on_addr = on_listener.local_addr().unwrap();
        let on_task = tokio::spawn(super::super::serve_with_transcripts(
            on_listener,
            issuer.clone(),
            hub.clone(),
            store.clone(),
            Arc::new(StubTranscriptSource::ok(3)),
        ));
        assert_eq!(
            run_py("on", on_addr, &native.handle, &delegated.handle).await,
            "ON_OK"
        );
        on_task.abort();

        // 3. Open-stream revocation stops release immediately.
        let rev_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rev_addr = rev_listener.local_addr().unwrap();
        let rev_task = tokio::spawn(super::super::serve_with_transcripts(
            rev_listener,
            issuer.clone(),
            hub,
            store,
            Arc::new(StubTranscriptSource {
                calls: AtomicUsize::new(0),
                unsupported: AtomicBool::new(false),
                rows: 2,
                revoke_after_first: Some(issuer),
                revoke_handle: Some(native.record.record_id.clone()),
            }),
        ));
        assert_eq!(
            run_py("revoked", rev_addr, &native.handle, &delegated.handle).await,
            "REVOKED_OK"
        );
        rev_task.abort();
    }

    #[tokio::test]
    async fn history_transcripts_harness_source_fence_stitch_and_applied_cursor_reconnect() {
        use crate::observe_collector_store::{
            CachedSnapshot, NodeStatus as StoreNodeStatus, NodeView,
        };
        use crate::observe_export::{
            EndpointDescriptor, EndpointKind, ExportSnapshot, Harness, RegistrationState,
            SnapshotAvailability,
        };

        let source = crate::observe_collector_net::tests::Fixture::new().await;
        let client =
            Arc::new(crate::observe_collector_net::Client::new(&source.load().unwrap()).unwrap());
        let node = client.sources[0].node.clone();

        let oidc =
            crate::enroll_oidc::signed_fixture::Fixture::new_at(crate::storage::now_epoch_secs())
                .await;
        let dir = tempfile::tempdir().unwrap();
        let (issuer, _fixture, _double) =
            crate::mission_control::tests::command_double_transport_fixture_for_nodes(
                &oidc,
                &dir,
                &[node.as_str(), "fixture.node"],
            )
            .await;
        let (_owner, native, _delegated) =
            crate::mission_control::tests::transport_owner_records(&issuer, &oidc.issuer());

        let hub = Arc::new(ReadHub::new(&Default::default()).unwrap());
        hub.set_harness_transcript_client(client);
        let now = crate::storage::now_epoch_secs();
        hub.accept_poll(
            NodeView {
                failure: None,
                origin_hub: None,
                history_hidden: false,
                has_stored_history: false,
                node: node.clone(),
                status: StoreNodeStatus::Healthy,
                events: Vec::new(),
                latest_snapshot: Some(CachedSnapshot {
                    origin_hub: None,
                    received_at: now,
                    source_age_seconds: 0,
                    receipt_age_seconds: 0,
                    snapshot: ExportSnapshot {
                        v: 2,
                        node: node.clone(),
                        scope: "0".repeat(64),
                        observed_at: now,
                        endpoints: vec![EndpointDescriptor {
                            label_source: None,
                            label_revision: None,
                            label_shadowed: None,
                            label_witness: None,
                            transcript_page: None,
                            id: format!("{SESSION_ID}@{node}"),
                            node: node.clone(),
                            kind: EndpointKind::Instance,
                            harness: Harness::Codex,
                            state: RegistrationState::Registered,
                            source_at: Some(now),
                            label: None,
                            custom_title: None,
                            summary_title: None,
                            model: None,
                            effort: None,
                            terminal: None,
                            started_at: None,
                            last_active_at: None,
                            context: None,
                            activity: Some(crate::activity::ActivityDescriptor {
                                state: crate::activity::ActivityState::Idle,
                                block: None,
                                reason: None,
                                incarnation: 1,
                                state_epoch: "a".repeat(32),
                                revision: 1,
                                changed_at: now,
                                fresh_at: now,
                            }),
                        }],
                        truncated: false,
                        no_listener_alerts: vec![],
                        available: SnapshotAvailability::Available,
                        activity: crate::activity::SnapshotActivity {
                            status: crate::activity::ActivityStatus::Disabled,
                            complete: true,
                        },
                    },
                }),
                cursor: None,
                gaps: Vec::new(),
                truncated: false,
                backfill: false,
                last_activity: None,
            },
            Some(now),
            false,
            now,
        )
        .unwrap();

        let store = Arc::new(
            crate::observe_collector_store::Store::open(
                dir.path(),
                vec![crate::observe_collector_store::NodePolicy {
                    node: node.clone(),
                    labels: true,
                    supported: true,
                    relay: None,
                }],
                Arc::new(crate::storage::now_epoch_secs),
            )
            .unwrap(),
        );
        let live = test_live(&issuer, &native.record).await;
        let reads = Reads {
            issuer,
            hub,
            store,
            session: Some((native.record, live)),
            bodies: None,
            transcripts: Some(Arc::new(HarnessTranscriptSource)),
            attention: None,
            directory: None,
            observe_export: None,
        };

        // 1. Paged history with live_before fence (offset 100), followed by
        // 2. Live handoff with after=100 delivering offset 101 (appended during handoff),
        // 3. Reconnect from last APPLIED row (101) receiving offset 102.
        let page_json = serde_json::json!({
            "events": [{"kind": "message", "role": "user", "content": {"text": "hist-100", "truncated": false}}],
            "ignored_records": 0,
            "oversized_records": 0,
            "malformed_records": 0,
            "earlier_window_omitted": false,
            "incomplete_tail": false,
            "newest_first": true
        })
        .to_string();
        let handoff_ndjson = format!(
            "{}\n",
            serde_json::json!({
                "v": 1,
                "node": node,
                "session": SESSION_ID,
                "snapshot": false,
                "page": {
                    "incarnation": INCARNATION,
                    "watermark": 101,
                    "gap": false,
                    "rows": [{"offset": 101, "display": {"kind": "message", "role": "assistant", "content": {"text": "handoff-101", "truncated": false}}}]
                }
            })
        );
        let reconnect_ndjson = format!(
            "{}\n",
            serde_json::json!({
                "v": 1,
                "node": node,
                "session": SESSION_ID,
                "snapshot": false,
                "page": {
                    "incarnation": INCARNATION,
                    "watermark": 102,
                    "gap": false,
                    "rows": [{"offset": 102, "display": {"kind": "message", "role": "assistant", "content": {"text": "reconnect-102", "truncated": false}}}]
                }
            })
        );
        source.set_responses(&[
            (
                "200 OK",
                "Content-Type: application/json\r\n",
                page_json.as_bytes(),
            ),
            (
                "200 OK",
                "Content-Type: application/x-ndjson\r\n",
                handoff_ndjson.as_bytes(),
            ),
            (
                "200 OK",
                "Content-Type: application/x-ndjson\r\n",
                reconnect_ndjson.as_bytes(),
            ),
        ]);

        let scope_id = format!("session/{SESSION_ID}@{node}");
        let page = reads
            .transcript_page(Request::new(TranscriptPageRequest {
                source: Some(super::super::history::Source {
                    source_id: node.clone(),
                    scope_id: scope_id.clone(),
                }),
                cursor: Vec::new(),
                limit: 10,
                order: TranscriptOrder::NewestFirst.into(),
                live_before: Some(TranscriptCheckpoint {
                    incarnation: INCARNATION.into(),
                    offset: 100,
                }),
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            page.status,
            i32::from(TranscriptStatus::Ok),
            "ledger={:?}",
            source.ledger.lock().unwrap()
        );
        assert_eq!(page.events.len(), 1);
        assert_eq!(page.events[0].content.as_ref().unwrap().text, "hist-100");

        let mut handoff_stream = reads
            .watch_transcript(Request::new(WatchTranscriptRequest {
                source: Some(super::super::history::Source {
                    source_id: node.clone(),
                    scope_id: scope_id.clone(),
                }),
                after: Some(TranscriptCheckpoint {
                    incarnation: INCARNATION.into(),
                    offset: 100,
                }),
                timestamps: false,
            }))
            .await
            .unwrap()
            .into_inner();
        let f1 = handoff_stream.next().await.unwrap().unwrap();
        match f1.result {
            Some(transcript_frame::Result::Row(row)) => {
                assert_eq!(row.checkpoint.unwrap().offset, 101);
                assert_eq!(row.event.unwrap().content.unwrap().text, "handoff-101");
            }
            other => panic!("expected Row(101), got {other:?}"),
        }
        drop(handoff_stream);

        // Reconnect from last APPLIED row (101).
        let mut reconnect_stream = reads
            .watch_transcript(Request::new(WatchTranscriptRequest {
                source: Some(super::super::history::Source {
                    source_id: node,
                    scope_id,
                }),
                after: Some(TranscriptCheckpoint {
                    incarnation: INCARNATION.into(),
                    offset: 101,
                }),
                timestamps: false,
            }))
            .await
            .unwrap()
            .into_inner();
        let r1 = reconnect_stream.next().await.unwrap().unwrap();
        match r1.result {
            Some(transcript_frame::Result::Row(row)) => {
                assert_eq!(row.checkpoint.unwrap().offset, 102);
                assert_eq!(row.event.unwrap().content.unwrap().text, "reconnect-102");
            }
            other => panic!("expected Row(102), got {other:?}"),
        }

        // Verify the real HarnessTranscriptSource requests forwarded the exact fences to the collector.
        let ledger = source.ledger.lock().unwrap();
        assert_eq!(
            ledger.len(),
            3,
            "expected 1 transcript page + 2 live watch requests"
        );
        assert!(
            ledger[0].contains("\"offset\":100"),
            "page request must carry live_before fence 100: {}",
            ledger[0]
        );
        assert!(
            ledger[1].contains("\"offset\":100"),
            "handoff watch must carry after=100: {}",
            ledger[1]
        );
        assert!(
            ledger[2].contains("\"offset\":101"),
            "reconnect watch must carry applied cursor 101: {}",
            ledger[2]
        );
    }

    #[cfg(all(feature = "mc-contracts", target_os = "linux"))]
    #[tokio::test]
    async fn history_transcripts_independent_runner_contract() {
        let (dir, issuer, hub, store, native, delegated) = setup_fixture().await;
        let db_path = dir.path().join("independent_transcripts.sqlite");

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
                "session": SESSION_ID,
                "incarnation": INCARNATION,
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
                "transcripts-default-off",
                off_addr,
                &db_path,
                base_input(serde_json::json!({})),
                &[0],
            )
            .await,
            "DEFAULT_OFF_OK"
        );
        off_task.abort();

        // 2. Enabled: 2-page TranscriptPage crash-before-commit on page 2 -> resume to end;
        //    WatchTranscript crash-before-commit -> resume; compare against uninterrupted control DB.
        struct TwoPageTranscriptSource;
        impl TranscriptSource for TwoPageTranscriptSource {
            fn page<'a>(
                &'a self,
                _reads: &'a Reads,
                query: TranscriptPageQuery<'a>,
            ) -> Pin<Box<dyn Future<Output = Result<TranscriptPageResponse, Status>> + Send + 'a>>
            {
                let node = query.access.node.clone();
                let limit = query.limit;
                let newest_first = query.newest_first;
                let cursor = query.cursor.map(|c| c.to_string());
                Box::pin(async move {
                    let (events, next_cursor) = match cursor.as_deref() {
                        None => (
                            vec![TranscriptRecord {
                                timestamp: Some("2026-12-21T00:00:00Z".into()),
                                kind: EventKind::Message {
                                    role: Role::User,
                                    content: TextField::new("msg-0"),
                                    transport_id: None,
                                },
                            }],
                            Some("page-2".into()),
                        ),
                        Some("page-2") => (
                            vec![TranscriptRecord {
                                timestamp: Some("2026-12-21T00:00:01Z".into()),
                                kind: EventKind::Message {
                                    role: Role::Assistant,
                                    content: TextField::new("msg-1"),
                                    transport_id: None,
                                },
                            }],
                            None,
                        ),
                        Some(other) => {
                            return Err(Status::invalid_argument(format!(
                                "unexpected cursor {other}"
                            )));
                        }
                    };
                    let page = Page {
                        events,
                        ignored_records: 0,
                        oversized_records: 0,
                        malformed_records: 0,
                        earlier_window_omitted: false,
                        incomplete_tail: false,
                        newest_first,
                        next_cursor,
                    };
                    Ok(build_page_response(&node, page, limit))
                })
            }

            fn watch<'a>(
                &'a self,
                _reads: &'a Reads,
                query: TranscriptWatchQuery<'a>,
            ) -> Pin<Box<dyn Future<Output = Result<TranscriptStream, Status>> + Send + 'a>>
            {
                let after = query.after.as_ref().map(|c| c.offset).unwrap_or(0);
                Box::pin(async move {
                    let (tx, rx) = mpsc::channel(4);
                    tokio::spawn(async move {
                        if after < 200 {
                            let _ = tx
                                .send(Ok(TranscriptFrame {
                                    result: Some(transcript_frame::Result::Row(TranscriptRow {
                                        checkpoint: Some(TranscriptCheckpoint {
                                            incarnation: INCARNATION.into(),
                                            offset: 200,
                                        }),
                                        timestamp: Some("2026-12-21T00:00:01Z".into()),
                                        event: Some(TranscriptEvent {
                                            context_compacted: None,
                                            timestamp: Some("2026-12-21T00:00:01Z".into()),
                                            kind: TranscriptEventKind::Message.into(),
                                            role: TranscriptRole::Assistant.into(),
                                            content: Some(TranscriptText {
                                                text: "live-200".into(),
                                                truncated: false,
                                            }),
                                            tool_name: String::new(),
                                            turn_id: String::new(),
                                            turn_error: false,
                                            transport_id: None,
                                        }),
                                    })),
                                }))
                                .await;
                        }
                        let _ = tx
                            .send(Ok(TranscriptFrame {
                                result: Some(transcript_frame::Result::Ready(
                                    TranscriptCheckpoint {
                                        incarnation: INCARNATION.into(),
                                        offset: 200,
                                    },
                                )),
                            }))
                            .await;
                    });
                    let stream: TranscriptStream =
                        Box::pin(tokio_stream::wrappers::ReceiverStream::new(rx));
                    Ok(stream)
                })
            }
        }

        let control_db = dir.path().join("control_transcripts.sqlite");
        let on_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let on_addr = on_listener.local_addr().unwrap();
        let on_task = tokio::spawn(super::super::serve_with_transcripts(
            on_listener,
            issuer.clone(),
            hub.clone(),
            store.clone(),
            Arc::new(TwoPageTranscriptSource),
        ));
        assert_eq!(
            run_runner(
                "transcripts-page",
                on_addr,
                &control_db,
                base_input(serde_json::json!({})),
                &[0],
            )
            .await,
            "TRANSCRIPTS_PAGE_OK"
        );
        assert_eq!(
            run_runner(
                "transcripts-watch",
                on_addr,
                &control_db,
                base_input(serde_json::json!({})),
                &[0],
            )
            .await,
            "TRANSCRIPTS_WATCH_OK"
        );

        let crash_out = run_runner(
            "transcripts-page",
            on_addr,
            &db_path,
            base_input(serde_json::json!({"crash_on_second": true})),
            &[70],
        )
        .await;
        assert_eq!(crash_out, "RECEIVED_BEFORE_COMMIT_PAGE2");
        assert_eq!(
            run_runner(
                "transcripts-page",
                on_addr,
                &db_path,
                base_input(serde_json::json!({})),
                &[0],
            )
            .await,
            "TRANSCRIPTS_PAGE_OK"
        );
        let watch_crash = run_runner(
            "transcripts-watch",
            on_addr,
            &db_path,
            base_input(serde_json::json!({"crash_before_commit": true})),
            &[70],
        )
        .await;
        assert!(watch_crash.starts_with("RECEIVED_BEFORE_COMMIT "));
        assert_eq!(
            run_runner(
                "transcripts-watch",
                on_addr,
                &db_path,
                base_input(serde_json::json!({})),
                &[0],
            )
            .await,
            "TRANSCRIPTS_WATCH_OK"
        );
        assert_eq!(
            run_runner(
                "transcripts-verify",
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
        let rev_task = tokio::spawn(super::super::serve_with_transcripts(
            rev_listener,
            issuer.clone(),
            hub,
            store,
            Arc::new(StubTranscriptSource {
                calls: AtomicUsize::new(0),
                unsupported: AtomicBool::new(false),
                rows: 2,
                revoke_after_first: Some(issuer),
                revoke_handle: Some(native.record.record_id.clone()),
            }),
        ));
        assert_eq!(
            run_runner(
                "transcripts-revoked",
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
