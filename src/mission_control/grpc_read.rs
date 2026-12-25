//! Optional collector transport. MC owns admission, visibility and release fences.
use super::{
    admission::{self, Route},
    authority::{Permission, Record, Scope},
    budgets::{Mode, Slot},
    protocol::{ActivityAuthority, Projection, Status as NodeStatus},
    transport::grants,
    upstream::ReadHub,
    writer::SessionWriter,
    Issuer,
};
use crate::{
    activity::ActivityState,
    observe_collector_store::{
        reads::{Break, WINDOW},
        Store,
    },
    observe_export::{
        EndpointDescriptor, EndpointKind, RegistrationState, TranscriptPageCapability,
    },
};
use prost::Message;
use sha2::{Digest, Sha256};
use std::{collections::HashSet, pin::Pin, sync::Arc, time::Duration};
use tokio_stream::{
    wrappers::{ReceiverStream, TcpListenerStream},
    Stream, StreamExt,
};
use tonic::{transport::Server, Request, Response, Status};

mod attention;
mod bodies;
#[cfg(all(test, feature = "mc-contracts", target_os = "linux"))]
mod compact_fixture;
mod descriptor;
mod directory_read;
#[cfg(feature = "mc-contracts")]
pub(super) mod edge;
mod observe_export;
mod socket;
mod transcripts;
mod attention_proto {
    tonic::include_proto!("xmsg.attention.v1");
}
mod history {
    tonic::include_proto!("xmsg.history.v1");
}
mod directory {
    tonic::include_proto!("xmsg.directory.v1");
}
mod observe_proto {
    tonic::include_proto!("xmsg.observe.v1");
}
use directory::{directory_server::Directory, update::Result as Update, Inventory};
use history::{frame::Result as Item, history_server::History, Frame};
use observe_proto::observe_export_server::{ObserveExport, ObserveExportServer};

#[derive(Clone)]
struct Reads {
    issuer: Arc<Issuer>,
    hub: Arc<ReadHub>,
    store: Arc<Store>,
    session: Option<(Record, Arc<super::authority::Live>)>,
    bodies: Option<Arc<dyn bodies::BodySource>>,
    transcripts: Option<Arc<dyn transcripts::TranscriptSource>>,
    attention: Option<Arc<dyn attention::AttentionSource>>,
    directory: Option<Arc<dyn directory_read::DirectorySource>>,
    observe_export: Option<Arc<dyn observe_export::ObserveExportSource>>,
}

struct Access {
    _slot: Option<Slot>,
    live: Arc<super::authority::Live>,
    record: Record,
    masks: HashSet<String>,
    scope: Scope,
    node: String,
    binding: [u8; 32],
}

fn wire_name(v: impl serde::Serialize) -> Result<String, Status> {
    serde_json::to_value(v)
        .map_err(|_| unavailable())?
        .as_str()
        .map(str::to_owned)
        .ok_or_else(unavailable)
}

fn unavailable() -> Status {
    Status::unavailable("read unavailable")
}
fn denied() -> Status {
    Status::permission_denied("not found or denied")
}
fn refusal(r: admission::Refusal) -> Status {
    match r.status.as_u16() {
        401 => Status::unauthenticated("authentication required"),
        429 => Status::resource_exhausted("read limit"),
        503 => unavailable(),
        _ => denied(),
    }
}

impl Access {
    fn projection(&self) -> Projection<'_> {
        Projection {
            scope: &self.scope,
            grants: grants(&self.record),
            masked: &|_| false,
            viewer: self.record.grants.is_coarse_projection(self.record.class),
            activity: true,
            endpoint_pages: true,
            endpoint_custom_title: false,
            endpoint_session_metadata: false,
            transcript_grant: self.record.grants.has_permission(Permission::Transcript),
            reply_transport_ids: self.record.grants.has_permission(Permission::ObserveFull)
                && self.record.grants.has_permission(Permission::Transcript),
        }
    }

    fn release<T>(&self, value: T) -> Result<T, Status> {
        self.live
            .authorize_payload_by_state(
                [self.node.as_str()],
                |s| s.same_read_masks(&self.masks),
                || value,
            )
            .map_err(|_| denied())
    }
}

impl Reads {
    async fn access<T>(
        &self,
        req: &Request<T>,
        node: &str,
        scope: &str,
        history: bool,
        mode: Mode,
    ) -> Result<Arc<Access>, Status> {
        let record = if let Some((record, _)) = &self.session {
            record.clone()
        } else {
            let headers = req.metadata().clone().into_headers();
            if !headers.contains_key(hyper::header::AUTHORIZATION) {
                return Err(Status::unauthenticated("bearer required"));
            }
            admission::authenticate(&self.issuer, Route::Upgrade, &headers)
                .await
                .map_err(refusal)?
        };
        if !super::authority::valid_node(node)
            || (history && record.grants.is_coarse_projection(record.class))
        {
            return Err(denied());
        }
        let requested = match scope {
            "public" | "node" => Scope::Node { node: node.into() },
            _ => {
                let endpoint = scope
                    .strip_prefix("session/")
                    .filter(|id| super::authority::valid_endpoint(node, id))
                    .ok_or_else(denied)?;
                Scope::Session {
                    node: node.into(),
                    endpoint: endpoint.into(),
                }
            }
        };
        let limits = &self.issuer.config.session_limits;
        let (slot, live) = if let Some((_, live)) = &self.session {
            (None, live.clone())
        } else {
            let slot = self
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
                &self.issuer,
                &record,
                abort,
                Duration::from_secs(limits.lease_max_secs),
            )
            .await
            .map_err(refusal)?;
            (Some(slot), writer.live)
        };
        let masks = self
            .issuer
            .authority
            .masked_nodes()
            .map_err(|_| unavailable())?;
        let mut ordered: Vec<_> = masks.iter().collect();
        ordered.sort();
        let binding = Sha256::digest(
            serde_json::to_vec(&(
                history,
                node,
                scope,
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
            node: node.into(),
            scope: requested,
            binding,
        });
        if matches!(&a.scope,Scope::Session{endpoint,..} if !a.projection().endpoint_allowed(node,endpoint))
            || !a.projection().node_allowed(node)
            || !self
                .hub
                .with_node(node, |v| {
                    v.is_some_and(|n| !n.history_hidden && n.status != NodeStatus::RemovedRetained)
                })
                .unwrap_or(false)
        {
            return Err(denied());
        }
        a.release(a.clone())
    }

    fn page(&self, a: &Access, after: &[u8], limit: usize) -> Result<Vec<Item>, Status> {
        a.release(())?;
        let masked = |node: &str| a.masks.contains(node);
        let proj = Projection {
            masked: &masked,
            ..a.projection()
        };
        let page = match self
            .store
            .read_after(&a.node, &a.binding, after, limit, |e| {
                proj.project_exchange(&a.node, e)
            }) {
            Ok(p) => p,
            Err(e) => {
                return Ok(vec![Item::Gap(
                    match e {
                        Break::Epoch => history::Gap::EpochChanged,
                        Break::Retention => history::Gap::Retention,
                        Break::Reset => history::Gap::ResetRequired,
                        Break::Unavailable => return Err(unavailable()),
                    }
                    .into(),
                )])
            }
        };
        let mut items = Vec::with_capacity(page.events.len() + 1);
        for (event, after) in page.events {
            let id = serde_json::to_vec(&(&a.node, &page.epoch, event.sequence))
                .map_err(|_| unavailable())?;
            let mut body = serde_json::to_value(&event).map_err(|_| unavailable())?;
            body.as_object_mut()
                .ok_or_else(unavailable)?
                .remove("sequence");
            items.push(Item::Event(history::Event {
                source_sequence: matches!(a.record.grants, super::authority::Grants::Owner)
                    .then_some(event.sequence),
                event_id: Sha256::digest(id).to_vec(),
                after,
                body: serde_json::to_vec(&body).map_err(|_| unavailable())?,
            }));
        }
        items.push(Item::End(history::PageEnd {
            after: page.after,
            has_more: page.more,
        }));
        Ok(items)
    }

    fn inventory(&self, a: &Access, after: Option<&[u8]>) -> Result<Update, Status> {
        a.release(())?;
        let masked = |node: &str| a.masks.contains(node);
        let proj = Projection {
            masked: &masked,
            ..a.projection()
        };
        let node = self
            .hub
            .with_node(&a.node, |node| node.and_then(|v| proj.project_node(v)))
            .flatten()
            .filter(|n| !n.history_hidden && n.status != NodeStatus::RemovedRetained)
            .ok_or_else(denied)?;
        let mut data = Inventory {
            endpoints: node
                .endpoints
                .into_iter()
                .map(|mut e| {
                    e.descriptor.activity = e.activity;
                    let mut value = descriptor::project(e.descriptor);
                    value.activity_stale = e.activity_stale;
                    value
                })
                .collect(),
            observed_at: node.last_source_at.unwrap_or_default() / 1000,
            last_source_at_ms: node.last_source_at,
            last_success_at_ms: node.last_success_at,
            last_activity_at_ms: node.last_activity_at,
            via_hub: node.via_hub,
            status: wire_name(node.status)?,
            delivery: wire_name(node.delivery)?,
            activity_authority: node.activity_authority.map(wire_name).transpose()?,
            source_gaps: node
                .source_gaps
                .into_iter()
                .map(|gap| {
                    Ok(directory::SourceGap {
                        reason: wire_name(gap.reason)?,
                        unknown_loss: gap.unknown_loss,
                    })
                })
                .collect::<Result<_, Status>>()?,
            after: Vec::new(),
            truncated: node.endpoints_truncated,
            coverage: if node.status == NodeStatus::Healthy
                && !node.endpoints_truncated
                && node.activity_authority == Some(ActivityAuthority::Complete)
            {
                directory::inventory::Coverage::Complete
            } else {
                directory::inventory::Coverage::Partial
            }
            .into(),
            activity_complete: node.activity_authority == Some(ActivityAuthority::Complete),
        };
        let fingerprint = Sha256::digest(data.encode_to_vec());
        data.after = match self
            .store
            .directory_token(&a.node, &a.binding, after, &fingerprint)
        {
            Ok(token) => token,
            Err(Break::Unavailable) => return Err(unavailable()),
            Err(Break::Epoch) => {
                return Ok(Update::Gap(directory::update::Gap::EpochChanged.into()))
            }
            Err(_) => return Ok(Update::Gap(directory::update::Gap::ResetRequired.into())),
        };
        if after == Some(&data.after) {
            Ok(Update::Ready(data.after))
        } else {
            Ok(Update::Replacement(data))
        }
    }
}

type Output<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send>>;

fn guarded<T: Send + 'static>(
    access: Arc<Access>,
    stream: impl Stream<Item = Result<T, Status>> + Send + 'static,
) -> Output<T> {
    Box::pin(stream.map(move |v| access.release(v)?))
}

impl Reads {
    fn live<T: Send + 'static>(
        &self,
        a: Arc<Access>,
        mut batch: impl FnMut(&Self, &Access) -> Result<(Vec<T>, bool, bool), Status> + Send + 'static,
        lag: T,
    ) -> Result<Output<T>, Status> {
        let mut store = self.store.subscribe_reads().map_err(|_| unavailable())?;
        let mut hub = self.hub.watch();
        let service = self.clone();
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let out = guarded(a.clone(), ReceiverStream::new(rx));
        tokio::spawn(async move {
            let mut before = *store.borrow();
            loop {
                let (frames, more, done) = match batch(&service, &a) {
                    Ok(b) => b,
                    Err(e) => {
                        let _ = tx.send(Err(e)).await;
                        return;
                    }
                };
                for frame in frames {
                    if tx.send(Ok(frame)).await.is_err() {
                        return;
                    }
                }
                if done {
                    return;
                }
                if more {
                    tokio::task::yield_now().await;
                    continue;
                }
                tokio::select! {
                    _ = tx.closed() => return,
                    _ = a.live.change() => {
                        let _ = tx.send(Err(denied())).await;
                        return;
                    },
                    r = hub.changed() => if r.is_err() { return; },
                    r = store.changed() => if r.is_err() { return; },
                }
                let current = *store.borrow();
                if current.wrapping_sub(before) > WINDOW as u64 {
                    let _ = tx.send(Ok(lag)).await;
                    return;
                }
                before = current;
            }
        });
        Ok(out)
    }
}

#[tonic::async_trait]
impl History for Reads {
    type PageStream = Output<Frame>;
    type WatchStream = Output<Frame>;
    type WatchTranscriptStream = transcripts::TranscriptStream;
    async fn describe(
        &self,
        req: Request<history::Source>,
    ) -> Result<Response<history::Capabilities>, Status> {
        let source = req.get_ref();
        let a = self
            .access(
                &req,
                &source.source_id,
                &source.scope_id,
                true,
                Mode::Snapshot,
            )
            .await?;
        let mut supported = vec![
            history::Operation::Page.into(),
            history::Operation::Watch.into(),
            history::Operation::Latest.into(),
        ];
        if self.bodies.is_some() {
            supported.push(history::Operation::Bodies.into());
        }
        if self.transcripts.is_some() {
            supported.push(history::Operation::TranscriptPage.into());
            supported.push(history::Operation::WatchTranscript.into());
        }
        a.release(Response::new(history::Capabilities { supported }))
    }
    async fn latest(
        &self,
        req: Request<history::LatestRequest>,
    ) -> Result<Response<history::Window>, Status> {
        let mut sources = req.get_ref().sources.clone();
        if sources.is_empty() || sources.len() > 8 || !(1..=64).contains(&req.get_ref().limit) {
            return Err(Status::invalid_argument(
                "one to eight sources and limit 1..64 required",
            ));
        }
        sources.sort_by(|a, b| a.source_id.cmp(&b.source_id));
        if sources.windows(2).any(|w| w[0].source_id == w[1].source_id) {
            return Err(Status::invalid_argument("duplicate source"));
        }
        let mut readers = vec![];
        for s in &sources {
            readers.push(
                self.access(&req, &s.source_id, &s.scope_id, true, Mode::Snapshot)
                    .await?,
            );
        }
        let keys = readers
            .iter()
            .map(|a| (a.node.as_str(), a.binding.as_slice()))
            .collect::<Vec<_>>();
        let result = self.store.latest(
            &keys,
            &req.get_ref().before,
            req.get_ref().limit as usize,
            |index, e| {
                let reader = &readers[index];
                let masked = |n: &str| reader.masks.contains(n);
                Projection {
                    masked: &masked,
                    ..reader.projection()
                }
                .project_exchange(&reader.node, e)
            },
        );
        let mut out = history::Window::default();
        match result {
            Err(reason) => {
                out.gap = Some(
                    match reason {
                        Break::Reset => history::Gap::ResetRequired,
                        Break::Epoch => history::Gap::EpochChanged,
                        Break::Retention => history::Gap::Retention,
                        Break::Unavailable => return Err(unavailable()),
                    }
                    .into(),
                )
            }
            Ok(page) => {
                out.before = page.before;
                out.truncated = page.truncated;
                out.retained_from = page.retained_from;
                out.watch_from = sources
                    .into_iter()
                    .zip(page.watch_from)
                    .map(|(source, after)| history::Resume {
                        source: Some(source),
                        after,
                    })
                    .collect();
                for (source_id, epoch, received_at, event) in page.rows {
                    let id = serde_json::to_vec(&(&source_id, epoch, event.sequence))
                        .map_err(|_| unavailable())?;
                    out.newest_first.push(history::HistoryRow {
                        source_id,
                        received_at,
                        event_id: Sha256::digest(id).to_vec(),
                        body: serde_json::to_vec(&event).map_err(|_| unavailable())?,
                    });
                }
            }
        }
        for reader in readers {
            reader.release(())?;
        }
        Ok(Response::new(out))
    }
    async fn page(
        &self,
        req: Request<history::PageRequest>,
    ) -> Result<Response<Output<Frame>>, Status> {
        let request = req.get_ref();
        if !(1..=100).contains(&request.limit) {
            return Err(Status::invalid_argument("limit"));
        }
        let pos = request.position.as_ref().ok_or_else(denied)?;
        let source = pos.source.as_ref().ok_or_else(denied)?;
        let a = self
            .access(
                &req,
                &source.source_id,
                &source.scope_id,
                true,
                Mode::Snapshot,
            )
            .await?;
        let items = self.page(&a, &pos.after, request.limit as usize)?;
        Ok(Response::new(guarded(
            a,
            tokio_stream::iter(
                items
                    .into_iter()
                    .map(|item| Ok(Frame { result: Some(item) })),
            ),
        )))
    }
    async fn watch(
        &self,
        req: Request<history::Resume>,
    ) -> Result<Response<Output<Frame>>, Status> {
        let source = req.get_ref().source.as_ref().ok_or_else(denied)?;
        let a = self
            .access(
                &req,
                &source.source_id,
                &source.scope_id,
                true,
                Mode::Stream,
            )
            .await?;
        let mut after = req.into_inner().after;
        let mut applied = after.clone();
        let mut ready = false;
        let frame = |item| Frame { result: Some(item) };
        let out = self.live(
            a,
            move |service, a| {
                let mut frames = vec![];
                let mut more = false;
                let mut terminal = false;
                let items = if after.is_empty() {
                    vec![Item::Gap(history::Gap::ResetRequired.into())]
                } else {
                    service.page(a, &after, WINDOW)?
                };
                for item in items {
                    match item {
                        Item::End(end) => {
                            more = end.has_more;
                            if !more && !ready {
                                frames.push(frame(Item::Ready(applied.clone())));
                                ready = true;
                            }
                            after = end.after;
                        }
                        Item::Event(event) => {
                            applied = event.after.clone();
                            frames.push(frame(Item::Event(event)));
                        }
                        Item::Gap(reason) => {
                            terminal = true;
                            frames.push(frame(Item::Gap(reason)));
                        }
                        Item::Ready(_) => unreachable!(),
                    }
                }
                Ok((frames, more, terminal))
            },
            frame(Item::Gap(history::Gap::Lagged.into())),
        )?;
        Ok(Response::new(out))
    }

    async fn transcript_page(
        &self,
        req: Request<history::TranscriptPageRequest>,
    ) -> Result<Response<history::TranscriptPageResponse>, Status> {
        transcripts::handle_transcript_page(self, req).await
    }

    async fn watch_transcript(
        &self,
        req: Request<history::WatchTranscriptRequest>,
    ) -> Result<Response<Self::WatchTranscriptStream>, Status> {
        transcripts::handle_watch_transcript(self, req).await
    }
    async fn bodies(
        &self,
        req: Request<history::BodiesRequest>,
    ) -> Result<Response<history::BodiesResponse>, Status> {
        bodies::handle_bodies(self, req).await
    }
}

#[tonic::async_trait]
impl attention_proto::attention_server::Attention for Reads {
    type WatchStream = attention::AttentionStream;

    async fn describe(
        &self,
        req: Request<attention_proto::Selection>,
    ) -> Result<Response<attention_proto::Capabilities>, Status> {
        attention::handle_describe(self, req).await
    }

    async fn page(
        &self,
        req: Request<attention_proto::PageRequest>,
    ) -> Result<Response<attention_proto::PageResponse>, Status> {
        attention::handle_page(self, req).await
    }

    async fn watch(
        &self,
        req: Request<attention_proto::WatchRequest>,
    ) -> Result<Response<Self::WatchStream>, Status> {
        attention::handle_watch(self, req).await
    }
}

#[tonic::async_trait]
impl Directory for Reads {
    async fn set_self_label(
        &self,
        _: Request<directory::SetSelfLabelRequest>,
    ) -> Result<Response<directory::LabelResult>, Status> {
        Err(Status::unimplemented("collector directory is read-only"))
    }

    type WatchStream = Output<directory::Update>;
    type WatchDeltasStream = Output<directory::WatchFrame>;

    async fn describe(
        &self,
        req: Request<directory::Selection>,
    ) -> Result<Response<directory::Capabilities>, Status> {
        directory_read::handle_describe(self, req).await
    }

    async fn page(
        &self,
        req: Request<directory::PageRequest>,
    ) -> Result<Response<directory::PageResponse>, Status> {
        directory_read::handle_page(self, req).await
    }

    async fn watch_deltas(
        &self,
        req: Request<directory::WatchRequest>,
    ) -> Result<Response<Self::WatchDeltasStream>, Status> {
        directory_read::handle_watch_deltas(self, req).await
    }

    async fn snapshot(
        &self,
        req: Request<directory::Selection>,
    ) -> Result<Response<Inventory>, Status> {
        let s = req.get_ref();
        let a = self
            .access(&req, &s.source_id, &s.scope_id, false, Mode::Snapshot)
            .await?;
        let Update::Replacement(data) = self.inventory(&a, None)? else {
            return Err(unavailable());
        };
        a.release(Response::new(data))
    }
    async fn watch(
        &self,
        req: Request<directory::Resume>,
    ) -> Result<Response<Self::WatchStream>, Status> {
        let s = req.get_ref().selection.as_ref().ok_or_else(denied)?;
        let a = self
            .access(&req, &s.source_id, &s.scope_id, false, Mode::Stream)
            .await?;
        let mut after = req.into_inner().after;
        let mut starting = true;
        let update = |item| directory::Update { result: Some(item) };
        let out = self.live(
            a,
            move |service, a| {
                let item = service.inventory(a, Some(&after))?;
                let terminal = matches!(item, Update::Gap(_));
                let mut frames = vec![];
                if let Update::Replacement(data) = &item {
                    after = data.after.clone();
                }
                if !matches!(item, Update::Ready(_)) {
                    frames.push(update(item));
                }
                if starting && !terminal {
                    frames.push(update(Update::Ready(after.clone())));
                }
                starting = false;
                Ok((frames, false, terminal))
            },
            update(Update::Gap(directory::update::Gap::Lagged.into())),
        )?;
        Ok(Response::new(out))
    }
}

#[cfg(feature = "mc-contracts")]
#[tonic::async_trait]
impl crate::session_reads::rpc::decision_history_server::DecisionHistory for Reads {
    async fn page(
        &self,
        req: Request<crate::session_reads::wire::DecisionPageRequest>,
    ) -> Result<Response<crate::session_reads::wire::DecisionPage>, Status> {
        use crate::session_reads::wire::{DecisionPage, DecisionPageStatus};
        let unavailable_page = |status: DecisionPageStatus| DecisionPage {
            status: status.into(),
            ..Default::default()
        };
        let record = if let Some((record, _)) = &self.session {
            record.clone()
        } else {
            let headers = req.metadata().clone().into_headers();
            if !headers.contains_key(hyper::header::AUTHORIZATION) {
                return Ok(Response::new(unavailable_page(DecisionPageStatus::Denied)));
            }
            match admission::authenticate(&self.issuer, Route::Upgrade, &headers).await {
                Ok(record) => record,
                Err(error)
                    if error == admission::Refusal::UNAVAILABLE
                        || error == admission::Refusal::RATE_LIMIT =>
                {
                    return Ok(Response::new(unavailable_page(
                        DecisionPageStatus::Unavailable,
                    )));
                }
                Err(_) => return Ok(Response::new(unavailable_page(DecisionPageStatus::Denied))),
            }
        };
        let io = self
            .issuer
            .authority_io()
            .map_err(|cause| refusal(cause.into()))?;
        let issuer = self.issuer.clone();
        let request = req.into_inner();
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            io.run(move |authority| {
                let masks = authority.masked_nodes()?;
                let result = issuer.held_decision_history(&record.record_id, request);
                let state = authority.locked()?;
                let current = state.command_record(&record.record_id)?;
                if current.grants != record.grants
                    || current.policy_generation != record.policy_generation
                    || !state.same_read_masks(&masks)
                {
                    return Ok(unavailable_page(DecisionPageStatus::Denied));
                }
                Ok(result.unwrap_or_else(|cause| {
                    unavailable_page(
                        if cause == admission::Refusal::UNAVAILABLE
                            || cause == admission::Refusal::RATE_LIMIT
                        {
                            DecisionPageStatus::Unavailable
                        } else {
                            DecisionPageStatus::Denied
                        },
                    )
                }))
            }),
        )
        .await;
        Ok(Response::new(match result {
            Ok(Ok(page)) => page,
            Ok(Err(
                super::authority::AuthorityError::Denied
                | super::authority::AuthorityError::Forbidden,
            )) => unavailable_page(DecisionPageStatus::Denied),
            _ => unavailable_page(DecisionPageStatus::Unavailable),
        }))
    }
}

#[tonic::async_trait]
impl ObserveExport for Reads {
    type WatchExportStream = observe_export::ExportStream;

    async fn describe(
        &self,
        req: Request<observe_proto::ExportSource>,
    ) -> Result<Response<observe_proto::ExportCapabilities>, Status> {
        observe_export::handle_describe(self, req).await
    }

    async fn export_snapshot(
        &self,
        req: Request<observe_proto::ExportSnapshotRequest>,
    ) -> Result<Response<observe_proto::ExportSnapshotResponse>, Status> {
        observe_export::handle_snapshot(self, req).await
    }

    async fn export_page(
        &self,
        req: Request<observe_proto::ExportPageRequest>,
    ) -> Result<Response<observe_proto::ExportPageResponse>, Status> {
        observe_export::handle_page(self, req).await
    }

    async fn watch_export(
        &self,
        req: Request<observe_proto::WatchExportRequest>,
    ) -> Result<Response<Self::WatchExportStream>, Status> {
        observe_export::handle_watch(self, req).await
    }
}

pub(crate) async fn serve(
    listener: tokio::net::TcpListener,
    issuer: Arc<Issuer>,
    hub: Arc<ReadHub>,
    store: Arc<Store>,
) -> Result<(), tonic::transport::Error> {
    serve_inner(listener, issuer, hub, store, None, None, None, None, None).await
}

#[cfg(all(test, feature = "mc-contracts"))]
pub(crate) async fn serve_with_bodies(
    listener: tokio::net::TcpListener,
    issuer: Arc<Issuer>,
    hub: Arc<ReadHub>,
    store: Arc<Store>,
    bodies: Arc<dyn bodies::BodySource>,
) -> Result<(), tonic::transport::Error> {
    serve_inner(
        listener,
        issuer,
        hub,
        store,
        Some(bodies),
        None,
        None,
        None,
        None,
    )
    .await
}

#[cfg(all(test, feature = "mc-contracts"))]
pub(self) async fn serve_with_transcripts(
    listener: tokio::net::TcpListener,
    issuer: Arc<Issuer>,
    hub: Arc<ReadHub>,
    store: Arc<Store>,
    transcripts: Arc<dyn transcripts::TranscriptSource>,
) -> Result<(), tonic::transport::Error> {
    serve_inner(
        listener,
        issuer,
        hub,
        store,
        None,
        Some(transcripts),
        None,
        None,
        None,
    )
    .await
}

#[cfg(all(test, feature = "mc-contracts"))]
pub(self) async fn serve_with_attention(
    listener: tokio::net::TcpListener,
    issuer: Arc<Issuer>,
    hub: Arc<ReadHub>,
    store: Arc<Store>,
    attention: Arc<dyn attention::AttentionSource>,
) -> Result<(), tonic::transport::Error> {
    serve_inner(
        listener,
        issuer,
        hub,
        store,
        None,
        None,
        Some(attention),
        None,
        None,
    )
    .await
}

#[cfg(all(test, feature = "mc-contracts"))]
pub(self) async fn serve_with_directory(
    listener: tokio::net::TcpListener,
    issuer: Arc<Issuer>,
    hub: Arc<ReadHub>,
    store: Arc<Store>,
    directory: Arc<dyn directory_read::DirectorySource>,
) -> Result<(), tonic::transport::Error> {
    serve_inner(
        listener,
        issuer,
        hub,
        store,
        None,
        None,
        None,
        Some(directory),
        None,
    )
    .await
}
#[cfg(all(test, feature = "mc-contracts"))]
pub(self) async fn serve_with_observe_export(
    listener: tokio::net::TcpListener,
    issuer: Arc<Issuer>,
    hub: Arc<ReadHub>,
    store: Arc<Store>,
    observe_export: Arc<dyn observe_export::ObserveExportSource>,
) -> Result<(), tonic::transport::Error> {
    serve_inner(
        listener,
        issuer,
        hub,
        store,
        None,
        None,
        None,
        None,
        Some(observe_export),
    )
    .await
}

async fn serve_inner(
    listener: tokio::net::TcpListener,
    issuer: Arc<Issuer>,
    hub: Arc<ReadHub>,
    store: Arc<Store>,
    bodies: Option<Arc<dyn bodies::BodySource>>,
    transcripts: Option<Arc<dyn transcripts::TranscriptSource>>,
    attention: Option<Arc<dyn attention::AttentionSource>>,
    directory: Option<Arc<dyn directory_read::DirectorySource>>,
    observe_export: Option<Arc<dyn observe_export::ObserveExportSource>>,
) -> Result<(), tonic::transport::Error> {
    let incoming = TcpListenerStream::new(listener).map(|s| s.and_then(socket::Socket::new));
    let service = Reads {
        issuer,
        hub,
        store,
        session: None,
        bodies,
        transcripts,
        attention,
        directory,
        observe_export,
    };
    let router = Server::builder()
        .add_service(history::history_server::HistoryServer::new(service.clone()))
        .add_service(directory::directory_server::DirectoryServer::new(
            service.clone(),
        ))
        .add_service(attention_proto::attention_server::AttentionServer::new(
            service.clone(),
        ))
        .add_service(ObserveExportServer::new(service.clone()));
    #[cfg(feature = "mc-contracts")]
    let router = router.add_service(
        crate::session_reads::rpc::decision_history_server::DecisionHistoryServer::new(service)
            .max_decoding_message_size(65_536)
            .max_encoding_message_size(65_536),
    );
    router.serve_with_incoming(incoming).await
}
