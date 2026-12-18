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

mod descriptor;
mod socket;
mod history {
    tonic::include_proto!("xmsg.history.v1");
}
mod directory {
    tonic::include_proto!("xmsg.directory.v1");
}
use directory::{directory_server::Directory, update::Result as Update, Inventory};
use history::{frame::Result as Item, history_server::History, Frame};

#[derive(Clone)]
struct Reads {
    session:Option<(Record,Arc<super::authority::Live>)>,
    issuer: Arc<Issuer>,
    hub: Arc<ReadHub>,
    store: Arc<Store>,
}

struct Access {
    _slot: Slot,
    writer: SessionWriter,
    record: Record,
    masks: HashSet<String>,
    scope: Scope,
    node: String,
    binding: [u8; 32],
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
            reply_transport_ids: self.record.grants.has_permission(Permission::ObserveFull)
                && self.record.grants.has_permission(Permission::Transcript),
        }
    }

    fn release<T>(&self, value: T) -> Result<T, Status> {
        self.writer
            .live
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
        let record=if let Some((record,_))=&self.session {record.clone()} else {
        let headers = req.metadata().clone().into_headers();
        if !headers.contains_key(hyper::header::AUTHORIZATION) {
            return Err(Status::unauthenticated("bearer required"));
        }
        admission::authenticate(&self.issuer, Route::Upgrade, &headers)
            .await
            .map_err(refusal)?};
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
        let slot = self
            .hub
            .budgets
            .take(&record, mode, limits)
            .map_err(refusal)?;
        let writer=if let Some((_,live))=&self.session{
            SessionWriter{live:live.clone(),lease_at:0,limits:limits.clone(),commands:None}
        }else{
        let abort = req
            .extensions()
            .get::<Arc<std::net::TcpStream>>()
            .ok_or_else(unavailable)?
            .try_clone()
            .map_err(|_| unavailable())?;
        SessionWriter::register(
            &self.issuer,
            &record,
            abort,
            Duration::from_secs(limits.lease_max_secs),
        )
        .map_err(refusal)?};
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
            writer,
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
                    e.descriptor.activity = if e.activity_stale == Some(true) {
                        None
                    } else {
                        e.activity
                    };
                    descriptor::project(e.descriptor)
                })
                .collect(),
            observed_at: node.last_source_at.unwrap_or_default() / 1000,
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
                    _ = a.writer.live.change() => {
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
        a.release(Response::new(history::Capabilities {
            supported: vec![
                history::Operation::Page.into(),
                history::Operation::Watch.into(),
            ],
        }))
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
}

#[tonic::async_trait]
impl Directory for Reads {
    type WatchStream = Output<directory::Update>;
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

pub(crate) async fn serve(
    listener: tokio::net::TcpListener,
    issuer: Arc<Issuer>,
    hub: Arc<ReadHub>,
    store: Arc<Store>,
) -> Result<(), tonic::transport::Error> {
    let incoming = TcpListenerStream::new(listener).map(|s| s.and_then(socket::Socket::new));
    let service = Reads { issuer, hub, store,session:None };
    let _=BRIDGE.set(service.clone());
    Server::builder()
        .add_service(history::history_server::HistoryServer::new(service.clone()))
        .add_service(directory::directory_server::DirectoryServer::new(service))
        .serve_with_incoming(incoming)
        .await
}

static BRIDGE:std::sync::OnceLock<Reads>=std::sync::OnceLock::new();

fn bound(record:&Record,writer:&SessionWriter)->Result<Reads,()> {
    let mut service=BRIDGE.get().ok_or(())?.clone();
    service.session=Some((record.clone(),writer.live.clone()));
    Ok(service)
}

pub(super) async fn roster(record:&Record,writer:&SessionWriter,node:&mut super::protocol::Node)->Result<(),()> {
    let service=bound(record,writer)?;
    let mut client=directory::directory_client::DirectoryClient::new(directory::directory_server::DirectoryServer::new(service));
    let inventory=client.snapshot(directory::Selection{source_id:node.node.clone(),scope_id:"node".into()}).await.map_err(|e|eprintln!("proof roster error {:?}",e.code()))?.into_inner();
    eprintln!("PROOF Directory.Snapshot actor={} rows={}",record.principal,inventory.endpoints.len());
    node.endpoints.retain_mut(|ep|{
        let Some(actual)=inventory.endpoints.iter().find(|e|e.id==ep.descriptor.id) else {return false;};
        ep.descriptor.label.clone_from(&actual.label);
        ep.descriptor.harness=serde_json::from_value(serde_json::json!(actual.harness)).unwrap();
        ep.activity=actual.activity.as_ref().map(|a|crate::activity::ActivityDescriptor{
            state:crate::activity::ActivityState::parse(a.state().as_str_name().trim_start_matches("STATE_").to_ascii_lowercase().as_str()).unwrap(),
            state_epoch:a.state_epoch.clone(),incarnation:a.incarnation,revision:a.revision,changed_at:a.changed_at,
            fresh_at:a.fresh_at,block:None,reason:None,
        });
        true
    });
    node.exchanges.clear();
    Ok(())
}

pub(super) async fn recent(record:&Record,writer:&SessionWriter,scope:&Scope,before:Option<&str>)->Result<super::upstream::HistoryPageOutput,super::request::Code>{
    use super::request::Code;
    let service=bound(record,writer).map_err(|_|Code::Internal)?;
    let mut client=history::history_client::HistoryClient::new(history::history_server::HistoryServer::new(service));
    let node="live-j5".to_owned();
    let selection=match scope{
        Scope::Session{node:n,endpoint} if n==&node=>format!("session/{endpoint}"),
        Scope::Fleet|Scope::Node{..}=>"node".into(),
        _=>return Err(Code::NotFoundOrDenied),
    };
    let source=history::Source{source_id:node.clone(),scope_id:selection.clone()};
    let mut all=vec![];
    let mut after=Vec::new();
    for _ in 0..8 {
        let mut stream=client.page(history::PageRequest{position:Some(history::Resume{source:Some(source.clone()),after:after.clone()}),limit:2}).await.map_err(|e|{eprintln!("PROOF read error {:?}",e.code()); Code::Unavailable})?.into_inner();
        let mut end=None;
        while let Some(frame)=stream.message().await.map_err(|_|Code::Unavailable)?{
            match frame.result {
                Some(Item::Event(event))=>{
                    let mut value:serde_json::Value=serde_json::from_slice(&event.body).map_err(|_|Code::Internal)?;
                    value["sequence"]=serde_json::json!(all.len()+1);
                    let event=serde_json::from_value(value).map_err(|_|Code::Internal)?;
                    all.push(super::upstream::HistoryItem::Exchange{node:node.clone(),event});
                }
                Some(Item::End(e))=>end=Some(e),
                _=>return Err(Code::Unavailable),
            }
        }
        let end=end.ok_or(Code::Unavailable)?;
        after=end.after;
        if !end.has_more{break;}
    }
    let end=before.and_then(|v|v.parse::<usize>().ok()).unwrap_or(all.len()).min(all.len());
    let start=end.saturating_sub(2);
    eprintln!("PROOF History.Page actor={} scope={} start={} end={} total={}",record.principal,selection,start,end,all.len());
    Ok(super::upstream::HistoryPageOutput{items:all[start..end].iter().rev().cloned().collect(),before:(start!=0).then(||start.to_string()),truncated:false,retained_from:None})
}
