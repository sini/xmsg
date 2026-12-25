use super::super::{
    protocol::Node,
    request::Code,
    upstream::{HistoryItem, HistoryPageOutput},
};
use super::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub(in crate::mission_control) struct Edge(Reads, HashSet<String>);
type Feed = tokio::sync::mpsc::Sender<(u32, Result<(Value, Vec<String>), Code>)>;
type Positions = BTreeMap<String, String>;

impl Edge {
    #[cfg(test)]
    pub(super) fn from_reads(reads: Reads) -> Self {
        Self(reads, HashSet::new())
    }

    pub(in crate::mission_control) fn new(
        issuer: Arc<Issuer>,
        hub: Arc<ReadHub>,
        record: &Record,
        writer: &SessionWriter,
    ) -> Option<Self> {
        let store = hub.history_store.lock().ok()?.clone()?;
        let masks = issuer.authority.masked_nodes().ok()?;
        Some(Self(
            Reads {
                issuer,
                hub,
                store,
                session: Some((record.clone(), writer.live.clone())),
                bodies: None,
                transcripts: None,
                attention: None,
                directory: None,
                observe_export: None,
            },
            masks,
        ))
    }

    pub(in crate::mission_control) fn current(
        &self,
        state: &super::super::authority::State,
    ) -> bool {
        state.same_read_masks(&self.1)
    }

    pub(in crate::mission_control) async fn roster(&self, mut node: Node) -> Result<Node, ()> {
        let inventory = self
            .0
            .snapshot(Request::new(directory::Selection {
                source_id: node.node.clone(),
                scope_id: "node".into(),
            }))
            .await
            .map_err(|_| ())?
            .into_inner();
        node.exchanges.clear();
        node.last_activity_at = inventory.last_activity_at_ms;
        node.last_success_at = inventory.last_success_at_ms;
        node.last_source_at = inventory.last_source_at_ms;
        node.via_hub = inventory.via_hub;
        node.status = serde_json::from_value(json!(inventory.status)).map_err(|_| ())?;
        node.delivery = serde_json::from_value(json!(inventory.delivery)).map_err(|_| ())?;
        node.endpoints_truncated = inventory.truncated;
        node.activity_authority =
            serde_json::from_value(json!(inventory.activity_authority)).map_err(|_| ())?;
        node.source_gaps = inventory
            .source_gaps
            .into_iter()
            .map(|gap| {
                serde_json::from_value(
                    json!({"reason":gap.reason, "unknown_loss":gap.unknown_loss}),
                )
            })
            .collect::<Result<_, _>>()
            .map_err(|_| ())?;
        let mut projected = node
            .endpoints
            .into_iter()
            .map(|old| {
                (
                    old.descriptor.id,
                    (old.descriptor.context, old.descriptor.custom_title),
                )
            })
            .collect::<BTreeMap<_, _>>();
        node.endpoints = inventory.endpoints.into_iter().map(|e| {
            let kind = match e.kind() {
                directory::Kind::Instance => EndpointKind::Instance,
                directory::Kind::Subagent => EndpointKind::Subagent,
                directory::Kind::Service => EndpointKind::Service,
                _ => EndpointKind::Unknown,
            };
            let state = match e.registration() {
                directory::Registration::Registered => RegistrationState::Registered,
                directory::Registration::Released => RegistrationState::Released,
                directory::Registration::Seen => RegistrationState::Seen,
                _ => RegistrationState::Unknown,
            };
            let transcript_page = e.transcript_page.map(|_|match e.transcript_page() {
                directory::TranscriptPage::V1 => TranscriptPageCapability::PageV1,
                _ => TranscriptPageCapability::Unavailable,
            });
            let (context, custom_title) = projected.remove(&e.id).unwrap_or_default();
            let activity = e.activity.map(|a| {
                let state = a.state().as_str_name().trim_start_matches("STATE_").to_ascii_lowercase();
                serde_json::from_value(json!({
                    "state":state, "revision":a.revision, "incarnation":a.incarnation,
                    "state_epoch":a.state_epoch,"fresh_at":a.fresh_at,"changed_at":a.changed_at,
                    "block":a.block,"reason":a.reason
                }))
            }).transpose().map_err(|_| ())?;
            Ok(super::super::protocol::Endpoint {
                descriptor: EndpointDescriptor {label_source:None,label_revision:None,label_shadowed:None,label_witness:None,
                    id:e.id, node:e.node, kind, state,
                    harness:serde_json::from_value(json!(e.harness)).map_err(|_| ())?,
                    source_at:e.source_at, label:e.label,
                    custom_title, summary_title:None, model:None, effort:None, terminal:None, started_at:None, last_active_at:None,
                    context, activity:None, transcript_page,
                },
                activity, activity_stale:e.activity_stale,
            })
        }).collect::<Result<_,()>>()?;
        Ok(node)
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::mission_control) async fn page(
        &self,
        scope: &Scope,
        before: Option<&str>,
        limit: u32,
        resume: Option<&str>,
        id: u32,
        watch: &mut Option<String>,
        tasks: &mut tokio::task::JoinSet<()>,
        feed: &Feed,
    ) -> Result<HistoryPageOutput, Code> {
        let fleet = *scope == Scope::Fleet;
        let masks = self
            .0
            .issuer
            .authority
            .masked_nodes()
            .map_err(|_| Code::Unavailable)?;
        let (record, _) = self.0.session.as_ref().ok_or(Code::Internal)?;
        let projection = Projection {
            scope,
            grants: grants(record),
            masked: &|n| masks.contains(n),
            activity: false,
            viewer: false,
            endpoint_pages: false,
            endpoint_custom_title: false,
            endpoint_session_metadata: false,
            transcript_grant: false,
            reply_transport_ids: true,
        };
        let sources = match scope {
            Scope::Fleet => self
                .0
                .hub
                .frozen(&projection, false)
                .map_err(|_| Code::Unavailable)?
                .ok_or(Code::Unavailable)?
                .0
                .nodes
                .iter()
                .filter(|n| {
                    !n.history_hidden
                        && n.status != NodeStatus::RemovedRetained
                        && projection.node_allowed(&n.node)
                        && !masks.contains(&n.node)
                })
                .map(|n| history::Source {
                    source_id: n.node.clone(),
                    scope_id: "node".into(),
                })
                .collect::<Vec<_>>(),
            Scope::Node { node } => vec![history::Source {
                source_id: node.clone(),
                scope_id: "node".into(),
            }],
            Scope::Session { node, endpoint } => vec![history::Source {
                source_id: node.clone(),
                scope_id: format!("session/{endpoint}"),
            }],
            _ => return Err(Code::NotFoundOrDenied),
        };
        if sources.is_empty() || sources.len() > 8 {
            return Err(Code::Unavailable);
        }
        let mut positions = Positions::new();
        let mut page = HistoryPageOutput {
            items: vec![],
            before: None,
            retained_from: None,
            truncated: false,
        };
        if let Some(token) = resume {
            if !fleet || before.is_some() || token.len() > 4096 {
                return Err(Code::BadMessage);
            }
            positions = serde_json::from_str(token).map_err(|_| Code::BadMessage)?;
            if positions.len() != sources.len()
                || sources
                    .iter()
                    .any(|s| !positions.contains_key(&s.source_id))
            {
                return Err(Code::StaleCursor);
            }
        } else {
            let window = self
                .0
                .latest(Request::new(history::LatestRequest {
                    sources: sources.clone(),
                    before: hex::decode(before.unwrap_or("")).map_err(|_| Code::BadMessage)?,
                    limit: limit.min(64),
                }))
                .await
                .map_err(|_| Code::Unavailable)?
                .into_inner();
            if window.gap.is_some() {
                return Err(Code::StaleCursor);
            }
            for row in window.newest_first {
                page.items.push(HistoryItem::Exchange {
                    node: row.source_id,
                    event: serde_json::from_slice(&row.body).map_err(|_| Code::Internal)?,
                });
            }
            page.before = (!window.before.is_empty()).then(|| hex::encode(window.before));
            page.retained_from = window.retained_from.map(|s| s.saturating_mul(1000));
            page.truncated = window.truncated;
            if !fleet || before.is_some() {
                return Ok(page);
            }
            for r in window.watch_from {
                positions.insert(
                    r.source.ok_or(Code::Internal)?.source_id,
                    hex::encode(r.after),
                );
            }
        }
        let mut streams = futures_util::stream::SelectAll::new();
        for source in sources {
            let node = source.source_id.clone();
            let after = hex::decode(positions.get(&node).ok_or(Code::StaleCursor)?)
                .map_err(|_| Code::BadMessage)?;
            let stream = History::watch(
                &self.0,
                Request::new(history::Resume {
                    source: Some(source),
                    after,
                }),
            )
            .await
            .map_err(|_| Code::Unavailable)?
            .into_inner();
            streams.push(stream.map(move |frame| (node.clone(), frame)));
        }
        *watch = Some(serde_json::to_string(&positions).map_err(|_| Code::Internal)?);
        let feed = feed.clone();
        tasks.spawn(async move {
            while let Some((node, frame)) = streams.next().await {
                let result = match frame.ok().and_then(|f| f.result) {
                    Some(Item::Ready(_)) => continue,
                    Some(Item::Event(event)) => update(id, node, &mut positions, event),
                    Some(Item::Gap(_)) => Err(Code::StaleCursor),
                    _ => Err(Code::Unavailable),
                };
                let done = result.is_err();
                if feed.send((id, result)).await.is_err() || done {
                    return;
                }
            }
            let _ = feed.send((id, Err(Code::Unavailable))).await;
        });
        Ok(page)
    }

    #[allow(dead_code)]
    pub(in crate::mission_control) async fn bodies(
        &self,
        request: history::BodiesRequest,
    ) -> Result<history::BodiesResponse, Code> {
        self.0
            .bodies(Request::new(request))
            .await
            .map(Response::into_inner)
            .map_err(|status| match status.code() {
                tonic::Code::Unimplemented => Code::Unsupported,
                tonic::Code::InvalidArgument => Code::BadMessage,
                tonic::Code::PermissionDenied | tonic::Code::Unauthenticated => {
                    Code::NotFoundOrDenied
                }
                _ => Code::Unavailable,
            })
    }

    #[allow(dead_code)]
    pub(in crate::mission_control) async fn transcript_page(
        &self,
        request: history::TranscriptPageRequest,
    ) -> Result<history::TranscriptPageResponse, Code> {
        self.0
            .transcript_page(Request::new(request))
            .await
            .map(Response::into_inner)
            .map_err(|status| match status.code() {
                tonic::Code::Unimplemented => Code::Unsupported,
                tonic::Code::InvalidArgument => Code::BadMessage,
                tonic::Code::PermissionDenied | tonic::Code::Unauthenticated => {
                    Code::NotFoundOrDenied
                }
                tonic::Code::ResourceExhausted => Code::RateLimited,
                _ => Code::Unavailable,
            })
    }

    #[allow(dead_code)]
    pub(in crate::mission_control) async fn watch_transcript(
        &self,
        request: history::WatchTranscriptRequest,
    ) -> Result<transcripts::TranscriptStream, Code> {
        self.0
            .watch_transcript(Request::new(request))
            .await
            .map(Response::into_inner)
            .map_err(|status| match status.code() {
                tonic::Code::Unimplemented => Code::Unsupported,
                tonic::Code::InvalidArgument => Code::BadMessage,
                tonic::Code::PermissionDenied | tonic::Code::Unauthenticated => {
                    Code::NotFoundOrDenied
                }
                tonic::Code::ResourceExhausted => Code::RateLimited,
                _ => Code::Unavailable,
            })
    }
}
fn update(
    id: u32,
    node: String,
    positions: &mut Positions,
    event: history::Event,
) -> Result<(Value, Vec<String>), Code> {
    let mut body: Value = serde_json::from_slice(&event.body).map_err(|_| Code::Internal)?;
    body["sequence"] = json!(event.source_sequence.ok_or(Code::Unavailable)?);
    positions.insert(node.clone(), hex::encode(event.after));
    let watch = serde_json::to_string(positions).map_err(|_| Code::Internal)?;
    Ok((
        json!({"v":1,"type":"history_page","re":id,"items":[{"kind":"exchange","node":node,"event":body}],"truncated":false,"watch":watch,"update":true}),
        vec![node],
    ))
}
