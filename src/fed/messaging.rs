//! Staged direct carrier. No daemon configuration starts this listener.
use super::*;
use futures_util::StreamExt;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::{Request, Response as Reply, Status};

pub mod wire {
    tonic::include_proto!("xmsg.messaging.v1");
}
use wire::{
    messaging_server::{Messaging, MessagingServer},
    submit_request::Principal,
    Acceptance, CommitReceipt, Delivery, SubmitRequest,
};

#[path = "messaging_lookup.rs"]
mod receipts;

pub(super) const SELECTION_CAPABILITY: &str = "x-xmsg-label-selection";
pub(super) const SELECTION_METADATA: &str = "x-xmsg-label-selection-bin";

fn wire_failure(
    failure: crate::resolution_failure::ResolutionFailure,
) -> Result<wire::ResolutionFailure, Status> {
    use wire::resolution_failure::{Code, SelectorKind};
    if !failure.valid() {
        return Err(Status::internal("invalid resolution failure"));
    }
    let code = match failure.code.as_str() {
        "ambiguous" => Code::Ambiguous,
        "no_listener" => Code::NoListener,
        "not_found" => Code::NotFound,
        "unavailable" => Code::Unavailable,
        _ => return Err(Status::internal("invalid resolution code")),
    };
    Ok(wire::ResolutionFailure {
        code: code.into(),
        selector_kind: SelectorKind::Label.into(),
        label: failure.label,
        candidates: failure
            .candidates
            .into_iter()
            .map(|c| wire::LabelCandidate {
                address: c.address,
                label: c.label,
            })
            .collect(),
        disclosure_incomplete: failure.disclosure_incomplete,
        continuation: failure.continuation.unwrap_or_default().into_bytes(),
    })
}

pub(super) fn refused_resolution(r: &CommitReceipt, target: &str, node: &str) -> Option<AppError> {
    use wire::resolution_failure::{Code, SelectorKind};
    let detail = r.resolution_failure.as_ref()?;
    if r.acceptance() != Acceptance::Refused
        || !r.commit_id.is_empty()
        || !r.watch_registration.is_empty()
        || !r.watched_recipient.is_empty()
        || detail.selector_kind() != SelectorKind::Label
        || detail.label != target
    {
        return None;
    }
    let code = match detail.code() {
        Code::Ambiguous => "ambiguous",
        Code::NoListener => "no_listener",
        Code::NotFound => "not_found",
        Code::Unavailable => "unavailable",
        Code::Unspecified => return None,
    };
    let failure = crate::resolution_failure::ResolutionFailure {
        code: code.into(),
        selector_kind: "label".into(),
        label: detail.label.clone(),
        candidates: detail
            .candidates
            .iter()
            .map(|candidate| crate::resolution_failure::LabelCandidate {
                address: candidate.address.clone(),
                label: candidate.label.clone(),
            })
            .collect(),
        disclosure_incomplete: detail.disclosure_incomplete,
        continuation: if detail.continuation.is_empty() {
            None
        } else {
            Some(std::str::from_utf8(&detail.continuation).ok()?.to_owned())
        },
    };
    failure
        .matches_selector(target, node)
        .then(|| AppError::LabelResolution(Box::new(failure)))
}

struct Direct(Arc<FedState>);

fn denied(_: AppError) -> Status {
    Status::permission_denied("peer not admitted")
}

pub(super) fn peer<T>(
    state: &FedState,
    request: &Request<T>,
) -> Result<Arc<AuthenticatedPeer>, Status> {
    let chain = request
        .peer_certs()
        .ok_or_else(|| Status::unauthenticated("missing peer"))?;
    let (leaf, rest) = chain
        .split_first()
        .ok_or_else(|| Status::unauthenticated("missing leaf"))?;
    let current = state.current_peers();
    let (config, uri) = current.resolve_incoming_peer(leaf, rest).map_err(denied)?;
    let remote_ip = request
        .remote_addr()
        .ok_or_else(|| Status::unauthenticated("missing address"))?
        .ip();
    check_peer_source(&config, &remote_ip).map_err(denied)?;
    let mode = if uri.is_some() {
        AdmissionMode::Ca
    } else {
        AdmissionMode::Pin
    };
    let leaf_authority = LeafAuthority::from_certificate(leaf, mode).map_err(denied)?;
    let peer = Arc::new(AuthenticatedPeer {
        name: config.name,
        pin: leaf_authority.pin.clone(),
        uri,
        remote_ip,
        certificate_has_uri: !leaf_authority.uris.is_empty(),
        user: crate::node::user_from_cert(leaf.as_ref()).unwrap_or_default(),
        leaf_authority,
    });
    current
        .get_authenticated_peer_config(&peer)
        .map_err(denied)?;
    Ok(peer)
}

fn envelope(req: SubmitRequest, limit: usize) -> Result<FedEnvelope, Status> {
    if req.body.len() > limit {
        return Err(Status::resource_exhausted("body too large"));
    }
    if req.intent_id.is_empty()
        || req.intent_id.len() > 128
        || req.target.is_empty()
        || req.thread_id.is_empty()
    {
        return Err(Status::invalid_argument("invalid intent, target or thread"));
    }
    let mut origin = storage::Origin {
        node: req.asserted_origin,
        id: None,
        service: None,
        label: req.label,
    };
    match req.principal {
        Some(Principal::InstanceId(id)) => origin.id = Some(id),
        Some(Principal::Service(name)) => origin.service = Some(name),
        Some(Principal::Anonymous(name)) if origin.label.is_none() => origin.label = Some(name),
        _ => return Err(Status::invalid_argument("invalid principal")),
    }
    Ok(FedEnvelope {
        v: if req.service_only {
            SERVICE_ONLY_WIRE_VERSION
        } else {
            WIRE_VERSION
        },
        id: req.intent_id,
        origin,
        to: FedTarget {
            selection: None,
            r#ref: req.target,
            expires_at: req.expires_at,
        },
        body: String::from_utf8(req.body)
            .map_err(|_| Status::invalid_argument("expected UTF-8"))?,
        thread_id: req.thread_id,
        created_at: req.created_at,
        forwarded: None,
        attachments: Vec::new(),
    })
}

#[tonic::async_trait]
impl Messaging for Direct {
    async fn probe_awaited(
        &self,
        request: Request<wire::SubmitAwaitedRequest>,
    ) -> Result<Reply<wire::AwaitedCapability>, Status> {
        let source = peer(&self.0, &request)?;
        let cfg = self
            .0
            .current_peers()
            .get_authenticated_peer_config(&source)
            .map_err(denied)?;
        let mut response = Reply::new(wire::AwaitedCapability {
            supported: !cfg.leaf && !cfg.is_outbound(),
        });
        response.metadata_mut().insert(
            SELECTION_CAPABILITY,
            tonic::metadata::MetadataValue::from_static("1"),
        );
        Ok(response)
    }
    async fn submit_awaited(
        &self,
        request: Request<wire::SubmitAwaitedRequest>,
    ) -> Result<Reply<CommitReceipt>, Status> {
        super::awaited::submit_awaited(self.0.clone(), request).await
    }

    async fn lookup(
        &self,
        request: Request<wire::LookupRequest>,
    ) -> Result<Reply<CommitReceipt>, Status> {
        let source = peer(&self.0, &request)?;
        let receipt = receipts::lookup(&self.0, &source, request.into_inner())?;
        self.0
            .current_peers()
            .get_authenticated_peer_config(&source)
            .map_err(denied)?;
        super::awaited::binding(&self.0, &source, receipt).map(Reply::new)
    }

    async fn submit(
        &self,
        request: Request<SubmitRequest>,
    ) -> Result<Reply<CommitReceipt>, Status> {
        let source = peer(&self.0, &request)?;
        submit(self.0.clone(), source, request.into_inner(), None)
            .await
            .map(Reply::new)
    }
}

pub(super) async fn submit(
    state: Arc<FedState>,
    source: Arc<AuthenticatedPeer>,
    request: SubmitRequest,
    fence: Option<mail::KeyFence<'_>>,
) -> Result<CommitReceipt, Status> {
    submit_inner(state, source, request, fence, false, None).await
}

pub(super) async fn submit_watched(
    state: Arc<FedState>,
    source: Arc<AuthenticatedPeer>,
    request: SubmitRequest,
    selection: Option<LabelSelection>,
) -> Result<CommitReceipt, Status> {
    submit_inner(state, source, request, None, true, selection).await
}

async fn submit_inner(
    state: Arc<FedState>,
    source: Arc<AuthenticatedPeer>,
    mut request: SubmitRequest,
    fence: Option<mail::KeyFence<'_>>,
    watched: bool,
    selection: Option<LabelSelection>,
) -> Result<CommitReceipt, Status> {
    let proof = request.owner.take();
    let target = request.exact_target.take();
    let mut message = envelope(request, state.max_body)?;
    message.to.selection = selection;
    let workload = message.origin.service.clone();
    let origin = state
        .current_peers()
        .canonical_name(&source.name)
        .unwrap_or(&source.name)
        .to_owned();
    if message.origin.node != origin {
        return Err(Status::permission_denied(
            "origin does not match authenticated peer",
        ));
    }
    if message.to.r#ref.contains('@') {
        return Err(Status::invalid_argument(
            "direct submit requires a local target",
        ));
    }
    let mut receipt = CommitReceipt {
        origin,
        intent_id: message.id.clone(),
        acceptance: Acceptance::Unknown.into(),
        delivery: Delivery::Unknown.into(),
        ..Default::default()
    };
    let mark = match (&proof, &target) {
        (None, None) => None,
        (Some(p), Some(t)) => {
            let mark = crate::owner_attested_send::Mark::from_submit(p, t, &message);
            let authorized = p.actor.as_ref().is_some_and(|a| {
                crate::owner_attested_send::permits_actor(
                    &state.current_peers(),
                    &source,
                    workload.as_deref(),
                    &a.issuer,
                    &a.subject,
                )
            });
            if !authorized || mark.is_none() {
                receipt.acceptance = Acceptance::Refused.into();
                return Ok(receipt);
            }
            mark.map(Ok)
        }
        _ => {
            return Err(Status::invalid_argument(
                "owner and exact target required together",
            ))
        }
    };
    match fed_send_message(
        state.clone(),
        source.clone(),
        false,
        message,
        mark,
        None,
        fence,
        watched,
    )
    .await
    {
        Ok(result) => {
            receipt.commit_id = result
                .commit
                .ok_or_else(|| Status::internal("missing direct commit"))?;
            receipt.acceptance = Acceptance::Committed.into();
            receipt.delivery = delivery(result.delivery.outcome.as_deref()).into();
            receipt.workload = workload;
            receipt.actor = proof.and_then(|p| p.actor);
            receipt.exact_target = target;
        }
        Err(AppError::LabelResolution(failure)) => {
            receipt.acceptance = Acceptance::Refused.into();
            receipt.resolution_failure = Some(wire_failure(*failure)?);
        }
        Err(AppError::Unsupported(_)) => receipt.acceptance = Acceptance::Unsupported.into(),
        Err(AppError::AcceptanceGap | AppError::AcceptanceExpired(_)) => {
            receipt.acceptance = Acceptance::Gap.into();
        }
        Err(AppError::Conflict(_)) => return Err(Status::already_exists("intent conflict")),
        Err(
            AppError::OpDenied(_)
            | AppError::NotFound(_)
            | AppError::NotFoundDetail(_)
            | AppError::Gone { .. },
        ) if proof.is_some() || watched => receipt.acceptance = Acceptance::Refused.into(),
        Err(AppError::OpDenied(_) | AppError::PeerRejected(_) | AppError::UnknownPeer(_)) => {
            return Err(Status::permission_denied("peer or target denied"))
        }
        Err(AppError::RateLimited(_)) => return Err(Status::resource_exhausted("rate limit")),
        Err(AppError::NotFound(_) | AppError::NotFoundDetail(_)) => {
            return Err(Status::not_found("target"))
        }
        Err(AppError::Internal(_) | AppError::Unavailable(_)) => (),
        Err(_) => return Err(Status::invalid_argument("submission refused")),
    }
    state
        .current_peers()
        .get_authenticated_peer_config(&source)
        .map_err(denied)?;
    Ok(receipt)
}

pub(super) fn incoming(
    listener: tokio::net::TcpListener,
    state: Arc<FedState>,
) -> impl futures_util::Stream<
    Item = std::io::Result<tokio_rustls::server::TlsStream<tokio::net::TcpStream>>,
> {
    let tls = state.clone();
    TcpListenerStream::new(listener)
        .map(move |socket| {
            let state = tls.clone();
            async move {
                let socket = socket.ok()?;
                let acceptor = match state.get_tls_acceptor() {
                    Some(a) => a,
                    None => make_tls_acceptor(
                        &state.cert_chain(),
                        &state.key_der(),
                        state.current_peers(),
                    )
                    .ok()?,
                };
                let mut config = (**acceptor.config()).clone();
                config.alpn_protocols = vec![b"h2".to_vec()];
                let tls = tokio_rustls::TlsAcceptor::from(Arc::new(config));
                tokio::time::timeout(FED_SEND_CONNECT_TIMEOUT, tls.accept(socket))
                    .await
                    .ok()?
                    .ok()
            }
        })
        .buffer_unordered(32)
        .filter_map(|stream| async move { stream.map(Ok::<_, std::io::Error>) })
}

pub async fn serve(
    listener: tokio::net::TcpListener,
    state: Arc<FedState>,
) -> Result<(), tonic::transport::Error> {
    let incoming = incoming(listener, state.clone());
    let max = state.max_body.saturating_add(4096);
    let teams = crate::teams::rpc::teams_server::TeamsServer::new(super::teams::DirectTeams::new(
        state.clone(),
    ))
    .max_decoding_message_size(crate::teams::MAX_TEXT_BYTES + 8192);
    let controls = crate::teams::control_rpc::controls_server::ControlsServer::new(
        super::teams_control::DirectControls(state.clone()),
    )
    .max_decoding_message_size(8192);
    tonic::transport::Server::builder()
        .add_service(
            wire::awaited_replies_server::AwaitedRepliesServer::new(super::awaited::Direct(
                state.clone(),
            ))
            .max_decoding_message_size(4096),
        )
        .add_service(MessagingServer::new(Direct(state)).max_decoding_message_size(max))
        .add_service(teams)
        .add_service(controls)
        .serve_with_incoming(incoming)
        .await
}

fn delivery(outcome: Option<&str>) -> Delivery {
    match outcome {
        Some("delivered") => Delivery::Delivered,
        Some("queued") => Delivery::Queued,
        Some("accepted") => Delivery::Pending,
        Some("delivery_failed") => Delivery::Failed,
        Some("delivery_gap") => Delivery::Gap,
        _ => Delivery::Unknown,
    }
}
