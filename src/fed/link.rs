//! One protected mail operation per outbound attachment. No generic relay payloads.
use super::*;
use crate::e2e::suite::{self, EnvelopeKind};
use crate::e2e::transcript::RecordPayload;
pub mod controls;
mod enrollment;
use crate::pairing::auth::{Operation, Resource};
use enrollment::Active;
pub use enrollment::{dry_run, Keys};
use messaging::wire::{CommitReceipt, SubmitRequest};
use prost::Message;
use tokio::time::timeout;
use tonic::{
    transport::{Channel, Endpoint, Server},
    Request, Response as Reply, Status,
};

pub mod wire {
    tonic::include_proto!("xmsg.federation.v1");
}
use wire::{
    link_client::LinkClient,
    link_server::{Link, LinkServer},
    MailCall, MailResult, Method, Protected, Routing,
};

const ATTEMPT: Duration = Duration::from_secs(5);
const MAX_ATTEMPTS: u32 = 4;

fn denied() -> Status {
    Status::permission_denied("link evidence or policy mismatch")
}
fn unavailable() -> Status {
    Status::unavailable("mail link unavailable")
}
fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn canonical(cert: &[u8]) -> Result<String, Status> {
    crate::node::node_name_from_cert(cert).map_err(|_| denied())
}

fn binding(route: &Routing, request: Option<&Protected>) -> Vec<u8> {
    let mut aad = b"xmsg.federation.v1/mail\0".to_vec();
    aad.push(u8::from(request.is_some()));
    for name in [&route.origin, &route.destination] {
        aad.extend_from_slice(&(name.len() as u32).to_be_bytes());
        aad.extend_from_slice(name.as_bytes());
    }
    aad.extend_from_slice(&route.incarnation);
    aad.extend_from_slice(&route.call_id.to_be_bytes());
    aad.extend_from_slice(&route.method.to_be_bytes());
    aad.extend_from_slice(&route.expires_unix_ms.to_be_bytes());
    aad.extend_from_slice(&route.source_generation.to_be_bytes());
    aad.extend_from_slice(&route.destination_generation.to_be_bytes());
    if let Some(call) = request {
        aad.extend_from_slice(&call.signature);
    }
    aad
}

fn seal(
    keys: &Active,
    kind: EnvelopeKind,
    aad: &[u8],
    payload: &impl Message,
) -> Result<Protected, Status> {
    let (encapsulated_key, ciphertext) =
        suite::seal(&keys.remote.kem_pk, kind, aad, &payload.encode_to_vec())
            .map_err(|_| denied())?;
    let signature = suite::sign_envelope(&keys.signing, aad, &encapsulated_key, &ciphertext)
        .map_err(|_| denied())?;
    Ok(Protected {
        encapsulated_key,
        ciphertext,
        signature,
    })
}

fn open<M: Message + Default>(
    keys: &Active,
    kind: EnvelopeKind,
    aad: &[u8],
    sealed: &Protected,
) -> Result<M, Status> {
    suite::verify_envelope(
        &keys.remote.sig_pk,
        aad,
        &sealed.encapsulated_key,
        &sealed.ciphertext,
        &sealed.signature,
    )
    .map_err(|_| denied())?;
    let bytes = suite::open(
        &keys.decryption,
        &sealed.encapsulated_key,
        kind,
        aad,
        &sealed.ciphertext,
    )
    .map_err(|_| denied())?;
    M::decode(bytes.as_slice()).map_err(|_| denied())
}

fn validate(call: &MailCall) -> Result<(&Routing, &Protected), Status> {
    let route = call.route.as_ref().ok_or_else(denied)?;
    let sealed = call.request.as_ref().ok_or_else(denied)?;
    let left = route.expires_unix_ms.saturating_sub(now_ms());
    if route.incarnation.len() != 16
        || route.source_generation == 0
        || route.destination_generation == 0
        || route.call_id == 0
        || route.method() == Method::Unspecified
        || !(1..=10_000).contains(&left)
        || sealed.signature.len() != 64
        || sealed.encapsulated_key.len() != 32
    {
        return Err(denied());
    }
    Ok((route, sealed))
}

async fn dial(state: &FedState, name: &str) -> Result<LinkClient<Channel>, Status> {
    let config = state
        .current_peers()
        .get_peer_config(name)
        .ok_or_else(denied)?;
    let connector = make_tls_connector_for_peer(state, &config).map_err(|_| denied())?;
    let mut config_tls = (**connector.config()).clone();
    config_tls.alpn_protocols = vec![b"h2".to_vec()];
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config_tls));
    let peer_name = config.name.clone();
    let channel = Endpoint::from_static("http://link.invalid")
        .timeout(ATTEMPT)
        .connect_with_connector(tower::service_fn(move |_| {
            let address = config.address.clone();
            let tls = tls.clone();
            async move {
                let stream = crate::backoff::connect_tcp_with_retry(address).await?;
                tls.connect("link.invalid".try_into().unwrap(), stream)
                    .await
                    .map(hyper_util::rt::TokioIo::new)
            }
        }))
        .await
        .map_err(|e| {
            state.log_outbound_dial_failure(
                &peer_name,
                &AppError::PeerUnreachable(format!("federation link to {peer_name}: {e}")),
            );
            unavailable()
        })?;
    state.clear_outbound_dial_failure(&peer_name);
    Ok(LinkClient::new(channel).max_decoding_message_size(state.max_body.saturating_add(8192)))
}

pub enum Role {
    Hub { destination: String },
    Destination { hub: String, keys: Keys },
    MultiHubDestination { hubs: Vec<String>, keys: Keys },
}

impl Role {
    pub(super) fn destination(&self) -> Option<(&[String], &Keys)> {
        match self {
            Self::Hub { .. } => None,
            Self::Destination { hub, keys } => Some((std::slice::from_ref(hub), keys)),
            Self::MultiHubDestination { hubs, keys } => Some((hubs.as_slice(), keys)),
        }
    }
}

struct Service {
    state: Arc<FedState>,
    role: Role,
    slots: tokio::sync::Semaphore,
    controls_enabled: bool,
    control_socket: Option<std::path::PathBuf>,
}

fn authorize(state: &FedState, peer: &AuthenticatedPeer, op: Operation) -> Result<String, Status> {
    let peers = state.current_peers();
    let policy = peers
        .get_authenticated_peer_config(peer)
        .map_err(|_| denied())?;
    check_peer_source(&policy, &peer.remote_ip).map_err(|_| denied())?;
    if policy.targets.is_some() || !policy.principals.is_empty() {
        return Err(denied());
    }
    state
        .authorize_peer_op(&peers, peer, op, &Resource::default())
        .map_err(|_| denied())?;
    Ok(peers
        .canonical_name(&peer.name)
        .unwrap_or(&peer.name)
        .to_owned())
}

fn enrolled(state: &FedState, remote: &RecordPayload) -> Result<Arc<AuthenticatedPeer>, Status> {
    let peers = state.current_peers();
    let cert = CertificateDer::from(remote.cert_chain.first().ok_or_else(denied)?.as_slice());
    let chain = remote.cert_chain[1..]
        .iter()
        .map(|c| CertificateDer::from(c.as_slice()))
        .collect::<Vec<_>>();
    let (cfg, uri) = peers
        .resolve_incoming_peer(&cert, &chain)
        .map_err(|_| denied())?;
    // A hub's IP is no evidence of the original presenter's network.
    if cfg.from.is_some()
        || peers.get(&cfg.name).is_none()
        || !cfg.allow.iter().any(|op| op == "send")
    {
        return Err(denied());
    }
    let leaf_authority = LeafAuthority::from_certificate(
        &cert,
        if uri.is_some() {
            AdmissionMode::Ca
        } else {
            AdmissionMode::Pin
        },
    )
    .map_err(|_| denied())?;
    let peer = Arc::new(AuthenticatedPeer {
        name: cfg.name,
        pin: leaf_authority.pin.clone(),
        uri,
        user: crate::node::user_from_cert(&cert).unwrap_or_default(),
        certificate_has_uri: !leaf_authority.uris.is_empty(),
        leaf_authority,
        remote_ip: std::net::Ipv4Addr::UNSPECIFIED.into(),
    });
    peers
        .get_authenticated_peer_config(&peer)
        .map_err(|_| denied())?;
    Ok(peer)
}

#[tonic::async_trait]
impl Link for Service {
    type AttachStream = tokio_stream::Once<Result<MailResult, Status>>;

    type AttachControlStream = tokio_stream::Once<Result<wire::ControlResult, Status>>;

    async fn attach_control(
        &self,
        req: Request<tonic::Streaming<wire::ControlCall>>,
    ) -> Result<Reply<Self::AttachControlStream>, Status> {
        if !self.controls_enabled {
            return Err(Status::unimplemented("protected controls unavailable"));
        }
        let _permit = self
            .slots
            .try_acquire()
            .map_err(|_| Status::resource_exhausted("link busy"))?;
        let Role::Hub { destination } = &self.role else {
            return Err(denied());
        };
        let peer = messaging::peer(&self.state, &req)?;
        let origin = authorize(&self.state, &peer, Operation::Forward)?;
        let mut stream = req.into_inner();
        let answer = timeout(ATTEMPT, async {
            let call = stream.message().await?.ok_or_else(denied)?;
            if stream.message().await?.is_some() {
                return Err(denied());
            }
            let (route, _) = controls::validate_call(&call)?;
            let peers = self.state.current_peers();
            let cfg = peers.get_peer_config(destination).ok_or_else(denied)?;
            if route.origin != origin
                || peers.canonical_name(&cfg.name) != Some(&route.destination)
                || !cfg.allow.iter().any(|op| op == "send")
                || cfg.targets.is_some()
            {
                return Err(denied());
            }
            let mut client = dial(&self.state, destination).await?;
            authorize(&self.state, &peer, Operation::Forward)?;
            let result = client.forward_control(call).await?.into_inner();
            Ok(result)
        })
        .await
        .map_err(|_| unavailable())??;
        Ok(Reply::new(tokio_stream::once(Ok(answer))))
    }

    async fn forward_control(
        &self,
        req: Request<wire::ControlCall>,
    ) -> Result<Reply<wire::ControlResult>, Status> {
        if !self.controls_enabled {
            return Err(Status::unimplemented("protected controls unavailable"));
        }
        let _permit = self
            .slots
            .try_acquire()
            .map_err(|_| Status::resource_exhausted("link busy"))?;
        let Some((hubs, keys)) = self.role.destination() else {
            return Err(denied());
        };
        let hop = messaging::peer(&self.state, &req)?;
        let hop_name = authorize(&self.state, &hop, Operation::Relayed)?;
        if !hubs.iter().any(|h| h == &hop_name) {
            return Err(denied());
        }
        let (route, _) = controls::validate_call(req.get_ref())?;
        let active = keys.active(
            &self.state,
            Some(route.destination_generation),
            Some(route.source_generation),
        )?;
        let origin_peer = enrolled(&self.state, &active.remote)?;
        let opened = controls::Opened::receive(&self.state, keys, &hop_name, &hop, req.get_ref())?;
        if let Some(wire::control_input::Operation::Probe(probe)) =
            opened.input().operation.as_ref()
        {
            let probe = probe.clone();
            return Ok(Reply::new(opened.respond_probe(
                &self.state,
                keys,
                &probe,
            )?));
        }
        let Some(socket) = self.control_socket.clone() else {
            return Err(Status::unimplemented(
                "protected controls execution unavailable",
            ));
        };
        {
            let peers = self.state.current_peers();
            let origin_cfg = peers
                .get_authenticated_peer_config(&origin_peer)
                .map_err(|_| denied())?;
            if let Some(targets) = &origin_cfg.targets {
                if let Some(session_id) = opened.target_session() {
                    if !targets.iter().any(|t| t == session_id) {
                        return Err(denied());
                    }
                }
            }
        }
        let remote = opened.remote_caller()?;
        tracing::debug!(
            carrier = %hop.name,
            call_id = opened.route().call_id,
            "link forwarded session control"
        );
        let op = match opened.session_control_op()? {
            Ok(op) => op,
            Err(failure_result) => {
                return Ok(Reply::new(opened.respond(
                    &self.state,
                    keys,
                    failure_result,
                )?));
            }
        };
        let frame = crate::client::session_controls::SessionControlFrame {
            session_control: op,
            caller_context: None,
            remote: Some(remote),
        };
        let mut payload = serde_json::to_vec(&frame).map_err(|_| denied())?;
        payload.push(b'\n');
        let line = tokio::task::spawn_blocking(move || {
            crate::mission_control::executor_wire::exchange_line(
                &socket,
                &payload,
                64 * 1024,
                ATTEMPT,
                || true,
                || {},
            )
        })
        .await
        .map_err(|_| unavailable())?
        .map_err(|err| match err {
            crate::mission_control::executor_wire::ExchangeError::Unreachable
            | crate::mission_control::executor_wire::ExchangeError::Unattested => unavailable(),
            _ => denied(),
        })?;
        let reply: crate::client::session_controls::SessionControlReply =
            serde_json::from_slice(&line).map_err(|_| denied())?;
        let result = match reply {
            crate::client::session_controls::SessionControlReply::Ok { result } => {
                controls::command_result_from_client(result)
            }
            crate::client::session_controls::SessionControlReply::Error { .. } => {
                return Err(denied());
            }
        };
        // Recheck origin enrollment before releasing any result (especially Commit/Lookup).
        let _ = enrolled(&self.state, &active.remote)?;
        let response = opened.respond(&self.state, keys, result)?;
        Ok(Reply::new(response))
    }

    async fn exchange_keys(
        &self,
        req: Request<wire::KeyPublication>,
    ) -> Result<Reply<wire::KeyPublication>, Status> {
        enrollment::exchange(self, req).await
    }

    async fn attach(
        &self,
        req: Request<tonic::Streaming<MailCall>>,
    ) -> Result<Reply<Self::AttachStream>, Status> {
        let _permit = self
            .slots
            .try_acquire()
            .map_err(|_| Status::resource_exhausted("link busy"))?;
        let Role::Hub { destination } = &self.role else {
            return Err(denied());
        };
        let peer = messaging::peer(&self.state, &req)?;
        let origin = authorize(&self.state, &peer, Operation::Forward)?;
        let mut stream = req.into_inner();
        let answer = timeout(ATTEMPT, async {
            let call = stream.message().await?.ok_or_else(denied)?;
            if stream.message().await?.is_some() {
                return Err(denied());
            }
            let (route, _) = validate(&call)?;
            let peers = self.state.current_peers();
            let cfg = peers.get_peer_config(destination).ok_or_else(denied)?;
            if route.origin != origin
                || peers.canonical_name(&cfg.name) != Some(&route.destination)
                || !cfg.allow.iter().any(|op| op == "send")
                || cfg.targets.is_some()
            {
                return Err(denied());
            }
            let mut client = dial(&self.state, destination).await?;
            authorize(&self.state, &peer, Operation::Forward)?;
            let result = client.forward(call).await?.into_inner();
            Ok(result)
        })
        .await
        .map_err(|_| unavailable())??;
        Ok(Reply::new(tokio_stream::once(Ok(answer))))
    }

    async fn forward(&self, req: Request<MailCall>) -> Result<Reply<MailResult>, Status> {
        let _permit = self
            .slots
            .try_acquire()
            .map_err(|_| Status::resource_exhausted("link busy"))?;
        let Some((hubs, keys)) = self.role.destination() else {
            return Err(denied());
        };
        let hop = messaging::peer(&self.state, &req)?;
        let hop_name = authorize(&self.state, &hop, Operation::Relayed)?;
        if !hubs.iter().any(|h| h == &hop_name) {
            return Err(denied());
        }
        let (route, request) = validate(req.get_ref())?;
        let active = keys.active(
            &self.state,
            Some(route.destination_generation),
            Some(route.source_generation),
        )?;
        if route.destination != canonical(&self.state.cert_chain()[0])?
            || route.origin != canonical(&active.remote.cert_chain[0])?
        {
            return Err(denied());
        }
        let source = enrolled(&self.state, &active.remote)?;
        let intent: SubmitRequest = open(
            &active,
            EnvelopeKind::Message,
            &binding(route, None),
            request,
        )?;
        if intent.asserted_origin != route.origin {
            return Err(denied());
        }
        let receipt = messaging::submit(
            self.state.clone(),
            source,
            intent,
            Some(mail::KeyFence {
                issuer: &route.origin,
                audience: &route.destination,
                source_generation: route.source_generation,
                destination_generation: route.destination_generation,
                expires: active.local.expires_at.min(active.remote.expires_at),
                lookup_only: route.method() == Method::Reconcile,
            }),
        )
        .await?;
        let active = keys.active(
            &self.state,
            Some(route.destination_generation),
            Some(route.source_generation),
        )?;
        let sealed = seal(
            &active,
            EnvelopeKind::Status,
            &binding(route, Some(request)),
            &receipt,
        )?;
        Ok(Reply::new(MailResult {
            route: Some(route.clone()),
            receipt: Some(sealed),
        }))
    }
}

pub async fn serve(
    listener: tokio::net::TcpListener,
    state: Arc<FedState>,
    role: Role,
) -> Result<(), tonic::transport::Error> {
    serve_with_controls(listener, state, role, false).await
}

pub async fn serve_with_controls(
    listener: tokio::net::TcpListener,
    state: Arc<FedState>,
    role: Role,
    controls_enabled: bool,
) -> Result<(), tonic::transport::Error> {
    serve_with_controls_executor(listener, state, role, controls_enabled, None).await
}

pub async fn serve_with_controls_executor(
    listener: tokio::net::TcpListener,
    state: Arc<FedState>,
    role: Role,
    controls_enabled: bool,
    control_socket: Option<std::path::PathBuf>,
) -> Result<(), tonic::transport::Error> {
    let incoming = messaging::incoming(listener, state.clone());
    let max = state.max_body.saturating_add(8192);
    let service = Service {
        state,
        role,
        slots: tokio::sync::Semaphore::new(16),
        controls_enabled,
        control_socket: controls_enabled.then_some(control_socket).flatten(),
    };
    Server::builder()
        .add_service(LinkServer::new(service).max_decoding_message_size(max))
        .serve_with_incoming(incoming)
        .await
}

pub fn protect(
    state: &FedState,
    keys: &Keys,
    request: &SubmitRequest,
    method: Method,
) -> Result<MailCall, Status> {
    let active = keys.active(state, None, None)?;
    let origin = canonical(&state.cert_chain()[0])?;
    if request.asserted_origin != origin
        || request.body.len() > state.max_body
        || method == Method::Unspecified
    {
        return Err(denied());
    }
    let mut incarnation = vec![0; 16];
    getrandom::fill(&mut incarnation).map_err(|_| unavailable())?;
    let route = Routing {
        origin,
        destination: canonical(&active.remote.cert_chain[0])?,
        source_generation: active.local.gen,
        destination_generation: active.remote.gen,
        incarnation,
        call_id: 1,
        method: method.into(),
        expires_unix_ms: now_ms() + 5000,
    };
    let sealed = seal(
        &active,
        EnvelopeKind::Message,
        &binding(&route, None),
        request,
    )?;
    Ok(MailCall {
        route: Some(route),
        request: Some(sealed),
    })
}

pub fn verify(
    state: &FedState,
    keys: &Keys,
    call: &MailCall,
    result: &MailResult,
    intent: &SubmitRequest,
) -> Result<CommitReceipt, Status> {
    let (route, request) = validate(call)?;
    let active = keys.active(
        state,
        Some(route.source_generation),
        Some(route.destination_generation),
    )?;
    if result.route.as_ref() != Some(route)
        || route.destination != canonical(&active.remote.cert_chain[0])?
    {
        return Err(denied());
    }
    let receipt: CommitReceipt = open(
        &active,
        EnvelopeKind::Status,
        &binding(route, Some(request)),
        result.receipt.as_ref().ok_or_else(denied)?,
    )?;
    if receipt.origin != intent.asserted_origin || receipt.intent_id != intent.intent_id {
        return Err(denied());
    }
    Ok(receipt)
}

pub async fn submit(
    state: &FedState,
    hub: &str,
    keys: &Keys,
    intent: &SubmitRequest,
) -> Result<CommitReceipt, Status> {
    exchange(state, hub, keys, intent, Method::Submit, |_| false).await
}

pub async fn reconcile(
    state: &FedState,
    hub: &str,
    keys: &Keys,
    intent: &SubmitRequest,
) -> Result<CommitReceipt, Status> {
    exchange(state, hub, keys, intent, Method::Reconcile, |_| false).await
}

#[cfg(feature = "test-hooks")]
pub async fn interrupt_stream(
    state: &FedState,
    hub: &str,
    keys: &Keys,
    intent: &SubmitRequest,
    drop_reply: impl FnMut(&MailCall) -> bool,
) -> Result<CommitReceipt, Status> {
    exchange(state, hub, keys, intent, Method::Submit, drop_reply).await
}

async fn exchange(
    state: &FedState,
    hub: &str,
    keys: &Keys,
    intent: &SubmitRequest,
    mut method: Method,
    mut drop_reply: impl FnMut(&MailCall) -> bool,
) -> Result<CommitReceipt, Status> {
    for attempt in 0..MAX_ATTEMPTS {
        if attempt > 0 {
            let cap = (50u64 << (attempt - 1)).min(200);
            let jitter = getrandom::u32().map_err(|_| unavailable())? as u64 % (cap / 2 + 1);
            tokio::time::sleep(Duration::from_millis(cap / 2 + jitter)).await;
        }
        let result = timeout(ATTEMPT, async {
            let mut client = dial(state, hub).await?;
            let call = protect(state, keys, intent, method)?;
            method = Method::Reconcile;
            let mut stream = client
                .attach(tokio_stream::once(call.clone()))
                .await?
                .into_inner();
            if drop_reply(&call) {
                drop(stream);
                return Err(unavailable());
            }
            let reply = stream.message().await?.ok_or_else(unavailable)?;
            let route = call.route.as_ref().ok_or_else(denied)?;
            let latest = keys.active(state, None, None)?;
            if latest.local.gen != route.source_generation
                || latest.remote.gen != route.destination_generation
            {
                return Err(unavailable());
            }
            verify(state, keys, &call, &reply, intent)
        })
        .await;
        match result {
            Ok(Ok(receipt)) => return Ok(receipt),
            Ok(Err(error))
                if !matches!(
                    error.code(),
                    tonic::Code::Unavailable
                        | tonic::Code::Unknown
                        | tonic::Code::Cancelled
                        | tonic::Code::DeadlineExceeded
                        | tonic::Code::Internal
                ) =>
            {
                return Err(error)
            }
            _ => (),
        }
    }
    Err(unavailable())
}
