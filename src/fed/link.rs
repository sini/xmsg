//! One protected mail operation per outbound attachment. No generic relay payloads.
use super::*;
use crate::e2e::suite::{self, EnvelopeKind, SecretKeyBytes};
use crate::pairing::{
    auth::{Operation, Resource},
    ceremony, codec,
};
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

// Supplied by the endpoint's trusted enrollment, never learned from an Attach frame.
pub struct Evidence {
    pub certificate: Vec<u8>,
    pub encryption_key: [u8; 32],
}
pub struct Keys {
    pub local: SecretKeyBytes,
    pub remote: Evidence,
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
    if let Some(call) = request {
        aad.extend_from_slice(&call.signature);
    }
    aad
}

fn seal(
    state: &FedState,
    recipient: &Evidence,
    kind: EnvelopeKind,
    aad: &[u8],
    payload: &impl Message,
) -> Result<Protected, Status> {
    let (encapsulated_key, ciphertext) = suite::seal(
        &recipient.encryption_key,
        kind,
        aad,
        &payload.encode_to_vec(),
    )
    .map_err(|_| denied())?;
    let signer = ceremony::ed25519_keypair_from_der(&state.key_der(), &state.cert_chain()[0])
        .map_err(|_| denied())?;
    let signature = signer
        .sign(&suite::signing_payload(aad, &encapsulated_key, &ciphertext))
        .as_ref()
        .to_vec();
    Ok(Protected {
        encapsulated_key,
        ciphertext,
        signature,
    })
}

fn open<M: Message + Default>(
    keys: &Keys,
    kind: EnvelopeKind,
    aad: &[u8],
    sealed: &Protected,
) -> Result<M, Status> {
    let spki = ceremony::spki_der_from_cert(&keys.remote.certificate).map_err(|_| denied())?;
    let public = codec::extract_ed25519_pubkey(&spki).map_err(|_| denied())?;
    suite::verify_envelope(
        &public,
        aad,
        &sealed.encapsulated_key,
        &sealed.ciphertext,
        &sealed.signature,
    )
    .map_err(|_| denied())?;
    let bytes = suite::open(
        &keys.local,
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
    let pin = config.pin.ok_or_else(denied)?;
    let connector =
        make_tls_connector(&state.cert_chain()[0], &state.key_der(), &pin).map_err(|_| denied())?;
    let mut config_tls = (**connector.config()).clone();
    config_tls.alpn_protocols = vec![b"h2".to_vec()];
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config_tls));
    let channel = Endpoint::from_static("http://link.invalid")
        .timeout(ATTEMPT)
        .connect_with_connector(tower::service_fn(move |_| {
            let address = config.address.clone();
            let tls = tls.clone();
            async move {
                let stream = tokio::net::TcpStream::connect(address).await?;
                tls.connect("link.invalid".try_into().unwrap(), stream)
                    .await
                    .map(hyper_util::rt::TokioIo::new)
            }
        }))
        .await
        .map_err(|_| unavailable())?;
    Ok(LinkClient::new(channel).max_decoding_message_size(state.max_body.saturating_add(8192)))
}

pub enum Role {
    Hub { destination: String },
    Destination { hub: String, keys: Keys },
}

struct Service {
    state: Arc<FedState>,
    role: Role,
    slots: tokio::sync::Semaphore,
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
        .ok_or_else(denied)?
        .to_owned())
}

fn enrolled(state: &FedState, remote: &Evidence) -> Result<Arc<AuthenticatedPeer>, Status> {
    let peers = state.current_peers();
    let cert = CertificateDer::from(remote.certificate.as_slice());
    let (cfg, uri) = peers
        .resolve_incoming_peer(&cert, &[])
        .map_err(|_| denied())?;
    // A hub's IP is no evidence of the original presenter's network.
    if cfg.from.is_some() || uri.is_some() || cfg.pin.is_none() {
        return Err(denied());
    }
    let leaf_authority =
        LeafAuthority::from_certificate(&cert, AdmissionMode::Pin).map_err(|_| denied())?;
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
        let Role::Destination { hub, keys } = &self.role else {
            return Err(denied());
        };
        let hop = messaging::peer(&self.state, &req)?;
        if authorize(&self.state, &hop, Operation::Relayed)? != *hub {
            return Err(denied());
        }
        let (route, request) = validate(req.get_ref())?;
        if route.destination != canonical(&self.state.cert_chain()[0])?
            || route.origin != canonical(&keys.remote.certificate)?
        {
            return Err(denied());
        }
        let source = enrolled(&self.state, &keys.remote)?;
        let intent: SubmitRequest =
            open(keys, EnvelopeKind::Message, &binding(route, None), request)?;
        if intent.asserted_origin != route.origin {
            return Err(denied());
        }
        let receipt = messaging::submit(
            self.state.clone(),
            source,
            intent,
            route.method() == Method::Reconcile,
        )
        .await?;
        let sealed = seal(
            &self.state,
            &keys.remote,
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
    let incoming = messaging::incoming(listener, state.clone());
    let max = state.max_body.saturating_add(8192);
    let service = Service {
        state,
        role,
        slots: tokio::sync::Semaphore::new(16),
    };
    Server::builder()
        .add_service(LinkServer::new(service).max_decoding_message_size(max))
        .serve_with_incoming(incoming)
        .await
}

pub fn protect(
    state: &FedState,
    destination: &Evidence,
    request: &SubmitRequest,
    method: Method,
) -> Result<MailCall, Status> {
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
        destination: canonical(&destination.certificate)?,
        incarnation,
        call_id: 1,
        method: method.into(),
        expires_unix_ms: now_ms() + 5000,
    };
    let sealed = seal(
        state,
        destination,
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
    keys: &Keys,
    call: &MailCall,
    result: &MailResult,
    intent: &SubmitRequest,
) -> Result<CommitReceipt, Status> {
    let (route, request) = validate(call)?;
    if result.route.as_ref() != Some(route)
        || route.destination != canonical(&keys.remote.certificate)?
    {
        return Err(denied());
    }
    let receipt: CommitReceipt = open(
        keys,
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
            let call = protect(state, &keys.remote, intent, method)?;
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
            verify(keys, &call, &reply, intent)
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
