use super::rpc::{
    controls_server::ControlsServer, decision_history_server::DecisionHistoryServer,
    requests_server::RequestsServer,
};
use super::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use subtle::ConstantTimeEq;
use tokio::sync::oneshot;
use tokio_stream::wrappers::TcpListenerStream;

pub const CLAUDE_PERMISSION_ACTION: &str = "claude_permission_request";
pub const CODEX_PERMISSION_ACTION: &str = "codex_permission_request";
pub type PermissionHookFrame = ClaudePermissionFrame;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaudePermissionFrame {
    pub action: String,
    pub request_id: String,
    pub revision: String,
    pub witness_binding: String,
    pub relation: i32,
    pub review_action: i32,
    pub resource: i32,
    pub resource_ref: String,
    pub allowed: Vec<i32>,
}

/// Adapter backing live `xmsg hook claude-permission` connections on `agent.sock`.
#[derive(Default)]
pub struct DaemonHookAdapter {
    pending: Mutex<HashMap<Vec<u8>, (Witness, oneshot::Sender<PermissionDecision>)>>,
}

impl DaemonHookAdapter {
    pub fn register(
        &self,
        request_id: Vec<u8>,
        witness: Witness,
    ) -> oneshot::Receiver<PermissionDecision> {
        let (tx, rx) = oneshot::channel();
        if let Ok(mut pending) = self.pending.lock() {
            pending.insert(request_id, (witness, tx));
        }
        rx
    }

    pub fn cancel(&self, request_id: &[u8]) {
        if let Ok(mut pending) = self.pending.lock() {
            pending.remove(request_id);
        }
    }
}

impl Adapter for DaemonHookAdapter {
    fn current(&self, request: &RequestRef) -> Option<Witness> {
        let pending = self.pending.lock().ok()?;
        let (witness, tx) = pending.get(&request.request_id)?;
        (!tx.is_closed()).then(|| witness.clone())
    }

    fn answer(
        &self,
        request: &RequestRef,
        expected: &Witness,
        choice: PermissionDecision,
    ) -> Answer {
        if !matches!(
            choice,
            PermissionDecision::AllowOnce | PermissionDecision::Deny
        ) {
            return Answer::Stale;
        }
        let Ok(mut pending) = self.pending.lock() else {
            return Answer::Unknown;
        };
        if !pending
            .get(&request.request_id)
            .is_some_and(|(witness, _)| witness == expected)
        {
            return Answer::Stale;
        }
        let (_, tx) = pending.remove(&request.request_id).unwrap();
        if tx.send(choice).is_err() {
            return Answer::Stale;
        }
        // Claude Code 2.1.347 PermissionRequest has no tool_use_id; applied outcome stays unknown.
        Answer::Unknown
    }
}

/// Daemon-owned generic Requests source for live Claude PermissionRequest hooks.
pub struct DaemonRequests {
    pub source_id: String,
    pub principal: Vec<u8>,
    pub target: DecisionTarget,
    pub source: Source,
    pub adapter: Arc<DaemonHookAdapter>,
}

impl DaemonRequests {
    pub fn open_for_node(node_name: &str) -> Result<Self, Status> {
        let adapter = Arc::new(DaemonHookAdapter::default());
        let principal = format!("owner@{node_name}").into_bytes();
        let target = DecisionTarget {
            selector: Some(decision_target::Selector::Endpoint(DecisionEndpoint {
                node: node_name.to_owned(),
                endpoint: "claude-hook".into(),
                state_epoch: "live".into(),
                incarnation: 1,
            })),
        };
        let db = Connection::open_in_memory().map_err(unavailable)?;
        let expected_principal = principal.clone();
        let authorize: Box<Authorize> = Box::new(move |peer| {
            (peer.0 == expected_principal).then(|| Access {
                fence: b"live".to_vec(),
                review: true,
                history: true,
                delegation: Some(peer.0.clone()),
            })
        });
        let source = Source::new(
            db,
            node_name.to_owned(),
            "claude-hook".into(),
            target.clone(),
            authorize,
            adapter.clone(),
        )?;
        Ok(Self {
            source_id: node_name.to_owned(),
            principal,
            target,
            source,
            adapter,
        })
    }

    pub async fn publish_frame(
        &self,
        frame: &ClaudePermissionFrame,
    ) -> Result<(RequestRef, oneshot::Receiver<PermissionDecision>), Status> {
        if !matches!(
            frame.action.as_str(),
            CLAUDE_PERMISSION_ACTION | CODEX_PERMISSION_ACTION
        ) {
            return Err(Status::invalid_argument("unexpected action"));
        }
        let request_id = hex::decode(&frame.request_id)
            .map_err(|_| Status::invalid_argument("invalid request_id"))?;
        let revision = hex::decode(&frame.revision)
            .map_err(|_| Status::invalid_argument("invalid revision"))?;
        let binding_bytes = hex::decode(&frame.witness_binding)
            .map_err(|_| Status::invalid_argument("invalid witness_binding"))?;
        let binding: [u8; 32] = binding_bytes
            .try_into()
            .map_err(|_| Status::invalid_argument("invalid witness_binding length"))?;
        let relation = WorkspaceRelation::try_from(frame.relation)
            .map_err(|_| Status::invalid_argument("invalid relation"))?;
        let resource_ref = hex::decode(&frame.resource_ref)
            .map_err(|_| Status::invalid_argument("invalid resource_ref"))?;
        let witness = Witness { binding, relation };
        let request = RequestRef {
            source_id: self.source_id.clone(),
            target: Some(self.target.clone()),
            request_id: request_id.clone(),
            revision,
        };
        let rx = self.adapter.register(request_id.clone(), witness);
        let res = self
            .source
            .publish(PendingRequest {
                request: Some(request.clone()),
                action: frame.review_action,
                capability: RequestCapability::Decide.into(),
                scope: Some(RequestScope {
                    resource: frame.resource,
                    extent: request_scope::Extent::SingleRequest.into(),
                    resource_ref,
                }),
                allowed: frame.allowed.clone(),
                ..Default::default()
            })
            .await;
        if let Err(err) = res {
            self.adapter.cancel(&request_id);
            return Err(err);
        }
        Ok((request, rx))
    }

    pub async fn withdraw(&self, request: RequestRef) {
        self.adapter.cancel(&request.request_id);
        let _ = self.source.remove(request).await;
    }
}

/// Binds the staged Requests gRPC listener on a loopback address only.
pub async fn bind_loopback(addr: std::net::SocketAddr) -> std::io::Result<tokio::net::TcpListener> {
    if !addr.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "requests-grpc-listen requires a loopback address",
        ));
    }
    tokio::net::TcpListener::bind(addr).await
}

/// Serves Requests, Controls, and DecisionHistory over an opt-in loopback gRPC listener.
pub async fn serve(
    listener: tokio::net::TcpListener,
    requests: Arc<DaemonRequests>,
    expected_token: String,
) -> Result<(), tonic::transport::Error> {
    let expected = Arc::new(expected_token.into_bytes());
    let bound_principal = Arc::new(requests.principal.clone());
    let auth = move |mut req: Request<()>| {
        let token = req
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "));
        #[cfg(test)]
        let token = token.or_else(|| {
            req.metadata()
                .get("x-fixture")
                .and_then(|v| v.to_str().ok())
        });
        let Some(provided) = token else {
            return Err(Status::unauthenticated("missing bearer token"));
        };
        if provided.as_bytes().len() != expected.len()
            || !bool::from(provided.as_bytes().ct_eq(&expected))
        {
            return Err(Status::unauthenticated("invalid bearer token"));
        }
        // Principal is bound at startup from daemon identity; wire headers never supply it.
        req.extensions_mut()
            .insert(Peer(bound_principal.as_ref().clone()));
        Ok(req)
    };
    tonic::transport::Server::builder()
        .add_service(RequestsServer::with_interceptor(
            requests.source.clone(),
            auth.clone(),
        ))
        .add_service(ControlsServer::with_interceptor(
            requests.source.clone(),
            auth.clone(),
        ))
        .add_service(DecisionHistoryServer::with_interceptor(
            requests.source.clone(),
            auth,
        ))
        .serve_with_incoming(TcpListenerStream::new(listener))
        .await
}
