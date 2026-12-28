use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use tonic::{Request, Response, Status};

use super::super::{authority::Scope, upstream::ReadHub};
use super::{
    denied,
    history::{BodiesRequest, BodiesResponse, BodyContent, BodyQuery, BodyResult, BodyStatus},
    Access, Reads,
};
use crate::observe_collector_net::Error as FetchError;
use crate::recipient_body::Receipt;
use prost::Message;

pub(crate) const MAX_BODIES_ITEMS: usize = 32;
pub(crate) const MAX_ITEM_ID_BYTES: usize = 128;
pub(crate) const MAX_MESSAGE_ID_BYTES: usize = 256;
pub(crate) const MAX_INPUT_BYTES: usize = 16 * 1024;
pub(crate) const MAX_OUTPUT_BYTES: usize = 256 * 1024;

#[allow(dead_code)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum BodyFetchOutcome {
    Ok(BodyContent),
    CaptureDisabled,
    RateLimited,
    Deferred,
    NotFound,
    Unsupported,
    Unavailable,
}

pub(crate) trait BodySource: Send + Sync {
    fn fetch<'a>(
        &'a self,
        node: &'a str,
        scope: &'a Scope,
        message_id: &'a str,
        seq: Option<i64>,
        receipt: Option<&'a Receipt>,
        public_only: bool,
    ) -> Pin<Box<dyn Future<Output = BodyFetchOutcome> + Send + 'a>>;
}

#[allow(dead_code)]
pub(crate) struct ReadHubBodySource {
    pub(crate) hub: Arc<ReadHub>,
    pub(crate) sender_issuer: String,
    pub(crate) sender_subject: String,
    pub(crate) owner_attested_outbound: bool,
}

impl BodySource for ReadHubBodySource {
    fn fetch<'a>(
        &'a self,
        node: &'a str,
        scope: &'a Scope,
        message_id: &'a str,
        seq: Option<i64>,
        receipt: Option<&'a Receipt>,
        public_only: bool,
    ) -> Pin<Box<dyn Future<Output = BodyFetchOutcome> + Send + 'a>> {
        Box::pin(async move {
            let masked = HashSet::new();
            let scopes = std::slice::from_ref(scope);
            if let Some(receipt) = receipt {
                if !self.owner_attested_outbound {
                    return BodyFetchOutcome::CaptureDisabled;
                }
                let res = self
                    .hub
                    .fetch_sender_message_body(
                        &receipt.recipient,
                        &self.sender_issuer,
                        &self.sender_subject,
                        node,
                        message_id,
                        "grpc",
                    )
                    .await;
                return match res {
                    Ok(resp) => match resp.body {
                        Some(body) => BodyFetchOutcome::Ok(BodyContent {
                            text: body.text.into_bytes(),
                            truncated: body.truncated,
                        }),
                        None => BodyFetchOutcome::NotFound,
                    },
                    Err(super::super::request::Code::CaptureDisabled) => {
                        BodyFetchOutcome::CaptureDisabled
                    }
                    Err(super::super::request::Code::RateLimited) => BodyFetchOutcome::RateLimited,
                    Err(super::super::request::Code::Deferred) => BodyFetchOutcome::Deferred,
                    Err(super::super::request::Code::NotFoundOrDenied) => {
                        BodyFetchOutcome::NotFound
                    }
                    Err(super::super::request::Code::Unsupported) => BodyFetchOutcome::Unsupported,
                    Err(_) => BodyFetchOutcome::Unavailable,
                };
            }
            if let Some(seq) = seq {
                let res = self
                    .hub
                    .fetch_transcript(
                        scopes,
                        node,
                        message_id,
                        Some(seq.saturating_sub(1)),
                        &masked,
                    )
                    .await
                    .map(|r| r.replies.into_iter().find(|item| item.seq == seq));
                return match res {
                    Ok(Some(reply)) => BodyFetchOutcome::Ok(BodyContent {
                        text: reply.text.into_bytes(),
                        truncated: reply.truncated,
                    }),
                    Ok(None) => BodyFetchOutcome::NotFound,
                    Err(super::super::request::Code::CaptureDisabled) => {
                        BodyFetchOutcome::CaptureDisabled
                    }
                    Err(super::super::request::Code::RateLimited) => BodyFetchOutcome::RateLimited,
                    Err(super::super::request::Code::Deferred) => BodyFetchOutcome::Deferred,
                    Err(super::super::request::Code::NotFoundOrDenied) => {
                        BodyFetchOutcome::NotFound
                    }
                    Err(super::super::request::Code::Unsupported) => BodyFetchOutcome::Unsupported,
                    Err(_) => BodyFetchOutcome::Unavailable,
                };
            }
            if public_only {
                return match self.hub.fetch_public_message_body(node, message_id).await {
                    Some(resp) => BodyFetchOutcome::Ok(BodyContent {
                        text: resp.body.text.into_bytes(),
                        truncated: resp.body.truncated,
                    }),
                    None => BodyFetchOutcome::NotFound,
                };
            }
            let res = self
                .hub
                .fetch_message_body(scopes, node, message_id, &masked)
                .await;
            match res {
                Ok(resp) => match resp.body {
                    Some(body) => BodyFetchOutcome::Ok(BodyContent {
                        text: body.text.into_bytes(),
                        truncated: body.truncated,
                    }),
                    None => BodyFetchOutcome::NotFound,
                },
                Err(super::super::request::Code::CaptureDisabled) => {
                    BodyFetchOutcome::CaptureDisabled
                }
                Err(super::super::request::Code::RateLimited) => BodyFetchOutcome::RateLimited,
                Err(super::super::request::Code::Deferred) => BodyFetchOutcome::Deferred,
                Err(super::super::request::Code::NotFoundOrDenied) => BodyFetchOutcome::NotFound,
                Err(super::super::request::Code::Unsupported) => BodyFetchOutcome::Unsupported,
                Err(_) => BodyFetchOutcome::Unavailable,
            }
        })
    }
}

#[allow(dead_code)]
pub(crate) fn map_fetch_error(err: FetchError) -> BodyFetchOutcome {
    match err {
        FetchError::CaptureDisabled => BodyFetchOutcome::CaptureDisabled,
        FetchError::RateLimited(_) => BodyFetchOutcome::RateLimited,
        FetchError::Pending => BodyFetchOutcome::Deferred,
        FetchError::EndpointNotFound => BodyFetchOutcome::NotFound,
        FetchError::Unsupported => BodyFetchOutcome::Unsupported,
        _ => BodyFetchOutcome::Unavailable,
    }
}

fn validate_query(query: &BodyQuery) -> Result<(&str, &str, Option<Receipt>), ()> {
    if query.item_id.is_empty()
        || query.item_id.len() > MAX_ITEM_ID_BYTES
        || query.item_id.chars().any(char::is_control)
    {
        return Err(());
    }
    let Some(source) = query.source.as_ref() else {
        return Err(());
    };
    if query.message_id.is_empty()
        || query.message_id.len() > MAX_MESSAGE_ID_BYTES
        || !query.message_id.bytes().all(|b| b.is_ascii_graphic())
        || query.seq.is_some_and(|s| s < 0)
    {
        return Err(());
    }
    let receipt = match query.receipt.as_ref() {
        Some(r) => {
            if query.seq.is_some() {
                return Err(());
            }
            let parsed = Receipt {
                sender: r.sender.clone(),
                recipient: r.recipient.clone(),
                state_epoch: r.state_epoch.clone(),
                incarnation: r.incarnation,
            };
            if !parsed.valid() {
                return Err(());
            }
            Some(parsed)
        }
        None => None,
    };
    Ok((source.source_id.as_str(), source.scope_id.as_str(), receipt))
}

pub(super) async fn handle_bodies(
    reads: &Reads,
    req: Request<BodiesRequest>,
) -> Result<Response<BodiesResponse>, Status> {
    let Some(body_source) = reads.bodies.as_ref() else {
        return Err(Status::unimplemented("History.Bodies is disabled"));
    };
    let body_req = req.get_ref();
    if body_req.items.is_empty()
        || body_req.items.len() > MAX_BODIES_ITEMS
        || body_req.encoded_len() > MAX_INPUT_BYTES
    {
        return Err(Status::invalid_argument(
            "1..32 items within 16 KiB input budget required",
        ));
    }
    let mut seen_item_ids = std::collections::HashSet::with_capacity(body_req.items.len());
    for query in &body_req.items {
        if !query.item_id.is_empty() && !seen_item_ids.insert(query.item_id.as_str()) {
            return Err(Status::invalid_argument("duplicate item_id"));
        }
    }

    let mut access_cache: HashMap<(String, String), Option<Arc<Access>>> = HashMap::new();
    let mut results: Vec<(Option<Arc<Access>>, BodyResult)> =
        Vec::with_capacity(body_req.items.len());
    let mut output_bytes: usize = 0;

    for query in &body_req.items {
        let Ok((source_id, scope_id, receipt)) = validate_query(query) else {
            results.push((
                None,
                BodyResult {
                    item_id: query.item_id.clone(),
                    status: BodyStatus::Invalid.into(),
                    body: None,
                    seq: query.seq,
                },
            ));
            continue;
        };

        let key = (source_id.to_owned(), scope_id.to_owned());
        if !access_cache.contains_key(&key) {
            let resolved = match reads
                .access(&req, source_id, scope_id, false, super::Mode::Snapshot)
                .await
            {
                Ok(access) => Some(access),
                Err(status) if status.code() == tonic::Code::Unauthenticated => {
                    return Err(status);
                }
                Err(_) => None,
            };
            access_cache.insert(key.clone(), resolved);
        }

        let Some(access) = access_cache.get(&key).and_then(|opt| opt.as_ref()).cloned() else {
            results.push((
                None,
                BodyResult {
                    item_id: query.item_id.clone(),
                    status: BodyStatus::Denied.into(),
                    body: None,
                    seq: query.seq,
                },
            ));
            continue;
        };

        let allowed =
            if receipt.is_some() || query.seq.is_none() {
                reads.issuer.authority.locked().is_ok_and(|state| {
                    state.allows_message_body(&access.record, Some(&access.node))
                })
            } else {
                access.record.class != super::super::authority::Class::Viewer
                    && access.record.grants.allows_transcript_node(&access.node)
            };
        if !allowed {
            results.push((
                None,
                BodyResult {
                    item_id: query.item_id.clone(),
                    status: BodyStatus::Denied.into(),
                    body: None,
                    seq: query.seq,
                },
            ));
            continue;
        }

        // Exact node/session/receipt binding for wuci sender readback.
        if let Some(ref rcpt) = receipt {
            if let Scope::Session { endpoint, .. } = &access.scope {
                if rcpt.sender != *endpoint && rcpt.recipient != *endpoint {
                    results.push((
                        None,
                        BodyResult {
                            item_id: query.item_id.clone(),
                            status: BodyStatus::Denied.into(),
                            body: None,
                            seq: query.seq,
                        },
                    ));
                    continue;
                }
            }
            if rcpt.sender.rsplit_once('@').map(|(_, n)| n) != Some(access.node.as_str()) {
                results.push((
                    None,
                    BodyResult {
                        item_id: query.item_id.clone(),
                        status: BodyStatus::Denied.into(),
                        body: None,
                        seq: query.seq,
                    },
                ));
                continue;
            }
        }

        let public_only = scope_id == "public";
        let outcome = body_source
            .fetch(
                &access.node,
                &access.scope,
                &query.message_id,
                query.seq,
                receipt.as_ref(),
                public_only,
            )
            .await;

        let result = match outcome {
            BodyFetchOutcome::Ok(content) => {
                if output_bytes.saturating_add(content.text.len()) > MAX_OUTPUT_BYTES {
                    BodyResult {
                        item_id: query.item_id.clone(),
                        status: BodyStatus::Unavailable.into(),
                        body: None,
                        seq: query.seq,
                    }
                } else {
                    output_bytes += content.text.len();
                    BodyResult {
                        item_id: query.item_id.clone(),
                        status: BodyStatus::Ok.into(),
                        body: Some(content),
                        seq: query.seq,
                    }
                }
            }
            BodyFetchOutcome::CaptureDisabled => BodyResult {
                item_id: query.item_id.clone(),
                status: BodyStatus::CaptureDisabled.into(),
                body: None,
                seq: query.seq,
            },
            BodyFetchOutcome::RateLimited => BodyResult {
                item_id: query.item_id.clone(),
                status: BodyStatus::RateLimited.into(),
                body: None,
                seq: query.seq,
            },
            BodyFetchOutcome::Deferred => BodyResult {
                item_id: query.item_id.clone(),
                status: BodyStatus::Deferred.into(),
                body: None,
                seq: query.seq,
            },
            BodyFetchOutcome::NotFound => BodyResult {
                item_id: query.item_id.clone(),
                status: BodyStatus::NotFound.into(),
                body: None,
                seq: query.seq,
            },
            BodyFetchOutcome::Unsupported => BodyResult {
                item_id: query.item_id.clone(),
                status: BodyStatus::Unsupported.into(),
                body: None,
                seq: query.seq,
            },
            BodyFetchOutcome::Unavailable => BodyResult {
                item_id: query.item_id.clone(),
                status: BodyStatus::Unavailable.into(),
                body: None,
                seq: query.seq,
            },
        };
        results.push((Some(access), result));
    }

    // Last pre-return grant/mask recheck: zero partial body on revocation or mid-read mask.
    let mut all_revoked = !access_cache.is_empty();
    let mut release_ok: HashMap<(String, String), bool> = HashMap::new();
    for (key, maybe_access) in &access_cache {
        if let Some(access) = maybe_access {
            let ok = access.release(()).is_ok();
            if ok {
                all_revoked = false;
            }
            release_ok.insert(key.clone(), ok);
        }
    }
    if all_revoked && access_cache.values().any(Option::is_some) {
        return Err(denied());
    }

    let final_results = results
        .into_iter()
        .map(|(maybe_access, mut res)| {
            if let Some(access) = maybe_access {
                let scope_key = match &access.scope {
                    Scope::Node { node } => (node.clone(), "node".to_owned()),
                    Scope::Session { node, endpoint } => {
                        (node.clone(), format!("session/{endpoint}"))
                    }
                    _ => (access.node.clone(), "public".to_owned()),
                };
                let ok = release_ok
                    .get(&scope_key)
                    .copied()
                    .unwrap_or_else(|| access.release(()).is_ok());
                if !ok {
                    res.status = BodyStatus::Denied.into();
                    res.body = None;
                }
            }
            res
        })
        .collect();

    Ok(Response::new(BodiesResponse {
        results: final_results,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mission_control::{
        grpc_read::history::history_server::History,
        protocol::{Delivery, Node, Status as NodeStatus},
        writer::SessionWriter,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct MeteredMemoryBodySource {
        rows: HashMap<(String, String), BodyFetchOutcome>,
        lookups: AtomicUsize,
        bytes_read: AtomicUsize,
    }

    impl MeteredMemoryBodySource {
        fn new(n: usize) -> Self {
            let mut rows = HashMap::with_capacity(n + 4);
            for i in 0..n {
                rows.insert(
                    ("fixture.node".into(), format!("m-{i}")),
                    BodyFetchOutcome::Ok(BodyContent {
                        text: format!("body-{i}").into_bytes(),
                        truncated: false,
                    }),
                );
            }
            rows.insert(
                ("fixture.node".into(), "m-ok".into()),
                BodyFetchOutcome::Ok(BodyContent {
                    text: b"hello body".to_vec(),
                    truncated: false,
                }),
            );
            rows.insert(
                ("fixture.node".into(), "m-cap-disabled".into()),
                BodyFetchOutcome::CaptureDisabled,
            );
            rows.insert(
                ("fixture.node".into(), "m-deferred".into()),
                BodyFetchOutcome::Deferred,
            );
            rows.insert(
                ("fixture.node".into(), "m-wuci".into()),
                BodyFetchOutcome::Ok(BodyContent {
                    text: b"wuci sender body".to_vec(),
                    truncated: false,
                }),
            );
            Self {
                rows,
                lookups: AtomicUsize::new(0),
                bytes_read: AtomicUsize::new(0),
            }
        }
    }

    impl BodySource for MeteredMemoryBodySource {
        fn fetch<'a>(
            &'a self,
            node: &'a str,
            _scope: &'a Scope,
            message_id: &'a str,
            _seq: Option<i64>,
            _receipt: Option<&'a Receipt>,
            _public_only: bool,
        ) -> Pin<Box<dyn Future<Output = BodyFetchOutcome> + Send + 'a>> {
            Box::pin(async move {
                self.lookups.fetch_add(1, Ordering::Relaxed);
                match self.rows.get(&(node.to_owned(), message_id.to_owned())) {
                    Some(BodyFetchOutcome::Ok(content)) => {
                        self.bytes_read
                            .fetch_add(content.text.len(), Ordering::Relaxed);
                        BodyFetchOutcome::Ok(content.clone())
                    }
                    Some(other) => other.clone(),
                    None => BodyFetchOutcome::NotFound,
                }
            })
        }
    }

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

    #[tokio::test]
    async fn history_bodies_default_off_returns_unimplemented_and_omits_capability() {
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
        let (_owner, native, _delegated) =
            crate::mission_control::tests::transport_owner_records(&issuer, &oidc.issuer());
        let hub = Arc::new(ReadHub::new(&Default::default()).unwrap());
        seed_node(&hub, "fixture.node");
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
            .contains(&i32::from(super::super::history::Operation::Bodies)));
        let err = reads
            .bodies(Request::new(BodiesRequest {
                items: vec![BodyQuery {
                    item_id: "off-1".into(),
                    source: Some(super::super::history::Source {
                        source_id: "fixture.node".into(),
                        scope_id: "node".into(),
                    }),
                    message_id: "m-ok".into(),
                    seq: None,
                    receipt: None,
                }],
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unimplemented);
    }

    #[tokio::test]
    async fn history_bodies_size_agnostic_metered_cost_across_store_lengths() {
        let trace = |n: usize| async move {
            let oidc = crate::enroll_oidc::signed_fixture::Fixture::new_at(
                crate::storage::now_epoch_secs(),
            )
            .await;
            let dir = tempfile::tempdir().unwrap();
            let (issuer, _fixture, _double) =
                crate::mission_control::tests::command_double_transport_fixture(&oidc, &dir).await;
            let (_owner, native, _delegated) =
                crate::mission_control::tests::transport_owner_records(&issuer, &oidc.issuer());
            let hub = Arc::new(ReadHub::new(&Default::default()).unwrap());
            seed_node(&hub, "fixture.node");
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
            let live = test_live(&issuer, &native.record).await;
            let metered = Arc::new(MeteredMemoryBodySource::new(n));
            let reads = Reads {
                issuer,
                hub,
                store,
                session: Some((native.record, live)),
                bodies: Some(metered.clone()),
                transcripts: None,
                attention: None,
                directory: None,
                observe_export: None,
            };
            let resp = reads
                .bodies(Request::new(BodiesRequest {
                    items: vec![
                        BodyQuery {
                            item_id: "k1".into(),
                            source: Some(super::super::history::Source {
                                source_id: "fixture.node".into(),
                                scope_id: "node".into(),
                            }),
                            message_id: "m-ok".into(),
                            seq: None,
                            receipt: None,
                        },
                        BodyQuery {
                            item_id: "k2".into(),
                            source: Some(super::super::history::Source {
                                source_id: "fixture.node".into(),
                                scope_id: "node".into(),
                            }),
                            message_id: "m-0".into(),
                            seq: None,
                            receipt: None,
                        },
                    ],
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(resp.results.len(), 2);
            assert_eq!(resp.results[0].status, i32::from(BodyStatus::Ok));
            assert_eq!(resp.results[1].status, i32::from(BodyStatus::Ok));
            (
                metered.lookups.load(Ordering::Relaxed),
                metered.bytes_read.load(Ordering::Relaxed),
            )
        };
        assert_eq!(trace(64).await, trace(50_000).await);
    }

    struct RevokingMidReadSource {
        issuer: Arc<crate::mission_control::Issuer>,
        owner_record_id: String,
    }

    impl BodySource for RevokingMidReadSource {
        fn fetch<'a>(
            &'a self,
            _node: &'a str,
            _scope: &'a Scope,
            _message_id: &'a str,
            _seq: Option<i64>,
            _receipt: Option<&'a Receipt>,
            _public_only: bool,
        ) -> Pin<Box<dyn Future<Output = BodyFetchOutcome> + Send + 'a>> {
            Box::pin(async move {
                let _ = self.issuer.authority.revoke(&self.owner_record_id);
                BodyFetchOutcome::Ok(BodyContent {
                    text: b"must never be returned after mid-read revocation".to_vec(),
                    truncated: false,
                })
            })
        }
    }

    #[tokio::test]
    async fn history_bodies_revoked_mid_read_returns_zero_partial_bodies() {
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
        let (owner, native, _delegated) =
            crate::mission_control::tests::transport_owner_records(&issuer, &oidc.issuer());
        let hub = Arc::new(ReadHub::new(&Default::default()).unwrap());
        seed_node(&hub, "fixture.node");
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
        let live = test_live(&issuer, &native.record).await;
        let reads = Reads {
            issuer: issuer.clone(),
            hub,
            store,
            session: Some((native.record, live)),
            bodies: Some(Arc::new(RevokingMidReadSource {
                issuer,
                owner_record_id: owner.record.record_id,
            })),
            transcripts: None,
            attention: None,
            directory: None,
            observe_export: None,
        };
        let err = reads
            .bodies(Request::new(BodiesRequest {
                items: vec![BodyQuery {
                    item_id: "rev-mid".into(),
                    source: Some(super::super::history::Source {
                        source_id: "fixture.node".into(),
                        scope_id: "node".into(),
                    }),
                    message_id: "m-ok".into(),
                    seq: None,
                    receipt: None,
                }],
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
    }

    #[cfg(feature = "mc-contracts")]
    #[tokio::test]
    async fn history_bodies_independent_python_client_contract() {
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
                vec![
                    crate::observe_collector_store::NodePolicy {
                        node: "fixture.node".into(),
                        labels: true,
                        supported: true,
                        relay: None,
                    },
                    crate::observe_collector_store::NodePolicy {
                        node: "masked.node".into(),
                        labels: true,
                        supported: true,
                        relay: None,
                    },
                    crate::observe_collector_store::NodePolicy {
                        node: "unauth.node".into(),
                        labels: true,
                        supported: true,
                        relay: None,
                    },
                ],
                Arc::new(crate::storage::now_epoch_secs),
            )
            .unwrap(),
        );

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
            cmd.arg(root.join("tests/support/history_bodies_client.py"))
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
                "endpoint": "claude-1@fixture.node",
                "state_epoch": "0123456789abcdef0123456789abcdef",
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
                    .unwrap()
                    .unwrap();
            assert!(
                out.status.success(),
                "{}: {}",
                mode,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        }

        // 1. Default-off server omits OPERATION_BODIES and returns UNIMPLEMENTED.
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
        let _ = off_task.await;

        // 2. Opt-in server with bodies enabled: mixed-scope, duplicates, masked/unauth controls, caps, revocation.
        let on_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let on_addr = on_listener.local_addr().unwrap();
        let on_task = tokio::spawn(super::super::serve_with_bodies(
            on_listener,
            issuer.clone(),
            hub,
            store,
            Arc::new(MeteredMemoryBodySource::new(16)),
        ));
        assert_eq!(
            run_py(
                "mixed_and_controls",
                on_addr,
                &native.handle,
                &delegated.handle
            )
            .await,
            "MIXED_AND_CONTROLS_OK"
        );
        issuer.authority.revoke(&owner.record.record_id).unwrap();
        assert_eq!(
            run_py("revoked", on_addr, &native.handle, &delegated.handle).await,
            "REVOKED_OK"
        );
        on_task.abort();
        let _ = on_task.await;
    }

    #[cfg(all(feature = "mc-contracts", target_os = "linux"))]
    #[tokio::test]
    async fn history_bodies_independent_runner_contract() {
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
                vec![
                    crate::observe_collector_store::NodePolicy {
                        node: "fixture.node".into(),
                        labels: true,
                        supported: true,
                        relay: None,
                    },
                    crate::observe_collector_store::NodePolicy {
                        node: "masked.node".into(),
                        labels: true,
                        supported: true,
                        relay: None,
                    },
                    crate::observe_collector_store::NodePolicy {
                        node: "unauth.node".into(),
                        labels: true,
                        supported: true,
                        relay: None,
                    },
                ],
                Arc::new(crate::storage::now_epoch_secs),
            )
            .unwrap(),
        );
        let db_path = dir.path().join("independent_bodies.sqlite");

        async fn run_runner(
            mode: &str,
            addr: std::net::SocketAddr,
            db_path: &std::path::Path,
            bearer: &str,
            unauth_bearer: &str,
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
            let input = serde_json::json!({
                "bearer": bearer,
                "unauth_bearer": unauth_bearer,
                "node": "fixture.node",
                "masked_node": "masked.node",
                "unauth_node": "unauth.node",
                "endpoint": "claude-1@fixture.node",
                "state_epoch": "0123456789abcdef0123456789abcdef",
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
                    .unwrap()
                    .unwrap();
            assert!(
                out.status.success(),
                "{}: {}",
                mode,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        }

        // 1. Present, disabled: default-off server omits OPERATION_BODIES and returns UNIMPLEMENTED.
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
                "bodies-default-off",
                off_addr,
                &db_path,
                &native.handle,
                &delegated.handle
            )
            .await,
            "DEFAULT_OFF_OK"
        );
        off_task.abort();
        let _ = off_task.await;

        // 2. Enabled: keyed retry leaves History checkpoints intact, denied/masked/invalid/revoked all hold.
        let on_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let on_addr = on_listener.local_addr().unwrap();
        let on_task = tokio::spawn(super::super::serve_with_bodies(
            on_listener,
            issuer.clone(),
            hub,
            store,
            Arc::new(MeteredMemoryBodySource::new(16)),
        ));
        assert_eq!(
            run_runner(
                "bodies-enabled",
                on_addr,
                &db_path,
                &native.handle,
                &delegated.handle
            )
            .await,
            "BODIES_ENABLED_OK"
        );
        issuer.authority.revoke(&owner.record.record_id).unwrap();
        assert_eq!(
            run_runner(
                "bodies-revoked",
                on_addr,
                &db_path,
                &native.handle,
                &delegated.handle
            )
            .await,
            "BODIES_REVOKED_OK"
        );
        on_task.abort();
        let _ = on_task.await;
    }
}
