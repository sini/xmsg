use std::convert::Infallible;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;

use http_body_util::BodyExt;
use rustls::pki_types::CertificateDer;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::task::{JoinHandle, JoinSet};

use super::*;
use crate::discovery::Source;

const N: &str = "owner.n";
const M: &str = "owner.m";
const UNRULED: &str = "owner.unruled";

fn uri(node: &str) -> String {
    let (user, host) = node.split_once('.').unwrap();
    format!("spiffe://discovery.test/host/{host}/user/{user}")
}

struct Ca {
    params: rcgen::CertificateParams,
    key: rcgen::KeyPair,
    pem: String,
}

#[derive(Clone)]
struct Identity {
    cert: Vec<u8>,
    key: Vec<u8>,
}

impl Ca {
    fn new() -> Self {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "discovery fixture CA");
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let pem = params.self_signed(&key).unwrap().pem();
        Self { params, key, pem }
    }

    fn issue(&self, node: &str) -> Identity {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut params = rcgen::CertificateParams::default();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, node);
        params.subject_alt_names = vec![rcgen::SanType::URI(uri(node).try_into().unwrap())];
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
        ];
        let cert = params
            .signed_by(&key, &rcgen::Issuer::from_params(&self.params, &self.key))
            .unwrap();
        Identity {
            cert: cert.der().to_vec(),
            key: key.serialize_der(),
        }
    }
}

struct Fixture {
    _root: TempDir,
    fs: Arc<FedState>,
    client_pin: String,
}

impl Fixture {
    fn new(ca: &Ca, entries: &[(&str, Option<String>)]) -> Self {
        Self::with_pins(ca, entries, &[])
    }

    /// Adds address-less pinned entries `(nickname, pin)` beside the CA entries.
    fn with_pins(ca: &Ca, entries: &[(&str, Option<String>)], pins: &[(&str, &str)]) -> Self {
        Self::with_discovery(ca, entries, pins, Value::Null)
    }

    fn with_discovery(
        ca: &Ca,
        entries: &[(&str, Option<String>)],
        pins: &[(&str, &str)],
        discovery: Value,
    ) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let root = tempfile::tempdir().unwrap();
        let ca_file = root.path().join("ca.pem");
        std::fs::write(&ca_file, &ca.pem).unwrap();
        let (cert, key, client_pin) =
            crate::fed::generate_self_signed_ed25519("fixture-client").unwrap();
        let (_, _, hub_pin) = crate::fed::generate_self_signed_ed25519("fixture-hub").unwrap();
        let mut peers = serde_json::Map::new();
        peers.insert(
            "hub".into(),
            json!({"address":"127.0.0.1:9", "pin":hub_pin, "allow":["send"], "default_route":true}),
        );
        for (node, address) in entries {
            let mut entry = json!({"ca":ca_file,"identities":[uri(node)],"allow":["send"]});
            if let Some(address) = address {
                entry["address"] = Value::String(address.clone());
            }
            peers.insert((*node).into(), entry);
        }
        for (name, pin) in pins {
            peers.insert((*name).into(), json!({"pin":pin,"allow":["send"]}));
        }
        let peers =
            PeersMap::load_from_json(&json!({"peers":peers, "discovery":discovery}).to_string())
                .unwrap();
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        crate::storage::init_db(&connection).unwrap();
        let fs = Arc::new(FedState {
            discovery: Default::default(),
            node_name: crate::node::node_name_from_cert(&cert).unwrap(),
            peers: Arc::new(peers).into(),
            cert_der: cert,
            cert_chain_der: Vec::new(),
            key_der: key,
            rate_limiter: Arc::new(crate::fed::RateLimiter::new(60, 20)),
            db: Arc::new(Mutex::new(connection)),
            sessions_dirs: vec![root.path().join("sessions")],
            agy_config: crate::agy::AgyConfig::default(),
            agy_store: crate::agy::new_agy_store(),
            pi_store: crate::pi::new_pi_store(),
            pi_notify_tx: tokio::sync::broadcast::channel(16).0,
            svc_store: crate::svc::new_svc_store(),
            svc_notify_tx: tokio::sync::broadcast::channel(16).0,
            notify_tx: tokio::sync::broadcast::channel(16).0,
            max_body: 65536,
            max_attachment_bytes: 8 * 1024 * 1024,
            is_leaf: false,
            leaf_principal: None,
            outbound_replies_pushed: Arc::new(AtomicU64::new(0)),
            dynamic_tls: Default::default(),
            reply_ttl: Duration::from_secs(3600),
            list_queries: Default::default(),
            plugin_snapshot_cache: Default::default(),
        });
        Self {
            _root: root,
            fs,
            client_pin,
        }
    }

    fn peer(&self, name: &str) -> PeerConfig {
        self.fs.current_peers().get_peer_config(name).unwrap()
    }

    fn inject(&self, server: &Server, hint: &str) -> Candidate {
        self.inject_source(server, hint, Source::Mdns)
    }

    fn inject_source(&self, server: &Server, hint: &str, source: Source) -> Candidate {
        let now = Instant::now();
        let candidate = Candidate {
            addr: server.address,
            source,
            insertion_gen: u64::from(source == Source::Tailnet),
            hint: Some(hint.into()),
            root_fp: None,
            seen_at: now,
            expires_at: now + Duration::from_secs(60),
        };
        self.fs
            .discovery
            .candidates
            .write()
            .unwrap()
            .inject_for_test(candidate.clone());
        candidate
    }
}

struct Server {
    address: std::net::SocketAddr,
    accepted: Arc<AtomicUsize>,
    requests: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Server {
    async fn start(identity: Identity, client_pin: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let peers = PeersMap::load_from_json(
            &json!({"peers":{"client":{"pin":client_pin,"leaf":true,"allow":["send"]}}})
                .to_string(),
        )
        .unwrap();
        let acceptor = crate::fed::make_tls_acceptor(
            &[CertificateDer::from(identity.cert)],
            &identity.key,
            Arc::new(peers),
        )
        .unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(AtomicUsize::new(0));
        let accepted_task = accepted.clone();
        let requests_task = requests.clone();
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    connection = listener.accept() => {
                        let (tcp, _) = connection.unwrap();
                        accepted_task.fetch_add(1, Ordering::SeqCst);
                        let acceptor = acceptor.clone();
                        let requests = requests_task.clone();
                        connections.spawn(async move {
                            let Ok(Ok(tls)) = tokio::time::timeout(Duration::from_secs(3), acceptor.accept(tcp)).await else { return; };
                            assert!(tls.get_ref().1.peer_certificates().is_some_and(|chain| !chain.is_empty()), "fixture TLS omitted client authentication");
                            let service = hyper::service::service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
                                let requests = requests.clone();
                                async move {
                                    requests.fetch_add(1, Ordering::SeqCst);
                                    let bytes = request.into_body().collect().await.unwrap().to_bytes();
                                    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                                    let response = serde_json::to_string(&crate::inbox::DeliveryResponse {
                                        session_id: "fixture-target".into(), from_name: "fixture".into(), bytes: 1,
                                        message_id: body["id"].as_str().unwrap_or("fixture").into(),
                                        outcome: Some("queued".into()),
                                    }).unwrap();
                                    Ok::<_, Infallible>(hyper::Response::new(http_body_util::Full::new(bytes::Bytes::from(response))))
                                }
                            });
                            let _ = hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(tls), service).await;
                        });
                    }
                    Some(result) = connections.join_next(), if !connections.is_empty() => result.unwrap(),
                }
            }
        });
        Self {
            address,
            accepted,
            requests,
            task,
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test]
async fn candidate_hint_never_names_the_verified_presence() {
    let ca = Ca::new();
    let fixture = Fixture::new(&ca, &[(N, None), (M, None)]);
    let server = Server::start(ca.issue(M), &fixture.client_pin).await;
    fixture.inject(&server, &uri(N));
    let n = resolve_dial(&fixture.fs, &fixture.peer(N)).await.unwrap();
    assert_eq!(
        n.via_hub(),
        Some("hub"),
        "a hint admitted the wrong exact identity"
    );
    let policy = fixture.fs.current_peers();
    assert!(fixture
        .fs
        .discovery
        .lookup(
            &uri(N),
            N,
            &policy,
            Instant::now(),
            crate::storage::now_epoch_secs()
        )
        .is_none());
    let m = resolve_dial(&fixture.fs, &fixture.peer(M))
        .await
        .unwrap()
        .into_direct()
        .unwrap();
    let actual =
        crate::fed::extract_uri_sans(m.get_ref().1.peer_certificates().unwrap()[0].as_ref())
            .unwrap();
    assert_eq!(actual, [uri(M)]);
    assert!(
        fixture
            .fs
            .discovery
            .lookup(
                &uri(M),
                M,
                &policy,
                Instant::now(),
                crate::storage::now_epoch_secs()
            )
            .is_some(),
        "verified M was not keyed by its certificate URI"
    );
    assert!(
        fixture
            .fs
            .discovery
            .lookup(
                &uri(N),
                M,
                &policy,
                Instant::now(),
                crate::storage::now_epoch_secs()
            )
            .is_none(),
        "untrusted hint became a presence key"
    );
    assert_eq!(server.accepted.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn unruled_candidate_is_rejected_and_negative_cache_prevents_immediate_reprobe() {
    let ca = Ca::new();
    let fixture = Fixture::new(&ca, &[(N, None)]);
    let server = Server::start(ca.issue(UNRULED), &fixture.client_pin).await;
    let candidate = fixture.inject(&server, &uri(N));
    let first = resolve_dial(&fixture.fs, &fixture.peer(N)).await.unwrap();
    assert_eq!(
        first.via_hub(),
        Some("hub"),
        "an unruled certificate became a direct peer"
    );
    let policy = fixture.fs.current_peers();
    assert!(fixture
        .fs
        .discovery
        .lookup(
            &uri(UNRULED),
            N,
            &policy,
            Instant::now(),
            crate::storage::now_epoch_secs()
        )
        .is_none());
    assert!(
        fixture
            .fs
            .discovery
            .is_negative(candidate.addr, N, &policy, Instant::now()),
        "unruled address was not negatively cached"
    );
    let accepted = server.accepted.load(Ordering::SeqCst);
    assert_eq!(
        accepted, 1,
        "fixture never received the first candidate probe"
    );
    let second = resolve_dial(&fixture.fs, &fixture.peer(N)).await.unwrap();
    assert_eq!(second.via_hub(), Some("hub"));
    assert_eq!(
        server.accepted.load(Ordering::SeqCst),
        accepted,
        "negative cache repeated an immediate probe"
    );
}

#[tokio::test]
async fn static_address_wins_over_an_actually_verified_discovered_presence_for_send() {
    let ca = Ca::new();
    let seed = Fixture::new(&ca, &[]);
    let identity = ca.issue(N);
    let static_server = Server::start(identity.clone(), &seed.client_pin).await;
    let discovered_server = Server::start(identity, &seed.client_pin).await;
    let fixture = fixture_with_identity(&seed, &ca, N, static_server.address.to_string());
    let candidate = fixture.inject(&discovered_server, &uri(N));
    let policy = fixture.fs.current_peers();
    drop(
        discovered(&fixture.fs, &fixture.peer(N), &policy, candidate)
            .await
            .unwrap(),
    );
    let envelope = crate::fed::FedEnvelope {
        v: 2,
        id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
        origin: crate::storage::Origin::anonymous("fixture", &fixture.fs.node_name),
        to: crate::fed::FedTarget {
            selection: None,
            expires_at: None,
            r#ref: "fixture-target".into(),
        },
        body: "fixture".into(),
        thread_id: String::new(),
        created_at: crate::storage::now_epoch_secs(),
        forwarded: None,
        attachments: Vec::new(),
    };
    crate::fed::send_federated_message(&fixture.fs, N, &envelope)
        .await
        .unwrap();
    assert_eq!(
        static_server.requests.load(Ordering::SeqCst),
        1,
        "static endpoint did not receive the operation"
    );
    assert_eq!(
        discovered_server.requests.load(Ordering::SeqCst),
        0,
        "discovered endpoint overrode static routing"
    );
    assert_eq!(
        discovered_server.accepted.load(Ordering::SeqCst),
        1,
        "static send opened another discovered connection"
    );
}

fn fixture_with_identity(seed: &Fixture, ca: &Ca, node: &str, address: String) -> Fixture {
    let mut fixture = Fixture::new(ca, &[(node, Some(address))]);
    let fs = Arc::get_mut(&mut fixture.fs).unwrap();
    fs.cert_der = seed.fs.cert_der.clone();
    fs.key_der = seed.fs.key_der.clone();
    fs.node_name = seed.fs.node_name.clone();
    fixture.client_pin = seed.client_pin.clone();
    fixture
}

#[tokio::test]
async fn static_connection_failure_does_not_fall_through_to_discovered_presence() {
    let ca = Ca::new();
    let seed = Fixture::new(&ca, &[]);
    let discovered_server = Server::start(ca.issue(N), &seed.client_pin).await;
    let static_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let static_address = static_listener.local_addr().unwrap();
    let static_accepted = Arc::new(AtomicUsize::new(0));
    let accepted = static_accepted.clone();
    let static_server = Server {
        address: static_address,
        accepted: static_accepted,
        requests: Arc::new(AtomicUsize::new(0)),
        task: tokio::spawn(async move {
            let (tcp, _) = static_listener.accept().await.unwrap();
            accepted.fetch_add(1, Ordering::SeqCst);
            drop(tcp);
        }),
    };
    let fixture = fixture_with_identity(&seed, &ca, N, static_server.address.to_string());
    let candidate = fixture.inject(&discovered_server, &uri(N));
    let policy = fixture.fs.current_peers();
    drop(
        discovered(&fixture.fs, &fixture.peer(N), &policy, candidate)
            .await
            .unwrap(),
    );
    let result = tokio::time::timeout(
        Duration::from_secs(3),
        resolve_dial(&fixture.fs, &fixture.peer(N)),
    )
    .await
    .unwrap();
    assert!(
        result.is_err(),
        "failed static endpoint silently fell through to discovery or its hub"
    );
    assert_eq!(
        static_server.accepted.load(Ordering::SeqCst),
        1,
        "static failure fixture never accepted the configured connection"
    );
    assert_eq!(
        discovered_server.accepted.load(Ordering::SeqCst),
        1,
        "static failure tried the discovered endpoint"
    );
    assert_eq!(discovered_server.requests.load(Ordering::SeqCst), 0);
}

#[test]
fn unavailable_discovery_cannot_permit_addressless_entries_or_malformed_addresses() {
    let ca = Ca::new();
    let root = tempfile::tempdir().unwrap();
    let ca_file = root.path().join("ca.pem");
    std::fs::write(&ca_file, ca.pem).unwrap();
    let ca_entry = json!({"ca":ca_file,"identities":[uri(N)],"allow":["send"]});
    let config = |entry: Value, discovery: Value| {
        let peers = serde_json::Map::from_iter([(N.to_string(), entry)]);
        json!({"peers":peers,"discovery":discovery}).to_string()
    };

    // Unconfigured discovery (absent or disabled) always refuses address-less CA entries.
    for off in [
        json!(null),
        json!({"mdns":{"browse":false,"announce":false}}),
    ] {
        let error = PeersMap::load_from_json(&config(ca_entry.clone(), off)).unwrap_err();
        assert!(
            error.contains("missing required field 'address'"),
            "{error}"
        );
    }

    // With `mdns` compiled in, `discovery.mdns` enables address omission for exact-URI CA entries;
    // without `mdns` compiled in, it stays refused.
    let mdns_on = json!({"mdns":{}});
    let res = PeersMap::load_from_json(&config(ca_entry.clone(), mdns_on.clone()));
    if cfg!(feature = "mdns") {
        assert!(
            res.is_ok(),
            "enabled mDNS source should allow address-less exact-URI CA entry: {res:?}"
        );
    } else {
        let error = res.unwrap_err();
        assert!(
            error.contains("missing required field 'address'"),
            "{error}"
        );
    }

    // Malformed address, pin-only omission, and wildcard CA omission are refused even with mDNS on.
    let mut malformed = ca_entry;
    malformed["address"] = json!(42);
    let error = PeersMap::load_from_json(&config(malformed, mdns_on.clone())).unwrap_err();
    assert!(error.contains("'address' must be a string"), "{error}");

    let wildcard =
        json!({"ca":ca_file,"identities":["spiffe://example.test/host/*"],"allow":["send"]});
    let error = PeersMap::load_from_json(&config(wildcard, mdns_on.clone())).unwrap_err();
    assert!(error.contains("names no single node"), "{error}");

    let multi = json!({
        "ca": ca_file,
        "identities": [uri(N), "spiffe://example.test/host/other/user/owner"],
        "allow": ["send"]
    });
    let error = PeersMap::load_from_json(&config(multi, mdns_on.clone())).unwrap_err();
    assert!(error.contains("holds exactly one identity"), "{error}");

    // An exact-SPKI pin is an exact identity: it may omit `address` exactly when a source is on.
    let (_, _, pin) = crate::fed::generate_self_signed_ed25519("pinned").unwrap();
    let pinned = json!({"pin":pin,"allow":["send"]});
    for (discovery, permitted) in [
        (mdns_on, cfg!(feature = "mdns")),
        (json!(null), false),
        (json!({"mdns":{"browse":false,"announce":false}}), false),
    ] {
        let res = PeersMap::load_from_json(
            &json!({"peers":{"pinned":pinned.clone()},"discovery":discovery}).to_string(),
        );
        if permitted {
            assert!(
                res.is_ok(),
                "address-less pin refused with a source on: {res:?}"
            );
        } else {
            let error = res.unwrap_err();
            assert!(
                error.contains("missing required field 'address'"),
                "{error}"
            );
        }
    }
}

fn pinned_identity() -> (Identity, String) {
    let (cert, key, pin) = crate::fed::generate_self_signed_ed25519("pinned-device").unwrap();
    (Identity { cert, key }, crate::fed::normalize_pin(&pin))
}

#[tokio::test]
async fn pin_only_rule_is_dialled_and_keyed_by_its_exact_spki() {
    let ca = Ca::new();
    let (identity, pin) = pinned_identity();
    let fixture = Fixture::with_pins(&ca, &[], &[("laptop", &pin)]);
    let server = Server::start(identity, &fixture.client_pin).await;
    fixture.inject(&server, "opaque");
    let peer = fixture.peer("laptop");
    assert!(
        is_direct(&fixture.fs, &peer),
        "address-less pin rule saw no candidate"
    );
    let dial = resolve_dial(&fixture.fs, &peer)
        .await
        .unwrap()
        .into_direct()
        .expect("pin-only rule was not dialled");
    let actual =
        crate::fed::spki_sha256_from_der(dial.get_ref().1.peer_certificates().unwrap()[0].as_ref())
            .unwrap();
    assert_eq!(actual, pin);
    let policy = fixture.fs.current_peers();
    let now = crate::storage::now_epoch_secs();
    assert!(
        fixture
            .fs
            .discovery
            .lookup(&pin, "laptop", &policy, Instant::now(), now)
            .is_some(),
        "verified pin presence was not keyed by its SPKI"
    );
    assert!(
        fixture
            .fs
            .discovery
            .lookup("opaque", "laptop", &policy, Instant::now(), now)
            .is_none(),
        "untrusted hint keyed a pin presence"
    );
    assert!(
        prepare_send(&fixture.fs, "laptop").await.unwrap().is_some(),
        "send preparation skipped the address-less pin rule"
    );
}

#[tokio::test]
async fn pin_rule_refuses_another_key_at_a_reused_address() {
    let ca = Ca::new();
    let (identity, pin) = pinned_identity();
    let (other, other_pin) = pinned_identity();
    let fixture = Fixture::with_pins(&ca, &[], &[("laptop", &pin)]);
    let genuine = Server::start(identity, &fixture.client_pin).await;
    let impostor = Server::start(other, &fixture.client_pin).await;
    let policy = fixture.fs.current_peers();
    let peer = fixture.peer("laptop");
    let candidate = fixture.inject(&genuine, "opaque");
    drop(
        discovered(&fixture.fs, &peer, &policy, candidate)
            .await
            .unwrap(),
    );
    // The address now answers with a different key, as when a DHCP lease is reused.
    let mut moved = fixture
        .fs
        .discovery
        .lookup(
            &pin,
            "laptop",
            &policy,
            Instant::now(),
            crate::storage::now_epoch_secs(),
        )
        .unwrap()
        .candidate;
    fixture
        .fs
        .discovery
        .candidates
        .write()
        .unwrap()
        .clear_source(Source::Mdns);
    moved.addr = impostor.address;
    let now = Instant::now();
    moved.seen_at = now;
    moved.expires_at = now + Duration::from_secs(60);
    fixture
        .fs
        .discovery
        .candidates
        .write()
        .unwrap()
        .inject_for_test(moved.clone());
    let presence = super::super::state::Presence {
        uri: pin.clone(),
        rule: "laptop".into(),
        policy: policy.clone(),
        candidate: moved.clone(),
        verified_at: now,
        expires_at: moved.expires_at,
        not_after: crate::storage::now_epoch_secs() + 60,
    };
    assert!(fixture.fs.discovery.record_verified(
        presence,
        &policy,
        now,
        crate::storage::now_epoch_secs()
    ));
    let dial = resolve_dial(&fixture.fs, &peer).await.unwrap();
    assert_eq!(
        dial.via_hub(),
        Some("hub"),
        "a different key at the remembered address became the pinned peer"
    );
    assert_eq!(impostor.accepted.load(Ordering::SeqCst), 1);
    assert_eq!(impostor.requests.load(Ordering::SeqCst), 0);
    let now_wall = crate::storage::now_epoch_secs();
    assert!(fixture
        .fs
        .discovery
        .lookup(&pin, "laptop", &policy, Instant::now(), now_wall)
        .is_none());
    assert!(fixture
        .fs
        .discovery
        .lookup(&other_pin, "laptop", &policy, Instant::now(), now_wall)
        .is_none());
    assert!(fixture
        .fs
        .discovery
        .is_negative(impostor.address, "laptop", &policy, Instant::now()));
}

#[tokio::test]
async fn pin_rule_never_probes_a_root_hinted_candidate() {
    let ca = Ca::new();
    let (identity, pin) = pinned_identity();
    let fixture = Fixture::with_pins(&ca, &[], &[("laptop", &pin)]);
    let server = Server::start(identity, &fixture.client_pin).await;
    let mut candidate = fixture.inject(&server, "opaque");
    candidate.root_fp = Some([7; 32]);
    fixture
        .fs
        .discovery
        .candidates
        .write()
        .unwrap()
        .inject_for_test(candidate);
    let dial = resolve_dial(&fixture.fs, &fixture.peer("laptop"))
        .await
        .unwrap();
    assert_eq!(dial.via_hub(), Some("hub"));
    assert_eq!(server.accepted.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn static_address_wins_for_reverse_observe_error_answer() {
    let ca = Ca::new();
    let seed = Fixture::new(&ca, &[]);
    let identity = ca.issue(N);
    let static_server = Server::start(identity.clone(), &seed.client_pin).await;
    let discovered_server = Server::start(identity, &seed.client_pin).await;
    let fixture = fixture_with_identity(&seed, &ca, N, static_server.address.to_string());
    let candidate = fixture.inject(&discovered_server, &uri(N));
    let policy = fixture.fs.current_peers();
    drop(
        discovered(&fixture.fs, &fixture.peer(N), &policy, candidate)
            .await
            .unwrap(),
    );
    let control = crate::observe_relay::Control {
        id: "a".repeat(32),
        hub: uri(N),
        leaf: uri(M),
        collector: uri(UNRULED),
        collector_spki: None,
        read: crate::observe_relay::Kind::Events,
        query: String::new(),
        remaining_ms: 5000,
    };
    assert!(
        crate::observe_relay::post_discovery_error_answer_for_test(&fixture.fs, N, &control).await
    );
    assert_eq!(
        static_server.requests.load(Ordering::SeqCst),
        1,
        "static endpoint did not receive the reverse-observe answer"
    );
    assert_eq!(
        discovered_server.requests.load(Ordering::SeqCst),
        0,
        "discovered endpoint overrode reverse-observe static routing"
    );
}

#[test]
fn configured_leaf_keeps_its_existing_mailbox_route() {
    let ca = Ca::new();
    let mut fixture = Fixture::new(&ca, &[]);
    let policy = PeersMap::load_from_json(
        &json!({"peers":{"leaf":{
            "pin":fixture.client_pin,"leaf":true,"allow":["send"]
        }}})
        .to_string(),
    )
    .unwrap();
    Arc::get_mut(&mut fixture.fs).unwrap().peers = Arc::new(policy).into();
    assert!(
        is_direct(&fixture.fs, &fixture.peer("leaf")),
        "leaf mailbox route was lost"
    );
}

#[test]
fn policy_metadata_commit_is_leased_and_rejects_an_old_generation() {
    let ca = Ca::new();
    let fixture = Fixture::new(&ca, &[(N, None)]);
    let old = fixture.fs.current_peers();
    let called = std::sync::atomic::AtomicBool::new(false);
    assert_eq!(
        fixture.fs.with_discovery_policy(&old, || {
            assert!(
                fixture.fs.dynamic_tls.try_write().is_err(),
                "metadata publication lost its policy lease"
            );
            true
        }),
        Some(true)
    );
    assert!(
        fixture.fs.dynamic_tls.try_write().is_ok(),
        "metadata publication leaked its lease"
    );
    let current = Arc::new((*old).clone());
    let acceptor = crate::fed::make_tls_acceptor(
        &[CertificateDer::from(fixture.fs.cert_der.clone())],
        &fixture.fs.key_der,
        current.clone(),
    )
    .unwrap();
    *fixture.fs.dynamic_tls.write().unwrap() = Some(crate::fed::DynamicTls {
        cert_der: fixture.fs.cert_der.clone(),
        cert_chain_der: Vec::new(),
        key_der: fixture.fs.key_der.clone(),
        ca_anchors: Default::default(),
        acceptor,
        peers: current,
    });
    let result = fixture
        .fs
        .with_discovery_policy(&old, || called.store(true, Ordering::SeqCst));
    assert!(
        result.is_none(),
        "old generation metadata effect was committed"
    );
    assert!(
        !called.load(Ordering::SeqCst),
        "old generation metadata closure ran"
    );
}

#[tokio::test]
async fn discovery_probe_slots_are_shared_and_bounded() {
    let state = super::super::state::State::default();
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(state.probes.clone().acquire_owned().await.unwrap());
    }
    assert!(
        state.probes.clone().try_acquire_owned().is_err(),
        "discovery exceeded four shared probes"
    );
    drop(held);
    assert_eq!(state.probes.available_permits(), 4);
}

struct X6Http {
    method: hyper::Method,
    path: String,
    body: Value,
    outbound_peer: Option<String>,
}

struct X6Server {
    address: std::net::SocketAddr,
    accepted: Arc<AtomicUsize>,
    received: tokio::sync::mpsc::UnboundedReceiver<X6Http>,
    task: JoinHandle<()>,
}

impl X6Server {
    async fn start(identity: Identity, fixture: &Fixture) -> Self {
        Self::with_status(identity, fixture, hyper::StatusCode::OK).await
    }

    async fn with_status(
        identity: Identity,
        fixture: &Fixture,
        post_status: hyper::StatusCode,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let peers = PeersMap::load_from_json(
            &json!({"peers":{"client":{
                "pin":fixture.client_pin,"leaf":true,"allow":["send"]
            }}})
            .to_string(),
        )
        .unwrap();
        let acceptor = crate::fed::make_tls_acceptor(
            &[CertificateDer::from(identity.cert)],
            &identity.key,
            Arc::new(peers),
        )
        .unwrap();
        let db = fixture.fs.db.clone();
        let (tx, received) = tokio::sync::mpsc::unbounded_channel();
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    connection = listener.accept() => {
                        let (tcp, _) = connection.unwrap();
                        count.fetch_add(1, Ordering::SeqCst);
                        let acceptor = acceptor.clone();
                        let tx = tx.clone();
                        let db = db.clone();
                        connections.spawn(async move {
                            let Ok(Ok(tls)) = tokio::time::timeout(Duration::from_secs(3), acceptor.accept(tcp)).await else { return; };
                            let service = hyper::service::service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
                                let tx = tx.clone();
                                let db = db.clone();
                                async move {
                                    let method = request.method().clone();
                                    let path = request.uri().to_string();
                                    let bytes = request.into_body().collect().await.unwrap().to_bytes();
                                    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                                    let outbound_peer = body["id"].as_str().and_then(|id| {
                                        crate::storage::get_outbound(&db.lock().unwrap(), id).unwrap().map(|row| row.peer)
                                    });
                                    let response = if method == hyper::Method::POST {
                                        serde_json::to_string(&crate::inbox::DeliveryResponse {
                                            session_id: "fixture-target".into(), from_name: "fixture".into(), bytes: 1,
                                            message_id: body["id"].as_str().unwrap().into(), outcome: Some("queued".into()),
                                        }).unwrap()
                                    } else { "[]".into() };
                                    let status = if method == hyper::Method::POST { post_status } else { hyper::StatusCode::OK };
                                    let _ = tx.send(X6Http { method, path, body, outbound_peer });
                                    Ok::<_, Infallible>(hyper::Response::builder().status(status).body(http_body_util::Full::new(bytes::Bytes::from(response))).unwrap())
                                }
                            });
                            let _ = hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(tls), service).await;
                        });
                    }
                    Some(result) = connections.join_next(), if !connections.is_empty() => result.unwrap(),
                }
            }
        });
        Self {
            address,
            accepted,
            received,
            task,
        }
    }
}

impl Drop for X6Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn x6_app(fixture: &Fixture) -> Arc<crate::http::AppState> {
    let fs = &fixture.fs;
    Arc::new(crate::http::AppState {
        sessions_dirs: fs.sessions_dirs.clone(),
        agy_config: fs.agy_config.clone(),
        agy_store: fs.agy_store.clone(),
        pi_store: fs.pi_store.clone(),
        pi_notify_tx: fs.pi_notify_tx.clone(),
        svc_store: fs.svc_store.clone(),
        svc_notify_tx: fs.svc_notify_tx.clone(),
        node_name: fs.node_name.clone(),
        max_body: fs.max_body,
        max_attachment_bytes: fs.max_attachment_bytes,
        request_counter: AtomicU64::new(0),
        db: fs.db.clone(),
        notify_tx: fs.notify_tx.clone(),
        reply_ttl: fs.reply_ttl,
        idempotency_ttl: Duration::from_secs(3600),
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(16)),
        fed_state: Some(fs.clone()),
    })
}

async fn x6_surface_send(discovery_succeeds: bool, post_fails: bool) {
    let ca = Ca::new();
    let mut fixture = Fixture::new(&ca, &[(N, None)]);
    let (cert, key, pin) = crate::fed::generate_self_signed_ed25519("fixture-hub").unwrap();
    let mut hub = X6Server::start(Identity { cert, key }, &fixture).await;
    let mut target = X6Server::with_status(
        ca.issue(if discovery_succeeds { N } else { M }),
        &fixture,
        if post_fails {
            hyper::StatusCode::SERVICE_UNAVAILABLE
        } else {
            hyper::StatusCode::OK
        },
    )
    .await;
    let policy = PeersMap::load_from_json(&json!({"peers":{
        "hub":{"address":hub.address.to_string(),"pin":pin,"allow":["send","reply"],"dial":"outbound","default_route":true},
        (N):{"ca":fixture._root.path().join("ca.pem"),"identities":[uri(N)],"allow":["send","reply"]}
    }}).to_string()).unwrap();
    Arc::get_mut(&mut fixture.fs).unwrap().peers = Arc::new(policy).into();
    let now = Instant::now();
    fixture
        .fs
        .discovery
        .candidates
        .write()
        .unwrap()
        .inject_for_test(Candidate {
            addr: target.address,
            source: Source::Mdns,
            insertion_gen: 0,
            hint: Some(uri(N)),
            root_fp: None,
            seen_at: now,
            expires_at: now + Duration::from_secs(60),
        });
    let state = x6_app(&fixture);
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        crate::surface::send(
            &state,
            &crate::surface::Sender::service("sender"),
            &format!("receiver@{N}"),
            "x6",
            None,
        ),
    )
    .await
    .unwrap();
    if post_fails {
        assert!(
            matches!(result, Err(AppError::ServiceUnavailable(_))),
            "{result:?}"
        );
        let post = tokio::time::timeout(Duration::from_secs(2), target.received.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(post.method, hyper::Method::POST);
        assert_eq!(post.outbound_peer.as_deref(), Some(N));
        assert_eq!(target.accepted.load(Ordering::SeqCst), 1);
        assert_eq!(
            hub.accepted.load(Ordering::SeqCst),
            0,
            "request failure retried via the hub"
        );
        assert!(
            target.received.try_recv().is_err(),
            "application request repeated"
        );
        return;
    }
    assert!(
        result.is_ok(),
        "same SEND lost its prepared operation route: {result:?}"
    );
    let result = result.unwrap();
    assert_eq!(result.outcome, "queued");
    if discovery_succeeds {
        assert_eq!(
            target.accepted.load(Ordering::SeqCst),
            1,
            "verified discovery directness was lost"
        );
    }
    let receiver = if discovery_succeeds {
        &mut target.received
    } else {
        &mut hub.received
    };
    let post = tokio::time::timeout(Duration::from_secs(2), receiver.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(post.method, hyper::Method::POST);
    assert_eq!(post.path, "/fed/v2/messages");
    assert_eq!(
        post.body["to"]["ref"],
        if discovery_succeeds {
            "receiver".to_string()
        } else {
            format!("receiver@{N}")
        }
    );
    assert!(
        post.body["forwarded"].is_null(),
        "sender fabricated forwarding provenance"
    );
    let actual_peer = if discovery_succeeds { N } else { "hub" };
    assert_eq!(
        post.outbound_peer.as_deref(),
        Some(actual_peer),
        "bookkeeping preceded the operation route"
    );
    let outbound = crate::storage::get_outbound(&state.db.lock().unwrap(), &result.message_id)
        .unwrap()
        .unwrap();
    assert_eq!(outbound.peer, actual_peer);
    assert_eq!(outbound.target_ref, format!("fixture-target@{N}"));
    assert_eq!(
        target.accepted.load(Ordering::SeqCst),
        1,
        "discovered TLS was discarded and probed twice"
    );
    if discovery_succeeds {
        assert_eq!(
            hub.accepted.load(Ordering::SeqCst),
            0,
            "direct success contacted the hub"
        );
    } else {
        assert!(
            target.received.try_recv().is_err(),
            "rejected discovery received an application request"
        );
        let poll = tokio::time::timeout(Duration::from_secs(2), hub.received.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(poll.method, hyper::Method::GET);
        assert!(
            poll.path
                .starts_with(&format!("/fed/v2/messages/{}/replies?", result.message_id)),
            "poller did not use the actual hub: {}",
            poll.path
        );
    }
}

#[tokio::test]
async fn x6_failed_discovery_uses_hub_within_same_surface_send() {
    x6_surface_send(false, false).await;
}

#[tokio::test]
async fn x6_successful_discovery_uses_prepared_tls_without_hub() {
    x6_surface_send(true, false).await;
}

#[tokio::test]
async fn x6_prepared_send_rejects_a_reloaded_policy_before_request() {
    let ca = Ca::new();
    let fixture = Fixture::new(&ca, &[(N, None)]);
    let server = Server::start(ca.issue(N), &fixture.client_pin).await;
    fixture.inject(&server, &uri(N));
    let prepared = prepare_send(&fixture.fs, N).await.unwrap().unwrap();
    let current = Arc::new((*fixture.fs.current_peers()).clone());
    let acceptor = crate::fed::make_tls_acceptor(
        &[CertificateDer::from(fixture.fs.cert_der.clone())],
        &fixture.fs.key_der,
        current.clone(),
    )
    .unwrap();
    *fixture.fs.dynamic_tls.write().unwrap() = Some(crate::fed::DynamicTls {
        cert_der: fixture.fs.cert_der.clone(),
        cert_chain_der: Vec::new(),
        key_der: fixture.fs.key_der.clone(),
        ca_anchors: Default::default(),
        acceptor,
        peers: current,
    });
    let envelope = crate::fed::FedEnvelope {
        v: crate::fed::WIRE_VERSION,
        id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
        origin: crate::storage::Origin::anonymous("fixture", &fixture.fs.node_name),
        to: crate::fed::FedTarget {
            selection: None,
            expires_at: None,
            r#ref: "receiver".into(),
        },
        body: "x6".into(),
        thread_id: String::new(),
        created_at: crate::storage::now_epoch_secs(),
        forwarded: None,
        attachments: Vec::new(),
    };
    let result = crate::fed::send_federated_message_prepared_with(
        &fixture.fs,
        N,
        &envelope,
        false,
        prepared,
        None,
    )
    .await;
    assert!(
        matches!(result, Err(AppError::PeerRejected(ref detail)) if detail.contains("policy changed")),
        "old prepared proof survived reload: {result:?}"
    );
    assert_eq!(server.requests.load(Ordering::SeqCst), 0);
    assert_eq!(server.accepted.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn x6_admitted_addressless_nonleaf_is_not_prepared() {
    let ca = Ca::new();
    let mut fixture = Fixture::new(&ca, &[]);
    let policy = PeersMap::load_from_json(
        &json!({
            "peers": {},
            "hub": {"patterns": [{"pattern":"spiffe://discovery.test/host/*/user/*",
                "ca": fixture._root.path().join("ca.pem")}],
                "rules":[{"pattern":"spiffe://discovery.test/host/*/user/*","allow":["send"]}]}
        })
        .to_string(),
    )
    .unwrap();
    Arc::get_mut(&mut fixture.fs).unwrap().peers = Arc::new(policy).into();
    let policy = fixture.fs.current_peers();
    policy.admitted_clients.write().unwrap().insert(
        uri(N),
        crate::fed::AdmittedClient {
            canonical_name: N.into(),
            uri: uri(N),
            pin: fixture.client_pin.clone(),
            not_after: i64::MAX,
            config: PeerConfig {
                name: N.into(),
                pin: Some(fixture.client_pin.clone()),
                allow: vec!["send".into()],
                ..Default::default()
            },
        },
    );
    assert!(!policy.get_peer_config(N).unwrap().leaf);
    assert!(policy.get(N).is_none());
    assert!(
        prepare_send(&fixture.fs, N).await.unwrap().is_none(),
        "admitted policy entered configured discovery preparation"
    );
}

#[tokio::test]
async fn x6_request_error_does_not_retry_through_hub() {
    x6_surface_send(true, true).await;
}

#[tokio::test]
async fn discovery_adapter_static_and_candidate_client_hello_omit_sni() {
    for static_address in [true, false] {
        let ca = Ca::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let fixture = Fixture::new(&ca, &[(N, static_address.then(|| addr.to_string()))]);
        if !static_address {
            let now = Instant::now();
            fixture
                .fs
                .discovery
                .candidates
                .write()
                .unwrap()
                .inject_for_test(Candidate {
                    addr,
                    source: Source::Mdns,
                    insertion_gen: 0,
                    hint: None,
                    root_fp: None,
                    seen_at: now,
                    expires_at: now + Duration::from_secs(60),
                });
        }
        let fs = fixture.fs.clone();
        let peer = fixture.peer(N);
        let client = tokio::spawn(async move { resolve_dial(&fs, &peer).await });
        let (tcp, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
            .await
            .expect("adapter ClientHello accept deadline")
            .unwrap();
        let accepted = tokio::time::timeout(
            Duration::from_secs(3),
            tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), tcp),
        )
        .await
        .expect("adapter ClientHello capture deadline")
        .unwrap();
        let hello = accepted.client_hello();
        assert!(
            !hello.cipher_suites().is_empty(),
            "adapter fixture did not parse a real ClientHello"
        );
        assert_eq!(hello.server_name(), None, "discovery adapter emitted SNI");
        drop(accepted);
        let result = tokio::time::timeout(Duration::from_secs(3), client)
            .await
            .expect("adapter client completion deadline")
            .unwrap();
        if static_address {
            assert!(result.is_err(), "capture unexpectedly completed static TLS");
        } else {
            assert_eq!(result.unwrap().via_hub(), Some("hub"));
        }
    }
}

#[test]
fn stale_metadata_read_cannot_prune_new_generation_presence() {
    let ca = Ca::new();
    let fixture = Fixture::new(&ca, &[(N, None)]);
    let old = fixture.fs.current_peers();
    let current = Arc::new((*old).clone());
    let acceptor = crate::fed::make_tls_acceptor(
        &[CertificateDer::from(fixture.fs.cert_der.clone())],
        &fixture.fs.key_der,
        current.clone(),
    )
    .unwrap();
    *fixture.fs.dynamic_tls.write().unwrap() = Some(crate::fed::DynamicTls {
        cert_der: fixture.fs.cert_der.clone(),
        cert_chain_der: Vec::new(),
        key_der: fixture.fs.key_der.clone(),
        ca_anchors: Default::default(),
        acceptor,
        peers: current.clone(),
    });
    let now = Instant::now();
    let candidate = Candidate {
        addr: "192.0.2.1:7788".parse().unwrap(),
        source: Source::Mdns,
        insertion_gen: 0,
        hint: None,
        root_fp: None,
        seen_at: now,
        expires_at: now + Duration::from_secs(60),
    };
    assert!(fixture
        .fs
        .discovery
        .candidates
        .write()
        .unwrap()
        .upsert(candidate.clone(), now));
    let wall = crate::storage::now_epoch_secs();
    assert_eq!(
        fixture.fs.with_discovery_policy(&current, || {
            fixture.fs.discovery.record_verified(
                Presence {
                    uri: uri(N),
                    rule: N.into(),
                    policy: current.clone(),
                    candidate,
                    verified_at: now,
                    expires_at: now + Duration::from_secs(60),
                    not_after: wall + 3600,
                },
                &current,
                now,
                wall,
            )
        }),
        Some(true)
    );
    let called = std::sync::atomic::AtomicBool::new(false);
    let _ = fixture.fs.with_discovery_policy(&old, || {
        called.store(true, Ordering::SeqCst);
        fixture.fs.discovery.lookup(&uri(N), N, &old, now, wall)
    });
    assert!(
        fixture
            .fs
            .discovery
            .lookup(&uri(N), N, &current, now, wall)
            .is_some(),
        "stale metadata read pruned a new-generation presence"
    );
    assert!(
        !called.load(Ordering::SeqCst),
        "stale metadata read entered the effect"
    );
}

#[tokio::test]
async fn pin_rule_dials_only_the_candidate_whose_spki_matches_past_a_decoy() {
    let ca = Ca::new();
    let (identity, pin) = pinned_identity();
    let (decoy_identity, _) = pinned_identity();
    let fixture = Fixture::with_pins(&ca, &[], &[("laptop", &pin)]);
    let genuine = Server::start(identity, &fixture.client_pin).await;
    let decoy = Server::start(decoy_identity, &fixture.client_pin).await;
    fixture.inject(&genuine, "opaque");
    std::thread::sleep(Duration::from_millis(5));
    // Newer, so probed first.
    fixture.inject(&decoy, "opaque-decoy");
    let peer = fixture.peer("laptop");
    let dial = resolve_dial(&fixture.fs, &peer)
        .await
        .unwrap()
        .into_direct()
        .expect("the genuine candidate was not dialled");
    let actual =
        crate::fed::spki_sha256_from_der(dial.get_ref().1.peer_certificates().unwrap()[0].as_ref())
            .unwrap();
    assert_eq!(
        actual, pin,
        "a candidate with another SPKI became the pinned peer"
    );
    assert_eq!(
        decoy.accepted.load(Ordering::SeqCst),
        1,
        "the decoy was never probed"
    );
    assert_eq!(
        decoy.requests.load(Ordering::SeqCst),
        0,
        "the decoy received a request"
    );
    let policy = fixture.fs.current_peers();
    assert!(fixture
        .fs
        .discovery
        .is_negative(decoy.address, "laptop", &policy, Instant::now()));
}

fn tailnet_only(port: u16) -> Value {
    json!({"tailnet":{
        "enabled":true, "provider":"tailscale", "ports":[port],
        "tailscale":{"tags":["tag:xmsg"], "prefixes":["100.64.0.0/10"]}
    }})
}

fn visible(fixture: &Fixture, rule: &str, identity: &str) -> bool {
    fixture
        .fs
        .discovery
        .lookup(
            identity,
            rule,
            &fixture.fs.current_peers(),
            Instant::now(),
            crate::storage::now_epoch_secs(),
        )
        .is_some()
}

#[tokio::test]
async fn tailnet_only_sweep_verifies_ca_and_pin_without_sending() {
    let ca = Ca::new();
    let (pinned, pin) = pinned_identity();
    for (identity, rule, identity_key, entries, pins) in [
        (
            ca.issue(N),
            N,
            uri(N),
            vec![(N, Some(String::new()))],
            vec![],
        ),
        (
            pinned,
            "laptop",
            pin.clone(),
            vec![],
            vec![("laptop", pin.as_str())],
        ),
    ] {
        let fixture = Fixture::with_discovery(&ca, &entries, &pins, tailnet_only(7788));
        let server = Server::start(identity, &fixture.client_pin).await;
        fixture.inject_source(&server, "opaque", Source::Tailnet);
        let features = &fixture.fs.current_peers().discovery;
        assert!(features.source_enabled(Source::Tailnet));
        assert!(!features.source_enabled(Source::Mdns));

        let job = spawn_sweep(&fixture.fs);
        let reached = tokio::time::timeout(Duration::from_secs(2), async {
            while !visible(&fixture, rule, &identity_key) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        job.abort();
        reached.expect("tailnet-only sweep did not publish verified presence without SEND");
        assert_eq!(server.accepted.load(Ordering::SeqCst), 1);
        assert_eq!(server.requests.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn tailnet_manual_grant_without_known_address_delivers_send() {
    use crate::pairing::auth::{device_id_from_pin, Authority, Grant, ManualEvidence};
    use crate::pairing::codec::{ExposurePolicy, PairingProfile, SpkiDeviceId};

    let ca = Ca::new();
    let (identity, pin) = pinned_identity();
    let mut fixture = Fixture::with_discovery(&ca, &[], &[], tailnet_only(7788));
    let own = device_id_from_pin(&fixture.client_pin).unwrap();
    let subject = device_id_from_pin(&pin).unwrap();
    let name = SpkiDeviceId(subject).to_device_id_string();
    let mut policy = (*fixture.fs.current_peers()).clone();
    policy.own_device_id = Some(own);
    let now = crate::storage::now_epoch_secs();
    let profile = PairingProfile::Contact;
    policy.manual_grants.push(Grant {
        grant_id: [11; 16],
        issuer: own,
        subject,
        not_after: Some(now + 60),
        active: true,
        authority: Authority::Manual {
            profile,
            exposure: ExposurePolicy {
                profile,
                target_selectors: vec!["receiver".into()],
                principal_selectors: vec!["sender".into()],
                max_body_bytes: 64,
                max_attachment_bytes: 0,
                rate_burst: 1,
                rate_per_minute: 60,
            },
            evidence: ManualEvidence {
                transaction_id: [12; 32],
                exporter: [13; 32],
                receipt_local: vec![1],
                receipt_remote: vec![2],
                ceremony_created: now - 2,
                ceremony_expires: now + 15,
                activated_at: now - 1,
            },
        },
    });
    Arc::get_mut(&mut fixture.fs).unwrap().peers = Arc::new(policy).into();
    assert!(!fixture
        .fs
        .current_peers()
        .manual_addrs
        .contains_key(&subject));
    assert!(fixture.peer(&name).address.is_empty());
    let server = Server::start(identity, &fixture.client_pin).await;
    fixture.inject_source(&server, "opaque", Source::Tailnet);
    let (wrong, _) = pinned_identity();
    let decoy = Server::start(wrong, &fixture.client_pin).await;
    fixture.inject_source(&decoy, "opaque", Source::Tailnet);
    assert_eq!(server.accepted.load(Ordering::SeqCst), 0);

    let result = tokio::time::timeout(
        Duration::from_secs(5),
        crate::surface::send(
            &x6_app(&fixture),
            &crate::surface::Sender::service("sender"),
            &format!("receiver@{name}"),
            "fixture",
            None,
        ),
    )
    .await
    .unwrap()
    .expect("active manual grant did not deliver via its tailnet candidate");
    assert_eq!(result.outcome, "queued");
    assert_eq!(server.accepted.load(Ordering::SeqCst), 1);
    assert_eq!(server.requests.load(Ordering::SeqCst), 1);
    assert_eq!(
        decoy.accepted.load(Ordering::SeqCst),
        1,
        "wrong-key control was not probed"
    );
    assert_eq!(decoy.requests.load(Ordering::SeqCst), 0);
    assert!(visible(&fixture, &name, &pin));

    let peer = fixture.peer(&name);
    let authorized = fixture.fs.current_peers();
    for changed in ["removed", "blocked", "denied"] {
        let mut denied = (*authorized).clone();
        match changed {
            "removed" => {
                denied.manual_removed.insert([11; 16]);
            }
            "blocked" => {
                denied.manual_blocked.insert(subject);
            }
            "denied" => denied.deny.spkis.push(pin.clone()),
            _ => unreachable!(),
        }
        install_fixture_policy(&fixture, Arc::new(denied));
        assert!(
            matches!(
                resolve_dial(&fixture.fs, &peer).await,
                Err(AppError::UnknownPeer(_))
            ),
            "{changed} grant reached discovery"
        );
        assert_eq!(server.accepted.load(Ordering::SeqCst), 1);
        assert_eq!(decoy.accepted.load(Ordering::SeqCst), 1);
    }
}

fn install_fixture_policy(fixture: &Fixture, policy: Arc<PeersMap>) {
    let acceptor = crate::fed::make_tls_acceptor(
        &[CertificateDer::from(fixture.fs.cert_der.clone())],
        &fixture.fs.key_der,
        policy.clone(),
    )
    .unwrap();
    *fixture.fs.dynamic_tls.write().unwrap() = Some(crate::fed::DynamicTls {
        cert_der: fixture.fs.cert_der.clone(),
        cert_chain_der: vec![],
        key_der: fixture.fs.key_der.clone(),
        ca_anchors: Default::default(),
        acceptor,
        peers: policy,
    });
}

fn tailnet_snapshot(ips: &[&str]) -> super::super::tailnet::TailnetSnapshot {
    use super::super::tailnet::{TailnetPeer, TailnetSnapshot};
    TailnetSnapshot {
        peers: ips
            .iter()
            .map(|ip| TailnetPeer {
                ips: vec![ip.parse().unwrap()],
                online: true,
                tags: vec!["tag:xmsg".into()],
            })
            .collect(),
        listed_raw: ips.len(),
        version: None,
    }
}

#[tokio::test]
async fn late_tailnet_poll_cannot_publish_under_replaced_policy() {
    use super::super::commit_tailnet_poll;
    let ca = Ca::new();
    let fixture = Fixture::with_discovery(&ca, &[(N, None)], &[], tailnet_only(7788));
    let old = fixture.fs.current_peers();
    let config = old.discovery.tailnet.as_ref().unwrap();
    let now = Instant::now();
    commit_tailnet_poll(
        &fixture.fs,
        &old,
        config,
        Ok(tailnet_snapshot(&["100.64.0.1"])),
        now,
    );
    {
        let mut table = fixture.fs.discovery.candidates.write().unwrap();
        assert_eq!(table.addresses(), ["100.64.0.1:7788".parse().unwrap()]);
        table.clear_source(Source::Tailnet);
    }

    let mut current = (*old).clone();
    current.discovery.tailnet = None;
    install_fixture_policy(&fixture, Arc::new(current));
    commit_tailnet_poll(
        &fixture.fs,
        &old,
        config,
        Ok(tailnet_snapshot(&["100.64.0.2"])),
        now,
    );
    assert!(
        fixture.fs.discovery.candidates.read().unwrap().is_empty(),
        "late old-policy poll published a tailnet candidate"
    );
}

#[tokio::test]
async fn copied_tailnet_candidate_is_rechecked_before_connect() {
    let ca = Ca::new();
    let fixture = Fixture::with_discovery(&ca, &[(N, None)], &[], tailnet_only(7788));
    let server = Server::start(ca.issue(N), &fixture.client_pin).await;
    let copied = fixture.inject_source(&server, "opaque", Source::Tailnet);
    let policy = fixture.fs.current_peers();
    let mut newer = copied.clone();
    newer.insertion_gen += 1;
    fixture
        .fs
        .discovery
        .candidates
        .write()
        .unwrap()
        .inject_for_test(newer);
    let result = discovered(&fixture.fs, &fixture.peer(N), &policy, copied).await;
    assert!(
        matches!(result, Err(AppError::PeerRejected(ref detail)) if detail.contains("candidate expired")),
        "a copied hint with a stale insertion stamp reached connect"
    );
    assert_eq!(server.accepted.load(Ordering::SeqCst), 0);
    assert!(!visible(&fixture, N, &uri(N)));
}

struct ProbePause {
    proved: tokio::sync::oneshot::Sender<()>,
    resume: tokio::sync::oneshot::Receiver<()>,
    result: tokio::sync::oneshot::Sender<bool>,
}

static PAUSED_PROBES: std::sync::LazyLock<Mutex<std::collections::HashMap<usize, ProbePause>>> =
    std::sync::LazyLock::new(|| Mutex::new(std::collections::HashMap::new()));

pub(super) async fn pause_after_proof(fs: &FedState) -> Option<tokio::sync::oneshot::Sender<bool>> {
    let pause = PAUSED_PROBES
        .lock()
        .unwrap()
        .remove(&(fs as *const FedState as usize))?;
    pause.proved.send(()).unwrap();
    pause.resume.await.unwrap();
    Some(pause.result)
}

fn publish_loopback_candidate(
    table: &mut super::super::CandidateTable,
    config: &super::super::tailnet::TailnetConfig,
    socket: std::net::SocketAddr,
    prior: Option<&Candidate>,
    now: Instant,
) -> Candidate {
    let overlay = "100.64.0.1:7788".parse().unwrap();
    if let Some(prior) = prior {
        assert!(table.remove(Source::Tailnet, socket));
        table.inject_for_test(Candidate {
            addr: overlay,
            ..prior.clone()
        });
    }
    // Reconcile the overlay row, then present its stamp on a loopback mTLS-only fixture.
    // The overlay address never escapes the write guard.
    table.reconcile_tailnet_snapshot(
        config,
        tailnet_snapshot(&["100.64.0.1"]),
        now,
        Duration::from_secs(60),
    );
    let mut published = table
        .snapshot(now)
        .into_iter()
        .find(|row| row.addr == overlay)
        .unwrap();
    assert!(table.remove(Source::Tailnet, overlay));
    published.addr = socket;
    table.inject_for_test(published.clone());
    published
}

#[tokio::test]
async fn tailnet_post_proof_fence_rejects_remove_reinsert_and_reload_but_allows_refresh() {
    let ca = Ca::new();
    for sweep_path in [false, true] {
        for (change, allowed) in [
            ("remove", false),
            ("reinsert", false),
            ("reload", false),
            ("refresh", true),
        ] {
            let fixture = Fixture::with_discovery(&ca, &[(N, None)], &[], tailnet_only(7788));
            let server = Server::start(ca.issue(N), &fixture.client_pin).await;
            let policy = fixture.fs.current_peers();
            let config = policy.discovery.tailnet.as_ref().unwrap();
            let start = Instant::now();
            let copied = {
                let mut table = fixture.fs.discovery.candidates.write().unwrap();
                let copied =
                    publish_loopback_candidate(&mut table, config, server.address, None, start);
                assert_eq!(table.tailnet_snapshot_gen, copied.insertion_gen);
                copied
            };

            let (proved, witnessed) = tokio::sync::oneshot::channel();
            let (release, resume) = tokio::sync::oneshot::channel();
            let (result, completed) = tokio::sync::oneshot::channel();
            let key = Arc::as_ptr(&fixture.fs) as usize;
            assert!(PAUSED_PROBES
                .lock()
                .unwrap()
                .insert(
                    key,
                    ProbePause {
                        proved,
                        resume,
                        result
                    },
                )
                .is_none());
            let (sweep, on_demand) = if sweep_path {
                (Some(spawn_sweep(&fixture.fs)), None)
            } else {
                let fs = fixture.fs.clone();
                let peer = fixture.peer(N);
                (
                    None,
                    Some(tokio::spawn(async move { resolve_dial(&fs, &peer).await })),
                )
            };
            let witness = tokio::time::timeout(Duration::from_secs(2), witnessed).await;
            PAUSED_PROBES.lock().unwrap().remove(&key);
            witness
                .expect("fixture probe did not reach the completed mTLS barrier")
                .unwrap();
            assert_eq!(server.accepted.load(Ordering::SeqCst), 1);
            assert!(!visible(&fixture, N, &uri(N)));
            let updated = Instant::now();
            match change {
                "reload" => {
                    let mut current = (*policy).clone();
                    current.discovery.tailnet = None;
                    // Keep the injected row to isolate the stale policy fence from row membership.
                    install_fixture_policy(&fixture, Arc::new(current));
                }
                "remove" | "reinsert" => {
                    let mut table = fixture.fs.discovery.candidates.write().unwrap();
                    table.reconcile_tailnet_snapshot(
                        config,
                        tailnet_snapshot(&[]),
                        updated,
                        Duration::from_secs(60),
                    );
                    assert!(table.is_empty());
                    if change == "reinsert" {
                        let replacement = publish_loopback_candidate(
                            &mut table,
                            config,
                            server.address,
                            None,
                            updated,
                        );
                        assert_ne!(replacement.insertion_gen, copied.insertion_gen);
                    } else {
                        table.inject_for_test(Candidate {
                            source: Source::Mdns,
                            insertion_gen: 0,
                            ..copied.clone()
                        });
                    }
                }
                "refresh" => {
                    let mut table = fixture.fs.discovery.candidates.write().unwrap();
                    let refreshed = publish_loopback_candidate(
                        &mut table,
                        config,
                        server.address,
                        Some(&copied),
                        updated,
                    );
                    assert_eq!(refreshed.insertion_gen, copied.insertion_gen);
                    assert!(table.tailnet_snapshot_gen > refreshed.insertion_gen);
                    assert!(refreshed.expires_at >= copied.expires_at);
                }
                _ => unreachable!(),
            }
            release.send(()).unwrap();
            let recorded = tokio::time::timeout(Duration::from_secs(2), completed)
                .await
                .expect("the post-proof dial did not terminate")
                .unwrap();
            assert_eq!(
                recorded, allowed,
                "post-proof result for {change}, sweep={sweep_path}"
            );
            if let Some(task) = on_demand {
                let route = tokio::time::timeout(Duration::from_secs(2), task)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    route.is_ok_and(|dial| dial.via_hub().is_none()),
                    allowed,
                    "on-demand resolution returned a stale direct route for {change}"
                );
            }
            if let Some(task) = sweep {
                task.abort();
            }
            assert_eq!(
                visible(&fixture, N, &uri(N)),
                allowed,
                "published Presence for {change}, sweep={sweep_path}"
            );
            assert_eq!(server.requests.load(Ordering::SeqCst), 0);
        }
    }
}

#[tokio::test]
async fn tailnet_poll_errors_preserve_existing_ttl_and_report_the_failure() {
    use super::super::tailnet::TailnetError;
    use super::super::{commit_tailnet_poll, TailnetState};
    let ca = Ca::new();
    let fixture = Fixture::with_discovery(&ca, &[], &[], tailnet_only(7788));
    let policy = fixture.fs.current_peers();
    let config = policy.discovery.tailnet.as_ref().unwrap();
    let start = Instant::now();
    let mdns = Candidate {
        addr: "192.0.2.1:7788".parse().unwrap(),
        source: Source::Mdns,
        insertion_gen: 0,
        hint: None,
        root_fp: None,
        seen_at: start,
        expires_at: start + Duration::from_secs(60),
    };
    fixture
        .fs
        .discovery
        .candidates
        .write()
        .unwrap()
        .inject_for_test(mdns.clone());
    commit_tailnet_poll(
        &fixture.fs,
        &policy,
        config,
        Ok(tailnet_snapshot(&["100.64.0.1"])),
        start,
    );
    let snapshot = |now| {
        let mut rows = fixture
            .fs
            .discovery
            .candidates
            .read()
            .unwrap()
            .snapshot(now);
        rows.sort_by_key(|row| row.addr);
        rows
    };
    let before = snapshot(start);
    assert_eq!(before.len(), 2);
    for (error, expected) in [
        (TailnetError::Denied, TailnetState::Denied),
        (TailnetError::Unavailable, TailnetState::Unavailable),
        (
            TailnetError::MalformedOrOversized,
            TailnetState::MalformedOrOversized,
        ),
    ] {
        let at = start + Duration::from_secs(1);
        commit_tailnet_poll(&fixture.fs, &policy, config, Err(error), at);
        assert_eq!(
            snapshot(at),
            before,
            "tailnet error changed candidate TTL, created candidates or altered mDNS"
        );
        let status = fixture.fs.discovery.tailnet_status.lock().unwrap();
        assert_eq!(status.state, expected, "tailnet error status was hidden");
        assert_eq!(status.kept, 1);
    }
    let now = start + Duration::from_secs(2);
    commit_tailnet_poll(&fixture.fs, &policy, config, Ok(tailnet_snapshot(&[])), now);
    assert_eq!(snapshot(now), [mdns]);
    assert_eq!(
        fixture.fs.discovery.tailnet_status.lock().unwrap().state,
        TailnetState::EmptyOk
    );
}

#[tokio::test(start_paused = true)]
#[cfg(feature = "mdns")]
async fn tailnet_and_mdns_share_probe_slots_and_resolution_budget() {
    let ca = Ca::new();
    let mut settings = tailnet_only(7788);
    settings["mdns"] = json!({"browse":true, "announce":false});
    let fixture = Fixture::with_discovery(&ca, &[(N, None), (M, None)], &[], settings);
    let mdns = Server::start(ca.issue(N), &fixture.client_pin).await;
    let tailnet = Server::start(ca.issue(M), &fixture.client_pin).await;
    fixture.inject_source(&mdns, &uri(N), Source::Mdns);
    fixture.inject_source(&tailnet, &uri(M), Source::Tailnet);
    let n = fixture.peer(N);
    let m = fixture.peer(M);

    let occupied = fixture
        .fs
        .discovery
        .probes
        .acquire_many(super::super::MAX_PAIRING_HANDSHAKES as u32)
        .await
        .unwrap();
    {
        let first = resolve_dial(&fixture.fs, &n);
        let second = resolve_dial(&fixture.fs, &m);
        tokio::pin!(first, second);
        assert!(futures_util::FutureExt::now_or_never(first.as_mut()).is_none());
        assert!(futures_util::FutureExt::now_or_never(second.as_mut()).is_none());
        tokio::time::advance(Duration::from_secs(7)).await;
        assert!(futures_util::FutureExt::now_or_never(first.as_mut()).is_none());
        assert!(futures_util::FutureExt::now_or_never(second.as_mut()).is_none());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(first.await.unwrap().via_hub(), Some("hub"));
        assert_eq!(second.await.unwrap().via_hub(), Some("hub"));
    }
    assert_eq!(mdns.accepted.load(Ordering::SeqCst), 0);
    assert_eq!(tailnet.accepted.load(Ordering::SeqCst), 0);
    drop(occupied);

    tokio::time::resume();
    let (direct_n, direct_m) =
        tokio::join!(resolve_dial(&fixture.fs, &n), resolve_dial(&fixture.fs, &m));
    assert!(
        direct_n.unwrap().into_direct().is_ok(),
        "mDNS made no bounded progress"
    );
    assert!(
        direct_m.unwrap().into_direct().is_ok(),
        "tailnet made no bounded progress"
    );
    let policy = fixture.fs.current_peers();
    for (identity, rule, source) in [(uri(N), N, Source::Mdns), (uri(M), M, Source::Tailnet)] {
        let row = fixture
            .fs
            .discovery
            .lookup(
                &identity,
                rule,
                &policy,
                Instant::now(),
                crate::storage::now_epoch_secs(),
            )
            .unwrap();
        assert_eq!(row.candidate.source, source);
    }
}

#[tokio::test(start_paused = true)]
async fn tailnet_poll_loop_uses_seconds_between_real_socket_queries() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("tailscaled.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let mut discovery = tailnet_only(7788);
    discovery["tailnet"]["tailscale"]["socket"] = json!(socket);
    discovery["tailnet"]["poll_interval_secs"] = json!(5);
    let ca = Ca::new();
    let fixture = Fixture::with_discovery(&ca, &[(N, None)], &[], discovery);
    let poller = tokio::spawn(super::super::poll_tailnet(fixture.fs.clone()));
    let (mut first, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
        .await
        .expect("the initial tailnet poll did not start")
        .unwrap();
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        assert!(request.len() < 1024);
        request.push(first.read_u8().await.unwrap());
    }
    assert!(request.starts_with(b"GET /localapi/v0/status HTTP/1.1\r\n"));
    let response = b"{\"Peer\":{}}";
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        response.len()
    );
    first.write_all(header.as_bytes()).await.unwrap();
    first.write_all(response).await.unwrap();
    drop(first);
    tokio::time::timeout(
        Duration::from_secs(2),
        fixture.fs.discovery.changed.notified(),
    )
    .await
    .expect("the first socket snapshot was not reconciled");
    assert_eq!(
        super::super::health(Some(&fixture.fs))["tailnet"]["state"],
        "empty_ok"
    );

    assert!(
        tokio::time::timeout(Duration::from_secs(4), listener.accept())
            .await
            .is_err(),
        "tailnet polled before four of the configured five seconds elapsed"
    );
    let _second = tokio::time::timeout(Duration::from_secs(2), listener.accept())
        .await
        .expect("tailnet did not resume polling after five seconds")
        .unwrap();
    poller.abort();
}

struct TailnetFileReload {
    reloader: crate::fed::CredentialReloader,
    peers_path: std::path::PathBuf,
    pin: String,
}

impl TailnetFileReload {
    fn write_policy(path: &std::path::Path, pin: &str, discovery: Value) {
        let document = json!({
            "discovery": discovery,
            "peers": {"peer":{"address":"127.0.0.1:9","pin":pin,"allow":["send"]}}
        });
        std::fs::write(path, document.to_string()).unwrap();
    }

    fn start(fixture: &Fixture, initial: Value) -> Self {
        let cert_path = fixture._root.path().join("reloader.pem");
        let key_path = fixture._root.path().join("reloader.key");
        let peers_path = fixture._root.path().join("reloader.json");
        let (cert, key, _) =
            crate::fed::generate_self_signed_ed25519_pem("fixture-client").unwrap();
        std::fs::write(&cert_path, cert).unwrap();
        std::fs::write(&key_path, key).unwrap();
        let (_, _, pin) = crate::fed::generate_self_signed_ed25519("tailnet-reload-peer").unwrap();
        Self::write_policy(&peers_path, &pin, initial);
        let reloader = crate::fed::CredentialReloader::new_full(
            cert_path,
            key_path,
            Some(peers_path.clone()),
            None,
            fixture.fs.current_peers(),
            Some(fixture.fs.clone()),
            Default::default(),
        )
        .unwrap();
        Self {
            reloader,
            peers_path,
            pin,
        }
    }

    fn reload(&self, discovery: Value) {
        Self::write_policy(&self.peers_path, &self.pin, discovery);
        assert!(self.reloader.check_and_reload().unwrap());
    }

    fn reload_with_candidates_contended(&self, fs: &FedState, discovery: Value) {
        Self::write_policy(&self.peers_path, &self.pin, discovery);
        let table = fs.discovery.candidates.write().unwrap();
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| self.reloader.check_and_reload());
            let deadline = Instant::now() + Duration::from_secs(2);
            let mut tls_blocked = false;
            while Instant::now() < deadline {
                if matches!(
                    fs.dynamic_tls.try_read(),
                    Err(std::sync::TryLockError::WouldBlock)
                ) {
                    tls_blocked = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            drop(table);
            assert!(worker.join().unwrap().unwrap());
            assert!(
                tls_blocked,
                "policy reload did not acquire dynamic_tls before waiting on candidates"
            );
        });
    }
}

#[tokio::test]
async fn tailnet_disabled_health_hides_stale_poll_diagnostics() {
    use super::super::{commit_tailnet_poll, health};

    let ca = Ca::new();
    let initial = tailnet_only(7788);
    let fixture = Fixture::with_discovery(&ca, &[], &[], initial.clone());
    let files = TailnetFileReload::start(&fixture, initial);
    let old = fixture.fs.current_peers();
    let mut snapshot = tailnet_snapshot(&["100.64.0.1"]);
    snapshot.version = Some("provider-before-disable".into());
    commit_tailnet_poll(
        &fixture.fs,
        &old,
        old.discovery.tailnet.as_ref().unwrap(),
        Ok(snapshot),
        Instant::now(),
    );
    let active = health(Some(&fixture.fs));
    assert_eq!(active["tailnet"]["state"], "active");
    assert_eq!(active["tailnet"]["version"], "provider-before-disable");

    files.reload(Value::Null);
    assert!(fixture.fs.current_peers().discovery.tailnet.is_none());
    let disabled = &health(Some(&fixture.fs))["tailnet"];
    assert_eq!(
        disabled["state"], "disabled",
        "disabled health exposed stale tailnet state"
    );
    assert_eq!(disabled["kept"], 0);
    assert!(disabled.get("version").is_none());
}

#[tokio::test]
async fn real_tailnet_policy_reload_resets_enabled_status_and_wakes_poller() {
    use super::super::health;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("tailscaled.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let ca = Ca::new();
    let fixture = Fixture::with_discovery(&ca, &[], &[], Value::Null);
    let files = TailnetFileReload::start(&fixture, Value::Null);
    let discovery_at = |port| {
        let mut discovery = tailnet_only(port);
        discovery["tailnet"]["tailscale"]["socket"] = json!(socket);
        discovery
    };

    let poller = tokio::spawn(super::super::poll_tailnet(fixture.fs.clone()));
    assert!(
        tokio::time::timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err()
    );
    assert_eq!(health(Some(&fixture.fs))["tailnet"]["state"], "disabled");
    files.reload(discovery_at(7788));
    let (mut first, _) = tokio::time::timeout(Duration::from_secs(1), listener.accept())
        .await
        .expect("enabled tailnet policy reload did not reset poll status or wake the parked poller")
        .unwrap();
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        assert!(request.len() < 1024);
        request.push(first.read_u8().await.unwrap());
    }
    assert!(request.starts_with(b"GET /localapi/v0/status HTTP/1.1\r\n"));
    let response = br#"{"Version":"provider-before-reload","Peer":{"entry":{"Online":true,"Tags":["tag:xmsg"],"TailscaleIPs":["100.64.0.1"]}}}"#;
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        response.len()
    );
    first.write_all(header.as_bytes()).await.unwrap();
    first.write_all(response).await.unwrap();
    drop(first);
    tokio::time::timeout(
        Duration::from_secs(1),
        fixture.fs.discovery.changed.notified(),
    )
    .await
    .expect("first enabled poll did not reconcile");
    let active = health(Some(&fixture.fs));
    assert_eq!(active["tailnet"]["state"], "active");
    assert_eq!(active["tailnet"]["version"], "provider-before-reload");

    files.reload_with_candidates_contended(&fixture.fs, discovery_at(7789));
    let changed = &health(Some(&fixture.fs))["tailnet"];
    assert_eq!(
        changed["state"], "starting",
        "enabled tailnet policy reload did not reset poll status"
    );
    assert!(changed.get("version").is_none());
    assert_eq!(changed["kept"], 0);
    let _second = tokio::time::timeout(Duration::from_secs(1), listener.accept())
        .await
        .expect("changed tailnet policy did not wake sleeping poller")
        .unwrap();
    poller.abort();
}

#[test]
fn candidate_selection_uses_supplied_policy_without_relocking_tls() {
    let ca = Ca::new();
    let fixture = Fixture::with_discovery(&ca, &[(N, None)], &[], tailnet_only(7788));
    let policy = fixture.fs.current_peers();
    let peer = fixture.peer(N);
    let now = Instant::now();
    let addr = "100.64.0.1:7788".parse().unwrap();
    assert!(fixture.fs.discovery.candidates.write().unwrap().upsert(
        Candidate {
            addr,
            source: Source::Tailnet,
            insertion_gen: 0,
            hint: None,
            root_fp: None,
            seen_at: now,
            expires_at: now + Duration::from_secs(60),
        },
        now,
    ));

    let selected = std::thread::scope(|scope| {
        let current = fixture.fs.dynamic_tls.write().unwrap();
        let (started, ready) = std::sync::mpsc::channel();
        let (result, done) = std::sync::mpsc::channel();
        let (fs, peer, policy) = (&fixture.fs, &peer, &policy);
        scope.spawn(move || {
            started.send(()).unwrap();
            let _ = result.send(candidates(fs, peer, policy, now));
        });
        let selected = ready
            .recv_timeout(Duration::from_secs(2))
            .and_then(|()| done.recv_timeout(Duration::from_secs(2)));
        drop(current);
        selected
    });
    let selected =
        selected.expect("dial candidate selection acquired dynamic TLS under a candidate read");
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].addr, addr);
}

#[test]
fn tailnet_poll_commit_takes_policy_before_candidate_table() {
    use super::super::commit_tailnet_poll;
    use super::super::tailnet::TailnetError;

    let ca = Ca::new();
    let fixture = Fixture::with_discovery(&ca, &[(N, None)], &[], tailnet_only(7788));
    let policy = fixture.fs.current_peers();
    let config = policy.discovery.tailnet.as_ref().unwrap();
    for answer in [
        Ok(tailnet_snapshot(&["100.64.0.1"])),
        Err(TailnetError::Unavailable),
    ] {
        let ordered = std::thread::scope(|scope| {
            let held = fixture.fs.discovery.candidates.write().unwrap();
            let fs = &fixture.fs;
            let policy = &policy;
            let worker = scope
                .spawn(move || commit_tailnet_poll(fs, policy, config, answer, Instant::now()));
            let deadline = Instant::now() + Duration::from_secs(2);
            let ordered = loop {
                if matches!(
                    fs.dynamic_tls.try_write(),
                    Err(std::sync::TryLockError::WouldBlock)
                ) {
                    break true;
                }
                if Instant::now() >= deadline {
                    break false;
                }
                std::thread::sleep(Duration::from_millis(1));
            };
            drop(held);
            worker.join().unwrap();
            ordered
        });
        assert!(
            ordered,
            "tailnet poll commit waited for candidates before fencing the policy"
        );
    }
}

#[tokio::test]
async fn tailnet_ca_presence_expires_with_the_authenticated_certificate() {
    let ca = Ca::new();
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let wall_now = crate::storage::now_epoch_secs();
    let not_after = wall_now + 30;
    let mut params = rcgen::CertificateParams::default();
    params.subject_alt_names = vec![rcgen::SanType::URI(uri(N).try_into().unwrap())];
    params.not_before = time::OffsetDateTime::from_unix_timestamp(wall_now - 5).unwrap();
    params.not_after = time::OffsetDateTime::from_unix_timestamp(not_after).unwrap();
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let cert = params
        .signed_by(&key, &rcgen::Issuer::from_params(&ca.params, &ca.key))
        .unwrap();

    let fixture = Fixture::with_discovery(&ca, &[(N, None)], &[], tailnet_only(7788));
    let identity = Identity {
        cert: cert.der().to_vec(),
        key: key.serialize_der(),
    };
    let server = Server::start(identity, &fixture.client_pin).await;
    let candidate = fixture.inject_source(&server, "opaque", Source::Tailnet);
    let dial = resolve_dial(&fixture.fs, &fixture.peer(N)).await.unwrap();
    assert!(
        dial.into_direct().is_ok(),
        "short-lived CA leaf did not authenticate"
    );
    assert_eq!(server.accepted.load(Ordering::SeqCst), 1);
    let policy = fixture.fs.current_peers();
    let now = Instant::now();
    let identity = uri(N);
    let row = fixture
        .fs
        .discovery
        .lookup(&identity, N, &policy, now, crate::storage::now_epoch_secs())
        .expect("successful CA handshake did not publish presence");
    assert_eq!(row.candidate.source, Source::Tailnet);
    assert_eq!(
        row.not_after, not_after,
        "tailnet presence lost the authenticated CA certificate expiry"
    );
    assert!(row.expires_at < candidate.expires_at);
    assert!(
        fixture
            .fs
            .discovery
            .lookup(&identity, N, &policy, now, not_after - 1)
            .is_some(),
        "tailnet presence vanished before the authenticated CA certificate expiry"
    );
    assert!(
        fixture
            .fs
            .discovery
            .lookup(&identity, N, &policy, now, not_after)
            .is_none(),
        "tailnet presence outlived the authenticated CA certificate"
    );
    assert_eq!(server.requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn tailnet_health_reports_only_the_provider_version_and_counts() {
    use super::super::{commit_tailnet_poll, health};

    const IP: &str = "100.64.97.83";
    const TAG: &str = "tag:private-tailnet-observation";
    const VERSION: &str = "1.98.0-fixture";
    let ca = Ca::new();
    let fixture = Fixture::with_discovery(&ca, &[(N, None)], &[], tailnet_only(7788));
    let policy = fixture.fs.current_peers();
    let mut snapshot = tailnet_snapshot(&[IP]);
    snapshot.peers[0].tags.push(TAG.into());
    snapshot.version = Some(VERSION.into());
    commit_tailnet_poll(
        &fixture.fs,
        &policy,
        policy.discovery.tailnet.as_ref().unwrap(),
        Ok(snapshot),
        Instant::now(),
    );
    let actual = health(Some(&fixture.fs));
    assert_eq!(actual["tailnet"]["state"], "active");
    assert_eq!(actual["tailnet"]["kept"], 1);
    assert_eq!(
        actual["tailnet"]["version"], VERSION,
        "tailnet version diagnostic did not preserve the reported version"
    );
    let wire = actual.to_string();
    assert!(!wire.contains(IP));
    assert!(!wire.contains(TAG));
}

fn wait_for_discovery_lock(mut observed: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(2);
    while !observed() {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    true
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tailnet_dial_fences_take_policy_before_candidates() {
    let ca = Ca::new();
    for after_proof in [false, true] {
        let fixture = Fixture::with_discovery(&ca, &[(N, None)], &[], tailnet_only(7788));
        let policy = fixture.fs.current_peers();
        let peer = fixture.peer(N);
        let server = Server::start(ca.issue(N), &fixture.client_pin).await;
        let candidate = fixture.inject_source(&server, "opaque", Source::Tailnet);
        let launch = || {
            let (fs, policy, peer, candidate) = (
                fixture.fs.clone(),
                policy.clone(),
                peer.clone(),
                candidate.clone(),
            );
            tokio::spawn(async move { discovered(&fs, &peer, &policy, candidate).await })
        };
        let holds_policy = || {
            matches!(
                fixture.fs.dynamic_tls.try_write(),
                Err(std::sync::TryLockError::WouldBlock)
            )
        };
        let (task, ordered) = if after_proof {
            let (proved, witnessed) = tokio::sync::oneshot::channel();
            let (release, resume) = tokio::sync::oneshot::channel();
            let (result, _completed) = tokio::sync::oneshot::channel();
            let key = Arc::as_ptr(&fixture.fs) as usize;
            assert!(PAUSED_PROBES
                .lock()
                .unwrap()
                .insert(
                    key,
                    ProbePause {
                        proved,
                        resume,
                        result
                    }
                )
                .is_none());
            let task = launch();
            let witness = tokio::time::timeout(Duration::from_secs(2), witnessed).await;
            PAUSED_PROBES.lock().unwrap().remove(&key);
            witness
                .expect("dial did not reach the authenticated proof checkpoint")
                .unwrap();

            let held = fixture.fs.discovery.candidates.write().unwrap();
            release.send(()).unwrap();
            let ordered = wait_for_discovery_lock(holds_policy);
            drop(held);
            (task, ordered)
        } else {
            let held = fixture.fs.discovery.candidates.write().unwrap();
            let task = launch();
            let ordered = wait_for_discovery_lock(holds_policy);
            drop(held);
            (task, ordered)
        };
        let result = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
        let phase = if after_proof {
            "pre-record"
        } else {
            "pre-connect"
        };
        assert!(
            ordered,
            "{phase} waited for candidates before fencing the policy"
        );
        assert!(
            result.is_ok(),
            "{phase} no longer completed after lock release"
        );
    }
}

#[test]
fn discovery_health_releases_mdns_candidates_before_reading_policy() {
    let ca = Ca::new();
    let fixture = Fixture::with_discovery(&ca, &[(N, None)], &[], tailnet_only(7788));
    let (mdns_waited, snapshot_finished, candidates_released, health) =
        std::thread::scope(|scope| {
            let policy = fixture.fs.dynamic_tls.write().unwrap();
            let held = fixture.fs.discovery.candidates.write().unwrap();
            let worker = scope.spawn(|| super::super::health(Some(&fixture.fs)));
            let mdns_waited = wait_for_discovery_lock(|| {
                matches!(
                    fixture.fs.discovery.mdns_status.try_lock(),
                    Err(std::sync::TryLockError::WouldBlock)
                )
            });
            drop(held);
            let snapshot_finished =
                wait_for_discovery_lock(|| fixture.fs.discovery.mdns_status.try_lock().is_ok());
            let candidates_released = fixture.fs.discovery.candidates.try_write().is_ok();
            drop(policy);
            (
                mdns_waited,
                snapshot_finished,
                candidates_released,
                worker.join().unwrap(),
            )
        });
    assert!(
        mdns_waited,
        "health did not reach its mDNS candidate snapshot"
    );
    assert!(
        snapshot_finished && candidates_released,
        "health retained the mDNS candidate read while waiting for policy"
    );
    assert_eq!(health["tailnet"]["state"], "starting");
}

#[test]
fn discovery_health_holds_policy_during_tailnet_status_sample() {
    let ca = Ca::new();
    let fixture = Fixture::with_discovery(&ca, &[(N, None)], &[], tailnet_only(7788));
    let (ordered, health) = std::thread::scope(|scope| {
        let status = fixture.fs.discovery.tailnet_status.lock().unwrap();
        let worker = scope.spawn(|| super::super::health(Some(&fixture.fs)));
        let ordered = wait_for_discovery_lock(|| {
            matches!(
                fixture.fs.dynamic_tls.try_write(),
                Err(std::sync::TryLockError::WouldBlock)
            )
        });
        drop(status);
        (ordered, worker.join().unwrap())
    });
    assert!(
        ordered,
        "health tried to sample tailnet status without fencing the policy"
    );
    assert_eq!(health["tailnet"]["state"], "starting");
}

#[test]
fn tailnet_preconnect_finishes_with_a_policy_writer_queued() {
    use std::sync::mpsc;
    use std::sync::TryLockError;

    let ca = Ca::new();
    let fixture = Fixture::with_discovery(&ca, &[(N, None)], &[], tailnet_only(7788));
    let fs = fixture.fs.clone();
    let policy = fs.current_peers();
    let peer = fixture.peer(N);
    let now = Instant::now();
    // An absent candidate isolates the pre-connect fence from network activity.
    let candidate = Candidate {
        addr: "100.64.0.1:7788".parse().unwrap(),
        source: Source::Tailnet,
        insertion_gen: 0,
        hint: None,
        root_fp: None,
        seen_at: now,
        expires_at: now + Duration::from_secs(60),
    };
    let candidates = fs.discovery.candidates.write().unwrap();
    let (done, result) = mpsc::channel();
    let probe = {
        let fs = fs.clone();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let result = runtime.block_on(discovered(&fs, &peer, &policy, candidate));
            let _ = done.send(matches!(result, Err(AppError::PeerRejected(ref detail))
                if detail.contains("discovery candidate expired or policy changed")));
        })
    };
    assert!(
        wait_for_discovery_lock(|| matches!(
            fs.dynamic_tls.try_write(),
            Err(TryLockError::WouldBlock)
        )),
        "pre-connect did not hold the policy read while waiting for candidates"
    );
    let (entering, entered) = mpsc::channel();
    let writer = {
        let fs = fs.clone();
        std::thread::spawn(move || {
            entering.send(()).unwrap();
            drop(fs.dynamic_tls.write().unwrap());
        })
    };
    entered.recv_timeout(Duration::from_secs(2)).unwrap();
    #[cfg(target_os = "linux")]
    assert!(
        wait_for_discovery_lock(|| matches!(
            fs.dynamic_tls.try_read(),
            Err(TryLockError::WouldBlock)
        )),
        "a queued Linux policy writer did not block new policy readers"
    );
    drop(candidates);

    // Join only after the fence returns, since an inverted read can deadlock both threads.
    let rejected = result
        .recv_timeout(Duration::from_secs(2))
        .expect("pre-connect re-entered policy read behind a queued writer");
    probe.join().unwrap();
    writer.join().unwrap();
    assert!(
        rejected,
        "the absent candidate unexpectedly reached connect"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sweep_releases_expired_candidates_before_loading_policy() {
    let ca = Ca::new();
    let fixture = Fixture::with_discovery(&ca, &[(N, None)], &[], tailnet_only(7788));
    let seen = Instant::now() - Duration::from_secs(2);
    let addr = "100.64.0.1:7788".parse().unwrap();
    assert!(fixture.fs.discovery.candidates.write().unwrap().upsert(
        Candidate {
            addr,
            source: Source::Tailnet,
            insertion_gen: 0,
            hint: None,
            root_fp: None,
            seen_at: seen,
            expires_at: seen + Duration::from_secs(1),
        },
        seen,
    ));
    assert!(fixture
        .fs
        .discovery
        .candidates
        .read()
        .unwrap()
        .addresses()
        .contains(&addr));
    let released = {
        let policy = fixture.fs.dynamic_tls.write().unwrap();
        let sweep = spawn_sweep(&fixture.fs);
        let released = wait_for_discovery_lock(|| {
            fixture
                .fs
                .discovery
                .candidates
                .try_read()
                .is_ok_and(|table| !table.addresses().contains(&addr))
        });
        drop(policy);
        sweep.abort();
        released
    };
    assert!(
        released,
        "sweep held the candidate write while waiting for policy"
    );
}

#[tokio::test]
async fn dial_classifies_dns_tcp_tls_and_skips_invalid_leaf_polling() {
    // 1. Fake resolver error -> DNS + failed host name.
    let dns_err = super::resolve_with(
        "sini.cortex",
        "sini.cortex:7788",
        Duration::from_secs(2),
        |_addr| async {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "failed to lookup address information: Name or service not known",
            ))
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(
        super::classify_dial_error("sini.cortex:7788", &dns_err),
        super::DialFailureKind::Dns { ref host, .. } if host == "sini.cortex"
    ));

    // 2. TCP connect refused -> Tcp.
    let tcp_err = AppError::PeerUnreachable(
        "TCP connect failed to 127.0.0.1:7788 (sini.cortex): Connection refused".into(),
    );
    assert!(matches!(
        super::classify_dial_error("127.0.0.1:7788", &tcp_err),
        super::DialFailureKind::Tcp { .. }
    ));

    // 3. TLS identity failure -> Tls.
    let tls_err = crate::fed::map_tls_connect_error(
        "sini.cortex",
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid peer certificate: UnknownIssuer",
        ),
    );
    assert!(matches!(
        super::classify_dial_error("127.0.0.1:7788", &tls_err),
        super::DialFailureKind::Tls { .. }
    ));

    // 4. Frozen pre-change client / fed v<=4 wire struct must parse "no_route" cleanly.
    #[derive(serde::Deserialize)]
    struct FrozenNodeStatus {
        node: String,
        status: String,
        #[serde(default)]
        detail: Option<String>,
    }
    #[derive(serde::Deserialize)]
    struct FrozenListWire {
        recipients: Vec<serde_json::Value>,
        nodes: Vec<FrozenNodeStatus>,
        total: usize,
        truncated: bool,
    }
    let status = crate::fed::NodeStatus::failed(
        "sini.blade",
        "no_route",
        "no peer entry or route for sini.blade".to_string(),
    );
    let wire = serde_json::json!({
        "recipients": [],
        "nodes": [status],
        "total": 0,
        "truncated": false,
    });
    let parsed: FrozenListWire = serde_json::from_value(wire).unwrap();
    assert_eq!(parsed.recipients.len(), 0);
    assert_eq!(parsed.total, 0);
    assert!(!parsed.truncated);
    assert_eq!(parsed.nodes[0].node, "sini.blade");
    assert_eq!(parsed.nodes[0].status, "no_route");
    assert_eq!(
        parsed.nodes[0].detail.as_deref(),
        Some("no peer entry or route for sini.blade")
    );

    // 5. Observe-only .invalid leaf peer must NOT be inbox-polled every 5s.
    let observe_invalid_leaf: crate::fed::PeerConfig = serde_json::from_value(serde_json::json!({
        "name": "sini.collector",
        "address": "sini.collector.invalid:7788",
        "pin": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        "allow": ["observe"],
        "leaf": true,
    }))
    .unwrap();
    assert!(!observe_invalid_leaf.polls_inbox(true));
    assert!(!observe_invalid_leaf.polls_inbox(false));

    let placeholder_leaf: crate::fed::PeerConfig = serde_json::from_value(serde_json::json!({
        "name": "sini.placeholder",
        "address": "sini.placeholder.invalid:7788",
        "pin": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        "allow": ["send", "reply", "list"],
        "leaf": true,
    }))
    .unwrap();
    assert!(!placeholder_leaf.polls_inbox(true));
}
