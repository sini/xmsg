mod agy_env;
mod http_child;
#[path = "support/spawn.rs"]
mod spawn;

use std::convert::Infallible;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Stdio};
use std::sync::Arc;
use std::time::Duration;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use futures_util::{SinkExt, StreamExt};
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use tokio_tungstenite::tungstenite::{client::IntoClientRequest, http::header, Message};
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};

const BIN: &str = env!("CARGO_BIN_EXE_xmsg");
const DEADLINE: Duration = Duration::from_secs(10);
const REQUEST_ID: &str = "6f1e2d3c4b5a69788796a5b4c3d2e1f0";
type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

struct Provider {
    issuer: String,
    _task: AbortTask,
}

struct AbortTask(JoinHandle<()>);

impl Drop for AbortTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Provider {
    async fn start(directory: &Path) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
        fs::write(directory.join("fixture.pem"), cert.cert.pem()).unwrap();
        fs::write(
            directory.join("fixture.key"),
            cert.signing_key.serialize_pem(),
        )
        .unwrap();
        let tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())
                    .into(),
            )
            .unwrap();
        let tls = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("https://{}", listener.local_addr().unwrap());
        let metadata = json!({
            "issuer":issuer,
            "authorization_endpoint":format!("{issuer}/authorize"),
            "token_endpoint":format!("{issuer}/token"),
            "jwks_uri":format!("{issuer}/jwks"),
            "response_types_supported":["code"],
            "subject_types_supported":["public"],
            "id_token_signing_alg_values_supported":["ES256"]
        });
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    result = listener.accept() => {
                        let (stream, _) = result.unwrap();
                        let tls = tls.clone();
                        let metadata = metadata.clone();
                        connections.spawn(async move {
                            let Ok(stream) = tls.accept(stream).await else { return };
                            let service = service_fn(|request: Request<Incoming>| {
                                let body = match request.uri().path() {
                                    "/.well-known/openid-configuration" => Some(metadata.clone()),
                                    "/jwks" => Some(json!({"keys":[]})),
                                    _ => None,
                                };
                                async move {
                                    let (status, bytes) = body.map_or_else(
                                        || (StatusCode::NOT_FOUND, Bytes::new()),
                                        |body| (StatusCode::OK, Bytes::from(body.to_string())),
                                    );
                                    Ok::<_, Infallible>(Response::builder()
                                        .status(status)
                                        .header(header::CONTENT_TYPE, "application/json")
                                        .body(Full::new(bytes))
                                        .unwrap())
                                }
                            });
                            let _ = hyper::server::conn::http1::Builder::new()
                                .serve_connection(TokioIo::new(stream), service)
                                .await;
                        });
                    }
                    _ = connections.join_next(), if !connections.is_empty() => {}
                }
            }
        });
        Self {
            issuer,
            _task: AbortTask(task),
        }
    }
}

struct Collector(Child);

impl Drop for Collector {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn seed_native_session(config: &Path, state: &Path, issuer: &str) -> String {
    let config: Value = serde_json::from_slice(&fs::read(config).unwrap()).unwrap();
    let authority: xmsg::mission_control::Config =
        serde_json::from_value(config["mission_control"].clone()).unwrap();
    let nodes = config["sources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|source| source["node"].as_str().unwrap().to_owned())
        .collect();
    authority
        .initialize_authority_fixture(state, nodes)
        .unwrap();
    let db = rusqlite::Connection::open(state.join("authority.sqlite")).unwrap();
    let at = xmsg::storage::now_epoch_secs();
    let handle = URL_SAFE_NO_PAD.encode([19; 32]);
    let digest: [u8; 32] = Sha256::digest(handle.as_bytes()).into();
    db.execute(
        "INSERT INTO owners(principal,email,issuer,subject,entitled) VALUES (?, ?, ?, ?, 1)",
        (
            "fixture-owner",
            "owner@fixture.invalid",
            issuer,
            "fixture-subject",
        ),
    )
    .unwrap();
    let record = json!({
        "record_id":"fixture-native","class":"native","session_id":"fixture-session",
        "principal":"fixture-owner","on_behalf_of":null,"parent_record":null,
        "grants":{"kind":"owner"},"policy_generation":0,"created_at":at,"last_used_at":at,
        "idle_expires_at":at+600,"absolute_expires_at":at+600,"revoked":false
    });
    db.execute(
        "INSERT INTO records(id,digest,record) VALUES (?, ?, ?)",
        ("fixture-native", digest.as_slice(), record.to_string()),
    )
    .unwrap();
    handle
}

async fn start_collector(directory: &Path, config: &Path, state: &Path) -> (Collector, SocketAddr) {
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = reservation.local_addr().unwrap();
    drop(reservation);
    let stderr = directory.join("collector.stderr");
    // A private runtime directory, as the chart's `/run`: never the host's, where a daemon may run.
    let runtime = directory.join("xdg-runtime");
    fs::create_dir_all(&runtime).unwrap();
    let mut command = spawn::command(BIN);
    #[cfg(all(target_os = "linux", feature = "test-hooks", feature = "mdns"))]
    if directory.join("collector-hooks").is_dir() {
        command
            .env("XMSG_TEST_HOLD_DIR", directory.join("collector-hooks"))
            .env("RUST_LOG", "info,xmsg::observe_collector=debug");
    }
    let mut collector = Collector(
        command
            .env("XDG_RUNTIME_DIR", &runtime)
            .args(["observe-collector", "--config"])
            .arg(config)
            .arg("--state-dir")
            .arg(state)
            .arg("--listen")
            .arg(address.to_string())
            .env("SSL_CERT_FILE", directory.join("fixture.pem"))
            .env("NO_PROXY", "*")
            .stdout(fs::File::create(directory.join("collector.stdout")).unwrap())
            .stderr(fs::File::create(&stderr).unwrap())
            .spawn()
            .unwrap(),
    );
    timeout(DEADLINE, async {
        loop {
            if let Some(status) = collector.0.try_wait().unwrap() {
                panic!(
                    "shipped collector exited with {status}: {}",
                    fs::read_to_string(&stderr).unwrap()
                );
            }
            if TcpStream::connect(address).await.is_ok() {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("wait for shipped collector");
    (collector, address)
}

async fn handshake(address: SocketAddr, handle: &str, require_commands: bool) -> Socket {
    let mut request = format!("ws://{address}/v1/mission-control/session")
        .into_client_request()
        .unwrap();
    request.headers_mut().insert(
        header::SEC_WEBSOCKET_PROTOCOL,
        "xmsg.mission-control.v1".parse().unwrap(),
    );
    request.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Bearer {handle}").parse().unwrap(),
    );
    let (mut socket, _) = timeout(DEADLINE, connect_async(request))
        .await
        .unwrap()
        .unwrap();
    let require = if require_commands {
        json!(["commands"])
    } else {
        json!(["observe"])
    };
    let hello = json!({
        "v":1,"type":"hello","id":1,"protocol":1,
        "capabilities":["observe","commands"],"require":require
    });
    socket
        .send(Message::Text(hello.to_string().into()))
        .await
        .unwrap();
    socket
}

async fn frame(socket: &mut Socket) -> Message {
    timeout(DEADLINE, socket.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
}

async fn body(socket: &mut Socket) -> Value {
    serde_json::from_str(frame(socket).await.into_text().unwrap().as_str()).unwrap()
}

#[tokio::test]
async fn shipped_collector_withholds_all_command_carriers() {
    let directory = tempfile::tempdir().unwrap();
    let provider = Provider::start(directory.path()).await;
    let config = directory.path().join("collector.json");
    fs::write(
        &config,
        json!({
            "client_cert":"fixture.pem","client_key":"fixture.key",
            "sources":[{"node":"fixture.node","outbound_only":true}],
            "mission_control":{
                "public_origin":"https://collector.fixture.invalid",
                "issuer":provider.issuer,"client_id":"fixture-web","native_client_id":"fixture-native",
                "redirect_uri":"https://collector.fixture.invalid/login/callback",
                "allowlist":["owner@fixture.invalid"]
            }
        })
        .to_string(),
    )
    .unwrap();
    let state = directory.path().join("state");
    fs::create_dir(&state).unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let handle = seed_native_session(&config, &state, &provider.issuer);
    let (_collector, address) = start_collector(directory.path(), &config, &state).await;

    let mut socket = handshake(address, &handle, false).await;
    let hello = body(&mut socket).await;
    assert_eq!(hello["type"], "hello");
    assert_eq!(hello["actor"]["class"], "native");
    assert_eq!(
        hello["capabilities"],
        json!(["observe"]),
        "shipped hello advertised commands"
    );
    socket.close(None).await.unwrap();

    let mut required = handshake(address, &handle, true).await;
    let error = body(&mut required).await;
    assert_eq!(error["type"], "error");
    assert_eq!(error["code"], "capability_unavailable");
    let Message::Close(Some(close)) = frame(&mut required).await else {
        panic!("required commands must close with 4409");
    };
    assert_eq!(u16::from(close.code), 4409);

    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(DEADLINE)
        .build()
        .unwrap();
    let prepare = json!({
        "v":1,"type":"prepare","request_id":REQUEST_ID,
        "requested_at":xmsg::storage::now_epoch_secs()*1_000,"verb":"send",
        "target":{
            "node":"fixture.node","endpoint":"claude-1@fixture.node",
            "state_epoch":"0a1b2c3d4e5f60718293a4b5c6d7e8f9","incarnation":3,
            "selector":{"kind":"execution","session_id":"exec-alpha","generation":7}
        },
        "params":{"text":"Check the task status."}
    });
    let commit = json!({
        "v":1,"type":"commit","request_id":REQUEST_ID,
        "intent":URL_SAFE_NO_PAD.encode([0;16]),"digest":format!("sha256:{}", "0".repeat(64))
    });
    for (path, request) in [
        (
            "prepare",
            client
                .post(format!(
                    "http://{address}/v1/mission-control/commands/prepare"
                ))
                .json(&prepare),
        ),
        (
            "commit",
            client
                .post(format!(
                    "http://{address}/v1/mission-control/commands/commit"
                ))
                .json(&commit),
        ),
        (
            "lookup",
            client.get(format!("http://{address}/v1/receipts/{REQUEST_ID}")),
        ),
    ] {
        let reply = request.bearer_auth(&handle).send().await.unwrap();
        assert_eq!(reply.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
        let error: Value = reply.json().await.unwrap();
        assert_eq!(error["type"], "error", "{path}");
        assert_eq!(error["code"], "unavailable", "{path}");
        assert!(
            error.get("intent").is_none() && error.get("receipt_id").is_none(),
            "{path}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Browser send (plane A). Harness: a real scratch `xmsg serve` is `mission_control.send.http_socket`
// (through a counting pass-through), holds the target conversation's real claim and records the
// reply; the collector observes a pinned mTLS export fixture that carries that daemon's instance
// ids, its node name and an activity pair.
// ---------------------------------------------------------------------------------------------

use agy_env::ScrubAgyEnv;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use xmsg::observe_export::{
    Availability, EndpointDescriptor, EndpointKind, EventKind, ExportEvent, ExportPage,
    ExportSnapshot, Harness, RegistrationState, SnapshotAvailability,
};

const X: &str = "5a1e0c2d-0000-4000-8000-0000000000a1";
const Y: &str = "5a1e0c2d-0000-4000-8000-0000000000b2";
const PI: &str = "5a1e0c2d-0000-4000-8000-0000000000c3";
const EPOCH: &str = "0a1b2c3d4e5f60718293a4b5c6d7e8f9";
const INCARNATION: u64 = 5;
const REQUEST_B: &str = "7a1e2d3c4b5a69788796a5b4c3d2e1f0";

/// The `http_child` re-entry point: a no-op in a normal run.
#[test]
fn http_child_entry() {
    http_child::serve_if_child();
}

struct Daemon {
    sessions: PathBuf,
    http_sock: PathBuf,
    db: PathBuf,
    child: Child,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Daemon {
    /// `xmsg serve` whose node name is the one its federation certificate derives; with `fed`, also
    /// a federation hub on that 127.0.0.1 port admitting its peers file.
    fn start_with(dir: &Path, cert: &Path, key: &Path, fed: Option<(u16, &Path)>) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let run = dir.join("run");
        let sessions = dir.join("sessions");
        for d in [dir, run.as_path(), sessions.as_path()] {
            fs::create_dir_all(d).unwrap();
            fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let http_sock = run.join("http.sock");
        let fed: Vec<std::ffi::OsString> = fed.map_or_else(Vec::new, |(port, peers)| {
            vec![
                "--fed-listen".into(),
                format!("127.0.0.1:{port}").into(),
                "--peers-file".into(),
                peers.into(),
            ]
        });
        let mut child = spawn::command(BIN)
            .scrub_agy_env()
            .env("XDG_RUNTIME_DIR", &run)
            .env("HOME", dir)
            .arg("serve")
            .arg("--db-path")
            .arg(dir.join("xmsg.db"))
            .arg("--sessions-dir")
            .arg(&sessions)
            .arg("--http-sock")
            .arg(&http_sock)
            .arg("--agent-sock")
            .arg(run.join("agent.sock"))
            .arg("--register-sock")
            .arg(run.join("register.sock"))
            .arg("--fed-cert")
            .arg(cert)
            .arg("--fed-key")
            .arg(key)
            .args(fed)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        for _ in 0..1200 {
            if std::os::unix::net::UnixStream::connect(&http_sock).is_ok() {
                return Self {
                    sessions,
                    http_sock,
                    db: dir.join("xmsg.db"),
                    child,
                };
            }
            if let Ok(Some(status)) = child.try_wait() {
                panic!("xmsg serve exited early: {status}");
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("xmsg serve never bound http.sock");
    }

    async fn http(&self, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
        let (sock, method, path) = (self.http_sock.clone(), method.to_owned(), path.to_owned());
        tokio::task::spawn_blocking(move || {
            let body = body.map(|b| b.to_string());
            let (status, text) = xmsg::http::http_request_unix_within(
                &sock,
                &method,
                &path,
                body.as_deref(),
                Duration::from_secs(10),
            )
            .unwrap();
            (
                status.as_u16(),
                serde_json::from_str(&text).unwrap_or(Value::Null),
            )
        })
        .await
        .unwrap()
    }

    /// A Claude fake: `pid` presents conversation `id`, delivered to `inbox`.
    fn claude(&self, tag: &str, pid: u32, id: &str, inbox: &Path) {
        let session = json!({
            "pid": pid, "sessionId": id, "name": tag, "cwd": "/w", "status": "idle",
            "kind": "interactive", "startedAt": 1, "updatedAt": 2,
            "procStart": xmsg::process::starttime(Path::new(xmsg::process::LIVE_PROC_ROOT), pid)
                .expect("live start time"),
            "messagingSocketPath": inbox.display().to_string(),
        });
        fs::write(
            self.sessions.join(format!("{pid}_{tag}.json")),
            session.to_string(),
        )
        .unwrap();
    }

    async fn recipients(&self) -> Vec<String> {
        let (status, body) = self.http("GET", "/v1/recipients", None).await;
        assert_eq!(status, 200, "{body}");
        body["recipients"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["address"].as_str().unwrap().to_owned())
            .collect()
    }

    async fn wait_recipient(&self, address: &str) -> Vec<String> {
        for _ in 0..200 {
            let all = self.recipients().await;
            if all.iter().any(|a| a == address) {
                return all;
            }
            sleep(Duration::from_millis(50)).await;
        }
        panic!("{address} never claimed: {:?}", self.recipients().await);
    }
}

/// Every delivered line of a Claude fake's inbox.
struct Inbox {
    _dir: tempfile::TempDir,
    sock: PathBuf,
    lines: Arc<Mutex<Vec<String>>>,
}

fn inbox() -> Inbox {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("inbox.sock");
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    let lines = Arc::new(Mutex::new(Vec::new()));
    let rx = lines.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let rx = rx.clone();
            tokio::spawn(async move {
                use tokio::io::AsyncReadExt;
                let mut buf = String::new();
                let _ = stream.read_to_string(&mut buf).await;
                rx.lock().unwrap().push(buf);
            });
        }
    });
    Inbox {
        _dir: dir,
        sock,
        lines,
    }
}

/// A pass-through to the daemon's `http.sock` that counts every connection Mission Control opens.
struct Counted {
    path: PathBuf,
    count: Arc<AtomicUsize>,
    _task: AbortTask,
}

fn counted(dir: &Path, target: PathBuf) -> Counted {
    let path = dir.join("send.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    let task = tokio::spawn(async move {
        while let Ok((mut inbound, _)) = listener.accept().await {
            seen.fetch_add(1, Ordering::SeqCst);
            let target = target.clone();
            tokio::spawn(async move {
                if let Ok(mut outbound) = tokio::net::UnixStream::connect(&target).await {
                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                }
            });
        }
    });
    Counted {
        path,
        count,
        _task: AbortTask(task),
    }
}

/// The pinned mTLS export the collector polls: one snapshot and an append-only event page.
struct Export {
    node: String,
    address: SocketAddr,
    pin: String,
    events: Arc<Mutex<Vec<ExportEvent>>>,
    polls: Arc<AtomicUsize>,
    /// The source refuses the collector (403), which masks its node.
    deny: Arc<std::sync::atomic::AtomicBool>,
    unavailable: Arc<std::sync::atomic::AtomicBool>,
    _task: AbortTask,
}

fn activity(incarnation: u64) -> xmsg::activity::ActivityDescriptor {
    let now = xmsg::storage::now_epoch_secs();
    xmsg::activity::ActivityDescriptor {
        state: xmsg::activity::ActivityState::Idle,
        block: None,
        reason: None,
        state_epoch: EPOCH.into(),
        incarnation,
        revision: 1,
        changed_at: now,
        fresh_at: now,
    }
}

fn descriptor(node: &str, id: &str, harness: Harness) -> EndpointDescriptor {
    EndpointDescriptor {
        id: format!("{id}@{node}"),
        node: node.into(),
        kind: EndpointKind::Instance,
        harness,
        state: RegistrationState::Registered,
        source_at: Some(xmsg::storage::now_epoch_secs()),
        label: Some(format!("{id} label")),
        context: None,
        activity: Some(activity(INCARNATION)),
    }
}

impl Export {
    /// The export speaks for the daemon's node: it presents the daemon's federation certificate,
    /// written to `node.pem` and `node.key`.
    async fn start(directory: &Path) -> Self {
        Self::start_for(directory, None).await
    }

    /// As `start`; with `client`, the export admits that existing collector identity
    /// (`client.pem`) instead of minting one, so one collector can observe several exports.
    async fn start_for(directory: &Path, client: Option<&Path>) -> Self {
        let server = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        fs::write(directory.join("node.pem"), server.cert.pem()).unwrap();
        fs::write(
            directory.join("node.key"),
            server.signing_key.serialize_pem(),
        )
        .unwrap();
        let client_der = match client {
            Some(pem) => {
                use rustls::pki_types::pem::PemObject;
                rustls::pki_types::CertificateDer::from_pem_file(pem)
                    .unwrap()
                    .to_vec()
            }
            None => {
                let client = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
                fs::write(directory.join("client.pem"), client.cert.pem()).unwrap();
                fs::write(
                    directory.join("client.key"),
                    client.signing_key.serialize_pem(),
                )
                .unwrap();
                client.cert.der().to_vec()
            }
        };
        let pin = xmsg::fed::spki_sha256_from_der(server.cert.der()).unwrap();
        let node = xmsg::node::node_name_from_pin(&pin).unwrap();
        let node = node.as_str();
        let client_pin = xmsg::fed::spki_sha256_from_der(&client_der).unwrap();
        let client_node = xmsg::node::node_name_from_pin(&client_pin).unwrap();
        let peers = Arc::new(
            xmsg::fed::PeersMap::load_from_json(
                &json!({client_node.clone():{"address":"127.0.0.1:1","pin":client_pin,"allow":["observe"]}})
                    .to_string(),
            )
            .unwrap(),
        );
        let acceptor = xmsg::fed::make_tls_acceptor(
            &[server.cert.der().clone()],
            &server.signing_key.serialize_der(),
            peers,
        )
        .unwrap();
        let scope = xmsg::observe_export::Scope::new(node, &client_node, None, true)
            .unwrap()
            .fingerprint()
            .to_owned();
        let snapshot = Arc::new(Mutex::new(ExportSnapshot {
            v: 2,
            node: node.into(),
            scope: scope.clone(),
            observed_at: xmsg::storage::now_epoch_secs(),
            endpoints: vec![
                descriptor(node, X, Harness::Claude),
                descriptor(node, Y, Harness::Codex),
                descriptor(node, PI, Harness::Pi),
                descriptor(node, &format!("{X}~2"), Harness::Claude),
            ],
            truncated: false,
            available: SnapshotAvailability::Partial,
            activity: xmsg::activity::SnapshotActivity {
                status: xmsg::activity::ActivityStatus::Enabled,
                complete: true,
            },
        }));
        let events = Arc::new(Mutex::new(Vec::<ExportEvent>::new()));
        let polls = Arc::new(AtomicUsize::new(0));
        let deny = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let refuse = deny.clone();
        let unavailable = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let failed = unavailable.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (snap, evs, seen, page_node, page_scope) = (
            snapshot.clone(),
            events.clone(),
            polls.clone(),
            node.to_owned(),
            scope.clone(),
        );
        let task = tokio::spawn(async move {
            let mut tasks = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let Ok((tcp, _)) = accepted else { continue };
                        let (acceptor, snap, evs, seen, page_node, page_scope, refuse) =
                            (acceptor.clone(), snap.clone(), evs.clone(), seen.clone(), page_node.clone(), page_scope.clone(), refuse.clone());
                        let failed = failed.clone();
                        tasks.spawn(async move {
                            let Ok(tls) = acceptor.accept(tcp).await else { return };
                            let service = service_fn(move |request: Request<Incoming>| {
                                let resource = request.uri().to_string();
                                if refuse.load(Ordering::SeqCst) {
                                    seen.fetch_add(1, Ordering::SeqCst);
                                    let mut denied = Response::new(Full::new(Bytes::new()));
                                    *denied.status_mut() = StatusCode::FORBIDDEN;
                                    return std::future::ready(Ok::<_, Infallible>(denied));
                                }
                                if failed.load(Ordering::SeqCst) {
                                    let mut response = Response::new(Full::new(Bytes::new()));
                                    *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
                                    return std::future::ready(Ok::<_, Infallible>(response));
                                }
                                let bytes = if resource.starts_with("/fed/v2/observe/snapshot") {
                                    let mut current = snap.lock().unwrap().clone();
                                    current.observed_at = xmsg::storage::now_epoch_secs();
                                    serde_json::to_vec(&current).unwrap()
                                } else if resource.starts_with("/fed/v2/observe/events") {
                                    seen.fetch_add(1, Ordering::SeqCst);
                                    let after = resource
                                        .split(['?', '&'])
                                        .find_map(|pair| pair.strip_prefix("after="))
                                        .and_then(|n| n.parse::<i64>().ok())
                                        .unwrap_or(0);
                                    let all = evs.lock().unwrap().clone();
                                    let events: Vec<_> =
                                        all.into_iter().filter(|e| e.sequence > after).collect();
                                    let next = events.last().map_or(after, |e| e.sequence);
                                    serde_json::to_vec(&ExportPage {
                                        v: 2,
                                        node: page_node.clone(),
                                        epoch: "fixture-epoch".into(),
                                        scope: page_scope.clone(),
                                        events,
                                        next,
                                        has_more: false,
                                        gaps: Vec::new(),
                                        available: true,
                                    })
                                    .unwrap()
                                } else {
                                    panic!("collector reached a consuming bus path: {resource}");
                                };
                                std::future::ready(Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(bytes)))))
                            });
                            let _ = hyper::server::conn::http1::Builder::new()
                                .serve_connection(TokioIo::new(tls), service)
                                .await;
                        });
                    }
                    Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                }
            }
        });
        Self {
            node: node.into(),
            address,
            pin,
            events,
            polls,
            deny,
            unavailable,
            _task: AbortTask(task),
        }
    }

    /// Waits until the collector has polled the events page `n` more times.
    async fn polled(&self, n: usize) {
        let start = self.polls.load(Ordering::SeqCst);
        timeout(Duration::from_secs(20), async {
            while self.polls.load(Ordering::SeqCst) < start + n {
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("collector stopped polling the export");
        sleep(Duration::from_millis(300)).await;
    }

    fn push(&self, mut event: ExportEvent) {
        let mut events = self.events.lock().unwrap();
        event.sequence = events.len() as i64 + 1;
        events.push(event);
    }

    /// An activity change for `id`, as the node's journal reports it.
    fn activity_changed(&self, id: &str, descriptor: xmsg::activity::ActivityDescriptor) {
        let now = xmsg::storage::now_epoch_secs();
        self.push(ExportEvent {
            recipient_receipt: None,
            sequence: 0,
            source_at: Some(now),
            observed_at: now,
            persisted_at: now,
            kind: EventKind::ActivityChanged,
            from: Some(format!("{id}@{}", self.node)),
            to: None,
            message_id: None,
            reply_id: None,
            thread_id: None,
            outcome: None,
            reason: None,
            available: Availability::NotRecorded,
            activity: Some(descriptor),
        });
    }
}

struct Send {
    directory: tempfile::TempDir,
    _provider: Provider,
    // Read only by the Linux-only cells (L9, L10).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    collector: Running,
    address: SocketAddr,
    config: PathBuf,
    state: PathBuf,
    handle: String,
    viewer: String,
    daemon: Daemon,
    export: Export,
    counted: Counted,
    client: reqwest::Client,
    /// The embedded leaf's state and runtime directories, and its node (`send.leaf` wires).
    leaf_state: PathBuf,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    leaf_runtime: PathBuf,
    leaf_node: String,
    extras: Vec<Export>,
}

/// How the fixture's collector is wired for browser send.
enum Wire {
    /// `send.http_socket`, through the counting pass-through (browser-send r1).
    Socket,
    /// `send.leaf`, the scratch daemon its hub.
    Leaf,
    #[cfg(all(target_os = "linux", feature = "test-hooks", feature = "mdns"))]
    LeafCycle,
    /// `send.leaf` with a certificate path that does not exist: the leaf never starts.
    LeafCertMissing,
    /// `send.leaf` whose state directory is inside the collector's own state directory, as the
    /// pod lays it out on its one persistent volume.
    LeafNested,
    /// `send.leaf` whose hub (by the daemon's identity) is at `address` instead of the daemon;
    /// the fixture publishes its directory (where the hub identity is written) in the slot.
    LeafHub(SocketAddr, Arc<std::sync::OnceLock<PathBuf>>),
    /// `send.leaf`, the collector running in this process with its leaf started by `starter`.
    InProcess(xmsg::observe_collector::LeafStarter),
}

/// The collector under test: the shipped binary, or (L4b) `run_with` in this process.
enum Running {
    Child(#[cfg_attr(not(target_os = "linux"), allow(dead_code))] Collector),
    Task { _task: AbortTask },
}

impl Running {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn child(&mut self) -> &mut Child {
        match self {
            Self::Child(collector) => &mut collector.0,
            Self::Task { .. } => panic!("the in-process collector has no child"),
        }
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// The embedded leaf's federation identity: its certificate files, pin and node name.
fn leaf_identity(dir: &Path) -> (PathBuf, PathBuf, String, String) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let (pem, key) = (dir.join("leaf.pem"), dir.join("leaf.key"));
    fs::write(&pem, cert.cert.pem()).unwrap();
    fs::write(&key, cert.signing_key.serialize_pem()).unwrap();
    let pin = xmsg::fed::spki_sha256_from_der(cert.cert.der()).unwrap();
    let node = xmsg::node::node_name_from_pin(&pin).unwrap();
    (pem, key, pin, node)
}

fn seed_viewer(state: &Path) -> String {
    let db = rusqlite::Connection::open(state.join("authority.sqlite")).unwrap();
    let at = xmsg::storage::now_epoch_secs();
    let handle = URL_SAFE_NO_PAD.encode([23; 32]);
    let digest: [u8; 32] = Sha256::digest(handle.as_bytes()).into();
    let record = json!({
        "record_id":"fixture-viewer","class":"viewer","session_id":"viewer-session",
        "principal":"viewer@fixture.invalid","on_behalf_of":null,"parent_record":null,
        "grants":{"kind":"machine","name":"viewer","scope":[{"kind":"fleet"}],"rate":u32::MAX,"permissions":[]},
        "policy_generation":0,"created_at":at,"last_used_at":at,
        "idle_expires_at":at+600,"absolute_expires_at":at+600,"revoked":false
    });
    db.execute(
        "INSERT INTO records(id,digest,record) VALUES (?, ?, ?)",
        ("fixture-viewer", digest.as_slice(), record.to_string()),
    )
    .unwrap();
    handle
}

impl Send {
    async fn start() -> Self {
        Self::start_with(Wire::Socket).await
    }

    async fn start_with(wire: Wire) -> Self {
        Self::start_many(wire, 0).await
    }

    /// As `start_with`, observing `extra` more exports besides the daemon's node.
    async fn start_many(wire: Wire, extra: usize) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let provider = Provider::start(directory.path()).await;
        let export = Export::start(directory.path()).await;
        let mut extras = Vec::new();
        for n in 0..extra {
            let dir = directory.path().join(format!("export-{n}"));
            fs::create_dir(&dir).unwrap();
            extras.push(Export::start_for(&dir, Some(&directory.path().join("client.pem"))).await);
        }
        let mut sources = vec![
            json!({"node":export.node,"address":export.address.to_string(),"pin":export.pin,"labels":true}),
        ];
        sources.extend(extras.iter().map(
            |e| json!({"node":e.node,"address":e.address.to_string(),"pin":e.pin,"labels":true}),
        ));
        if let Wire::LeafHub(_, slot) = &wire {
            let _ = slot.set(directory.path().to_owned());
        }
        let node = export.node.clone();
        let (leaf_cert, leaf_key, leaf_pin, leaf_node) = leaf_identity(directory.path());
        let hub_port = free_port();
        let hub_peers = directory.path().join("hub-peers.json");
        // The hub's grant to the leaf, as the fleet renders it for a relaying hub.
        fs::write(
            &hub_peers,
            json!({leaf_node.clone():{"address":"127.0.0.1:9","pin":leaf_pin,"leaf":true,
                "allow":["send","reply","forward"]}})
            .to_string(),
        )
        .unwrap();
        let daemon = Daemon::start_with(
            &directory.path().join("daemon"),
            &directory.path().join("node.pem"),
            &directory.path().join("node.key"),
            (!matches!(wire, Wire::Socket)).then_some((hub_port, hub_peers.as_path())),
        );
        let counted = counted(directory.path(), daemon.http_sock.clone());
        let hub_address = match &wire {
            Wire::LeafHub(address, _) => *address,
            _ => SocketAddr::from(([127, 0, 0, 1], hub_port)),
        };
        let leaf_peers = directory.path().join("leaf-peers.json");
        fs::write(
            &leaf_peers,
            json!({node.clone():{"address":hub_address.to_string(),"pin":export.pin,
                "allow":["send","reply"]}})
            .to_string(),
        )
        .unwrap();
        let (leaf_state, leaf_runtime) = (
            if matches!(wire, Wire::LeafNested) {
                directory.path().join("state").join("leaf")
            } else {
                directory.path().join("leaf-state")
            },
            directory.path().join("leaf-run"),
        );
        let send = match &wire {
            Wire::Socket => json!({"http_socket":counted.path}),
            _ => json!({"leaf":{
                "cert": if matches!(wire, Wire::LeafCertMissing) {
                    directory.path().join("absent.pem")
                } else {
                    leaf_cert
                },
                "key":leaf_key,"peers_file":leaf_peers,
                "state_dir":leaf_state,"runtime_dir":leaf_runtime
            }}),
        };
        let mut mission_control = json!({
            "public_origin":"https://collector.fixture.invalid",
            "issuer":provider.issuer,"client_id":"fixture-web","native_client_id":"fixture-native",
            "redirect_uri":"https://collector.fixture.invalid/login/callback",
            "allowlist":["owner@fixture.invalid"],
            "send":send
        });
        if !matches!(wire, Wire::Socket) {
            // Read limits above the send text cap, so that the cap is what refuses a long text.
            mission_control["session_limits"] =
                json!({"max_client_message_bytes":131072,"max_string_bytes":131072});
        }
        let config = directory.path().join("collector.json");
        fs::write(
            &config,
            json!({
                "client_cert":"client.pem","client_key":"client.key","observe_poll_ms":1000,
                "sources":sources,
                "mission_control":mission_control
            })
            .to_string(),
        )
        .unwrap();
        let state = directory.path().join("state");
        fs::create_dir(&state).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        let handle = seed_native_session(&config, &state, &provider.issuer);
        let viewer = seed_viewer(&state);
        let up = match wire {
            Wire::Leaf | Wire::LeafHub(..) | Wire::LeafNested => true,
            #[cfg(all(target_os = "linux", feature = "test-hooks", feature = "mdns"))]
            Wire::LeafCycle => {
                fs::create_dir(directory.path().join("collector-hooks")).unwrap();
                true
            }
            _ => false,
        };
        let (collector, address) = match wire {
            Wire::InProcess(starter) => {
                start_collector_in_process(directory.path(), &config, &state, starter).await
            }
            _ => {
                let (collector, address) = start_collector(directory.path(), &config, &state).await;
                (Running::Child(collector), address)
            }
        };
        export.polled(2).await;
        if up {
            // The leaf starts without holding up the collector: wait until it is up, then until
            // send is offered.
            let log = directory.path().join("collector.stdout");
            timeout(Duration::from_secs(20), async {
                while !(fs::read_to_string(&log).unwrap_or_default()
                    + &fs::read_to_string(directory.path().join("collector.stderr"))
                        .unwrap_or_default())
                    .contains("embedded leaf ready")
                {
                    sleep(Duration::from_millis(100)).await;
                }
                let credential = (header::AUTHORIZATION, format!("Bearer {handle}"));
                while !offers_send(address, credential.clone()).await {
                    sleep(Duration::from_millis(500)).await;
                }
            })
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "the embedded leaf never came up: {}{}",
                    fs::read_to_string(&log).unwrap_or_default(),
                    fs::read_to_string(directory.path().join("collector.stderr"))
                        .unwrap_or_default()
                )
            });
        }
        Self {
            extras,
            leaf_state,
            leaf_runtime,
            leaf_node,
            client: reqwest::Client::builder()
                .no_proxy()
                .timeout(DEADLINE)
                .build()
                .unwrap(),
            directory,
            _provider: provider,
            collector,
            address,
            config,
            state,
            handle,
            viewer,
            daemon,
            export,
            counted,
        }
    }

    fn target(&self, id: &str, incarnation: u64) -> Value {
        json!({"node":self.export.node,"endpoint":format!("{id}@{}", self.export.node),
               "state_epoch":EPOCH,"incarnation":incarnation})
    }

    fn prepare_body(request_id: &str, target: &Value, text: &str) -> Value {
        json!({
            "v":1,"type":"prepare","request_id":request_id,
            "requested_at":xmsg::storage::now_epoch_secs()*1_000,"verb":"send",
            "target":target,"params":{"text":text}
        })
    }

    async fn post(&self, handle: &str, path: &str, body: &Value) -> (StatusCode, Value) {
        let reply = self
            .client
            .post(format!(
                "http://{}/v1/mission-control/commands/{path}",
                self.address
            ))
            .json(body)
            .bearer_auth(handle)
            .send()
            .await
            .unwrap();
        let status = reply.status();
        (status, reply.json().await.unwrap_or(Value::Null))
    }

    async fn prepare(&self, handle: &str, request_id: &str, target: &Value) -> (StatusCode, Value) {
        self.post(
            handle,
            "prepare",
            &Self::prepare_body(request_id, target, "Check the task status."),
        )
        .await
    }

    async fn commit(&self, handle: &str, prepared: &Value) -> (StatusCode, Value) {
        let body = json!({"v":1,"type":"commit","request_id":prepared["request_id"],
            "intent":prepared["intent"],"digest":prepared["digest"]});
        self.post(handle, "commit", &body).await
    }

    async fn lookup(&self, handle: &str, request_id: &str) -> (StatusCode, Value) {
        let reply = self
            .client
            .get(format!("http://{}/v1/receipts/{request_id}", self.address))
            .bearer_auth(handle)
            .send()
            .await
            .unwrap();
        let status = reply.status();
        (status, reply.json().await.unwrap_or(Value::Null))
    }

    /// Lookup until the receipt settles (`effect_unknown` while the POST is in flight).
    async fn settled(&self, handle: &str, request_id: &str) -> Value {
        for _ in 0..200 {
            let (status, receipt) = self.lookup(handle, request_id).await;
            assert_eq!(status, StatusCode::OK, "{receipt}");
            if receipt["outcome"] != "effect_unknown" {
                return receipt;
            }
            sleep(Duration::from_millis(50)).await;
        }
        panic!("receipt {request_id} never settled");
    }

    fn audit(&self) -> Vec<Value> {
        let db = rusqlite::Connection::open(self.state.join("authority.sqlite")).unwrap();
        let mut statement = db
            .prepare(
                "SELECT action, verb, outcome, code, request_id, receipt_id, executor_request_id, message_id
                 FROM audit WHERE action LIKE 'command_%' ORDER BY sequence",
            )
            .unwrap();
        statement
            .query_map([], |row| {
                let cell = |i: usize| row.get::<_, Option<String>>(i);
                Ok(
                    json!({"action":cell(0)?,"verb":cell(1)?,"outcome":cell(2)?,"code":cell(3)?,
                    "request_id":cell(4)?,"receipt_id":cell(5)?,"executor_request_id":cell(6)?,
                    "message_id":cell(7)?}),
                )
            })
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    /// One admitted owner send to `X`: returns the settled receipt.
    async fn send_to_x(&self, request_id: &str, text: &str) -> Value {
        let (status, prepared) = self
            .post(
                &self.handle,
                "prepare",
                &Self::prepare_body(request_id, &self.target(X, INCARNATION), text),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{prepared}");
        assert_eq!(prepared["type"], "prepared", "{prepared}");
        let (status, _) = self.commit(&self.handle, &prepared).await;
        assert_eq!(status, StatusCode::OK);
        self.settled(&self.handle, request_id).await
    }

    fn admin(&self, args: &[&str]) -> String {
        let output = spawn::command(BIN)
            .args(["observe-collector", "admin", "--config"])
            .arg(&self.config)
            .arg("--state-dir")
            .arg(&self.state)
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "admin {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    }
}

/// S1 + S7 + S6: an owner sends; `admitted` carries `message.id`; the conversation receives it from
/// `mission-control · anon@<node>` with no principal or email; its reply is recorded against that
/// message; every command step and the settlement write their audit rows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s1_s6_s7_owner_send_is_admitted_delivered_and_answered() {
    let send = Send::start().await;
    let recipient = http_child::FakeParent::spawn("http_child_entry");
    let inbox = inbox();
    send.daemon
        .claude("target", recipient.pid(), X, &inbox.sock);
    let node = send.export.node.clone();
    send.daemon.wait_recipient(&format!("{X}@{node}")).await;

    let receipt = send.send_to_x(REQUEST_ID, "Check the task status.").await;
    assert_eq!(receipt["outcome"], "admitted", "S1: {receipt}");
    let message_id = receipt["message"]["id"]
        .as_str()
        .expect("S1: message.id")
        .to_owned();
    assert_eq!(
        receipt["message"]["address"],
        format!("{X}@{node}"),
        "S1: {receipt}"
    );
    assert_eq!(send.counted.count.load(Ordering::SeqCst), 1, "S1: one POST");

    let (status, message) = send
        .daemon
        .http("GET", &format!("/v1/messages/{message_id}"), None)
        .await;
    assert_eq!(status, 200, "{message}");
    assert_eq!(message["sessionId"], X, "S1: delivered to the conversation");
    assert_eq!(
        message["fromName"],
        format!("mission-control · anon@{node}"),
        "S7: {message}"
    );
    let rendered = message.to_string() + &inbox.lines.lock().unwrap().concat();
    for leaked in ["fixture-owner", "owner@fixture.invalid", "fixture-native"] {
        assert!(
            !rendered.contains(leaked),
            "S7: {leaked} reached the recipient"
        );
    }

    let (status, reply) = recipient
        .request(
            &http_child::Via::Unix(send.daemon.http_sock.clone()),
            "POST",
            &format!("/v1/messages/{message_id}/replies"),
            Some(&json!({"text":"Status: green."})),
        )
        .await;
    assert!(status < 300, "S1 reply leg: {status} {reply}");
    let (_, message) = send
        .daemon
        .http("GET", &format!("/v1/messages/{message_id}"), None)
        .await;
    assert_eq!(
        message["replies"][0]["text"], "Status: green.",
        "S1: {message}"
    );

    let rows = send.audit();
    let settle = rows
        .iter()
        .find(|r| r["action"] == "command_settle")
        .unwrap_or_else(|| panic!("S6: no settlement row in {rows:?}"));
    assert_eq!(settle["outcome"], "admitted", "S6: {settle}");
    assert_eq!(settle["message_id"], message_id, "S6: {settle}");
    assert_eq!(settle["receipt_id"], receipt["receipt_id"], "S6: {settle}");
    assert!(
        settle["executor_request_id"]
            .as_str()
            .is_some_and(|key| key.starts_with("mc-")),
        "S6: {settle}"
    );
    for action in ["command_prepare", "command_commit"] {
        assert!(
            rows.iter()
                .any(|r| r["action"] == action && r["request_id"] == REQUEST_ID),
            "S6: no {action} row"
        );
    }
}

/// A live process to stand behind a Claude fake.
struct Sleeper(Child);

impl Sleeper {
    fn new() -> Self {
        Self(
            std::process::Command::new("sleep")
                .arg("600")
                .stdout(Stdio::null())
                .spawn()
                .unwrap(),
        )
    }
}

impl Drop for Sleeper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn ws_hello(
    address: SocketAddr,
    credential: (header::HeaderName, String),
    origin: bool,
) -> (Socket, Value) {
    let mut request = format!("ws://{address}/v1/mission-control/session")
        .into_client_request()
        .unwrap();
    request.headers_mut().insert(
        header::SEC_WEBSOCKET_PROTOCOL,
        "xmsg.mission-control.v1".parse().unwrap(),
    );
    request
        .headers_mut()
        .insert(credential.0, credential.1.parse().unwrap());
    if origin {
        request.headers_mut().insert(
            header::ORIGIN,
            "https://collector.fixture.invalid".parse().unwrap(),
        );
    }
    let (mut socket, _) = timeout(DEADLINE, connect_async(request))
        .await
        .unwrap()
        .unwrap();
    let hello = json!({
        "v":1,"type":"hello","id":1,"protocol":1,
        "capabilities":["observe","commands","send"],"require":["observe"]
    });
    socket
        .send(Message::Text(hello.to_string().into()))
        .await
        .unwrap();
    let reply = body(&mut socket).await;
    (socket, reply)
}

/// S2: viewer records never get `send` and never reach the daemon, over HTTP or WebSocket.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s2_viewer_has_no_send_capability_and_no_send() {
    let send = Send::start().await;
    let target = send.target(X, INCARNATION);
    let (_, owner_hello) = ws_hello(
        send.address,
        (header::AUTHORIZATION, format!("Bearer {}", send.handle)),
        false,
    )
    .await;
    assert!(
        owner_hello["capabilities"]
            .as_array()
            .unwrap()
            .contains(&json!("send")),
        "positive control: the owner is offered send: {owner_hello}"
    );

    let cookie = format!("__Host-mc_session={}", send.viewer);
    let reply = send
        .client
        .post(format!(
            "http://{}/v1/mission-control/commands/prepare",
            send.address
        ))
        .header(header::COOKIE, &cookie)
        .json(&Send::prepare_body(REQUEST_ID, &target, "hello"))
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status(), StatusCode::FORBIDDEN, "S2 HTTP");
    let refused: Value = reply.json().await.unwrap();
    assert_eq!(refused["code"], "forbidden", "S2 HTTP: {refused}");
    assert!(refused.get("intent").is_none());

    let (mut socket, hello) = ws_hello(send.address, (header::COOKIE, cookie), true).await;
    assert_eq!(hello["type"], "hello", "{hello}");
    assert_eq!(hello["actor"]["class"], "viewer", "{hello}");
    let capabilities = hello["capabilities"].as_array().unwrap();
    assert!(
        !capabilities.contains(&json!("send")) && !capabilities.contains(&json!("commands")),
        "S2: a viewer was offered {capabilities:?}"
    );
    let mut frame_body = Send::prepare_body(REQUEST_ID, &target, "hello");
    frame_body["id"] = json!(2);
    socket
        .send(Message::Text(frame_body.to_string().into()))
        .await
        .unwrap();
    match timeout(DEADLINE, socket.next()).await.unwrap() {
        Some(Ok(Message::Text(text))) => {
            let reply: Value = serde_json::from_str(text.as_str()).unwrap();
            assert_ne!(reply["type"], "prepared", "S2 WebSocket: {reply}");
            assert!(reply.get("intent").is_none(), "S2 WebSocket: {reply}");
        }
        Some(Ok(Message::Close(_))) | None => {}
        other => panic!("S2 WebSocket: unexpected {other:?}"),
    }
    sleep(Duration::from_millis(300)).await;
    assert_eq!(
        send.counted.count.load(Ordering::SeqCst),
        0,
        "S2: daemon requests"
    );
}

/// S3: a scoped `send` grant is admitted at prepare; a revoked record (admission, 401) and a grant
/// that stops covering the target between prepare and commit (the commit-time recheck, 404) never
/// reach the daemon.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s3_revoked_or_out_of_grant_never_reaches_the_daemon() {
    let send = Send::start().await;
    let node = send.export.node.clone();
    let endpoint = format!("{X}@{node}");
    let target = send.target(X, INCARNATION);
    let minted = send.admin(&[
        "mint",
        "machine",
        "--owner",
        "fixture-owner",
        "--name",
        "sender",
        "--scope",
        &json!({"kind":"session","node":node,"endpoint":endpoint}).to_string(),
        "--rate",
        "5",
        "--permission",
        "send",
    ]);
    let machine = minted;
    let (status, prepared) = send.prepare(&machine, REQUEST_ID, &target).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "S3: a scoped send grant prepares: {prepared}"
    );
    assert_eq!(prepared["type"], "prepared");
    let listed: Value = serde_json::from_str(&send.admin(&["list"])).unwrap();
    let record = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["class"] == "machine")
        .expect("machine record")["record_id"]
        .as_str()
        .unwrap()
        .to_owned();
    send.admin(&["revoke", "--", &record]);
    let (status, refused) = send.commit(&machine, &prepared).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "S3 revoked: {refused}");

    // The owner passes admission throughout; its node is masked between prepare and commit (the
    // source starts refusing the collector), so only the commit-time entitlement recheck refuses.
    let (status, prepared) = send.prepare(&send.handle, REQUEST_B, &target).await;
    assert_eq!(status, StatusCode::OK, "S3: the owner prepares: {prepared}");
    send.export.deny.store(true, Ordering::SeqCst);
    send.export.polled(2).await;
    let (status, refused) = send.commit(&send.handle, &prepared).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "S3 masked node: {refused}");
    assert_eq!(refused["code"], "not_found_or_denied", "S3: {refused}");
    // The HTTP reply is rechecked again before it is written, so the status alone cannot tell the
    // commit-time refusal from a later one: the refusal happens before anything is reserved.
    let reserved: i64 = rusqlite::Connection::open(send.state.join("authority.sqlite"))
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM command_reservations WHERE request_id = ?1",
            [REQUEST_B],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(reserved, 0, "S3: a refused commit reserved its request");
    sleep(Duration::from_millis(300)).await;
    assert_eq!(
        send.counted.count.load(Ordering::SeqCst),
        0,
        "S3: daemon requests"
    );
}

/// S4 + S8: an exact match whose pair moved is `target_changed` at prepare, with no intent; a
/// resume of the same conversation after the collector polled is fenced the same way, and the
/// current pair then reaches the resumed process of that conversation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s4_s8_moved_pair_is_target_changed() {
    let send = Send::start().await;
    let node = send.export.node.clone();
    let first = Sleeper::new();
    let first_inbox = inbox();
    send.daemon
        .claude("first", first.0.id(), X, &first_inbox.sock);
    send.daemon.wait_recipient(&format!("{X}@{node}")).await;

    let (status, control) = send
        .prepare(&send.handle, REQUEST_ID, &send.target(X, INCARNATION))
        .await;
    assert_eq!(
        control["type"], "prepared",
        "positive control: {status} {control}"
    );

    let mut epoch = send.target(X, INCARNATION);
    epoch["state_epoch"] = json!("f".repeat(32));
    let (status, refused) = send
        .prepare(&send.handle, "1111111111111111111111111111aaaa", &epoch)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(refused["outcome"], "refused", "S4 state_epoch: {refused}");
    assert_eq!(
        refused["code"], "target_changed",
        "S4 state_epoch: {refused}"
    );
    assert!(refused.get("intent").is_none());

    // S8: the conversation resumes in a new process, and the node reports its new incarnation.
    drop(first);
    let resumed = Sleeper::new();
    let resumed_inbox = inbox();
    send.daemon
        .claude("resumed", resumed.0.id(), X, &resumed_inbox.sock);
    send.daemon.wait_recipient(&format!("{X}@{node}")).await;
    let mut moved = activity(INCARNATION + 1);
    moved.revision = 2;
    send.export.activity_changed(X, moved);
    send.export.polled(2).await;
    let (status, refused) = send
        .prepare(
            &send.handle,
            "1111111111111111111111111111bbbb",
            &send.target(X, INCARNATION),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        refused["code"], "target_changed",
        "S4/S8 incarnation: {refused}"
    );
    assert!(refused.get("intent").is_none());

    let receipt = {
        let request_id = "1111111111111111111111111111cccc";
        let (_, prepared) = send
            .prepare(&send.handle, request_id, &send.target(X, INCARNATION + 1))
            .await;
        assert_eq!(prepared["type"], "prepared", "{prepared}");
        send.commit(&send.handle, &prepared).await;
        send.settled(&send.handle, request_id).await
    };
    assert_eq!(receipt["outcome"], "admitted", "S8: {receipt}");
    let (_, message) = send
        .daemon
        .http(
            "GET",
            &format!(
                "/v1/messages/{}",
                receipt["message"]["id"].as_str().unwrap()
            ),
            None,
        )
        .await;
    assert_eq!(message["sessionId"], X, "S8: the same conversation");
    assert_eq!(send.counted.count.load(Ordering::SeqCst), 1);
}

/// S4b: every non-match is the uniform `not_found_or_denied`, never `target_changed`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s4b_non_matches_are_not_found() {
    let send = Send::start().await;
    let node = send.export.node.clone();
    let (_, control) = send
        .prepare(&send.handle, REQUEST_ID, &send.target(X, INCARNATION))
        .await;
    assert_eq!(control["type"], "prepared", "positive control: {control}");
    let mut selector = send.target(X, INCARNATION);
    selector["selector"] =
        json!({"kind":"execution","session_id":"exec-alpha","generation":INCARNATION});
    let mut upper = send.target(X, INCARNATION);
    upper["endpoint"] = json!(format!("{}@{node}", X.to_uppercase()));
    for (n, (arm, target)) in [
        (
            "fabricated",
            send.target("5a1e0c2d-0000-4000-8000-0000000000ff", INCARNATION),
        ),
        ("other session", selector),
        (
            "excluded harness (pi, verified activity)",
            send.target(PI, INCARNATION),
        ),
        ("fork address", send.target(&format!("{X}~2"), INCARNATION)),
        ("case-only difference", upper),
    ]
    .into_iter()
    .enumerate()
    {
        let (status, refused) = send
            .prepare(&send.handle, &format!("{:032x}", n + 1), &target)
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "S4b {arm}: {refused}");
        assert_eq!(
            refused["code"], "not_found_or_denied",
            "S4b {arm}: {refused}"
        );
        assert!(refused.get("intent").is_none(), "S4b {arm}");
    }
    assert_eq!(send.counted.count.load(Ordering::SeqCst), 0);
}

/// S5: (a) a repeated commit and a repeated prepare of one request make one POST and return one
/// receipt; (b) two requests with the same text and target make two messages.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s5_one_request_one_post_two_requests_two_messages() {
    let send = Send::start().await;
    let node = send.export.node.clone();
    let recipient = Sleeper::new();
    let recipient_inbox = inbox();
    send.daemon
        .claude("target", recipient.0.id(), X, &recipient_inbox.sock);
    send.daemon.wait_recipient(&format!("{X}@{node}")).await;

    let body = Send::prepare_body(REQUEST_ID, &send.target(X, INCARNATION), "Same text.");
    let (_, prepared) = send.post(&send.handle, "prepare", &body).await;
    assert_eq!(prepared["type"], "prepared", "{prepared}");
    send.commit(&send.handle, &prepared).await;
    let first = send.settled(&send.handle, REQUEST_ID).await;
    assert_eq!(first["outcome"], "admitted", "{first}");
    let (_, again) = send.commit(&send.handle, &prepared).await;
    assert_eq!(
        again["receipt_id"], first["receipt_id"],
        "S5a commit replay: {again}"
    );
    let (_, again) = send.post(&send.handle, "prepare", &body).await;
    assert_eq!(
        again["receipt_id"], first["receipt_id"],
        "S5a prepare replay: {again}"
    );
    assert_eq!(
        send.counted.count.load(Ordering::SeqCst),
        1,
        "S5a: one POST"
    );

    let second = send.send_to_x(REQUEST_B, "Same text.").await;
    assert_eq!(second["outcome"], "admitted", "{second}");
    assert_eq!(
        send.counted.count.load(Ordering::SeqCst),
        2,
        "S5b: two POSTs"
    );
    assert_ne!(
        first["message"]["id"], second["message"]["id"],
        "S5b: two requests became one message"
    );
}

/// S9: (a) a second live process presenting the same Claude id is `X~2`, never plain `X`, and an
/// uncertain (`contradictory`) activity binding refuses the send; (c) a different conversation has
/// a different address. (b), the duplicate live Codex root, has no binary fixture here: it needs a
/// fake Codex home with a held writer-lock lease and a verified rollout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s9_rebind_and_reuse_cannot_take_the_address() {
    let send = Send::start().await;
    let node = send.export.node.clone();
    let first = Sleeper::new();
    let first_inbox = inbox();
    send.daemon
        .claude("first", first.0.id(), X, &first_inbox.sock);
    send.daemon.wait_recipient(&format!("{X}@{node}")).await;
    let second = Sleeper::new();
    send.daemon
        .claude("second", second.0.id(), X, &first_inbox.sock);
    let all = send.daemon.wait_recipient(&format!("{X}~2@{node}")).await;
    assert_eq!(
        all.iter().filter(|a| **a == format!("{X}@{node}")).count(),
        1,
        "S9a: the plain address has one holder: {all:?}"
    );

    let (_, control) = send
        .prepare(&send.handle, REQUEST_ID, &send.target(X, INCARNATION))
        .await;
    assert_eq!(control["type"], "prepared", "positive control: {control}");
    let mut ambiguous = activity(INCARNATION);
    ambiguous.state = xmsg::activity::ActivityState::Unknown;
    ambiguous.reason = Some(xmsg::activity::ActivityReason::Contradictory);
    ambiguous.revision = 2;
    send.export.activity_changed(X, ambiguous);
    send.export.polled(2).await;
    let (status, refused) = send
        .prepare(&send.handle, REQUEST_B, &send.target(X, INCARNATION))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "S9a: {refused}");

    let other = Sleeper::new();
    send.daemon
        .claude("other", other.0.id(), Y, &first_inbox.sock);
    let all = send.daemon.wait_recipient(&format!("{Y}@{node}")).await;
    assert!(
        all.iter()
            .all(|a| a == &format!("{Y}@{node}") || a.starts_with(X)),
        "S9c: {all:?}"
    );
    assert_eq!(send.counted.count.load(Ordering::SeqCst), 0);
}

// ---------------------------------------------------------------------------------------------
// Browser send through Mission Control's embedded leaf (`mission_control.send.leaf`). Harness: the
// scratch daemon is also the leaf's hub (a federation listener whose peers admit the leaf identity
// with `leaf: true` and `send reply forward`); the collector runs the leaf in its own process and
// calls the leaf's router in process.
// ---------------------------------------------------------------------------------------------

/// Whether hello offers the owner `send`.
async fn offers_send(address: SocketAddr, credential: (header::HeaderName, String)) -> bool {
    let (mut socket, hello) = ws_hello(address, credential, false).await;
    let _ = socket.close(None).await;
    hello["capabilities"]
        .as_array()
        .is_some_and(|capabilities| capabilities.contains(&json!("send")))
}

/// `observe_collector::run_with` in this process, its leaf started by `starter`. The collector
/// reads its OIDC trust from `SSL_CERT_FILE`; this is the binary's one in-process collector.
async fn start_collector_in_process(
    directory: &Path,
    config: &Path,
    state: &Path,
    starter: xmsg::observe_collector::LeafStarter,
) -> (Running, SocketAddr) {
    std::env::set_var("SSL_CERT_FILE", directory.join("fixture.pem"));
    let address = SocketAddr::from(([127, 0, 0, 1], free_port()));
    let args = xmsg::observe_collector::Args {
        config: Some(config.to_owned()),
        state_dir: Some(state.to_owned()),
        action: None,
        listen: address,
    };
    let task = tokio::spawn(async move {
        if let Err(error) = xmsg::observe_collector::run_with(args, Some(starter)).await {
            panic!("in-process collector stopped: {error}");
        }
    });
    timeout(DEADLINE, async {
        while TcpStream::connect(address).await.is_err() {
            assert!(!task.is_finished(), "in-process collector exited");
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("wait for the in-process collector");
    (
        Running::Task {
            _task: AbortTask(task),
        },
        address,
    )
}

impl Send {
    fn owner(&self) -> (header::HeaderName, String) {
        (header::AUTHORIZATION, format!("Bearer {}", self.handle))
    }

    /// Messages the hub has stored: every send that reached it.
    fn hub_messages(&self) -> i64 {
        rusqlite::Connection::open(&self.daemon.db)
            .unwrap()
            .query_row("SELECT COUNT(*) FROM messages", [], |row| row.get(0))
            .unwrap()
    }

    fn settlements(&self, request_id: &str) -> Vec<Value> {
        self.audit()
            .into_iter()
            .filter(|row| row["action"] == "command_settle" && row["request_id"] == request_id)
            .collect()
    }

    /// An owner prepares and commits a send to `X`; returns the receipt once its settlement row is
    /// written (unlike `settled`, this also returns a final `effect_unknown`).
    async fn commit_to_x(&self, request_id: &str) -> Value {
        let (status, prepared) = self
            .prepare(&self.handle, request_id, &self.target(X, INCARNATION))
            .await;
        assert_eq!(status, StatusCode::OK, "{prepared}");
        assert_eq!(prepared["type"], "prepared", "{prepared}");
        self.commit_and_wait(request_id, &prepared).await
    }

    async fn wait_observed_status(&self, expected: &str) {
        let url = format!(
            "http://{}/v1/mission-control/snapshot/node/{}",
            self.address, self.export.node
        );
        timeout(DEADLINE, async {
            loop {
                let response = self
                    .client
                    .get(&url)
                    .bearer_auth(&self.handle)
                    .send()
                    .await
                    .unwrap();
                let snapshot: Value = response.json().await.unwrap();
                if snapshot["nodes"][0]["status"] == expected {
                    return;
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("observation never reached {expected}"));
    }

    async fn commit_and_wait(&self, request_id: &str, prepared: &Value) -> Value {
        let (status, committed) = self.commit(&self.handle, prepared).await;
        assert_eq!(status, StatusCode::OK, "{committed}");
        self.wait_for_settlement(request_id).await
    }

    async fn wait_for_settlement(&self, request_id: &str) -> Value {
        for _ in 0..300 {
            if !self.settlements(request_id).is_empty() {
                let (status, receipt) = self.lookup(&self.handle, request_id).await;
                assert_eq!(status, StatusCode::OK, "{receipt}");
                return receipt;
            }
            sleep(Duration::from_millis(50)).await;
        }
        panic!("{request_id} never settled");
    }

    /// A Claude fake on the hub presenting `X`, delivered to the returned inbox.
    async fn claim_x(&self) -> (http_child::FakeParent, Inbox) {
        let recipient = http_child::FakeParent::spawn("http_child_entry");
        let inbox = inbox();
        self.daemon
            .claude("target", recipient.pid(), X, &inbox.sock);
        self.daemon
            .wait_recipient(&format!("{X}@{}", self.export.node))
            .await;
        (recipient, inbox)
    }

    fn collector_log(&self) -> String {
        ["collector.stdout", "collector.stderr"]
            .iter()
            .map(|f| fs::read_to_string(self.directory.path().join(f)).unwrap_or_default())
            .collect()
    }
}

/// L1 + L2: an owner sends through the embedded leaf. The hub delivers it to the conversation, once;
/// the receipt is `admitted` with the hub's `message.id`; the recipient sees the service
/// `mission-control@<leaf node>`, not `anon`, and nothing of the owner. No `http.sock` is used.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn l1_l2_owner_send_through_the_embedded_leaf() {
    let send = Send::start_with(Wire::Leaf).await;
    let (_recipient, inbox) = send.claim_x().await;
    let node = send.export.node.clone();

    let receipt = send.send_to_x(REQUEST_ID, "Check the task status.").await;
    assert_eq!(receipt["outcome"], "admitted", "L1: {receipt}");
    let message_id = receipt["message"]["id"]
        .as_str()
        .expect("L1: message.id")
        .to_owned();
    assert_eq!(
        receipt["message"]["address"],
        format!("{X}@{node}"),
        "L1: {receipt}"
    );
    assert_eq!(send.hub_messages(), 1, "L1: one hub delivery");
    assert_eq!(
        send.counted.count.load(Ordering::SeqCst),
        0,
        "L1: http.sock"
    );
    let (status, message) = send
        .daemon
        .http("GET", &format!("/v1/messages/{message_id}"), None)
        .await;
    assert_eq!(status, 200, "{message}");
    assert_eq!(message["sessionId"], X, "L1: delivered to the conversation");

    let from = message["fromName"].as_str().unwrap_or_default();
    assert!(
        from.starts_with(&format!("mission-control@{}", send.leaf_node)) && !from.contains("anon"),
        "L2: {message}"
    );
    let rendered = message.to_string() + &inbox.lines.lock().unwrap().concat();
    for leaked in ["fixture-owner", "owner@fixture.invalid", "fixture-native"] {
        assert!(
            !rendered.contains(leaked),
            "L2: {leaked} reached the recipient"
        );
    }
}

/// Every JSON object under `value` whose `message_id` is `id`.
fn events_for<'a>(value: &'a Value, id: &str, out: &mut Vec<&'a Value>) {
    match value {
        Value::Object(map) => {
            if map.get("message_id").and_then(Value::as_str) == Some(id) {
                out.push(value);
            }
            map.values().for_each(|v| events_for(v, id, out));
        }
        Value::Array(items) => items.iter().for_each(|v| events_for(v, id, out)),
        _ => {}
    }
}

/// L3: the recipient replies. The hub queues the reply in the leaf's mailbox and the embedded
/// leaf's pull stores it; Mission Control's timeline carries the node's reply event joined to the
/// receipt's message by `reply_id`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn l3_reply_is_stored_at_the_leaf_and_joined_by_reply_id() {
    let send = Send::start_with(Wire::Leaf).await;
    let (recipient, _inbox) = send.claim_x().await;
    let node = send.export.node.clone();
    let receipt = send.send_to_x(REQUEST_ID, "Check the task status.").await;
    assert_eq!(receipt["outcome"], "admitted", "{receipt}");
    let message_id = receipt["message"]["id"].as_str().unwrap().to_owned();

    let (status, reply) = recipient
        .request(
            &http_child::Via::Unix(send.daemon.http_sock.clone()),
            "POST",
            &format!("/v1/messages/{message_id}/replies"),
            Some(&json!({"text":"Status: green."})),
        )
        .await;
    assert!(status < 300, "L3 reply leg: {status} {reply}");
    let stored = timeout(Duration::from_secs(20), async {
        loop {
            let replies = rusqlite::Connection::open(send.leaf_state.join("xmsg.db"))
                .ok()
                .and_then(|db| xmsg::storage::get_all_replies(&db, &message_id).ok())
                .unwrap_or_default();
            if !replies.is_empty() {
                return replies;
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("L3: the reply was never stored at the leaf");
    assert_eq!(stored[0].text, "Status: green.", "L3");

    // The node's export reports the reply; the timeline joins it by `reply_id`.
    let seq: i64 = rusqlite::Connection::open(&send.daemon.db)
        .unwrap()
        .query_row(
            "SELECT seq FROM replies WHERE message_id = ?1",
            [&message_id],
            |row| row.get(0),
        )
        .unwrap();
    let now = xmsg::storage::now_epoch_secs();
    send.export.push(ExportEvent {
        recipient_receipt: None,
        sequence: 0,
        source_at: Some(now),
        observed_at: now,
        persisted_at: now,
        kind: EventKind::ReplyRecorded,
        from: Some(format!("{X}@{node}")),
        to: Some(format!("mission-control@{}", send.leaf_node)),
        message_id: Some(message_id.clone()),
        reply_id: Some(seq),
        thread_id: Some(message_id.clone()),
        outcome: None,
        reason: None,
        available: Availability::NotRecorded,
        activity: None,
    });
    send.export.polled(2).await;
    let snapshot: Value = send
        .client
        .get(format!(
            "http://{}/v1/mission-control/snapshot/node/{node}",
            send.address
        ))
        .bearer_auth(&send.handle)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mut events = Vec::new();
    events_for(&snapshot, &message_id, &mut events);
    assert!(
        events.iter().any(|event| event["reply_id"] == json!(seq)),
        "L3: no event joins reply {seq} to {message_id}: {events:?}"
    );
}

/// L4(a): the leaf cannot start (its certificate is missing). The collector keeps serving, hello
/// omits `send`, and a committed send settles `refused{executor_unreachable}`, reaching no hub.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn l4a_leaf_that_cannot_start_refuses_executor_unreachable() {
    let send = Send::start_with(Wire::LeafCertMissing).await;
    timeout(Duration::from_secs(20), async {
        while !send.collector_log().contains("embedded leaf did not start") {
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("L4a: the leaf did not fail: {}", send.collector_log()));
    let healthz = send
        .client
        .get(format!("http://{}/healthz", send.address))
        .send()
        .await
        .unwrap();
    assert_eq!(healthz.status(), StatusCode::OK, "L4a: /healthz");
    assert!(
        !offers_send(send.address, send.owner()).await,
        "L4a: hello offered send"
    );
    let receipt = send.commit_to_x(REQUEST_ID).await;
    assert_eq!(receipt["outcome"], "refused", "L4a: {receipt}");
    assert_eq!(receipt["code"], "executor_unreachable", "L4a: {receipt}");
    assert_eq!(send.hub_messages(), 0, "L4a: hub requests");
}

/// A leaf stand-in for the in-process collector: it comes up when `release` fires, answers every
/// send 202, and exits when `exit` fires.
fn fake_leaf(
    release: tokio::sync::oneshot::Receiver<()>,
    exit: tokio::sync::oneshot::Receiver<()>,
    calls: Arc<AtomicUsize>,
) -> xmsg::observe_collector::LeafStarter {
    let attempt = std::sync::Mutex::new(Some((release, exit)));
    Box::new(move |_config, _shutdown| {
        let attempt = attempt.lock().unwrap().take();
        let calls = calls.clone();
        Box::pin(async move {
            let (release, exit) = attempt.ok_or("fixture leaf already exited")?;
            fake_leaf_attempt(release, exit, calls, StatusCode::ACCEPTED).await
        })
    })
}

async fn fake_leaf_attempt(
    release: tokio::sync::oneshot::Receiver<()>,
    exit: tokio::sync::oneshot::Receiver<()>,
    calls: Arc<AtomicUsize>,
    status: StatusCode,
) -> Result<xmsg::observe_collector::LeafRunning, String> {
    release
        .await
        .map_err(|_| "fixture cancelled before start")?;
    let router = axum::Router::new().route(
        "/v1/messages",
        axum::routing::post(move |body: String| {
            calls.fetch_add(1, Ordering::SeqCst);
            let to = serde_json::from_str::<Value>(&body).unwrap()["to"].clone();
            async move {
                (
                    status,
                    axum::Json(json!({
                        "message_id": "leaf-message",
                        "address": to,
                        "outcome": "delivered",
                    })),
                )
            }
        }),
    );
    Ok(xmsg::observe_collector::LeafRunning {
        router,
        exited: Box::pin(async move {
            let _ = exit.await;
        }),
    })
}

/// L4(b) and the starting window: while the leaf starts, and after it exits, hello omits `send`
/// and a send settles `refused{executor_unreachable}` without calling it; while it is up, the
/// same send is admitted. The collector keeps serving throughout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn l4b_leaf_starting_or_exited_refuses_executor_unreachable() {
    let (release, released) = tokio::sync::oneshot::channel();
    let (exit, exited) = tokio::sync::oneshot::channel();
    let calls = Arc::new(AtomicUsize::new(0));
    let send = Send::start_with(Wire::InProcess(fake_leaf(released, exited, calls.clone()))).await;

    assert!(
        !offers_send(send.address, send.owner()).await,
        "L4b starting: hello offered send"
    );
    let receipt = send.commit_to_x("4b000000000000000000000000000001").await;
    assert_eq!(
        receipt["code"], "executor_unreachable",
        "L4b starting: {receipt}"
    );

    release.send(()).unwrap();
    timeout(DEADLINE, async {
        while !offers_send(send.address, send.owner()).await {
            sleep(Duration::from_millis(1000)).await;
        }
    })
    .await
    .expect("positive control: send is offered once the leaf is up");
    let receipt = send.commit_to_x("4b000000000000000000000000000002").await;
    assert_eq!(
        receipt["outcome"], "admitted",
        "positive control: {receipt}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    exit.send(()).unwrap();
    timeout(DEADLINE, async {
        while offers_send(send.address, send.owner()).await {
            sleep(Duration::from_millis(1000)).await;
        }
    })
    .await
    .expect("L4b exited: hello still offers send");
    let receipt = send.commit_to_x("4b000000000000000000000000000003").await;
    assert_eq!(receipt["outcome"], "refused", "L4b exited: {receipt}");
    assert_eq!(
        receipt["code"], "executor_unreachable",
        "L4b exited: {receipt}"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "L4b: the exited leaf was called"
    );
    let healthz = send
        .client
        .get(format!("http://{}/healthz", send.address))
        .send()
        .await
        .unwrap();
    assert_eq!(healthz.status(), StatusCode::OK, "L4b: /healthz");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn embedded_leaf_recovers_without_redriving_an_unknown_send() {
    let (first_ready, first_start) = tokio::sync::oneshot::channel();
    let (first_exit, first_exited) = tokio::sync::oneshot::channel();
    let (second_ready, second_start) = tokio::sync::oneshot::channel();
    let (_second_exit, second_exited) = tokio::sync::oneshot::channel();
    let attempts = std::sync::Mutex::new(std::collections::VecDeque::from([
        (first_start, first_exited, StatusCode::GATEWAY_TIMEOUT),
        (second_start, second_exited, StatusCode::ACCEPTED),
    ]));
    let calls = Arc::new(AtomicUsize::new(0));
    let starter = {
        let calls = calls.clone();
        Box::new(
            move |_config, _shutdown| -> xmsg::observe_collector::LeafStart {
                let attempt = attempts.lock().unwrap().pop_front();
                let calls = calls.clone();
                Box::pin(async move {
                    let (release, exit, status) =
                        attempt.ok_or("fixture ran out of leaf attempts")?;
                    fake_leaf_attempt(release, exit, calls, status).await
                })
            },
        )
    };
    let send = Send::start_with(Wire::InProcess(starter)).await;
    first_ready.send(()).unwrap();
    timeout(DEADLINE, async {
        while !offers_send(send.address, send.owner()).await {
            sleep(Duration::from_secs(1)).await;
        }
    })
    .await
    .expect("initial leaf ready");
    let (_, prepared) = send
        .prepare(&send.handle, REQUEST_ID, &send.target(X, INCARNATION))
        .await;
    assert_eq!(prepared["type"], "prepared", "{prepared}");
    let _ = send.commit(&send.handle, &prepared).await;
    let receipt = send.wait_for_settlement(REQUEST_ID).await;
    assert_eq!(receipt["outcome"], "effect_unknown", "{receipt}");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    first_exit.send(()).unwrap();
    timeout(DEADLINE, async {
        while offers_send(send.address, send.owner()).await {
            sleep(Duration::from_secs(1)).await;
        }
    })
    .await
    .expect("old leaf unpublished");
    let released = second_ready.send(());
    timeout(DEADLINE, async {
        while !offers_send(send.address, send.owner()).await {
            sleep(Duration::from_secs(1)).await;
        }
    })
    .await
    .expect("replacement leaf ready");
    assert!(released.is_ok());

    let (_, replay) = send.commit(&send.handle, &prepared).await;
    assert_eq!(replay["outcome"], "effect_unknown", "{replay}");
    assert_eq!(replay["receipt_id"], receipt["receipt_id"]);
    assert_eq!(calls.load(Ordering::SeqCst), 1, "replay must not redrive");
    let fresh = send.commit_to_x("4b000000000000000000000000000004").await;
    assert_eq!(fresh["outcome"], "admitted", "{fresh}");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

/// L5 (with Fix 2's prepare cap): (c) a text whose JSON encoding passes the 32 KiB cap is refused
/// at prepare with no intent, while one under it prepares. A send fenced by an unavailable
/// observation is refused before crossing the wire. A send whose hub loses the response
/// after receiving the request settles `effect_unknown` once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn l5_hub_down_settles_effect_unknown_once() {
    const SENT: &str = "5a00000000000000000000000000000b";
    let hub = mid_body_hub(true).await;
    let send = Send::start_with(Wire::LeafHub(hub.address, hub.directory.clone())).await;

    let (status, prepared) = send
        .post(
            &send.handle,
            "prepare",
            &Send::prepare_body(
                "5c00000000000000000000000000000a",
                &send.target(X, INCARNATION),
                &"x".repeat(30 * 1024),
            ),
        )
        .await;
    assert_eq!(
        prepared["type"], "prepared",
        "positive control: {status} {prepared}"
    );

    let (status, refused) = send
        .post(
            &send.handle,
            "prepare",
            &Send::prepare_body(
                REQUEST_B,
                &send.target(X, INCARNATION),
                &"x".repeat(40 * 1024),
            ),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "L5c: {refused}");
    assert!(refused.get("intent").is_none(), "L5c: {refused}");

    let (status, prepared) = send
        .prepare(&send.handle, REQUEST_ID, &send.target(X, INCARNATION))
        .await;
    assert_eq!(status, StatusCode::OK, "{prepared}");
    assert_eq!(prepared["type"], "prepared", "{prepared}");
    send.export.unavailable.store(true, Ordering::SeqCst);
    send.wait_observed_status("stale").await;
    let (status, receipt) = send.commit(&send.handle, &prepared).await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    assert_eq!(receipt["outcome"], "refused", "before handoff: {receipt}");
    assert_eq!(receipt["code"], "denied", "{receipt}");
    assert_eq!(hub.posts.load(Ordering::SeqCst), 0);

    send.export.unavailable.store(false, Ordering::SeqCst);
    send.wait_observed_status("healthy").await;
    let (status, prepared) = send
        .prepare(&send.handle, SENT, &send.target(X, INCARNATION))
        .await;
    assert_eq!(status, StatusCode::OK, "{prepared}");
    assert_eq!(prepared["type"], "prepared", "{prepared}");
    let (status, committed) = send.commit(&send.handle, &prepared).await;
    assert_eq!(status, StatusCode::OK, "{committed}");
    timeout(DEADLINE, async {
        while hub.posts.load(Ordering::SeqCst) == 0 {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("hub must receive the request before losing the response");
    hub.drop_response.as_ref().unwrap().notify_one();
    let receipt = send.wait_for_settlement(SENT).await;
    assert_eq!(
        receipt["outcome"], "effect_unknown",
        "after handoff: {receipt}"
    );
    let (status, replayed) = send.commit(&send.handle, &prepared).await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["outcome"], "effect_unknown", "{replayed}");
    assert_eq!(replayed["receipt_id"], receipt["receipt_id"]);
    let rows = send.settlements(SENT);
    assert_eq!(rows.len(), 1, "one settlement: {rows:?}");
    assert_eq!(rows[0]["outcome"], "effect_unknown", "{rows:?}");
    assert_eq!(
        hub.posts.load(Ordering::SeqCst),
        1,
        "replay must not redrive"
    );
}

/// A hub that answers every request with a 2xx status and then drops the connection mid-body, as
/// a hub that stored the message but lost its response would. Counts the sends it saw.
struct MidBodyHub {
    address: SocketAddr,
    directory: Arc<std::sync::OnceLock<PathBuf>>,
    posts: Arc<AtomicUsize>,
    drop_response: Option<Arc<tokio::sync::Notify>>,
    _task: AbortTask,
}

async fn mid_body_hub(hold_before_reply: bool) -> MidBodyHub {
    use rustls::pki_types::pem::PemObject;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let _ = rustls::crypto::ring::default_provider().install_default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let directory = Arc::new(std::sync::OnceLock::<PathBuf>::new());
    let posts = Arc::new(AtomicUsize::new(0));
    let (dir, seen) = (directory.clone(), posts.clone());
    let drop_response = hold_before_reply.then(|| Arc::new(tokio::sync::Notify::new()));
    let gate = drop_response.clone();
    let task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (dir, seen) = (dir.clone(), seen.clone());
            let gate = gate.clone();
            tokio::spawn(async move {
                let Some(dir) = dir.get() else { return };
                let certs = rustls::pki_types::CertificateDer::pem_file_iter(dir.join("node.pem"))
                    .unwrap()
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap();
                let key =
                    rustls::pki_types::PrivateKeyDer::from_pem_file(dir.join("node.key")).unwrap();
                let tls = rustls::ServerConfig::builder()
                    .with_no_client_auth()
                    .with_single_cert(certs, key)
                    .unwrap();
                let Ok(mut stream) = tokio_rustls::TlsAcceptor::from(Arc::new(tls))
                    .accept(tcp)
                    .await
                else {
                    return;
                };
                let mut request = Vec::new();
                let mut buffer = [0u8; 4096];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => request.extend_from_slice(&buffer[..n]),
                    }
                }
                if request.starts_with(b"POST /fed/v2/messages") {
                    let header_end = request.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                    let headers = std::str::from_utf8(&request[..header_end]).unwrap();
                    let body_len = headers
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .expect("federated POST has a length");
                    while request.len() < header_end + body_len {
                        match stream.read(&mut buffer).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => request.extend_from_slice(&buffer[..n]),
                        }
                    }
                    seen.fetch_add(1, Ordering::SeqCst);
                    if let Some(gate) = gate {
                        gate.notified().await;
                        return;
                    }
                }
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 4096\r\n\r\n{\"id\":\"",
                    )
                    .await;
                let _ = stream.flush().await;
                // Dropped without close_notify: the body ends early.
            });
        }
    });
    MidBodyHub {
        address,
        directory,
        posts,
        drop_response,
        _task: AbortTask(task),
    }
}

/// L5(b) (Fix 2): the hub answers 2xx and resets mid-body. The leaf cannot read the answer; the
/// hub may have stored the message, so the send settles `effect_unknown`, never `refused`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn l5b_hub_reset_mid_body_settles_effect_unknown() {
    let hub = mid_body_hub(false).await;
    let send = Send::start_with(Wire::LeafHub(hub.address, hub.directory.clone())).await;
    let receipt = send.commit_to_x(REQUEST_ID).await;
    assert!(
        hub.posts.load(Ordering::SeqCst) >= 1,
        "positive control: the send reached the hub: {receipt}"
    );
    assert_eq!(receipt["outcome"], "effect_unknown", "L5b: {receipt}");
    assert_eq!(send.settlements(REQUEST_ID).len(), 1, "L5b: one settlement");
}

/// L6: browser-send S3 (a record revoked, and a node masked, between prepare and commit) and S4
/// (a moved pair), over the leaf: refused as there, and nothing reaches the hub.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn l6_revoked_masked_or_moved_never_reach_the_hub() {
    let send = Send::start_with(Wire::Leaf).await;
    let (_recipient, _inbox) = send.claim_x().await;
    let node = send.export.node.clone();
    let endpoint = format!("{X}@{node}");
    let target = send.target(X, INCARNATION);

    let mut moved = target.clone();
    moved["state_epoch"] = json!("f".repeat(32));
    let (status, refused) = send
        .prepare(&send.handle, "6000000000000000000000000000000a", &moved)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(refused["code"], "target_changed", "L6/S4: {refused}");
    assert!(refused.get("intent").is_none(), "L6/S4: {refused}");

    let machine = send.admin(&[
        "mint",
        "machine",
        "--owner",
        "fixture-owner",
        "--name",
        "sender",
        "--scope",
        &json!({"kind":"session","node":node,"endpoint":endpoint}).to_string(),
        "--rate",
        "5",
        "--permission",
        "send",
    ]);
    let (status, prepared) = send.prepare(&machine, REQUEST_ID, &target).await;
    assert_eq!(status, StatusCode::OK, "L6/S3: {prepared}");
    let listed: Value = serde_json::from_str(&send.admin(&["list"])).unwrap();
    let record = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["class"] == "machine")
        .expect("machine record")["record_id"]
        .as_str()
        .unwrap()
        .to_owned();
    send.admin(&["revoke", "--", &record]);
    let (status, refused) = send.commit(&machine, &prepared).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "L6/S3 revoked: {refused}");

    let (status, prepared) = send.prepare(&send.handle, REQUEST_B, &target).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "L6/S3: the owner prepares: {prepared}"
    );
    send.export.deny.store(true, Ordering::SeqCst);
    send.export.polled(2).await;
    let _ = send.commit(&send.handle, &prepared).await;
    sleep(Duration::from_secs(2)).await;
    assert_eq!(send.hub_messages(), 0, "L6: hub requests");
    assert!(
        send.settlements(REQUEST_B)
            .iter()
            .all(|row| row["outcome"] != "admitted"),
        "L6/S3 masked: admitted"
    );
}

/// L7: `mission_control.send` is exactly one transport. `leaf` and `http_socket` together, or
/// neither, are refused at parse; each alone parses and the collector serves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn l7_send_takes_exactly_one_transport() {
    let directory = tempfile::tempdir().unwrap();
    let provider = Provider::start(directory.path()).await;
    let leaf = json!({"cert":"absent.pem","key":"absent.key","peers_file":"absent.json",
        "state_dir":directory.path().join("leaf"),"runtime_dir":directory.path().join("run")});
    for (n, (arm, send, accepted)) in [
        ("leaf alone", json!({"leaf":leaf}), true),
        (
            "http_socket alone",
            json!({"http_socket":"/nonexistent/http.sock"}),
            true,
        ),
        (
            "both",
            json!({"leaf":leaf,"http_socket":"/nonexistent/http.sock"}),
            false,
        ),
        ("neither", json!({}), false),
    ]
    .into_iter()
    .enumerate()
    {
        let config = directory.path().join(format!("collector-{n}.json"));
        fs::write(
            &config,
            json!({
                "client_cert":"fixture.pem","client_key":"fixture.key",
                "sources":[{"node":"fixture.node","outbound_only":true}],
                "mission_control":{
                    "public_origin":"https://collector.fixture.invalid",
                    "issuer":provider.issuer,"client_id":"fixture-web","native_client_id":"fixture-native",
                    "redirect_uri":"https://collector.fixture.invalid/login/callback",
                    "allowlist":["owner@fixture.invalid"],
                    "send":send
                }
            })
            .to_string(),
        )
        .unwrap();
        let state = directory.path().join(format!("state-{n}"));
        fs::create_dir(&state).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        if accepted {
            let (_collector, address) = start_collector(directory.path(), &config, &state).await;
            let healthz = reqwest::Client::builder()
                .no_proxy()
                .build()
                .unwrap()
                .get(format!("http://{address}/healthz"))
                .send()
                .await
                .unwrap();
            assert_eq!(healthz.status(), StatusCode::OK, "L7 {arm}");
        } else {
            let stderr = directory.path().join(format!("refused-{n}.stderr"));
            let mut child = Collector(
                spawn::command(BIN)
                    .args(["observe-collector", "--config"])
                    .arg(&config)
                    .arg("--state-dir")
                    .arg(&state)
                    .arg("--listen")
                    .arg(format!("127.0.0.1:{}", free_port()))
                    .env("SSL_CERT_FILE", directory.path().join("fixture.pem"))
                    .stdout(Stdio::null())
                    .stderr(fs::File::create(&stderr).unwrap())
                    .spawn()
                    .unwrap(),
            );
            let status = timeout(DEADLINE, async {
                loop {
                    if let Some(status) = child.0.try_wait().unwrap() {
                        return status;
                    }
                    sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("L7 {arm}: the collector accepted the configuration"));
            let stderr = fs::read_to_string(&stderr).unwrap();
            assert!(
                !status.success() && stderr.contains("invalid collector configuration"),
                "L7 {arm}: {status} {stderr}"
            );
        }
    }
}

/// The listening sockets `pid` holds: TCP ports and Unix socket paths (Linux `/proc`).
#[cfg(target_os = "linux")]
fn listeners(pid: u32) -> (Vec<u16>, Vec<String>) {
    let inodes: std::collections::HashSet<String> = fs::read_dir(format!("/proc/{pid}/fd"))
        .unwrap()
        .filter_map(|fd| fs::read_link(fd.ok()?.path()).ok())
        .filter_map(|link| {
            let link = link.to_string_lossy().into_owned();
            Some(link.strip_prefix("socket:[")?.strip_suffix(']')?.to_owned())
        })
        .collect();
    let mut tcp = Vec::new();
    for table in ["tcp", "tcp6"] {
        let text = fs::read_to_string(format!("/proc/{pid}/net/{table}")).unwrap();
        for line in text.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.get(3) == Some(&"0A") && inodes.contains(fields[9]) {
                let port = fields[1].rsplit(':').next().unwrap();
                tcp.push(u16::from_str_radix(port, 16).unwrap());
            }
        }
    }
    let mut unix = Vec::new();
    let text = fs::read_to_string(format!("/proc/{pid}/net/unix")).unwrap();
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let listening = u32::from_str_radix(fields[3], 16).unwrap() & 0x0001_0000 != 0;
        if listening && inodes.contains(fields[6]) {
            unix.push(fields.get(7).unwrap_or(&"").to_string());
        }
    }
    (tcp, unix)
}

/// L9 (Fix 3): the embedded leaf exposes no socket. With `send.leaf` up, the collector's only TCP
/// listener is `--listen`, it listens on no `http.sock`, `agent.sock` or `register.sock`, and the
/// leaf's runtime directory holds no socket. The instrument sees all three on the hub daemon.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn l9_the_embedded_leaf_exposes_no_listener() {
    use std::os::unix::fs::FileTypeExt;
    let mut send = Send::start_with(Wire::Leaf).await;
    // A socket is bound under a temporary name and renamed into place, so `/proc` reports the
    // bind-time name: match by directory, not by final name.
    let hub_run = send
        .daemon
        .http_sock
        .parent()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let (hub_tcp, hub_unix) = listeners(send.daemon.child.id());
    assert_eq!(
        hub_unix
            .iter()
            .filter(|path| path.starts_with(&hub_run))
            .count(),
        3,
        "positive control: the hub's http, agent and register sockets: {hub_unix:?}"
    );
    assert!(
        !hub_tcp.is_empty(),
        "positive control: the hub's federation listener"
    );

    let (tcp, unix) = listeners(send.collector.child().id());
    assert_eq!(tcp, vec![send.address.port()], "L9: TCP listeners");
    let runtime = send.leaf_runtime.to_string_lossy().into_owned();
    assert!(
        !unix.iter().any(|path| path.starts_with(&runtime)),
        "L9: the collector listens in the leaf's runtime directory: {unix:?}"
    );
    let sockets: Vec<_> = fs::read_dir(&send.leaf_runtime)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter(|e| e.file_type().is_ok_and(|t| t.is_socket()))
                .map(|e| e.path())
                .collect()
        })
        .unwrap_or_default();
    assert!(
        sockets.is_empty(),
        "L9: sockets in the leaf runtime dir: {sockets:?}"
    );
}

/// The signals `pid` catches (Linux `SigCgt`).
#[cfg(target_os = "linux")]
fn caught(pid: u32) -> u64 {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let mask = status
        .lines()
        .find_map(|line| line.strip_prefix("SigCgt:"))
        .unwrap()
        .trim();
    u64::from_str_radix(mask, 16).unwrap()
}

/// L10 (Fix 1): the embedded leaf registers no signal handler, so the collector catches exactly
/// the signals a collector without a leaf catches; SIGTERM stops the collector and its leaf, and
/// the process exits 0 within the drain bound.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn l10_sigterm_stops_the_collector_and_its_leaf() {
    let mut send = Send::start_with(Wire::Leaf).await;
    let control_dir = send.directory.path().join("control");
    fs::create_dir(&control_dir).unwrap();
    fs::copy(
        send.directory.path().join("fixture.pem"),
        control_dir.join("fixture.pem"),
    )
    .unwrap();
    let mut config: Value =
        serde_json::from_str(&fs::read_to_string(&send.config).unwrap()).unwrap();
    config["mission_control"]
        .as_object_mut()
        .unwrap()
        .remove("send");
    for key in ["client_cert", "client_key"] {
        let file = config[key].as_str().unwrap().to_owned();
        fs::copy(send.directory.path().join(&file), control_dir.join(&file)).unwrap();
    }
    let control_config = control_dir.join("collector.json");
    fs::write(&control_config, config.to_string()).unwrap();
    let control_state = control_dir.join("state");
    fs::create_dir(&control_state).unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&control_state, fs::Permissions::from_mode(0o700)).unwrap();
    let (mut control, _) = start_collector(&control_dir, &control_config, &control_state).await;

    let (with_leaf, without) = (caught(send.collector.child().id()), caught(control.0.id()));
    let bit = |signal: i32| 1u64 << (signal - 1);
    assert_ne!(
        without & bit(libc::SIGTERM),
        0,
        "positive control: SIGTERM caught"
    );
    assert_eq!(
        with_leaf, without,
        "L10: the embedded leaf changed the caught signals ({with_leaf:#x} vs {without:#x})"
    );
    let _ = control.0.kill();

    let pid = send.collector.child().id();
    assert_eq!(unsafe { libc::kill(pid as i32, libc::SIGTERM) }, 0);
    let status = timeout(Duration::from_secs(12), async {
        loop {
            if let Some(status) = send.collector.child().try_wait().unwrap() {
                return status;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "L10: the collector outlived SIGTERM: {}",
            send.collector_log()
        )
    });
    assert!(status.success(), "L10: {status}: {}", send.collector_log());
    assert!(
        send.collector_log().contains("starting graceful drain"),
        "L10: the leaf did not drain: {}",
        send.collector_log()
    );
}

#[cfg(all(target_os = "linux", feature = "test-hooks", feature = "mdns"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_embedded_leaf_restarts_and_releases_ownership() {
    use xmsg::runtime_lock::{RuntimeLockError, StateLock};

    let mut send = Send::start_with(Wire::LeafCycle).await;
    let pid = send.collector.child().id();
    let discovery_threads = || {
        fs::read_dir(format!("/proc/{pid}/task"))
            .unwrap()
            .flatten()
            .filter(|entry| {
                fs::read_to_string(entry.path().join("comm"))
                    .is_ok_and(|name| name.trim_end() == "xmsg-mdns")
            })
            .map(|entry| entry.file_name())
            .collect::<Vec<_>>()
    };
    let wait_for_one_discovery = || async {
        timeout(DEADLINE, async {
            loop {
                let threads = discovery_threads();
                if threads.len() == 1 {
                    return threads[0].clone();
                }
                sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("one discovery thread")
    };
    let first_discovery = wait_for_one_discovery().await;
    assert!(matches!(
        StateLock::try_acquire(&send.leaf_state),
        Err(RuntimeLockError::StateLockHeld { .. })
    ));

    fs::write(
        send.directory
            .path()
            .join("collector-hooks/embedded-leaf-exit"),
        b"",
    )
    .unwrap();
    timeout(DEADLINE, async {
        while send.collector_log().matches("embedded leaf ready").count() < 2 {
            sleep(Duration::from_millis(25)).await;
        }
        while !offers_send(send.address, send.owner()).await {
            sleep(Duration::from_secs(1)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("real replacement leaf ready: {}", send.collector_log()));
    assert_ne!(first_discovery, wait_for_one_discovery().await);
    assert!(matches!(
        StateLock::try_acquire(&send.leaf_state),
        Err(RuntimeLockError::StateLockHeld { .. })
    ));
    let (tcp, unix) = listeners(pid);
    assert_eq!(tcp, vec![send.address.port()]);
    assert!(!unix
        .iter()
        .any(|name| name.starts_with(send.leaf_runtime.to_str().unwrap())));

    let (recipient, _inbox) = send.claim_x().await;
    let receipt = send
        .send_to_x(REQUEST_ID, "After real leaf recovery.")
        .await;
    assert_eq!(receipt["outcome"], "admitted", "{receipt}");
    let message_id = receipt["message"]["id"].as_str().unwrap();
    let (status, reply) = recipient
        .request(
            &http_child::Via::Unix(send.daemon.http_sock.clone()),
            "POST",
            &format!("/v1/messages/{message_id}/replies"),
            Some(&json!({"text":"Recovered background worker."})),
        )
        .await;
    assert!(status < 300, "{status} {reply}");
    timeout(DEADLINE, async {
        loop {
            let replied = rusqlite::Connection::open(send.leaf_state.join("xmsg.db"))
                .ok()
                .and_then(|db| xmsg::storage::get_all_replies(&db, message_id).ok())
                .is_some_and(|replies| {
                    replies
                        .iter()
                        .any(|reply| reply.text == "Recovered background worker.")
                });
            if replied {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("replacement background worker pulled the reply");

    assert_eq!(unsafe { libc::kill(pid as i32, libc::SIGTERM) }, 0);
    let status = timeout(Duration::from_secs(12), async {
        loop {
            if let Some(status) = send.collector.child().try_wait().unwrap() {
                return status;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("collector shutdown");
    let log = send.collector_log();
    assert!(status.success(), "{status}: {log}");
    assert_eq!(
        log.matches("starting Mission Control's embedded leaf")
            .count(),
        2,
        "{log}"
    );
    assert!(StateLock::try_acquire(&send.leaf_state).is_ok());
    assert!(TcpStream::connect(send.address).await.is_err());
}

/// L11: a collector observing nine nodes persists every poll, with or without its embedded leaf,
/// and with the leaf's state directory nested in the collector's own (the pod's one persistent
/// volume). The fleet's pollers wake together; a store call refused while another held the
/// store's one slot was a lost poll, logged as `failed to persist`.
async fn persists_every_poll(wire: Wire, arm: &str) {
    let send = Send::start_many(wire, 8).await;
    send.export.polled(5).await;
    for extra in &send.extras {
        extra.polled(1).await;
    }
    let log = send.collector_log();
    assert!(
        !log.contains("failed to persist") && !log.contains("collector SQLite error"),
        "L11 {arm}: {log}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn l11_nested_leaf_state_keeps_the_collector_persisting() {
    persists_every_poll(Wire::LeafNested, "nested leaf").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn l11b_collector_without_a_leaf_persists_every_poll() {
    persists_every_poll(Wire::Socket, "no leaf").await;
}

/// L12: a hub's bare `list` does not wait on dial-out clients (leaves) that are not polling it,
/// as Mission Control's leaf while its collector is down: each is reported `unreachable`,
/// `not connected`, at once, instead of after the 5 s bound. Whether a connected leaf answers is
/// its own grant, so one granted `list` by the hub and one not are both reported.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn l12_hub_list_does_not_wait_on_absent_leaves() {
    let directory = tempfile::tempdir().unwrap();
    let hub = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let (cert, key) = (
        directory.path().join("hub.pem"),
        directory.path().join("hub.key"),
    );
    fs::write(&cert, hub.cert.pem()).unwrap();
    fs::write(&key, hub.signing_key.serialize_pem()).unwrap();
    let pin = |n: u8| format!("{n:02x}").repeat(32);
    let (listing, silent) = (
        xmsg::node::node_name_from_pin(&pin(0xa1)).unwrap(),
        xmsg::node::node_name_from_pin(&pin(0xb2)).unwrap(),
    );
    let peers = directory.path().join("peers.json");
    fs::write(
        &peers,
        json!({
            listing.clone(): {"address":"127.0.0.1:9","pin":pin(0xa1),"leaf":true,"allow":["send","reply","list"]},
            silent.clone(): {"address":"127.0.0.1:9","pin":pin(0xb2),"leaf":true,"allow":["send","reply","forward"]}
        })
        .to_string(),
    )
    .unwrap();
    let daemon = Daemon::start_with(
        &directory.path().join("daemon"),
        &cert,
        &key,
        Some((free_port(), peers.as_path())),
    );
    let started = std::time::Instant::now();
    let (status, body) = daemon.http("GET", "/v1/recipients", None).await;
    let elapsed = started.elapsed();
    assert_eq!(status, 200, "{body}");
    assert!(
        elapsed < Duration::from_secs(2),
        "L12: list took {elapsed:?}: {body}"
    );
    let nodes = body["nodes"].as_array().expect("node statuses");
    for leaf in [&listing, &silent] {
        let absent = nodes
            .iter()
            .find(|n| n["node"] == leaf.as_str())
            .unwrap_or_else(|| panic!("L12: {leaf} not reported: {body}"));
        assert_eq!(absent["status"], "unreachable", "L12: {absent}");
        assert_eq!(absent["detail"], "not connected", "L12: {absent}");
    }
}

/// S9: Codex and agy browser send mapping across projection (`state_epoch`/`incarnation`) and
/// bus resolver (`codex_roots` reuse/park/replace, `agy` re-registration).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s9_codex_and_agy_mapping_and_refusals() {
    let send = Send::start().await;
    let node = send.export.node.clone();
    let mut codex_act = activity(INCARNATION);
    codex_act.revision = 1;
    send.export.activity_changed(Y, codex_act);
    send.export.polled(1).await;

    // 1. Live Codex target: prepare succeeds for Y@node.
    let request_id = "2222222222222222222222222222aaaa";
    let (_, prepared) = send
        .prepare(&send.handle, request_id, &send.target(Y, INCARNATION))
        .await;
    assert_eq!(prepared["type"], "prepared", "S9 codex prepare: {prepared}");
    assert_eq!(prepared["presentation"]["endpoint"], format!("{Y}@{node}"));
    assert_eq!(prepared["presentation"]["incarnation"], INCARNATION);

    // Replacing the Codex root bumps generation -> old incarnation is refused with target_changed
    // and never retargeted.
    let mut replaced = activity(INCARNATION + 1);
    replaced.revision = 2;
    send.export.activity_changed(Y, replaced);
    send.export.polled(2).await;
    let (status, refused) = send
        .prepare(
            &send.handle,
            "2222222222222222222222222222bbbb",
            &send.target(Y, INCARNATION),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        refused["code"], "target_changed",
        "S9 codex replaced: {refused}"
    );
    assert!(refused.get("intent").is_none());

    // Parked / ended Codex root (ActivityState::Unknown + IncarnationEnded) is refused.
    let mut parked = activity(INCARNATION + 1);
    parked.revision = 3;
    parked.state = xmsg::activity::ActivityState::Unknown;
    parked.reason = Some(xmsg::activity::ActivityReason::IncarnationEnded);
    send.export.activity_changed(Y, parked);
    send.export.polled(3).await;
    let (status, refused) = send
        .prepare(
            &send.handle,
            "2222222222222222222222222222cccc",
            &send.target(Y, INCARNATION + 1),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        refused["code"], "not_found_or_denied",
        "S9 codex parked: {refused}"
    );

    // 2. Prove DbOwnerResolver binds Codex root reuse vs park vs replace to the exact generation,
    // and binds agy to owner.started_at across re-registration.
    use xmsg::activity::OwnerResolver as _;
    let db_dir = tempfile::tempdir().unwrap();
    let conn = rusqlite::Connection::open(db_dir.path().join("xmsg.db")).unwrap();
    xmsg::storage::init_db(&conn).unwrap();
    let owner = Sleeper::new();
    let owner_pid = owner.0.id();
    let owner_start =
        xmsg::process::starttime(Path::new(xmsg::process::LIVE_PROC_ROOT), owner_pid).unwrap();
    let root_id = Y;

    conn.execute(
        "INSERT INTO codex_roots(root_id,codex_home,owner_pid,owner_starttime,generation,label,registered_at,active,revoked)
         VALUES(?1,'/synthetic/codex',?2,?3,1,'codex-probe',1,1,0)",
        rusqlite::params![root_id, owner_pid, owner_start],
    )
    .unwrap();
    let frame = xmsg::agent::codex_activity_frame(
        "UserPromptSubmit",
        root_id,
        &(owner_pid, owner_start.clone()),
        xmsg::activity::BackgroundPresence::None,
    )
    .unwrap();
    let resolver = xmsg::activity::DbOwnerResolver {
        sessions_dirs: Vec::new(),
    };
    // Initial + reused root (same owner_pid, owner_starttime, generation=1) -> incarnation 1.
    assert!(matches!(
        resolver.resolve(&conn, &frame),
        xmsg::activity::BindingOutcome::Verified { incarnation: 1, .. }
    ));
    // Parked root (active=0) -> StaleOwner (refused, never retargeted).
    conn.execute(
        "UPDATE codex_roots SET active=0 WHERE root_id=?1",
        rusqlite::params![root_id],
    )
    .unwrap();
    assert!(matches!(
        resolver.resolve(&conn, &frame),
        xmsg::activity::BindingOutcome::StaleOwner
    ));
    // Replaced root (active=1, generation=2) -> incarnation 2 (rejects incarnation 1).
    conn.execute(
        "UPDATE codex_roots SET active=1, generation=2 WHERE root_id=?1",
        rusqlite::params![root_id],
    )
    .unwrap();
    assert!(matches!(
        resolver.resolve(&conn, &frame),
        xmsg::activity::BindingOutcome::Verified { incarnation: 2, .. }
    ));

    // Agy: binds to owner.started_at.max(1); re-registration on same process keeps incarnation,
    // while a new process shifts incarnation.
    let z = "6b2f1d3e-0000-4000-8000-0000000000c3";
    let agy_started = owner_start.parse::<u64>().unwrap_or(1).max(1);
    let agy_frame = xmsg::activity::hook::normalize_hook_payload(
        xmsg::activity::ActivityHarness::Agy,
        format!(r#"{{"hook_event_name":"PreInvocation","trajectory_id":"{z}"}}"#).as_bytes(),
        false,
        Some(xmsg::activity::OwnerProof {
            pid: owner_pid,
            started_at: agy_started,
        }),
    )
    .unwrap();
    match resolver.resolve(&conn, &agy_frame) {
        xmsg::activity::BindingOutcome::Verified { incarnation, .. } => {
            assert_eq!(incarnation, agy_started);
        }
        other => panic!("expected verified agy binding, got {other:?}"),
    }
    let owner2 = Sleeper::new();
    let owner2_pid = owner2.0.id();
    let owner2_start =
        xmsg::process::starttime(Path::new(xmsg::process::LIVE_PROC_ROOT), owner2_pid)
            .unwrap()
            .parse::<u64>()
            .unwrap_or(1)
            .max(1);
    let agy_frame2 = xmsg::activity::hook::normalize_hook_payload(
        xmsg::activity::ActivityHarness::Agy,
        format!(r#"{{"hook_event_name":"PreInvocation","trajectory_id":"{z}"}}"#).as_bytes(),
        false,
        Some(xmsg::activity::OwnerProof {
            pid: owner2_pid,
            started_at: owner2_start,
        }),
    )
    .unwrap();
    match resolver.resolve(&conn, &agy_frame2) {
        xmsg::activity::BindingOutcome::Verified { incarnation, .. } => {
            assert_eq!(incarnation, owner2_start);
            assert_ne!(incarnation, agy_started);
        }
        other => panic!("expected verified agy2 binding, got {other:?}"),
    }
}

/// S10: Codex end-to-end MC Send (`prepare` + `commit` -> `http.sock`) and destination
/// `target_changed` refusal when `codex_roots` is replaced after collector validation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s10_codex_mc_send_e2e_and_target_changed() {
    use std::sync::atomic::AtomicU64;

    let mut send = Send::start().await;
    let owner_pid = std::process::id();
    let owner_start =
        xmsg::process::starttime(Path::new(xmsg::process::LIVE_PROC_ROOT), owner_pid).unwrap();

    // Stand up an in-process HTTP daemon at `send.daemon.http_sock` so we can initialize
    // `codex::init_for_db` with our seeded `codex_roots` row and inspect `codex_handoff` / `pi_pending_messages`.
    let sock_path = send.daemon.http_sock.clone();
    let _ = send.daemon.child.kill();
    let _ = send.daemon.child.wait();
    let _ = fs::remove_file(&sock_path);

    let codex_home = send.directory.path().join("codex-home");
    let rollout_dir = codex_home.join("sessions/2026/11/04");
    fs::create_dir_all(&rollout_dir).unwrap();
    let lock_dir = codex_home.join("thread-writer-locks");
    fs::create_dir_all(&lock_dir).unwrap();
    let lock_path = lock_dir.join(format!("{Y}.lock"));
    let _writer_lock = {
        use std::os::unix::io::AsRawFd;
        let f = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .unwrap();
        let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(rc, 0, "flock failed: {}", std::io::Error::last_os_error());
        f
    };
    let rollout_path = rollout_dir.join(format!("rollout-2026-11-04T12-00-00-{Y}.jsonl"));
    fs::write(
        &rollout_path,
        format!(
            "{}\n",
            json!({
                "timestamp": "2026-11-04T12:00:00Z",
                "type": "session_meta",
                "payload": {
                    "id": Y,
                    "session_id": Y,
                    "cwd": "/w",
                }
            })
        ),
    )
    .unwrap();
    let owner_exe = fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
    let codex_cfg = xmsg::codex::CodexConfig {
        trusted_codex_exes: vec![owner_exe],
        codex_homes: vec![fs::canonicalize(&codex_home).unwrap()],
        proc_root: Path::new(xmsg::process::LIVE_PROC_ROOT).to_path_buf(),
        ..Default::default()
    };

    let conn = rusqlite::Connection::open_in_memory().unwrap();
    xmsg::storage::init_db(&conn).unwrap();
    conn.execute(
        "INSERT OR REPLACE INTO session_activity_meta(singleton, state_epoch, revision)
         VALUES (1, ?1, 1)",
        rusqlite::params![EPOCH],
    )
    .unwrap();
    // Seed a prior generation (`INCARNATION - 1`) so `register_fresh_root` assigns `INCARNATION`.
    conn.execute(
        "INSERT INTO codex_roots(root_id, codex_home, owner_pid, owner_starttime, generation, label, cwd, registered_at, active, revoked)
         VALUES ('5a1e0c2d-0000-4000-8000-0000000000ff', '/synthetic/prior', 1, '1', ?1, 'prior', '/w', 1, 0, 1)",
        rusqlite::params![(INCARNATION - 1) as i64],
    )
    .unwrap();
    let db = Arc::new(std::sync::Mutex::new(conn));
    let rt = xmsg::codex::init_for_db(&db, codex_cfg.clone());
    let snap = {
        let mut guard = rt.lock().unwrap();
        guard
            .store
            .register_fresh_root(
                &codex_cfg,
                xmsg::codex::FreshRootRegistration {
                    owner_pid,
                    owner_starttime: &owner_start,
                    root_id: Y,
                    cwd_hint: Some("/w"),
                    label_override: Some("codex-e2e"),
                    allow_candidate: true,
                },
            )
            .unwrap()
            .expect("fresh codex root registered")
    };
    {
        let conn = db.lock().unwrap();
        xmsg::storage::upsert_codex_root(&conn, &snap).unwrap();
    }
    let inc = snap.generation.max(1);

    let (notify_tx, _) = tokio::sync::broadcast::channel(16);
    let (pi_notify_tx, _) = tokio::sync::broadcast::channel(16);
    let app_state = Arc::new(xmsg::http::AppState {
        max_attachment_bytes: 8 * 1024 * 1024,
        sessions_dirs: vec![send.directory.path().to_path_buf()],
        agy_config: xmsg::agy::AgyConfig {
            presence_dir: send.directory.path().join("presence"),
            proc_locks_path: send.directory.path().join("proc_locks"),
            proc_root: Path::new(xmsg::process::LIVE_PROC_ROOT).to_path_buf(),
            agy_bin: "agy".to_string(),
            trusted_agy_exes: Vec::new(),
            brain_dir: send.directory.path().join("brain"),
            agy_exe_strict: false,
            exe_drift: xmsg::process::new_exe_drift_slot(),
        },
        agy_store: xmsg::agy::new_agy_store(),
        pi_store: xmsg::pi::new_pi_store(),
        pi_notify_tx,
        svc_store: xmsg::svc::new_svc_store(),
        svc_notify_tx: tokio::sync::broadcast::channel(16).0,
        node_name: send.export.node.clone(),
        max_body: 64 * 1024,
        request_counter: AtomicU64::new(1),
        db: db.clone(),
        notify_tx,
        reply_ttl: Duration::from_secs(604800),
        idempotency_ttl: Duration::from_secs(86400),
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(128)),
        fed_state: None,
    });
    let app = xmsg::http::build_router(app_state);
    let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    assert_eq!(inc, INCARNATION);

    let mut codex_act = activity(inc);
    codex_act.revision = 1;
    send.export.activity_changed(Y, codex_act);
    send.export.polled(1).await;

    // 1. Positive end-to-end MC Send (`prepare` + `commit` -> `http.sock` -> `codex_roots`).
    let req_ok = "3333333333333333333333333333aaaa";
    let (status, prepared) = send
        .prepare(&send.handle, req_ok, &send.target(Y, inc))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(prepared["type"], "prepared", "S10 prepare: {prepared}");
    let settled = send.commit_and_wait(req_ok, &prepared).await;
    assert_eq!(settled["outcome"], "admitted", "S10 positive: {settled}");
    assert_eq!(
        settled["message"]["outcome"], "queued",
        "S10 positive queued: {settled}"
    );

    {
        let db = db.lock().unwrap();
        let handoff_gen: i64 = db
            .query_row(
                "SELECT root_generation FROM codex_handoff WHERE root_id = ?1 ORDER BY rowid DESC LIMIT 1",
                rusqlite::params![Y],
                |r| r.get(0),
            )
            .expect("codex_handoff row must be recorded for positive MC Send");
        assert_eq!(handoff_gen as u64, inc);
    }

    // 2. Replacement AFTER collector validation and BEFORE destination write:
    // prepare succeeds against stale export (`inc`), then `codex_roots` generation is
    // bumped at the daemon before commit writes to destination.
    let req_stale = "3333333333333333333333333333bbbb";
    let (status, prepared_stale) = send
        .prepare(&send.handle, req_stale, &send.target(Y, inc))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(prepared_stale["type"], "prepared");

    let count_before: i64 = {
        let db = db.lock().unwrap();
        db.execute(
            "UPDATE codex_roots SET generation = ?1 WHERE root_id = ?2",
            rusqlite::params![(inc + 1) as i64, Y],
        )
        .unwrap();
        db.query_row("SELECT COUNT(*) FROM pi_pending_messages", [], |r| r.get(0))
            .unwrap()
    };

    let settled_stale = send.commit_and_wait(req_stale, &prepared_stale).await;
    assert_eq!(
        settled_stale["outcome"], "refused",
        "S10 stale: {settled_stale}"
    );
    assert_eq!(
        settled_stale["code"], "target_changed",
        "S10 stale code: {settled_stale}"
    );
    let count_after: i64 = {
        let db = db.lock().unwrap();
        db.query_row("SELECT COUNT(*) FROM pi_pending_messages", [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(
        count_after, count_before,
        "stale Codex target_binding must queue zero messages"
    );
    server.abort();
    let _ = fs::remove_file(&sock_path);

    // 3. Codex delivery_unknown -> effect_unknown (no resubmit on replay/lookup), and delivered -> admitted(delivered).
    let posts = Arc::new(AtomicUsize::new(0));
    let posts_srv = posts.clone();
    let addr_srv = format!("{Y}@{}", send.export.node);
    let mock_app = axum::Router::new().route(
        "/v1/messages/bound",
        axum::routing::post(move || {
            let posts_srv = posts_srv.clone();
            let addr_srv = addr_srv.clone();
            async move {
                let n = posts_srv.fetch_add(1, Ordering::SeqCst);
                let (id, outcome) = if n == 0 {
                    ("m-codex-unk", "delivery_unknown")
                } else {
                    ("m-codex-del", "delivered")
                };
                (
                    StatusCode::ACCEPTED,
                    axum::Json(json!({
                        "message_id": id,
                        "address": addr_srv,
                        "outcome": outcome,
                    })),
                )
            }
        }),
    );
    let mock_listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
    let mock_server = tokio::spawn(async move {
        axum::serve(mock_listener, mock_app).await.unwrap();
    });

    let req_unk = "3333333333333333333333333333cccc";
    let (status, prepared_unk) = send
        .prepare(&send.handle, req_unk, &send.target(Y, inc))
        .await;
    assert_eq!(status, StatusCode::OK);
    let settled_unk = send.commit_and_wait(req_unk, &prepared_unk).await;
    assert_eq!(
        settled_unk["outcome"], "effect_unknown",
        "S10 delivery_unknown: {settled_unk}"
    );
    let (status, replayed_unk) = send.commit(&send.handle, &prepared_unk).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replayed_unk["outcome"], "effect_unknown", "{replayed_unk}");
    assert_eq!(replayed_unk["receipt_id"], settled_unk["receipt_id"]);
    assert_eq!(
        posts.load(Ordering::SeqCst),
        1,
        "delivery_unknown must never resubmit"
    );

    let req_del = "3333333333333333333333333333dddd";
    let (status, prepared_del) = send
        .prepare(&send.handle, req_del, &send.target(Y, inc))
        .await;
    assert_eq!(status, StatusCode::OK);
    let settled_del = send.commit_and_wait(req_del, &prepared_del).await;
    assert_eq!(
        settled_del["outcome"], "admitted",
        "S10 delivered: {settled_del}"
    );
    assert_eq!(
        settled_del["message"]["outcome"], "delivered",
        "S10 delivered outcome: {settled_del}"
    );
    assert_eq!(posts.load(Ordering::SeqCst), 2);
    mock_server.abort();
}

/// S10b: Collector embedded-leaf path (`post_leaf`) routes bound Codex sends to
/// `/v1/messages/bound` (admitting with nonempty id/address), refuses stale bindings
/// (`target_changed`, no unbound fallback), and leaves ordinary Claude sends unchanged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s10b_embedded_leaf_bound_codex_stale_binding_and_ordinary_claude() {
    let dir = tempfile::tempdir().unwrap();
    let owner_pid = std::process::id();
    let owner_start =
        xmsg::process::starttime(Path::new(xmsg::process::LIVE_PROC_ROOT), owner_pid).unwrap();
    let codex_home = dir.path().join("codex-home");
    let rollout_dir = codex_home.join("sessions/2026/11/04");
    fs::create_dir_all(&rollout_dir).unwrap();
    let lock_dir = codex_home.join("thread-writer-locks");
    fs::create_dir_all(&lock_dir).unwrap();
    let lock_path = lock_dir.join(format!("{Y}.lock"));
    let _writer_lock = {
        use std::os::unix::io::AsRawFd;
        let f = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .unwrap();
        let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(rc, 0, "flock failed: {}", std::io::Error::last_os_error());
        f
    };
    let rollout_path = rollout_dir.join(format!("rollout-2026-11-04T12-00-00-{Y}.jsonl"));
    fs::write(
        &rollout_path,
        format!(
            "{}\n",
            json!({
                "timestamp": "2026-11-04T12:00:00Z",
                "type": "session_meta",
                "payload": {
                    "id": Y,
                    "session_id": Y,
                    "cwd": "/w",
                }
            })
        ),
    )
    .unwrap();
    let owner_exe = fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
    let codex_cfg = xmsg::codex::CodexConfig {
        trusted_codex_exes: vec![owner_exe],
        codex_homes: vec![fs::canonicalize(&codex_home).unwrap()],
        proc_root: Path::new(xmsg::process::LIVE_PROC_ROOT).to_path_buf(),
        ..Default::default()
    };
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    xmsg::storage::init_db(&conn).unwrap();
    conn.execute(
        "INSERT OR REPLACE INTO session_activity_meta(singleton, state_epoch, revision)
         VALUES (1, ?1, 1)",
        rusqlite::params![EPOCH],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO codex_roots(root_id, codex_home, owner_pid, owner_starttime, generation, label, cwd, registered_at, active, revoked)
         VALUES ('5a1e0c2d-0000-4000-8000-0000000000ff', '/synthetic/prior', 1, '1', ?1, 'prior', '/w', 1, 0, 1)",
        rusqlite::params![(INCARNATION - 1) as i64],
    )
    .unwrap();
    let db = Arc::new(std::sync::Mutex::new(conn));
    let rt = xmsg::codex::init_for_db(&db, codex_cfg.clone());
    let snap = {
        let mut guard = rt.lock().unwrap();
        guard
            .store
            .register_fresh_root(
                &codex_cfg,
                xmsg::codex::FreshRootRegistration {
                    owner_pid,
                    owner_starttime: &owner_start,
                    root_id: Y,
                    cwd_hint: Some("/w"),
                    label_override: Some("codex-leaf"),
                    allow_candidate: true,
                },
            )
            .unwrap()
            .expect("fresh codex root registered")
    };
    {
        let conn = db.lock().unwrap();
        xmsg::storage::upsert_codex_root(&conn, &snap).unwrap();
    }
    let inc = snap.generation.max(1);
    assert_eq!(inc, INCARNATION);

    let (_exit_tx, exit_rx) = tokio::sync::oneshot::channel::<()>();
    let exit_rx = Arc::new(std::sync::Mutex::new(Some(exit_rx)));
    let db_leaf = db.clone();
    let sessions_leaf = dir.path().to_path_buf();
    let starter: xmsg::observe_collector::LeafStarter = Box::new(move |config, _shutdown| {
        let db = db_leaf.clone();
        let sessions_dir = sessions_leaf.clone();
        let exit_rx = exit_rx.clone();
        use rustls::pki_types::pem::PemObject;
        let cert_der = rustls::pki_types::CertificateDer::from_pem_file(
            config.cert.with_file_name("node.pem"),
        )
        .unwrap();
        let node_name = xmsg::node::node_name_from_cert(cert_der.as_ref()).unwrap();
        Box::pin(async move {
            let (notify_tx, _) = tokio::sync::broadcast::channel(16);
            let (pi_notify_tx, _) = tokio::sync::broadcast::channel(16);
            let svc_store = xmsg::svc::new_svc_store();
            let svc_notify_tx = tokio::sync::broadcast::channel(16).0;
            let agy_config = xmsg::agy::AgyConfig {
                presence_dir: sessions_dir.join("presence"),
                proc_locks_path: sessions_dir.join("proc_locks"),
                proc_root: Path::new(xmsg::process::LIVE_PROC_ROOT).to_path_buf(),
                agy_bin: "agy".to_string(),
                trusted_agy_exes: Vec::new(),
                brain_dir: sessions_dir.join("brain"),
                agy_exe_strict: false,
                exe_drift: xmsg::process::new_exe_drift_slot(),
            };
            let agy_store = xmsg::agy::new_agy_store();
            let pi_store = xmsg::pi::new_pi_store();
            let fed = Arc::new(xmsg::fed::FedState {
                discovery: Default::default(),
                node_name: node_name.clone(),
                peers: Arc::new(xmsg::fed::PeersMap::empty()).into(),
                cert_der: vec![],
                cert_chain_der: vec![],
                key_der: vec![],
                rate_limiter: Arc::new(xmsg::fed::RateLimiter::new(600, 200)),
                db: db.clone(),
                sessions_dirs: vec![sessions_dir.clone()],
                agy_config: agy_config.clone(),
                agy_store: agy_store.clone(),
                pi_store: pi_store.clone(),
                pi_notify_tx: pi_notify_tx.clone(),
                svc_store: svc_store.clone(),
                svc_notify_tx: svc_notify_tx.clone(),
                notify_tx: notify_tx.clone(),
                max_body: 64 * 1024,
                max_attachment_bytes: 8 * 1024 * 1024,
                is_leaf: true,
                leaf_principal: Some("svc:mission-control".to_string()),
                outbound_replies_pushed: Arc::new(std::sync::atomic::AtomicU64::new(0)),
                dynamic_tls: Default::default(),
                reply_ttl: Duration::from_secs(604800),
                list_queries: Default::default(),
                plugin_snapshot_cache: Default::default(),
            });
            let app_state = Arc::new(xmsg::http::AppState {
                max_attachment_bytes: 8 * 1024 * 1024,
                sessions_dirs: vec![sessions_dir.clone()],
                agy_config,
                agy_store,
                pi_store,
                pi_notify_tx,
                svc_store,
                svc_notify_tx,
                node_name,
                max_body: 64 * 1024,
                request_counter: std::sync::atomic::AtomicU64::new(1),
                db,
                notify_tx,
                reply_ttl: Duration::from_secs(604800),
                idempotency_ttl: Duration::from_secs(86400),
                long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(128)),
                fed_state: Some(fed),
            });
            let router = xmsg::http::build_router(app_state);
            let rx = exit_rx.lock().unwrap().take().unwrap();
            Ok(xmsg::observe_collector::LeafRunning {
                router,
                exited: Box::pin(async move {
                    let _ = rx.await;
                }),
            })
        })
    });

    let send = Send::start_with(Wire::InProcess(starter)).await;
    let mut codex_act = activity(inc);
    codex_act.revision = 1;
    send.export.activity_changed(Y, codex_act);
    send.export.polled(1).await;

    // 1. Bound Codex send through embedded leaf (`post_leaf` -> `/v1/messages/bound`).
    let req_ok = "4444444444444444444444444444aaaa";
    let (status, prepared) = send
        .prepare(&send.handle, req_ok, &send.target(Y, inc))
        .await;
    assert_eq!(status, StatusCode::OK);
    let settled = send.commit_and_wait(req_ok, &prepared).await;
    assert_eq!(settled["outcome"], "admitted", "S10b leaf ok: {settled}");
    assert_eq!(settled["message"]["outcome"], "queued");
    assert!(
        !settled["message"]["id"].as_str().unwrap_or("").is_empty(),
        "S10b leaf admitted receipt must carry nonempty message.id: {settled}"
    );

    // 2. Stale binding through embedded leaf -> refused (`target_changed`), no unbound fallback.
    let req_stale = "4444444444444444444444444444bbbb";
    let (status, prepared_stale) = send
        .prepare(&send.handle, req_stale, &send.target(Y, inc))
        .await;
    assert_eq!(status, StatusCode::OK);
    let count_before: i64 = {
        let db = db.lock().unwrap();
        db.execute(
            "UPDATE codex_roots SET generation = ?1 WHERE root_id = ?2",
            rusqlite::params![(inc + 1) as i64, Y],
        )
        .unwrap();
        db.query_row("SELECT COUNT(*) FROM pi_pending_messages", [], |r| r.get(0))
            .unwrap()
    };
    let settled_stale = send.commit_and_wait(req_stale, &prepared_stale).await;
    assert_eq!(settled_stale["outcome"], "refused", "{settled_stale}");
    assert_eq!(settled_stale["code"], "target_changed", "{settled_stale}");
    let count_after: i64 = {
        let db = db.lock().unwrap();
        db.query_row("SELECT COUNT(*) FROM pi_pending_messages", [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(count_after, count_before);

    // 3. Ordinary Claude regression through real embedded leaf (`Wire::Leaf`).
    let claude_send = Send::start_with(Wire::Leaf).await;
    let (_recipient, _inbox) = claude_send.claim_x().await;
    let req_claude = "4444444444444444444444444444cccc";
    let (status, prepared_claude) = claude_send
        .prepare(
            &claude_send.handle,
            req_claude,
            &claude_send.target(X, INCARNATION),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let settled_claude = claude_send
        .commit_and_wait(req_claude, &prepared_claude)
        .await;
    assert_eq!(
        settled_claude["outcome"], "admitted",
        "S10b ordinary claude leaf regression: {settled_claude}"
    );
}

/// S11: Agy end-to-end destination binding verification, replacement refusal (`target_changed`),
/// and pending-queue incarnation fence across owner process replacement.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s11_agy_destination_binding_and_queue_incarnation_fence() {
    let dir = tempfile::tempdir().unwrap();
    let log_file = dir.path().join("agy-delivered.log");
    let fake_agy = dir.path().join("fake-agy");
    let status = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!(
            "printf '#!/bin/sh\\nprintf \"%%s\\\\n\" \"$*\" >> \"%s\"\\nexit 0\\n' '{}' > '{}' && chmod 755 '{}'",
            log_file.display(),
            fake_agy.display(),
            fake_agy.display(),
        ))
        .status()
        .unwrap();
    assert!(status.success(), "failed to create fake-agy script");

    let conv_id = "6b2f1d3e-0000-4000-8000-0000000000d1";
    let owner1 = Sleeper::new();
    let owner1_pid = owner1.0.id();
    let owner1_start =
        xmsg::process::starttime(Path::new(xmsg::process::LIVE_PROC_ROOT), owner1_pid).unwrap();
    let inc1 = owner1_start.parse::<u64>().unwrap_or(1).max(1);

    let conn = rusqlite::Connection::open_in_memory().unwrap();
    xmsg::storage::init_db(&conn).unwrap();
    conn.execute(
        "INSERT OR REPLACE INTO session_activity_meta(singleton, state_epoch, revision)
         VALUES (1, ?1, 1)",
        rusqlite::params![EPOCH],
    )
    .unwrap();
    // Seed a prior generation (`INCARNATION - 1`) so `register_fresh_root` assigns `INCARNATION`.
    conn.execute(
        "INSERT INTO codex_roots(root_id, codex_home, owner_pid, owner_starttime, generation, label, cwd, registered_at, active, revoked)
         VALUES ('5a1e0c2d-0000-4000-8000-0000000000ff', '/synthetic/prior', 1, '1', ?1, 'prior', '/w', 1, 0, 1)",
        rusqlite::params![(INCARNATION - 1) as i64],
    )
    .unwrap();
    let db = Arc::new(std::sync::Mutex::new(conn));
    let agy_store = xmsg::agy::new_agy_store();
    {
        let mut guard = agy_store.write().unwrap();
        guard.insert(
            conv_id.to_owned(),
            xmsg::agy::AgySessionInfo::new(
                conv_id.to_owned(),
                owner1_pid,
                owner1_start,
                Some(xmsg::agy::AgyCredentials {
                    ls_address: "127.0.0.1:1".to_owned(),
                    csrf_token: "t".to_owned(),
                    is_stale: false,
                }),
            )
            .with_label(Some("agy-e2e")),
        );
    }

    let agy_config = xmsg::agy::AgyConfig {
        presence_dir: dir.path().join("presence"),
        proc_locks_path: dir.path().join("proc_locks"),
        proc_root: Path::new(xmsg::process::LIVE_PROC_ROOT).to_path_buf(),
        agy_bin: fake_agy.to_string_lossy().into_owned(),
        trusted_agy_exes: Vec::new(),
        brain_dir: dir.path().join("brain"),
        ..Default::default()
    };
    let (notify_tx, _) = tokio::sync::broadcast::channel(16);
    let (pi_notify_tx, _) = tokio::sync::broadcast::channel(16);
    let app_state = Arc::new(xmsg::http::AppState {
        max_attachment_bytes: 8 * 1024 * 1024,
        sessions_dirs: vec![dir.path().to_path_buf()],
        agy_config: agy_config.clone(),
        agy_store: agy_store.clone(),
        pi_store: xmsg::pi::new_pi_store(),
        pi_notify_tx,
        svc_store: xmsg::svc::new_svc_store(),
        svc_notify_tx: tokio::sync::broadcast::channel(16).0,
        node_name: "n1".to_string(),
        max_body: 64 * 1024,
        request_counter: std::sync::atomic::AtomicU64::new(1),
        db: db.clone(),
        notify_tx,
        reply_ttl: Duration::from_secs(604800),
        idempotency_ttl: Duration::from_secs(86400),
        long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(128)),
        fed_state: None,
    });
    let app = xmsg::http::build_router(app_state);
    let sock_path = dir.path().join("http.sock");
    let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    // 1. Positive agy delivery with matching target_binding.
    let binding1 = xmsg::surface::TargetBinding {
        harness: "agy".to_owned(),
        state_epoch: EPOCH.to_owned(),
        incarnation: inc1,
    };
    let payload1 = json!({
        "to": format!("{conv_id}@n1"),
        "text": "hello agy positive",
        "from": "mission-control",
        "idempotency_key": "agy-k1",
        "target_binding": binding1,
    })
    .to_string();
    let sock_ok = sock_path.clone();
    let (status, resp) = tokio::task::spawn_blocking(move || {
        xmsg::http::http_request_unix_within(
            &sock_ok,
            "POST",
            "/v1/messages/bound",
            Some(&payload1),
            Duration::from_secs(10),
        )
        .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(
        status,
        StatusCode::ACCEPTED,
        "expected 202 for matching agy binding: {resp}"
    );
    let log_after_ok = fs::read_to_string(&log_file).unwrap_or_default();
    assert!(
        log_after_ok.contains("hello agy positive"),
        "fake agy must receive the message: {log_after_ok}"
    );

    // 2. Replace agy owner process before destination write -> 409 target_changed, zero queue rows.
    let owner2 = Sleeper::new();
    let owner2_pid = owner2.0.id();
    let owner2_start =
        xmsg::process::starttime(Path::new(xmsg::process::LIVE_PROC_ROOT), owner2_pid).unwrap();
    let inc2 = owner2_start.parse::<u64>().unwrap_or(1).max(1);
    assert_ne!(inc1, inc2);
    {
        let mut guard = agy_store.write().unwrap();
        let entry = guard.get_mut(conv_id).unwrap();
        entry.pid = owner2_pid;
        entry.starttime = owner2_start;
    }

    let pending_before: i64 = db
        .lock()
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM agy_bound_pending_messages WHERE delivered_at IS NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let payload_stale = json!({
        "to": format!("{conv_id}@n1"),
        "text": "must not reach owner2",
        "from": "mission-control",
        "idempotency_key": "agy-k2",
        "target_binding": binding1,
    })
    .to_string();
    let sock_stale = sock_path.clone();
    let (status_stale, resp_stale) = tokio::task::spawn_blocking(move || {
        xmsg::http::http_request_unix_within(
            &sock_stale,
            "POST",
            "/v1/messages/bound",
            Some(&payload_stale),
            Duration::from_secs(10),
        )
        .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(status_stale, StatusCode::CONFLICT, "{resp_stale}");
    let body_stale: Value = serde_json::from_str(&resp_stale).unwrap();
    assert_eq!(body_stale["error"], "target_changed", "{body_stale}");
    let pending_after: i64 = db
        .lock()
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM agy_bound_pending_messages WHERE delivered_at IS NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(pending_after, pending_before);
    let log_after_stale = fs::read_to_string(&log_file).unwrap_or_default();
    assert!(!log_after_stale.contains("must not reach owner2"));

    // 3. Separate storage across rollback + draining path fence:
    // - Ordinary `agy_pending_messages` rows are preserved across `init_db` and readable by
    //   `fetch_undelivered_agy_messages`.
    // - Bound deferred rows live in `agy_bound_pending_messages`, so an old/ordinary reader
    //   (`fetch_undelivered_agy_messages`) cannot see or drain them.
    // - Draining `flush_agy_queue` refuses to deliver a bound row pinned to `inc1` (or stale epoch)
    //   to `owner2` (`inc2`), with zero deliveries to `owner2`.
    {
        let conn = db.lock().unwrap();
        xmsg::storage::insert_agy_message(
            &conn,
            &xmsg::storage::AgyPendingMessage {
                id: "agy-ordinary-pre".to_owned(),
                session_id: conv_id.to_owned(),
                created_at: xmsg::storage::now_epoch_secs(),
                from_name: "peer".to_owned(),
                bytes: 16,
                text: "ordinary pending".to_owned(),
                envelope: "ordinary pending".to_owned(),
                delivered_at: None,
            },
        )
        .unwrap();
        xmsg::storage::insert_agy_bound_message(
            &conn,
            &xmsg::storage::AgyBoundPendingMessage {
                id: "agy-bound-inc1".to_owned(),
                session_id: conv_id.to_owned(),
                created_at: xmsg::storage::now_epoch_secs(),
                from_name: "mission-control".to_owned(),
                bytes: 20,
                text: "stale queued payload".to_owned(),
                envelope: "stale queued payload".to_owned(),
                delivered_at: None,
                expected_state_epoch: EPOCH.to_owned(),
                expected_incarnation: inc1,
            },
        )
        .unwrap();
        let ordinary = xmsg::storage::fetch_undelivered_agy_messages(&conn, &[conv_id]).unwrap();
        assert_eq!(ordinary.len(), 1);
        assert_eq!(ordinary[0].id, "agy-ordinary-pre");
        assert!(
            !ordinary.iter().any(|m| m.id == "agy-bound-inc1"),
            "ordinary agy reader must never see bound pending rows"
        );
    }
    xmsg::agy::flush_agy_queue(
        &agy_config,
        &agy_store,
        &db,
        conv_id,
        conv_id,
        Duration::from_secs(60),
    )
    .await;
    let log_after_flush = fs::read_to_string(&log_file).unwrap_or_default();
    assert!(
        log_after_flush.contains("ordinary pending"),
        "ordinary pending row must still be delivered: {log_after_flush}"
    );
    assert!(
        !log_after_flush.contains("stale queued payload"),
        "pending bound agy message pinned to inc1 must never deliver to inc2"
    );

    server.abort();
}

/// S12: Old-daemon fail-closed cell: a pre-binding HTTP daemon rejecting `POST /v1/messages/bound`
/// with `404 Not Found` refuses with `"denied"` and never falls back to `/v1/messages`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s12_old_daemon_target_binding_fails_closed() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut send = Send::start().await;
    let mut codex_act = activity(INCARNATION);
    codex_act.revision = 1;
    send.export.activity_changed(Y, codex_act);
    send.export.polled(1).await;

    let req_old = "4444444444444444444444444444aaaa";
    let (status, prepared) = send
        .prepare(&send.handle, req_old, &send.target(Y, INCARNATION))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(prepared["type"], "prepared");

    // Replace the daemon's http.sock with a mock pre-binding daemon returning 404 on /v1/messages/bound.
    let sock_path = send.daemon.http_sock.clone();
    let _ = send.daemon.child.kill();
    let _ = send.daemon.child.wait();
    let _ = fs::remove_file(&sock_path);
    let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
    let old_daemon = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = stream.read(&mut buf).await.unwrap();
        let req = String::from_utf8_lossy(&buf[..n]);
        assert!(
            req.starts_with("POST /v1/messages/bound "),
            "collector must target /v1/messages/bound: {req}"
        );
        assert!(
            req.contains("\"target_binding\""),
            "collector must send target_binding to destination: {req}"
        );
        let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        stream.write_all(resp.as_bytes()).await.unwrap();
    });

    let settled = send.commit_and_wait(req_old, &prepared).await;
    assert_eq!(settled["outcome"], "refused", "S12 old daemon: {settled}");
    assert_eq!(settled["code"], "denied", "S12 old daemon code: {settled}");
    old_daemon.await.unwrap();
}

/// S13: Direct helper test reaching `deliver_agy_with_binding` past the earlier destination check:
/// a stale expected incarnation against the selected live owner snapshot must fail with
/// `TargetChanged` and never invoke `agy_bin`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s13_deliver_agy_with_binding_final_snapshot_guard() {
    let dir = tempfile::tempdir().unwrap();
    let log_file = dir.path().join("agy-final-guard.log");
    let fake_agy = dir.path().join("fake-agy");
    let status = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!(
            "printf '#!/bin/sh\\nprintf \"%%s\\\\n\" \"$*\" >> \"%s\"\\nexit 0\\n' '{}' > '{}' && chmod 755 '{}'",
            log_file.display(),
            fake_agy.display(),
            fake_agy.display(),
        ))
        .status()
        .unwrap();
    assert!(status.success(), "failed to create fake-agy script");

    let conv_id = "6b2f1d3e-0000-4000-8000-0000000000d9";
    let owner2 = Sleeper::new();
    let owner2_pid = owner2.0.id();
    let owner2_start =
        xmsg::process::starttime(Path::new(xmsg::process::LIVE_PROC_ROOT), owner2_pid).unwrap();
    let inc2 = owner2_start.parse::<u64>().unwrap_or(1).max(1);
    let stale_inc = inc2 + 1;

    let agy_store = xmsg::agy::new_agy_store();
    {
        let mut guard = agy_store.write().unwrap();
        guard.insert(
            conv_id.to_owned(),
            xmsg::agy::AgySessionInfo::new(
                conv_id.to_owned(),
                owner2_pid,
                owner2_start,
                Some(xmsg::agy::AgyCredentials {
                    ls_address: "127.0.0.1:1".to_owned(),
                    csrf_token: "t".to_owned(),
                    is_stale: false,
                }),
            )
            .with_label(Some("agy-final-guard")),
        );
    }
    let agy_config = xmsg::agy::AgyConfig {
        presence_dir: dir.path().join("presence"),
        proc_locks_path: dir.path().join("proc_locks"),
        proc_root: Path::new(xmsg::process::LIVE_PROC_ROOT).to_path_buf(),
        agy_bin: fake_agy.to_string_lossy().into_owned(),
        trusted_agy_exes: Vec::new(),
        brain_dir: dir.path().join("brain"),
        agy_exe_strict: false,
        exe_drift: xmsg::process::new_exe_drift_slot(),
    };
    let session = xmsg::registry::Session {
        session_id: conv_id.to_owned(),
        name: Some("agy-final-guard".to_owned()),
        pid: owner2_pid,
        cwd: "/".to_owned(),
        status: "idle".to_owned(),
        kind: "interactive".to_owned(),
        entrypoint: None,
        version: None,
        started_at: 0,
        updated_at: 0,
        harness: "agy".to_owned(),
        registered: Some(true),
    };

    let res = xmsg::agy::deliver_agy_with_binding(
        &agy_config,
        &agy_store,
        &session,
        "mission-control",
        None,
        "m-final-guard",
        "must not reach owner2",
        Some(stale_inc),
    )
    .await;
    assert!(
        matches!(res, Err(xmsg::error::AppError::TargetChanged(_))),
        "expected TargetChanged from deliver_agy_with_binding, got {res:?}"
    );
    let logged = fs::read_to_string(&log_file).unwrap_or_default();
    assert!(
        !logged.contains("must not reach owner2"),
        "final snapshot guard must prevent delivery: {logged}"
    );
}
