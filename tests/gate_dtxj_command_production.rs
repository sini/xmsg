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
    let output = spawn::command(BIN)
        .args(["observe-collector", "admin", "--config"])
        .arg(config)
        .arg("--state-dir")
        .arg(state)
        .arg("list")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "authority schema setup failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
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
    let mut collector = Collector(
        spawn::command(BIN)
            .args(["observe-collector", "--config"])
            .arg(config)
            .arg("--state-dir")
            .arg(state)
            .arg("--listen")
            .arg(address.to_string())
            .env("SSL_CERT_FILE", directory.join("fixture.pem"))
            .env("NO_PROXY", "*")
            .stdout(Stdio::null())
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
    child: Child,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Daemon {
    /// `xmsg serve` whose node name is the one its federation certificate derives.
    fn start(dir: &Path, cert: &Path, key: &Path) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let run = dir.join("run");
        let sessions = dir.join("sessions");
        for d in [dir, run.as_path(), sessions.as_path()] {
            fs::create_dir_all(d).unwrap();
            fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let http_sock = run.join("http.sock");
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
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        for _ in 0..1200 {
            if std::os::unix::net::UnixStream::connect(&http_sock).is_ok() {
                return Self {
                    sessions,
                    http_sock,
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
        let server = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        fs::write(directory.join("node.pem"), server.cert.pem()).unwrap();
        fs::write(
            directory.join("node.key"),
            server.signing_key.serialize_pem(),
        )
        .unwrap();
        let client = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        fs::write(directory.join("client.pem"), client.cert.pem()).unwrap();
        fs::write(
            directory.join("client.key"),
            client.signing_key.serialize_pem(),
        )
        .unwrap();
        let pin = xmsg::fed::spki_sha256_from_der(server.cert.der()).unwrap();
        let node = xmsg::node::node_name_from_pin(&pin).unwrap();
        let node = node.as_str();
        let client_pin = xmsg::fed::spki_sha256_from_der(client.cert.der()).unwrap();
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
    _directory: tempfile::TempDir,
    _provider: Provider,
    _collector: Collector,
    address: SocketAddr,
    config: PathBuf,
    state: PathBuf,
    handle: String,
    viewer: String,
    daemon: Daemon,
    export: Export,
    counted: Counted,
    client: reqwest::Client,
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
        let directory = tempfile::tempdir().unwrap();
        let provider = Provider::start(directory.path()).await;
        let export = Export::start(directory.path()).await;
        let node = export.node.clone();
        let daemon = Daemon::start(
            &directory.path().join("daemon"),
            &directory.path().join("node.pem"),
            &directory.path().join("node.key"),
        );
        let counted = counted(directory.path(), daemon.http_sock.clone());
        let config = directory.path().join("collector.json");
        fs::write(
            &config,
            json!({
                "client_cert":"client.pem","client_key":"client.key","observe_poll_ms":1000,
                "sources":[{"node":node,"address":export.address.to_string(),"pin":export.pin,"labels":true}],
                "mission_control":{
                    "public_origin":"https://collector.fixture.invalid",
                    "issuer":provider.issuer,"client_id":"fixture-web","native_client_id":"fixture-native",
                    "redirect_uri":"https://collector.fixture.invalid/login/callback",
                    "allowlist":["owner@fixture.invalid"],
                    "send":{"http_socket":counted.path}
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
        let viewer = seed_viewer(&state);
        let (collector, address) = start_collector(directory.path(), &config, &state).await;
        export.polled(2).await;
        Self {
            client: reqwest::Client::builder()
                .no_proxy()
                .timeout(DEADLINE)
                .build()
                .unwrap(),
            _directory: directory,
            _provider: provider,
            _collector: collector,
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
    send.admin(&["revoke", &record]);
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
        (
            "Codex thread (excluded in this slice)",
            send.target(Y, INCARNATION),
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
