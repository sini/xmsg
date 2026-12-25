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
    discovery_attempts: Arc<AtomicUsize>,
    hold_discovery: Arc<AtomicBool>,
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
        Self::start_with_discovery_hold(directory, false).await
    }

    async fn start_with_discovery_hold(directory: &Path, hold_start: bool) -> Self {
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
        let discovery_attempts = Arc::new(AtomicUsize::new(0));
        let attempts = discovery_attempts.clone();
        let hold_discovery = Arc::new(AtomicBool::new(hold_start));
        let held = hold_discovery.clone();
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    result = listener.accept() => {
                        let (stream, _) = result.unwrap();
                        let tls = tls.clone();
                        let metadata = metadata.clone();
                        let attempts = attempts.clone();
                        let held = held.clone();
                        connections.spawn(async move {
                            let Ok(stream) = tls.accept(stream).await else { return };
                            let service = service_fn(|request: Request<Incoming>| {
                                let body = match request.uri().path() {
                                    "/.well-known/openid-configuration" => {
                                        let waiting = held.load(Ordering::SeqCst);
                                        attempts.fetch_add(1, Ordering::SeqCst);
                                        if waiting {
                                            return std::future::ready(Ok::<_, Infallible>(
                                                Response::builder().status(StatusCode::SERVICE_UNAVAILABLE)
                                                    .body(Full::new(Bytes::new())).unwrap(),
                                            ));
                                        }
                                        Some(metadata.clone())
                                    },
                                    "/jwks" => Some(json!({"keys":[]})),
                                    _ => None,
                                };
                                std::future::ready({
                                    let (status, bytes) = body.map_or_else(
                                        || (StatusCode::NOT_FOUND, Bytes::new()),
                                        |body| (StatusCode::OK, Bytes::from(body.to_string())),
                                    );
                                    Ok::<_, Infallible>(Response::builder()
                                        .status(status)
                                        .header(header::CONTENT_TYPE, "application/json")
                                        .body(Full::new(bytes))
                                        .unwrap())
                                })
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
            discovery_attempts,
            hold_discovery,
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

fn readiness_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(500))
        .build()
        .unwrap()
}

async fn collector_ready(client: &reqwest::Client, address: SocketAddr) -> bool {
    client
        .get(format!("http://{address}/readyz"))
        .send()
        .await
        .is_ok_and(|response| response.status() == StatusCode::OK)
}

async fn start_collector(directory: &Path, config: &Path, state: &Path) -> (Collector, SocketAddr) {
    start_on(directory, config, state, None).await
}
async fn start_on(
    directory: &Path,
    config: &Path,
    state: &Path,
    read_port: Option<u16>,
) -> (Collector, SocketAddr) {
    let stderr = directory.join("collector.stderr");
    // A private runtime directory, as the chart's `/run`: never the host's, where a daemon may run.
    let runtime = directory.join("xdg-runtime");
    fs::create_dir_all(&runtime).unwrap();
    let mut command = spawn::command(BIN);
    command.arg("observe-collector");
    if let Some(port) = read_port {
        command
            .arg("--read-grpc-listen")
            .arg(format!("127.0.0.1:{port}"));
    }
    #[cfg(all(target_os = "linux", feature = "test-hooks", feature = "mdns"))]
    if directory.join("collector-hooks").is_dir() {
        command
            .env("XMSG_TEST_HOLD_DIR", directory.join("collector-hooks"))
            .env("RUST_LOG", "info,xmsg::observe_collector=debug");
    }
    let mut collector = Collector(
        command
            .env("XDG_RUNTIME_DIR", &runtime)
            .arg("--config")
            .arg(config)
            .arg("--state-dir")
            .arg(state)
            .arg("--listen")
            .arg("127.0.0.1:0")
            .env("SSL_CERT_FILE", directory.join("fixture.pem"))
            .env("NO_PROXY", "*")
            .stdout(fs::File::create(directory.join("collector.stdout")).unwrap())
            .stderr(fs::File::create(&stderr).unwrap())
            .spawn()
            .unwrap(),
    );
    let client = readiness_client();
    let address = timeout(DEADLINE, async {
        loop {
            if let Some(status) = collector.0.try_wait().unwrap() {
                panic!(
                    "shipped collector exited with {status}: {}",
                    fs::read_to_string(&stderr).unwrap()
                );
            }
            let log = fs::read_to_string(&stderr).unwrap();
            if let Some(address) = log.lines().find_map(|line| line.parse().ok()) {
                if collector_ready(&client, address).await {
                    break address;
                }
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
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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
    fed_address: Option<SocketAddr>,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Daemon {
    /// `xmsg serve` whose node name is the one its federation certificate derives; with `fed`, also
    /// a federation hub on a kernel-assigned loopback port admitting its peers file.
    fn start_with(dir: &Path, cert: &Path, key: &Path, fed: Option<&Path>) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let run = dir.join("run");
        let sessions = dir.join("sessions");
        for d in [dir, run.as_path(), sessions.as_path()] {
            fs::create_dir_all(d).unwrap();
            fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let http_sock = run.join("http.sock");
        let stdout = dir.join("daemon.stdout");
        let stderr = dir.join("daemon.stderr");
        let fed_args: Vec<std::ffi::OsString> = fed.map_or_else(Vec::new, |peers| {
            vec![
                "--fed-listen".into(),
                "127.0.0.1:0".into(),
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
            .args(fed_args)
            .env("RUST_LOG", "info")
            .env("NO_COLOR", "1")
            .stdout(fs::File::create(&stdout).unwrap())
            .stderr(fs::File::create(&stderr).unwrap())
            .spawn()
            .unwrap();
        for _ in 0..1200 {
            if std::os::unix::net::UnixStream::connect(&http_sock).is_ok() {
                return Self {
                    sessions,
                    http_sock,
                    db: dir.join("xmsg.db"),
                    child,
                    fed_address: fed.map(|_| {
                        fs::read_to_string(&stdout)
                            .unwrap()
                            .lines()
                            .find_map(|line| {
                                line.split_once("bound federation mTLS listener")?
                                    .1
                                    .split_whitespace()
                                    .find_map(|field| field.strip_prefix("listen=")?.parse().ok())
                            })
                            .expect("daemon must report the bound federation address")
                    }),
                };
            }
            if let Ok(Some(status)) = child.try_wait() {
                panic!(
                    "xmsg serve exited early: {status}: {}",
                    fs::read_to_string(&stderr).unwrap()
                );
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
    snapshot: Arc<Mutex<ExportSnapshot>>,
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
        label_source: None,
        label_revision: None,
        label_shadowed: None,
        label_witness: None,
        transcript_page: None,
        id: format!("{id}@{node}"),
        node: node.into(),
        kind: EndpointKind::Instance,
        harness,
        state: RegistrationState::Registered,
        source_at: Some(xmsg::storage::now_epoch_secs()),
        label: Some(format!("{id} label")),
        custom_title: None,
        summary_title: None,
        model: None,
        effort: None,
        terminal: None,
        started_at: None,
        last_active_at: None,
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
        Self::named(directory, client, None).await
    }
    async fn named(directory: &Path, client: Option<&Path>, alias: Option<&str>) -> Self {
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
        let node = alias.unwrap_or(node.as_str());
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
            no_listener_alerts: vec![],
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
            snapshot,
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
            pushed_id: None,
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
    browser_handle: String,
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
    InProcess {
        starter: xmsg::observe_collector::LeafStarter,
        hold_discovery: bool,
    },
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

// Only the independent peer fixture's federation and MAIL listeners still need a port hint.
#[cfg(all(feature = "mc-contracts", target_os = "linux"))]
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

fn seed_browser_owner(state: &Path, issuer: &str, name: &str) -> String {
    let db = rusqlite::Connection::open(state.join("authority.sqlite")).unwrap();
    let at = xmsg::storage::now_epoch_secs();
    let handle = URL_SAFE_NO_PAD.encode([77; 32]);
    let digest: [u8; 32] = Sha256::digest(handle.as_bytes()).into();
    db.execute(
        "INSERT OR REPLACE INTO verified_send_names(issuer, subject, name) VALUES (?1, ?2, ?3)",
        rusqlite::params![issuer, "fixture-subject", name],
    )
    .unwrap();
    let record = json!({
        "record_id":"fixture-browser-owner","class":"browser","session_id":"fixture-browser-session",
        "principal":"fixture-owner","on_behalf_of":null,"parent_record":null,
        "grants":{"kind":"owner"},"policy_generation":0,"created_at":at,"last_used_at":at,
        "idle_expires_at":at+600,"absolute_expires_at":at+600,"revoked":false
    });
    db.execute(
        "INSERT INTO records(id,digest,record) VALUES (?, ?, ?)",
        (
            "fixture-browser-owner",
            digest.as_slice(),
            record.to_string(),
        ),
    )
    .unwrap();
    handle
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
        let hold_discovery = matches!(
            &wire,
            Wire::InProcess {
                hold_discovery: true,
                ..
            }
        );
        let provider = Provider::start_with_discovery_hold(directory.path(), hold_discovery).await;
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
            (!matches!(wire, Wire::Socket)).then_some(hub_peers.as_path()),
        );
        let counted = counted(directory.path(), daemon.http_sock.clone());
        let hub_address = match &wire {
            Wire::LeafHub(address, _) => *address,
            _ => daemon
                .fed_address
                .unwrap_or_else(|| "127.0.0.1:9".parse().unwrap()),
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
        let browser_handle = seed_browser_owner(&state, &provider.issuer, "sini");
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
            Wire::InProcess { starter, .. } => {
                start_collector_in_process(directory.path(), &config, &state, starter, &provider)
                    .await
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
            browser_handle,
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn onboarding_mc_send_records_declared_and_service_seams() {
    let send = Send::start().await;
    {
        let mut snap = send.export.snapshot.lock().unwrap();
        snap.endpoints.push(descriptor(
            &send.export.node,
            "5a1e0c2d-0000-4000-8000-0000000000c1",
            Harness::Declared("onboarding-probe".into()),
        ));
        let mut svc = descriptor(&send.export.node, "onboarding-svc", Harness::Unknown);
        svc.kind = EndpointKind::Service;
        snap.endpoints.push(svc);
    }
    send.export.polled(2).await;
    for (idx, target) in ["5a1e0c2d-0000-4000-8000-0000000000c1", "onboarding-svc"]
        .into_iter()
        .enumerate()
    {
        let (status, refused) = send
            .prepare(
                &send.handle,
                &format!("9900000000000000000000000000000{idx}"),
                &send.target(target, INCARNATION),
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{target}: {refused}");
        assert_eq!(
            refused["code"], "not_found_or_denied",
            "{target}: {refused}"
        );
        assert!(refused.get("intent").is_none(), "{target}");
    }
    assert_eq!(send.counted.count.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mc_send_accepts_codex_and_agy_with_delivery_path_and_refuses_without() {
    let send = Send::start().await;
    const AGY: &str = "5a1e0c2d-0000-4000-8000-0000000000a1";
    const CODEX_NO_PATH: &str = "5a1e0c2d-0000-4000-8000-0000000000c2";
    const AGY_NO_PATH: &str = "5a1e0c2d-0000-4000-8000-0000000000a2";
    {
        let mut snap = send.export.snapshot.lock().unwrap();
        snap.endpoints
            .push(descriptor(&send.export.node, AGY, Harness::Agy));
        let mut codex_no_path = descriptor(&send.export.node, CODEX_NO_PATH, Harness::Codex);
        codex_no_path.activity = None;
        snap.endpoints.push(codex_no_path);
        let mut agy_no_path = descriptor(&send.export.node, AGY_NO_PATH, Harness::Agy);
        agy_no_path.activity = None;
        snap.endpoints.push(agy_no_path);
    }
    send.export.polled(2).await;

    for (idx, target) in [Y, AGY].into_iter().enumerate() {
        let (status, prepared) = send
            .prepare(
                &send.handle,
                &format!("aa00000000000000000000000000000{idx}"),
                &send.target(target, INCARNATION),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{target}: {prepared}");
        assert!(prepared.get("intent").is_some(), "{target}: {prepared}");
    }

    for (idx, target) in [CODEX_NO_PATH, AGY_NO_PATH].into_iter().enumerate() {
        let (status, refused) = send
            .prepare(
                &send.handle,
                &format!("bb00000000000000000000000000000{idx}"),
                &send.target(target, INCARNATION),
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{target}: {refused}");
        assert_eq!(
            refused["code"], "not_found_or_denied",
            "{target}: {refused}"
        );
        assert!(refused.get("intent").is_none(), "{target}");
    }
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

async fn run_isolated_oidc_fixture(name: &str) -> bool {
    const CHILD_TEST: &str = "XMSG_TEST_ISOLATED_COLLECTOR";
    if std::env::var(CHILD_TEST).as_deref() == Ok(name) {
        return false;
    }
    let mut child = tokio::process::Command::from(spawn::command(std::env::current_exe().unwrap()));
    let output = child
        .args(["--exact", name, "--nocapture"])
        .env(CHILD_TEST, name)
        .env("NO_PROXY", "*")
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "isolated OIDC fixture {name} failed: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    true
}

/// `observe_collector::run_with` in this process, its leaf started by `starter`. The collector
/// reads its OIDC trust from `SSL_CERT_FILE`; this is the binary's one in-process collector.
async fn start_collector_in_process(
    directory: &Path,
    config: &Path,
    state: &Path,
    starter: xmsg::observe_collector::LeafStarter,
    provider: &Provider,
) -> (Running, SocketAddr) {
    std::env::set_var("SSL_CERT_FILE", directory.join("fixture.pem"));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let args = xmsg::observe_collector::Args {
        #[cfg(feature = "read-grpc")]
        read_grpc_listen: None,
        config: Some(config.to_owned()),
        state_dir: Some(state.to_owned()),
        action: None,
        listen: address,
    };
    let task = tokio::spawn(async move {
        if let Err(error) =
            xmsg::observe_collector::run_with_listener(args, Some(starter), Some(listener)).await
        {
            panic!("in-process collector stopped: {error}");
        }
    });
    let client = readiness_client();
    timeout(DEADLINE, async {
        if provider.hold_discovery.load(Ordering::SeqCst) {
            while provider.discovery_attempts.load(Ordering::SeqCst) == 0 {
                assert!(!task.is_finished(), "collector exited before discovery");
                sleep(Duration::from_millis(10)).await;
            }
            for (path, expected) in [
                ("/healthz", StatusCode::OK),
                ("/readyz", StatusCode::SERVICE_UNAVAILABLE),
                ("/", StatusCode::SERVICE_UNAVAILABLE),
            ] {
                let response = client
                    .get(format!("http://{address}{path}"))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(response.status(), expected, "startup {path}");
            }
            provider.hold_discovery.store(false, Ordering::SeqCst);
        }
        while !collector_ready(&client, address).await {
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
        pushed_id: None,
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
    if run_isolated_oidc_fixture("l4b_leaf_starting_or_exited_refuses_executor_unreachable").await {
        return;
    }
    let (release, released) = tokio::sync::oneshot::channel();
    let (exit, exited) = tokio::sync::oneshot::channel();
    let calls = Arc::new(AtomicUsize::new(0));
    let send = Send::start_with(Wire::InProcess {
        starter: fake_leaf(released, exited, calls.clone()),
        hold_discovery: false,
    })
    .await;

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
    if run_isolated_oidc_fixture("embedded_leaf_recovers_without_redriving_an_unknown_send").await {
        return;
    }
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
    let send = Send::start_with(Wire::InProcess {
        starter,
        hold_discovery: true,
    })
    .await;
    assert!(send._provider.discovery_attempts.load(Ordering::SeqCst) >= 2);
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
                    .arg("127.0.0.1:0")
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
        Some(peers.as_path()),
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn xmsg_773x_http_socket_attributes_browser_owner_and_audit_display() {
    let send = Send::start().await;
    let node = send.export.node.clone();
    let browser_cookie = format!("__Host-mc_session={}", send.browser_handle);

    // Live Claude target
    let recipient = Sleeper::new();
    let claude_inbox = inbox();
    send.daemon
        .claude("target", recipient.0.id(), X, &claude_inbox.sock);
    send.daemon.wait_recipient(&format!("{X}@{node}")).await;

    let expected_actor = "sini via Mission Control (MC-attested)";

    let (mut browser_ws, browser_hello) =
        ws_hello(send.address, (header::COOKIE, browser_cookie), true).await;
    assert!(
        browser_hello["capabilities"]
            .as_array()
            .unwrap()
            .contains(&json!("send")),
        "browser owner must be offered send: {browser_hello}"
    );
    let mut next_id = 1_u32;
    let mut browser_send = async |request_id: &str, target: Value, text: &str| -> Value {
        let prep_id = next_id;
        next_id += 1;
        let commit_id = next_id;
        next_id += 1;
        let mut prep = Send::prepare_body(request_id, &target, text);
        prep["id"] = json!(prep_id);
        browser_ws
            .send(Message::Text(prep.to_string().into()))
            .await
            .unwrap();
        let prepared = loop {
            let msg = body(&mut browser_ws).await;
            if msg["type"] == "prepared" && msg["request_id"] == request_id {
                break msg;
            }
            if msg["type"] == "error" {
                panic!("browser prepare error: {msg}");
            }
        };
        let commit = json!({
            "v": 1,
            "type": "commit",
            "id": commit_id,
            "request_id": request_id,
            "intent": prepared["intent"],
            "digest": prepared["digest"],
        });
        browser_ws
            .send(Message::Text(commit.to_string().into()))
            .await
            .unwrap();
        loop {
            let msg = body(&mut browser_ws).await;
            if msg["type"] == "receipt"
                && msg["request_id"] == request_id
                && msg["outcome"] != "effect_unknown"
            {
                break msg;
            }
            if msg["type"] == "error" {
                panic!("browser commit error: {msg}");
            }
        }
    };

    // Send as browser owner over HttpSocket
    let claude_receipt = browser_send(
        REQUEST_ID,
        send.target(X, INCARNATION),
        "Hello Claude from MC",
    )
    .await;
    assert_eq!(claude_receipt["outcome"], "admitted", "{claude_receipt}");
    {
        let db = rusqlite::Connection::open(send.state.join("authority.sqlite")).unwrap();
        let display_raw: String = db
            .query_row(
                "SELECT send_display FROM audit WHERE action = 'command_settle' AND request_id = ?1",
                rusqlite::params![REQUEST_ID],
                |row| row.get(0),
            )
            .unwrap();
        let display: Value = serde_json::from_str(&display_raw).unwrap();
        assert_eq!(
            display["actor"]["name"], "sini",
            "stored command attribution must name verified browser principal: {display}"
        );
    }
    let claude_msg_id = claude_receipt["message"]["id"].as_str().unwrap();
    let (status, claude_msg) = send
        .daemon
        .http("GET", &format!("/v1/messages/{claude_msg_id}"), None)
        .await;
    assert_eq!(status, 200, "{claude_msg}");
    assert_eq!(
        claude_msg["fromName"], expected_actor,
        "Claude message record must carry MC-attested owner label: {claude_msg}"
    );
    let claude_wire = claude_inbox.lines.lock().unwrap().concat();
    assert!(
        claude_wire.contains(expected_actor),
        "Claude receiver inbox must show '{expected_actor}': {claude_wire}"
    );
}

#[cfg(feature = "read-grpc")]
#[path = "support/collector_read.rs"]
mod collector_read;

#[cfg(all(feature = "mc-contracts", target_os = "linux"))]
#[path = "support/claude_hook_daemon.rs"]
mod claude_hook_daemon;
