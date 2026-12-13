//! XF3 gate:
//! - Part 1: Federated `list` wire compatibility with pre-XL1 (`9096199`) peers (direct
//!   `/fed/v2/sessions` and dial-out `FedInboxItem::List`), plus new-to-new receiving
//!   `harness`, `registered_at`, `last_seen`.
//! - Part 2: `harness` on every recipient kind (`claude`, `agy`, `pi`, `opencode`, `hermes`,
//!   `svc`), including inactive (`parked`, `closed`), and omitted when a pre-XL1 peer answers
//!   without it.
//! - Part 3: Antigravity label registration (`--label`, `XMSG_AGY_LABEL`, default `"agy"`),
//!   step-3 label resolution (`to: "agy"`, `to: "agy@<node>"`, custom label, ambiguity on 2
//!   live `agy` sessions sharing `"agy"`), and sender header `<label> · <id>@<node>`.

mod agy_env;
mod short_sock;
#[path = "support/spawn.rs"]
mod spawn;
mod write_exe;
use agy_env::ScrubAgyEnv;

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tempfile::{tempdir, TempDir};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

use xmsg::agy::{dev_major, dev_minor};
use xmsg::fed::spki_sha256_from_der;

const BIN: &str = env!("CARGO_BIN_EXE_xmsg");

fn assert_cmd_ok(context: &str, out: &std::process::Output) {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{context} failed (status={:?})\nSTDOUT:\n{}\nSTDERR:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

struct Sleeper(Child);

impl Sleeper {
    fn new() -> Sleeper {
        Sleeper(
            Command::new("sleep")
                .arg("600")
                .stdout(Stdio::null())
                .spawn()
                .expect("spawn sleep"),
        )
    }
    fn pid(&self) -> u32 {
        self.0.id()
    }
    fn end(mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Drop for Sleeper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Inbox {
    _dir: TempDir,
    sock: PathBuf,
    received: Arc<Mutex<Vec<String>>>,
}

/// Opens an agy presence lock read-write, as agy does: on macOS the holder check reads the lock
/// flag only on a writable open file.
fn presence_lock_rw(path: &Path) -> fs::File {
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap()
}

fn inbox() -> Inbox {
    let dir = tempdir().unwrap();
    let sock = short_sock::sock_path(dir.path(), "in");
    let listener = UnixListener::bind(&sock).unwrap();
    let received = Arc::new(Mutex::new(Vec::new()));
    let rx = received.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = String::new();
            if stream.read_to_string(&mut buf).await.is_ok() && !buf.is_empty() {
                rx.lock().unwrap().push(buf);
            }
        }
    });
    Inbox {
        _dir: dir,
        sock,
        received,
    }
}

fn write_claude_session(sessions_dir: &Path, pid: u32, session_id: &str, name: &str, sock: &Path) {
    let proc_start =
        xmsg::process::starttime(Path::new(xmsg::process::LIVE_PROC_ROOT), pid).unwrap();
    let entry = json!({
        "pid": pid,
        "sessionId": session_id,
        "name": name,
        "cwd": "/workspace",
        "status": "idle",
        "kind": "interactive",
        "startedAt": 1000,
        "updatedAt": 2000,
        "procStart": proc_start,
        "messagingSocketPath": sock.display().to_string(),
    });
    fs::write(
        sessions_dir.join(format!("{pid}-{session_id}.json")),
        entry.to_string(),
    )
    .unwrap();
}

fn remove_claude_session(sessions_dir: &Path, pid: u32, session_id: &str) {
    let _ = fs::remove_file(sessions_dir.join(format!("{pid}-{session_id}.json")));
}

struct ChildGuard(Option<tokio::process::Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.start_kill();
        }
    }
}

struct Ca {
    params: rcgen::CertificateParams,
    key: rcgen::KeyPair,
    pem: String,
}

#[derive(Clone)]
struct Creds {
    cert: String,
    key: String,
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
    pin: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct PreXl1FedListEntry {
    pub id: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub status: String,
    pub user: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum PreXl1FedListAnswer {
    Ok { entries: Vec<PreXl1FedListEntry> },
    Denied,
}

async fn fed_raw_request(
    creds: &Creds,
    peer_pin: &str,
    peer_port: u16,
    peer_host: &str,
    method: &str,
    uri: &str,
    body: Option<Vec<u8>>,
) -> (u16, Vec<u8>) {
    let connector =
        xmsg::fed::make_tls_connector(&creds.cert_der, &creds.key_der, peer_pin).unwrap();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", peer_port))
        .await
        .unwrap();
    let server_name = rustls::pki_types::ServerName::try_from(peer_host.to_string()).unwrap();
    let tls = connector.connect(server_name, tcp).await.unwrap();
    let io = hyper_util::rt::TokioIo::new(tls);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req_body = http_body_util::Full::new(bytes::Bytes::from(body.unwrap_or_default()));
    let req = hyper::Request::builder()
        .method(method)
        .uri(uri)
        .header("host", peer_host)
        .header("content-type", "application/json")
        .body(req_body)
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    use http_body_util::BodyExt;
    let bytes = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, bytes)
}

impl Ca {
    fn new() -> Self {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "xf3 test CA");
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let pem = params.self_signed(&key).unwrap().pem();
        Self { params, key, pem }
    }

    fn issue(&self, uri: &str) -> Creds {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut params = rcgen::CertificateParams::default();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "leaf");
        params.subject_alt_names = vec![rcgen::SanType::URI(uri.to_string().try_into().unwrap())];
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
        ];
        let issuer = rcgen::Issuer::from_params(&self.params, &self.key);
        let cert = params.signed_by(&key, &issuer).unwrap();
        let cert_der = cert.der().to_vec();
        let key_der = key.serialize_der();
        let pin = spki_sha256_from_der(&cert_der).unwrap();
        Creds {
            cert: cert.pem(),
            key: key.serialize_pem(),
            cert_der,
            key_der,
            pin,
        }
    }
}

struct Node {
    #[allow(dead_code)]
    tmp: TempDir,
    http_port: u16,
    #[allow(dead_code)]
    fed_port: u16,
    agent_sock: PathBuf,
    register_sock: PathBuf,
    #[allow(dead_code)]
    http_sock: PathBuf,
    sessions_dir: PathBuf,
    presence_dir: PathBuf,
    proc_locks: PathBuf,
    #[allow(dead_code)]
    db_path: PathBuf,
    _child: ChildGuard,
}

fn discover_child_listen_port(pid: u32) -> Option<u16> {
    let fd_dir = format!("/proc/{pid}/fd");
    if let Ok(entries) = fs::read_dir(&fd_dir) {
        let mut inodes = std::collections::HashSet::new();
        for entry in entries.flatten() {
            if let Ok(target) = fs::read_link(entry.path()) {
                let s = target.to_string_lossy();
                if let Some(ino) = s.strip_prefix("socket:[").and_then(|r| r.strip_suffix(']')) {
                    inodes.insert(ino.to_string());
                }
            }
        }
        if !inodes.is_empty() {
            if let Ok(tcp) = fs::read_to_string(format!("/proc/{pid}/net/tcp")) {
                for line in tcp.lines().skip(1) {
                    let cols: Vec<&str> = line.split_whitespace().collect();
                    if cols.len() >= 10 && cols[3] == "0A" && inodes.contains(cols[9]) {
                        if let Some((_, hex_port)) = cols[1].split_once(':') {
                            if let Ok(port) = u16::from_str_radix(hex_port, 16) {
                                if port != 0 {
                                    return Some(port);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    for bin in ["/usr/sbin/lsof", "lsof"] {
        if let Ok(out) = spawn::command(bin)
            .args([
                "-Pan",
                "-p",
                &pid.to_string(),
                "-iTCP",
                "-sTCP:LISTEN",
                "-Fn",
            ])
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    if let Some(addr) = line.strip_prefix('n') {
                        if let Some((_, port_str)) = addr.rsplit_once(':') {
                            if let Ok(port) = port_str.parse::<u16>() {
                                if port != 0 {
                                    return Some(port);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

async fn start_node_with_bin(
    bin_path: &str,
    ca_pem: &str,
    creds: &Creds,
    peers: Value,
    extra_args: &[String],
    listen_fed: bool,
) -> (Node, u16) {
    start_node_with_bin_and_hold(bin_path, ca_pem, creds, peers, extra_args, listen_fed, None).await
}

async fn start_node_with_bin_and_hold(
    bin_path: &str,
    ca_pem: &str,
    creds: &Creds,
    peers: Value,
    extra_args: &[String],
    listen_fed: bool,
    hold_dir: Option<&Path>,
) -> (Node, u16) {
    let tmp = tempdir().unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(tmp.path().join("ca.pem"), ca_pem).unwrap();

    let run_dir = tmp.path().join("run");
    let sessions_dir = tmp.path().join("sessions");
    let presence_dir = run_dir.join(".gemini/antigravity-cli/presence");
    for d in [&run_dir, &sessions_dir, &presence_dir] {
        fs::create_dir_all(d).unwrap();
        fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let proc_locks = tmp.path().join("proc_locks");
    fs::write(&proc_locks, "").unwrap();

    let agent_sock = run_dir.join("agent.sock");
    let register_sock = run_dir.join("register.sock");
    let http_sock = run_dir.join("http.sock");
    let db_path = tmp.path().join("node.db");
    let cert = tmp.path().join("cert.pem");
    let key = tmp.path().join("key.pem");
    let peers_file = tmp.path().join("peers.json");
    fs::write(&cert, &creds.cert).unwrap();
    fs::write(&key, &creds.key).unwrap();
    fs::write(&peers_file, peers.to_string()).unwrap();

    let mut args: Vec<String> = vec![
        "serve".into(),
        "--db-path".into(),
        db_path.display().to_string(),
        "--sessions-dir".into(),
        sessions_dir.display().to_string(),
        "--register-sock".into(),
        register_sock.display().to_string(),
        "--agent-sock".into(),
        agent_sock.display().to_string(),
        "--http-sock".into(),
        http_sock.display().to_string(),
        "--fed-cert".into(),
        cert.display().to_string(),
        "--fed-key".into(),
        key.display().to_string(),
        "--peers-file".into(),
        peers_file.display().to_string(),
    ];
    if bin_path == BIN {
        args.push("--listen".into());
        args.push("127.0.0.1:0".into());
    }
    if listen_fed {
        args.push("--fed-listen".into());
        args.push("127.0.0.1:0".into());
    }
    args.extend_from_slice(extra_args);

    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let fake_agy = bin_dir.join("agy");
    write_exe::write_exe(&fake_agy, "#!/bin/sh\necho 'delivered'\nexit 0\n");
    let path_env = match std::env::var("PATH") {
        Ok(p) => format!("{}:{p}", bin_dir.display()),
        Err(_) => bin_dir.display().to_string(),
    };

    let mut cmd = spawn::tokio_command(bin_path);
    cmd.env("XDG_RUNTIME_DIR", &run_dir)
        .env("HOME", &run_dir)
        .env("XMSG_AGY_PRESENCE_DIR", &presence_dir)
        .env(
            "XMSG_AGY_BRAIN_DIR",
            run_dir.join(".gemini/antigravity-cli/brain"),
        )
        .env("CODEX_HOME", run_dir.join(".codex"))
        .env("PATH", &path_env)
        .env("RUST_LOG", "info")
        .scrub_agy_env()
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = hold_dir {
        cmd.env("XMSG_TEST_HOLD_DIR", dir);
    }
    let mut child = cmd.spawn().expect("spawn xmsg serve");

    let stdout = short_sock::StdoutCapture::from_tokio(child.stdout.take().unwrap());
    let mut fed_port = if listen_fed {
        stdout.wait_for_port("bound federation mTLS listener", Duration::from_secs(15))
    } else {
        0
    };
    if listen_fed && fed_port == 0 {
        let pid = child.id().expect("child pid");
        for _ in 0..100 {
            if let Some(p) = discover_child_listen_port(pid) {
                fed_port = p;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_ne!(
            fed_port, 0,
            "failed to discover bound federation port for historical binary {bin_path} (pid={pid})"
        );
    }

    for _ in 0..600 {
        if let Ok(Some(_)) = child.try_wait() {
            let mut err = String::new();
            if let Some(mut e) = child.stderr.take() {
                let _ = e.read_to_string(&mut err).await;
            }
            panic!("node exited at start: {err}");
        }
        let fed_up = !listen_fed
            || tokio::net::TcpStream::connect(("127.0.0.1", fed_port))
                .await
                .is_ok();
        let up = std::os::unix::net::UnixStream::connect(&agent_sock).is_ok()
            && std::os::unix::net::UnixStream::connect(&register_sock).is_ok()
            && std::os::unix::net::UnixStream::connect(&http_sock).is_ok()
            && fed_up;
        if up {
            let http_port = stdout
                .try_wait_for_port("bound tcp http server", Duration::from_millis(200))
                .unwrap_or(0);
            return (
                Node {
                    tmp,
                    http_port,
                    fed_port,
                    agent_sock,
                    register_sock,
                    http_sock,
                    sessions_dir,
                    presence_dir,
                    proc_locks,
                    db_path,
                    _child: ChildGuard(Some(child)),
                },
                fed_port,
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = child.start_kill();
    panic!("xmsg serve did not start within 30s");
}

impl Node {
    async fn http_get(&self, path: &str) -> (u16, Value) {
        if self.http_port != 0 {
            let url = format!("http://127.0.0.1:{}{path}", self.http_port);
            let resp = reqwest::get(url).await.unwrap();
            let status = resp.status().as_u16();
            let body = resp.json().await.unwrap_or(Value::Null);
            return (status, body);
        }
        let sock = self.http_sock.clone();
        let path_owned = path.to_string();
        let (status, body) = tokio::task::spawn_blocking(move || {
            xmsg::http::http_request_unix_within(
                &sock,
                "GET",
                &path_owned,
                None,
                Duration::from_secs(10),
            )
            .unwrap()
        })
        .await
        .unwrap();
        (
            status.as_u16(),
            serde_json::from_str(&body).unwrap_or(Value::Null),
        )
    }

    async fn http_send(&self, to: &str, text: &str) -> (u16, Value) {
        if self.http_port != 0 {
            let url = format!("http://127.0.0.1:{}/v1/messages", self.http_port);
            let resp = reqwest::Client::new()
                .post(url)
                .json(&json!({ "to": to, "from": "ci", "text": text }))
                .send()
                .await
                .unwrap();
            return (
                resp.status().as_u16(),
                resp.json().await.unwrap_or(Value::Null),
            );
        }
        let sock = self.http_sock.clone();
        let payload =
            serde_json::to_string(&json!({ "to": to, "from": "ci", "text": text })).unwrap();
        let (status, body) = tokio::task::spawn_blocking(move || {
            xmsg::http::http_request_unix_within(
                &sock,
                "POST",
                "/v1/messages",
                Some(&payload),
                Duration::from_secs(10),
            )
            .unwrap()
        })
        .await
        .unwrap();
        (
            status.as_u16(),
            serde_json::from_str(&body).unwrap_or(Value::Null),
        )
    }

    async fn agent_call(&self, frame: Value) -> Value {
        let stream = UnixStream::connect(&self.agent_sock).await.unwrap();
        let (r, mut w) = stream.into_split();
        w.write_all(format!("{frame}\n").as_bytes()).await.unwrap();
        let mut line = String::new();
        BufReader::new(r).read_line(&mut line).await.unwrap();
        serde_json::from_str(&line).unwrap()
    }
}

// =============================================================================
// Oracle 1: Pre-XL1 (`9096199`) wire compatibility on both direct (`/fed/v2/sessions`)
// and dial-out (`FedInboxItem::List`), plus new-to-new receiving `harness`,
// `registered_at`, `last_seen`.
// Also verifies against a real `9096199` binary when `XMSG_PRE_XL1_BIN` is set.
// Mutant 1: Omit the version gate (always emit `registered_at` / `harness` on
// `FedListEntry`) -> RED.
// =============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_oracle_1_pre_xl1_wire_compat_direct_and_dialout() {
    let ca = Ca::new();
    let creds_new_a = ca.issue("spiffe://xf3.test/host/newa/user/sini");
    let creds_new_b = ca.issue("spiffe://xf3.test/host/newb/user/sini");
    let creds_old_dir = ca.issue("spiffe://xf3.test/host/olddir/user/sini");
    let creds_old_leaf = ca.issue("spiffe://xf3.test/host/oldleaf/user/sini");

    // 1. Start `new_a` (HEAD binary) which acts as hub for `old_leaf` (9096199 dial-out)
    //    and direct peer for `old_dir` (9096199 direct) and `new_b` (HEAD direct).
    let ca_file_tmp = tempdir().unwrap();
    let ca_path = ca_file_tmp.path().join("ca.pem");
    fs::write(&ca_path, &ca.pem).unwrap();

    let peers_new_a = json!({
        "sini.oldleaf": {
            "address": "127.0.0.1:1",
            "ca": ca_path.display().to_string(),
            "identities": ["spiffe://xf3.test/host/oldleaf/user/sini"],
            "leaf": true,
            "allow": ["send", "reply", "list", "inbox"]
        },
        "sini.olddir": {
            "address": "127.0.0.1:1",
            "ca": ca_path.display().to_string(),
            "identities": ["spiffe://xf3.test/host/olddir/user/sini"],
            "allow": ["send", "reply", "list"]
        },
        "sini.newb": {
            "address": "127.0.0.1:1",
            "ca": ca_path.display().to_string(),
            "identities": ["spiffe://xf3.test/host/newb/user/sini"],
            "allow": ["send", "reply", "list"]
        }
    });

    let (node_new_a, port_new_a) =
        start_node_with_bin(BIN, &ca.pem, &creds_new_a, peers_new_a, &[], true).await;

    // Register a live Claude session on `new_a`
    let sleeper_a = Sleeper::new();
    let inbox_a = inbox();
    let id_a = "11111111-1111-4111-8111-111111111111";
    write_claude_session(
        &node_new_a.sessions_dir,
        sleeper_a.pid(),
        id_a,
        "agent-on-newa",
        &inbox_a.sock,
    );

    let node_status = |body: &Value, name: &str| -> Option<String> {
        if let Some(arr) = body["nodes"].as_array() {
            arr.iter()
                .find(|n| n["node"] == name)
                .and_then(|n| n["status"].as_str())
                .map(str::to_string)
        } else {
            body["nodes"][name]["status"].as_str().map(str::to_string)
        }
    };

    // 1a. In-process pre-XL1 (`9096199`) direct request (`GET /fed/v2/sessions` without `?v=2`):
    //     Must decode cleanly into `PreXl1FedListEntry` (`#[serde(deny_unknown_fields)]`).
    let (st_raw, bytes_raw) = fed_raw_request(
        &creds_old_dir,
        &creds_new_a.pin,
        port_new_a,
        "sini.newa",
        "GET",
        "/fed/v2/sessions",
        None,
    )
    .await;
    assert_eq!(st_raw, 200);
    let pre_xl1_entries: Vec<PreXl1FedListEntry> = serde_json::from_slice(&bytes_raw).expect(
        "pre-XL1 (9096199) FedListEntry (#[serde(deny_unknown_fields)]) must decode /fed/v2/sessions without ?v=2",
    );
    assert_eq!(pre_xl1_entries.len(), 1);
    assert_eq!(pre_xl1_entries[0].id, id_a);

    // 1b. In-process pre-XL1 (`9096199`) dial-out leaf (`sini.oldleaf`) answering `new_a`:
    let id_leaf = "22222222-2222-4222-8222-222222222222";
    let _ = fed_raw_request(
        &creds_old_leaf,
        &creds_new_a.pin,
        port_new_a,
        "sini.newa",
        "GET",
        "/fed/v2/inbox?wait=0",
        None,
    )
    .await;
    let http_port_a = node_new_a.http_port;
    let list_leaf_task = tokio::spawn(async move {
        let url = format!("http://127.0.0.1:{http_port_a}/v1/recipients?node=sini.oldleaf");
        let resp = reqwest::get(url).await.unwrap();
        let st = resp.status().as_u16();
        let body: Value = resp.json().await.unwrap();
        (st, body)
    });

    let mut answered = false;
    for _ in 0..30 {
        let (st_in, bytes_in) = fed_raw_request(
            &creds_old_leaf,
            &creds_new_a.pin,
            port_new_a,
            "sini.newa",
            "GET",
            "/fed/v2/inbox?wait=1",
            None,
        )
        .await;
        if st_in == 200 && !bytes_in.is_empty() {
            let item: Value = serde_json::from_slice(&bytes_in).unwrap_or(Value::Null);
            if item["kind"] == "list" {
                let q = item["query"].as_str().unwrap();
                let ans = PreXl1FedListAnswer::Ok {
                    entries: vec![PreXl1FedListEntry {
                        id: id_leaf.to_string(),
                        kind: "instance".to_string(),
                        label: Some("agent-on-oldleaf".to_string()),
                        status: "live".to_string(),
                        user: "sini".to_string(),
                    }],
                };
                let (st_ans, _) = fed_raw_request(
                    &creds_old_leaf,
                    &creds_new_a.pin,
                    port_new_a,
                    "sini.newa",
                    "POST",
                    &format!("/fed/v2/list/{q}"),
                    Some(serde_json::to_vec(&ans).unwrap()),
                )
                .await;
                assert_eq!(st_ans, 200);
                answered = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(answered, "sini.oldleaf should have received a list query");
    let (st_leaf, body_leaf) = list_leaf_task.await.unwrap();
    assert_eq!(st_leaf, 200, "{body_leaf}");
    assert_eq!(
        node_status(&body_leaf, "sini.oldleaf").as_deref(),
        Some("ok"),
        "{body_leaf}"
    );
    let leaf_recs = body_leaf["recipients"].as_array().unwrap();
    assert_eq!(leaf_recs.len(), 1, "{body_leaf}");
    assert_eq!(leaf_recs[0]["address"], format!("{id_leaf}@sini.oldleaf"));
    assert!(
        leaf_recs[0].get("harness").is_none(),
        "pre-XL1 peer entry must omit harness when not reported: {}",
        leaf_recs[0]
    );

    // 1c. In-process pre-XL1 (`9096199`) hub (`sini.olddir`) sending a `list` query WITHOUT `v`
    //     (`{"kind":"list","query":"q-pre-xl1"}`) to a dial-out new node (`sini.newb`), plus
    //     new-to-new over federation (`new_b` listing `sini.newa` with `?v=2`):
    let peers_mock_hub_file = ca_file_tmp.path().join("peers_mock_hub.json");
    fs::write(
        &peers_mock_hub_file,
        json!({
            "sini.newb": {
                "address": "127.0.0.1:1",
                "ca": ca_path.display().to_string(),
                "identities": ["spiffe://xf3.test/host/newb/user/sini"],
                "leaf": true,
                "allow": ["send", "reply", "list", "inbox"]
            }
        })
        .to_string(),
    )
    .unwrap();
    let mock_hub_peers = Arc::new(xmsg::fed::load_peers_file(&peers_mock_hub_file).unwrap());
    let mock_hub_cert_chain = vec![rustls::pki_types::CertificateDer::from(
        creds_old_dir.cert_der.clone(),
    )];
    let acceptor =
        xmsg::fed::make_tls_acceptor(&mock_hub_cert_chain, &creds_old_dir.key_der, mock_hub_peers)
            .unwrap();
    let mock_hub_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_mock_hub = mock_hub_listener.local_addr().unwrap().port();
    let (ans_tx, ans_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
    let ans_tx = Arc::new(Mutex::new(Some(ans_tx)));
    let ready_to_query = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sent_query = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let ready_clone = ready_to_query.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = mock_hub_listener.accept().await {
            let acceptor = acceptor.clone();
            let ans_tx = ans_tx.clone();
            let ready_to_query = ready_clone.clone();
            let sent_query = sent_query.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let io = hyper_util::rt::TokioIo::new(tls);
                let service = hyper::service::service_fn(
                    move |req: hyper::Request<hyper::body::Incoming>| {
                        let ans_tx = ans_tx.clone();
                        let ready_to_query = ready_to_query.clone();
                        let sent_query = sent_query.clone();
                        async move {
                            let path = req.uri().path().to_string();
                            if path == "/fed/v2/inbox" {
                                if ready_to_query.load(std::sync::atomic::Ordering::SeqCst)
                                    && !sent_query.swap(true, std::sync::atomic::Ordering::SeqCst)
                                {
                                    let body = serde_json::to_vec(&json!({
                                        "kind": "list",
                                        "query": "q-pre-xl1"
                                    }))
                                    .unwrap();
                                    Ok::<_, std::convert::Infallible>(
                                        hyper::Response::builder()
                                            .status(200)
                                            .header("content-type", "application/json")
                                            .body(http_body_util::Full::new(bytes::Bytes::from(
                                                body,
                                            )))
                                            .unwrap(),
                                    )
                                } else {
                                    Ok(hyper::Response::builder()
                                        .status(204)
                                        .body(http_body_util::Full::new(bytes::Bytes::new()))
                                        .unwrap())
                                }
                            } else if path == "/fed/v2/list/q-pre-xl1" {
                                use http_body_util::BodyExt;
                                let bytes =
                                    req.into_body().collect().await.unwrap().to_bytes().to_vec();
                                if let Some(tx) = ans_tx.lock().unwrap().take() {
                                    let _ = tx.send(bytes);
                                }
                                Ok(hyper::Response::builder()
                                    .status(200)
                                    .header("content-type", "application/json")
                                    .body(http_body_util::Full::new(bytes::Bytes::from_static(
                                        b"{\"status\":\"ok\"}",
                                    )))
                                    .unwrap())
                            } else {
                                Ok(hyper::Response::builder()
                                    .status(404)
                                    .body(http_body_util::Full::new(bytes::Bytes::new()))
                                    .unwrap())
                            }
                        }
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, service)
                    .await;
            });
        }
    });

    let peers_new_b_direct = json!({
        "sini.olddir": {
            "address": format!("127.0.0.1:{port_mock_hub}"),
            "ca": ca_path.display().to_string(),
            "identities": ["spiffe://xf3.test/host/olddir/user/sini"],
            "dial": "outbound",
            "allow": ["send", "reply", "list", "inbox"]
        },
        "sini.newa": {
            "address": format!("127.0.0.1:{port_new_a}"),
            "ca": ca_path.display().to_string(),
            "identities": ["spiffe://xf3.test/host/newa/user/sini"],
            "allow": ["send", "reply", "list"]
        }
    });
    let (node_new_b_direct, _) =
        start_node_with_bin(BIN, &ca.pem, &creds_new_b, peers_new_b_direct, &[], false).await;
    let sleeper_b_inproc = Sleeper::new();
    let inbox_b_inproc = inbox();
    let id_b_inproc = "33333333-3333-4333-8333-333333333333";
    write_claude_session(
        &node_new_b_direct.sessions_dir,
        sleeper_b_inproc.pid(),
        id_b_inproc,
        "agent-on-newb",
        &inbox_b_inproc.sock,
    );
    // More parked history than one answer carries: the leaf cuts its answer, and an older
    // hub, which knows no `truncated`, must still read it.
    {
        let conn = rusqlite::Connection::open(&node_new_b_direct.db_path).unwrap();
        let now = xmsg::storage::now_epoch_secs();
        for i in 0..1200usize {
            let id = format!("{i:08x}-0000-4000-8000-{i:012x}");
            xmsg::storage::mark_live(&conn, &id, "claude", now - 60 - i as i64).unwrap();
        }
    }
    ready_to_query.store(true, std::sync::atomic::Ordering::SeqCst);

    let dialout_ans_bytes = tokio::time::timeout(Duration::from_secs(5), ans_rx)
        .await
        .expect("dial-out node_new_b must answer pre-XL1 list query within 5s")
        .unwrap();
    let dialout_ans: PreXl1FedListAnswer = serde_json::from_slice(&dialout_ans_bytes).expect(
        "pre-XL1 (9096199) FedListAnswer (#[serde(deny_unknown_fields)]) must decode dial-out /fed/v2/list/<q> when v is absent",
    );
    match dialout_ans {
        PreXl1FedListAnswer::Ok { entries } => {
            assert!(
                entries.iter().any(|e| e.id == id_b_inproc),
                "expected {id_b_inproc} in dial-out entries: {entries:?}"
            );
            assert!(
                entries.len() < 1200,
                "the leaf's answer is cut to its read cap: {} entries",
                entries.len()
            );
        }
        PreXl1FedListAnswer::Denied => panic!("unexpected denied answer"),
    }

    let (st_n2n, new_to_new) = node_new_b_direct
        .http_get("/v1/recipients?node=sini.newa")
        .await;
    assert_eq!(st_n2n, 200, "{new_to_new}");
    assert_eq!(
        node_status(&new_to_new, "sini.newa").as_deref(),
        Some("ok"),
        "{new_to_new}"
    );
    let new_to_new_rec = &new_to_new["recipients"][0];
    assert_eq!(new_to_new_rec["address"], format!("{id_a}@sini.newa"));
    assert_eq!(new_to_new_rec["harness"], "claude");
    assert!(
        new_to_new_rec["registered_at"].as_i64().is_some(),
        "new-to-new federated list must carry registered_at: {new_to_new_rec}"
    );
    drop(node_new_b_direct);
    drop(sleeper_b_inproc);

    // 2. Optional live two-binary verification when `XMSG_PRE_XL1_BIN` is set:
    match std::env::var("XMSG_PRE_XL1_BIN") {
        Ok(val) if !val.trim().is_empty() => {
            let old_bin = Path::new(val.trim());
            assert!(
                old_bin.exists(),
                "XMSG_PRE_XL1_BIN points to missing binary: {}",
                old_bin.display()
            );
            let old_bin_str = old_bin.to_str().unwrap();

            let peers_old_dir = json!({
                "sini.newa": {
                    "address": format!("127.0.0.1:{port_new_a}"),
                    "ca": ca_path.display().to_string(),
                    "identities": ["spiffe://xf3.test/host/newa/user/sini"],
                    "allow": ["send", "reply", "list"]
                }
            });
            let (node_old_dir, _port_old_dir) = start_node_with_bin(
                old_bin_str,
                &ca.pem,
                &creds_old_dir,
                peers_old_dir,
                &[],
                true,
            )
            .await;

            let (st, old_dir_list) = node_old_dir.http_get("/v1/recipients?node=sini.newa").await;
            assert_eq!(st, 200, "old_dir list failed: {old_dir_list}");
            assert_eq!(
            node_status(&old_dir_list, "sini.newa").as_deref(),
            Some("ok"),
            "real 9096199 node must decode direct /fed/v2/sessions response from new node without unknown-field error: {old_dir_list}"
        );
            let old_dir_recs = old_dir_list["recipients"].as_array().unwrap();
            assert_eq!(old_dir_recs.len(), 1, "{old_dir_list}");
            assert_eq!(
                old_dir_recs[0]["address"],
                format!("{id_a}@sini.newa"),
                "{old_dir_list}"
            );

            let peers_old_leaf = json!({
                "sini.newa": {
                    "address": format!("127.0.0.1:{port_new_a}"),
                    "ca": ca_path.display().to_string(),
                    "identities": ["spiffe://xf3.test/host/newa/user/sini"],
                    "dial": "outbound",
                    "allow": ["send", "reply", "list", "inbox"]
                }
            });
            let (node_old_leaf, _) = start_node_with_bin(
                old_bin_str,
                &ca.pem,
                &creds_old_leaf,
                peers_old_leaf,
                &[],
                false,
            )
            .await;

            let sleeper_leaf = Sleeper::new();
            let inbox_leaf = inbox();
            write_claude_session(
                &node_old_leaf.sessions_dir,
                sleeper_leaf.pid(),
                id_leaf,
                "agent-on-oldleaf",
                &inbox_leaf.sock,
            );

            let mut new_listed_old_leaf = Value::Null;
            for _ in 0..40 {
                let (st, body) = node_new_a
                    .http_get("/v1/recipients?node=sini.oldleaf")
                    .await;
                if st == 200
                    && node_status(&body, "sini.oldleaf").as_deref() == Some("ok")
                    && body["recipients"].as_array().is_some_and(|a| !a.is_empty())
                {
                    new_listed_old_leaf = body;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            assert_eq!(
                node_status(&new_listed_old_leaf, "sini.oldleaf").as_deref(),
                Some("ok"),
                "new node listing dial-out real 9096199 peer must succeed: {new_listed_old_leaf}"
            );

            let peers_old_hub = json!({
                "sini.newb": {
                    "address": "127.0.0.1:1",
                    "ca": ca_path.display().to_string(),
                    "identities": ["spiffe://xf3.test/host/newb/user/sini"],
                    "leaf": true,
                    "allow": ["send", "reply", "list", "inbox"]
                }
            });
            let (node_old_hub, port_old_hub) = start_node_with_bin(
                old_bin_str,
                &ca.pem,
                &creds_old_dir,
                peers_old_hub,
                &[],
                true,
            )
            .await;

            let peers_new_b_dialout = json!({
                "sini.olddir": {
                    "address": format!("127.0.0.1:{port_old_hub}"),
                    "ca": ca_path.display().to_string(),
                    "identities": ["spiffe://xf3.test/host/olddir/user/sini"],
                    "dial": "outbound",
                    "allow": ["send", "reply", "list", "inbox"]
                }
            });
            let (node_new_b, _) =
                start_node_with_bin(BIN, &ca.pem, &creds_new_b, peers_new_b_dialout, &[], false)
                    .await;

            let sleeper_b = Sleeper::new();
            let inbox_b = inbox();
            let id_b = "33333333-3333-4333-8333-333333333333";
            write_claude_session(
                &node_new_b.sessions_dir,
                sleeper_b.pid(),
                id_b,
                "agent-on-newb",
                &inbox_b.sock,
            );

            let mut old_hub_listed_new_b = Value::Null;
            for _ in 0..40 {
                let (st, body) = node_old_hub.http_get("/v1/recipients?node=sini.newb").await;
                if st == 200
                    && node_status(&body, "sini.newb").as_deref() == Some("ok")
                    && body["recipients"].as_array().is_some_and(|a| !a.is_empty())
                {
                    old_hub_listed_new_b = body;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            assert_eq!(
            node_status(&old_hub_listed_new_b, "sini.newb").as_deref(),
            Some("ok"),
            "real 9096199 hub listing dial-out new node must succeed (new node strips v2 fields when v<2): {old_hub_listed_new_b}"
        );
            assert_eq!(
                old_hub_listed_new_b["recipients"][0]["address"],
                format!("{id_b}@sini.newb"),
                "{old_hub_listed_new_b}"
            );
        }
        _ => {
            eprintln!(
                "XMSG_PRE_XL1_BIN unset; skipping live two-binary pre-XL1 (9096199) subprocess check (in-process #[serde(deny_unknown_fields)] direct + dial-out wire checks ran)"
            );
        }
    }
}

// =============================================================================
// Oracle 2: `harness` is present on every recipient kind (`claude`, `agy`, `pi`,
// `opencode`, `hermes`, `svc`), including inactive (`parked`, `closed`).
// Mutant 2: Drop `harness` from `Recipient` -> RED.
// =============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_oracle_2_harness_on_every_kind_live_and_inactive() {
    let ca = Ca::new();
    let creds_a = ca.issue("spiffe://xf3.test/host/nodea/user/sini");
    let my_exe = std::env::current_exe().unwrap();
    let bin_exe = PathBuf::from(BIN);

    #[allow(unused_mut)]
    let mut extra_args = vec![
        "--agy-exe".to_string(),
        my_exe.display().to_string(),
        "--agy-exe".to_string(),
        bin_exe.display().to_string(),
        "--svc-exe".to_string(),
        format!("my-svc={}", my_exe.display()),
        "--codex-exe".to_string(),
        my_exe.display().to_string(),
    ];
    let (node, _) = start_node_with_bin(BIN, &ca.pem, &creds_a, json!({}), &extra_args, true).await;

    // 1. Live `claude` session + a second `claude` session that we'll park
    let s_claude = Sleeper::new();
    let in_claude = inbox();
    let id_claude = "aaaa1111-1111-4111-8111-111111111111";
    write_claude_session(
        &node.sessions_dir,
        s_claude.pid(),
        id_claude,
        "claude-work",
        &in_claude.sock,
    );

    let s_parked = Sleeper::new();
    let in_parked = inbox();
    let id_parked = "bbbb2222-2222-4222-8222-222222222222";
    write_claude_session(
        &node.sessions_dir,
        s_parked.pid(),
        id_parked,
        "claude-parked",
        &in_parked.sock,
    );

    // 2. Live `agy` session via `register.sock`
    let my_pid = std::process::id();
    let conv_agy = "cccc3333-3333-4333-8333-333333333333";
    let lock_file = node.presence_dir.join(format!("{conv_agy}.lock"));
    fs::write(&lock_file, "lock").unwrap();
    let _open_lock = presence_lock_rw(&lock_file);
    let meta = fs::metadata(&lock_file).unwrap();
    let locks_line = format!(
        "1: FLOCK ADVISORY WRITE {my_pid} {:02x}:{:02x}:{} 0 EOF\n",
        dev_major(meta.dev()),
        dev_minor(meta.dev()),
        meta.ino()
    );
    fs::write(&node.proc_locks, &locks_line).unwrap();

    // Note: `xmsg serve` uses `/proc/locks` when started via CLI; for `agy` registration via
    // `xmsg register agy` against `xmsg serve`, hold a real flock on `lock_file`!
    unsafe {
        use std::os::unix::io::AsRawFd;
        libc::flock(_open_lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB);
    }

    let reg_out = spawn::command(BIN)
        .args([
            "register",
            "agy",
            "--sock",
            node.register_sock.to_str().unwrap(),
        ])
        .env("ANTIGRAVITY_CONVERSATION_ID", conv_agy)
        .env("ANTIGRAVITY_LS_ADDRESS", "127.0.0.1:39999")
        .env("ANTIGRAVITY_CSRF_TOKEN", "csrf-tok")
        .output()
        .unwrap();
    assert_cmd_ok("oracle 2 agy register", &reg_out);

    // 3. Live `pi` session via `register.sock`
    let id_pi = "dddd4444-4444-4444-8444-444444444444";
    let pi_stream = UnixStream::connect(&node.register_sock).await.unwrap();
    let (pi_r, mut pi_w) = pi_stream.into_split();
    let mut pi_r = BufReader::new(pi_r);
    pi_w.write_all(
        format!(
            "{}\n",
            json!({
                "harness": "pi",
                "session_id": id_pi,
                "session_name": "pi-work",
                "cwd": "/workspace"
            })
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut pi_line = String::new();
    pi_r.read_line(&mut pi_line).await.unwrap();
    let pi_resp: Value = serde_json::from_str(&pi_line).unwrap();
    assert_eq!(pi_resp["status"], "ok", "{pi_resp}");
    let addr_pi_live = pi_resp["sessionId"].as_str().unwrap().to_string();

    // 4. Live `opencode` session + a second `opencode` session that we'll release (`closed`)
    let oc_stream = UnixStream::connect(&node.register_sock).await.unwrap();
    let (oc_r, mut oc_w) = oc_stream.into_split();
    let mut oc_r = BufReader::new(oc_r);
    oc_w.write_all(b"{\"harness\":\"opencode\"}\n")
        .await
        .unwrap();
    let mut oc_line = String::new();
    oc_r.read_line(&mut oc_line).await.unwrap();
    oc_line.clear();
    oc_w.write_all(b"{\"action\":\"register\",\"request_id\":\"1\",\"session\":\"oc-live\"}\n")
        .await
        .unwrap();
    oc_r.read_line(&mut oc_line).await.unwrap();
    let oc_reg1: Value = serde_json::from_str(&oc_line).unwrap();
    assert_eq!(oc_reg1["status"], "ok", "{oc_reg1}");
    let addr_oc_live = oc_reg1["address"].as_str().unwrap().to_string();

    oc_line.clear();
    oc_w.write_all(b"{\"action\":\"register\",\"request_id\":\"2\",\"session\":\"oc-closed\"}\n")
        .await
        .unwrap();
    oc_r.read_line(&mut oc_line).await.unwrap();
    let oc_reg2: Value = serde_json::from_str(&oc_line).unwrap();
    assert_eq!(oc_reg2["status"], "ok", "{oc_reg2}");
    let addr_oc_closed = oc_reg2["address"].as_str().unwrap().to_string();

    // Release `oc-closed` so it transitions to `closed`
    oc_line.clear();
    oc_w.write_all(b"{\"action\":\"release\",\"request_id\":\"3\",\"session\":\"oc-closed\"}\n")
        .await
        .unwrap();
    oc_r.read_line(&mut oc_line).await.unwrap();

    // 5. Live `hermes` session
    let hm_stream = UnixStream::connect(&node.register_sock).await.unwrap();
    let (hm_r, mut hm_w) = hm_stream.into_split();
    let mut hm_r = BufReader::new(hm_r);
    hm_w.write_all(b"{\"harness\":\"hermes\"}\n").await.unwrap();
    let mut hm_line = String::new();
    hm_r.read_line(&mut hm_line).await.unwrap();
    hm_line.clear();
    hm_w.write_all(b"{\"action\":\"register\",\"request_id\":\"1\",\"session\":\"hm-live\"}\n")
        .await
        .unwrap();
    hm_r.read_line(&mut hm_line).await.unwrap();
    let hm_reg: Value = serde_json::from_str(&hm_line).unwrap();
    assert_eq!(hm_reg["status"], "ok", "{hm_reg}");
    let addr_hm_live = hm_reg["address"].as_str().unwrap().to_string();

    // 6. Live `svc` session
    let svc_stream = UnixStream::connect(&node.register_sock).await.unwrap();
    let (svc_r, mut svc_w) = svc_stream.into_split();
    let mut svc_r = BufReader::new(svc_r);
    svc_w
        .write_all(b"{\"harness\":\"svc\",\"name\":\"my-svc\"}\n")
        .await
        .unwrap();
    let mut svc_line = String::new();
    svc_r.read_line(&mut svc_line).await.unwrap();
    let svc_reg: Value = serde_json::from_str(&svc_line).unwrap();
    assert_eq!(svc_reg["status"], "ok", "{svc_reg}");

    // 7. Live `codex` session + a second `codex` session that we'll close via SessionEnd
    let (id_codex_live, id_codex_closed, _codex_lock_live, _codex_lock_closed) = {
        let run_dir = node.tmp.path().join("run");
        let codex_home = run_dir.join(".codex");
        fs::create_dir_all(codex_home.join("thread-writer-locks")).unwrap();
        fs::create_dir_all(codex_home.join("sessions/2026/11/04")).unwrap();
        let id_codex_live = "019a1111-1111-7111-8111-111111111111";
        let id_codex_closed = "019a2222-2222-7222-8222-222222222222";
        let codex_lock_live = fs::File::create(
            codex_home
                .join("thread-writer-locks")
                .join(format!("{id_codex_live}.lock")),
        )
        .unwrap();
        {
            use std::os::fd::AsRawFd;
            assert_eq!(
                unsafe { libc::flock(codex_lock_live.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
                0
            );
        }
        let codex_lock_closed = fs::File::create(
            codex_home
                .join("thread-writer-locks")
                .join(format!("{id_codex_closed}.lock")),
        )
        .unwrap();
        {
            use std::os::fd::AsRawFd;
            assert_eq!(
                unsafe {
                    libc::flock(codex_lock_closed.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB)
                },
                0
            );
        }
        for cid in [id_codex_live, id_codex_closed] {
            fs::write(
                codex_home
                    .join("sessions/2026/11/04")
                    .join(format!("rollout-{cid}.jsonl")),
                format!(
                    "{}\n",
                    json!({
                        "type": "session_meta",
                        "payload": { "id": cid, "session_id": cid, "cwd": "/workspace" }
                    })
                ),
            )
            .unwrap();
            let mut c = spawn::command(BIN)
                .args([
                    "register",
                    "codex",
                    "--hook",
                    "--event",
                    "SessionStart",
                    "--sock",
                    node.agent_sock.to_str().unwrap(),
                ])
                .env("HOME", &run_dir)
                .env("XDG_RUNTIME_DIR", &run_dir)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            use std::io::Write;
            c.stdin
                .as_mut()
                .unwrap()
                .write_all(
                    json!({
                        "session_id": cid,
                        "source": "startup",
                        "cwd": "/workspace"
                    })
                    .to_string()
                    .as_bytes(),
                )
                .unwrap();
            assert_eq!(c.wait().unwrap().code(), Some(0));
        }

        // End `id_codex_closed` via SessionEnd so it transitions to inactive (`closed`)
        {
            let mut c = spawn::command(BIN)
                .args([
                    "register",
                    "codex",
                    "--hook",
                    "--event",
                    "SessionEnd",
                    "--sock",
                    node.agent_sock.to_str().unwrap(),
                ])
                .env("HOME", &run_dir)
                .env("XDG_RUNTIME_DIR", &run_dir)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            use std::io::Write;
            c.stdin
                .as_mut()
                .unwrap()
                .write_all(
                    json!({ "session_id": id_codex_closed })
                        .to_string()
                        .as_bytes(),
                )
                .unwrap();
            assert_eq!(c.wait().unwrap().code(), Some(0));
        }
        (
            id_codex_live,
            id_codex_closed,
            codex_lock_live,
            codex_lock_closed,
        )
    };

    // Observe live list first so `id_parked` is synced into `instance_seen`
    let (st, live_list) = node.http_get("/v1/recipients").await;
    assert_eq!(st, 200, "{live_list}");

    // Now park `id_parked`
    remove_claude_session(&node.sessions_dir, s_parked.pid(), id_parked);
    s_parked.end();

    // Verify live recipients carry their exact `harness`
    let (st, live_list) = node.http_get("/v1/recipients").await;
    assert_eq!(st, 200, "{live_list}");
    let recs = live_list["recipients"].as_array().unwrap();

    let find_by_addr = |list: &[Value], prefix: &str| -> Value {
        list.iter()
            .find(|r| r["address"].as_str().is_some_and(|a| a.starts_with(prefix)))
            .unwrap_or_else(|| panic!("missing recipient starting with {prefix} in {list:?}"))
            .clone()
    };

    assert_eq!(find_by_addr(recs, id_claude)["harness"], "claude");
    assert_eq!(find_by_addr(recs, conv_agy)["harness"], "agy");
    assert_eq!(find_by_addr(recs, &addr_pi_live)["harness"], "pi");
    assert_eq!(find_by_addr(recs, &addr_oc_live)["harness"], "opencode");
    assert_eq!(find_by_addr(recs, &addr_hm_live)["harness"], "hermes");
    assert_eq!(find_by_addr(recs, "my-svc@")["harness"], "svc");
    assert_eq!(find_by_addr(recs, id_codex_live)["harness"], "codex");

    // Verify inactive (`parked` and `closed`) recipients also carry `harness`
    let (st, inactive_list) = node.http_get("/v1/recipients?status=inactive").await;
    assert_eq!(st, 200, "{inactive_list}");
    let irecs = inactive_list["recipients"].as_array().unwrap();
    let parked_rec = find_by_addr(irecs, id_parked);
    assert_eq!(parked_rec["status"], "parked");
    assert_eq!(parked_rec["harness"], "claude");

    let closed_rec = find_by_addr(irecs, &addr_oc_closed);
    assert_eq!(closed_rec["status"], "closed");
    assert_eq!(closed_rec["harness"], "opencode");

    let codex_closed_rec = find_by_addr(irecs, id_codex_closed);
    assert_eq!(codex_closed_rec["status"], "closed");
    assert_eq!(codex_closed_rec["harness"], "codex");
}

// =============================================================================
// Oracle 3a & 3b:
// - Oracle 3a: A single live `agy` session with default label `"agy"` resolves via
//   `to: "agy"` and `to: "agy@<node>"`. And custom label via `--label` / `XMSG_AGY_LABEL`
//   sets its label, resolves via `to: "<custom>"`, and formats sender header as
//   `<label> · <id>@<node>`.
//   Also verifies `--hook` mode passes `--label` in `injectSteps` when non-default.
//   Mutant 3a: Omit `agy_sessions` from step 3 (`labelled`) in `http::resolve_target` -> RED.
// - Oracle 3b: Two live `agy` sessions with default label `"agy"` on the same node:
//   `send(to: "agy")` returns `ambiguous` listing both `id@node` candidates.
//   Mutant 3b: Return `.find(...)` instead of collecting into `labelled` -> RED.
// =============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_oracle_3a_and_3b_agy_label_resolution_ambiguity_and_sender_header() {
    let ca = Ca::new();
    let creds_a = ca.issue("spiffe://xf3.test/host/nodea/user/sini");
    let my_exe = std::env::current_exe().unwrap();
    let bin_exe = PathBuf::from(BIN);

    let extra_args = vec![
        "--agy-exe".to_string(),
        my_exe.display().to_string(),
        "--agy-exe".to_string(),
        bin_exe.display().to_string(),
    ];
    let (node, _) = start_node_with_bin(BIN, &ca.pem, &creds_a, json!({}), &extra_args, true).await;
    let ls_addr = "127.0.0.1:9999";

    // Register first agy session with default label ("agy")
    let conv_1 = "1111aaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    let lock_1 = node.presence_dir.join(format!("{conv_1}.lock"));
    fs::write(&lock_1, "lock").unwrap();
    let open_lock_1 = presence_lock_rw(&lock_1);
    unsafe {
        use std::os::unix::io::AsRawFd;
        libc::flock(open_lock_1.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB);
    }

    let out_1 = spawn::command(BIN)
        .args([
            "register",
            "agy",
            "--sock",
            node.register_sock.to_str().unwrap(),
        ])
        .env("ANTIGRAVITY_CONVERSATION_ID", conv_1)
        .env("ANTIGRAVITY_LS_ADDRESS", ls_addr)
        .env("ANTIGRAVITY_CSRF_TOKEN", "csrf-1")
        .env_remove("XMSG_AGY_LABEL")
        .output()
        .unwrap();
    assert_cmd_ok("oracle 3a first agy register (out_1)", &out_1);

    // Verify `list` shows `label: "agy"` and `harness: "agy"`
    let (st, listed) = node.http_get("/v1/recipients").await;
    assert_eq!(st, 200, "{listed}");
    let recs = listed["recipients"].as_array().unwrap();
    assert_eq!(recs.len(), 1, "{listed}");
    assert_eq!(recs[0]["address"], format!("{conv_1}@sini.nodea"));
    assert_eq!(recs[0]["label"], "agy");
    assert_eq!(recs[0]["harness"], "agy");

    // Oracle 3a: `send(to: "agy")` and `send(to: "agy@sini.nodea")` resolve to `conv_1@sini.nodea`
    let (st, send_bare) = node.http_send("agy", "hello default agy").await;
    assert_eq!(st, 202, "send(to: \"agy\") must resolve: {send_bare}");
    assert_eq!(send_bare["address"], format!("{conv_1}@sini.nodea"));
    assert_eq!(send_bare["outcome"], "delivered");

    let (st, send_qual) = node
        .http_send("agy@sini.nodea", "hello qualified agy")
        .await;
    assert_eq!(
        st, 202,
        "send(to: \"agy@sini.nodea\") must resolve: {send_qual}"
    );
    assert_eq!(send_qual["address"], format!("{conv_1}@sini.nodea"));

    // Custom label registration on `conv_1`: re-register `conv_1` with `--label agy-ops`
    // and verify sender header when `conv_1` sends to a Claude session shows
    // `agy-ops · 1111aaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa@sini.nodea` (NOT the raw UUID twice!).
    let out_1_custom = spawn::command(BIN)
        .args([
            "register",
            "agy",
            "--sock",
            node.register_sock.to_str().unwrap(),
            "--label",
            "agy-ops",
        ])
        .env("ANTIGRAVITY_CONVERSATION_ID", conv_1)
        .env("ANTIGRAVITY_LS_ADDRESS", ls_addr)
        .env("ANTIGRAVITY_CSRF_TOKEN", "csrf-1")
        .output()
        .unwrap();
    assert_cmd_ok(
        "oracle 3a custom label agy register (out_1_custom)",
        &out_1_custom,
    );

    let s_claude = Sleeper::new();
    let in_claude = inbox();
    let id_claude = "9999cccc-cccc-4ccc-8ccc-cccccccccccc";
    write_claude_session(
        &node.sessions_dir,
        s_claude.pid(),
        id_claude,
        "claude-target",
        &in_claude.sock,
    );

    let send_from_agy = node
        .agent_call(json!({
            "action": "send",
            "to": "claude-target",
            "text": "message from agy-ops"
        }))
        .await;
    assert_eq!(send_from_agy["status"], "ok", "{send_from_agy}");

    let mut delivered_env = String::new();
    for _ in 0..40 {
        if let Some(m) = in_claude.received.lock().unwrap().first() {
            delivered_env = m.clone();
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        delivered_env.contains(&format!("agy-ops · {conv_1}@sini.nodea")),
        "expected sender header 'agy-ops · {conv_1}@sini.nodea' in delivered envelope, got: {delivered_env}"
    );

    // Re-register `conv_1` with default label `"agy"`, and register a second live agy session
    // `conv_2` with default label `"agy"`.
    // Oracle 3b: Now `send(to: "agy")` must fail with `ambiguous` (HTTP 409) naming both candidates!
    let out_1_reset = spawn::command(BIN)
        .args([
            "register",
            "agy",
            "--sock",
            node.register_sock.to_str().unwrap(),
        ])
        .env("ANTIGRAVITY_CONVERSATION_ID", conv_1)
        .env("ANTIGRAVITY_LS_ADDRESS", ls_addr)
        .env("ANTIGRAVITY_CSRF_TOKEN", "csrf-1")
        .env_remove("XMSG_AGY_LABEL")
        .output()
        .unwrap();
    assert_cmd_ok(
        "oracle 3b reset label agy register (out_1_reset)",
        &out_1_reset,
    );

    let conv_2 = "2222bbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    let lock_2 = node.presence_dir.join(format!("{conv_2}.lock"));
    fs::write(&lock_2, "lock").unwrap();
    let open_lock_2 = presence_lock_rw(&lock_2);
    unsafe {
        use std::os::unix::io::AsRawFd;
        libc::flock(open_lock_2.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB);
    }

    let out_2 = spawn::command(BIN)
        .args([
            "register",
            "agy",
            "--sock",
            node.register_sock.to_str().unwrap(),
        ])
        .env("ANTIGRAVITY_CONVERSATION_ID", conv_2)
        .env("ANTIGRAVITY_LS_ADDRESS", ls_addr)
        .env("ANTIGRAVITY_CSRF_TOKEN", "csrf-2")
        .env_remove("XMSG_AGY_LABEL")
        .output()
        .unwrap();
    assert_cmd_ok("oracle 3b second agy register (out_2)", &out_2);

    let (st_amb, amb_body) = node.http_send("agy", "should be ambiguous").await;
    assert_eq!(
        st_amb, 409,
        "two live agy sessions sharing label 'agy' must return 409 Conflict (ambiguous): {amb_body}"
    );
    assert_eq!(amb_body["error"], "ambiguous", "{amb_body}");
    let detail = amb_body["detail"].as_str().unwrap_or("");
    assert!(
        detail.contains(&format!("{conv_1}@sini.nodea"))
            && detail.contains(&format!("{conv_2}@sini.nodea")),
        "ambiguous error detail must list both candidates: {detail}"
    );

    // Also check via `agent.sock`:
    let agent_amb = node
        .agent_call(json!({
            "action": "send",
            "to": "agy",
            "text": "should be ambiguous"
        }))
        .await;
    assert_eq!(agent_amb["status"], "error", "{agent_amb}");
    assert_eq!(agent_amb["error"], "ambiguous", "{agent_amb}");
    let agent_detail = agent_amb["detail"].as_str().unwrap_or("");
    assert!(
        agent_detail.contains(&format!("{conv_1}@sini.nodea"))
            && agent_detail.contains(&format!("{conv_2}@sini.nodea")),
        "agent.sock ambiguous error must list both candidates: {agent_detail}"
    );

    // Disambiguate by re-registering `conv_1` with `--label agy-ops` while `conv_2` keeps `"agy"`
    let out_1_custom_2 = spawn::command(BIN)
        .args([
            "register",
            "agy",
            "--sock",
            node.register_sock.to_str().unwrap(),
            "--label",
            "agy-ops",
        ])
        .env("ANTIGRAVITY_CONVERSATION_ID", conv_1)
        .env("ANTIGRAVITY_LS_ADDRESS", ls_addr)
        .env("ANTIGRAVITY_CSRF_TOKEN", "csrf-1")
        .output()
        .unwrap();
    assert_cmd_ok(
        "oracle 3b re-register custom label (out_1_custom_2)",
        &out_1_custom_2,
    );

    // Now `"agy"` is unique again (resolves to `conv_2`), and `"agy-ops"` resolves to `conv_1`!
    let (st_2, body_2) = node.http_send("agy", "now unique again").await;
    assert_eq!(st_2, 202, "{body_2}");
    assert_eq!(body_2["address"], format!("{conv_2}@sini.nodea"));

    let (st_1, body_1) = node.http_send("agy-ops", "hello custom agy-ops").await;
    assert_eq!(st_1, 202, "{body_1}");
    assert_eq!(body_1["address"], format!("{conv_1}@sini.nodea"));

    // Also test `--hook` with `--label work`: when an unregistered conversation invokes the hook,
    // `injectSteps` includes `--label work`.
    let mut hook_child = spawn::command(BIN)
        .args([
            "register",
            "agy",
            "--hook",
            "--sock",
            node.register_sock.to_str().unwrap(),
            "--label",
            "work",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        let stdin = hook_child.stdin.as_mut().unwrap();
        stdin
            .write_all(b"{\"conversationId\":\"unregistered-conv-999\"}")
            .unwrap();
    }
    let hook_out = hook_child.wait_with_output().unwrap();
    assert_cmd_ok("oracle 3a agy --hook --label work", &hook_out);
    let hook_json: Value = serde_json::from_slice(&hook_out.stdout).unwrap();
    assert!(
        hook_json["injectSteps"][0].get("userMessage").is_none(),
        "hook injectSteps must not contain userMessage, got: {hook_json}"
    );
    let msg = hook_json["injectSteps"][0]["ephemeralMessage"]
        .as_str()
        .unwrap_or("");
    assert!(
        msg.contains("--label work"),
        "hook injectSteps ephemeralMessage must include '--label work' when label != 'agy', got: {msg}"
    );
}

// =============================================================================
// Oracle 4 (XC1): Hook-to-Sidecar Version Skew Oracle
// Drives the previously deployed `xmsg mcp` sidecar (`9d1f5fa`, `XMSG_PRE_DEPLOY_BIN`)
// and the pre-HA9-A `xmsg mcp` sidecar (`9096199`, `XMSG_PRE_XL1_BIN`) with the
// CURRENT hook output (`BIN`) for every hook kind:
// - `claude` root (clean + model-spoofed `as_agent`)
// - `claude` subagent (`SubagentStart` + `PreToolUse` with `agent_id`)
// - `agy` root (clean + model-spoofed `as_agent`, both `call_mcp_tool` and `mcp_xmsg_*`)
// - `agy` subagent (`PreToolUse` with child `conversationId` and descriptor on disk)
// Asserts that each tool call (`list`, `send`, `reply`, `replies`, and `inbox` for
// subagents) succeeds (`isError == false`) and that root calls emit no `as_agent` onto
// `agent.sock`.
// Mutants:
// - Revert XR3 (stamp `as_agent = conv_id` on `agy` root) -> RED
// - Revert D1 (stamp `as_agent = ""` on `claude` root or forward `""` in `mcp.rs`) -> RED
// =============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_oracle_4_hook_to_pre_deploy_mcp_sidecar_version_skew() {
    let ca = Ca::new();
    let creds_a = ca.issue("spiffe://xf3.test/host/nodea/user/sini");
    let my_exe = std::env::current_exe().unwrap();
    let bin_exe = PathBuf::from(BIN);

    let extra_args = vec![
        "--agy-exe".to_string(),
        my_exe.display().to_string(),
        "--agy-exe".to_string(),
        bin_exe.display().to_string(),
        "--codex-exe".to_string(),
        my_exe.display().to_string(),
    ];
    let (node, _) =
        start_node_with_bin(BIN, &ca.pem, &creds_a, json!({}), &extra_args, false).await;
    let run_dir = node.tmp.path().join("run");

    // Tee proxy in front of `node.agent_sock` to record every frame sent by `xmsg mcp`
    let proxy_agent_sock = run_dir.join("proxy_agent.sock");
    let proxy_listener = UnixListener::bind(&proxy_agent_sock).unwrap();
    fs::set_permissions(&proxy_agent_sock, fs::Permissions::from_mode(0o600)).unwrap();
    let recorded_frames: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let frames_clone = recorded_frames.clone();
    let use_inproc_agent = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let use_inproc_clone = use_inproc_agent.clone();
    let real_agent_sock = node.agent_sock.clone();

    // In-process `agent.sock` listener for Phase 3 (`codex`), so peer credentials see the real
    // spawned `xmsg mcp` sidecar PID (`09af11b` / `9d1f5fa` / `BIN`) descending from `my_pid`.
    let inproc_agent_sock = {
        let inproc_agent_sock = run_dir.join("inproc_agent.sock");
        let inproc_listener = UnixListener::bind(&inproc_agent_sock).unwrap();
        fs::set_permissions(&inproc_agent_sock, fs::Permissions::from_mode(0o600)).unwrap();
        let inproc_conn = rusqlite::Connection::open_in_memory().unwrap();
        xmsg::storage::init_db(&inproc_conn).unwrap();
        let (inproc_notify, _) = tokio::sync::broadcast::channel(64);
        let (inproc_pi_notify, _) = tokio::sync::broadcast::channel(64);
        let (inproc_svc_notify, _) = tokio::sync::broadcast::channel(64);
        let inproc_state = Arc::new(xmsg::http::AppState {
            max_attachment_bytes: 8 * 1024 * 1024,
            db: Arc::new(Mutex::new(inproc_conn)),
            sessions_dirs: vec![node.sessions_dir.clone()],
            max_body: 65536,
            node_name: "sini.nodea".to_string(),
            request_counter: std::sync::atomic::AtomicU64::new(0),
            notify_tx: inproc_notify,
            agy_config: xmsg::agy::AgyConfig {
                trusted_agy_exes: Vec::new(),
                presence_dir: node.presence_dir.clone(),
                brain_dir: run_dir.join("agy-brain"),
                proc_root: PathBuf::from(xmsg::process::LIVE_PROC_ROOT),
                proc_locks_path: node.proc_locks.clone(),
                agy_bin: "agy".to_string(),
                ..Default::default()
            },
            agy_store: xmsg::agy::new_agy_store(),
            pi_store: Arc::new(std::sync::RwLock::new(std::collections::HashMap::new())),
            pi_notify_tx: inproc_pi_notify,
            svc_store: xmsg::svc::new_svc_store(),
            svc_notify_tx: inproc_svc_notify,
            reply_ttl: Duration::from_secs(3600),
            idempotency_ttl: Duration::from_secs(3600),
            long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(64)),
            fed_state: None,
        });
        xmsg::codex::init_for_state(
            &inproc_state,
            xmsg::codex::CodexConfig {
                trusted_codex_exes: vec![my_exe.clone()],
                codex_homes: vec![run_dir.join(".codex")],
                proc_root: PathBuf::from(xmsg::process::LIVE_PROC_ROOT),
                ..Default::default()
            },
        );
        let inproc_state_srv = inproc_state.clone();
        let my_uid = unsafe { libc::geteuid() };
        tokio::spawn(async move {
            let _ = xmsg::agent::run_agent_server_with_listener(
                inproc_listener,
                inproc_state_srv,
                my_uid,
            )
            .await;
        });
        inproc_agent_sock
    };

    tokio::spawn(async move {
        while let Ok((client_stream, _)) = proxy_listener.accept().await {
            if use_inproc_clone.load(std::sync::atomic::Ordering::SeqCst) {
                continue;
            }
            let Ok(server_stream) = UnixStream::connect(&real_agent_sock).await else {
                continue;
            };
            let frames_inner = frames_clone.clone();
            tokio::spawn(async move {
                let (c_r, mut c_w) = client_stream.into_split();
                let (s_r, mut s_w) = server_stream.into_split();
                let c2s = async move {
                    let mut lines = BufReader::new(c_r).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        if let Ok(v) = serde_json::from_str::<Value>(&line) {
                            frames_inner.lock().unwrap().push(v);
                        }
                        if s_w.write_all(format!("{line}\n").as_bytes()).await.is_err() {
                            break;
                        }
                    }
                };
                let s2c = async move {
                    let mut lines = BufReader::new(s_r).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        if c_w.write_all(format!("{line}\n").as_bytes()).await.is_err() {
                            break;
                        }
                    }
                };
                tokio::join!(c2s, s2c);
            });
        }
    });

    // Register a sibling target session `peer-target` as message recipient
    let s_target = Sleeper::new();
    let in_target = inbox();
    let id_target = "99990000-0000-4000-8000-000000000000";
    write_claude_session(
        &node.sessions_dir,
        s_target.pid(),
        id_target,
        "peer-target",
        &in_target.sock,
    );

    let claude_pre_tool_use =
        |session_id: &str, agent_id: Option<&str>, tool_name: &str, tool_input: Value| -> Value {
            let mut hook_in = json!({
                "hook_event_name": "PreToolUse",
                "session_id": session_id,
                "tool_name": format!("mcp__xmsg__{tool_name}"),
                "tool_input": tool_input,
            });
            if let Some(aid) = agent_id {
                hook_in["agent_id"] = Value::String(aid.to_string());
            }
            let mut child = spawn::command(BIN)
                .args([
                    "register",
                    "claude",
                    "--hook",
                    "--sock",
                    proxy_agent_sock.to_str().unwrap(),
                ])
                .env("HOME", &run_dir)
                .env("XDG_RUNTIME_DIR", &run_dir)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            {
                use std::io::Write;
                child
                    .stdin
                    .as_mut()
                    .unwrap()
                    .write_all(hook_in.to_string().as_bytes())
                    .unwrap();
            }
            let out = child.wait_with_output().unwrap();
            assert_cmd_ok("claude PreToolUse hook", &out);
            let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
            assert!(
                parsed["hookSpecificOutput"]
                    .get("permissionDecision")
                    .is_none(),
                "claude PreToolUse must omit permissionDecision: {parsed}"
            );
            assert!(
                parsed["hookSpecificOutput"].get("updatedInput").is_none(),
                "claude PreToolUse must omit updatedInput: {parsed}"
            );
            tool_input
        };

    let agy_pre_tool_use_call_mcp = |conv_id: &str, tool_name: &str, arguments: Value| -> Value {
        let hook_in = json!({
            "conversationId": conv_id,
            "toolCall": {
                "name": "call_mcp_tool",
                "args": {
                    "ServerName": "xmsg",
                    "ToolName": tool_name,
                    "Arguments": arguments,
                }
            }
        });
        let mut child = spawn::command(BIN)
            .args([
                "register",
                "agy",
                "--hook",
                "--event",
                "pre-tool-use",
                "--agent-sock",
                proxy_agent_sock.to_str().unwrap(),
            ])
            .env("HOME", &run_dir)
            .env("XDG_RUNTIME_DIR", &run_dir)
            .env(
                "XMSG_AGY_BRAIN_DIR",
                run_dir.join(".gemini/antigravity-cli/brain"),
            )
            .env(
                "XMSG_AGY_PRESENCE_DIR",
                run_dir.join(".gemini/antigravity-cli/presence"),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        {
            use std::io::Write;
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(hook_in.to_string().as_bytes())
                .unwrap();
        }
        let out = child.wait_with_output().unwrap();
        assert_cmd_ok("agy PreToolUse call_mcp_tool hook", &out);
        let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(
            parsed["decision"], "allow",
            "agy PreToolUse call_mcp_tool must allow: {parsed}"
        );
        if let Some(updated) = parsed.get("overwrite").and_then(|o| o.get("Arguments")) {
            updated.clone()
        } else {
            arguments
        }
    };

    let agy_pre_tool_use_eager = |conv_id: &str, tool_name: &str, args: Value| -> Value {
        let hook_in = json!({
            "conversationId": conv_id,
            "toolCall": {
                "name": format!("mcp_xmsg_{tool_name}"),
                "args": args,
            }
        });
        let mut child = spawn::command(BIN)
            .args([
                "register",
                "agy",
                "--hook",
                "--event",
                "pre-tool-use",
                "--agent-sock",
                proxy_agent_sock.to_str().unwrap(),
            ])
            .env("HOME", &run_dir)
            .env("XDG_RUNTIME_DIR", &run_dir)
            .env(
                "XMSG_AGY_BRAIN_DIR",
                run_dir.join(".gemini/antigravity-cli/brain"),
            )
            .env(
                "XMSG_AGY_PRESENCE_DIR",
                run_dir.join(".gemini/antigravity-cli/presence"),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        {
            use std::io::Write;
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(hook_in.to_string().as_bytes())
                .unwrap();
        }
        let out = child.wait_with_output().unwrap();
        assert_cmd_ok("agy PreToolUse eager hook", &out);
        let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(
            parsed["decision"], "allow",
            "agy PreToolUse eager must allow: {parsed}"
        );
        let mut merged = args;
        if let (Some(dst), Some(src)) = (
            merged.as_object_mut(),
            parsed.get("overwrite").and_then(Value::as_object),
        ) {
            for (k, v) in src {
                dst.insert(k.clone(), v.clone());
            }
        }
        merged
    };

    let call_mcp_sidecar_raw = |mcp_bin: &str, tool_name: &str, arguments: Value| -> Value {
        let mut child = spawn::command(mcp_bin)
            .args([
                "mcp",
                "--sessions-dir",
                node.sessions_dir.to_str().unwrap(),
                "--xmsg-url",
                &format!("http://127.0.0.1:{}", node.http_port),
                "--http-sock",
                node.http_sock.to_str().unwrap(),
                "--agent-sock",
                proxy_agent_sock.to_str().unwrap(),
            ])
            .env("HOME", &run_dir)
            .env("XDG_RUNTIME_DIR", &run_dir)
            .env(
                "XMSG_AGY_BRAIN_DIR",
                run_dir.join(".gemini/antigravity-cli/brain"),
            )
            .env(
                "XMSG_AGY_PRESENCE_DIR",
                run_dir.join(".gemini/antigravity-cli/presence"),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("failed to spawn {mcp_bin} mcp: {e}"));
        {
            use std::io::Write;
            let stdin = child.stdin.as_mut().unwrap();
            let init = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": { "name": "xc1-oracle", "version": "1.0" }
                }
            });
            let call = json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": tool_name,
                    "arguments": arguments,
                }
            });
            writeln!(stdin, "{init}").unwrap();
            writeln!(stdin, "{call}").unwrap();
        }
        let out = child.wait_with_output().unwrap();
        let stdout_str = String::from_utf8_lossy(&out.stdout);
        let resp_line = stdout_str
            .lines()
            .find_map(|l| {
                let v: Value = serde_json::from_str(l).ok()?;
                (v.get("id") == Some(&json!(2))).then_some(v)
            })
            .unwrap_or_else(|| {
                panic!(
                    "missing id=2 response from {mcp_bin} mcp on tool {tool_name}; stdout={stdout_str}, stderr={}",
                    String::from_utf8_lossy(&out.stderr)
                )
            });
        resp_line["result"].clone()
    };
    let call_mcp_sidecar = |mcp_bin: &str, tool_name: &str, arguments: Value| -> Value {
        let result = call_mcp_sidecar_raw(mcp_bin, tool_name, arguments.clone());
        assert_eq!(
            result["isError"],
            json!(false),
            "XC1: {mcp_bin} mcp failed on tool '{tool_name}' with args {arguments}: {result}"
        );
        result
    };

    let pre_deploy_bin = std::env::var("XMSG_PRE_DEPLOY_BIN")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let pre_xl1_bin = std::env::var("XMSG_PRE_XL1_BIN")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let has_both_old_bins = pre_deploy_bin.is_some() && pre_xl1_bin.is_some();
    if !has_both_old_bins {
        eprintln!(
            "XMSG_PRE_DEPLOY_BIN or XMSG_PRE_XL1_BIN unset; skipping live old-sidecar subprocess check"
        );
    }
    let deploy_sidecar = pre_deploy_bin.as_deref().unwrap_or(BIN);
    let pre_ha9_sidecar = pre_xl1_bin.as_deref().unwrap_or(BIN);

    // =========================================================================
    // Phase 1: Claude root & Claude subagent
    // =========================================================================
    let my_pid = std::process::id();
    let in_claude = inbox();
    let id_claude = "aaaa1111-1111-4111-8111-111111111111";
    write_claude_session(
        &node.sessions_dir,
        my_pid,
        id_claude,
        "claude-root",
        &in_claude.sock,
    );

    // 1A. Claude root (clean succeeds; spoofed `as_agent` refused at receiver under F8).
    for (label, extra) in [
        ("clean", None),
        ("spoofed", Some(("as_agent", json!("forged-sub")))),
    ] {
        let mut list_in = json!({});
        let mut send_in = json!({ "to": "peer-target", "text": format!("claude root {label}") });
        if let Some((k, v)) = &extra {
            list_in[*k] = v.clone();
            send_in[*k] = v.clone();
        }

        let list_args = claude_pre_tool_use(id_claude, None, "list", list_in);
        let send_args = claude_pre_tool_use(id_claude, None, "send", send_in);

        for sidecar in [pre_ha9_sidecar, deploy_sidecar] {
            recorded_frames.lock().unwrap().clear();
            call_mcp_sidecar(sidecar, "list", list_args.clone());
            if label == "spoofed" {
                let send_res = call_mcp_sidecar_raw(sidecar, "send", send_args.clone());
                assert_eq!(
                    send_res["isError"],
                    Value::Bool(true),
                    "F8: spoofed Claude root send must be refused at receiver: {send_res}"
                );
                continue;
            }
            let send_res = call_mcp_sidecar(sidecar, "send", send_args.clone());
            let send_payload: Value =
                serde_json::from_str(send_res["content"][0]["text"].as_str().unwrap()).unwrap();
            let sent_msg_id = send_payload["messageId"]
                .as_str()
                .or_else(|| send_payload["message_id"].as_str())
                .unwrap()
                .to_string();

            let mut reply_in =
                json!({ "message_id": sent_msg_id, "text": format!("reply {label}") });
            let mut replies_in = json!({ "message_id": sent_msg_id, "wait": 0 });
            if let Some((k, v)) = &extra {
                reply_in[*k] = v.clone();
                replies_in[*k] = v.clone();
            }
            let reply_args = claude_pre_tool_use(id_claude, None, "reply", reply_in);
            let replies_args = claude_pre_tool_use(id_claude, None, "replies", replies_in);

            call_mcp_sidecar(sidecar, "reply", reply_args);
            call_mcp_sidecar(sidecar, "replies", replies_args);

            let frames = recorded_frames.lock().unwrap().clone();
            for f in &frames {
                let action = f["action"].as_str().unwrap_or("");
                if action == "send" || action == "reply" {
                    assert!(
                        f.get("as_agent").is_none(),
                        "XC1 (D1): claude root ({label}) via {sidecar} must not emit as_agent onto agent.sock, got: {f}"
                    );
                }
            }
        }
    }

    // Also verify D1's `src/mcp.rs` defence directly on current `BIN mcp`: if an empty
    // `as_agent: ""` reaches `BIN mcp`, `BIN mcp` strips it before `agent.sock`.
    recorded_frames.lock().unwrap().clear();
    call_mcp_sidecar(
        BIN,
        "send",
        json!({ "to": "peer-target", "text": "empty as_agent check", "as_agent": "   " }),
    );
    for f in recorded_frames.lock().unwrap().iter() {
        if f["action"] == "send" {
            assert!(
                f.get("as_agent").is_none(),
                "XC1 (D1 mcp.rs): current mcp sidecar must strip empty/whitespace as_agent, got: {f}"
            );
        }
    }

    // 1B. Claude subagent (`SubagentStart` + `PreToolUse` with `agent_id`) -> drives `9d1f5fa` (`deploy_sidecar`)
    let child_claude = "sub-claude-xc1";
    {
        let start_in = json!({
            "hook_event_name": "SubagentStart",
            "session_id": id_claude,
            "agent_id": child_claude,
            "agent_type": "research",
        });
        let mut c = spawn::command(BIN)
            .args([
                "register",
                "claude",
                "--hook",
                "--sock",
                proxy_agent_sock.to_str().unwrap(),
            ])
            .env("HOME", &run_dir)
            .env("XDG_RUNTIME_DIR", &run_dir)
            .env(
                "XMSG_AGY_BRAIN_DIR",
                run_dir.join(".gemini/antigravity-cli/brain"),
            )
            .env(
                "XMSG_AGY_PRESENCE_DIR",
                run_dir.join(".gemini/antigravity-cli/presence"),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        c.stdin
            .as_mut()
            .unwrap()
            .write_all(start_in.to_string().as_bytes())
            .unwrap();
        assert_eq!(c.wait().unwrap().code(), Some(0));
    }

    let (st_sub_msg, msg_to_claude_sub) = node
        .http_send(
            &format!("{id_claude}/{child_claude}@sini.nodea"),
            "ping claude subagent",
        )
        .await;
    assert_eq!(st_sub_msg, 202, "{msg_to_claude_sub}");

    let sub_list_args = claude_pre_tool_use(id_claude, Some(child_claude), "list", json!({}));
    let sub_send_args = claude_pre_tool_use(
        id_claude,
        Some(child_claude),
        "send",
        json!({ "to": "peer-target", "text": "from claude sub", "as_agent": "spoofed-other" }),
    );
    let sub_inbox_args =
        claude_pre_tool_use(id_claude, Some(child_claude), "inbox", json!({ "wait": 0 }));

    recorded_frames.lock().unwrap().clear();
    call_mcp_sidecar(deploy_sidecar, "list", sub_list_args);
    let sub_send_res = call_mcp_sidecar_raw(deploy_sidecar, "send", sub_send_args);
    assert_eq!(
        sub_send_res["isError"],
        Value::Bool(true),
        "F8: unattested Claude child as_agent must be refused at receiver: {sub_send_res}"
    );
    let sub_inbox_res = call_mcp_sidecar_raw(deploy_sidecar, "inbox", sub_inbox_args);
    assert_eq!(
        sub_inbox_res["isError"],
        Value::Bool(true),
        "F8: Claude child-only inbox must be refused at receiver: {sub_inbox_res}"
    );
    let parent_send_args = claude_pre_tool_use(
        id_claude,
        None,
        "send",
        json!({ "to": "peer-target", "text": "from claude parent" }),
    );
    let parent_send_res = call_mcp_sidecar(deploy_sidecar, "send", parent_send_args);
    let parent_send_payload: Value =
        serde_json::from_str(parent_send_res["content"][0]["text"].as_str().unwrap()).unwrap();
    let msg_id_for_claude_sub = parent_send_payload["messageId"]
        .as_str()
        .or_else(|| parent_send_payload["message_id"].as_str())
        .unwrap()
        .to_string();
    let sub_reply_args = claude_pre_tool_use(
        id_claude,
        None,
        "reply",
        json!({ "message_id": msg_id_for_claude_sub, "text": "reply from claude parent" }),
    );
    let sub_replies_args = claude_pre_tool_use(
        id_claude,
        None,
        "replies",
        json!({ "message_id": msg_id_for_claude_sub, "wait": 0 }),
    );
    call_mcp_sidecar(deploy_sidecar, "reply", sub_reply_args);
    call_mcp_sidecar(deploy_sidecar, "replies", sub_replies_args);

    for f in recorded_frames.lock().unwrap().iter() {
        let action = f["action"].as_str().unwrap_or("");
        if action == "send" || action == "reply" {
            if f.get("text").and_then(|v| v.as_str()) == Some("from claude parent")
                || f.get("text").and_then(|v| v.as_str()) == Some("reply from claude parent")
            {
                assert!(
                    f.get("as_agent").is_none(),
                    "F8: parent frame via {deploy_sidecar} must not carry as_agent, got: {f}"
                );
            }
        }
    }

    // Remove Claude session from `my_pid` before Phase 2 (`agy`)
    remove_claude_session(&node.sessions_dir, my_pid, id_claude);

    // =========================================================================
    // Phase 2: Antigravity root & Antigravity subagent
    // =========================================================================
    let conv_agy = "cccc3333-3333-4333-8333-333333333333";
    let lock_agy = node.presence_dir.join(format!("{conv_agy}.lock"));
    fs::write(&lock_agy, "lock").unwrap();
    let open_lock_agy = presence_lock_rw(&lock_agy);
    unsafe {
        use std::os::unix::io::AsRawFd;
        libc::flock(open_lock_agy.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB);
    }

    let reg_agy = spawn::command(BIN)
        .args([
            "register",
            "agy",
            "--sock",
            node.register_sock.to_str().unwrap(),
        ])
        .env("ANTIGRAVITY_CONVERSATION_ID", conv_agy)
        .env("ANTIGRAVITY_LS_ADDRESS", "127.0.0.1:39999")
        .env("ANTIGRAVITY_CSRF_TOKEN", "csrf-xc1")
        .output()
        .unwrap();
    assert_cmd_ok("oracle 4 agy register (reg_agy)", &reg_agy);

    // 2A. Antigravity root (`call_mcp_tool`, clean + spoofed `as_agent`) -> drives
    //     `9d1f5fa` (`deploy_sidecar`) and `9096199` (`pre_ha9_sidecar`).
    for (label, extra) in [
        ("clean", None),
        ("spoofed", Some(("as_agent", json!("forged-agy-sub")))),
    ] {
        let mut list_in = json!({});
        let mut send_in = json!({ "to": "peer-target", "text": format!("agy root {label}") });
        if let Some((k, v)) = &extra {
            list_in[*k] = v.clone();
            send_in[*k] = v.clone();
        }

        let list_args = agy_pre_tool_use_call_mcp(conv_agy, "list", list_in);
        let send_args = agy_pre_tool_use_call_mcp(conv_agy, "send", send_in);

        for sidecar in [pre_ha9_sidecar, deploy_sidecar] {
            recorded_frames.lock().unwrap().clear();
            call_mcp_sidecar(sidecar, "list", list_args.clone());
            let send_res = call_mcp_sidecar(sidecar, "send", send_args.clone());
            let send_payload: Value =
                serde_json::from_str(send_res["content"][0]["text"].as_str().unwrap()).unwrap();
            let sent_msg_id = send_payload["messageId"]
                .as_str()
                .or_else(|| send_payload["message_id"].as_str())
                .unwrap()
                .to_string();

            let mut reply_in =
                json!({ "message_id": sent_msg_id, "text": format!("agy reply {label}") });
            let mut replies_in = json!({ "message_id": sent_msg_id, "wait": 0 });
            if let Some((k, v)) = &extra {
                reply_in[*k] = v.clone();
                replies_in[*k] = v.clone();
            }
            let reply_args = agy_pre_tool_use_call_mcp(conv_agy, "reply", reply_in);
            let replies_args = agy_pre_tool_use_call_mcp(conv_agy, "replies", replies_in);

            call_mcp_sidecar(sidecar, "reply", reply_args);
            call_mcp_sidecar(sidecar, "replies", replies_args);

            let frames = recorded_frames.lock().unwrap().clone();
            for f in &frames {
                let action = f["action"].as_str().unwrap_or("");
                if action == "send" || action == "reply" {
                    assert!(
                        f.get("as_agent").is_none(),
                        "XC1 (XR3): agy root ({label}) via {sidecar} must not emit as_agent onto agent.sock, got: {f}"
                    );
                }
            }
        }
    }

    // Also test Antigravity root eager `mcp_xmsg_send` (clean on old sidecars, spoofed on `BIN`)
    let eager_clean_send = agy_pre_tool_use_eager(
        conv_agy,
        "send",
        json!({ "to": "peer-target", "text": "agy root eager clean" }),
    );
    for sidecar in [pre_ha9_sidecar, deploy_sidecar] {
        recorded_frames.lock().unwrap().clear();
        call_mcp_sidecar(sidecar, "send", eager_clean_send.clone());
        for f in recorded_frames.lock().unwrap().iter() {
            if f["action"] == "send" {
                assert!(
                    f.get("as_agent").is_none(),
                    "XC1 (XR3): agy root eager clean via {sidecar} must not emit as_agent, got: {f}"
                );
            }
        }
    }
    let eager_spoof_send = agy_pre_tool_use_eager(
        conv_agy,
        "send",
        json!({ "to": "peer-target", "text": "agy root eager spoof", "as_agent": "forged" }),
    );
    recorded_frames.lock().unwrap().clear();
    call_mcp_sidecar(BIN, "send", eager_spoof_send);
    for f in recorded_frames.lock().unwrap().iter() {
        if f["action"] == "send" {
            assert!(
                f.get("as_agent").is_none(),
                "XC1 (XR3+D1): agy root eager spoof via BIN must strip empty overwrite as_agent, got: {f}"
            );
        }
    }

    // 2B. Antigravity subagent (`child_agy` with descriptor on disk) -> drives `9d1f5fa` (`deploy_sidecar`)
    let child_agy = "dddd4444-4444-4444-8444-444444444444";
    let subagents_dir = run_dir
        .join(".gemini/antigravity-cli/brain")
        .join(conv_agy)
        .join(".system_generated/subagents");
    fs::create_dir_all(&subagents_dir).unwrap();
    fs::write(
        subagents_dir.join(format!("{child_agy}.json")),
        json!({
            "conversationId": child_agy,
            "subagentDescriptor": { "role": "xc1-kid", "typeName": "self" },
            "spawnStepIndex": 1
        })
        .to_string(),
    )
    .unwrap();

    let agy_sub_list = agy_pre_tool_use_call_mcp(child_agy, "list", json!({}));
    let agy_sub_send = agy_pre_tool_use_call_mcp(
        child_agy,
        "send",
        json!({ "to": "peer-target", "text": "from agy sub", "as_agent": "forged-other" }),
    );
    let agy_sub_inbox = agy_pre_tool_use_call_mcp(child_agy, "inbox", json!({ "wait": 0 }));

    recorded_frames.lock().unwrap().clear();
    call_mcp_sidecar(deploy_sidecar, "list", agy_sub_list);
    let agy_sub_send_res = call_mcp_sidecar(deploy_sidecar, "send", agy_sub_send);
    let agy_sub_send_payload: Value =
        serde_json::from_str(agy_sub_send_res["content"][0]["text"].as_str().unwrap()).unwrap();
    let msg_id_for_agy_sub = agy_sub_send_payload["messageId"]
        .as_str()
        .or_else(|| agy_sub_send_payload["message_id"].as_str())
        .unwrap()
        .to_string();

    let (st_agy_sub, msg_to_agy_sub) = node
        .http_send(
            &format!("{conv_agy}/{child_agy}@sini.nodea"),
            "ping agy subagent",
        )
        .await;
    assert_eq!(st_agy_sub, 202, "{msg_to_agy_sub}");

    let agy_sub_reply = agy_pre_tool_use_eager(
        child_agy,
        "reply",
        json!({ "message_id": msg_id_for_agy_sub, "text": "reply from agy sub" }),
    );
    let agy_sub_replies = agy_pre_tool_use_call_mcp(
        child_agy,
        "replies",
        json!({ "message_id": msg_id_for_agy_sub, "wait": 0 }),
    );
    call_mcp_sidecar(deploy_sidecar, "reply", agy_sub_reply);
    call_mcp_sidecar(deploy_sidecar, "replies", agy_sub_replies);
    call_mcp_sidecar(deploy_sidecar, "inbox", agy_sub_inbox);

    for f in recorded_frames.lock().unwrap().iter() {
        let action = f["action"].as_str().unwrap_or("");
        if action == "send" || action == "reply" || action == "inbox" {
            assert_eq!(
                f["as_agent"], child_agy,
                "XC1: agy subagent frame via {deploy_sidecar} must carry as_agent={child_agy}, got: {f}"
            );
        }
    }

    // Release `open_lock_agy` before Phase 3 (`codex`), so `my_pid` is no longer attested as `agy`
    // and the ancestry walk reaches step 5 (`CodexOwner`).
    {
        use std::os::fd::AsRawFd;
        assert_eq!(
            unsafe { libc::flock(open_lock_agy.as_raw_fd(), libc::LOCK_UN) },
            0
        );
    }
    drop(open_lock_agy);
    let _ = fs::remove_file(&lock_agy);
    let _ = use_inproc_agent;

    // =========================================================================
    // Phase 3 (HA9-A.codex C10): Codex root & subagent vs pre-HA9-A.codex sidecar (`09af11b` / `9d1f5fa`)
    // Connected directly to `inproc_agent_sock` so peer credentials see the real spawned sidecar PID
    // descending from `my_pid` (`my_exe` in `--codex-exe`).
    // =========================================================================
    {
        let codex_home = run_dir.join(".codex");
        fs::create_dir_all(codex_home.join("thread-writer-locks")).unwrap();
        fs::create_dir_all(codex_home.join("sessions/2026/11/04")).unwrap();
        let root_codex = "019a5555-5555-7555-8555-555555555555";
        let child_codex = "019a6666-6666-7666-8666-666666666666";
        let _codex_writer_lock = fs::File::create(
            codex_home
                .join("thread-writer-locks")
                .join(format!("{root_codex}.lock")),
        )
        .unwrap();
        {
            use std::os::fd::AsRawFd;
            assert_eq!(
                unsafe {
                    libc::flock(
                        _codex_writer_lock.as_raw_fd(),
                        libc::LOCK_EX | libc::LOCK_NB,
                    )
                },
                0
            );
        }
        fs::write(
            codex_home
                .join("sessions/2026/11/04")
                .join(format!("rollout-{root_codex}.jsonl")),
            format!(
                "{}\n",
                json!({
                    "type": "session_meta",
                    "payload": { "id": root_codex, "session_id": root_codex, "cwd": "/workspace" }
                })
            ),
        )
        .unwrap();
        fs::write(
            codex_home
                .join("sessions/2026/11/04")
                .join(format!("rollout-{child_codex}.jsonl")),
            format!(
                "{}\n",
                json!({
                    "type": "session_meta",
                    "payload": {
                        "id": child_codex,
                        "session_id": root_codex,
                        "parent_thread_id": root_codex,
                        "cwd": "/workspace"
                    }
                })
            ),
        )
        .unwrap();

        // Register `root_codex` via `SessionStart` and `child_codex` via `SubagentStart` on `inproc_agent_sock`
        for (ev, payload) in [
            (
                "SessionStart",
                json!({ "session_id": root_codex, "source": "startup", "cwd": "/workspace" }),
            ),
            (
                "SubagentStart",
                json!({ "session_id": root_codex, "agent_id": child_codex, "agent_type": "worker", "turn_id": "t-c10" }),
            ),
        ] {
            let mut c = spawn::command(BIN)
                .args([
                    "register",
                    "codex",
                    "--hook",
                    "--event",
                    ev,
                    "--sock",
                    inproc_agent_sock.to_str().unwrap(),
                ])
                .env("HOME", &run_dir)
                .env("XDG_RUNTIME_DIR", &run_dir)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            use std::io::Write;
            c.stdin
                .as_mut()
                .unwrap()
                .write_all(payload.to_string().as_bytes())
                .unwrap();
            assert_eq!(c.wait().unwrap().code(), Some(0));
        }

        let call_mcp_sidecar_with_meta = |mcp_bin: &str,
                                          tool_name: &str,
                                          arguments: Value,
                                          meta: Value|
         -> Value {
            let mut child = spawn::command(mcp_bin)
                .args([
                    "mcp",
                    "--sessions-dir",
                    node.sessions_dir.to_str().unwrap(),
                    "--xmsg-url",
                    &format!("http://127.0.0.1:{}", node.http_port),
                    "--http-sock",
                    node.http_sock.to_str().unwrap(),
                    "--agent-sock",
                    inproc_agent_sock.to_str().unwrap(),
                ])
                .env("HOME", &run_dir)
                .env("XDG_RUNTIME_DIR", &run_dir)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap_or_else(|e| panic!("failed to spawn {mcp_bin} mcp: {e}"));
            {
                use std::io::Write;
                let stdin = child.stdin.as_mut().unwrap();
                let init = json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": { "name": "c10-oracle", "version": "1.0" }
                    }
                });
                let call = json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": tool_name,
                        "arguments": arguments,
                        "_meta": meta,
                    }
                });
                writeln!(stdin, "{init}").unwrap();
                writeln!(stdin, "{call}").unwrap();
            }
            let out = child.wait_with_output().unwrap();
            let stdout_str = String::from_utf8_lossy(&out.stdout);
            let resp_line = stdout_str
                .lines()
                .find_map(|l| {
                    let v: Value = serde_json::from_str(l).ok()?;
                    (v.get("id") == Some(&json!(2))).then_some(v)
                })
                .unwrap_or_else(|| {
                    panic!(
                        "missing id=2 response from {mcp_bin} mcp on tool {tool_name}; stdout={stdout_str}, stderr={}",
                        String::from_utf8_lossy(&out.stderr)
                    )
                });
            resp_line["result"].clone()
        };

        // 3A. Current `BIN mcp` sidecar succeeds for both Codex root `P` and direct child `P/X`!
        let root_meta = json!({
            "sessionId": root_codex,
            "threadId": root_codex,
            "x-codex-turn-metadata": { "turn_id": "turn-r1" }
        });
        let child_meta = json!({
            "sessionId": root_codex,
            "threadId": child_codex,
            "x-codex-turn-metadata": { "turn_id": "t-c10" }
        });

        let res_root_send = call_mcp_sidecar_with_meta(
            BIN,
            "send",
            json!({ "to": "peer-target", "text": "from codex root" }),
            root_meta.clone(),
        );
        assert_eq!(
            res_root_send["isError"],
            json!(false),
            "C10: current BIN mcp must succeed for Codex root P: {res_root_send}"
        );
        let res_child_send = call_mcp_sidecar_with_meta(
            BIN,
            "send",
            json!({ "to": "peer-target", "text": "from codex child" }),
            child_meta.clone(),
        );
        assert_eq!(
            res_child_send["isError"],
            json!(false),
            "C10: current BIN mcp must succeed for Codex direct child P/X: {res_child_send}"
        );

        // 3B. Pre-HA9-A.codex sidecar (`XMSG_PRE_CODEX_BIN` = `09af11b`)
        // drops `params._meta`, emits an `agent.sock` frame without `codex_session`/`codex_thread`,
        // and is explicitly refused with `not_recipient` naming missing runtime metadata (`_meta`),
        // never falling back to a sole root, forged `as_agent`, or an outer session!
        let pre_codex_bin = std::env::var("XMSG_PRE_CODEX_BIN")
            .ok()
            .filter(|s| !s.trim().is_empty());
        if let Some(ref old_codex_sidecar) = pre_codex_bin {
            for (label, meta_arg, args_val) in [
                (
                    "root",
                    root_meta.clone(),
                    json!({ "to": "peer-target", "text": "from stale pre-codex sidecar root", "as_agent": root_codex }),
                ),
                (
                    "child",
                    child_meta.clone(),
                    json!({ "to": "peer-target", "text": "from stale pre-codex sidecar child", "as_agent": child_codex }),
                ),
            ] {
                let old_res =
                    call_mcp_sidecar_with_meta(old_codex_sidecar, "send", args_val, meta_arg);
                assert_eq!(
                    old_res["isError"],
                    json!(true),
                    "C10: pre-HA9-A.codex sidecar ({old_codex_sidecar}) must be refused on {label} when called under Codex owner: {old_res}"
                );
                let err_text = old_res["content"][0]["text"].as_str().unwrap_or("");
                assert!(
                    err_text.contains("_meta"),
                    "C10: {label} refusal must name missing runtime _meta, got: {err_text}"
                );
            }
            eprintln!(
                "C10: live pre-codex (09af11b) sidecar subprocess check passed (root + child refused with missing _meta)"
            );
        } else {
            eprintln!("XMSG_PRE_CODEX_BIN unset; skipping live pre-codex sidecar subprocess check");
        }
    }
}

#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_darwin_transient_spawn_shadow_settles_on_agy_register() {
    use std::os::unix::io::AsRawFd;

    const HELPER_ENV: &str = "XMSG_TEST_DARWIN_SHADOW_HELPER";
    if std::env::var_os(HELPER_ENV).is_some() {
        let conv = std::env::var("XMSG_TEST_SHADOW_CONV").unwrap();
        let lock_path = PathBuf::from(std::env::var("XMSG_TEST_SHADOW_LOCK").unwrap());
        let register_sock = PathBuf::from(std::env::var("XMSG_TEST_SHADOW_REG_SOCK").unwrap());
        let hold_dir = PathBuf::from(std::env::var("XMSG_TEST_SHADOW_HOLD_DIR").unwrap());

        fs::write(&lock_path, "lock").unwrap();
        let open_lock = presence_lock_rw(&lock_path);
        assert_eq!(
            unsafe { libc::flock(open_lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        let lock_meta = fs::metadata(&lock_path).unwrap();

        // Isolated single-test process: only `shadow_child` can inherit this non-CLOEXEC dup.
        let dup_fd = unsafe { libc::dup(open_lock.as_raw_fd()) };
        assert!(dup_fd >= 0, "dup of open_lock failed");
        let shadow_child = Sleeper(
            Command::new("sleep")
                .arg("60")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn transient shadow child"),
        );
        assert_eq!(unsafe { libc::close(dup_fd) }, 0);

        let hold_file = hold_dir.join("darwin-holder-after-first-scan");
        let entered_file = hold_dir.join("darwin-holder-after-first-scan.entered");
        fs::write(&hold_file, b"").unwrap();

        let reg_child = spawn::command(BIN)
            .args(["register", "agy", "--sock", register_sock.to_str().unwrap()])
            .env("ANTIGRAVITY_CONVERSATION_ID", &conv)
            .env("ANTIGRAVITY_LS_ADDRESS", "127.0.0.1:9999")
            .env("ANTIGRAVITY_CSRF_TOKEN", "csrf-shadow")
            .env_remove("XMSG_AGY_LABEL")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn xmsg register agy");

        let wait_deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !entered_file.exists() {
            assert!(
                std::time::Instant::now() < wait_deadline,
                "daemon never reached darwin-holder-after-first-scan hold seam"
            );
            std::thread::sleep(Duration::from_millis(5));
        }

        let shadow_has_flock = xmsg::process::open_file_vnodes(
            Path::new(xmsg::process::LIVE_PROC_ROOT),
            shadow_child.pid(),
            None,
        )
        .unwrap()
        .iter()
        .any(|v| v.dev == lock_meta.dev() && v.ino == lock_meta.ino() && v.has_flock);
        assert!(
            shadow_has_flock,
            "control failed: transient shadow child did not carry FWASLOCKED during scan 1"
        );

        shadow_child.end();
        fs::remove_file(&hold_file).unwrap();

        let reg_out = reg_child.wait_with_output().unwrap();
        assert_cmd_ok(
            "forced-race agy register after transient shadow clears",
            &reg_out,
        );
        {
            use std::io::{Read, Write};
            println!("DARWIN_SHADOW_REGISTERED");
            std::io::stdout().flush().unwrap();
            let _ = std::io::stdin().read_to_end(&mut Vec::new());
        }
        return;
    }

    let ca = Ca::new();
    let creds_a = ca.issue("spiffe://xf3.test/host/nodea/user/sini");
    let my_exe = std::env::current_exe().unwrap();
    let bin_exe = PathBuf::from(BIN);
    let hold_tmp = tempdir().unwrap();
    let hold_dir = hold_tmp.path();

    let extra_args = vec![
        "--agy-exe".to_string(),
        my_exe.display().to_string(),
        "--agy-exe".to_string(),
        bin_exe.display().to_string(),
    ];
    let (node, _) = start_node_with_bin_and_hold(
        BIN,
        &ca.pem,
        &creds_a,
        json!({}),
        &extra_args,
        false,
        Some(hold_dir),
    )
    .await;

    let conv = "3333cccc-cccc-4ccc-8ccc-cccccccccccc";
    let lock_path = node.presence_dir.join(format!("{conv}.lock"));
    let mut helper = spawn::command(&my_exe)
        .args([
            "--exact",
            "test_darwin_transient_spawn_shadow_settles_on_agy_register",
            "--nocapture",
        ])
        .env(HELPER_ENV, "1")
        .env("XMSG_TEST_SHADOW_CONV", conv)
        .env("XMSG_TEST_SHADOW_LOCK", &lock_path)
        .env("XMSG_TEST_SHADOW_REG_SOCK", &node.register_sock)
        .env("XMSG_TEST_SHADOW_HOLD_DIR", hold_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn isolated darwin shadow helper");

    let mut helper_stdin = helper.stdin.take();
    let mut helper_stdout = std::io::BufReader::new(helper.stdout.take().unwrap());
    let mut seen_registered = false;
    let mut stdout_buf = String::new();
    loop {
        let mut line = String::new();
        use std::io::BufRead;
        let n = helper_stdout.read_line(&mut line).unwrap();
        if n == 0 {
            break;
        }
        stdout_buf.push_str(&line);
        if line.trim() == "DARWIN_SHADOW_REGISTERED" {
            seen_registered = true;
            break;
        }
    }
    if !seen_registered {
        drop(helper_stdin);
        let out = helper.wait_with_output().unwrap();
        panic!(
            "isolated darwin transient shadow helper exited before registering (status={:?})\nSTDOUT:\n{}{}\nSTDERR:\n{}",
            out.status,
            stdout_buf,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
    }

    let (st, listed) = node.http_get("/v1/recipients").await;
    assert_eq!(st, 200, "{listed}");
    let recs = listed["recipients"].as_array().unwrap();
    assert_eq!(recs.len(), 1, "{listed}");
    assert_eq!(recs[0]["address"], format!("{conv}@sini.nodea"));
    assert_eq!(recs[0]["harness"], "agy");

    drop(helper_stdin.take());
    let helper_out = helper.wait_with_output().unwrap();
    assert_cmd_ok("isolated darwin transient shadow helper", &helper_out);
}
