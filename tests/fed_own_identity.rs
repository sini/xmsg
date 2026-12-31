//! Integration tests for durable node-managed federation identity (T1, T5, T6, T7, upgrade).

mod agy_env;
#[path = "support/pair_ready.rs"]
mod pair_ready;
mod short_sock;
#[path = "support/spawn.rs"]
mod spawn;

use agy_env::ScrubAgyEnv;
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use xmsg::fed::generate_self_signed_ed25519_pem;
use xmsg::fed_identity;

const BIN: &str = env!("CARGO_BIN_EXE_xmsg");

struct ChildGuard(Option<tokio::process::Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.start_kill();
        }
    }
}

struct Node {
    tmp: TempDir,
    http_sock: PathBuf,
    register_sock: PathBuf,
    fed_port: Option<u16>,
    svc_name: String,
    stdout: short_sock::StdoutCapture,
    child: ChildGuard,
}

impl Node {
    async fn start_in(
        tmp: TempDir,
        svc_name: &str,
        extra_args: &[String],
        expect_fed: bool,
    ) -> Self {
        let run_dir = tmp.path().join("run");
        let sessions_dir = tmp.path().join("sessions");
        for d in [&run_dir, &sessions_dir] {
            fs::create_dir_all(d).unwrap();
            fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let http_sock = run_dir.join("http.sock");
        let agent_sock = run_dir.join("agent.sock");
        let register_sock = run_dir.join("register.sock");
        let _ = fs::remove_file(&http_sock);
        let _ = fs::remove_file(&agent_sock);
        let _ = fs::remove_file(&register_sock);

        let svc_exe = format!("{svc_name}={}", std::env::current_exe().unwrap().display());
        let mut cmd = spawn::isolated_tokio_command(BIN);
        cmd.scrub_agy_env()
            .env("XDG_RUNTIME_DIR", &run_dir)
            .env("HOME", &run_dir)
            .env("XDG_DATA_HOME", tmp.path().join("data"))
            .env("XDG_CONFIG_HOME", tmp.path().join("config"))
            .env("XDG_STATE_HOME", tmp.path().join("state"))
            .env("RUST_LOG", "info")
            .env_remove("XMSG_HOST_LABEL")
            .args([
                "serve",
                "--listen",
                "127.0.0.1:0",
                "--db-path",
                &tmp.path().join("xmsg.db").display().to_string(),
                "--sessions-dir",
                &sessions_dir.display().to_string(),
                "--register-sock",
                &register_sock.display().to_string(),
                "--agent-sock",
                &agent_sock.display().to_string(),
                "--http-sock",
                &http_sock.display().to_string(),
                "--svc-exe",
                &svc_exe,
            ])
            .args(extra_args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().expect("spawn xmsg serve");
        let stdout = short_sock::StdoutCapture::from_tokio(child.stdout.take().expect("stdout"));

        let mut fed_port = None;
        let mut ready = false;
        for _ in 0..400 {
            if let Ok(Some(status)) = child.try_wait() {
                let mut err = String::new();
                if let Some(mut se) = child.stderr.take() {
                    let _ = se.read_to_string(&mut err).await;
                }
                panic!("xmsg serve exited early ({status}): stderr={err}");
            }
            if expect_fed && fed_port.is_none() {
                fed_port =
                    stdout.try_wait_for_port("bound federation mTLS listener", Duration::ZERO);
            }
            if http_sock.exists() && register_sock.exists() && (!expect_fed || fed_port.is_some()) {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(ready, "node {svc_name} did not become ready in time");

        Self {
            tmp,
            http_sock,
            register_sock,
            fed_port,
            svc_name: svc_name.to_string(),
            stdout,
            child: ChildGuard(Some(child)),
        }
    }

    async fn stop(mut self) -> TempDir {
        if let Some(mut c) = self.child.0.take() {
            let _ = c.kill().await;
            let _ = c.wait().await;
        }
        drop(self.stdout);
        self.tmp
    }

    async fn cli(&self, args: &[&str]) -> std::process::Output {
        let run_dir = self.tmp.path().join("run");
        let mut cmd = spawn::isolated_tokio_command(BIN);
        cmd.scrub_agy_env()
            .env("XDG_RUNTIME_DIR", &run_dir)
            .env("HOME", &run_dir)
            .env("XDG_DATA_HOME", self.tmp.path().join("data"))
            .env("XDG_CONFIG_HOME", self.tmp.path().join("config"))
            .env("XDG_STATE_HOME", self.tmp.path().join("state"))
            .env("XMSG_HTTP_SOCK", &self.http_sock)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd.output().await.expect("run xmsg cli")
    }

    async fn cli_ok(&self, args: &[&str]) -> String {
        let out = self.cli(args).await;
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
        assert!(
            out.status.success(),
            "xmsg {:?} failed ({}):\nstdout: {stdout}\nstderr: {stderr}",
            args,
            out.status
        );
        stdout
    }

    fn state_root(&self) -> PathBuf {
        self.tmp.path().to_path_buf()
    }
}

async fn register_svc(node: &Node) {
    let stream = UnixStream::connect(&node.register_sock).await.unwrap();
    let (r, mut w) = stream.into_split();
    let mut r = BufReader::new(r);
    w.write_all(format!("{}\n", json!({ "harness": "svc", "name": node.svc_name })).as_bytes())
        .await
        .unwrap();
    let mut line = String::new();
    r.read_line(&mut line).await.unwrap();
    let v: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(v["status"], "ok", "svc registration: {v}");
    std::mem::forget((r, w));
}

async fn pair_nodes(a: &Node, b: &Node) -> (String, String) {
    let id_a = a.cli_ok(&["pair", "id"]).await.trim().to_string();
    let id_b = b.cli_ok(&["pair", "id"]).await.trim().to_string();
    let b_addr = format!("127.0.0.1:{}", b.fed_port.unwrap());

    let run_dir_b = b.tmp.path().join("run");
    let sock_b = b.http_sock.clone();
    let id_a_c = id_a.clone();
    let data_b = b.tmp.path().join("data");
    let cfg_b = b.tmp.path().join("config");
    let st_b = b.tmp.path().join("state");
    let acc = tokio::spawn(async move {
        let mut cmd = spawn::isolated_tokio_command(BIN);
        cmd.scrub_agy_env()
            .env("XDG_RUNTIME_DIR", &run_dir_b)
            .env("HOME", &run_dir_b)
            .env("XDG_DATA_HOME", data_b)
            .env("XDG_CONFIG_HOME", cfg_b)
            .env("XDG_STATE_HOME", st_b)
            .env("XMSG_HTTP_SOCK", &sock_b)
            .args(["pair", "accept", &id_a_c, "--target", "*", "--json"]);
        let out = cmd.output().await.unwrap();
        assert!(
            out.status.success(),
            "accept failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    });

    pair_ready::wait_for_responder_intent(&b.http_sock, &id_a).await;
    a.cli_ok(&[
        "pair",
        "start",
        &id_b,
        "--target",
        "*",
        "--address",
        &b_addr,
        "--json",
    ])
    .await;
    acc.await.unwrap();
    (id_a, id_b)
}

#[tokio::test]
async fn oracle1_t1_local_default_and_explicit_fed_listen_without_peers_file() {
    // 1. Default serve (no --fed-listen) binds no federation port and creates no fed.key/fed.crt.
    let tmp_local = tempdir().unwrap();
    fs::set_permissions(tmp_local.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let local = Node::start_in(tmp_local, "local", &[], false).await;
    assert!(!local.state_root().join("fed.key").exists());
    assert!(!local.state_root().join("fed.crt").exists());
    let doc_out = local.cli(&["doctor", "--json"]).await;
    let doc: Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    assert!(doc["pairing.fed_listen"].is_null());
    local.stop().await;

    // 2. serve --fed-listen 127.0.0.1:0 works without --peers-file, prints bound addr, and creates 0600 fed.key + 365d fed.crt.
    let tmp_fed = tempdir().unwrap();
    fs::set_permissions(tmp_fed.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let fed = Node::start_in(
        tmp_fed,
        "fed",
        &["--fed-listen".into(), "127.0.0.1:0".into()],
        true,
    )
    .await;
    let key_path = fed.state_root().join("fed.key");
    let cert_path = fed.state_root().join("fed.crt");
    assert!(key_path.exists());
    assert!(cert_path.exists());
    assert_eq!(
        fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let doc2_out = fed.cli(&["doctor", "--json"]).await;
    let doc2: Value = serde_json::from_slice(&doc2_out.stdout).unwrap();
    let fed_check = doc2["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "pairing.fed_listen")
        .expect("pairing.fed_listen check missing");
    assert!(
        fed_check["message"]
            .as_str()
            .unwrap()
            .contains("127.0.0.1:"),
        "unexpected pairing.fed_listen: {fed_check}"
    );
    assert!(doc2
        .to_string()
        .contains(&fed.tmp.path().display().to_string()));
    fed.stop().await;
}

#[tokio::test]
async fn oracle2_t5_and_oracle3_t6_renewal_and_confirmed_reset_with_connected_peer() {
    let tmp_a = tempdir().unwrap();
    let tmp_b = tempdir().unwrap();
    fs::set_permissions(tmp_a.path(), fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(tmp_b.path(), fs::Permissions::from_mode(0o700)).unwrap();

    let a = Node::start_in(
        tmp_a,
        "alice",
        &["--fed-listen".into(), "127.0.0.1:0".into()],
        true,
    )
    .await;
    let b = Node::start_in(
        tmp_b,
        "bob",
        &["--fed-listen".into(), "127.0.0.1:0".into()],
        true,
    )
    .await;
    register_svc(&a).await;
    register_svc(&b).await;

    let (id_a, id_b) = pair_nodes(&a, &b).await;
    let b_addr = format!("127.0.0.1:{}", b.fed_port.unwrap());

    // T5: renew fed.crt from same fed.key, reload via SIGHUP, and confirm A still connects to B.
    let future = time::OffsetDateTime::now_utc() + time::Duration::days(345);
    let renewed = fed_identity::renew_cert_if_due(
        &a.state_root(),
        "alice",
        future,
        &fed_identity::LifecycleHooks::default(),
    )
    .unwrap()
    .expect("cert should renew within 30 days");
    assert_eq!(
        xmsg::pairing::codec::SpkiDeviceId(renewed.device_id).to_device_id_string(),
        id_a
    );
    if let Some(pid) = a.child.0.as_ref().and_then(|c| c.id()) {
        unsafe {
            libc::kill(pid as i32, libc::SIGHUP);
        }
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    a.cli_ok(&[
        "send",
        "--from",
        "alice",
        &format!("bob@{id_b}"),
        "after-renewal",
        "--json",
    ])
    .await;
    let _ = b_addr;

    // T6: reset without --yes (closed stdin) refuses and keeps id_a & grants.
    let no_yes = a.cli(&["pair", "reset"]).await;
    assert!(!no_yes.status.success());
    assert_eq!(a.cli_ok(&["pair", "id"]).await.trim(), id_a);

    // Block a dummy device so we verify blocks survive reset.
    let dummy_id = xmsg::pairing::codec::SpkiDeviceId([0x42; 32]).to_device_id_string();
    a.cli_ok(&["pair", "block", &dummy_id, "--json"]).await;

    // Verify pairing_peer_addrs has a persisted row from pair_nodes before reset.
    {
        let conn = rusqlite::Connection::open(a.state_root().join("xmsg.db")).unwrap();
        let addr_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM pairing_peer_addrs", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            addr_count, 1,
            "expected 1 pairing_peer_addrs row before reset"
        );
    }

    // Confirmed reset while B is paired -> clears grants and pairing_peer_addrs, preserves blocks, rotates key & closes old connections.
    let reset_json: Value =
        serde_json::from_str(&a.cli_ok(&["pair", "reset", "--yes", "--json"]).await).unwrap();
    assert_eq!(reset_json["reset"], true);
    let new_id_a = reset_json["device_id"].as_str().unwrap().to_string();
    assert_ne!(new_id_a, id_a);

    let plist_after: Value =
        serde_json::from_str(&a.cli_ok(&["pair", "list", "--json"]).await).unwrap();
    assert!(plist_after["grants"].as_array().unwrap().is_empty());
    assert_eq!(plist_after["blocks"].as_array().unwrap().len(), 1);
    {
        let conn = rusqlite::Connection::open(a.state_root().join("xmsg.db")).unwrap();
        let addr_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM pairing_peer_addrs", [], |r| r.get(0))
            .unwrap();
        assert_eq!(addr_count, 0, "pair reset must clear pairing_peer_addrs");
    }

    // Old peer B dialing A under old id_a must fail (key changed & grant cleared).
    let send_old = b
        .cli(&[
            "send",
            "--from",
            "bob",
            &format!("alice@{id_a}"),
            "stale-grant",
            "--json",
        ])
        .await;
    assert!(!send_old.status.success());
    let _ = id_b;

    a.stop().await;
    b.stop().await;
}

#[tokio::test]
async fn oracle4_t7f_missing_key_keeps_local_bus_up_and_allows_reset() {
    let tmp = tempdir().unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let n = Node::start_in(
        tmp,
        "alice",
        &["--fed-listen".into(), "127.0.0.1:0".into()],
        true,
    )
    .await;
    let id1 = n.cli_ok(&["pair", "id"]).await.trim().to_string();
    let tmp = n.stop().await;

    // Delete fed.key while stopped -> restart must keep local bus up with federation off, and NEVER auto-reset.
    let key_path = tmp.path().join("fed.key");
    fs::remove_file(&key_path).unwrap();
    let n2 = Node::start_in(
        tmp,
        "alice",
        &["--fed-listen".into(), "127.0.0.1:0".into()],
        false,
    )
    .await;
    assert!(!n2.state_root().join("fed.key").exists());

    // Local bus works, doctor & pair id report recorded ID + error + recovery.
    n2.cli_ok(&["list", "--json"]).await;
    let pid_out = n2.cli(&["pair", "id", "--json"]).await;
    assert!(pid_out.status.success());
    let pid_json: Value = serde_json::from_slice(&pid_out.stdout).unwrap();
    assert_eq!(pid_json["device_id"], id1);
    assert!(pid_json["federation_error"]
        .as_str()
        .unwrap()
        .contains("xmsg pair reset"));

    // Reset works even while federation is off, minting a new key and setting restart_required=true.
    let reset_out: Value =
        serde_json::from_str(&n2.cli_ok(&["pair", "reset", "--yes", "--json"]).await).unwrap();
    assert_eq!(reset_out["reset"], true);
    assert_eq!(reset_out["restart_required"], true);
    assert_ne!(reset_out["device_id"], id1);
    assert!(n2.state_root().join("fed.key").exists());

    // No federation listener ran, and the daemon still reports the restart it needs.
    assert_eq!(
        restart_state(&n2).await,
        (reset_out["device_id"].clone(), true, true)
    );

    // An ordinary restart keeps the new ID and clears that state.
    let n3 = Node::start_in(
        n2.stop().await,
        "alice",
        &["--fed-listen".into(), "127.0.0.1:0".into()],
        true,
    )
    .await;
    assert_eq!(
        restart_state(&n3).await,
        (reset_out["device_id"].clone(), false, false)
    );
    let pid: Value = serde_json::from_str(&n3.cli_ok(&["pair", "id", "--json"]).await).unwrap();
    assert!(pid["federation_error"].is_null(), "{pid}");
    n3.stop().await;
}

/// The device ID and `restart_required` from `pair id`, and `restart_required` from `doctor`.
async fn restart_state(node: &Node) -> (Value, bool, bool) {
    let pid: Value = serde_json::from_str(&node.cli_ok(&["pair", "id", "--json"]).await).unwrap();
    let db = node.tmp.path().join("xmsg.db").display().to_string();
    let doctor = node.cli(&["doctor", "--db-path", &db, "--json"]).await;
    let doctor: Value = serde_json::from_slice(&doctor.stdout).unwrap();
    let check = doctor["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "pairing.device_id")
        .unwrap_or_else(|| panic!("no pairing.device_id check: {doctor}"));
    let message: Value =
        serde_json::from_str(check["message"].as_str().unwrap()).unwrap_or(Value::Null);
    (
        pid["device_id"].clone(),
        pid["restart_required"] == true,
        message["restart_required"] == true,
    )
}

#[tokio::test]
async fn oracle5_existing_handmade_key_and_peers_json_upgrade_and_external_reset_refusal() {
    let tmp = tempdir().unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let (cert_pem, key_pem, _alice_pin) = generate_self_signed_ed25519_pem("alice").unwrap();
    let (_bob_cert, _bob_key, bob_pin) = generate_self_signed_ed25519_pem("bob").unwrap();
    let ext_cert = tmp.path().join("ext.crt");
    let ext_key = tmp.path().join("ext.key");
    let peers_file = tmp.path().join("peers.json");
    fs::write(&ext_cert, cert_pem).unwrap();
    fs::write(&ext_key, key_pem).unwrap();
    fs::write(
        &peers_file,
        json!({
            "peers": {
                "bob": {
                    "address": "127.0.0.1:7420",
                    "pin": bob_pin
                }
            }
        })
        .to_string(),
    )
    .unwrap();

    let n = Node::start_in(
        tmp,
        "alice",
        &[
            "--fed-listen".into(),
            "127.0.0.1:0".into(),
            "--fed-cert".into(),
            ext_cert.display().to_string(),
            "--fed-key".into(),
            ext_key.display().to_string(),
            "--peers-file".into(),
            peers_file.display().to_string(),
        ],
        true,
    )
    .await;

    // No new fed.key/fed.crt created in state_root; peers.json peer is listed.
    assert!(!n.state_root().join("fed.key").exists());
    assert!(!n.state_root().join("fed.crt").exists());
    let list: Value = serde_json::from_str(&n.cli_ok(&["list", "--json"]).await).unwrap();
    assert!(list["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|node| node["node"] == "bob"));

    // pair reset must refuse on external --fed-cert/--fed-key and say who manages the key.
    let reset_err = n.cli(&["pair", "reset", "--yes", "--json"]).await;
    assert!(!reset_err.status.success());
    let err_txt = String::from_utf8_lossy(&reset_err.stderr);
    assert!(
        err_txt.contains("external --fed-cert/--fed-key"),
        "{err_txt}"
    );
    n.stop().await;
}

#[tokio::test]
async fn oracle6_managed_failure_keeps_local_bus_up() {
    let tmp = tempdir().unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    // Make fed-key.lock a directory inside state_root (db_path.parent() = tmp.path()) so FedKeyLock::acquire fails on real serve.
    fs::create_dir_all(tmp.path().join("fed-key.lock")).unwrap();

    let n = Node::start_in(
        tmp,
        "alice",
        &["--fed-listen".into(), "127.0.0.1:0".into()],
        false,
    )
    .await;
    assert!(n.fed_port.is_none());

    // Local bus is still up: list succeeds, and doctor shows federation off / identity error.
    let list: Value = serde_json::from_str(&n.cli_ok(&["list", "--json"]).await).unwrap();
    assert!(list["nodes"].is_array());
    let doc_out = n.cli(&["doctor", "--json"]).await;
    let doc: Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    let checks = doc["checks"].as_array().unwrap();
    assert!(
        !checks
            .iter()
            .any(|c| c["id"] == "federation.local_certificate" && c["status"] == "pass"),
        "federation must be off: {doc}"
    );
    let id_err = checks
        .iter()
        .find(|c| c["id"] == "pairing.identity_error")
        .unwrap();
    assert_ne!(id_err["message"], json!("null"));
    n.stop().await;
}

#[tokio::test]
async fn oracle7_pair_reset_cli_older_db_without_id_or_key_and_fed_flags_local_only() {
    // Part A: older DB with grants, no recorded ID, and no fed.key -> pair reset CLI works
    let tmp = tempdir().unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    {
        let db = rusqlite::Connection::open(tmp.path().join("xmsg.db")).unwrap();
        db.execute_batch(xmsg::pairing::store::SCHEMA).unwrap();
        db.execute(
            "INSERT INTO pairing_grants (grant_id, issuer, subject, provenance, legacy_predicates, active, activated_at)
             VALUES (?1, ?2, ?3, 'legacy_unilateral', '{}', 1, 1000)",
            rusqlite::params![&[9u8; 16][..], &[7u8; 32][..], &[8u8; 32][..]],
        )
        .unwrap();
    }

    let n = Node::start_in(
        tmp,
        "alice",
        &["--fed-listen".into(), "127.0.0.1:0".into()],
        false,
    )
    .await;
    assert!(n.fed_port.is_none());

    // Run `xmsg pair reset` interactively with "RESET\n" on stdin.
    let mut cmd = spawn::isolated_tokio_command(BIN);
    cmd.scrub_agy_env()
        .env("HOME", n.tmp.path().join("home"))
        .env("XDG_CONFIG_HOME", n.tmp.path().join("cfg"))
        .env("XDG_DATA_HOME", n.tmp.path().join("data"))
        .env("XDG_STATE_HOME", n.tmp.path().join("xdg-state"))
        .env("XDG_RUNTIME_DIR", n.tmp.path().join("run"))
        .env("XMSG_STATE_ROOT", n.state_root())
        .env("XMSG_HTTP_SOCK", &n.http_sock)
        .args(["pair", "reset"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(b"RESET\n").await.unwrap();
    drop(stdin);
    let out = child.wait_with_output().await.unwrap();
    assert!(
        out.status.success(),
        "pair reset failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("<unknown>"), "missing <unknown>: {stderr}");
    assert!(
        stderr.contains(
            "Federation has stopped; restart `xmsg serve` to start federation with this identity."
        ),
        "missing stopped/restart message: {stderr}"
    );
    assert!(n.state_root().join("fed.key").exists());
    assert!(n.state_root().join("fed.crt").exists());
    n.stop().await;

    // Part B: serve with --fed-cert and --fed-key but neither --peers-file nor --fed-listen stays local-only.
    let tmp_b = tempdir().unwrap();
    fs::set_permissions(tmp_b.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let (cert_pem, key_pem, _) = generate_self_signed_ed25519_pem("local-only").unwrap();
    let ext_cert = tmp_b.path().join("ext.crt");
    let ext_key = tmp_b.path().join("ext.key");
    fs::write(&ext_cert, &cert_pem).unwrap();
    fs::write(&ext_key, &key_pem).unwrap();
    fs::set_permissions(&ext_key, fs::Permissions::from_mode(0o600)).unwrap();

    let n_b = Node::start_in(
        tmp_b,
        "local",
        &[
            "--fed-cert".into(),
            ext_cert.display().to_string(),
            "--fed-key".into(),
            ext_key.display().to_string(),
        ],
        false,
    )
    .await;
    let id_out = n_b.cli(&["pair", "id", "--json"]).await;
    assert!(
        !id_out.status.success(),
        "local-only mode must not build federation state"
    );
    let doc_b_out = n_b.cli(&["doctor", "--json"]).await;
    let doc_b: Value = serde_json::from_slice(&doc_b_out.stdout).unwrap();
    assert!(
        !doc_b["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["id"] == "federation.local_certificate" && c["status"] == "pass"),
        "local-only mode must not initialize federation: {doc_b}"
    );
    n_b.stop().await;
}

#[tokio::test]
async fn oracle8_reset_stops_all_outbound_including_pinned_peers_json_and_watcher() {
    let tmp_b = tempdir().unwrap();
    fs::set_permissions(tmp_b.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let b = Node::start_in(
        tmp_b,
        "bob",
        &["--fed-listen".into(), "127.0.0.1:0".into()],
        true,
    )
    .await;
    let b_port = b.fed_port.unwrap();
    let b_id = b.cli_ok(&["pair", "id"]).await.trim().to_string();
    let b_pin = xmsg::pairing::codec::SpkiDeviceId::parse_device_id_string(&b_id)
        .unwrap()
        .0;
    let b_pin_hex = b_pin
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();

    let tmp_a = tempdir().unwrap();
    fs::set_permissions(tmp_a.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let peers_file = tmp_a.path().join("peers.json");
    fs::write(
        &peers_file,
        json!({
            "peers": {
                "bob-pinned": {
                    "address": format!("127.0.0.1:{b_port}"),
                    "pin": format!("sha256:{b_pin_hex}"),
                    "allow": ["send", "list", "replies"]
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    let a = Node::start_in(
        tmp_a,
        "alice",
        &[
            "--fed-listen".into(),
            "127.0.0.1:0".into(),
            "--peers-file".into(),
            peers_file.display().to_string(),
            "--fed-reload-interval-secs".into(),
            "1".into(),
        ],
        true,
    )
    .await;

    register_svc(&a).await;
    register_svc(&b).await;
    let (_a_id, _b_id) = pair_nodes(&a, &b).await;

    // Verify pinned peer send works before reset.
    let send_out: Value = serde_json::from_str(
        &a.cli_ok(&[
            "send",
            "--from",
            "alice",
            "bob@bob-pinned",
            "before-reset",
            "--json",
        ])
        .await,
    )
    .unwrap();
    let msg_id = send_out["message_id"].as_str().unwrap().to_string();

    // Reset A's identity while watcher (1s interval) is active.
    let reset_out: Value =
        serde_json::from_str(&a.cli_ok(&["pair", "reset", "--yes", "--json"]).await).unwrap();
    assert_eq!(reset_out["reset"], json!(true));
    assert_eq!(reset_out["restart_required"], json!(true));

    // Wait >1.5s so CredentialReloader watcher ticks.
    tokio::time::sleep(Duration::from_millis(1500)).await;

    // Outbound send to pinned peers.json peer must fail (not dial with old or watcher-reloaded key).
    let post_send_pinned = a
        .cli(&[
            "send",
            "--from",
            "alice",
            "bob@bob-pinned",
            "after-reset",
            "--json",
        ])
        .await;
    assert!(
        !post_send_pinned.status.success(),
        "outbound send to pinned peer must fail after reset: {}",
        String::from_utf8_lossy(&post_send_pinned.stdout)
    );

    // Outbound reply polling to pinned peers.json peer must also fail.
    let post_replies = a.cli(&["replies", &msg_id, "--json"]).await;
    assert!(
        !post_replies.status.success(),
        "outbound replies poll to pinned peer must fail after reset: {}",
        String::from_utf8_lossy(&post_replies.stdout)
    );

    // B is still healthy and reachable on its own local bus.
    let b_list: Value = serde_json::from_str(&b.cli_ok(&["list", "--json"]).await).unwrap();
    assert!(b_list["nodes"].is_array());

    a.stop().await;
    b.stop().await;
}

#[tokio::test]
async fn oracle9_post_commit_reset_failure_stops_fed_and_recovers_on_restart() {
    let tmp_a = tempdir().unwrap();
    fs::set_permissions(tmp_a.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let tmp_b = tempdir().unwrap();
    fs::set_permissions(tmp_b.path(), fs::Permissions::from_mode(0o700)).unwrap();

    let a = Node::start_in(
        tmp_a,
        "alice",
        &["--fed-listen".into(), "127.0.0.1:0".into()],
        true,
    )
    .await;
    let b = Node::start_in(
        tmp_b,
        "bob",
        &["--fed-listen".into(), "127.0.0.1:0".into()],
        true,
    )
    .await;
    register_svc(&a).await;
    register_svc(&b).await;
    let (id_a, id_b) = pair_nodes(&a, &b).await;

    // Replace fed.crt with a non-empty directory so reset fails AFTER DB commit (on remove_file).
    let cert_path = a.state_root().join("fed.crt");
    fs::remove_file(&cert_path).unwrap();
    fs::create_dir_all(cert_path.join("blocker")).unwrap();

    let reset_out = a.cli(&["pair", "reset", "--yes", "--json"]).await;
    assert!(
        reset_out.status.success(),
        "post-commit failure must still commit and return 200: stderr={}",
        String::from_utf8_lossy(&reset_out.stderr)
    );
    let reset_json: Value = serde_json::from_slice(&reset_out.stdout).unwrap();
    assert_eq!(reset_json["reset"], json!(true));
    assert_eq!(reset_json["committed"], json!(true));
    assert_eq!(reset_json["restart_required"], json!(true));
    assert!(reset_json["federation_error"].is_string());
    let new_id_a = reset_json["device_id"].as_str().unwrap().to_string();
    assert_ne!(new_id_a, id_a);

    // Federation stopped: outbound send from A to B is refused.
    let post_send = a
        .cli(&[
            "send",
            "--from",
            "alice",
            &format!("bob@{id_b}"),
            "blocked",
            "--json",
        ])
        .await;
    assert!(
        !post_send.status.success(),
        "send must be refused after post-commit reset"
    );

    // Clean up blocker dir and restart A -> comes up with new_id_a, and old peer B is refused.
    let tmp_a = a.stop().await;
    fs::remove_dir_all(&cert_path).unwrap();
    let a2 = Node::start_in(
        tmp_a,
        "alice",
        &["--fed-listen".into(), "127.0.0.1:0".into()],
        true,
    )
    .await;
    register_svc(&a2).await;
    assert_eq!(a2.cli_ok(&["pair", "id"]).await.trim(), new_id_a);
    let after_restart_send = a2
        .cli(&[
            "send",
            "--from",
            "alice",
            &format!("bob@{id_b}"),
            "stale-grant",
            "--json",
        ])
        .await;
    assert!(
        !after_restart_send.status.success(),
        "peer paired before reset must be refused"
    );

    a2.stop().await;
    b.stop().await;
}

#[tokio::test]
async fn oracle10_post_reset_before_restart_surfaces_new_id_and_refuses_pairing() {
    let tmp_a = tempdir().unwrap();
    fs::set_permissions(tmp_a.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let a = Node::start_in(
        tmp_a,
        "alice",
        &["--fed-listen".into(), "127.0.0.1:0".into()],
        true,
    )
    .await;

    let id1 = a.cli_ok(&["pair", "id"]).await.trim().to_string();
    assert!(id1.starts_with("xmsg-spki1:"));

    // 1. `pair reset --yes` (non-JSON) prints both the old ID and the new ID.
    let reset1 = a.cli(&["pair", "reset", "--yes"]).await;
    assert!(
        reset1.status.success(),
        "first pair reset --yes failed: stderr={}",
        String::from_utf8_lossy(&reset1.stderr)
    );
    let reset1_stdout = String::from_utf8_lossy(&reset1.stdout).to_string();
    let reset1_stderr = String::from_utf8_lossy(&reset1.stderr).to_string();
    let id2 = reset1_stdout.trim().to_string();
    assert!(id2.starts_with("xmsg-spki1:"));
    assert_ne!(id2, id1);
    assert!(
        reset1_stdout.contains(&id1) || reset1_stderr.contains(&id1),
        "pair reset --yes must print old ID {id1}; stdout={reset1_stdout:?} stderr={reset1_stderr:?}"
    );
    assert!(
        reset1_stderr.to_ascii_lowercase().contains("restart"),
        "pair reset --yes must mention restart; stderr={reset1_stderr:?}"
    );

    // 2. Before restart, `pair id` (human and JSON) returns id2 and says restart is needed.
    let pid_human = a.cli(&["pair", "id"]).await;
    assert!(pid_human.status.success());
    assert_eq!(String::from_utf8_lossy(&pid_human.stdout).trim(), id2);
    assert!(
        String::from_utf8_lossy(&pid_human.stderr)
            .to_ascii_lowercase()
            .contains("restart"),
        "pair id must say restart is needed; stderr={}",
        String::from_utf8_lossy(&pid_human.stderr)
    );

    let pid_json: Value = serde_json::from_str(&a.cli_ok(&["pair", "id", "--json"]).await).unwrap();
    assert_eq!(pid_json["device_id"], json!(id2));
    assert_eq!(pid_json["restart_required"], json!(true));

    // 3. Before restart, `doctor --json` returns id2 and says restart is needed.
    let db_str = a.tmp.path().join("xmsg.db").display().to_string();
    let doc_out = a.cli(&["doctor", "--db-path", &db_str, "--json"]).await;
    let doc_json: Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    let dev_check = doc_json["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "pairing.device_id")
        .expect("pairing.device_id check present");
    let dev_msg: Value = serde_json::from_str(dev_check["message"].as_str().unwrap()).unwrap();
    assert_eq!(dev_msg["device_id"], json!(id2));
    assert_eq!(dev_msg["restart_required"], json!(true));
    assert!(
        dev_msg["message"]
            .as_str()
            .unwrap()
            .to_ascii_lowercase()
            .contains("restart"),
        "doctor pairing.device_id must say restart is needed: {dev_msg}"
    );

    // 4. Before restart, `pair start` and `pair accept` are refused with "restart required" and store nothing.
    let dummy_peer = "xmsg-spki1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let start_out = a
        .cli(&[
            "pair",
            "start",
            dummy_peer,
            "--profile",
            "owner-device",
            "--address",
            "127.0.0.1:1",
            "--json",
        ])
        .await;
    assert!(
        !start_out.status.success(),
        "pair start must fail before restart"
    );
    let start_msg = format!(
        "{}{}",
        String::from_utf8_lossy(&start_out.stdout),
        String::from_utf8_lossy(&start_out.stderr)
    );
    assert!(
        start_msg.to_ascii_lowercase().contains("restart required"),
        "pair start must mention 'restart required', got: {start_msg}"
    );

    let accept_out = a
        .cli(&[
            "pair",
            "accept",
            dummy_peer,
            "--profile",
            "owner-device",
            "--json",
        ])
        .await;
    assert!(
        !accept_out.status.success(),
        "pair accept must fail before restart"
    );
    let accept_msg = format!(
        "{}{}",
        String::from_utf8_lossy(&accept_out.stdout),
        String::from_utf8_lossy(&accept_out.stderr)
    );
    assert!(
        accept_msg.to_ascii_lowercase().contains("restart required"),
        "pair accept must mention 'restart required', got: {accept_msg}"
    );

    let conn = rusqlite::Connection::open(a.tmp.path().join("xmsg.db")).unwrap();
    let intent_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM pairing_intents", [], |r| r.get(0))
        .unwrap();
    assert_eq!(intent_count, 0, "refused start/accept must store nothing");

    // 5. A second `pair reset --yes --json` before restart works from id2 -> id3.
    let reset2_json: Value =
        serde_json::from_str(&a.cli_ok(&["pair", "reset", "--yes", "--json"]).await).unwrap();
    assert_eq!(reset2_json["reset"], json!(true));
    assert_eq!(reset2_json["old_device_id"], json!(id2));
    let id3 = reset2_json["device_id"].as_str().unwrap().to_string();
    assert_ne!(id3, id2);
    assert_ne!(id3, id1);

    let pid_after: Value =
        serde_json::from_str(&a.cli_ok(&["pair", "id", "--json"]).await).unwrap();
    assert_eq!(pid_after["device_id"], json!(id3));
    assert_eq!(pid_after["restart_required"], json!(true));

    a.stop().await;
}
