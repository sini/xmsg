//! Integration tests for local paired-peer aliases (`--name`, `pairing_aliases`),
//! command-time collision/race refusals, runtime collision resolution, name lifecycle,
//! and reply/outbox isolation across alias reuse (T3, T4).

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
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::UnixStream;
use xmsg::fed::generate_self_signed_ed25519_pem;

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
    fed_port: u16,
    register_sock: PathBuf,
    svc_name: String,
    pin: String,
    stdout: short_sock::StdoutCapture,
    child: ChildGuard,
}

impl Node {
    async fn start_in(tmp: TempDir, svc_name: &str, fixed_fed_port: Option<u16>) -> Self {
        let run_dir = tmp.path().join("run");
        let sessions_dir = tmp.path().join("sessions");
        for d in [&run_dir, &sessions_dir] {
            fs::create_dir_all(d).unwrap();
            fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let cert_path = tmp.path().join("cert.pem");
        let key_path = tmp.path().join("key.pem");
        let pin_path = tmp.path().join("pin.txt");
        if !cert_path.exists() {
            let (cert, key, pin) = generate_self_signed_ed25519_pem(svc_name).unwrap();
            fs::write(&cert_path, cert).unwrap();
            fs::write(&key_path, key).unwrap();
            fs::write(&pin_path, &pin).unwrap();
        }
        let pin = fs::read_to_string(&pin_path).unwrap().trim().to_string();
        let peers_path = tmp.path().join("peers.json");
        if !peers_path.exists() {
            fs::write(&peers_path, r#"{"peers": {}}"#).unwrap();
        }

        let http_sock = run_dir.join("http.sock");
        let agent_sock = run_dir.join("agent.sock");
        let register_sock = run_dir.join("register.sock");
        let _ = fs::remove_file(&http_sock);
        let _ = fs::remove_file(&agent_sock);
        let _ = fs::remove_file(&register_sock);

        let fed_bind = match fixed_fed_port {
            Some(p) => format!("127.0.0.1:{p}"),
            None => "127.0.0.1:0".to_string(),
        };
        let svc_exe = format!("{svc_name}={}", std::env::current_exe().unwrap().display());

        let mut cmd = spawn::isolated_tokio_command(BIN);
        cmd.scrub_agy_env()
            .env("XDG_RUNTIME_DIR", &run_dir)
            .env("XDG_STATE_HOME", tmp.path().join("state"))
            .env("XDG_CONFIG_HOME", tmp.path().join("config"))
            .env("HOME", &run_dir)
            .env("RUST_LOG", "info")
            .env_remove("XMSG_HOST_LABEL")
            .args([
                "serve",
                "--listen",
                "127.0.0.1:0",
                "--db-path",
                &tmp.path().join("node.db").display().to_string(),
                "--sessions-dir",
                &sessions_dir.display().to_string(),
                "--register-sock",
                &register_sock.display().to_string(),
                "--agent-sock",
                &agent_sock.display().to_string(),
                "--http-sock",
                &http_sock.display().to_string(),
                "--peers-file",
                &peers_path.display().to_string(),
                "--fed-cert",
                &cert_path.display().to_string(),
                "--fed-key",
                &key_path.display().to_string(),
                "--fed-listen",
                &fed_bind,
                "--svc-exe",
                &svc_exe,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().expect("spawn xmsg serve");
        let stdout = short_sock::StdoutCapture::from_tokio(child.stdout.take().expect("stdout"));

        let mut fed_port = None;
        let mut ready = false;
        for _ in 0..600 {
            if let Ok(Some(status)) = child.try_wait() {
                let mut err = String::new();
                if let Some(mut se) = child.stderr.take() {
                    use tokio::io::AsyncReadExt;
                    let _ = se.read_to_string(&mut err).await;
                }
                panic!("xmsg serve exited early ({status}): {err}");
            }
            if fed_port.is_none() {
                fed_port =
                    stdout.try_wait_for_port("bound federation mTLS listener", Duration::ZERO);
            }
            if let Some(fp) = fed_port {
                if http_sock.exists()
                    && register_sock.exists()
                    && tokio::net::TcpStream::connect(("127.0.0.1", fp))
                        .await
                        .is_ok()
                {
                    ready = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(ready, "node {svc_name} did not become ready in time");

        Self {
            tmp,
            http_sock,
            fed_port: fed_port.unwrap(),
            register_sock,
            svc_name: svc_name.to_string(),
            pin,
            stdout,
            child: ChildGuard(Some(child)),
        }
    }

    async fn start(svc_name: &str) -> Self {
        let tmp = tempdir().unwrap();
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        Self::start_in(tmp, svc_name, None).await
    }

    async fn stop(mut self) -> (TempDir, String, u16) {
        let fp = self.fed_port;
        let svc_name = self.svc_name.clone();
        if let Some(mut c) = self.child.0.take() {
            let _ = c.kill().await;
            let _ = c.wait().await;
        }
        drop(self.stdout);
        (self.tmp, svc_name, fp)
    }

    async fn reload_peers(&self, peers_json: &str) {
        const RELOAD_LOG: &str = "successfully reloaded federation TLS credentials and peers";
        let before = self.stdout.line_count_containing(RELOAD_LOG);
        fs::write(self.tmp.path().join("peers.json"), peers_json).unwrap();
        let pid = self
            .child
            .0
            .as_ref()
            .and_then(|ch| ch.id())
            .expect("node process pid");
        unsafe { libc::kill(pid as i32, libc::SIGHUP) };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while tokio::time::Instant::now() < deadline {
            if self.stdout.line_count_containing(RELOAD_LOG) > before {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!(
            "node {} did not log reload within 30s; stdout:\n{}",
            self.svc_name,
            self.stdout.snapshot()
        );
    }

    async fn restart(self) -> Self {
        let (tmp, svc_name, fp) = self.stop().await;
        Self::start_in(tmp, &svc_name, Some(fp)).await
    }

    fn fed_addr(&self) -> String {
        format!("127.0.0.1:{}", self.fed_port)
    }

    async fn cli(&self, args: &[&str]) -> std::process::Output {
        let run_dir = self.tmp.path().join("run");
        let mut cmd = spawn::isolated_tokio_command(BIN);
        cmd.scrub_agy_env()
            .env("XDG_RUNTIME_DIR", &run_dir)
            .env("XDG_STATE_HOME", self.tmp.path().join("state"))
            .env("XDG_CONFIG_HOME", self.tmp.path().join("config"))
            .env("HOME", &run_dir)
            .env("XMSG_HTTP_SOCK", &self.http_sock)
            .args(args)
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

    async fn pair_id(&self) -> String {
        self.cli_ok(&["pair", "id"]).await.trim().to_string()
    }
}

async fn register_svc(node: &Node) -> (BufReader<OwnedReadHalf>, OwnedWriteHalf) {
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
    (r, w)
}

async fn poll_and_reply(
    r: &mut BufReader<OwnedReadHalf>,
    w: &mut OwnedWriteHalf,
    reply_text: &str,
) -> String {
    w.write_all(format!("{}\n", json!({ "action": "poll", "waitSecs": 10 })).as_bytes())
        .await
        .unwrap();
    let mut line = String::new();
    r.read_line(&mut line).await.unwrap();
    let v: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(v["action"], "deliver", "expected delivery, got {v}");
    let msg_id = v["messageId"].as_str().unwrap().to_string();
    let ack = json!({ "action": "ack", "messageId": msg_id });
    w.write_all(format!("{ack}\n").as_bytes()).await.unwrap();
    let mut ack_line = String::new();
    r.read_line(&mut ack_line).await.unwrap();

    let reply = json!({ "action": "reply", "messageId": msg_id, "text": reply_text });
    w.write_all(format!("{reply}\n").as_bytes()).await.unwrap();
    let mut rep_line = String::new();
    r.read_line(&mut rep_line).await.unwrap();
    let rep_v: Value = serde_json::from_str(&rep_line).unwrap();
    assert_eq!(rep_v["status"], "ok", "svc reply failed: {rep_v}");
    msg_id
}

async fn send_and_wait_reply(node: &Node, to: &str, text: &str, expected_reply: &str) -> String {
    let send_out = node
        .cli_ok(&["send", "--from", &node.svc_name, to, text, "--json"])
        .await;
    let send_json: Value = serde_json::from_str(&send_out).unwrap();
    let msg_id = send_json["message_id"]
        .as_str()
        .expect("message_id in send output")
        .to_string();

    let replies_out = node
        .cli_ok(&["replies", &msg_id, "--wait", "10", "--json"])
        .await;
    assert!(
        replies_out.contains(expected_reply),
        "expected reply '{expected_reply}' in replies output: {replies_out}"
    );
    msg_id
}

async fn pair_named(
    initiator: &Node,
    responder: &Node,
    init_id: &str,
    resp_id: &str,
    init_name_on_resp: &str,
    resp_name_on_init: &str,
    expires: Option<&str>,
) {
    let sock_r = responder.http_sock.clone();
    let run_r = responder.tmp.path().join("run");
    let init_id_c = init_id.to_string();
    let init_addr_c = initiator.fed_addr();
    let resp_name_c = init_name_on_resp.to_string();
    let exp_r = expires.map(str::to_string);
    let acc = tokio::spawn(async move {
        let mut cmd = spawn::isolated_tokio_command(BIN);
        cmd.scrub_agy_env()
            .env("XDG_RUNTIME_DIR", &run_r)
            .env("HOME", &run_r)
            .env("XMSG_HTTP_SOCK", &sock_r);
        let mut args = vec![
            "pair".to_string(),
            "accept".to_string(),
            init_id_c,
            "--profile".to_string(),
            "owner-device".to_string(),
            "--address".to_string(),
            init_addr_c,
            "--name".to_string(),
            resp_name_c,
            "--json".to_string(),
        ];
        if let Some(e) = exp_r {
            args.push("--expires".to_string());
            args.push(e);
        }
        let out = cmd.args(&args).output().await.unwrap();
        assert!(
            out.status.success(),
            "pair accept failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    });
    pair_ready::wait_for_responder_intent(&responder.http_sock, init_id).await;
    let resp_addr_owned = responder.fed_addr();
    let mut start_args = vec![
        "pair",
        "start",
        resp_id,
        "--profile",
        "owner-device",
        "--address",
        &resp_addr_owned,
        "--name",
        resp_name_on_init,
        "--json",
    ];
    let exp_owned = expires.map(str::to_string);
    if let Some(ref e) = exp_owned {
        start_args.push("--expires");
        start_args.push(e);
    }
    initiator.cli_ok(&start_args).await;
    acc.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oracle1_t3_named_pairing_list_send_replies_restart_and_locality() {
    let mut a = Node::start("alice").await;
    let mut b = Node::start("bob").await;
    let id_a = a.pair_id().await;
    let id_b = b.pair_id().await;

    // Doctor sanity on scratch isolation.
    let doc_out = a
        .cli(&[
            "doctor",
            "--json",
            "--db-path",
            &a.tmp.path().join("node.db").display().to_string(),
        ])
        .await;
    let doc_a = String::from_utf8_lossy(&doc_out.stdout);
    assert!(doc_a.contains("daemon.health"), "doctor --json: {doc_a}");

    pair_named(&a, &b, &id_a, &id_b, "mac-a", "mac-b", None).await;

    // Local-only: A's pair list shows mac-b (not mac-a), B's pair list shows mac-a (not mac-b).
    let plist_a = a.cli_ok(&["pair", "list", "--json"]).await;
    let plist_b = b.cli_ok(&["pair", "list", "--json"]).await;
    assert!(plist_a.contains("mac-b") && plist_a.contains(&id_b) && !plist_a.contains("mac-a"));
    assert!(plist_b.contains("mac-a") && plist_b.contains(&id_a) && !plist_b.contains("mac-b"));

    // Plain `list` shows both alias and full ID; `list --node <alias>` works.
    let list_a = a.cli_ok(&["list", "--json"]).await;
    let list_b = b.cli_ok(&["list", "--json"]).await;
    assert!(
        list_a.contains("mac-b") && list_a.contains(&id_b),
        "{list_a}"
    );
    assert!(
        list_b.contains("mac-a") && list_b.contains(&id_a),
        "{list_b}"
    );
    a.cli_ok(&["list", "--node", "mac-b", "--json"]).await;
    b.cli_ok(&["list", "--node", "mac-a", "--json"]).await;

    // Send and replies --wait by name both ways.
    let (mut ar, mut aw) = register_svc(&a).await;
    let (mut br, mut bw) = register_svc(&b).await;

    let b_rep = tokio::spawn(async move {
        poll_and_reply(&mut br, &mut bw, "pong-b-1").await;
        (b, br, bw)
    });
    send_and_wait_reply(&a, "bob@mac-b", "ping-1", "pong-b-1").await;
    let (b_ret, br, bw) = b_rep.await.unwrap();
    b = b_ret;

    let a_rep = tokio::spawn(async move {
        poll_and_reply(&mut ar, &mut aw, "pong-a-1").await;
        (a, ar, aw)
    });
    send_and_wait_reply(&b, "alice@mac-a", "ping-2", "pong-a-1").await;
    let (a_ret, ar, aw) = a_rep.await.unwrap();
    drop((ar, aw, br, bw));
    a = a_ret;

    // Restart both daemons and repeat both ways by name.
    a = a.restart().await;
    b = b.restart().await;
    let (mut ar2, mut aw2) = register_svc(&a).await;
    let (mut br2, mut bw2) = register_svc(&b).await;

    let b_rep2 = tokio::spawn(async move {
        poll_and_reply(&mut br2, &mut bw2, "pong-b-2").await;
        (b, br2, bw2)
    });
    send_and_wait_reply(&a, "bob@mac-b", "ping-3", "pong-b-2").await;
    let (b_ret2, _br2, _bw2) = b_rep2.await.unwrap();
    b = b_ret2;

    let a_rep2 = tokio::spawn(async move {
        poll_and_reply(&mut ar2, &mut aw2, "pong-a-2").await;
        (a, ar2, aw2)
    });
    send_and_wait_reply(&b, "alice@mac-a", "ping-4", "pong-a-2").await;
    let (_a_ret2, _ar2, _aw2) = a_rep2.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oracle2_t4_collision_refuses_name_allows_same_key_and_id_and_preserves_queued() {
    let mut a = Node::start("alice").await;
    let mut b = Node::start("bob").await;
    let c = Node::start("carol").await;
    let id_a = a.pair_id().await;
    let id_b = b.pair_id().await;

    pair_named(&a, &b, &id_a, &id_b, "mac-a", "mac-b", None).await;
    let (mut br, mut bw) = register_svc(&b).await;

    // Seed one message to B so we can test `replies <msg_id>` later.
    let b_rep = tokio::spawn(async move {
        poll_and_reply(&mut br, &mut bw, "seed-reply").await;
        (b, br, bw)
    });
    let seed_msg_id = send_and_wait_reply(&a, "bob@mac-b", "seed", "seed-reply").await;
    let (b_ret, br, bw) = b_rep.await.unwrap();
    drop((br, bw));
    b = b_ret;

    // Stop B, send a message by name `bob@mac-b` with an idempotency key while B is offline.
    let (tmp_b, svc_b, fp_b) = b.stop().await;
    let _queued_resp = a
        .cli(&[
            "send",
            "--from",
            "alice",
            "bob@mac-b",
            "queued-before-collision",
            "--idempotency-key",
            "k-queued-collision",
        ])
        .await;
    {
        let conn_a = rusqlite::Connection::open(a.tmp.path().join("node.db")).unwrap();
        let queued_peer: String = conn_a
            .query_row(
                "SELECT peer FROM outbound ORDER BY created_at DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            queued_peer, id_b,
            "outbound record queued by alias must store the device ID"
        );
    }

    // Write colliding `peers.json` entry `mac-b` with C's different pin, and restart A.
    fs::write(
        a.tmp.path().join("peers.json"),
        serde_json::to_string_pretty(&json!({
            "peers": {
                "mac-b": {
                    "address": c.fed_addr(),
                    "pin": format!("sha256:{}", c.pin),
                    "allow": ["send", "reply", "list"]
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    a = a.restart().await;
    let b = Node::start_in(tmp_b, &svc_b, Some(fp_b)).await;
    let (mut br2, mut bw2) = register_svc(&b).await;
    let (mut cr, mut cw) = register_svc(&c).await;

    // Live + post-restart: send and list --node by `mac-b` refuse and name BOTH identities.
    for (args, what) in [
        (
            vec!["send", "--from", "alice", "bob@mac-b", "blocked"],
            "send",
        ),
        (vec!["list", "--node", "mac-b", "--json"], "list --node"),
    ] {
        let out = a.cli(&args).await;
        assert!(!out.status.success(), "{what} by colliding name must fail");
        let err = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            err.contains(&id_b) && err.contains(&c.pin),
            "{what} error must name both identities ({id_b} and {}): {err}",
            c.pin
        );
    }
    let _ = seed_msg_id;

    // C must never receive anything.
    cw.write_all(format!("{}\n", json!({ "action": "poll", "waitSecs": 1 })).as_bytes())
        .await
        .unwrap();
    let mut c_line = String::new();
    cr.read_line(&mut c_line).await.unwrap();
    assert!(
        !c_line.contains("deliver"),
        "C must not receive message: {c_line}"
    );

    // Full ID `bob@<id_b>` still delivers!
    let mut saw_direct = false;
    let b_recv = tokio::spawn(async move {
        for _ in 0..2 {
            if saw_direct {
                break;
            }
            bw2.write_all(format!("{}\n", json!({ "action": "poll", "waitSecs": 5 })).as_bytes())
                .await
                .unwrap();
            let mut l = String::new();
            br2.read_line(&mut l).await.unwrap();
            let v: Value = serde_json::from_str(&l).unwrap();
            if v["action"] == "deliver" {
                let body = v["text"].as_str().unwrap_or("");
                if body == "via-full-id" {
                    saw_direct = true;
                }
                let mid = v["messageId"].as_str().unwrap();
                bw2.write_all(
                    format!("{}\n", json!({ "action": "ack", "messageId": mid })).as_bytes(),
                )
                .await
                .unwrap();
                let mut ack_l = String::new();
                br2.read_line(&mut ack_l).await.unwrap();
            }
        }
        saw_direct
    });
    a.cli_ok(&[
        "send",
        "--from",
        "alice",
        &format!("bob@{id_b}"),
        "via-full-id",
    ])
    .await;
    let sd = b_recv.await.unwrap();
    assert!(sd, "full device ID must deliver during name collision");

    // Same key under the same name in peers.json is NOT a collision.
    fs::write(
        a.tmp.path().join("peers.json"),
        serde_json::to_string_pretty(&json!({
            "peers": {
                "mac-b": {
                    "address": b.fed_addr(),
                    "pin": format!("sha256:{}", b.pin),
                    "allow": ["send", "reply", "list"]
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    a = a.restart().await;
    a.cli_ok(&["list", "--node", "mac-b", "--json"]).await;

    // Once B is blocked, full ID is refused even with peers.json present.
    a.cli_ok(&["pair", "block", &id_b, "--json"]).await;
    let after_blk = a
        .cli(&[
            "send",
            "--from",
            "alice",
            &format!("bob@{id_b}"),
            "after-block",
        ])
        .await;
    assert!(
        !after_blk.status.success(),
        "blocked full ID must be refused"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oracle3_command_time_refusals_case_sensitivity_and_concurrent_race() {
    let a = Node::start("alice").await;
    let b = Node::start("bob").await;
    let c = Node::start("carol").await;
    let d = Node::start("dave").await;
    let id_a = a.pair_id().await;
    let id_b = b.pair_id().await;
    let id_c = c.pair_id().await;
    let id_d = d.pair_id().await;

    // Add a peers.json entry on A so we can test peers.json collision at command time.
    fs::write(
        a.tmp.path().join("peers.json"),
        serde_json::to_string_pretty(&json!({
            "peers": {
                "existing-peer": {
                    "address": "127.0.0.1:9",
                    "pin": format!("sha256:{}", d.pin),
                    "allow": ["send"]
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let a = a.restart().await;

    // Get A's own node name from `doctor --json` or `list --json`.
    let list_json: Value = serde_json::from_str(&a.cli_ok(&["list", "--json"]).await).unwrap();
    let own_node = list_json["nodes"][0]["node"].as_str().unwrap().to_string();

    for bad_name in [
        "",
        "bad name",
        "bad\nname",
        "bad@name",
        "bad/name",
        &id_b,
        "abcdefghijklmnop", // 16 base32 chars: is_key_name_shaped
        &own_node,
        "existing-peer",
    ] {
        let out_st = a
            .cli(&[
                "pair",
                "start",
                &id_b,
                "--target",
                "*",
                "--address",
                &b.fed_addr(),
                "--name",
                bad_name,
            ])
            .await;
        assert!(
            !out_st.status.success(),
            "pair start must refuse '{bad_name}'"
        );
        let err_st = String::from_utf8_lossy(&out_st.stderr);
        assert!(
            err_st.contains("pairing.invalid_alias"),
            "expected pairing.invalid_alias for '{bad_name}', got: {err_st}"
        );
    }

    // Verify 0 intents, 0 manual grants, 0 aliases, 0 reservations after all refusals.
    let conn_a = rusqlite::Connection::open(a.tmp.path().join("node.db")).unwrap();
    for (tbl, query) in [
        ("pairing_intents", "SELECT COUNT(*) FROM pairing_intents"),
        (
            "pairing_grants",
            "SELECT COUNT(*) FROM pairing_grants WHERE provenance = 'manual_authenticated_oob'",
        ),
        ("pairing_aliases", "SELECT COUNT(*) FROM pairing_aliases"),
        (
            "pairing_alias_reservations",
            "SELECT COUNT(*) FROM pairing_alias_reservations",
        ),
    ] {
        let cnt: i64 = conn_a.query_row(query, [], |r| r.get(0)).unwrap();
        assert_eq!(cnt, 0, "{tbl} must have 0 rows after refusals");
    }
    drop(conn_a);

    // Case-insensitivity: "MacB" is stored lowercase and "macb" for C is refused.
    pair_named(&a, &b, &id_a, &id_b, "mac-a", "MacB", None).await;
    let dup_case = a
        .cli(&[
            "pair",
            "start",
            &id_c,
            "--target",
            "*",
            "--address",
            &c.fed_addr(),
            "--name",
            "macb",
        ])
        .await;
    assert!(
        !dup_case.status.success(),
        "case-variant alias must be refused"
    );
    let dup_case_err = String::from_utf8_lossy(&dup_case.stderr);
    assert!(dup_case_err.contains(&id_b), "{dup_case_err}");
    assert!(
        dup_case_err.contains("xmsg pair remove") && dup_case_err.contains("xmsg pair block"),
        "{dup_case_err}"
    );

    // Existing alias collision on D.
    let dup = a
        .cli(&[
            "pair",
            "start",
            &id_d,
            "--target",
            "*",
            "--address",
            &d.fed_addr(),
            "--name",
            "MacB",
        ])
        .await;
    assert!(!dup.status.success(), "duplicate alias must be refused");

    // Concurrent race: B (already has MacB) vs two new intents on A racing for "race-name".
    // Start a pending responder intent on A for D with --name race-name, then race C with --name race-name.
    let sock_a = a.http_sock.clone();
    let run_a = a.tmp.path().join("run");
    let id_d_c = id_d.clone();
    let race_winner = tokio::spawn(async move {
        let mut cmd = spawn::isolated_tokio_command(BIN);
        cmd.scrub_agy_env()
            .env("XDG_RUNTIME_DIR", &run_a)
            .env("HOME", &run_a)
            .env("XMSG_HTTP_SOCK", &sock_a)
            .args([
                "pair",
                "accept",
                &id_d_c,
                "--target",
                "*",
                "--name",
                "race-name",
                "--no-wait",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd.output().await.unwrap()
    });
    pair_ready::wait_for_responder_intent(&a.http_sock, &id_d).await;
    let race_loser = a
        .cli(&[
            "pair",
            "start",
            &id_c,
            "--target",
            "*",
            "--address",
            &c.fed_addr(),
            "--name",
            "race-name",
        ])
        .await;
    let _ = race_winner.await.unwrap();
    assert!(
        !race_loser.status.success(),
        "losing racer must be refused before ceremony"
    );
    let loser_err = String::from_utf8_lossy(&race_loser.stderr);
    assert!(
        loser_err.contains("pairing.invalid_alias"),
        "losing racer must fail with pairing.invalid_alias: {loser_err}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oracle4_name_life_and_old_reply_and_outbox_isolation() {
    let a = Node::start("alice").await;
    let b = Node::start("bob").await;
    let c = Node::start("carol").await;
    let id_a = a.pair_id().await;
    let id_b = b.pair_id().await;
    let id_c = c.pair_id().await;

    // Pair A <-> B with A naming B "shared-mac".
    pair_named(&a, &b, &id_a, &id_b, "mac-a", "shared-mac", None).await;
    let (_br, _bw) = register_svc(&b).await;
    let old_b_send: Value = serde_json::from_str(
        &a.cli_ok(&[
            "send",
            "--from",
            "alice",
            "bob@shared-mac",
            "to-old-b",
            "--json",
        ])
        .await,
    )
    .unwrap();
    let old_b_msg_id = old_b_send["message_id"].as_str().unwrap().to_string();

    // Stop B, queue a message to "shared-mac" while B is offline.
    let (_tmp_b, _svc_b, _fp_b) = b.stop().await;
    let _queued_resp = a
        .cli(&[
            "send",
            "--from",
            "alice",
            "bob@shared-mac",
            "queued-for-b",
            "--idempotency-key",
            "k-old-b-queued",
        ])
        .await;
    {
        let conn_a = rusqlite::Connection::open(a.tmp.path().join("node.db")).unwrap();
        let queued_peer: String = conn_a
            .query_row(
                "SELECT peer FROM outbound ORDER BY created_at DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(queued_peer, id_b, "outbound must store B's device ID");
    }

    // Remove B's grant on A -> alias is freed.
    let plist: Value = serde_json::from_str(&a.cli_ok(&["pair", "list", "--json"]).await).unwrap();
    let gid_b = plist["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["peer_id"] == id_b)
        .unwrap()["grant_id"]
        .as_str()
        .unwrap()
        .to_string();
    a.cli_ok(&["pair", "remove", &gid_b, "--json"]).await;

    // Pair A <-> C with A naming C "shared-mac".
    pair_named(&a, &c, &id_a, &id_c, "mac-a-c", "shared-mac", None).await;
    let (mut cr, mut cw) = register_svc(&c).await;

    // Poll C: C must NOT receive the queued message that was sent to "shared-mac" when B held it!
    cw.write_all(format!("{}\n", json!({ "action": "poll", "waitSecs": 1 })).as_bytes())
        .await
        .unwrap();
    let mut c_line = String::new();
    cr.read_line(&mut c_line).await.unwrap();
    assert!(
        !c_line.contains("queued-for-b"),
        "C must never receive message queued for old B: {c_line}"
    );

    // Replying/polling replies on A's old message from B must NOT go to C.
    let old_rep = a
        .cli(&["replies", &old_b_msg_id, "--wait", "1", "--json"])
        .await;
    assert!(
        !old_rep.status.success(),
        "old message from removed B must not poll C"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oracle5_name_fixes_a_through_f() {
    let a = Node::start("alice").await;
    let b = Node::start("bob").await;
    let c = Node::start("carol").await;
    let id_a = a.pair_id().await;
    let id_b = b.pair_id().await;
    let id_c = c.pair_id().await;

    // Oracle A1 & B: dot ("hub.c") and Cyrillic ("b\u{043e}b") are refused by the format rule.
    for bad in ["hub.c", "b\u{043e}b", "-lead", ""] {
        let name_arg = format!("--name={bad}");
        let res = a
            .cli(&[
                "pair",
                "accept",
                &id_b,
                "--target",
                "*",
                &name_arg,
                "--no-wait",
            ])
            .await;
        assert!(!res.status.success(), "bad name {bad:?} must be refused");
        let err = String::from_utf8_lossy(&res.stderr);
        assert!(err.contains("pairing.invalid_alias"), "{err}");
    }

    // Oracle A2 & C: hand-configured route member ("hub-c") and host-part ("cortex") clash both ways.
    // Order 1: route member & host peer exist before choosing --name.
    let peers_with_route = serde_json::json!({
        "peers": {
            "hub-h": {
                "address": "127.0.0.1:1",
                "pin": format!("sha256:{}", hex::encode([0x11u8; 32])),
                "allow": ["send", "list"],
                "route": {
                    "members": ["hub-c", "user.cortex"],
                    "allow": ["send", "list"]
                }
            }
        }
    });
    a.reload_peers(&peers_with_route.to_string()).await;
    for clash in ["hub-c", "cortex"] {
        let r = a
            .cli(&[
                "pair",
                "accept",
                &id_b,
                "--target",
                "*",
                "--name",
                clash,
                "--no-wait",
            ])
            .await;
        assert!(!r.status.success(), "clash {clash} must be refused");
        assert!(
            String::from_utf8_lossy(&r.stderr).contains("pairing.invalid_alias"),
            "{}",
            String::from_utf8_lossy(&r.stderr)
        );
    }

    // Order 2: pair with clean --name "later-route", then add route member "later-route" & host "laterhost"
    a.reload_peers(r#"{"peers":{}}"#).await;
    pair_named(&a, &b, &id_a, &id_b, "mac-a", "later-route", None).await;
    pair_named(&a, &c, &id_a, &id_c, "mac-a-c", "laterhost", None).await;

    // Oracle B: `x@LATER-ROUTE` works case-insensitively before collision!
    let (_br, mut bw) = register_svc(&b).await;
    bw.flush().await.unwrap();
    a.cli_ok(&[
        "send",
        "--from",
        "alice",
        "bob@LATER-ROUTE",
        "case-ok",
        "--json",
    ])
    .await;

    // Oracle E: NodeStatus.alias JSON roundtrip + human `xmsg list` shows alias (never in detail).
    let list_json: Value = serde_json::from_str(&a.cli_ok(&["list", "--json"]).await).unwrap();
    let b_node = list_json["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["node"] == id_b)
        .unwrap();
    assert_eq!(b_node["alias"], json!("later-route"));
    assert!(
        b_node["detail"].is_null(),
        "alias must not be in detail: {b_node}"
    );
    let list_human = a.cli_ok(&["list"]).await;
    assert!(list_human.contains("(alias: later-route)"), "{list_human}");
    let compat: xmsg::client::NodeStatus =
        serde_json::from_str(r#"{"node":"x","status":"ok"}"#).unwrap();
    assert!(compat.alias.is_none());

    // Now add colliding route member "later-route" and host "u.laterhost" -> send & list --node refuse.
    let peers_collide = serde_json::json!({
        "peers": {
            "hub-h": {
                "address": "127.0.0.1:1",
                "pin": format!("sha256:{}", hex::encode([0x11u8; 32])),
                "allow": ["send", "list"],
                "route": {
                    "members": ["later-route", "u.laterhost"],
                    "allow": ["send", "list"]
                }
            }
        }
    });
    a.reload_peers(&peers_collide.to_string()).await;
    let send_ambig = a
        .cli(&[
            "send",
            "--from",
            "alice",
            "bob@later-route",
            "blocked",
            "--json",
        ])
        .await;
    assert!(
        !send_ambig.status.success(),
        "ambiguous route send must fail"
    );
    let list_ambig = a.cli(&["list", "--node", "laterhost", "--json"]).await;
    assert!(
        !list_ambig.status.success(),
        "ambiguous host list must fail"
    );

    // Oracle F: managed node `pair reset` frees the old name so it can be given to another peer.
    let m_tmp = tempfile::tempdir().unwrap();
    fs::set_permissions(m_tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let m_run = m_tmp.path().join("run");
    let m_sess = m_tmp.path().join("sessions");
    for d in [&m_run, &m_sess] {
        fs::create_dir_all(d).unwrap();
        fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let m_http = m_run.join("http.sock");
    let m_reg = m_run.join("register.sock");
    let m_agent = m_run.join("agent.sock");
    let m_db = m_tmp.path().join("node.db");
    let start_managed = |tmp: &tempfile::TempDir| {
        let mut cmd = spawn::isolated_tokio_command(BIN);
        cmd.scrub_agy_env()
            .env("XDG_RUNTIME_DIR", tmp.path().join("run"))
            .env("HOME", tmp.path().join("run"))
            .env("XDG_DATA_HOME", tmp.path().join("data"))
            .env("XDG_CONFIG_HOME", tmp.path().join("cfg"))
            .env("XDG_STATE_HOME", tmp.path().join("state"))
            .args([
                "serve",
                "--listen",
                "127.0.0.1:0",
                "--db-path",
                &tmp.path().join("node.db").display().to_string(),
                "--sessions-dir",
                &tmp.path().join("sessions").display().to_string(),
                "--register-sock",
                &tmp.path().join("run/register.sock").display().to_string(),
                "--agent-sock",
                &tmp.path().join("run/agent.sock").display().to_string(),
                "--http-sock",
                &tmp.path().join("run/http.sock").display().to_string(),
                "--fed-listen",
                "127.0.0.1:0",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd.spawn().unwrap()
    };
    let mut m_child = start_managed(&m_tmp);
    for _ in 0..400 {
        if m_http.exists() && m_reg.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let m_cli = |args: &[&str]| {
        let mut cmd = spawn::isolated_tokio_command(BIN);
        cmd.scrub_agy_env()
            .env("XDG_RUNTIME_DIR", &m_run)
            .env("HOME", &m_run)
            .env("XMSG_HTTP_SOCK", &m_http)
            .args(args);
        cmd
    };
    let id_m = String::from_utf8(m_cli(&["pair", "id"]).output().await.unwrap().stdout)
        .unwrap()
        .trim()
        .to_string();
    let b_acc = tokio::spawn({
        let b_http = b.http_sock.clone();
        let b_run = b.tmp.path().join("run");
        let id_m_c = id_m.clone();
        async move {
            let mut cmd = spawn::isolated_tokio_command(BIN);
            cmd.scrub_agy_env()
                .env("XDG_RUNTIME_DIR", &b_run)
                .env("HOME", &b_run)
                .env("XMSG_HTTP_SOCK", &b_http)
                .args(["pair", "accept", &id_m_c, "--target", "*", "--json"]);
            assert!(cmd.output().await.unwrap().status.success());
        }
    });
    pair_ready::wait_for_responder_intent(&b.http_sock, &id_m).await;
    assert!(m_cli(&[
        "pair",
        "start",
        &id_b,
        "--target",
        "*",
        "--address",
        &b.fed_addr(),
        "--name",
        "reset-peer",
        "--json",
    ])
    .output()
    .await
    .unwrap()
    .status
    .success());
    b_acc.await.unwrap();

    // Reset clears "reset-peer"; after restart, C can take "reset-peer".
    assert!(m_cli(&["pair", "reset", "--yes", "--json"])
        .output()
        .await
        .unwrap()
        .status
        .success());
    let _ = m_child.kill().await;
    let _ = m_child.wait().await;
    let _ = fs::remove_file(&m_http);
    let _ = fs::remove_file(&m_reg);
    let _ = fs::remove_file(&m_agent);
    let mut m_child2 = start_managed(&m_tmp);
    for _ in 0..400 {
        if m_http.exists() && m_reg.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let id_m2 = String::from_utf8(m_cli(&["pair", "id"]).output().await.unwrap().stdout)
        .unwrap()
        .trim()
        .to_string();
    let c_acc = tokio::spawn({
        let c_http = c.http_sock.clone();
        let c_run = c.tmp.path().join("run");
        let id_m2 = id_m2.clone();
        async move {
            let mut cmd = spawn::isolated_tokio_command(BIN);
            cmd.scrub_agy_env()
                .env("XDG_RUNTIME_DIR", &c_run)
                .env("HOME", &c_run)
                .env("XMSG_HTTP_SOCK", &c_http)
                .args(["pair", "accept", &id_m2, "--target", "*", "--json"]);
            assert!(cmd.output().await.unwrap().status.success());
        }
    });
    pair_ready::wait_for_responder_intent(&c.http_sock, &id_m2).await;
    assert!(m_cli(&[
        "pair",
        "start",
        &id_c,
        "--target",
        "*",
        "--address",
        &c.fed_addr(),
        "--name",
        "reset-peer",
        "--json",
    ])
    .output()
    .await
    .unwrap()
    .status
    .success());
    c_acc.await.unwrap();
    let conn_m = rusqlite::Connection::open(&m_db).unwrap();
    let owner: Vec<u8> = conn_m
        .query_row(
            "SELECT device_id FROM pairing_aliases WHERE alias = 'reset-peer'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        xmsg::pairing::codec::SpkiDeviceId(owner.try_into().unwrap()).to_device_id_string(),
        id_c
    );
    let _ = m_child2.kill().await;
    let _ = m_child2.wait().await;
}

#[tokio::test]
async fn oracle6_hub_never_resolves_local_aliases_and_expired_refused_locally() {
    let hub = Node::start("hub").await;
    let b = Node::start("bob").await;
    let d = Node::start("dave").await;
    let id_hub = hub.pair_id().await;
    let id_b = b.pair_id().await;
    let id_d = d.pair_id().await;

    let pin_hub = format!(
        "sha256:{}",
        hex::encode(
            xmsg::pairing::codec::SpkiDeviceId::parse_device_id_string(&id_hub)
                .unwrap()
                .0
        )
    );
    let a_tmp = TempDir::new().unwrap();
    fs::set_permissions(a_tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let a_peers = serde_json::json!({
        "peers": {
            "hub-h": {
                "address": hub.fed_addr(),
                "pin": pin_hub,
                "default_route": true,
                "allow": ["forward", "list", "send", "reply"]
            }
        }
    });
    fs::write(a_tmp.path().join("peers.json"), a_peers.to_string()).unwrap();
    let a = Node::start_in(a_tmp, "alice", None).await;
    let id_a = a.pair_id().await;
    let pin_a = format!(
        "sha256:{}",
        hex::encode(
            xmsg::pairing::codec::SpkiDeviceId::parse_device_id_string(&id_a)
                .unwrap()
                .0
        )
    );

    // Configure hub.c to accept forward/list/send/reply from alice.local and reload.
    let hub_peers = serde_json::json!({
        "peers": {
            "alice": {
                "address": a.fed_addr(),
                "pin": pin_a,
                "allow": ["forward", "list", "send", "reply"]
            }
        }
    });
    hub.reload_peers(&hub_peers.to_string()).await;

    // Register target on dave and pair hub <-> dave with --name mac-b on hub.
    let (_dr, mut dw) = register_svc(&d).await;
    dw.flush().await.unwrap();
    pair_named(&hub, &d, &id_hub, &id_d, "hub-on-d", "mac-b", None).await;

    // Pair alice <-> bob with --name mac-b --expires 1h on alice, then expire the grant in DB.
    let acc_b = b
        .cli(&[
            "pair",
            "accept",
            &id_a,
            "--profile",
            "owner-device",
            "--address",
            &a.fed_addr(),
            "--name",
            "alice-on-b",
            "--expires",
            "1h",
            "--no-wait",
            "--json",
        ])
        .await;
    assert!(
        String::from_utf8_lossy(&acc_b.stderr).contains("pairing.pending"),
        "expected pairing.pending: {}",
        String::from_utf8_lossy(&acc_b.stderr)
    );
    a.cli_ok(&[
        "pair",
        "start",
        &id_b,
        "--profile",
        "owner-device",
        "--address",
        &b.fed_addr(),
        "--name",
        "mac-b",
        "--expires",
        "1h",
        "--json",
    ])
    .await;
    let (tmp_a, svc_a, fp_a) = a.stop().await;
    {
        let dev_b = xmsg::pairing::codec::SpkiDeviceId::parse_device_id_string(&id_b)
            .unwrap()
            .0;
        let conn_a = rusqlite::Connection::open(tmp_a.path().join("node.db")).unwrap();
        let updated = conn_a
            .execute(
                "UPDATE pairing_grants SET not_after = 1 WHERE subject = ?1",
                rusqlite::params![dev_b.as_slice()],
            )
            .unwrap();
        assert_eq!(updated, 1, "expected 1 grant row for {id_b}");
    }
    let a = Node::start_in(tmp_a, &svc_a, Some(fp_a)).await;

    // Oracle A1: expired local alias is refused locally on A, names id_b + how to pair/free,
    // and never forwards to hub.c or reaches dave.
    let send_exp = a
        .cli(&[
            "send",
            "--from",
            "alice",
            "dave@mac-b",
            "should-not-forward-expired",
            "--json",
        ])
        .await;
    assert!(!send_exp.status.success(), "expired name must be refused");
    let exp_err = String::from_utf8_lossy(&send_exp.stderr);
    assert!(
        exp_err.contains("expired")
            && exp_err.contains(&id_b)
            && exp_err.contains("xmsg pair start")
            && exp_err.contains("xmsg pair remove")
            && exp_err.contains("xmsg pair block"),
        "expired refusal must name device ID and how to pair/free: {exp_err}"
    );
    assert!(
        !exp_err.contains(&id_d),
        "must never name third device D: {exp_err}"
    );

    // Oracle A2: after pair remove on A, mac-b is unknown on A and may go to default_route hub.c;
    // hub.c must NOT resolve mac-b through its own local pairing aliases and must return unknown peer
    // with no third-device ID.
    let list_a: Value = serde_json::from_str(&a.cli_ok(&["pair", "list", "--json"]).await).unwrap();
    let grant_id = list_a["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["peer_id"] == id_b)
        .unwrap()["grant_id"]
        .as_str()
        .unwrap()
        .to_string();
    a.cli_ok(&["pair", "remove", &grant_id, "--json"]).await;

    let send_rm = a
        .cli(&[
            "send",
            "--from",
            "alice",
            "dave@mac-b",
            "should-not-reach-d",
            "--json",
        ])
        .await;
    assert!(!send_rm.status.success(), "removed name must fail at hub");
    let rm_err = String::from_utf8_lossy(&send_rm.stderr);
    assert!(
        rm_err.contains("unknown node 'mac-b'"),
        "hub must report unknown node 'mac-b': {rm_err}"
    );
    assert!(
        !rm_err.contains("xmsg-spki1:"),
        "remote refusal must never leak a device ID: {rm_err}"
    );

    // Oracle B: `list --node mac-b` on A must refuse as unknown node 'mac-b' and never expose D.
    let list_relayed = a.cli(&["list", "--node", "mac-b", "--json"]).await;
    let list_err = String::from_utf8_lossy(&list_relayed.stderr);
    assert!(
        !list_relayed.status.success()
            && list_err.contains("unknown node 'mac-b'")
            && !list_err.contains(&id_d),
        "list --node mac-b must refuse as unknown node without {id_d}: out={} err={list_err}",
        String::from_utf8_lossy(&list_relayed.stdout)
    );

    // Confirm dave received nothing.
    let conn_d = rusqlite::Connection::open(d.tmp.path().join("node.db")).unwrap();
    let msg_count: i64 = conn_d
        .query_row("SELECT COUNT(*) FROM messages", [], |r| r.get(0))
        .unwrap();
    assert_eq!(msg_count, 0, "dave must receive nothing");
}

#[tokio::test]
async fn oracle7_hub_relay_and_replies_to_peers_json_mac_b_succeed_while_local_alias_collides() {
    let hub = Node::start("hub").await;
    let d = Node::start("dave").await;
    let id_hub = hub.pair_id().await;
    let id_d = d.pair_id().await;

    let pin_hub = format!(
        "sha256:{}",
        hex::encode(
            xmsg::pairing::codec::SpkiDeviceId::parse_device_id_string(&id_hub)
                .unwrap()
                .0
        )
    );

    // Carol accepts relayed messages from hub.
    let c_tmp = TempDir::new().unwrap();
    fs::set_permissions(c_tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let c_peers = serde_json::json!({
        "peers": {
            "hub": {
                "address": hub.fed_addr(),
                "pin": pin_hub,
                "allow": ["send", "reply", "relayed"]
            }
        }
    });
    fs::write(c_tmp.path().join("peers.json"), c_peers.to_string()).unwrap();
    let c = Node::start_in(c_tmp, "carol", None).await;
    let id_c = c.pair_id().await;
    let pin_c = format!(
        "sha256:{}",
        hex::encode(
            xmsg::pairing::codec::SpkiDeviceId::parse_device_id_string(&id_c)
                .unwrap()
                .0
        )
    );

    // Alice uses hub as default_route.
    let a_tmp = TempDir::new().unwrap();
    fs::set_permissions(a_tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let a_peers = serde_json::json!({
        "peers": {
            "hub": {
                "address": hub.fed_addr(),
                "pin": pin_hub,
                "default_route": true,
                "allow": ["forward", "list", "send", "reply"]
            }
        }
    });
    fs::write(a_tmp.path().join("peers.json"), a_peers.to_string()).unwrap();
    let a = Node::start_in(a_tmp, "alice", None).await;
    let id_a = a.pair_id().await;
    let pin_a = format!(
        "sha256:{}",
        hex::encode(
            xmsg::pairing::codec::SpkiDeviceId::parse_device_id_string(&id_a)
                .unwrap()
                .0
        )
    );

    // Register services on a, c, d.
    let (_ar, mut aw) = register_svc(&a).await;
    aw.flush().await.unwrap();
    let (mut cr, mut cw) = register_svc(&c).await;
    cw.flush().await.unwrap();
    let (_dr, mut dw) = register_svc(&d).await;
    dw.flush().await.unwrap();

    // 1. Hub pairs with D under local --name mac-b FIRST.
    pair_named(&hub, &d, &id_hub, &id_d, "hub-on-d", "mac-b", None).await;

    // 2. Add peers.json entry "mac-b" = carol on hub, plus alice, and reload hub.
    let hub_peers = serde_json::json!({
        "peers": {
            "alice": {
                "address": a.fed_addr(),
                "pin": pin_a,
                "allow": ["forward", "list", "send", "reply"]
            },
            "mac-b": {
                "address": c.fed_addr(),
                "pin": pin_c,
                "allow": ["send", "reply", "forward", "list"]
            }
        }
    });
    hub.reload_peers(&hub_peers.to_string()).await;

    // Test A: A relays carol@mac-b through hub -> C receives it once, D receives nothing, no D ID on A.
    let send_res = a
        .cli(&[
            "send",
            "--from",
            "alice",
            "carol@mac-b",
            "hello-c",
            "--json",
        ])
        .await;
    let send_out = String::from_utf8_lossy(&send_res.stdout);
    let send_err = String::from_utf8_lossy(&send_res.stderr);
    assert!(
        !send_out.contains(&id_d) && !send_err.contains(&id_d),
        "A saw D's ID: {send_out} {send_err}"
    );
    assert!(
        send_res.status.success(),
        "relayed send to mac-b failed: {send_out} {send_err}"
    );
    let send_json: Value = serde_json::from_str(&send_out).unwrap();
    let msg_id = send_json["message_id"].as_str().unwrap().to_string();

    let conn_c = rusqlite::Connection::open(c.tmp.path().join("node.db")).unwrap();
    let c_count: i64 = conn_c
        .query_row("SELECT COUNT(*) FROM messages", [], |r| r.get(0))
        .unwrap();
    assert_eq!(c_count, 1, "carol must receive message once");

    let conn_d = rusqlite::Connection::open(d.tmp.path().join("node.db")).unwrap();
    let d_count: i64 = conn_d
        .query_row("SELECT COUNT(*) FROM messages", [], |r| r.get(0))
        .unwrap();
    assert_eq!(d_count, 0, "dave must receive nothing");

    // Test B: reply from carol + `replies` on hub/alice still work, while local `send x@mac-b` on hub refuses.
    let (_hr, mut hw) = register_svc(&hub).await;
    hw.flush().await.unwrap();
    poll_and_reply(&mut cr, &mut cw, "pong-from-c").await;
    let rep_a: Value = serde_json::from_str(
        &a.cli_ok(&["replies", &msg_id, "--wait", "2", "--json"])
            .await,
    )
    .unwrap();
    assert!(
        rep_a
            .as_array()
            .is_some_and(|r| r.iter().any(|x| x["text"] == "pong-from-c")),
        "alice must see carol's reply: {rep_a}"
    );
    let hub_send: Value = serde_json::from_str(
        &hub.cli_ok(&[
            "send",
            "--from",
            "hub",
            &format!("carol@{id_c}"),
            "hello-from-hub",
            "--json",
        ])
        .await,
    )
    .unwrap();
    let hub_msg_id = hub_send["message_id"].as_str().unwrap().to_string();
    poll_and_reply(&mut cr, &mut cw, "pong-to-hub").await;
    let hub_rep: Value = serde_json::from_str(
        &hub.cli_ok(&["replies", &hub_msg_id, "--wait", "2", "--json"])
            .await,
    )
    .unwrap();
    assert!(
        hub_rep
            .as_array()
            .is_some_and(|r| r.iter().any(|x| x["text"] == "pong-to-hub")),
        "hub must see carol's reply via poll_federated_replies: {hub_rep}"
    );

    let local_hub_send = hub
        .cli(&[
            "send",
            "--from",
            "hub",
            "carol@mac-b",
            "local-ambig",
            "--json",
        ])
        .await;
    assert!(
        !local_hub_send.status.success(),
        "local send on hub must refuse colliding mac-b"
    );
    let local_err = String::from_utf8_lossy(&local_hub_send.stderr);
    assert!(
        local_err.contains("ambiguous peer name 'mac-b'") && local_err.contains(&id_d),
        "local hub refusal must name both identities: {local_err}"
    );
}
