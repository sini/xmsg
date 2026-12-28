//! Integration tests for `xmsg-7m27.10`: persisted manual peer addresses (`pairing_peer_addrs`),
//! `--address` on `pair start` and `pair accept`, `xmsg pair set-addr`, plain `list` &
//! `poll_federated_replies` for manual peers, and block/removal/expiry precedence (T2, T3, T8).

mod agy_env;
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
        if !cert_path.exists() {
            let (cert, key, _pin) = generate_self_signed_ed25519_pem(svc_name).unwrap();
            fs::write(&cert_path, cert).unwrap();
            fs::write(&key_path, key).unwrap();
        }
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

        let mut cmd = spawn::tokio_command(BIN);
        cmd.scrub_agy_env()
            .env("XDG_RUNTIME_DIR", &run_dir)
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
                panic!("xmsg serve exited early ({status})");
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
            stdout,
            child: ChildGuard(Some(child)),
        }
    }

    async fn start(svc_name: &str) -> Self {
        let tmp = tempdir().unwrap();
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        Self::start_in(tmp, svc_name, None).await
    }

    async fn restart(mut self) -> Self {
        let fp = self.fed_port;
        let svc_name = self.svc_name.clone();
        if let Some(mut c) = self.child.0.take() {
            let _ = c.kill().await;
            let _ = c.wait().await;
        }
        drop(self.stdout);
        Self::start_in(self.tmp, &svc_name, Some(fp)).await
    }

    fn fed_addr(&self) -> String {
        format!("127.0.0.1:{}", self.fed_port)
    }

    async fn cli(&self, args: &[&str]) -> std::process::Output {
        let run_dir = self.tmp.path().join("run");
        let mut cmd = spawn::tokio_command(BIN);
        cmd.scrub_agy_env()
            .env("XDG_RUNTIME_DIR", &run_dir)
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

async fn send_and_wait_reply(node: &Node, to: &str, text: &str, expected_reply: &str) {
    let send_out = node
        .cli_ok(&["send", "--from", &node.svc_name, to, text, "--json"])
        .await;
    let send_json: Value = serde_json::from_str(&send_out).unwrap();
    let msg_id = send_json["message_id"]
        .as_str()
        .or_else(|| send_json["messageId"].as_str())
        .or_else(|| send_json["id"].as_str())
        .expect("message_id in send output")
        .to_string();

    let replies_out = node
        .cli_ok(&["replies", &msg_id, "--wait", "10", "--json"])
        .await;
    assert!(
        replies_out.contains(expected_reply),
        "expected reply '{expected_reply}' in replies output: {replies_out}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oracle1_t3_pair_with_address_send_reply_restart_and_repeat() {
    let mut a = Node::start("alice").await;
    let mut b = Node::start("bob").await;

    let id_a = a.pair_id().await;
    let id_b = b.pair_id().await;
    let addr_a = a.fed_addr();
    let addr_b = b.fed_addr();

    // B accepts A with A's address; A starts pairing with B's address.
    let run_dir_b = b.tmp.path().join("run");
    let sock_b = b.http_sock.clone();
    let id_a_clone = id_a.clone();
    let addr_a_clone = addr_a.clone();
    let accept_task = tokio::spawn(async move {
        let mut cmd = spawn::tokio_command(BIN);
        cmd.scrub_agy_env()
            .env("XDG_RUNTIME_DIR", &run_dir_b)
            .env("HOME", &run_dir_b)
            .env("XMSG_HTTP_SOCK", &sock_b)
            .args([
                "pair",
                "accept",
                &id_a_clone,
                "--target",
                "*",
                "--address",
                &addr_a_clone,
                "--json",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd.output().await.unwrap()
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    a.cli_ok(&[
        "pair",
        "start",
        &id_b,
        "--target",
        "*",
        "--address",
        &addr_b,
        "--json",
    ])
    .await;
    let accept_out = accept_task.await.unwrap();
    assert!(
        accept_out.status.success(),
        "pair accept failed: {}",
        String::from_utf8_lossy(&accept_out.stderr)
    );

    // Plain `xmsg list` includes the paired peer's device ID on both nodes.
    let list_a = a.cli_ok(&["list", "--json"]).await;
    let list_b = b.cli_ok(&["list", "--json"]).await;
    assert!(
        list_a.contains(&id_b),
        "plain list on A missing B: {list_a}"
    );
    assert!(
        list_b.contains(&id_a),
        "plain list on B missing A: {list_b}"
    );

    // Register services and exchange messages + replies in both directions.
    let (mut ar, mut aw) = register_svc(&a).await;
    let (mut br, mut bw) = register_svc(&b).await;

    let b_reply = tokio::spawn(async move {
        // Wait for A->B message and reply.
        poll_and_reply(&mut br, &mut bw, "pong-from-b-1").await;
        (b, br, bw)
    });
    send_and_wait_reply(&a, &format!("bob@{id_b}"), "ping-1", "pong-from-b-1").await;
    let (b_ret, br, bw) = b_reply.await.unwrap();
    b = b_ret;

    let a_reply = tokio::spawn(async move {
        poll_and_reply(&mut ar, &mut aw, "pong-from-a-1").await;
        (a, ar, aw)
    });
    send_and_wait_reply(&b, &format!("alice@{id_a}"), "ping-2", "pong-from-a-1").await;
    let (a_ret, ar, aw) = a_reply.await.unwrap();
    drop((ar, aw, br, bw));
    a = a_ret;

    // Restart both daemons on the same DBs & ports.
    a = a.restart().await;
    b = b.restart().await;

    let list_a2 = a.cli_ok(&["list", "--json"]).await;
    let list_b2 = b.cli_ok(&["list", "--json"]).await;
    assert!(
        list_a2.contains(&id_b),
        "after restart plain list on A missing B: {list_a2}"
    );
    assert!(
        list_b2.contains(&id_a),
        "after restart plain list on B missing A: {list_b2}"
    );

    let (mut ar2, mut aw2) = register_svc(&a).await;
    let (mut br2, mut bw2) = register_svc(&b).await;

    let b_reply2 = tokio::spawn(async move {
        poll_and_reply(&mut br2, &mut bw2, "pong-from-b-2").await;
        (b, br2, bw2)
    });
    send_and_wait_reply(&a, &format!("bob@{id_b}"), "ping-3", "pong-from-b-2").await;
    let (b_ret2, _br2, _bw2) = b_reply2.await.unwrap();
    b = b_ret2;

    let a_reply2 = tokio::spawn(async move {
        poll_and_reply(&mut ar2, &mut aw2, "pong-from-a-2").await;
        (a, ar2, aw2)
    });
    send_and_wait_reply(&b, &format!("alice@{id_a}"), "ping-4", "pong-from-a-2").await;
    let (_a_ret2, _ar2, _aw2) = a_reply2.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oracle2_t2_accept_without_address_prints_notice_no_inbound_row_and_set_addr() {
    let a = Node::start("alice").await;
    let b = Node::start("bob").await;

    let id_a = a.pair_id().await;
    let id_b = b.pair_id().await;
    let addr_a = a.fed_addr();
    let addr_b = b.fed_addr();

    // B accepts without --address and with no discovery source active.
    let run_dir_b = b.tmp.path().join("run");
    let mut accept_cmd = spawn::tokio_command(BIN);
    accept_cmd
        .scrub_agy_env()
        .env("XDG_RUNTIME_DIR", &run_dir_b)
        .env("HOME", &run_dir_b)
        .env("XMSG_HTTP_SOCK", &b.http_sock)
        .args(["pair", "accept", &id_a, "--target", "*", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut accept_child = accept_cmd.spawn().unwrap();
    let mut stderr = BufReader::new(accept_child.stderr.take().unwrap());

    // Notice must be printed at once while `pair accept` is still waiting.
    let mut notice = String::new();
    for _ in 0..3 {
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(3), stderr.read_line(&mut line))
            .await
            .expect("receive-only notice must print immediately")
            .unwrap();
        notice.push_str(&line);
    }
    assert!(
        notice.contains("can receive and answer") && notice.contains("xmsg pair set-addr"),
        "unexpected stderr notice: {notice}"
    );

    // Complete pairing from A.
    a.cli_ok(&[
        "pair",
        "start",
        &id_b,
        "--target",
        "*",
        "--address",
        &addr_b,
        "--json",
    ])
    .await;
    let accept_status = tokio::time::timeout(Duration::from_secs(5), accept_child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(accept_status.success());

    // Inbound connection must NOT create any row in B's pairing_peer_addrs.
    let conn = rusqlite::Connection::open(b.tmp.path().join("node.db")).unwrap();
    let addr_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM pairing_peer_addrs", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        addr_count, 0,
        "inbound connection must never store a peer address"
    );
    drop(conn);

    // B can receive and answer A, but cannot start a new message to A yet.
    let (mut ar, mut aw) = register_svc(&a).await;
    let (mut br, mut bw) = register_svc(&b).await;

    let fail_send = b
        .cli(&[
            "send",
            "--from",
            "bob",
            &format!("alice@{id_a}"),
            "hi-too-early",
        ])
        .await;
    assert!(
        !fail_send.status.success(),
        "B must not be able to send to A before set-addr"
    );

    let b_reply = tokio::spawn(async move {
        poll_and_reply(&mut br, &mut bw, "answered-without-addr").await;
        b
    });
    send_and_wait_reply(
        &a,
        &format!("bob@{id_b}"),
        "hello-b",
        "answered-without-addr",
    )
    .await;
    let b = b_reply.await.unwrap();

    // Now B runs `pair set-addr`, and can start a new message to A!
    b.cli_ok(&["pair", "set-addr", &id_a, &addr_a, "--json"])
        .await;

    let a_reply = tokio::spawn(async move {
        poll_and_reply(&mut ar, &mut aw, "got-it-after-set-addr").await;
        a
    });
    send_and_wait_reply(
        &b,
        &format!("alice@{id_a}"),
        "hello-a",
        "got-it-after-set-addr",
    )
    .await;
    let _a = a_reply.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oracle3_t8_block_remove_and_expiry_win_over_stored_addr() {
    let a = Node::start("alice").await;
    let b = Node::start("bob").await;
    let c = Node::start("carol").await;
    let d = Node::start("dave").await;

    let id_a = a.pair_id().await;
    let id_b = b.pair_id().await;
    let id_c = c.pair_id().await;
    let id_d = d.pair_id().await;
    let addr_a = a.fed_addr();
    let addr_b = b.fed_addr();
    let addr_c = c.fed_addr();
    let addr_d = d.fed_addr();

    let pair_nodes = |responder: &Node, resp_id: &str, resp_addr: &str, expires: Option<&str>| {
        let sock_r = responder.http_sock.clone();
        let run_r = responder.tmp.path().join("run");
        let id_a_c = id_a.clone();
        let addr_a_c = addr_a.clone();
        let resp_id_c = resp_id.to_string();
        let resp_addr_c = resp_addr.to_string();
        let exp_c = expires.map(str::to_string);
        let sock_a = a.http_sock.clone();
        let run_a = a.tmp.path().join("run");
        async move {
            let acc = tokio::spawn(async move {
                let mut cmd = spawn::tokio_command(BIN);
                cmd.scrub_agy_env()
                    .env("XDG_RUNTIME_DIR", &run_r)
                    .env("HOME", &run_r)
                    .env("XMSG_HTTP_SOCK", &sock_r)
                    .args([
                        "pair",
                        "accept",
                        &id_a_c,
                        "--target",
                        "*",
                        "--address",
                        &addr_a_c,
                    ])
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                assert!(cmd.output().await.unwrap().status.success());
            });
            tokio::time::sleep(Duration::from_millis(150)).await;
            let mut cmd = spawn::tokio_command(BIN);
            cmd.scrub_agy_env()
                .env("XDG_RUNTIME_DIR", &run_a)
                .env("HOME", &run_a)
                .env("XMSG_HTTP_SOCK", &sock_a);
            let mut args = vec![
                "pair".to_string(),
                "start".to_string(),
                resp_id_c,
                "--target".to_string(),
                "*".to_string(),
                "--address".to_string(),
                resp_addr_c,
            ];
            if let Some(e) = exp_c {
                args.push("--expires".to_string());
                args.push(e);
            }
            let out = cmd.args(&args).output().await.unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            acc.await.unwrap();
        }
    };

    pair_nodes(&b, &id_b, &addr_b, None).await;
    pair_nodes(&c, &id_c, &addr_c, None).await;
    pair_nodes(&d, &id_d, &addr_d, Some("2s")).await;

    // 1. Block B -> send to B refused, set-addr refused.
    a.cli_ok(&["pair", "block", &id_b, "--json"]).await;
    let send_b = a
        .cli(&["send", "--from", "alice", &format!("bob@{id_b}"), "hi"])
        .await;
    assert!(
        !send_b.status.success(),
        "blocked peer must not be dialable"
    );
    let set_b = a.cli(&["pair", "set-addr", &id_b, &addr_b]).await;
    assert!(
        !set_b.status.success(),
        "set-addr for blocked peer must fail"
    );

    // 2. Remove C -> send to C refused, set-addr refused.
    let list_json: Value =
        serde_json::from_str(&a.cli_ok(&["pair", "list", "--json"]).await).unwrap();
    let grant_c = list_json["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["peer_id"] == id_c)
        .unwrap()["grant_id"]
        .as_str()
        .unwrap()
        .to_string();
    a.cli_ok(&["pair", "remove", &grant_c, "--json"]).await;
    let send_c = a
        .cli(&["send", "--from", "alice", &format!("carol@{id_c}"), "hi"])
        .await;
    assert!(
        !send_c.status.success(),
        "removed peer must not be dialable"
    );
    let set_c = a.cli(&["pair", "set-addr", &id_c, &addr_c]).await;
    assert!(
        !set_c.status.success(),
        "set-addr for removed peer must fail"
    );

    // 3. Expiry on D -> wait 3s -> send to D refused, set-addr refused.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let send_d = a
        .cli(&["send", "--from", "alice", &format!("dave@{id_d}"), "hi"])
        .await;
    assert!(
        !send_d.status.success(),
        "expired peer must not be dialable"
    );
    let set_d = a.cli(&["pair", "set-addr", &id_d, &addr_d]).await;
    assert!(
        !set_d.status.success(),
        "set-addr for expired peer must fail"
    );
}
