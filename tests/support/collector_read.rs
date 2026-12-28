use super::*;
use std::os::unix::fs::PermissionsExt;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

async fn start_reads(root: &Path, config: &Path, state: &Path) -> (Collector, SocketAddr, u16) {
    let (collector, web) = start_on(root, config, state, Some(0)).await;
    // Web readiness follows both binds. The web listener keeps its bare address line.
    let log = fs::read_to_string(root.join("collector.stderr")).unwrap();
    let mut reads = log
        .lines()
        .filter_map(|line| line.strip_prefix("read-grpc "));
    let read: SocketAddr = reads
        .next()
        .expect("missing read-grpc address")
        .parse()
        .unwrap();
    assert!(reads.next().is_none(), "duplicate read-grpc address");
    assert_eq!(read.ip(), std::net::Ipv4Addr::LOCALHOST);
    assert_ne!(read.port(), 0);
    assert_ne!(read, web);
    (collector, web, read.port())
}

// Process teardown can outlast a single collector operation under load.
const READER_BUDGET: Duration = Duration::from_secs(65);

struct Reader {
    mode: &'static str,
    last: &'static str,
    process: tokio::process::Child,
    lines: tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
}

impl Reader {
    async fn start(mode: &'static str, port: u16, dir: &Path, handle: &str) -> Self {
        let mut child = tokio::process::Command::new(
            std::env::var_os("XMSG_READ_PYTHON").expect("run proto/collector-test/check.sh"),
        )
        .arg("proto/collector-test/host.py")
        .arg(mode)
        .arg(format!("127.0.0.1:{port}"))
        .arg(dir.join("reader.sqlite"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(handle.as_bytes())
            .await
            .unwrap();
        let lines = BufReader::new(child.stdout.take().unwrap()).lines();
        Self {
            mode,
            last: "started",
            process: child,
            lines,
        }
    }

    async fn expect(&mut self, prefix: &'static str) {
        let line = timeout(READER_BUDGET, self.lines.next_line())
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "{} reader timed out awaiting {prefix} after {}",
                    self.mode, self.last
                )
            })
            .unwrap();
        assert!(
            line.as_ref().is_some_and(|l| l.starts_with(prefix)),
            "{} reader expected {prefix}, received {line:?}",
            self.mode
        );
        self.last = prefix;
    }

    async fn finish(mut self, expected: &[i32]) {
        let start = tokio::time::Instant::now();
        let status = tokio::time::timeout_at(start + READER_BUDGET, self.process.wait())
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "{} reader exit timed out after {:?} following {} (expected {expected:?})",
                    self.mode,
                    start.elapsed(),
                    self.last
                )
            })
            .unwrap_or_else(|err| {
                panic!(
                    "{} reader wait failed after {}: {err}",
                    self.mode, self.last
                )
            });
        assert!(
            status.code().is_some_and(|code| expected.contains(&code)),
            "{} reader exited {status} after {} in {:?}, expected {expected:?}",
            self.mode,
            self.last,
            start.elapsed()
        );
    }
}

fn admin(config: &Path, state: &Path, args: &[&str]) -> String {
    let output = spawn::command(BIN)
        .args(["observe-collector", "admin", "--config"])
        .arg(config)
        .arg("--state-dir")
        .arg(state)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn machine(config: &Path, state: &Path, name: &str, node: &str) -> String {
    let scope = if name == "scoped" {
        json!({"kind":"session","node":node,"endpoint":format!("{X}@{node}")})
    } else {
        json!({"kind":"node","node":node})
    };
    admin(
        config,
        state,
        &[
            "mint",
            "machine",
            "--owner",
            "fixture-owner",
            "--name",
            name,
            "--scope",
            &scope.to_string(),
            "--rate",
            "120",
        ],
    )
}

fn append(source: &Export, n: u32) {
    let now = xmsg::storage::now_epoch_secs();
    source.push(
        serde_json::from_value(json!({
            "sequence":n,"observed_at":now,"source_at":now,"persisted_at":now,
            "kind":"message_recorded","from":format!("{X}@journal"),"to":format!("{Y}@journal"),
            "message_id":format!("event-{n}"),"thread_id":"test","available":"not_recorded"
        }))
        .unwrap(),
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires generated Python bindings via proto/collector-test/check.sh"]
async fn collector_grpc_reads() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let provider = Provider::start(root).await;
    let export = Export::named(root, None, Some("journal")).await;
    {
        let mut snapshot = export.snapshot.lock().unwrap();
        for index in snapshot.endpoints.len()..200 {
            let id = format!("10000000-0000-4000-8000-{index:012}");
            snapshot.endpoints.push(descriptor(
                "journal",
                &id,
                Harness::Declared("papertrail".into()),
            ));
        }
    }
    append(&export, 1);
    let config = root.join("collector.json");
    fs::write(&config,json!({
        "client_cert":"client.pem","client_key":"client.key","observe_poll_ms":1000,
        "sources":[{"node":"journal","address":export.address.to_string(),"pin":export.pin,"labels":true},
            {"node":"other","outbound_only":true}],
        "mission_control":{
            "public_origin":"https://collector.fixture.invalid","issuer":provider.issuer,"client_id":"fixture-web","native_client_id":"fixture-native",
            "redirect_uri":"https://collector.fixture.invalid/login/callback","allowlist":["owner@fixture.invalid"]
        }
    }).to_string()).unwrap();
    let state = root.join("state");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    seed_native_session(&config, &state, &provider.issuer);
    let (mut collector, address, port) = start_reads(root, &config, &state).await;
    let handle = machine(&config, &state, "authorized", "journal");
    let records: Value = serde_json::from_str(&admin(&config, &state, &["list"])).unwrap();
    let reader_id = records
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["class"] == "machine")
        .unwrap()["record_id"]
        .as_str()
        .unwrap();
    let scoped = machine(&config, &state, "scoped", "journal");
    let denied = machine(&config, &state, "other-reader", "other");
    let alternate = machine(&config, &state, "alternate", "journal");
    export.polled(2).await;
    let mut socket = handshake(address, &denied, false).await;
    assert_eq!(body(&mut socket).await["type"], "hello");
    socket.send(Message::Text(json!({"v":1,"type":"history","id":2,"scope":{"kind":"node","node":"journal"},"limit":2}).to_string().into())).await.unwrap();
    let refusal = body(&mut socket).await;
    assert_eq!(refusal["code"], "not_found_or_denied", "{refusal}");
    let mut rejected = Reader::start("denied", port, root, &denied).await;
    rejected.expect("DENIED").await;
    rejected.finish(&[0]).await;
    println!("PASS admitted machine without journal grant denied by WS and both gRPC services");
    let mut page = Reader::start("page", port, root, &handle).await;
    page.expect("APPLIED ").await;
    page.expect("PAGE END").await;
    page.finish(&[0]).await;
    let mut wrong = Reader::start("other", port, root, &alternate).await;
    wrong.expect("RESET").await;
    wrong.finish(&[0]).await;
    let mut limited = Reader::start("scoped", port, root, &scoped).await;
    limited.expect("SCOPED").await;
    limited.finish(&[0]).await;
    let mut directory = Reader::start("directory", port, root, &handle).await;
    directory.expect("SNAPSHOT 200").await;
    println!("PASS one indexed node inventory, 200 endpoints, session grant projects one");
    directory.expect("READY").await;
    export.snapshot.lock().unwrap().endpoints[0].label = Some("live-update".into());
    directory.expect("REPLACED").await;
    directory.finish(&[0]).await;
    let mut watch = Reader::start("watch", port, root, &handle).await;
    watch.expect("READY").await;
    append(&export, 2);
    watch.expect("APPLIED ").await;
    collector.0.kill().unwrap();
    collector.0.wait().unwrap();
    watch.expect("INTERRUPTED").await;
    watch.finish(&[75]).await;
    println!("PASS unmodified Python Page/Watch readers plus live Directory replacement, real collector killed");
    append(&export, 3);
    let (_restarted, _, second_port) = start_reads(root, &config, &state).await;
    export.polled(2).await;
    let mut resumed = Reader::start("watch", second_port, root, &handle).await;
    resumed.expect("APPLIED ").await;
    resumed.expect("READY").await;
    let mut verify = Reader::start("verify", second_port, root, &handle).await;
    verify.expect("EXACT").await;
    verify.finish(&[0]).await;
    println!("PASS persisted token bound to original grant, fresh collector and channel resumed 1..3 exactly once");
    admin(&config, &state, &["revoke", "--", reader_id]);
    resumed.finish(&[75, 77]).await;
    let mut revoked = Reader::start("revoked", second_port, root, &handle).await;
    revoked.expect("REVOKED").await;
    revoked.finish(&[0]).await;
    println!("PASS session-only filtering, live grant withdrawal, revoked bearer refused after reconnect");
}

async fn start_independent_reader(
    args: &[&str],
    port: u16,
    db_path: &Path,
    handle: &str,
) -> (
    tokio::process::Child,
    tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
) {
    let mut cmd = tokio::process::Command::new(
        std::env::var_os("XMSG_READ_PYTHON").expect("run proto/collector-test/check.sh"),
    );
    cmd.arg("tests/support/independent_read_client.py")
        .arg(args[0])
        .arg(format!("127.0.0.1:{port}"))
        .arg(db_path);
    for extra in &args[1..] {
        cmd.arg(extra);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{handle}\n").as_bytes())
        .await
        .unwrap();
    let lines = BufReader::new(child.stdout.take().unwrap()).lines();
    (child, lines)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires generated Python bindings via proto/collector-test/check.sh"]
async fn collector_independent_history_crash_resume() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let provider = Provider::start(root).await;
    let export = Export::named(root, None, Some("journal")).await;
    append(&export, 1);
    append(&export, 2);
    append(&export, 3);

    let config = root.join("collector.json");
    fs::write(
        &config,
        json!({
            "client_cert":"client.pem","client_key":"client.key","observe_poll_ms":1000,
            "sources":[{"node":"journal","address":export.address.to_string(),"pin":export.pin,"labels":true},
                {"node":"other","outbound_only":true}],
            "mission_control":{
                "public_origin":"https://collector.fixture.invalid","issuer":provider.issuer,"client_id":"fixture-web","native_client_id":"fixture-native",
                "redirect_uri":"https://collector.fixture.invalid/login/callback","allowlist":["owner@fixture.invalid"]
            }
        })
        .to_string(),
    )
    .unwrap();
    let state = root.join("state");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    seed_native_session(&config, &state, &provider.issuer);
    let (mut collector, _web, port) = start_reads(root, &config, &state).await;
    let handle = machine(&config, &state, "authorized", "journal");
    let denied = machine(&config, &state, "denied-reader", "other");
    let records: Value = serde_json::from_str(&admin(&config, &state, &["list"])).unwrap();
    let reader_id = records
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["class"] == "machine")
        .unwrap()["record_id"]
        .as_str()
        .unwrap()
        .to_owned();
    export.polled(2).await;

    let db_path = root.join("independent_history.sqlite");

    // 1. Denied lane: unauthorized source must fail with PERMISSION_DENIED (exit 77).
    let (mut denied_child, mut denied_lines) = start_independent_reader(
        &["history-page", "journal", "public", "2", "none"],
        port,
        &db_path,
        &denied,
    )
    .await;
    assert_eq!(
        timeout(READER_BUDGET, denied_lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .as_deref(),
        Some("DENIED PERMISSION_DENIED")
    );
    assert_eq!(denied_child.wait().await.unwrap().code(), Some(77));

    // 2. Shared failure schedule on Page: commit A (event-1), receive B (event-2) and crash before commit (exit 70).
    let (mut crash_page, mut crash_lines) = start_independent_reader(
        &["history-page", "journal", "public", "2", "2"],
        port,
        &db_path,
        &handle,
    )
    .await;
    assert!(timeout(READER_BUDGET, crash_lines.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .starts_with("APPLIED "));
    assert!(timeout(READER_BUDGET, crash_lines.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .starts_with("RECEIVED_BEFORE_COMMIT "));
    assert_eq!(crash_page.wait().await.unwrap().code(), Some(70));

    // 3. Fresh process resumes Page from committed A cursor: receives B again, commits B and C, reaches PAGE_END.
    let (mut resume_page, mut resume_lines) = start_independent_reader(
        &["history-page", "journal", "public", "2", "none"],
        port,
        &db_path,
        &handle,
    )
    .await;
    assert!(timeout(READER_BUDGET, resume_lines.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .starts_with("APPLIED "));
    assert!(timeout(READER_BUDGET, resume_lines.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .starts_with("APPLIED "));
    assert_eq!(
        timeout(READER_BUDGET, resume_lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .as_deref(),
        Some("PAGE_END")
    );
    assert_eq!(resume_page.wait().await.unwrap().code(), Some(0));

    // 4. Watch receives READY (no checkpoint advance), receives event-4 and crashes before commit (exit 70).
    let (mut crash_watch, mut cw_lines) = start_independent_reader(
        &["history-watch", "journal", "public", "none", "crash"],
        port,
        &db_path,
        &handle,
    )
    .await;
    assert_eq!(
        timeout(READER_BUDGET, cw_lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .as_deref(),
        Some("READY")
    );
    append(&export, 4);
    assert!(timeout(READER_BUDGET, cw_lines.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .starts_with("RECEIVED_BEFORE_COMMIT "));
    assert_eq!(crash_watch.wait().await.unwrap().code(), Some(70));

    // 5. Fresh Watch process resumes and commits event-4 once, then survives real collector kill & restart for event-5.
    let (mut watch_ok, mut w_lines) = start_independent_reader(
        &["history-watch", "journal", "public", "1", "none"],
        port,
        &db_path,
        &handle,
    )
    .await;
    assert!(timeout(READER_BUDGET, w_lines.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .starts_with("APPLIED "));
    assert_eq!(watch_ok.wait().await.unwrap().code(), Some(0));

    collector.0.kill().unwrap();
    collector.0.wait().unwrap();
    append(&export, 5);
    let (_restarted, _, second_port) = start_reads(root, &config, &state).await;
    export.polled(2).await;

    let (mut watch_after_restart, mut wr_lines) = start_independent_reader(
        &["history-watch", "journal", "public", "1", "none"],
        second_port,
        &db_path,
        &handle,
    )
    .await;
    assert!(timeout(READER_BUDGET, wr_lines.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .starts_with("APPLIED "));
    assert_eq!(watch_after_restart.wait().await.unwrap().code(), Some(0));

    // 6. Verify exact ordered events 1..5 with zero gaps and zero duplicates.
    let (mut verify_child, mut verify_lines) = start_independent_reader(
        &[
            "history-verify",
            "journal",
            "public",
            r#"["event-1","event-2","event-3","event-4","event-5"]"#,
        ],
        second_port,
        &db_path,
        &handle,
    )
    .await;
    assert_eq!(
        timeout(READER_BUDGET, verify_lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .as_deref(),
        Some("EXACT")
    );
    assert_eq!(verify_child.wait().await.unwrap().code(), Some(0));

    // 7. Revoke grant and verify fresh Watch is refused (UNAUTHENTICATED, exit 77).
    admin(&config, &state, &["revoke", "--", &reader_id]);
    let (mut revoked_child, mut revoked_lines) = start_independent_reader(
        &["history-watch", "journal", "public", "none", "none"],
        second_port,
        &db_path,
        &handle,
    )
    .await;
    assert_eq!(
        timeout(READER_BUDGET, revoked_lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .as_deref(),
        Some("DENIED UNAUTHENTICATED")
    );
    assert_eq!(revoked_child.wait().await.unwrap().code(), Some(77));
}

#[cfg(all(feature = "mc-contracts", target_os = "linux"))]
#[path = "peer_client.rs"]
mod peer_client;
