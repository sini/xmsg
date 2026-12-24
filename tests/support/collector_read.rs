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

#[cfg(all(feature = "mc-contracts", target_os = "linux"))]
#[path = "peer_client.rs"]
mod peer_client;
