use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::pin::Pin;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::net::UnixListener;

use super::*;
use crate::discovery::{Candidate, CandidateTable, Source, TailnetState};

fn config_value(socket: &Path) -> Value {
    json!({
        "enabled":true,
        "provider":"tailscale",
        "ports":[7789,7788],
        "tailscale":{"tags":["tag:xmsg","tag:also"],"socket":socket}
    })
}

#[test]
fn provisional_socket_default_matches_compile_target() {
    let mut settings = config_value(Path::new("/tmp/unused-test.sock"));
    settings["tailscale"]
        .as_object_mut()
        .unwrap()
        .remove("socket");
    let configured: TailnetConfig = serde_json::from_value(settings).unwrap();
    #[cfg(target_os = "linux")]
    assert_eq!(
        configured.tailscale.socket,
        Path::new("/var/run/tailscale/tailscaled.sock")
    );
    #[cfg(target_os = "macos")]
    assert_eq!(
        configured.tailscale.socket,
        Path::new("/var/run/tailscaled.socket")
    );
    assert_ne!(
        configured.tailscale.socket,
        Path::new("/tmp/unused-test.sock")
    );
}

fn config(socket: &Path) -> TailnetConfig {
    let config: TailnetConfig = serde_json::from_value(config_value(socket)).unwrap();
    config.validate(600).unwrap();
    config
}

fn source(socket: &Path) -> TailscaleLocalSource {
    TailscaleLocalSource::from_config(&config(socket))
}

fn valid_peer(ips: &[&str], tags: &[&str]) -> Value {
    json!({"TailscaleIPs":ips,"Online":true,"Tags":tags})
}

async fn accept(listener: &UnixListener) -> UnixStream {
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        assert!(request.len() < 1024);
        request.push(stream.read_u8().await.unwrap());
    }
    let text = String::from_utf8(request).unwrap();
    assert!(text.starts_with("GET /localapi/v0/status HTTP/1.1\r\n"));
    assert!(text
        .lines()
        .any(|line| line.eq_ignore_ascii_case("host: local-tailscaled.sock")));
    stream
}

fn serve_reply(
    socket: &Path,
    status: &str,
    body: Vec<u8>,
    declared: usize,
) -> tokio::task::JoinHandle<()> {
    let listener = UnixListener::bind(socket).unwrap();
    let status = status.to_owned();
    tokio::spawn(async move {
        let mut stream = accept(&listener).await;
        let header =
            format!("HTTP/1.1 {status}\r\nContent-Length: {declared}\r\nConnection: close\r\n\r\n");
        stream.write_all(header.as_bytes()).await.unwrap();
        if let Err(error) = stream.write_all(&body).await {
            assert!(matches!(
                error.kind(),
                io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
            ));
        }
    })
}

async fn poll_reply(
    status: &str,
    body: Vec<u8>,
    declared: usize,
) -> Result<TailnetSnapshot, TailnetError> {
    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("local.sock");
    let task = serve_reply(&socket, status, body, declared);
    let result = source(&socket).poll_peers().await;
    task.await.unwrap();
    result
}

async fn poll_json(value: Value) -> Result<TailnetSnapshot, TailnetError> {
    let bytes = serde_json::to_vec(&value).unwrap();
    let len = bytes.len();
    poll_reply("200 OK", bytes, len).await
}

#[test]
fn t1_requires_explicit_ports_scope_provider_and_bounded_interval() {
    let path = Path::new("/fixture/tailscaled.sock");
    let base = config_value(path);
    let mut cases = Vec::new();
    for ports in [
        json!([]),
        json!([0]),
        json!([1, 1]),
        json!([1, 2, 3, 4, 5]),
        json!([65536]),
    ] {
        let mut value = base.clone();
        value["ports"] = ports;
        cases.push(value);
    }
    for tags in [json!([]), json!([""]), json!([" "]), json!(["tag:*"])] {
        let mut value = base.clone();
        value["tailscale"]["tags"] = tags;
        cases.push(value);
    }
    for prefixes in [
        json!([]),
        json!(["0.0.0.0/0"]),
        json!(["10.0.0.0/8"]),
        json!(["100.64.0.0/9"]),
        json!(["2001:db8::/32"]),
        json!(["fd7a:115c:a1e0::/47"]),
        json!(["100.64.0.1"]),
    ] {
        let mut value = base.clone();
        value["tailscale"]["prefixes"] = prefixes;
        cases.push(value);
    }
    for interval in [0, 4, 600, 601] {
        let mut value = base.clone();
        value["poll_interval_secs"] = json!(interval);
        cases.push(value);
    }
    for key in ["provider", "ports", "tailscale"] {
        let mut value = base.clone();
        value.as_object_mut().unwrap().remove(key);
        cases.push(value);
    }
    let mut wrong_provider = base.clone();
    wrong_provider["provider"] = json!("other");
    cases.push(wrong_provider);
    let mut url_override = base.clone();
    url_override["tailscale"]["url"] = json!("https://fixture.invalid");
    cases.push(url_override);

    for case in cases {
        if let Ok(parsed) = serde_json::from_value::<TailnetConfig>(case.clone()) {
            assert!(parsed.validate(600).is_err(), "{case} passed validation");
        }
    }
    let mut qualified = base;
    qualified["poll_interval_secs"] = json!(599);
    qualified["tailscale"]["prefixes"] =
        json!(["100.64.0.0/10", "100.73.0.0/16", "fd7a:115c:a1e0::/48"]);
    let qualified: TailnetConfig = serde_json::from_value(qualified).unwrap();
    assert!(qualified.enabled);
    assert!(qualified.validate(600).is_ok());
    assert!(qualified.validate(599).is_err());
    assert_eq!(config(path).poll_interval_secs, 30);
}

#[tokio::test]
async fn t3_socket_snapshot_filters_exact_tags_and_provider_prefixes_and_caps_each_family() {
    let snapshot = poll_json(json!({
        "Version":"1.2.3-fixture",
        "Self":valid_peer(&["100.64.9.9"], &["tag:xmsg"]),
        "Peer":{
            "private-v4":valid_peer(&["10.0.0.5"], &["tag:xmsg"]),
            "public-v4":valid_peer(&["8.8.8.8"], &["tag:xmsg"]),
            "public-v6":valid_peer(&["2001:db8::1"], &["tag:xmsg"]),
            "tag-prefix":valid_peer(&["100.64.1.2"], &["tag:xmsg-wider"]),
            "no-tags":{"TailscaleIPs":["100.64.1.3"],"Online":true},
            "unreadable-tags":{"TailscaleIPs":["100.64.1.4"],"Online":true,"Tags":["tag:xmsg",42]},
            "offline":{"TailscaleIPs":["100.64.1.5"],"Online":false,"Tags":["tag:xmsg"]},
            "valid":valid_peer(&[
                "100.64.0.9","100.64.0.2","100.64.0.2",
                "fd7a:115c:a1e0::9","fd7a:115c:a1e0::1","fd7a:115c:a1e0::1"
            ], &["tag:irrelevant","tag:also"]),
            "duplicates":valid_peer(&["100.64.0.2","fd7a:115c:a1e0::1"], &["tag:xmsg"])
        }
    }))
    .await
    .unwrap();
    assert_eq!(snapshot.listed_raw, 9);
    assert_eq!(snapshot.version.as_deref(), Some("1.2.3-fixture"));
    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("local.sock");
    let (addresses, out_of_scope) = expand_snapshot(&snapshot, &config(&socket));
    assert_eq!(
        out_of_scope, 7,
        "out-of-scope peers reached tailnet candidates"
    );
    let expected: Vec<SocketAddr> = [
        "100.64.0.2:7788",
        "100.64.0.2:7789",
        "[fd7a:115c:a1e0::1]:7788",
        "[fd7a:115c:a1e0::1]:7789",
    ]
    .into_iter()
    .map(|value| value.parse().unwrap())
    .collect();
    assert_eq!(addresses, expected);
    let mut table = CandidateTable::new();
    let now = Instant::now();
    let status = table.reconcile_tailnet_snapshot(
        &config(&socket),
        snapshot.clone(),
        now,
        Duration::from_secs(60),
    );
    assert_eq!(status.state, TailnetState::Active);
    assert_eq!(
        (
            status.listed,
            status.out_of_scope,
            status.kept,
            status.dropped
        ),
        (9, 7, 4, 0)
    );
    let mut retained = table.snapshot(now);
    retained.sort_by_key(|candidate| candidate.addr);
    assert_eq!(
        retained.iter().map(|row| row.addr).collect::<Vec<_>>(),
        expected
    );
    assert!(retained.iter().all(|row| row.source == Source::Tailnet
        && row.hint.is_none()
        && row.root_fp.is_none()
        && row.expires_at == now + Duration::from_secs(60)));

    let mut narrower = config_value(&socket);
    narrower["tailscale"]["prefixes"] = json!(["100.64.0.0/16"]);
    narrower["ports"] = json!([7788]);
    let narrower: TailnetConfig = serde_json::from_value(narrower).unwrap();
    narrower.validate(600).unwrap();
    let (addresses, out_of_scope) = expand_snapshot(&snapshot, &narrower);
    assert_eq!(addresses, expected[..1]);
    assert_eq!(out_of_scope, 7);
    assert!(narrower.same_scope(&config(&socket)));
    assert!(narrower.allows(expected[0]));
    assert!(expected[1..].iter().all(|addr| !narrower.allows(*addr)));
}

#[tokio::test]
async fn t5_socket_errors_and_version_diagnostics_follow_schema_not_version_numbers() {
    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("missing.sock");
    assert_eq!(
        source(&socket).poll_peers().await,
        Err(TailnetError::Unavailable)
    );
    assert_eq!(
        socket_error(io::ErrorKind::PermissionDenied.into()),
        TailnetError::Denied
    );
    assert_eq!(
        poll_reply("403 Forbidden", Vec::new(), 0).await,
        Err(TailnetError::Denied)
    );
    let complete = b"{\"Peer\":{}}".to_vec();
    assert_eq!(
        poll_reply("200 OK", complete.clone(), complete.len() + 5).await,
        Err(TailnetError::MalformedOrOversized)
    );
    assert_eq!(
        poll_reply("200 OK", vec![b'{'], 1).await,
        Err(TailnetError::MalformedOrOversized)
    );
    assert_eq!(
        poll_json(json!({"Version":"1.98.0","Peer":[]})).await,
        Err(TailnetError::MalformedOrOversized)
    );
    assert_eq!(
        poll_json(json!({"Version":"1.98.0"})).await,
        Err(TailnetError::MalformedOrOversized)
    );
    for broken in [
        json!({"Version":"1.98.0","Peer":{"missing-online":{"TailscaleIPs":["100.64.0.2"]}}}),
        json!({"Version":"1.98.0","Peer":{"missing-ips":{"Online":true}}}),
        json!({"Version":"1.98.0","Peer":{"array":[]}}),
    ] {
        assert_eq!(
            poll_json(broken).await,
            Err(TailnetError::MalformedOrOversized)
        );
    }
    let snapshot = poll_json(json!({"Peer":{"no-ips":{"TailscaleIPs":null,"Online":true}}}))
        .await
        .unwrap();
    assert_eq!(snapshot.listed_raw, 1);
    assert!(snapshot.peers[0].ips.is_empty());
    for value in [
        json!({"Peer":{}}),
        json!({"Peer":null}),
        json!({"Version":false,"Peer":{}}),
    ] {
        let snapshot = poll_json(value).await.unwrap();
        assert_eq!(snapshot.listed_raw, 0);
        assert!(snapshot.version.is_none());
    }
    let broken_peer =
        json!({"Online":true,"Tags":["tag:xmsg"],"TailscaleIPs":["100.64.0.2","bad-ip"]});
    for malformed in [
        json!({"Peer":{"bad":broken_peer}}),
        json!({"Version":"1.98.0","Peer":{"bad":broken_peer}}),
        json!({"Version":false,"Peer":{"bad":broken_peer}}),
    ] {
        assert_eq!(
            poll_json(malformed).await,
            Err(TailnetError::MalformedOrOversized)
        );
    }
    let snapshot = poll_json(json!({"Version":"1.0.0","Peer":{}}))
        .await
        .unwrap();
    assert_eq!(snapshot.version.as_deref(), Some("1.0.0"));
}

#[tokio::test]
async fn t5_valid_snapshots_prune_offline_untagged_and_empty_without_touching_mdns() {
    let directory = tempfile::tempdir().unwrap();
    let config = config(&directory.path().join("local.sock"));
    let mut table = CandidateTable::new();
    let now = Instant::now();
    let ttl = Duration::from_secs(60);
    let mdns = Candidate {
        addr: "10.0.0.1:7788".parse().unwrap(),
        source: Source::Mdns,
        hint: None,
        root_fp: None,
        seen_at: now,
        expires_at: now + ttl,
        insertion_gen: 0,
    };
    assert!(table.upsert(mdns.clone(), now));

    let snapshot = poll_json(json!({"Peer":{
        "one":valid_peer(&["100.64.0.2"], &["tag:xmsg"]),
        "two":valid_peer(&["100.64.0.3"], &["tag:xmsg"]),
        "three":valid_peer(&["100.64.0.4"], &["tag:xmsg"])
    }}))
    .await
    .unwrap();
    let status = table.reconcile_tailnet_snapshot(&config, snapshot, now, ttl);
    assert_eq!(status.kept, 6);

    let next = now + Duration::from_secs(1);
    let snapshot = poll_json(json!({"Peer":{
        "one":{"TailscaleIPs":["100.64.0.2"],"Online":false,"Tags":["tag:xmsg"]},
        "two":{"TailscaleIPs":["100.64.0.3"],"Online":true},
        "three":valid_peer(&["100.64.0.4"], &["tag:xmsg"])
    }}))
    .await
    .unwrap();
    let status = table.reconcile_tailnet_snapshot(&config, snapshot, next, ttl);
    assert_eq!((status.listed, status.kept, status.out_of_scope), (3, 2, 2));
    let rows = table.snapshot(next);
    assert_eq!(rows.len(), 3);
    assert!(rows.contains(&mdns));
    let last: IpAddr = "100.64.0.4".parse().unwrap();
    assert!(rows
        .iter()
        .filter(|row| row.source == Source::Tailnet)
        .all(|row| { row.addr.ip() == last && row.expires_at == next + ttl }));

    let empty_at = next + Duration::from_secs(1);
    let empty = poll_json(json!({"Peer":null})).await.unwrap();
    let status = table.reconcile_tailnet_snapshot(&config, empty, empty_at, ttl);
    assert_eq!(status.state, TailnetState::EmptyOk);
    assert_eq!(status.kept, 0);
    assert_eq!(table.snapshot(empty_at), vec![mdns]);
}

#[tokio::test]
async fn t5_valid_oversized_body_and_peer_count_fail_separately() {
    let peer = valid_peer(&["100.64.0.2"], &["tag:xmsg"]);
    let large = json!({"Peer":{"only":peer},"padding":"x".repeat(4 * 1024 * 1024 + 256)});
    let large_bytes = serde_json::to_vec(&large).unwrap();
    assert!(large_bytes.len() > 4 * 1024 * 1024);
    assert_eq!(large["Peer"].as_object().unwrap().len(), 1);
    assert_eq!(
        poll_json(large).await,
        Err(TailnetError::MalformedOrOversized),
        "oversized valid body was accepted"
    );

    let offline = json!({"TailscaleIPs":["100.64.0.2"],"Online":false});
    let peers = (0..1025)
        .map(|i| {
            (
                format!("peer-{i}"),
                if i == 0 {
                    peer.clone()
                } else {
                    offline.clone()
                },
            )
        })
        .collect::<serde_json::Map<_, _>>();
    let mut status = json!({"Peer":peers});
    assert!(serde_json::to_vec(&status).unwrap().len() < 4 * 1024 * 1024);
    assert_eq!(
        poll_json(status.clone()).await,
        Err(TailnetError::MalformedOrOversized)
    );
    status["Peer"].as_object_mut().unwrap().remove("peer-1024");
    assert_eq!(poll_json(status).await.unwrap().listed_raw, 1024);
}

struct ShutdownFails {
    stream: UnixStream,
    attempts: usize,
}

impl AsyncRead for ShutdownFails {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for ShutdownFails {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.attempts += 1;
        Poll::Ready(Err(io::ErrorKind::NotConnected.into()))
    }
}

#[tokio::test]
async fn t5_close_preserves_complete_replies_and_rejects_partial_frames() {
    let body = b"{\"Peer\":{}}";
    for (status, payload, declared, expected) in [
        ("200 OK", body.as_slice(), body.len(), Ok(())),
        ("403 Forbidden", &[][..], 0, Err(TailnetError::Denied)),
        (
            "200 OK",
            body.as_slice(),
            body.len() + 1,
            Err(TailnetError::MalformedOrOversized),
        ),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("local.sock");
        let server = serve_reply(&socket, status, payload.to_vec(), declared);
        let mut io = ShutdownFails {
            stream: UnixStream::connect(&socket).await.unwrap(),
            attempts: 0,
        };
        let result = tokio::time::timeout(DEADLINE, poll_http(&mut io))
            .await
            .unwrap()
            .map(|_| ());
        server.await.unwrap();
        assert_eq!(result, expected, "fixture frame was misclassified at close");
        assert_eq!(
            io.attempts, 0,
            "one-shot status poll attempted explicit shutdown"
        );
    }
}

fn read_reports_closed(result: io::Result<u8>) -> bool {
    result.is_err_and(|error| {
        matches!(
            error.kind(),
            io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
        )
    })
}

async fn check_closed_read_kinds() {
    use tokio::net::{TcpListener, TcpStream};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    for expected in [io::ErrorKind::UnexpectedEof, io::ErrorKind::ConnectionReset] {
        let mut client = TcpStream::connect(address).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        if expected == io::ErrorKind::UnexpectedEof {
            let pending = tokio::time::timeout(Duration::from_millis(25), client.read_u8()).await;
            assert!(pending.is_err(), "read completed while the peer was open");
            assert!(!read_reports_closed(Err(io::ErrorKind::TimedOut.into())));
            crate::test_socket::shutdown_async_quietly(&mut server).await;
        } else {
            // Use TCP so zero linger produces an abortive close on both kernels.
            server.set_zero_linger().unwrap();
        }
        drop(server);
        let error = tokio::time::timeout(Duration::from_secs(3), client.read_u8())
            .await
            .expect("peer closure was not observed")
            .unwrap_err();
        assert_eq!(error.kind(), expected);
        assert!(read_reports_closed(Err(error)));
    }
}

#[tokio::test(start_paused = true)]
async fn t5_slow_drip_cannot_extend_whole_request_timeout_and_socket_is_closed() {
    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("local.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let started = Arc::new(tokio::sync::Notify::new());
    let writes = Arc::new(AtomicUsize::new(0));
    let (first_closed, wait_first_closed) = tokio::sync::oneshot::channel();
    let task = tokio::spawn({
        let started = started.clone();
        let writes = writes.clone();
        async move {
            let mut stream = accept(&listener).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\n{")
                .await
                .unwrap();
            started.notify_one();
            loop {
                tokio::select! {
                    read = stream.read_u8() => {
                        assert!(read_reports_closed(read), "slow-drip socket did not close");
                        break;
                    }
                    _ = tokio::time::sleep(Duration::from_millis(200)) => {
                        if let Err(error) = stream.write_all(b" ").await {
                            assert!(matches!(
                                error.kind(),
                                io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                            ));
                            break;
                        }
                        writes.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
            drop(stream);
            first_closed.send(()).unwrap();
            let mut next = accept(&listener).await;
            next.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"Peer\":{}}",
            )
            .await
            .unwrap();
        }
    });
    let poll = tokio::spawn(async move {
        let source = source(&socket);
        assert_eq!(
            tokio::time::timeout(DEADLINE + Duration::from_millis(200), source.poll_peers())
                .await
                .expect("slow drip extended the whole-request timeout"),
            Err(TailnetError::Unavailable)
        );
        // The follow-up uses real socket readiness, which can lag paused time.
        tokio::time::resume();
        tokio::time::timeout(Duration::from_secs(3), wait_first_closed)
            .await
            .expect("fixture did not observe first socket closure")
            .expect("fixture stopped without reporting first socket closure");
        source.poll_peers().await
    });
    tokio::time::timeout(Duration::from_secs(3), started.notified())
        .await
        .unwrap();
    assert_eq!(poll.await.unwrap().unwrap().listed_raw, 0);
    task.await.unwrap();
    assert!(writes.load(Ordering::SeqCst) > 1);
    check_closed_read_kinds().await;
}

#[test]
fn t5_missing_and_denied_socket_never_launch_tailscale_cli() {
    const CHILD: &str = "XMSG_TAILNET_NO_CLI_TEST_CHILD";
    if let Some(directory) = std::env::var_os(CHILD) {
        let directory = PathBuf::from(directory);
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                assert_eq!(
                    source(&directory.join("missing.sock")).poll_peers().await,
                    Err(TailnetError::Unavailable)
                );
                assert_eq!(
                    poll_reply("403 Forbidden", Vec::new(), 0).await,
                    Err(TailnetError::Denied)
                );
            });
        return;
    }

    let directory = tempfile::tempdir().unwrap();
    let cli = directory.path().join("tailscale");
    std::fs::write(
        &cli,
        "#!/bin/sh\nprintf '%s' called > \"$TAILNET_CLI_MARKER\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o700)).unwrap();
    let marker = directory.path().join("called");
    assert!(Command::new(&cli)
        .env("TAILNET_CLI_MARKER", &marker)
        .status()
        .unwrap()
        .success());
    assert!(marker.is_file());
    std::fs::remove_file(&marker).unwrap();

    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "discovery::tailnet::tests::t5_missing_and_denied_socket_never_launch_tailscale_cli",
            "--exact",
        ])
        .env(CHILD, directory.path())
        .env("PATH", directory.path())
        .env("TAILNET_CLI_MARKER", &marker)
        .output()
        .unwrap();
    assert!(
        output.status.success()
            && String::from_utf8_lossy(&output.stdout).contains("1 passed")
            && !marker.exists(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
