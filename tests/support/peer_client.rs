use super::*;
use tokio::io::AsyncReadExt;

const TARGET: &str = "22222222-2222-4222-8222-222222222222";

/// An address no other test process uses: 127.x.y.z from this process's ID, with ports below the
/// ephemeral range, so nothing can take one between choosing it and the daemon binding it.
fn own_address(port: u16) -> SocketAddr {
    let [_, high, mid, low] = std::process::id().to_be_bytes();
    ([127, high + 1, mid, low], port).into()
}

struct Peer {
    dir: std::path::PathBuf,
    node: String,
    pin: String,
    address: SocketAddr,
}
impl Peer {
    fn new(root: &Path, name: &str, port: u16) -> Self {
        let address = own_address(port);
        let dir = root.join(name);
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir(dir.join("sessions")).unwrap();
        let cert =
            rcgen::generate_simple_self_signed(vec!["localhost".into(), address.ip().to_string()])
                .unwrap();
        fs::write(dir.join("node.pem"), cert.cert.pem()).unwrap();
        fs::write(dir.join("node.key"), cert.signing_key.serialize_pem()).unwrap();
        let pin = xmsg::fed::spki_sha256_from_der(cert.cert.der()).unwrap();
        Self {
            dir,
            node: xmsg::node::node_name_from_pin(&pin).unwrap(),
            pin,
            address,
        }
    }

    async fn start(&self, remote: &Peer, messaging: Option<SocketAddr>) -> Collector {
        let dir = &self.dir;
        fs::write(
            dir.join("peers.json"),
            json!({remote.node.clone():{
                "pin":remote.pin,"address":remote.address,"allow":["send","observe"]
            }})
            .to_string(),
        )
        .unwrap();
        let mut cmd = spawn::command(BIN);
        cmd.env("HOME", dir)
            .env("XDG_RUNTIME_DIR", dir)
            .arg("serve")
            .arg("--db-path")
            .arg(dir.join("messages.db"))
            .arg("--sessions-dir")
            .arg(dir.join("sessions"))
            .arg("--http-sock")
            .arg(dir.join("http.sock"))
            .arg("--agent-sock")
            .arg(dir.join("agent.sock"))
            .arg("--register-sock")
            .arg(dir.join("register.sock"))
            .arg("--fed-cert")
            .arg(dir.join("node.pem"))
            .arg("--fed-key")
            .arg(dir.join("node.key"))
            .arg("--peers-file")
            .arg(dir.join("peers.json"))
            .arg("--fed-listen")
            .arg(self.address.to_string());
        if let Some(address) = messaging {
            cmd.arg("--messaging-grpc-listen").arg(address.to_string());
        }
        let mut daemon = Collector(
            cmd.stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap(),
        );
        timeout(DEADLINE, async {
            while !dir.join("http.sock").exists() {
                assert!(daemon.0.try_wait().unwrap().is_none());
                sleep(Duration::from_millis(30)).await;
            }
        })
        .await
        .expect("daemon startup");
        daemon
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires generated Python bindings via proto/peer-test/check.sh"]
async fn independent_peer_history() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let a = Peer::new(root, "a", 7001);
    let b = Peer::new(root, "b", 7002);
    let socket = b.dir.join("inbox.sock");
    let inbox = tokio::net::UnixListener::bind(&socket).unwrap();
    let pid = std::process::id();
    let stat = fs::read_to_string("/proc/self/stat").unwrap();
    let start = stat
        .rsplit_once(") ")
        .unwrap()
        .1
        .split_whitespace()
        .nth(19)
        .unwrap();
    fs::write(
        b.dir.join(format!("sessions/{pid}.json")),
        json!({
            "pid":pid,"sessionId":TARGET,"cwd": "b.dir/receiver",
            "status":"idle","kind":"interactive","startedAt":1000,"updatedAt":2000,
            "procStart":start,"messagingSocketPath":socket
        })
        .to_string(),
    )
    .unwrap();
    let mail = own_address(7003);
    let mut source = a.start(&b, None).await;
    let mut destination = b.start(&a, Some(mail)).await;
    let provider = Provider::start(root).await;
    let config = root.join("collector.json");
    fs::write(&config,json!({
        "client_cert":a.dir.join("node.pem"),"client_key":a.dir.join("node.key"),"observe_poll_ms":1000,
        "sources":[{"node":b.node,"address":b.address,"pin":b.pin}],
        "mission_control":{"public_origin":"https://collector.fixture.invalid","issuer":provider.issuer,
        "client_id":"fixture-web","native_client_id":"fixture-native",
        "redirect_uri":"https://collector.fixture.invalid/login/callback","allowlist":["owner@fixture.invalid"]}
    }).to_string()).unwrap();
    let state = root.join("state");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    seed_native_session(&config, &state, &provider.issuer);
    let (_collector, _, read_port) = start_reads(root, &config, &state).await;
    let handle = machine(&config, &state, "peer-reader", &b.node);
    let client = root.join("independent");
    fs::create_dir(&client).unwrap();
    fs::copy("proto/peer-test/client.py", client.join("client.py")).unwrap();
    fs::copy("proto/peer-test/fixture.py", client.join("fixture.py")).unwrap();
    let mut child = spawn::tokio_command(std::env::var_os("XMSG_READ_PYTHON").unwrap())
        .current_dir(&client)
        .args(["-u", "fixture.py"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let args = json!({"origin":a.node,"source":b.node,"target":TARGET,
        "mail":mail.to_string(),"history":format!("127.0.0.1:{read_port}"),
        "cert":a.dir.join("node.pem"),"key":a.dir.join("node.key"),"root":b.dir.join("node.pem"),
        "bearer":handle});
    child
        .stdin
        .take()
        .unwrap()
        .write_all(args.to_string().as_bytes())
        .await
        .unwrap();
    let output = timeout(Duration::from_secs(95), child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert!(output.status.success(), "independent client failed");
    let answer: Value = serde_json::from_slice(&output.stdout).unwrap();
    let db = rusqlite::Connection::open_with_flags(
        b.dir.join("messages.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let (n, commit): (i64, String) = db
        .query_row(
            "SELECT count(*),commit_id FROM mail_acceptance WHERE intent_id=?1",
            [answer["intent"].as_str().unwrap()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(n, 1);
    assert_eq!(answer["commit"], commit);
    assert_eq!(
        db.query_row("SELECT count(*) FROM mail_acceptance", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        2
    );
    for marker in ["proof-one", "proof-two"] {
        let (mut conn, _) = timeout(DEADLINE, inbox.accept()).await.unwrap().unwrap();
        let mut buf = String::new();
        timeout(DEADLINE, conn.read_to_string(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(buf.contains(marker));
    }
    assert!(timeout(Duration::from_millis(200), inbox.accept())
        .await
        .is_err());
    assert!(source.0.try_wait().unwrap().is_none() && destination.0.try_wait().unwrap().is_none());
    println!("PASS destination commit matches both Lookup results, two distinct intents, two ordered inbox deliveries");
}
