mod agy_env;
#[path = "support/spawn.rs"]
mod spawn;
use agy_env::ScrubAgyEnv;

#[test]
fn list_help_exposes_operator_command() {
    let output = spawn::command(env!("CARGO_BIN_EXE_xmsg"))
        .args(["list", "--help"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::{fs::PermissionsExt, net::UnixStream};
use std::path::PathBuf;
use std::process::{Child, Output, Stdio};
use std::time::{Duration, Instant};

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn frame(stream: &mut BufReader<UnixStream>, value: Value) -> Value {
    writeln!(stream.get_mut(), "{value}").unwrap();
    let mut line = String::new();
    stream.read_line(&mut line).unwrap();
    serde_json::from_str(&line).unwrap()
}

#[test]
fn receiver_process() {
    let Ok(dir) = std::env::var("XMSG_OPERATOR_RECEIVER") else {
        return;
    };
    let dir = PathBuf::from(dir);
    let mut stream = BufReader::new(UnixStream::connect(dir.join("run/register.sock")).unwrap());
    stream
        .get_mut()
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let response = frame(
        &mut stream,
        json!({"harness":"svc", "name":"operator-receiver"}),
    );
    assert_eq!(response["status"], "ok", "{response}");
    fs::write(dir.join("ready"), "ready").unwrap();
    loop {
        let message = frame(&mut stream, json!({"action":"poll", "waitSecs":1}));
        if message["action"] == "deliver" {
            let id = message["messageId"].as_str().unwrap();
            let response = frame(
                &mut stream,
                json!({"action":"reply", "messageId":id, "text":"operator reply"}),
            );
            assert_eq!(response["status"], "ok", "{response}");
            let response = frame(&mut stream, json!({"action":"ack", "messageId":id}));
            assert_eq!(response["status"], "ok", "{response}");
        }
    }
}

fn wait_for(mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !predicate() {
        assert!(Instant::now() < deadline, "fixture did not become ready");
        std::thread::sleep(Duration::from_millis(25));
    }
}

struct Fixture {
    _receiver: Process,
    _daemon: Process,
    socket: PathBuf,
    _dir: tempfile::TempDir,
}
impl Fixture {
    fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        for name in ["run", "sessions"] {
            fs::create_dir(dir.path().join(name)).unwrap();
            fs::set_permissions(dir.path().join(name), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let socket = dir.path().join("run/http.sock");
        let daemon = Process(
            spawn::command(env!("CARGO_BIN_EXE_xmsg"))
                .scrub_agy_env()
                .env("HOME", dir.path())
                .env("CODEX_HOME", dir.path().join("codex"))
                .env_remove("XMSG_CODEX_HOME")
                .env("XDG_RUNTIME_DIR", dir.path().join("run"))
                .env_remove("XMSG_HOST_LABEL")
                .arg("serve")
                .arg("--codex-home")
                .arg(dir.path().join("codex"))
                .arg("--db-path")
                .arg(dir.path().join("xmsg.db"))
                .arg("--sessions-dir")
                .arg(dir.path().join("sessions"))
                .arg("--http-sock")
                .arg(&socket)
                .arg("--agent-sock")
                .arg(dir.path().join("run/agent.sock"))
                .arg("--register-sock")
                .arg(dir.path().join("run/register.sock"))
                .arg("--svc-exe")
                .arg(format!(
                    "operator-receiver={}",
                    std::env::current_exe().unwrap().display()
                ))
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        wait_for(|| {
            UnixStream::connect(&socket).is_ok()
                && UnixStream::connect(dir.path().join("run/register.sock")).is_ok()
        });
        let receiver = Process(
            spawn::command(std::env::current_exe().unwrap())
                .args(["receiver_process", "--exact", "--nocapture"])
                .env("XMSG_OPERATOR_RECEIVER", dir.path())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        wait_for(|| dir.path().join("ready").exists());
        Self {
            _receiver: receiver,
            _daemon: daemon,
            socket,
            _dir: dir,
        }
    }
    fn run(&self, args: &[&str], stdin: Option<&str>) -> Output {
        let mut child = spawn::command(env!("CARGO_BIN_EXE_xmsg"))
            .env("XMSG_HTTP_SOCK", &self.socket)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if let Some(text) = stdin {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(text.as_bytes())
                .unwrap();
        }
        child.wait_with_output().unwrap()
    }
    fn json(&self, args: &[&str], stdin: Option<&str>) -> Value {
        let output = self.run(args, stdin);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = String::from_utf8(output.stdout).unwrap();
        let value: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(text.trim_end().lines().count(), 1, "JSON must be compact");
        value
    }
}

#[test]
fn operator_round_trip_over_unix_socket() {
    let fixture = Fixture::start();
    let listed = fixture.json(
        &["list", "--kind", "service", "--status", "live", "--json"],
        None,
    );
    assert_eq!(
        listed["recipients"].as_array().unwrap().len(),
        1,
        "{listed}"
    );
    assert!(listed["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .all(|node| node["status"] == "ok"));
    let address = listed["recipients"][0]["address"].as_str().unwrap();
    let node = listed["recipients"][0]["node"].as_str().unwrap();
    let located = fixture.json(&["locate", address, "--json"], None);
    assert_eq!(located["locators"][0]["recipient"]["address"], address);
    assert_eq!(located["locators"][0]["resume"], Value::Null);
    assert_eq!(located["locators"][0]["reason"], "live");
    assert_eq!(located["locators"][0]["native_id"], Value::Null);
    assert_eq!(
        fixture.json(
            &[
                "list",
                "--node",
                node,
                "--json",
                "--http-sock",
                fixture.socket.to_str().unwrap()
            ],
            None
        ),
        listed
    );
    let human = fixture.run(&["list"], None);
    assert!(human.status.success());
    let human = String::from_utf8(human.stdout).unwrap();
    for heading in ["ADDRESS", "KIND", "LABEL", "STATUS", "NODE"] {
        assert!(human.contains(heading), "{human}");
    }
    let sent = fixture.json(
        &[
            "send",
            address,
            "--idempotency-key",
            "operator-one",
            "--json",
        ],
        Some("stdin message\n"),
    );
    let id = sent["message_id"].as_str().unwrap();
    let replay = fixture.json(
        &[
            "send",
            address,
            "-",
            "--idempotency-key",
            "operator-one",
            "--json",
        ],
        Some("stdin message\n"),
    );
    assert_eq!(replay["message_id"], sent["message_id"]);
    let detail = fixture.json(&["show", id, "--json"], None);
    let (status, raw) =
        xmsg::http::http_request_unix(&fixture.socket, "GET", &format!("/v1/messages/{id}"), None)
            .unwrap();
    assert_eq!(status.as_u16(), 200);
    let api: Value = serde_json::from_str(&raw).unwrap();
    for key in [
        "id",
        "createdAt",
        "sessionId",
        "fromName",
        "bytes",
        "recipientHarness",
        "threadId",
    ] {
        assert_eq!(detail[key], api[key], "show must retain API field {key}");
    }
    assert_eq!(detail["id"], id);
    assert_eq!(detail["fromName"], format!("cli · anon@{node}"));
    assert_eq!(detail["bytes"], "stdin message\n".len());
    let mut replies = Value::Null;
    wait_for(|| {
        replies = fixture.json(&["replies", id, "--wait", "1", "--json"], None);
        replies.to_string().contains("operator reply")
    });
    for args in [
        vec!["show", id],
        vec!["replies", id],
        vec!["send", address, "human message"],
    ] {
        let output = fixture.run(&args, None);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!output.stdout.is_empty());
    }
    let error = fixture.run(&["send", "unknown-target", "hello", "--json"], None);
    assert!(!error.status.success());
    let error: Value = serde_json::from_slice(&error.stdout).unwrap();
    assert_eq!(error["error"], "not_found", "{error}");
}

#[test]
fn address_shaped_sender_is_rejected_before_socket_access() {
    let dir = tempfile::tempdir().unwrap();
    for sender in ["operator@node", "operator/child"] {
        let output = spawn::command(env!("CARGO_BIN_EXE_xmsg"))
            .args(["send", "target", "hello", "--from", sender, "--http-sock"])
            .arg(dir.path().join("missing.sock"))
            .output()
            .unwrap();
        assert!(!output.status.success());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains("from"), "{error}");
        assert!(
            !error.contains("No such file"),
            "validation must precede socket access: {error}"
        );
    }
}

#[test]
fn check_peers_help_explains_validation() {
    let output = spawn::command(env!("CARGO_BIN_EXE_xmsg"))
        .args(["check-peers", "--help"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).unwrap();
    assert!(help.contains("Validate a peers file (the same rules `serve` applies at startup); exit 0 if valid, otherwise print the failing rule. Use it in CI or before a deploy."), "{help}");
}

#[test]
fn list_limit_reports_truncation_in_text_and_metadata_in_json() {
    let temp = tempfile::tempdir().unwrap();
    let socket = temp.path().join("http.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let expected = json!({"recipients":[{"address":"one@node","kind":"service","status":"live","node":"node"}],"nodes":[],"total":2,"truncated":true});
    let body = expected.to_string();
    let server = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert!(line.contains("limit=1"), "{line}");
            loop {
                line.clear();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" {
                    break;
                }
            }
            write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body).unwrap();
        }
    });
    for json_output in [false, true] {
        let mut command = spawn::command(env!("CARGO_BIN_EXE_xmsg"));
        command.args([
            "list",
            "--limit",
            "1",
            "--http-sock",
            socket.to_str().unwrap(),
        ]);
        if json_output {
            command.arg("--json");
        }
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        if json_output {
            assert_eq!(serde_json::from_str::<Value>(&stdout).unwrap(), expected);
        } else {
            assert!(
                stdout.contains("Showing 1 of 2; narrow filters or raise --limit."),
                "{stdout}"
            );
        }
    }
    server.join().unwrap();
    for limit in ["0", "501"] {
        let output = spawn::command(env!("CARGO_BIN_EXE_xmsg"))
            .args(["list", "--limit", limit])
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("--limit"));
    }
}

#[test]
fn locate_requires_both_viewer_config_and_request_for_detail_and_escapes_display() {
    use std::os::unix::net::UnixListener;
    for configured in [false, true] {
        for requested in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let socket = root.path().join("http.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            let config = root.path().join("locate.toml");
            fs::write(&config,format!("[locate]\ndetail = {configured}\n[locate.reach]\n'local.example' = 'ssh local; touch SHOULD_NOT_EXECUTE'\n")).unwrap();
            let server = std::thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut reader = BufReader::new(stream);
                let mut first = String::new();
                reader.read_line(&mut first).unwrap();
                let mut line = String::new();
                loop {
                    line.clear();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" {
                        break;
                    }
                }
                let body=json!({"locators":[{"recipient":{"address":"id@local.example","kind":"instance","harness":"pi","label":"label\u{1b}[2J","status":"registered","node":"local.example","user":"owner"},"native_id":"native","resume":null,"reason":"live","env":{"kind":"tmux","ref":"%3"},"cwd":"/private"}],"nodes":[{"node":"local.example","status":"ok"}]}).to_string();
                write!(reader.get_mut(),"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",body.len(),body).unwrap();
                first
            });
            let mut command = spawn::command(env!("CARGO_BIN_EXE_xmsg"));
            command
                .args(["locate", "id", "--http-sock"])
                .arg(&socket)
                .arg("--locate-config")
                .arg(&config)
                .arg("--json");
            if requested {
                command.arg("--detail");
            }
            let output = command.output().unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let expected = configured && requested;
            let request = server.join().unwrap();
            assert!(
                request.contains(&format!("detail={expected}")),
                "viewer detail conjunction was bypassed: {request}"
            );
            assert!(
                !request.contains("ssh"),
                "viewer config leaked into request"
            );
            let result: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(
                result["locators"][0]["cwd"].is_string(),
                expected,
                "viewer redaction mismatch"
            );
            assert_eq!(result["locators"][0]["env"]["ref"].is_string(), expected);
            assert!(!result.to_string().contains("SHOULD_NOT_EXECUTE"));
        }
    }
}

#[test]
fn locate_text_displays_only_local_reach_as_inert_separate_hint() {
    use std::os::unix::net::UnixListener;
    let root = tempfile::tempdir().unwrap();
    let socket = root.path().join("http.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let marker = root.path().join("must-not-execute");
    let hint = format!("ssh local;\u{1b}[4J; touch {}", marker.display());
    let config = root.path().join("viewer.toml");
    fs::write(
        &config,
        format!(
            "[locate]\ndetail = true\n[locate.reach]\n'local.example' = {}\n",
            serde_json::to_string(&hint).unwrap()
        ),
    )
    .unwrap();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(stream);
        let mut request = String::new();
        reader.read_line(&mut request).unwrap();
        let mut line = String::new();
        loop {
            line.clear();
            reader.read_line(&mut line).unwrap();
            if line == "\r\n" {
                break;
            }
        }
        let body=json!({"locators":[{"recipient":{"address":"id@local.example","kind":"instance","harness":"pi","label":"label\u{1b}[2J","status":"registered","node":"local.example","user":"owner"},"native_id":"native","resume":null,"reason":"live","env":{"kind":"tmux","ref":"%3\u{1b}[3J"},"cwd":"/work"}],"nodes":[{"node":"local.example","status":"ok"}]}).to_string();
        write!(reader.get_mut(),"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",body.len(),body).unwrap();
        request
    });
    let output = spawn::command(env!("CARGO_BIN_EXE_xmsg"))
        .args(["locate", "id", "--detail", "--http-sock"])
        .arg(&socket)
        .arg("--locate-config")
        .arg(&config)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        !text.contains('\u{1b}'),
        "raw terminal escape reached CLI output"
    );
    assert!(
        text.contains("label\\u{1b}[2J"),
        "label was not escaped: {text}"
    );
    assert!(
        text.contains("ref=%3\\u{1b}[3J"),
        "reference was not escaped: {text}"
    );
    assert!(
        text.contains("\n\nReach hint (display only):\n  ssh local;\\u{1b}[4J; touch "),
        "reach hint was not separate and inert: {text}"
    );
    assert!(!marker.exists(), "display-only reach hint was executed");
    assert!(!server.join().unwrap().contains("ssh"));
}

#[test]
fn label_clients_require_capability_and_never_retry_an_unconfirmed_write() {
    use std::os::unix::net::UnixListener;
    use xmsg::mcp::{handle_jsonrpc, McpConfig};
    let tmp = tempfile::tempdir().unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let socket = tmp.path().join("agent.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let mut config = McpConfig::new(vec![], String::new()).with_agent_sock(socket.clone());
    let client = reqwest::blocking::Client::new();
    let rpc = |config: &McpConfig, args: Value| {
        let msg = json!({"jsonrpc":"2.0","id":"tool-1","method":"tools/call",
            "params":{"name":"label","arguments":args,"_meta":{"sessionId":"root","threadId":"thread","x-codex-turn-metadata":{"turn_id":"turn"}}}});
        handle_jsonrpc(config, &client, &msg).unwrap()["result"].clone()
    };
    for key in [
        "from",
        "source",
        "owner",
        "target",
        "harness",
        "service",
        "as_agent",
        "operation_id",
        "codex_session",
        "session_id",
    ] {
        let mut args = json!({"label":"review"});
        args[key] = json!("forged");
        assert_eq!(rpc(&config, args)["isError"], true);
    }
    for args in [
        json!({}),
        json!({"label":1}),
        json!({"label":"bad@node"}),
        json!({"label":" review "}),
        json!({"label":"review","expected_revision":null}),
        json!({"label":"review","expected_revision":-1}),
        json!({"label":"review","expected_revision":1.25}),
    ] {
        assert_eq!(rpc(&config, args)["isError"], true);
    }
    config.reply_only = true;
    assert_eq!(rpc(&config, json!({"label":"review"}))["isError"], true);
    config.reply_only = false;
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let server = std::thread::spawn(move || {
        let mut frames = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(15);
        while frames.len() < 5 {
            let (mut stream, _) = match listener.accept() {
                Ok(pair) => pair,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                }
                Err(e) => panic!("expected client frame: {e}"),
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            let frame: Value = serde_json::from_str(&line).unwrap();
            if frame["action"] == "capabilities" {
                let capabilities = if frames.is_empty() {
                    json!([])
                } else {
                    json!(["label_v2"])
                };
                writeln!(
                    stream,
                    "{}",
                    json!({"status":"ok","capabilities":capabilities})
                )
                .unwrap();
            }
            frames.push(frame);
        }
        frames
    });
    let unsupported = spawn::command(env!("CARGO_BIN_EXE_xmsg"))
        .args(["label", "set", "review", "--json", "--agent-sock"])
        .arg(&socket)
        .output()
        .unwrap();
    assert!(!unsupported.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&unsupported.stdout).unwrap()["error"],
        "unsupported"
    );
    let args = json!({"label":"review","expected_revision":u64::MAX});
    let first = rpc(&config, args.clone());
    assert_eq!(
        first["structuredContent"]["error"], "outcome_unknown",
        "{first}"
    );
    let replay = rpc(&config, args);
    assert_eq!(first, replay);
    let frames = server.join().unwrap();
    assert_eq!(
        frames
            .iter()
            .map(|f| f["action"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "capabilities",
            "capabilities",
            "label",
            "capabilities",
            "label"
        ]
    );
    assert_eq!(frames[2], frames[4]);
    assert_eq!(frames[2]["expected_revision"], u64::MAX);
    assert_eq!(
        frames[2]["operation_id"],
        first["structuredContent"]["operation_id"]
    );
    for frame in &frames[1..] {
        assert_eq!(frame["codex_session"], "root");
        assert_eq!(frame["codex_thread"], "thread");
        assert_eq!(frame["codex_turn"], "turn");
    }
}

#[test]
fn list_shows_label_source_revision_and_shadowed_flag() {
    let fixture = Fixture::start();
    let register_sock = fixture._dir.path().join("run/register.sock");
    let agent_sock = fixture._dir.path().join("run/agent.sock");
    let mut reg1 = BufReader::new(UnixStream::connect(&register_sock).unwrap());
    let r1 = frame(&mut reg1, json!({"harness":"pi"}));
    assert_eq!(r1["status"], "ok", "{r1}");
    let addr1 = r1["address"].as_str().unwrap().to_owned();

    let mut agent = BufReader::new(UnixStream::connect(&agent_sock).unwrap());
    let relabel = frame(
        &mut agent,
        json!({"action":"label","label":"worker","operation_id":"op-worker"}),
    );
    assert_eq!(relabel["status"], "ok", "{relabel}");
    let rev = relabel["revision"].as_u64().unwrap();

    let listed = fixture.json(&["list", "--kind", "instance", "--json"], None);
    let row1 = listed["recipients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["address"] == addr1)
        .unwrap_or_else(|| panic!("missing {addr1} in {listed}"));
    assert_eq!(row1["label"], "worker");
    assert_eq!(row1["label_source"], "self");
    assert_eq!(row1["label_revision"], rev);
    assert_eq!(row1["label_shadowed"], false);

    let human = fixture.run(&["list"], None);
    assert!(human.status.success());
    let human = String::from_utf8(human.stdout).unwrap();
    assert!(human.contains("SOURCE"), "{human}");
    assert!(human.contains(&format!("self:{rev}")), "{human}");

    let mut mcp_cfg = xmsg::mcp::McpConfig::new(
        vec![fixture._dir.path().join("sessions")],
        "http://127.0.0.1:0".into(),
    );
    mcp_cfg.http_sock = Some(fixture.socket.clone());
    mcp_cfg.agent_sock = agent_sock;
    let client = reqwest::blocking::Client::new();
    let mcp_out = xmsg::mcp::execute_tool(&mcp_cfg, &client, "list", &json!({"kind": "instance"}));
    let mcp_text = mcp_out["content"][0]["text"].as_str().unwrap();
    let mcp_val: Value = serde_json::from_str(mcp_text).unwrap();
    let mcp_row = mcp_val["recipients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["address"] == addr1)
        .unwrap_or_else(|| panic!("missing {addr1} in {mcp_val}"));
    assert_eq!(mcp_row["label_source"], "self");
    assert_eq!(mcp_row["label_revision"], rev);
    assert_eq!(mcp_row["label_shadowed"], false);
}

#[test]
fn default_local_list_omits_label_details_for_frozen_pre_927_clients() {
    #[derive(Debug, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct FrozenRecipient {
        address: String,
        kind: String,
        #[serde(default)]
        harness: Option<String>,
        #[serde(default)]
        label: Option<String>,
        status: String,
        node: String,
        user: String,
        #[serde(default)]
        registered_at: Option<i64>,
        #[serde(default)]
        last_seen: Option<i64>,
        #[serde(default)]
        context: Option<Value>,
        #[serde(default)]
        tags: Vec<String>,
    }

    #[derive(Debug, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct FrozenListResult {
        recipients: Vec<FrozenRecipient>,
        nodes: Vec<Value>,
        total: usize,
        truncated: bool,
        #[serde(default)]
        coverage: Option<Value>,
    }

    let fixture = Fixture::start();
    let register_sock = fixture._dir.path().join("run/register.sock");
    let agent_sock = fixture._dir.path().join("run/agent.sock");
    let mut reg1 = BufReader::new(UnixStream::connect(&register_sock).unwrap());
    let r1 = frame(&mut reg1, json!({"harness":"pi"}));
    assert_eq!(r1["status"], "ok", "{r1}");
    let addr1 = r1["address"].as_str().unwrap().to_owned();

    let mut agent = BufReader::new(UnixStream::connect(&agent_sock).unwrap());
    let relabel = frame(
        &mut agent,
        json!({"action":"label","label":"worker","operation_id":"op-frozen"}),
    );
    assert_eq!(relabel["status"], "ok", "{relabel}");
    let rev = relabel["revision"].as_u64().unwrap();

    // Default HTTP /v1/recipients (no label_details) must parse under pre-#927 deny_unknown_fields.
    let (status, body) = xmsg::http::http_request_unix_within(
        &fixture.socket,
        "GET",
        "/v1/recipients?kind=instance",
        None,
        std::time::Duration::from_secs(5),
    )
    .unwrap();
    assert!(status.is_success(), "{status}: {body}");
    let frozen_http: FrozenListResult = serde_json::from_str(&body)
        .unwrap_or_else(|e| panic!("pre-#927 HTTP parse failed: {e}: {body}"));
    assert!(frozen_http.recipients.iter().any(|r| r.address == addr1));

    // Default agent.sock list (no label_details) must also parse under pre-#927 deny_unknown_fields.
    let mut agent_list = frame(&mut agent, json!({"action":"list","kind":"instance"}));
    assert_eq!(agent_list["status"], "ok", "{agent_list}");
    agent_list.as_object_mut().unwrap().remove("status");
    let frozen_agent: FrozenListResult = serde_json::from_value(agent_list.clone())
        .unwrap_or_else(|e| panic!("pre-#927 agent.sock parse failed: {e}: {agent_list}"));
    assert!(frozen_agent.recipients.iter().any(|r| r.address == addr1));

    // Opt-in HTTP & agent.sock paths still return label_source, label_revision, label_shadowed.
    let (opt_status, opt_body) = xmsg::http::http_request_unix_within(
        &fixture.socket,
        "GET",
        "/v1/recipients?kind=instance&label_details=true",
        None,
        std::time::Duration::from_secs(5),
    )
    .unwrap();
    assert!(opt_status.is_success(), "{opt_status}: {opt_body}");
    let opt_http: Value = serde_json::from_str(&opt_body).unwrap();
    let http_row = opt_http["recipients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["address"] == addr1)
        .unwrap();
    assert_eq!(http_row["label_source"], "self");
    assert_eq!(http_row["label_revision"], rev);
    assert_eq!(http_row["label_shadowed"], false);

    let opt_agent = frame(
        &mut agent,
        json!({"action":"list","kind":"instance","label_details":true}),
    );
    let agent_row = opt_agent["recipients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["address"] == addr1)
        .unwrap();
    assert_eq!(agent_row["label_source"], "self");
    assert_eq!(agent_row["label_revision"], rev);
    assert_eq!(agent_row["label_shadowed"], false);
}

#[test]
fn new_mcp_list_falls_back_when_old_daemon_rejects_label_details() {
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let http_sock = dir.path().join("http.sock");
    let agent_sock = dir.path().join("agent.sock");

    let old_list_json = json!({
        "recipients": [{
            "address": "11111111-1111-4111-8111-111111111111@old-node",
            "kind": "instance",
            "harness": "claude",
            "label": "legacy",
            "status": "live",
            "node": "old-node",
            "user": "sini",
            "registered_at": 1700000000
        }],
        "nodes": [{"node": "old-node", "status": "ok"}],
        "total": 1,
        "truncated": false
    });

    // 1. Mock old daemon on http.sock (400 unknown field `label_details`, then 200 without it).
    let http_listener = UnixListener::bind(&http_sock).unwrap();
    let http_json = old_list_json.to_string();
    let http_srv = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = http_listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            if req.contains("label_details") {
                let body = "Failed to deserialize query string: unknown field `label_details`";
                let resp = format!(
                    "HTTP/1.1 400 Bad Request\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(resp.as_bytes()).unwrap();
            } else {
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    http_json.len(),
                    http_json
                );
                stream.write_all(resp.as_bytes()).unwrap();
            }
        }
    });

    let mut cfg = xmsg::mcp::McpConfig::new(vec![], "http://127.0.0.1:0".into());
    cfg.http_sock = Some(http_sock.clone());
    cfg.agent_sock = dir.path().join("missing-agent.sock");
    let client = reqwest::blocking::Client::new();
    let out = xmsg::mcp::execute_tool(&cfg, &client, "list", &json!({"kind": "instance"}));
    assert_eq!(out["isError"], false, "{out}");
    let parsed: Value = serde_json::from_str(out["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(parsed["recipients"][0]["label"], "legacy");
    http_srv.join().unwrap();

    // 2. Mock old daemon on agent.sock (bad_request unknown field `label_details`, then ok without it).
    let agent_listener = UnixListener::bind(&agent_sock).unwrap();
    let mut agent_ok = old_list_json.clone();
    agent_ok["status"] = json!("ok");
    let agent_srv = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = agent_listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let req: Value = serde_json::from_str(&line).unwrap();
            let resp = if req.get("label_details").is_some() {
                json!({
                    "status": "error",
                    "error": "bad_request",
                    "detail": "bad_request: invalid JSON: unknown field `label_details`"
                })
            } else {
                agent_ok.clone()
            };
            writeln!(stream, "{resp}").unwrap();
        }
    });

    cfg.agent_sock = agent_sock;
    let out2 = xmsg::mcp::execute_tool(&cfg, &client, "list", &json!({"kind": "instance"}));
    assert_eq!(out2["isError"], false, "{out2}");
    let parsed2: Value =
        serde_json::from_str(out2["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(parsed2["recipients"][0]["label"], "legacy");
    agent_srv.join().unwrap();

    // 3. CLI `xmsg list --json` against mock old daemon returning JSON 400 emits exactly one JSON doc.
    let cli_http_sock = dir.path().join("cli-http.sock");
    let cli_listener = UnixListener::bind(&cli_http_sock).unwrap();
    let cli_json = old_list_json.to_string();
    let cli_srv = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = cli_listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            if req.contains("label_details") {
                let body = json!({
                    "error": "bad_request",
                    "detail": "Failed to deserialize query string: unknown field `label_details`"
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(resp.as_bytes()).unwrap();
            } else {
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    cli_json.len(),
                    cli_json
                );
                stream.write_all(resp.as_bytes()).unwrap();
            }
        }
    });

    let cli_out = std::process::Command::new(env!("CARGO_BIN_EXE_xmsg"))
        .args(["list", "--json", "--http-sock"])
        .arg(&cli_http_sock)
        .output()
        .unwrap();
    assert!(
        cli_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&cli_out.stderr)
    );
    assert!(
        cli_out.stderr.is_empty(),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&cli_out.stderr)
    );
    let stdout = String::from_utf8(cli_out.stdout).unwrap();
    assert_eq!(stdout.lines().count(), 1, "expected 1 JSON line: {stdout}");
    let cli_parsed: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(cli_parsed["recipients"][0]["label"], "legacy");
    cli_srv.join().unwrap();
}
