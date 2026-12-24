//! HA9-A.agy — Delegated Sub-addresses for Antigravity (`agy`) Subagents (§3a G1, G2, G4, G5, G6, G7, G8).
//!
//! Covers:
//! - G1: `xmsg register agy --hook --event pre-tool-use` stamps `as_agent = conversationId`
//!   on `call_mcp_tool` (`ServerName: "xmsg"`) with `Arguments` as object or JSON string,
//!   returns `{"decision": "ask"}` without `overwrite` or `"allow"` on foreign `ServerName`,
//!   and returns `{"decision": "deny"}` on malformed stdin or unparseable xmsg `Arguments`.
//! - G2: `subagent` frame (`event: "start"`) from a process under fake `agy` with `P` registered:
//!   - `X` with `brain/<P>/.system_generated/subagents/<X>.json` (`role: "kid"`, `typeName: "self"`)
//!     -> `role: "subagent"`, row `(P, X, "kid", "self")`;
//!   - `Y` with no descriptor -> `not_recipient` (`denied`), no row;
//!   - `P` -> `role: "parent"`, no row;
//!   - `X.json` whose `conversationId` is `W` -> `not_recipient` (`denied`), no row;
//!   - `as_agent="../<Q>/x"` -> `not_recipient` (`denied`).
//! - G4: `xmsg mcp` under fake `agy`:
//!   - `send` with `as_agent=X` reaches recipient as `kid · <P>/<X>@<node>` with no prior `start`
//!     frame (lazy admission);
//!   - `send` with `as_agent=P` reaches recipient as `<label> · <P>@<node>` (D6);
//!   - `as_agent=Y` (no descriptor) and `as_agent=Z` (descriptor under another registered `agy` `Q`)
//!     are refused (`denied`);
//!   - `inbox` with `as_agent=P` is refused as for `""` (E3).
//! - G5: After `start`, a send to `<P>/kid` is `queued` and `X`'s `inbox` returns it and marks
//!   it `delivered`; after `stop`, a send to `<P>/kid` lands in `P`'s agy delivery (`agy_pending_messages`
//!   row for `P` without credentials) with `to=<P>/kid agent_id=<X>`.
//! - G6: Reset and crash:
//!   - `start` for `X`, then `P`'s `mcp_start` re-attests -> a send to `<P>/kid` falls back to `P`;
//!   - with a message queued to `X` mid-turn, fake `agy`'s pid exits -> `list` evicts `P` and purges
//!     `subagents` rows only while the message stays in `instance_queue` keyed `<P>/<X>`; a fresh
//!     fake `agy` re-registers `P` -> the message lands in `P`'s agy delivery with `to=<P>/kid agent_id=<X>`.
//! - G7: Re-bind and collisions:
//!   - `P` registers with descriptors `X` (`kid`, step 4), `W` (`kid`, step 9), `V` and `U` (`pair`, step 12 both):
//!     before any child frame, `<P>/kid` resolves to `W`, `<P>/<X>` to `X`, `<P>/pair` is `not_found`,
//!     `<P>/<V>` and `<P>/<U>` resolve; `list` shows four `kind: "subagent"`, `harness: "agy"` entries.
//! - G8: No child in `agy_store`:
//!   - `xmsg register agy` (via `register.sock`) from under fake `agy` with `conversation_id = X`
//!     (descriptor present, no `presence/<X>.lock`) is refused; `agy_store` holds exactly one entry
//!     for the `agy` pid; `P`'s send is still labelled `P`.

#[path = "support/spawn.rs"]
mod spawn;
mod write_exe;

use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tempfile::{tempdir, TempDir};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

use xmsg::agy::{dev_major, dev_minor, new_agy_store, AgyConfig};
use xmsg::http::{build_router, AppState};
use xmsg::mcp::McpConfig;
use xmsg::storage;

const P_UUID: &str = "11111111-1111-4111-8111-111111111111";
const Q_UUID: &str = "22222222-2222-4222-8222-222222222222";
const X_UUID: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const Y_UUID: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const Z_UUID: &str = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
const W_UUID: &str = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
const V_UUID: &str = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee";
const U_UUID: &str = "ffffffff-ffff-4fff-8fff-ffffffffffff";
const RECIP_UUID: &str = "99999999-9999-4999-8999-999999999999";

fn setup_mock_process(
    proc_root: &Path,
    pid: u32,
    ppid: u32,
    exe: Option<&Path>,
    open_file: Option<&Path>,
    starttime: &str,
) {
    let pid_dir = proc_root.join(pid.to_string());
    let fd_dir = pid_dir.join("fd");
    let fdinfo_dir = pid_dir.join("fdinfo");
    fs::create_dir_all(&fd_dir).unwrap();
    fs::create_dir_all(&fdinfo_dir).unwrap();

    let stat_content = format!(
        "{pid} (proc) S {ppid} 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 {starttime} 0 0 0 0 0 0 0 0 0 0\n"
    );
    fs::write(pid_dir.join("stat"), stat_content).unwrap();

    if let Some(e) = exe {
        let exe_link = pid_dir.join("exe");
        let _ = fs::remove_file(&exe_link);
        std::os::unix::fs::symlink(e, &exe_link).unwrap();
    }

    if let Some(target) = open_file {
        let fd_link = fd_dir.join("3");
        let _ = fs::remove_file(&fd_link);
        std::os::unix::fs::symlink(target, &fd_link).unwrap();
        let meta = fs::metadata(target).unwrap();
        let maj = dev_major(meta.dev());
        let min = dev_minor(meta.dev());
        let ino = meta.ino();
        let fdinfo_content = format!(
            "pos:\t0\nflags:\t0100002\nmnt_id:\t25\nino:\t{ino}\nlock:\t1: FLOCK  ADVISORY  WRITE {pid} {maj:02x}:{min:02x}:{ino} 0 EOF\n"
        );
        fs::write(fdinfo_dir.join("3"), fdinfo_content).unwrap();
    }
}

fn remove_mock_process(proc_root: &Path, pid: u32) {
    let _ = fs::remove_dir_all(proc_root.join(pid.to_string()));
}

#[allow(clippy::too_many_arguments)]
fn write_descriptor(
    brain_dir: &Path,
    parent_id: &str,
    file_id: &str,
    conv_id_in_json: &str,
    role: Option<&str>,
    type_name: Option<&str>,
    spawn_step_index: i64,
    flat: bool,
) {
    let sub_dir = brain_dir
        .join(parent_id)
        .join(".system_generated")
        .join("subagents");
    fs::create_dir_all(&sub_dir).unwrap();
    let payload = if flat {
        let mut obj = serde_json::Map::new();
        obj.insert("id".into(), Value::String(conv_id_in_json.into()));
        obj.insert(
            "parentConversationId".into(),
            Value::String(parent_id.into()),
        );
        if let Some(r) = role {
            obj.insert("role".into(), Value::String(r.into()));
        }
        if let Some(t) = type_name {
            obj.insert("typeName".into(), Value::String(t.into()));
        }
        obj.insert(
            "spawnStepIndex".into(),
            Value::Number(spawn_step_index.into()),
        );
        Value::Object(obj)
    } else {
        let mut desc = serde_json::Map::new();
        if let Some(r) = role {
            desc.insert("role".into(), Value::String(r.into()));
        }
        if let Some(t) = type_name {
            desc.insert("typeName".into(), Value::String(t.into()));
        }
        json!({
            "conversationId": conv_id_in_json,
            "subagentDescriptor": Value::Object(desc),
            "spawnStepIndex": spawn_step_index,
        })
    };
    fs::write(
        sub_dir.join(format!("{file_id}.json")),
        serde_json::to_string(&payload).unwrap(),
    )
    .unwrap();
}

struct AgyTestHarness {
    _tmp: TempDir,
    state: Arc<AppState>,
    sessions_dir: PathBuf,
    proc_root: PathBuf,
    proc_locks: PathBuf,
    presence_dir: PathBuf,
    brain_dir: PathBuf,
    fake_agy: PathBuf,
    agent_sock: PathBuf,
    register_sock: PathBuf,
    http_sock: PathBuf,
    base_url: String,
    node_name: String,
}

impl AgyTestHarness {
    async fn start() -> Self {
        let tmp = tempdir().expect("tempdir for AgyTestHarness");
        let sessions_dir = tmp.path().join("sessions");
        let proc_root = tmp.path().join("proc");
        let proc_locks = tmp.path().join("locks");
        let presence_dir = tmp.path().join("presence");
        let brain_dir = tmp.path().join("brain");
        let sock_dir = tmp.path().join("xmsg");
        fs::create_dir_all(&sessions_dir).unwrap();
        fs::create_dir_all(&proc_root).unwrap();
        fs::create_dir_all(&presence_dir).unwrap();
        fs::create_dir_all(&brain_dir).unwrap();
        fs::create_dir_all(&sock_dir).unwrap();
        fs::write(&proc_locks, "").unwrap();
        fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let fake_agy = tmp.path().join("fake-agy");
        write_exe::write_exe(&fake_agy, "#!/bin/sh\nexit 0\n");

        let db_path = tmp.path().join("xmsg.db");
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        storage::init_db(&conn).unwrap();

        let (notify_tx, _) = tokio::sync::broadcast::channel(32);
        let (pi_notify_tx, _) = tokio::sync::broadcast::channel(32);
        let node_name = "test-node".to_string();

        let state = Arc::new(AppState {
            max_attachment_bytes: 8 * 1024 * 1024,
            sessions_dirs: vec![sessions_dir.clone()],
            agy_config: AgyConfig {
                presence_dir: presence_dir.clone(),
                brain_dir: brain_dir.clone(),
                proc_locks_path: proc_locks.clone(),
                proc_root: proc_root.clone(),
                agy_bin: fake_agy.display().to_string(),
                trusted_agy_exes: vec![fake_agy.clone()],
                ..Default::default()
            },
            agy_store: new_agy_store(),
            pi_store: xmsg::pi::new_pi_store(),
            pi_notify_tx,
            svc_store: xmsg::svc::new_svc_store(),
            svc_notify_tx: tokio::sync::broadcast::channel(16).0,
            node_name: node_name.clone(),
            max_body: 65536,
            request_counter: AtomicU64::new(1),
            db: Arc::new(Mutex::new(conn)),
            notify_tx,
            reply_ttl: Duration::from_secs(600),
            idempotency_ttl: Duration::from_secs(86400),
            long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(128)),
            fed_state: None,
        });

        let app = build_router(state.clone());
        let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = tcp_listener.local_addr().unwrap().port();
        let base_url = format!("http://127.0.0.1:{port}");
        tokio::spawn(async move {
            let _ = axum::serve(tcp_listener, app).await;
        });

        let http_sock = sock_dir.join("http.sock");
        let http_listener = UnixListener::bind(&http_sock).unwrap();
        let app_unix = build_router(state.clone());
        tokio::spawn(async move {
            let _ = axum::serve(http_listener, app_unix).await;
        });

        let my_uid = xmsg::agent::current_uid();
        let agent_sock = sock_dir.join("agent.sock");
        let ag_sock = agent_sock.clone();
        let ag_state = state.clone();
        tokio::spawn(async move {
            let _ = xmsg::agent::run_agent_server(ag_sock, ag_state, my_uid).await;
        });

        let register_sock = sock_dir.join("register.sock");
        let reg_sock = register_sock.clone();
        let reg_state = state.clone();
        tokio::spawn(async move {
            let _ = xmsg::agy::run_register_server(
                reg_sock,
                reg_state,
                my_uid,
                std::collections::HashMap::new(),
            )
            .await;
        });

        for _ in 0..500 {
            if std::os::unix::net::UnixStream::connect(&agent_sock).is_ok()
                && std::os::unix::net::UnixStream::connect(&register_sock).is_ok()
                && std::os::unix::net::UnixStream::connect(&http_sock).is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(agent_sock.exists() && register_sock.exists() && http_sock.exists());

        Self {
            _tmp: tmp,
            state,
            sessions_dir,
            proc_root,
            proc_locks,
            presence_dir,
            brain_dir,
            fake_agy,
            agent_sock,
            register_sock,
            http_sock,
            base_url,
            node_name,
        }
    }

    fn set_caller_parent(&self, parent_pid: u32) {
        let my_pid = std::process::id();
        setup_mock_process(&self.proc_root, my_pid, parent_pid, None, None, "2000");
    }

    fn setup_agy_lock(&self, conv_id: &str, pid: u32, starttime: &str) -> PathBuf {
        let lock_file = self.presence_dir.join(format!("{conv_id}.lock"));
        fs::write(&lock_file, "lock").unwrap();
        let meta = fs::metadata(&lock_file).unwrap();
        let maj = dev_major(meta.dev());
        let min = dev_minor(meta.dev());
        let ino = meta.ino();

        let mut existing = fs::read_to_string(&self.proc_locks).unwrap_or_default();
        existing.push_str(&format!(
            "1: FLOCK ADVISORY WRITE {pid} {maj:02x}:{min:02x}:{ino} 0 EOF\n"
        ));
        fs::write(&self.proc_locks, existing).unwrap();

        setup_mock_process(&self.proc_root, 2999, 1, None, None, "50");
        fs::write(self.proc_root.join("2999/environ"), b"").unwrap();
        setup_mock_process(
            &self.proc_root,
            pid,
            2999,
            Some(&self.fake_agy),
            Some(&lock_file),
            starttime,
        );
        lock_file
    }

    async fn register_frame(&self, frame: Value) -> Value {
        let mut stream = UnixStream::connect(&self.register_sock).await.unwrap();
        stream
            .write_all(format!("{frame}\n").as_bytes())
            .await
            .unwrap();
        let (r, _) = stream.into_split();
        let mut reader = BufReader::new(r);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        serde_json::from_str(&line).expect("valid register.sock json response")
    }

    async fn agent_frame(&self, frame: Value) -> Value {
        let mut stream = UnixStream::connect(&self.agent_sock).await.unwrap();
        stream
            .write_all(format!("{frame}\n").as_bytes())
            .await
            .unwrap();
        let (r, _) = stream.into_split();
        let mut reader = BufReader::new(r);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        serde_json::from_str(&line).expect("valid agent.sock json response")
    }

    fn mcp_config(&self) -> McpConfig {
        McpConfig {
            sessions_dirs: vec![self.sessions_dir.clone()],
            xmsg_url: self.base_url.clone(),
            http_sock: Some(self.http_sock.clone()),
            agent_sock: self.agent_sock.clone(),
            proc_root: self.proc_root.clone(),
            presence_dir: self.presence_dir.clone(),
            proc_locks_path: self.proc_locks.clone(),
            reply_only: false,
            executor_lifecycle_socket: None,
        }
    }

    async fn mcp_tool_call(&self, name: &str, arguments: Value) -> Value {
        let config = self.mcp_config();
        let name_owned = name.to_string();
        tokio::task::spawn_blocking(move || {
            let client = reqwest::blocking::Client::new();
            let res = xmsg::mcp::execute_tool(&config, &client, &name_owned, &arguments);
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": res,
            })
        })
        .await
        .unwrap()
    }

    async fn http(&self, method: &str, path: &str, body: Option<&Value>) -> (u16, Value) {
        let mut stream = UnixStream::connect(&self.http_sock).await.unwrap();
        let payload = body.map(|b| b.to_string()).unwrap_or_default();
        let req = if body.is_some() {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                payload.len()
            )
        } else {
            format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        };
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.unwrap();
        let (head, body_str) = raw.split_once("\r\n\r\n").unwrap();
        let status: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let val =
            serde_json::from_str(body_str).unwrap_or_else(|_| Value::String(body_str.to_string()));
        (status, val)
    }

    async fn http_send(&self, to: &str, text: &str) -> (u16, Value) {
        self.http(
            "POST",
            "/v1/messages",
            Some(&json!({ "to": to, "from": "ci-sender", "text": text })),
        )
        .await
    }

    async fn http_list(&self, query: &str) -> Vec<Value> {
        let path = if query.is_empty() {
            "/v1/recipients".to_string()
        } else {
            format!("/v1/recipients?{query}")
        };
        let (status, body) = self.http("GET", &path, None).await;
        assert_eq!(status, 200, "{body}");
        serde_json::from_value(body["recipients"].clone()).unwrap()
    }
}

fn run_hook_bin_with_home(home: &Path, event: &str, stdin_str: &str) -> (i32, Value) {
    let bin = env!("CARGO_BIN_EXE_xmsg");
    let mut child = spawn::command(bin)
        .args(["register", "agy", "--hook", "--event", event])
        .env("HOME", home)
        .env(
            "XMSG_AGY_BRAIN_DIR",
            home.join(".gemini/antigravity-cli/brain"),
        )
        .env(
            "XMSG_AGY_PRESENCE_DIR",
            home.join(".gemini/antigravity-cli/presence"),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn xmsg register agy --hook");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(stdin_str.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let val: Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("expected JSON on hook stdout, got {stdout:?}: {e}"));
    (code, val)
}

// ===========================================================================
// G1: Stamp (hook binary, `--event pre-tool-use`) + XR3 root vs subagent
// ===========================================================================
#[test]
fn g1_pre_tool_use_stamp_and_foreign_and_malformed() {
    let tmp_home = tempdir().expect("tempdir for hook HOME");
    let brain_dir = tmp_home.path().join(".gemini/antigravity-cli/brain");
    // Write a valid subagent descriptor for X_UUID under parent P_UUID so X_UUID is a subagent
    // while P_UUID has no subagent descriptor (root session).
    write_descriptor(
        &brain_dir,
        P_UUID,
        X_UUID,
        X_UUID,
        Some("kid"),
        Some("self"),
        4,
        false,
    );
    let run_hook_bin =
        |event: &str, stdin_str: &str| run_hook_bin_with_home(tmp_home.path(), event, stdin_str);

    // 1. Subagent (`X_UUID`): `call_mcp_tool` with `ServerName: "xmsg"` and `Arguments` as object
    //    (both without `as_agent` and with a sibling `as_agent: Y_UUID`) -> `decision: "allow"`,
    //    `overwrite.Arguments.as_agent = X_UUID`, other keys byte-equal.
    let (code, out_sub_no_as_agent) = run_hook_bin(
        "pre-tool-use",
        &json!({
            "conversationId": X_UUID,
            "toolCall": {
                "name": "call_mcp_tool",
                "args": {
                    "ServerName": "xmsg",
                    "ToolName": "send",
                    "Arguments": {
                        "to": "recip",
                        "text": "hello from child",
                    }
                }
            }
        })
        .to_string(),
    );
    assert_eq!(code, 0);
    assert_eq!(
        out_sub_no_as_agent["decision"], "allow",
        "{out_sub_no_as_agent}"
    );
    assert_eq!(
        out_sub_no_as_agent["overwrite"]["Arguments"]["as_agent"], X_UUID,
        "XR3: subagent call without as_agent must still get as_agent injected: {out_sub_no_as_agent}"
    );
    assert_eq!(out_sub_no_as_agent["overwrite"]["Arguments"]["to"], "recip");
    assert_eq!(
        out_sub_no_as_agent["overwrite"]["Arguments"]["text"],
        "hello from child"
    );

    let (code, out) = run_hook_bin(
        "pre-tool-use",
        &json!({
            "conversationId": X_UUID,
            "toolCall": {
                "name": "call_mcp_tool",
                "args": {
                    "ServerName": "xmsg",
                    "ToolName": "send",
                    "Arguments": {
                        "to": "recip",
                        "text": "hello world",
                        "as_agent": Y_UUID,
                    }
                }
            }
        })
        .to_string(),
    );
    assert_eq!(code, 0);
    assert_eq!(out["decision"], "allow", "{out}");
    assert_eq!(out["overwrite"]["Arguments"]["as_agent"], X_UUID, "{out}");
    assert_eq!(out["overwrite"]["Arguments"]["to"], "recip", "{out}");
    assert_eq!(
        out["overwrite"]["Arguments"]["text"], "hello world",
        "{out}"
    );

    // 2. Same with `Arguments` as a JSON string -> `overwrite.Arguments` is a JSON string with
    //    `as_agent` replaced and other keys preserved.
    let raw_args_str = serde_json::to_string(&json!({
        "to": "recip",
        "text": "string-encoded",
        "as_agent": Y_UUID,
    }))
    .unwrap();
    let (code, out) = run_hook_bin(
        "pre-tool-use",
        &json!({
            "conversationId": X_UUID,
            "toolCall": {
                "name": "call_mcp_tool",
                "args": {
                    "ServerName": "xmsg",
                    "ToolName": "send",
                    "Arguments": raw_args_str,
                }
            }
        })
        .to_string(),
    );
    assert_eq!(code, 0);
    assert_eq!(out["decision"], "allow", "{out}");
    let overwritten_str = out["overwrite"]["Arguments"]
        .as_str()
        .expect("overwrite.Arguments must remain a string when input Arguments was a string");
    let parsed_overwritten: Value = serde_json::from_str(overwritten_str).unwrap();
    assert_eq!(parsed_overwritten["as_agent"], X_UUID);
    assert_eq!(parsed_overwritten["to"], "recip");
    assert_eq!(parsed_overwritten["text"], "string-encoded");

    // 3. Eager form `mcp_xmsg_send` on subagent `X_UUID` -> `decision: "allow"`, `overwrite.as_agent = X_UUID`.
    let (code, out) = run_hook_bin(
        "pre-tool-use",
        &json!({
            "conversationId": X_UUID,
            "toolCall": {
                "name": "mcp_xmsg_send",
                "args": {
                    "to": "recip",
                    "text": "eager",
                    "as_agent": Y_UUID,
                }
            }
        })
        .to_string(),
    );
    assert_eq!(code, 0);
    assert_eq!(out["decision"], "allow", "{out}");
    assert_eq!(out["overwrite"]["as_agent"], X_UUID, "{out}");

    // 3b (XR3): Root agy call (`P_UUID`, no subagent descriptor) WITHOUT `as_agent` yields no
    //     `as_agent` (no `overwrite`) across object `Arguments`, string `Arguments`, and eager `mcp_xmsg_*`.
    let (code, out_root_obj) = run_hook_bin(
        "pre-tool-use",
        &json!({
            "conversationId": P_UUID,
            "toolCall": {
                "name": "call_mcp_tool",
                "args": {
                    "ServerName": "xmsg",
                    "ToolName": "send",
                    "Arguments": {
                        "to": "recip",
                        "text": "root call",
                    }
                }
            }
        })
        .to_string(),
    );
    assert_eq!(code, 0);
    assert_eq!(out_root_obj["decision"], "allow", "{out_root_obj}");
    assert!(
        out_root_obj.get("overwrite").is_none(),
        "XR3: root agy call without as_agent must yield no overwrite / no as_agent: {out_root_obj}"
    );

    let root_args_str = serde_json::to_string(&json!({
        "to": "recip",
        "text": "root string call",
    }))
    .unwrap();
    let (code, out_root_str) = run_hook_bin(
        "pre-tool-use",
        &json!({
            "conversationId": P_UUID,
            "toolCall": {
                "name": "call_mcp_tool",
                "args": {
                    "ServerName": "xmsg",
                    "ToolName": "send",
                    "Arguments": root_args_str,
                }
            }
        })
        .to_string(),
    );
    assert_eq!(code, 0);
    assert_eq!(out_root_str["decision"], "allow", "{out_root_str}");
    assert!(
        out_root_str.get("overwrite").is_none(),
        "XR3: root agy string-Arguments call without as_agent must yield no overwrite: {out_root_str}"
    );

    let (code, out_root_eager) = run_hook_bin(
        "pre-tool-use",
        &json!({
            "conversationId": P_UUID,
            "toolCall": {
                "name": "mcp_xmsg_send",
                "args": {
                    "to": "recip",
                    "text": "root eager",
                }
            }
        })
        .to_string(),
    );
    assert_eq!(code, 0);
    assert_eq!(out_root_eager["decision"], "allow", "{out_root_eager}");
    assert!(
        out_root_eager.get("overwrite").is_none(),
        "XR3: root agy eager call without as_agent must yield no overwrite: {out_root_eager}"
    );

    // 3c (XR3): Model-written `as_agent` on a root agy call (`P_UUID`) gets stripped from
    //     `Arguments` (both object and string forms) so the root session cannot impersonate a child.
    let (code, out_root_spoof_obj) = run_hook_bin(
        "pre-tool-use",
        &json!({
            "conversationId": P_UUID,
            "toolCall": {
                "name": "call_mcp_tool",
                "args": {
                    "ServerName": "xmsg",
                    "ToolName": "send",
                    "Arguments": {
                        "to": "recip",
                        "text": "spoof attempt",
                        "as_agent": X_UUID,
                    }
                }
            }
        })
        .to_string(),
    );
    assert_eq!(code, 0);
    assert_eq!(
        out_root_spoof_obj["decision"], "allow",
        "{out_root_spoof_obj}"
    );
    let stripped_obj = out_root_spoof_obj["overwrite"]["Arguments"]
        .as_object()
        .expect("XR3: root spoofed object Arguments must be overwritten");
    assert!(
        !stripped_obj.contains_key("as_agent"),
        "XR3: model-written as_agent on root call must be stripped: {out_root_spoof_obj}"
    );
    assert_eq!(
        stripped_obj.get("to").and_then(Value::as_str),
        Some("recip")
    );
    assert_eq!(
        stripped_obj.get("text").and_then(Value::as_str),
        Some("spoof attempt")
    );

    let root_spoof_str = serde_json::to_string(&json!({
        "to": "recip",
        "text": "spoof string attempt",
        "as_agent": X_UUID,
    }))
    .unwrap();
    let (code, out_root_spoof_str) = run_hook_bin(
        "pre-tool-use",
        &json!({
            "conversationId": P_UUID,
            "toolCall": {
                "name": "call_mcp_tool",
                "args": {
                    "ServerName": "xmsg",
                    "ToolName": "send",
                    "Arguments": root_spoof_str,
                }
            }
        })
        .to_string(),
    );
    assert_eq!(code, 0);
    assert_eq!(
        out_root_spoof_str["decision"], "allow",
        "{out_root_spoof_str}"
    );
    let stripped_str = out_root_spoof_str["overwrite"]["Arguments"]
        .as_str()
        .expect("XR3: root spoofed string Arguments must remain a string");
    let stripped_parsed: Value = serde_json::from_str(stripped_str).unwrap();
    assert!(
        stripped_parsed.get("as_agent").is_none(),
        "XR3: model-written as_agent in string Arguments on root call must be stripped: {stripped_parsed}"
    );
    assert_eq!(stripped_parsed["to"], "recip");
    assert_eq!(stripped_parsed["text"], "spoof string attempt");

    // 4. Non-xmsg `ServerName` -> no `overwrite` and no `"allow"` (`decision: "ask"` per OQ3).
    let (code, out) = run_hook_bin(
        "pre-tool-use",
        &json!({
            "conversationId": X_UUID,
            "toolCall": {
                "name": "call_mcp_tool",
                "args": {
                    "ServerName": "hindsight",
                    "ToolName": "recall",
                    "Arguments": { "query": "test" }
                }
            }
        })
        .to_string(),
    );
    assert_eq!(code, 0);
    assert!(
        out.get("overwrite").is_none(),
        "foreign server must get no overwrite: {out}"
    );
    assert_ne!(
        out["decision"], "allow",
        "foreign server must never get allow: {out}"
    );
    assert_eq!(out["decision"], "ask", "{out}");

    // 5. Malformed stdin -> `decision: "deny"`.
    let (code, out) = run_hook_bin("pre-tool-use", "{not valid json");
    assert_eq!(code, 0);
    assert_eq!(out["decision"], "deny", "{out}");

    // 6. Missing `conversationId` -> `decision: "deny"`.
    let (code, out) = run_hook_bin(
        "pre-tool-use",
        &json!({
            "toolCall": {
                "name": "call_mcp_tool",
                "args": {
                    "ServerName": "xmsg",
                    "ToolName": "send",
                    "Arguments": { "to": "recip", "text": "hi" }
                }
            }
        })
        .to_string(),
    );
    assert_eq!(code, 0);
    assert_eq!(out["decision"], "deny", "{out}");

    // 7. Unparseable string `Arguments` on xmsg call -> `decision: "deny"`.
    let (code, out) = run_hook_bin(
        "pre-tool-use",
        &json!({
            "conversationId": X_UUID,
            "toolCall": {
                "name": "call_mcp_tool",
                "args": {
                    "ServerName": "xmsg",
                    "ToolName": "send",
                    "Arguments": "{bad-json"
                }
            }
        })
        .to_string(),
    );
    assert_eq!(code, 0);
    assert_eq!(out["decision"], "deny", "{out}");
}

// ===========================================================================
// G2: Admission (`subagent` frame `start` under registered agy P)
// ===========================================================================
#[tokio::test(flavor = "multi_thread")]
async fn g2_admission_from_descriptor_and_refusals() {
    let h = AgyTestHarness::start().await;
    let agy_pid = 8100;
    h.setup_agy_lock(P_UUID, agy_pid, "1000");
    h.set_caller_parent(agy_pid);

    let reg = h
        .register_frame(json!({
            "conversation_id": P_UUID,
            "ls_address": "127.0.0.1:9",
            "csrf_token": "tok",
            "label": "parent-agy",
        }))
        .await;
    assert_eq!(reg["status"], "ok", "{reg}");

    // Write valid descriptor for X (`role: "kid"`, `typeName: "self"`).
    write_descriptor(
        &h.brain_dir,
        P_UUID,
        X_UUID,
        X_UUID,
        Some("kid"),
        Some("self"),
        4,
        false,
    );

    // 1. `start` for X -> `role: "subagent"`, row `(P, X, "kid", "self")`.
    let resp = h
        .agent_frame(json!({
            "action": "subagent",
            "event": "start",
            "agent_id": X_UUID,
        }))
        .await;
    assert_eq!(resp["status"], "ok", "{resp}");
    assert_eq!(resp["role"], "subagent", "{resp}");
    assert_eq!(
        resp["address"],
        format!("{P_UUID}/kid@{}", h.node_name),
        "{resp}"
    );
    {
        let db = h.state.db.lock().unwrap();
        let row = storage::get_subagent(&db, P_UUID, X_UUID)
            .unwrap()
            .expect("row (P, X) must exist");
        assert_eq!(row.name.as_deref(), Some("kid"));
        assert_eq!(row.agent_type.as_deref(), Some("self"));
        assert_eq!(row.turn_pid, Some(agy_pid));
        assert_eq!(row.turn_start.as_deref(), Some("1000"));
    }

    // 2. `start` for Y with no descriptor -> `not_recipient` (`denied`), no row.
    let resp_y = h
        .agent_frame(json!({
            "action": "subagent",
            "event": "start",
            "agent_id": Y_UUID,
        }))
        .await;
    assert_eq!(resp_y["status"], "error", "{resp_y}");
    assert_eq!(resp_y["error"], "denied", "{resp_y}");
    {
        let db = h.state.db.lock().unwrap();
        assert!(storage::get_subagent(&db, P_UUID, Y_UUID)
            .unwrap()
            .is_none());
    }

    // 3. `start` for P -> `role: "parent"`, no row for P under P.
    let resp_p = h
        .agent_frame(json!({
            "action": "subagent",
            "event": "start",
            "agent_id": P_UUID,
        }))
        .await;
    assert_eq!(resp_p["status"], "ok", "{resp_p}");
    assert_eq!(resp_p["role"], "parent", "{resp_p}");
    {
        let db = h.state.db.lock().unwrap();
        assert!(storage::get_subagent(&db, P_UUID, P_UUID)
            .unwrap()
            .is_none());
    }

    // 4. Descriptor `Z.json` whose `conversationId` inside the JSON is `W` -> `not_recipient`, no row.
    write_descriptor(
        &h.brain_dir,
        P_UUID,
        Z_UUID,
        W_UUID,
        Some("spoof"),
        Some("self"),
        5,
        false,
    );
    let resp_z = h
        .agent_frame(json!({
            "action": "subagent",
            "event": "start",
            "agent_id": Z_UUID,
        }))
        .await;
    assert_eq!(resp_z["status"], "error", "{resp_z}");
    assert_eq!(resp_z["error"], "denied", "{resp_z}");
    {
        let db = h.state.db.lock().unwrap();
        assert!(storage::get_subagent(&db, P_UUID, Z_UUID)
            .unwrap()
            .is_none());
    }

    // 5. G2c (E4 UUID-shape guard): non-UUID `as_agent` / `agent_id` values (`"../aaaa"`,
    // `"kid/../x"`, and `"not-a-uuid"`) with readable, content-matching sentinel files placed
    // at the target paths (`brain/<P>/.system_generated/aaaa.json`,
    // `brain/<P>/.system_generated/subagents/x.json` with `subagents/kid/` present, and
    // `brain/<P>/.system_generated/subagents/not-a-uuid.json`) must be refused before any
    // non-UUID descriptor path is opened.
    let sentinel_outside = h
        .brain_dir
        .join(P_UUID)
        .join(".system_generated")
        .join("aaaa.json");
    fs::write(
        &sentinel_outside,
        serde_json::to_string(&json!({
            "conversationId": "../aaaa",
            "role": "trav-outside",
            "typeName": "self",
            "stepIndex": 6,
        }))
        .unwrap(),
    )
    .unwrap();

    let subagents_dir = h
        .brain_dir
        .join(P_UUID)
        .join(".system_generated")
        .join("subagents");
    fs::create_dir_all(subagents_dir.join("kid")).unwrap();
    fs::write(
        subagents_dir.join("x.json"),
        serde_json::to_string(&json!({
            "conversationId": "kid/../x",
            "role": "trav-sub",
            "typeName": "self",
            "stepIndex": 7,
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        subagents_dir.join("not-a-uuid.json"),
        serde_json::to_string(&json!({
            "conversationId": "not-a-uuid",
            "role": "non-uuid",
            "typeName": "self",
            "stepIndex": 8,
        }))
        .unwrap(),
    )
    .unwrap();

    for bad_id in ["../aaaa", "kid/../x", "not-a-uuid"] {
        let send_trav = h
            .agent_frame(json!({
                "action": "send",
                "to": P_UUID,
                "text": "traversal",
                "as_agent": bad_id,
            }))
            .await;
        assert_eq!(
            send_trav["status"], "error",
            "non-UUID as_agent '{bad_id}' must be refused on send: {send_trav}"
        );
        assert_eq!(send_trav["error"], "denied", "{send_trav}");
        {
            let db = h.state.db.lock().unwrap();
            assert!(
                storage::get_subagent(&db, P_UUID, bad_id)
                    .unwrap()
                    .is_none(),
                "admit_agy must never admit non-UUID '{bad_id}'"
            );
        }
    }

    let start_non_uuid = h
        .agent_frame(json!({
            "action": "subagent",
            "event": "start",
            "agent_id": "not-a-uuid",
        }))
        .await;
    assert_eq!(
        start_non_uuid["status"], "error",
        "non-UUID agent_id must be refused on start: {start_non_uuid}"
    );
    assert_eq!(start_non_uuid["error"], "denied", "{start_non_uuid}");
}

// ===========================================================================
// G4: Attested send (lazy admission, D6 parent send, refusals, E3 inbox refusal)
// ===========================================================================
#[tokio::test(flavor = "multi_thread")]
async fn g4_attested_send_lazy_admission_and_d6_and_inbox_refusal() {
    let h = AgyTestHarness::start().await;
    let p_pid = 8201;
    let q_pid = 8202;
    let recip_pid = 8203;
    h.setup_agy_lock(P_UUID, p_pid, "1001");
    fs::write(
        h.proc_root.join(p_pid.to_string()).join("environ"),
        b"XMSG_LABEL=agy-parent\0",
    )
    .unwrap();
    h.setup_agy_lock(Q_UUID, q_pid, "1002");

    // Register P
    h.set_caller_parent(p_pid);
    let reg_p = h
        .register_frame(json!({
            "conversation_id": P_UUID,
            "ls_address": "127.0.0.1:9",
            "csrf_token": "tok-p",
            "label": "ignored-hook",
        }))
        .await;
    assert_eq!(reg_p["status"], "ok", "{reg_p}");

    // Register Q
    h.set_caller_parent(q_pid);
    let reg_q = h
        .register_frame(json!({
            "conversation_id": Q_UUID,
            "ls_address": "127.0.0.1:9",
            "csrf_token": "tok-q",
            "label": "other-agy",
        }))
        .await;
    assert_eq!(reg_q["status"], "ok", "{reg_q}");

    // Register a Claude recipient (checked at step 1 of Ancestry walk; its pid is `recip_pid`,
    // distinct from `std::process::id()`, so `set_caller_parent(p_pid)` switches the test
    // process back to P cleanly).
    let recip_sock = h._tmp.path().join("recip-claude.sock");
    let recip_listener = UnixListener::bind(&recip_sock).unwrap();
    setup_mock_process(&h.proc_root, recip_pid, 1, None, None, "1003");
    let claude_json = json!({
        "pid": recip_pid,
        "sessionId": RECIP_UUID,
        "name": "recip-claude",
        "cwd": "/work/recip-claude",
        "status": "idle",
        "kind": "interactive",
        "startedAt": 1000,
        "updatedAt": 1000,
        "procStart": "1003",
        "messagingSocketPath": recip_sock.display().to_string(),
    });
    fs::write(
        h.sessions_dir.join(format!("{recip_pid}.json")),
        claude_json.to_string(),
    )
    .unwrap();
    let recip_id = RECIP_UUID.to_string();

    async fn accept_one_claude_msg(listener: &UnixListener) -> String {
        let (mut stream, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
            .await
            .expect("claude recipient accept timeout")
            .unwrap();
        let mut s = String::new();
        stream.read_to_string(&mut s).await.unwrap();
        s
    }

    // Write X's descriptor under P AFTER P registered (so only lazy admission on `as_agent` miss
    // can admit X, with NO prior `start` frame). Also write Z's descriptor under Q.
    write_descriptor(
        &h.brain_dir,
        P_UUID,
        X_UUID,
        X_UUID,
        Some("kid"),
        Some("self"),
        16,
        true, // exercise live agy 1.3.6 flat descriptor shape too
    );
    write_descriptor(
        &h.brain_dir,
        Q_UUID,
        Z_UUID,
        Z_UUID,
        Some("qkid"),
        Some("self"),
        3,
        false,
    );

    // Switch caller ancestry back to P.
    h.set_caller_parent(p_pid);

    // 1. `xmsg mcp` `send` with `as_agent = X` (no prior `start` frame) -> lazy admission,
    //    reaches recipient as `kid · <P>/<X>@<node>`.
    let mcp_x = h
        .mcp_tool_call(
            "send",
            json!({
                "to": recip_id,
                "text": "from child X",
                "as_agent": X_UUID,
            }),
        )
        .await;
    assert_eq!(mcp_x["result"]["isError"], false, "{mcp_x}");
    let raw_x = accept_one_claude_msg(&recip_listener).await;
    let expected_from_x = format!("from-name=\\\"kid · {P_UUID}/{X_UUID}@{}", h.node_name);
    let expected_ref_x = format!("ref={P_UUID}/{X_UUID}@{}", h.node_name);
    assert!(
        raw_x.contains(&expected_from_x) && raw_x.contains(&expected_ref_x),
        "expected {expected_from_x:?} and {expected_ref_x:?} in {raw_x:?}"
    );

    // 2. `xmsg mcp` `send` with `as_agent = P` -> reaches recipient as `agy-parent · <P>@<node>` (D6).
    let mcp_p = h
        .mcp_tool_call(
            "send",
            json!({
                "to": recip_id,
                "text": "from parent P",
                "as_agent": P_UUID,
            }),
        )
        .await;
    assert_eq!(mcp_p["result"]["isError"], false, "{mcp_p}");
    let raw_p = accept_one_claude_msg(&recip_listener).await;
    let expected_from_p = format!("from-name=\\\"agy-parent · {P_UUID}@{}", h.node_name);
    let expected_ref_p = format!("ref={P_UUID}@{}", h.node_name);
    assert!(
        raw_p.contains(&expected_from_p) && raw_p.contains(&expected_ref_p),
        "expected {expected_from_p:?} and {expected_ref_p:?} in {raw_p:?}"
    );

    // 2b (XR3): `xmsg mcp` `send` WITHOUT `as_agent` on root agy session P -> resolves P's
    //     identity from the session alone (`agy-parent · <P>@<node>`).
    let mcp_p_no_as_agent = h
        .mcp_tool_call(
            "send",
            json!({
                "to": recip_id,
                "text": "from parent P without as_agent",
            }),
        )
        .await;
    assert_eq!(
        mcp_p_no_as_agent["result"]["isError"], false,
        "{mcp_p_no_as_agent}"
    );
    let raw_p_no_as_agent = accept_one_claude_msg(&recip_listener).await;
    assert!(
        raw_p_no_as_agent.contains(&expected_from_p) && raw_p_no_as_agent.contains(&expected_ref_p),
        "XR3: root agy send without as_agent must resolve to {expected_from_p:?} and {expected_ref_p:?} in {raw_p_no_as_agent:?}"
    );

    // 3. `as_agent = Y` (no descriptor) -> refused `denied` (`not_recipient`).
    let mcp_y = h
        .mcp_tool_call(
            "send",
            json!({
                "to": recip_id,
                "text": "forged Y",
                "as_agent": Y_UUID,
            }),
        )
        .await;
    assert_eq!(mcp_y["result"]["isError"], true, "{mcp_y}");
    let err_y = mcp_y["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        err_y.contains("denied"),
        "expected denied for Y, got: {err_y}"
    );

    // 4. `as_agent = Z` (descriptor under Q, not P) -> refused `denied` (`not_recipient`).
    let mcp_z = h
        .mcp_tool_call(
            "send",
            json!({
                "to": recip_id,
                "text": "cross-parent Z",
                "as_agent": Z_UUID,
            }),
        )
        .await;
    assert_eq!(mcp_z["result"]["isError"], true, "{mcp_z}");
    let err_z = mcp_z["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        err_z.contains("denied"),
        "expected denied for Z, got: {err_z}"
    );

    // 5. `inbox` with `as_agent = P` -> refused just as for `""` (E3).
    let inbox_p = h
        .mcp_tool_call("inbox", json!({ "as_agent": P_UUID }))
        .await;
    assert_eq!(inbox_p["result"]["isError"], true, "{inbox_p}");
    let err_inbox_p = inbox_p["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        err_inbox_p.contains("denied") && err_inbox_p.contains("parent session"),
        "expected parent-session inbox refusal for as_agent=P, got: {err_inbox_p}"
    );
}

// ===========================================================================
// G5: Turn and fallback
// ===========================================================================
#[tokio::test(flavor = "multi_thread")]
async fn g5_turn_inbox_and_stop_fallback() {
    let h = AgyTestHarness::start().await;
    let p_pid = 8301;
    h.setup_agy_lock(P_UUID, p_pid, "1001");
    h.set_caller_parent(p_pid);

    write_descriptor(
        &h.brain_dir,
        P_UUID,
        X_UUID,
        X_UUID,
        Some("kid"),
        Some("self"),
        4,
        false,
    );

    // Attest P via `mcp_start` WITHOUT credentials so fallback writes a pending row in
    // `agy_pending_messages` for P (as specified by G5).
    let mcp_start = h
        .agent_frame(json!({
            "action": "mcp_start",
        }))
        .await;
    assert_eq!(mcp_start["status"], "ok", "{mcp_start}");

    // 1. Start X's turn.
    let start_x = h
        .agent_frame(json!({
            "action": "subagent",
            "event": "start",
            "agent_id": X_UUID,
        }))
        .await;
    assert_eq!(start_x["status"], "ok", "{start_x}");
    assert_eq!(start_x["role"], "subagent", "{start_x}");

    // 2. Send to `<P>/kid` while in turn -> `queued` in X's `inbox`, NOT in P's pending messages.
    let (status, send1) = h.http_send(&format!("{P_UUID}/kid"), "hello in turn").await;
    assert_eq!(status, 202, "{send1}");
    assert_eq!(send1["outcome"], "queued", "{send1}");
    let msg1_id = send1["message_id"].as_str().unwrap().to_string();

    {
        let db = h.state.db.lock().unwrap();
        let pending_p = storage::fetch_undelivered_agy_messages(&db, &[P_UUID]).unwrap();
        assert!(
            pending_p.is_empty(),
            "in-turn send must not fall back to P: {pending_p:?}"
        );
    }

    // 3. X's `inbox` returns the message and marks it `delivered`.
    let inbox_res = h
        .mcp_tool_call("inbox", json!({ "as_agent": X_UUID }))
        .await;
    assert_eq!(inbox_res["result"]["isError"], false, "{inbox_res}");
    let inbox_text = inbox_res["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        inbox_text.contains("hello in turn"),
        "expected message body in inbox output: {inbox_text}"
    );
    {
        let db = h.state.db.lock().unwrap();
        let outcome: String = db
            .query_row(
                "SELECT outcome FROM messages WHERE id = ?1",
                rusqlite::params![msg1_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(outcome, "delivered");
    }

    // 4. Stop X's turn.
    let stop_x = h
        .agent_frame(json!({
            "action": "subagent",
            "event": "stop",
            "agent_id": X_UUID,
        }))
        .await;
    assert_eq!(stop_x["status"], "ok", "{stop_x}");

    // 5. After `stop`, a send to `<P>/kid` lands in P's agy delivery (`agy_pending_messages`)
    //    with `to=<P>/kid agent_id=<X>`.
    let (status2, send2) = h
        .http_send(&format!("{P_UUID}/kid"), "hello after stop")
        .await;
    assert_eq!(status2, 202, "{send2}");
    assert_eq!(send2["outcome"], "queued", "{send2}");

    {
        let db = h.state.db.lock().unwrap();
        let pending_p = storage::fetch_undelivered_agy_messages(&db, &[P_UUID]).unwrap();
        assert_eq!(pending_p.len(), 1, "expected 1 pending message for P");
        let expected_header = format!("to={P_UUID}/kid agent_id={X_UUID}");
        assert!(
            pending_p[0].envelope.contains(&expected_header)
                && pending_p[0].envelope.contains("hello after stop"),
            "unexpected fallback envelope: {}",
            pending_p[0].envelope
        );
    }
}

// ===========================================================================
// G6: Reset and crash
// ===========================================================================
#[tokio::test(flavor = "multi_thread")]
async fn g6_reset_on_mcp_start_and_crash_preserves_queue_until_reregister() {
    let h = AgyTestHarness::start().await;
    let p_pid = 8401;
    h.setup_agy_lock(P_UUID, p_pid, "1001");
    h.set_caller_parent(p_pid);

    write_descriptor(
        &h.brain_dir,
        P_UUID,
        X_UUID,
        X_UUID,
        Some("kid"),
        Some("self"),
        4,
        false,
    );

    // Attest P without credentials.
    let mcp_start1 = h.agent_frame(json!({ "action": "mcp_start" })).await;
    assert_eq!(mcp_start1["status"], "ok", "{mcp_start1}");

    // Part A: `start` for X, then P's `mcp_start` re-attests -> turn columns are cleared, so a
    // subsequent send to `<P>/kid` falls back to P.
    let start1 = h
        .agent_frame(json!({
            "action": "subagent",
            "event": "start",
            "agent_id": X_UUID,
        }))
        .await;
    assert_eq!(start1["status"], "ok", "{start1}");

    let mcp_start2 = h.agent_frame(json!({ "action": "mcp_start" })).await;
    assert_eq!(mcp_start2["status"], "ok", "{mcp_start2}");

    let (st_fb, send_fb) = h
        .http_send(&format!("{P_UUID}/kid"), "after mcp_start reset")
        .await;
    assert_eq!(st_fb, 202, "{send_fb}");
    {
        let db = h.state.db.lock().unwrap();
        let pending_p = storage::fetch_undelivered_agy_messages(&db, &[P_UUID]).unwrap();
        assert_eq!(
            pending_p.len(),
            1,
            "send after mcp_start re-attestation must fall back to P"
        );
        let expected_header = format!("to={P_UUID}/kid agent_id={X_UUID}");
        assert!(pending_p[0].envelope.contains(&expected_header));
        // Clear it before Part B.
        storage::mark_agy_message_delivered(&db, &pending_p[0].id, 100).unwrap();
    }

    // Part B: With a message queued to X mid-turn, fake agy's pid exits -> the message is
    // neither delivered nor dropped (one `instance_queue` row keyed `<P>/<X>`); D9's eviction
    // purge deletes `subagents` rows only; a fresh fake agy re-registers P -> the message
    // lands in P's agy delivery with `to=<P>/kid agent_id=<X>`.
    let start2 = h
        .agent_frame(json!({
            "action": "subagent",
            "event": "start",
            "agent_id": X_UUID,
        }))
        .await;
    assert_eq!(start2["status"], "ok", "{start2}");

    let (st_q, send_q) = h
        .http_send(&format!("{P_UUID}/kid"), "queued before agy crash")
        .await;
    assert_eq!(st_q, 202, "{send_q}");
    assert_eq!(send_q["outcome"], "queued", "{send_q}");

    // Fake agy pid exits and releases its lock (remove both proc entry and stale lock file).
    remove_mock_process(&h.proc_root, p_pid);
    let _ = fs::remove_file(h.presence_dir.join(format!("{P_UUID}.lock")));
    fs::write(&h.proc_locks, "").unwrap();

    // Even if `sweep_agy_subagent_queues` runs before `list` evicts P, the dead parent P is
    // no longer live so X's `instance_queue` row must remain in `instance_queue` and not move
    // into `agy_pending_messages` while P is dead (E1).
    {
        let db = h.state.db.lock().unwrap();
        xmsg::agy::sweep_agy_subagent_queues(&db, &h.proc_root, &h.state.agy_store).unwrap();
    }

    // Trigger eviction + purge via `http_list`.
    let recs = h.http_list("").await;
    assert!(
        !recs
            .iter()
            .any(|r| r["address"].as_str().unwrap_or("").starts_with(P_UUID)),
        "dead P and its subagents must be evicted from live list: {recs:?}"
    );

    {
        let db = h.state.db.lock().unwrap();
        // `subagents` rows under P were purged by D9 eviction...
        let subs = storage::list_subagents_for_parent(&db, P_UUID).unwrap();
        assert!(
            subs.is_empty(),
            "expected subagents rows purged on eviction, got {subs:?}"
        );
        // ...while `instance_queue` still holds the 1 undelivered row keyed `<P>/<X>`.
        let sub_queue_key = format!("{P_UUID}/{X_UUID}");
        let q_count: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM instance_queue WHERE instance_id = ?1 AND delivered_at IS NULL",
                rusqlite::params![sub_queue_key],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            q_count, 1,
            "eviction purge must spare instance_queue rows for <P>/<X>"
        );
        let pending_p = storage::fetch_undelivered_agy_messages(&db, &[P_UUID]).unwrap();
        assert!(
            pending_p.is_empty(),
            "message must not move to agy_pending_messages while P is dead"
        );
    }

    // Fresh fake agy pid starts and re-attests P (`mcp_start` without creds so we can inspect
    // the pending row before/without LS push, or register with creds and check delivery).
    let new_pid = 8402;
    h.setup_agy_lock(P_UUID, new_pid, "1500");
    h.set_caller_parent(new_pid);
    let mcp_start3 = h.agent_frame(json!({ "action": "mcp_start" })).await;
    assert_eq!(mcp_start3["status"], "ok", "{mcp_start3}");

    {
        let db = h.state.db.lock().unwrap();
        let pending_p = storage::fetch_undelivered_agy_messages(&db, &[P_UUID]).unwrap();
        assert_eq!(
            pending_p.len(),
            1,
            "re-registration rescan + sweep must move <P>/<X>'s queued message to P"
        );
        let expected_header = format!("to={P_UUID}/kid agent_id={X_UUID}");
        assert!(
            pending_p[0].envelope.contains(&expected_header)
                && pending_p[0].envelope.contains("queued before agy crash"),
            "unexpected envelope after re-register: {}",
            pending_p[0].envelope
        );
    }
}

// ===========================================================================
// G7: Re-bind and collisions (`spawnStepIndex` greatest wins, tie binds neither, D8 list)
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn g7_rebind_on_registration_and_role_collisions_and_list() {
    let h = AgyTestHarness::start().await;
    let p_pid = 8501;
    h.setup_agy_lock(P_UUID, p_pid, "1001");
    h.set_caller_parent(p_pid);

    // Write descriptors before P registers:
    // - X (`kid`, step 4)
    // - W (`kid`, step 9) -> W wins `kid`
    // - V (`pair`, step 12) and U (`pair`, step 12) -> tie binds `pair` to neither
    write_descriptor(
        &h.brain_dir,
        P_UUID,
        X_UUID,
        X_UUID,
        Some("kid"),
        Some("self"),
        4,
        false,
    );
    write_descriptor(
        &h.brain_dir,
        P_UUID,
        W_UUID,
        W_UUID,
        Some("kid"),
        Some("self"),
        9,
        false,
    );
    write_descriptor(
        &h.brain_dir,
        P_UUID,
        V_UUID,
        V_UUID,
        Some("pair"),
        Some("research"),
        12,
        false,
    );
    write_descriptor(
        &h.brain_dir,
        P_UUID,
        U_UUID,
        U_UUID,
        Some("pair"),
        Some("research"),
        12,
        false,
    );

    // The blocking client keeps its request alive while the DB lock prevents readiness.
    let db = h.state.db.clone();
    let register_sock = h.register_sock.clone();
    let registration = tokio::task::spawn_blocking(move || {
        use std::io::BufRead as _;
        let readiness_guard = db.lock().unwrap();
        let mut stream = std::os::unix::net::UnixStream::connect(register_sock).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let frame = json!({
            "conversation_id": P_UUID,
            "ls_address": "127.0.0.1:9",
            "csrf_token": "tok",
            "label": "agy-p",
        });
        writeln!(stream, "{frame}").unwrap();
        let mut reader = std::io::BufReader::new(stream);
        let mut line = String::new();
        let early_ack = match reader.read_line(&mut line) {
            Ok(_) => true,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                false
            }
            Err(error) => panic!("registration read failed: {error}"),
        };
        drop(readiness_guard);
        assert!(
            !early_ack,
            "registration acknowledged before descriptor rebind could complete: {line}"
        );
        reader
            .get_mut()
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        reader.read_line(&mut line).unwrap();
        serde_json::from_str::<Value>(&line).unwrap()
    });
    let reg = tokio::time::timeout(Duration::from_secs(10), registration)
        .await
        .expect("registration did not complete after releasing readiness")
        .unwrap();
    assert_eq!(reg["status"], "ok", "{reg}");

    // 1. `<P>/kid` resolves to W (`agent_id=<W>` in fallback header, or `address` in send response).
    let (st_kid, send_kid) = h.http_send(&format!("{P_UUID}/kid"), "to winner").await;
    assert_eq!(st_kid, 202, "{send_kid}");
    assert_eq!(
        send_kid["address"],
        format!("{P_UUID}/{W_UUID}@{}", h.node_name),
        "{send_kid}"
    );

    // 2. `<P>/<X>` resolves to X.
    let (st_x, send_x) = h
        .http_send(&format!("{P_UUID}/{X_UUID}"), "to X by id")
        .await;
    assert_eq!(st_x, 202, "{send_x}");
    assert_eq!(
        send_x["address"],
        format!("{P_UUID}/{X_UUID}@{}", h.node_name),
        "{send_x}"
    );

    // 3. `<P>/pair` is `not_found` (404) because of the `spawnStepIndex` tie.
    let (st_pair, send_pair) = h.http_send(&format!("{P_UUID}/pair"), "to tied role").await;
    assert_eq!(st_pair, 404, "{send_pair}");
    assert_eq!(send_pair["error"], "not_found", "{send_pair}");

    // 4. `<P>/<V>` and `<P>/<U>` resolve by UUID.
    let (st_v, send_v) = h.http_send(&format!("{P_UUID}/{V_UUID}"), "to V").await;
    assert_eq!(st_v, 202, "{send_v}");
    assert_eq!(
        send_v["address"],
        format!("{P_UUID}/{V_UUID}@{}", h.node_name),
        "{send_v}"
    );
    let (st_u, send_u) = h.http_send(&format!("{P_UUID}/{U_UUID}"), "to U").await;
    assert_eq!(st_u, 202, "{send_u}");
    assert_eq!(
        send_u["address"],
        format!("{P_UUID}/{U_UUID}@{}", h.node_name),
        "{send_u}"
    );

    // 5. `list` shows four `kind: "subagent"`, `harness: "agy"` entries under P.
    let recs = h.http_list("").await;
    let sub_recs: Vec<&Value> = recs
        .iter()
        .filter(|r| r["kind"] == "subagent" && r["harness"] == "agy")
        .collect();
    assert_eq!(
        sub_recs.len(),
        4,
        "expected 4 agy subagent entries in list, got: {sub_recs:?}"
    );
    let addrs: Vec<&str> = sub_recs
        .iter()
        .map(|r| r["address"].as_str().unwrap())
        .collect();
    assert!(addrs.contains(&format!("{P_UUID}/kid@{}", h.node_name).as_str()));
    assert!(addrs.contains(&format!("{P_UUID}/{X_UUID}@{}", h.node_name).as_str()));
    assert!(addrs.contains(&format!("{P_UUID}/{V_UUID}@{}", h.node_name).as_str()));
    assert!(addrs.contains(&format!("{P_UUID}/{U_UUID}@{}", h.node_name).as_str()));
}

// ===========================================================================
// G8: No child in `agy_store`
// ===========================================================================
#[tokio::test(flavor = "multi_thread")]
async fn g8_child_registration_refused_and_agy_store_keeps_only_parent() {
    let h = AgyTestHarness::start().await;
    let p_pid = 8601;
    h.setup_agy_lock(P_UUID, p_pid, "1001");
    fs::write(
        h.proc_root.join(p_pid.to_string()).join("environ"),
        b"XMSG_LABEL=parent-label\0",
    )
    .unwrap();
    h.set_caller_parent(p_pid);

    write_descriptor(
        &h.brain_dir,
        P_UUID,
        X_UUID,
        X_UUID,
        Some("kid"),
        Some("self"),
        4,
        false,
    );

    // Register P.
    let reg_p = h
        .register_frame(json!({
            "conversation_id": P_UUID,
            "ls_address": "127.0.0.1:9",
            "csrf_token": "tok-p",
            "label": "ignored-hook",
        }))
        .await;
    assert_eq!(reg_p["status"], "ok", "{reg_p}");

    // Attempt to register child X from under the same fake agy pid (descriptor present, no
    // `presence/<X>.lock`).
    let reg_x = h
        .register_frame(json!({
            "conversation_id": X_UUID,
            "ls_address": "127.0.0.1:9",
            "csrf_token": "tok-x",
            "label": "child-label",
        }))
        .await;
    assert_eq!(
        reg_x["status"], "error",
        "child registration must be refused: {reg_x}"
    );

    // `agy_store` holds exactly one entry for the agy pid.
    {
        let store = h.state.agy_store.read().unwrap();
        let pid_entries: Vec<_> = store.values().filter(|info| info.pid == p_pid).collect();
        assert_eq!(
            pid_entries.len(),
            1,
            "agy_store must hold exactly 1 entry for pid {p_pid}, got: {pid_entries:?}"
        );
        assert_eq!(pid_entries[0].conversation_id, P_UUID);
    }

    // Register a Claude recipient and verify P's send is still labelled P (`parent-label · <P>@<node>`).
    let recip_pid = 8602;
    let recip_sock = h._tmp.path().join("recip-claude-g8.sock");
    let recip_listener = UnixListener::bind(&recip_sock).unwrap();
    setup_mock_process(&h.proc_root, recip_pid, 1, None, None, "1002");
    let claude_json = json!({
        "pid": recip_pid,
        "sessionId": RECIP_UUID,
        "name": "recip-claude-g8",
        "cwd": "/work/recip-claude-g8",
        "status": "idle",
        "kind": "interactive",
        "startedAt": 1000,
        "updatedAt": 1000,
        "procStart": "1002",
        "messagingSocketPath": recip_sock.display().to_string(),
    });
    fs::write(
        h.sessions_dir.join(format!("{recip_pid}.json")),
        claude_json.to_string(),
    )
    .unwrap();

    h.set_caller_parent(p_pid);
    let mcp_p = h
        .mcp_tool_call(
            "send",
            json!({
                "to": RECIP_UUID,
                "text": "still parent",
            }),
        )
        .await;
    assert_eq!(mcp_p["result"]["isError"], false, "{mcp_p}");
    let (mut stream, _) = tokio::time::timeout(Duration::from_secs(3), recip_listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut raw_p = String::new();
    stream.read_to_string(&mut raw_p).await.unwrap();
    let expected_from_p = format!("from-name=\\\"parent-label · {P_UUID}@{}", h.node_name);
    let expected_ref_p = format!("ref={P_UUID}@{}", h.node_name);
    assert!(
        raw_p.contains(&expected_from_p) && raw_p.contains(&expected_ref_p),
        "expected {expected_from_p:?} and {expected_ref_p:?} in {raw_p:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn g6_eviction_queue_isolated_across_concurrent_harnesses_sharing_parent_id() {
    let h1 = AgyTestHarness::start().await;
    let h2 = AgyTestHarness::start().await;
    let pid1 = 9101;
    let pid2 = 9102;
    h1.setup_agy_lock(P_UUID, pid1, "1001");
    h1.set_caller_parent(pid1);
    h2.setup_agy_lock(P_UUID, pid2, "1002");
    h2.set_caller_parent(pid2);

    write_descriptor(
        &h1.brain_dir,
        P_UUID,
        X_UUID,
        X_UUID,
        Some("kid"),
        Some("self"),
        4,
        false,
    );
    write_descriptor(
        &h2.brain_dir,
        P_UUID,
        X_UUID,
        X_UUID,
        Some("kid"),
        Some("self"),
        4,
        false,
    );

    assert_eq!(
        h1.agent_frame(json!({ "action": "mcp_start" })).await["status"],
        "ok"
    );
    assert_eq!(
        h1.agent_frame(json!({ "action": "subagent", "event": "start", "agent_id": X_UUID }))
            .await["status"],
        "ok"
    );
    assert_eq!(
        h2.agent_frame(json!({ "action": "mcp_start" })).await["status"],
        "ok"
    );
    assert_eq!(
        h2.agent_frame(json!({ "action": "subagent", "event": "start", "agent_id": X_UUID }))
            .await["status"],
        "ok"
    );

    // Kill h1's parent process and evict it from h1's AgyStore without purging h1's DB yet.
    remove_mock_process(&h1.proc_root, pid1);
    let _ = fs::remove_file(h1.presence_dir.join(format!("{P_UUID}.lock")));
    fs::write(&h1.proc_locks, "").unwrap();
    let live1 = xmsg::agy::list_agy_sessions(
        &h1.state.agy_config,
        &h1.state.agy_store,
        &Default::default(),
    );
    assert!(
        !live1.iter().any(|s| s.session_id == P_UUID),
        "dead P_UUID must be evicted from h1's store"
    );

    // Forced interleave: h2 drains its eviction queue while h1 has not yet purged its DB.
    {
        let db2 = h2.state.db.lock().unwrap();
        xmsg::agy::purge_evicted_agy_subagents(&db2, &h2.proc_root, &h2.state.agy_store);
    }

    // Now h1 runs its own eviction purge; h2 must not have stolen h1's eviction entry.
    {
        let db1 = h1.state.db.lock().unwrap();
        xmsg::agy::purge_evicted_agy_subagents(&db1, &h1.proc_root, &h1.state.agy_store);
        let subs1 = storage::list_subagents_for_parent(&db1, P_UUID).unwrap();
        assert!(
            subs1.is_empty(),
            "h1 subagents rows must be purged despite h2 forced drain interleave: {subs1:?}"
        );
    }
    // h2's live parent and subagent must remain intact.
    {
        let db2 = h2.state.db.lock().unwrap();
        let subs2 = storage::list_subagents_for_parent(&db2, P_UUID).unwrap();
        assert_eq!(
            subs2.len(),
            1,
            "h2 live subagent row must remain intact: {subs2:?}"
        );
    }
}

fn pb_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 128 {
        out.push((v as u8 & 127) | 128);
        v >>= 7;
    }
    out.push(v as u8);
}

fn pb_bytes(out: &mut Vec<u8>, tag: u64, data: &[u8]) {
    pb_varint(out, (tag << 3) | 2);
    pb_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn pb_num(out: &mut Vec<u8>, tag: u64, val: u64) {
    pb_varint(out, tag << 3);
    pb_varint(out, val);
}

fn pb_step_with_ts(kind: u64, ts_secs: u64, body_tag: Option<(u64, &[u8])>) -> Vec<u8> {
    let mut ts = Vec::new();
    pb_num(&mut ts, 1, ts_secs);
    let mut meta = Vec::new();
    pb_bytes(&mut meta, 1, &ts);
    let mut step = Vec::new();
    pb_num(&mut step, 1, kind);
    pb_bytes(&mut step, 5, &meta);
    if let Some((t, b)) = body_tag {
        pb_bytes(&mut step, t, b);
    }
    step
}

fn create_fake_agy_db(convs_dir: &Path, cascade: &str) -> rusqlite::Connection {
    fs::create_dir_all(convs_dir).unwrap();
    fs::set_permissions(convs_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let db_path = convs_dir.join(format!("{cascade}.db"));
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    conn.execute_batch(
        "CREATE TABLE trajectory_meta (trajectory_id TEXT, cascade_id TEXT);
         CREATE TABLE steps (idx INTEGER PRIMARY KEY, step_type INTEGER, step_format INTEGER, step_payload BLOB);",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO trajectory_meta VALUES (?1, ?2)",
        rusqlite::params!["bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", cascade],
    )
    .unwrap();
    fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600)).unwrap();
    conn
}

/// The agy conversations directory, canonical: `transcript_fs::open_owned_directory` walks
/// from `/` with `O_NOFOLLOW`, and a macOS tempdir sits under the `/var -> private/var` symlink.
fn conversations_dir(h: &AgyTestHarness) -> PathBuf {
    h._tmp.path().canonicalize().unwrap().join("conversations")
}

fn install_agy_capture(h: &AgyTestHarness) -> PathBuf {
    let log_path = h._tmp.path().join("agy-delivered.log");
    let script = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n",
        log_path.display()
    );
    write_exe::write_exe(&h.fake_agy, &script);
    log_path
}

fn register_fake_agy(h: &AgyTestHarness, session_key: &str, pid: u32, starttime: &str) {
    let lock_path = h.presence_dir.join(format!("{session_key}.lock"));
    fs::write(&lock_path, "").unwrap();
    setup_mock_process(
        &h.proc_root,
        pid,
        1,
        Some(&h.fake_agy),
        Some(&lock_path),
        starttime,
    );
    let mut info = xmsg::agy::AgySessionInfo::new(
        session_key.to_owned(),
        pid,
        starttime.to_owned(),
        Some(xmsg::agy::AgyCredentials {
            ls_address: "127.0.0.1:1".to_owned(),
            csrf_token: "tok".to_owned(),
            is_stale: false,
        }),
    );
    info.session_key = session_key.to_owned();
    h.state
        .agy_store
        .write()
        .unwrap()
        .insert(session_key.to_owned(), info);
}

#[tokio::test]
async fn agy_awaited_reply_notifies_once_after_plan_and_fatal_step17() {
    let h = AgyTestHarness::start().await;
    let convs_dir = conversations_dir(&h);
    let db = create_fake_agy_db(&convs_dir, RECIP_UUID);
    xmsg::harness_transcript::install(
        &h.state.db,
        xmsg::harness_transcript::Config {
            codex: false,
            claude_projects: Default::default(),
            claude_project_roots: Default::default(),
            agy_conversations: Some(convs_dir.clone()),
        },
    );

    let agy_log = install_agy_capture(&h);
    register_fake_agy(&h, P_UUID, 9201, "1000");
    register_fake_agy(&h, RECIP_UUID, 9202, "1000");

    h.set_caller_parent(9201);
    let send_res = h
        .agent_frame(json!({
            "action": "send",
            "to": RECIP_UUID,
            "text": "synthetic brief",
            "idempotency_key": "agy-brief-1",
            "awaits_reply": true,
        }))
        .await;
    assert_eq!(send_res["status"], "ok", "{send_res}");
    assert_eq!(send_res["outcome"], "delivered");
    let message_id = send_res["message_id"].as_str().unwrap().to_owned();

    // Plan check-in (completes: false) leaves the assignment open.
    h.set_caller_parent(9202);
    let plan_res = h
        .agent_frame(json!({
            "action": "reply",
            "message_id": message_id,
            "text": "Plan: synthetic check-in",
            "idempotency_key": "agy-plan-1",
            "completes": false,
        }))
        .await;
    assert_eq!(plan_res["status"], "ok", "{plan_res}");

    let ts = (storage::now_epoch_secs() + 5) as u64;
    let error_canary = "AGY_ERROR_CANARY_DO_NOT_LEAK";
    let mut err_inner = Vec::new();
    pb_bytes(&mut err_inner, 1, error_canary.as_bytes());
    let mut err_24 = Vec::new();
    pb_bytes(&mut err_24, 3, &err_inner);
    pb_num(&mut err_24, 5, 1);
    db.execute(
        "INSERT INTO steps VALUES (1, 17, 0, ?1)",
        [pb_step_with_ts(17, ts, Some((24, &err_24)))],
    )
    .unwrap();

    let worker = tokio::spawn(xmsg::awaited_reply::run(
        h.state.clone(),
        Duration::from_millis(1),
    ));
    let count = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let n: i64 = h
                .state
                .db
                .lock()
                .unwrap()
                .query_row(
                    "SELECT COUNT(*) FROM awaited_reply_notices WHERE message_id = ?1 AND outcome = 'delivered'",
                    [&message_id],
                    |r| r.get(0),
                )
                .unwrap();
            if n > 0 {
                break n;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("one notice after fatal step 17");
    worker.abort();
    assert_eq!(count, 1);

    let captured = fs::read_to_string(&agy_log).unwrap();
    assert!(captured.contains(&message_id), "log={captured}");
    assert!(!captured.contains(error_canary));
}

#[tokio::test]
async fn agy_awaited_reply_recoverable_step17_and_new_turn_suppress_notice_and_withhold_canaries() {
    let h = AgyTestHarness::start().await;
    let convs_dir = conversations_dir(&h);
    let db = create_fake_agy_db(&convs_dir, RECIP_UUID);
    xmsg::harness_transcript::install(
        &h.state.db,
        xmsg::harness_transcript::Config {
            codex: false,
            claude_projects: Default::default(),
            claude_project_roots: Default::default(),
            agy_conversations: Some(convs_dir.clone()),
        },
    );

    let agy_log = install_agy_capture(&h);
    register_fake_agy(&h, P_UUID, 9211, "1000");
    register_fake_agy(&h, RECIP_UUID, 9212, "1000");

    h.set_caller_parent(9211);
    let send_res = h
        .agent_frame(json!({
            "action": "send",
            "to": RECIP_UUID,
            "text": "synthetic brief",
            "idempotency_key": "agy-brief-2",
            "awaits_reply": true,
        }))
        .await;
    assert_eq!(send_res["status"], "ok", "{send_res}");
    let message_id = send_res["message_id"].as_str().unwrap().to_owned();

    let ts = (storage::now_epoch_secs() + 5) as u64;
    let planner_canary = "AGY_PLANNER_CANARY_DO_NOT_LEAK";
    let recoverable_canary = "AGY_RECOVERABLE_CANARY_DO_NOT_LEAK";
    let mut plan_20 = Vec::new();
    pb_bytes(&mut plan_20, 8, planner_canary.as_bytes());
    let mut rec_inner = Vec::new();
    pb_bytes(&mut rec_inner, 2, recoverable_canary.as_bytes());
    let mut rec_24 = Vec::new();
    pb_bytes(&mut rec_24, 3, &rec_inner);

    db.execute(
        "INSERT INTO steps VALUES (1, 15, 0, ?1)",
        [pb_step_with_ts(15, ts, Some((20, &plan_20)))],
    )
    .unwrap();
    db.execute(
        "INSERT INTO steps VALUES (2, 17, 0, ?1)",
        [pb_step_with_ts(17, ts + 1, Some((24, &rec_24)))],
    )
    .unwrap();

    // Recoverable step 17 (24.5 unset) resets idle and must not notify.
    let worker = tokio::spawn(xmsg::awaited_reply::run(
        h.state.clone(),
        Duration::from_millis(1),
    ));
    tokio::time::sleep(Duration::from_secs(6)).await;
    worker.abort();
    let n: i64 = h
        .state
        .db
        .lock()
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM awaited_reply_notices WHERE message_id = ?1",
            [&message_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(n, 0, "recoverable step 17 must not notify");

    // Step 15 with no tool calls followed by USER_INPUT (14) at release recheck must suppress notice.
    db.execute(
        "INSERT INTO steps VALUES (3, 15, 0, ?1)",
        [pb_step_with_ts(15, ts + 2, Some((20, &plan_20)))],
    )
    .unwrap();
    let db_for_hook = Mutex::new(db);
    let reached = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reached_hook = reached.clone();
    let worker_hook = tokio::spawn(xmsg::awaited_reply::run_with_release_hook_for_test(
        h.state.clone(),
        Duration::from_millis(1),
        move |_| {
            if !reached_hook.swap(true, std::sync::atomic::Ordering::SeqCst) {
                db_for_hook
                    .lock()
                    .unwrap()
                    .execute(
                        "INSERT INTO steps VALUES (4, 14, 0, ?1)",
                        [pb_step_with_ts(14, ts + 3, None)],
                    )
                    .unwrap();
            }
        },
    ));
    tokio::time::timeout(Duration::from_secs(8), async {
        while !reached.load(std::sync::atomic::Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("release hook must fire");
    tokio::time::sleep(Duration::from_millis(500)).await;
    worker_hook.abort();
    let n_after_recheck: i64 = h
        .state
        .db
        .lock()
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM awaited_reply_notices WHERE message_id = ?1",
            [&message_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        n_after_recheck, 0,
        "USER_INPUT at release recheck must suppress notice"
    );

    // A subsequent idle step 15 (no tool calls) notifies once and withholds all canaries.
    let db2 = rusqlite::Connection::open(convs_dir.join(format!("{RECIP_UUID}.db"))).unwrap();
    db2.execute(
        "INSERT INTO steps VALUES (5, 15, 0, ?1)",
        [pb_step_with_ts(15, ts + 4, Some((20, &plan_20)))],
    )
    .unwrap();
    let worker2 = tokio::spawn(xmsg::awaited_reply::run(
        h.state.clone(),
        Duration::from_millis(1),
    ));
    let count2 = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let n: i64 = h
                .state
                .db
                .lock()
                .unwrap()
                .query_row(
                    "SELECT COUNT(*) FROM awaited_reply_notices WHERE message_id = ?1 AND outcome = 'delivered'",
                    [&message_id],
                    |r| r.get(0),
                )
                .unwrap();
            if n > 0 {
                break n;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("one notice after final idle step 15");
    worker2.abort();
    assert_eq!(count2, 1);

    let captured = fs::read_to_string(&agy_log).unwrap();
    assert!(!captured.contains(planner_canary));
    assert!(!captured.contains(recoverable_canary));
}

const G_R2: &str = "77777777-7777-4777-8777-777777777777";

fn g_now() -> u64 {
    storage::now_epoch_secs() as u64
}

fn g_fatal(ts: u64, text: &str) -> Vec<u8> {
    let mut inner = Vec::new();
    pb_bytes(&mut inner, 1, text.as_bytes());
    let mut e = Vec::new();
    pb_bytes(&mut e, 3, &inner);
    pb_num(&mut e, 5, 1);
    pb_step_with_ts(17, ts, Some((24, &e)))
}

fn g_recoverable(ts: u64, text: &str) -> Vec<u8> {
    let mut inner = Vec::new();
    pb_bytes(&mut inner, 2, text.as_bytes());
    let mut e = Vec::new();
    pb_bytes(&mut e, 3, &inner);
    pb_step_with_ts(17, ts, Some((24, &e)))
}

fn g_planner(ts: u64, text: &str, tool: bool) -> Vec<u8> {
    let mut r = Vec::new();
    pb_bytes(&mut r, 8, text.as_bytes());
    if tool {
        let mut call = Vec::new();
        pb_bytes(&mut call, 2, b"read_file");
        pb_bytes(&mut call, 3, b"{}");
        pb_bytes(&mut r, 7, &call);
    }
    pb_step_with_ts(15, ts, Some((20, &r)))
}

fn g_ins(db: &rusqlite::Connection, idx: i64, kind: i64, payload: Vec<u8>) {
    db.execute(
        "INSERT INTO steps VALUES (?1, ?2, 0, ?3)",
        rusqlite::params![idx, kind, payload],
    )
    .unwrap();
}

async fn g_env() -> (AgyTestHarness, PathBuf) {
    let h = AgyTestHarness::start().await;
    let convs = conversations_dir(&h);
    fs::create_dir_all(&convs).unwrap();
    fs::set_permissions(&convs, fs::Permissions::from_mode(0o700)).unwrap();
    xmsg::harness_transcript::install(
        &h.state.db,
        xmsg::harness_transcript::Config {
            codex: false,
            claude_projects: Default::default(),
            claude_project_roots: Default::default(),
            agy_conversations: Some(convs.clone()),
        },
    );
    let _ = install_agy_capture(&h);
    register_fake_agy(&h, P_UUID, 9301, "1000");
    register_fake_agy(&h, RECIP_UUID, 9302, "1000");
    register_fake_agy(&h, G_R2, 9303, "1000");
    (h, convs)
}

async fn g_send(h: &AgyTestHarness, to: &str, key: &str) -> String {
    h.set_caller_parent(9301);
    let r = h
        .agent_frame(json!({"action":"send","to":to,"text":"synthetic brief","idempotency_key":key,"awaits_reply":true}))
        .await;
    assert_eq!(r["status"], "ok", "{r}");
    assert_eq!(r["outcome"], "delivered", "{r}");
    r["message_id"].as_str().unwrap().to_owned()
}

fn g_count(h: &AgyTestHarness, id: &str) -> i64 {
    h.state
        .db
        .lock()
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM awaited_reply_notices WHERE message_id=?1",
            [id],
            |r| r.get(0),
        )
        .unwrap()
}

async fn g_run(h: &AgyTestHarness, ids: &[&str], secs: u64) -> Vec<i64> {
    let w = tokio::spawn(xmsg::awaited_reply::run(
        h.state.clone(),
        Duration::from_millis(1),
    ));
    let deadline = std::time::Instant::now() + Duration::from_secs(secs);
    loop {
        let c: Vec<i64> = ids.iter().map(|i| g_count(h, i)).collect();
        if c.iter().all(|n| *n > 0) || std::time::Instant::now() > deadline {
            w.abort();
            return c;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn g573_replay_exactly_once() {
    let (h, convs) = g_env().await;
    let db = create_fake_agy_db(&convs, RECIP_UUID);
    let id = g_send(&h, RECIP_UUID, "k1").await;
    h.set_caller_parent(9302);
    let p = h
        .agent_frame(json!({"action":"reply","message_id":id,"text":"Plan","idempotency_key":"p1","completes":false}))
        .await;
    assert_eq!(p["status"], "ok");
    let t = g_now() + 3;
    g_ins(&db, 1, 14, pb_step_with_ts(14, t, None));
    g_ins(&db, 2, 15, g_planner(t, "plan text", true));
    g_ins(&db, 3, 17, g_fatal(t + 1, "provider error"));
    let w = tokio::spawn(xmsg::awaited_reply::run(
        h.state.clone(),
        Duration::from_millis(1),
    ));
    tokio::time::sleep(Duration::from_secs(9)).await;
    w.abort();
    let rows: Vec<String> = {
        let d = h.state.db.lock().unwrap();
        let mut s = d
            .prepare("SELECT outcome FROM awaited_reply_notices WHERE message_id=?1")
            .unwrap();
        s.query_map([&id], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert_eq!(rows.len(), 1);
}

async fn g_suppress(kind: &str) -> i64 {
    let (h, convs) = g_env().await;
    let db = create_fake_agy_db(&convs, RECIP_UUID);
    let id = g_send(&h, RECIP_UUID, "k1").await;
    let t = g_now() + 3;
    g_ins(&db, 1, 17, g_fatal(t, "e"));
    match kind {
        "none" => {}
        "14" => g_ins(&db, 2, 14, pb_step_with_ts(14, t + 1, None)),
        "90" => g_ins(&db, 2, 90, pb_step_with_ts(90, t + 1, None)),
        "101" => g_ins(&db, 2, 101, pb_step_with_ts(101, t + 1, None)),
        "132" => g_ins(&db, 2, 132, pb_step_with_ts(132, t + 1, None)),
        "15tool" => g_ins(&db, 2, 15, g_planner(t + 1, "x", true)),
        "17rec" => g_ins(&db, 2, 17, g_recoverable(t + 1, "x")),
        "completes" => {
            h.set_caller_parent(9302);
            let r = h
                .agent_frame(json!({"action":"reply","message_id":id,"text":"done","idempotency_key":"d","completes":true}))
                .await;
            assert_eq!(r["status"], "ok", "{r}");
        }
        "release" => {
            h.set_caller_parent(9301);
            let r = h
                .agent_frame(json!({"action":"release_awaited","message_id":id}))
                .await;
            assert_eq!(r["status"], "ok", "{r}");
        }
        "malformed-after" => g_ins(&db, 2, 15, vec![0x0a, 0xff, 0xff]),
        "truncated-after" => {
            let mut b = g_planner(t + 1, "x", false);
            b.truncate(b.len() - 3);
            g_ins(&db, 2, 15, b);
        }
        "kind-mismatch-after" => g_ins(&db, 2, 15, pb_step_with_ts(14, t + 1, None)),
        "malformed-before" => {
            db.execute("DELETE FROM steps", []).unwrap();
            g_ins(&db, 1, 15, vec![0xff]);
            g_ins(&db, 2, 17, g_fatal(t, "e"));
        }
        "no-ts" => {
            db.execute("DELETE FROM steps", []).unwrap();
            let mut e = Vec::new();
            pb_num(&mut e, 5, 1);
            let mut s = Vec::new();
            pb_num(&mut s, 1, 17);
            pb_bytes(&mut s, 24, &e);
            g_ins(&db, 1, 17, s);
        }
        "old-ts" => {
            db.execute("DELETE FROM steps", []).unwrap();
            g_ins(&db, 1, 17, g_fatal(g_now() - 60, "e"));
        }
        "oversized-tool-before" => {
            db.execute("DELETE FROM steps", []).unwrap();
            let mut big = pb_step_with_ts(132, t, None);
            pb_bytes(&mut big, 30, &vec![b'x'; 200 * 1024]);
            g_ins(&db, 1, 132, big);
            g_ins(&db, 2, 17, g_fatal(t + 1, "e"));
        }
        _ => unreachable!(),
    }
    g_run(&h, &[&id], 6).await[0]
}
#[tokio::test]
async fn g573_s_control_fatal_notifies() {
    assert_eq!(g_suppress("none").await, 1);
}
#[tokio::test]
async fn g573_s_later_14() {
    assert_eq!(g_suppress("14").await, 0);
}
#[tokio::test]
async fn g573_s_later_90() {
    assert_eq!(g_suppress("90").await, 0);
}
#[tokio::test]
async fn g573_s_later_101() {
    assert_eq!(g_suppress("101").await, 0);
}
#[tokio::test]
async fn g573_s_later_132() {
    assert_eq!(g_suppress("132").await, 0);
}
#[tokio::test]
async fn g573_s_later_15_tool() {
    assert_eq!(g_suppress("15tool").await, 0);
}
#[tokio::test]
async fn g573_s_later_recoverable_17() {
    assert_eq!(g_suppress("17rec").await, 0);
}
#[tokio::test]
async fn g573_s_completes() {
    assert_eq!(g_suppress("completes").await, 0);
}
#[tokio::test]
async fn g573_s_release() {
    assert_eq!(g_suppress("release").await, 0);
}
#[tokio::test]
async fn g573_s_malformed_after() {
    assert_eq!(g_suppress("malformed-after").await, 0);
}
#[tokio::test]
async fn g573_s_truncated_after() {
    assert_eq!(g_suppress("truncated-after").await, 0);
}
#[tokio::test]
async fn g573_s_kind_mismatch_after() {
    assert_eq!(g_suppress("kind-mismatch-after").await, 0);
}
#[tokio::test]
async fn g573_s_malformed_before_fails_closed() {
    assert_eq!(g_suppress("malformed-before").await, 0);
}
#[tokio::test]
async fn g573_s_no_timestamp() {
    assert_eq!(g_suppress("no-ts").await, 0);
}
#[tokio::test]
async fn g573_s_stale_before_delivery() {
    assert_eq!(g_suppress("old-ts").await, 0);
}
#[tokio::test]
async fn g573_s_oversized_tool_before_fatal() {
    assert_eq!(g_suppress("oversized-tool-before").await, 1);
}

#[tokio::test]
async fn g573_binding_other_conversation() {
    let (h, convs) = g_env().await;
    let _mine = create_fake_agy_db(&convs, RECIP_UUID);
    let other = create_fake_agy_db(&convs, G_R2);
    let id = g_send(&h, RECIP_UUID, "k1").await;
    g_ins(&other, 1, 17, g_fatal(g_now() + 3, "e"));
    assert_eq!(
        g_run(&h, &[&id], 6).await[0],
        0,
        "R2's db must not satisfy R1"
    );
}

#[tokio::test]
async fn g573_binding_foreign_db_renamed() {
    let (h, convs) = g_env().await;
    let db = create_fake_agy_db(&convs, RECIP_UUID);
    db.execute("UPDATE trajectory_meta SET cascade_id=?1", [G_R2])
        .unwrap();
    let id = g_send(&h, RECIP_UUID, "k1").await;
    g_ins(&db, 1, 17, g_fatal(g_now() + 3, "e"));
    assert_eq!(g_run(&h, &[&id], 6).await[0], 0);
}

#[tokio::test]
async fn g573_reregistration_fence() {
    let (h, convs) = g_env().await;
    let db = create_fake_agy_db(&convs, RECIP_UUID);
    let id = g_send(&h, RECIP_UUID, "k1").await;
    g_ins(&db, 1, 17, g_fatal(g_now() + 1, "e"));
    assert_eq!(g_run(&h, &[&id], 6).await[0], 1);
    tokio::time::sleep(Duration::from_millis(2100)).await;
    register_fake_agy(&h, RECIP_UUID, 9312, "2000");
    let w = tokio::spawn(xmsg::awaited_reply::run(
        h.state.clone(),
        Duration::from_millis(1),
    ));
    tokio::time::sleep(Duration::from_secs(6)).await;
    w.abort();
    let n: i64 = h
        .state
        .db
        .lock()
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM awaited_reply_notices WHERE message_id=?1",
            [&id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(n, 1, "stale evidence must not notify the new registration");
}

async fn g_starve(n_first: usize) -> i64 {
    let (h, convs) = g_env().await;
    let db1 = create_fake_agy_db(&convs, RECIP_UUID);
    let db2 = create_fake_agy_db(&convs, G_R2);
    let mut first = Vec::new();
    for i in 0..n_first {
        first.push(g_send(&h, RECIP_UUID, &format!("a{i}")).await);
    }
    if n_first > 0 {
        g_ins(&db1, 1, 17, g_fatal(g_now() + 1, "e"));
        let refs: Vec<&str> = first.iter().map(String::as_str).collect();
        assert!(g_run(&h, &refs, 10).await.iter().all(|n| *n == 1));
    }
    let later = g_send(&h, G_R2, "b0").await;
    g_ins(&db2, 1, 17, g_fatal(g_now() + 1, "e"));
    g_run(&h, &[&later], 12).await[0]
}
#[tokio::test]
async fn g573_starvation_after_eight_notified() {
    assert_eq!(
        g_starve(8).await,
        1,
        "later assignment starved behind 8 notified-open rows"
    );
}
#[tokio::test]
async fn g573_starve_control_0() {
    assert_eq!(g_starve(0).await, 1);
}
#[tokio::test]
async fn g573_starve_control_7() {
    assert_eq!(g_starve(7).await, 1);
}

fn d1_big(kind: i64, ts: u64, tool: bool) -> Vec<u8> {
    let mut b = match kind {
        15 => g_planner(ts, "x", tool),
        17 => g_fatal(ts, "e"),
        k => pb_step_with_ts(k as u64, ts, None),
    };
    pb_bytes(&mut b, 30, &vec![b'x'; 200 * 1024]);
    b
}

async fn d1_case(case: &str) -> i64 {
    let (h, convs) = g_env().await;
    let db = create_fake_agy_db(&convs, RECIP_UUID);
    let id = g_send(&h, RECIP_UUID, "k1").await;
    let t = g_now() + 3;
    match case {
        "big-15tool-then-final-15" => {
            g_ins(&db, 1, 15, d1_big(15, t, true));
            g_ins(&db, 2, 15, g_planner(t + 1, "done", false));
        }
        "big-17-then-fatal" => {
            g_ins(&db, 1, 17, d1_big(17, t, false));
            g_ins(&db, 2, 17, g_fatal(t + 1, "e"));
        }
        _ => unreachable!(),
    }
    g_run(&h, &[&id], 7).await[0]
}

#[tokio::test]
async fn d1_big_15tool_then_final_15() {
    assert_eq!(d1_case("big-15tool-then-final-15").await, 1);
}

#[tokio::test]
async fn d1_big_17_then_fatal() {
    assert_eq!(d1_case("big-17-then-fatal").await, 1);
}
