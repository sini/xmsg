//! Subagent activity refresh from ordinary tool calls via `xmsg activity hook`.
//!
//! Drives the rendered `PreToolUse` hook settings (matcher included) against an ordinary
//! `Bash` tool call for both Claude Code and Antigravity (`agy`).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tempfile::{tempdir, TempDir};
use tokio::net::UnixListener;

use xmsg::http::{build_router, AppState};

const RENDERED_HOOKS_FIXTURE: &str =
    include_str!("../ci/tests/fixtures/sockets-dir-unset-linux.json");

fn live_start(pid: u32) -> String {
    xmsg::process::starttime(Path::new(xmsg::process::LIVE_PROC_ROOT), pid).unwrap()
}

fn matcher_matches_tool(matcher: &str, tool_name: &str) -> bool {
    let m = matcher.trim();
    if m.is_empty() || m == "*" {
        return true;
    }
    m.split('|').any(|alt| {
        let alt = alt.strip_prefix('^').unwrap_or(alt);
        let alt = alt.strip_suffix('$').unwrap_or(alt);
        if let Some(prefix) = alt.strip_suffix(".*") {
            tool_name.starts_with(prefix)
        } else {
            alt == tool_name
        }
    })
}

fn write_claude_session_file(
    sessions_dir: &Path,
    pid: u32,
    session_id: &str,
    name: &str,
    proc_start: &str,
    sock_path: &Path,
) {
    let session_json = json!({
        "pid": pid,
        "sessionId": session_id,
        "nameSource": "user",
        "name": name,
        "cwd": format!("/workspace/test/{name}"),
        "status": "idle",
        "kind": "interactive",
        "startedAt": 1000,
        "updatedAt": 2000,
        "procStart": proc_start,
        "messagingSocketPath": sock_path.display().to_string(),
    });
    fs::write(
        sessions_dir.join(format!("{pid}.json")),
        session_json.to_string(),
    )
    .unwrap();
}

struct TestDaemon {
    tmp: TempDir,
    state: Arc<AppState>,
    sessions_dir: PathBuf,
    agent_sock: PathBuf,
    base_url: String,
    node_name: String,
}

impl TestDaemon {
    async fn start() -> Self {
        let tmp = tempdir().unwrap();
        let sessions_dir = tmp.path().join("sessions");
        let sock_dir = tmp.path().join("xmsg");
        fs::create_dir_all(&sessions_dir).unwrap();
        fs::create_dir_all(&sock_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }

        let db_path = tmp.path().join("xmsg.db");
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        xmsg::storage::init_db(&conn).unwrap();

        let (notify_tx, _) = tokio::sync::broadcast::channel(32);
        let (pi_notify_tx, _) = tokio::sync::broadcast::channel(32);
        let node_name = "test-node".to_string();

        let state = Arc::new(AppState {
            max_attachment_bytes: 8 * 1024 * 1024,
            sessions_dirs: vec![sessions_dir.clone()],
            agy_config: xmsg::agy::AgyConfig {
                presence_dir: tmp.path().join("presence"),
                proc_locks_path: tmp.path().join("proc_locks"),
                proc_root: PathBuf::from(xmsg::process::LIVE_PROC_ROOT),
                agy_bin: "agy".to_string(),
                trusted_agy_exes: Vec::new(),
                brain_dir: tmp.path().join(".gemini/antigravity-cli/brain"),
                ..Default::default()
            },
            agy_store: xmsg::agy::new_agy_store(),
            pi_store: xmsg::pi::new_pi_store(),
            pi_notify_tx,
            svc_store: xmsg::svc::new_svc_store(),
            svc_notify_tx: tokio::sync::broadcast::channel(16).0,
            node_name: node_name.clone(),
            max_body: 65536,
            request_counter: AtomicU64::new(1),
            db: Arc::new(std::sync::Mutex::new(conn)),
            notify_tx,
            reply_ttl: Duration::from_secs(3600),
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

        let agent_sock = sock_dir.join("agent.sock");
        let ag_sock = agent_sock.clone();
        let ag_state = state.clone();
        let my_uid = xmsg::agent::current_uid();
        tokio::spawn(async move {
            let _ = xmsg::agent::run_agent_server(ag_sock, ag_state, my_uid).await;
        });

        for _ in 0..50 {
            if agent_sock.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(agent_sock.exists(), "agent.sock failed to bind");

        Self {
            tmp,
            state,
            sessions_dir,
            agent_sock,
            base_url,
            node_name,
        }
    }

    async fn http_list(&self, query: &str) -> Vec<Value> {
        let client = reqwest::Client::new();
        let resp = client
            .get(format!("{}/v1/recipients?{query}", self.base_url))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body: Value = resp.json().await.unwrap();
        body["recipients"].as_array().cloned().unwrap_or_default()
    }

    fn run_hook_cmd(&self, raw_cmd: &str, sock: &Path, stdin_json: &Value) -> (i32, String) {
        let cmd = format!(
            "{} --sock '{}'",
            raw_cmd.replace("@xmsg@/bin/xmsg", env!("CARGO_BIN_EXE_xmsg")),
            sock.display()
        );
        let mut child = Command::new("sh")
            .arg("-c")
            .arg(&cmd)
            .env("HOME", self.tmp.path())
            .env("XDG_CONFIG_HOME", self.tmp.path().join(".config"))
            .env("XDG_DATA_HOME", self.tmp.path().join(".local/share"))
            .env("XDG_STATE_HOME", self.tmp.path().join(".local/state"))
            .env("XDG_CACHE_HOME", self.tmp.path().join(".cache"))
            .env("XDG_RUNTIME_DIR", self.tmp.path().join("run"))
            .env("XMSG_SESSIONS_DIRS", &self.sessions_dir)
            .env(
                "XMSG_AGY_BRAIN_DIR",
                self.tmp.path().join(".gemini/antigravity-cli/brain"),
            )
            .env_remove("XMSG_AGENT_SOCK")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin_json.to_string().as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        let code = out.status.code().unwrap_or(-1);
        assert_eq!(
            code,
            0,
            "hook `{cmd}` failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        (code, String::from_utf8_lossy(&out.stdout).into_owned())
    }
}

fn claude_pre_tool_use_commands_for_tool(tool_name: &str) -> Vec<String> {
    let fixture: Value = serde_json::from_str(RENDERED_HOOKS_FIXTURE).unwrap();
    let groups = fixture["claudeHooks"]["PreToolUse"].as_array().unwrap();
    let mut cmds = Vec::new();
    for g in groups {
        let matcher = g["matcher"].as_str().unwrap_or("*");
        if matcher_matches_tool(matcher, tool_name) {
            for h in g["hooks"].as_array().unwrap() {
                cmds.push(h["command"].as_str().unwrap().to_string());
            }
        }
    }
    // `nix/modules/home-manager.nix` adds `matcher: "*"` for `xmsg activity hook claude` when
    // `cfg.activity.enable` is true (whereas `sockets-dir-unset-linux.json` has `PreToolUse`
    // register matchers plus `activity` on other events).
    let activity_group = json!({
        "matcher": "*",
        "hooks": [{ "type": "command", "command": "@xmsg@/bin/xmsg activity hook claude" }]
    });
    if matcher_matches_tool(activity_group["matcher"].as_str().unwrap(), tool_name) {
        for h in activity_group["hooks"].as_array().unwrap() {
            cmds.push(h["command"].as_str().unwrap().to_string());
        }
    }
    cmds
}

fn agy_pre_tool_use_commands_for_tool(tool_name: &str) -> Vec<String> {
    let fixture: Value = serde_json::from_str(RENDERED_HOOKS_FIXTURE).unwrap();
    let mut cmds = Vec::new();
    // xmsg-register PreToolUse from rendered fixture
    for g in fixture["agyHooks"]["xmsg-register"]["PreToolUse"]
        .as_array()
        .unwrap()
    {
        let matcher = g["matcher"].as_str().unwrap_or("*");
        if matcher_matches_tool(matcher, tool_name) {
            for h in g["hooks"].as_array().unwrap() {
                cmds.push(h["command"].as_str().unwrap().to_string());
            }
        }
    }
    // xmsg-activity PreToolUse (nix/modules/home-manager.nix toolActivity matcher="*")
    let activity_group = json!({
        "matcher": "*",
        "hooks": [{ "type": "command", "command": "@xmsg@/bin/xmsg activity hook agy" }]
    });
    if matcher_matches_tool(activity_group["matcher"].as_str().unwrap(), tool_name) {
        for h in activity_group["hooks"].as_array().unwrap() {
            cmds.push(h["command"].as_str().unwrap().to_string());
        }
    }
    cmds
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claude_ordinary_bash_hook_refreshes_running_subagent_with_guards() {
    let d = TestDaemon::start().await;
    let my_pid = std::process::id();
    let p_id = "11111111-1111-4111-8111-111111111111";
    let child_running = "agent-bash-running";
    let child_stopped = "agent-bash-stopped";
    let child_other = "agent-bash-other";
    let dummy_sock = d.tmp.path().join("claude-parent.sock");
    write_claude_session_file(
        &d.sessions_dir,
        my_pid,
        p_id,
        "parent",
        &live_start(my_pid),
        &dummy_sock,
    );

    let now = xmsg::storage::now_epoch_secs();
    let old = now - xmsg::storage::SUBAGENT_IDLE_TTL_SECS - 50;
    {
        let db = d.state.db.lock().unwrap();
        xmsg::storage::subagent_start_turn(
            &db,
            p_id,
            child_running,
            my_pid,
            &live_start(my_pid),
            Some("worker"),
            Some("Bash"),
            Some("tu_1"),
            old,
        )
        .unwrap();
        xmsg::storage::subagent_start_turn(
            &db,
            p_id,
            child_stopped,
            my_pid,
            &live_start(my_pid),
            Some("done"),
            Some("Bash"),
            Some("tu_2"),
            now - 120,
        )
        .unwrap();
        xmsg::storage::subagent_stop_turn(&db, p_id, child_stopped).unwrap();
        db.execute(
            "UPDATE subagents SET last_active = ?1 WHERE parent = ?2 AND agent_id = ?3",
            rusqlite::params![now - 120, p_id, child_stopped],
        )
        .unwrap();
        xmsg::storage::subagent_start_turn(
            &db,
            p_id,
            child_other,
            my_pid,
            &live_start(my_pid),
            Some("idle-other"),
            Some("Bash"),
            Some("tu_3"),
            now - 120,
        )
        .unwrap();
    }

    let cmds = claude_pre_tool_use_commands_for_tool("Bash");
    assert_eq!(cmds.len(), 1, "only activity hook matches Bash: {cmds:?}");
    let bash_cmd = &cmds[0];

    // 1. Ordinary Bash call on running child refreshes it past 900s.
    let (_, out) = d.run_hook_cmd(
        bash_cmd,
        &d.agent_sock,
        &json!({
            "hook_event_name": "PreToolUse",
            "session_id": p_id,
            "agent_id": child_running,
            "tool_name": "Bash",
            "tool_use_id": "toolu_bash_1",
        }),
    );
    assert_eq!(out, "");

    let live = d.http_list("status=live&kind=subagent").await;
    assert!(
        live.iter()
            .any(|r| r["address"] == format!("{p_id}/worker@{}", d.node_name)),
        "running Claude child must stay live past 900s on ordinary Bash tool call: {live:?}"
    );

    // 2. Throttled: 5 more Bash calls within 60s produce 0 SQLite writes.
    let changes_before = d.state.db.lock().unwrap().total_changes();
    for i in 0..5 {
        d.run_hook_cmd(
            bash_cmd,
            &d.agent_sock,
            &json!({
                "hook_event_name": "PreToolUse",
                "session_id": p_id,
                "agent_id": child_running,
                "tool_name": "Bash",
                "tool_use_id": format!("toolu_bash_dup_{i}"),
            }),
        );
    }
    let changes_after = d.state.db.lock().unwrap().total_changes();
    assert_eq!(
        changes_before, changes_after,
        "repeated Bash hooks within 60s must be throttled"
    );

    // 3. Stopped child: late Bash hook never revives or updates last_active.
    d.run_hook_cmd(
        bash_cmd,
        &d.agent_sock,
        &json!({
            "hook_event_name": "PreToolUse",
            "session_id": p_id,
            "agent_id": child_stopped,
            "tool_name": "Bash",
            "tool_use_id": "toolu_bash_late",
        }),
    );
    {
        let db = d.state.db.lock().unwrap();
        let row = xmsg::storage::get_subagent(&db, p_id, child_stopped)
            .unwrap()
            .unwrap();
        assert_eq!(
            row.last_active,
            now - 120,
            "stopped child last_active changed"
        );
        assert!(row.stopped_at.is_some(), "stopped_at cleared");
    }
    let live_after_late = d.http_list("status=live&kind=subagent").await;
    assert!(
        !live_after_late
            .iter()
            .any(|r| r["address"] == format!("{p_id}/done@{}", d.node_name)),
        "stopped child must not appear in live list: {live_after_late:?}"
    );

    // 4. Parent's own Bash call touches no child.
    for payload in [
        json!({
            "hook_event_name": "PreToolUse",
            "session_id": p_id,
            "tool_name": "Bash",
            "tool_use_id": "toolu_parent_1",
        }),
        json!({
            "hook_event_name": "PreToolUse",
            "session_id": p_id,
            "agent_id": p_id,
            "tool_name": "Bash",
            "tool_use_id": "toolu_parent_2",
        }),
    ] {
        d.run_hook_cmd(bash_cmd, &d.agent_sock, &payload);
    }
    {
        let db = d.state.db.lock().unwrap();
        let row = xmsg::storage::get_subagent(&db, p_id, child_other)
            .unwrap()
            .unwrap();
        assert_eq!(
            row.last_active,
            now - 120,
            "parent Bash call must not touch child"
        );
    }

    // 5. Failed or slow refresh never delays or fails the tool call.
    let missing_sock = d.tmp.path().join("missing.sock");
    let t0 = Instant::now();
    let (code, out) = d.run_hook_cmd(
        bash_cmd,
        &missing_sock,
        &json!({
            "hook_event_name": "PreToolUse",
            "session_id": p_id,
            "agent_id": child_running,
            "tool_name": "Bash",
            "tool_use_id": "toolu_missing",
        }),
    );
    assert_eq!(code, 0);
    assert_eq!(out, "");
    assert!(t0.elapsed() < Duration::from_secs(1));

    let blackhole_sock = d.tmp.path().join("blackhole.sock");
    let listener = UnixListener::bind(&blackhole_sock).unwrap();
    let accept_task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });
    let t1 = Instant::now();
    let (code, out) = d.run_hook_cmd(
        bash_cmd,
        &blackhole_sock,
        &json!({
            "hook_event_name": "PreToolUse",
            "session_id": p_id,
            "agent_id": child_running,
            "tool_name": "Bash",
            "tool_use_id": "toolu_blackhole",
        }),
    );
    assert_eq!(code, 0);
    assert_eq!(out, "");
    assert!(
        t1.elapsed()
            < Duration::from_millis(xmsg::activity::model::ACTIVITY_HOOK_DEADLINE_MS + 500),
        "slow refresh must remain bounded: {:?}",
        t1.elapsed()
    );
    accept_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agy_ordinary_bash_hook_refreshes_running_subagent_with_guards() {
    let d = TestDaemon::start().await;
    let my_pid = std::process::id();
    let p_id = "22222222-2222-4222-8222-222222222222";
    let child_running = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    let child_desc_only = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    let child_stopped = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
    let child_other = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";

    d.state.agy_store.write().unwrap().insert(
        p_id.into(),
        xmsg::agy::AgySessionInfo::new(p_id.into(), my_pid, live_start(my_pid), None),
    );

    // Write descriptor on disk for child_desc_only (no rootConversationId in hook payload).
    let subagents_dir = d
        .state
        .agy_config
        .brain_dir
        .join(p_id)
        .join(".system_generated")
        .join("subagents");
    fs::create_dir_all(&subagents_dir).unwrap();
    fs::write(
        subagents_dir.join(format!("{child_desc_only}.json")),
        json!({
            "conversationId": child_desc_only,
            "role": "desc-worker",
            "typeName": "self",
        })
        .to_string(),
    )
    .unwrap();

    let now = xmsg::storage::now_epoch_secs();
    let old = now - xmsg::storage::SUBAGENT_IDLE_TTL_SECS - 50;
    {
        let db = d.state.db.lock().unwrap();
        for (id, name, ts) in [
            (child_running, "agy-worker", old),
            (child_desc_only, "desc-worker", old),
            (child_stopped, "agy-done", now - 120),
            (child_other, "agy-other", now - 120),
        ] {
            xmsg::storage::subagent_upsert_agy(&db, p_id, id, Some(name), Some("self"), ts)
                .unwrap();
            db.execute(
                "UPDATE subagents SET last_active = ?1 WHERE parent = ?2 AND agent_id = ?3",
                rusqlite::params![ts, p_id, id],
            )
            .unwrap();
        }
        xmsg::storage::subagent_stop_turn(&db, p_id, child_stopped).unwrap();
        db.execute(
            "UPDATE subagents SET last_active = ?1 WHERE parent = ?2 AND agent_id = ?3",
            rusqlite::params![now - 120, p_id, child_stopped],
        )
        .unwrap();
    }

    let cmds = agy_pre_tool_use_commands_for_tool("Bash");
    assert_eq!(cmds.len(), 1, "only activity hook matches Bash: {cmds:?}");
    let bash_cmd = &cmds[0];

    // 1a. Ordinary Bash call with rootConversationId != conversationId refreshes past 900s.
    let (_, out) = d.run_hook_cmd(
        bash_cmd,
        &d.agent_sock,
        &json!({
            "hookEventName": "PreToolUse",
            "conversationId": child_running,
            "rootConversationId": p_id,
            "toolCall": { "id": "tc_1", "name": "Bash" },
        }),
    );
    assert_eq!(out.trim(), "{}");

    // 1b. Ordinary Bash call without rootConversationId (descriptor on disk) also refreshes past 900s.
    let (_, out2) = d.run_hook_cmd(
        bash_cmd,
        &d.agent_sock,
        &json!({
            "hookEventName": "PreToolUse",
            "conversationId": child_desc_only,
            "toolCall": { "id": "tc_2", "name": "Bash" },
        }),
    );
    assert_eq!(out2.trim(), "{}");

    let live = d.http_list("status=live&kind=subagent").await;
    assert!(
        live.iter()
            .any(|r| r["address"] == format!("{p_id}/agy-worker@{}", d.node_name)),
        "running agy child (rootConversationId) must stay live past 900s: {live:?}"
    );
    assert!(
        live.iter()
            .any(|r| r["address"] == format!("{p_id}/desc-worker@{}", d.node_name)),
        "running agy child (descriptor) must stay live past 900s: {live:?}"
    );

    // 2. Throttled: 5 more Bash calls within 60s produce 0 SQLite writes.
    let changes_before = d.state.db.lock().unwrap().total_changes();
    for i in 0..5 {
        d.run_hook_cmd(
            bash_cmd,
            &d.agent_sock,
            &json!({
                "hookEventName": "PreToolUse",
                "conversationId": child_running,
                "rootConversationId": p_id,
                "toolCall": { "id": format!("tc_dup_{i}"), "name": "Bash" },
            }),
        );
    }
    let changes_after = d.state.db.lock().unwrap().total_changes();
    assert_eq!(
        changes_before, changes_after,
        "repeated agy Bash hooks within 60s must be throttled"
    );

    // 3. Stopped child: late Bash hook never revives or updates last_active.
    d.run_hook_cmd(
        bash_cmd,
        &d.agent_sock,
        &json!({
            "hookEventName": "PreToolUse",
            "conversationId": child_stopped,
            "rootConversationId": p_id,
            "toolCall": { "id": "tc_late", "name": "Bash" },
        }),
    );
    {
        let db = d.state.db.lock().unwrap();
        let row = xmsg::storage::get_subagent(&db, p_id, child_stopped)
            .unwrap()
            .unwrap();
        assert_eq!(
            row.last_active,
            now - 120,
            "stopped agy child last_active changed"
        );
        assert!(row.stopped_at.is_some(), "stopped_at cleared");
    }
    let live_after_late = d.http_list("status=live&kind=subagent").await;
    assert!(
        !live_after_late
            .iter()
            .any(|r| r["address"] == format!("{p_id}/agy-done@{}", d.node_name)),
        "stopped agy child must not appear in live list: {live_after_late:?}"
    );

    // 4. Parent's own Bash call touches no child.
    for payload in [
        json!({
            "hookEventName": "PreToolUse",
            "conversationId": p_id,
            "rootConversationId": p_id,
            "toolCall": { "id": "tc_p1", "name": "Bash" },
        }),
        json!({
            "hookEventName": "PreToolUse",
            "conversationId": p_id,
            "toolCall": { "id": "tc_p2", "name": "Bash" },
        }),
    ] {
        d.run_hook_cmd(bash_cmd, &d.agent_sock, &payload);
    }
    {
        let db = d.state.db.lock().unwrap();
        let row = xmsg::storage::get_subagent(&db, p_id, child_other)
            .unwrap()
            .unwrap();
        assert_eq!(
            row.last_active,
            now - 120,
            "parent agy Bash call must not touch child"
        );
    }

    // 5. Failed refresh never delays or fails the tool call.
    let missing_sock = d.tmp.path().join("missing-agy.sock");
    let t0 = Instant::now();
    let (code, out) = d.run_hook_cmd(
        bash_cmd,
        &missing_sock,
        &json!({
            "hookEventName": "PreToolUse",
            "conversationId": child_running,
            "rootConversationId": p_id,
            "toolCall": { "id": "tc_missing", "name": "Bash" },
        }),
    );
    assert_eq!(code, 0);
    assert_eq!(out.trim(), "{}");
    assert!(t0.elapsed() < Duration::from_secs(1));
}
