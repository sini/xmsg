use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const EXECUTOR: &str = env!("CARGO_BIN_EXE_xmsg-executor");

struct ChildGuard(Option<Child>);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn pdir(p: &Path) {
    fs::create_dir_all(p).unwrap();
    fs::set_permissions(p, fs::Permissions::from_mode(0o700)).unwrap();
}

fn pfile(p: &Path, bytes: &[u8]) {
    fs::write(p, bytes).unwrap();
    fs::set_permissions(p, fs::Permissions::from_mode(0o600)).unwrap();
}

fn sha256_file(p: &Path) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(fs::read(p).unwrap()))
}

fn find_on_path(name: &str) -> PathBuf {
    let path = std::env::var_os("PATH").unwrap();
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return candidate.canonicalize().unwrap();
        }
    }
    panic!("missing {name} on PATH");
}

fn start_serve(cfg_path: &Path, lifecycle_sock: &Path, approval_sock: &Path) -> ChildGuard {
    for sock in [lifecycle_sock, approval_sock] {
        let _ = fs::remove_file(sock);
    }
    let mut guard = ChildGuard(Some(
        Command::new(EXECUTOR)
            .args(["serve", "--config"])
            .arg(cfg_path)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    ));
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if lifecycle_sock.exists() && approval_sock.exists() {
            return guard;
        }
        let child = guard.0.as_mut().unwrap();
        if let Some(status) = child.try_wait().unwrap() {
            let mut err = String::new();
            if let Some(mut s) = child.stderr.take() {
                use std::io::Read;
                let _ = s.read_to_string(&mut err);
            }
            panic!("serve exited early ({status}): {err}");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out waiting for xmsg-executor sockets");
}

fn call_lifecycle(sock: &Path, payload: &Value) -> Value {
    let mut stream = UnixStream::connect(sock).unwrap();
    let mut line = serde_json::to_vec(payload).unwrap();
    line.push(b'\n');
    stream.write_all(&line).unwrap();
    stream.flush().unwrap();
    let mut resp = String::new();
    BufReader::new(stream).read_line(&mut resp).unwrap();
    serde_json::from_str(&resp).unwrap()
}

#[test]
fn headless_live_execution_readopts_across_raised_revision_and_restart_during_adoption() {
    // /tmp keeps every socket path inside sun_path.
    let tmp = tempfile::Builder::new()
        .prefix("xm-pr-")
        .tempdir_in("/tmp")
        .unwrap();
    let dir = &tmp.path().canonicalize().unwrap();
    pdir(dir);
    let ws = dir.join("ws");
    let wt = dir.join("wt");
    let rt = dir.join("rt");
    pdir(&ws);
    pdir(&wt);
    pdir(&rt);

    assert!(Command::new("git")
        .args(["init", "-q"])
        .current_dir(&ws)
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "commit",
            "--allow-empty",
            "-m",
            "init",
            "-q"
        ])
        .current_dir(&ws)
        .status()
        .unwrap()
        .success());
    let base_rev = String::from_utf8(
        Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&ws)
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_owned();

    let git_bin = find_on_path("git");
    let python = find_on_path("python3");
    let acp_py = dir.join("acp.py");
    pfile(
        &acp_py,
        br#"import json, sys, time
pending = None
for raw in sys.stdin:
    msg = json.loads(raw)
    mid = msg.get("id")
    m = msg.get("method")
    if m == "initialize":
        res = {"protocolVersion": 1, "agentCapabilities": {"sessionCapabilities": {"close": {}}}}
    elif m == "session/new":
        res = {"sessionId": "s1"}
    elif m == "session/set_mode":
        res = {}
    elif m == "session/set_config_option":
        res = {"configOptions": [{"id": "model", "type": "select", "currentValue": "fixture-native-model"}, {"id": "mode", "type": "select", "currentValue": "default"}]}
    elif m == "session/prompt":
        pending = mid
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "id": "perm-1",
            "method": "session/request_permission",
            "params": {
                "sessionId": "s1",
                "toolCall": {"toolCallId": "tc-1", "title": "Test action", "kind": "other"},
                "options": [
                    {"optionId": "once", "name": "Allow once", "kind": "allow_once"},
                    {"optionId": "reject", "name": "Reject once", "kind": "reject_once"}
                ]
            }
        }) + "\n")
        sys.stdout.flush()
        continue
    elif m is None and mid == "perm-1" and pending is not None:
        time.sleep(30)
        res = {"stopReason": "end_turn"}
        mid = pending
        pending = None
    else:
        res = {}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}) + "\n")
    sys.stdout.flush()
"#,
    );
    let harness_sh = dir.join("harness.sh");
    pfile(
        &harness_sh,
        format!(
            "#!/bin/sh\nexec {} -u {}\n",
            python.display(),
            acp_py.display()
        )
        .as_bytes(),
    );
    fs::set_permissions(&harness_sh, fs::Permissions::from_mode(0o700)).unwrap();
    let harness_sha = sha256_file(&harness_sh);

    let lifecycle_sock = dir.join("lifecycle.sock");
    let approval_sock = dir.join("approval.sock");
    let owner_sock = dir.join("owner.sock");
    let attribution_sock = dir.join("attribution.sock");
    let journal_db = dir.join("journal.db");
    let approval_cred = dir.join("approval.cred");
    let owner_cred = dir.join("owner.cred");
    pfile(&approval_cred, b"a".repeat(32).as_slice());
    pfile(&owner_cred, b"o".repeat(32).as_slice());

    let make_cfg = |rev: u64, verbs: Vec<&str>| -> Value {
        json!({
            "version": 1,
            "owner_trust": true,
            "paths": {
                "lifecycle_socket": lifecycle_sock,
                "owner_socket": owner_sock,
                "approval_socket": approval_sock,
                "attribution_socket": attribution_sock,
                "journal": journal_db,
                "runtime_root": rt,
                "owner_credential_file": owner_cred,
                "approval_credential_file": approval_cred
            },
            "control": {
                "revision": rev,
                "local_host": "cortex",
                "approval": {
                    "approvers": [{"kind": "operator"}],
                    "notify": []
                },
                "profiles": [{
                    "id": "safe",
                    "revision": "1",
                    "project": "project",
                    "harness": "claude",
                    "environment": "headless",
                    "mode": "safe",
                    "enabled": true,
                    "owner_selected": false,
                    "typed_choices": false,
                    "claude_auto_without_bypass": false,
                    "claude_session_mcp": false
                }],
                "defaults": [{
                    "team_id": "team-1",
                    "profile_id": "safe",
                    "resolved": {
                        "harness": "claude",
                        "model": {"provider": "fixture", "name": "no-model"},
                        "environment": {
                            "id": "headless",
                            "executor": "local",
                            "host": "cortex",
                            "backend": "headless",
                            "project": "project",
                            "profile": "safe"
                        },
                        "profile": {
                            "mode": "safe",
                            "owner_selection_required": false,
                            "protections": {
                                "hard_denials": {"state": "unknown", "reason": "fixture"},
                                "approval_checkpoints": {"state": "unknown", "reason": "fixture"}
                            }
                        },
                        "qualification": {
                            "pin_id": "claude-acp-v1",
                            "adapter_version": "0.108.0",
                            "runtime_version": "2.1.327",
                            "protocol_version": 1,
                            "profile": "safe",
                            "native_mode": "default",
                            "review_mode": "approval_channel_only",
                            "protocol_schema": "fixture-schema",
                            "model": {"provider": "fixture", "name": "no-model"},
                            "effective_config_digest": "a".repeat(64)
                        },
                        "workspace": {
                            "repo_identity": "repo",
                            "base_revision": base_rev,
                            "destination_selector": "owned",
                            "context_refs": [],
                            "patch_ref": null
                        },
                        "required_capabilities": [],
                        "budget": {
                            "worker_slots": 1,
                            "reviewer_slots": 0,
                            "max_wall_ms": 600000,
                            "max_content_bytes": 65536,
                            "max_prompt_turns": 10
                        }
                    },
                    "lifecycle_verbs": verbs
                }],
                "grants": [{
                    "principal": "owner",
                    "verb": "dispatch",
                    "target": {"kind": "team", "team_id": "team-1"}
                }]
            },
            "programs": [{
                "pin_id": "claude-acp-v1",
                "adapter": {"path": harness_sh, "sha256": harness_sha},
                "native": {"path": harness_sh, "sha256": harness_sha},
                "arguments": [],
                "native_mode": "default",
                "model": {"provider": "fixture", "name": "no-model"},
                "native_model_id": "fixture-native-model"
            }],
            "workspaces": [{
                "repo_id": "repo",
                "repository": ws,
                "approved_root": wt,
                "base_revision": base_rev,
                "destination_selector": "owned"
            }],
            "launch_environment": {
                "search_path": [git_bin.parent().unwrap(), harness_sh.parent().unwrap(), python.parent().unwrap()]
            },
            "multiplexers": []
        })
    };

    let cfg_path = dir.join("config.json");
    pfile(
        &cfg_path,
        serde_json::to_vec(&make_cfg(
            1,
            vec!["send", "steer", "interrupt", "resume", "stop", "status"],
        ))
        .unwrap()
        .as_slice(),
    );

    // 1. Start at revision 1, dispatch headless execution, wait until awaiting_approval.
    let mut guard1 = start_serve(&cfg_path, &lifecycle_sock, &approval_sock);
    let disp = call_lifecycle(
        &lifecycle_sock,
        &json!({
            "request": {
                "version": 1,
                "request_id": "req-disp-1",
                "verb": "dispatch",
                "target": {"kind": "team", "team_id": "team-1"},
                "args": {"brief": "hello"}
            }
        }),
    );
    assert_eq!(disp["status"], "ok", "dispatch failed: {disp}");
    let exec_id = disp["result"]["dispatch"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let gen = disp["result"]["receipt"]["admission"]["generation"]
        .as_u64()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut poll_idx = 0_u64;
    let pending_approval = loop {
        poll_idx += 1;
        let st = call_lifecycle(
            &lifecycle_sock,
            &json!({
                "request": {
                    "version": 1,
                    "request_id": format!("req-st-wait-{poll_idx}"),
                    "verb": "status",
                    "target": {"kind": "execution", "session_id": exec_id, "generation": gen},
                    "args": {"max_events": 16, "max_text_bytes": 4096}
                }
            }),
        );
        let pending = &st["result"]["status"]["attention"]["pending_approval"];
        if pending.is_object() && pending["approval_ref"].is_string() {
            break pending["approval_ref"].as_str().unwrap().to_owned();
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for pending approval: {st}"
        );
        std::thread::sleep(Duration::from_millis(50));
    };

    // Stop executor #1, raise revision to 2 and remove `send` permission.
    if let Some(mut c) = guard1.0.take() {
        let _ = c.kill();
        let _ = c.wait();
    }
    pfile(
        &cfg_path,
        serde_json::to_vec(&make_cfg(2, vec!["stop", "status"]))
            .unwrap()
            .as_slice(),
    );

    // 2. Restart at revision 2: starts cleanly and adopts the new policy.
    let mut guard2 = start_serve(&cfg_path, &lifecycle_sock, &approval_sock);
    let lst = call_lifecycle(
        &lifecycle_sock,
        &json!({
            "request": {
                "version": 1,
                "request_id": "req-list-2",
                "verb": "list",
                "args": {"max_sessions": 16}
            }
        }),
    );
    assert_eq!(lst["status"], "ok", "list failed: {lst}");
    assert_eq!(
        lst["result"]["list"]["sessions"].as_array().unwrap().len(),
        1
    );

    let st2 = call_lifecycle(
        &lifecycle_sock,
        &json!({
            "request": {
                "version": 1,
                "request_id": "req-st-2",
                "verb": "status",
                "target": {"kind": "execution", "session_id": exec_id, "generation": gen},
                "args": {"max_events": 16, "max_text_bytes": 4096}
            }
        }),
    );
    assert_eq!(st2["status"], "ok", "status failed: {st2}");
    let st2_state = st2["result"]["status"]["state"].as_str().unwrap();
    assert!(
        matches!(st2_state, "running" | "awaiting_approval"),
        "live execution must stay live after readopt: {st2}"
    );

    // Original policy_revision (1) stays on executions.identity.
    let conn = rusqlite::Connection::open(&journal_db).unwrap();
    let ident_raw: String = conn
        .query_row(
            "SELECT identity FROM executions WHERE session_id=?1 AND generation=?2",
            rusqlite::params![exec_id, gen as i64],
            |r| r.get(0),
        )
        .unwrap();
    let ident_val: Value = serde_json::from_str(&ident_raw).unwrap();
    assert_eq!(ident_val["policy_revision"], 1);
    drop(conn);

    // Removed permission (`send`) is refused.
    let send_res = call_lifecycle(
        &lifecycle_sock,
        &json!({
            "request": {
                "version": 1,
                "request_id": "req-send-2",
                "verb": "send",
                "target": {"kind": "execution", "session_id": exec_id, "generation": gen},
                "args": {"text": "blocked"}
            }
        }),
    );
    assert_eq!(
        send_res["result"]["receipt"]["authorization"]["state"], "denied",
        "removed send must be denied: {send_res}"
    );
    assert_eq!(
        send_res["result"]["receipt"]["authorization"]["code"], "grant_denied",
        "removed send must be grant_denied: {send_res}"
    );

    // Pending approval from revision 1 is stale (`pending_mismatch`).
    let ap_res = call_lifecycle(
        &lifecycle_sock,
        &json!({
            "request": {
                "version": 1,
                "request_id": "req-ap-stale",
                "verb": "approve",
                "target": {"kind": "turn", "session_id": exec_id, "generation": gen, "turn_id": "turn-1"},
                "args": {
                    "approval_id": pending_approval,
                    "operation_digest": "stale",
                    "policy_revision": "1",
                    "option_id": "once",
                    "decision": "allow_once"
                }
            }
        }),
    );
    assert!(
        ap_res["status"] != "ok"
            || ap_res["result"]["receipt"]["authorization"]["state"] == "denied",
        "old-revision approval must be refused: {ap_res}"
    );

    // 3. Restart during adoption / another revision bump (revision 3).
    if let Some(mut c) = guard2.0.take() {
        let _ = c.kill();
        let _ = c.wait();
    }
    pfile(
        &cfg_path,
        serde_json::to_vec(&make_cfg(3, vec!["stop", "status"]))
            .unwrap()
            .as_slice(),
    );
    let mut guard3 = start_serve(&cfg_path, &lifecycle_sock, &approval_sock);

    // Owner can still stop the live execution.
    let stop_res = call_lifecycle(
        &lifecycle_sock,
        &json!({
            "request": {
                "version": 1,
                "request_id": "req-stop-3",
                "verb": "stop",
                "target": {"kind": "execution", "session_id": exec_id, "generation": gen},
                "args": {}
            }
        }),
    );
    assert_eq!(stop_res["status"], "ok", "stop failed: {stop_res}");

    // 4. Positive control: raise revision to 4 with no live execution -> starts cleanly.
    if let Some(mut c) = guard3.0.take() {
        let _ = c.kill();
        let _ = c.wait();
    }
    pfile(
        &cfg_path,
        serde_json::to_vec(&make_cfg(4, vec!["stop", "status"]))
            .unwrap()
            .as_slice(),
    );
    let _guard4 = start_serve(&cfg_path, &lifecycle_sock, &approval_sock);
}
