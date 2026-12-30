use std::io::{Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::Value;

use super::model::{
    ActivityFrame, ActivityHarness, BackgroundPresence, BlockKind, OwnerProof, WakePresence,
    ACTIVITY_HOOK_DEADLINE_MS, ACTIVITY_HOOK_MAX_FRAME_BYTES, ACTIVITY_HOOK_MAX_JSON_DEPTH,
    ACTIVITY_HOOK_MAX_STDIN_BYTES,
};

pub fn check_json_depth(bytes: &[u8], max_depth: usize) -> bool {
    let mut depth: usize = 0;
    let mut in_string = false;
    let mut escape = false;
    for &b in bytes {
        if in_string {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > max_depth {
                    return false;
                }
            }
            b'}' | b']' => {
                if depth == 0 {
                    return false;
                }
                depth -= 1;
            }
            _ => {}
        }
    }
    !in_string && depth == 0
}

pub fn read_bounded_stdin_with_deadline(
    fd: i32,
    max_bytes: usize,
    deadline: Instant,
) -> Option<Vec<u8>> {
    let orig_flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if orig_flags < 0 {
        return None;
    }
    let set_nonblock = (orig_flags & libc::O_NONBLOCK) == 0;
    if set_nonblock && unsafe { libc::fcntl(fd, libc::F_SETFL, orig_flags | libc::O_NONBLOCK) } < 0
    {
        return None;
    }

    let result = (|| {
        let mut buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 8192];
        loop {
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let rem_ms = (deadline - now).as_millis().min(i32::MAX as u128) as i32;
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
            if rc <= 0 {
                return None;
            }
            loop {
                let n = unsafe {
                    libc::read(
                        fd,
                        chunk.as_mut_ptr().cast::<libc::c_void>(),
                        chunk.len().min(max_bytes - buf.len() + 1),
                    )
                };
                if n > 0 {
                    let n = n as usize;
                    if buf.len() + n > max_bytes {
                        return None;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                } else if n == 0 {
                    return Some(buf);
                } else {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::WouldBlock {
                        break;
                    }
                    return None;
                }
            }
        }
    })();

    if set_nonblock {
        let _ = unsafe { libc::fcntl(fd, libc::F_SETFL, orig_flags) };
    }
    result
}

fn non_empty_str<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

pub(crate) fn opaque_id(v: &Value, key: &str) -> Option<String> {
    non_empty_str(v, key)
        .filter(|s| s.len() <= 128 && s.bytes().all(|b| b.is_ascii_graphic()))
        .map(ToOwned::to_owned)
}

fn normalize_claude(v: &Value, correlated: bool) -> Option<ActivityFrame> {
    let raw_event = non_empty_str(v, "hook_event_name")?;
    let session = non_empty_str(v, "session_id")?.to_owned();
    if non_empty_str(v, "agent_id").is_some() && raw_event != "SubagentStop" {
        return None;
    }
    let event_id = opaque_id(v, "event_id").or_else(|| opaque_id(v, "uuid"));

    let mut block = None;
    let mut correlation = None;
    let mut background = BackgroundPresence::Absent;
    let mut wake = WakePresence::Absent;

    let event = match raw_event {
        "UserPromptSubmit" => "user_prompt_submit",
        "Stop" => {
            let known_stop_fields = v.as_object().is_some_and(|obj| {
                obj.keys().all(|k| {
                    matches!(
                        k.as_str(),
                        "session_id"
                            | "transcript_path"
                            | "cwd"
                            | "permission_mode"
                            | "hook_event_name"
                            | "stop_hook_active"
                            | "last_assistant_message"
                            | "background_tasks"
                            | "session_crons"
                            | "event_id"
                            | "uuid"
                            | "agent_id"
                            | "reason"
                    )
                })
            });
            // P2: `stop_hook_active: true` means a stop hook is driving continuation; fail closed.
            let stop_hook_active_ok = v
                .get("stop_hook_active")
                .is_none_or(|val| val == &Value::Bool(false));
            if known_stop_fields && stop_hook_active_ok {
                if let Some(tasks) = v.get("background_tasks").and_then(Value::as_array) {
                    let active = tasks.iter().any(|t| {
                        let st = t.get("status").and_then(Value::as_str).unwrap_or("running");
                        !matches!(st, "completed" | "failed")
                    });
                    background = if active {
                        BackgroundPresence::Active
                    } else {
                        BackgroundPresence::None
                    };
                }
                if let Some(crons) = v.get("session_crons").and_then(Value::as_array) {
                    wake = if crons.is_empty() {
                        WakePresence::None
                    } else {
                        WakePresence::Pending
                    };
                }
            }
            "stop"
        }
        "StopFailure" => "stop_failure",
        "SessionStart" => "session_start",
        "SessionEnd" => "session_end",
        "PermissionRequest" => {
            let tool_name = non_empty_str(v, "tool_name").unwrap_or("");
            block = Some(if matches!(tool_name, "AskUserQuestion" | "ExitPlanMode") {
                BlockKind::Input
            } else {
                BlockKind::Permission
            });
            correlation = opaque_id(v, "tool_use_id");
            "permission_request"
        }
        "PostToolUse" | "PostToolUseFailure" | "PermissionDenied" | "SubagentStop"
        | "PreToolUse" => {
            if !correlated && raw_event == "PostToolUse" {
                return None;
            }
            correlation = Some(opaque_id(v, "tool_use_id")?);
            match raw_event {
                "PreToolUse" => "pre_tool_use",
                "PostToolUse" => "post_tool_use",
                _ => "permission_resolution",
            }
        }
        "Notification" => {
            let ntype = non_empty_str(v, "notification_type").unwrap_or("");
            if !matches!(ntype, "elicitation_dialog" | "agent_needs_input") {
                return None;
            }
            block = Some(BlockKind::Input);
            "notification"
        }
        _ => return None,
    };

    Some(ActivityFrame {
        action: "activity".to_owned(),
        schema_version: 1,
        harness: ActivityHarness::Claude,
        event: event.to_owned(),
        session,
        owner: None,
        native_seq: None,
        event_id,
        correlation,
        prompt_id: opaque_id(v, "prompt_id"),
        block,
        background,
        wake,
        failed: None,
    })
}

fn normalize_codex(v: &Value) -> Option<ActivityFrame> {
    let raw_event = non_empty_str(v, "hook_event_name")?;
    let session = non_empty_str(v, "session_id")?.to_owned();
    let event_id = opaque_id(v, "event_id");
    let correlation = v.get("toolCall").and_then(|tc| opaque_id(tc, "id"));

    let mut block = None;
    let event = match raw_event {
        "UserPromptSubmit" => "user_prompt_submit",
        "PreModelRequest" => "pre_model_request",
        "Stop" => "stop",
        "PermissionRequest" => {
            block = Some(BlockKind::Permission);
            "permission_request"
        }
        "Interrupt" => "interrupt",
        "SessionStart" => "session_start",
        _ => return None,
    };

    Some(ActivityFrame {
        action: "activity".to_owned(),
        schema_version: 1,
        harness: ActivityHarness::Codex,
        event: event.to_owned(),
        session,
        owner: None,
        native_seq: None,
        event_id,
        prompt_id: None,
        correlation,
        block,
        background: BackgroundPresence::Absent,
        wake: WakePresence::Absent,
        failed: None,
    })
}

fn normalize_agy(v: &Value) -> Option<ActivityFrame> {
    let (raw_event, session) =
        if v.get("hookEventName").is_some() || v.get("conversationId").is_some() {
            (
                non_empty_str(v, "hookEventName")?,
                non_empty_str(v, "conversationId")?,
            )
        } else {
            (
                non_empty_str(v, "hook_event_name")?,
                non_empty_str(v, "trajectory_id").or_else(|| non_empty_str(v, "session_id"))?,
            )
        };
    if v.get("rootConversationId")
        .is_some_and(|root| root.as_str() != Some(session))
    {
        return None;
    }
    let event_id = opaque_id(v, "event_id");
    let correlation = v.get("toolCall").and_then(|tc| opaque_id(tc, "id"));

    let mut background = BackgroundPresence::Absent;
    let event = match raw_event {
        "PreInvocation" => "pre_invocation",
        "PostInvocation" => "post_invocation",
        "PreToolUse" => "pre_tool_use",
        "PostToolUse" => "post_tool_use",
        "Stop" => {
            if let Some(fully_idle) = v.get("fullyIdle").and_then(Value::as_bool) {
                background = if fully_idle {
                    BackgroundPresence::None
                } else {
                    BackgroundPresence::Active
                };
            }
            "stop"
        }
        _ => return None,
    };

    Some(ActivityFrame {
        action: "activity".to_owned(),
        schema_version: 1,
        harness: ActivityHarness::Agy,
        event: event.to_owned(),
        session: session.to_owned(),
        owner: None,
        native_seq: None,
        event_id,
        prompt_id: None,
        correlation,
        block: None,
        background,
        wake: WakePresence::Absent,
        failed: None,
    })
}

fn parse_hook_json(bytes: &[u8]) -> Option<Value> {
    if bytes.len() > ACTIVITY_HOOK_MAX_STDIN_BYTES {
        return None;
    }
    if !check_json_depth(bytes, ACTIVITY_HOOK_MAX_JSON_DEPTH) {
        return None;
    }
    serde_json::from_slice(bytes).ok()
}

fn normalize_hook_value(
    harness: ActivityHarness,
    val: &Value,
    correlated: bool,
    owner: Option<OwnerProof>,
) -> Option<ActivityFrame> {
    let mut frame = match harness {
        ActivityHarness::Claude => normalize_claude(val, correlated)?,
        ActivityHarness::Codex => normalize_codex(val)?,
        ActivityHarness::Agy => normalize_agy(val)?,
        _ => return None,
    };
    frame.owner = owner;
    Some(frame)
}

pub fn normalize_hook_payload(
    harness: ActivityHarness,
    bytes: &[u8],
    correlated: bool,
    owner: Option<OwnerProof>,
) -> Option<ActivityFrame> {
    let val = parse_hook_json(bytes)?;
    normalize_hook_value(harness, &val, correlated, owner)
}

fn subagent_touch_frame(harness: ActivityHarness, v: &Value) -> Option<Value> {
    let agent_id = match harness {
        ActivityHarness::Claude => {
            let raw_event = non_empty_str(v, "hook_event_name")?;
            if !matches!(
                raw_event,
                "PreToolUse"
                    | "PostToolUse"
                    | "PostToolUseFailure"
                    | "PermissionRequest"
                    | "PermissionDenied"
            ) {
                return None;
            }
            let agent_id = opaque_id(v, "agent_id")?;
            if non_empty_str(v, "session_id") == Some(agent_id.as_str()) {
                return None;
            }
            agent_id
        }
        ActivityHarness::Agy => {
            let (raw_event, session_key) =
                if v.get("hookEventName").is_some() || v.get("conversationId").is_some() {
                    (non_empty_str(v, "hookEventName")?, "conversationId")
                } else {
                    let key = if v.get("trajectory_id").is_some() {
                        "trajectory_id"
                    } else {
                        "session_id"
                    };
                    (non_empty_str(v, "hook_event_name")?, key)
                };
            if !matches!(
                raw_event,
                "PreToolUse" | "PostToolUse" | "PreInvocation" | "PostInvocation"
            ) {
                return None;
            }
            let session = opaque_id(v, session_key)?;
            let is_subagent = match v.get("rootConversationId").and_then(Value::as_str) {
                Some(root) => root.trim() != session,
                None => crate::agy::find_agy_subagent_descriptor(&session).is_some(),
            };
            if !is_subagent {
                return None;
            }
            session
        }
        _ => return None,
    };

    Some(serde_json::json!({
        "action": "subagent",
        "schema_version": crate::surface::MCP_SCHEMA_VERSION,
        "event": "touch",
        "agent_id": agent_id,
    }))
}

pub fn detect_process_owner(harness: ActivityHarness) -> Option<OwnerProof> {
    if harness == ActivityHarness::Claude {
        return None;
    }
    let proc_root = Path::new(crate::process::LIVE_PROC_ROOT);
    let (pid, started_at) = crate::process::Ancestry::new(proc_root, std::process::id()).nth(1)?;
    let started_at = started_at.parse::<u64>().ok()?;
    Some(OwnerProof { pid, started_at })
}

fn send_json_frame_with_deadline<T: serde::Serialize>(
    sock_path: &Path,
    frame: &T,
    deadline: Instant,
) -> bool {
    let mut encoded = match serde_json::to_vec(frame) {
        Ok(b) => b,
        Err(_) => return false,
    };
    if encoded.len() + 1 > ACTIVITY_HOOK_MAX_FRAME_BYTES {
        return false;
    }
    encoded.push(b'\n');

    if Instant::now() >= deadline {
        return false;
    }

    let mut stream = match crate::agent::connection::connect_within(sock_path, deadline) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let now2 = Instant::now();
    if now2 >= deadline {
        return false;
    }
    let rem2 = deadline - now2;
    let _ = stream.set_write_timeout(Some(rem2));
    if stream.write_all(&encoded).is_err() {
        return false;
    }
    let _ = stream.flush();
    // Wait for the server's step-0 pin ack with a short bound (<= ACTIVITY_HOOK_ACK_CAP_MS)
    // so the hook stays alive until SO_PEERPIDFD/stat step 0 completes without stalling.
    let now3 = Instant::now();
    if now3 >= deadline {
        return false;
    }
    let ack_timeout = (deadline - now3).min(Duration::from_millis(500));
    let _ = stream.set_read_timeout(Some(ack_timeout));
    let mut ack_buf = [0u8; 64];
    matches!(stream.read(&mut ack_buf), Ok(n) if n > 0)
}

pub fn send_frame_with_deadline(
    sock_path: &Path,
    frame: &ActivityFrame,
    deadline: Instant,
) -> bool {
    send_json_frame_with_deadline(sock_path, frame, deadline)
}

pub fn run_activity_hook(
    harness_name: &str,
    agent_sock: Option<&Path>,
    correlated: bool,
) -> (i32, &'static str) {
    let start = Instant::now();
    let deadline = start + Duration::from_millis(ACTIVITY_HOOK_DEADLINE_MS);
    let harness = ActivityHarness::parse(harness_name);
    let stdout_str = if harness == Some(ActivityHarness::Agy) {
        "{}"
    } else {
        ""
    };

    let Some(harness) = harness else {
        return (0, stdout_str);
    };
    let Some(sock) = agent_sock else {
        return (0, stdout_str);
    };
    let Some(stdin_bytes) = read_bounded_stdin_with_deadline(
        libc::STDIN_FILENO,
        ACTIVITY_HOOK_MAX_STDIN_BYTES,
        deadline,
    ) else {
        return (0, stdout_str);
    };

    let Some(val) = parse_hook_json(&stdin_bytes) else {
        return (0, stdout_str);
    };
    if let Some(touch) = subagent_touch_frame(harness, &val) {
        let _ = send_json_frame_with_deadline(sock, &touch, deadline);
        return (0, stdout_str);
    }

    let owner = detect_process_owner(harness);
    if let Some(frame) = normalize_hook_value(harness, &val, correlated, owner) {
        let _ = send_frame_with_deadline(sock, &frame, deadline);
    }
    (0, stdout_str)
}
