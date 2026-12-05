use std::io::{BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::protocol::Delivery;

const MAX_EXECUTOR_SESSIONS: usize = 64;
const MAX_STRING_BYTES: usize = 4096;
const MAX_REPLY_BYTES: usize = 262_144;

fn default_executor_poll_ms() -> u64 {
    5000
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutorConfig {
    pub lifecycle_socket: PathBuf,
    pub node: String,
    #[serde(default)]
    pub observe: bool,
    #[serde(default)]
    pub commands: Vec<String>,
    #[serde(default = "default_executor_poll_ms")]
    pub poll_ms: u64,
}

impl ExecutorConfig {
    pub fn validate(&self, local_node: Option<&str>) -> Result<(), String> {
        if !self.lifecycle_socket.is_absolute() {
            return Err(format!(
                "mission_control.executor.lifecycle_socket must be absolute: {}",
                self.lifecycle_socket.display()
            ));
        }
        if self.node.trim().is_empty() {
            return Err("mission_control.executor.node must be non-empty".to_owned());
        }
        if let Some(local) = local_node {
            if self.node != local {
                return Err(format!(
                    "mission_control.executor.node '{}' does not match local node '{}'",
                    self.node, local
                ));
            }
        }
        if self.poll_ms == 0 {
            return Err("mission_control.executor.poll_ms must be > 0".to_owned());
        }
        let mut seen = std::collections::BTreeSet::new();
        for verb in &self.commands {
            if !matches!(verb.as_str(), "dispatch" | "stop") {
                return Err(format!(
                    "mission_control.executor.commands contains unsupported verb '{verb}'"
                ));
            }
            if !seen.insert(verb.as_str()) {
                return Err(format!(
                    "mission_control.executor.commands contains duplicate verb '{verb}'"
                ));
            }
        }
        if !self.commands.is_empty() && !self.observe {
            return Err(
                "mission_control.executor.commands requires mission_control.executor.observe = true"
                    .to_owned(),
            );
        }
        Ok(())
    }
}

fn allow_tool_label(label: &str) -> &'static str {
    match label {
        "read" => "read",
        "edit" => "edit",
        "delete" => "delete",
        "move" => "move",
        "search" => "search",
        "execute" => "execute",
        "think" => "think",
        "fetch" => "fetch",
        "switch_mode" => "switch_mode",
        "other" => "other",
        _ => "permission",
    }
}

fn bound_str(value: &str) -> String {
    if value.len() <= MAX_STRING_BYTES {
        return value.to_owned();
    }
    let mut end = MAX_STRING_BYTES;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_owned()
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum ExecutorAvailability {
    Ok,
    Unreachable,
    Refused { code: String },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PendingApprovalSummary {
    pub tool_label: String,
    pub expires_at: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExecutorAttention {
    pub state: AttentionState,
    pub stop_reason: Option<String>,
    pub not_supported: Vec<AttentionSignal>,
    pub refused_permissions: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_approval: Option<PendingApprovalSummary>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExecutorSessionRow {
    pub session_id: String,
    pub generation: u64,
    pub team_id: String,
    pub harness: String,
    pub repo_identity: String,
    pub base_revision: String,
    pub state: SessionState,
    pub attention: ExecutorAttention,
    pub ready: bool,
    pub address: Option<String>,
    pub observed_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pre_launch_failure: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replacement: Option<serde_json::Value>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExecutorView {
    pub node: String,
    pub(super) delivery: Delivery,
    pub observed_at: i64,
    pub available: ExecutorAvailability,
    pub truncated: bool,
    pub sessions: Vec<ExecutorSessionRow>,
    pub templates: Vec<TemplateSummary>,
}

impl ExecutorView {
    pub(crate) fn initial(node: String, observed_at: i64) -> Self {
        Self {
            node,
            delivery: Delivery::Delayed,
            observed_at,
            available: ExecutorAvailability::Unreachable,
            truncated: false,
            sessions: Vec::new(),
            templates: Vec::new(),
        }
    }
}

// Strict mirror of executor-lifecycle/v1 wire types.

#[derive(Serialize)]
struct LifecycleListCall<'a> {
    request: ListRequest<'a>,
}

#[derive(Serialize)]
struct ListRequest<'a> {
    version: u16,
    request_id: &'a str,
    target: Option<()>,
    verb: &'static str,
    args: ListArgs,
    deadline: Option<i64>,
}

#[derive(Serialize)]
struct ListArgs {
    max_sessions: u16,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum WireReply<T> {
    Ok { result: T },
    Error { code: String },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code, reason = "strict mirror fields pinned by shared vectors")]
pub(crate) struct ControlReply {
    pub request_id: String,
    pub replayed: bool,
    pub historical: bool,
    pub receipt: serde_json::Value,
    pub dispatch: Option<serde_json::Value>,
    pub decision: Option<serde_json::Value>,
    #[serde(default)]
    pub pre_launch_failure: Option<PreLaunchFailure>,
    #[serde(default)]
    pub status: Option<StatusReport>,
    #[serde(default)]
    pub result: Option<serde_json::Value>,
    #[serde(default)]
    pub reconnect: Option<serde_json::Value>,
    #[serde(default)]
    pub turn_budget_refusal: Option<serde_json::Value>,
    #[serde(default)]
    pub list: Option<ListReport>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
#[allow(dead_code, reason = "strict mirror fields pinned by shared vectors")]
pub(crate) enum PreLaunchFailure {
    Failed {
        admission_id: i64,
        code: String,
        submission: String,
        #[serde(default)]
        detail: Option<String>,
    },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ListReport {
    pub observed_at: i64,
    pub truncated: bool,
    pub sessions: Vec<SessionSummary>,
    pub templates: Vec<TemplateSummary>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SessionSummary {
    pub team_id: String,
    pub harness: String,
    pub repo_identity: String,
    pub base_revision: String,
    pub status: StatusReport,
    #[serde(default)]
    pub pre_launch_failure: Option<PreLaunchFailure>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TemplateSummary {
    pub team_id: String,
    pub harness: String,
    pub model: Model,
    pub repo_identity: String,
    pub base_revision: String,
    pub profile_mode: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Model {
    pub provider: String,
    pub name: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code, reason = "strict mirror fields pinned by shared vectors")]
pub(crate) struct StatusReport {
    pub session_id: String,
    pub generation: u64,
    pub turn_id: Option<String>,
    pub state: SessionState,
    pub observed_at: i64,
    pub source: String,
    pub attention: Attention,
    pub ready: bool,
    pub address: Option<String>,
    #[serde(default)]
    pub replacement: Option<serde_json::Value>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SessionState {
    Starting,
    Working,
    NeedsHuman,
    Background,
    Unknown,
    Stopped,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code, reason = "strict mirror fields pinned by shared vectors")]
pub(crate) struct Attention {
    pub state: AttentionState,
    pub stop_reason: Option<String>,
    pub not_supported: Vec<AttentionSignal>,
    pub refused_permissions: u64,
    pub last_refused_permission: Option<serde_json::Value>,
    #[serde(default)]
    pub last_decision: Option<serde_json::Value>,
    #[serde(default)]
    pub pending_approval: Option<PendingApprovalSummary>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AttentionState {
    Working,
    AwaitingApproval,
    TurnEnded,
    ContextExhausted,
    Ended,
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AttentionSignal {
    AwaitingAnswer,
    ScheduledWake,
}

pub(crate) struct ExecutorPoller {
    node: String,
    socket: PathBuf,
    seq: u64,
    last_sessions: Vec<ExecutorSessionRow>,
    last_templates: Vec<TemplateSummary>,
    last_truncated: bool,
    last_observed_at: i64,
}

impl ExecutorPoller {
    pub(crate) fn new(node: String, socket: PathBuf) -> Self {
        Self {
            node,
            socket,
            seq: 0,
            last_sessions: Vec::new(),
            last_templates: Vec::new(),
            last_truncated: false,
            last_observed_at: 0,
        }
    }

    pub(crate) fn poll_once(&mut self, now_ms: i64) -> ExecutorView {
        self.seq = self.seq.saturating_add(1);
        let req_id = format!("mc-poll-{}", self.seq);
        match self.exchange_list(&req_id) {
            Ok(WireReply::Ok { result }) => {
                if let Some(list) = result.list {
                    let mut truncated = list.truncated;
                    let mut sessions =
                        Vec::with_capacity(list.sessions.len().min(MAX_EXECUTOR_SESSIONS));
                    for item in list.sessions {
                        if sessions.len() >= MAX_EXECUTOR_SESSIONS {
                            truncated = true;
                            break;
                        }
                        let pre_launch_failure = item.pre_launch_failure.map(|f| match f {
                            PreLaunchFailure::Failed { code, .. } => bound_str(&code),
                        });
                        sessions.push(ExecutorSessionRow {
                            session_id: bound_str(&item.status.session_id),
                            generation: item.status.generation,
                            team_id: bound_str(&item.team_id),
                            harness: bound_str(&item.harness),
                            repo_identity: bound_str(&item.repo_identity),
                            base_revision: bound_str(&item.base_revision),
                            state: item.status.state,
                            attention: ExecutorAttention {
                                state: item.status.attention.state,
                                stop_reason: item
                                    .status
                                    .attention
                                    .stop_reason
                                    .map(|s| bound_str(&s)),
                                not_supported: item.status.attention.not_supported,
                                refused_permissions: item.status.attention.refused_permissions,
                                pending_approval: (item.status.attention.state
                                    == AttentionState::AwaitingApproval)
                                    .then_some(item.status.attention.pending_approval)
                                    .flatten()
                                    .map(|p| PendingApprovalSummary {
                                        tool_label: allow_tool_label(&p.tool_label).to_owned(),
                                        expires_at: p.expires_at,
                                    }),
                            },
                            ready: item.status.ready,
                            address: item.status.address.map(|s| bound_str(&s)),
                            observed_at: item.status.observed_at.saturating_mul(1000),
                            pre_launch_failure,
                            replacement: item.status.replacement,
                        });
                    }
                    let templates = list
                        .templates
                        .into_iter()
                        .map(|t| TemplateSummary {
                            team_id: bound_str(&t.team_id),
                            harness: bound_str(&t.harness),
                            model: Model {
                                provider: bound_str(&t.model.provider),
                                name: bound_str(&t.model.name),
                            },
                            repo_identity: bound_str(&t.repo_identity),
                            base_revision: bound_str(&t.base_revision),
                            profile_mode: bound_str(&t.profile_mode),
                        })
                        .collect();
                    self.last_sessions = sessions;
                    self.last_templates = templates;
                    self.last_truncated = truncated;
                    self.last_observed_at = list.observed_at.saturating_mul(1000);
                    ExecutorView {
                        node: self.node.clone(),
                        delivery: Delivery::Delayed,
                        observed_at: self.last_observed_at,
                        available: ExecutorAvailability::Ok,
                        truncated: self.last_truncated,
                        sessions: self.last_sessions.clone(),
                        templates: self.last_templates.clone(),
                    }
                } else {
                    self.unavailable(ExecutorAvailability::Unreachable, now_ms)
                }
            }
            Ok(WireReply::Error { code }) => {
                self.last_sessions.clear();
                self.last_templates.clear();
                self.last_truncated = false;
                self.unavailable(
                    ExecutorAvailability::Refused {
                        code: bound_str(&code),
                    },
                    now_ms,
                )
            }
            Err(()) => self.unavailable(ExecutorAvailability::Unreachable, now_ms),
        }
    }

    fn unavailable(&self, available: ExecutorAvailability, now_ms: i64) -> ExecutorView {
        ExecutorView {
            node: self.node.clone(),
            delivery: Delivery::Delayed,
            observed_at: if self.last_observed_at > 0 {
                self.last_observed_at
            } else {
                now_ms
            },
            available,
            truncated: self.last_truncated,
            sessions: self.last_sessions.clone(),
            templates: self.last_templates.clone(),
        }
    }

    fn exchange_list(&self, request_id: &str) -> Result<WireReply<ControlReply>, ()> {
        let uid = crate::agent::current_uid();
        crate::client::caller_attribution::private_socket(&self.socket, uid).map_err(|_| ())?;
        let mut stream = UnixStream::connect(&self.socket).map_err(|_| ())?;
        let timeout = Duration::from_secs(2);
        stream.set_read_timeout(Some(timeout)).map_err(|_| ())?;
        stream.set_write_timeout(Some(timeout)).map_err(|_| ())?;
        let call = LifecycleListCall {
            request: ListRequest {
                version: 1,
                request_id,
                target: None,
                verb: "list",
                args: ListArgs {
                    max_sessions: MAX_EXECUTOR_SESSIONS as u16,
                },
                deadline: None,
            },
        };
        let mut payload = serde_json::to_vec(&call).map_err(|_| ())?;
        payload.push(b'\n');
        stream.write_all(&payload).map_err(|_| ())?;
        stream.flush().map_err(|_| ())?;

        let mut reader = BufReader::new(stream);
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let n = std::io::Read::read(&mut reader, &mut byte).map_err(|_| ())?;
            if n == 0 || byte[0] == b'\n' {
                break;
            }
            if line.len() >= MAX_REPLY_BYTES {
                return Err(());
            }
            line.push(byte[0]);
        }
        if line.is_empty() {
            return Err(());
        }
        serde_json::from_slice::<WireReply<ControlReply>>(&line).map_err(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufRead;
    use std::os::unix::net::UnixListener;

    #[test]
    fn lc4_executor_config_strict_validation() {
        let valid: ExecutorConfig = serde_json::from_str(
            r#"{
                "lifecycle_socket": "/run/user/1000/xmsg-executor/lifecycle.sock",
                "node": "cortex",
                "observe": true,
                "commands": ["dispatch", "stop"],
                "poll_ms": 5000
            }"#,
        )
        .unwrap();
        assert!(valid.validate(Some("cortex")).is_ok());

        for bad_verb in ["send", "approve"] {
            let mut cfg = valid.clone();
            cfg.commands = vec![bad_verb.to_owned()];
            let err = cfg.validate(Some("cortex")).unwrap_err();
            assert!(err.contains(bad_verb), "error must name {bad_verb}: {err}");
        }

        let mut no_observe = valid.clone();
        no_observe.observe = false;
        assert!(no_observe.validate(Some("cortex")).is_err());

        let mut rel_sock = valid.clone();
        rel_sock.lifecycle_socket = PathBuf::from("relative.sock");
        assert!(rel_sock.validate(Some("cortex")).is_err());

        let unknown: Result<ExecutorConfig, _> = serde_json::from_str(
            r#"{
                "lifecycle_socket": "/run/user/1000/xmsg-executor/lifecycle.sock",
                "node": "cortex",
                "observe": true,
                "extra_key": 1
            }"#,
        );
        assert!(unknown.is_err());
    }

    #[test]
    fn lc10_executor_lifecycle_vectors_and_socket_decode() {
        let raw = include_str!("../../tests/vectors/executor-lifecycle/v1/list_reply.json");
        let reply: ControlReply = serde_json::from_str(raw).unwrap();
        assert_eq!(reply.request_id, "vec-list-1");
        assert_eq!(reply.list.as_ref().unwrap().sessions.len(), 1);

        let extra =
            include_str!("../../tests/vectors/executor-lifecycle/v1/list_reply_extra_field.json");
        assert!(serde_json::from_str::<ControlReply>(extra).is_err());

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("lifecycle.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        crate::client::caller_attribution::private_socket(&sock_path, crate::agent::current_uid())
            .unwrap();
        let reply_line = format!(
            "{{\"status\":\"ok\",\"result\":{}}}\n",
            serde_json::to_string(&serde_json::from_str::<serde_json::Value>(raw).unwrap())
                .unwrap()
        );
        let server = std::thread::spawn(move || {
            // 1. Valid Ok reply
            let (mut s1, _) = listener.accept().unwrap();
            let mut req = String::new();
            BufReader::new(&mut s1).read_line(&mut req).unwrap();
            assert!(req.contains("\"verb\":\"list\""));
            s1.write_all(reply_line.as_bytes()).unwrap();
            // 2. Valid Ok reply (seed before Unreachable)
            let (mut s2, _) = listener.accept().unwrap();
            let mut req2 = String::new();
            BufReader::new(&mut s2).read_line(&mut req2).unwrap();
            s2.write_all(reply_line.as_bytes()).unwrap();
            // 3. Refused Error reply (must clear cached rows)
            let (mut s3, _) = listener.accept().unwrap();
            let mut req3 = String::new();
            BufReader::new(&mut s3).read_line(&mut req3).unwrap();
            s3.write_all(b"{\"status\":\"error\",\"code\":\"peer_uid\"}\n")
                .unwrap();
        });

        let mut poller = ExecutorPoller::new("cortex".into(), sock_path.clone());
        let v1 = poller.poll_once(1000);
        assert_eq!(v1.available, ExecutorAvailability::Ok);
        assert_eq!(v1.sessions.len(), 1);
        assert_eq!(v1.sessions[0].session_id, "session-1");

        // Unreachable after Ok preserves last sessions as stale.
        let v2 = poller.poll_once(1500);
        assert_eq!(v2.available, ExecutorAvailability::Ok);
        assert_eq!(v2.sessions.len(), 1);

        // Refused clears cached sessions and templates.
        let v3 = poller.poll_once(2000);
        assert_eq!(
            v3.available,
            ExecutorAvailability::Refused {
                code: "peer_uid".into()
            }
        );
        assert!(v3.sessions.is_empty(), "refusal must clear cached sessions");
        assert!(
            v3.templates.is_empty(),
            "refusal must clear cached templates"
        );
        server.join().unwrap();

        // Unreachable after Refused stays empty; Unreachable after Ok preserves stale.
        std::fs::remove_file(&sock_path).unwrap();
        let v4 = poller.poll_once(3000);
        assert_eq!(v4.available, ExecutorAvailability::Unreachable);
        assert!(v4.sessions.is_empty());
    }

    #[test]
    fn u2_pending_approval_wire_roundtrip_and_clears_when_not_awaiting() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(
            dir.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        let sock_path = dir.path().join("lifecycle.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        std::fs::set_permissions(
            &sock_path,
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        )
        .unwrap();

        let mut waiting: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/vectors/executor-lifecycle/v1/list_reply.json"
        ))
        .unwrap();
        waiting["list"]["sessions"][0]["status"]["state"] = serde_json::json!("needs_human");
        waiting["list"]["sessions"][0]["status"]["attention"]["state"] =
            serde_json::json!("awaiting_approval");
        waiting["list"]["sessions"][0]["status"]["attention"]["pending_approval"] =
            serde_json::json!({"tool_label": "execute", "expires_at": 1795000060});
        let waiting_line = format!(
            "{}\n",
            serde_json::to_string(&serde_json::json!({"status": "ok", "result": waiting})).unwrap()
        );

        let mut raw_leaked: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/vectors/executor-lifecycle/v1/list_reply.json"
        ))
        .unwrap();
        raw_leaked["list"]["sessions"][0]["status"]["state"] = serde_json::json!("needs_human");
        raw_leaked["list"]["sessions"][0]["status"]["attention"]["state"] =
            serde_json::json!("awaiting_approval");
        raw_leaked["list"]["sessions"][0]["status"]["attention"]["pending_approval"] = serde_json::json!({"tool_label": "Bash: curl -H 'Authorization: Bearer ghp_secret1234567890'", "expires_at": 1795000060});
        let leaked_line = format!(
            "{}\n",
            serde_json::to_string(&serde_json::json!({"status": "ok", "result": raw_leaked}))
                .unwrap()
        );

        let cleared: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/vectors/executor-lifecycle/v1/list_reply.json"
        ))
        .unwrap();
        let cleared_line = format!(
            "{}\n",
            serde_json::to_string(&serde_json::json!({"status": "ok", "result": cleared})).unwrap()
        );

        let server = std::thread::spawn(move || {
            for line in [waiting_line, leaked_line, cleared_line] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut req = String::new();
                BufReader::new(&mut stream).read_line(&mut req).unwrap();
                stream.write_all(line.as_bytes()).unwrap();
            }
        });

        let mut poller = ExecutorPoller::new("cortex".into(), sock_path);
        let v1 = poller.poll_once(1000);
        assert_eq!(v1.sessions.len(), 1);
        assert_eq!(
            v1.sessions[0].attention.pending_approval,
            Some(PendingApprovalSummary {
                tool_label: "execute".into(),
                expires_at: 1795000060,
            })
        );
        let v2 = poller.poll_once(1500);
        assert_eq!(
            v2.sessions[0].attention.pending_approval,
            Some(PendingApprovalSummary {
                tool_label: "permission".into(),
                expires_at: 1795000060,
            })
        );
        assert!(!serde_json::to_string(&v2)
            .unwrap()
            .contains("ghp_secret1234567890"));
        let v3 = poller.poll_once(2000);
        assert_eq!(v3.sessions[0].attention.pending_approval, None);
        server.join().unwrap();
    }
}
