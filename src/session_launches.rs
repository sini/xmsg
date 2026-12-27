//! Destination Session Manager `xmsg.sessions.v1.Launches` implementation.
//!
//! Enforces:
//! - declared-template-only launches (no arbitrary shell or arguments);
//! - immutable intent binding on `(actor, operation_id)` including `brief` and `lead_address` presence;
//! - reserve-before-effect in SQLite so an ambiguous outcome reconciles via `Lookup` without
//!   launching twice;
//! - `brief` is bounded data only (never parsed as launch args) and `lead_address` is a return
//!   address with no authority.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::mission_control::executor_wire::{exchange_line, ExchangeError};
use crate::session_reads::wire::{
    launch_result::Result as LaunchOutput, ExecutionRef, LaunchFailure, LaunchReceipt,
    LaunchRequest, LaunchResult, LaunchState, OperationKey, SessionRef,
};

const MAX_TOKEN_LEN: usize = 128;
const MAX_BRIEF_LEN: usize = 256 * 1024;
const MAX_LEAD_ADDR_LEN: usize = 512;
const MAX_REPLY_BYTES: usize = 1024 * 1024;
pub(crate) const TEAMS_EXECUTOR_TIMEOUT: Duration = Duration::from_secs(4);

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS session_launches (
    actor TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    node TEXT NOT NULL,
    template_id TEXT NOT NULL,
    brief_present INTEGER NOT NULL,
    brief TEXT,
    lead_address TEXT,
    intent_hash TEXT NOT NULL,
    state INTEGER NOT NULL,
    session_id TEXT,
    generation INTEGER,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (actor, operation_id)
);";

#[derive(Clone, Debug)]
pub struct LaunchExecutorConfig {
    pub lifecycle_socket: PathBuf,
}

struct RegistrySlot {
    weak_db: Weak<Mutex<Connection>>,
    config: LaunchExecutorConfig,
}

static LAUNCH_EXECUTOR_REGISTRY: OnceLock<Mutex<HashMap<usize, RegistrySlot>>> = OnceLock::new();

fn registry() -> &'static Mutex<HashMap<usize, RegistrySlot>> {
    LAUNCH_EXECUTOR_REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn init_for_db(db: &Arc<Mutex<Connection>>, config: LaunchExecutorConfig) {
    let key = Arc::as_ptr(db) as usize;
    let weak_db = Arc::downgrade(db);
    let mut map = registry().lock().unwrap_or_else(|e| e.into_inner());
    map.retain(|_, slot| slot.weak_db.strong_count() > 0);
    map.insert(key, RegistrySlot { weak_db, config });
}

pub fn for_db(db: &Arc<Mutex<Connection>>) -> Option<LaunchExecutorConfig> {
    let key = Arc::as_ptr(db) as usize;
    let weak_db = Arc::downgrade(db);
    let map = registry().lock().unwrap_or_else(|e| e.into_inner());
    map.get(&key)
        .filter(|slot| Weak::ptr_eq(&slot.weak_db, &weak_db))
        .map(|slot| slot.config.clone())
}

fn valid_token(value: &str, max_len: usize) -> bool {
    !value.is_empty() && value.len() <= max_len && !value.chars().any(char::is_control)
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn intent_digest(req: &LaunchRequest) -> String {
    let encoded = serde_json::to_vec(&(
        "xmsg-sessions-launch-v1",
        &req.node,
        &req.template_id,
        req.brief.is_some(),
        req.brief.as_deref(),
        req.lead_address.as_deref(),
    ))
    .expect("tuple serializes");
    hex::encode(Sha256::digest(encoded))
}

fn failure_result(failure: LaunchFailure) -> LaunchResult {
    LaunchResult {
        result: Some(LaunchOutput::Failure(failure.into())),
    }
}

fn receipt_result(
    operation_id: &str,
    node: &str,
    template_id: &str,
    state: LaunchState,
    execution: Option<ExecutionRef>,
) -> LaunchResult {
    LaunchResult {
        result: Some(LaunchOutput::Receipt(LaunchReceipt {
            key: Some(OperationKey {
                operation_id: operation_id.to_string(),
            }),
            node: node.to_string(),
            template_id: template_id.to_string(),
            state: state.into(),
            execution,
        })),
    }
}

#[derive(Debug)]
struct StoredLaunch {
    node: String,
    template_id: String,
    intent_hash: String,
    state: i32,
    session_id: Option<String>,
    generation: Option<i64>,
}

fn load_launch(
    conn: &Connection,
    actor: &str,
    operation_id: &str,
) -> rusqlite::Result<Option<StoredLaunch>> {
    conn.query_row(
        "SELECT node, template_id, intent_hash, state, session_id, generation
         FROM session_launches
         WHERE actor = ?1 AND operation_id = ?2",
        params![actor, operation_id],
        |row| {
            Ok(StoredLaunch {
                node: row.get(0)?,
                template_id: row.get(1)?,
                intent_hash: row.get(2)?,
                state: row.get(3)?,
                session_id: row.get(4)?,
                generation: row.get(5)?,
            })
        },
    )
    .optional()
}

pub(crate) fn has_receipt(db: &Connection, actor: &str, operation: &str) -> rusqlite::Result<bool> {
    Ok(load_launch(db, actor, operation)?.is_some())
}

fn stored_to_result(operation_id: &str, stored: StoredLaunch) -> LaunchResult {
    let state = LaunchState::try_from(stored.state).unwrap_or(LaunchState::Unknown);
    let execution = if state == LaunchState::Admitted {
        match (
            stored.session_id,
            stored
                .generation
                .and_then(|g| u64::try_from(g).ok())
                .filter(|g| *g > 0),
        ) {
            (Some(session_id), Some(generation)) if !session_id.is_empty() => Some(ExecutionRef {
                session: Some(SessionRef {
                    node: stored.node.clone(),
                    session_id,
                }),
                generation,
                turn_id: None,
            }),
            _ => None,
        }
    } else {
        None
    };
    receipt_result(
        operation_id,
        &stored.node,
        &stored.template_id,
        state,
        execution,
    )
}

pub(crate) fn executor_exchange(socket: &Path, command: Value) -> Result<Value, ExchangeError> {
    executor_exchange_checked(socket, command, Duration::from_secs(30), || true)
}

pub(crate) fn executor_exchange_checked(
    socket: &Path,
    command: Value,
    timeout: Duration,
    before_write: impl FnOnce() -> bool,
) -> Result<Value, ExchangeError> {
    let mut bytes = serde_json::to_vec(&command).map_err(|_| ExchangeError::MalformedRequest)?;
    bytes.push(b'\n');
    let raw = exchange_line(
        socket,
        &bytes,
        MAX_REPLY_BYTES,
        timeout,
        before_write,
        || {},
    )?;
    serde_json::from_slice::<Value>(&raw).map_err(|_| ExchangeError::Ambiguous)
}

/// Non-effectful `xmsg.sessions.v1.Launches.Lookup` scoped by `(actor, operation_id)`.
pub fn lookup_launch(db: &Arc<Mutex<Connection>>, actor: &str, key: &OperationKey) -> LaunchResult {
    if !valid_token(&key.operation_id, MAX_TOKEN_LEN) || actor.is_empty() {
        return failure_result(LaunchFailure::Invalid);
    }
    let Ok(conn) = db.lock() else {
        return failure_result(LaunchFailure::Invalid);
    };
    match load_launch(&conn, actor, &key.operation_id) {
        Ok(Some(stored)) => stored_to_result(&key.operation_id, stored),
        Ok(None) => failure_result(LaunchFailure::NotFound),
        Err(_) => failure_result(LaunchFailure::Invalid),
    }
}

/// Idempotent `xmsg.sessions.v1.Launches.Create` scoped by `(actor, operation_id)`.
pub fn create_launch(
    db: &Arc<Mutex<Connection>>,
    local_node: &str,
    actor: &str,
    executor_socket: Option<&Path>,
    target_allowed: bool,
    req: &LaunchRequest,
) -> LaunchResult {
    create_with_binding(
        db,
        local_node,
        actor,
        executor_socket,
        target_allowed,
        req,
        None,
    )
}

pub(super) struct TeamsBinding<'a> {
    pub peer: &'a str,
    pub brief: &'a str,
    pub recheck: &'a dyn Fn() -> bool,
}

fn launch_reply(reply: &Value, brief: Option<&str>) -> (LaunchState, Option<String>, Option<u64>) {
    let result = &reply["result"];
    let receipt = &result["receipt"];
    if receipt["authorization"]["state"] == "denied" {
        return (LaunchState::Refused, None, None);
    }
    if brief.is_some_and(|brief| result["initial_message_id"].as_str() != Some(brief)) {
        return (LaunchState::Unknown, None, None);
    }
    match (
        result["dispatch"]["session_id"]
            .as_str()
            .filter(|sid| !sid.is_empty()),
        receipt["admission"]["generation"]
            .as_u64()
            .filter(|generation| *generation > 0 && i64::try_from(*generation).is_ok()),
    ) {
        (Some(session), Some(generation)) => (
            LaunchState::Admitted,
            Some(session.to_owned()),
            Some(generation),
        ),
        _ => (LaunchState::Unknown, None, None),
    }
}

#[cfg(feature = "mail-grpc")]
pub(super) fn recover_teams_launch(
    db: &Arc<Mutex<Connection>>,
    actor: &str,
    key: &OperationKey,
    binding: TeamsBinding<'_>,
) -> LaunchResult {
    let known = lookup_launch(db, actor, key);
    let Some(LaunchOutput::Receipt(previous)) = &known.result else {
        return known;
    };
    if !matches!(
        previous.state(),
        LaunchState::Pending | LaunchState::Unknown
    ) {
        return known;
    }
    let Some(socket) = crate::executor_forward::session_control_socket(db) else {
        return known;
    };
    let dispatch = crate::team_brief::remote_request(binding.peer, &key.operation_id);
    let request = json!({
        "request":{
            "version":1,
            "request_id":format!("lookup:{dispatch}"),
            "verb":"lookup",
            "target":null,
            "args":{"request_id":dispatch},
        },
        "remote":{
            "principal":actor,
            "peer":binding.peer,
            "requested_at":chrono::Utc::now().timestamp_millis(),
        },
    });
    let Ok(reply) =
        executor_exchange_checked(&socket, request, TEAMS_EXECUTOR_TIMEOUT, binding.recheck)
    else {
        return known;
    };
    if reply["status"] != "ok" || !(binding.recheck)() {
        return known;
    }
    let (state, session, generation) = launch_reply(&reply, Some(binding.brief));
    if !matches!(state, LaunchState::Admitted | LaunchState::Refused) {
        return known;
    }
    {
        let Ok(db) = db.lock() else {
            return known;
        };
        if db
            .execute(
                "UPDATE session_launches SET state=?1, session_id=?2, generation=?3
             WHERE actor=?4 AND operation_id=?5 AND state IN (?6,?7)",
                params![
                    i32::from(state),
                    session,
                    generation.map(|value| value as i64),
                    actor,
                    key.operation_id,
                    i32::from(LaunchState::Pending),
                    i32::from(LaunchState::Unknown)
                ],
            )
            .is_err()
        {
            return known;
        }
    }
    lookup_launch(db, actor, key)
}

pub(super) fn create_with_binding(
    db: &Arc<Mutex<Connection>>,
    local_node: &str,
    actor: &str,
    executor_socket: Option<&Path>,
    target_allowed: bool,
    req: &LaunchRequest,
    teams: Option<TeamsBinding<'_>>,
) -> LaunchResult {
    let Some(key) = req.key.as_ref() else {
        return failure_result(LaunchFailure::Invalid);
    };
    if !valid_token(&key.operation_id, MAX_TOKEN_LEN)
        || !valid_token(&req.template_id, MAX_TOKEN_LEN)
        || req.node.is_empty()
        || actor.is_empty()
        || req.brief.as_ref().is_some_and(|b| b.len() > MAX_BRIEF_LEN)
        || req
            .lead_address
            .as_ref()
            .is_some_and(|a| !valid_token(a, MAX_LEAD_ADDR_LEN))
    {
        return failure_result(LaunchFailure::Invalid);
    }
    if req.node != local_node {
        return failure_result(LaunchFailure::Invalid);
    }

    let digest = intent_digest(req);
    {
        let Ok(conn) = db.lock() else {
            return failure_result(LaunchFailure::Invalid);
        };
        match load_launch(&conn, actor, &key.operation_id) {
            Ok(Some(existing)) => {
                if existing.intent_hash != digest {
                    return failure_result(LaunchFailure::Conflict);
                }
                return stored_to_result(&key.operation_id, existing);
            }
            Ok(None) => {}
            Err(_) => return failure_result(LaunchFailure::Invalid),
        }
    }

    if !target_allowed {
        return failure_result(LaunchFailure::Denied);
    }
    let Some(socket) = executor_socket else {
        return failure_result(LaunchFailure::Unsupported);
    };

    // Reserve before effect.
    {
        let Ok(conn) = db.lock() else {
            return failure_result(LaunchFailure::Invalid);
        };
        if let Err(err) = conn.execute(
            "INSERT INTO session_launches (
                actor, operation_id, node, template_id, brief_present, brief, lead_address,
                intent_hash, state, session_id, generation, created_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, NULL, ?10)",
            params![
                actor,
                key.operation_id,
                local_node,
                req.template_id,
                i32::from(req.brief.is_some()),
                req.brief.as_deref(),
                req.lead_address.as_deref(),
                digest,
                i32::from(LaunchState::Pending),
                now_unix_secs(),
            ],
        ) {
            if let Ok(Some(existing)) = load_launch(&conn, actor, &key.operation_id) {
                if existing.intent_hash != digest {
                    return failure_result(LaunchFailure::Conflict);
                }
                return stored_to_result(&key.operation_id, existing);
            }
            let _ = err;
            return failure_result(LaunchFailure::Invalid);
        }
    }

    let executor_req_id = teams.as_ref().map_or_else(
        || {
            format!(
                "launch:{}",
                hex::encode(Sha256::digest(
                    format!("{actor}:{}", key.operation_id).as_bytes()
                ))
            )
        },
        |teams| crate::team_brief::remote_request(teams.peer, &key.operation_id),
    );
    let mut command = json!({
        "request": {
            "version": 1,
            "request_id": executor_req_id,
            "verb": "dispatch",
            "target": {"kind": "team", "team_id": req.template_id},
            "args": {"brief": req.brief.as_deref().unwrap_or("Execute assigned work.")}
        }
    });
    if let Some(lead_address) = req.lead_address.as_deref() {
        command["lead_address"] = json!(lead_address);
    }
    if let Some(teams) = &teams {
        command["remote"] = json!({
            "peer": teams.peer,
            "principal": actor,
            "requested_at": chrono::Utc::now().timestamp_millis(),
        });
        command["request"]["args"]["requested"] = json!({
            "initial_message": teams.brief,
            "replyable_brief_required": true,
        });
    }

    let timeout = teams
        .as_ref()
        .map_or(Duration::from_secs(30), |_| TEAMS_EXECUTOR_TIMEOUT);
    let (next_state, session_id, generation) =
        match executor_exchange_checked(socket, command, timeout, || {
            teams.as_ref().is_none_or(|teams| (teams.recheck)())
        }) {
            Ok(reply) if reply["status"] == "ok" => {
                launch_reply(&reply, teams.as_ref().map(|teams| teams.brief))
            }
            Ok(reply) if reply["status"] == "error" => (LaunchState::Refused, None, None),
            Err(ExchangeError::Withdrawn) => (LaunchState::Refused, None, None),
            Ok(_) | Err(_) => (LaunchState::Unknown, None, None),
        };

    if let Ok(conn) = db.lock() {
        let _ = conn.execute(
            "UPDATE session_launches
             SET state = ?1, session_id = ?2, generation = ?3
             WHERE actor = ?4 AND operation_id = ?5 AND state IN (?6,?7)",
            params![
                i32::from(next_state),
                session_id.as_deref(),
                generation.map(|g| g as i64),
                actor,
                key.operation_id,
                i32::from(LaunchState::Pending),
                i32::from(LaunchState::Unknown),
            ],
        );
    }

    let execution = match (next_state, session_id, generation) {
        (LaunchState::Admitted, Some(session_id), Some(generation)) => Some(ExecutionRef {
            session: Some(SessionRef {
                node: local_node.to_string(),
                session_id,
            }),
            generation,
            turn_id: None,
        }),
        _ => None,
    };

    receipt_result(
        &key.operation_id,
        local_node,
        &req.template_id,
        next_state,
        execution,
    )
}

pub(crate) fn execution_observation(
    db: &Arc<Mutex<Connection>>,
    session_id: &str,
) -> Result<Option<crate::session_reads::Observation>, rusqlite::Error> {
    use crate::session_reads::wire::ExecutionState;

    let stored_gen: Option<i64> = {
        let Ok(conn) = db.lock() else {
            return Ok(None);
        };
        conn.query_row(
            "SELECT generation
             FROM session_launches
             WHERE session_id = ?1 AND state = ?2 AND generation IS NOT NULL
             ORDER BY rowid DESC
             LIMIT 1",
            params![session_id, i32::from(LaunchState::Admitted)],
            |row| row.get(0),
        )
        .optional()?
    };
    let Some(gen_i64) = stored_gen else {
        return Ok(None);
    };
    let Some(generation) = u64::try_from(gen_i64).ok().filter(|g| *g > 0) else {
        return Ok(None);
    };

    let mut observed_gen = generation;
    let mut context = None;
    let mut state = ExecutionState::Unknown;
    if let Some(cfg) = for_db(db) {
        static STATUS_REQUEST_SEQ: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(1);
        let seq = STATUS_REQUEST_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let command = json!({
            "request": {
                "version": 1,
                "request_id": format!("status:{session_id}:{generation}:{seq}"),
                "verb": "status",
                "target": {
                    "kind": "execution",
                    "session_id": session_id,
                    "generation": generation,
                },
                "args": {"max_events": 64, "max_text_bytes": 65536}
            }
        });
        if let Ok(reply) = executor_exchange(&cfg.lifecycle_socket, command) {
            if reply["status"] == "ok" {
                if let Some(g) = reply["result"]["receipt"]["admission"]["generation"]
                    .as_u64()
                    .filter(|g| *g > 0)
                {
                    observed_gen = g;
                }
                let status = &reply["result"]["status"];
                if status["session_id"].as_str() == Some(session_id)
                    && status["generation"].as_u64() == Some(observed_gen)
                {
                    context = serde_json::from_value(status["context"].clone()).ok();
                }
                state = match status["state"].as_str() {
                    Some(
                        "running" | "starting" | "working" | "background" | "awaiting_approval"
                        | "reserved" | "admitted",
                    ) => ExecutionState::Running,
                    Some(
                        "exited" | "ended" | "closed" | "completed" | "stopped" | "failed"
                        | "cancelled" | "replaced",
                    ) => ExecutionState::Exited,
                    _ => ExecutionState::Unknown,
                };
            }
        }
    }

    Ok(Some(crate::session_reads::Observation {
        generation: observed_gen,
        state,
        context,
        occupancy: None,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn test_db() -> Arc<Mutex<Connection>> {
        let conn = Connection::open_in_memory().unwrap();
        crate::storage::init_db(&conn).unwrap();
        Arc::new(Mutex::new(conn))
    }

    #[test]
    fn create_and_lookup_enforce_idempotency_conflict_and_authority() {
        let tmp = tempfile::tempdir().unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let sock = tmp.path().canonicalize().unwrap().join("exec.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let dispatches = Arc::new(AtomicUsize::new(0));
        let dispatches_srv = dispatches.clone();
        std::thread::spawn(move || {
            use std::io::{BufRead, BufReader, Write};
            for stream in listener.incoming().flatten() {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 {
                    continue;
                }
                let frame: Value = serde_json::from_str(&line).unwrap();
                let team = frame["request"]["target"]["team_id"].as_str().unwrap();
                let req_id = frame["request"]["request_id"].as_str().unwrap();
                let reply = if team != "codex-worker" {
                    json!({"status": "error", "code": "unknown_template"})
                } else {
                    dispatches_srv.fetch_add(1, Ordering::SeqCst);
                    json!({
                        "status": "ok",
                        "result": {
                            "request_id": req_id,
                            "dispatch": {"session_id": "worker-1"},
                            "receipt": {
                                "request_id": req_id,
                                "authorization": {"state": "allowed"},
                                "admission": {"generation": 3}
                            }
                        }
                    })
                };
                let mut out = stream;
                writeln!(out, "{reply}").unwrap();
            }
        });

        let db = test_db();
        let req = LaunchRequest {
            key: Some(OperationKey {
                operation_id: "op-1".into(),
            }),
            node: "node-b".into(),
            template_id: "codex-worker".into(),
            brief: Some("hello".into()),
            lead_address: Some("lead@node-a".into()),
        };

        // Denied when target_allowed is false (zero dispatches).
        assert_eq!(
            create_launch(&db, "node-b", "node-a", Some(&sock), false, &req).result,
            Some(LaunchOutput::Failure(LaunchFailure::Denied.into()))
        );
        assert_eq!(dispatches.load(Ordering::SeqCst), 0);

        // Undeclared template refused by executor -> LaunchState::Refused.
        let bad_tpl = LaunchRequest {
            key: Some(OperationKey {
                operation_id: "op-bad-tpl".into(),
            }),
            template_id: "sh -c id".into(),
            ..req.clone()
        };
        let Some(LaunchOutput::Receipt(bad_receipt)) =
            create_launch(&db, "node-b", "node-a", Some(&sock), true, &bad_tpl).result
        else {
            panic!("expected refused receipt");
        };
        assert_eq!(bad_receipt.state, i32::from(LaunchState::Refused));
        assert_eq!(dispatches.load(Ordering::SeqCst), 0);

        // Admitted launch returns ExecutionRef with node == receipt.node, nonzero gen, no turn.
        let first = create_launch(&db, "node-b", "node-a", Some(&sock), true, &req);
        let Some(LaunchOutput::Receipt(receipt)) = first.result.clone() else {
            panic!("expected receipt, got {:?}", first.result);
        };
        assert_eq!(receipt.state, i32::from(LaunchState::Admitted));
        assert_eq!(receipt.node, "node-b");
        let exec = receipt.execution.as_ref().unwrap();
        assert_eq!(exec.session.as_ref().unwrap().node, "node-b");
        assert_eq!(exec.session.as_ref().unwrap().session_id, "worker-1");
        assert_eq!(exec.generation, 3);
        assert_eq!(exec.turn_id, None);
        assert_eq!(dispatches.load(Ordering::SeqCst), 1);

        // Replay with same key & intent returns same receipt without launching twice.
        let replay = create_launch(&db, "node-b", "node-a", Some(&sock), true, &req);
        assert_eq!(replay.result, first.result);
        assert_eq!(dispatches.load(Ordering::SeqCst), 1);

        // Same key with changed brief -> Conflict.
        let changed = LaunchRequest {
            brief: Some("different".into()),
            ..req.clone()
        };
        assert_eq!(
            create_launch(&db, "node-b", "node-a", Some(&sock), true, &changed).result,
            Some(LaunchOutput::Failure(LaunchFailure::Conflict.into()))
        );

        // Lookup by same actor succeeds; different actor sees NotFound.
        assert_eq!(
            lookup_launch(
                &db,
                "node-a",
                &OperationKey {
                    operation_id: "op-1".into()
                }
            )
            .result,
            first.result
        );
        assert_eq!(
            lookup_launch(
                &db,
                "node-c",
                &OperationKey {
                    operation_id: "op-1".into()
                }
            )
            .result,
            Some(LaunchOutput::Failure(LaunchFailure::NotFound.into()))
        );
    }
}
