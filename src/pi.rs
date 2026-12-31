use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
use tokio::sync::broadcast;

use crate::error::AppError;
use crate::registry::{Session, SessionsQuery};
use crate::storage::{self, now_epoch_secs};

/// A pi registration frame on `register.sock`. Unknown fields are refused (plan §6 D3);
/// `harness` is the multiplexer's tag.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PiRegisterRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<crate::locator::Environment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    #[serde(default, alias = "session_id")]
    pub session_id: Option<String>,
    #[serde(alias = "session_name")]
    pub session_name: Option<String>,
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reclaim: Option<storage::ReclaimToken>,
}

#[derive(Debug, Clone)]
pub struct PiSessionInfo {
    pub session_id: String,
    pub name: Option<String>,
    pub pid: u32,
    pub starttime: String,
    pub cwd: String,
    pub registered_at: i64,
    pub reg: String,
}

impl PiSessionInfo {
    fn session(&self) -> Session {
        Session {
            session_id: self.session_id.clone(),
            name: self.name.clone(),
            pid: self.pid,
            cwd: self.cwd.clone(),
            status: "idle".to_string(),
            kind: "interactive".to_string(),
            entrypoint: None,
            version: None,
            started_at: self.registered_at as u64,
            updated_at: self.registered_at as u64,
            harness: "pi".to_string(),
            registered: Some(true),
        }
    }
}

pub type PiStore = Arc<RwLock<HashMap<String, PiSessionInfo>>>;

pub fn new_pi_store() -> PiStore {
    Arc::new(RwLock::new(HashMap::new()))
}

pub fn get_proc_starttime(proc_root: &Path, pid: u32) -> io::Result<String> {
    crate::process::starttime(proc_root, pid)
}

pub fn verify_pi_process(
    proc_root: &Path,
    my_uid: u32,
    peer_uid: u32,
    peer_pid: u32,
) -> Result<String, AppError> {
    let peer = crate::process::PeerCred::unpinned(peer_uid, peer_pid);
    verify_pi_process_peer(proc_root, my_uid, &peer)
}

pub fn verify_pi_process_peer(
    proc_root: &Path,
    my_uid: u32,
    peer: &crate::process::PeerCred,
) -> Result<String, AppError> {
    let peer_uid = peer.uid;
    let peer_pid = peer.pid.unwrap_or(0);
    if peer_uid != my_uid {
        return Err(AppError::NotRecipient(format!(
            "peer UID {peer_uid} does not match server UID {my_uid}"
        )));
    }
    let starttime = peer.starttime(proc_root).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => AppError::NotFound(format!("process {peer_pid} not found: {e}")),
        _ => AppError::Internal(format!("failed to read starttime for PID {peer_pid}: {e}")),
    })?;
    Ok(starttime)
}

pub fn is_pi_session_alive(proc_root: &Path, info: &PiSessionInfo) -> bool {
    match get_proc_starttime(proc_root, info.pid) {
        Ok(st) => st == info.starttime,
        Err(_) => false,
    }
}

pub fn list_pi_sessions(proc_root: &Path, store: &PiStore, query: &SessionsQuery) -> Vec<Session> {
    list_pi_sessions_with(proc_root, store, query, || {})
}

fn list_pi_sessions_with(
    proc_root: &Path,
    store: &PiStore,
    query: &SessionsQuery,
    before_evict: impl FnOnce(),
) -> Vec<Session> {
    let entries: Vec<(String, PiSessionInfo)> = {
        let store_lock = store.read().unwrap();
        store_lock
            .iter()
            .map(|(id, info)| (id.clone(), info.clone()))
            .collect()
    };
    let mut dead = Vec::new();
    let mut sessions = Vec::new();

    for (id, info) in entries {
        if !is_pi_session_alive(proc_root, &info) {
            dead.push((id, info.pid, info.starttime.clone(), info.reg.clone()));
            continue;
        }
        let session = info.session();

        if let Some(ref q_status) = query.status {
            if session.status != *q_status {
                continue;
            }
        }
        sessions.push(session);
    }

    if !dead.is_empty() {
        before_evict();
        let mut store_lock = store.write().unwrap();
        for (id, pid, starttime, reg) in dead {
            if store_lock
                .get(&id)
                .is_some_and(|cur| cur.pid == pid && cur.starttime == starttime && cur.reg == reg)
            {
                store_lock.remove(&id);
            }
        }
    }

    sessions
}

pub fn resolve_pi_session(
    proc_root: &Path,
    store: &PiStore,
    ref_str: &str,
) -> Result<Option<Session>, AppError> {
    let query = SessionsQuery::default();
    let all = list_pi_sessions(proc_root, store, &query);
    let ref_pid = ref_str.parse::<u32>().ok();

    let matched: Vec<Session> = all
        .into_iter()
        .filter(|s| {
            if s.session_id == ref_str {
                return true;
            }
            if let Some(pid) = ref_pid {
                if s.pid == pid {
                    return true;
                }
            }
            if let Some(ref name) = s.name {
                if name == ref_str {
                    return true;
                }
            }
            false
        })
        .collect();

    if matched.is_empty() {
        Ok(None)
    } else if matched.len() > 1 {
        let ids: Vec<String> = matched.into_iter().map(|s| s.session_id).collect();
        Err(AppError::Ambiguous(ids.join(", ")))
    } else {
        Ok(Some(matched.into_iter().next().unwrap()))
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_pi_connection<
    R: tokio::io::AsyncBufRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
>(
    buf_reader: R,
    writer: W,
    proc_root: std::path::PathBuf,
    store: PiStore,
    my_uid: u32,
    peer_uid: u32,
    peer_pid: u32,
    req: PiRegisterRequest,
    db: Arc<Mutex<rusqlite::Connection>>,
    pi_notify_tx: broadcast::Sender<String>,
    reply_ttl: Duration,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let peer = crate::process::PeerCred::unpinned(peer_uid, peer_pid);
    handle_pi_connection_peer(
        buf_reader,
        writer,
        proc_root,
        store,
        my_uid,
        peer,
        req,
        db,
        pi_notify_tx,
        reply_ttl,
        crate::node::local_node_name(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_pi_connection_peer<
    R: tokio::io::AsyncBufRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
>(
    mut buf_reader: R,
    mut writer: W,
    proc_root: std::path::PathBuf,
    store: PiStore,
    my_uid: u32,
    peer: crate::process::PeerCred,
    req: PiRegisterRequest,
    db: Arc<Mutex<rusqlite::Connection>>,
    pi_notify_tx: broadcast::Sender<String>,
    reply_ttl: Duration,
    node_name: String,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let peer_pid = peer.pid.unwrap_or(0);
    let starttime = match verify_pi_process_peer(&proc_root, my_uid, &peer) {
        Ok(st) => st,
        Err(e) => {
            let err_resp = e.frame();
            let _ = writer.write_all(format!("{err_resp}\n").as_bytes()).await;
            return Err(e.into());
        }
    };

    let now = now_epoch_secs();
    let (session_id, secret) = match req.reclaim {
        Some(reclaim) => {
            let res = {
                let conn = db.lock().map_err(|e| AppError::Internal(e.to_string()))?;
                storage::reclaim_instance(
                    &conn,
                    &reclaim.id,
                    &node_name,
                    "pi",
                    &reclaim.secret,
                    now,
                    reply_ttl.as_secs() as i64,
                    |_, id| Ok(resolve_pi_session(&proc_root, &store, id)?.is_some()),
                )
            };
            match res {
                Ok(pair) => pair,
                Err(e) => {
                    let err_resp = e.frame();
                    let _ = writer.write_all(format!("{err_resp}\n").as_bytes()).await;
                    return Err(e.into());
                }
            }
        }
        None => {
            let id = crate::claim::mint_uuid_v4();
            let secret = {
                let conn = db.lock().map_err(|e| AppError::Internal(e.to_string()))?;
                storage::mint_reclaimable_instance(&conn, &id, "pi", now)?
            };
            (id, secret)
        }
    };

    let conflict = {
        let store_lock = store.read().unwrap();
        if let Some(existing) = store_lock.get(&session_id) {
            existing.pid != peer_pid || existing.starttime != starttime
        } else {
            false
        }
    };
    if conflict {
        let err =
            AppError::LiveElsewhere(format!("instance {session_id}@{node_name} is already live"));
        let err_resp = err.frame();
        let _ = writer.write_all(format!("{err_resp}\n").as_bytes()).await;
        return Err(err.into());
    }

    let launch = crate::process::launch_label(&proc_root, peer_pid, &starttime, false);
    let reg = format!("mint:{}", crate::claim::mint_uuid_v4());
    {
        let conn = db.lock().map_err(|e| AppError::Internal(e.to_string()))?;
        crate::session_context::end(&conn, &session_id, "pi")?;
        crate::locator::record(
            &conn,
            &session_id,
            "pi",
            req.session_id.as_deref().unwrap_or(""),
            req.env.as_ref(),
        )?;
        let name = crate::labels::register(
            &conn,
            "pi",
            &session_id,
            &reg,
            launch.as_deref(),
            req.cwd.as_deref(),
        )?;
        let info = PiSessionInfo {
            session_id: session_id.clone(),
            name,
            pid: peer_pid,
            starttime: starttime.clone(),
            cwd: req.cwd.unwrap_or_else(|| "/".to_string()),
            registered_at: now,
            reg,
        };
        store.write().unwrap().insert(session_id.clone(), info);
        drop(conn);
        if let Some(observer) = crate::observe::for_db(&db) {
            observer.signal_inventory();
        }
    }

    // Stamps `last_live` and detaches from `store` when the connection ends, however it ends.
    struct ClosingPi {
        db: Arc<Mutex<rusqlite::Connection>>,
        store: PiStore,
        session_id: String,
        peer_pid: u32,
        starttime: String,
        active: bool,
    }
    impl ClosingPi {
        fn owns(&self, info: &PiSessionInfo) -> bool {
            info.pid == self.peer_pid && info.starttime == self.starttime
        }
    }
    impl Drop for ClosingPi {
        fn drop(&mut self) {
            if !self.active {
                return;
            }
            let conn = self.db.lock();
            if let Ok(mut store_lock) = self.store.write() {
                if let Some(info) = store_lock.get(&self.session_id) {
                    if self.owns(info) {
                        store_lock.remove(&self.session_id);
                    } else {
                        return;
                    }
                }
            }
            if let Ok(conn) = conn {
                let _ = crate::session_context::end(&conn, &self.session_id, "pi");
                let _ = storage::mark_live(&conn, &self.session_id, "pi", now_epoch_secs());
            }
        }
    }
    let mut closing = ClosingPi {
        db: db.clone(),
        store: store.clone(),
        session_id: session_id.clone(),
        peer_pid,
        starttime: starttime.clone(),
        active: true,
    };

    // Write initial registration ok with server-derived sessionId, address and reclaim secret (HA8).
    let ok_resp = serde_json::json!({
        "status": "ok",
        "sessionId": session_id,
        "address": format!("{session_id}@{node_name}"),
        "reclaim": secret,
    });
    writer.write_all(format!("{ok_resp}\n").as_bytes()).await?;

    // Handle commands from extension
    let mut byte_buf = Vec::new();
    let max_frame = 65536 * 6 + 4096;
    loop {
        byte_buf.clear();
        let n = (&mut buf_reader)
            .take((max_frame + 1) as u64)
            .read_until(b'\n', &mut byte_buf)
            .await?;
        if n == 0 {
            break;
        }
        if byte_buf.len() > max_frame || (n >= max_frame && !byte_buf.ends_with(b"\n")) {
            let err = serde_json::json!({ "status": "error", "detail": "frame exceeds maximum allowed size" });
            let _ = writer.write_all(format!("{err}\n").as_bytes()).await;
            break;
        }
        if !byte_buf.ends_with(b"\n") {
            break;
        }

        let line = match std::str::from_utf8(&byte_buf) {
            Ok(s) => s,
            Err(_) => {
                let err = serde_json::json!({ "status": "error", "detail": "invalid utf-8" });
                let _ = writer.write_all(format!("{err}\n").as_bytes()).await;
                break;
            }
        };

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let cmd: serde_json::Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => {
                let err = serde_json::json!({ "status": "error", "detail": "invalid json" });
                writer.write_all(format!("{err}\n").as_bytes()).await?;
                continue;
            }
        };

        let action = cmd.get("action").and_then(|a| a.as_str()).unwrap_or("");
        // Every frame refuses a field it does not know (plan §6 D3).
        let known: &[&str] = match action {
            "poll" => &["action", "sessionId", "waitSecs"],
            "ack" => &["action", "messageId"],
            "update_context" => &["action", "sessionId", "context"],
            "clear_context" => &["action", "sessionId"],
            "tag" => &["action", "sessionId", "add", "remove"],
            _ => &["action"],
        };
        if let Some(field) = cmd
            .as_object()
            .and_then(|o| o.keys().find(|k| !known.contains(&k.as_str())))
        {
            let err = AppError::BadRequest(format!("unknown field `{field}` in '{action}' frame"))
                .frame();
            writer.write_all(format!("{err}\n").as_bytes()).await?;
            continue;
        }

        match action {
            "update_context" | "clear_context" => {
                let result = (|| {
                    let denied =
                        || AppError::Denied("context requires the registered Pi connection".into());
                    if !closing.active
                        || !peer.is_alive(&proc_root, &starttime)
                        || cmd
                            .get("sessionId")
                            .is_some_and(|id| id.as_str() != Some(&session_id))
                    {
                        return Err(denied());
                    }
                    let conn = db.lock().map_err(|e| AppError::Internal(e.to_string()))?;
                    let entries = store
                        .read()
                        .map_err(|e| AppError::Internal(e.to_string()))?;
                    let info = entries
                        .get(&session_id)
                        .filter(|info| closing.owns(info))
                        .ok_or_else(denied)?;
                    if action == "clear_context" {
                        crate::session_context::clear_locked(&conn, &info.session())
                    } else {
                        let value = cmd.get("context").ok_or_else(|| {
                            AppError::BadRequest("update_context requires context".into())
                        })?;
                        let fields = serde_json::from_value(value.clone())
                            .map_err(|_| AppError::BadRequest("invalid context fields".into()))?;
                        crate::session_context::update_locked(&conn, &info.session(), fields)
                    }
                })();
                let resp = result
                    .map(|()| serde_json::json!({ "status": "ok" }))
                    .unwrap_or_else(|e| e.frame());
                writer.write_all(format!("{resp}\n").as_bytes()).await?;
            }
            "tag" => {
                let result = (|| {
                    let denied =
                        || AppError::Denied("tag requires the registered Pi connection".into());
                    if !closing.active
                        || !peer.is_alive(&proc_root, &starttime)
                        || cmd
                            .get("sessionId")
                            .is_some_and(|id| id.as_str() != Some(&session_id))
                    {
                        return Err(denied());
                    }
                    let add = match cmd.get("add") {
                        None | Some(serde_json::Value::Null) => None,
                        Some(v) => Some(
                            v.as_str()
                                .ok_or_else(|| {
                                    AppError::BadRequest("'add' must be a string".into())
                                })?
                                .to_string(),
                        ),
                    };
                    let remove = match cmd.get("remove") {
                        None | Some(serde_json::Value::Null) => None,
                        Some(v) => Some(
                            v.as_str()
                                .ok_or_else(|| {
                                    AppError::BadRequest("'remove' must be a string".into())
                                })?
                                .to_string(),
                        ),
                    };
                    let conn = db.lock().map_err(|e| AppError::Internal(e.to_string()))?;
                    let entries = store
                        .read()
                        .map_err(|e| AppError::Internal(e.to_string()))?;
                    let info = entries
                        .get(&session_id)
                        .filter(|info| closing.owns(info))
                        .ok_or_else(denied)?;
                    if info.reg.is_empty() {
                        return Err(denied());
                    }
                    let tags = match (add, remove) {
                        (Some(tag), None) => crate::session_context::add_tag_with_check(
                            &conn,
                            &session_id,
                            "pi",
                            &info.reg,
                            &tag,
                            now_epoch_secs(),
                            || Ok(true),
                        )?,
                        (None, Some(tag)) => crate::session_context::remove_tag_with_check(
                            &conn,
                            &session_id,
                            "pi",
                            &info.reg,
                            &tag,
                            || Ok(true),
                        )?,
                        _ => {
                            return Err(AppError::BadRequest(
                                "tag requires exactly one of 'add' or 'remove'".into(),
                            ));
                        }
                    };
                    Ok(serde_json::json!({
                        "status": "ok",
                        "address": format!("{session_id}@{node_name}"),
                        "tags": tags,
                    }))
                })();
                let resp = result.unwrap_or_else(|e| e.frame());
                writer.write_all(format!("{resp}\n").as_bytes()).await?;
            }
            "poll" => {
                let wait_secs = cmd
                    .get("waitSecs")
                    .and_then(|w| w.as_u64())
                    .unwrap_or(30)
                    .min(60);

                // Run TTL purge on queue
                {
                    if let Ok(conn) = db.lock() {
                        let _ = storage::purge_pi_messages(&conn, reply_ttl.as_secs());
                    }
                }

                // Subscribe before checking DB to prevent race condition
                let mut rx = pi_notify_tx.subscribe();

                let pending = {
                    let conn = db.lock().unwrap();
                    storage::get_next_pending_pi_message(&conn, &session_id)?
                };

                if let Some(msg) = pending {
                    let resp = serde_json::json!({
                        "action": "deliver",
                        "messageId": msg.id,
                        "fromName": msg.from_name,
                        "text": msg.text,
                        "envelope": msg.envelope,
                    });
                    writer.write_all(format!("{resp}\n").as_bytes()).await?;
                } else if wait_secs == 0 {
                    let resp = serde_json::json!({ "action": "timeout" });
                    writer.write_all(format!("{resp}\n").as_bytes()).await?;
                } else {
                    let sess_clone = session_id.clone();
                    let wait_fut = async {
                        loop {
                            match rx.recv().await {
                                Ok(ref id) if id == &sess_clone => break,
                                Err(broadcast::error::RecvError::Lagged(_)) => break,
                                Err(_) => break,
                                _ => {}
                            }
                        }
                    };

                    let _ = tokio::time::timeout(Duration::from_secs(wait_secs), wait_fut).await;

                    let pending_after = {
                        let conn = db.lock().unwrap();
                        storage::get_next_pending_pi_message(&conn, &session_id)?
                    };

                    if let Some(msg) = pending_after {
                        let resp = serde_json::json!({
                            "action": "deliver",
                            "messageId": msg.id,
                            "fromName": msg.from_name,
                            "text": msg.text,
                            "envelope": msg.envelope,
                        });
                        writer.write_all(format!("{resp}\n").as_bytes()).await?;
                    } else {
                        let resp = serde_json::json!({ "action": "timeout" });
                        writer.write_all(format!("{resp}\n").as_bytes()).await?;
                    }
                }
            }
            "ack" => {
                if let Some(msg_id) = cmd.get("messageId").and_then(|m| m.as_str()) {
                    let conn = db.lock().unwrap();
                    let _ = storage::ack_pi_message(&conn, &session_id, msg_id);
                }
                let resp = serde_json::json!({ "status": "ok" });
                writer.write_all(format!("{resp}\n").as_bytes()).await?;
            }
            "release" => {
                {
                    let conn = db.lock().unwrap();
                    let mut store_lock = store.write().unwrap();
                    let same_owner = store_lock
                        .get(&session_id)
                        .is_none_or(|info| closing.owns(info));
                    if closing.active && same_owner {
                        let now = storage::now_epoch_secs();
                        let _ = storage::mark_live(&conn, &session_id, "pi", now);
                        let _ = storage::clear_reclaim_hash(&conn, &session_id, now);
                        crate::session_context::end(&conn, &session_id, "pi")?;
                        store_lock.remove(&session_id);
                        closing.active = false;
                    }
                }
                let resp = serde_json::json!({ "status": "ok" });
                writer.write_all(format!("{resp}\n").as_bytes()).await?;
            }
            _ => {
                let err = serde_json::json!({ "status": "error", "detail": format!("unknown action: {action}") });
                writer.write_all(format!("{err}\n").as_bytes()).await?;
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::{Arc, RwLock};

    #[test]
    fn list_pi_sessions_does_not_evict_reregistered_entry_with_same_id() {
        let tmp = tempfile::tempdir().unwrap();
        let store: PiStore = Arc::new(RwLock::new(HashMap::new()));
        let dead_info = PiSessionInfo {
            session_id: "s1".into(),
            name: None,
            pid: 9_999_999,
            starttime: "100".into(),
            cwd: "/".into(),
            reg: "pi:1".into(),
            registered_at: 100,
        };
        let live_info = PiSessionInfo {
            session_id: "s1".into(),
            name: None,
            pid: 9_999_998,
            starttime: "200".into(),
            cwd: "/".into(),
            reg: "pi:2".into(),
            registered_at: 200,
        };
        store.write().unwrap().insert("s1".into(), dead_info);

        let store_hook = Arc::clone(&store);
        let replacement = live_info.clone();
        let _ = list_pi_sessions_with(tmp.path(), &store, &SessionsQuery::default(), move || {
            store_hook.write().unwrap().insert("s1".into(), replacement);
        });

        let guard = store.read().unwrap();
        let surviving = guard.get("s1").expect("re-registered entry must survive");
        assert_eq!(surviving.pid, live_info.pid);
        assert_eq!(surviving.starttime, live_info.starttime);
        assert_eq!(surviving.reg, live_info.reg);
    }
}
