//! The executor carries the first brief without an ordinary delivery queue row.
use crate::{
    client::{ExecutorBrief as Brief, ExecutorBriefRequest as Materialize},
    error::AppError,
};
#[cfg(any(test, feature = "mail-grpc"))]
use crate::{
    session_reads::wire::ExecutionRef,
    teams::v1::{Handback, HandbackFailure, HandbackLookup},
};
#[cfg(any(test, feature = "mail-grpc"))]
use prost::Message;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{os::unix::fs::MetadataExt, path::Path};

const PREFIX: &str = "team-brief-";
const MAX_RECORDS: u32 = 4096;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct Endpoint {
    pub session: String,
    pub harness: String,
    pub registration: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct WorkerProcess {
    pid: u32,
    start: String,
    boot: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) control_socket: Option<std::path::PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    executable: Option<(u64, u64)>,
}

fn executable_identity(path: &Path) -> Option<(u64, u64)> {
    let metadata = std::fs::metadata(path).ok()?;
    metadata
        .is_file()
        .then_some((metadata.dev(), metadata.ino()))
}

impl WorkerProcess {
    pub(crate) fn read(proc_root: &Path, pid: u32) -> Option<Self> {
        let start = crate::process::starttime(proc_root, pid).ok()?;
        let control_socket = crate::process::environ(proc_root, pid)
            .ok()
            .and_then(|environment| {
                crate::codex_relay::managed_control_socket_from_env(&environment)
            });
        let executable = if control_socket.is_some() {
            Some(executable_identity(
                &crate::process::exe_path(proc_root, pid).ok()?,
            )?)
        } else {
            None
        };
        (crate::process::starttime(proc_root, pid).ok()? == start).then_some(Self {
            pid,
            start,
            boot: crate::process_identity::boot_id_for_proc_root(proc_root)?,
            control_socket,
            executable,
        })
    }

    fn matches_configured_backend(&self, configured: &Path) -> bool {
        configured.is_absolute()
            && self.control_socket.is_some()
            && self.executable.is_some()
            && executable_identity(configured) == self.executable
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct WorkerLaunch {
    nonce: String,
    process: WorkerProcess,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct Claim {
    pub session: String,
    pub generation: u64,
    pub worker: Endpoint,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    launch: Option<WorkerLaunch>,
}

impl Claim {
    fn matches_worker(&self, worker: &Endpoint, process: Option<&WorkerProcess>) -> bool {
        self.worker.session == worker.session
            && self.worker.harness == worker.harness
            && (self.worker.registration == worker.registration
                || (matches!(worker.harness.as_str(), "agy" | "codex") && self.launch.is_some()))
            && self
                .launch
                .as_ref()
                .is_none_or(|launch| Some(&launch.process) == process)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct Completion {
    pub message_id: String,
    pub reply_id: String,
    pub session_id: String,
    pub generation: u64,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replier_session_id: Option<String>,
    pub completes: bool,
    pub seq: i64,
}

#[derive(Deserialize, Serialize)]
struct Binding {
    parent: Endpoint,
    team: String,
    digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    remote: Option<RemoteBinding>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RemoteBinding {
    pub origin: String,
    pub destination: String,
    pub operation: String,
}

pub(crate) fn init(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS executor_initial_briefs (
           message_id TEXT PRIMARY KEY, expires INTEGER NOT NULL, binding TEXT NOT NULL,
           claim TEXT, body TEXT, completion TEXT
         );
         CREATE INDEX IF NOT EXISTS executor_initial_briefs_expiry
           ON executor_initial_briefs(expires);
         CREATE TABLE IF NOT EXISTS executor_remote_brief_execution (
           message_id TEXT PRIMARY KEY, execution BLOB NOT NULL UNIQUE
         );
         CREATE TABLE IF NOT EXISTS executor_remote_stop_commit (
           message_id TEXT NOT NULL, operation_id TEXT NOT NULL,
           PRIMARY KEY(message_id,operation_id)
         );
         CREATE TRIGGER IF NOT EXISTS executor_remote_brief_expiry
           AFTER DELETE ON executor_initial_briefs BEGIN
             DELETE FROM executor_remote_brief_execution WHERE message_id=OLD.message_id;
             DELETE FROM executor_remote_stop_commit WHERE message_id=OLD.message_id;
           END;
         CREATE TABLE IF NOT EXISTS managed_codex_relay (
           address TEXT NOT NULL, nonce TEXT NOT NULL, process TEXT NOT NULL,
           PRIMARY KEY(address, nonce)
         );",
    )
}

#[cfg(feature = "mail-grpc")]
pub(crate) fn stop_submitted(
    db: &Connection,
    brief: &str,
    operation: &str,
) -> Result<bool, AppError> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM executor_remote_stop_commit WHERE message_id=?1 AND operation_id=?2)",
        params![brief, operation], |r| r.get(0),
    ).map_err(storage)
}

#[cfg(feature = "mail-grpc")]
pub(crate) fn reserve_stop_commit(
    db: &Connection,
    brief: &str,
    operation: &str,
) -> Result<bool, AppError> {
    db.execute(
        "INSERT OR IGNORE INTO executor_remote_stop_commit
         SELECT ?1,?2 WHERE (SELECT COUNT(*) FROM executor_remote_stop_commit WHERE message_id=?1)<64",
        params![brief, operation],
    )
    .map(|rows| rows == 1)
    .map_err(storage)
}

pub(crate) fn permits_managed_control(
    db: &Connection,
    root: &crate::codex::CodexRootSnapshot,
    process: &WorkerProcess,
    nonce: &str,
) -> rusqlite::Result<bool> {
    let recorded: Option<String> = db
        .query_row(
            "SELECT r.process FROM managed_codex_relay r
             JOIN executor_launch_tags t USING(address, nonce)
             WHERE r.address=?1 AND r.nonce=?2 AND t.harness='codex' AND t.registration=?3",
            params![root.root_id, nonce, format!("codex:{}", root.generation)],
            |row| row.get(0),
        )
        .optional()?;
    let recorded = recorded
        .as_deref()
        .map(serde_json::from_str::<WorkerProcess>)
        .transpose()
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
    Ok(recorded.as_ref() == Some(process))
}

pub(crate) fn is_message(id: &str) -> bool {
    id.starts_with(PREFIX)
}

pub(crate) fn scoped_request(address: &str, key: &str) -> String {
    let bytes =
        serde_json::to_vec(&("xmsg-teams-mcp-v1", address, key)).expect("string tuple serializes");
    format!("mcp:{}", hex::encode(Sha256::digest(bytes)))
}

pub(crate) fn message_id(request: &str) -> String {
    format!("{PREFIX}{}", hex::encode(&Sha256::digest(request)[..16]))
}

fn digest(brief: &str) -> String {
    hex::encode(Sha256::digest(brief))
}

fn denied() -> AppError {
    AppError::NotRecipient("executor brief binding does not match".into())
}

fn storage(error: impl std::fmt::Display) -> AppError {
    tracing::warn!(%error, "executor brief storage unavailable");
    AppError::Internal("executor brief storage unavailable".into())
}

pub(crate) fn prepare(
    db: &mut Connection,
    request: &str,
    parent: Endpoint,
    team: String,
    brief: &str,
    now: i64,
    ttl: i64,
) -> Result<String, AppError> {
    let id = message_id(request);
    let binding = Binding {
        parent,
        team,
        digest: digest(brief),
        remote: None,
    };
    reserve(db, id, binding, brief, now, ttl)
}

pub(crate) fn remote_request(origin: &str, operation: &str) -> String {
    let bytes = serde_json::to_vec(&("xmsg-teams-remote-v1", origin, operation))
        .expect("string tuple serializes");
    format!("mcp:{}", hex::encode(Sha256::digest(bytes)))
}

#[cfg(any(test, feature = "mail-grpc"))]
pub(crate) fn reserve_remote(
    db: &mut Connection,
    parent: Endpoint,
    team: String,
    remote: RemoteBinding,
    brief: &str,
    now: i64,
    ttl: i64,
) -> Result<String, AppError> {
    let id = message_id(&remote_request(&remote.origin, &remote.operation));
    let binding = Binding {
        parent,
        team,
        digest: digest(brief),
        remote: Some(remote),
    };
    reserve(db, id, binding, brief, now, ttl)
}

fn reserve(
    db: &mut Connection,
    id: String,
    binding: Binding,
    brief: &str,
    now: i64,
    ttl: i64,
) -> Result<String, AppError> {
    let encoded = serde_json::to_string(&binding).map_err(storage)?;
    let tx = db.transaction().map_err(storage)?;
    let previous: Option<(String, i64)> = tx
        .query_row(
            "SELECT binding,expires FROM executor_initial_briefs WHERE message_id=?1",
            [&id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(storage)?;
    if let Some((old, expires)) = previous {
        if old != encoded {
            return Err(AppError::Conflict(
                "executor brief request already bound".into(),
            ));
        }
        return (expires > now).then_some(id).ok_or_else(denied);
    }
    // An expired assignment must never adopt an older launch receipt.
    if let Some(route) = binding
        .remote
        .filter(|_| binding.parent.harness == "remote")
    {
        let actor = format!("agent:{}@{}", binding.parent.session, route.origin);
        if crate::session_launches::has_receipt(&tx, &actor, &route.operation).map_err(storage)? {
            return Err(denied());
        }
    }
    tx.execute(
        "DELETE FROM executor_initial_briefs WHERE expires<=?1",
        [now],
    )
    .map_err(storage)?;
    let count: u32 = tx
        .query_row("SELECT COUNT(*) FROM executor_initial_briefs", [], |r| {
            r.get(0)
        })
        .map_err(storage)?;
    if count >= MAX_RECORDS {
        return Err(AppError::ServiceUnavailable(
            "executor brief store is full".into(),
        ));
    }
    tx.execute(
        "INSERT INTO executor_initial_briefs(message_id,expires,binding,body) VALUES(?1,?2,?3,?4)",
        params![id, now.saturating_add(ttl), encoded, brief],
    )
    .map_err(storage)?;
    tx.commit().map_err(storage)?;
    Ok(id)
}

pub(crate) fn with_service_worker<T>(
    state: &crate::http::AppState,
    peer: &crate::process::PeerCred,
    service: &str,
    action: impl FnOnce(&mut Connection, Endpoint, WorkerProcess) -> Result<T, AppError>,
) -> Result<T, AppError> {
    if !service
        .strip_prefix("team_")
        .is_some_and(crate::svc::is_teammate_id)
    {
        return Err(denied());
    }
    let root = &state.agy_config.proc_root;
    let mut db = state.db.lock().map_err(|_| denied())?;
    let services = state.svc_store.read().map_err(|_| denied())?;
    let info = services.get(service).ok_or_else(denied)?;
    if info.session_id != service
        || info.name != service
        || peer.pid != Some(info.pid)
        || info.pid <= 1
        || info.starttime == "0"
        || crate::svc::observe_svc_process(root, info).0 != "live"
    {
        return Err(denied());
    }
    let executable =
        executable_identity(&peer.exe_path(root).map_err(|_| denied())?).ok_or_else(denied)?;
    if !peer.is_alive(root, &info.starttime) {
        return Err(denied());
    }
    let worker = Endpoint {
        session: service.into(),
        harness: "svc".into(),
        // The same runtime may reconnect its service without changing execution.
        registration: format!("svc:{}:{}", info.pid, info.starttime),
    };
    let process = WorkerProcess {
        pid: info.pid,
        start: info.starttime.clone(),
        boot: crate::process_identity::boot_id_for_proc_root(root).ok_or_else(denied)?,
        control_socket: None,
        executable: Some(executable),
    };
    action(&mut db, worker, process)
}

fn service_nonce_matches(service: &str, nonce: &str) -> bool {
    crate::client::valid_executor_launch_nonce(nonce)
        && hex::decode(nonce).is_ok_and(|bytes| {
            let encoded = data_encoding::BASE32_NOPAD
                .encode(&bytes)
                .to_ascii_lowercase();
            service.strip_prefix("team_") == Some(encoded.as_str())
        })
}

pub(crate) fn materialize(
    db: &mut Connection,
    request: &Materialize,
    worker: Endpoint,
    process: Option<WorkerProcess>,
    node: &str,
    now: i64,
) -> Result<Option<Brief>, AppError> {
    if worker.harness == "svc"
        && (!service_nonce_matches(&worker.session, &request.nonce)
            || process
                .as_ref()
                .is_none_or(|p| p.pid != request.pane_pid || p.executable.is_none()))
    {
        return Err(denied());
    }
    match request.backend_executable.as_deref() {
        Some(path)
            if worker.harness == "codex"
                && process
                    .as_ref()
                    .is_some_and(|process| process.matches_configured_backend(path)) => {}
        None if process
            .as_ref()
            .is_none_or(|process| process.control_socket.is_none()) => {}
        _ => return Err(denied()),
    }
    let id = message_id(&request.request_id);
    let claim = Claim {
        session: request.session.clone(),
        generation: request.generation,
        worker,
        launch: process.map(|process| WorkerLaunch {
            nonce: request.nonce.clone(),
            process,
        }),
    };
    let tx = db.transaction().map_err(storage)?;
    let row: Option<(String, Option<String>, i64)> = tx
        .query_row(
            "SELECT binding,claim,expires FROM executor_initial_briefs WHERE message_id=?1",
            [&id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(storage)?;
    let Some((binding, previous, expires)) = row else {
        return Ok(None);
    };
    let binding: Binding = serde_json::from_str(&binding).map_err(storage)?;
    let parent_node = match &binding.remote {
        Some(remote) if remote.destination == node => remote.origin.as_str(),
        Some(_) => return Err(denied()),
        None => node,
    };
    let parent = format!("{}@{parent_node}", binding.parent.session);
    if expires <= now
        || binding.team != request.team
        || binding.digest != request.brief_digest
        || parent != request.parent
    {
        return Err(denied());
    }
    if let Some(saved) = &previous {
        let saved: Claim = serde_json::from_str(saved).map_err(storage)?;
        if saved.session != claim.session
            || saved.generation != claim.generation
            || !saved.matches_worker(
                &claim.worker,
                claim.launch.as_ref().map(|launch| &launch.process),
            )
            || saved
                .launch
                .as_ref()
                .is_some_and(|launch| launch.nonce != request.nonce)
        {
            return Err(denied());
        }
    }
    let submit = previous.is_none();
    if submit {
        if let Some(launch) = claim
            .launch
            .as_ref()
            .filter(|_| request.backend_executable.is_some())
        {
            tx.execute(
                "DELETE FROM managed_codex_relay AS r WHERE NOT EXISTS (
                   SELECT 1 FROM executor_launch_tags t
                   WHERE t.address=r.address AND t.nonce=r.nonce AND t.harness='codex')",
                [],
            )
            .map_err(storage)?;
            tx.execute(
                "INSERT INTO managed_codex_relay(address,nonce,process) VALUES(?1,?2,?3)
                 ON CONFLICT(address,nonce) DO NOTHING",
                params![
                    claim.worker.session,
                    launch.nonce,
                    serde_json::to_string(&launch.process).map_err(storage)?
                ],
            )
            .map_err(storage)?;
        }
        let claim = serde_json::to_string(&claim).map_err(storage)?;
        tx.execute(
            "UPDATE executor_initial_briefs SET claim=?2 WHERE message_id=?1",
            params![id, claim],
        )
        .map_err(storage)?;
    }
    tx.commit().map_err(storage)?;
    Ok(Some(Brief {
        message_id: id,
        parent,
        submit,
    }))
}

fn read(
    db: &Connection,
    id: &str,
    now: i64,
) -> Result<(Binding, Claim, Option<Completion>), AppError> {
    let (binding, claim, completion): (String, String, Option<String>) = db
        .query_row(
            "SELECT binding,claim,completion FROM executor_initial_briefs
         WHERE message_id=?1 AND expires>?2 AND claim IS NOT NULL",
            params![id, now],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(storage)?
        .ok_or_else(denied)?;
    Ok((
        serde_json::from_str(&binding).map_err(storage)?,
        serde_json::from_str(&claim).map_err(storage)?,
        completion
            .as_deref()
            .map(serde_json::from_str)
            .transpose()
            .map_err(storage)?,
    ))
}

pub(crate) fn answer(
    db: &mut Connection,
    id: &str,
    worker: &Endpoint,
    process: Option<&WorkerProcess>,
    text: &str,
    now: i64,
) -> Result<Completion, AppError> {
    let tx = db.transaction().map_err(storage)?;
    let (binding, claim, previous) = read(&tx, id, now)?;
    if binding.remote.is_some() && text.len() > crate::teams::MAX_TEXT_BYTES {
        return Err(AppError::BadRequest(
            "Teams result exceeds the handback bound".into(),
        ));
    }
    if !claim.matches_worker(worker, process) {
        return Err(denied());
    }
    if worker.harness == "svc" {
        if claim
            .launch
            .as_ref()
            .is_none_or(|launch| !service_nonce_matches(&worker.session, &launch.nonce))
        {
            return Err(denied());
        }
    } else if let Some(launch) = &claim.launch {
        let current: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM executor_launch_tags
             WHERE nonce=?1 AND address=?2 AND harness=?3 AND registration=?4)",
                params![
                    launch.nonce,
                    worker.session,
                    worker.harness,
                    worker.registration
                ],
                |row| row.get(0),
            )
            .map_err(storage)?;
        if !current {
            return Err(denied());
        }
    }
    if let Some(reply) = previous {
        return (reply.text == text).then_some(reply).ok_or_else(denied);
    }
    let reply = Completion {
        message_id: id.to_owned(),
        reply_id: ulid::Ulid::new().to_string(),
        session_id: claim.session,
        generation: claim.generation,
        text: text.to_owned(),
        replier_session_id: Some(worker.session.clone()),
        completes: true,
        seq: 1,
    };
    tx.execute(
        "UPDATE executor_initial_briefs SET completion=?2 WHERE message_id=?1",
        params![id, serde_json::to_string(&reply).map_err(storage)?],
    )
    .map_err(storage)?;
    tx.commit().map_err(storage)?;
    Ok(reply)
}

pub(crate) fn replies(
    db: &Connection,
    id: &str,
    parent: &Endpoint,
    after: i64,
    now: i64,
) -> Result<Vec<Completion>, AppError> {
    let (binding, reply): (String, Option<String>) = db.query_row(
        "SELECT binding,completion FROM executor_initial_briefs WHERE message_id=?1 AND expires>?2",
        params![id, now], |r| Ok((r.get(0)?, r.get(1)?)),
    ).optional().map_err(storage)?.ok_or_else(denied)?;
    let binding: Binding = serde_json::from_str(&binding).map_err(storage)?;
    if &binding.parent != parent {
        return Err(denied());
    }
    let reply: Option<Completion> = reply
        .as_deref()
        .map(serde_json::from_str)
        .transpose()
        .map_err(storage)?;
    Ok(reply
        .into_iter()
        .filter(|reply| reply.seq > after)
        .collect())
}

#[cfg(any(test, feature = "mail-grpc"))]
pub(crate) fn record_remote_execution(
    db: &mut Connection,
    node: &str,
    destination: &str,
    parent: &Endpoint,
    selected: &HandbackLookup,
    now: i64,
) -> Result<Result<(), HandbackFailure>, AppError> {
    let tx = db.transaction().map_err(storage)?;
    let (id, execution, _) = match lead_brief(&tx, node, destination, parent, selected, now)? {
        Ok(row) => row,
        Err(failure) => return Ok(Err(failure)),
    };
    let bytes = execution.encode_to_vec();
    tx.execute(
        "INSERT OR IGNORE INTO executor_remote_brief_execution VALUES (?1,?2)",
        params![id, bytes],
    )
    .map_err(storage)?;
    if !matches_remote_execution(&tx, id, &bytes)? {
        return Ok(Err(HandbackFailure::Stale));
    }
    tx.commit().map_err(storage)?;
    Ok(Ok(()))
}

pub(crate) fn remote_binding(
    db: &Connection,
    id: &str,
    now: i64,
) -> Result<Option<(Endpoint, RemoteBinding)>, AppError> {
    let binding: Option<String> = db
        .query_row(
            "SELECT binding FROM executor_initial_briefs WHERE message_id=?1 AND expires>?2",
            params![id, now],
            |row| row.get(0),
        )
        .optional()
        .map_err(storage)?;
    let Some(binding) = binding else {
        return Ok(None);
    };
    let binding: Binding = serde_json::from_str(&binding).map_err(storage)?;
    Ok(binding.remote.map(|remote| (binding.parent, remote)))
}

#[cfg(feature = "mail-grpc")]
pub(crate) fn remote_launch_digest(
    db: &Connection,
    id: &str,
    parent: &Endpoint,
    route: &RemoteBinding,
    now: i64,
) -> Result<Vec<u8>, AppError> {
    let stored: String = db
        .query_row(
            "SELECT binding FROM executor_initial_briefs WHERE message_id=?1 AND expires>?2",
            params![id, now],
            |row| row.get(0),
        )
        .optional()
        .map_err(storage)?
        .ok_or_else(denied)?;
    let binding: Binding = serde_json::from_str(&stored).map_err(storage)?;
    if &binding.parent != parent || binding.remote.as_ref() != Some(route) {
        return Err(denied());
    }
    hex::decode(binding.digest).map_err(storage)
}

#[cfg(feature = "mail-grpc")]
pub(crate) fn remote_launch_team(
    db: &Connection,
    selection: &crate::teams::v1::LaunchLookup,
    origin: &str,
    destination: &str,
    now: i64,
) -> Result<Option<String>, AppError> {
    let (Some(brief), Some(key), Some(lead)) = (
        selection.brief.as_ref(),
        selection.key.as_ref(),
        selection.lead.as_ref(),
    ) else {
        return Ok(None);
    };
    let Some(session) = lead.session.as_ref() else {
        return Ok(None);
    };
    let binding: Option<String> = db
        .query_row(
            "SELECT binding FROM executor_initial_briefs WHERE message_id=?1 AND expires>?2",
            params![brief.message_id, now],
            |row| row.get(0),
        )
        .optional()
        .map_err(storage)?;
    let Some(binding) = binding else {
        return Ok(None);
    };
    let binding: Binding = serde_json::from_str(&binding).map_err(storage)?;
    Ok((binding.parent.session == session.session_id
        && binding.parent.registration == hex::encode(&lead.registration_binding)
        && binding.digest == hex::encode(&brief.body_digest)
        && binding.remote.is_some_and(|remote| {
            remote.origin == origin
                && remote.destination == destination
                && remote.operation == key.operation_id
        }))
    .then_some(binding.team))
}

#[cfg(feature = "mail-grpc")]
pub(crate) fn remote_selection(
    db: &Connection,
    parent: &Endpoint,
    node: &str,
    execution: ExecutionRef,
    now: i64,
) -> Result<Option<HandbackLookup>, AppError> {
    let Some(target) = execution.session.as_ref() else {
        return Ok(None);
    };
    let mut query = db
        .prepare(
            "SELECT b.message_id,b.binding
         FROM executor_remote_brief_execution e
         JOIN executor_initial_briefs b USING(message_id)
         WHERE e.execution=?1 AND b.expires>?2",
        )
        .map_err(storage)?;
    let mut rows = query
        .query(params![execution.encode_to_vec(), now])
        .map_err(storage)?;
    while let Some(row) = rows.next().map_err(storage)? {
        let binding: Binding =
            serde_json::from_str(&row.get::<_, String>(1).map_err(storage)?).map_err(storage)?;
        let Some(remote) = binding.remote else {
            continue;
        };
        if &binding.parent != parent || remote.origin != node || remote.destination != target.node {
            continue;
        }
        return Ok(Some(HandbackLookup {
            launch_key: Some(crate::session_reads::wire::OperationKey {
                operation_id: remote.operation,
            }),
            brief: Some(crate::teams::v1::BriefRef {
                authority_node: remote.origin,
                message_id: row.get(0).map_err(storage)?,
                body_digest: hex::decode(binding.digest).map_err(storage)?,
            }),
            execution: Some(execution),
        }));
    }
    Ok(None)
}

#[cfg(any(test, feature = "mail-grpc"))]
pub(crate) fn remote_completion(
    db: &Connection,
    selection: &HandbackLookup,
    origin: &str,
    destination: &str,
    now: i64,
    permits: impl FnOnce(&str, &str) -> bool,
) -> Result<Result<Handback, HandbackFailure>, AppError> {
    if let Err(failure) = selection.validate() {
        return Ok(Err(failure));
    }
    let brief = selection.brief.as_ref().ok_or_else(denied)?;
    let key = selection.launch_key.as_ref().ok_or_else(denied)?;
    let exec = selection.execution.as_ref().ok_or_else(denied)?;
    let worker = exec.session.as_ref().ok_or_else(denied)?;
    if brief.authority_node != origin
        || origin == destination
        || worker.node != destination
        || brief.message_id != message_id(&remote_request(origin, &key.operation_id))
    {
        return Ok(Err(HandbackFailure::Denied));
    }
    let (binding, claim, completion) = match read(db, &brief.message_id, now) {
        Ok(row) => row,
        Err(AppError::NotRecipient(_)) => return Ok(Err(HandbackFailure::NotFound)),
        Err(error) => return Err(error),
    };
    if binding.digest != hex::encode(&brief.body_digest)
        || !permits(&binding.team, &binding.parent.session)
        || !binding.remote.is_some_and(|remote| {
            remote.origin == origin
                && remote.destination == destination
                && remote.operation == key.operation_id
        })
    {
        return Ok(Err(HandbackFailure::Denied));
    }
    if claim.session != worker.session_id || claim.generation != exec.generation {
        return Ok(Err(HandbackFailure::Stale));
    }
    let Some(completion) = completion else {
        return Ok(Err(HandbackFailure::NotFound));
    };
    Ok(Ok(Handback {
        launch_key: selection.launch_key.clone(),
        execution: selection.execution.clone(),
        brief: selection.brief.clone(),
        reply_id: completion.reply_id,
        text: completion.text,
    }))
}

#[cfg(feature = "mail-grpc")]
pub(crate) fn remote_publication(
    db: &Connection,
    id: &str,
    node: &str,
    now: i64,
) -> Result<Option<(String, Handback)>, AppError> {
    let (binding, claim, completion) = read(db, id, now)?;
    let Some((remote, completion)) = binding.remote.zip(completion) else {
        return Ok(None);
    };
    if remote.destination != node || remote.origin == node {
        return Ok(None);
    }
    let brief = crate::teams::v1::BriefRef {
        authority_node: remote.origin.clone(),
        message_id: id.into(),
        body_digest: hex::decode(binding.digest).map_err(storage)?,
    };
    Ok(Some((
        remote.origin,
        Handback {
            launch_key: Some(crate::session_reads::wire::OperationKey {
                operation_id: remote.operation,
            }),
            execution: Some(ExecutionRef {
                session: Some(crate::session_reads::wire::SessionRef {
                    node: node.into(),
                    session_id: claim.session,
                }),
                generation: claim.generation,
                turn_id: None,
            }),
            brief: Some(brief),
            reply_id: completion.reply_id,
            text: completion.text,
        },
    )))
}

#[cfg(any(test, feature = "mail-grpc"))]
pub(crate) fn join_remote_completion(
    db: &mut Connection,
    node: &str,
    destination: &str,
    parent: &Endpoint,
    result: &Handback,
    now: i64,
) -> Result<Result<bool, HandbackFailure>, AppError> {
    if let Err(failure) = result.validate() {
        return Ok(Err(failure));
    }
    let tx = db.transaction().map_err(storage)?;
    let selection = result.lookup();
    let (id, execution, previous) =
        match lead_brief(&tx, node, destination, parent, &selection, now)? {
            Ok(row) => row,
            Err(failure) => return Ok(Err(failure)),
        };
    if !matches_remote_execution(&tx, id, &execution.encode_to_vec())? {
        return Ok(Err(HandbackFailure::Stale));
    }
    let worker = execution.session.as_ref().ok_or_else(denied)?;
    let completion = Completion {
        message_id: id.to_owned(),
        reply_id: result.reply_id.clone(),
        session_id: worker.session_id.clone(),
        generation: execution.generation,
        text: result.text.clone(),
        replier_session_id: None,
        completes: true,
        seq: 1,
    };
    if let Some(previous) = previous {
        return Ok(if previous == completion {
            Ok(false)
        } else {
            Err(HandbackFailure::Conflict)
        });
    }
    tx.execute(
        "UPDATE executor_initial_briefs SET completion=?2 WHERE message_id=?1",
        params![id, serde_json::to_string(&completion).map_err(storage)?],
    )
    .map_err(storage)?;
    tx.commit().map_err(storage)?;
    Ok(Ok(true))
}

#[cfg(any(test, feature = "mail-grpc"))]
type LeadBrief<'a> = (&'a str, &'a ExecutionRef, Option<Completion>);

#[cfg(any(test, feature = "mail-grpc"))]
fn lead_brief<'a>(
    db: &Connection,
    node: &str,
    destination: &str,
    parent: &Endpoint,
    selected: &'a HandbackLookup,
    now: i64,
) -> Result<Result<LeadBrief<'a>, HandbackFailure>, AppError> {
    if let Err(failure) = selected.validate() {
        return Ok(Err(failure));
    }
    let brief = selected.brief.as_ref().ok_or_else(denied)?;
    let key = selected.launch_key.as_ref().ok_or_else(denied)?;
    let execution = selected.execution.as_ref().ok_or_else(denied)?;
    let worker = execution.session.as_ref().ok_or_else(denied)?;
    let id = brief.message_id.as_str();
    if brief.authority_node != node
        || node == destination
        || worker.node != destination
        || id != message_id(&remote_request(node, &key.operation_id))
    {
        return Ok(Err(HandbackFailure::Denied));
    }
    let Some((binding, previous)) = db
        .query_row(
            "SELECT binding,completion FROM executor_initial_briefs
             WHERE message_id=?1 AND expires>?2",
            params![id, now],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
        )
        .optional()
        .map_err(storage)?
    else {
        return Ok(Err(HandbackFailure::Denied));
    };
    let binding: Binding = serde_json::from_str(&binding).map_err(storage)?;
    if &binding.parent != parent
        || binding.digest != hex::encode(&brief.body_digest)
        || !binding.remote.is_some_and(|remote| {
            remote.origin == node
                && remote.destination == destination
                && remote.operation == key.operation_id
        })
    {
        return Ok(Err(HandbackFailure::Denied));
    }
    let previous = previous
        .as_deref()
        .map(serde_json::from_str)
        .transpose()
        .map_err(storage)?;
    Ok(Ok((id, execution, previous)))
}

#[cfg(any(test, feature = "mail-grpc"))]
fn matches_remote_execution(db: &Connection, id: &str, execution: &[u8]) -> Result<bool, AppError> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM executor_remote_brief_execution
         WHERE message_id=?1 AND execution=?2)",
        params![id, execution],
        |row| row.get(0),
    )
    .map_err(storage)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_handback_joins_the_original_brief_once_across_store_reopen() {
        use crate::session_reads::wire::{OperationKey, SessionRef};
        use crate::teams::v1::BriefRef;

        let dir = tempfile::tempdir().unwrap();
        let lead_path = dir.path().join("lead.db");
        let worker_path = dir.path().join("worker.db");
        let mut lead = Connection::open(&lead_path).unwrap();
        let mut destination = Connection::open(&worker_path).unwrap();
        for db in [&lead, &destination] {
            init(db).unwrap();
        }
        let parent = Endpoint {
            session: "lead-1".into(),
            harness: "claude".into(),
            registration: "lead-registration".into(),
        };
        let remote = RemoteBinding {
            origin: "lead".into(),
            destination: "worker".into(),
            operation: "op-1".into(),
        };
        let payload = "Find the result.";
        let [id, worker_id] = [&mut lead, &mut destination].map(|db| {
            reserve_remote(
                db,
                parent.clone(),
                "codex".into(),
                remote.clone(),
                payload,
                1,
                120,
            )
            .unwrap()
        });
        assert_eq!(worker_id, id);
        assert!(matches!(
            reserve_remote(
                &mut destination,
                parent.clone(),
                "codex".into(),
                remote,
                "changed brief",
                2,
                120,
            ),
            Err(AppError::Conflict(_))
        ));
        let mut registered_worker = Endpoint {
            session: "codex-registration-address".into(),
            harness: "codex".into(),
            registration: "worker-registration".into(),
        };
        let request = Materialize {
            request_id: remote_request("lead", "op-1"),
            team: "codex".into(),
            brief_digest: digest(payload),
            parent: "lead-1@lead".into(),
            session: "worker-execution".into(),
            generation: 4,
            nonce: "test-nonce".into(),
            pane_pid: 1,
            backend_executable: None,
        };
        assert!(materialize(
            &mut lead,
            &request,
            registered_worker.clone(),
            None,
            "lead",
            2
        )
        .is_err());
        let brief = materialize(
            &mut destination,
            &request,
            registered_worker.clone(),
            None,
            "worker",
            2,
        )
        .unwrap()
        .unwrap();
        assert!(brief.submit);
        assert_eq!(brief.message_id, id);
        assert_eq!(brief.parent, "lead-1@lead");
        registered_worker.registration = "replacement".into();
        assert!(answer(&mut destination, &id, &registered_worker, None, "wrong", 3).is_err());
        registered_worker.registration = "worker-registration".into();
        let completion =
            answer(&mut destination, &id, &registered_worker, None, "result", 3).unwrap();
        let mut result = Handback {
            launch_key: Some(OperationKey {
                operation_id: "op-1".into(),
            }),
            execution: Some(ExecutionRef {
                session: Some(SessionRef {
                    node: "worker".into(),
                    session_id: completion.session_id,
                }),
                generation: completion.generation,
                turn_id: None,
            }),
            brief: Some(BriefRef {
                authority_node: "lead".into(),
                message_id: id.clone(),
                body_digest: Sha256::digest(payload).to_vec(),
            }),
            reply_id: completion.reply_id,
            text: completion.text,
        };
        assert_eq!(
            join_remote_completion(&mut lead, "lead", "worker", &parent, &result, 4).unwrap(),
            Err(HandbackFailure::Stale),
            "a publisher cannot choose the execution before its launch receipt arrives"
        );
        assert_eq!(
            record_remote_execution(&mut lead, "lead", "worker", &parent, &result.lookup(), 4)
                .unwrap(),
            Ok(())
        );
        result.execution.as_mut().unwrap().generation += 1;
        assert_eq!(
            join_remote_completion(&mut lead, "lead", "worker", &parent, &result, 4).unwrap(),
            Err(HandbackFailure::Stale)
        );
        result.execution.as_mut().unwrap().generation -= 1;
        let mut successor = parent.clone();
        successor.registration = "new-lead".into();
        assert_eq!(
            join_remote_completion(&mut lead, "lead", "worker", &successor, &result, 4).unwrap(),
            Err(HandbackFailure::Denied)
        );
        assert_eq!(
            join_remote_completion(&mut lead, "lead", "worker", &parent, &result, 4).unwrap(),
            Ok(true)
        );
        drop(lead);
        drop(destination);
        let mut lead = Connection::open(lead_path).unwrap();
        let destination = Connection::open(worker_path).unwrap();
        assert_eq!(
            remote_completion(
                &destination,
                &result.lookup(),
                "lead",
                "worker",
                5,
                |_, _| false
            )
            .unwrap(),
            Err(HandbackFailure::Denied)
        );
        let recovered = remote_completion(
            &destination,
            &result.lookup(),
            "lead",
            "worker",
            5,
            |_, _| true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(recovered, result);
        assert_eq!(
            join_remote_completion(&mut lead, "lead", "worker", &parent, &recovered, 5).unwrap(),
            Ok(false)
        );
        assert_eq!(replies(&lead, &id, &parent, 0, 5).unwrap().len(), 1);
        let mut different = result.clone();
        different.reply_id.push('1');
        assert_eq!(
            join_remote_completion(&mut lead, "lead", "worker", &parent, &different, 5).unwrap(),
            Err(HandbackFailure::Conflict)
        );
        result.text.push('!');
        assert_eq!(
            join_remote_completion(&mut lead, "lead", "worker", &parent, &result, 5).unwrap(),
            Err(HandbackFailure::Conflict)
        );
    }

    #[test]
    fn purged_remote_brief_cannot_rebind_a_retained_launch() {
        let mut db = Connection::open_in_memory().unwrap();
        init(&db).unwrap();
        db.execute_batch(crate::session_launches::SCHEMA).unwrap();
        let mut parent = Endpoint {
            session: "lead".into(),
            harness: "remote".into(),
            registration: "original".into(),
        };
        let route = RemoteBinding {
            origin: "origin".into(),
            destination: "target".into(),
            operation: "dispatch".into(),
        };
        let id = reserve_remote(
            &mut db,
            parent.clone(),
            "codex".into(),
            route.clone(),
            "work",
            1,
            1,
        )
        .unwrap();
        db.execute("INSERT INTO session_launches(actor,operation_id,node,template_id,brief_present,brief,lead_address,intent_hash,state,session_id,generation,created_at)
            VALUES ('agent:lead@origin','dispatch','target','codex',1,'work','lead@origin','retained',2,'execution',1,1)",[]).unwrap();
        prepare(
            &mut db,
            "next",
            parent.clone(),
            "other".into(),
            "next",
            3,
            10,
        )
        .unwrap();
        assert_eq!(
            db.query_row(
                "SELECT COUNT(*) FROM executor_initial_briefs WHERE message_id=?1",
                [id],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        parent.registration = "replacement".into();
        assert!(
            reserve_remote(&mut db, parent, "codex".into(), route, "work", 4, 10).is_err(),
            "expired binding let a successor claim the original execution"
        );
    }

    #[test]
    fn managed_control_requires_the_attested_backend_and_current_thread() {
        let directory = tempfile::tempdir().unwrap();
        let expected_exe = directory.path().join("configured-codex");
        let other_exe = directory.path().join("other-codex");
        std::fs::write(&expected_exe, b"configured").unwrap();
        std::fs::write(&other_exe, b"other").unwrap();
        let mut db = Connection::open_in_memory().unwrap();
        crate::storage::init_db(&db).unwrap();
        let now = crate::storage::now_epoch_secs();
        let nonce = "012345678901234567890123456789ab";
        let mut request: Materialize = serde_json::from_value(serde_json::json!({
            "request_id": scoped_request("parent@fixture", "managed"),
            "team":"scout", "brief_digest":digest("brief"), "parent":"parent@fixture",
            "session":"session-1","generation":1,"nonce":nonce,"pane_pid":42,
            "backend_executable":other_exe,
        }))
        .unwrap();
        let parent = Endpoint {
            session: "parent".into(),
            harness: "claude".into(),
            registration: "parent-current".into(),
        };
        let worker = Endpoint {
            session: "worker-a".into(),
            harness: "codex".into(),
            registration: "codex:1".into(),
        };
        let process = WorkerProcess {
            pid: 42,
            start: "1".into(),
            boot: "boot".into(),
            control_socket: Some(directory.path().join("codex.sock")),
            executable: executable_identity(&expected_exe),
        };
        prepare(
            &mut db,
            &request.request_id,
            parent,
            "scout".into(),
            "brief",
            now,
            60,
        )
        .unwrap();
        assert!(materialize(
            &mut db,
            &request,
            worker.clone(),
            Some(process.clone()),
            "fixture",
            now
        )
        .is_err());
        request.backend_executable = Some(expected_exe);
        assert!(
            materialize(
                &mut db,
                &request,
                worker,
                Some(process.clone()),
                "fixture",
                now
            )
            .unwrap()
            .unwrap()
            .submit
        );
        db.execute(
            "INSERT INTO executor_launch_tags(nonce,address,harness,registration)
            VALUES (?1,'worker-a','codex','codex:2'), (?2,'worker-b','codex','codex:2')",
            params![nonce, "other-nonce"],
        )
        .unwrap();
        let mut root = crate::codex::CodexRootSnapshot {
            root_id: "worker-a".into(),
            codex_home: directory.path().into(),
            owner_boot_id: None,
            owner_uid: None,
            owner_pid: 42,
            owner_starttime: "1".into(),
            generation: 2,
            launch_label: Default::default(),
            label: String::new(),
            cwd: None,
            registered_at: now,
            rollout_dev: 1,
            rollout_ino: 2,
        };
        assert!(permits_managed_control(&db, &root, &process, nonce).unwrap());
        prepare(
            &mut db,
            &scoped_request("parent@fixture", "collect-expired-briefs"),
            Endpoint {
                session: "parent".into(),
                harness: "claude".into(),
                registration: "parent-current".into(),
            },
            "scout".into(),
            "new brief",
            now + 61,
            60,
        )
        .unwrap();
        let brief_exists: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM executor_initial_briefs WHERE message_id=?1)",
                [message_id(&request.request_id)],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!brief_exists, "the prior brief must have been collected");
        assert!(
            permits_managed_control(&db, &root, &process, nonce).unwrap(),
            "a live worker must remain reachable after its initial brief is collected"
        );
        root.root_id = "worker-b".into();
        assert!(!permits_managed_control(&db, &root, &process, nonce).unwrap());
        root.root_id = "worker-a".into();
        let mut replacement = process.clone();
        replacement.start = "2".into();
        assert!(!permits_managed_control(&db, &root, &replacement, nonce).unwrap());
        replacement = process;
        replacement.executable = executable_identity(&other_exe);
        assert!(!permits_managed_control(&db, &root, &replacement, nonce).unwrap());
        crate::storage::invalidate_codex_root(&db, "worker-a").unwrap();
        let binding_exists: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM managed_codex_relay WHERE address='worker-a')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!binding_exists, "revocation must remove the managed route");
    }

    #[test]
    fn handback_replays_one_owned_brief_after_restart_and_refuses_replacements() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("bus.sqlite");
        let mut db = Connection::open(&path).unwrap();
        crate::storage::init_db(&db).unwrap();
        let parent = Endpoint {
            session: "parent".into(),
            harness: "claude".into(),
            registration: "parent-current".into(),
        };
        let worker = Endpoint {
            session: "worker".into(),
            harness: "codex".into(),
            registration: "codex:3".into(),
        };
        let request_id = scoped_request("parent@fixture", "attempt");
        let id = prepare(
            &mut db,
            &request_id,
            parent.clone(),
            "scout".into(),
            "read files",
            10,
            60,
        )
        .unwrap();
        assert_eq!(
            prepare(
                &mut db,
                &request_id,
                parent.clone(),
                "scout".into(),
                "read files",
                11,
                60,
            )
            .unwrap(),
            id
        );
        assert!(prepare(
            &mut db,
            &request_id,
            parent.clone(),
            "scout".into(),
            "different",
            11,
            60,
        )
        .is_err());
        assert!(replies(&db, &id, &parent, 0, 11).unwrap().is_empty());

        let mut request = Materialize {
            request_id,
            team: "scout".into(),
            brief_digest: digest("read files"),
            parent: "wrong@fixture".into(),
            session: "session-1".into(),
            generation: 1,
            nonce: "a".repeat(32),
            pane_pid: 42,
            backend_executable: None,
        };
        assert!(materialize(&mut db, &request, worker.clone(), None, "fixture", 12).is_err());
        request.parent = "parent@fixture".into();
        let first = materialize(&mut db, &request, worker.clone(), None, "fixture", 12)
            .unwrap()
            .unwrap();
        assert_eq!(first.message_id, id);
        assert!(first.submit);
        assert!(
            crate::storage::get_message(&db, &id).unwrap().is_none(),
            "a rollback must not see a generic reply route"
        );
        drop(db);

        let mut db = Connection::open(&path).unwrap();
        crate::storage::init_db(&db).unwrap();
        let retry = materialize(&mut db, &request, worker.clone(), None, "fixture", 13)
            .unwrap()
            .unwrap();
        assert_eq!(retry.message_id, id);
        assert!(
            !retry.submit,
            "a lost permit cannot submit the prompt twice"
        );
        let mut replacement = worker.clone();
        replacement.registration = "codex:4".into();
        assert!(materialize(&mut db, &request, replacement.clone(), None, "fixture", 14).is_err());
        request.generation = 2;
        assert!(materialize(&mut db, &request, worker.clone(), None, "fixture", 14).is_err());
        assert!(answer(&mut db, &id, &replacement, None, "answer", 15).is_err());
        let mut other_worker = worker.clone();
        other_worker.session = "other-worker".into();
        assert!(answer(&mut db, &id, &other_worker, None, "answer", 15).is_err());
        let reply = answer(&mut db, &id, &worker, None, "answer", 15).unwrap();
        assert!(reply.completes);
        assert_eq!(reply.generation, 1);
        assert_eq!(reply.session_id, "session-1");
        assert_eq!(
            answer(&mut db, &id, &worker, None, "answer", 16).unwrap(),
            reply
        );
        assert!(answer(&mut db, &id, &worker, None, "different", 16).is_err());
        assert_eq!(replies(&db, &id, &parent, 0, 16).unwrap(), [reply]);
        assert!(replies(&db, &id, &parent, 1, 16).unwrap().is_empty());
        let mut takeover = parent.clone();
        takeover.registration = "parent-replaced".into();
        assert!(replies(&db, &id, &takeover, 0, 16).is_err());
        assert!(replies(&db, &id, &parent, 0, 71).is_err());

        // agy gives the same live process a new registration after daemon restart.
        let mut agy = Endpoint {
            session: "agy-worker".into(),
            harness: "agy".into(),
            registration: "before-restart".into(),
        };
        let process = WorkerProcess {
            pid: 42,
            start: "123".into(),
            boot: "boot".into(),
            control_socket: None,
            executable: None,
        };
        request.request_id = scoped_request("parent@fixture", "agy-attempt");
        request.generation = 1;
        let id = prepare(
            &mut db,
            &request.request_id,
            parent.clone(),
            "scout".into(),
            "read files",
            20,
            60,
        )
        .unwrap();
        assert!(
            materialize(
                &mut db,
                &request,
                agy.clone(),
                Some(process.clone()),
                "fixture",
                21
            )
            .unwrap()
            .unwrap()
            .submit
        );
        drop(db);
        let mut db = Connection::open(&path).unwrap();
        agy.registration = "after-restart".into();
        assert!(answer(&mut db, &id, &agy, Some(&process), "answer", 22).is_err());
        db.execute(
            "INSERT INTO executor_launch_tags(nonce,address,harness,registration) VALUES (?1,?2,?3,?4)",
            params![request.nonce, agy.session, agy.harness, agy.registration],
        ).unwrap();
        db.execute(
            "UPDATE executor_launch_tags SET nonce=?1 WHERE address=?2",
            params!["b".repeat(32), agy.session],
        )
        .unwrap();
        assert!(answer(&mut db, &id, &agy, Some(&process), "answer", 23).is_err());
        db.execute(
            "UPDATE executor_launch_tags SET nonce=?1 WHERE address=?2",
            params![request.nonce, agy.session],
        )
        .unwrap();
        let mut replacement = process.clone();
        for (pid, start, boot) in [
            (43, "123", "boot"),
            (42, "124", "boot"),
            (42, "123", "new-boot"),
        ] {
            replacement.pid = pid;
            replacement.start = start.into();
            replacement.boot = boot.into();
            assert!(answer(&mut db, &id, &agy, Some(&replacement), "answer", 23).is_err());
        }
        request.generation = 2;
        assert!(materialize(
            &mut db,
            &request,
            agy.clone(),
            Some(process.clone()),
            "fixture",
            23
        )
        .is_err());
        request.generation = 1;
        let nonce = std::mem::replace(&mut request.nonce, "b".repeat(32));
        assert!(materialize(
            &mut db,
            &request,
            agy.clone(),
            Some(process.clone()),
            "fixture",
            23
        )
        .is_err());
        request.nonce = nonce;
        assert!(
            !materialize(
                &mut db,
                &request,
                agy.clone(),
                Some(process.clone()),
                "fixture",
                24
            )
            .unwrap()
            .unwrap()
            .submit
        );
        let receipt = answer(&mut db, &id, &agy, Some(&process), "answer", 25).unwrap();
        assert!(receipt.completes);
        assert_eq!(
            answer(&mut db, &id, &agy, Some(&process), "answer", 26).unwrap(),
            receipt
        );
        assert_eq!(replies(&db, &id, &parent, 0, 26).unwrap(), [receipt]);
    }
}
