use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
use tokio::sync::broadcast;

use crate::error::AppError;
use crate::registry::{Session, SessionsQuery};
use crate::storage::{self, now_epoch_secs};

use crate::client::wire::SvcFrame;
pub use crate::client::wire::SvcRegisterRequest;

fn deliver_frame(
    db: &rusqlite::Connection,
    msg: &storage::SvcPendingMessage,
) -> Result<serde_json::Value, AppError> {
    let attachments = crate::attachments::list_rows(db, &msg.id)?
        .into_iter()
        .map(|row| row.attachment)
        .collect();
    Ok(serde_json::to_value(
        crate::client::wire::DeliveryFrame {
            message_id: msg.id.clone(),
            attachments,
            from_name: msg.from_name.clone(),
            text: msg.text.clone(),
            envelope: msg.envelope.clone(),
            origin: msg.origin.clone(),
            in_reply_to: msg.in_reply_to.clone(),
        }
        .envelope(),
    )
    .expect("serializable service delivery"))
}

#[derive(Debug, Clone)]
pub struct SvcSessionInfo {
    pub session_id: String,
    pub name: String,
    pub pid: u32,
    pub starttime: String,
    pub cwd: String,
    pub registered_at: i64,
    pub token: u64,
    pub liveness: Option<Arc<SvcLiveness>>,
}

#[derive(Debug)]
pub struct SvcLiveness {
    peer: crate::process::PeerCred,
    start: crate::process::StartTimeProbe,
    connected: AtomicBool,
    pub(crate) generation: Option<Arc<RegistrationGeneration>>,
}

#[derive(Debug)]
pub(crate) struct RegistrationGeneration {
    pub(crate) id: String,
    retired: tokio::sync::watch::Sender<bool>,
}

impl RegistrationGeneration {
    fn new() -> Self {
        Self {
            id: ulid::Ulid::new().to_string(),
            retired: tokio::sync::watch::channel(false).0,
        }
    }

    pub(crate) async fn retired(&self) {
        let mut rx = self.retired.subscribe();
        let _ = rx.wait_for(|retired| *retired).await;
    }

    pub(crate) async fn write<W: tokio::io::AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
        mut bytes: &[u8],
    ) -> std::io::Result<()> {
        let closed = || std::io::Error::new(std::io::ErrorKind::BrokenPipe, "registration retired");
        let write = async {
            while !bytes.is_empty() {
                let n = std::future::poll_fn(|cx| {
                    // Retirement takes the exclusive watch lock before publishing the replacement.
                    let retired = self.retired.borrow();
                    if *retired {
                        return std::task::Poll::Ready(Err(closed()));
                    }
                    std::pin::Pin::new(&mut *writer).poll_write(cx, bytes)
                })
                .await?;
                if n == 0 {
                    return Err(std::io::ErrorKind::WriteZero.into());
                }
                bytes = &bytes[n..];
            }
            Ok(())
        };
        tokio::select! {
            biased;
            _ = self.retired() => Err(closed()),
            result = write => result,
        }
    }
}

async fn write_registered<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    generation: Option<&RegistrationGeneration>,
    response: &serde_json::Value,
) -> std::io::Result<()> {
    let frame = format!("{response}\n");
    match generation {
        Some(generation) => generation.write(writer, frame.as_bytes()).await,
        None => writer.write_all(frame.as_bytes()).await,
    }
}

impl SvcLiveness {
    fn retire(&self) {
        if let Some(generation) = &self.generation {
            generation.retired.send_replace(true);
        }
        self.connected.store(false, Ordering::Release);
    }
}

#[derive(Debug, Clone)]
struct SvcPeerSnapshot {
    start: crate::process::StartTimeProbe,
}

fn probe_service_peer(
    proc_root: &Path,
    peer: &crate::process::PeerCred,
) -> Result<crate::process::StartTimeProbe, AppError> {
    use crate::process::StartTimeProbe;
    if peer.service_pin_liveness() == Some(false) {
        return Ok(StartTimeProbe::Gone);
    }
    if peer.is_unmapped() {
        return Ok(StartTimeProbe::Unavailable);
    }
    let start = crate::process::probe_starttime(proc_root, peer.pid_or_zero())
        .map_err(|error| AppError::Internal(format!("service start-time query failed: {error}")))?;
    Ok(if peer.service_pin_liveness() == Some(false) {
        StartTimeProbe::Gone
    } else {
        start
    })
}

impl SvcPeerSnapshot {
    fn capture(proc_root: &Path, peer: &crate::process::PeerCred) -> Result<Self, AppError> {
        let start = probe_service_peer(proc_root, peer)?;
        if start == crate::process::StartTimeProbe::Gone {
            return Err(AppError::NotFound("service process is gone".into()));
        }
        Ok(Self { start })
    }

    fn reconcile(&self, current: crate::process::StartTimeProbe) -> Result<Self, AppError> {
        use crate::process::StartTimeProbe;
        if current == StartTimeProbe::Gone {
            return Err(AppError::NotFound("service process is gone".into()));
        }
        if let (StartTimeProbe::Known(previous), StartTimeProbe::Known(now)) =
            (&self.start, &current)
        {
            if previous != now {
                return Err(AppError::NotRecipient(
                    "service process identity changed".into(),
                ));
            }
        }
        Ok(match current {
            StartTimeProbe::Known(_) => Self { start: current },
            _ => self.clone(),
        })
    }

    fn validate(
        &self,
        proc_root: &Path,
        peer: &crate::process::PeerCred,
    ) -> Result<Self, AppError> {
        self.reconcile(probe_service_peer(proc_root, peer)?)
    }

    fn token(&self) -> String {
        match &self.start {
            crate::process::StartTimeProbe::Known(token) => token.clone(),
            _ => "0".into(),
        }
    }
}

struct SvcRegistrationGuard {
    store: SvcStore,
    observer: Option<Arc<crate::observe::Observer>>,
    session_id: String,
    token: u64,
    liveness: Arc<SvcLiveness>,
}

impl Drop for SvcRegistrationGuard {
    fn drop(&mut self) {
        self.liveness.retire();
        if let Ok(mut store) = self.store.write() {
            if store
                .get(&self.session_id)
                .is_some_and(|info| info.token == self.token)
            {
                store.remove(&self.session_id);
                if let Some(observer) = &self.observer {
                    observer.signal_inventory();
                }
            }
        }
    }
}

type ServiceSessions = RwLock<HashMap<String, SvcSessionInfo>>;
type LeafAckWaits = Mutex<BTreeMap<String, Arc<tokio::time::Instant>>>;

#[derive(Clone, Default)]
pub struct SvcStore {
    sessions: Arc<ServiceSessions>,
    leaf_ack_waits: Arc<LeafAckWaits>,
}

impl std::ops::Deref for SvcStore {
    type Target = ServiceSessions;

    fn deref(&self) -> &Self::Target {
        &self.sessions
    }
}

pub fn new_svc_store() -> SvcStore {
    SvcStore::default()
}

const LEAF_ACK_STALL: Duration = Duration::from_secs(60);
const LEAF_ACK_POLL: Duration = Duration::from_millis(50);

impl SvcStore {
    pub(crate) fn stalled_leaf_ack_ages(&self, limit: usize) -> BTreeMap<String, u64> {
        let now = tokio::time::Instant::now();
        self.leaf_ack_waits
            .lock()
            .unwrap()
            .iter()
            .filter_map(|(hub, started)| {
                let elapsed = now.saturating_duration_since(**started);
                (elapsed >= LEAF_ACK_STALL).then(|| (hub.clone(), elapsed.as_secs()))
            })
            .take(limit)
            .collect()
    }
}

struct LeafAckWait<'a> {
    waits: &'a LeafAckWaits,
    hub: &'a str,
    started: Arc<tokio::time::Instant>,
}

impl Drop for LeafAckWait<'_> {
    fn drop(&mut self) {
        let mut waits = self.waits.lock().unwrap();
        if waits
            .get(self.hub)
            .is_some_and(|started| Arc::ptr_eq(started, &self.started))
        {
            waits.remove(self.hub);
        }
    }
}

async fn wait_for_leaf_service_ack(
    services: &SvcStore,
    db: &Mutex<rusqlite::Connection>,
    hub: &str,
    message_id: &str,
) {
    let started = Arc::new(tokio::time::Instant::now());
    services
        .leaf_ack_waits
        .lock()
        .unwrap()
        .insert(hub.to_owned(), started.clone());
    let _wait = LeafAckWait {
        waits: &services.leaf_ack_waits,
        hub,
        started: started.clone(),
    };
    let deadline = *started + LEAF_ACK_STALL;
    let mut warned = false;
    loop {
        let acked = db
            .lock()
            .ok()
            .is_some_and(|conn| storage::is_svc_message_acked(&conn, message_id).unwrap_or(false));
        if acked {
            return;
        }
        let now = tokio::time::Instant::now();
        if !warned && now >= deadline {
            tracing::warn!(
                message_id,
                hub,
                elapsed_secs = (now - *started).as_secs(),
                "Leaf inbox stalled waiting for service ACK"
            );
            warned = true;
        }
        let next_poll = now + LEAF_ACK_POLL;
        tokio::time::sleep_until(if warned {
            next_poll
        } else {
            next_poll.min(deadline)
        })
        .await;
    }
}

static NEXT_SVC_TOKEN: AtomicU64 = AtomicU64::new(1);

pub fn next_svc_token() -> u64 {
    NEXT_SVC_TOKEN.fetch_add(1, Ordering::Relaxed)
}

pub(crate) fn observe_svc_process(
    proc_root: &Path,
    info: &SvcSessionInfo,
) -> (&'static str, &'static str) {
    use crate::process::StartTimeProbe;
    let Some(witness) = &info.liveness else {
        return ("unknown", "missing_identity");
    };
    if !witness.connected.load(Ordering::Acquire) {
        return ("unknown", "missing_identity");
    }
    match probe_service_peer(proc_root, &witness.peer) {
        Ok(StartTimeProbe::Gone) => ("gone", "identity_gone"),
        Ok(StartTimeProbe::Unavailable) => ("unknown", "backend_unavailable"),
        Ok(StartTimeProbe::Known(current)) => match &witness.start {
            StartTimeProbe::Known(expected) if current == *expected => ("live", "identity_match"),
            StartTimeProbe::Known(_) => ("gone", "identity_mismatch"),
            _ => ("unknown", "missing_identity"),
        },
        Err(_) => ("unknown", "probe_error"),
    }
}

pub fn is_svc_session_alive(proc_root: &Path, info: &SvcSessionInfo) -> bool {
    use crate::process::StartTimeProbe;
    if let Some(witness) = &info.liveness {
        if !witness.connected.load(Ordering::Acquire) {
            return false;
        }
        return probe_service_peer(proc_root, &witness.peer).is_ok_and(|current| match current {
            StartTimeProbe::Gone => false,
            StartTimeProbe::Unavailable => true,
            StartTimeProbe::Known(_) => current == witness.start,
        });
    }
    matches!(crate::process::probe_starttime(proc_root, info.pid),
        Ok(StartTimeProbe::Known(token)) if info.starttime != "0" && token == info.starttime)
}

/// The one prefix entry: executor teammates, `team_<id>`.
pub const TEAM_PREFIX_KEY: &str = "team_*";

/// The executable trusted to register `name`. An exact `--svc-exe NAME=PATH` entry decides
/// alone, even when the peer's executable then fails to match it; only a name with no exact entry
/// consults the `team_*=PATH` entry, which covers `team_<id>` for a canonical teammate id and
/// nothing else. Trust here admits registration only; it names an executable, not an executor
/// generation.
pub fn trusted_executable<'a>(
    trusted_exes: &'a HashMap<String, PathBuf>,
    name: &str,
) -> Option<&'a PathBuf> {
    if let Some(path) = trusted_exes.get(name) {
        return Some(path);
    }
    name.strip_prefix("team_")
        .filter(|id| is_teammate_id(id))
        .and_then(|_| trusted_exes.get(TEAM_PREFIX_KEY))
}

/// A teammate id as the executor writes it: 16 bytes in unpadded lowercase RFC 4648 base32,
/// 26 characters whose last one carries no stray low bits.
pub fn is_teammate_id(id: &str) -> bool {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";
    let value = |b: u8| ALPHABET.iter().position(|&a| a == b);
    id.len() == 26
        && id.bytes().all(|b| value(b).is_some())
        && value(id.as_bytes()[25]).is_some_and(|v| v & 0b11 == 0)
}

/// Checks a `--svc-exe` key: an exact service name, or the literal `team_*`. Any other use of
/// `*` is refused.
pub fn validate_svc_exe_key(key: &str) -> Result<(), String> {
    if key == TEAM_PREFIX_KEY || !key.contains('*') {
        Ok(())
    } else {
        Err(format!(
            "{key}: the only prefix entry is {TEAM_PREFIX_KEY}, for executor teammates"
        ))
    }
}

pub fn verify_svc_process(
    proc_root: &Path,
    trusted_exes: &HashMap<String, PathBuf>,
    my_uid: u32,
    peer_uid: u32,
    peer_pid: u32,
    name: &str,
) -> Result<String, AppError> {
    let peer = crate::process::PeerCred::unpinned(peer_uid, peer_pid);
    verify_svc_process_peer(proc_root, trusted_exes, my_uid, &peer, name)
}

pub fn verify_svc_process_peer(
    proc_root: &Path,
    trusted_exes: &HashMap<String, PathBuf>,
    my_uid: u32,
    peer: &crate::process::PeerCred,
    name: &str,
) -> Result<String, AppError> {
    verify_service_uid(peer, my_uid)?;

    let trusted_path = match trusted_executable(trusted_exes, name) {
        Some(p) => p,
        None => {
            return Err(AppError::BadRequest(format!(
                "no trusted executable configured for service '{name}'"
            )));
        }
    };

    verify_executable_peer(proc_root, trusted_path, peer, name)
}

pub(crate) fn verify_team_executor_peer(
    proc_root: &Path,
    trusted_exes: &HashMap<String, PathBuf>,
    my_uid: u32,
    peer: &crate::process::PeerCred,
) -> Result<(), AppError> {
    verify_service_uid(peer, my_uid)?;
    let trusted = trusted_exes
        .get(TEAM_PREFIX_KEY)
        .ok_or_else(|| AppError::Denied("no trusted team executor executable configured".into()))?;
    verify_executable_peer(proc_root, trusted, peer, TEAM_PREFIX_KEY).map(|_| ())
}

fn verify_service_uid(peer: &crate::process::PeerCred, my_uid: u32) -> Result<(), AppError> {
    if peer.uid != my_uid {
        return Err(AppError::NotRecipient(format!(
            "peer UID {} does not match server UID {my_uid}",
            peer.uid
        )));
    }
    Ok(())
}

fn verify_executable_peer(
    proc_root: &Path,
    trusted_path: &Path,
    peer: &crate::process::PeerCred,
    name: &str,
) -> Result<String, AppError> {
    let peer_pid = peer.pid.unwrap_or(0);
    let exe = peer
        .exe_path(proc_root)
        .map_err(|e| AppError::NotFound(format!("process {peer_pid} exe not found: {e}")))?;

    let exe_canon = std::fs::canonicalize(&exe).unwrap_or_else(|_| exe.clone());
    let trusted_canon =
        std::fs::canonicalize(trusted_path).unwrap_or_else(|_| trusted_path.to_owned());

    if exe_canon != trusted_canon {
        return Err(AppError::BadRequest(format!(
            "peer process {peer_pid} executable does not match trusted executable for service '{name}'"
        )));
    }

    let starttime = peer.starttime(proc_root).map_err(|e| {
        AppError::Internal(format!("failed to read starttime for PID {peer_pid}: {e}"))
    })?;

    Ok(starttime)
}

pub fn list_svc_sessions(
    proc_root: &Path,
    store: &SvcStore,
    query: &SessionsQuery,
) -> Vec<Session> {
    let mut store_lock = store.write().unwrap();
    let mut dead = Vec::new();
    let mut sessions = Vec::new();

    for (id, info) in store_lock.iter() {
        if !is_svc_session_alive(proc_root, info) {
            dead.push(id.clone());
            continue;
        }
        let session = Session {
            session_id: info.session_id.clone(),
            name: Some(info.name.clone()),
            pid: info.pid,
            cwd: info.cwd.clone(),
            status: "idle".to_string(),
            kind: "daemon".to_string(),
            entrypoint: None,
            version: None,
            started_at: info.registered_at as u64,
            updated_at: info.registered_at as u64,
            harness: "svc".to_string(),
            registered: Some(true),
        };

        if let Some(ref q_status) = query.status {
            if session.status != *q_status {
                continue;
            }
        }
        sessions.push(session);
    }

    for d in dead {
        if let Some(live) = store_lock.remove(&d).and_then(|s| s.liveness) {
            live.retire();
        }
    }

    sessions
}

/// A leaf admits names at registration. Only a singleton has an implicit caller.
#[derive(Clone, Debug)]
pub struct LeafAdmission(Vec<String>);

impl LeafAdmission {
    pub fn new(principals: Vec<String>) -> Result<Self, AppError> {
        if principals.is_empty() {
            return Err(AppError::BadRequest("empty leaf admission set".into()));
        }
        if principals.len() > 1 {
            let mut seen = std::collections::HashSet::new();
            for principal in &principals {
                let name = principal.strip_prefix("svc:").ok_or_else(|| {
                    AppError::BadRequest(
                        "multiple leaf principals must be explicit svc: names".into(),
                    )
                })?;
                crate::claim::validate_service_name(name)?;
                if !seen.insert(name) {
                    return Err(AppError::BadRequest("duplicate leaf service".into()));
                }
            }
        }
        Ok(Self(principals))
    }

    pub fn single(&self) -> Option<&str> {
        match self.0.as_slice() {
            [only] => Some(only),
            _ => None,
        }
    }

    fn target(
        &self,
        msg: &crate::fed::FedInboxMessage,
        node: &str,
        peer: &str,
        db: &Mutex<rusqlite::Connection>,
    ) -> Result<String, AppError> {
        if let Some(single) = self.single() {
            return Ok(msg
                .to
                .clone()
                .unwrap_or_else(|| crate::surface::leaf_service_name(single).to_owned()));
        }
        let denied = || AppError::NotRecipient("no matching leaf service for this message".into());
        let target = msg
            .to
            .as_deref()
            .filter(|name| self.admits(name))
            .ok_or_else(denied)?;
        if let Some(parent_id) = &msg.in_reply_to {
            let conn = db.lock().map_err(|e| AppError::Internal(e.to_string()))?;
            let parent = storage::get_message(&conn, parent_id)
                .map_err(|e| AppError::Internal(e.to_string()))?
                .ok_or_else(denied)?;
            let matches = match storage::get_outbound(&conn, parent_id)
                .map_err(|e| AppError::Internal(e.to_string()))?
            {
                Some(route) => {
                    route.peer == peer
                        && parent.return_harness.as_deref() == Some("svc")
                        && parent
                            .return_host
                            .as_deref()
                            .is_none_or(|host| host == node)
                        && parent.return_session_id.as_deref() == Some(target)
                }
                None => {
                    parent.return_host.as_deref() == Some(peer)
                        && parent.recipient_harness == "svc"
                        && parent.session_id == target
                }
            };
            if !matches {
                return Err(denied());
            }
        }
        Ok(target.to_owned())
    }

    pub(crate) fn admits(&self, name: &str) -> bool {
        self.0
            .iter()
            .any(|p| crate::surface::leaf_service_name(p) == name)
    }
}

impl From<String> for LeafAdmission {
    fn from(value: String) -> Self {
        Self(vec![value])
    }
}

impl From<&str> for LeafAdmission {
    fn from(value: &str) -> Self {
        Self::from(value.to_owned())
    }
}

/// The live service named exactly `name`. A name is unique per node (A2).
pub fn resolve_svc_session(
    proc_root: &Path,
    store: &SvcStore,
    name: &str,
) -> Result<Option<Session>, AppError> {
    Ok(
        list_svc_sessions(proc_root, store, &SessionsQuery::default())
            .into_iter()
            .find(|s| s.session_id == name),
    )
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_svc_connection<
    R: tokio::io::AsyncBufRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
>(
    buf_reader: R,
    writer: W,
    state: Arc<crate::http::AppState>,
    trusted_svc_exes: &HashMap<String, PathBuf>,
    my_uid: u32,
    peer_uid: u32,
    peer_pid: u32,
    req: SvcRegisterRequest,
    leaf_mode: bool,
    leaf_principal: Option<String>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let peer = crate::process::PeerCred::unpinned(peer_uid, peer_pid);
    handle_svc_connection_peer(
        buf_reader,
        writer,
        state,
        trusted_svc_exes,
        my_uid,
        peer,
        req,
        leaf_mode,
        leaf_principal,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_svc_connection_peer<
    R: tokio::io::AsyncBufRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
>(
    buf_reader: R,
    writer: W,
    state: Arc<crate::http::AppState>,
    trusted_svc_exes: &HashMap<String, PathBuf>,
    my_uid: u32,
    peer: crate::process::PeerCred,
    req: SvcRegisterRequest,
    leaf_mode: bool,
    leaf_principal: Option<String>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    handle_svc_connection_captured(
        buf_reader,
        writer,
        state,
        trusted_svc_exes,
        my_uid,
        peer,
        req,
        leaf_mode,
        leaf_principal.map(LeafAdmission::from),
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_svc_connection_captured<
    R: tokio::io::AsyncBufRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
>(
    mut buf_reader: R,
    mut writer: W,
    state: Arc<crate::http::AppState>,
    trusted_svc_exes: &HashMap<String, PathBuf>,
    my_uid: u32,
    peer: crate::process::PeerCred,
    req: SvcRegisterRequest,
    leaf_mode: bool,
    leaf_principal: Option<LeafAdmission>,
    captured: Option<Result<SvcPeerSnapshot, AppError>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let peer_uid = peer.uid;
    let peer_pid = peer.pid.unwrap_or(0);
    let proc_root = state.agy_config.proc_root.clone();
    let store = state.svc_store.clone();
    let db = state.db.clone();
    let svc_notify_tx = state.svc_notify_tx.clone();
    let reply_ttl = state.reply_ttl;
    let raw_name = req.name.trim();
    let name = raw_name.to_string();
    if let Err(e) = crate::claim::validate_service_name(&name) {
        let err_resp = e.frame();
        let _ = writer.write_all(format!("{err_resp}\n").as_bytes()).await;
        return Err(e.into());
    }

    let multi = leaf_mode
        && leaf_principal
            .as_ref()
            .is_some_and(|a| a.single().is_none());
    let starttime = if leaf_mode {
        if !leaf_principal
            .as_ref()
            .is_some_and(|admission| admission.admits(&name))
        {
            let e = AppError::NotRecipient(format!(
                "service name '{raw_name}' does not match leaf principal"
            ));
            let err_resp = e.frame();
            let _ = writer.write_all(format!("{err_resp}\n").as_bytes()).await;
            return Err(e.into());
        }

        if peer_uid != my_uid {
            let e = AppError::NotRecipient(format!(
                "peer UID {peer_uid} does not match server UID {my_uid}"
            ));
            let err_resp = e.frame();
            let _ = writer.write_all(format!("{err_resp}\n").as_bytes()).await;
            return Err(e.into());
        }

        if peer.service_pin_liveness() == Some(false) {
            let e = AppError::NotFound(format!("peer process {peer_pid} is no longer alive"));
            let err_resp = e.frame();
            let _ = writer.write_all(format!("{err_resp}\n").as_bytes()).await;
            return Err(e.into());
        }

        let snapshot = match captured {
            Some(snapshot) => snapshot,
            None => SvcPeerSnapshot::capture(&proc_root, &peer),
        }
        .and_then(|snapshot| snapshot.validate(&proc_root, &peer));
        match snapshot {
            Ok(snapshot) => snapshot.token(),
            Err(error) => {
                let _ = writer
                    .write_all(format!("{}\n", error.frame()).as_bytes())
                    .await;
                return Err(error.into());
            }
        }
    } else {
        match verify_svc_process_peer(&proc_root, trusted_svc_exes, my_uid, &peer, &name) {
            Ok(st) => st,
            Err(e) => {
                let err_resp = e.frame();
                let _ = writer.write_all(format!("{err_resp}\n").as_bytes()).await;
                return Err(e.into());
            }
        }
    };

    let start_probe = if starttime == "0" {
        crate::process::StartTimeProbe::Unavailable
    } else {
        crate::process::StartTimeProbe::Known(starttime.clone())
    };
    let generation = multi.then(|| Arc::new(RegistrationGeneration::new()));
    let liveness = Arc::new(SvcLiveness {
        generation: generation.clone(),
        peer: peer.clone(),
        start: start_probe,
        connected: AtomicBool::new(true),
    });
    let session_id = name.clone();

    // Multi-service leaves bind each connection separately. Other processes retain XR4.
    let (name_conflict, other_svc_for_pid, my_token) = {
        let mut store_lock = store.write().unwrap();
        let name_conflict = store_lock.get(&session_id).is_some_and(|existing| {
            (existing.pid != peer_pid || existing.starttime != starttime)
                && is_svc_session_alive(&proc_root, existing)
        });
        let other_svc_for_pid = if name_conflict || multi {
            None
        } else {
            store_lock
                .values()
                .find(|existing| {
                    existing.session_id != session_id
                        && existing.pid == peer_pid
                        && existing.starttime == starttime
                        && is_svc_session_alive(&proc_root, existing)
                })
                .map(|existing| existing.session_id.clone())
        };
        let mut token_val = 0u64;
        if !name_conflict && other_svc_for_pid.is_none() {
            token_val = next_svc_token();
            let info = SvcSessionInfo {
                session_id: session_id.clone(),
                name: name.clone(),
                pid: peer_pid,
                starttime: starttime.clone(),
                cwd: req.cwd.unwrap_or_else(|| "/".to_string()),
                registered_at: now_epoch_secs(),
                token: token_val,
                liveness: Some(liveness.clone()),
            };
            if let Some(previous) = store_lock
                .get(&session_id)
                .and_then(|s| s.liveness.as_ref())
            {
                previous.retire();
            }
            store_lock.insert(session_id.clone(), info);
        }
        (name_conflict, other_svc_for_pid, token_val)
    };
    if name_conflict {
        let e = AppError::BadRequest(format!(
            "service '{session_id}' already has an active registration"
        ));
        let err_resp = e.frame();
        let _ = writer.write_all(format!("{err_resp}\n").as_bytes()).await;
        return Err(e.into());
    }
    if let Some(existing_svc) = other_svc_for_pid {
        let e = AppError::ProcessAlreadyRegistered(format!(
            "process {peer_pid} already holds active registration for service '{existing_svc}'"
        ));
        let err_resp = e.frame();
        let _ = writer.write_all(format!("{err_resp}\n").as_bytes()).await;
        return Err(e.into());
    }

    if let Ok(db) = state.db.lock() {
        if let Err(error) = crate::storage::reconcile_registered_label(&db, None, &session_id) {
            tracing::warn!(%error, "service alert reconciliation failed");
        }
    }
    let observer = crate::observe::for_db(&state.db);
    if let Some(observer) = &observer {
        observer.signal_inventory();
    }
    let _registration = SvcRegistrationGuard {
        observer,
        store: store.clone(),
        session_id: session_id.clone(),
        token: my_token,
        liveness,
    };

    // The registration's address, this node's name (AM-4), and the daemon's effective
    // limits in force (XR5): reply TTL, idempotency TTL, per-service queue cap, and
    // maximum message body size in BYTES (sourced from `state.max_body`).
    let reply_ttl_secs = state.reply_ttl.as_secs();
    let idempotency_ttl_secs = state.idempotency_ttl.as_secs();
    let svc_queue_cap = storage::svc_queue_cap_for_db(&state.db);
    let max_body_bytes = state.max_body;
    let mut capabilities = vec![
        crate::client::CAP_STRICT_SERVICE_SEND.to_owned(),
        crate::client::CAP_STRICT_ATTACHMENTS.to_owned(),
    ];
    if multi {
        capabilities.push(crate::client::CAP_LEAF_BINDING.to_owned());
    }
    let ok_resp = serde_json::to_value(crate::client::wire::Registration {
        status: "ok".to_owned(),
        address: format!("{session_id}@{}", state.node_name),
        node: state.node_name.clone(),
        reply_ttl_secs: Some(reply_ttl_secs),
        idempotency_ttl_secs: Some(idempotency_ttl_secs),
        svc_queue_cap: Some(svc_queue_cap),
        max_body_bytes: Some(max_body_bytes),
        max_attachment_bytes: Some(state.max_attachment_bytes),
        capabilities,
        registration_id: generation.as_ref().map(|g| g.id.clone()),
    })?;
    write_registered(&mut writer, generation.as_deref(), &ok_resp).await?;

    // Handle commands from daemon
    let mut byte_buf = Vec::new();
    let max_frame = 65536 * 6 + 4096;
    let current = || {
        !multi
            || store.read().is_ok_and(|registry| {
                registry
                    .get(&session_id)
                    .is_some_and(|s| s.token == my_token && is_svc_session_alive(&proc_root, s))
            })
    };
    let mut in_flight: std::collections::HashSet<String> = std::collections::HashSet::new();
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
            let _ = write_registered(&mut writer, generation.as_deref(), &err).await;
            break;
        }
        if !byte_buf.ends_with(b"\n") {
            break;
        }

        let line = match std::str::from_utf8(&byte_buf) {
            Ok(s) => s,
            Err(_) => {
                let err = serde_json::json!({ "status": "error", "detail": "invalid utf-8" });
                let _ = write_registered(&mut writer, generation.as_deref(), &err).await;
                break;
            }
        };

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let cmd: SvcFrame = match crate::surface::parse_frame(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err = e.frame();
                write_registered(&mut writer, generation.as_deref(), &err).await?;
                continue;
            }
        };

        if !current() {
            return Err(AppError::NotRecipient("service registration replaced".into()).into());
        }
        match cmd {
            SvcFrame::Poll { wait_secs } => {
                let wait_secs = wait_secs.unwrap_or(30).min(60);

                // Run TTL purge on queue
                {
                    if let Ok(conn) = db.lock() {
                        let _ = storage::purge_svc_messages(&conn, reply_ttl.as_secs());
                    }
                }

                // Subscribe before checking DB to prevent race condition
                let mut rx = svc_notify_tx.subscribe();

                let pending = {
                    let conn = db.lock().unwrap();
                    storage::get_next_pending_svc_message_excluding(&conn, &session_id, &in_flight)?
                };

                if let Some(msg) = pending {
                    let resp = deliver_frame(&db.lock().unwrap(), &msg)?;
                    write_registered(&mut writer, generation.as_deref(), &resp).await?;
                    in_flight.insert(msg.id);
                } else if wait_secs == 0 {
                    let resp = serde_json::json!({ "action": "timeout" });
                    write_registered(&mut writer, generation.as_deref(), &resp).await?;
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

                    let wait = tokio::time::timeout(Duration::from_secs(wait_secs), wait_fut);
                    if let Some(generation) = &generation {
                        let disconnected = async {
                            if let Ok(bytes) = buf_reader.fill_buf().await {
                                if !bytes.is_empty() {
                                    // Pipelined commands belong to the next read.
                                    std::future::pending::<()>().await;
                                }
                            }
                        };
                        tokio::select! {
                            _ = generation.retired() => return Ok(()),
                            _ = disconnected => return Ok(()),
                            _ = wait => (),
                        }
                    } else {
                        let _ = wait.await;
                    }

                    if !current() {
                        return Err(
                            AppError::NotRecipient("service registration replaced".into()).into(),
                        );
                    }
                    let pending_after = {
                        let conn = db.lock().unwrap();
                        storage::get_next_pending_svc_message_excluding(
                            &conn,
                            &session_id,
                            &in_flight,
                        )?
                    };

                    if let Some(msg) = pending_after {
                        let resp = deliver_frame(&db.lock().unwrap(), &msg)?;
                        write_registered(&mut writer, generation.as_deref(), &resp).await?;
                        in_flight.insert(msg.id);
                    } else {
                        let resp = serde_json::json!({ "action": "timeout" });
                        write_registered(&mut writer, generation.as_deref(), &resp).await?;
                    }
                }
            }
            SvcFrame::Ack { message_id } => {
                {
                    let conn = db.lock().unwrap();
                    let _ = crate::observe_effects::autocommit_registered(
                        &conn,
                        |observed_connection| {
                            crate::storage::ack_svc_message(
                                observed_connection,
                                &session_id,
                                &message_id,
                            )
                        },
                    );
                }
                in_flight.remove(&message_id);
                let resp = serde_json::json!({ "status": "ok" });
                write_registered(&mut writer, generation.as_deref(), &resp).await?;
            }
            SvcFrame::Reply {
                message_id,
                text,
                idempotency_key,
                attachments,
            } => {
                let caller = crate::surface::service_session(&name);
                let resp = match crate::surface::reply_with_attachments(
                    &state,
                    &caller,
                    &message_id,
                    &text,
                    idempotency_key.as_deref(),
                    &attachments,
                )
                .await
                {
                    Ok(reply) => serde_json::json!({
                        "status": "ok",
                        "messageId": reply.pushed_message_id,
                    }),
                    Err(e) => e.frame(),
                };
                write_registered(&mut writer, generation.as_deref(), &resp).await?;
            }
        }
    }

    Ok(())
}

pub const REGISTER_INITIAL_MAX_BYTES: usize = 65536;
pub const REGISTER_INITIAL_TIMEOUT: Duration = Duration::from_secs(30);

/// Reads the initial newline-delimited registration frame with a byte cap and a timeout,
/// shared by `run_register_server` and `run_leaf_register_server` (XB2 F6).
pub async fn read_initial_register_line<R, W>(
    buf_reader: &mut tokio::io::BufReader<R>,
    writer: &mut W,
    max_frame: usize,
    timeout_dur: Duration,
) -> Option<String>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut byte_buf = Vec::new();
    let read_res = tokio::time::timeout(
        timeout_dur,
        buf_reader
            .take((max_frame + 1) as u64)
            .read_until(b'\n', &mut byte_buf),
    )
    .await;

    let n = match read_res {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => {
            tracing::warn!("register.sock read error: {e}");
            return None;
        }
        Err(_) => {
            tracing::warn!("register.sock connection timed out waiting for initial frame");
            return None;
        }
    };

    if n == 0 {
        return None;
    }

    if byte_buf.len() > max_frame || (n >= max_frame && !byte_buf.ends_with(b"\n")) {
        let err = serde_json::json!({
            "status": "error",
            "detail": "frame exceeds maximum allowed size"
        });
        let _ = writer.write_all(format!("{err}\n").as_bytes()).await;
        return None;
    }

    if !byte_buf.ends_with(b"\n") {
        return None;
    }

    match std::str::from_utf8(&byte_buf) {
        Ok(s) => Some(s.to_string()),
        Err(_) => {
            let err = serde_json::json!({
                "status": "error",
                "detail": "invalid utf-8"
            });
            let _ = writer.write_all(format!("{err}\n").as_bytes()).await;
            None
        }
    }
}

pub fn bind_leaf_register_listener(
    sock_path: &Path,
    my_uid: u32,
) -> std::io::Result<tokio::net::UnixListener> {
    if let Some(parent) = sock_path.parent() {
        crate::agent::ensure_secure_socket_dir(parent, my_uid).map_err(std::io::Error::other)?;
    }
    if sock_path.exists() {
        let _ = std::fs::remove_file(sock_path);
    }

    let listener = crate::agent::bind_private_socket(sock_path)?;

    tracing::info!(path = %sock_path.display(), "bound leaf register socket (mode 0600)");
    Ok(listener)
}

#[allow(clippy::too_many_arguments)]
pub async fn run_leaf_register_server(
    sock_path: PathBuf,
    state: Arc<crate::http::AppState>,
    my_uid: u32,
    leaf_principal: impl Into<LeafAdmission>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let listener = bind_leaf_register_listener(&sock_path, my_uid)?;
    run_leaf_register_server_with_listener(listener, state, my_uid, leaf_principal).await
}

#[allow(clippy::too_many_arguments)]
pub async fn run_leaf_register_server_with_listener(
    listener: tokio::net::UnixListener,
    state: Arc<crate::http::AppState>,
    my_uid: u32,
    leaf_principal: impl Into<LeafAdmission>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let leaf_principal = leaf_principal.into();
    if let Some(leaf_principal) = leaf_principal.single().filter(|p| !p.starts_with("svc:")) {
        tracing::warn!(
            "this leaf has a bare principal '{leaf_principal}'. Strict service delivery to it will be refused. If it serves a service, use --leaf-principal svc:{leaf_principal}"
        );
    }
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(conn) => conn,
            Err(e) => {
                tracing::warn!("leaf register accept error: {e}");
                continue;
            }
        };

        let peer = match crate::process::peer_cred(&stream) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!("failed to get peer cred: {e}");
                continue;
            }
        };

        let captured = SvcPeerSnapshot::capture(&state.agy_config.proc_root, &peer);
        let state_clone = state.clone();
        let leaf_principal_clone = leaf_principal.clone();

        tokio::spawn(async move {
            let (reader, mut writer) = stream.into_split();
            let mut buf_reader = tokio::io::BufReader::new(reader);
            let Some(line) = read_initial_register_line(
                &mut buf_reader,
                &mut writer,
                REGISTER_INITIAL_MAX_BYTES,
                REGISTER_INITIAL_TIMEOUT,
            )
            .await
            else {
                return;
            };

            let val: serde_json::Value = match serde_json::from_str(&line) {
                Ok(v) => v,
                Err(e) => {
                    let err = serde_json::json!({ "status": "error", "detail": format!("invalid json: {e}") });
                    let _ = writer.write_all(format!("{err}\n").as_bytes()).await;
                    return;
                }
            };

            let req: SvcRegisterRequest = match serde_json::from_value(val) {
                Ok(r) => r,
                Err(e) => {
                    let err = serde_json::json!({ "status": "error", "detail": format!("invalid svc registration: {e}") });
                    let _ = writer.write_all(format!("{err}\n").as_bytes()).await;
                    return;
                }
            };

            let empty_map = HashMap::new();
            if let Err(e) = handle_svc_connection_captured(
                buf_reader,
                writer,
                state_clone,
                &empty_map,
                my_uid,
                peer,
                req,
                true,
                Some(leaf_principal_clone),
                Some(captured),
            )
            .await
            {
                tracing::warn!("leaf svc connection ended: {e}");
            }
        });
    }
}

/// How long a pulled reply defers to an outbound reply poller that has recorded it but
/// not pushed it. That window is a local insert; a record older than this is an orphan.
const LEAF_REPLY_IN_FLIGHT_SECS: i64 = 60;

async fn retry_ack_with_backoff<F, Fut>(peer_name: &str, message_id: &str, context: &str, mut op: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<(), AppError>>,
{
    let mut backoff =
        crate::backoff::Backoff::new(Duration::from_millis(100), Duration::from_millis(5000));
    loop {
        match op().await {
            Ok(()) => break,
            Err(e) => {
                tracing::warn!(
                    "Failed to ack {context} {message_id} to hub {peer_name}: {e}, retrying"
                );
                tokio::time::sleep(backoff.delay()).await;
            }
        }
    }
}

async fn ack_federated_inbox_with_backoff(
    fed_state: &crate::fed::FedState,
    peer_name: &str,
    message_id: &str,
    context: &str,
) {
    retry_ack_with_backoff(peer_name, message_id, context, || {
        crate::fed::ack_federated_inbox(fed_state, peer_name, message_id)
    })
    .await;
}

pub async fn run_leaf_inbox_task(
    fed_state: Arc<crate::fed::FedState>,
    peer_name: String,
    leaf_principal: String,
    db: Arc<Mutex<rusqlite::Connection>>,
    svc_notify_tx: broadcast::Sender<String>,
) {
    run_leaf_inbox(
        fed_state,
        peer_name,
        leaf_principal.into(),
        db,
        svc_notify_tx,
    )
    .await
}

pub(crate) async fn run_leaf_inbox(
    fed_state: Arc<crate::fed::FedState>,
    peer_name: String,
    admission: LeafAdmission,
    db: Arc<Mutex<rusqlite::Connection>>,
    svc_notify_tx: broadcast::Sender<String>,
) {
    let mut backoff =
        crate::backoff::Backoff::new(Duration::from_millis(100), Duration::from_millis(5000));
    let wait_secs = 30u64;
    let control_worker = crate::fed::spawn_control_worker(fed_state.clone(), peer_name.clone());

    loop {
        crate::fed::test_hold("leaf-pull").await;
        if !fed_state
            .current_peers()
            .get(&peer_name)
            .is_some_and(|p| p.polls_inbox(true))
        {
            return;
        }
        #[cfg(any(test, feature = "test-hooks"))]
        if std::env::var_os("XMSG_TEST_HOLD_DIR").is_some() {
            tracing::info!(peer = %peer_name, "leaf inbox pull started");
        }
        match crate::fed::get_federated_messages(
            &fed_state,
            &peer_name,
            wait_secs,
            control_worker.legacy(),
        )
        .await
        {
            Ok(Some(crate::fed::FedInboxItem::Observe { .. })) => {}
            Ok(Some(crate::fed::FedInboxItem::Attachment {
                query,
                item_id,
                index,
                offset,
                length,
            })) => {
                let fs = fed_state.clone();
                let peer = peer_name.clone();
                tokio::spawn(async move {
                    crate::fed::answer_attachment_query(
                        &fs, &peer, &query, &item_id, index, offset, length,
                    )
                    .await;
                });
            }
            Ok(Some(crate::fed::FedInboxItem::List {
                query,
                v,
                read_only,
                origin,
                filter,
            })) => {
                backoff.reset();
                crate::fed::answer_list_query_mode(
                    &fed_state,
                    &peer_name,
                    &query,
                    v.unwrap_or(1),
                    read_only,
                    origin.as_deref(),
                    filter.as_ref(),
                )
                .await;
            }
            Ok(Some(crate::fed::FedInboxItem::Message(msg))) => {
                #[cfg(any(test, feature = "test-hooks"))]
                if std::env::var_os("XMSG_TEST_HOLD_DIR").is_some() {
                    tracing::info!(peer = %peer_name, message_id = %msg.id, "fed inbox response received");
                }
                let target_session_id = match crate::fed::validate_pulled_message(&msg).and_then(
                    |()| {
                        let target =
                            admission.target(&msg, &fed_state.node_name, &peer_name, &db)?;
                        crate::fed::check_received_refs(&fed_state, &msg.id, &msg.attachments)?;
                        Ok(target)
                    },
                ) {
                    Ok(target) => target,
                    Err(e) => {
                        if matches!(e, AppError::Internal(_)) {
                            tracing::warn!(
                                peer = %peer_name,
                                "could not check pulled attachment refs: {e}; backing off without acking hub"
                            );
                            tokio::time::sleep(backoff.delay()).await;
                            continue;
                        }
                        tracing::warn!(
                            peer = %peer_name,
                            "rejecting malformed message pulled from hub on leaf: {e}"
                        );
                        if !msg.id.is_empty()
                            && msg.id.len() <= 128
                            && !msg.id.contains('/')
                            && !msg.id.contains(char::is_control)
                            && !msg.id.contains(char::is_whitespace)
                        {
                            let _ =
                                crate::fed::ack_federated_inbox(&fed_state, &peer_name, &msg.id)
                                    .await;
                        }
                        continue;
                    }
                };
                backoff.reset();
                let service_only = msg.v == Some(crate::fed::SERVICE_ONLY_WIRE_VERSION);
                // Replies go back to the hub this message came from (A-2).
                let ret_host = peer_name.clone();

                // F1 (liveness): If target is not the leaf principal (or a strict service send
                // targets a non-service leaf), do not enqueue it locally. Ack at the hub and
                // reply not_found to the sender.
                let rejection = admission.single().and_then(|leaf_principal| {
                    let leaf_name = crate::surface::leaf_service_name(leaf_principal);
                    if target_session_id != leaf_name {
                        tracing::warn!(
                            "message {} target '{target_session_id}' does not match leaf principal '{leaf_principal}'; rejecting and acking at hub",
                            msg.id
                        );
                        Some((leaf_name, format!("{target_session_id} is not served by this leaf")))
                    } else if service_only && !leaf_principal.starts_with("svc:") {
                        let detail = format!(
                            "recipient {leaf_name}@{} is a bare principal, not a registered service. Strict service delivery requires --leaf-principal svc:{leaf_name}",
                            fed_state.node_name
                        );
                        tracing::warn!("message {} rejected and acking at hub: {detail}", msg.id);
                        Some((leaf_name, detail))
                    } else {
                        None
                    }
                });
                if let Some((leaf_name, detail)) = rejection {
                    let replier = storage::Origin::service(leaf_name, &fed_state.node_name);

                    let reply_text = serde_json::json!({
                        "error": "not_found",
                        "detail": detail,
                    })
                    .to_string();

                    let reply_envelope = crate::fed::FedReplyEnvelope {
                        attachments: vec![],
                        v: crate::fed::WIRE_VERSION,
                        id: ulid::Ulid::new().to_string(),
                        in_reply_to: msg.id.clone(),
                        replier,
                        text: reply_text,
                        created_at: storage::now_epoch_secs(),
                    };

                    if let Err(error) =
                        crate::fed::send_federated_reply(&fed_state, &ret_host, &reply_envelope)
                            .await
                    {
                        tracing::warn!(
                            code = error.code().1,
                            "leaf rejection notice could not be sent"
                        );
                    }

                    ack_federated_inbox_with_backoff(
                        &fed_state,
                        &peer_name,
                        &msg.id,
                        "rejected message",
                    )
                    .await;
                    continue;
                }

                // A12: one render, from the origin the hub attests.
                let from_name = msg
                    .origin
                    .render(fed_state.current_peers().display_name(&msg.origin.node));
                // A sender with an inbox gets its reply pushed back through the hub.
                let (return_harness, return_session_id) = match msg.origin.key() {
                    Some(key) => (
                        Some(
                            (if msg.origin.service.is_some() {
                                "svc"
                            } else {
                                "fed"
                            })
                            .to_string(),
                        ),
                        Some(key.to_string()),
                    ),
                    None => (None, None),
                };

                let ref_part = match msg.origin.machine_ref() {
                    Some(r) => format!(" ref={r}"),
                    None => String::new(),
                };
                let envelope = if msg.in_reply_to.is_some() {
                    format!(
                        "[xmsg] reply from={}{ref_part} message_id={} — to continue, reply to {} (tools: send, reply, list, replies)\n\n{}",
                        from_name, msg.id, msg.id, msg.body
                    )
                } else {
                    format!(
                        "[xmsg] from={}{ref_part} message_id={} — reply with the xmsg reply tool (tools: send, reply, list, replies)\n\n{}",
                        from_name, msg.id, msg.body
                    )
                };

                let mut msg_record = storage::MessageRecord {
                    id: msg.id.clone(),
                    created_at: storage::now_epoch_secs(),
                    session_id: target_session_id.clone(),
                    from_name: from_name.clone(),
                    bytes: msg.body.len(),
                    // `delivered` once the service acks it: `storage::ack_svc_message`.
                    outcome: "queued".to_string(),
                    recipient_harness: "svc".to_string(),
                    return_harness,
                    return_session_id,
                    thread_id: msg.id.clone(),
                    return_host: Some(ret_host),
                };

                let svc_msg = storage::SvcPendingMessage {
                    id: msg.id.clone(),
                    session_id: target_session_id.clone(),
                    created_at: storage::now_epoch_secs(),
                    from_name,
                    bytes: msg.body.len(),
                    text: msg.body.clone(),
                    envelope,
                    delivered_at: None,
                    origin: msg.origin.clone(),
                    in_reply_to: msg.in_reply_to.clone(),
                };

                // F2 (no silent loss or spin): propagate storage errors, do not ack hub, back off and repoll
                #[cfg(any(test, feature = "test-hooks"))]
                if std::env::var_os("XMSG_TEST_HOLD_DIR").is_some() {
                    tracing::info!(peer = %peer_name, message_id = %msg.id, "leaf inbox store attempt");
                }
                let store_res = (|| -> Result<(bool, bool), AppError> {
                    let cap = storage::svc_queue_cap_for_db(&db);
                    let conn = db.lock().map_err(|e| AppError::Internal(e.to_string()))?;
                    if let Some(ref irt) = msg.in_reply_to {
                        if let Ok(Some(orig)) = storage::get_message(&conn, irt) {
                            msg_record.thread_id = orig.thread_id;
                        } else {
                            msg_record.thread_id = irt.clone();
                        }
                    }
                    let tx = crate::observe_effects::transaction(&db, &conn)
                        .map_err(|e| AppError::Internal(e.to_string()))?;
                    let existed_before = storage::has_svc_message(&tx, &msg.id)
                        .map_err(|e| AppError::Internal(e.to_string()))?;
                    let mut stale_poller_record = false;
                    if let Some(existing) = storage::get_message(&tx, &msg.id)
                        .map_err(|e| AppError::Internal(e.to_string()))?
                    {
                        // A reply the outbound poller has recorded but not yet pushed is
                        // still undecided: retry, so it is not taken for an acked replay.
                        // Past the bound the poller is gone (killed between record and
                        // push): replace its record and queue the reply here.
                        if !existed_before && msg.in_reply_to.is_some() {
                            let pushed = storage::get_reply_by_pushed_id(&tx, &msg.id)
                                .map_err(|e| AppError::Internal(e.to_string()))?
                                .is_some_and(|r| r.push_outcome.as_deref() == Some("pushed"));
                            if !pushed {
                                if storage::now_epoch_secs() - existing.created_at
                                    < LEAF_REPLY_IN_FLIGHT_SECS
                                {
                                    return Err(AppError::ServiceUnavailable(
                                        "reply is in flight on the outbound reply poller"
                                            .to_string(),
                                    ));
                                }
                                stale_poller_record = true;
                            }
                        }
                        if !stale_poller_record {
                            // A replay can outlive its service row when the hub misses our ACK.
                            let already_acked = !existed_before
                                || storage::is_svc_message_acked(&tx, &msg.id)
                                    .map_err(|e| AppError::Internal(e.to_string()))?;
                            return Ok((already_acked, false));
                        }
                    }
                    crate::fed::received_refs(
                        &fed_state,
                        &tx,
                        &msg.id,
                        &msg.attachments,
                        &peer_name,
                        "",
                        msg_record.created_at,
                    )?;
                    if stale_poller_record {
                        storage::upsert_message(&tx, &msg_record)
                    } else {
                        storage::insert_message(&tx, &msg_record)
                    }
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                    let queued =
                        storage::insert_svc_message_with_expiry(&tx, &svc_msg, cap, msg.expires_at)
                            .map_err(|e| AppError::Internal(e.to_string()))?;
                    if !queued {
                        return Err(AppError::ServiceUnavailable(
                            "svc message queue is full".to_string(),
                        ));
                    }
                    if let Some(ref irt) = msg.in_reply_to {
                        if storage::get_reply_by_pushed_id(&tx, &msg.id)
                            .map_err(|e| AppError::Internal(e.to_string()))?
                            .is_none()
                        {
                            let _ = storage::insert_reply(
                                &tx,
                                irt,
                                if admission.single().is_none() {
                                    msg.origin.key().unwrap_or("anon")
                                } else {
                                    &target_session_id
                                },
                                &msg.body,
                                Some("pushed"),
                                Some(&msg.id),
                            );
                        } else if stale_poller_record {
                            // The orphan's row would read as in flight on a later replay.
                            storage::update_reply_push_outcome(&tx, &msg.id, "pushed")
                                .map_err(|e| AppError::Internal(e.to_string()))?;
                        }
                    }
                    let is_acked = storage::is_svc_message_acked(&tx, &msg.id)
                        .map_err(|e| AppError::Internal(e.to_string()))?;
                    tx.commit().map_err(|e| AppError::Internal(e.to_string()))?;
                    Ok((is_acked, !existed_before))
                })();

                let (already_acked, newly_queued) = match store_res {
                    Ok(res) => res,
                    Err(e) => {
                        tracing::error!(
                            "Failed to store message {} locally: {e}; backing off without acking hub",
                            msg.id
                        );
                        tokio::time::sleep(backoff.delay()).await;
                        continue;
                    }
                };

                if newly_queued {
                    let _ = svc_notify_tx.send(target_session_id.clone());
                }

                if !already_acked {
                    let ack =
                        wait_for_leaf_service_ack(&fed_state.svc_store, &db, &peer_name, &msg.id);
                    let legacy_controls = async {
                        loop {
                            if !control_worker.legacy() {
                                tokio::time::sleep(Duration::from_millis(50)).await;
                                continue;
                            }
                            let delay = control_worker.legacy_delay();
                            if !delay.is_zero() {
                                tokio::time::sleep(delay).await;
                                continue;
                            }
                            if let Ok(Some(item)) =
                                crate::fed::get_federated_inbox(&fed_state, &peer_name, 0).await
                            {
                                crate::fed::spawn_control_answer(&fed_state, &peer_name, item);
                            }
                        }
                    };
                    tokio::select! {_ = ack=>{}, _ = legacy_controls=>{}}
                }

                ack_federated_inbox_with_backoff(&fed_state, &peer_name, &msg.id, "message").await;
            }
            Ok(None) => {
                backoff.reset();
            }
            Err(AppError::OpDenied(_) | AppError::Denied(_) | AppError::UnknownPeer(_)) => return,
            Err(e) => {
                tracing::warn!("Leaf inbox poll error for peer {}: {e}", peer_name);
                tokio::time::sleep(backoff.delay()).await;
            }
        }
    }
}

#[cfg(test)]
mod liveness_tests {
    use super::*;

    #[test]
    fn unavailable_query_is_not_a_known_token_mismatch() {
        use crate::process::StartTimeProbe;
        let known = SvcPeerSnapshot {
            start: StartTimeProbe::Known("123".into()),
        };
        assert_eq!(
            known.reconcile(StartTimeProbe::Unavailable).unwrap().start,
            known.start
        );
        let portable = SvcPeerSnapshot {
            start: StartTimeProbe::Unavailable,
        };
        assert_eq!(
            portable
                .reconcile(StartTimeProbe::Known("123".into()))
                .unwrap()
                .start,
            known.start
        );
        assert!(known.reconcile(StartTimeProbe::Gone).is_err());
    }

    #[test]
    fn stale_start_token_is_refused() {
        let peer =
            crate::process::PeerCred::unpinned(unsafe { libc::geteuid() }, std::process::id());
        let root = Path::new(crate::process::LIVE_PROC_ROOT);
        let actual = SvcPeerSnapshot::capture(root, &peer).unwrap();
        assert!(
            matches!(actual.start, crate::process::StartTimeProbe::Known(_)),
            "native token positive control"
        );
        let stale = SvcPeerSnapshot {
            start: crate::process::StartTimeProbe::Known("not-the-native-token".into()),
        };
        assert!(
            stale.validate(root, &peer).is_err(),
            "stale token must not acquire a new registration"
        );
        assert!(actual.validate(root, &peer).is_ok());
    }
}

#[cfg(test)]
mod process_observation_tests {
    use super::*;

    fn info() -> SvcSessionInfo {
        let pid = std::process::id();
        let start =
            crate::process::starttime(Path::new(crate::process::LIVE_PROC_ROOT), pid).unwrap();
        SvcSessionInfo {
            session_id: "observed-service".into(),
            name: "observed-service".into(),
            pid,
            starttime: start.clone(),
            cwd: "/".into(),
            registered_at: 1,
            token: 1,
            liveness: Some(Arc::new(SvcLiveness {
                generation: None,
                peer: crate::process::PeerCred::unpinned(crate::agent::current_uid(), pid),
                start: crate::process::StartTimeProbe::Known(start),
                connected: AtomicBool::new(true),
            })),
        }
    }

    #[test]
    fn service_process_observation_uses_only_the_retained_witness() {
        let mut info = info();
        let proc_root = Path::new(crate::process::LIVE_PROC_ROOT);
        assert_eq!(
            observe_svc_process(proc_root, &info),
            ("live", "identity_match")
        );
        info.liveness
            .as_ref()
            .unwrap()
            .connected
            .store(false, Ordering::Release);
        assert_eq!(
            observe_svc_process(proc_root, &info),
            ("unknown", "missing_identity")
        );
        info.liveness = None;
        assert_eq!(
            observe_svc_process(proc_root, &info),
            ("unknown", "missing_identity")
        );
    }

    #[test]
    fn service_process_observation_does_not_promote_unavailable_probes() {
        let info = info();
        let root = tempfile::tempdir().unwrap();
        assert_eq!(
            observe_svc_process(root.path(), &info),
            ("unknown", "backend_unavailable")
        );
        assert!(info
            .liveness
            .as_ref()
            .unwrap()
            .connected
            .load(Ordering::Acquire));
    }
}
pub(crate) fn strict_registration_connected(info: &SvcSessionInfo) -> bool {
    info.liveness
        .as_ref()
        .is_some_and(|witness| witness.connected.load(Ordering::Acquire))
}

#[cfg(test)]
mod leaf_ack_tests {
    use super::*;
    use std::future::{poll_fn, Future};
    use std::pin::Pin;
    use std::task::Poll;
    use tracing::instrument::WithSubscriber;

    async fn poll_once<F: Future>(mut future: Pin<&mut F>) -> Poll<F::Output> {
        poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_leaf_ack_warns_once_and_waits_for_late_service_ack() {
        struct Capture(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Capture {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let conn = rusqlite::Connection::open_in_memory().unwrap();
        storage::init_db(&conn).unwrap();
        conn.execute(
            "INSERT INTO svc_pending_messages (id,session_id,created_at,from_name,bytes,text,envelope,origin)
             VALUES ('head-id','service-id',0,'sender',14,'secret-content','{}','{}')",
            [],
        ).unwrap();
        let db = Mutex::new(conn);
        let services = new_svc_store();
        let bytes = Arc::new(Mutex::new(Vec::new()));
        let output = bytes.clone();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(move || Capture(output.clone()))
            .finish();
        let wait = wait_for_leaf_service_ack(&services, &db, "test-hub", "head-id")
            .with_subscriber(subscriber);
        tokio::pin!(wait);
        assert!(poll_once(wait.as_mut()).await.is_pending());
        tokio::time::advance(Duration::from_secs(59)).await;
        assert!(poll_once(wait.as_mut()).await.is_pending());
        assert!(bytes.lock().unwrap().is_empty());
        assert!(services.stalled_leaf_ack_ages(32).is_empty());

        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(poll_once(wait.as_mut()).await.is_pending());
        assert_eq!(
            services.stalled_leaf_ack_ages(32),
            BTreeMap::from([("test-hub".into(), 60)])
        );
        tokio::time::advance(Duration::from_secs(120)).await;
        assert!(poll_once(wait.as_mut()).await.is_pending());
        {
            let output = bytes.lock().unwrap();
            let log = std::str::from_utf8(&output).unwrap();
            assert_eq!(log.lines().count(), 1, "{log}");
            for field in [
                "WARN",
                "message_id=\"head-id\"",
                "hub=\"test-hub\"",
                "elapsed_secs=60",
            ] {
                assert!(log.contains(field), "{log}");
            }
            assert!(!log.contains("secret-content"), "{log}");
        }
        assert!(storage::ack_svc_message(&db.lock().unwrap(), "service-id", "head-id").unwrap());
        tokio::time::advance(LEAF_ACK_POLL).await;
        assert!(poll_once(wait.as_mut()).await.is_ready());
        assert!(services.stalled_leaf_ack_ages(32).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn retry_ack_with_backoff_retries_until_ok() {
        let mut attempts = 0usize;
        retry_ack_with_backoff("hub-a", "msg-1", "message", || {
            attempts += 1;
            let attempt = attempts;
            async move {
                if attempt < 3 {
                    Err(AppError::ServiceUnavailable("transient".into()))
                } else {
                    Ok(())
                }
            }
        })
        .await;
        assert_eq!(attempts, 3);
    }
}
#[cfg(test)]
#[test]
fn multi_leaf_requires_a_named_destination_and_matching_reply_parent() {
    assert!(LeafAdmission::new(vec![]).is_err());
    for invalid in ["beta", "svc:alpha", "svc:", "svc:beta@other"] {
        assert!(LeafAdmission::new(vec!["svc:alpha".into(), invalid.into()]).is_err());
    }
    let admission = LeafAdmission::new(vec!["svc:alpha".into(), "svc:beta".into()]).unwrap();
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    storage::init_db(&conn).unwrap();
    conn.execute_batch(
        "INSERT INTO messages (id,created_at,session_id,from_name,bytes,outcome,recipient_harness,return_harness,return_session_id,return_host)
         VALUES ('out',1,'beta','alpha',1,'delivered','fed','svc','alpha',''),
                ('in',1,'alpha','beta',1,'delivered','svc','svc','beta','hub');",
    ).unwrap();
    storage::insert_outbound(&conn, "out", "hub", "beta", "delivered", 1).unwrap();
    let db = Mutex::new(conn);
    let mut msg = crate::fed::FedInboxMessage {
        selection: None,
        id: "reply".into(),
        origin: storage::Origin::service("beta", "hub"),
        body: "follow up".into(),
        to: None,
        in_reply_to: None,
        attachments: vec![],
        v: None,
        expires_at: None,
    };
    assert!(admission.target(&msg, "leaf", "hub", &db).is_err());
    assert_eq!(
        LeafAdmission::from("svc:legacy")
            .target(&msg, "leaf", "hub", &db)
            .unwrap(),
        "legacy"
    );
    msg.to = Some("other".into());
    assert!(admission.target(&msg, "leaf", "hub", &db).is_err());
    for parent in ["out", "in"] {
        msg.in_reply_to = Some(parent.into());
        msg.to = Some("alpha".into());
        assert_eq!(admission.target(&msg, "leaf", "hub", &db).unwrap(), "alpha");
        assert!(admission.target(&msg, "leaf", "elsewhere", &db).is_err());
        msg.to = Some("beta".into());
        assert!(
            admission.target(&msg, "leaf", "hub", &db).is_err(),
            "{parent}"
        );
    }
}
