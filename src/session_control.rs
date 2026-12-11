//! Stop and interrupt for sessions launched outside Mission Control.
//!
//! `session_stop` sends SIGTERM to the single registered process of a Claude or agy session,
//! answers within a 3 s window, and escalates to SIGKILL [`GRACE`] after the TERM in a detached
//! task that keeps the process pinned. `session_interrupt` interrupts the one in-progress turn of
//! a Codex root through the owner app-server (`codex_relay::interrupt_via_codex_relay`). Codex
//! has no stop: its registered owner is the app-server shared by every root of that home.
//!
//! Identity: every signal goes to an exact `(pid, start)` read from the registration. On Linux the
//! process is pinned with `pidfd_open`, and the start compare after the open carries the safety
//! (the `fdinfo` bracket is defence in depth). Elsewhere, or when `pidfd_open` is unavailable,
//! the exact start token is re-proved immediately before each `kill(2)`.
//!
//! Two entries share [`run`]: `POST /v1/session-control` on the local `http.sock`, and the
//! `session_stop`/`session_interrupt` verbs of the node forwarder (`executor_forward`). Each
//! request is audited in `session_control`, keyed by its `request_id`, with the intent committed
//! before any effect; a repeated id replays the stored receipt and never acts again.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::http::AppState;

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS session_control (
    request_id TEXT PRIMARY KEY, at INTEGER NOT NULL, entry TEXT NOT NULL, caller TEXT NOT NULL,
    actor TEXT NOT NULL, verb TEXT NOT NULL, address TEXT NOT NULL, harness TEXT NOT NULL,
    incarnation INTEGER NOT NULL, revision INTEGER, pid INTEGER, start TEXT,
    body_digest TEXT NOT NULL, state TEXT NOT NULL, effect TEXT NOT NULL, code TEXT,
    signal TEXT, exited INTEGER, final_state TEXT, finished_at INTEGER, turn_id TEXT,
    upstream_agent TEXT, joined TEXT, receipt TEXT
);
CREATE INDEX IF NOT EXISTS session_control_at ON session_control(at);
CREATE INDEX IF NOT EXISTS session_control_pin ON session_control(state, pid, start);";

/// SIGKILL follows SIGTERM after this grace: the longest SessionEnd hook timeout on the owner's
/// configuration (60 s, which Claude enforces itself) plus 5 s.
pub const GRACE: Duration = Duration::from_secs(65);
/// The synchronous wait for exit after SIGTERM, before the answer.
pub const WINDOW: Duration = Duration::from_secs(3);
const POLL: Duration = Duration::from_millis(50);
const KILL_WAIT: Duration = Duration::from_secs(2);
const MAX_FIELD: usize = 512;

/// Test seams. Every field is inert at its default, which is what production uses.
#[doc(hidden)]
#[derive(Clone, Debug, Default)]
pub struct Seams {
    pub grace: Option<Duration>,
    /// Read `pidfd` `fdinfo` from this file instead of `/proc/self/fdinfo/<fd>`.
    pub fdinfo: Option<PathBuf>,
    /// `pidfd_open` fails with this errno.
    pub pidfd_errno: Option<i32>,
    /// The start token `resolve` reads for the registered pid, as if the pid was reused.
    pub resolve_start: Option<String>,
    /// The token the fallback re-proves immediately before SIGKILL.
    pub pre_kill_start: Option<String>,
    /// Stop right after SIGTERM is sent, as a daemon crash would.
    pub crash_after_signal: bool,
    /// The intent row cannot be written.
    pub fail_intent: bool,
    /// The Codex lease check's answer.
    pub codex_lease: Option<bool>,
}

#[derive(Clone)]
pub struct Context {
    pub state: Arc<AppState>,
    pub seams: Seams,
}

impl Context {
    pub fn new(state: Arc<AppState>) -> Self {
        Self {
            state,
            seams: Seams::default(),
        }
    }

    fn proc_root(&self) -> &Path {
        &self.state.agy_config.proc_root
    }

    fn grace(&self) -> Duration {
        self.seams.grace.unwrap_or(GRACE)
    }
}

type Db = Mutex<rusqlite::Connection>;
type Registry = Mutex<Vec<(Weak<Db>, Weak<AppState>)>>;
static CONTEXTS: OnceLock<Registry> = OnceLock::new();

/// Makes `state` reachable from the node forwarder, which holds only the database, and marks
/// every stop left escalating by a previous daemon as `abandoned` (nothing is sent: the process
/// pin died with that daemon).
pub fn install(state: &Arc<AppState>) {
    if let Ok(db) = state.db.lock() {
        match recover(&db) {
            Ok(0) => {}
            Ok(n) => tracing::info!(rows = n, "session control: escalations abandoned"),
            Err(error) => tracing::warn!(%error, "session control: recovery failed"),
        }
    }
    if let Ok(mut contexts) = CONTEXTS.get_or_init(Mutex::default).lock() {
        contexts.retain(|(db, _)| db.strong_count() > 0);
        contexts.push((Arc::downgrade(&state.db), Arc::downgrade(state)));
    }
}

/// The installed context for the daemon that owns `db`.
pub(crate) fn context_for(db: &Arc<Db>) -> Option<Context> {
    let contexts = CONTEXTS.get()?.lock().ok()?;
    contexts
        .iter()
        .rev()
        .find(|(installed, _)| Weak::ptr_eq(installed, &Arc::downgrade(db)))
        .and_then(|(_, state)| state.upgrade())
        .map(Context::new)
}

/// Rows left `escalating` become `abandoned`. Returns how many.
pub fn recover(conn: &rusqlite::Connection) -> rusqlite::Result<usize> {
    conn.execute(
        "UPDATE session_control SET state='abandoned', finished_at=?1 WHERE state='escalating'",
        params![crate::storage::now_epoch_secs()],
    )
}

/// Who asked, as the audit records it.
pub struct Caller {
    pub entry: &'static str,
    pub caller: String,
    /// The display identity Mission Control supplied; recorded, never trusted.
    pub actor: String,
}

/// The inner request, `executor_forward::Inner`'s shape.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    version: u16,
    request_id: String,
    verb: String,
    target: Target,
    args: Value,
    #[serde(default)]
    deadline: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    address: String,
    harness: String,
    incarnation: u64,
    #[serde(default)]
    revision: Option<u64>,
}

/// The local route's body: the inner request and MC's display actor.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalBody {
    pub request: Box<serde_json::value::RawValue>,
    pub actor: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Verb {
    Stop,
    Interrupt,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Harness {
    Claude,
    Agy,
    Codex,
}

impl Harness {
    fn name(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Agy => "agy",
            Self::Codex => "codex",
        }
    }
}

struct Checked {
    request_id: String,
    verb: Verb,
    harness: Harness,
    key: String,
    address: String,
    incarnation: u64,
    revision: Option<u64>,
}

fn field(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_FIELD && !value.chars().any(char::is_control)
}

/// The closed request shape. `session_stop` takes claude or agy (and codex, answered
/// `not_supported`); `session_interrupt` takes codex only, with `revision`.
fn check(request: Request, node: &str) -> Result<Checked, &'static str> {
    let Request {
        version,
        request_id,
        verb,
        target,
        args,
        deadline,
    } = request;
    if version != 1
        || !field(&request_id)
        || deadline.is_some()
        || !args.as_object().is_some_and(serde_json::Map::is_empty)
    {
        return Err("bad_request");
    }
    let verb = match verb.as_str() {
        "session_stop" => Verb::Stop,
        "session_interrupt" => Verb::Interrupt,
        _ => return Err("bad_request"),
    };
    let harness = match target.harness.as_str() {
        "claude" => Harness::Claude,
        "agy" => Harness::Agy,
        "codex" => Harness::Codex,
        _ => return Err("bad_request"),
    };
    match (verb, harness, target.revision) {
        (Verb::Stop, _, None) | (Verb::Interrupt, Harness::Codex, Some(_)) => {}
        _ => return Err("bad_request"),
    }
    let Some((key, at)) = target.address.rsplit_once('@') else {
        return Err("target_shape");
    };
    if !field(key) || at != node {
        return Err("target_shape");
    }
    Ok(Checked {
        request_id,
        verb,
        harness,
        key: key.to_owned(),
        address: target.address.clone(),
        incarnation: target.incarnation,
        revision: target.revision,
    })
}

fn refused(code: &str) -> Value {
    json!({"effect": "none", "code": code})
}

/// Runs one session control request. `raw` is the inner request's JSON text. The answer always
/// carries `effect`: `none` (nothing was done, with `code`), `done`, or `unknown`.
pub async fn run(ctx: &Context, raw: &str, caller: &Caller) -> Value {
    let Ok(request) = serde_json::from_str::<Request>(raw) else {
        return refused("bad_request");
    };
    let checked = match check(request, &ctx.state.node_name) {
        Ok(checked) => checked,
        Err(code) => return refused(code),
    };
    let digest = hex::encode(Sha256::digest(raw.as_bytes()));
    match stored(ctx, &checked.request_id) {
        Err(()) => return refused("audit_unavailable"),
        Ok(Some((stored_digest, _, _))) if stored_digest != digest => {
            return refused("request_conflict")
        }
        Ok(Some((_, state, receipt))) => return replay(&checked.request_id, &state, receipt),
        Ok(None) => {}
    }
    if ctx.seams.fail_intent || write_intent(ctx, &checked, &digest, caller).is_err() {
        return refused("audit_unavailable");
    }
    let fin = match (checked.verb, checked.harness) {
        (Verb::Stop, Harness::Codex) => Fin::none("not_supported").detail("shared_app_server"),
        (Verb::Stop, _) => match stop(ctx, &checked).await {
            Some(fin) => fin,
            None => return json!({"effect": "unknown", "code": "crashed"}),
        },
        (Verb::Interrupt, _) => interrupt(ctx, &checked).await,
    };
    let receipt = fin.receipt(&checked.request_id, ctx.grace());
    if finish(ctx, &checked.request_id, &fin, &receipt).is_err() {
        tracing::warn!(
            request_id = checked.request_id,
            "session control outcome row not written"
        );
    }
    receipt
}

type StoredRow = (String, String, Option<String>);

fn stored(ctx: &Context, request_id: &str) -> Result<Option<StoredRow>, ()> {
    let db = ctx.state.db.lock().map_err(|_| ())?;
    db.query_row(
        "SELECT body_digest, state, receipt FROM session_control WHERE request_id=?1",
        params![request_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .optional()
    .map_err(|_| ())
}

fn replay(request_id: &str, state: &str, receipt: Option<String>) -> Value {
    let stored = receipt.and_then(|text| serde_json::from_str::<Value>(&text).ok());
    match (state, stored) {
        ("intent", _) | (_, None) => {
            json!({"effect": "unknown", "request_id": request_id, "replayed": true})
        }
        (_, Some(mut receipt)) => {
            receipt["replayed"] = Value::Bool(true);
            receipt
        }
    }
}

fn write_intent(ctx: &Context, c: &Checked, digest: &str, caller: &Caller) -> Result<(), ()> {
    let db = ctx.state.db.lock().map_err(|_| ())?;
    let verb = match c.verb {
        Verb::Stop => "session_stop",
        Verb::Interrupt => "session_interrupt",
    };
    db.execute(
        "INSERT INTO session_control(request_id,at,entry,caller,actor,verb,address,harness,
             incarnation,revision,body_digest,state,effect)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,'intent','unknown')",
        params![
            c.request_id,
            crate::storage::now_epoch_secs(),
            caller.entry,
            caller.caller,
            caller.actor,
            verb,
            c.address,
            c.harness.name(),
            i64::try_from(c.incarnation).unwrap_or(i64::MAX),
            c.revision.map(|r| i64::try_from(r).unwrap_or(i64::MAX)),
            digest,
        ],
    )
    .map_err(|_| ())
    .and_then(|n| (n == 1).then_some(()).ok_or(()))
}

/// What one request ended with.
#[derive(Default)]
struct Fin {
    effect: &'static str,
    code: Option<&'static str>,
    detail: Option<String>,
    pid: Option<u32>,
    start: Option<String>,
    signal: Option<&'static str>,
    exited: Option<bool>,
    escalating: bool,
    turn_id: Option<String>,
    upstream_agent: Option<String>,
    joined: Option<String>,
}

impl Fin {
    fn none(code: &'static str) -> Self {
        Self {
            effect: "none",
            code: Some(code),
            ..Self::default()
        }
    }

    fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    fn receipt(&self, request_id: &str, grace: Duration) -> Value {
        let mut out = json!({"effect": self.effect, "request_id": request_id});
        if let Some(code) = self.code {
            out["code"] = json!(code);
        }
        if let Some(detail) = &self.detail {
            out["detail"] = json!(detail);
        }
        if let Some(exited) = self.exited {
            out["exited"] = json!(exited);
        }
        if let Some(signal) = self.signal {
            out["signal"] = json!(signal);
        }
        if self.escalating || self.joined.is_some() {
            out["escalation"] = json!("pending");
            out["force_after_s"] = json!(grace.as_secs());
        }
        if let Some(joined) = &self.joined {
            out["joined"] = json!(joined);
        }
        if let Some(turn_id) = &self.turn_id {
            out["turn_id"] = json!(turn_id);
        }
        out
    }
}

fn finish(ctx: &Context, request_id: &str, fin: &Fin, receipt: &Value) -> Result<(), ()> {
    let db = ctx.state.db.lock().map_err(|_| ())?;
    let state = if fin.escalating {
        "escalating"
    } else {
        "final"
    };
    db.execute(
        "UPDATE session_control SET state=?2, effect=?3, code=?4, pid=?5, start=?6, signal=?7,
             exited=?8, finished_at=?9, turn_id=?10, upstream_agent=?11, joined=?12, receipt=?13
         WHERE request_id=?1 AND state='intent'",
        params![
            request_id,
            state,
            fin.effect,
            fin.code,
            fin.pid,
            fin.start,
            fin.signal,
            fin.exited,
            (!fin.escalating).then(crate::storage::now_epoch_secs),
            fin.turn_id,
            fin.upstream_agent,
            fin.joined,
            receipt.to_string(),
        ],
    )
    .map_err(|_| ())
    .and_then(|n| (n == 1).then_some(()).ok_or(()))
}

/// A resolved registration: the process to signal, or the Codex owner to talk to.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Ident {
    pid: u32,
    start: String,
    codex: Option<CodexOwner>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CodexOwner {
    home: PathBuf,
}

fn live_start(ctx: &Context, pid: u32) -> Result<String, &'static str> {
    if let Some(start) = &ctx.seams.resolve_start {
        return Ok(start.clone());
    }
    crate::process::starttime(ctx.proc_root(), pid).map_err(|_| "target_changed")
}

/// Reads the registration now (spec table §2.3). Every miss is `target_changed`.
fn resolve(ctx: &Context, c: &Checked) -> Result<Ident, &'static str> {
    let proc_root = ctx.proc_root();
    match c.harness {
        Harness::Claude => {
            let entries: Vec<_> = crate::registry::read_session_entries(&ctx.state.sessions_dirs)
                .into_iter()
                .filter(|entry| entry.session_id == c.key)
                .collect();
            let [entry] = entries.as_slice() else {
                return Err("target_changed");
            };
            if !crate::registry::validate_session_file_entry(entry) {
                return Err("target_changed");
            }
            let start = live_start(ctx, entry.pid)?;
            if !crate::process::claude_start_token_matches(proc_root, &start, &entry.proc_start)
                || start.parse::<u64>().ok() != Some(c.incarnation)
            {
                return Err("target_changed");
            }
            Ok(Ident {
                pid: entry.pid,
                start,
                codex: None,
            })
        }
        Harness::Agy => {
            let info = ctx
                .state
                .agy_store
                .read()
                .map_err(|_| "target_changed")?
                .get(&c.key)
                .cloned()
                .ok_or("target_changed")?;
            if info.starttime.parse::<u64>().ok() != Some(c.incarnation) {
                return Err("target_changed");
            }
            let config = &ctx.state.agy_config;
            let holder = crate::agy::get_presence_lock_holder_in_proc(
                proc_root,
                &config.presence_dir,
                &config.proc_locks_path,
                &info.conversation_id,
            );
            if !matches!(holder, Ok(Some(pid)) if pid == info.pid) {
                return Err("target_changed");
            }
            let start = live_start(ctx, info.pid)?;
            if start != info.starttime {
                return Err("target_changed");
            }
            Ok(Ident {
                pid: info.pid,
                start,
                codex: None,
            })
        }
        Harness::Codex => {
            let row: Option<(String, i64, String, i64, i64, i64)> = {
                let db = ctx.state.db.lock().map_err(|_| "target_changed")?;
                db.query_row(
                    "SELECT codex_home, owner_pid, owner_starttime, generation, active, revoked
                     FROM codex_roots WHERE root_id=?1",
                    params![c.key],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                        ))
                    },
                )
                .optional()
                .map_err(|_| "target_changed")?
            };
            let Some((home, pid, start, generation, active, revoked)) = row else {
                return Err("target_changed");
            };
            let pid = u32::try_from(pid).map_err(|_| "target_changed")?;
            if active != 1
                || revoked != 0
                || u64::try_from(generation).ok() != Some(c.incarnation)
                || !codex_lease(ctx, &c.key, c.incarnation)
                || live_start(ctx, pid)? != start
            {
                return Err("target_changed");
            }
            Ok(Ident {
                pid,
                start,
                codex: Some(CodexOwner {
                    home: PathBuf::from(home),
                }),
            })
        }
    }
}

fn codex_lease(ctx: &Context, root: &str, generation: u64) -> bool {
    if let Some(answer) = ctx.seams.codex_lease {
        return answer;
    }
    let runtime = crate::codex::for_db(&ctx.state.db);
    let Ok(mut runtime) = runtime.lock() else {
        return false;
    };
    let config = runtime.config.clone();
    runtime
        .store
        .validate_root_by_id(&config, root, Some(generation))
        .is_ok()
}

/// The guards before any signal (§2.3).
fn guard(ctx: &Context, pid: u32) -> Result<(), &'static str> {
    if pid <= 1 || pid == std::process::id() {
        return Err("bad_target");
    }
    match crate::process::real_uid(ctx.proc_root(), pid) {
        // SAFETY: geteuid has no preconditions.
        Ok(uid) if uid == unsafe { libc::geteuid() } => Ok(()),
        Ok(_) => Err("foreign_uid"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Err("target_changed"),
        Err(_) => Err("identity_unavailable"),
    }
}

/// The process a stop signals: a pidfd on Linux, else the exact start token re-proved before
/// each `kill(2)`.
enum Pin {
    #[cfg(target_os = "linux")]
    Pidfd(std::os::fd::OwnedFd),
    Token,
}

#[cfg(target_os = "linux")]
fn pidfd_open(ctx: &Context, pid: u32) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;
    if let Some(errno) = ctx.seams.pidfd_errno {
        return Err(std::io::Error::from_raw_os_error(errno));
    }
    // SAFETY: pidfd_open takes a pid and flags and returns a new fd or -1.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the kernel returned a fresh descriptor this process owns.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as i32) })
}

/// Steps 2 and 3: pin the process, then require its live start to equal `ident.start`.
fn pin(ctx: &Context, ident: &Ident) -> Result<Pin, &'static str> {
    #[cfg(target_os = "linux")]
    match pidfd_open(ctx, ident.pid) {
        Ok(fd) => {
            use crate::process::PidfdState;
            let bracket =
                |fd| match crate::process::pidfd_state_from(fd, ctx.seams.fdinfo.as_deref()) {
                    PidfdState::Visible(q) if q != ident.pid => Err("target_changed"),
                    _ => Ok(()),
                };
            bracket(&fd)?;
            match crate::process::starttime(ctx.proc_root(), ident.pid) {
                Ok(start) if start == ident.start => {}
                Ok(_) => return Err("target_changed"),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Err("target_changed")
                }
                Err(_) => return Err("identity_unavailable"),
            }
            bracket(&fd)?;
            return Ok(Pin::Pidfd(fd));
        }
        Err(error) if error.raw_os_error() == Some(libc::ESRCH) => return Err("target_changed"),
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(libc::ENOSYS | libc::EPERM | libc::EINVAL)
            ) => {}
        Err(_) => return Err("identity_unavailable"),
    }
    use crate::process::StartTimeProbe;
    match crate::process::probe_starttime(ctx.proc_root(), ident.pid) {
        Ok(StartTimeProbe::Known(start)) if start == ident.start => Ok(Pin::Token),
        Ok(StartTimeProbe::Known(_) | StartTimeProbe::Gone) => Err("target_changed"),
        Ok(StartTimeProbe::Unavailable) | Err(_) => Err("identity_unavailable"),
    }
}

enum Delivery {
    Sent,
    /// The process was gone: nothing was signalled.
    Gone,
    /// The fallback could not read the start token: nothing was signalled.
    Unverified,
    Failed(i32),
}

fn signal(ctx: &Context, pin: &Pin, ident: &Ident, sig: libc::c_int) -> Delivery {
    let rc = match pin {
        #[cfg(target_os = "linux")]
        Pin::Pidfd(fd) => {
            use std::os::fd::AsRawFd;
            // SAFETY: the fd is a live pidfd; a null siginfo and zero flags are valid.
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    fd.as_raw_fd(),
                    sig,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            }
        }
        Pin::Token => {
            let live = match (&ctx.seams.pre_kill_start, sig == libc::SIGKILL) {
                (Some(forced), true) => Ok(forced.clone()),
                _ => crate::process::starttime(ctx.proc_root(), ident.pid),
            };
            match live {
                Ok(start) if start == ident.start => {}
                Ok(_) => return Delivery::Gone,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Delivery::Gone
                }
                Err(_) => return Delivery::Unverified,
            }
            // SAFETY: kill takes a pid and a signal number.
            libc::c_long::from(unsafe { libc::kill(ident.pid as libc::pid_t, sig) })
        }
    };
    if rc == 0 {
        return Delivery::Sent;
    }
    match std::io::Error::last_os_error().raw_os_error() {
        Some(libc::ESRCH) => Delivery::Gone,
        errno => Delivery::Failed(errno.unwrap_or(0)),
    }
}

/// Whether the pinned process has exited. A zombie counts as exited.
fn exited(ctx: &Context, pin: &Pin, ident: &Ident) -> bool {
    match pin {
        #[cfg(target_os = "linux")]
        Pin::Pidfd(fd) => {
            use std::os::fd::AsRawFd;
            let mut pfd = libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one valid pollfd, zero timeout.
            let ready = unsafe { libc::poll(&mut pfd, 1, 0) };
            ready > 0 && pfd.revents & libc::POLLIN != 0
        }
        Pin::Token => match crate::process::starttime(ctx.proc_root(), ident.pid) {
            Ok(start) => start != ident.start,
            Err(error) => error.kind() == std::io::ErrorKind::NotFound,
        },
    }
}

async fn wait_exit(ctx: &Context, pin: &Pin, ident: &Ident, until: Instant) -> bool {
    loop {
        if exited(ctx, pin, ident) {
            return true;
        }
        if Instant::now() >= until {
            return false;
        }
        tokio::time::sleep(POLL).await;
    }
}

/// Serialises stops of one pid, so a second Stop for the same process sees the first one's row.
fn stop_lock(pid: u32) -> Arc<tokio::sync::Mutex<()>> {
    type Locks = std::collections::HashMap<u32, Arc<tokio::sync::Mutex<()>>>;
    static LOCKS: OnceLock<Mutex<Locks>> = OnceLock::new();
    let mut locks = LOCKS
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    locks.retain(|_, lock| Arc::strong_count(lock) > 1);
    locks.entry(pid).or_default().clone()
}

/// §2.4. `None` only under the crash seam: the row is left at `intent`.
async fn stop(ctx: &Context, c: &Checked) -> Option<Fin> {
    let ident = match resolve(ctx, c) {
        Ok(ident) => ident,
        Err(code) => return Some(Fin::none(code)),
    };
    let serial = stop_lock(ident.pid);
    let _serial = serial.lock().await;
    let base = |fin: Fin| Fin {
        pid: Some(ident.pid),
        start: Some(ident.start.clone()),
        ..fin
    };
    if let Err(code) = guard(ctx, ident.pid) {
        return Some(base(Fin::none(code)));
    }
    let pin = match pin(ctx, &ident) {
        Ok(pin) => pin,
        Err(code) => return Some(base(Fin::none(code))),
    };
    match resolve(ctx, c) {
        Ok(again) if again == ident => {}
        _ => return Some(base(Fin::none("target_changed"))),
    }
    match escalating(ctx, &ident) {
        Err(()) => return Some(base(Fin::none("audit_unavailable"))),
        Ok(Some(first)) => {
            return Some(base(Fin {
                effect: "done",
                code: Some("joined"),
                exited: Some(false),
                signal: Some("term"),
                joined: Some(first),
                ..Fin::default()
            }))
        }
        Ok(None) => {}
    }
    let term_at = Instant::now();
    match signal(ctx, &pin, &ident, libc::SIGTERM) {
        Delivery::Sent => {}
        Delivery::Gone => return Some(base(Fin::none("target_changed"))),
        Delivery::Unverified => return Some(base(Fin::none("identity_unavailable"))),
        Delivery::Failed(errno) => {
            return Some(base(
                Fin::none("signal_failed").detail(format!("errno {errno}")),
            ))
        }
    }
    if ctx.seams.crash_after_signal {
        return None;
    }
    if wait_exit(ctx, &pin, &ident, term_at + WINDOW).await {
        return Some(base(Fin {
            effect: "done",
            signal: Some("term"),
            exited: Some(true),
            ..Fin::default()
        }));
    }
    let task_ctx = ctx.clone();
    let request_id = c.request_id.clone();
    let task_ident = ident.clone();
    tokio::spawn(async move {
        let ctx = task_ctx;
        let final_state = escalate(&ctx, pin, &task_ident, term_at + ctx.grace()).await;
        let written = ctx.state.db.lock().map(|db| {
            db.execute(
                "UPDATE session_control SET state='final', final_state=?2, finished_at=?3,
                     signal=CASE WHEN ?2='exited_kill' OR ?2='still_running' THEN 'kill' ELSE signal END
                 WHERE request_id=?1 AND state='escalating'",
                params![request_id, final_state, crate::storage::now_epoch_secs()],
            )
        });
        if !matches!(written, Ok(Ok(1))) {
            tracing::warn!(
                request_id,
                final_state,
                "session control escalation row not written"
            );
        }
    });
    Some(base(Fin {
        effect: "done",
        signal: Some("term"),
        exited: Some(false),
        escalating: true,
        ..Fin::default()
    }))
}

/// The request id of a stop still escalating on exactly this process.
fn escalating(ctx: &Context, ident: &Ident) -> Result<Option<String>, ()> {
    let db = ctx.state.db.lock().map_err(|_| ())?;
    db.query_row(
        "SELECT request_id FROM session_control
         WHERE state='escalating' AND pid=?1 AND start=?2 ORDER BY at LIMIT 1",
        params![ident.pid, ident.start],
        |r| r.get(0),
    )
    .optional()
    .map_err(|_| ())
}

/// The detached half of a stop: wait to `kill_at`, then SIGKILL the pinned process.
async fn escalate(ctx: &Context, pin: Pin, ident: &Ident, kill_at: Instant) -> &'static str {
    if wait_exit(ctx, &pin, ident, kill_at).await {
        return "exited_term";
    }
    match signal(ctx, &pin, ident, libc::SIGKILL) {
        Delivery::Sent => {}
        Delivery::Gone => return "exited_term",
        Delivery::Unverified => return "unverified",
        Delivery::Failed(_) => return "still_running",
    }
    if wait_exit(ctx, &pin, ident, Instant::now() + KILL_WAIT).await {
        "exited_kill"
    } else {
        "still_running"
    }
}

/// §2.5: interrupt the bound Codex turn.
async fn interrupt(ctx: &Context, c: &Checked) -> Fin {
    let ident = match resolve(ctx, c) {
        Ok(ident) => ident,
        Err(code) => return Fin::none(code),
    };
    let Some(owner) = ident.codex.clone() else {
        return Fin::none("bad_request");
    };
    let changed_at = match activity_binding(ctx, c) {
        Ok(changed_at) => changed_at,
        Err(code) => return Fin::none(code),
    };
    let job = crate::codex_relay::CodexInterruptJob {
        root_id: c.key.clone(),
        codex_home: owner.home,
        owner_pid: ident.pid,
        owner_starttime: ident.start.clone(),
        request_id: c.request_id.clone(),
        proc_root: ctx.proc_root().to_path_buf(),
        changed_at,
    };
    let outcome = crate::codex_relay::interrupt_via_codex_relay(&job, || {
        match resolve(ctx, c) {
            Ok(again) if again == ident => {}
            _ => return Err("codex root changed".into()),
        }
        match activity_binding(ctx, c) {
            Ok(at) if at == changed_at => Ok(()),
            _ => Err("activity revision changed".into()),
        }
    })
    .await;
    use crate::codex_relay::InterruptOutcome;
    let base = Fin {
        pid: Some(ident.pid),
        start: Some(ident.start.clone()),
        ..Fin::default()
    };
    match outcome {
        InterruptOutcome::Done {
            turn_id,
            user_agent,
        } => Fin {
            effect: "done",
            turn_id: Some(turn_id),
            upstream_agent: user_agent,
            ..base
        },
        InterruptOutcome::Refused {
            code,
            detail,
            user_agent,
        } => Fin {
            upstream_agent: user_agent,
            detail: (!detail.is_empty()).then_some(detail),
            ..Fin {
                pid: base.pid,
                start: base.start,
                ..Fin::none(code)
            }
        },
        InterruptOutcome::TargetChanged { reason } => Fin {
            pid: base.pid,
            start: base.start,
            ..Fin::none("target_changed").detail(reason)
        },
        InterruptOutcome::Unknown { reason, user_agent } => Fin {
            effect: "unknown",
            detail: Some(reason),
            upstream_agent: user_agent,
            ..base
        },
    }
}

/// The activity row for the root: revision as bound, state working or blocked. Returns its
/// `changed_at`.
fn activity_binding(ctx: &Context, c: &Checked) -> Result<i64, &'static str> {
    let db = ctx.state.db.lock().map_err(|_| "target_changed")?;
    let row: Option<(i64, String, i64, i64)> = db
        .query_row(
            "SELECT revision, state, changed_at, incarnation FROM session_activity
             WHERE address=?1 AND harness='codex' AND ended_at IS NULL",
            params![c.key],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(|_| "target_changed")?;
    match row {
        Some((revision, state, changed_at, incarnation))
            if u64::try_from(revision).ok() == c.revision
                && u64::try_from(incarnation).ok() == Some(c.incarnation)
                && matches!(state.as_str(), "working" | "blocked") =>
        {
            Ok(changed_at)
        }
        _ => Err("target_changed"),
    }
}

#[cfg(test)]
#[path = "session_control_tests.rs"]
mod tests;
