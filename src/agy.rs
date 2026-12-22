use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use crate::error::AppError;
use crate::inbox::DeliveryResponse;
use crate::registry::{Session, SessionsQuery};

#[derive(Clone)]
pub struct AgyCredentials {
    pub ls_address: String,
    pub csrf_token: String,
    pub is_stale: bool,
}

impl std::fmt::Debug for AgyCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgyCredentials")
            .field("ls_address", &self.ls_address)
            .field("csrf_token", &"<redacted>")
            .field("is_stale", &self.is_stale)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct AgySessionInfo {
    pub session_key: String,
    pub conversation_id: String,
    pub pid: u32,
    pub starttime: String,
    pub credentials: Option<AgyCredentials>,
    pub registered_at: i64,
    pub label: Option<String>,
    pub reg: String,
}

impl AgySessionInfo {
    pub fn new(
        conversation_id: String,
        pid: u32,
        starttime: String,
        credentials: Option<AgyCredentials>,
    ) -> Self {
        let session_key = conversation_id.clone();
        Self {
            session_key,
            conversation_id,
            pid,
            starttime,
            credentials,
            registered_at: crate::storage::now_epoch_secs(),
            label: Some("agy".to_string()),
            reg: format!("mint:{}", crate::claim::mint_uuid_v4()),
        }
    }

    pub fn new_with_credentials(
        conversation_id: String,
        pid: u32,
        starttime: String,
        credentials: AgyCredentials,
    ) -> Self {
        Self::new(conversation_id, pid, starttime, Some(credentials))
    }

    pub fn with_label(mut self, label: Option<&str>) -> Self {
        if let Some(raw) = label {
            self.label = crate::inbox::clean_label(raw);
        }
        self
    }

    pub fn has_credentials(&self) -> bool {
        self.credentials.as_ref().is_some_and(|c| !c.is_stale)
    }
}

#[cfg(test)]
impl From<AgyCredentials> for AgySessionInfo {
    fn from(c: AgyCredentials) -> Self {
        Self {
            session_key: String::new(),
            conversation_id: String::new(),
            pid: 0,
            starttime: String::new(),
            credentials: Some(c),
            registered_at: 0,
            label: Some("agy".to_string()),
            reg: format!("mint:{}", crate::claim::mint_uuid_v4()),
        }
    }
}

pub struct AgyStoreState {
    pub(crate) sessions: RwLock<HashMap<String, AgySessionInfo>>,
    evicted_parents: Mutex<Vec<String>>,
}

impl AgyStoreState {
    pub fn read(
        &self,
    ) -> std::sync::LockResult<std::sync::RwLockReadGuard<'_, HashMap<String, AgySessionInfo>>>
    {
        self.sessions.read()
    }

    pub fn try_read(
        &self,
    ) -> std::sync::TryLockResult<std::sync::RwLockReadGuard<'_, HashMap<String, AgySessionInfo>>>
    {
        self.sessions.try_read()
    }

    pub fn write(
        &self,
    ) -> std::sync::LockResult<std::sync::RwLockWriteGuard<'_, HashMap<String, AgySessionInfo>>>
    {
        self.sessions.write()
    }
}

pub type AgyStore = Arc<AgyStoreState>;

pub fn new_agy_store() -> AgyStore {
    Arc::new(AgyStoreState {
        sessions: RwLock::new(HashMap::new()),
        evicted_parents: Mutex::new(Vec::new()),
    })
}

#[derive(Clone, PartialEq, Eq)]
pub enum AgyEscrowState {
    Empty,
    Active {
        ls_address: String,
        csrf_token: String,
        label: Option<String>,
        registered_at: i64,
    },
    Stale,
}

impl std::fmt::Debug for AgyEscrowState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => f.write_str("AgyEscrowState::Empty"),
            Self::Active {
                ls_address,
                label,
                registered_at,
                ..
            } => f
                .debug_struct("AgyEscrowState::Active")
                .field("ls_address", ls_address)
                .field("csrf_token", &"<redacted>")
                .field("label", label)
                .field("registered_at", registered_at)
                .finish(),
            Self::Stale => f.write_str("AgyEscrowState::Stale"),
        }
    }
}

static AGY_ESCROW_NOTIFY: std::sync::OnceLock<tokio::sync::watch::Sender<u64>> =
    std::sync::OnceLock::new();

pub fn notify_agy_escrow() {
    let tx = AGY_ESCROW_NOTIFY.get_or_init(|| tokio::sync::watch::channel(0).0);
    tx.send_modify(|v| *v = v.wrapping_add(1));
}

pub fn subscribe_agy_escrow() -> tokio::sync::watch::Receiver<u64> {
    let tx = AGY_ESCROW_NOTIFY.get_or_init(|| tokio::sync::watch::channel(0).0);
    tx.subscribe()
}

pub fn current_agy_escrow_state(
    store: &AgyStore,
    session_key: &str,
    pid: u32,
    starttime: &str,
) -> AgyEscrowState {
    let store_lock = store.read().unwrap();
    let Some(info) = store_lock.get(session_key) else {
        return AgyEscrowState::Empty;
    };
    if info.pid != pid || info.starttime != starttime {
        return AgyEscrowState::Empty;
    }
    match &info.credentials {
        Some(c) if !c.is_stale => AgyEscrowState::Active {
            ls_address: c.ls_address.clone(),
            csrf_token: c.csrf_token.clone(),
            label: info.label.clone(),
            registered_at: info.registered_at,
        },
        Some(_) => AgyEscrowState::Stale,
        None => AgyEscrowState::Empty,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgyRegistration {
    pub pid: u32,
    pub starttime: String,
    pub session_key: String,
}

impl PartialEq<u32> for AgyRegistration {
    fn eq(&self, other: &u32) -> bool {
        self.pid == *other
    }
}

impl PartialEq<AgyRegistration> for u32 {
    fn eq(&self, other: &AgyRegistration) -> bool {
        *self == other.pid
    }
}

pub fn is_agy_session_alive(proc_root: &Path, info: &AgySessionInfo) -> bool {
    if info.starttime.is_empty() {
        return false;
    }
    match crate::process::starttime(proc_root, info.pid) {
        Ok(st) => st == info.starttime,
        Err(_) => false,
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgyRegisterRequest {
    #[serde(alias = "conversation_id")]
    pub conversation_id: String,
    #[serde(alias = "ls_address")]
    pub ls_address: String,
    #[serde(alias = "csrf_token")]
    pub csrf_token: String,
}

impl std::fmt::Debug for AgyRegisterRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgyRegisterRequest")
            .field("conversation_id", &self.conversation_id)
            .field("ls_address", &self.ls_address)
            .field("csrf_token", &"<redacted>")
            .finish()
    }
}

/// The kernel's lock table. Only Linux has it; a fixture file at another path
/// is parsed in the same format on every platform.
pub const LIVE_PROC_LOCKS: &str = "/proc/locks";

/// Whether presence locks can be checked through `proc_locks_path`: always on
/// Linux and macOS, and elsewhere only against a fixture. Linux reads the holder
/// from `fdinfo`; macOS from a watched lock flag (`darwin_holder`).
pub fn locks_supported(proc_locks_path: &Path) -> bool {
    cfg!(any(target_os = "linux", target_os = "macos"))
        || proc_locks_path != Path::new(LIVE_PROC_LOCKS)
}

/// The macOS presence-lock holder state of one file, keyed by `(dev, ino)`.
///
/// macOS cannot list another process's `flock` holders. `proc_pidfdinfo` shows an open file's
/// `FWASLOCKED` flag, but the flag is sticky: set by `flock`, it stays set after `LOCK_UN`
/// until that open file closes. So the flag only nominates a holder; it is held from the moment a
/// kqueue `NOTE_FUNLOCK` watch is in place, and released when the watch fires. A released
/// `(pid, starttime)` is never attested again, whatever its flag still reads.
#[cfg(target_os = "macos")]
enum DarwinEntry {
    Live {
        pid: u32,
        starttime: String,
        kq: std::os::fd::OwnedFd,
        _evt: std::os::fd::OwnedFd,
    },
    Released {
        pid: u32,
        starttime: String,
    },
}

#[cfg(target_os = "macos")]
impl DarwinEntry {
    fn id(&self) -> (u32, &str) {
        match self {
            DarwinEntry::Live { pid, starttime, .. } | DarwinEntry::Released { pid, starttime } => {
                (*pid, starttime)
            }
        }
    }
}

/// Every entry per file: at most one `Live`, and each released holder, so an older holder whose
/// flag is still set stays released after a newer one is watched.
#[cfg(target_os = "macos")]
type DarwinCache = HashMap<(u64, u64), Vec<DarwinEntry>>;

#[cfg(target_os = "macos")]
static DARWIN_HOLDERS: std::sync::OnceLock<Mutex<DarwinCache>> = std::sync::OnceLock::new();

#[cfg(target_os = "macos")]
const DARWIN_RELEASE: u32 =
    libc::NOTE_FUNLOCK | libc::NOTE_DELETE | libc::NOTE_RENAME | libc::NOTE_REVOKE;

/// The path under which `pid`, pinned at `st`, has `(dev, ino)` open with the lock flag set.
#[cfg(target_os = "macos")]
fn darwin_flocked_path(pid: u32, st: &str, dev: u64, ino: u64) -> Option<PathBuf> {
    crate::process::open_file_vnodes(Path::new(crate::process::LIVE_PROC_ROOT), pid, Some(st))
        .ok()?
        .into_iter()
        .find(|v| v.dev == dev && v.ino == ino && v.has_flock)
        .map(|v| v.path)
}

/// An `O_EVTONLY` handle on `path`, confirmed to be `(dev, ino)`, and its release watch.
#[cfg(target_os = "macos")]
fn darwin_watch(
    path: &Path,
    dev: u64,
    ino: u64,
) -> Option<(std::os::fd::OwnedFd, std::os::fd::OwnedFd)> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: c_path is NUL-terminated.
    let raw = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_EVTONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return None;
    }
    // SAFETY: open returned a new descriptor.
    let evt = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: fst is a properly sized stat buffer.
    let mut fst: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(evt.as_raw_fd(), &mut fst) } != 0
        || (fst.st_dev as u64, fst.st_ino) != (dev, ino)
    {
        return None;
    }
    let kq = crate::codex::kqueue_vnode(evt.as_raw_fd(), DARWIN_RELEASE).ok()?;
    Some((kq, evt))
}

#[cfg(all(target_os = "macos", any(test, feature = "test-hooks")))]
fn darwin_test_hold(point: &str) {
    if let Some(dir) = std::env::var_os("XMSG_TEST_HOLD_DIR") {
        let dir = Path::new(&dir);
        let hold = dir.join(point);
        if hold.exists() {
            let claim = dir.join(format!("{point}.claim"));
            if fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&claim)
                .is_ok()
            {
                let _ = fs::write(dir.join(format!("{point}.entered")), b"");
                while hold.exists() {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }
    }
}

#[cfg(all(target_os = "macos", not(any(test, feature = "test-hooks"))))]
#[inline(always)]
fn darwin_test_hold(_point: &str) {}

/// Test-only hold on the hook request right after it registers, while its process still
/// carries the credentials, so a test can make the proc watcher register the same process then.
#[cfg(any(test, feature = "test-hooks"))]
pub mod hook_registration_test_hold {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    static HOLD_MS: AtomicU64 = AtomicU64::new(0);

    pub fn set(hold: Duration) {
        HOLD_MS.store(hold.as_millis() as u64, Ordering::SeqCst);
    }

    pub(crate) async fn hold() {
        let ms = HOLD_MS.load(Ordering::SeqCst);
        if ms > 0 {
            tokio::time::sleep(Duration::from_millis(ms)).await;
        }
    }
}

#[cfg(target_os = "macos")]
const DARWIN_AMBIGUITY_SETTLE: Duration = Duration::from_millis(500);

#[cfg(target_os = "macos")]
const DARWIN_AMBIGUITY_POLL: Duration = Duration::from_millis(10);

#[cfg(target_os = "macos")]
fn darwin_nominees(
    live: &Path,
    dev: u64,
    ino: u64,
    released_ids: &[(u32, String)],
) -> io::Result<Vec<(u32, String, PathBuf)>> {
    let mut nominees = Vec::new();
    for pid in crate::process::same_uid_pids()? {
        let Ok(st) = crate::process::starttime(live, pid) else {
            continue;
        };
        if released_ids
            .iter()
            .any(|(rpid, rst)| *rpid == pid && rst == &st)
        {
            continue;
        }
        if let Some(path) = darwin_flocked_path(pid, &st, dev, ino) {
            nominees.push((pid, st, path));
        }
    }
    Ok(nominees)
}

/// The `flock` holder of `(dev, ino)` on live macOS, nominated from every process of this UID;
/// a caller attesting one pid compares it with the result. A holder is reported only while its
/// release watch is unfired. More than one unreleased nominee is ambiguous and an error, after a
/// brief settle window so a sibling child mid-fork/exec (whose `O_CLOEXEC` copy closes on exec)
/// does not cause a false refusal. A lock taken and released before the first call that sees it
/// reads as held: the watch comes too late.
#[cfg(target_os = "macos")]
fn darwin_holder(dev: u64, ino: u64) -> io::Result<Option<u32>> {
    let live = Path::new(crate::process::LIVE_PROC_ROOT);
    let released = |kq: &std::os::fd::OwnedFd| {
        crate::codex::kqueue_drain(kq).map_or(true, |fired| fired & DARWIN_RELEASE != 0)
    };
    let released_ids: Vec<(u32, String)> = {
        let mut cache = DARWIN_HOLDERS
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // 1. A dead or recycled pid's entry goes; dropping a Live one closes its descriptors. A read
        // that fails otherwise keeps the entry, so a released pid is not resurrected by it.
        for entries in cache.values_mut() {
            entries.retain(|e| {
                let (pid, st) = e.id();
                match crate::process::probe_starttime(live, pid) {
                    Ok(crate::process::StartTimeProbe::Gone) => false,
                    Ok(crate::process::StartTimeProbe::Known(now)) => now == st,
                    _ => true,
                }
            });
        }
        cache.retain(|_, entries| !entries.is_empty());
        let entries = cache.entry((dev, ino)).or_default();

        // 2. A watched holder holds until its watch fires or its flag is gone.
        if let Some(i) = entries
            .iter()
            .position(|e| matches!(e, DarwinEntry::Live { .. }))
        {
            if let DarwinEntry::Live {
                pid, starttime, kq, ..
            } = &entries[i]
            {
                if !released(kq) && darwin_flocked_path(*pid, starttime, dev, ino).is_some() {
                    return Ok(Some(*pid));
                }
                let (pid, starttime) = (*pid, starttime.clone());
                // Replacing the entry drops, and so closes, its watch.
                entries[i] = DarwinEntry::Released { pid, starttime };
            }
        }
        entries
            .iter()
            .map(|e| {
                let (pid, st) = e.id();
                (pid, st.to_string())
            })
            .collect()
    };

    // 3. Nominees: the lock flag set, and not released. On macOS, a child spawned by the holder
    // briefly mirrors the parent's O_CLOEXEC descriptors until exec closes them, so retry briefly
    // when multiple nominees appear before failing closed. The deadline is fixed once after the
    // first scan, and any surviving sole nominee must already have been present in the first scan.
    let mut nominees = darwin_nominees(live, dev, ino, &released_ids)?;
    darwin_test_hold("darwin-holder-after-first-scan");
    if nominees.len() > 1 {
        let initial_nominees: Vec<(u32, String)> = nominees
            .iter()
            .map(|(pid, st, _)| (*pid, st.clone()))
            .collect();
        let deadline = std::time::Instant::now() + DARWIN_AMBIGUITY_SETTLE;
        while nominees.len() > 1 && std::time::Instant::now() < deadline {
            std::thread::sleep(DARWIN_AMBIGUITY_POLL);
            nominees = darwin_nominees(live, dev, ino, &released_ids)?;
        }
        if nominees.len() == 1
            && !initial_nominees
                .iter()
                .any(|(ipid, ist)| *ipid == nominees[0].0 && ist == &nominees[0].1)
        {
            return Err(io::Error::other(
                "presence lock holder changed during settle window",
            ));
        }
    }
    let (pid, starttime, path) = match nominees.len() {
        0 => return Ok(None),
        1 => nominees.remove(0),
        _ => {
            return Err(io::Error::other(
                "multiple lock holders detected for presence lock",
            ))
        }
    };

    // 4. Re-acquire the cache, watch, then confirm the nominee still has the flag and nothing
    // fired meanwhile.
    let mut cache = DARWIN_HOLDERS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let entries = cache.entry((dev, ino)).or_default();
    if let Some(i) = entries
        .iter()
        .position(|e| matches!(e, DarwinEntry::Live { .. }))
    {
        if let DarwinEntry::Live {
            pid: live_pid,
            starttime: live_st,
            kq,
            ..
        } = &entries[i]
        {
            if !released(kq) && darwin_flocked_path(*live_pid, live_st, dev, ino).is_some() {
                return Ok(Some(*live_pid));
            }
            let (live_pid, live_st) = (*live_pid, live_st.clone());
            entries[i] = DarwinEntry::Released {
                pid: live_pid,
                starttime: live_st,
            };
        }
    }
    if entries.iter().any(|e| e.id() == (pid, starttime.as_str())) {
        return Ok(None);
    }
    let Some((kq, evt)) = darwin_watch(&path, dev, ino) else {
        return Ok(None);
    };
    if darwin_flocked_path(pid, &starttime, dev, ino).is_none() || released(&kq) {
        entries.push(DarwinEntry::Released { pid, starttime });
        return Ok(None);
    }
    entries.push(DarwinEntry::Live {
        pid,
        starttime,
        kq,
        _evt: evt,
    });
    Ok(Some(pid))
}

const DEFAULT_AGY_BIN: &str = "agy";

/// Whether the default bare `agy` resolves to an executable regular file on this process's PATH.
fn agy_on_path() -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::env::var_os("PATH").is_some_and(|paths| {
        std::env::split_paths(&paths).any(|dir| {
            fs::metadata(dir.join(DEFAULT_AGY_BIN))
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
    })
}

#[derive(Debug, Clone)]
pub struct AgyConfig {
    pub presence_dir: PathBuf,
    pub brain_dir: PathBuf,
    pub proc_locks_path: PathBuf,
    pub proc_root: PathBuf,
    /// An explicit value wins; the default bare name falls back to the holder's exe, then the first pinned exe.
    pub agy_bin: String,
    pub trusted_agy_exes: Vec<PathBuf>,
    /// Require exact canonical path match instead of default canonical file-name match (`--agy-exe-strict`).
    pub agy_exe_strict: bool,
    /// Last observed executable path drift for `xmsg doctor`.
    pub exe_drift: crate::process::ExeDriftSlot,
}

impl AgyConfig {
    /// The program delivery spawns. An explicit `agy_bin` wins; then the bare `agy` when it
    /// resolves on the daemon's own PATH (a wrapper script keeps its environment); then the first
    /// pinned exe; then the attested holder's executable; else the bare name, which fails as before.
    fn delivery_program(&self, holder_exe: Option<PathBuf>) -> std::ffi::OsString {
        self.delivery_program_with(holder_exe, agy_on_path())
    }

    fn delivery_program_with(
        &self,
        holder_exe: Option<PathBuf>,
        agy_on_path: bool,
    ) -> std::ffi::OsString {
        if self.agy_bin != DEFAULT_AGY_BIN || agy_on_path {
            return self.agy_bin.clone().into();
        }
        match self.trusted_agy_exes.first().cloned().or(holder_exe) {
            Some(exe) => exe.into_os_string(),
            None => {
                tracing::debug!("no pinned agy exe or holder exe; delivering via PATH lookup");
                self.agy_bin.clone().into()
            }
        }
    }

    pub fn effective_brain_dir(&self) -> PathBuf {
        if !self.brain_dir.as_os_str().is_empty() {
            self.brain_dir.clone()
        } else {
            self.presence_dir
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join("brain")
        }
    }
}

impl Default for AgyConfig {
    fn default() -> Self {
        let lookup = crate::install_paths::SystemHomeLookup;
        let env = crate::install_paths::ResolveEnv::from_process(&lookup);
        // Optional harness discovery: explicit env wins; otherwise omit when account home is
        // unavailable and never fall back to CWD.
        let opt_home = crate::install_paths::resolve_optional_home(&env);
        let presence_dir = std::env::var("XMSG_AGY_PRESENCE_DIR")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .and_then(|v| {
                crate::install_paths::expand_explicit_path(std::path::Path::new(v.trim()), &env)
                    .ok()
            })
            .or_else(|| {
                opt_home
                    .as_ref()
                    .map(|home| home.join(".gemini/antigravity-cli/presence"))
            })
            .unwrap_or_default();
        let brain_dir = std::env::var("XMSG_AGY_BRAIN_DIR")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .and_then(|v| {
                crate::install_paths::expand_explicit_path(std::path::Path::new(v.trim()), &env)
                    .ok()
            })
            .or_else(|| {
                opt_home
                    .as_ref()
                    .map(|home| home.join(".gemini/antigravity-cli/brain"))
            })
            .unwrap_or_default();
        Self {
            presence_dir,
            brain_dir,
            proc_locks_path: PathBuf::from(LIVE_PROC_LOCKS),
            proc_root: PathBuf::from(crate::process::LIVE_PROC_ROOT),
            agy_bin: DEFAULT_AGY_BIN.to_string(),
            trusted_agy_exes: Vec::new(),
            agy_exe_strict: false,
            exe_drift: crate::process::new_exe_drift_slot(),
        }
    }
}

pub fn dev_major(dev: u64) -> u32 {
    (((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff)) as u32
}

pub fn dev_minor(dev: u64) -> u32 {
    ((dev & 0xff) | ((dev >> 12) & !0xff)) as u32
}

/// Parses a single line from /proc/locks.
/// Format: "22: FLOCK ADVISORY WRITE 2739763 00:2e:1148992 0 EOF"
pub fn parse_locks_line(line: &str) -> Option<(u32, u32, u32, u64)> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 7 {
        return None;
    }
    let lock_type = parts[1];
    let access = parts[3];
    if lock_type != "FLOCK" {
        return None;
    }
    if access != "WRITE" {
        return None;
    }
    let pid: u32 = parts[4].parse().ok()?;
    let dev_ino = parts[5];
    let di_parts: Vec<&str> = dev_ino.split(':').collect();
    if di_parts.len() != 3 {
        return None;
    }
    let maj = u32::from_str_radix(di_parts[0], 16).ok()?;
    let min = u32::from_str_radix(di_parts[1], 16).ok()?;
    let ino: u64 = di_parts[2].parse().ok()?;
    Some((pid, maj, min, ino))
}

/// Finds the holder PID of an exclusive write lock for a given (dev_major, dev_minor, inode).
/// READ-ONLY: Never acquires, opens, or flocks the file.
/// If multiple distinct PIDs match the target inode, returns an ambiguity error.
pub fn find_lock_holder(
    proc_locks_path: &Path,
    dev_major: u32,
    dev_minor: u32,
    target_inode: u64,
) -> io::Result<Option<u32>> {
    let content = match fs::read_to_string(proc_locks_path) {
        Ok(c) => c,
        Err(e) if e.kind() == io::ErrorKind::NotFound && !cfg!(target_os = "linux") => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "agy presence lock table {} not found on this platform",
                    proc_locks_path.display()
                ),
            ));
        }
        Err(e) => return Err(e),
    };
    let mut matching_pids = std::collections::HashSet::new();
    for line in content.lines() {
        if let Some((pid, maj, min, ino)) = parse_locks_line(line) {
            if maj == dev_major && min == dev_minor && ino == target_inode {
                matching_pids.insert(pid);
            }
        }
    }
    if matching_pids.is_empty() {
        Ok(None)
    } else if matching_pids.len() == 1 {
        Ok(matching_pids.into_iter().next())
    } else {
        Err(io::Error::other(
            "multiple lock holders detected for presence lock",
        ))
    }
}

/// Finds the holder PID of a conversation's presence lock file.
pub fn get_presence_lock_holder(
    presence_dir: &Path,
    proc_locks_path: &Path,
    conversation_id: &str,
) -> io::Result<Option<u32>> {
    get_presence_lock_holder_in_proc(
        Path::new(crate::process::LIVE_PROC_ROOT),
        presence_dir,
        proc_locks_path,
        conversation_id,
    )
}

/// Finds the holder PID of a conversation's presence lock file using `proc_root` (`fdinfo` first,
/// falling back to `proc_locks_path` only for non-live test fixtures without an `fdinfo` lock).
pub fn get_presence_lock_holder_in_proc(
    proc_root: &Path,
    presence_dir: &Path,
    proc_locks_path: &Path,
    conversation_id: &str,
) -> io::Result<Option<u32>> {
    let lock_path = presence_dir.join(format!("{conversation_id}.lock"));
    let meta = match fs::metadata(&lock_path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };

    use std::os::unix::fs::MetadataExt;
    find_lock_holder_fdinfo(proc_root, proc_locks_path, meta.dev(), meta.ino())
}

/// The holders of the FLOCK write locks on inode `ino` in one `/proc/<pid>/fdinfo/<fd>` text.
/// The lines' `MAJ:MIN` is not compared with the fd's `stat`: on overlayfs it is the overlay's
/// device while `stat` reports the upper layer's. The kernel lists only the locks taken through
/// that open file, so the caller's `stat` match on the fd already names the device.
pub fn fdinfo_flock_holders(info: &str, ino: u64) -> impl Iterator<Item = u32> + '_ {
    info.lines()
        .filter_map(|l| l.strip_prefix("lock:"))
        .filter_map(parse_locks_line)
        .filter(move |&(.., i)| i == ino)
        .map(|(p, ..)| p)
}

/// The FLOCK holder of the file `(dev, ino)` as seen from `pid`, which has it open: the
/// attestation form of [`find_lock_holder`]. Reads the `lock:` lines of
/// `/proc/<pid>/fdinfo/<fd>` for each of `pid`'s fds on that file, each one seq_file record and
/// so read whole. `/proc/locks` is not: its reader resumes by line index at every read(2), so a
/// lock released anywhere on the host between two reads skips a line, the holder's included,
/// and a held presence lock reads as unheld. Falls back to `proc_locks_path` only when it is a
/// test fixture and `fdinfo` carried no lock for `(dev, ino)`.
pub fn attested_lock_holder(
    proc_root: &Path,
    proc_locks_path: &Path,
    pid: u32,
    dev: u64,
    ino: u64,
) -> io::Result<Option<u32>> {
    let (maj, min) = (dev_major(dev), dev_minor(dev));
    // The watched lock flag stands in for `fdinfo`, with the same fixture fallback.
    #[cfg(target_os = "macos")]
    if proc_root == Path::new(crate::process::LIVE_PROC_ROOT) {
        return match darwin_holder(dev, ino)? {
            None if proc_locks_path != Path::new(LIVE_PROC_LOCKS) => {
                find_lock_holder(proc_locks_path, maj, min, ino)
            }
            holder => Ok(holder),
        };
    }
    use std::os::unix::fs::MetadataExt;
    let proc_dir = proc_root.join(pid.to_string());
    let mut holders = HashSet::new();
    match fs::read_dir(proc_dir.join("fd")) {
        Ok(entries) => {
            for entry in entries.flatten() {
                // An fd closed since the listing is no longer this file: skipped.
                let Ok(meta) = fs::metadata(entry.path()) else {
                    continue;
                };
                if (meta.dev(), meta.ino()) != (dev, ino) {
                    continue;
                }
                let Ok(info) = fs::read_to_string(proc_dir.join("fdinfo").join(entry.file_name()))
                else {
                    continue;
                };
                holders.extend(fdinfo_flock_holders(&info, ino));
            }
        }
        Err(e) if proc_locks_path == Path::new(LIVE_PROC_LOCKS) => return Err(e),
        Err(_) => {}
    }
    match holders.len() {
        0 => {
            if proc_locks_path != Path::new(LIVE_PROC_LOCKS) {
                find_lock_holder(proc_locks_path, maj, min, ino)
            } else {
                Ok(None)
            }
        }
        1 => Ok(holders.into_iter().next()),
        _ => Err(io::Error::other(
            "multiple lock holders detected for presence lock",
        )),
    }
}

/// Finds the FLOCK holder PID of `(dev, ino)` across `proc_root` by inspecting `<pid>/fd` and
/// `<pid>/fdinfo/<fd>` for processes owned by the current UID (or in a mock `proc_root`), so
/// listing and watcher checks never depend on a multi-read `/proc/locks` scan. Falls back to
/// `proc_locks_path` only when it is a test fixture and `fdinfo` carried no lock for `(dev, ino)`.
pub fn find_lock_holder_fdinfo(
    proc_root: &Path,
    proc_locks_path: &Path,
    dev: u64,
    ino: u64,
) -> io::Result<Option<u32>> {
    let (maj, min) = (dev_major(dev), dev_minor(dev));
    // The watched lock flag stands in for `fdinfo`, with the same fixture fallback.
    #[cfg(target_os = "macos")]
    if proc_root == Path::new(crate::process::LIVE_PROC_ROOT) {
        return match darwin_holder(dev, ino)? {
            None if proc_locks_path != Path::new(LIVE_PROC_LOCKS) => {
                find_lock_holder(proc_locks_path, maj, min, ino)
            }
            holder => Ok(holder),
        };
    }
    let mut holders = HashSet::new();
    let my_uid = current_uid();
    let is_live_proc = proc_root == Path::new(crate::process::LIVE_PROC_ROOT);
    if let Ok(proc_entries) = fs::read_dir(proc_root) {
        for proc_entry in proc_entries.flatten() {
            let Some(_pid) = proc_entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
            else {
                continue;
            };
            let proc_dir = proc_entry.path();
            if is_live_proc {
                use std::os::unix::fs::MetadataExt;
                let Ok(pmeta) = fs::symlink_metadata(&proc_dir) else {
                    continue;
                };
                if pmeta.uid() != my_uid {
                    continue;
                }
            }
            let Ok(fd_entries) = fs::read_dir(proc_dir.join("fd")) else {
                continue;
            };
            for fd_entry in fd_entries.flatten() {
                use std::os::unix::fs::MetadataExt;
                let Ok(meta) = fs::metadata(fd_entry.path()) else {
                    continue;
                };
                if (meta.dev(), meta.ino()) != (dev, ino) {
                    continue;
                }
                let Ok(info) =
                    fs::read_to_string(proc_dir.join("fdinfo").join(fd_entry.file_name()))
                else {
                    continue;
                };
                holders.extend(fdinfo_flock_holders(&info, ino));
            }
        }
    }
    match holders.len() {
        0 => {
            if proc_locks_path != Path::new(LIVE_PROC_LOCKS) {
                find_lock_holder(proc_locks_path, maj, min, ino)
            } else {
                Ok(None)
            }
        }
        1 => Ok(holders.into_iter().next()),
        _ => Err(io::Error::other(
            "multiple lock holders detected for presence lock",
        )),
    }
}

/// Lists all active agy sessions: registered sessions from store (live via starttime),
/// plus, where presence locks can be checked, any unregistered presence lock holders.
pub fn list_agy_sessions(
    config: &AgyConfig,
    store: &AgyStore,
    query: &SessionsQuery,
) -> Vec<Session> {
    let mut sessions = Vec::new();
    let mut seen_keys = std::collections::HashSet::new();
    let mut seen_convs = std::collections::HashSet::new();
    let mut dead = Vec::new();

    // 1. Registered sessions in store
    {
        let store_lock = store.read().unwrap();
        for (id, info) in store_lock.iter() {
            if !is_agy_session_alive(&config.proc_root, info) {
                dead.push(id.clone());
                continue;
            }
            if !seen_keys.insert(info.session_key.clone()) {
                continue;
            }
            if !info.conversation_id.is_empty() {
                seen_convs.insert(info.conversation_id.clone());
            }

            let session = Session {
                session_id: if info.session_key.is_empty() {
                    info.conversation_id.clone()
                } else {
                    info.session_key.clone()
                },
                name: info
                    .label
                    .as_deref()
                    .and_then(crate::inbox::clean_label)
                    .or_else(|| {
                        if info.conversation_id.is_empty() {
                            None
                        } else {
                            Some(info.conversation_id.clone())
                        }
                    }),
                pid: info.pid,
                cwd: "/".to_string(),
                status: match &info.credentials {
                    None => "idle".to_string(),
                    Some(c) if c.is_stale => "stale".to_string(),
                    Some(_) => "idle".to_string(),
                },
                kind: "interactive".to_string(),
                entrypoint: None,
                version: None,
                started_at: info.registered_at as u64,
                updated_at: info.registered_at as u64,
                harness: "agy".to_string(),
                registered: Some(info.credentials.is_some()),
            };

            if let Some(ref q_status) = query.status {
                if session.status != *q_status {
                    continue;
                }
            }
            sessions.push(session);
        }
    }
    if !dead.is_empty() {
        let mut store_lock = store.write().unwrap();
        for d in dead {
            if let Some(removed) = store_lock.remove(&d) {
                record_evicted_agy_parent(store, &removed.session_key);
                if !removed.conversation_id.is_empty()
                    && removed.conversation_id != removed.session_key
                {
                    record_evicted_agy_parent(store, &removed.conversation_id);
                }
            } else {
                record_evicted_agy_parent(store, &d);
            }
        }
    }

    // 2. Unregistered sessions in presence_dir (where presence locks can be checked)
    if locks_supported(&config.proc_locks_path) {
        if let Ok(entries) = fs::read_dir(&config.presence_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) != Some("lock") {
                    continue;
                }
                let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                let conversation_id = stem.to_string();
                if seen_convs.contains(&conversation_id) {
                    continue;
                }
                let holder_pid = match get_presence_lock_holder_in_proc(
                    &config.proc_root,
                    &config.presence_dir,
                    &config.proc_locks_path,
                    &conversation_id,
                ) {
                    Ok(Some(pid)) => pid,
                    _ => continue,
                };
                if crate::process::starttime(&config.proc_root, holder_pid).is_err() {
                    continue;
                }
                let lock_mtime = fs::metadata(&path)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let session = Session {
                    session_id: conversation_id.clone(),
                    name: Some("agy".to_string()),
                    pid: holder_pid,
                    cwd: "/".to_string(),
                    status: "unregistered".to_string(),
                    kind: "interactive".to_string(),
                    entrypoint: None,
                    version: None,
                    started_at: lock_mtime,
                    updated_at: lock_mtime,
                    harness: "agy".to_string(),
                    registered: Some(false),
                };
                if let Some(ref q_status) = query.status {
                    if session.status != *q_status {
                        continue;
                    }
                }
                sessions.push(session);
            }
        }
    }

    sessions
}

/// Resolves an agy session reference (by conversation_id/session_id or holder PID).
pub fn resolve_agy_session(
    config: &AgyConfig,
    store: &AgyStore,
    ref_str: &str,
) -> Result<Option<Session>, AppError> {
    let query = SessionsQuery::default();
    let all = list_agy_sessions(config, store, &query);

    let raw = ref_str.strip_prefix("agy:").unwrap_or(ref_str);
    let ref_pid = raw.parse::<u32>().ok();

    let pid_starttime = raw
        .split_once(':')
        .and_then(|(p, st)| p.parse::<u32>().ok().map(|pid| (pid, st)));

    let matched: Vec<Session> = all
        .into_iter()
        .filter(|s| {
            if s.status == "unregistered" {
                // 1. By conversation id (as listed)
                if s.session_id == raw {
                    return true;
                }
                if let Some(ref name) = s.name {
                    if name == raw {
                        return true;
                    }
                }
                // 2. By agy:<pid>:<starttime> key where pid AND starttime match the lock holder
                if let Some((target_pid, expected_st)) = pid_starttime {
                    if s.pid == target_pid {
                        if let Ok(actual_st) = crate::process::starttime(&config.proc_root, s.pid) {
                            return actual_st == expected_st;
                        }
                    }
                }
                false
            } else {
                // Registered session in store
                if s.session_id == ref_str {
                    return true;
                }
                if s.session_id.strip_prefix("agy:").unwrap_or(&s.session_id) == raw {
                    return true;
                }
                if let Some(pid) = ref_pid {
                    if s.pid == pid {
                        return true;
                    }
                }
                if let Some(ref name) = s.name {
                    if name == ref_str || name == raw {
                        return true;
                    }
                }
                false
            }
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

/// Verifies registration parameters decoupled from socket I/O for direct testability.
pub fn verify_registration(
    config: &AgyConfig,
    my_uid: u32,
    peer_uid: u32,
    peer_pid: u32,
    req: &AgyRegisterRequest,
) -> Result<AgyRegistration, AppError> {
    let peer = crate::process::PeerCred::unpinned(peer_uid, peer_pid);
    verify_registration_peer(config, my_uid, &peer, req)
}

/// Like [`verify_registration`], starting from a [`crate::process::PeerCred`] whose root
/// pid may be pinned by an `SO_PEERPIDFD` file descriptor.
pub fn verify_registration_peer(
    config: &AgyConfig,
    my_uid: u32,
    peer: &crate::process::PeerCred,
    req: &AgyRegisterRequest,
) -> Result<AgyRegistration, AppError> {
    let proc_root = &config.proc_root;
    let proc_locks = &config.proc_locks_path;
    let presence_dir = &config.presence_dir;
    let peer_uid = peer.uid;
    let peer_pid = peer.pid.unwrap_or(0);
    // 1. Peer UID verification
    if peer_uid != my_uid {
        return Err(AppError::NotRecipient(format!(
            "peer UID {peer_uid} does not match server UID {my_uid}"
        )));
    }

    // XB2 F1: conversation_id must be UUID-shaped before any path join or store insert.
    if !crate::claim::is_uuid_shaped(&req.conversation_id) {
        return Err(AppError::BadRequest(format!(
            "invalid conversation_id '{}': must be a UUID",
            req.conversation_id
        )));
    }

    // 3. Resolve presence lock file and canonical (dev, inode)
    let lock_file = presence_dir.join(format!("{}.lock", req.conversation_id));
    let meta = match fs::metadata(&lock_file) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(AppError::Gone {
                session_id: req.conversation_id.clone(),
                pid: 0,
            });
        }
        Err(e) => {
            return Err(AppError::Internal(format!(
                "failed to stat presence lock file: {e}"
            )));
        }
    };
    use std::os::unix::fs::MetadataExt;
    let target_dev = meta.dev();
    let target_ino = meta.ino();

    // 4. Canonicalize trusted exes
    let trusted_canons = trusted_canons(config);

    // 5. Ancestor walk from peer to find an ancestor satisfying BOTH (a) and (b)
    let mut chosen_ancestor: Option<(u32, String, AgyPinMatch)> = None;

    // `st1` is the start the walk read; the step 7 re-read must still equal it.
    for (curr_pid, st1) in crate::process::Ancestry::from_peer(proc_root, peer).take(32) {
        if curr_pid <= 1 {
            break;
        }

        // (a) EXECUTABLE check: kernel-reported executable matches a trusted exe (by name by default, or exact path if strict)
        let exe_eval = match crate::process::exe_path(proc_root, curr_pid) {
            Ok(exe) => evaluate_agy_exe(&trusted_canons, exe, config.agy_exe_strict),
            Err(_) => Err(None),
        };

        // (b) OPEN FILE check: ancestor has presence lock (target_dev, target_ino) open
        let has_file_open = || match crate::process::open_file_ids(proc_root, curr_pid) {
            Ok(ids) => ids.contains(&(target_dev, target_ino)),
            Err(_) => false,
        };

        match exe_eval {
            Ok(pin_match) => {
                if has_file_open() {
                    chosen_ancestor = Some((curr_pid, st1, pin_match));
                    break;
                }
            }
            Err(Some(drifted_canon)) => {
                if has_file_open() {
                    crate::process::record_exe_drift(
                        &config.exe_drift,
                        curr_pid,
                        &st1,
                        drifted_canon,
                        true,
                        crate::storage::now_epoch_secs(),
                    );
                }
            }
            Err(None) => {}
        }
    }

    let (chosen_pid, initial_starttime, chosen_pin_match) = match chosen_ancestor {
        Some(triple) => triple,
        None => {
            return Err(AppError::NotRecipient(format!(
                "peer PID {peer_pid} has no ancestor matching a trusted agy executable with presence lock open"
            )));
        }
    };

    // 6. A FLOCK holder must exist AND equal chosen_pid (`attested_lock_holder`: chosen_pid's
    // fdinfo on live Linux, the watched lock flag on live macOS, else the fixture).
    if locks_supported(proc_locks) {
        match attested_lock_holder(proc_root, proc_locks, chosen_pid, target_dev, target_ino) {
            Ok(Some(flock_holder)) => {
                if flock_holder != chosen_pid {
                    return Err(AppError::NotRecipient(format!(
                        "FLOCK holder PID {flock_holder} does not match chosen ancestor PID {chosen_pid}"
                    )));
                }
            }
            Ok(None) => {
                return Err(AppError::NotRecipient(format!(
                    "presence lock file has no FLOCK holder ({proc_locks:?})"
                )));
            }
            Err(e) => {
                return Err(AppError::Ambiguous(format!("ambiguous presence lock: {e}")));
            }
        }
    }

    // 7. Verify starttime stability to guard against PID recycling race
    let st2 = crate::process::starttime(proc_root, chosen_pid).map_err(|e| {
        AppError::Internal(format!(
            "failed to read starttime for PID {chosen_pid}: {e}"
        ))
    })?;
    if initial_starttime != st2 {
        return Err(AppError::Internal(format!(
            "process starttime changed during verification for PID {chosen_pid}"
        )));
    }
    record_chosen_agy_exe_match(config, chosen_pid, &st2, chosen_pin_match);
    let session_key = req.conversation_id.clone();

    Ok(AgyRegistration {
        pid: chosen_pid,
        starttime: st2,
        session_key,
    })
}

/// Attests that a connecting peer (e.g. `xmsg mcp`) descends from an Antigravity process
/// holding a valid presence lock.
pub fn attest_mcp_caller(
    config: &AgyConfig,
    my_uid: u32,
    peer_uid: u32,
    peer_pid: u32,
) -> Result<(AgyRegistration, String), AppError> {
    let peer = crate::process::PeerCred::unpinned(peer_uid, peer_pid);
    attest_mcp_caller_peer(config, my_uid, &peer)
}

/// Like [`attest_mcp_caller`], starting from a [`crate::process::PeerCred`] whose root pid
/// may be pinned by an `SO_PEERPIDFD` file descriptor.
pub fn attest_mcp_caller_peer(
    config: &AgyConfig,
    my_uid: u32,
    peer: &crate::process::PeerCred,
) -> Result<(AgyRegistration, String), AppError> {
    let proc_root = &config.proc_root;
    let proc_locks = &config.proc_locks_path;
    let presence_dir = &config.presence_dir;
    let peer_uid = peer.uid;
    let peer_pid = peer.pid.unwrap_or(0);
    // 1. Peer UID verification
    if peer_uid != my_uid {
        return Err(AppError::NotRecipient(format!(
            "peer UID {peer_uid} does not match server UID {my_uid}"
        )));
    }

    // 3. Canonicalize trusted exes
    let trusted_canons = trusted_canons(config);

    // 4. Read presence directory entries to know target locks
    let mut presence_locks = Vec::new();
    if let Ok(entries) = fs::read_dir(presence_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("lock") {
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    if let Ok(meta) = fs::metadata(&path) {
                        use std::os::unix::fs::MetadataExt;
                        presence_locks.push((stem.to_string(), meta.dev(), meta.ino()));
                    }
                }
            }
        }
    }

    if presence_locks.is_empty() {
        return Err(AppError::NotRecipient(
            "no presence lock files found in presence directory".to_string(),
        ));
    }

    // 5. Ancestor walk from peer to find an ancestor satisfying BOTH (a) and (b)
    let mut chosen: Option<(u32, String, String, AgyPinMatch)> = None;

    // `st1` is the start the walk read; the final re-read must still equal it.
    for (curr_pid, st1) in crate::process::Ancestry::from_peer(proc_root, peer).take(32) {
        if curr_pid <= 1 {
            break;
        }

        // (a) EXECUTABLE check: kernel-reported executable matches a trusted exe (by name by default, or exact path if strict)
        let exe_eval = match crate::process::exe_path(proc_root, curr_pid) {
            Ok(exe) => evaluate_agy_exe(&trusted_canons, exe, config.agy_exe_strict),
            Err(_) => Err(None),
        };

        match exe_eval {
            Ok(pin_match) => {
                // (b) OPEN FILE check: ancestor has presence lock open
                let open_ids =
                    crate::process::open_file_ids(proc_root, curr_pid).unwrap_or_default();
                for (conv_id, target_dev, target_ino) in &presence_locks {
                    if open_ids.contains(&(*target_dev, *target_ino)) {
                        let flock_ok = locks_supported(proc_locks)
                            && matches!(
                                attested_lock_holder(
                                    proc_root,
                                    proc_locks,
                                    curr_pid,
                                    *target_dev,
                                    *target_ino,
                                ),
                                Ok(Some(holder)) if holder == curr_pid
                            );

                        if flock_ok {
                            chosen = Some((curr_pid, st1, conv_id.clone(), pin_match));
                            break;
                        }
                    }
                }
                if chosen.is_some() {
                    break;
                }
            }
            Err(Some(drifted_canon)) => {
                let open_ids =
                    crate::process::open_file_ids(proc_root, curr_pid).unwrap_or_default();
                let holds_any = presence_locks
                    .iter()
                    .any(|(_, dev, ino)| open_ids.contains(&(*dev, *ino)));
                if holds_any {
                    crate::process::record_exe_drift(
                        &config.exe_drift,
                        curr_pid,
                        &st1,
                        drifted_canon,
                        true,
                        crate::storage::now_epoch_secs(),
                    );
                }
            }
            Err(None) => {}
        }
    }

    let (chosen_pid, initial_starttime, conv_id, chosen_pin_match) = match chosen {
        Some(quad) => quad,
        None => {
            return Err(AppError::NotRecipient(format!(
                "peer PID {peer_pid} has no ancestor matching a trusted agy executable with presence lock open"
            )));
        }
    };

    // Verify starttime stability
    let st2 = crate::process::starttime(proc_root, chosen_pid).map_err(|e| {
        AppError::Internal(format!(
            "failed to read starttime for PID {chosen_pid}: {e}"
        ))
    })?;
    if initial_starttime != st2 {
        return Err(AppError::Internal(format!(
            "process starttime changed during verification for PID {chosen_pid}"
        )));
    }
    record_chosen_agy_exe_match(config, chosen_pid, &st2, chosen_pin_match);
    let session_key = conv_id.clone();

    Ok((
        AgyRegistration {
            pid: chosen_pid,
            starttime: st2,
            session_key,
        },
        conv_id,
    ))
}

pub fn record_evicted_agy_parent(store: &AgyStore, parent_id: &str) {
    if parent_id.is_empty() {
        return;
    }
    if let Ok(mut guard) = store.evicted_parents.lock() {
        guard.push(parent_id.to_string());
    }
}

/// Purges `subagents` rows (sparing `instance_queue` rows per D9, E1) for any agy parent
/// that `list_agy_sessions` or `deliver_agy_envelope` evicted from `store`, or whose entry in
/// `store` is no longer live.
pub fn purge_evicted_agy_subagents(
    conn: &rusqlite::Connection,
    proc_root: &Path,
    store: &AgyStore,
) {
    let mut newly_dead = Vec::new();
    {
        let store_lock = store.read().unwrap();
        for (id, info) in store_lock.iter() {
            if !is_agy_session_alive(proc_root, info) {
                newly_dead.push(id.clone());
            }
        }
    }
    if !newly_dead.is_empty() {
        let mut store_lock = store.write().unwrap();
        for d in newly_dead {
            if let Some(removed) = store_lock.remove(&d) {
                record_evicted_agy_parent(store, &removed.session_key);
                if !removed.conversation_id.is_empty()
                    && removed.conversation_id != removed.session_key
                {
                    record_evicted_agy_parent(store, &removed.conversation_id);
                }
            } else {
                record_evicted_agy_parent(store, &d);
            }
        }
    }
    let drained: Vec<String> = match store.evicted_parents.lock() {
        Ok(mut guard) => std::mem::take(&mut *guard),
        Err(_) => Vec::new(),
    };
    if drained.is_empty() {
        return;
    }
    let store_lock = store.read().unwrap();
    for parent_id in drained {
        let still_live = store_lock.values().any(|info| {
            (info.session_key == parent_id || info.conversation_id == parent_id)
                && is_agy_session_alive(proc_root, info)
        });
        if !still_live {
            let _ = crate::session_context::end(conn, &parent_id, "agy");
            let _ = crate::storage::subagent_delete_rows_only_for_parent(conn, &parent_id);
        }
    }
}

/// Parsed descriptor from `brain/<P>/.system_generated/subagents/<X>.json` (HA9-A.agy §2.2).
#[derive(Debug, Clone)]
pub struct AgySubagentDescriptor {
    pub conversation_id: String,
    pub role: Option<String>,
    pub type_name: Option<String>,
    pub spawn_step_index: i64,
}

fn read_agy_descriptor_file(path: &Path, expected_id: &str) -> Option<AgySubagentDescriptor> {
    let raw = fs::read_to_string(path).ok()?;
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let conv_id = val
        .get("conversationId")
        .or_else(|| val.get("id"))
        .and_then(|v| v.as_str())?;
    if conv_id != expected_id {
        return None;
    }
    let raw_role = val
        .get("subagentDescriptor")
        .and_then(|d| d.get("role"))
        .or_else(|| val.get("role"))
        .and_then(|v| v.as_str());
    let role = raw_role
        .map(str::trim)
        .filter(|r| crate::claim::validate_subagent_name(r).is_ok())
        .map(str::to_string);
    let type_name = val
        .get("subagentDescriptor")
        .and_then(|d| d.get("typeName"))
        .or_else(|| val.get("typeName"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let spawn_step_index = val
        .get("spawnStepIndex")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    Some(AgySubagentDescriptor {
        conversation_id: conv_id.to_string(),
        role,
        type_name,
        spawn_step_index,
    })
}

/// Looks up `brain/<P>/.system_generated/subagents/<conv_id>.json` across the default `brain_dir`
/// (`AgyConfig::default().effective_brain_dir()`), returning `Some(descriptor)` when `conv_id`
/// is a subagent with a valid descriptor under some parent `<P>`, or `None` when `conv_id` is
/// a root session (or not UUID-shaped).
pub fn find_agy_subagent_descriptor(conv_id: &str) -> Option<AgySubagentDescriptor> {
    let config = AgyConfig::default();
    find_agy_subagent_descriptor_in(&config.effective_brain_dir(), conv_id)
}

/// Like [`find_agy_subagent_descriptor`], reading under `brain_dir`.
pub fn find_agy_subagent_descriptor_in(
    brain_dir: &Path,
    conv_id: &str,
) -> Option<AgySubagentDescriptor> {
    if !crate::claim::is_uuid_shaped(conv_id) {
        return None;
    }
    let entries = fs::read_dir(brain_dir).ok()?;
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(parent_id) = file_name.to_str() else {
            continue;
        };
        if !crate::claim::is_uuid_shaped(parent_id) || parent_id == conv_id {
            continue;
        }
        let desc_path = entry
            .path()
            .join(".system_generated")
            .join("subagents")
            .join(format!("{conv_id}.json"));
        if let Some(desc) = read_agy_descriptor_file(&desc_path, conv_id) {
            return Some(desc);
        }
    }
    None
}

fn read_agy_descriptors_for_parent(
    brain_dir: &Path,
    parent_id: &str,
) -> Vec<AgySubagentDescriptor> {
    if !crate::claim::is_uuid_shaped(parent_id) {
        return Vec::new();
    }
    let dir = brain_dir
        .join(parent_id)
        .join(".system_generated")
        .join("subagents");
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if !crate::claim::is_uuid_shaped(stem) {
            continue;
        }
        if let Some(desc) = read_agy_descriptor_file(&path, stem) {
            out.push(desc);
        }
    }
    out.sort_by(|a, b| a.conversation_id.cmp(&b.conversation_id));
    out
}

/// Resolves role collisions across all descriptors under one parent P (HA9-A.agy §2.3, OQ5):
/// two children with one role under one P resolve to the descriptor with the greatest
/// `spawnStepIndex`; a tie binds the role to neither.
fn compute_agy_effective_names(
    descriptors: &[AgySubagentDescriptor],
) -> HashMap<String, Option<String>> {
    let mut max_step_by_role: HashMap<&str, (i64, usize)> = HashMap::new();
    for d in descriptors {
        if let Some(ref role) = d.role {
            match max_step_by_role.get_mut(role.as_str()) {
                None => {
                    max_step_by_role.insert(role.as_str(), (d.spawn_step_index, 1));
                }
                Some((max_step, count)) => {
                    if d.spawn_step_index > *max_step {
                        *max_step = d.spawn_step_index;
                        *count = 1;
                    } else if d.spawn_step_index == *max_step {
                        *count += 1;
                    }
                }
            }
        }
    }
    let mut out = HashMap::with_capacity(descriptors.len());
    for d in descriptors {
        let effective = d.role.as_ref().and_then(|role| {
            let (max_step, count) = max_step_by_role.get(role.as_str())?;
            if d.spawn_step_index == *max_step && *count == 1 {
                Some(role.clone())
            } else {
                None
            }
        });
        out.insert(d.conversation_id.clone(), effective);
    }
    out
}

/// Admits `(parent_id, child_id)` from agy's own descriptor file (HA9-A.agy §2.2, §2.3, E4).
/// Refuses a `child_id` that is not UUID-shaped before forming any path, and otherwise
/// succeeds only if `brain/<P>/.system_generated/subagents/<X>.json` exists and its
/// `conversationId` equals `child_id`.
pub fn admit_agy(
    conn: &rusqlite::Connection,
    brain_dir: &Path,
    parent_id: &str,
    child_id: &str,
    now: i64,
) -> Result<Option<crate::storage::SubagentBinding>, AppError> {
    if !crate::claim::is_uuid_shaped(parent_id) || !crate::claim::is_uuid_shaped(child_id) {
        return Ok(None);
    }
    let desc_path = brain_dir
        .join(parent_id)
        .join(".system_generated")
        .join("subagents")
        .join(format!("{child_id}.json"));
    let Some(target_desc) = read_agy_descriptor_file(&desc_path, child_id) else {
        return Ok(None);
    };
    let all_descriptors = read_agy_descriptors_for_parent(brain_dir, parent_id);
    let effective_names = compute_agy_effective_names(&all_descriptors);

    // Sync any sibling rows whose role winner changed (e.g. a later `spawnStepIndex` or tie).
    for d in &all_descriptors {
        if d.conversation_id == child_id {
            continue;
        }
        if crate::storage::get_subagent(conn, parent_id, &d.conversation_id)
            .map_err(|e| AppError::Internal(e.to_string()))?
            .is_some()
        {
            let eff_name = effective_names
                .get(&d.conversation_id)
                .and_then(|n| n.as_deref());
            crate::storage::subagent_upsert_agy(
                conn,
                parent_id,
                &d.conversation_id,
                eff_name,
                d.type_name.as_deref(),
                now,
            )
            .map_err(|e| AppError::Internal(e.to_string()))?;
        }
    }

    let eff_name = effective_names.get(child_id).and_then(|n| n.as_deref());
    crate::storage::subagent_upsert_agy(
        conn,
        parent_id,
        child_id,
        eff_name,
        target_desc.type_name.as_deref(),
        now,
    )
    .map_err(|e| AppError::Internal(e.to_string()))?;

    crate::storage::get_subagent(conn, parent_id, child_id)
        .map_err(|e| AppError::Internal(e.to_string()))
}

/// Rescans `brain/<P>/.system_generated/subagents/*.json` at P's registration or `mcp_start`,
/// clearing the turn columns of every row under P in the same batch (HA9-A.agy §2.2, §2.4, D9).
pub fn rescan_agy_subagents(
    conn: &rusqlite::Connection,
    brain_dir: &Path,
    parent_id: &str,
    now: i64,
) -> Result<(), AppError> {
    if !crate::claim::is_uuid_shaped(parent_id) {
        return Ok(());
    }
    crate::storage::subagent_clear_turns_for_parent(conn, parent_id)
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let all_descriptors = read_agy_descriptors_for_parent(brain_dir, parent_id);
    let effective_names = compute_agy_effective_names(&all_descriptors);
    for d in &all_descriptors {
        let eff_name = effective_names
            .get(&d.conversation_id)
            .and_then(|n| n.as_deref());
        crate::storage::subagent_upsert_agy(
            conn,
            parent_id,
            &d.conversation_id,
            eff_name,
            d.type_name.as_deref(),
            now,
        )
        .map_err(|e| AppError::Internal(e.to_string()))?;
    }
    Ok(())
}

/// Moves undelivered `instance_queue` messages for not-in-turn subagents of live `agy` parents
/// into their parent's `agy_pending_messages` queue with the `to=<P>/<child> agent_id=<X>`
/// header (HA9-A.agy §2.4, §2.5, E1). While an agy parent is not live in `store`, its child's
/// `instance_queue` rows remain untouched.
pub fn sweep_agy_subagent_queues(
    conn: &rusqlite::Connection,
    proc_root: &Path,
    store: &AgyStore,
) -> Result<(), AppError> {
    let now = crate::storage::now_epoch_secs();
    let all_subagents =
        crate::storage::list_all_subagents(conn).map_err(|e| AppError::Internal(e.to_string()))?;
    if all_subagents.is_empty() {
        return Ok(());
    }
    let live_parents: HashSet<String> = {
        let store_lock = store.read().unwrap();
        let mut set = HashSet::new();
        for info in store_lock.values() {
            if is_agy_session_alive(proc_root, info) {
                if !info.session_key.is_empty() {
                    set.insert(info.session_key.clone());
                }
                if !info.conversation_id.is_empty() {
                    set.insert(info.conversation_id.clone());
                }
            }
        }
        set
    };
    for sub in all_subagents {
        if crate::claim::is_subagent_in_turn(proc_root, &sub) {
            continue;
        }
        if sub.turn_pid.is_some() {
            let _ = crate::storage::subagent_stop_turn(conn, &sub.parent, &sub.agent_id);
        }
        if !live_parents.contains(&sub.parent) {
            continue;
        }
        let sub_queue_id = format!("{}/{}", sub.parent, sub.agent_id);
        let child_part = sub.name.as_deref().unwrap_or(&sub.agent_id);
        let header = format!("to={}/{} agent_id={}", sub.parent, child_part, sub.agent_id);
        let tx = conn
            .unchecked_transaction()
            .map_err(|e| AppError::Internal(e.to_string()))?;
        for message in crate::storage::move_queued(&tx, &sub_queue_id, now)
            .map_err(|e| AppError::Internal(e.to_string()))?
        {
            let body_with_header = format!("{header}\n{}", message.body);
            let agy_msg = crate::storage::AgyPendingMessage {
                id: message.id.clone(),
                session_id: sub.parent.clone(),
                created_at: message.created_at,
                from_name: message.from_name.clone(),
                bytes: body_with_header.len(),
                text: body_with_header,
                envelope: format!(
                    "[xmsg] from={} message_id={}\n{header}\n\n{}",
                    message.from_name, message.id, message.body
                ),
                delivered_at: None,
            };
            if !crate::storage::insert_agy_message(&tx, &agy_msg)
                .map_err(|e| AppError::Internal(e.to_string()))?
            {
                crate::storage::unmove_queued(&tx, &message.id)
                    .map_err(|e| AppError::Internal(e.to_string()))?;
            }
        }
        tx.commit().map_err(|e| AppError::Internal(e.to_string()))?;
    }
    Ok(())
}

fn prepare_agy_queue(
    config: &AgyConfig,
    store: &AgyStore,
    db: &Arc<Mutex<rusqlite::Connection>>,
    session_key: &str,
    conv_id: &str,
    reply_ttl: Duration,
) -> Result<Vec<crate::storage::AgyPendingMessage>, AppError> {
    if !crate::claim::is_uuid_shaped(conv_id) {
        return Ok(Vec::new());
    }
    let db_lock = db.lock().map_err(|e| {
        AppError::Internal(format!("failed to lock db for agy queue preparation: {e}"))
    })?;
    let now = crate::storage::now_epoch_secs();
    crate::storage::mark_live(&db_lock, conv_id, "agy", now)
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let brain_dir = config.effective_brain_dir();
    rescan_agy_subagents(&db_lock, &brain_dir, conv_id, now)?;
    if session_key != conv_id {
        rescan_agy_subagents(&db_lock, &brain_dir, session_key, now)?;
    }
    sweep_agy_subagent_queues(&db_lock, &config.proc_root, store)?;
    crate::storage::purge_agy_messages(&db_lock, reply_ttl.as_secs())
        .map_err(|e| AppError::Internal(e.to_string()))?;
    crate::storage::fetch_undelivered_agy_messages(&db_lock, &[session_key, conv_id])
        .map_err(|e| AppError::Internal(e.to_string()))
}

/// Delivers what is queued for a conversation that has just registered. A message older
/// than `reply_ttl` is dropped unread, never delivered (A14).
pub async fn flush_agy_queue(
    config: &AgyConfig,
    store: &AgyStore,
    db: &Arc<Mutex<rusqlite::Connection>>,
    session_key: &str,
    conv_id: &str,
    reply_ttl: Duration,
) {
    let pending_msgs = match prepare_agy_queue(config, store, db, session_key, conv_id, reply_ttl) {
        Ok(pending_msgs) => pending_msgs,
        Err(error) => {
            tracing::error!(%error, "failed to prepare agy queue flush");
            return;
        }
    };
    deliver_prepared_agy_queue(config, store, db, session_key, conv_id, pending_msgs).await;
}

async fn deliver_prepared_agy_queue(
    config: &AgyConfig,
    store: &AgyStore,
    db: &Arc<Mutex<rusqlite::Connection>>,
    session_key: &str,
    conv_id: &str,
    pending_msgs: Vec<crate::storage::AgyPendingMessage>,
) {
    if pending_msgs.is_empty() {
        return;
    }

    let session = Session {
        session_id: session_key.to_string(),
        name: Some(conv_id.to_string()),
        pid: 0,
        cwd: "/".to_string(),
        status: "idle".to_string(),
        kind: "interactive".to_string(),
        entrypoint: None,
        version: None,
        started_at: 0,
        updated_at: 0,
        harness: "agy".to_string(),
        registered: Some(true),
    };

    for msg in pending_msgs {
        let claim_ts = crate::storage::now_epoch_secs();
        let claimed = match db.lock() {
            Ok(db_lock) => (|| -> rusqlite::Result<bool> {
                let tx = db_lock.unchecked_transaction()?;
                let ok = crate::storage::claim_agy_message_attempt(&tx, &msg.id, claim_ts)?;
                tx.commit()?;
                Ok(ok)
            })(),
            Err(e) => {
                tracing::error!(
                    "db lock poisoned claiming queued agy message {}: {e}",
                    msg.id
                );
                break;
            }
        };
        match claimed {
            Ok(true) => {}
            Ok(false) => continue,
            Err(e) => {
                tracing::error!("failed to claim queued agy message {}: {e}", msg.id);
                break;
            }
        }

        let spawned = std::sync::atomic::AtomicBool::new(false);
        match deliver_agy_envelope_inner(
            config,
            store,
            &session,
            &msg.from_name,
            &msg.envelope,
            Some(&spawned),
        )
        .await
        {
            Ok(()) => match db.lock() {
                Ok(db_lock) => {
                    let res = (|| -> rusqlite::Result<()> {
                        let tx = db_lock.unchecked_transaction()?;
                        crate::storage::confirm_agy_message_delivered(&tx, &msg.id, claim_ts)?;
                        tx.commit()
                    })();
                    if let Err(e) = res {
                        tracing::error!(
                            "failed to confirm delivery for queued agy message {}: {e}",
                            msg.id
                        );
                    }
                }
                Err(e) => {
                    tracing::error!(
                        "db lock poisoned confirming delivery for queued agy message {}: {e}",
                        msg.id
                    );
                }
            },
            Err(e) if !spawned.load(std::sync::atomic::Ordering::SeqCst) => {
                tracing::warn!(
                    "queued agy message {} failed before spawn ({e}); restoring queued state",
                    msg.id
                );
                if let Ok(db_lock) = db.lock() {
                    let res = (|| -> rusqlite::Result<()> {
                        let tx = db_lock.unchecked_transaction()?;
                        crate::storage::release_agy_message_claim(&tx, &msg.id, claim_ts)?;
                        tx.commit()
                    })();
                    if let Err(rel_err) = res {
                        tracing::error!(
                            "failed to restore queued state for agy message {}: {rel_err}",
                            msg.id
                        );
                    }
                }
                break;
            }
            Err(e) => {
                tracing::warn!(
                    "queued agy message {} failed or timed out after spawn ({e}); keeping retired as delivery_unknown",
                    msg.id
                );
                break;
            }
        }
    }
}

/// Delivers a message to an Antigravity session.
pub async fn deliver_agy(
    config: &AgyConfig,
    store: &AgyStore,
    session: &Session,
    from_name: &str,
    ref_address: Option<&str>,
    message_id: &str,
    body_text: &str,
) -> Result<DeliveryResponse, AppError> {
    let envelope = crate::surface::DeliveryEnvelope {
        from: from_name,
        reference: ref_address,
        origin_node: None,
        id: message_id,
        reply_to: None,
        thread: None,
        notice: false,
        via: None,
        sent_at: None,
        attachment_lines: "",
    }
    .render(body_text, false);
    deliver_agy_envelope(config, store, session, from_name, &envelope).await?;

    Ok(DeliveryResponse {
        session_id: session.session_id.clone(),
        from_name: from_name.to_string(),
        bytes: body_text.len(),
        message_id: message_id.to_string(),
        outcome: None,
    })
}

/// Outcome of `deliver_or_queue` for an Antigravity session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgyDeliveryOutcome {
    Delivered,
    Queued,
}

/// Typed failure from `deliver_or_queue` so callers can map delivery vs queue errors distinctly.
#[derive(Debug)]
pub enum AgyDeliverOrQueueError {
    Delivery(AppError),
    Queue(AppError),
}

fn has_creds(store: &AgyStore, session: &Session) -> bool {
    let store_lock = store.read().unwrap();
    store_lock
        .get(&session.session_id)
        .or_else(|| {
            store_lock.values().find(|info| {
                info.conversation_id == session.session_id
                    || session.name.as_deref() == Some(&info.conversation_id)
            })
        })
        .map(|info| info.has_credentials())
        .unwrap_or(false)
}

/// Attempts direct delivery of `envelope` when live credentials exist; falls back to queueing
/// `AgyPendingMessage` in `db` when credentials are absent or stale (`CredentialsStale`).
#[allow(clippy::too_many_arguments)]
pub async fn deliver_or_queue(
    config: &AgyConfig,
    store: &AgyStore,
    db: &std::sync::Mutex<rusqlite::Connection>,
    session: &Session,
    message_id: &str,
    from_name: &str,
    text: &str,
    envelope: String,
) -> Result<AgyDeliveryOutcome, AgyDeliverOrQueueError> {
    if has_creds(store, session) {
        match deliver_agy_envelope(config, store, session, from_name, &envelope).await {
            Ok(()) => return Ok(AgyDeliveryOutcome::Delivered),
            Err(AppError::CredentialsStale(_)) => {}
            Err(e) => return Err(AgyDeliverOrQueueError::Delivery(e)),
        }
    }
    let agy_msg = crate::storage::AgyPendingMessage {
        id: message_id.to_string(),
        session_id: session.session_id.clone(),
        created_at: crate::storage::now_epoch_secs(),
        from_name: from_name.to_string(),
        bytes: text.len(),
        text: text.to_string(),
        envelope,
        delivered_at: None,
    };
    let conn = db.lock().map_err(|_| {
        AgyDeliverOrQueueError::Queue(AppError::Internal("db lock poisoned".into()))
    })?;
    crate::storage::insert_agy_message(&conn, &agy_msg)
        .map_err(|e| AgyDeliverOrQueueError::Queue(AppError::Internal(format!("db error: {e}"))))?;
    Ok(AgyDeliveryOutcome::Queued)
}

/// Delivers a raw envelope string to an Antigravity session.
pub async fn deliver_agy_envelope(
    config: &AgyConfig,
    store: &AgyStore,
    session: &Session,
    title: &str,
    envelope: &str,
) -> Result<(), AppError> {
    deliver_agy_envelope_inner(config, store, session, title, envelope, None).await
}

async fn deliver_agy_envelope_inner(
    config: &AgyConfig,
    store: &AgyStore,
    session: &Session,
    title: &str,
    envelope: &str,
    spawned: Option<&std::sync::atomic::AtomicBool>,
) -> Result<(), AppError> {
    // 1. Liveness check via pid + starttime (no per-message lock check)
    let (is_alive, conv_target, creds, holder_pid) = {
        let store_lock = store.read().unwrap();
        let maybe_info = store_lock.get(&session.session_id).cloned().or_else(|| {
            store_lock
                .values()
                .find(|info| {
                    info.conversation_id == session.session_id
                        || session.name.as_deref() == Some(&info.conversation_id)
                })
                .cloned()
        });
        match maybe_info {
            Some(info) => {
                let alive = is_agy_session_alive(&config.proc_root, &info);
                let target = if !info.conversation_id.is_empty() {
                    info.conversation_id.clone()
                } else {
                    session.session_id.clone()
                };
                (alive, target, info.credentials.clone(), info.pid)
            }
            None => {
                let alive = if session.pid > 0 {
                    crate::process::starttime(&config.proc_root, session.pid).is_ok()
                } else {
                    false
                };
                (alive, session.session_id.clone(), None, session.pid)
            }
        }
    };

    if !is_alive {
        {
            let mut store_lock = store.write().unwrap();
            store_lock
                .retain(|k, v| k != &session.session_id && v.conversation_id != session.session_id);
        }
        record_evicted_agy_parent(store, &session.session_id);
        return Err(AppError::Gone {
            session_id: session.session_id.clone(),
            pid: session.pid,
        });
    }

    let creds = match creds {
        Some(c) => c,
        None => {
            return Err(AppError::CredentialsStale(format!(
                "session '{}' has not registered credentials; run xmsg register agy",
                session.session_id
            )));
        }
    };

    if creds.is_stale {
        return Err(AppError::CredentialsStale(format!(
            "credentials for session '{}' are stale",
            session.session_id
        )));
    }

    // 2. Spawn agy agentapi send-message directly as argv vector with NO shell
    let holder_exe = crate::process::exe_path(&config.proc_root, holder_pid).ok();
    let program = config.delivery_program(holder_exe);
    let mut cmd = std::process::Command::new(&program);
    cmd.arg("agentapi")
        .arg("send-message")
        .arg("--title")
        .arg(title)
        .arg("--")
        .arg(&conv_target)
        .arg(envelope)
        .env("ANTIGRAVITY_LS_ADDRESS", &creds.ls_address)
        .env("ANTIGRAVITY_CSRF_TOKEN", &creds.csrf_token);

    let child = match spawn_delivery(cmd) {
        Ok(c) => {
            if let Some(flag) = spawned {
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            c
        }
        Err(e) => {
            return Err(AppError::InboxUnavailable(format!(
                "failed to execute {}: {e}",
                program.to_string_lossy()
            )));
        }
    };
    let output = match tokio::time::timeout(Duration::from_secs(5), async {
        child.wait_with_output().await
    })
    .await
    {
        Ok(Ok(out)) => out,
        Ok(Err(e)) => {
            return Err(AppError::InboxUnavailable(format!(
                "failed to execute {}: {e}",
                program.to_string_lossy()
            )));
        }
        Err(_) => return Err(AppError::InboxTimeout),
    };

    if output.status.success() {
        return Ok(());
    }

    let stderr_excerpt: String = String::from_utf8_lossy(&output.stderr)
        .chars()
        .take(200)
        .collect();
    let parsed_error: Option<String> = serde_json::from_slice::<serde_json::Value>(&output.stdout)
        .ok()
        .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_string));
    let error_str = parsed_error.as_deref().unwrap_or("");
    let error_excerpt: String = error_str.chars().take(200).collect();

    if error_str.contains("code = Unauthenticated") || error_str.contains("code = Unavailable") {
        {
            let mut store_lock = store.write().unwrap();
            if let Some(entry) = store_lock.get_mut(&session.session_id) {
                if let Some(ref mut c) = entry.credentials {
                    c.is_stale = true;
                }
            } else if let Some(entry) = store_lock.values_mut().find(|e| {
                e.conversation_id == session.session_id
                    || session.name.as_deref() == Some(&e.conversation_id)
            }) {
                if let Some(ref mut c) = entry.credentials {
                    c.is_stale = true;
                }
            }
        }
        notify_agy_escrow();
        tracing::warn!(
            error = %error_excerpt,
            stderr = %stderr_excerpt,
            "agy delivery auth failure"
        );
        return Err(AppError::CredentialsStale(
            "authentication failed".to_string(),
        ));
    }

    tracing::warn!(
        code = ?output.status.code(),
        error = %error_excerpt,
        stderr = %stderr_excerpt,
        "agy delivery failure"
    );
    Err(AppError::InboxUnavailable("delivery failed".to_string()))
}

/// Returns current process UID.
pub use crate::client::current_uid;

/// Returns the default registration socket path (see [`crate::agent::socket_dir_for_env`]).
pub fn default_register_sock_path() -> Result<PathBuf, AppError> {
    crate::agent::default_register_sock_path()
}

/// Interval between subtree scans of an ARMED conversation (live, presence lock held by the
/// attested agy, no credentials); nothing is scanned while no conversation is armed.
///
/// The credentials exist only while one of agy's `run_command` commands is running, so the
/// interval bounds the shortest command that is always seen: 100ms catches every command that
/// runs 100ms or longer, and a shorter one with probability (duration / 100ms). A missed command
/// costs one turn, because the hook request then fires. One scan of a live agy subtree measures
/// well under a millisecond, so 100ms keeps an armed conversation's cost below 1% of a core.
pub const AGY_PROC_WATCH_INTERVAL: Duration = Duration::from_millis(100);

/// Checks whether Arm A is actively watching `conv_id` (locks supported, presence lock held by an
/// attested agy process, and that process's children listable: `task/*/children` on Linux,
/// `proc_listchildpids` on macOS). Without a listing the watcher reads nothing, so B′'s hook
/// fires from the first turn.
pub fn is_conversation_proc_watched(config: &AgyConfig, conv_id: &str) -> bool {
    if !crate::claim::is_uuid_shaped(conv_id) {
        return false;
    }
    if !locks_supported(&config.proc_locks_path) || config.presence_dir.as_os_str().is_empty() {
        return false;
    }
    let lock_path = config.presence_dir.join(format!("{conv_id}.lock"));
    let Ok(meta) = fs::metadata(&lock_path) else {
        return false;
    };
    use std::os::unix::fs::MetadataExt;
    let target_dev = meta.dev();
    let target_ino = meta.ino();

    let Ok(Some(holder_pid)) = find_lock_holder_fdinfo(
        &config.proc_root,
        &config.proc_locks_path,
        target_dev,
        target_ino,
    ) else {
        return false;
    };

    let trusted_canons = trusted_canons(config);

    let exe_eval = match crate::process::exe_path(&config.proc_root, holder_pid) {
        Ok(exe) => evaluate_agy_exe(&trusted_canons, exe, config.agy_exe_strict),
        Err(_) => return false,
    };

    let has_file_open = match crate::process::open_file_ids(&config.proc_root, holder_pid) {
        Ok(ids) => ids.contains(&(target_dev, target_ino)),
        Err(_) => false,
    };
    if !has_file_open {
        return false;
    }

    match exe_eval {
        Ok(pin_match) => {
            if let Ok(st) = crate::process::starttime(&config.proc_root, holder_pid) {
                record_chosen_agy_exe_match(config, holder_pid, &st, pin_match);
            }
        }
        Err(Some(drifted_canon)) => {
            if let Ok(st) = crate::process::starttime(&config.proc_root, holder_pid) {
                crate::process::record_exe_drift(
                    &config.exe_drift,
                    holder_pid,
                    &st,
                    drifted_canon,
                    true,
                    crate::storage::now_epoch_secs(),
                );
            }
            return false;
        }
        Err(None) => return false,
    }

    proc_children(&config.proc_root, holder_pid).is_some()
}

/// Per-watcher memory. Holds conversation ids only, never a credential value.
#[derive(Debug, Default)]
pub struct AgyProcWatch {
    /// Conversations whose unreadable `environ` has already been logged.
    unreadable_logged: HashSet<String>,
    /// Labels recorded from hook `check` requests before credentials are registered.
    labels: HashMap<String, Option<String>>,
}

type AgyPinMatch = Option<(crate::process::ExeMatch, PathBuf)>;

/// Evaluates an `agy` candidate executable against `trusted_canons`.
/// An empty pin list trusts any executable (`Ok(None)`): the lock-holder attestation and UID check
/// still apply. With a non-empty list, returns `Ok(Some((ExeMatch, canon_exe)))` when admitted,
/// `Err(Some(canon_exe))` when refused due to strict path drift, or `Err(None)` on non-match.
fn evaluate_agy_exe(
    trusted_canons: &[PathBuf],
    exe: PathBuf,
    strict: bool,
) -> Result<AgyPinMatch, Option<PathBuf>> {
    if trusted_canons.is_empty() {
        return Ok(None);
    }
    let Ok(canon_exe) = fs::canonicalize(&exe) else {
        return Err(None);
    };
    match crate::process::evaluate_trusted_exe(trusted_canons, &canon_exe, strict) {
        m @ (crate::process::ExeMatch::ExactPath | crate::process::ExeMatch::NameOnly) => {
            Ok(Some((m, canon_exe)))
        }
        crate::process::ExeMatch::RefusedPathDrift => Err(Some(canon_exe)),
        crate::process::ExeMatch::NoMatch => Err(None),
    }
}

fn record_chosen_agy_exe_match(
    config: &AgyConfig,
    pid: u32,
    starttime: &str,
    pin_match: AgyPinMatch,
) {
    match pin_match {
        Some((crate::process::ExeMatch::NameOnly, canon_exe)) => {
            crate::process::record_exe_drift(
                &config.exe_drift,
                pid,
                starttime,
                canon_exe,
                false,
                crate::storage::now_epoch_secs(),
            );
        }
        Some((crate::process::ExeMatch::ExactPath, _)) => {
            crate::process::clear_exe_drift_if_replaced(&config.exe_drift, &config.proc_root, pid);
        }
        _ => {}
    }
}

fn trusted_canons(config: &AgyConfig) -> Vec<PathBuf> {
    config
        .trusted_agy_exes
        .iter()
        .map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.clone()))
        .collect()
}

/// The attested agy holding `conv_id`'s presence lock, with its start time, when the conversation
/// is eligible for the watcher: no non-stale credentials registered, and the lock held by a trusted
/// agy executable that has the lock file open.
fn eligible_holder(
    config: &AgyConfig,
    trusted_canons: &[PathBuf],
    store: &AgyStore,
    conv_id: &str,
) -> Option<(u32, String)> {
    if !crate::claim::is_uuid_shaped(conv_id) {
        return None;
    }
    let already_registered = store.read().unwrap().values().any(|info| {
        (info.conversation_id == conv_id || info.session_key == conv_id) && info.has_credentials()
    });
    if already_registered || config.presence_dir.as_os_str().is_empty() {
        return None;
    }

    use std::os::unix::fs::MetadataExt;
    let meta = fs::metadata(config.presence_dir.join(format!("{conv_id}.lock"))).ok()?;
    let (target_dev, target_ino) = (meta.dev(), meta.ino());
    let holder_pid = find_lock_holder_fdinfo(
        &config.proc_root,
        &config.proc_locks_path,
        target_dev,
        target_ino,
    )
    .ok()??;

    let exe = crate::process::exe_path(&config.proc_root, holder_pid).ok()?;
    let ids = crate::process::open_file_ids(&config.proc_root, holder_pid).ok()?;
    if !ids.contains(&(target_dev, target_ino)) {
        return None;
    }
    let st = crate::process::starttime(&config.proc_root, holder_pid).ok()?;
    match evaluate_agy_exe(trusted_canons, exe, config.agy_exe_strict) {
        Ok(pin_match) => {
            record_chosen_agy_exe_match(config, holder_pid, &st, pin_match);
            Some((holder_pid, st))
        }
        Err(Some(drifted_canon)) => {
            crate::process::record_exe_drift(
                &config.exe_drift,
                holder_pid,
                &st,
                drifted_canon,
                true,
                crate::storage::now_epoch_secs(),
            );
            None
        }
        Err(None) => None,
    }
}

/// Every conversation in `presence_dir` that is eligible for the watcher now. The watcher runs this
/// once at start, so a conversation already live when `xmsg serve` (re)starts is watched without
/// waiting for its next turn.
pub fn eligible_agy_conversations(config: &AgyConfig, store: &AgyStore) -> Vec<String> {
    let canons = trusted_canons(config);
    let Ok(entries) = fs::read_dir(&config.presence_dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("lock") {
                return None;
            }
            let conv_id = path.file_stem()?.to_str()?.to_string();
            eligible_holder(config, &canons, store, &conv_id).map(|_| conv_id)
        })
        .collect()
}

/// Conversations in `store` whose credentials have been marked stale (`is_stale == true`).
/// Used by [`run_agy_proc_watcher`] on an escrow notification to re-arm only conversations that
/// transitioned to stale without arming unrelated unarmed conversations in `presence_dir`.
fn stale_agy_conversations(store: &AgyStore) -> Vec<String> {
    store
        .read()
        .unwrap()
        .values()
        .filter(|info| info.credentials.as_ref().is_some_and(|c| c.is_stale))
        .map(|info| info.conversation_id.clone())
        .collect()
}

/// The children of `pid` ([`crate::process::child_pids`]).
fn proc_children(proc_root: &Path, pid: u32) -> Option<Vec<u32>> {
    crate::process::child_pids(proc_root, pid)
}

/// Reads ONLY `ANTIGRAVITY_LS_ADDRESS` and `ANTIGRAVITY_CSRF_TOKEN` from an `environ` image.
fn agy_credentials_from_environ(bytes: &[u8]) -> Option<(String, String)> {
    let mut ls_address = None;
    let mut csrf_token = None;
    for chunk in bytes.split(|&b| b == 0) {
        if let Some(val) = chunk.strip_prefix(b"ANTIGRAVITY_LS_ADDRESS=") {
            ls_address = std::str::from_utf8(val).ok().filter(|v| !v.is_empty());
        } else if let Some(val) = chunk.strip_prefix(b"ANTIGRAVITY_CSRF_TOKEN=") {
            csrf_token = std::str::from_utf8(val).ok().filter(|v| !v.is_empty());
        }
    }
    Some((ls_address?.to_string(), csrf_token?.to_string()))
}

fn agy_label_from_environ(bytes: &[u8]) -> Option<String> {
    for chunk in bytes.split(|&b| b == 0) {
        if let Some(val) = chunk.strip_prefix(b"XMSG_AGY_LABEL=") {
            return std::str::from_utf8(val)
                .ok()
                .filter(|v| !v.is_empty())
                .map(str::to_string);
        }
    }
    None
}

/// Looks for the credentials in the subtree of the attested agy `holder_pid` and registers
/// `conv_id` from the first process carrying both. Returns whether it registered.
///
/// Only the subtree is read: the walk descends from the holder through
/// `/proc/<pid>/task/<tid>/children`, and each listing is trusted only if its owner's start time
/// still matches its pin after the read. Where the holder has no `children` file (the kernel lacks
/// `CONFIG_PROC_CHILDREN`, or the holder is gone) nothing is read and the hook request covers the
/// conversation.
#[allow(clippy::too_many_arguments)]
async fn register_from_subtree(
    config: &AgyConfig,
    store: &AgyStore,
    db: &Arc<Mutex<rusqlite::Connection>>,
    my_uid: u32,
    conv_id: &str,
    holder_pid: u32,
    holder_st: &str,
    watch: &mut AgyProcWatch,
    reply_ttl: Duration,
) -> Result<bool, AppError> {
    let proc_root = &config.proc_root;
    let st_of = |pid: u32| crate::process::starttime(proc_root, pid).ok();

    // (pid, the parent it was listed under, that parent's pinned start time)
    let mut queue: VecDeque<(u32, u32, String)> = VecDeque::new();
    let Some(kids) = proc_children(proc_root, holder_pid) else {
        return Ok(false);
    };
    // The listing is the attested holder's only if the holder's start time still matches its pin:
    // a recycled holder pid's children are never read.
    if st_of(holder_pid).as_deref() != Some(holder_st) {
        return Ok(false);
    }
    queue.extend(
        kids.into_iter()
            .map(|c| (c, holder_pid, holder_st.to_string())),
    );

    let mut seen = HashSet::new();
    while let Some((p, parent, parent_st)) = queue.pop_front() {
        if p <= 1 || p == holder_pid || !seen.insert(p) {
            continue;
        }

        // Pin p's start time BEFORE the ancestry check, so one bracket covers the ancestry
        // check, the environ read and the re-read: a pid recycled anywhere inside it fails the
        // re-read and is never trusted.
        let Some(st_before) = st_of(p) else {
            continue;
        };

        // Scope rule: p must be in the attested agy's subtree.
        let in_subtree = crate::process::parent_pid(proc_root, p) == Some(parent)
            && st_of(parent).as_deref() == Some(parent_st.as_str());
        if !in_subtree {
            continue;
        }

        let (creds, env_label) = match crate::process::environ(proc_root, p) {
            Ok(bytes) => (
                agy_credentials_from_environ(&bytes),
                agy_label_from_environ(&bytes),
            ),
            Err(e) => {
                // Fallback rule: an unreadable environ leaves the conversation to the hook
                // request. Logged once per conversation, never with values.
                if watch.unreadable_logged.insert(conv_id.to_string()) {
                    tracing::debug!(
                        conversation_id = %conv_id,
                        pid = p,
                        "cannot read environ of an agy descendant ({e}); the hook request covers this conversation"
                    );
                }
                (None, None)
            }
        };

        // Start-time re-read: a recycled pid is never trusted, nor descended into.
        if st_of(p).as_deref() != Some(st_before.as_str()) {
            continue;
        }
        if st_of(holder_pid).as_deref() != Some(holder_st) {
            return Ok(false);
        }

        if let Some((ls_address, csrf_token)) = creds {
            let matches_stale = store.read().unwrap().values().any(|info| {
                (info.conversation_id == conv_id || info.session_key == conv_id)
                    && info.credentials.as_ref().is_some_and(|c| {
                        c.is_stale && c.ls_address == ls_address && c.csrf_token == csrf_token
                    })
            });
            if !matches_stale {
                let req = AgyRegisterRequest {
                    conversation_id: conv_id.to_string(),
                    ls_address,
                    csrf_token,
                };
                // The same verification `xmsg register agy` gets, with the process that supplied the
                // credentials as the peer: its ancestry must reach the lock-holding agy.
                match verify_registration(config, my_uid, my_uid, p, &req) {
                    Ok(reg) => {
                        let mut session_info = AgySessionInfo::new_with_credentials(
                            conv_id.to_string(),
                            reg.pid,
                            reg.starttime,
                            AgyCredentials {
                                ls_address: req.ls_address,
                                csrf_token: req.csrf_token,
                                is_stale: false,
                            },
                        );
                        if let Some(ref raw) = env_label {
                            session_info = session_info.with_label(Some(raw));
                        } else if let Some(lbl) = watch.labels.get(conv_id) {
                            session_info.label = lbl.clone();
                        } else if let Some(existing) = store.read().unwrap().get(&reg.session_key) {
                            session_info.label = existing.label.clone();
                        }
                        {
                            // Decided and recorded under the db lock, as the hook request does: a
                            // new registration clears the locator env, and so must never land
                            // between the hook's env write and its store entry.
                            let conn = db.lock();
                            let mut entries = store.write().unwrap();
                            let changed = entries.get(&reg.session_key).is_none_or(|info| {
                                info.pid != reg.pid || info.starttime != session_info.starttime
                            });
                            entries.insert(reg.session_key.clone(), session_info);
                            if let (true, Ok(conn)) = (changed, &conn) {
                                let _ = crate::locator::record(
                                    conn,
                                    &reg.session_key,
                                    "agy",
                                    conv_id,
                                    None,
                                );
                            }
                        }
                        notify_agy_escrow();
                        flush_agy_queue(config, store, db, &reg.session_key, conv_id, reply_ttl)
                            .await;
                        return Ok(true);
                    }
                    Err(e) => {
                        tracing::debug!(
                            conversation_id = %conv_id,
                            "verify_registration failed during proc scan: {e}"
                        );
                    }
                }
            }
        }

        if let Some(kids) = proc_children(proc_root, p) {
            if st_of(p).as_deref() == Some(st_before.as_str()) {
                queue.extend(kids.into_iter().map(|c| (c, p, st_before.clone())));
            }
        }
    }
    Ok(false)
}

/// Scans the attested agy's process subtree for each conversation in `conv_ids` that is eligible
/// (presence lock held by the attested agy, no credentials), reading ONLY `ANTIGRAVITY_LS_ADDRESS`
/// and `ANTIGRAVITY_CSRF_TOKEN` from `/proc/<pid>/environ`, and registers each one found through
/// [`verify_registration`]. Returns the conversations still eligible after the scan, which the
/// watcher keeps watching; a registered or ineligible conversation drops out.
pub async fn scan_and_register_agy_proc(
    config: &AgyConfig,
    store: &AgyStore,
    db: &Arc<Mutex<rusqlite::Connection>>,
    my_uid: u32,
    conv_ids: &[String],
    watch: &mut AgyProcWatch,
    reply_ttl: Duration,
) -> Result<Vec<String>, AppError> {
    if !locks_supported(&config.proc_locks_path) {
        return Ok(Vec::new());
    }
    let canons = trusted_canons(config);
    let mut still_eligible = Vec::new();
    for conv_id in conv_ids {
        let Some((holder_pid, holder_st)) = eligible_holder(config, &canons, store, conv_id) else {
            continue;
        };
        if !register_from_subtree(
            config, store, db, my_uid, conv_id, holder_pid, &holder_st, watch, reply_ttl,
        )
        .await?
        {
            still_eligible.push(conv_id.clone());
        }
    }
    Ok(still_eligible)
}

/// The watcher behind [`run_register_server`]. It watches only ARMED conversations: those eligible
/// when it starts, and those the hook's `check` reports as watched. With nothing armed it blocks on
/// `arm_rx` and does no work at all; an armed conversation is scanned every
/// [`AGY_PROC_WATCH_INTERVAL`] until it registers or stops being eligible.
pub async fn run_agy_proc_watcher(
    config: AgyConfig,
    store: AgyStore,
    db: Arc<Mutex<rusqlite::Connection>>,
    my_uid: u32,
    mut arm_rx: tokio::sync::mpsc::UnboundedReceiver<(String, Option<String>)>,
    reply_ttl: Duration,
) {
    if !locks_supported(&config.proc_locks_path) {
        tracing::info!(
            "agy proc watcher off (presence locks cannot be checked on this platform); agy conversations register through the hook request"
        );
        return;
    }
    let mut watch = AgyProcWatch::default();
    let mut escrow_rx = subscribe_agy_escrow();
    let mut armed: HashSet<String> = eligible_agy_conversations(&config, &store)
        .into_iter()
        .collect();
    loop {
        if armed.is_empty() {
            tokio::select! {
                maybe_arm = arm_rx.recv() => {
                    let Some((conv_id, label)) = maybe_arm else {
                        return;
                    };
                    if let Some(raw) = label {
                        watch
                            .labels
                            .insert(conv_id.clone(), crate::inbox::clean_label(&raw));
                    }
                    armed.insert(conv_id);
                }
                res = escrow_rx.changed() => {
                    if res.is_err() {
                        return;
                    }
                    armed.extend(stale_agy_conversations(&store));
                    if armed.is_empty() {
                        continue;
                    }
                }
            }
        } else {
            tokio::time::sleep(AGY_PROC_WATCH_INTERVAL).await;
        }
        if escrow_rx.has_changed().unwrap_or(false) {
            let _ = escrow_rx.borrow_and_update();
            armed.extend(stale_agy_conversations(&store));
        }
        while let Ok((conv_id, label)) = arm_rx.try_recv() {
            if let Some(raw) = label {
                watch
                    .labels
                    .insert(conv_id.clone(), crate::inbox::clean_label(&raw));
            }
            armed.insert(conv_id);
        }
        let ids: Vec<String> = armed.drain().collect();
        match scan_and_register_agy_proc(&config, &store, &db, my_uid, &ids, &mut watch, reply_ttl)
            .await
        {
            Ok(still) => armed.extend(still),
            Err(e) => {
                tracing::debug!("agy proc scan failed: {e}");
                armed.extend(ids);
            }
        }
    }
}

pub async fn bind_register_listener(
    sock_path: &Path,
    my_uid: u32,
) -> io::Result<tokio::net::UnixListener> {
    if let Some(parent) = sock_path.parent() {
        if let Err(e) = crate::agent::ensure_secure_socket_dir(parent, my_uid) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                e.to_string(),
            ));
        }
    }
    if sock_path.exists() {
        if tokio::net::UnixStream::connect(sock_path).await.is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!(
                    "another server instance is actively listening on {}",
                    sock_path.display()
                ),
            ));
        }
        let _ = fs::remove_file(sock_path);
    }

    crate::agent::bind_private_socket(sock_path)
}

const EXECUTOR_BRIEF_REFUSAL_LOG_INTERVAL: Duration = Duration::from_secs(60);

struct ExecutorBriefRefusalLogLimiter {
    interval: Duration,
    last_logged_at: Option<std::time::Instant>,
    suppressed: u64,
}

impl ExecutorBriefRefusalLogLimiter {
    fn new(interval: Duration) -> Self {
        Self {
            interval,
            last_logged_at: None,
            suppressed: 0,
        }
    }

    fn allow(&mut self, now: std::time::Instant) -> Option<u64> {
        match self.last_logged_at {
            Some(last) if now.saturating_duration_since(last) < self.interval => {
                self.suppressed = self.suppressed.saturating_add(1);
                None
            }
            _ => {
                self.last_logged_at = Some(now);
                Some(std::mem::take(&mut self.suppressed))
            }
        }
    }
}

fn executor_brief_refusal_reason(error: &AppError) -> &'static str {
    let code = error.code().1;
    let detail = error.detail();
    match code {
        "denied" if detail.contains("no trusted team executor") => "no_trusted_team_executor",
        "denied" => "denied",
        "bad_request" | "not_found" | "not_recipient" => "binding_mismatch",
        _ => "protocol",
    }
}

fn log_executor_brief_refusal(
    limiter: &std::sync::Mutex<ExecutorBriefRefusalLogLimiter>,
    now: std::time::Instant,
    peer: &crate::process::PeerCred,
    error: &AppError,
) {
    let Ok(mut guard) = limiter.lock() else {
        return;
    };
    if let Some(suppressed) = guard.allow(now) {
        tracing::info!(
            reason = executor_brief_refusal_reason(error),
            uid = peer.uid,
            pid = ?peer.pid,
            suppressed,
            "register.sock refused executor_initial_brief"
        );
    }
}

/// Runs the registration Unix domain socket server multiplexing agy and pi harnesses.
#[allow(clippy::too_many_arguments)]
pub async fn run_register_server(
    sock_path: PathBuf,
    state: Arc<crate::http::AppState>,
    my_uid: u32,
    trusted_svc_exes: HashMap<String, PathBuf>,
) -> io::Result<()> {
    let listener = bind_register_listener(&sock_path, my_uid).await?;
    run_register_server_with_listener(listener, state, my_uid, trusted_svc_exes).await
}

pub const AGY_WATCHER_STAND_DOWN_TIMEOUT: Duration = Duration::from_secs(15);

#[allow(clippy::too_many_arguments)]
pub async fn run_register_server_with_listener(
    listener: tokio::net::UnixListener,
    state: Arc<crate::http::AppState>,
    my_uid: u32,
    trusted_svc_exes: HashMap<String, PathBuf>,
) -> io::Result<()> {
    run_register_server_with_listener_and_timeout(
        listener,
        state,
        my_uid,
        trusted_svc_exes,
        AGY_WATCHER_STAND_DOWN_TIMEOUT,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn run_register_server_with_listener_and_timeout(
    listener: tokio::net::UnixListener,
    state: Arc<crate::http::AppState>,
    my_uid: u32,
    trusted_svc_exes: HashMap<String, PathBuf>,
    stand_down_timeout: Duration,
) -> io::Result<()> {
    let config = state.agy_config.clone();
    let store = state.agy_store.clone();
    let pi_store = state.pi_store.clone();
    let db = state.db.clone();
    let pi_notify_tx = state.pi_notify_tx.clone();
    let reply_ttl = state.reply_ttl;

    let stand_down_counts: Arc<tokio::sync::RwLock<HashMap<String, u32>>> =
        Arc::new(tokio::sync::RwLock::new(HashMap::new()));
    let stand_down_deadlines: Arc<tokio::sync::RwLock<HashMap<String, tokio::time::Instant>>> =
        Arc::new(tokio::sync::RwLock::new(HashMap::new()));

    let (arm_tx, arm_rx) = tokio::sync::mpsc::unbounded_channel::<(String, Option<String>)>();
    let refusal_log_limiter = Arc::new(std::sync::Mutex::new(ExecutorBriefRefusalLogLimiter::new(
        EXECUTOR_BRIEF_REFUSAL_LOG_INTERVAL,
    )));
    let watcher_config = config.clone();
    let watcher_store = store.clone();
    let watcher_db = db.clone();
    tokio::spawn(async move {
        run_agy_proc_watcher(
            watcher_config,
            watcher_store,
            watcher_db,
            my_uid,
            arm_rx,
            reply_ttl,
        )
        .await;
    });

    loop {
        let (stream, _) = match listener.accept().await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("register server accept error: {e}");
                continue;
            }
        };

        let peer = match crate::process::peer_cred(&stream) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!("failed to get peer creds: {e}");
                continue;
            }
        };

        let config_clone = config.clone();
        let store_clone = store.clone();
        let pi_store_clone = pi_store.clone();
        let db_clone = db.clone();
        let pi_notify_tx_clone = pi_notify_tx.clone();
        let state_clone = state.clone();
        let trusted_svc_exes_clone = trusted_svc_exes.clone();
        let stand_down_counts_clone = stand_down_counts.clone();
        let stand_down_deadlines_clone = stand_down_deadlines.clone();
        let arm_tx_clone = arm_tx.clone();
        let refusal_log_limiter_clone = refusal_log_limiter.clone();

        tokio::spawn(async move {
            use tokio::io::{AsyncWriteExt, BufReader};
            let (reader, mut writer) = stream.into_split();
            let mut buf_reader = BufReader::new(reader);
            let Some(line) = crate::svc::read_initial_register_line(
                &mut buf_reader,
                &mut writer,
                crate::svc::REGISTER_INITIAL_MAX_BYTES,
                crate::svc::REGISTER_INITIAL_TIMEOUT,
            )
            .await
            else {
                return;
            };

            if !line.trim().is_empty() {
                let val: Result<serde_json::Value, _> = serde_json::from_str(line.trim());
                match val {
                    Ok(ref v)
                        if matches!(
                            v["action"].as_str(),
                            Some("executor_initial_brief" | "executor_service_brief")
                        ) =>
                    {
                        let response = async {
                            crate::svc::verify_team_executor_peer(
                                &config_clone.proc_root,
                                &trusted_svc_exes_clone,
                                my_uid,
                                &peer,
                            )?;
                            let request: crate::client::ExecutorBriefRequest =
                                serde_json::from_value(v["request"].clone()).map_err(|_| {
                                    AppError::BadRequest("invalid executor brief request".into())
                                })?;
                            if !request.request_id.starts_with("mcp:")
                                || request.request_id.len() != 68
                                || request.generation != 1
                                || request.session.is_empty()
                                || request.session.len() > 256
                            {
                                return Err(AppError::BadRequest(
                                    "invalid dispatch binding".into(),
                                ));
                            }
                            if v["action"] == "executor_service_brief" {
                                let service = v["service"].as_str().ok_or_else(|| {
                                    AppError::BadRequest("missing executor service name".into())
                                })?;
                                return crate::team_brief::with_service_worker(
                                    &state_clone, &peer, service, |db, worker, process| {
                                        let brief = crate::team_brief::materialize(
                                            db, &request, worker, Some(process), &state_clone.node_name,
                                            crate::storage::now_epoch_secs(),
                                        )?;
                                        Ok(serde_json::json!({
                                            "status":"ok", "node":state_clone.node_name, "brief":brief,
                                        }))
                                    },
                                );
                            }
                            let process = crate::team_brief::WorkerProcess::read(
                                &config_clone.proc_root,
                                request.pane_pid,
                            );
                            let worker = crate::agent::resolve_executor_launch(
                                &state_clone,
                                &request.nonce,
                                request.pane_pid,
                            )
                            .await?
                            .ok_or_else(|| {
                                AppError::NotRecipient("unverified executor worker".into())
                            })?;
                            if process
                                != crate::team_brief::WorkerProcess::read(
                                    &config_clone.proc_root,
                                    request.pane_pid,
                                )
                            {
                                return Err(AppError::NotRecipient(
                                    "executor worker changed during attestation".into(),
                                ));
                            }
                            let mut db = db_clone.lock().map_err(|_| {
                                AppError::Internal("executor brief storage unavailable".into())
                            })?;
                            let brief = crate::team_brief::materialize(
                                &mut db,
                                &request,
                                worker,
                                process,
                                &state_clone.node_name,
                                crate::storage::now_epoch_secs(),
                            )?;
                            Ok::<_, AppError>(serde_json::json!({
                                "status":"ok", "node":state_clone.node_name, "brief":brief,
                            }))
                        }
                        .await
                        .unwrap_or_else(|error| {
                            log_executor_brief_refusal(
                                &refusal_log_limiter_clone,
                                std::time::Instant::now(),
                                &peer,
                                &error,
                            );
                            error.frame()
                        });
                        let _ = writer.write_all(format!("{response}\n").as_bytes()).await;
                    }
                    Ok(ref v)
                        if v.get("action").and_then(|a| a.as_str()) == Some("check")
                            || v.get("action").and_then(|a| a.as_str())
                                == Some("has_credentials") =>
                    {
                        let conv_id = v
                            .get("conversation_id")
                            .or_else(|| v.get("conversationId"))
                            .and_then(|c| c.as_str())
                            .unwrap_or("");
                        if !crate::claim::is_uuid_shaped(conv_id) {
                            let err_resp = serde_json::json!({
                                "status": "error",
                                "error": "bad_request",
                                "detail": format!("invalid conversation_id '{conv_id}': must be a UUID")
                            });
                            let _ = writer.write_all(format!("{err_resp}\n").as_bytes()).await;
                            return;
                        }
                        let raw_label = v.get("label").and_then(|l| l.as_str()).map(str::to_string);
                        if let Some(ref raw) = raw_label {
                            {
                                let mut store_lock = store_clone.write().unwrap();
                                for info in store_lock.values_mut() {
                                    if info.conversation_id == conv_id
                                        || info.session_key == conv_id
                                    {
                                        info.label = crate::inbox::clean_label(raw);
                                    }
                                }
                            }
                            notify_agy_escrow();
                        }
                        let (has_creds, needs_locator_env) = {
                            let conn = db_clone.lock();
                            let store_lock = store_clone.read().unwrap();
                            let credentialed = store_lock.values().find(|info| {
                                (info.conversation_id == conv_id || info.session_key == conv_id)
                                    && info
                                        .credentials
                                        .as_ref()
                                        .map(|c| !c.is_stale)
                                        .unwrap_or(false)
                            });
                            let needs_locator_env = credentialed.is_some_and(|info| {
                                conn.as_ref().is_ok_and(|conn| {
                                    conn.query_row(
                                        "SELECT NOT EXISTS(SELECT 1 FROM locator_metadata WHERE address = ?1 AND env IS NOT NULL)",
                                        [&info.session_key],
                                        |row| row.get::<_, bool>(0),
                                    ).unwrap_or(false)
                                })
                            });
                            (credentialed.is_some(), needs_locator_env)
                        };
                        let managed = v.get("managed").and_then(|m| m.as_bool()).unwrap_or(false);
                        let (watching, stand_down, watcher_state) = if has_creds {
                            stand_down_counts_clone.write().await.remove(conv_id);
                            stand_down_deadlines_clone.write().await.remove(conv_id);
                            (false, false, "ready")
                        } else {
                            let is_watched = is_conversation_proc_watched(&config_clone, conv_id);
                            if is_watched {
                                // Arm the watcher: managed sessions stand down until the startup
                                // deadline expires; manual/unmanaged sessions stand down once on
                                // invocation 1 and fall back to shell registration on invocation 2.
                                let _ = arm_tx_clone.send((conv_id.to_string(), raw_label));
                                if managed {
                                    let now = tokio::time::Instant::now();
                                    let mut deadlines = stand_down_deadlines_clone.write().await;
                                    let deadline = *deadlines
                                        .entry(conv_id.to_string())
                                        .or_insert_with(|| now + stand_down_timeout);
                                    if now < deadline {
                                        (true, true, "armed")
                                    } else {
                                        (true, false, "timeout")
                                    }
                                } else {
                                    let mut counts = stand_down_counts_clone.write().await;
                                    let count = counts.entry(conv_id.to_string()).or_insert(0);
                                    *count += 1;
                                    if *count == 1 {
                                        (true, true, "armed")
                                    } else {
                                        (true, false, "fallback")
                                    }
                                }
                            } else {
                                stand_down_counts_clone.write().await.remove(conv_id);
                                stand_down_deadlines_clone.write().await.remove(conv_id);
                                (false, false, "not_ready")
                            }
                        };
                        let resp = serde_json::json!({
                            "status": "ok",
                            "hasCredentials": has_creds,
                            "has_credentials": has_creds,
                            "needs_locator_env": needs_locator_env,
                            "watching": watching,
                            "stand_down": stand_down,
                            "standDown": stand_down,
                            "watcher_state": watcher_state,
                        });
                        let _ = writer.write_all(format!("{resp}\n").as_bytes()).await;
                    }
                    Ok(ref v) if v.get("harness").and_then(|h| h.as_str()) == Some("pi") => {
                        match serde_json::from_value::<crate::pi::PiRegisterRequest>(v.clone()) {
                            Ok(req) => {
                                if let Err(e) = crate::pi::handle_pi_connection_peer(
                                    buf_reader,
                                    writer,
                                    config_clone.proc_root.clone(),
                                    pi_store_clone,
                                    my_uid,
                                    peer,
                                    req,
                                    db_clone,
                                    pi_notify_tx_clone,
                                    reply_ttl,
                                    state_clone.node_name.clone(),
                                )
                                .await
                                {
                                    tracing::warn!("pi connection ended with error: {e}");
                                }
                            }
                            Err(e) => {
                                let err_resp = serde_json::json!({
                                    "status": "error",
                                    "error": "bad_request",
                                    "detail": format!("invalid pi request: {e}")
                                });
                                let _ = writer.write_all(format!("{err_resp}\n").as_bytes()).await;
                            }
                        }
                    }
                    Ok(ref v) if v.get("harness").and_then(|h| h.as_str()) == Some("svc") => {
                        match serde_json::from_value::<crate::svc::SvcRegisterRequest>(v.clone()) {
                            Ok(req) => {
                                if let Err(e) = crate::svc::handle_svc_connection_peer(
                                    buf_reader,
                                    writer,
                                    state_clone,
                                    &trusted_svc_exes_clone,
                                    my_uid,
                                    peer,
                                    req,
                                    false,
                                    None,
                                )
                                .await
                                {
                                    tracing::warn!("svc connection ended with error: {e}");
                                }
                            }
                            Err(e) => {
                                let err_resp = serde_json::json!({
                                    "status": "error",
                                    "detail": format!("invalid svc request: {e}")
                                });
                                let _ = writer.write_all(format!("{err_resp}\n").as_bytes()).await;
                            }
                        }
                    }
                    Ok(ref v) if v.get("harness").and_then(|h| h.as_str()).is_some() => {
                        match serde_json::from_value::<crate::plugin::PluginHello>(v.clone()) {
                            Ok(hello) => {
                                let reg = crate::harnesses::for_state(&state_clone);
                                match reg.connect_decision(&hello.harness) {
                                    crate::harnesses::ConnectDecision::Accepted(pinned) => {
                                        if let Err(e) =
                                            crate::plugin::handle_plugin_connection_pinned(
                                                buf_reader,
                                                writer,
                                                state_clone,
                                                pinned,
                                                my_uid,
                                                peer,
                                            )
                                            .await
                                        {
                                            tracing::warn!(
                                                "plugin connection ended with error: {e}"
                                            );
                                        }
                                    }
                                    crate::harnesses::ConnectDecision::Revoked => {
                                        let err = crate::error::AppError::Denied(format!(
                                            "harness '{}' is security-revoked",
                                            hello.harness
                                        ))
                                        .frame();
                                        let _ =
                                            writer.write_all(format!("{err}\n").as_bytes()).await;
                                    }
                                    crate::harnesses::ConnectDecision::Undeclared => {
                                        let err = crate::error::AppError::BadRequest(format!(
                                            "unknown or undeclared harness '{}'",
                                            hello.harness
                                        ))
                                        .frame();
                                        let _ =
                                            writer.write_all(format!("{err}\n").as_bytes()).await;
                                    }
                                }
                            }
                            Err(e) => {
                                let err = crate::error::AppError::BadRequest(e.to_string()).frame();
                                let _ = writer.write_all(format!("{err}\n").as_bytes()).await;
                            }
                        }
                    }
                    Ok(v) => {
                        let raw_label = v.get("label").and_then(|l| l.as_str()).map(str::to_string);
                        let refresh_locator = v
                            .get("refresh_locator")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        let locator_env = v.get("env").cloned().and_then(|value| {
                            serde_json::from_value::<crate::locator::Environment>(value).ok()
                        });
                        match serde_json::from_value::<AgyRegisterRequest>(v) {
                            Ok(req) => {
                                if !crate::claim::is_uuid_shaped(&req.conversation_id) {
                                    let err_resp = serde_json::json!({
                                        "status": "error",
                                        "error": "bad_request",
                                        "detail": format!("invalid conversation_id '{}': must be a UUID", req.conversation_id)
                                    });
                                    let _ =
                                        writer.write_all(format!("{err_resp}\n").as_bytes()).await;
                                    return;
                                }
                                match verify_registration_peer(&config_clone, my_uid, &peer, &req) {
                                    Ok(reg) => {
                                        let mut session_info = AgySessionInfo::new_with_credentials(
                                            req.conversation_id.clone(),
                                            reg.pid,
                                            reg.starttime.clone(),
                                            AgyCredentials {
                                                ls_address: req.ls_address,
                                                csrf_token: req.csrf_token,
                                                is_stale: false,
                                            },
                                        );
                                        if let Some(ref raw) = raw_label {
                                            session_info = session_info.with_label(Some(raw));
                                        }
                                        {
                                            // The env write and the store entry are one step under
                                            // the db lock. The proc watcher registers the same
                                            // process under that lock and clears the env when the
                                            // entry is new; between the two it would clear this one.
                                            let conn = db_clone.lock();
                                            let mut store_lock = store_clone.write().unwrap();
                                            let existing = store_lock.get(&reg.session_key);
                                            let registration_changed =
                                                existing.is_none_or(|info| {
                                                    info.pid != reg.pid
                                                        || info.starttime != reg.starttime
                                                });
                                            if refresh_locator && !registration_changed {
                                                if let Some(credentials) = existing
                                                    .and_then(|info| info.credentials.as_ref())
                                                    .filter(|credentials| !credentials.is_stale)
                                                {
                                                    session_info.credentials =
                                                        Some(credentials.clone());
                                                }
                                            }
                                            if raw_label.is_none() {
                                                if let Some(existing) = existing {
                                                    session_info.label = existing.label.clone();
                                                }
                                            }
                                            if let (true, Ok(conn)) = (
                                                registration_changed || locator_env.is_some(),
                                                &conn,
                                            ) {
                                                let _ = crate::locator::record(
                                                    conn,
                                                    &reg.session_key,
                                                    "agy",
                                                    &req.conversation_id,
                                                    locator_env.as_ref(),
                                                );
                                            }
                                            store_lock
                                                .insert(reg.session_key.clone(), session_info);
                                        }
                                        // Test-only: holds the request open so the proc watcher
                                        // scans this process right after its registration.
                                        #[cfg(any(test, feature = "test-hooks"))]
                                        hook_registration_test_hold::hold().await;
                                        notify_agy_escrow();
                                        stand_down_counts_clone
                                            .write()
                                            .await
                                            .remove(&req.conversation_id);
                                        stand_down_deadlines_clone
                                            .write()
                                            .await
                                            .remove(&req.conversation_id);
                                        let pending_msgs = match prepare_agy_queue(
                                            &config_clone,
                                            &store_clone,
                                            &db_clone,
                                            &reg.session_key,
                                            &req.conversation_id,
                                            reply_ttl,
                                        ) {
                                            Ok(pending_msgs) => pending_msgs,
                                            Err(error) => {
                                                let response = serde_json::json!({
                                                    "status": "error",
                                                    "detail": error.to_string(),
                                                });
                                                let _ = writer
                                                    .write_all(format!("{response}\n").as_bytes())
                                                    .await;
                                                return;
                                            }
                                        };
                                        let resp = serde_json::json!({
                                            "status": "ok",
                                            "sessionId": reg.session_key,
                                        });
                                        let _ =
                                            writer.write_all(format!("{resp}\n").as_bytes()).await;

                                        deliver_prepared_agy_queue(
                                            &config_clone,
                                            &store_clone,
                                            &db_clone,
                                            &reg.session_key,
                                            &req.conversation_id,
                                            pending_msgs,
                                        )
                                        .await;
                                    }
                                    Err(e) => {
                                        tracing::warn!("registration rejected: {e}");
                                        let err_resp = serde_json::json!({
                                            "status": "error",
                                            "detail": e.to_string()
                                        });
                                        let _ = writer
                                            .write_all(format!("{err_resp}\n").as_bytes())
                                            .await;
                                    }
                                }
                            }
                            Err(_) => {
                                let _ = writer
                                    .write_all(
                                        b"{\"status\":\"error\",\"detail\":\"invalid json\"}\n",
                                    )
                                    .await;
                            }
                        }
                    }
                    Err(_) => {
                        let _ = writer
                            .write_all(b"{\"status\":\"error\",\"detail\":\"invalid json\"}\n")
                            .await;
                    }
                }
            }
        });
    }
}

#[cfg(not(target_os = "macos"))]
fn spawn_delivery(command: std::process::Command) -> std::io::Result<tokio::process::Child> {
    let mut cmd = tokio::process::Command::from(command);
    cmd.stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    cmd.spawn()
}

#[cfg(target_os = "macos")]
fn spawn_delivery(command: std::process::Command) -> std::io::Result<crate::spawn::darwin::Child> {
    crate::client::caller_attribution::with_fd_inheritance_gate(|| {
        crate::spawn::darwin::spawn(&command)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delivery_program_precedence() {
        let holder = || Some(PathBuf::from("/holder/agy"));
        let mut c = AgyConfig::default();
        assert_eq!(c.delivery_program_with(None, false), "agy");
        assert_eq!(c.delivery_program_with(holder(), false), "/holder/agy");
        assert_eq!(c.delivery_program_with(holder(), true), "agy");
        c.trusted_agy_exes = vec![PathBuf::from("/opt/agy"), PathBuf::from("/other")];
        assert_eq!(c.delivery_program_with(holder(), false), "/opt/agy");
        assert_eq!(c.delivery_program_with(holder(), true), "agy");
        c.agy_bin = "/explicit/agy".to_string();
        assert_eq!(c.delivery_program_with(holder(), false), "/explicit/agy");
    }

    /// On overlayfs a lock's fdinfo line carries the overlay's `MAJ:MIN` while `stat` on the
    /// same fd reports the upper layer's; the holder must still be found.
    #[cfg(target_os = "linux")]
    #[test]
    fn fdinfo_holder_survives_an_overlayfs_device_mismatch() {
        use std::os::unix::fs::{symlink, MetadataExt};
        let root = tempfile::tempdir().unwrap();
        let lock = root.path().join("p.lock");
        fs::write(&lock, b"").unwrap();
        let meta = fs::metadata(&lock).unwrap();
        fs::create_dir_all(root.path().join("77/fd")).unwrap();
        fs::create_dir_all(root.path().join("77/fdinfo")).unwrap();
        symlink(&lock, root.path().join("77/fd/5")).unwrap();
        let other_major = dev_major(meta.dev()) + 1;
        fs::write(
            root.path().join("77/fdinfo/5"),
            format!(
                "pos:\t0\nflags:\t02\nlock:\t1: FLOCK  ADVISORY  WRITE 77 {other_major:02x}:{:02x}:{} 0 EOF\n",
                dev_minor(meta.dev()),
                meta.ino()
            ),
        )
        .unwrap();
        let locks = root.path().join("locks");
        fs::write(&locks, "").unwrap();
        assert_eq!(
            attested_lock_holder(root.path(), &locks, 77, meta.dev(), meta.ino()).unwrap(),
            Some(77)
        );
        assert_eq!(
            find_lock_holder_fdinfo(root.path(), &locks, meta.dev(), meta.ino()).unwrap(),
            Some(77)
        );
    }

    /// A lock line naming our inode, on an fd whose file is another one (same device, other
    /// inode), is not a holder: a lock is read only from an fd whose `stat` matches our file.
    #[cfg(target_os = "linux")]
    #[test]
    fn fdinfo_lock_on_another_file_with_our_inode_is_not_a_holder() {
        use std::os::unix::fs::{symlink, MetadataExt};
        let root = tempfile::tempdir().unwrap();
        let lock = root.path().join("p.lock");
        let other = root.path().join("other.lock");
        fs::write(&lock, b"").unwrap();
        fs::write(&other, b"").unwrap();
        let meta = fs::metadata(&lock).unwrap();
        fs::create_dir_all(root.path().join("77/fd")).unwrap();
        fs::create_dir_all(root.path().join("77/fdinfo")).unwrap();
        symlink(&lock, root.path().join("77/fd/5")).unwrap();
        fs::write(root.path().join("77/fdinfo/5"), "pos:\t0\nflags:\t02\n").unwrap();
        symlink(&other, root.path().join("77/fd/6")).unwrap();
        fs::write(
            root.path().join("77/fdinfo/6"),
            format!(
                "lock:\t1: FLOCK  ADVISORY  WRITE 77 {:02x}:{:02x}:{} 0 EOF\n",
                dev_major(meta.dev()) + 1,
                dev_minor(meta.dev()),
                meta.ino()
            ),
        )
        .unwrap();
        let locks = root.path().join("locks");
        fs::write(&locks, "").unwrap();
        assert_eq!(
            attested_lock_holder(root.path(), &locks, 77, meta.dev(), meta.ino()).unwrap(),
            None
        );
        assert_eq!(
            find_lock_holder_fdinfo(root.path(), &locks, meta.dev(), meta.ino()).unwrap(),
            None
        );
    }

    /// An fd whose `stat` has our inode but another device is not a holder, even when its fdinfo
    /// carries a lock line with our inode: the `stat` device check is what binds the device.
    #[cfg(target_os = "linux")]
    #[test]
    fn gate_probe_stat_device_mismatch_is_not_a_holder() {
        use std::os::unix::fs::{symlink, MetadataExt};
        let root = tempfile::tempdir().unwrap();
        let lock = root.path().join("p.lock");
        fs::write(&lock, b"").unwrap();
        let meta = fs::metadata(&lock).unwrap();
        fs::create_dir_all(root.path().join("77/fd")).unwrap();
        fs::create_dir_all(root.path().join("77/fdinfo")).unwrap();
        symlink(&lock, root.path().join("77/fd/5")).unwrap();
        fs::write(
            root.path().join("77/fdinfo/5"),
            format!(
                "lock:\t1: FLOCK  ADVISORY  WRITE 77 {:02x}:{:02x}:{} 0 EOF\n",
                dev_major(meta.dev()),
                dev_minor(meta.dev()),
                meta.ino()
            ),
        )
        .unwrap();
        let locks = root.path().join("locks");
        fs::write(&locks, "").unwrap();
        let other_dev = meta.dev() ^ (1 << 8);
        assert_eq!(
            attested_lock_holder(root.path(), &locks, 77, other_dev, meta.ino()).unwrap(),
            None
        );
        assert_eq!(
            find_lock_holder_fdinfo(root.path(), &locks, other_dev, meta.ino()).unwrap(),
            None
        );
    }

    /// On our fd, a lock line naming another inode, or a non-FLOCK lock, is not a holder.
    #[cfg(target_os = "linux")]
    #[test]
    fn gate_probe_lock_line_inode_mismatch_is_not_a_holder() {
        use std::os::unix::fs::{symlink, MetadataExt};
        let root = tempfile::tempdir().unwrap();
        let lock = root.path().join("p.lock");
        fs::write(&lock, b"").unwrap();
        let meta = fs::metadata(&lock).unwrap();
        fs::create_dir_all(root.path().join("77/fd")).unwrap();
        fs::create_dir_all(root.path().join("77/fdinfo")).unwrap();
        symlink(&lock, root.path().join("77/fd/5")).unwrap();
        fs::write(
            root.path().join("77/fdinfo/5"),
            format!(
                "lock:\t1: FLOCK  ADVISORY  WRITE 77 {:02x}:{:02x}:{} 0 EOF\n",
                dev_major(meta.dev()),
                dev_minor(meta.dev()),
                meta.ino() + 1
            ),
        )
        .unwrap();
        let locks = root.path().join("locks");
        fs::write(&locks, "").unwrap();
        assert_eq!(
            attested_lock_holder(root.path(), &locks, 77, meta.dev(), meta.ino()).unwrap(),
            None
        );
        assert_eq!(
            find_lock_holder_fdinfo(root.path(), &locks, meta.dev(), meta.ino()).unwrap(),
            None
        );
        fs::write(
            root.path().join("77/fdinfo/5"),
            format!(
                "lock:\t1: POSIX  ADVISORY  WRITE 77 {:02x}:{:02x}:{} 0 EOF\n",
                dev_major(meta.dev()),
                dev_minor(meta.dev()),
                meta.ino()
            ),
        )
        .unwrap();
        assert_eq!(
            attested_lock_holder(root.path(), &locks, 77, meta.dev(), meta.ino()).unwrap(),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn attested_lock_holder_reads_the_live_flock_from_fdinfo() {
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::io::AsRawFd;
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("c.lock");
        let f = fs::File::create(&lock).unwrap();
        let meta = f.metadata().unwrap();
        let holder = || {
            attested_lock_holder(
                Path::new("/proc"),
                Path::new(LIVE_PROC_LOCKS),
                std::process::id(),
                meta.dev(),
                meta.ino(),
            )
            .unwrap()
        };
        assert_eq!(holder(), None);
        assert_eq!(
            unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        assert_eq!(holder(), Some(std::process::id()));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn every_live_path_reader_survives_forced_missing_line_in_proc_locks() {
        use std::io::{BufRead, Read};
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::io::AsRawFd;
        use std::process::{Child, Command, Stdio};

        const HELPER: &str = "XMSG_AGY_TEST_HOLD_LOCK";
        // Helper mode: hold the flock on the named file (an empty name holds none) until stdin closes.
        if let Some(hold) = std::env::var_os(HELPER) {
            let lock = (!hold.is_empty()).then(|| fs::File::open(&hold).unwrap());
            if let Some(f) = &lock {
                assert_eq!(
                    unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
                    0
                );
            }
            println!("agy-test-helper-ready");
            let _ = std::io::stdin().read_to_end(&mut Vec::new());
            return;
        }
        struct Reaped(Child);
        impl Drop for Reaped {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let helper = |hold: &Path, env: &[(&str, &str)]| {
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "agy::tests::every_live_path_reader_survives_forced_missing_line_in_proc_locks",
                    "--nocapture",
                ])
                .env(HELPER, hold)
                .envs(env.iter().copied())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let out = std::io::BufReader::new(child.stdout.take().unwrap());
            let child = Reaped(child);
            assert!(
                out.lines()
                    .any(|l| l.is_ok_and(|l| l.contains("agy-test-helper-ready"))),
                "helper exited before it was ready"
            );
            child
        };

        let dir = tempfile::tempdir().unwrap();
        let presence_dir = dir.path().join("presence");
        fs::create_dir_all(&presence_dir).unwrap();
        let conv_id = "0199cecf-0099-7000-8000-000000000001";
        let lock_path = presence_dir.join(format!("{conv_id}.lock"));
        fs::write(&lock_path, "").unwrap();
        let meta = fs::metadata(&lock_path).unwrap();
        let (dev, ino) = (meta.dev(), meta.ino());
        let (maj, min) = (dev_major(dev), dev_minor(dev));

        // Forced-missing-line control: a proc_locks file where the target lock's line is omitted.
        let missing_line_locks = dir.path().join("locks_missing_target");
        fs::write(&missing_line_locks, "").unwrap();

        let my_pid = std::process::id();
        let my_uid = current_uid();
        let my_exe = std::env::current_exe().unwrap();
        let config = AgyConfig {
            presence_dir: presence_dir.clone(),
            proc_locks_path: missing_line_locks.clone(),
            proc_root: PathBuf::from("/proc"),
            agy_bin: "agy".to_string(),
            trusted_agy_exes: vec![my_exe.clone()],
            brain_dir: PathBuf::new(),
            ..Default::default()
        };
        let store = new_agy_store();

        // Before taking the flock, every reader reports no holder.
        assert_eq!(
            attested_lock_holder(Path::new("/proc"), &missing_line_locks, my_pid, dev, ino)
                .unwrap(),
            None
        );
        assert_eq!(
            get_presence_lock_holder(&presence_dir, &missing_line_locks, conv_id).unwrap(),
            None
        );
        assert!(list_agy_sessions(&config, &store, &SessionsQuery::default()).is_empty());
        assert!(!is_conversation_proc_watched(&config, conv_id));
        assert!(eligible_agy_conversations(&config, &store).is_empty());

        // The kernel flock on `lock_path` is held by a helper child, not by this process: the
        // watcher reads the holder's children, and a child another test spawns from this process
        // would be one, carrying this process's environment (agy credentials, under agy).
        let holder = helper(&lock_path, &[]);
        let hp = holder.0.id();
        // Forced control: a live child of this process that carries agy credentials.
        let _stray = helper(
            Path::new(""),
            &[
                ("ANTIGRAVITY_LS_ADDRESS", "127.0.0.1:41112"),
                ("ANTIGRAVITY_CSRF_TOKEN", "forced-control"),
            ],
        );

        // Snapshot real `/proc/locks` and strip our lock's line to simulate a torn `/proc/locks`
        // read where the kernel seq_file skipped our line.
        let live_locks = fs::read_to_string(LIVE_PROC_LOCKS).unwrap();
        let stripped: String = live_locks
            .lines()
            .filter(|l| {
                !matches!(parse_locks_line(l), Some((_, ma, mi, i)) if (ma, mi, i) == (maj, min, ino))
            })
            .map(|l| format!("{l}\n"))
            .collect();
        fs::write(&missing_line_locks, &stripped).unwrap();
        assert_eq!(
            find_lock_holder(&missing_line_locks, maj, min, ino).unwrap(),
            None,
            "forced-missing-line control must have no line for target lock in proc_locks"
        );

        // 1. verify_registration_peer (`attested_lock_holder`) succeeds via fdinfo despite missing line.
        let req = AgyRegisterRequest {
            conversation_id: conv_id.to_string(),
            ls_address: "127.0.0.1:41111".to_string(),
            csrf_token: "tok".to_string(),
        };
        let reg = verify_registration(&config, my_uid, my_uid, hp, &req)
            .expect("XR2: verify_registration must succeed from fdinfo when proc_locks omits line");
        assert_eq!(reg.pid, hp);

        // 2. attest_mcp_caller_peer (`attested_lock_holder`) succeeds via fdinfo despite missing line.
        let (mcp_reg, mcp_conv) = attest_mcp_caller(&config, my_uid, my_uid, hp)
            .expect("XR2: attest_mcp_caller must succeed from fdinfo when proc_locks omits line");
        assert_eq!(mcp_reg.pid, hp);
        assert_eq!(mcp_conv, conv_id);

        // 3. Listing (`get_presence_lock_holder` and `list_agy_sessions`) finds holder via fdinfo.
        assert_eq!(
            get_presence_lock_holder(&presence_dir, &missing_line_locks, conv_id).unwrap(),
            Some(hp),
            "XR2: get_presence_lock_holder must find holder from fdinfo when proc_locks omits line"
        );
        let listed = list_agy_sessions(&config, &store, &SessionsQuery::default());
        assert_eq!(
            listed.len(),
            1,
            "XR2: list_agy_sessions must list unregistered holder from fdinfo when proc_locks omits line"
        );
        assert_eq!(listed[0].session_id, conv_id);
        assert_eq!(listed[0].pid, hp);

        // 4. Hook watch check (`is_conversation_proc_watched`) succeeds via fdinfo despite missing line.
        assert!(
            is_conversation_proc_watched(&config, conv_id),
            "XR2: is_conversation_proc_watched must return true from fdinfo when proc_locks omits line"
        );

        // 5. Watcher eligibility (`eligible_agy_conversations` and `scan_and_register_agy_proc` ->
        // `eligible_holder`) keeps `conv_id` eligible via fdinfo despite missing line.
        assert_eq!(
            eligible_agy_conversations(&config, &store),
            vec![conv_id.to_string()],
            "XR2: eligible_agy_conversations must include conv_id from fdinfo when proc_locks omits line"
        );
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        crate::storage::init_db(&conn).unwrap();
        let db = Arc::new(Mutex::new(conn));
        let mut watch = AgyProcWatch::default();
        let still = scan_and_register_agy_proc(
            &config,
            &store,
            &db,
            my_uid,
            &[conv_id.to_string()],
            &mut watch,
            Duration::from_secs(60),
        )
        .await
        .unwrap();
        assert_eq!(
            still,
            vec![conv_id.to_string()],
            "XR2: scan_and_register_agy_proc must retain conv_id from fdinfo when proc_locks omits line"
        );
    }

    #[test]
    fn fixture_locks_are_supported_everywhere() {
        assert!(locks_supported(Path::new("/tmp/fixture/locks")));
        assert_eq!(
            locks_supported(Path::new(LIVE_PROC_LOCKS)),
            cfg!(any(target_os = "linux", target_os = "macos"))
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn no_pin_trusts_the_real_lock_holder_and_a_pin_mismatch_or_non_holder_is_refused() {
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::io::AsRawFd;
        let dir = tempfile::tempdir().unwrap();
        let presence_dir = dir.path().join("presence");
        fs::create_dir_all(&presence_dir).unwrap();
        let conv_id = "0199cecf-0099-7000-8000-000000000003";
        let f = fs::File::create(presence_dir.join(format!("{conv_id}.lock"))).unwrap();
        assert_eq!(
            unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        let _ = f.metadata().unwrap().ino();
        let (proc_root, locks) = (Path::new("/proc"), Path::new(LIVE_PROC_LOCKS));
        let (uid, pid) = (current_uid(), std::process::id());
        let req = AgyRegisterRequest {
            conversation_id: conv_id.to_string(),
            ls_address: "127.0.0.1:1".to_string(),
            csrf_token: "t".to_string(),
        };
        let cfg_for = |pins: &[PathBuf]| AgyConfig {
            presence_dir: presence_dir.clone(),
            proc_locks_path: locks.to_path_buf(),
            proc_root: proc_root.to_path_buf(),
            trusted_agy_exes: pins.to_vec(),
            ..Default::default()
        };
        let register = |pins: &[PathBuf], peer_pid: u32| {
            verify_registration(&cfg_for(pins), uid, uid, peer_pid, &req)
        };
        let mcp =
            |pins: &[PathBuf], peer_pid: u32| attest_mcp_caller(&cfg_for(pins), uid, uid, peer_pid);
        // No pin: the real holder is attested by the lock alone.
        assert_eq!(register(&[], pid).unwrap().pid, pid);
        assert_eq!(mcp(&[], pid).unwrap().0.pid, pid);
        // A pin naming some other exe still refuses the holder.
        let wrong = [PathBuf::from("/nonexistent/agy")];
        assert!(register(&wrong, pid).is_err());
        assert!(mcp(&wrong, pid).is_err());
        // A pin naming the holder's own exe accepts it.
        let right = [std::env::current_exe().unwrap()];
        assert_eq!(register(&right, pid).unwrap().pid, pid);
        // A process that is not the lock holder (nor its descendant) is refused with no pin.
        assert!(register(&[], 1).is_err());
        assert!(mcp(&[], 1).is_err());
    }

    #[test]
    fn registration_without_pin_and_without_a_lock_holder_is_refused() {
        let req = AgyRegisterRequest {
            conversation_id: "0199cecf-0099-7000-8000-000000000002".to_string(),
            ls_address: "127.0.0.1:1".to_string(),
            csrf_token: "t".to_string(),
        };
        let uid = current_uid();
        let cfg = AgyConfig {
            presence_dir: PathBuf::from("/nonexistent"),
            proc_locks_path: PathBuf::from(LIVE_PROC_LOCKS),
            proc_root: PathBuf::from(crate::process::LIVE_PROC_ROOT),
            ..Default::default()
        };
        let err = verify_registration(&cfg, uid, uid, std::process::id(), &req).unwrap_err();
        assert!(
            matches!(err, AppError::Gone { .. }),
            "with no pin the request is refused for the missing lock, not for configuration: {err:?}"
        );
    }

    #[test]
    fn fdinfo_flock_holders_matches_ino_across_overlay_dev_mismatch() {
        // Exact uplink-dev overlayfs values: fstat reports 00:26 (st_dev=38) while fdinfo reports 00:25.
        let overlay_st_dev: u64 = 38;
        assert_eq!(
            (dev_major(overlay_st_dev), dev_minor(overlay_st_dev)),
            (0, 0x26)
        );
        let info = "pos:\t0\nflags:\t0100000\nmnt_id:\t2839\nino:\t11562145\n\
                    lock:\t1: FLOCK  ADVISORY  WRITE 6 00:25:11562145 0 EOF\n";
        assert_eq!(
            fdinfo_flock_holders(info, 11_562_145).collect::<Vec<_>>(),
            vec![6]
        );
        assert!(fdinfo_flock_holders(info, 11_562_146).next().is_none());

        // Also exercise attested_lock_holder with a mock proc_root where the file's fstat dev
        // differs from fdinfo's lock dev (00:25 vs non-00:25).
        use std::os::unix::fs::MetadataExt;
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("presence.lock");
        fs::write(&target, b"").unwrap();
        let meta = fs::metadata(&target).unwrap();
        let ino = meta.ino();
        let pid_dir = root.path().join("6");
        fs::create_dir_all(pid_dir.join("fd")).unwrap();
        fs::create_dir_all(pid_dir.join("fdinfo")).unwrap();
        std::os::unix::fs::symlink(&target, pid_dir.join("fd/3")).unwrap();
        let other_maj = if dev_major(meta.dev()) == 0xfe {
            0
        } else {
            0xfe
        };
        fs::write(
            pid_dir.join("fdinfo/3"),
            format!("pos:\t0\nlock:\t1: FLOCK  ADVISORY  WRITE 6 {other_maj:02x}:25:{ino} 0 EOF\n"),
        )
        .unwrap();
        let missing_locks = root.path().join("proc_locks");
        fs::write(&missing_locks, b"").unwrap();
        assert_eq!(
            attested_lock_holder(root.path(), &missing_locks, 6, meta.dev(), ino).unwrap(),
            Some(6)
        );
        assert_eq!(
            attested_lock_holder(root.path(), &missing_locks, 6, meta.dev(), ino + 1).unwrap(),
            None
        );
    }
    #[test]
    fn executor_brief_refusal_log_emits_info_once_within_window() {
        #[derive(Clone, Default)]
        struct BufWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for BufWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for BufWriter {
            type Writer = Self;
            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }

        let buf = BufWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_writer(buf.clone())
            .with_ansi(false)
            .finish();
        let limiter = std::sync::Mutex::new(super::ExecutorBriefRefusalLogLimiter::new(
            super::EXECUTOR_BRIEF_REFUSAL_LOG_INTERVAL,
        ));
        let peer = crate::process::PeerCred::unpinned(1000, 4242);
        let err = AppError::Denied("no trusted team executor executable configured".into());
        let t0 = std::time::Instant::now();

        tracing::subscriber::with_default(subscriber, || {
            super::log_executor_brief_refusal(&limiter, t0, &peer, &err);
            super::log_executor_brief_refusal(&limiter, t0 + Duration::from_secs(10), &peer, &err);
            super::log_executor_brief_refusal(&limiter, t0 + Duration::from_secs(59), &peer, &err);
            super::log_executor_brief_refusal(&limiter, t0 + Duration::from_secs(60), &peer, &err);
        });

        let logged = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = logged.lines().collect();
        assert_eq!(
            lines.len(),
            2,
            "expected 1 initial + 1 post-window log: {logged}"
        );
        assert!(lines[0].contains("INFO"), "{}", lines[0]);
        assert!(
            lines[0].contains("reason=\"no_trusted_team_executor\""),
            "{}",
            lines[0]
        );
        assert!(
            !lines[0].contains("no trusted team executor executable configured"),
            "raw detail must not be logged: {}",
            lines[0]
        );
        assert!(lines[0].contains("suppressed=0"), "{}", lines[0]);
        assert!(lines[1].contains("suppressed=2"), "{}", lines[1]);
    }
}

#[cfg(all(test, target_os = "macos"))]
mod attribution_spawn_tests {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    #[test]
    fn actual_delivery_spawn_holds_the_receive_inheritance_gate_at_fork() {
        let program = std::env::current_exe().unwrap();
        let mut command = std::process::Command::new(&program);
        command.arg("--list");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let child = super::spawn_delivery(command).unwrap();
            let output =
                tokio::time::timeout(std::time::Duration::from_secs(5), child.wait_with_output())
                    .await
                    .unwrap()
                    .unwrap();
            assert!(output.status.success());
        });
    }

    #[test]
    fn darwin_delivery_exec_excludes_the_high_fd_canary() {
        const ROLE: &str = "XMSG_TEST_DARWIN_EXEC_CANARY_ROLE";
        const CANARY: &str = "XMSG_TEST_DARWIN_EXEC_CANARY_FD";
        const WITNESS: &str =
            "agy::attribution_spawn_tests::darwin_delivery_exec_excludes_the_high_fd_canary";
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command.args(["--exact", WITNESS, "--nocapture"]);
        match std::env::var(ROLE).as_deref() {
            Ok("child") => {
                let canary: libc::c_int = std::env::var(CANARY).unwrap().parse().unwrap();
                assert_eq!(
                    unsafe { libc::fcntl(canary, libc::F_GETFD) },
                    -1,
                    "unlisted high FD survived exec"
                );
                assert_eq!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(libc::EBADF)
                );
                let mut entries: [libc::proc_fdinfo; 64] = unsafe { std::mem::zeroed() };
                let bytes = unsafe {
                    libc::proc_pidinfo(
                        libc::getpid(),
                        libc::PROC_PIDLISTFDS,
                        0,
                        entries.as_mut_ptr().cast(),
                        std::mem::size_of_val(&entries) as _,
                    )
                };
                assert!(
                    bytes > 0 && (bytes as usize) < std::mem::size_of_val(&entries),
                    "FD inventory not observable on this tuple"
                );
                let count = bytes as usize / std::mem::size_of::<libc::proc_fdinfo>();
                let mut fds: Vec<_> = entries[..count].iter().map(|entry| entry.proc_fd).collect();
                fds.sort_unstable();
                assert_eq!(fds, [0, 1, 2], "exec had descriptors outside the allowlist");
            }
            Ok("fixture") => {
                let source = std::fs::File::open("/dev/null").unwrap();
                let raw = unsafe { libc::fcntl(source.as_raw_fd(), libc::F_DUPFD, 128) };
                assert!(raw >= 128, "high-FD canary not observable on this tuple");
                let canary = unsafe { OwnedFd::from_raw_fd(raw) };
                let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
                assert_eq!(
                    unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
                    0
                );
                limit.rlim_cur = 128;
                assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
                assert_eq!(unsafe { libc::fcntl(canary.as_raw_fd(), libc::F_GETFD) }, 0);
                command.env(ROLE, "child").env(CANARY, raw.to_string());
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                runtime.block_on(async {
                    let child = super::spawn_delivery(command).unwrap();
                    let output = tokio::time::timeout(
                        std::time::Duration::from_secs(5),
                        child.wait_with_output(),
                    )
                    .await
                    .unwrap()
                    .unwrap();
                    assert!(
                        output.status.success(),
                        "{}{}",
                        String::from_utf8_lossy(&output.stderr),
                        String::from_utf8_lossy(&output.stdout)
                    );
                });
            }
            _ => {
                let output = command.env(ROLE, "fixture").output().unwrap();
                assert!(
                    output.status.success(),
                    "{}{}",
                    String::from_utf8_lossy(&output.stderr),
                    String::from_utf8_lossy(&output.stdout)
                );
            }
        }
    }
}
