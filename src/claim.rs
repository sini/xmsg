pub(crate) mod continued;
mod lineage;

use rusqlite::{params, Connection, Result};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tracing::warn;

use crate::error::AppError;
use crate::inbox;
use crate::process;
use crate::registry::{self, Session, SessionDirs, SessionFileEntry};
use crate::storage::{self, now_epoch_secs, MessageRecord};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstanceClaim {
    pub id: String,
    pub pid: u32,
    pub proc_start: String,
    pub suffix: u32,
    pub released: bool,
    pub created_at: i64,
}

impl InstanceClaim {
    pub fn address(&self) -> String {
        if self.suffix == 1 {
            self.id.clone()
        } else {
            format!("{}~{}", self.id, self.suffix)
        }
    }

    pub fn reg(&self) -> String {
        format!(
            "claude:{}:{}:{}",
            self.pid, self.proc_start, self.created_at
        )
    }
}

pub fn cmp_proc_start(a: &str, b: &str) -> Ordering {
    match (a.parse::<u64>(), b.parse::<u64>()) {
        (Ok(n1), Ok(n2)) => n1.cmp(&n2),
        _ => a.cmp(b),
    }
}

pub fn is_uuid_shaped(s: &str) -> bool {
    crate::client::is_uuid_shaped(s)
}

/// A11: a UUID, optionally followed by `~<n>`, is an instance ID; anything else is a name.
pub fn is_instance_ref(s: &str) -> bool {
    crate::client::is_instance_ref(s)
}

pub fn mint_uuid_v4() -> String {
    let mut bytes = [0u8; 16];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        let _ = f.read_exact(&mut bytes);
    } else {
        let u = ulid::Ulid::new();
        let ub = u.to_bytes();
        bytes.copy_from_slice(&ub);
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3],
        bytes[4], bytes[5],
        bytes[6], bytes[7],
        bytes[8], bytes[9],
        bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

/// Validates a service name across registration (`register.sock` in `src/svc.rs`),
/// subagent names (`validate_subagent_name`), and origin checking (`check_origin` in `src/fed.rs`),
/// delegating to the single shared validator `crate::client::validate_service_name`.
pub fn validate_service_name(name: &str) -> Result<(), AppError> {
    crate::client::validate_service_name(name).map_err(AppError::BadRequest)
}

/// HA9-A §2.1 & E3: splits a `<parent>/<child>` reference when the part before the first `/`
/// is an instance reference (`is_instance_ref`, A11). Any other reference containing `/`
/// (such as a label `"fix/x"` or a service name `"a/b"`) returns `None` and takes the
/// existing service/label lookup unchanged.
pub fn split_subaddress(ref_str: &str) -> Option<(&str, &str)> {
    crate::client::split_subaddress(ref_str)
}

/// HA9-A §2.1: measured Claude subagent `agent_id` shapes:
/// - 17 lowercase hex characters (`measure-v0` §2.1);
/// - `a<name>-<16hex>` (`spike v0.1` §2, in-process teammates).
pub fn is_subagent_id_shaped(s: &str) -> bool {
    let is_lower_hex = |b: u8| matches!(b, b'0'..=b'9' | b'a'..=b'f');
    if s.len() == 17 && s.bytes().all(is_lower_hex) {
        return true;
    }
    if let Some((prefix, hex_part)) = s.rsplit_once('-') {
        if prefix.starts_with('a')
            && prefix.len() > 1
            && hex_part.len() == 16
            && hex_part.bytes().all(is_lower_hex)
        {
            return true;
        }
    }
    false
}

/// HA9-A §2.1: a subagent name is accepted only if it passes `validate_service_name`,
/// contains no `/`, and is not agent-id-shaped.
pub fn validate_subagent_name(name: &str) -> Result<(), AppError> {
    if name.is_empty() {
        return Err(AppError::BadRequest(
            "subagent name must not be empty".to_string(),
        ));
    }
    validate_service_name(name)?;
    if name.contains('/') {
        return Err(AppError::BadRequest(format!(
            "subagent name '{name}' contains forbidden character '/'"
        )));
    }
    if is_subagent_id_shaped(name) {
        return Err(AppError::BadRequest(format!(
            "subagent name '{name}' is agent-id-shaped"
        )));
    }
    Ok(())
}

/// Validates a subagent `agent_id` across both `agent.sock` (`handle_subagent_frame`,
/// `read_meta_json_fields`) and `register.sock` (`plugin.rs` `Frame::Subagent`):
/// trimmed, non-empty, `<= 128` bytes, no `'/'`, `'@'`, whitespace, or control chars (XB2 F4).
pub fn validate_subagent_id(agent_id: &str) -> Result<&str, AppError> {
    let agent_id = agent_id.trim();
    if agent_id.is_empty()
        || agent_id.len() > 128
        || agent_id.contains('/')
        || agent_id.contains('@')
        || agent_id.contains(char::is_whitespace)
        || agent_id.contains(char::is_control)
    {
        return Err(AppError::BadRequest(
            "agent_id must be non-empty (<= 128 bytes) and must not contain '/', '@', whitespace or control characters".to_string(),
        ));
    }
    Ok(agent_id)
}

/// Whether `row`'s `turn_pid` and `turn_start` still match a live process in `proc_root`,
/// ignoring the idle TTL.
pub fn is_subagent_turn_proc_live(proc_root: &Path, row: &storage::SubagentBinding) -> bool {
    let (Some(pid), Some(start)) = (row.turn_pid, row.turn_start.as_deref()) else {
        return false;
    };
    if pid == 0 || start.is_empty() {
        return false;
    }
    match process::starttime(proc_root, pid) {
        Ok(st) => process::claude_start_token_matches(proc_root, &st, start),
        Err(_) => false,
    }
}

/// HA9-A §2.4: whether a bound subagent is currently in an active turn (`turn_pid` and
/// `turn_start` match a live parent process in `proc_root`, and the subagent is still live
/// within its idle TTL).
pub fn is_subagent_in_turn(proc_root: &Path, row: &storage::SubagentBinding) -> bool {
    row.is_live(now_epoch_secs()) && is_subagent_turn_proc_live(proc_root, row)
}

pub fn get_active_claim_for_proc(
    conn: &Connection,
    pid: u32,
    proc_start: &str,
) -> Result<Option<InstanceClaim>> {
    let mut stmt = conn.prepare(
        "SELECT id, pid, proc_start, suffix, released, created_at FROM instance_claims WHERE pid = ?1 AND proc_start = ?2 AND released = 0 LIMIT 1",
    )?;
    let mut rows = stmt.query(params![pid, proc_start])?;
    if let Some(row) = rows.next()? {
        Ok(Some(InstanceClaim {
            id: row.get(0)?,
            pid: row.get(1)?,
            proc_start: row.get(2)?,
            suffix: row.get(3)?,
            released: row.get::<_, i64>(4)? != 0,
            created_at: row.get(5)?,
        }))
    } else {
        Ok(None)
    }
}

pub fn get_active_claims_for_id(conn: &Connection, id: &str) -> Result<Vec<InstanceClaim>> {
    let mut stmt = conn.prepare(
        "SELECT id, pid, proc_start, suffix, released, created_at FROM instance_claims WHERE id = ?1 AND released = 0 ORDER BY suffix ASC",
    )?;
    let mut rows = stmt.query(params![id])?;
    let mut claims = Vec::new();
    while let Some(row) = rows.next()? {
        claims.push(InstanceClaim {
            id: row.get(0)?,
            pid: row.get(1)?,
            proc_start: row.get(2)?,
            suffix: row.get(3)?,
            released: row.get::<_, i64>(4)? != 0,
            created_at: row.get(5)?,
        });
    }
    Ok(claims)
}

pub fn get_all_claims_for_id(conn: &Connection, id: &str) -> Result<Vec<InstanceClaim>> {
    let mut stmt = conn.prepare(
        "SELECT id, pid, proc_start, suffix, released, created_at FROM instance_claims WHERE id = ?1 ORDER BY created_at ASC, suffix ASC",
    )?;
    let mut rows = stmt.query(params![id])?;
    let mut claims = Vec::new();
    while let Some(row) = rows.next()? {
        claims.push(InstanceClaim {
            id: row.get(0)?,
            pid: row.get(1)?,
            proc_start: row.get(2)?,
            suffix: row.get(3)?,
            released: row.get::<_, i64>(4)? != 0,
            created_at: row.get(5)?,
        });
    }
    Ok(claims)
}

#[derive(Debug, Clone)]
pub struct ForkNoticeToSend {
    pub id: String,
    pub pid1: u32,
    pub proc_start1: String,
    pub pid2: u32,
    pub proc_start2: String,
    pub recipient_pid: u32,
    pub recipient_proc_start: String,
    pub target_session_id: String,
    pub socket_path: PathBuf,
    pub from_name: String,
    pub text: String,
}

pub const UNCERTAIN_CLAIM_RETIRE_SECS: i64 = 300;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProcLiveness {
    Live,
    Gone,
    Uncertain,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProbeBackend {
    Available,
    SelfMissingWithEntries,
    Transient,
    Unsupported,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProcEntries {
    Absent,
    Present,
    Inconclusive,
}

fn scan_proc_entries(proc_root: &Path) -> ProcEntries {
    const CAP: usize = 64;
    let entries = match std::fs::read_dir(proc_root) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return ProcEntries::Absent,
        Err(_) => return ProcEntries::Inconclusive,
    };
    let mut saw_error = false;
    for (idx, entry_res) in entries.enumerate() {
        if idx >= CAP {
            return ProcEntries::Inconclusive;
        }
        match entry_res {
            Ok(entry) => {
                if entry
                    .file_name()
                    .to_str()
                    .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
                {
                    return ProcEntries::Present;
                }
            }
            Err(_) => {
                saw_error = true;
            }
        }
    }
    if saw_error {
        ProcEntries::Inconclusive
    } else {
        ProcEntries::Absent
    }
}

fn classify_probe_backend(proc_root: &Path) -> ProbeBackend {
    if process::is_live(proc_root) {
        return ProbeBackend::Available;
    }
    match process::starttime(proc_root, std::process::id()) {
        Ok(_) => ProbeBackend::Available,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => match scan_proc_entries(proc_root) {
            ProcEntries::Present => ProbeBackend::SelfMissingWithEntries,
            ProcEntries::Absent => ProbeBackend::Unsupported,
            ProcEntries::Inconclusive => ProbeBackend::Transient,
        },
        Err(_) => ProbeBackend::Transient,
    }
}

fn probe_claude_proc(
    proc_root: &Path,
    backend: ProbeBackend,
    pid: u32,
    expected: &str,
) -> ProcLiveness {
    match backend {
        ProbeBackend::Unsupported => return ProcLiveness::Live,
        ProbeBackend::Transient => return ProcLiveness::Uncertain,
        ProbeBackend::SelfMissingWithEntries => {
            return match process::starttime(proc_root, pid) {
                Ok(token) => {
                    if process::claude_start_token_matches(proc_root, &token, expected) {
                        ProcLiveness::Live
                    } else {
                        ProcLiveness::Gone
                    }
                }
                Err(_) => ProcLiveness::Uncertain,
            };
        }
        ProbeBackend::Available => {}
    }
    match process::probe_starttime(proc_root, pid) {
        Ok(process::StartTimeProbe::Known(token)) => {
            if process::claude_start_token_matches(proc_root, &token, expected) {
                ProcLiveness::Live
            } else {
                ProcLiveness::Gone
            }
        }
        Ok(process::StartTimeProbe::Gone) => ProcLiveness::Gone,
        Ok(process::StartTimeProbe::Unavailable) | Err(_) => ProcLiveness::Uncertain,
    }
}

pub fn is_claim_uncertain(conn: &Connection, claim: &InstanceClaim) -> Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM instance_claim_uncertainty WHERE id = ?1 AND pid = ?2 AND proc_start = ?3)",
        params![claim.id, claim.pid, claim.proc_start],
        |r| r.get(0),
    )
}

pub fn has_uncertain_claims(conn: &Connection) -> Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM instance_claim_uncertainty u JOIN instance_claims c ON c.id = u.id AND c.pid = u.pid AND c.proc_start = u.proc_start WHERE c.released = 0)",
        [],
        |r| r.get(0),
    )
}

pub fn is_claude_proc_live(proc_root: &Path, pid: u32, expected: &str) -> bool {
    process::claude_proc_start_matches(proc_root, pid, expected)
}

/// XS3: whether `id` is recorded in `instance_seen` (or active `plugin_sessions`) as a
/// non-Claude instance (`harness != "claude"`), in which case a `~/.claude/sessions/<pid>.json`
/// file must not claim or overwrite it.
pub fn is_non_claude_instance(conn: &Connection, id: &str) -> Result<bool> {
    let seen_non_claude: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM instance_seen WHERE id = ?1 AND harness != 'claude') \
         OR EXISTS(SELECT 1 FROM plugin_sessions WHERE address = ?1)",
        params![id],
        |r| r.get(0),
    )?;
    Ok(seen_non_claude)
}

#[allow(clippy::type_complexity)]
pub fn sync_claims_db(
    conn: &Connection,
    proc_root: &Path,
    sessions_dirs: &(impl SessionDirs + ?Sized),
    node_name: &str,
) -> Result<
    (
        Vec<(InstanceClaim, SessionFileEntry)>,
        Vec<ForkNoticeToSend>,
    ),
    AppError,
> {
    let (raw_entries, dir_partial) = registry::read_session_entries_for_inventory(sessions_dirs);
    sync_claims_entries_with_observation(conn, proc_root, raw_entries, dir_partial, node_name)
}

/// One claim scan over session file entries in the order given. The scan
/// itself orders new observations by `(procStart, pid)`, so the result does
/// not depend on the order of `raw_entries` (which is `read_dir` order in
/// production).
#[allow(clippy::type_complexity)]
pub fn sync_claims_entries(
    conn: &Connection,
    proc_root: &Path,
    raw_entries: Vec<SessionFileEntry>,
    node_name: &str,
) -> Result<
    (
        Vec<(InstanceClaim, SessionFileEntry)>,
        Vec<ForkNoticeToSend>,
    ),
    AppError,
> {
    sync_claims_entries_with_observation(conn, proc_root, raw_entries, false, node_name)
}

#[allow(clippy::type_complexity)]
pub fn sync_claims_entries_with_observation(
    conn: &Connection,
    proc_root: &Path,
    raw_entries: Vec<SessionFileEntry>,
    dir_partial: bool,
    node_name: &str,
) -> Result<
    (
        Vec<(InstanceClaim, SessionFileEntry)>,
        Vec<ForkNoticeToSend>,
    ),
    AppError,
> {
    let initial_claims = active_claims(conn)?;
    let observations =
        ClaimObservations::collect(proc_root, raw_entries, dir_partial, &initial_claims);
    apply_claims(conn, observations, initial_claims, node_name)
}

type ClaimPairs = Vec<(InstanceClaim, SessionFileEntry)>;
type ClaimEffects = (ClaimPairs, Vec<ForkNoticeToSend>);

fn active_claims(conn: &Connection) -> Result<Vec<InstanceClaim>, AppError> {
    let mut stmt = conn
        .prepare(
            "SELECT id,pid,proc_start,suffix,released,created_at
         FROM instance_claims WHERE released=0 ORDER BY id,pid,proc_start",
        )
        .map_err(claim_db_error)?;
    let rows = stmt
        .query_map([], |row| {
            Ok(InstanceClaim {
                id: row.get(0)?,
                pid: row.get(1)?,
                proc_start: row.get(2)?,
                suffix: row.get(3)?,
                released: row.get::<_, i64>(4)? != 0,
                created_at: row.get(5)?,
            })
        })
        .map_err(claim_db_error)?;
    rows.collect::<Result<_, _>>().map_err(claim_db_error)
}

fn claim_db_error(error: impl std::fmt::Display) -> AppError {
    AppError::Internal(error.to_string())
}

type ObservedProcess = (u32, String);

struct ClaimObservations {
    entries: Vec<(SessionFileEntry, ProcLiveness)>,
    launch_labels: HashMap<ObservedProcess, String>,
    lineage: lineage::Observations,
    by_process: HashMap<ObservedProcess, HashMap<String, usize>>,
    missing: HashMap<ObservedProcess, ProcLiveness>,
    backend: ProbeBackend,
    partial: bool,
}

impl ClaimObservations {
    fn collect(
        proc_root: &Path,
        raw: Vec<SessionFileEntry>,
        partial: bool,
        active: &[InstanceClaim],
    ) -> Self {
        let backend = classify_probe_backend(proc_root);
        let mut probes = HashMap::new();
        let entries: Vec<_> = raw
            .into_iter()
            .filter(registry::validate_session_file_entry)
            .map(|entry| {
                let liveness = *probes
                    .entry((entry.pid, entry.proc_start.clone()))
                    .or_insert_with(|| {
                        probe_claude_proc(proc_root, backend, entry.pid, &entry.proc_start)
                    });
                (entry, liveness)
            })
            .collect();
        let launch_labels = probes
            .iter()
            .filter(|(_, live)| **live == ProcLiveness::Live)
            .filter_map(|((pid, start), _)| {
                process::launch_label(proc_root, *pid, start, true)
                    .map(|label| ((*pid, start.clone()), label))
            })
            .collect();
        let mut by_process = HashMap::<_, HashMap<_, _>>::new();
        for (index, (entry, _)) in entries.iter().enumerate() {
            by_process
                .entry((entry.pid, entry.proc_start.clone()))
                .or_default()
                .entry(entry.session_id.clone())
                .or_insert(index);
        }
        let missing = if partial && backend != ProbeBackend::Transient {
            active
                .iter()
                .map(|claim| {
                    let key = (claim.pid, claim.proc_start.clone());
                    let liveness = *probes.entry(key.clone()).or_insert_with(|| {
                        probe_claude_proc(proc_root, backend, claim.pid, &claim.proc_start)
                    });
                    (key, liveness)
                })
                .collect()
        } else {
            HashMap::new()
        };
        Self {
            entries,
            launch_labels,
            lineage: Default::default(),
            by_process,
            missing,
            backend,
            partial,
        }
    }
}

pub(crate) fn effective_label(conn: &Connection, claim: &InstanceClaim) -> Result<Option<String>> {
    if claim.released {
        return Ok(None);
    }
    crate::labels::effective(conn, "claude", &claim.address())
}

fn claim_entry(
    conn: &Connection,
    claim: &InstanceClaim,
    raw: &SessionFileEntry,
    launch: Option<&str>,
    parent: Option<&str>,
) -> Result<SessionFileEntry> {
    let mut entry = raw.clone();
    entry.name = crate::labels::register_claude(conn, claim, launch, &entry.cwd, parent)?;
    Ok(entry)
}

fn apply_claims(
    conn: &Connection,
    observations: ClaimObservations,
    initial_claims: Vec<InstanceClaim>,
    node_name: &str,
) -> Result<ClaimEffects, AppError> {
    // One transaction per scan: an error part-way rolls back every claim and
    // every notice claim it made, so none is recorded without being returned.
    let tx = conn
        .unchecked_transaction()
        .map_err(|e| AppError::Internal(e.to_string()))?;

    let ClaimObservations {
        entries,
        launch_labels,
        lineage,
        by_process,
        missing,
        backend,
        partial,
    } = observations;
    let mut non_claude = std::collections::HashSet::new();
    let mut checked = std::collections::HashSet::new();
    for (entry, _) in &entries {
        if checked.insert(entry.session_id.as_str())
            && is_non_claude_instance(conn, &entry.session_id).map_err(claim_db_error)?
        {
            non_claude.insert(entry.session_id.as_str());
        }
    }
    let lookup = |claim: &InstanceClaim| {
        if non_claude.contains(claim.id.as_str()) {
            return None;
        }
        by_process
            .get(&(claim.pid, claim.proc_start.clone()))?
            .get(claim.id.as_str())
            .map(|&index| &entries[index])
    };

    let now = now_epoch_secs();

    // 1. Recheck all active claims.
    for claim in initial_claims {
        let observed = lookup(&claim);
        if matches!(observed, Some((_, ProcLiveness::Live))) {
            let cleared = conn
                .execute(
                    "DELETE FROM instance_claim_uncertainty WHERE id = ?1 AND pid = ?2 AND proc_start = ?3",
                    params![claim.id, claim.pid, claim.proc_start],
                )
                .map_err(|e| AppError::Internal(e.to_string()))?;
            if cleared > 0 {
                crate::observe::inventory_changed(conn);
            }
            continue;
        }

        let in_proc_uncertain = matches!(observed, Some((_, ProcLiveness::Uncertain)));
        let process = (claim.pid, claim.proc_start.clone());
        let switched_session = by_process.get(&process).is_some_and(|ids| {
            ids.keys()
                .any(|id| id != &claim.id && !non_claude.contains(id.as_str()))
        });
        let should_retire = !in_proc_uncertain
            && backend != ProbeBackend::Transient
            && (!partial || switched_session || missing.get(&process) == Some(&ProcLiveness::Gone));
        let should_retire = if should_retire {
            true
        } else {
            conn.execute(
                "INSERT INTO instance_claim_uncertainty (id, pid, proc_start, uncertain_since) VALUES (?1, ?2, ?3, ?4) ON CONFLICT(id, pid, proc_start) DO NOTHING",
                params![claim.id, claim.pid, claim.proc_start, now],
            )
            .map_err(|e| AppError::Internal(e.to_string()))?;
            let uncertain_since: i64 = conn
                .query_row(
                    "SELECT uncertain_since FROM instance_claim_uncertainty WHERE id = ?1 AND pid = ?2 AND proc_start = ?3",
                    params![claim.id, claim.pid, claim.proc_start],
                    |r| r.get(0),
                )
                .map_err(|e| AppError::Internal(e.to_string()))?;
            crate::observe::inventory_changed(conn);
            now.saturating_sub(uncertain_since) >= UNCERTAIN_CLAIM_RETIRE_SECS
        };

        if should_retire {
            conn.execute(
                "UPDATE instance_claims SET released = 1 WHERE id = ?1 AND pid = ?2 AND proc_start = ?3",
                params![claim.id, claim.pid, claim.proc_start],
            )
            .map_err(|e| AppError::Internal(e.to_string()))?;
            conn.execute(
                "DELETE FROM instance_claim_uncertainty WHERE id = ?1 AND pid = ?2 AND proc_start = ?3",
                params![claim.id, claim.pid, claim.proc_start],
            )
            .map_err(|e| AppError::Internal(e.to_string()))?;
            crate::observe::inventory_changed(conn);
            let claim_addr = claim.address();
            crate::session_context::end(conn, &claim_addr, "claude")
                .map_err(|e| AppError::Internal(e.to_string()))?;
            if claim.suffix > 1 {
                crate::locator::forget(conn, &claim_addr)
                    .map_err(|e| AppError::Internal(e.to_string()))?;
            }
            storage::subagent_park_for_parent(conn, &claim_addr, now)
                .map_err(|e| AppError::Internal(e.to_string()))?;
            // Discovery is on demand, so the release is the latest moment X is known to
            // have been live: its parked lifetime runs from here (A14, D-1).
            if !is_non_claude_instance(conn, &claim.id)
                .map_err(|err| AppError::Internal(err.to_string()))?
            {
                storage::mark_live(conn, &claim.id, "claude", now)
                    .map_err(|e| AppError::Internal(e.to_string()))?;
            }
        }
    }
    storage::purge_instance_seen(conn, now, 604_800)
        .map_err(|e| AppError::Internal(e.to_string()))?;

    // 2. Discover newly observed processes. A released (ID, process) row is not a holder:
    //    a process that presents X again after switching away is a new observation (D-2).
    let mut new_observations_by_id: HashMap<String, Vec<SessionFileEntry>> = HashMap::new();
    for (entry, _) in entries.iter().filter(|(entry, liveness)| {
        *liveness == ProcLiveness::Live && !non_claude.contains(entry.session_id.as_str())
    }) {
        let mut check_stmt = conn
            .prepare("SELECT COUNT(*) FROM instance_claims WHERE id = ?1 AND pid = ?2 AND proc_start = ?3 AND released = 0")
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let count: i64 = check_stmt
            .query_row(
                params![entry.session_id, entry.pid, entry.proc_start],
                |r| r.get(0),
            )
            .map_err(|e| AppError::Internal(e.to_string()))?;

        if count == 0 {
            new_observations_by_id
                .entry(entry.session_id.clone())
                .or_default()
                .push(entry.clone());
        }
    }

    // 3. For each ID with new observations, sort by (procStart, pid) and assign suffixes
    let mut newly_plain = Vec::new();
    for (id, mut entries) in new_observations_by_id {
        entries.sort_by(|a, b| {
            cmp_proc_start(&a.proc_start, &b.proc_start).then_with(|| a.pid.cmp(&b.pid))
        });

        for entry in entries {
            // Is plain ID (suffix 1) currently held by a live process?
            let mut plain_held_stmt = conn
                .prepare("SELECT COUNT(*) FROM instance_claims WHERE id = ?1 AND suffix = 1 AND released = 0")
                .map_err(|e| AppError::Internal(e.to_string()))?;
            let plain_held_count: i64 = plain_held_stmt
                .query_row(params![id], |r| r.get(0))
                .map_err(|e| AppError::Internal(e.to_string()))?;

            let suffix = if plain_held_count == 0 {
                1
            } else {
                let mut max_suffix_stmt = conn
                    .prepare("SELECT COALESCE(MAX(suffix), 1) FROM instance_claims WHERE id = ?1")
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                let max_suffix: u32 = max_suffix_stmt
                    .query_row(params![id], |r| r.get(0))
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                std::cmp::max(2, max_suffix + 1)
            };
            if suffix == 1 {
                newly_plain.push(id.clone());
            }

            // The key is (id, pid, proc_start), so a released row of this process is
            // re-claimed in place, under the suffix just assigned.
            conn.execute(
                "INSERT INTO instance_claims (id, pid, proc_start, suffix, released, created_at) VALUES (?1, ?2, ?3, ?4, 0, ?5) ON CONFLICT(id, pid, proc_start) DO UPDATE SET suffix = excluded.suffix, released = 0, created_at = excluded.created_at",
                params![id, entry.pid, entry.proc_start, suffix, now],
            )
            .map_err(|e| AppError::Internal(e.to_string()))?;
            crate::observe::inventory_changed(conn);
            let address = InstanceClaim {
                id: id.clone(),
                pid: entry.pid,
                proc_start: entry.proc_start.clone(),
                suffix,
                released: false,
                created_at: now,
            }
            .address();
            crate::locator::record(
                conn,
                &address,
                "claude",
                &entry.session_id,
                entry.env.as_ref(),
            )
            .map_err(|e| AppError::Internal(e.to_string()))?;
        }
    }

    // 4. Gather all currently active claims paired with their live session file entries
    let mut active_pairs = Vec::new();
    let mut claims_by_id: HashMap<String, Vec<InstanceClaim>> = HashMap::new();

    let mut stmt = conn
        .prepare("SELECT id, pid, proc_start, suffix, released, created_at FROM instance_claims WHERE released = 0 ORDER BY suffix ASC")
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let active_claim_rows = stmt
        .query_map([], |row| {
            Ok(InstanceClaim {
                id: row.get(0)?,
                pid: row.get(1)?,
                proc_start: row.get(2)?,
                suffix: row.get(3)?,
                released: row.get::<_, i64>(4)? != 0,
                created_at: row.get(5)?,
            })
        })
        .map_err(|e| AppError::Internal(e.to_string()))?;

    for claim_res in active_claim_rows {
        let claim = claim_res.map_err(|e| AppError::Internal(e.to_string()))?;
        if let Some((entry, ProcLiveness::Live)) = lookup(&claim) {
            active_pairs.push((
                claim.clone(),
                claim_entry(
                    conn,
                    &claim,
                    entry,
                    launch_labels
                        .get(&(claim.pid, claim.proc_start.clone()))
                        .map(String::as_str),
                    lineage.parent(entry),
                )
                .map_err(claim_db_error)?,
            ));
            claims_by_id
                .entry(claim.id.clone())
                .or_default()
                .push(claim);
        }
    }

    // 5. Fork notices: one per (pair, recipient process). Each notice is
    //    claimed here, inside this scan's transaction and under the caller's
    //    DB lock, so two overlapping scans cannot both send it.
    //    `deliver_fork_notices` releases the claim if delivery fails, so a
    //    later scan sends it once.
    let mut notices_to_send = Vec::new();
    for (id, claims) in &claims_by_id {
        if claims.len() < 2 {
            continue;
        }
        let plain_addr = claims
            .iter()
            .find(|c| c.suffix == 1)
            .map_or_else(|| id.clone(), |c| c.address());

        for i in 0..claims.len() {
            for j in (i + 1)..claims.len() {
                let (c1, c2) = if (claims[i].pid, &claims[i].proc_start)
                    <= (claims[j].pid, &claims[j].proc_start)
                {
                    (&claims[i], &claims[j])
                } else {
                    (&claims[j], &claims[i])
                };

                for (me, other) in [(c1, c2), (c2, c1)] {
                    let Some((entry, ProcLiveness::Live)) = lookup(me) else {
                        continue;
                    };
                    let claimed = conn
                        .execute(
                            "INSERT OR IGNORE INTO fork_notices (id, pid1, proc_start1, pid2, proc_start2, recipient_pid, recipient_proc_start, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                            params![id, c1.pid, c1.proc_start, c2.pid, c2.proc_start, me.pid, me.proc_start, now],
                        )
                        .map_err(|e| AppError::Internal(e.to_string()))?;
                    if claimed == 0 {
                        continue;
                    }
                    notices_to_send.push(ForkNoticeToSend {
                        id: id.clone(),
                        pid1: c1.pid,
                        proc_start1: c1.proc_start.clone(),
                        pid2: c2.pid,
                        proc_start2: c2.proc_start.clone(),
                        recipient_pid: me.pid,
                        recipient_proc_start: me.proc_start.clone(),
                        target_session_id: me.address(),
                        socket_path: PathBuf::from(&entry.messaging_socket_path),
                        from_name: format!("xmsg@{node_name}"),
                        text: format!(
                            "xmsg: conversation {} is open in two processes on {}. This process is {}; the other is {}. A send to {} reaches {}.",
                            id, node_name, me.address(), other.address(), id, plain_addr
                        ),
                    });
                }
            }
        }
    }

    tx.commit().map_err(|e| AppError::Internal(e.to_string()))?;
    // D-1: a node that newly observes X holding its plain ID asks for X's queue.
    for id in &newly_plain {
        crate::handoff::observed(id);
    }
    Ok((active_pairs, notices_to_send))
}

/// Delivers notices claimed by `sync_claims_db`. A delivered notice is
/// stored as a message; a failed one has its claim released so a later scan
/// delivers it.
pub async fn deliver_fork_notices(
    db: &std::sync::Mutex<Connection>,
    notices: Vec<ForkNoticeToSend>,
) {
    if notices.is_empty() {
        return;
    }

    let mut outcomes = Vec::new();
    for notice in notices {
        let res = match inbox::encode_transport_line(&notice.from_name, &notice.text) {
            Ok(line) => inbox::deliver_to_socket(&notice.socket_path, &line).await,
            Err(e) => Err(e),
        };
        if let Err(e) = &res {
            warn!(
                "Failed delivering fork notice to {}: {}",
                notice.socket_path.display(),
                e
            );
        }
        outcomes.push((notice, res.is_ok()));
    }

    // A poisoned lock still holds a usable connection; recover it so a failed
    // notice's claim is released rather than kept forever.
    let conn = db.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    for (notice, delivered) in outcomes {
        let res = if delivered {
            let msg_id = ulid::Ulid::new().to_string();
            storage::insert_message(
                &conn,
                &MessageRecord {
                    id: msg_id.clone(),
                    created_at: now_epoch_secs(),
                    session_id: notice.target_session_id.clone(),
                    from_name: notice.from_name.clone(),
                    bytes: notice.text.len(),
                    outcome: "delivered".to_string(),
                    recipient_harness: "claude".to_string(),
                    return_harness: None,
                    return_session_id: None,
                    thread_id: msg_id,
                    return_host: None,
                },
            )
        } else {
            conn.execute(
                "DELETE FROM fork_notices WHERE id = ?1 AND pid1 = ?2 AND proc_start1 = ?3 AND pid2 = ?4 AND proc_start2 = ?5 AND recipient_pid = ?6 AND recipient_proc_start = ?7",
                params![notice.id, notice.pid1, notice.proc_start1, notice.pid2, notice.proc_start2, notice.recipient_pid, notice.recipient_proc_start],
            )
            .map(|_| ())
        };
        if let Err(e) = res {
            warn!(
                "Fork notice bookkeeping failed for {}: {}",
                notice.target_session_id, e
            );
        }
    }
}

/// A queued message taken for a live holder of its plain ID (A14) or a not-in-turn
/// subagent falling back to its live parent (HA9-A §2.4, E4).
#[derive(Debug, Clone)]
pub struct QueuedDelivery {
    pub message: storage::QueuedMessage,
    pub socket_path: PathBuf,
    pub subagent_header: Option<String>,
}

/// Takes what is queued for every live plain-ID holder in one scan's pairs, and for every
/// not-in-turn subagent of any active parent claim (regardless of suffix; HA9-A §2.4, E4).
/// A queue drains when its conversation is next observed, and a taken message is marked
/// delivered, so the observation after that delivers nothing again.
pub fn take_queued_for(
    conn: &Connection,
    proc_root: &Path,
    active_pairs: &[(InstanceClaim, SessionFileEntry)],
) -> Result<Vec<QueuedDelivery>, AppError> {
    let subagents = storage::list_all_subagents(conn).map_err(claim_db_error)?;
    let ready = subagents
        .into_iter()
        .filter(|sub| !is_subagent_in_turn(proc_root, sub));
    take_observed_queues(conn, proc_root, active_pairs, ready)
}

fn take_observed_queues(
    conn: &Connection,
    proc_root: &Path,
    active_pairs: &[(InstanceClaim, SessionFileEntry)],
    ready_subagents: impl IntoIterator<Item = storage::SubagentBinding>,
) -> Result<Vec<QueuedDelivery>, AppError> {
    let now = now_epoch_secs();
    let mut out = Vec::new();
    for (claim, entry) in active_pairs.iter().filter(|(c, _)| c.suffix == 1) {
        for message in storage::take_queued(conn, &claim.id, now)
            .map_err(|e| AppError::Internal(e.to_string()))?
        {
            out.push(QueuedDelivery {
                message,
                socket_path: PathBuf::from(&entry.messaging_socket_path),
                subagent_header: None,
            });
        }
    }
    let mut parents = HashMap::new();
    for (claim, entry) in active_pairs {
        parents.entry(claim.address()).or_insert(entry);
    }
    for sub in ready_subagents {
        if sub.turn_pid.is_some() && !is_subagent_turn_proc_live(proc_root, &sub) {
            let _ = storage::subagent_stop_turn(conn, &sub.parent, &sub.agent_id);
        }
        let sub_queue_id = format!("{}/{}", sub.parent, sub.agent_id);
        let child_part = sub.name.as_deref().unwrap_or(&sub.agent_id);
        let header = format!("to={}/{} agent_id={}", sub.parent, child_part, sub.agent_id);
        if let Some(entry) = parents.get(&sub.parent) {
            for message in storage::take_queued(conn, &sub_queue_id, now)
                .map_err(|e| AppError::Internal(e.to_string()))?
            {
                out.push(QueuedDelivery {
                    message,
                    socket_path: PathBuf::from(&entry.messaging_socket_path),
                    subagent_header: Some(header.clone()),
                });
            }
        } else if let Ok(Some(codex_gen)) = conn
            .query_row(
                "SELECT generation FROM codex_roots WHERE root_id = ?1 AND revoked = 0",
                params![sub.parent],
                |r| r.get::<_, i64>(0),
            )
            .map(Some)
            .or_else(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                other => Err(other),
            })
        {
            storage::take_codex_subagent_queue_to_parent(
                conn,
                &sub.parent,
                codex_gen.max(0) as u64,
                &sub.agent_id,
                now,
            )
            .map_err(|e| AppError::Internal(e.to_string()))?;
        } else {
            let is_plugin_or_pi = crate::plugin::session(conn, &sub.parent)
                .map_err(|e| AppError::Internal(e.to_string()))?
                .is_some()
                || storage::seen_instance(conn, &sub.parent, now, 604_800)
                    .map_err(|e| AppError::Internal(e.to_string()))?
                    .is_some_and(|s| {
                        (s.harness == "pi" || crate::plugin::harness(&s.harness).is_some())
                            && s.reclaimable
                            && now < s.last_live + 604_800
                    });
            if is_plugin_or_pi {
                let tx = conn
                    .unchecked_transaction()
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                for message in storage::move_queued(&tx, &sub_queue_id, now)
                    .map_err(|e| AppError::Internal(e.to_string()))?
                {
                    let body_with_header = format!("{header}\n{}", message.body);
                    let pi_msg = storage::PiPendingMessage {
                        id: message.id.clone(),
                        session_id: sub.parent.clone(),
                        created_at: message.created_at,
                        from_name: message.from_name.clone(),
                        bytes: message.body.len(),
                        text: body_with_header,
                        envelope: format!(
                            "[xmsg] from={} message_id={}\n{header}\n\n{}",
                            message.from_name, message.id, message.body
                        ),
                        delivered_at: None,
                    };
                    if !storage::insert_pi_message(&tx, &pi_msg)
                        .map_err(|e| AppError::Internal(e.to_string()))?
                    {
                        storage::unmove_queued(&tx, &message.id)
                            .map_err(|e| AppError::Internal(e.to_string()))?;
                    }
                }
                tx.commit().map_err(|e| AppError::Internal(e.to_string()))?;
            }
        }
    }
    Ok(out)
}

/// Delivers messages taken by `take_queued_for`, in order. A delivered message's outcome
/// becomes `delivered`; a failed one is put back for the next observation.
pub async fn deliver_queued(db: &std::sync::Mutex<Connection>, deliveries: Vec<QueuedDelivery>) {
    let mut outcomes = Vec::new();
    for d in deliveries {
        let body = match &d.subagent_header {
            Some(hdr) => format!("{hdr}\n{}", d.message.body),
            None => d.message.body.clone(),
        };
        let res = match inbox::encode_transport_line(&d.message.from_name, &body) {
            Ok(line) => inbox::deliver_to_socket(&d.socket_path, &line).await,
            Err(e) => Err(e),
        };
        if let Err(e) = &res {
            warn!(
                "Failed delivering queued message {} to {}: {}",
                d.message.id,
                d.socket_path.display(),
                e
            );
        }
        outcomes.push((d.message.id, res.is_ok()));
    }
    let conn = db.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    for (id, delivered) in outcomes {
        let res = if delivered {
            storage::update_message_outcome(&conn, &id, "delivered").map(|_| ())
        } else {
            storage::untake_queued(&conn, &id)
        };
        if let Err(e) = res {
            warn!("Queued message bookkeeping failed for {}: {}", id, e);
        }
    }
}

#[derive(PartialEq, Eq)]
struct FileWitness {
    device: u64,
    inode: u64,
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl From<&std::fs::Metadata> for FileWitness {
    fn from(meta: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            device: meta.dev(),
            inode: meta.ino(),
            size: meta.size(),
            modified: (meta.mtime(), meta.mtime_nsec()),
            changed: (meta.ctime(), meta.ctime_nsec()),
        }
    }
}

fn witness_still_current(path: &Path, expected: Option<&FileWitness>) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => Some(&FileWitness::from(&meta)) == expected,
        Err(error) => error.kind() == std::io::ErrorKind::NotFound && expected.is_none(),
    }
}

#[derive(Clone)]
pub(crate) struct ClaimRequest {
    db: Arc<Mutex<Connection>>,
    snapshot: Arc<Mutex<Option<Arc<ClaimSnapshot>>>>,
}

struct ClaimSnapshot {
    pairs: ClaimPairs,
    entries: Vec<SessionFileEntry>,
    active: Vec<InstanceClaim>,
    witnesses: Vec<(PathBuf, Option<FileWitness>)>,
}

tokio::task_local! {
    static CLAIM_REQUEST: ClaimRequest;
}

impl ClaimRequest {
    pub(crate) fn new(db: &Arc<Mutex<Connection>>) -> Self {
        Self {
            db: Arc::clone(db),
            snapshot: Default::default(),
        }
    }

    pub(crate) fn current(db: &Arc<Mutex<Connection>>) -> Option<Self> {
        CLAIM_REQUEST
            .try_with(|request| request.clone())
            .ok()
            .filter(|request| Arc::ptr_eq(&request.db, db))
    }
}

pub(crate) async fn in_claim_request<T>(
    request: Option<ClaimRequest>,
    work: impl std::future::Future<Output = T>,
) -> T {
    match request {
        Some(request) => CLAIM_REQUEST.scope(request, work).await,
        None => work.await,
    }
}

fn witnesses_current(witnesses: &[(PathBuf, Option<FileWitness>)]) -> bool {
    witnesses
        .iter()
        .all(|(path, witness)| witness_still_current(path, witness.as_ref()))
}

fn claim_commit_lock(
    db: &Mutex<Connection>,
) -> Result<Option<std::sync::MutexGuard<'_, Connection>>, AppError> {
    match db.try_lock() {
        Ok(guard) => Ok(Some(guard)),
        Err(std::sync::TryLockError::WouldBlock) => Ok(None),
        Err(error) => Err(claim_db_error(error)),
    }
}

#[cfg(test)]
tokio::task_local! {
    static AFTER_CLAIM_OBSERVATION: std::sync::Arc<dyn Fn() + Send + Sync>;
}

async fn claim_scan<T>(
    db: &Arc<Mutex<Connection>>,
    proc_root: &Path,
    sessions_dirs: &(impl SessionDirs + ?Sized),
    node_name: &str,
    f: impl FnOnce(&Connection, &[(InstanceClaim, SessionFileEntry)], &[SessionFileEntry]) -> T,
) -> Result<(T, Vec<ForkNoticeToSend>, Vec<QueuedDelivery>), AppError> {
    let request = ClaimRequest::current(db);
    let cached = request
        .as_ref()
        .and_then(|request| request.snapshot.lock().ok()?.clone());
    if let Some(cached) = cached {
        let check = Arc::clone(&cached);
        let proc_root = proc_root.to_owned();
        if tokio::task::spawn_blocking(move || {
            let backend = classify_probe_backend(&proc_root);
            witnesses_current(&check.witnesses)
                && check.pairs.iter().all(|(claim, entry)| {
                    registry::validate_session_file_entry(entry)
                        && probe_claude_proc(&proc_root, backend, claim.pid, &claim.proc_start)
                            == ProcLiveness::Live
                })
        })
        .await
        .map_err(claim_db_error)?
        {
            if let Some(conn) = claim_commit_lock(db)? {
                let valid = active_claims(&conn)? == cached.active
                    && cached.pairs.iter().all(|(claim, entry)| {
                        matches!(effective_label(&conn, claim), Ok(label) if label == entry.name)
                            && matches!(is_non_claude_instance(&conn, &claim.id), Ok(false))
                    });
                if valid {
                    return Ok((
                        f(&conn, &cached.pairs, &cached.entries),
                        Vec::new(),
                        Vec::new(),
                    ));
                }
            }
        }
    }
    let dirs = sessions_dirs.to_dirs();
    for retry_delay_ms in [0, 5, 10, 20, 40] {
        if retry_delay_ms != 0 {
            tokio::time::sleep(std::time::Duration::from_millis(retry_delay_ms)).await;
        }
        let (claims, subagents, settled) = {
            let conn = db.lock().map_err(claim_db_error)?;
            (
                active_claims(&conn)?,
                storage::list_all_subagents(&conn).map_err(claim_db_error)?,
                lineage::settled(&conn).map_err(claim_db_error)?,
            )
        };
        #[cfg(test)]
        let after_observation = AFTER_CLAIM_OBSERVATION.try_with(Arc::clone).ok();
        let dirs = dirs.clone();
        let obs_proc_root = proc_root.to_owned();
        let Some((claims, subagents, observations, ready, entries, witnesses)) =
            tokio::task::spawn_blocking(move || {
                let mut witnesses = Vec::new();
                let mut roots = lineage::Roots::default();
                let (entries, partial) = registry::read_session_entries_with_witness(
                    &dirs,
                    |path, meta| {
                        witnesses.push((path.to_owned(), meta.map(FileWitness::from)));
                    },
                    |root, entry| roots.observe(root, entry),
                );
                let mut observations =
                    ClaimObservations::collect(&obs_proc_root, entries.clone(), partial, &claims);
                observations.lineage = roots.read(&observations, &settled);
                let ready = subagents
                    .iter()
                    .filter(|sub| !is_subagent_in_turn(&obs_proc_root, sub))
                    .cloned()
                    .collect::<Vec<_>>();
                #[cfg(test)]
                if let Some(after_observation) = after_observation {
                    after_observation();
                }
                (witnesses_current(&witnesses) && observations.lineage.current()).then_some((
                    claims,
                    subagents,
                    observations,
                    ready,
                    entries,
                    witnesses,
                ))
            })
            .await
            .map_err(claim_db_error)?
        else {
            tracing::debug!("claim registry changed before reconciliation");
            continue;
        };
        let Some(conn) = claim_commit_lock(db)? else {
            tracing::debug!("claim reconciliation lost the primary database acquisition");
            continue;
        };
        if active_claims(&conn)? != claims
            || storage::list_all_subagents(&conn).map_err(claim_db_error)? != subagents
        {
            tracing::debug!("claim or subagent binding changed before reconciliation");
            continue;
        }
        let complete = !observations.partial && observations.backend != ProbeBackend::Transient;
        let (pairs, notices) = apply_claims(&conn, observations, claims, node_name)?;
        let queued = take_observed_queues(&conn, proc_root, &pairs, ready)?;
        let out = f(&conn, &pairs, &entries);
        if let Some(request) = request.filter(|_| complete) {
            if let (Ok(active), Ok(mut snapshot)) = (active_claims(&conn), request.snapshot.lock())
            {
                *snapshot = Some(Arc::new(ClaimSnapshot {
                    pairs,
                    entries,
                    witnesses,
                    active,
                }));
            }
        }
        return Ok((out, notices, queued));
    }
    Err(AppError::ServiceUnavailable(
        "claim registry changed during observation".into(),
    ))
}

/// Runs one claim scan, then `f` over its live (claim, session file) pairs,
/// under the DB lock; then delivers the fork notices that scan claimed and the
/// queued messages it took (A14).
/// Every surface that observes the claim table goes through here, so none can
/// observe a fork and drop its notice.
///
/// Delivery runs on its own task, so dropping this future (a client that
/// disconnects mid-request) neither loses a claimed notice nor keeps its
/// claim. A caller that runs to completion returns after delivery.
pub async fn with_claims<T>(
    db: &Arc<Mutex<Connection>>,
    proc_root: &Path,
    sessions_dirs: &(impl SessionDirs + ?Sized),
    node_name: &str,
    f: impl FnOnce(&Connection, &[(InstanceClaim, SessionFileEntry)]) -> T,
) -> Result<T, AppError> {
    with_claim_snapshot(db, proc_root, sessions_dirs, node_name, |conn, pairs, _| {
        f(conn, pairs)
    })
    .await
}

pub(crate) async fn with_claim_snapshot<T>(
    db: &Arc<Mutex<Connection>>,
    proc_root: &Path,
    sessions_dirs: &(impl SessionDirs + ?Sized),
    node_name: &str,
    f: impl FnOnce(&Connection, &[(InstanceClaim, SessionFileEntry)], &[SessionFileEntry]) -> T,
) -> Result<T, AppError> {
    let (out, notices, queued) = claim_scan(db, proc_root, sessions_dirs, node_name, f).await?;
    if !notices.is_empty() || !queued.is_empty() {
        let db = Arc::clone(db);
        let delivery = tokio::spawn(async move {
            deliver_fork_notices(&db, notices).await;
            deliver_queued(&db, queued).await;
        });
        if let Err(e) = delivery.await {
            warn!("Fork notice delivery task failed: {}", e);
        }
    }
    Ok(out)
}

pub async fn sync_claims(
    db: &Arc<Mutex<Connection>>,
    proc_root: &Path,
    sessions_dirs: &(impl SessionDirs + ?Sized),
    node_name: &str,
) -> Result<Vec<(InstanceClaim, SessionFileEntry)>, AppError> {
    with_claims(db, proc_root, sessions_dirs, node_name, |_, pairs| {
        pairs.to_vec()
    })
    .await
}

/// One live Claude instance, as resolution returns it: its session under its instance
/// address, and its messaging socket.
pub type ClaudeTarget = (Session, PathBuf);

fn claude_target(claim: &InstanceClaim, entry: &SessionFileEntry) -> ClaudeTarget {
    let mut session: Session = entry.clone().into();
    session.session_id = claim.address();
    (session, PathBuf::from(&entry.messaging_socket_path))
}

/// Resolves `ref_str` as a Claude instance ID against one scan's live pairs: `X~n` or a
/// bare `X`. `None` when it names no live or recorded Claude instance by ID.
///
/// A bare X while the plain ID is free and only `X~n` forks are live is `ambiguous`,
/// listing each fork as `X~n@node` (D-4); it is never taken as not running.
pub fn resolve_claude_id_in(
    conn: &Connection,
    active_pairs: &[(InstanceClaim, SessionFileEntry)],
    node_name: &str,
    ref_str: &str,
) -> Option<Result<ClaudeTarget, AppError>> {
    // 1. A fork address, "X~n".
    if let Some((base_id, suffix_str)) = ref_str.split_once('~') {
        if let Ok(suffix) = suffix_str.parse::<u32>() {
            if let Some((claim, entry)) = active_pairs
                .iter()
                .find(|(c, _)| c.id == base_id && c.suffix == suffix)
            {
                return Some(Ok(claude_target(claim, entry)));
            }
            // Recorded and released: the fork is gone.
            let recorded = conn
                .query_row(
                    "SELECT pid FROM instance_claims WHERE id = ?1 AND suffix = ?2 ORDER BY created_at DESC LIMIT 1",
                    params![base_id, suffix],
                    |r| r.get::<_, u32>(0),
                )
                .map(Some)
                .or_else(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => Ok(None),
                    e => Err(AppError::Internal(e.to_string())),
                });
            return match recorded {
                Ok(Some(pid)) => Some(Err(AppError::Gone {
                    session_id: ref_str.to_string(),
                    pid,
                })),
                Ok(None) => Some(Err(AppError::NotFound(ref_str.to_string()))),
                Err(e) => Some(Err(e)),
            };
        }
    }

    // 2. A bare ID.
    let id_matches: Vec<&(InstanceClaim, SessionFileEntry)> = active_pairs
        .iter()
        .filter(|(claim, entry)| claim.id == ref_str || entry.session_id == ref_str)
        .collect();
    if !id_matches.is_empty() {
        if let Some((claim, entry)) = id_matches.iter().find(|(c, _)| c.suffix == 1) {
            return Some(Ok(claude_target(claim, entry)));
        }
        let candidates: Vec<String> = id_matches
            .iter()
            .map(|(c, _)| format!("{}@{node_name}", c.address()))
            .collect();
        return Some(Err(AppError::Ambiguous(candidates.join(", "))));
    }

    None
}

/// The live Claude instances whose label is `ref_str`. A label `inbox::clean_label`
/// drops carries no name, so nothing resolves by it (AM-8).
pub fn claude_label_matches(
    active_pairs: &[(InstanceClaim, SessionFileEntry)],
    ref_str: &str,
) -> Vec<ClaudeTarget> {
    active_pairs
        .iter()
        .filter(|(_, entry)| {
            entry
                .name
                .as_deref()
                .and_then(inbox::clean_label)
                .as_deref()
                == Some(ref_str)
        })
        .map(|(claim, entry)| claude_target(claim, entry))
        .collect()
}

/// Why `ref_str` names no live Claude instance: `Gone` when it was claimed before, or when
/// it was observed before and a dead session file still names it; `NotFound` otherwise.
pub fn claude_absence_in(
    conn: &Connection,
    sessions_dirs: &(impl SessionDirs + ?Sized),
    ref_str: &str,
) -> AppError {
    claude_absence_in_snapshot(conn, &[], ref_str)
        .unwrap_or_else(|| claude_absence_from_files(sessions_dirs, ref_str))
}

pub(crate) fn claude_absence_in_snapshot(
    conn: &Connection,
    entries: &[SessionFileEntry],
    ref_str: &str,
) -> Option<AppError> {
    let recorded = conn.query_row(
        "SELECT pid FROM instance_claims WHERE id = ?1 ORDER BY created_at DESC LIMIT 1",
        params![ref_str],
        |r| r.get::<_, u32>(0),
    );
    match recorded {
        Ok(pid) => {
            return Some(AppError::Gone {
                session_id: ref_str.to_string(),
                pid,
            })
        }
        Err(rusqlite::Error::QueryReturnedNoRows) => {}
        Err(e) => return Some(claim_db_error(e)),
    }
    match storage::seen_instance(conn, ref_str, 0, 0) {
        Ok(Some(seen)) if seen.harness == "claude" => gone_entry(entries, ref_str),
        Ok(_) => Some(AppError::NotFound(ref_str.to_string())),
        Err(e) => Some(claim_db_error(e)),
    }
}

fn gone_entry(entries: &[SessionFileEntry], ref_str: &str) -> Option<AppError> {
    entries
        .iter()
        .find(|entry| entry.session_id == ref_str)
        .map(|entry| AppError::Gone {
            session_id: entry.session_id.clone(),
            pid: entry.pid,
        })
}

pub(crate) fn claude_absence_from_files(
    sessions_dirs: &(impl SessionDirs + ?Sized),
    ref_str: &str,
) -> AppError {
    gone_entry(&registry::read_session_entries(sessions_dirs), ref_str)
        .unwrap_or_else(|| AppError::NotFound(ref_str.to_string()))
}

/// Resolves a Claude session reference against one scan's live pairs: by instance ID,
/// then by a unique label, else why it is absent.
pub fn resolve_claude_in(
    conn: &Connection,
    sessions_dirs: &(impl SessionDirs + ?Sized),
    active_pairs: &[(InstanceClaim, SessionFileEntry)],
    node_name: &str,
    ref_str: &str,
) -> Result<ClaudeTarget, AppError> {
    resolve_claude_in_snapshot(conn, &[], active_pairs, node_name, ref_str)
        .map_err(|error| error.unwrap_or_else(|| claude_absence_from_files(sessions_dirs, ref_str)))
}

fn resolve_claude_in_snapshot(
    conn: &Connection,
    entries: &[SessionFileEntry],
    active_pairs: &[(InstanceClaim, SessionFileEntry)],
    node_name: &str,
    ref_str: &str,
) -> Result<ClaudeTarget, Option<AppError>> {
    if let Some(res) = resolve_claude_id_in(conn, active_pairs, node_name, ref_str) {
        return res.map_err(Some);
    }
    let mut labelled = claude_label_matches(active_pairs, ref_str);
    match labelled.len() {
        0 => Err(claude_absence_in_snapshot(conn, entries, ref_str)),
        1 => Ok(labelled.remove(0)),
        _ => Err(Some(AppError::Ambiguous(
            labelled
                .iter()
                .map(|(s, _)| format!("{}@{node_name}", s.session_id))
                .collect::<Vec<_>>()
                .join(", "),
        ))),
    }
}

pub async fn resolve_claude_session_and_deliver(
    db: &Arc<Mutex<Connection>>,
    proc_root: &Path,
    sessions_dirs: &(impl SessionDirs + ?Sized),
    node_name: &str,
    ref_str: &str,
) -> Result<(Session, PathBuf), AppError> {
    with_claim_snapshot(
        db,
        proc_root,
        sessions_dirs,
        node_name,
        |conn, pairs, entries| resolve_claude_in_snapshot(conn, entries, pairs, node_name, ref_str),
    )
    .await?
    .map_err(|error| error.unwrap_or_else(|| claude_absence_from_files(sessions_dirs, ref_str)))
}

/// Resolve the last registered `continued-in` successor of `old_id` and its verified chain.
///
/// Transcript files are read before acquiring the database mutex; if the owner uses
/// `old_id` again in that window, that accepted TOCTOU race resolves on the next call.
pub(crate) async fn continued_registered_successor_with_chain(
    db: &Arc<Mutex<Connection>>,
    proc_root: &Path,
    sessions_dirs: &[PathBuf],
    node_name: &str,
    old_id: &str,
    ttl_secs: i64,
) -> Result<Option<(String, Vec<String>)>, AppError> {
    if !is_uuid_shaped(old_id) {
        return Ok(None);
    }
    let now = now_epoch_secs();
    let chain = continued::collect_continued_chain(sessions_dirs, old_id, None);
    if chain.is_empty() {
        return Ok(None);
    }
    let successor =
        with_claim_snapshot(db, proc_root, sessions_dirs, node_name, |conn, pairs, _| {
            continued::select_registered_successor(conn, pairs, node_name, &chain, now, ttl_secs)
        })
        .await?;
    Ok(successor.map(|s| (s, chain)))
}

pub(crate) async fn continued_registered_successor(
    db: &Arc<Mutex<Connection>>,
    proc_root: &Path,
    sessions_dirs: &[PathBuf],
    node_name: &str,
    old_id: &str,
    ttl_secs: i64,
) -> Result<Option<String>, AppError> {
    Ok(continued_registered_successor_with_chain(
        db,
        proc_root,
        sessions_dirs,
        node_name,
        old_id,
        ttl_secs,
    )
    .await?
    .map(|(s, _)| s))
}

pub(crate) async fn matches_session_or_continued_successor(
    db: &Arc<Mutex<Connection>>,
    proc_root: &Path,
    sessions_dirs: &[PathBuf],
    node_name: &str,
    expected: (&str, &str),
    target: (&str, &str),
    ttl_secs: i64,
) -> bool {
    let (expected_harness, expected_session) = expected;
    let (target_harness, target_session) = target;
    if target_harness != expected_harness {
        return false;
    }
    if target_session == expected_session {
        return true;
    }
    expected_harness == "claude"
        && continued_registered_successor(
            db,
            proc_root,
            sessions_dirs,
            node_name,
            expected_session,
            ttl_secs,
        )
        .await
        .ok()
        .flatten()
        .as_deref()
            == Some(target_session)
}

pub(crate) async fn resolve_claude_session_and_deliver_continued(
    db: &Arc<Mutex<Connection>>,
    proc_root: &Path,
    sessions_dirs: &[PathBuf],
    node_name: &str,
    ref_str: &str,
    ttl_secs: i64,
) -> Result<(String, Session, PathBuf), (String, AppError)> {
    let now = now_epoch_secs();
    // Read transcripts outside the database mutex.
    let chain = continued::collect_continued_chain(sessions_dirs, ref_str, None);
    let (target_id, res) = with_claim_snapshot(
        db,
        proc_root,
        sessions_dirs,
        node_name,
        |conn, pairs, entries| {
            let target_id = continued::select_registered_successor(
                conn, pairs, node_name, &chain, now, ttl_secs,
            )
            .unwrap_or_else(|| ref_str.to_string());
            let res = resolve_claude_in_snapshot(conn, entries, pairs, node_name, &target_id);
            (target_id, res)
        },
    )
    .await
    .map_err(|e| (ref_str.to_string(), e))?;
    match res {
        Ok((session, sock)) => Ok((target_id, session, sock)),
        Err(err) => {
            let app_err =
                err.unwrap_or_else(|| claude_absence_from_files(sessions_dirs, &target_id));
            Err((target_id, app_err))
        }
    }
}

#[cfg(test)]
mod lock_scope_tests {
    use super::*;
    use std::cell::Cell;

    struct MeteredRegistry<'a> {
        db: &'a Mutex<Connection>,
        entries: usize,
        denied: Cell<usize>,
        calls: Cell<usize>,
        dirs: Vec<PathBuf>,
    }

    impl SessionDirs for MeteredRegistry<'_> {
        fn to_dirs(&self) -> Vec<PathBuf> {
            self.calls.set(self.calls.get() + 1);
            for _ in 0..self.entries {
                if self.db.try_lock().is_err() {
                    self.denied.set(self.denied.get() + 1);
                }
            }
            self.dirs.clone()
        }
    }

    #[tokio::test]
    async fn registry_observation_does_not_hold_the_primary_database() {
        let conn = Connection::open_in_memory().unwrap();
        storage::init_db(&conn).unwrap();
        let db = Arc::new(Mutex::new(conn));
        let blocked = async |entries| {
            let registry = MeteredRegistry {
                db: &db,
                entries,
                denied: Cell::new(0),
                calls: Cell::new(0),
                dirs: Vec::new(),
            };
            with_claims(&db, Path::new("/proc"), &registry, "fixture", |_, pairs| {
                assert!(pairs.is_empty());
            })
            .await
            .unwrap();
            registry.denied.get()
        };
        let observed = [blocked(8).await, blocked(2048).await];
        eprintln!("denied acquisitions for 8 and 2048 synthetic reads: {observed:?}");
        assert_eq!(
            observed,
            [0, 0],
            "blocked primary DB acquisitions at N=8 and N=2048"
        );
    }

    #[tokio::test]
    async fn request_snapshot_reuses_stable_registry_and_rechecks_replaced_entry() {
        let conn = Connection::open_in_memory().unwrap();
        storage::init_db(&conn).unwrap();
        let db = Arc::new(Mutex::new(conn));
        let fixture = tempfile::tempdir().unwrap();
        let proc_root = fixture.path().join("proc");
        let sessions = fixture.path().join("sessions");
        std::fs::create_dir(&proc_root).unwrap();
        std::fs::create_dir(&sessions).unwrap();
        let old = "11111111-1111-4111-8111-111111111111";
        let new = "22222222-2222-4222-8222-222222222222";
        fn replace(sessions: &Path, id: &str) {
            let next = sessions.join("next");
            std::fs::write(
                &next,
                serde_json::json!({
                    "pid": 34, "sessionId": id, "cwd": "/", "status": "idle",
                    "kind": "interactive", "startedAt": 1, "updatedAt": 1,
                    "procStart": "1", "messagingSocketPath": sessions.join("claim.sock")
                })
                .to_string(),
            )
            .unwrap();
            std::fs::rename(next, sessions.join("fixture.json")).unwrap();
        }
        replace(&sessions, old);
        let registry = MeteredRegistry {
            db: &db,
            entries: 8,
            denied: Cell::new(0),
            calls: Cell::new(0),
            dirs: vec![sessions.clone()],
        };
        in_claim_request(Some(ClaimRequest::new(&db)), async {
            let scan = || async {
                with_claims(&db, &proc_root, &registry, "fixture", |_, pairs| {
                    assert_eq!(pairs.len(), 1);
                    pairs[0].0.address()
                })
                .await
                .unwrap()
            };
            assert_eq!(scan().await, old);
            assert_eq!(scan().await, old);
            assert_eq!(registry.calls.get(), 1);
            replace(&sessions, new);
            assert_eq!(scan().await, new);
            assert_eq!(registry.calls.get(), 2);
            assert_eq!(registry.denied.get(), 0);
            let conn = db.lock().unwrap();
            assert!(get_active_claims_for_id(&conn, old).unwrap().is_empty());
            assert_eq!(get_active_claims_for_id(&conn, new).unwrap().len(), 1);
        })
        .await;

        let third = "33333333-3333-4333-8333-333333333333";
        let observations = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&observations);
        let before_commit = Arc::new(move || {
            let seen = count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if let Some(id) = [old, third].get(seen) {
                replace(&sessions, id);
            }
        });
        AFTER_CLAIM_OBSERVATION
            .scope(before_commit, async {
                let pairs = sync_claims(&db, &proc_root, &registry, "fixture")
                    .await
                    .unwrap();
                assert_eq!(pairs.len(), 1);
                assert_eq!(pairs[0].0.address(), third);
                let conn = db.lock().unwrap();
                assert!(get_active_claims_for_id(&conn, old).unwrap().is_empty());
                assert!(get_active_claims_for_id(&conn, new).unwrap().is_empty());
                assert_eq!(get_active_claims_for_id(&conn, third).unwrap().len(), 1);
            })
            .await;
        assert_eq!(observations.load(std::sync::atomic::Ordering::Relaxed), 3);
    }
}

#[cfg(test)]
mod label_tests {
    use super::*;

    const ID: &str = "11111111-1111-4111-8111-111111111111";

    fn entry(pid: u32, name: &str, source: &str) -> SessionFileEntry {
        serde_json::from_value(serde_json::json!({
            "sessionId": ID, "pid": pid, "procStart": pid.to_string(),
            "name": name, "nameSource": source, "cwd": "/work", "kind": "interactive",
            "startedAt": 1, "updatedAt": 1, "status": "idle",
            "messagingSocketPath": format!("/tmp/claude-label-fixture/{pid}.sock")
        }))
        .unwrap()
    }

    fn scan(db: &Connection, entries: Vec<SessionFileEntry>) -> ClaimPairs {
        let root = tempfile::tempdir().unwrap();
        sync_claims_entries(db, root.path(), entries, "node")
            .unwrap()
            .0
    }

    fn launch(db: &Connection, claim: &InstanceClaim, value: &str) {
        crate::labels::register(
            db,
            "claude",
            &claim.address(),
            &claim.reg(),
            Some(value),
            Some("/work"),
        )
        .unwrap();
    }

    #[test]
    fn resume_keeps_pin_after_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state");
        {
            let db = Connection::open(&path).unwrap();
            storage::init_db(&db).unwrap();
            let pairs = scan(&db, vec![entry(1, "summary", "user")]);
            launch(&db, &pairs[0].0, "original");
        }
        let db = Connection::open(path).unwrap();
        storage::init_db(&db).unwrap();
        let pairs = scan(&db, vec![entry(2, "automatic", "auto")]);
        assert_eq!(
            claude_label_matches(&pairs, "original").len(),
            1,
            "resume lost pin"
        );
        assert!(claude_label_matches(&pairs, "automatic").is_empty());
        launch(&db, &pairs[0].0, "new-launch");
        assert_eq!(
            effective_label(&db, &pairs[0].0).unwrap().as_deref(),
            Some("new-launch")
        );
    }

    #[test]
    fn live_fork_does_not_take_parent_label() {
        let db = Connection::open_in_memory().unwrap();
        storage::init_db(&db).unwrap();
        let parent = entry(1, "original", "user");
        let fork = entry(2, "original", "user");
        let pairs = scan(&db, vec![fork.clone(), parent.clone()]);
        assert_eq!(claude_label_matches(&pairs, "work").len(), 2);
        let plain = &pairs.iter().find(|(claim, _)| claim.suffix == 1).unwrap().0;
        launch(&db, plain, "original");
        let pairs = scan(&db, vec![fork.clone(), parent.clone()]);
        assert_eq!(claude_label_matches(&pairs, "original").len(), 1);
        let suffixed = &pairs.iter().find(|(claim, _)| claim.suffix == 2).unwrap().0;
        launch(&db, suffixed, "fork");
        let pairs = scan(&db, vec![parent, fork]);
        assert_eq!(claude_label_matches(&pairs, "original")[0].0.session_id, ID);
        assert_eq!(
            claude_label_matches(&pairs, "fork")[0].0.session_id,
            format!("{ID}~2")
        );
    }

    #[test]
    fn claude_file_names_never_override_a_launch() {
        let db = Connection::open_in_memory().unwrap();
        storage::init_db(&db).unwrap();
        let pairs = scan(&db, vec![entry(1, "first prompt", "user")]);
        assert_eq!(pairs[0].1.name.as_deref(), Some("work"));
        launch(&db, &pairs[0].0, "launch");
        for source in ["user", "auto", "derived", ""] {
            let raw = entry(1, "renamed", source);
            assert!(raw.name.is_none());
            let pairs = scan(&db, vec![raw]);
            assert_eq!(pairs[0].1.name.as_deref(), Some("launch"));
            assert!(claude_label_matches(&pairs, "renamed").is_empty());
            launch(&db, &pairs[0].0, "later-env");
        }
        assert_eq!(
            effective_label(&db, &pairs[0].0).unwrap().as_deref(),
            Some("launch")
        );
    }

    #[test]
    fn no_usable_cwd_requires_address() {
        let db = Connection::open_in_memory().unwrap();
        storage::init_db(&db).unwrap();
        for cwd in [
            "/private/example",
            "",
            "/",
            "/bad@node",
            "/work",
            "/svc:worker",
        ] {
            let mut raw = entry(1, "generated", "user");
            raw.cwd = cwd.into();
            let pairs = scan(&db, vec![raw]);
            let expected = match cwd {
                "/private/example" => Some("example"),
                "/work" => Some("work"),
                _ => None,
            };
            assert_eq!(pairs[0].1.name.as_deref(), expected);
            assert!(claude_label_matches(&pairs, "generated").is_empty());
            assert!(resolve_claude_id_in(&db, &pairs, "node", ID)
                .unwrap()
                .is_ok());
        }
    }
}
