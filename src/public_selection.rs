//! Node-side public selection for the Mission Control public observer.
//!
//! The source node decides which session generations are public. It records each
//! generation's identity tuple and first attested cwd, keeps the per-generation override
//! records (node CLI and Mission Control), computes the verdict, tracks activation
//! intervals, and stamps records with the interval open at capture. Nothing here grants a
//! read: consumers (the public projection and public reads) call [`releasable`] and
//! [`Held::release`]. With no selection config every generation is private.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const MAX_CONFIG_BYTES: usize = 65_536;
const MAX_ENTRIES: usize = 128;
const MAX_ANCESTORS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Rule {
    Repo,
    Label,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchProfile {
    pub id: String,
    pub revision: String,
}

/// Owner-approved roots and executor launch profiles.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Boundary {
    #[serde(default)]
    pub roots: Vec<PathBuf>,
    #[serde(default)]
    pub launch_profiles: Vec<LaunchProfile>,
}

/// The node's selection config. Absent means nothing is public.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "default_rules")]
    pub rules: BTreeSet<Rule>,
    #[serde(default)]
    pub public_roots: Vec<PathBuf>,
    #[serde(default)]
    pub private_roots: Vec<PathBuf>,
    #[serde(default)]
    pub label_boundary: Boundary,
    #[serde(default)]
    pub name_patterns: Vec<String>,
    /// Limits CLI-source force-public and backfill records, at verdict time. A guardrail,
    /// not a security boundary: a same-UID process can write any row directly.
    #[serde(default)]
    pub cli_override_boundary: Option<Boundary>,
    /// The executor journal (SQLite) whose `public_launch_records` table carries
    /// `(profile_id, profile_revision, pid, proc_start)` per launch: same-UID attribution.
    #[serde(default)]
    pub launch_journal: Option<PathBuf>,
    #[serde(default = "default_public_read_slots")]
    pub public_read_slots: usize,
    #[serde(default = "default_public_reads_per_minute")]
    pub public_reads_per_minute: usize,
}

fn default_rules() -> BTreeSet<Rule> {
    BTreeSet::from([Rule::Repo])
}

pub const DEFAULT_PUBLIC_READ_SLOTS: usize = 8;
pub const DEFAULT_PUBLIC_READS_PER_MINUTE: usize = 60;

fn default_public_read_slots() -> usize {
    DEFAULT_PUBLIC_READ_SLOTS
}

fn default_public_reads_per_minute() -> usize {
    DEFAULT_PUBLIC_READS_PER_MINUTE
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, String> {
        use std::io::Read;
        let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
        let mut input = Vec::new();
        file.take(MAX_CONFIG_BYTES as u64 + 1)
            .read_to_end(&mut input)
            .map_err(|e| e.to_string())?;
        if input.len() > MAX_CONFIG_BYTES {
            return Err("public selection configuration is too large".into());
        }
        let config: Self = serde_json::from_slice(&input).map_err(|e| e.to_string())?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.public_read_slots == 0
            || self.public_read_slots > DEFAULT_PUBLIC_READ_SLOTS
            || self.public_reads_per_minute == 0
        {
            return Err(format!(
                "public selection: public_read_slots must be in 1..={DEFAULT_PUBLIC_READ_SLOTS} and public_reads_per_minute must be > 0"
            ));
        }
        let boundaries = std::iter::once(&self.label_boundary).chain(&self.cli_override_boundary);
        if self.public_roots.len() + self.private_roots.len() > MAX_ENTRIES
            || boundaries
                .clone()
                .any(|b| b.roots.len() + b.launch_profiles.len() > MAX_ENTRIES)
            || self.name_patterns.len() > MAX_ENTRIES
        {
            return Err(format!(
                "public selection: at most {MAX_ENTRIES} entries per list"
            ));
        }
        if let Some(root) = self
            .public_roots
            .iter()
            .chain(&self.private_roots)
            .chain(boundaries.clone().flat_map(|b| &b.roots))
            .chain(&self.launch_journal)
            .find(|root| !root.is_absolute())
        {
            return Err(format!(
                "public selection: path {} is not absolute",
                root.display()
            ));
        }
        if let Some(pattern) = self.name_patterns.iter().find(|p| {
            p.is_empty()
                || p.len() > 128
                || !p
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"*-_.~@".contains(&b))
        }) {
            return Err(format!(
                "public selection: invalid name pattern {pattern:?}"
            ));
        }
        if boundaries.flat_map(|b| &b.launch_profiles).any(|p| {
            p.id.is_empty() || p.id.len() > 256 || p.revision.is_empty() || p.revision.len() > 256
        }) {
            return Err("public selection: invalid launch profile".into());
        }
        Ok(())
    }

    /// The digest an epoch bump keys on.
    pub fn digest(&self) -> String {
        hex::encode(Sha256::digest(serde_json::to_vec(self).unwrap_or_default()))
    }
}

/// `*` matches any run of characters; every other byte matches itself.
fn glob(pattern: &str, name: &str) -> bool {
    let (p, n) = (pattern.as_bytes(), name.as_bytes());
    let (mut pi, mut ni, mut star, mut mark) = (0, 0, None, 0);
    while ni < n.len() {
        if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            pi += 1;
            mark = ni;
        } else if pi < p.len() && p[pi] == n[ni] {
            pi += 1;
            ni += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == b'*')
}

/// Whether the canonical `cwd` is at or below a root, comparing canonical real paths only.
fn under(cwd: &Path, roots: &[PathBuf]) -> bool {
    roots
        .iter()
        .any(|root| std::fs::canonicalize(root).is_ok_and(|root| cwd.starts_with(root)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Harness {
    Claude,
    Codex,
    Agy,
    Svc,
}

impl Harness {
    pub fn as_str(self) -> &'static str {
        match self {
            Harness::Claude => "claude",
            Harness::Codex => "codex",
            Harness::Agy => "agy",
            Harness::Svc => "svc",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "claude" => Some(Harness::Claude),
            "codex" => Some(Harness::Codex),
            "agy" => Some(Harness::Agy),
            "svc" => Some(Harness::Svc),
            _ => None,
        }
    }
}

/// A recorded generation's key: the session ID and the identity tuple's generation component.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Key {
    pub session_id: String,
    pub generation: String,
}

impl Key {
    pub fn new(session_id: impl Into<String>, generation: impl Into<String>) -> Self {
        Self {
            session_id: session_id.into(),
            generation: generation.into(),
        }
    }
}

/// One live attestation of a session generation.
#[derive(Debug, Clone)]
pub struct Observation {
    pub harness: Harness,
    pub key: Key,
    /// The full identity tuple (C2 table), recorded at first attestation.
    pub tuple: String,
    /// The canonical cwd of the live attested process.
    pub cwd: PathBuf,
    pub name: String,
    /// `(pid, proc_start)` of the harness process, then each ancestor.
    pub ancestors: Vec<(u32, String)>,
    /// The harness reader's position now (byte offset, or step index for agy), when known.
    pub position: Option<u64>,
    pub pid: Option<u32>,
    pub proc_start: Option<String>,
    pub boot_id: Option<String>,
}

// shortcut: generations, overrides, intervals and stamps are kept for the node's lifetime (backfill of
// an ended generation needs them); add retention with the public read budgets.
pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS public_generations (
    session_id TEXT NOT NULL, generation TEXT NOT NULL, harness TEXT NOT NULL,
    tuple TEXT NOT NULL, cwd TEXT NOT NULL, name TEXT NOT NULL, ancestors TEXT NOT NULL,
    launch_profiles TEXT NOT NULL DEFAULT '[]', launch_join TEXT NOT NULL,
    latched INTEGER NOT NULL DEFAULT 0, recorded_at INTEGER NOT NULL,
    live INTEGER NOT NULL DEFAULT 0,
    pid INTEGER, proc_start TEXT, boot_id TEXT,
    start_position INTEGER,
    end_position INTEGER,
    PRIMARY KEY(session_id, generation)
);
CREATE TABLE IF NOT EXISTS public_overrides (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL, generation TEXT NOT NULL,
    source TEXT NOT NULL CHECK(source IN ('cli','mc')),
    action TEXT NOT NULL CHECK(action IN ('public','private','clear')),
    activation TEXT NOT NULL CHECK(activation IN ('forward','backfill')),
    at INTEGER NOT NULL, actor TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS public_policy (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    epoch INTEGER NOT NULL, config_digest TEXT NOT NULL,
    -- The selection config reconcile last applied (JSON); NULL when serve runs without one.
    config TEXT
);
CREATE TABLE IF NOT EXISTS public_intervals (
    session_id TEXT NOT NULL, generation TEXT NOT NULL, interval_id INTEGER NOT NULL,
    opened_epoch INTEGER NOT NULL, opened_at INTEGER NOT NULL, position INTEGER,
    closed_at INTEGER,
    PRIMARY KEY(session_id, generation, interval_id)
);
CREATE TABLE IF NOT EXISTS public_stamps (
    record TEXT NOT NULL, session_id TEXT NOT NULL, generation TEXT NOT NULL,
    interval_id INTEGER NOT NULL,
    PRIMARY KEY(record, session_id, generation)
);
CREATE TABLE IF NOT EXISTS public_party_generations (
    record TEXT NOT NULL, session_id TEXT NOT NULL, generation TEXT NOT NULL,
    PRIMARY KEY(record, session_id)
);
CREATE TABLE IF NOT EXISTS public_override_audit (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    at INTEGER NOT NULL,
    peer TEXT NOT NULL,
    principal TEXT NOT NULL,
    session_id TEXT NOT NULL,
    generation TEXT NOT NULL,
    action TEXT NOT NULL,
    activation TEXT NOT NULL,
    outcome TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS public_read_audit (
    peer TEXT NOT NULL,
    session_id TEXT NOT NULL,
    generation TEXT NOT NULL,
    minute INTEGER NOT NULL,
    outcome TEXT NOT NULL,
    count INTEGER NOT NULL,
    bytes INTEGER NOT NULL,
    last_at INTEGER NOT NULL,
    PRIMARY KEY(peer, session_id, generation, minute, outcome)
);
CREATE INDEX IF NOT EXISTS public_read_audit_minute
    ON public_read_audit(minute, last_at);
CREATE TABLE IF NOT EXISTS public_read_audit_meta (
    key TEXT PRIMARY KEY,
    value INTEGER NOT NULL
);";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("no recorded generation {0:?} for session {1:?}; list recorded generations with `xmsg observe public list`")]
    Unrecorded(String, String),
    #[error("public selection store: {0}")]
    Store(#[from] rusqlite::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Cli,
    Mc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Public,
    Private,
    Clear,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Activation {
    #[default]
    Forward,
    Backfill,
}

fn source_str(s: Source) -> &'static str {
    match s {
        Source::Cli => "cli",
        Source::Mc => "mc",
    }
}
fn action_str(a: Action) -> &'static str {
    match a {
        Action::Public => "public",
        Action::Private => "private",
        Action::Clear => "clear",
    }
}
fn activation_str(a: Activation) -> &'static str {
    match a {
        Activation::Forward => "forward",
        Activation::Backfill => "backfill",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Why {
    ForcePrivate,
    PrivateRoot,
    Unrecorded,
    Latched,
    NoRule,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "verdict", content = "detail")]
pub enum Verdict {
    Public(Activation),
    Private(Why),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum VerdictSource {
    Cli,
    Mc,
    Both,
    NodePolicy,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OverrideStatus {
    pub key: Key,
    pub verdict: Verdict,
    pub source: VerdictSource,
}

impl Verdict {
    pub fn is_public(self) -> bool {
        matches!(self, Verdict::Public(_))
    }
}

/// A recorded generation as the verdict reads it.
#[derive(Debug, Clone, Serialize)]
pub struct Generation {
    pub key: Key,
    pub harness: String,
    pub tuple: String,
    pub cwd: PathBuf,
    pub name: String,
    pub launch_profiles: Vec<LaunchProfile>,
    pub launch_join: String,
    pub latched: bool,
    pub recorded_at: i64,
}

fn load_generation(conn: &Connection, key: &Key) -> rusqlite::Result<Option<Generation>> {
    conn.query_row(
        "SELECT harness,tuple,cwd,name,launch_profiles,launch_join,latched,recorded_at FROM public_generations WHERE session_id=?1 AND generation=?2",
        params![key.session_id, key.generation],
        |r| {
            Ok(Generation {
                key: key.clone(),
                harness: r.get(0)?,
                tuple: r.get(1)?,
                cwd: PathBuf::from(r.get::<_, String>(2)?),
                name: r.get(3)?,
                launch_profiles: serde_json::from_str(&r.get::<_, String>(4)?).unwrap_or_default(),
                launch_join: r.get(5)?,
                latched: r.get(6)?,
                recorded_at: r.get(7)?,
            })
        },
    )
    .optional()
}

pub fn generations(conn: &Connection) -> rusqlite::Result<Vec<Generation>> {
    let keys = conn
        .prepare("SELECT session_id,generation FROM public_generations ORDER BY recorded_at,session_id,generation")?
        .query_map([], |r| Ok(Key::new(r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut out = Vec::with_capacity(keys.len());
    for key in keys {
        out.extend(load_generation(conn, &key)?);
    }
    Ok(out)
}

fn in_boundary(generation: &Generation, boundary: &Boundary) -> bool {
    under(&generation.cwd, &boundary.roots)
        || generation
            .launch_profiles
            .iter()
            .any(|p| boundary.launch_profiles.contains(p))
}

/// The effective override for a key (§2.2a): each source's latest eligible record, then
/// force-private from either source, else force-public from either source.
fn effective(
    conn: &Connection,
    config: &Config,
    key: &Key,
    generation: Option<&Generation>,
) -> rusqlite::Result<Option<(Action, Activation, VerdictSource)>> {
    // Ineligible CLI public rows are dropped before combining, so a refused CLI backfill
    // never widens another source's forward share. Enforced here, at verdict time, so a
    // `cli` row written straight into the DB is held to the same rule.
    let cli_eligible = match (&config.cli_override_boundary, generation) {
        (None, _) => true,
        (Some(boundary), Some(generation)) => in_boundary(generation, boundary),
        (Some(_), None) => false,
    };
    let mut latest: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut rows = conn.prepare_cached(
        "SELECT source,action,activation FROM public_overrides WHERE session_id=?1 AND generation=?2 ORDER BY seq",
    )?;
    let rows = rows.query_map(params![key.session_id, key.generation], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
        ))
    })?;
    for row in rows {
        let (source, action, activation) = row?;
        if source == "cli" && action == "public" && !cli_eligible {
            continue;
        }
        latest.insert(source, (action, activation));
    }
    let source = |action: &str, activation: Option<&str>| {
        let matches = |key| {
            latest
                .get(key)
                .is_some_and(|(a, v)| a == action && activation.is_none_or(|x| x == v))
        };
        match (matches("cli"), matches("mc")) {
            (true, true) => Some(VerdictSource::Both),
            (true, false) => Some(VerdictSource::Cli),
            (false, true) => Some(VerdictSource::Mc),
            (false, false) => None,
        }
    };
    if let Some(source) = source("private", None) {
        return Ok(Some((Action::Private, Activation::Forward, source)));
    }
    if let Some(source) = source("public", Some("backfill")) {
        return Ok(Some((Action::Public, Activation::Backfill, source)));
    }
    Ok(source("public", None).map(|source| (Action::Public, Activation::Forward, source)))
}

/// The verdict for one generation, first match wins (§2.2, R11).
pub fn verdict(conn: &Connection, config: &Config, key: &Key) -> rusqlite::Result<Verdict> {
    verdict_with_source(conn, config, key).map(|(verdict, _)| verdict)
}

fn verdict_with_source(
    conn: &Connection,
    config: &Config,
    key: &Key,
) -> rusqlite::Result<(Verdict, VerdictSource)> {
    let generation = load_generation(conn, key)?;
    let effective = effective(conn, config, key, generation.as_ref())?;
    let policy = |verdict| Ok((verdict, VerdictSource::NodePolicy));
    if let Some((Action::Private, _, source)) = effective {
        return Ok((Verdict::Private(Why::ForcePrivate), source));
    }
    let Some(generation) = generation else {
        return policy(Verdict::Private(Why::Unrecorded));
    };
    if let Some((Action::Public, activation, source)) = effective {
        return Ok((Verdict::Public(activation), source));
    }
    let lexical_private = config
        .private_roots
        .iter()
        .any(|root| generation.cwd.starts_with(root));
    if lexical_private || under(&generation.cwd, &config.private_roots) {
        return policy(Verdict::Private(Why::PrivateRoot));
    }
    if generation.latched {
        return policy(Verdict::Private(Why::Latched));
    }
    if config.rules.contains(&Rule::Repo) && under(&generation.cwd, &config.public_roots) {
        return policy(Verdict::Public(Activation::Forward));
    }
    if config.rules.contains(&Rule::Label)
        && !generation.name.is_empty()
        && config
            .name_patterns
            .iter()
            .any(|p| glob(p, &generation.name))
        && in_boundary(&generation, &config.label_boundary)
    {
        return policy(Verdict::Public(Activation::Forward));
    }
    policy(Verdict::Private(Why::NoRule))
}

/// Profiles whose launch record names the harness process or any recorded ancestor (D4).
/// An error means the journal could not be read, which is not the same as no match.
pub fn join_launch(
    journal: &Path,
    ancestors: &[(u32, String)],
) -> Result<Vec<LaunchProfile>, String> {
    let boot = crate::process_identity::launch_boot_id()
        .ok_or_else(|| "launch boot identity unavailable".to_owned())?;
    let conn = Connection::open_with_flags(
        journal,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| e.to_string())?;
    let mut stmt = conn
        .prepare("SELECT profile_id,profile_revision FROM public_launch_records WHERE pid=?1 AND proc_start=?2 AND boot_id=?3")
        .map_err(|e| e.to_string())?;
    let mut out = BTreeSet::new();
    for (pid, start) in ancestors {
        let rows = stmt
            .query_map(params![i64::from(*pid), start, &boot], |r| {
                Ok(LaunchProfile {
                    id: r.get(0)?,
                    revision: r.get(1)?,
                })
            })
            .map_err(|e| e.to_string())?;
        for row in rows {
            out.insert(row.map_err(|e| e.to_string())?);
        }
    }
    Ok(out.into_iter().collect())
}

fn join_status(config: &Config, ancestors: &[(u32, String)]) -> (Vec<LaunchProfile>, &'static str) {
    match &config.launch_journal {
        None => (Vec::new(), "none"),
        Some(journal) => match join_launch(journal, ancestors) {
            Ok(profiles) => (profiles, "ok"),
            Err(_) => (Vec::new(), "unavailable"),
        },
    }
}

/// Records a generation at its first attestation, and trips the cwd latch when a later
/// attestation reports a different cwd. The recorded tuple, cwd and ancestors never change.
pub fn attest(
    conn: &Connection,
    config: &Config,
    observation: &Observation,
    now: i64,
) -> rusqlite::Result<()> {
    let key = &observation.key;
    let existing: Option<(String, String, String)> = conn
        .query_row(
            "SELECT cwd,launch_join,ancestors FROM public_generations WHERE session_id=?1 AND generation=?2",
            params![key.session_id, key.generation],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let cwd = observation.cwd.to_string_lossy();
    match existing {
        None => {
            let ancestors: Vec<_> = observation
                .ancestors
                .iter()
                .take(MAX_ANCESTORS)
                .cloned()
                .collect();
            let (profiles, join) = join_status(config, &ancestors);
            let start_position = observation.position.and_then(|p| i64::try_from(p).ok());
            conn.execute(
                "INSERT INTO public_generations(session_id,generation,harness,tuple,cwd,name,ancestors,launch_profiles,launch_join,recorded_at,start_position,end_position) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
                params![
                    key.session_id,
                    key.generation,
                    observation.harness.as_str(),
                    observation.tuple,
                    cwd,
                    observation.name,
                    serde_json::to_string(&ancestors).unwrap_or_default(),
                    serde_json::to_string(&profiles).unwrap_or_default(),
                    join,
                    now,
                    start_position,
                    start_position
                ],
            )?;
        }
        Some((pinned, join, ancestors)) => {
            if pinned != cwd {
                conn.execute(
                    "UPDATE public_generations SET latched=1 WHERE session_id=?1 AND generation=?2",
                    params![key.session_id, key.generation],
                )?;
            }
            conn.execute(
                "UPDATE public_generations SET name=?3 WHERE session_id=?1 AND generation=?2",
                params![key.session_id, key.generation, observation.name],
            )?;
            if join == "unavailable" {
                let ancestors: Vec<(u32, String)> =
                    serde_json::from_str(&ancestors).unwrap_or_default();
                let (profiles, join) = join_status(config, &ancestors);
                conn.execute(
                    "UPDATE public_generations SET launch_profiles=?3,launch_join=?4 WHERE session_id=?1 AND generation=?2",
                    params![
                        key.session_id,
                        key.generation,
                        serde_json::to_string(&profiles).unwrap_or_default(),
                        join
                    ],
                )?;
            }
        }
    }
    Ok(())
}

fn bump_epoch(conn: &Connection) -> rusqlite::Result<i64> {
    conn.execute(
        "INSERT INTO public_policy(singleton,epoch,config_digest) VALUES (1,1,'') ON CONFLICT(singleton) DO UPDATE SET epoch=epoch+1",
        [],
    )?;
    conn.query_row(
        "SELECT epoch FROM public_policy WHERE singleton=1",
        [],
        |r| r.get(0),
    )
}

pub fn epoch(conn: &Connection) -> rusqlite::Result<i64> {
    Ok(conn
        .query_row(
            "SELECT epoch FROM public_policy WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0))
}

fn open_interval(conn: &Connection, key: &Key) -> rusqlite::Result<Option<i64>> {
    conn.query_row(
        "SELECT interval_id FROM public_intervals WHERE session_id=?1 AND generation=?2 AND closed_at IS NULL",
        params![key.session_id, key.generation],
        |r| r.get(0),
    )
    .optional()
}

fn close_interval(conn: &Connection, key: &Key, now: i64) -> rusqlite::Result<usize> {
    conn.execute(
        "UPDATE public_intervals SET closed_at=?3 WHERE session_id=?1 AND generation=?2 AND closed_at IS NULL",
        params![key.session_id, key.generation, now],
    )
}

/// The activation position of the generation's open interval (gate P2).
pub fn activation_position(conn: &Connection, key: &Key) -> rusqlite::Result<Option<u64>> {
    Ok(conn
        .query_row(
            "SELECT position FROM public_intervals WHERE session_id=?1 AND generation=?2 AND closed_at IS NULL",
            params![key.session_id, key.generation],
            |r| r.get::<_, Option<i64>>(0),
        )
        .optional()?
        .flatten()
        .and_then(|p| u64::try_from(p).ok()))
}

/// The start position recorded when `key` was first attested (used to cut backfill at generation start).
pub fn generation_start_position(conn: &Connection, key: &Key) -> rusqlite::Result<Option<u64>> {
    Ok(conn
        .query_row(
            "SELECT start_position FROM public_generations WHERE session_id=?1 AND generation=?2",
            params![key.session_id, key.generation],
            |r| r.get::<_, Option<i64>>(0),
        )
        .optional()?
        .flatten()
        .and_then(|p| u64::try_from(p).ok()))
}

/// The last observed position persisted while `key` was live (upper bound for ended-session reads).
pub fn generation_end_position(conn: &Connection, key: &Key) -> rusqlite::Result<Option<u64>> {
    Ok(conn
        .query_row(
            "SELECT end_position FROM public_generations WHERE session_id=?1 AND generation=?2",
            params![key.session_id, key.generation],
            |r| r.get::<_, Option<i64>>(0),
        )
        .optional()?
        .flatten()
        .and_then(|p| u64::try_from(p).ok()))
}

/// Lists all recorded `(Key, Harness, tuple)` entries for `session_id` (newest first).
pub fn public_generations_for_session(
    conn: &Connection,
    session_id: &str,
) -> rusqlite::Result<Vec<(Key, Harness, String)>> {
    let mut stmt = conn.prepare_cached(
        "SELECT generation, harness, tuple FROM public_generations WHERE session_id=?1 ORDER BY recorded_at DESC, rowid DESC",
    )?;
    let rows = stmt.query_map(params![session_id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (gen, harness_str, tuple) = row?;
        let Some(harness) = Harness::parse(&harness_str) else {
            continue;
        };
        out.push((Key::new(session_id, gen), harness, tuple));
    }
    Ok(out)
}

/// Appends one override record. Every record names an exact recorded generation; nothing
/// here publishes a whole node or a session's other generations. A force-private closes the
/// generation's open interval at once.
pub fn write_override(
    conn: &mut Connection,
    key: &Key,
    source: Source,
    action: Action,
    activation: Activation,
    actor: &str,
    now: i64,
) -> Result<i64, Error> {
    write_override_inner(conn, key, source, action, activation, actor, now, None)
}

/// Appends one override record and its node-side audit row in the same transaction, so either
/// both commit or neither does.
#[allow(clippy::too_many_arguments)]
pub fn write_override_audited(
    conn: &mut Connection,
    key: &Key,
    source: Source,
    action: Action,
    activation: Activation,
    actor: &str,
    now: i64,
    peer: &str,
    principal: &str,
    outcome: &str,
) -> Result<i64, Error> {
    write_override_inner(
        conn,
        key,
        source,
        action,
        activation,
        actor,
        now,
        Some((peer, principal, outcome)),
    )
}

#[allow(clippy::too_many_arguments)]
fn write_override_inner(
    conn: &mut Connection,
    key: &Key,
    source: Source,
    action: Action,
    activation: Activation,
    actor: &str,
    now: i64,
    audit: Option<(&str, &str, &str)>,
) -> Result<i64, Error> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if load_generation(&tx, key)?.is_none() {
        return Err(Error::Unrecorded(
            key.generation.clone(),
            key.session_id.clone(),
        ));
    }
    tx.execute(
        "INSERT INTO public_overrides(session_id,generation,source,action,activation,at,actor) VALUES (?1,?2,?3,?4,?5,?6,?7)",
        params![
            key.session_id,
            key.generation,
            source_str(source),
            action_str(action),
            activation_str(activation),
            now,
            actor
        ],
    )?;
    let seq = tx.last_insert_rowid();
    bump_epoch(&tx)?;
    // Any write that leaves the generation private (a force-private, or a `clear` that falls
    // back to a private rule verdict) closes its interval now, not at the next reconcile.
    let public = match stored_config(&tx)? {
        Some(config) => verdict(&tx, &config, key)?.is_public(),
        None => false,
    };
    if !public {
        close_interval(&tx, key, now)?;
    }
    if let Some((peer, principal, outcome)) = audit {
        tx.execute(
            "INSERT INTO public_override_audit(at, peer, principal, session_id, generation, action, activation, outcome)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                now,
                peer,
                principal,
                key.session_id,
                key.generation,
                action_str(action),
                activation_str(activation),
                outcome
            ],
        )?;
    }
    tx.commit()?;
    Ok(seq)
}

/// Records one node-side audit row for an MC override attempt (accepted or refused).
#[allow(clippy::too_many_arguments)]
pub fn record_override_audit(
    conn: &Connection,
    at: i64,
    peer: &str,
    principal: &str,
    key: &Key,
    action: Action,
    activation: Activation,
    outcome: &str,
) -> Result<(), Error> {
    conn.execute_batch(SCHEMA)?;
    conn.execute(
        "INSERT INTO public_override_audit(at, peer, principal, session_id, generation, action, activation, outcome)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            at,
            peer,
            principal,
            key.session_id,
            key.generation,
            action_str(action),
            activation_str(activation),
            outcome
        ],
    )?;
    Ok(())
}

/// The selection config reconcile last applied, if serve is running with one.
pub fn stored_config(conn: &Connection) -> rusqlite::Result<Option<Config>> {
    let stored: Option<Option<String>> = conn
        .query_row(
            "SELECT config FROM public_policy WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .optional()?;
    // An unreadable stored config reads as none: nothing is public.
    Ok(stored
        .flatten()
        .and_then(|json| serde_json::from_str(&json).ok()))
}

pub(crate) fn override_status(
    conn: &Connection,
    session_id: &str,
    observed: Option<&Key>,
) -> rusqlite::Result<Option<OverrideStatus>> {
    let snapshot = conn.unchecked_transaction()?;
    let Some(config) = stored_config(&snapshot)? else {
        return Ok(None);
    };
    let key = match observed {
        Some(key) if key.session_id == session_id && load_generation(&snapshot, key)?.is_some() => {
            key.clone()
        }
        Some(_) => return Ok(None),
        None => {
            let mut statement = conn
                .prepare("SELECT generation FROM public_generations WHERE session_id=?1 LIMIT 2")?;
            let generations = statement
                .query_map([session_id], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let [generation] = generations.as_slice() else {
                return Ok(None);
            };
            Key::new(session_id, generation)
        }
    };
    let (verdict, source) = verdict_with_source(&snapshot, &config, &key)?;
    snapshot.commit()?;
    Ok(Some(OverrideStatus {
        key,
        verdict,
        source,
    }))
}

pub(crate) fn audit_override_status(
    conn: &Connection,
    peer: &str,
    principal: &str,
    key: &Key,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO public_override_audit(at,peer,principal,session_id,generation,action,activation,outcome)
         VALUES (?1,?2,?3,?4,?5,'lookup','','ok')",
        params![crate::storage::now_epoch_secs(), peer, principal, key.session_id, key.generation],
    )?;
    Ok(())
}

/// Serve runs without a selection config: nothing is public, so every open interval closes
/// and the stored config is dropped. Re-enabling later opens new intervals only.
pub fn disable(conn: &Connection, now: i64) -> rusqlite::Result<usize> {
    let closed = conn.execute(
        "UPDATE public_intervals SET closed_at=?1 WHERE closed_at IS NULL",
        [now],
    )?;
    conn.execute(
        "UPDATE public_policy SET config=NULL,config_digest='' WHERE singleton=1",
        [],
    )?;
    Ok(closed)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Opened(Key, i64),
    Closed(Key),
}

/// Attests the live observations, bumps the epoch on a config digest change, and opens or
/// closes each recorded generation's activation interval. Ended generations keep the
/// verdict of their recorded tuple. The returned closes are the withdrawals consumers act on.
pub fn reconcile(
    conn: &mut Connection,
    config: &Config,
    observations: &[Observation],
    now: i64,
) -> rusqlite::Result<Vec<Change>> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute("UPDATE public_generations SET live=0", [])?;
    for observation in observations {
        attest(&tx, config, observation, now)?;
        let end_position = observation.position.and_then(|p| i64::try_from(p).ok());
        tx.execute(
            "UPDATE public_generations SET live=1, pid=?3, proc_start=?4, boot_id=?5, end_position=COALESCE(?6, end_position) WHERE session_id=?1 AND generation=?2",
            params![
                observation.key.session_id,
                observation.key.generation,
                observation.pid.map(i64::from),
                observation.proc_start,
                observation.boot_id,
                end_position,
            ],
        )?;
    }
    let digest = config.digest();
    let stored: Option<String> = tx
        .query_row(
            "SELECT config_digest FROM public_policy WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .optional()?;
    if stored.as_deref() != Some(digest.as_str()) {
        bump_epoch(&tx)?;
        tx.execute(
            "UPDATE public_policy SET config_digest=?1,config=?2 WHERE singleton=1",
            params![digest, serde_json::to_string(config).unwrap_or_default()],
        )?;
    }
    let epoch = epoch(&tx)?;
    let positions: BTreeMap<&Key, Option<u64>> =
        observations.iter().map(|o| (&o.key, o.position)).collect();
    let mut changes = Vec::new();
    for generation in generations(&tx)? {
        let key = generation.key;
        let public = verdict(&tx, config, &key)?.is_public();
        match (public, open_interval(&tx, &key)?) {
            (true, None) => {
                let next: i64 = tx.query_row(
                    "SELECT COALESCE(MAX(interval_id),0)+1 FROM public_intervals WHERE session_id=?1 AND generation=?2",
                    params![key.session_id, key.generation],
                    |r| r.get(0),
                )?;
                let position = positions
                    .get(&key)
                    .copied()
                    .flatten()
                    .and_then(|p| i64::try_from(p).ok());
                tx.execute(
                    "INSERT INTO public_intervals(session_id,generation,interval_id,opened_epoch,opened_at,position) VALUES (?1,?2,?3,?4,?5,?6)",
                    params![key.session_id, key.generation, next, epoch, now, position],
                )?;
                changes.push(Change::Opened(key, next));
            }
            (false, Some(_)) => {
                close_interval(&tx, &key, now)?;
                tx.execute(
                    "INSERT INTO public_override_audit(at,peer,principal,session_id,generation,action,activation,outcome)
                     VALUES (?1,'node','reconcile',?2,?3,'withdrawn','forward','closed')",
                    params![now, key.session_id, key.generation],
                )?;
                changes.push(Change::Closed(key));
            }
            _ => {}
        }
    }
    tx.commit()?;
    Ok(changes)
}

/// Stamps a record at capture with the open interval of each of its own parties (its
/// sender and addressees). A party with no open interval adds no stamp; an unstamped
/// record is private.
pub fn stamp(conn: &Connection, record: &str, parties: &[Key]) -> rusqlite::Result<usize> {
    let Some(config) = stored_config(conn)? else {
        return Ok(0);
    };
    let mut stamped = 0;
    for party in parties {
        if !verdict(conn, &config, party)?.is_public() {
            continue;
        }
        if let Some(interval) = open_interval(conn, party)? {
            stamped += conn.execute(
                "INSERT OR IGNORE INTO public_stamps(record,session_id,generation,interval_id) VALUES (?1,?2,?3,?4)",
                params![record, party.session_id, party.generation, interval],
            )?;
        }
    }
    Ok(stamped)
}

fn boot_id_for_proc_root(proc_root: &Path) -> Option<String> {
    if proc_root == Path::new(crate::process::LIVE_PROC_ROOT) {
        crate::process_identity::launch_boot_id()
    } else {
        let raw = std::fs::read_to_string(proc_root.join("sys/kernel/random/boot_id")).ok()?;
        let trimmed = raw.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    }
}

/// Returns the newest recorded generation for `session_id` only if it was observed live by the
/// latest `reconcile` AND its `(pid, proc_start, boot_id)` still matches the live OS process
/// (F1 + capture liveness: never attributes capture records to an exited or post-reboot generation).
fn live_generation_for_session(
    conn: &Connection,
    proc_root: &Path,
    session_id: &str,
    attested: Option<(&str, u32)>,
) -> rusqlite::Result<Option<String>> {
    struct GenerationRow {
        gen: String,
        harness: String,
        live: i64,
        pid: Option<i64>,
        proc_start: Option<String>,
        boot_id: Option<String>,
    }
    let row = conn
        .query_row(
            "SELECT generation, live, pid, proc_start, boot_id, harness FROM public_generations WHERE session_id=?1 ORDER BY recorded_at DESC, rowid DESC LIMIT 1",
            params![session_id],
            |r| {
                Ok(GenerationRow {
                    gen: r.get(0)?,
                    live: r.get(1)?,
                    pid: r.get(2)?,
                    proc_start: r.get(3)?,
                    boot_id: r.get(4)?,
                    harness: r.get(5)?,
                })
            },
        )
        .optional()?;
    let Some(GenerationRow {
        gen,
        harness,
        live,
        pid,
        proc_start,
        boot_id,
    }) = row
    else {
        return Ok(None);
    };
    if live == 0 {
        return Ok(None);
    }
    let (Some(pid), Some(expected_start), Some(expected_boot)) =
        (pid.and_then(|p| u32::try_from(p).ok()), proc_start, boot_id)
    else {
        return Ok(None);
    };
    if attested.is_some_and(|(kind, owner_pid)| kind != harness || owner_pid != pid) {
        return Ok(None);
    }
    let Some(current_boot) = boot_id_for_proc_root(proc_root) else {
        return Ok(None);
    };
    if current_boot != expected_boot {
        return Ok(None);
    }
    let Ok(current_start) = crate::process::starttime(proc_root, pid) else {
        return Ok(None);
    };
    Ok((current_start == expected_start).then_some(gen))
}

/// Returns the `(session_id, generation)` key for each session whose live (newest recorded)
/// generation currently has an open activation interval (C1: never stamps ended prior generations).
pub fn active_keys_for_sessions(
    conn: &Connection,
    sessions: &[&str],
) -> rusqlite::Result<Vec<Key>> {
    active_keys_for_sessions_with_proc_root(
        conn,
        Path::new(crate::process::LIVE_PROC_ROOT),
        sessions,
    )
}

pub fn active_keys_for_sessions_with_proc_root(
    conn: &Connection,
    proc_root: &Path,
    sessions: &[&str],
) -> rusqlite::Result<Vec<Key>> {
    let mut keys = Vec::new();
    let mut stmt = conn.prepare_cached(
        "SELECT 1 FROM public_intervals WHERE session_id=?1 AND generation=?2 AND closed_at IS NULL LIMIT 1",
    )?;
    for &session_id in sessions {
        if session_id.is_empty() {
            continue;
        }
        let Some(gen) = live_generation_for_session(conn, proc_root, session_id, None)? else {
            continue;
        };
        if stmt.exists(params![session_id, &gen])? {
            let key = Key::new(session_id, gen);
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
    }
    Ok(keys)
}

/// Records each party's live generation at capture (even when private, for C2 backfill isolation)
/// and stamps `record` for all `sessions` whose live generation has an open public interval.
pub fn stamp_record_for_sessions(
    conn: &Connection,
    record: &str,
    sessions: &[&str],
) -> rusqlite::Result<usize> {
    stamp_record_for_sessions_with_proc_root(
        conn,
        Path::new(crate::process::LIVE_PROC_ROOT),
        record,
        sessions,
    )
}

pub fn stamp_record_for_sessions_with_proc_root(
    conn: &Connection,
    proc_root: &Path,
    record: &str,
    sessions: &[&str],
) -> rusqlite::Result<usize> {
    let mut rec_stmt = conn.prepare_cached(
        "INSERT OR IGNORE INTO public_party_generations(record,session_id,generation) VALUES (?1,?2,?3)",
    )?;
    for &session_id in sessions {
        if session_id.is_empty() {
            continue;
        }
        if let Some(gen) = live_generation_for_session(conn, proc_root, session_id, None)? {
            rec_stmt.execute(params![record, session_id, gen])?;
        }
    }
    let keys = active_keys_for_sessions_with_proc_root(conn, proc_root, sessions)?;
    if keys.is_empty() {
        return Ok(0);
    }
    stamp(conn, record, &keys)
}

/// Records only the live generations of the actual local sender and resolved addressee.
pub(crate) fn stamp_record_for_attested_parties<'a>(
    conn: &Connection,
    state: &crate::http::AppState,
    record: &str,
    parties: impl IntoIterator<Item = Option<&'a crate::registry::Session>>,
) -> rusqlite::Result<()> {
    if stored_config(conn)?.is_none() {
        return Ok(());
    }
    let proc_root = &state.agy_config.proc_root;
    let mut keys = Vec::new();
    for session in parties.into_iter().flatten() {
        if session.pid <= 1 {
            continue;
        }
        let Ok(start) = crate::process::starttime(proc_root, session.pid) else {
            continue;
        };
        let registration = if session.harness == "svc" {
            state.svc_store.read().ok().and_then(|store| {
                store
                    .get(&session.session_id)
                    .filter(|info| {
                        info.pid == session.pid
                            && info.starttime == start
                            && crate::svc::is_svc_session_alive(proc_root, info)
                    })
                    .map(service_generation)
            })
        } else {
            crate::agent::lookup_current_reg(
                state,
                conn,
                session,
                Some((i64::from(session.pid), &start)),
            )
            .ok()
            .flatten()
        };
        let Some(registration) = registration else {
            continue;
        };
        let Some(generation) = live_generation_for_session(
            conn,
            proc_root,
            &session.session_id,
            Some((&session.harness, session.pid)),
        )?
        else {
            continue;
        };
        let registration = if session.harness == "codex" {
            registration.strip_prefix("codex:").unwrap_or_default()
        } else {
            &registration
        };
        if generation != registration {
            continue;
        }
        let key = Key::new(&session.session_id, generation);
        conn.execute(
            "INSERT OR IGNORE INTO public_party_generations(record,session_id,generation) VALUES (?1,?2,?3)",
            params![record, key.session_id, key.generation],
        )?;
        keys.push(key);
    }
    stamp(conn, record, &keys)?;
    Ok(())
}

/// Returns candidate `(session_id, generation)` keys for `record` and `sessions`: stamped keys
/// on `record` plus the live party generation recorded on `record` at capture (C2: never other
/// generations of the same session ID).
pub fn candidate_keys_for_parties(
    conn: &Connection,
    record: &str,
    sessions: &[&str],
) -> rusqlite::Result<Vec<Key>> {
    let mut keys = Vec::new();
    let mut stamp_stmt =
        conn.prepare_cached("SELECT session_id, generation FROM public_stamps WHERE record=?1")?;
    for row in stamp_stmt.query_map(params![record], |r| {
        Ok(Key::new(r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })? {
        let key = row?;
        if sessions.contains(&key.session_id.as_str()) && !keys.contains(&key) {
            keys.push(key);
        }
    }
    let mut party_stmt = conn.prepare_cached(
        "SELECT session_id, generation FROM public_party_generations WHERE record=?1",
    )?;
    for row in party_stmt.query_map(params![record], |r| {
        Ok(Key::new(r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })? {
        let key = row?;
        if sessions.contains(&key.session_id.as_str()) && !keys.contains(&key) {
            keys.push(key);
        }
    }
    Ok(keys)
}

/// Returns whether any recorded generation of `session_id` currently has a public verdict.
pub fn is_public_session(
    conn: &Connection,
    config: &Config,
    session_id: &str,
) -> rusqlite::Result<bool> {
    let mut stmt =
        conn.prepare_cached("SELECT generation FROM public_generations WHERE session_id=?1")?;
    for row in stmt.query_map(params![session_id], |r| r.get::<_, String>(0))? {
        let key = Key::new(session_id, row?);
        if verdict(conn, config, &key)?.is_public() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether a record may be released to a public reader now (§2.3): one of its own parties
/// is public, and either the record's stamp is that party's currently open interval
/// (forward), or an effective backfill override names that party.
pub fn releasable(
    conn: &Connection,
    config: &Config,
    record: &str,
    parties: &[Key],
) -> rusqlite::Result<bool> {
    for party in parties {
        match verdict(conn, config, party)? {
            Verdict::Public(Activation::Backfill) => return Ok(true),
            Verdict::Public(Activation::Forward) => {
                let stamped: Option<i64> = conn
                    .query_row(
                        "SELECT interval_id FROM public_stamps WHERE record=?1 AND session_id=?2 AND generation=?3",
                        params![record, party.session_id, party.generation],
                        |r| r.get(0),
                    )
                    .optional()?;
                if stamped.is_some() && stamped == open_interval(conn, party)? {
                    return Ok(true);
                }
            }
            Verdict::Private(_) => {}
        }
    }
    Ok(false)
}

/// A page fetched for a public reader and not yet released.
#[derive(Debug, Clone)]
pub struct Held {
    record: String,
    parties: Vec<Key>,
}

impl Held {
    /// Fetches only what is releasable now.
    pub fn fetch(
        conn: &Connection,
        config: &Config,
        record: &str,
        parties: &[Key],
    ) -> rusqlite::Result<Option<Self>> {
        Ok(releasable(conn, config, record, parties)?.then(|| Held {
            record: record.into(),
            parties: parties.to_vec(),
        }))
    }

    pub fn parties(&self) -> &[Key] {
        &self.parties
    }

    /// The release recheck: a page fetched while its interval was open is released only if
    /// it is still releasable at release.
    pub fn release(self, conn: &Connection, config: &Config) -> rusqlite::Result<bool> {
        releasable(conn, config, &self.record, &self.parties)
    }
}

pub const DEFAULT_AUDIT_RETENTION_DAYS: u64 = 30;
pub const DEFAULT_AUDIT_MAX_ROWS: usize = 50_000;

/// Coalesces a node public read into `public_read_audit` per `(peer, session, generation, minute, outcome)`.
pub fn record_public_read(
    conn: &Connection,
    peer: &str,
    session_id: &str,
    generation: &str,
    outcome: &str,
    bytes: usize,
    at: i64,
) -> rusqlite::Result<()> {
    let minute = at.div_euclid(60);
    let byte_count = i64::try_from(bytes).unwrap_or(i64::MAX);
    conn.execute(
        "INSERT INTO public_read_audit(peer, session_id, generation, minute, outcome, count, bytes, last_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?7)
         ON CONFLICT(peer, session_id, generation, minute, outcome) DO UPDATE SET
             count = count + 1,
             bytes = bytes + excluded.bytes,
             last_at = CASE WHEN excluded.last_at > last_at THEN excluded.last_at ELSE last_at END",
        params![peer, session_id, generation, minute, outcome, byte_count, at],
    )?;
    Ok(())
}

/// Prunes `public_read_audit` rows older than `retention_days` and oldest-first above `max_rows`.
pub fn prune_public_read_audit(
    conn: &mut Connection,
    retention_days: u64,
    max_rows: usize,
    at: i64,
) -> rusqlite::Result<usize> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let horizon = at.saturating_sub(retention_days.saturating_mul(86_400) as i64);
    let mut pruned = tx.execute(
        "DELETE FROM public_read_audit WHERE last_at < ?1",
        [horizon],
    )?;
    let total: i64 = tx.query_row("SELECT COUNT(*) FROM public_read_audit", [], |r| r.get(0))?;
    let cap = i64::try_from(max_rows).unwrap_or(i64::MAX);
    if total > cap {
        let excess = total - cap;
        pruned += tx.execute(
            "DELETE FROM public_read_audit WHERE rowid IN (
                 SELECT rowid FROM public_read_audit
                 ORDER BY last_at ASC, minute ASC, rowid ASC
                 LIMIT ?1
             )",
            [excess],
        )?;
    }
    if pruned > 0 {
        tx.execute(
            "INSERT INTO public_read_audit_meta(key, value) VALUES ('public_read_audit_pruned', ?1)
             ON CONFLICT(key) DO UPDATE SET value = value + excluded.value",
            [i64::try_from(pruned).unwrap_or(i64::MAX)],
        )?;
    }
    tx.commit()?;
    Ok(pruned)
}

/// Runs one periodic public-selection maintenance tick: reconciles source consent and prunes
/// `public_read_audit` against the configured retention and row cap.
pub fn run_tick(fs: &crate::fed::FedState, config: &Config, now: i64) -> Result<(), String> {
    let observations = observe(fs);
    let mut db = fs
        .db
        .lock()
        .map_err(|_| "database lock poisoned".to_string())?;
    reconcile(&mut db, config, &observations, now).map_err(|e| e.to_string())?;
    prune_public_read_audit(
        &mut db,
        DEFAULT_AUDIT_RETENTION_DAYS,
        DEFAULT_AUDIT_MAX_ROWS,
        now,
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn public_read_audit_pruned(conn: &Connection) -> rusqlite::Result<u64> {
    let count: Option<i64> = conn
        .query_row(
            "SELECT value FROM public_read_audit_meta WHERE key = 'public_read_audit_pruned'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    Ok(count.unwrap_or(0).max(0) as u64)
}

/// The CLI actor: the caller's `(uid, pid, exe)`. Attribution, not a boundary.
pub fn cli_actor() -> String {
    // SAFETY: geteuid has no preconditions and cannot fail.
    let uid = unsafe { libc::geteuid() };
    serde_json::json!({
        "uid": uid,
        "pid": std::process::id(),
        "ppid": std::os::unix::process::parent_id(),
        "exe": std::env::current_exe().ok(),
    })
    .to_string()
}

/// Opens the node state DB for the CLI: never creates one.
pub fn open_node_db(db_path: &Path) -> Result<Connection, Error> {
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    crate::storage::init_db(&conn)?;
    Ok(conn)
}

fn service_generation(info: &crate::svc::SvcSessionInfo) -> String {
    format!("{}:{}:{}", info.pid, info.starttime, info.registered_at)
}

/// Live observations from this node's harness registries, for [`reconcile`].
pub fn observe(fs: &crate::fed::FedState) -> Vec<Observation> {
    let proc_root = fs.agy_config.proc_root.as_path();
    let canonical = |pid: u32| {
        crate::process::cwd(proc_root, pid)
            .ok()
            .and_then(|cwd| std::fs::canonicalize(cwd).ok())
    };
    let ancestors = |pid: u32| {
        crate::process::Ancestry::new(proc_root, pid)
            .take(MAX_ANCESTORS)
            .collect::<Vec<_>>()
    };
    let started =
        |pid: u32, start: &str| crate::process::starttime(proc_root, pid).is_ok_and(|s| s == start);
    let boot_id = boot_id_for_proc_root(proc_root);
    let mut out = Vec::new();

    let transcript_cfg = crate::harness_transcript::config_for_db(&fs.db);

    // Claude: the claim pid, cross-checked against the sessions file as U6 does.
    let claims: Vec<crate::claim::InstanceClaim> = fs
        .db
        .lock()
        .ok()
        .and_then(|db| {
            db.prepare("SELECT id,pid,proc_start,suffix,created_at FROM instance_claims WHERE released = 0")
                .ok()?
                .query_map([], |r| {
                    Ok(crate::claim::InstanceClaim {
                        id: r.get(0)?,
                        pid: r.get(1)?,
                        proc_start: r.get(2)?,
                        suffix: r.get(3)?,
                        released: false,
                        created_at: r.get(4)?,
                    })
                })
                .ok()
                .map(|rows| rows.filter_map(Result::ok).collect())
        })
        .unwrap_or_default();
    if !claims.is_empty() {
        let entries = crate::registry::read_session_entries_checked(
            fs.sessions_dirs.as_slice(),
            std::time::Instant::now() + std::time::Duration::from_secs(1),
        )
        .unwrap_or_default();
        for claim in claims {
            if !crate::registry::is_pid_live_in(proc_root, claim.pid, &claim.proc_start) {
                continue;
            }
            let Some(cwd) = canonical(claim.pid) else {
                continue;
            };
            let mut matching = entries.iter().filter(|e| {
                e.session_id == claim.id
                    && e.pid == claim.pid
                    && e.proc_start == claim.proc_start
                    && std::fs::canonicalize(&e.cwd).is_ok_and(|c| c == cwd)
            });
            let (Some(_), None) = (matching.next(), matching.next()) else {
                continue;
            };
            let position = transcript_cfg
                .as_ref()
                .and_then(|cfg| cfg.claude_project(&cwd))
                .and_then(|project_dir| {
                    crate::claude_transcript::current_byte_len(&project_dir, &claim.id)
                });
            out.push(Observation {
                harness: Harness::Claude,
                key: Key::new(&claim.id, claim.reg()),
                tuple: serde_json::json!([claim.id, claim.pid, claim.proc_start, claim.created_at])
                    .to_string(),
                name: String::new(),
                ancestors: ancestors(claim.pid),
                cwd,
                pid: Some(claim.pid),
                proc_start: crate::process::starttime(proc_root, claim.pid).ok(),
                boot_id: boot_id.clone(),
                position,
            });
        }
    }

    // Codex: the owner pid of a live admitted root.
    if crate::codex::runtime_initialized(&fs.db) {
        let runtime = crate::codex::for_db(&fs.db);
        let roots = runtime.try_lock().map(|mut guard| {
            let guard = &mut *guard;
            guard.store.live_roots(&guard.config)
        });
        if let Ok(roots) = roots {
            for root in roots {
                if !started(root.owner_pid, &root.owner_starttime) {
                    continue;
                }
                let Some(cwd) = canonical(root.owner_pid) else {
                    continue;
                };
                let position = crate::codex::rollout_length_for_root(
                    &root.codex_home,
                    &root.root_id,
                    root.rollout_dev,
                    root.rollout_ino,
                );
                out.push(Observation {
                    harness: Harness::Codex,
                    key: Key::new(&root.root_id, root.generation.to_string()),
                    tuple: serde_json::json!([root.root_id, root.generation]).to_string(),
                    name: String::new(),
                    ancestors: ancestors(root.owner_pid),
                    cwd,
                    pid: Some(root.owner_pid),
                    proc_start: Some(root.owner_starttime.clone()),
                    boot_id: boot_id.clone(),
                    position,
                });
            }
        }
    }

    // agy: the registration pid.
    if let Ok(sessions) = fs.agy_store.read() {
        for info in sessions.values() {
            if !started(info.pid, &info.starttime) {
                continue;
            }
            let Some(cwd) = canonical(info.pid) else {
                continue;
            };
            let position = transcript_cfg
                .as_ref()
                .and_then(|cfg| cfg.agy_conversations.as_deref())
                .and_then(|convs| {
                    crate::agy_transcript::current_next_step(convs, &info.conversation_id)
                });
            out.push(Observation {
                harness: Harness::Agy,
                key: Key::new(&info.conversation_id, &info.reg),
                tuple: serde_json::json!([info.conversation_id, info.reg]).to_string(),
                name: String::new(),
                ancestors: ancestors(info.pid),
                cwd,
                pid: Some(info.pid),
                proc_start: Some(info.starttime.clone()),
                boot_id: boot_id.clone(),
                position,
            });
        }
    }

    // svc: the registered service pid.
    if let Ok(sessions) = fs.svc_store.read() {
        for info in sessions.values() {
            if !started(info.pid, &info.starttime) {
                continue;
            }
            let Some(cwd) = canonical(info.pid) else {
                continue;
            };
            let registration = service_generation(info);
            out.push(Observation {
                harness: Harness::Svc,
                key: Key::new(&info.session_id, &registration),
                tuple: serde_json::json!([info.session_id, registration]).to_string(),
                name: info.name.clone(),
                ancestors: ancestors(info.pid),
                cwd,
                position: None,
                pid: Some(info.pid),
                proc_start: Some(info.starttime.clone()),
                boot_id: boot_id.clone(),
            });
        }
    }
    if let Ok(db) = fs.db.lock() {
        for observation in &mut out {
            if observation.harness == Harness::Svc {
                continue;
            }
            observation.name =
                sharing_name(&db, observation.harness, &observation.key).unwrap_or_default();
        }
    }
    out
}

fn sharing_name(db: &Connection, harness: Harness, key: &Key) -> rusqlite::Result<String> {
    let witness = match harness {
        Harness::Codex => format!("codex:{}", key.generation),
        _ => key.generation.clone(),
    };
    db.query_row(
        "SELECT coalesce((SELECT label FROM label_pins WHERE harness=? AND id=?
       AND witness=? AND source IN ('owner','launch')),'')",
        [harness.as_str(), &key.session_id, &witness],
        |r| r.get(0),
    )
}

#[cfg(test)]
#[path = "public_selection_tests.rs"]
mod tests;
