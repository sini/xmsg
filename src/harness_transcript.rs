use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::fed::FedState;
use crate::transcript::{self, Page, ReadError};

pub(crate) const REQUEST_BYTES: usize = 1024;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub codex: bool,
    #[serde(default)]
    pub claude_projects: BTreeMap<PathBuf, PathBuf>,
    /// Working-directory root to Claude projects directory: a live process whose attested
    /// cwd is the root or below it reads `<projects>/<encoded cwd>`.
    #[serde(default)]
    pub claude_project_roots: BTreeMap<PathBuf, PathBuf>,
    pub agy_conversations: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PageProviders {
    codex: bool,
    claude: bool,
    agy: bool,
}

impl PageProviders {
    pub(crate) fn supports(self, harness: &crate::observe_export::Harness) -> bool {
        use crate::observe_export::Harness;
        match harness {
            Harness::Codex => self.codex,
            Harness::Claude => self.claude,
            Harness::Agy => self.agy,
            _ => false,
        }
    }
}

pub(crate) fn page_providers(db: &Arc<Db>) -> PageProviders {
    service(db)
        .map(|node| node.config.page_providers())
        .unwrap_or_default()
}

impl Config {
    fn page_providers(&self) -> PageProviders {
        PageProviders {
            codex: self.codex,
            claude: !(self.claude_projects.is_empty() && self.claude_project_roots.is_empty()),
            agy: self.agy_conversations.is_some(),
        }
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        use std::io::Read;
        let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
        let mut input = Vec::new();
        file.take(65_537)
            .read_to_end(&mut input)
            .map_err(|e| e.to_string())?;
        if input.len() > 65_536 {
            return Err("harness transcript configuration is too large".into());
        }
        let config: Self = serde_json::from_slice(&input).map_err(|e| e.to_string())?;
        if config.claude_projects.len() + config.claude_project_roots.len() > 128
            || config
                .claude_projects
                .iter()
                .chain(&config.claude_project_roots)
                .any(|(cwd, project)| !cwd.is_absolute() || !project.is_absolute())
            || config
                .agy_conversations
                .as_ref()
                .is_some_and(|root| !root.is_absolute())
        {
            return Err(
                "harness transcript sources require absolute paths and at most 128 Claude projects"
                    .into(),
            );
        }
        Ok(config)
    }

    /// The project directory for an attested canonical cwd: its exact entry, else the
    /// Claude-named directory under the one projects directory whose root contains it.
    pub(crate) fn claude_project(&self, cwd: &Path) -> Option<PathBuf> {
        if let Some(project) = self.claude_projects.get(cwd) {
            return Some(project.clone());
        }
        // A lexical path through a symlink is not the attested cwd; compare real paths only.
        if std::fs::canonicalize(cwd).ok()? != cwd {
            return None;
        }
        let mut matches = self
            .claude_project_roots
            .iter()
            .filter(|(root, _)| std::fs::canonicalize(root).is_ok_and(|root| cwd.starts_with(root)))
            .map(|(_, projects)| projects);
        let projects = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        // Claude Code names a project by its cwd with every non-alphanumeric UTF-16 unit as '-'.
        // shortcut: names over 200 bytes get a hash suffix upstream and are refused here; add it if one is needed.
        let name: String = cwd
            .to_str()?
            .encode_utf16()
            .map(|unit| match char::from_u32(unit.into()) {
                Some(c) if c.is_ascii_alphanumeric() => c,
                _ => '-',
            })
            .collect();
        (name.len() <= 200).then(|| projects.join(name))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExpectedTranscript {
    pub activity: crate::observe::harness_live::ActivityWitness,
    pub registration: String,
}

pub(crate) fn valid_fingerprint(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn registration_fingerprint(identity: &str) -> String {
    hex::encode(Sha256::digest(identity.as_bytes()))
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Query {
    pub session: String,
    pub scope: String,
    pub cursor: Option<String>,
    pub page: u32,
    #[serde(
        default,
        rename = "tail_v1",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub newest_first: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_before: Option<crate::observe::harness_live::HistoryFence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<ExpectedTranscript>,
    #[serde(
        default,
        skip_serializing_if = "crate::observe_export::Audience::is_owner"
    )]
    pub audience: crate::observe_export::Audience,
}

impl Query {
    pub(crate) fn validate(&self) -> Result<(), ReadError> {
        if !crate::claim::is_uuid_shaped(&self.session)
            || !transcript::valid_cursor(&self.scope)
            || self
                .cursor
                .as_deref()
                .is_some_and(|cursor| !transcript::valid_cursor(cursor))
            || self.page == 0
            || (self.page == 1) != self.cursor.is_none()
            || self.expected.as_ref().is_some_and(|expected| {
                !expected.activity.valid()
                    || !valid_fingerprint(&expected.registration)
                    || self.audience != crate::observe_export::Audience::Owner
            })
            || self.live_before.as_ref().is_some_and(|fence| {
                !self.newest_first
                    || self.audience != crate::observe_export::Audience::Owner
                    || !fence.validate()
            })
        {
            return Err(ReadError::InvalidCursor);
        }
        Ok(())
    }
}

type Db = Mutex<Connection>;
type Registry = Mutex<HashMap<usize, (Weak<Db>, Arc<Node>)>>;
static NODES: OnceLock<Registry> = OnceLock::new();

pub fn install(db: &Arc<Db>, config: Config) {
    let Ok(mut nodes) = NODES.get_or_init(Mutex::default).lock() else {
        return;
    };
    nodes.retain(|_, (db, _)| db.strong_count() > 0);
    nodes.insert(
        Arc::as_ptr(db) as usize,
        (
            Arc::downgrade(db),
            Arc::new(Node {
                config,
                readers: Mutex::default(),
                public_readers: Mutex::default(),
                tail_readers: Mutex::default(),
                public_tail_readers: Mutex::default(),
            }),
        ),
    );
}

fn service(db: &Arc<Db>) -> Result<Arc<Node>, ReadError> {
    let nodes = NODES
        .get()
        .ok_or(ReadError::Unavailable)?
        .lock()
        .map_err(|_| ReadError::Unavailable)?;
    let (installed, node) = nodes
        .get(&(Arc::as_ptr(db) as usize))
        .ok_or(ReadError::Unavailable)?;
    if !Weak::ptr_eq(installed, &Arc::downgrade(db)) {
        return Err(ReadError::Unavailable);
    }
    Ok(node.clone())
}

pub(crate) fn codex_enabled(db: &Arc<Db>) -> bool {
    service(db).is_ok_and(|node| node.config.codex)
}

pub(crate) fn claude_live_project(
    fs: &FedState,
    session: &str,
    activity: &crate::observe::harness_live::ActivityWitness,
) -> Result<PathBuf, ReadError> {
    let Binding::Claude(claim, project) = service(&fs.db)?.resolve(fs, session)? else {
        return Err(ReadError::Unavailable);
    };
    let db = fs.db.lock().map_err(|_| ReadError::Unavailable)?;
    let current = crate::recipient_body::current_incarnation(
        &db,
        &fs.agy_config.proc_root,
        &format!("{session}@{}", fs.node_name),
        Some(claim.pid),
    )
    .map_err(|_| ReadError::Unavailable)?;
    if !current.is_some_and(|(epoch, incarnation)| {
        epoch == activity.state_epoch && incarnation == activity.incarnation
    }) {
        return Err(ReadError::Changed);
    }
    Ok(project)
}

pub(crate) fn config_for_db(db: &Arc<Db>) -> Option<Config> {
    service(db).ok().map(|node| node.config.clone())
}

#[derive(Default)]
struct Readers {
    peers: Option<Arc<crate::fed::PeersMap>>,
    codex: crate::codex::transcript::Reader,
    claude: crate::claude_transcript::Reader,
    agy: crate::agy_transcript::Reader,
}

struct Node {
    config: Config,
    readers: Mutex<Readers>,
    public_readers: Mutex<Readers>,
    tail_readers: Mutex<Readers>,
    public_tail_readers: Mutex<Readers>,
}

#[derive(Clone, PartialEq, Eq)]
enum Binding {
    Codex(u64),
    EndedCodex {
        generation: u64,
        codex_home: PathBuf,
        dev: u64,
        ino: u64,
    },
    Claude(crate::claim::InstanceClaim, PathBuf),
    Agy(String),
    EndedAgy {
        generation: String,
        cascade: String,
    },
}

impl Node {
    fn resolve(&self, fs: &FedState, session: &str) -> Result<Binding, ReadError> {
        let codex = if crate::codex::runtime_initialized(&fs.db) {
            let runtime = crate::codex::for_db(&fs.db);
            let runtime = runtime.try_lock().map_err(|_| ReadError::Busy)?;
            runtime.store.transcript_generation(session)
        } else {
            None
        };
        let agy = fs
            .agy_store
            .read()
            .map_err(|_| ReadError::Unavailable)?
            .get(session)
            .map(|entry| entry.reg.clone());
        let claims = {
            let db = fs.db.lock().map_err(|_| ReadError::Unavailable)?;
            crate::claim::get_active_claims_for_id(&db, session)
                .map_err(|_| ReadError::Unavailable)?
        };
        use crate::observe_export::Harness;
        let providers = self.config.page_providers();
        match (codex, claims.as_slice(), agy) {
            (Some(generation), [], None) if providers.supports(&Harness::Codex) => {
                Ok(Binding::Codex(generation))
            }
            (None, [], Some(reg)) if providers.supports(&Harness::Agy) => Ok(Binding::Agy(reg)),
            (None, [claim], None) if claim.suffix == 1 && providers.supports(&Harness::Claude) => {
                let proc_root = &fs.agy_config.proc_root;
                if !crate::registry::is_pid_live_in(proc_root, claim.pid, &claim.proc_start) {
                    return Err(ReadError::Unavailable);
                }
                let cwd = crate::process::cwd(proc_root, claim.pid)
                    .map_err(|_| ReadError::Unavailable)?;
                let entries = crate::registry::read_session_entries_checked(
                    fs.sessions_dirs.as_slice(),
                    Instant::now() + Duration::from_secs(1),
                )
                .map_err(|_| ReadError::Unavailable)?;
                let mut matching = entries.iter().filter(|entry| {
                    entry.session_id == session
                        && entry.pid == claim.pid
                        && entry.proc_start == claim.proc_start
                        && Path::new(&entry.cwd) == cwd
                });
                if matching.next().is_none() || matching.next().is_some() {
                    return Err(ReadError::Unavailable);
                }
                let project = self
                    .config
                    .claude_project(&cwd)
                    .ok_or(ReadError::Unavailable)?;
                Ok(Binding::Claude(claim.clone(), project))
            }
            _ => Err(ReadError::Unavailable),
        }
    }

    fn identity(binding: &Binding) -> String {
        match binding {
            Binding::Codex(generation) | Binding::EndedCodex { generation, .. } => {
                format!("codex:{generation}")
            }
            Binding::Claude(claim, _) => claim.reg(),
            Binding::Agy(reg)
            | Binding::EndedAgy {
                generation: reg, ..
            } => {
                format!("agy:{reg}")
            }
        }
    }

    fn matches_activity(
        fs: &FedState,
        session: &str,
        binding: &Binding,
        expected: &ExpectedTranscript,
    ) -> bool {
        use crate::observe::harness_live::ActivityWitness;
        let Some((activity, owner)) = crate::activity::runtime_transcript_owner(&fs.db, session)
        else {
            return false;
        };
        if ActivityWitness::from_activity(&activity).as_ref() != Some(&expected.activity)
            || registration_fingerprint(&Self::identity(binding)) != expected.registration
        {
            return false;
        }
        match binding {
            Binding::Codex(generation) => *generation == expected.activity.incarnation,
            Binding::Claude(claim, _) => {
                claim.pid == owner.pid
                    && crate::process::claude_start_token_matches(
                        &fs.agy_config.proc_root,
                        &owner.started_at.to_string(),
                        &claim.proc_start,
                    )
            }
            Binding::Agy(reg) => fs.agy_store.read().ok().is_some_and(|store| {
                store.get(session).is_some_and(|entry| {
                    entry.reg == *reg
                        && entry.pid == owner.pid
                        && entry.starttime.parse::<u64>().ok() == Some(owner.started_at)
                })
            }),
            _ => false,
        }
    }

    fn resolve_public(
        &self,
        fs: &FedState,
        session: &str,
    ) -> Result<(Binding, u64, Option<u64>, crate::public_selection::Key), ReadError> {
        use crate::public_selection::{self, Activation, Harness, Key, Verdict};
        let (binding, key, harness, ended) = match self.resolve(fs, session) {
            Ok(binding) => {
                let (key, harness) = match &binding {
                    Binding::Codex(generation) => {
                        (Key::new(session, generation.to_string()), Harness::Codex)
                    }
                    Binding::Claude(claim, _) => (Key::new(session, claim.reg()), Harness::Claude),
                    Binding::Agy(reg) => (Key::new(session, reg.clone()), Harness::Agy),
                    Binding::EndedCodex { .. } | Binding::EndedAgy { .. } => {
                        return Err(ReadError::Unavailable);
                    }
                };
                (binding, key, harness, false)
            }
            Err(ReadError::Busy) => return Err(ReadError::Busy),
            Err(_) => {
                let db = fs.db.lock().map_err(|_| ReadError::Unavailable)?;
                let gens = public_selection::public_generations_for_session(&db, session)
                    .map_err(|_| ReadError::Unavailable)?;
                let mut found = None;
                for (key, harness, tuple) in gens {
                    match harness {
                        Harness::Codex if self.config.codex => {
                            let Ok(gen_i64) = key.generation.parse::<i64>() else {
                                continue;
                            };
                            let Ok(gen_u64) = u64::try_from(gen_i64) else {
                                continue;
                            };
                            if let Ok(Some((codex_home, dev, ino, false))) =
                                crate::storage::get_codex_root_for_transcript(&db, session, gen_i64)
                            {
                                found = Some((
                                    Binding::EndedCodex {
                                        generation: gen_u64,
                                        codex_home,
                                        dev,
                                        ino,
                                    },
                                    key,
                                    Harness::Codex,
                                    true,
                                ));
                                break;
                            }
                        }
                        Harness::Agy if self.config.agy_conversations.is_some() => {
                            let cascade = serde_json::from_str::<(String, String)>(&tuple)
                                .map(|(c, _)| c)
                                .unwrap_or_else(|_| session.to_owned());
                            found = Some((
                                Binding::EndedAgy {
                                    generation: key.generation.clone(),
                                    cascade,
                                },
                                key,
                                Harness::Agy,
                                true,
                            ));
                            break;
                        }
                        // Ended Claude sessions wait on U4e.
                        Harness::Claude => return Err(ReadError::Unavailable),
                        _ => {}
                    }
                }
                found.ok_or(ReadError::Unavailable)?
            }
        };
        let db = fs.db.lock().map_err(|_| ReadError::Unavailable)?;
        let Some(config) =
            public_selection::stored_config(&db).map_err(|_| ReadError::Unavailable)?
        else {
            return Err(ReadError::Unavailable);
        };
        let verdict =
            public_selection::verdict(&db, &config, &key).map_err(|_| ReadError::Unavailable)?;
        let Verdict::Public(activation) = verdict else {
            return Err(ReadError::Unavailable);
        };
        let cut = match activation {
            Activation::Forward => public_selection::activation_position(&db, &key)
                .map_err(|_| ReadError::Unavailable)?
                .ok_or(ReadError::Unavailable)?,
            Activation::Backfill => {
                if harness == Harness::Claude {
                    return Err(ReadError::Unavailable);
                }
                public_selection::generation_start_position(&db, &key)
                    .map_err(|_| ReadError::Unavailable)?
                    .ok_or(ReadError::Unavailable)?
            }
        };
        let end_cut = if ended {
            Some(
                public_selection::generation_end_position(&db, &key)
                    .map_err(|_| ReadError::Unavailable)?
                    .ok_or(ReadError::Unavailable)?,
            )
        } else {
            None
        };
        Ok((binding, cut, end_cut, key))
    }

    #[allow(clippy::too_many_arguments)]
    fn read(
        &self,
        fs: &FedState,
        readers: &mut Readers,
        binding: &Binding,
        scope: &str,
        query: &Query,
        cut: u64,
        end_cut: Option<u64>,
        claude_boundary: Option<&crate::claude_transcript::PageBoundary>,
    ) -> Result<Page, ReadError> {
        let cursor = query.cursor.as_deref();
        if query.live_before.is_some()
            && !matches!(binding, Binding::Codex(_) | Binding::Claude(..))
        {
            return Err(ReadError::Changed);
        }
        match binding {
            Binding::Codex(generation) => {
                let runtime = crate::codex::for_db(&fs.db);
                let runtime = runtime.try_lock().map_err(|_| ReadError::Busy)?;
                if runtime.store.transcript_generation(&query.session) != Some(*generation) {
                    return Err(ReadError::Changed);
                }
                if let Some(fence) = &query.live_before {
                    if *generation != fence.activity.incarnation {
                        return Err(ReadError::Changed);
                    }
                    let end = cursor
                        .is_none()
                        .then(|| fence.byte_before(fs, &query.session))
                        .transpose()?;
                    return readers.codex.read_before(
                        &runtime.store,
                        &runtime.config,
                        scope,
                        &query.session,
                        cursor,
                        end,
                    );
                }
                readers.codex.read_from(
                    &runtime.store,
                    &runtime.config,
                    scope,
                    &query.session,
                    cursor,
                    cut,
                )
            }
            Binding::EndedCodex {
                generation,
                codex_home,
                dev,
                ino,
            } => {
                let max_byte = end_cut.ok_or(ReadError::Unavailable)?;
                readers.codex.read_ended(
                    codex_home,
                    *dev,
                    *ino,
                    *generation,
                    scope,
                    &query.session,
                    cursor,
                    cut,
                    max_byte,
                )
            }
            Binding::Claude(_, project) => readers.claude.read_range(
                project,
                scope,
                &query.session,
                cursor,
                cut,
                claude_boundary,
            ),
            Binding::Agy(_) => {
                let min_step = i64::try_from(cut).map_err(|_| ReadError::Unavailable)?;
                readers.agy.read_from(
                    &fs.agy_store,
                    &fs.agy_config,
                    self.config
                        .agy_conversations
                        .as_deref()
                        .ok_or(ReadError::Unavailable)?,
                    scope,
                    &query.session,
                    cursor,
                    min_step,
                )
            }
            Binding::EndedAgy { cascade, .. } => {
                let min_step = i64::try_from(cut).map_err(|_| ReadError::Unavailable)?;
                let max_step = i64::try_from(end_cut.ok_or(ReadError::Unavailable)?)
                    .map_err(|_| ReadError::Unavailable)?;
                readers.agy.read_ended(
                    self.config
                        .agy_conversations
                        .as_deref()
                        .ok_or(ReadError::Unavailable)?,
                    cascade,
                    scope,
                    &query.session,
                    cursor,
                    min_step,
                    max_step,
                )
            }
        }
    }
}

pub(crate) const AUDIT_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS harness_transcript_audit (
    sequence INTEGER PRIMARY KEY, at INTEGER NOT NULL, peer TEXT NOT NULL,
    session TEXT NOT NULL, page INTEGER NOT NULL, disposition TEXT NOT NULL,
    response_bytes INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS harness_live_audit_rows ON harness_transcript_audit(sequence)
WHERE disposition IN ('live_open','live_released');";

fn audit(
    fs: &FedState,
    peer: &str,
    query: &Query,
    disposition: &str,
    bytes: usize,
) -> Result<(), ReadError> {
    let db = fs.db.lock().map_err(|_| ReadError::Unavailable)?;
    db.execute(
        "INSERT INTO harness_transcript_audit(at,peer,session,page,disposition,response_bytes) VALUES (?1,?2,?3,?4,?5,?6)",
        rusqlite::params![crate::storage::now_epoch_secs(), peer, query.session, query.page, disposition, bytes as i64],
    ).map_err(|_| ReadError::Unavailable)?;
    Ok(())
}

#[derive(Clone, Copy)]
pub(crate) enum LiveOpenRefusal {
    Epoch,
    Incarnation,
    WitnessMissing,
    Busy,
    Unavailable,
}

impl LiveOpenRefusal {
    fn disposition(self) -> &'static str {
        match self {
            Self::Epoch => "live_refused_epoch",
            Self::Incarnation => "live_refused_incarnation",
            Self::WitnessMissing => "live_refused_witness_missing",
            Self::Busy => "live_refused_busy",
            Self::Unavailable => "live_refused_unavailable",
        }
    }
}

pub(crate) fn audit_live_refusal(
    fs: &FedState,
    peer: &str,
    session: &str,
    reason: LiveOpenRefusal,
) {
    let Ok(mut db) = fs.db.try_lock() else {
        return;
    };
    let Ok(tx) = db.transaction() else {
        return;
    };
    let now = crate::storage::now_epoch_secs();
    let inserted = tx.execute(
        "INSERT INTO harness_transcript_audit(at,peer,session,page,disposition,response_bytes)
         SELECT ?1,?2,?3,0,?4,0
         WHERE NOT EXISTS (
            SELECT 1 FROM harness_transcript_audit
            WHERE page=0 AND peer=?2 AND session=?3 AND disposition=?4 AND at>=?5
         )",
        rusqlite::params![
            now,
            peer,
            session,
            reason.disposition(),
            now.saturating_sub(60)
        ],
    );
    if inserted == Ok(1) && prune_live_audit(&tx).is_ok() {
        let _ = tx.commit();
    }
}

fn prune_live_audit(db: &rusqlite::Connection) -> rusqlite::Result<()> {
    db.execute(
        "DELETE FROM harness_transcript_audit WHERE page=0
         AND sequence <= (SELECT sequence FROM harness_transcript_audit
         WHERE page=0 ORDER BY sequence DESC LIMIT 1 OFFSET 4096)",
        [],
    )
    .map(|_| ())
}

pub(crate) fn audit_live(
    fs: &FedState,
    peer: &str,
    session: &str,
    released: Option<usize>,
) -> Result<(), ReadError> {
    let mut db = fs.db.lock().map_err(|_| ReadError::Unavailable)?;
    let tx = db.transaction().map_err(|_| ReadError::Unavailable)?;
    let disposition = if released.is_some() {
        "live_released"
    } else {
        "live_open"
    };
    tx.execute(
        "INSERT INTO harness_transcript_audit(at,peer,session,page,disposition,response_bytes)
         VALUES (?1,?2,?3,0,?4,?5)",
        rusqlite::params![
            crate::storage::now_epoch_secs(),
            peer,
            session,
            disposition,
            released.unwrap_or(0) as i64
        ],
    )
    .map_err(|_| ReadError::Unavailable)?;
    prune_live_audit(&tx).map_err(|_| ReadError::Unavailable)?;
    tx.commit().map_err(|_| ReadError::Unavailable)
}

pub(crate) fn read_page(
    fs: &Arc<FedState>,
    peer: &str,
    route: &str,
    query: &Query,
    current: impl Fn() -> bool,
) -> Result<Vec<u8>, ReadError> {
    query.validate()?;
    let node = service(&fs.db)?;
    let is_public = query.audience == crate::observe_export::Audience::Public;
    let mut readers = match (is_public, query.newest_first) {
        (true, true) => &node.public_tail_readers,
        (true, false) => &node.public_readers,
        (false, true) => &node.tail_readers,
        (false, false) => &node.readers,
    }
    .try_lock()
    .map_err(|_| ReadError::Busy)?;
    if !current() {
        return Err(ReadError::Unavailable);
    }
    let peers = fs.current_peers();
    if !readers
        .peers
        .as_ref()
        .is_some_and(|previous| Arc::ptr_eq(previous, &peers))
    {
        *readers = if query.newest_first {
            Readers {
                peers: Some(peers),
                codex: crate::codex::transcript::Reader::newest_first(),
                claude: crate::claude_transcript::Reader::newest_first(),
                agy: crate::agy_transcript::Reader::newest_first(),
            }
        } else {
            Readers {
                peers: Some(peers),
                claude: crate::claude_transcript::Reader::legacy_forward(),
                ..Readers::default()
            }
        };
    }
    audit(fs, peer, query, "started", 0)?;
    let fence_current = || {
        query
            .live_before
            .as_ref()
            .is_none_or(|fence| fence.current(fs, &query.session))
    };
    let result = (|| {
        let is_public = query.audience == crate::observe_export::Audience::Public;
        let (binding, cut, end_cut, public_key) = if is_public {
            let (b, c, ec, k) = node.resolve_public(fs, &query.session)?;
            (b, c, ec, Some(k))
        } else {
            (node.resolve(fs, &query.session)?, 0, None, None)
        };
        if matches!(binding, Binding::Claude(..))
            && query.live_before.is_some()
            && query.expected.is_some()
        {
            return Err(ReadError::Changed);
        }
        let pinned = |binding: &Binding| {
            query.expected.as_ref().is_none_or(|expected| {
                Node::matches_activity(fs, &query.session, binding, expected)
            })
        };
        if !fence_current() || !pinned(&binding) {
            return Err(ReadError::Changed);
        }
        let identity = Node::identity(&binding);
        let scope = hex::encode(Sha256::digest(
            serde_json::to_vec(&(
                peer,
                route,
                &query.scope,
                identity,
                is_public,
                cut,
                end_cut,
                &query.live_before,
                &query.expected,
            ))
            .map_err(|_| ReadError::Unavailable)?,
        ));
        let claude_fence = match (&binding, &query.live_before) {
            (Binding::Claude(_, project), Some(fence)) => {
                Some((project.clone(), fence.claude_boundary(fs, &query.session)?))
            }
            _ => None,
        };
        let page = node.read(
            fs,
            &mut readers,
            &binding,
            &scope,
            query,
            cut,
            end_cut,
            claude_fence.as_ref().map(|(_, boundary)| boundary),
        )?;
        let body = serde_json::to_vec(&page).map_err(|_| ReadError::Unavailable)?;
        #[cfg(any(test, feature = "test-hooks"))]
        tokio::runtime::Handle::current().block_on(
            crate::observe_fed::test_hooks::controls(fs)
                .before_emit
                .pause(),
        );
        let recheck_ok = if is_public {
            node.resolve_public(fs, &query.session)
                .ok()
                .is_some_and(|(b, c, ec, _)| b == binding && c == cut && ec == end_cut)
        } else {
            node.resolve(fs, &query.session)
                .ok()
                .is_some_and(|b| b == binding)
        };
        if body.len() > transcript::WIRE_PAGE_BYTES
            || !recheck_ok
            || !fence_current()
            || !pinned(&binding)
            || !claude_fence
                .as_ref()
                .is_none_or(|(project, boundary)| boundary.current(project, &query.session))
            || !current()
        {
            return Err(ReadError::Changed);
        }
        if let Some(key) = public_key {
            let db = fs.db.lock().map_err(|_| ReadError::Unavailable)?;
            crate::public_selection::record_public_read(
                &db,
                peer,
                &key.session_id,
                &key.generation,
                "ok",
                body.len(),
                crate::storage::now_epoch_secs(),
            )
            .map_err(|_| ReadError::Unavailable)?;
        }
        Ok((body, claude_fence))
    })();
    match result {
        Ok((body, claude_fence)) => {
            audit(fs, peer, query, "released", body.len())?;
            let still_pinned = query.expected.as_ref().is_none_or(|expected| {
                node.resolve(fs, &query.session).is_ok_and(|binding| {
                    Node::matches_activity(fs, &query.session, &binding, expected)
                })
            });
            if !fence_current()
                || !claude_fence
                    .as_ref()
                    .is_none_or(|(project, boundary)| boundary.current(project, &query.session))
                || !still_pinned
                || !current()
            {
                return Err(ReadError::Unavailable);
            }
            Ok(body)
        }
        Err(error) => {
            audit(fs, peer, query, "refused", 0)?;
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(json: serde_json::Value) -> Config {
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn c7_owner_query_omits_audience_for_legacy_decoders() {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        #[allow(dead_code)]
        struct LegacyQuery {
            session: String,
            scope: String,
            cursor: Option<String>,
            page: u32,
        }
        let owner_q = Query {
            session: "11111111-1111-4111-8111-111111111111".to_owned(),
            scope: "0123456789abcdef0123456789abcdef".to_owned(),
            cursor: None,
            page: 1,
            newest_first: false,
            live_before: None,
            expected: None,
            audience: crate::observe_export::Audience::Owner,
        };
        let wire = serde_json::to_string(&owner_q).unwrap();
        assert!(!wire.contains("audience"), "{wire}");
        assert!(serde_json::from_str::<LegacyQuery>(&wire).is_ok(), "{wire}");

        let pub_q = Query {
            newest_first: false,
            live_before: None,
            expected: None,
            audience: crate::observe_export::Audience::Public,
            ..owner_q
        };
        assert!(serde_json::to_string(&pub_q)
            .unwrap()
            .contains("\"audience\":\"public\""));
    }

    #[test]
    fn claude_project_root_admits_descendants_only() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let root = base.join("teams");
        let inside = root.join("t1/work_tree.x");
        let outside = base.join("other/t1");
        std::fs::create_dir_all(&inside).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::create_dir_all(base.join("teams-sibling")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("escape")).unwrap();
        let exact = base.join("exact");
        let config = config(serde_json::json!({
            "claude_projects": { exact.to_str().unwrap(): "/p/exact" },
            "claude_project_roots": { root.to_str().unwrap(): "/p" },
        }));
        let encoded: String = inside
            .to_str()
            .unwrap()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        assert_eq!(
            config.claude_project(&inside),
            Some(Path::new("/p").join(encoded))
        );
        assert!(config.claude_project(&root).is_some());
        assert_eq!(config.claude_project(&outside), None);
        assert_eq!(config.claude_project(&base.join("teams-sibling")), None);
        assert_eq!(config.claude_project(&root.join("escape")), None);
        assert_eq!(config.claude_project(&root.join("escape/t1")), None);
        assert_eq!(config.claude_project(&root.join("t1/../../other")), None);
        assert_eq!(config.claude_project(&exact), Some("/p/exact".into()));
    }

    #[test]
    fn overlapping_claude_project_roots_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let cwd = root.join("a/b");
        std::fs::create_dir_all(&cwd).unwrap();
        let config = config(serde_json::json!({
            "claude_project_roots": {
                root.to_str().unwrap(): "/p1",
                root.join("a").to_str().unwrap(): "/p2",
            },
        }));
        assert_eq!(config.claude_project(&cwd), None);
    }

    #[test]
    fn m10b_public_readers_lock_independent_of_owner_readers() {
        let dir = tempfile::tempdir().unwrap();
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        crate::storage::init_db(&conn).unwrap();
        conn.execute_batch(crate::public_selection::SCHEMA).unwrap();
        let db = Arc::new(Mutex::new(conn));
        install(
            &db,
            Config {
                codex: true,
                claude_projects: Default::default(),
                claude_project_roots: Default::default(),
                agy_conversations: None,
            },
        );
        let fed = Arc::new(crate::fed::FedState {
            discovery: Default::default(),
            node_name: "node-a".into(),
            peers: Arc::new(crate::fed::PeersMap::empty()).into(),
            cert_der: vec![],
            cert_chain_der: vec![],
            key_der: vec![],
            rate_limiter: Arc::new(crate::fed::RateLimiter::new(60, 60)),
            db: db.clone(),
            sessions_dirs: vec![dir.path().join("sessions")],
            agy_config: crate::agy::AgyConfig::default(),
            agy_store: crate::agy::new_agy_store(),
            pi_store: crate::pi::new_pi_store(),
            pi_notify_tx: tokio::sync::broadcast::channel(16).0,
            svc_store: crate::svc::new_svc_store(),
            svc_notify_tx: tokio::sync::broadcast::channel(16).0,
            notify_tx: tokio::sync::broadcast::channel(16).0,
            max_body: 65536,
            max_attachment_bytes: 1024 * 1024,
            is_leaf: false,
            leaf_principal: None,
            outbound_replies_pushed: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            dynamic_tls: Default::default(),
            reply_ttl: std::time::Duration::from_secs(60),
            list_queries: Default::default(),
            plugin_snapshot_cache: Default::default(),
        });
        let node = {
            let nodes = NODES.get().unwrap().lock().unwrap();
            nodes.get(&(Arc::as_ptr(&db) as usize)).unwrap().1.clone()
        };
        let _owner_lock = node.readers.try_lock().unwrap();
        let query = Query {
            session: "11111111-1111-4111-8111-111111111111".into(),
            scope: "0123456789abcdef0123456789abcdef".into(),
            cursor: None,
            page: 1,
            newest_first: false,
            live_before: None,
            expected: None,
            audience: crate::observe_export::Audience::Public,
        };
        let res = read_page(&fed, "collector", "direct", &query, || true);
        assert!(
            !matches!(res, Err(ReadError::Busy)),
            "M10b: public harness read must use public_readers, not saturated owner readers"
        );
    }
}
