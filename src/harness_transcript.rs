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

#[derive(Debug, Deserialize)]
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

impl Config {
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
    fn claude_project(&self, cwd: &Path) -> Option<PathBuf> {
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

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Query {
    pub session: String,
    pub scope: String,
    pub cursor: Option<String>,
    pub page: u32,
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
}

#[derive(PartialEq, Eq)]
enum Binding {
    Codex(u64),
    Claude(crate::claim::InstanceClaim, PathBuf),
    Agy(String),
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
        match (codex, claims.as_slice(), agy) {
            (Some(generation), [], None) if self.config.codex => Ok(Binding::Codex(generation)),
            (None, [], Some(reg)) if self.config.agy_conversations.is_some() => {
                Ok(Binding::Agy(reg))
            }
            (None, [claim], None)
                if claim.suffix == 1
                    && !(self.config.claude_projects.is_empty()
                        && self.config.claude_project_roots.is_empty()) =>
            {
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

    fn read(
        &self,
        fs: &FedState,
        readers: &mut Readers,
        binding: &Binding,
        scope: &str,
        query: &Query,
    ) -> Result<Page, ReadError> {
        let cursor = query.cursor.as_deref();
        match binding {
            Binding::Codex(generation) => {
                let runtime = crate::codex::for_db(&fs.db);
                let runtime = runtime.try_lock().map_err(|_| ReadError::Busy)?;
                if runtime.store.transcript_generation(&query.session) != Some(*generation) {
                    return Err(ReadError::Changed);
                }
                readers.codex.read(
                    &runtime.store,
                    &runtime.config,
                    scope,
                    &query.session,
                    cursor,
                )
            }
            Binding::Claude(_, project) => {
                readers.claude.read(project, scope, &query.session, cursor)
            }
            Binding::Agy(_) => readers.agy.read(
                &fs.agy_store,
                &fs.agy_config,
                self.config
                    .agy_conversations
                    .as_deref()
                    .ok_or(ReadError::Unavailable)?,
                scope,
                &query.session,
                cursor,
            ),
        }
    }
}

pub(crate) const AUDIT_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS harness_transcript_audit (
    sequence INTEGER PRIMARY KEY, at INTEGER NOT NULL, peer TEXT NOT NULL,
    session TEXT NOT NULL, page INTEGER NOT NULL, disposition TEXT NOT NULL,
    response_bytes INTEGER NOT NULL
);";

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

pub(crate) fn read_page(
    fs: &Arc<FedState>,
    peer: &str,
    route: &str,
    query: &Query,
    current: impl Fn() -> bool,
) -> Result<Vec<u8>, ReadError> {
    query.validate()?;
    let node = service(&fs.db)?;
    let mut readers = node.readers.try_lock().map_err(|_| ReadError::Busy)?;
    if !current() {
        return Err(ReadError::Unavailable);
    }
    let peers = fs.current_peers();
    if !readers
        .peers
        .as_ref()
        .is_some_and(|previous| Arc::ptr_eq(previous, &peers))
    {
        *readers = Readers {
            peers: Some(peers),
            ..Readers::default()
        };
    }
    audit(fs, peer, query, "started", 0)?;
    let result = (|| {
        let binding = node.resolve(fs, &query.session)?;
        let identity = match &binding {
            Binding::Codex(generation) => format!("codex:{generation}"),
            Binding::Claude(claim, _) => claim.reg(),
            Binding::Agy(reg) => format!("agy:{reg}"),
        };
        let scope = hex::encode(Sha256::digest(
            serde_json::to_vec(&(peer, route, &query.scope, identity))
                .map_err(|_| ReadError::Unavailable)?,
        ));
        let page = node.read(fs, &mut readers, &binding, &scope, query)?;
        let body = serde_json::to_vec(&page).map_err(|_| ReadError::Unavailable)?;
        #[cfg(any(test, feature = "test-hooks"))]
        tokio::runtime::Handle::current().block_on(
            crate::observe_fed::test_hooks::controls(fs)
                .before_emit
                .pause(),
        );
        if body.len() > transcript::WIRE_PAGE_BYTES
            || binding != node.resolve(fs, &query.session)?
            || !current()
        {
            return Err(ReadError::Changed);
        }
        Ok(body)
    })();
    match result {
        Ok(body) => {
            audit(fs, peer, query, "released", body.len())?;
            if !current() {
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
}
