use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::Parser;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const BACKUP_FORMAT_VERSION: u32 = 1;
pub const BACKUP_PROFILE: &str = "state-only";
pub const MANIFEST_FILENAME: &str = "manifest.json";
pub const COMPLETED_FILENAME: &str = "COMPLETED";

/// Non-SQLite state-root entries and excluded stores/credentials per §C4.
pub const EXCLUDED_ENTRIES: &[&str] = &[
    "serve.lock",
    "owner.json",
    "install/claude",
    "staging-cache",
    "logs",
    "enroll/",
    "peers.json",
    "authority.sqlite",
    "executor",
    "leaf_keys",
];

#[derive(Parser, Debug, Clone)]
pub struct BackupArgs {
    /// Destination directory for a new backup set, or existing directory when `--verify` is set
    pub dir: PathBuf,

    /// Verify an existing backup directory instead of creating one
    #[arg(long)]
    pub verify: bool,

    /// Primary SQLite database path (defaults to `<state_root>/xmsg.db`)
    #[arg(long = "db-path", env = "XMSG_DB_PATH")]
    pub db_path: Option<PathBuf>,

    /// Optional collector state directory containing `collector.sqlite`
    #[arg(long = "collector-dir")]
    pub collector_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StoreEntry {
    pub role: String,
    pub filename: String,
    pub schema_fingerprint: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub started_at_epoch: i64,
    pub finished_at_epoch: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BackupManifest {
    pub format_version: u32,
    pub profile: String,
    pub xmsg_version: String,
    pub build_revision: String,
    pub created_at_epoch: i64,
    pub stores: Vec<StoreEntry>,
    pub exclusions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CompletionMarker {
    pub format_version: u32,
    pub manifest_sha256: String,
    pub completed_at_epoch: i64,
}

#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    #[error("refusing symlink at {0}")]
    Symlink(PathBuf),
    #[error("missing required primary database at {0}")]
    MissingPrimary(PathBuf),
    #[error("backup destination already exists: {0}")]
    DestinationExists(PathBuf),
    #[error("invalid backup set at {0}: {1}")]
    InvalidSet(PathBuf, String),
    #[error("hot rollback journal requires recovery before backup: {0}")]
    HotJournal(PathBuf),
    #[error("incompatible or unknown build revision: {0}")]
    IncompatibleBuild(String),
    #[error("schema catalog mismatch for role '{role}': {detail}")]
    SchemaCatalogMismatch { role: String, detail: String },
    #[error("sealed history unavailable: {0}")]
    HistoryUnavailable(String),
    #[error("sealed history is fenced: {0}")]
    HistoryFenced(String),
    #[error("lock held: {0}")]
    LockHeld(String),
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn set_private_dir_perms(path: &Path) -> Result<(), BackupError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn set_private_file_perms(path: &Path) -> Result<(), BackupError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn check_private_perms(path: &Path, meta: &fs::Metadata) -> Result<(), BackupError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(BackupError::InvalidSet(
                path.to_path_buf(),
                format!("backup target must not be group/world-accessible (mode {mode:04o})"),
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = (path, meta);
    Ok(())
}

fn check_regular_non_symlink(path: &Path) -> Result<(), BackupError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(BackupError::Symlink(path.to_path_buf()));
    }
    if !meta.is_file() {
        return Err(BackupError::InvalidSet(
            path.to_path_buf(),
            "expected a regular file".to_string(),
        ));
    }
    Ok(())
}

fn sha256_file(path: &Path) -> Result<(u64, String), BackupError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        hasher.update(&buf[..n]);
    }
    Ok((total, hex::encode(hasher.finalize())))
}

/// Computes a deterministic schema fingerprint over `PRAGMA user_version` and `sqlite_master` DDL.
pub fn schema_fingerprint(conn: &Connection) -> Result<String, BackupError> {
    let user_version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    let mut stmt = conn.prepare(
        "SELECT type, name, sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY type, name",
    )?;
    let mut rows = stmt.query([])?;
    let mut hasher = Sha256::new();
    hasher.update(format!("user_version:{user_version}\n").as_bytes());
    while let Some(row) = rows.next()? {
        let kind: String = row.get(0)?;
        let name: String = row.get(1)?;
        let sql: String = row.get(2)?;
        hasher.update(format!("{kind}:{name}:{sql}\n").as_bytes());
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Columns that fresh DDL no longer creates but that nodes created by an earlier build still
/// carry, as `(table, column)`. The catalog ignores them; any other difference refuses.
pub const LEGACY_COLUMNS: &[(&str, &str)] = &[("locator_metadata", "cwd")];

/// C2 structural schema: `user_version`, every schema object, each table column's name, type,
/// notnull, default and pk, and each index's columns, keyed so a difference names its item.
/// Stored SQL text (CHECK, FOREIGN KEY, COLLATE, partial-index predicates) is not compared.
pub type SchemaStructure = BTreeMap<String, String>;

pub fn schema_structure(conn: &Connection) -> Result<SchemaStructure, BackupError> {
    let mut out = SchemaStructure::new();
    let user_version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    out.insert("user_version".into(), user_version.to_string());
    let objects: Vec<(String, String, String)> = conn
        .prepare("SELECT type, name, tbl_name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<Result<_, _>>()?;
    for (kind, name, table) in objects {
        out.insert(format!("{kind} {name}"), format!("on {table}"));
        if kind == "table" {
            let columns: Vec<(String, String, i64, Option<String>, i64)> = conn
                .prepare(
                    "SELECT name, type, \"notnull\", dflt_value, pk FROM pragma_table_info(?1)",
                )?
                .query_map([&name], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                })?
                .collect::<Result<_, _>>()?;
            for (column, ty, notnull, default, pk) in columns {
                if LEGACY_COLUMNS.contains(&(name.as_str(), column.as_str())) {
                    continue;
                }
                out.insert(
                    format!("column {name}.{column}"),
                    format!(
                        "type={} notnull={notnull} default={default:?} pk={pk}",
                        ty.to_uppercase()
                    ),
                );
            }
        } else if kind == "index" {
            let columns: Vec<String> = conn
                .prepare("SELECT seqno, name, \"desc\", coll, key FROM pragma_index_xinfo(?1)")?
                .query_map([&name], |r| {
                    Ok(format!(
                        "{}:{:?}:{}:{:?}:{}",
                        r.get::<_, i64>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, i64>(4)?
                    ))
                })?
                .collect::<Result<_, _>>()?;
            out.insert(format!("index {name} columns"), columns.join(","));
        }
    }
    Ok(out)
}

/// Names the items where `actual` differs from `expected`.
fn structure_diff(expected: &SchemaStructure, actual: &SchemaStructure) -> Vec<String> {
    let keys: BTreeSet<&String> = expected.keys().chain(actual.keys()).collect();
    keys.into_iter()
        .filter_map(|k| match (expected.get(k), actual.get(k)) {
            (Some(e), Some(a)) if e != a => Some(format!("{k}: expected {e}, found {a}")),
            (Some(_), None) => Some(format!("missing {k}")),
            (None, Some(_)) => Some(format!("unexpected {k}")),
            _ => None,
        })
        .collect()
}

/// Maps SQLite `SQLITE_READONLY_ROLLBACK` (extended code 776) from a read-only open/read
/// to `BackupError::HotJournal` (G8: never classify by `-journal` file length).
fn map_hot_journal_err(err: rusqlite::Error, path: &Path) -> BackupError {
    if let rusqlite::Error::SqliteFailure(ffi_err, _) = &err {
        if ffi_err.extended_code == rusqlite::ffi::SQLITE_READONLY_ROLLBACK {
            return BackupError::HotJournal(path.to_path_buf());
        }
    }
    BackupError::Sqlite(err)
}

fn check_sidecars_not_symlink(path: &Path) -> Result<(), BackupError> {
    for suffix in ["-journal", "-wal", "-shm"] {
        let mut os = path.as_os_str().to_os_string();
        os.push(suffix);
        let sidecar = PathBuf::from(os);
        if let Ok(meta) = fs::symlink_metadata(&sidecar) {
            if meta.file_type().is_symlink() {
                return Err(BackupError::Symlink(sidecar));
            }
        }
    }
    Ok(())
}

fn open_readonly_no_init(path: &Path) -> Result<Connection, BackupError> {
    check_regular_non_symlink(path)?;
    check_sidecars_not_symlink(path)?;
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| map_hot_journal_err(e, path))?;
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(|e| map_hot_journal_err(e, path))?;
    Ok(conn)
}

fn check_integrity(conn: &Connection, path: &Path) -> Result<(), BackupError> {
    let result: String = conn.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
    if result != "ok" {
        return Err(BackupError::InvalidSet(
            path.to_path_buf(),
            format!("PRAGMA integrity_check returned '{result}'"),
        ));
    }
    Ok(())
}

fn sync_dir(path: &Path) -> Result<(), BackupError> {
    #[cfg(unix)]
    {
        if let Ok(dir) = File::open(path) {
            let _ = dir.sync_all();
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn open_private_new_file(path: &Path) -> Result<File, BackupError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    set_private_file_perms(path)?;
    Ok(file)
}

fn write_private_synced(path: &Path, bytes: &[u8]) -> Result<(), BackupError> {
    let mut file = open_private_new_file(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

/// Discovers covered state-only SQLite stores, deduplicated by canonical path.
fn collect_sources(
    primary_db: &Path,
    collector_dir: Option<&Path>,
) -> Result<Vec<(String, PathBuf)>, BackupError> {
    if !primary_db.exists() {
        return Err(BackupError::MissingPrimary(primary_db.to_path_buf()));
    }
    check_regular_non_symlink(primary_db)?;

    let mut candidates = vec![("primary".to_string(), primary_db.to_path_buf())];

    let mut observe_os = primary_db.as_os_str().to_os_string();
    observe_os.push(".observe.sqlite");
    let observe_path = PathBuf::from(observe_os);
    if fs::symlink_metadata(&observe_path).is_ok() {
        check_regular_non_symlink(&observe_path)?;
        candidates.push(("observe".to_string(), observe_path));
    }

    if let Some(cdir) = collector_dir {
        let collector_db = cdir.join("collector.sqlite");
        if fs::symlink_metadata(&collector_db).is_ok() {
            check_regular_non_symlink(&collector_db)?;
            candidates.push(("collector".to_string(), collector_db));
        }
    }

    let mut seen = BTreeSet::new();
    let mut deduped = Vec::new();
    for (role, path) in candidates {
        let canonical = fs::canonicalize(&path)?;
        if seen.insert(canonical) {
            deduped.push((role, path));
        }
    }
    Ok(deduped)
}

fn run_online_backup(src: &Connection, dst: &mut Connection) -> Result<(), BackupError> {
    use rusqlite::backup::StepResult;

    const PAGES_PER_STEP: i32 = 256;
    const STEP_PAUSE: Duration = Duration::from_millis(5);
    const MAX_BUSY_RETRIES: usize = 20;

    struct ReadSnapshotGuard<'a> {
        conn: &'a Connection,
        active: bool,
    }

    impl Drop for ReadSnapshotGuard<'_> {
        fn drop(&mut self) {
            if self.active {
                let _ = self.conn.execute_batch("ROLLBACK;");
            }
        }
    }

    // Pin a read snapshot on the source connection so WAL writers cannot reset backup progress.
    let _snapshot = if src.is_autocommit() {
        src.execute_batch("BEGIN; SELECT count(*) FROM sqlite_master;")?;
        ReadSnapshotGuard {
            conn: src,
            active: true,
        }
    } else {
        ReadSnapshotGuard {
            conn: src,
            active: false,
        }
    };

    let backup = rusqlite::backup::Backup::new(src, dst)?;
    let mut busy_retries: usize = 0;

    loop {
        match backup.step(PAGES_PER_STEP) {
            Ok(StepResult::Done) => return Ok(()),
            Ok(StepResult::More) => {
                busy_retries = 0;
                std::thread::sleep(STEP_PAUSE);
            }
            Ok(StepResult::Busy) => {
                busy_retries += 1;
                if busy_retries >= MAX_BUSY_RETRIES {
                    return Err(BackupError::Sqlite(rusqlite::Error::SqliteFailure(
                        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
                        Some("online backup step remained busy".to_string()),
                    )));
                }
                std::thread::sleep(STEP_PAUSE);
            }
            Ok(StepResult::Locked) => {
                busy_retries += 1;
                if busy_retries >= MAX_BUSY_RETRIES {
                    return Err(BackupError::Sqlite(rusqlite::Error::SqliteFailure(
                        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_LOCKED),
                        Some("online backup step remained locked".to_string()),
                    )));
                }
                std::thread::sleep(STEP_PAUSE);
            }
            Ok(_) => {
                return Err(BackupError::Io(io::Error::other(
                    "online backup step returned unexpected StepResult",
                )));
            }
            Err(err)
                if matches!(
                    err.sqlite_error_code(),
                    Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
                ) =>
            {
                busy_retries += 1;
                if busy_retries >= MAX_BUSY_RETRIES {
                    return Err(err.into());
                }
                std::thread::sleep(STEP_PAUSE);
            }
            Err(err) => return Err(err.into()),
        }
    }
}

/// Captures an online, consistent snapshot of the state-only SQLite stores into `dest_dir`.
pub fn backup_to_dir(
    primary_db: &Path,
    collector_dir: Option<&Path>,
    dest_dir: &Path,
) -> Result<BackupManifest, BackupError> {
    if fs::symlink_metadata(dest_dir).is_ok() {
        return Err(BackupError::DestinationExists(dest_dir.to_path_buf()));
    }
    let parent = dest_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let sources = collect_sources(primary_db, collector_dir)?;
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let staging_name = format!(".xmsg-backup-staging-{}-{nonce}", std::process::id());
    let staging = parent.join(staging_name);
    let mut dir_builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        dir_builder.mode(0o700);
    }
    dir_builder.create(&staging)?;
    set_private_dir_perms(&staging)?;

    let result = (|| -> Result<BackupManifest, BackupError> {
        let mut stores = Vec::with_capacity(sources.len());
        for (role, src_path) in &sources {
            let filename = format!("{role}.sqlite");
            let dst_path = staging.join(&filename);
            let started_at_epoch = now_secs();

            {
                let src = open_readonly_no_init(src_path)?;
                let _precreated = open_private_new_file(&dst_path)?;
                let mut dst = Connection::open_with_flags(
                    &dst_path,
                    OpenFlags::SQLITE_OPEN_READ_WRITE
                        | OpenFlags::SQLITE_OPEN_CREATE
                        | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )?;
                set_private_file_perms(&dst_path)?;
                run_online_backup(&src, &mut dst).map_err(|e| match e {
                    BackupError::Sqlite(se) => map_hot_journal_err(se, src_path),
                    other => other,
                })?;
                dst.execute_batch("PRAGMA journal_mode = DELETE;")?;
            }

            let dst_file = File::open(&dst_path)?;
            dst_file.sync_all()?;
            drop(dst_file);

            let ro = open_readonly_no_init(&dst_path)?;
            check_integrity(&ro, &dst_path)?;
            let schema_fp = schema_fingerprint(&ro)?;
            drop(ro);

            let (size_bytes, sha256) = sha256_file(&dst_path)?;
            let finished_at_epoch = now_secs();
            stores.push(StoreEntry {
                role: role.clone(),
                filename,
                schema_fingerprint: schema_fp,
                size_bytes,
                sha256,
                started_at_epoch,
                finished_at_epoch,
            });
        }

        let manifest = BackupManifest {
            format_version: BACKUP_FORMAT_VERSION,
            profile: BACKUP_PROFILE.to_string(),
            xmsg_version: env!("CARGO_PKG_VERSION").to_string(),
            build_revision: option_env!("XMSG_BUILD_REVISION")
                .unwrap_or("unknown")
                .to_string(),
            created_at_epoch: now_secs(),
            stores,
            exclusions: EXCLUDED_ENTRIES.iter().map(|s| (*s).to_string()).collect(),
        };
        let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
        let manifest_path = staging.join(MANIFEST_FILENAME);
        write_private_synced(&manifest_path, &manifest_bytes)?;
        let (_, manifest_sha256) = sha256_file(&manifest_path)?;

        let marker = CompletionMarker {
            format_version: BACKUP_FORMAT_VERSION,
            manifest_sha256,
            completed_at_epoch: now_secs(),
        };
        let marker_bytes = serde_json::to_vec_pretty(&marker)?;
        write_private_synced(&staging.join(COMPLETED_FILENAME), &marker_bytes)?;
        sync_dir(&staging)?;

        fs::rename(&staging, dest_dir)?;
        sync_dir(parent)?;
        Ok(manifest)
    })();

    if result.is_err() {
        let _ = fs::remove_dir_all(&staging);
    }
    result
}

/// Verifies a completed backup set: checks completion marker, manifest, hashes, and read-only SQLite integrity.
pub fn verify_backup_dir(dir: &Path) -> Result<BackupManifest, BackupError> {
    let meta = fs::symlink_metadata(dir).map_err(|_| {
        BackupError::InvalidSet(dir.to_path_buf(), "backup directory does not exist".into())
    })?;
    if meta.file_type().is_symlink() {
        return Err(BackupError::Symlink(dir.to_path_buf()));
    }
    if !meta.is_dir() {
        return Err(BackupError::InvalidSet(
            dir.to_path_buf(),
            "not a directory".into(),
        ));
    }
    check_private_perms(dir, &meta)?;

    let marker_path = dir.join(COMPLETED_FILENAME);
    if fs::symlink_metadata(&marker_path).is_err() {
        return Err(BackupError::InvalidSet(
            dir.to_path_buf(),
            "missing COMPLETED marker (torn or incomplete backup)".into(),
        ));
    }
    check_regular_non_symlink(&marker_path)?;
    let marker: CompletionMarker = serde_json::from_slice(&fs::read(&marker_path)?)?;
    if marker.format_version != BACKUP_FORMAT_VERSION {
        return Err(BackupError::InvalidSet(
            marker_path,
            format!("unsupported format_version {}", marker.format_version),
        ));
    }

    let manifest_path = dir.join(MANIFEST_FILENAME);
    check_regular_non_symlink(&manifest_path)?;
    let (_, actual_manifest_sha) = sha256_file(&manifest_path)?;
    if actual_manifest_sha != marker.manifest_sha256 {
        return Err(BackupError::InvalidSet(
            manifest_path,
            "manifest sha256 mismatch against COMPLETED marker".into(),
        ));
    }
    let manifest: BackupManifest = serde_json::from_slice(&fs::read(&manifest_path)?)?;
    if manifest.format_version != BACKUP_FORMAT_VERSION {
        return Err(BackupError::InvalidSet(
            manifest_path,
            format!("unsupported format_version {}", manifest.format_version),
        ));
    }
    if manifest.profile != BACKUP_PROFILE {
        return Err(BackupError::InvalidSet(
            manifest_path,
            format!("unsupported profile '{}'", manifest.profile),
        ));
    }

    let mut expected_files: BTreeMap<String, &StoreEntry> = BTreeMap::new();
    for store in &manifest.stores {
        if store.filename == MANIFEST_FILENAME
            || store.filename == COMPLETED_FILENAME
            || store.filename.contains('/')
            || store.filename.contains('\\')
            || store.filename == "."
            || store.filename == ".."
        {
            return Err(BackupError::InvalidSet(
                manifest_path,
                format!("invalid store filename '{}'", store.filename),
            ));
        }
        if expected_files
            .insert(store.filename.clone(), store)
            .is_some()
        {
            return Err(BackupError::InvalidSet(
                manifest_path,
                format!("duplicate store filename '{}'", store.filename),
            ));
        }
    }

    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let entry_path = entry.path();
        check_regular_non_symlink(&entry_path)?;
        let entry_meta = fs::symlink_metadata(&entry_path)?;
        check_private_perms(&entry_path, &entry_meta)?;
        if name != MANIFEST_FILENAME
            && name != COMPLETED_FILENAME
            && !expected_files.contains_key(&name)
        {
            return Err(BackupError::InvalidSet(
                entry_path,
                "unexpected file in backup directory".into(),
            ));
        }
    }

    for (filename, entry) in expected_files {
        let store_path = dir.join(&filename);
        check_regular_non_symlink(&store_path)?;
        let (actual_size, actual_sha) = sha256_file(&store_path)?;
        if actual_size != entry.size_bytes {
            return Err(BackupError::InvalidSet(
                store_path,
                format!(
                    "size mismatch: expected {}, got {actual_size}",
                    entry.size_bytes
                ),
            ));
        }
        if actual_sha != entry.sha256 {
            return Err(BackupError::InvalidSet(
                store_path,
                "sha256 mismatch".to_string(),
            ));
        }
        let conn = open_readonly_no_init(&store_path)?;
        check_integrity(&conn, &store_path)?;
        let actual_fp = schema_fingerprint(&conn)?;
        if actual_fp != entry.schema_fingerprint {
            return Err(BackupError::InvalidSet(
                store_path,
                "schema fingerprint mismatch".to_string(),
            ));
        }
    }

    Ok(manifest)
}

/// C2 compiled schema compatibility catalog: the compatible build set and, per role, the
/// permitted structures, each taken from this build's fresh schema on a scratch database.
#[derive(Debug, Clone)]
pub struct SchemaCatalog {
    pub compatible_builds: BTreeSet<String>,
    pub variants: BTreeMap<String, Vec<SchemaStructure>>,
}

impl SchemaCatalog {
    /// Builds the compiled catalog for this binary from fresh scratch schemas.
    pub fn current() -> Result<Self, BackupError> {
        let mut compatible_builds = BTreeSet::new();
        if let Some(rev) = option_env!("XMSG_BUILD_REVISION") {
            if !rev.is_empty() && rev != "unknown" {
                compatible_builds.insert(rev.to_string());
            }
        }

        let mut primary_variants = Vec::new();
        // Fresh primary, with and without enrollment tables.
        for with_enroll in [false, true] {
            let conn = Connection::open_in_memory()?;
            crate::storage::init_db(&conn)?;
            if with_enroll {
                conn.execute_batch(crate::enroll_ca::ENROLL_SCHEMA)?;
            }
            primary_variants.push(schema_structure(&conn)?);
        }

        let conn = Connection::open_in_memory()?;
        conn.execute_batch(crate::observe::SCHEMA)?;
        let observe_variants = vec![schema_structure(&conn)?];

        let conn = Connection::open_in_memory()?;
        crate::observe_collector_store::init_collector_schema_for_catalog(&conn)?;
        let collector_variants = vec![schema_structure(&conn)?];

        let mut variants = BTreeMap::new();
        variants.insert("primary".to_string(), primary_variants);
        variants.insert("observe".to_string(), observe_variants);
        variants.insert("collector".to_string(), collector_variants);

        Ok(Self {
            compatible_builds,
            variants,
        })
    }

    pub fn with_compatible_build(mut self, rev: impl Into<String>) -> Self {
        let rev = rev.into();
        if !rev.is_empty() && rev != "unknown" {
            self.compatible_builds.insert(rev);
        }
        self
    }

    pub fn verify_build_revision(&self, rev: &str) -> Result<(), BackupError> {
        if rev == "unknown" || !self.compatible_builds.contains(rev) {
            return Err(BackupError::IncompatibleBuild(rev.to_string()));
        }
        Ok(())
    }

    /// Checks the manifest's build revision, profile and roles.
    pub fn verify_manifest(&self, manifest: &BackupManifest) -> Result<(), BackupError> {
        self.verify_build_revision(&manifest.build_revision)?;
        if manifest.profile != BACKUP_PROFILE {
            return Err(BackupError::IncompatibleBuild(format!(
                "unsupported profile {}",
                manifest.profile
            )));
        }
        for store in &manifest.stores {
            if !self.variants.contains_key(&store.role) {
                return Err(BackupError::SchemaCatalogMismatch {
                    role: store.role.clone(),
                    detail: "unknown role".into(),
                });
            }
        }
        Ok(())
    }

    /// Requires `conn`'s structure to equal one of the role's permitted structures, naming the
    /// differences from the closest one otherwise.
    pub fn verify_schema(&self, role: &str, conn: &Connection) -> Result<(), BackupError> {
        let mismatch = |detail: String| BackupError::SchemaCatalogMismatch {
            role: role.to_string(),
            detail,
        };
        let allowed = self
            .variants
            .get(role)
            .ok_or_else(|| mismatch("unknown role".into()))?;
        let actual = schema_structure(conn)?;
        let closest = allowed
            .iter()
            .map(|expected| structure_diff(expected, &actual))
            .min_by_key(Vec::len)
            .ok_or_else(|| mismatch("no permitted structure".into()))?;
        if closest.is_empty() {
            Ok(())
        } else {
            Err(mismatch(closest.join("; ")))
        }
    }
}

/// Verifies a backup directory and checks C2 build + schema catalog compatibility.
pub fn verify_backup_for_history(
    dir: &Path,
    catalog: &SchemaCatalog,
) -> Result<BackupManifest, BackupError> {
    let manifest = verify_backup_dir(dir)?;
    catalog.verify_manifest(&manifest)?;
    for store in &manifest.stores {
        let conn = open_readonly_no_init(&dir.join(&store.filename))?;
        catalog.verify_schema(&store.role, &conn)?;
    }
    Ok(manifest)
}

pub mod history {
    use super::*;
    use crate::install_paths::{
        canonicalize_best_effort, check_not_sealed_history_path, reserved_history_namespace,
        ResolveEnv, SEALED_HISTORY_MARKER,
    };
    use crate::runtime_lock::{CaptureLease, MultiRoleLockGuard};
    use clap::Subcommand;
    use std::os::fd::AsRawFd;
    use std::time::Instant;

    pub const XHST_MAGIC: &[u8; 4] = b"XHST";
    pub const XHST_TYPE_SELECTOR: u8 = 1;
    pub const XHST_TYPE_RECEIPT: u8 = 2;
    pub const XHST_VERSION: u8 = 1;

    pub const MAX_RECEIPTS: usize = 4096;
    pub const MAX_RECEIPT_BYTES: usize = 64 * 1024;
    pub const MAX_TOTAL_RECEIPT_BYTES: usize = 16 * 1024 * 1024;
    pub const MAX_COMMITTED_SETS: usize = 64;
    pub const MAX_STORAGE_BYTES: u64 = 64 * 1024 * 1024 * 1024;
    pub const VALIDATION_DEADLINE: Duration = Duration::from_secs(10);

    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Phase {
        Initial = 0,
        ImportPending = 1,
        SealedImportPending = 2,
        Committed = 3,
        RollbackPending = 4,
        RolledBack = 5,
    }

    impl Phase {
        fn from_u8(v: u8) -> Result<Self, BackupError> {
            match v {
                0 => Ok(Self::Initial),
                1 => Ok(Self::ImportPending),
                2 => Ok(Self::SealedImportPending),
                3 => Ok(Self::Committed),
                4 => Ok(Self::RollbackPending),
                5 => Ok(Self::RolledBack),
                other => Err(BackupError::HistoryFenced(format!("unknown phase {other}"))),
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ReceiptMember {
        pub role: String,
        pub basename: String,
        pub size_bytes: u64,
        pub digest: [u8; 32],
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Receipt {
        pub root_id: [u8; 16],
        pub sequence: u64,
        pub predecessor_digest: [u8; 32],
        pub operation_id: String,
        pub set_id: String,
        pub phase: Phase,
        pub manifest_digest: [u8; 32],
        pub members: Vec<ReceiptMember>,
        pub prior_set_id: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Selector {
        pub root_id: [u8; 16],
        pub sequence: u64,
        pub receipt_digest: [u8; 32],
    }

    #[derive(Parser, Debug, Clone)]
    pub struct HistoryArgs {
        #[command(subcommand)]
        pub command: HistoryCommand,
    }

    #[derive(Subcommand, Debug, Clone)]
    pub enum HistoryCommand {
        /// Initialize an empty owner-controlled sealed-history root inside the reserved namespace
        Init { root: PathBuf },
        /// Import a verified backup set into sealed history (never touches active paths)
        Import {
            root: PathBuf,
            #[arg(long = "from")]
            backup_dir: PathBuf,
            #[arg(long = "set-id")]
            set_id: String,
        },
        /// Inspect a committed sealed-history set offline (read-only immutable)
        Inspect {
            root: PathBuf,
            #[arg(long = "set-id")]
            set_id: String,
        },
        /// Resume or roll back an interrupted history publication
        Resume { root: PathBuf },
    }

    fn put_str(buf: &mut Vec<u8>, s: &str) -> Result<(), BackupError> {
        let len = u32::try_from(s.len())
            .map_err(|_| BackupError::HistoryFenced("string exceeds u32".into()))?;
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(s.as_bytes());
        Ok(())
    }

    fn take<'a>(cur: &mut &'a [u8], n: usize) -> Result<&'a [u8], BackupError> {
        if cur.len() < n {
            return Err(BackupError::HistoryFenced("truncated XHST record".into()));
        }
        let (head, tail) = cur.split_at(n);
        *cur = tail;
        Ok(head)
    }

    fn take_u32(cur: &mut &[u8]) -> Result<u32, BackupError> {
        let b = take(cur, 4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn take_u64(cur: &mut &[u8]) -> Result<u64, BackupError> {
        let b = take(cur, 8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn take_str(cur: &mut &[u8]) -> Result<String, BackupError> {
        let len = take_u32(cur)? as usize;
        let bytes = take(cur, len)?;
        String::from_utf8(bytes.to_vec())
            .map_err(|_| BackupError::HistoryFenced("invalid UTF-8 in XHST record".into()))
    }

    fn encode_selector(sel: &Selector) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 1 + 1 + 16 + 8 + 32);
        out.extend_from_slice(XHST_MAGIC);
        out.push(XHST_TYPE_SELECTOR);
        out.push(XHST_VERSION);
        out.extend_from_slice(&sel.root_id);
        out.extend_from_slice(&sel.sequence.to_be_bytes());
        out.extend_from_slice(&sel.receipt_digest);
        out
    }

    fn decode_selector(bytes: &[u8]) -> Result<Selector, BackupError> {
        let mut cur = bytes;
        if take(&mut cur, 4)? != XHST_MAGIC {
            return Err(BackupError::HistoryFenced("bad XHST selector magic".into()));
        }
        let ty = take(&mut cur, 1)?[0];
        let ver = take(&mut cur, 1)?[0];
        if ty != XHST_TYPE_SELECTOR || ver != XHST_VERSION {
            return Err(BackupError::HistoryFenced(
                "bad XHST selector header".into(),
            ));
        }
        let root_id: [u8; 16] = take(&mut cur, 16)?
            .try_into()
            .map_err(|_| BackupError::HistoryFenced("bad root_id".into()))?;
        let sequence = take_u64(&mut cur)?;
        let receipt_digest: [u8; 32] = take(&mut cur, 32)?
            .try_into()
            .map_err(|_| BackupError::HistoryFenced("bad receipt_digest".into()))?;
        if !cur.is_empty() {
            return Err(BackupError::HistoryFenced(
                "trailing bytes in selector".into(),
            ));
        }
        Ok(Selector {
            root_id,
            sequence,
            receipt_digest,
        })
    }

    fn encode_receipt(r: &Receipt) -> Result<Vec<u8>, BackupError> {
        let mut out = Vec::new();
        out.extend_from_slice(XHST_MAGIC);
        out.push(XHST_TYPE_RECEIPT);
        out.push(XHST_VERSION);
        out.extend_from_slice(&r.root_id);
        out.extend_from_slice(&r.sequence.to_be_bytes());
        out.extend_from_slice(&r.predecessor_digest);
        put_str(&mut out, &r.operation_id)?;
        put_str(&mut out, &r.set_id)?;
        out.push(r.phase as u8);
        out.extend_from_slice(&r.manifest_digest);
        let count = u32::try_from(r.members.len())
            .map_err(|_| BackupError::HistoryFenced("member count overflow".into()))?;
        out.extend_from_slice(&count.to_be_bytes());
        for m in &r.members {
            put_str(&mut out, &m.role)?;
            put_str(&mut out, &m.basename)?;
            out.extend_from_slice(&m.size_bytes.to_be_bytes());
            out.extend_from_slice(&m.digest);
        }
        match &r.prior_set_id {
            Some(prior) => {
                out.push(1);
                put_str(&mut out, prior)?;
            }
            None => out.push(0),
        }
        if out.len() > MAX_RECEIPT_BYTES {
            return Err(BackupError::HistoryFenced("receipt exceeds 64 KiB".into()));
        }
        Ok(out)
    }

    fn decode_receipt(bytes: &[u8]) -> Result<Receipt, BackupError> {
        if bytes.len() > MAX_RECEIPT_BYTES {
            return Err(BackupError::HistoryFenced("receipt exceeds 64 KiB".into()));
        }
        let mut cur = bytes;
        if take(&mut cur, 4)? != XHST_MAGIC {
            return Err(BackupError::HistoryFenced("bad XHST receipt magic".into()));
        }
        let ty = take(&mut cur, 1)?[0];
        let ver = take(&mut cur, 1)?[0];
        if ty != XHST_TYPE_RECEIPT || ver != XHST_VERSION {
            return Err(BackupError::HistoryFenced("bad XHST receipt header".into()));
        }
        let root_id: [u8; 16] = take(&mut cur, 16)?
            .try_into()
            .map_err(|_| BackupError::HistoryFenced("bad root_id".into()))?;
        let sequence = take_u64(&mut cur)?;
        let predecessor_digest: [u8; 32] = take(&mut cur, 32)?
            .try_into()
            .map_err(|_| BackupError::HistoryFenced("bad predecessor_digest".into()))?;
        let operation_id = take_str(&mut cur)?;
        let set_id = take_str(&mut cur)?;
        let phase = Phase::from_u8(take(&mut cur, 1)?[0])?;
        let manifest_digest: [u8; 32] = take(&mut cur, 32)?
            .try_into()
            .map_err(|_| BackupError::HistoryFenced("bad manifest_digest".into()))?;
        let count = take_u32(&mut cur)? as usize;
        let mut members = Vec::with_capacity(count.min(16));
        for _ in 0..count {
            let role = take_str(&mut cur)?;
            let basename = take_str(&mut cur)?;
            if basename.contains('/') || basename.contains('\\') || basename == ".." {
                return Err(BackupError::HistoryFenced("invalid member basename".into()));
            }
            let size_bytes = take_u64(&mut cur)?;
            let digest: [u8; 32] = take(&mut cur, 32)?
                .try_into()
                .map_err(|_| BackupError::HistoryFenced("bad member digest".into()))?;
            members.push(ReceiptMember {
                role,
                basename,
                size_bytes,
                digest,
            });
        }
        let prior_flag = take(&mut cur, 1)?[0];
        let prior_set_id = match prior_flag {
            0 => None,
            1 => Some(take_str(&mut cur)?),
            other => {
                return Err(BackupError::HistoryFenced(format!(
                    "bad presence flag {other}"
                )));
            }
        };
        if !cur.is_empty() {
            return Err(BackupError::HistoryFenced(
                "trailing bytes in receipt".into(),
            ));
        }
        Ok(Receipt {
            root_id,
            sequence,
            predecessor_digest,
            operation_id,
            set_id,
            phase,
            manifest_digest,
            members,
            prior_set_id,
        })
    }

    fn receipt_filename(seq: u64) -> String {
        format!("{seq:020}.receipt")
    }

    fn ensure_root_in_namespace(root: &Path, env: &ResolveEnv<'_>) -> Result<PathBuf, BackupError> {
        let Some(ns) = reserved_history_namespace(env) else {
            return Err(BackupError::HistoryUnavailable(
                "account home is unavailable for current UID".into(),
            ));
        };
        let canon_ns = canonicalize_best_effort(&ns)?;
        let canon_root = canonicalize_best_effort(root)?;
        if !canon_root.starts_with(&canon_ns) || canon_root == canon_ns {
            return Err(BackupError::HistoryUnavailable(format!(
                "history root {} must be inside reserved namespace {}",
                root.display(),
                canon_ns.display()
            )));
        }
        Ok(canon_root)
    }

    struct HistoryLock(#[allow(dead_code)] File);

    #[cfg(unix)]
    impl Drop for HistoryLock {
        fn drop(&mut self) {
            // Unlock the open file description before closing the fd so a concurrent pre-exec fork()
            // cannot keep the flock held past drop().
            unsafe {
                let _ = libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
            }
        }
    }

    fn acquire_history_lock(
        marker_dir: &Path,
        exclusive: bool,
    ) -> Result<HistoryLock, BackupError> {
        let lock_path = marker_dir.join("history.lock");
        let mut opts = OpenOptions::new();
        opts.read(true).write(exclusive).create(exclusive);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        let file = opts.open(&lock_path)?;
        #[cfg(unix)]
        {
            let op = if exclusive {
                libc::LOCK_EX | libc::LOCK_NB
            } else {
                libc::LOCK_SH | libc::LOCK_NB
            };
            let rc = unsafe { libc::flock(file.as_raw_fd(), op) };
            if rc != 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.raw_os_error() == Some(libc::EWOULDBLOCK)
                    || err.raw_os_error() == Some(libc::EAGAIN)
                {
                    return Err(BackupError::LockHeld(lock_path.display().to_string()));
                }
                return Err(BackupError::Io(err));
            }
        }
        Ok(HistoryLock(file))
    }

    fn write_receipt_no_replace(
        marker_dir: &Path,
        receipt: &Receipt,
    ) -> Result<[u8; 32], BackupError> {
        let bytes = encode_receipt(receipt)?;
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        let final_path = marker_dir.join(receipt_filename(receipt.sequence));
        if fs::symlink_metadata(&final_path).is_ok() {
            return Err(BackupError::HistoryFenced(format!(
                "receipt {} already exists",
                final_path.display()
            )));
        }
        let tmp_path = marker_dir.join(format!(".tmp-{}.receipt", std::process::id()));
        let _ = fs::remove_file(&tmp_path);
        write_private_synced(&tmp_path, &bytes)?;
        #[cfg(unix)]
        {
            let rc = unsafe {
                let c_src = std::ffi::CString::new(tmp_path.as_os_str().as_encoded_bytes())
                    .map_err(|_| BackupError::HistoryFenced("nul byte in path".into()))?;
                let c_dst = std::ffi::CString::new(final_path.as_os_str().as_encoded_bytes())
                    .map_err(|_| BackupError::HistoryFenced("nul byte in path".into()))?;
                libc::link(c_src.as_ptr(), c_dst.as_ptr())
            };
            let _ = fs::remove_file(&tmp_path);
            if rc != 0 {
                return Err(BackupError::Io(io::Error::last_os_error()));
            }
        }
        #[cfg(not(unix))]
        fs::rename(&tmp_path, &final_path)?;
        sync_dir(marker_dir)?;
        Ok(digest)
    }

    fn update_selector(marker_dir: &Path, sel: &Selector) -> Result<(), BackupError> {
        let bytes = encode_selector(sel);
        let tmp_path = marker_dir.join(format!(".tmp-{}.selector", std::process::id()));
        let _ = fs::remove_file(&tmp_path);
        write_private_synced(&tmp_path, &bytes)?;
        fs::rename(&tmp_path, marker_dir.join("selector"))?;
        sync_dir(marker_dir)?;
        Ok(())
    }

    type ValidatedChain = (Selector, Vec<(Receipt, [u8; 32])>);
    type ChainWithNext = (
        Selector,
        Vec<(Receipt, [u8; 32])>,
        Option<(Receipt, [u8; 32])>,
    );

    /// Validates the selected chain and returns it with an intact, linked receipt published
    /// past the selector (an interrupted transition), if one exists.
    fn read_chain(marker_dir: &Path) -> Result<ChainWithNext, BackupError> {
        let deadline = Instant::now() + VALIDATION_DEADLINE;
        let sel_path = marker_dir.join("selector");
        check_regular_non_symlink(&sel_path)?;
        let sel = decode_selector(&fs::read(&sel_path)?)?;
        let mut total_bytes: usize = 0;
        let mut chain = Vec::new();
        let mut next = None;
        let mut prev_digest = [0u8; 32];
        for seq in 0..=sel.sequence + 1 {
            if Instant::now() > deadline || chain.len() >= MAX_RECEIPTS {
                return Err(BackupError::HistoryFenced(
                    "receipt chain exceeded ceiling or deadline".into(),
                ));
            }
            let rpath = marker_dir.join(receipt_filename(seq));
            if seq > sel.sequence {
                if prev_digest != sel.receipt_digest {
                    return Err(BackupError::HistoryFenced(
                        "selector digest does not match highest receipt".into(),
                    ));
                }
                if fs::symlink_metadata(&rpath).is_err() {
                    break;
                }
                if fs::symlink_metadata(marker_dir.join(receipt_filename(seq + 1))).is_ok() {
                    return Err(BackupError::HistoryFenced(
                        "more than one receipt present past selector".into(),
                    ));
                }
            }
            check_regular_non_symlink(&rpath)?;
            let bytes = fs::read(&rpath)?;
            total_bytes = total_bytes.saturating_add(bytes.len());
            if total_bytes > MAX_TOTAL_RECEIPT_BYTES {
                return Err(BackupError::HistoryFenced(
                    "total receipt bytes exceed 16 MiB".into(),
                ));
            }
            let r = decode_receipt(&bytes)?;
            if r.root_id != sel.root_id || r.sequence != seq || r.predecessor_digest != prev_digest
            {
                return Err(BackupError::HistoryFenced(
                    "receipt chain linkage mismatch".into(),
                ));
            }
            let digest: [u8; 32] = Sha256::digest(&bytes).into();
            prev_digest = digest;
            if seq > sel.sequence {
                next = Some((r, digest));
            } else {
                chain.push((r, digest));
            }
        }
        Ok((sel, chain, next))
    }

    /// Validates the chain for readers and importers: an interrupted transition fences the root.
    fn validate_chain(marker_dir: &Path) -> Result<ValidatedChain, BackupError> {
        let (sel, chain, next) = read_chain(marker_dir)?;
        if next.is_some() {
            return Err(BackupError::HistoryFenced(
                "uncommitted next receipt present past selector; run `xmsg history resume`".into(),
            ));
        }
        Ok((sel, chain))
    }

    /// A durable step of a history publication, reported to the import hook.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum HistoryStep {
        /// The next receipt is published; the selector still names its predecessor.
        ReceiptPublished(Phase),
        /// The selector names the receipt for this phase.
        SelectorUpdated(Phase),
        /// Every member is placed and synced under `sets/<set_id>/`.
        MembersPlaced,
    }

    type StepHook<'a> = &'a mut dyn FnMut(HistoryStep) -> Result<(), BackupError>;

    fn is_pending(phase: Phase) -> bool {
        matches!(
            phase,
            Phase::ImportPending | Phase::SealedImportPending | Phase::RollbackPending
        )
    }

    /// Publishes `template` at `phase` as the next receipt, then moves the selector to it.
    fn advance(
        marker_dir: &Path,
        sel: &mut Selector,
        template: &Receipt,
        phase: Phase,
        hook: StepHook<'_>,
    ) -> Result<Receipt, BackupError> {
        let rec = Receipt {
            root_id: sel.root_id,
            sequence: sel.sequence + 1,
            predecessor_digest: sel.receipt_digest,
            phase,
            ..template.clone()
        };
        let digest = write_receipt_no_replace(marker_dir, &rec)?;
        hook(HistoryStep::ReceiptPublished(phase))?;
        *sel = Selector {
            root_id: sel.root_id,
            sequence: rec.sequence,
            receipt_digest: digest,
        };
        update_selector(marker_dir, sel)?;
        hook(HistoryStep::SelectorUpdated(phase))?;
        Ok(rec)
    }

    /// Checks every member in `set_dir` against the receipt's size and digest.
    fn check_placed(set_dir: &Path, members: &[ReceiptMember]) -> Result<(), BackupError> {
        for m in members {
            let p = set_dir.join(&m.basename);
            check_regular_non_symlink(&p)?;
            let (size, sha_hex) = sha256_file(&p)?;
            if size != m.size_bytes || sha_hex != hex::encode(m.digest) {
                return Err(BackupError::HistoryFenced(format!(
                    "sealed member '{}' does not match its receipt",
                    m.basename
                )));
            }
        }
        Ok(())
    }

    /// Initializes an empty sealed-history root inside the reserved namespace.
    pub fn init_history_root(root: &Path, env: &ResolveEnv<'_>) -> Result<(), BackupError> {
        let canon_root = ensure_root_in_namespace(root, env)?;
        let marker_dir = canon_root.join(SEALED_HISTORY_MARKER);
        if fs::symlink_metadata(&marker_dir).is_ok() {
            return Err(BackupError::DestinationExists(marker_dir));
        }
        fs::create_dir_all(&canon_root)?;
        set_private_dir_perms(&canon_root)?;
        fs::create_dir(&marker_dir)?;
        set_private_dir_perms(&marker_dir)?;
        fs::create_dir_all(canon_root.join("sets"))?;
        set_private_dir_perms(&canon_root.join("sets"))?;

        let _lock = acquire_history_lock(&marker_dir, true)?;
        let mut root_id = [0u8; 16];
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seed = Sha256::digest(format!("{}:{}", std::process::id(), nanos).as_bytes());
        root_id.copy_from_slice(&seed[..16]);

        let r0 = Receipt {
            root_id,
            sequence: 0,
            predecessor_digest: [0u8; 32],
            operation_id: String::new(),
            set_id: String::new(),
            phase: Phase::Initial,
            manifest_digest: [0u8; 32],
            members: Vec::new(),
            prior_set_id: None,
        };
        let d0 = write_receipt_no_replace(&marker_dir, &r0)?;
        update_selector(
            &marker_dir,
            &Selector {
                root_id,
                sequence: 0,
                receipt_digest: d0,
            },
        )?;
        Ok(())
    }

    fn sealed_basename(role: &str) -> Result<&'static str, BackupError> {
        match role {
            "primary" => Ok("primary.history"),
            "observe" => Ok("observe.history"),
            "collector" => Ok("collector.history"),
            other => Err(BackupError::HistoryFenced(format!(
                "unsupported history role '{other}'"
            ))),
        }
    }

    /// Imports a verified backup directory into `<root>/sets/<set_id>/` (never touches active paths).
    pub fn import_backup_to_history(
        root: &Path,
        backup_dir: &Path,
        set_id: &str,
        catalog: &SchemaCatalog,
        env: &ResolveEnv<'_>,
    ) -> Result<BackupManifest, BackupError> {
        import_backup_to_history_with(root, backup_dir, set_id, catalog, env, &mut |_| Ok(()))
    }

    /// [`import_backup_to_history`], reporting each durable step to `hook`. An `Err` from the
    /// hook stops the import where it stands, as a crash at that step would.
    #[doc(hidden)]
    pub fn import_backup_to_history_with(
        root: &Path,
        backup_dir: &Path,
        set_id: &str,
        catalog: &SchemaCatalog,
        env: &ResolveEnv<'_>,
        hook: StepHook<'_>,
    ) -> Result<BackupManifest, BackupError> {
        if set_id.is_empty()
            || set_id.contains('/')
            || set_id.contains('\\')
            || set_id == "."
            || set_id == ".."
        {
            return Err(BackupError::HistoryFenced("invalid set_id".into()));
        }
        let canon_root = ensure_root_in_namespace(root, env)?;
        let marker_dir = canon_root.join(SEALED_HISTORY_MARKER);
        if fs::symlink_metadata(&marker_dir).is_err() {
            return Err(BackupError::HistoryFenced(
                "missing .xmsg-history marker in root".into(),
            ));
        }
        let _lock = acquire_history_lock(&marker_dir, true)?;
        let (mut sel, chain) = validate_chain(&marker_dir)?;
        let last = &chain.last().expect("chain non-empty").0;
        if is_pending(last.phase) {
            return Err(BackupError::HistoryFenced(format!(
                "publication of set '{}' was interrupted; run `xmsg history resume` first",
                last.set_id
            )));
        }

        let committed_sets: BTreeSet<&str> = chain
            .iter()
            .filter(|(r, _)| r.phase == Phase::Committed)
            .map(|(r, _)| r.set_id.as_str())
            .collect();
        if committed_sets.contains(set_id) {
            return Err(BackupError::DestinationExists(
                canon_root.join("sets").join(set_id),
            ));
        }
        if committed_sets.len() >= MAX_COMMITTED_SETS {
            return Err(BackupError::HistoryFenced(
                "committed set ceiling (64) reached".into(),
            ));
        }

        let manifest = verify_backup_for_history(backup_dir, catalog)?;
        let manifest_digest: [u8; 32] =
            Sha256::digest(&fs::read(backup_dir.join(MANIFEST_FILENAME))?).into();

        let set_dir = canon_root.join("sets").join(set_id);
        if fs::symlink_metadata(&set_dir).is_ok() {
            return Err(BackupError::DestinationExists(set_dir));
        }

        // The member map comes from the verified manifest; the bytes sealed must match it.
        let mut members = Vec::new();
        for store in &manifest.stores {
            let digest: [u8; 32] = hex::decode(&store.sha256)
                .ok()
                .and_then(|d| d.try_into().ok())
                .ok_or_else(|| {
                    BackupError::InvalidSet(backup_dir.to_path_buf(), "bad member sha256".into())
                })?;
            members.push(ReceiptMember {
                role: store.role.clone(),
                basename: sealed_basename(&store.role)?.to_string(),
                size_bytes: store.size_bytes,
                digest,
            });
        }
        members.sort_by(|a, b| a.role.cmp(&b.role).then(a.basename.cmp(&b.basename)));

        let prior_set_id = chain
            .iter()
            .rev()
            .find(|(r, _)| r.phase == Phase::Committed)
            .map(|(r, _)| r.set_id.clone());
        let intent = Receipt {
            root_id: sel.root_id,
            sequence: 0,
            predecessor_digest: [0u8; 32],
            operation_id: format!("import-{set_id}"),
            set_id: set_id.to_string(),
            phase: Phase::ImportPending,
            manifest_digest,
            members: members.clone(),
            prior_set_id,
        };
        // r3 Stage 3: the complete set map is durable before any member becomes visible.
        advance(&marker_dir, &mut sel, &intent, Phase::ImportPending, hook)?;

        fs::create_dir(&set_dir)?;
        set_private_dir_perms(&set_dir)?;
        for store in &manifest.stores {
            let member = members
                .iter()
                .find(|m| m.role == store.role)
                .expect("member map built from these stores");
            let src_file = backup_dir.join(&store.filename);
            let bytes = fs::read(&src_file)?;
            let digest: [u8; 32] = Sha256::digest(&bytes).into();
            if bytes.len() as u64 != member.size_bytes || digest != member.digest {
                return Err(BackupError::InvalidSet(
                    src_file,
                    "member bytes do not match the verified manifest; nothing was sealed, run \
                     `xmsg history resume` to roll the publication back"
                        .into(),
                ));
            }
            let dst_file = set_dir.join(&member.basename);
            let mut f = open_private_new_file(&dst_file)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&dst_file, fs::Permissions::from_mode(0o400))?;
            }
        }
        sync_dir(&set_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&set_dir, fs::Permissions::from_mode(0o500))?;
        }
        sync_dir(&canon_root.join("sets"))?;
        hook(HistoryStep::MembersPlaced)?;

        check_placed(&set_dir, &members)?;
        advance(
            &marker_dir,
            &mut sel,
            &intent,
            Phase::SealedImportPending,
            hook,
        )?;
        advance(&marker_dir, &mut sel, &intent, Phase::Committed, hook)?;

        Ok(manifest)
    }

    #[derive(Debug, Clone)]
    pub struct InspectedSet {
        pub set_id: String,
        pub root_id: [u8; 16],
        pub members: Vec<ReceiptMember>,
    }

    /// Inspects a committed sealed-history set offline (read-only + immutable SQLite open).
    pub fn inspect_history(
        root: &Path,
        set_id: &str,
        env: &ResolveEnv<'_>,
    ) -> Result<InspectedSet, BackupError> {
        let canon_root = ensure_root_in_namespace(root, env)?;
        let marker_dir = canon_root.join(SEALED_HISTORY_MARKER);
        let _lock = acquire_history_lock(&marker_dir, false)?;
        let (sel, chain) = validate_chain(&marker_dir)?;

        let committed = chain
            .iter()
            .rev()
            .find(|(r, _)| r.set_id == set_id && r.phase == Phase::Committed)
            .map(|(r, _)| r.clone())
            .ok_or_else(|| {
                BackupError::HistoryFenced(format!("set '{set_id}' is not committed"))
            })?;

        let set_dir = canon_root.join("sets").join(set_id);
        for m in &committed.members {
            let p = set_dir.join(&m.basename);
            check_regular_non_symlink(&p)?;
            let (_, sha_hex) = sha256_file(&p)?;
            if sha_hex != hex::encode(m.digest) {
                return Err(BackupError::HistoryFenced(format!(
                    "sealed member '{}' digest mismatch",
                    m.basename
                )));
            }
            let uri = format!("file:{}?immutable=1", p.display());
            let conn = Connection::open_with_flags(
                uri,
                OpenFlags::SQLITE_OPEN_READ_ONLY
                    | OpenFlags::SQLITE_OPEN_URI
                    | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            check_integrity(&conn, &p)?;
        }

        Ok(InspectedSet {
            set_id: set_id.to_string(),
            root_id: sel.root_id,
            members: committed.members,
        })
    }

    /// Checks that `next`, published past the selector, legally follows `last` and that the
    /// objects its phase describes are in place, so resume can select it.
    fn check_adoptable(
        canon_root: &Path,
        chain: &[(Receipt, [u8; 32])],
        next: &Receipt,
    ) -> Result<(), BackupError> {
        let last = &chain.last().expect("chain non-empty").0;
        let same_op = next.set_id == last.set_id
            && next.operation_id == last.operation_id
            && next.manifest_digest == last.manifest_digest
            && next.members == last.members
            && next.prior_set_id == last.prior_set_id;
        let legal = match (last.phase, next.phase) {
            (Phase::Initial | Phase::Committed | Phase::RolledBack, Phase::ImportPending) => true,
            (Phase::ImportPending, Phase::SealedImportPending | Phase::RollbackPending)
            | (Phase::SealedImportPending, Phase::Committed | Phase::RollbackPending)
            | (Phase::RollbackPending, Phase::RolledBack) => same_op,
            _ => false,
        };
        if !legal {
            return Err(BackupError::HistoryFenced(format!(
                "receipt past selector ({:?} after {:?}) is not a legal successor",
                next.phase, last.phase
            )));
        }
        let set_dir = canon_root.join("sets").join(&next.set_id);
        // A new import names an uncommitted set the importer would have accepted: its own
        // operation ID, and nothing yet in sets/ (the pending receipt precedes placement).
        if next.phase == Phase::ImportPending
            && (chain
                .iter()
                .any(|(r, _)| r.phase == Phase::Committed && r.set_id == next.set_id)
                || fs::symlink_metadata(&set_dir).is_ok()
                || next.operation_id != format!("import-{}", next.set_id))
        {
            return Err(BackupError::HistoryFenced(format!(
                "import-pending receipt past selector for set '{}' is not one the importer writes",
                next.set_id
            )));
        }
        match next.phase {
            Phase::SealedImportPending | Phase::Committed => check_placed(&set_dir, &next.members),
            Phase::RolledBack if fs::symlink_metadata(&set_dir).is_ok() => Err(
                BackupError::HistoryFenced("rolled-back set is still in sets/".into()),
            ),
            _ => Ok(()),
        }
    }

    /// Resumes or rolls back an interrupted history publication.
    pub fn resume_history(root: &Path, env: &ResolveEnv<'_>) -> Result<Phase, BackupError> {
        let canon_root = ensure_root_in_namespace(root, env)?;
        let marker_dir = canon_root.join(SEALED_HISTORY_MARKER);
        let _lock = acquire_history_lock(&marker_dir, true)?;
        let (mut sel, chain, next) = read_chain(&marker_dir)?;
        let mut last = chain.last().expect("chain non-empty").0.clone();
        // An intact next receipt with the selector on its predecessor: validate and adopt it.
        if let Some((next, digest)) = next {
            check_adoptable(&canon_root, &chain, &next)?;
            sel = Selector {
                root_id: sel.root_id,
                sequence: next.sequence,
                receipt_digest: digest,
            };
            update_selector(&marker_dir, &sel)?;
            last = next;
        }
        if !is_pending(last.phase) {
            return Ok(last.phase);
        }
        let nop: StepHook<'_> = &mut |_| Ok(());
        let rollback_seq = if last.phase == Phase::RollbackPending {
            last.sequence
        } else {
            advance(&marker_dir, &mut sel, &last, Phase::RollbackPending, nop)?.sequence
        };
        // Move the uncommitted objects out of sets/ into retained scratch before RolledBack.
        let sets = canon_root.join("sets");
        let set_dir = sets.join(&last.set_id);
        if let Ok(meta) = fs::symlink_metadata(&set_dir) {
            if !meta.is_dir() {
                return Err(BackupError::HistoryFenced(format!(
                    "{} is not a directory",
                    set_dir.display()
                )));
            }
            let retained = canon_root.join("rolled-back");
            if fs::symlink_metadata(&retained).is_err() {
                fs::create_dir(&retained)?;
                set_private_dir_perms(&retained)?;
            }
            let dest = retained.join(format!("{}.{rollback_seq}", last.set_id));
            if fs::symlink_metadata(&dest).is_ok() {
                return Err(BackupError::DestinationExists(dest));
            }
            // Moving a directory to a new parent needs write permission on it.
            set_private_dir_perms(&set_dir)?;
            fs::rename(&set_dir, &dest)?;
            sync_dir(&retained)?;
            sync_dir(&sets)?;
        }
        advance(&marker_dir, &mut sel, &last, Phase::RolledBack, nop)?;
        Ok(Phase::RolledBack)
    }

    /// Enrolls a source store's `CaptureLease` using canonical non-blocking multi-role lock order
    /// (`serve.lock` -> `authority.lock` -> collector `CaptureLease`, F3).
    pub fn enroll_source_capture_lease(
        state_root: Option<&Path>,
        collector_dir: Option<&Path>,
        store_path: &Path,
    ) -> Result<CaptureLease, BackupError> {
        let _guards = MultiRoleLockGuard::try_acquire(state_root, collector_dir)
            .map_err(|e| BackupError::LockHeld(e.to_string()))?;
        CaptureLease::try_acquire_exclusive(store_path)
            .map_err(|e| BackupError::LockHeld(e.to_string()))
    }

    /// Runs the `xmsg history` CLI subcommands.
    pub fn run_cli(args: HistoryArgs) -> Result<(), BackupError> {
        let lookup = crate::install_paths::SystemHomeLookup;
        let env = ResolveEnv::from_process(&lookup);
        match args.command {
            HistoryCommand::Init { root } => {
                init_history_root(&root, &env)?;
                println!("history root initialized: {}", root.display());
            }
            HistoryCommand::Import {
                root,
                backup_dir,
                set_id,
            } => {
                let catalog = SchemaCatalog::current()?;
                let manifest =
                    import_backup_to_history(&root, &backup_dir, &set_id, &catalog, &env)?;
                println!(
                    "history imported: set={} stores={}",
                    set_id,
                    manifest.stores.len()
                );
            }
            HistoryCommand::Inspect { root, set_id } => {
                let inspected = inspect_history(&root, &set_id, &env)?;
                println!(
                    "history inspected: set={} members={}",
                    inspected.set_id,
                    inspected.members.len()
                );
            }
            HistoryCommand::Resume { root } => {
                let phase = resume_history(&root, &env)?;
                println!("history resumed: phase={phase:?}");
            }
        }
        Ok(())
    }

    /// Helper for `main.rs` C3 pre-CA / pre-lock check on raw CLI paths.
    pub fn check_raw_paths_not_sealed(
        paths: &[Option<&Path>],
        env: &ResolveEnv<'_>,
    ) -> Result<(), crate::install_paths::InstallError> {
        for p in paths.iter().flatten() {
            let expanded = crate::install_paths::expand_explicit_path(p, env)?;
            check_not_sealed_history_path(&expanded, env)?;
        }
        Ok(())
    }
}
