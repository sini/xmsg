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

fn open_readonly_no_init(path: &Path) -> Result<Connection, BackupError> {
    check_regular_non_symlink(path)?;
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(Duration::from_secs(5))?;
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
    const MAX_RESTARTS: usize = 4;
    const FINAL_STEP_RETRIES: usize = 10;

    let backup = rusqlite::backup::Backup::new(src, dst)?;
    let mut prev_remaining: Option<i32> = None;
    let mut restarts: usize = 0;

    loop {
        match backup.step(PAGES_PER_STEP) {
            Ok(StepResult::Done) => return Ok(()),
            Ok(StepResult::Busy | StepResult::Locked) => {
                restarts += 1;
                if restarts >= MAX_RESTARTS {
                    break;
                }
                std::thread::sleep(STEP_PAUSE);
            }
            Ok(StepResult::More) => {
                let remaining = backup.progress().remaining;
                if prev_remaining.is_some_and(|prev| remaining >= prev) {
                    restarts += 1;
                    if restarts >= MAX_RESTARTS {
                        break;
                    }
                }
                prev_remaining = Some(remaining);
                std::thread::sleep(STEP_PAUSE);
            }
            Ok(_) => {
                restarts += 1;
                if restarts >= MAX_RESTARTS {
                    break;
                }
                std::thread::sleep(STEP_PAUSE);
            }
            Err(err)
                if matches!(
                    err.sqlite_error_code(),
                    Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
                ) =>
            {
                restarts += 1;
                if restarts >= MAX_RESTARTS {
                    break;
                }
                std::thread::sleep(STEP_PAUSE);
            }
            Err(err) => return Err(err.into()),
        }
    }

    // Finish remaining pages in one atomic step so sustained writes cannot livelock progress.
    for attempt in 0..FINAL_STEP_RETRIES {
        match backup.step(-1)? {
            StepResult::Done => return Ok(()),
            StepResult::Busy | StepResult::Locked if attempt + 1 < FINAL_STEP_RETRIES => {
                std::thread::sleep(STEP_PAUSE);
            }
            StepResult::Busy => {
                return Err(BackupError::Sqlite(rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
                    Some("online backup final step remained busy".to_string()),
                )));
            }
            StepResult::Locked => {
                return Err(BackupError::Sqlite(rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_LOCKED),
                    Some("online backup final step remained locked".to_string()),
                )));
            }
            StepResult::More => {
                return Err(BackupError::Io(io::Error::other(
                    "online backup final step(-1) returned StepResult::More",
                )));
            }
            _ => {
                return Err(BackupError::Io(io::Error::other(
                    "online backup final step(-1) returned unexpected StepResult",
                )));
            }
        }
    }

    unreachable!("FINAL_STEP_RETRIES loop always returns")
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
                run_online_backup(&src, &mut dst)?;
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
