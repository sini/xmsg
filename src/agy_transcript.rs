//! Node-local projection of a registered Antigravity CLI conversation.

use std::ffi::CString;
use std::fmt::Write as _;
use std::mem::MaybeUninit;
use std::os::fd::AsRawFd;
use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, Transaction};
use sha2::{Digest, Sha256};

use crate::agy::{is_agy_session_alive, AgyConfig, AgyStore};
pub use crate::transcript::{Event, EventKind, Page, ReadError, Role, TextField};
use crate::transcript::{Pager, Record, Source, PAGE_RECORDS, RECORD_BYTES, WINDOW_BYTES};
use crate::transcript_fs::{open_owned_directory, PROJECT_PATH_BYTES};

mod step;

const BUSY_TIMEOUT: Duration = Duration::from_millis(25);

#[derive(Clone, PartialEq, Eq)]
struct Registration {
    cascade: String,
    reg: String,
    pid: u32,
    starttime: String,
}

fn registration(
    store: &AgyStore,
    config: &AgyConfig,
    session_key: &str,
) -> Result<Registration, ReadError> {
    let sessions = store.read().map_err(|_| ReadError::Unavailable)?;
    let info = sessions
        .get(session_key)
        .filter(|info| {
            info.session_key == session_key
                && info.has_credentials()
                && crate::claim::is_uuid_shaped(&info.conversation_id)
                && is_agy_session_alive(&config.proc_root, info)
        })
        .ok_or(ReadError::Unavailable)?;
    Ok(Registration {
        cascade: info.conversation_id.clone(),
        reg: info.reg.clone(),
        pid: info.pid,
        starttime: info.starttime.clone(),
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    directory: (u64, u64),
    file: (u64, u64),
}

#[derive(Clone, PartialEq, Eq)]
struct Binding {
    registration: Registration,
    source: FileIdentity,
    trajectory: String,
    window: StepWindow,
}

type EndedMeta = (FileIdentity, String, StepWindow);

#[derive(Clone, Copy, PartialEq, Eq)]
struct StepWindow {
    upper: i64,
    lower: i64,
    digest: [u8; 32],
}

#[derive(Default)]
pub struct Reader {
    pager: Pager<(PathBuf, String), Binding>,
    ended_pager: Pager<(PathBuf, String), EndedMeta>,
}

impl Reader {
    pub(crate) fn newest_first() -> Self {
        Self {
            pager: Pager::newest_first(),
            ended_pager: Pager::newest_first(),
        }
    }

    /// The caller supplies a current authorization scope and an allowlisted conversations
    /// directory. The public session key resolves to the native UUID through the live store.
    pub fn read(
        &mut self,
        store: &AgyStore,
        config: &AgyConfig,
        conversations: &Path,
        scope: &str,
        session_key: &str,
        cursor: Option<&str>,
    ) -> Result<Page, ReadError> {
        self.read_from(store, config, conversations, scope, session_key, cursor, 0)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn read_from(
        &mut self,
        store: &AgyStore,
        config: &AgyConfig,
        conversations: &Path,
        scope: &str,
        session_key: &str,
        cursor: Option<&str>,
        min_step: i64,
    ) -> Result<Page, ReadError> {
        self.read_projected(
            store,
            config,
            conversations,
            scope,
            session_key,
            cursor,
            min_step,
            step::project,
            |_, _| Record::Oversized,
        )
    }

    /// Reads turn-lifecycle events only (`TurnStarted`, `TurnCompleted`) without message or error text.
    pub(crate) fn read_turn_events(
        &mut self,
        store: &AgyStore,
        config: &AgyConfig,
        conversations: &Path,
        session_key: &str,
        cursor: Option<&str>,
    ) -> Result<Page, ReadError> {
        self.read_projected(
            store,
            config,
            conversations,
            "awaited-reply",
            session_key,
            cursor,
            0,
            step::project_turn,
            step::project_oversized_turn,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn read_projected(
        &mut self,
        store: &AgyStore,
        config: &AgyConfig,
        conversations: &Path,
        scope: &str,
        session_key: &str,
        cursor: Option<&str>,
        min_step: i64,
        project: fn(i64, i64, &[u8]) -> Record,
        project_oversized: fn(i64, i64) -> Record,
    ) -> Result<Page, ReadError> {
        if conversations.as_os_str().as_bytes().len() > PROJECT_PATH_BYTES
            || session_key.is_empty()
            || session_key.len() > 128
        {
            return Err(ReadError::Unavailable);
        }
        self.pager.read_snapshots(
            scope,
            (conversations.to_owned(), session_key.to_owned()),
            cursor,
            |prior, older| {
                let registration = registration(store, config, session_key)?;
                if prior.is_some_and(|prior| prior.registration != registration) {
                    return Err(ReadError::Changed);
                }
                let db = open_db(conversations, &registration.cascade)?;
                if prior.is_some_and(|prior| prior.source != db.source) {
                    return Err(ReadError::Changed);
                }
                let tx = db
                    .connection
                    .unchecked_transaction()
                    .map_err(sqlite_error)?;
                let trajectory = identity(&tx, &registration.cascade)?;
                if prior.is_some_and(|prior| prior.trajectory != trajectory) {
                    return Err(ReadError::Changed);
                }
                let (source, window) = read_step_window(
                    &tx,
                    prior.map(|prior| prior.window),
                    older,
                    i64::MAX,
                    min_step,
                    project,
                    project_oversized,
                )?;
                verify_open_db(&tx, conversations, &registration.cascade, db.source)?;
                tx.commit().map_err(sqlite_error)?;
                Ok((
                    source,
                    Binding {
                        registration,
                        source: db.source,
                        trajectory,
                        window,
                    },
                ))
            },
            |binding| {
                let current = registration(store, config, session_key)?;
                if current != binding.registration {
                    return Err(ReadError::Changed);
                }
                let db = open_db(conversations, &current.cascade)?;
                let tx = db
                    .connection
                    .unchecked_transaction()
                    .map_err(sqlite_error)?;
                if db.source != binding.source
                    || identity(&tx, &current.cascade)? != binding.trajectory
                {
                    return Err(ReadError::Changed);
                }
                verify_open_db(&tx, conversations, &current.cascade, db.source)?;
                tx.commit().map_err(sqlite_error)?;
                if registration(store, config, session_key)? != current
                    || file_identity(conversations, &current.cascade)? != db.source
                {
                    return Err(ReadError::Changed);
                }
                Ok(())
            },
            |row| serde_json::from_value(row.clone()).map_err(|_| ReadError::Unavailable),
        )
    }

    /// Reads a recorded (possibly ended) Agy conversation without requiring a live `agy_store` entry (S-8).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn read_ended(
        &mut self,
        conversations: &Path,
        cascade: &str,
        scope: &str,
        session_key: &str,
        cursor: Option<&str>,
        min_step: i64,
        max_step_exclusive: i64,
    ) -> Result<Page, ReadError> {
        if conversations.as_os_str().as_bytes().len() > PROJECT_PATH_BYTES
            || !crate::claim::is_uuid_shaped(cascade)
            || session_key.is_empty()
            || session_key.len() > 128
        {
            return Err(ReadError::Unavailable);
        }
        let cap_inclusive = max_step_exclusive.saturating_sub(1);
        self.ended_pager.read_snapshots(
            scope,
            (conversations.to_owned(), session_key.to_owned()),
            cursor,
            |prior, older| {
                let db = open_db(conversations, cascade)?;
                if prior.is_some_and(|prior| prior.0 != db.source) {
                    return Err(ReadError::Changed);
                }
                let tx = db
                    .connection
                    .unchecked_transaction()
                    .map_err(sqlite_error)?;
                let trajectory = identity(&tx, cascade)?;
                if prior.is_some_and(|prior| prior.1 != trajectory) {
                    return Err(ReadError::Changed);
                }
                let (source, window) = read_step_window(
                    &tx,
                    prior.map(|prior| prior.2),
                    older,
                    cap_inclusive,
                    min_step,
                    step::project,
                    |_, _| Record::Oversized,
                )?;
                verify_open_db(&tx, conversations, cascade, db.source)?;
                tx.commit().map_err(sqlite_error)?;
                Ok((source, (db.source, trajectory, window)))
            },
            |binding| {
                let db = open_db(conversations, cascade)?;
                let tx = db
                    .connection
                    .unchecked_transaction()
                    .map_err(sqlite_error)?;
                if db.source != binding.0 || identity(&tx, cascade)? != binding.1 {
                    return Err(ReadError::Changed);
                }
                verify_open_db(&tx, conversations, cascade, db.source)?;
                tx.commit().map_err(sqlite_error)?;
                if file_identity(conversations, cascade)? != db.source {
                    return Err(ReadError::Changed);
                }
                Ok(())
            },
            |row| serde_json::from_value(row.clone()).map_err(|_| ReadError::Unavailable),
        )
    }
}

struct Database {
    connection: Connection,
    source: FileIdentity,
}

pub(crate) fn current_next_step(conversations: &Path, cascade: &str) -> Option<u64> {
    if conversations.as_os_str().as_bytes().len() > PROJECT_PATH_BYTES
        || !crate::claim::is_uuid_shaped(cascade)
    {
        return None;
    }
    let db = open_db(conversations, cascade).ok()?;
    let tx = db.connection.unchecked_transaction().ok()?;
    let _ = identity(&tx, cascade).ok()?;
    let max_idx: Option<i64> = tx
        .query_row("SELECT MAX(idx) FROM main.steps", [], |r| r.get(0))
        .ok()?;
    let next = max_idx.map_or(0, |m| m.saturating_add(1)).max(0);
    verify_open_db(&tx, conversations, cascade, db.source).ok()?;
    let _ = tx.commit();
    u64::try_from(next).ok()
}

fn sqlite_error(error: rusqlite::Error) -> ReadError {
    match error.sqlite_error_code() {
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
            ReadError::Busy
        }
        _ => ReadError::Unavailable,
    }
}

fn file_identity(conversations: &Path, cascade: &str) -> Result<FileIdentity, ReadError> {
    let directory = open_owned_directory(conversations)?;
    let dir = directory.metadata().map_err(|_| ReadError::Unavailable)?;
    let stat = |suffix: &str, required: bool| {
        let name =
            CString::new(format!("{cascade}.db{suffix}")).map_err(|_| ReadError::Unavailable)?;
        let mut meta = MaybeUninit::<libc::stat>::uninit();
        // Opening and closing a second database fd can clear SQLite's POSIX locks in this process.
        let rc = unsafe {
            libc::fstatat(
                directory.as_raw_fd(),
                name.as_ptr(),
                meta.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            return if !required
                && std::io::Error::last_os_error().kind() == std::io::ErrorKind::NotFound
            {
                Ok(None)
            } else {
                Err(ReadError::Unavailable)
            };
        }
        let meta = unsafe { meta.assume_init() };
        if meta.st_mode & libc::S_IFMT != libc::S_IFREG
            || meta.st_uid != dir.uid()
            || meta.st_nlink == 0
        {
            return Err(ReadError::Unavailable);
        }
        #[allow(clippy::unnecessary_cast)]
        Ok(Some((meta.st_dev as u64, meta.st_ino as u64)))
    };
    let file = stat("", true)?.ok_or(ReadError::Unavailable)?;
    for suffix in ["-wal", "-shm", "-journal"] {
        stat(suffix, false)?;
    }
    Ok(FileIdentity {
        directory: (dir.dev(), dir.ino()),
        file,
    })
}

fn open_db(conversations: &Path, cascade: &str) -> Result<Database, ReadError> {
    let source = file_identity(conversations, cascade)?;
    let mut uri = String::from("file:");
    // Preserve non-UTF-8 paths and prevent path bytes from injecting URI parameters.
    for &byte in conversations.as_os_str().as_bytes() {
        write!(uri, "%{byte:02X}").map_err(|_| ReadError::Unavailable)?;
    }
    write!(uri, "/{cascade}.db?mode=ro").map_err(|_| ReadError::Unavailable)?;
    let connection = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(sqlite_error)?;
    connection
        .busy_timeout(BUSY_TIMEOUT)
        .map_err(sqlite_error)?;
    connection
        .execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;")
        .map_err(sqlite_error)?;
    verify_open_db(&connection, conversations, cascade, source)?;
    Ok(Database { connection, source })
}

fn verify_open_db(
    connection: &Connection,
    conversations: &Path,
    cascade: &str,
    source: FileIdentity,
) -> Result<(), ReadError> {
    use rusqlite::ffi;
    let mut moved: libc::c_int = 0;
    let rc = unsafe {
        ffi::sqlite3_file_control(
            connection.handle(),
            c"main".as_ptr(),
            ffi::SQLITE_FCNTL_HAS_MOVED,
            (&mut moved as *mut libc::c_int).cast(),
        )
    };
    if rc != ffi::SQLITE_OK || moved != 0 || file_identity(conversations, cascade)? != source {
        return Err(ReadError::Changed);
    }
    Ok(())
}

fn identity(tx: &Transaction<'_>, cascade: &str) -> Result<String, ReadError> {
    let real_tables: i64 = tx.query_row(
        "SELECT count(*) FROM pragma_table_list WHERE schema='main' AND type='table' AND name IN ('trajectory_meta', 'steps')",
        [],
        |row| row.get(0),
    ).map_err(sqlite_error)?;
    let indexed: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('steps', 'main') WHERE name='idx' AND pk=1 AND type='INTEGER')",
        [],
        |row| row.get(0),
    ).map_err(sqlite_error)?;
    if real_tables != 2 || !indexed {
        return Err(ReadError::Unavailable);
    }
    let mut stmt = tx.prepare(
        "SELECT CASE WHEN length(cascade_id)=36 THEN cascade_id END, CASE WHEN length(trajectory_id)=36 THEN trajectory_id END FROM main.trajectory_meta LIMIT 2",
    ).map_err(sqlite_error)?;
    let mut rows = stmt.query([]).map_err(sqlite_error)?;
    let row = rows
        .next()
        .map_err(sqlite_error)?
        .ok_or(ReadError::Unavailable)?;
    let actual: Option<String> = row.get(0).map_err(sqlite_error)?;
    let trajectory: Option<String> = row.get(1).map_err(sqlite_error)?;
    if actual.as_deref() != Some(cascade) || rows.next().map_err(sqlite_error)?.is_some() {
        return Err(ReadError::Unavailable);
    }
    trajectory
        .filter(|id| crate::claim::is_uuid_shaped(id))
        .ok_or(ReadError::Unavailable)
}

fn read_step_window(
    tx: &Transaction<'_>,
    prior: Option<StepWindow>,
    older: bool,
    cap: i64,
    min_step: i64,
    project: fn(i64, i64, &[u8]) -> Record,
    project_oversized: fn(i64, i64) -> Record,
) -> Result<(Source, StepWindow), ReadError> {
    let upper = prior.map_or(cap, |prior| prior.upper.min(cap));
    let current = snapshot(tx, upper, min_step, project, project_oversized)?;
    if prior.is_some_and(|prior| current.1 != prior) {
        return Err(ReadError::Changed);
    }
    if older {
        let lower = current.1.lower.checked_sub(1).ok_or(ReadError::Changed)?;
        return snapshot(tx, lower, min_step, project, project_oversized);
    }
    Ok(current)
}

fn snapshot(
    tx: &Transaction<'_>,
    upper_bound: i64,
    min_step: i64,
    project: fn(i64, i64, &[u8]) -> Record,
    project_oversized: fn(i64, i64) -> Record,
) -> Result<(Source, StepWindow), ReadError> {
    let mut stmt = tx.prepare(
        "SELECT idx, step_type, step_format, length(step_payload),          CASE WHEN length(step_payload)<=?1 THEN step_payload END          FROM main.steps WHERE idx>=?4 AND idx<=?2 ORDER BY idx DESC LIMIT ?3",
    ).map_err(sqlite_error)?;
    let mut rows = stmt
        .query((
            RECORD_BYTES as i64,
            upper_bound,
            PAGE_RECORDS as i64 + 1,
            min_step,
        ))
        .map_err(sqlite_error)?;
    let mut encoded_len = 0;
    let mut raw_len = 0;
    let mut earlier = false;
    let mut upper = i64::MIN;
    let mut lower = i64::MIN;
    let mut records = Vec::new();
    let mut digest = Sha256::new();
    while let Some(row) = rows.next().map_err(sqlite_error)? {
        let index: i64 = row.get(0).map_err(sqlite_error)?;
        let kind: i64 = row.get(1).map_err(sqlite_error)?;
        let format: i64 = row.get(2).map_err(sqlite_error)?;
        let length = row
            .get::<_, Option<i64>>(3)
            .map_err(sqlite_error)?
            .unwrap_or(0);
        if records.is_empty() {
            upper = index;
        }
        let bytes = row
            .get_ref(4)
            .map_err(sqlite_error)?
            .as_blob_or_null()
            .map_err(|_| ReadError::Unavailable)?;
        let read_len = bytes.map_or(0, <[u8]>::len);
        if records.len() == PAGE_RECORDS || raw_len + read_len > WINDOW_BYTES as usize {
            earlier = true;
            break;
        }
        let record = if length > RECORD_BYTES as i64 {
            project_oversized(kind, format)
        } else {
            project(kind, format, bytes.unwrap_or_default())
        };
        let mut encoded = serde_json::to_vec(&record).map_err(|_| ReadError::Unavailable)?;
        if encoded.len() > RECORD_BYTES {
            encoded = serde_json::to_vec(&Record::Oversized).map_err(|_| ReadError::Unavailable)?;
        }
        encoded.push(b'\n');
        if encoded_len + encoded.len() > WINDOW_BYTES as usize {
            earlier = true;
            break;
        }
        for value in [index, kind, format, length] {
            digest.update(value.to_le_bytes());
        }
        if let Some(bytes) = bytes {
            digest.update(bytes);
        }
        lower = index;
        raw_len += read_len;
        encoded_len += encoded.len();
        records.push(encoded);
    }
    let mut bytes = Vec::with_capacity(encoded_len);
    for record in records.into_iter().rev() {
        bytes.extend(record);
    }
    Ok((
        Source::Snapshot { bytes, earlier },
        StepWindow {
            upper,
            lower,
            digest: digest.finalize().into(),
        },
    ))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;

    use rusqlite::params;
    use serde_json::Value;

    use super::*;
    use crate::agy::{new_agy_store, AgyCredentials, AgySessionInfo};

    const CASCADE: &str = "12345678-1234-1234-1234-123456789abc";
    const TRAJECTORY: &str = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
    const SESSION: &str = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";

    struct Fixture {
        _root: tempfile::TempDir,
        directory: PathBuf,
        path: PathBuf,
        store: AgyStore,
        config: AgyConfig,
    }

    impl Fixture {
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            let directory = root.path().canonicalize().unwrap().join("history?#");
            fs::create_dir(&directory).unwrap();
            let path = directory.join(format!("{CASCADE}.db"));
            let config = AgyConfig::default();
            let pid = std::process::id();
            let starttime = crate::process::starttime(&config.proc_root, pid).unwrap();
            let store = new_agy_store();
            let mut session = AgySessionInfo::new_with_credentials(
                CASCADE.to_owned(),
                pid,
                starttime,
                AgyCredentials {
                    ls_address: String::new(),
                    csrf_token: String::new(),
                    is_stale: false,
                },
            );
            session.session_key = SESSION.to_owned();
            store.write().unwrap().insert(SESSION.to_owned(), session);
            Self {
                _root: root,
                directory,
                path,
                store,
                config,
            }
        }

        fn create_db(&self, cascade: &str) -> Connection {
            let conn = Connection::open(&self.path).unwrap();
            conn.execute_batch(
                "CREATE TABLE trajectory_meta (trajectory_id TEXT, cascade_id TEXT);
                 CREATE TABLE steps (idx INTEGER PRIMARY KEY, step_type INTEGER, step_format INTEGER, step_payload BLOB);",
            ).unwrap();
            conn.execute(
                "INSERT INTO trajectory_meta VALUES (?1, ?2)",
                (TRAJECTORY, cascade),
            )
            .unwrap();
            conn
        }

        fn read(&self, reader: &mut Reader, cursor: Option<&str>) -> Result<Page, ReadError> {
            reader.read(
                &self.store,
                &self.config,
                &self.directory,
                "scope",
                SESSION,
                cursor,
            )
        }
    }

    fn varint(out: &mut Vec<u8>, mut value: u64) {
        while value >= 128 {
            out.push((value as u8 & 127) | 128);
            value >>= 7;
        }
        out.push(value as u8);
    }

    fn field(out: &mut Vec<u8>, tag: u64, value: &[u8]) {
        varint(out, tag << 3 | 2);
        varint(out, value.len() as u64);
        out.extend(value);
    }

    fn message(fields: &[(u64, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (tag, text) in fields {
            field(&mut out, *tag, text);
        }
        out
    }

    fn step(kind: u64, fields: &[(u64, &[u8])]) -> Vec<u8> {
        let mut out = vec![8];
        varint(&mut out, kind);
        out.extend(message(fields));
        out
    }

    fn user(text: &str) -> Vec<u8> {
        step(14, &[(19, &message(&[(2, text.as_bytes())]))])
    }

    fn insert(conn: &Connection, index: i64, kind: i64, payload: Vec<u8>) {
        conn.execute(
            "INSERT INTO steps VALUES (?1, ?2, 0, ?3)",
            params![index, kind, payload],
        )
        .unwrap();
    }

    #[test]
    fn newest_first_uses_indexed_windows_without_skipping_steps() {
        let fixture = Fixture::new();
        let db = fixture.create_db(CASCADE);
        for idx in 0..150 {
            insert(&db, idx, 14, user(&idx.to_string()));
        }
        let mut reader = Reader::newest_first();
        let mut page = fixture.read(&mut reader, None).unwrap();
        assert!(page.newest_first);
        insert(&db, 150, 14, user("new append"));
        let mut expected = 150;
        loop {
            for event in page.events.into_iter().rev() {
                let EventKind::Message { content, .. } = event.kind else {
                    panic!("expected message")
                };
                expected -= 1;
                assert_eq!(content.text, expected.to_string());
            }
            let Some(cursor) = page.next_cursor else {
                break;
            };
            page = fixture.read(&mut reader, Some(&cursor)).unwrap();
        }
        assert_eq!(expected, 0);
    }

    #[test]
    fn only_the_live_registered_session_can_open_the_matching_store() {
        let fixture = Fixture::new();
        let db = fixture.create_db(SESSION);
        insert(&db, 1, 14, user("foreign"));
        let mut reader = Reader::default();
        assert_eq!(
            fixture.read(&mut reader, None).unwrap_err(),
            ReadError::Unavailable
        );
        db.execute("UPDATE trajectory_meta SET cascade_id=?1", [CASCADE])
            .unwrap();
        assert_eq!(fixture.read(&mut reader, None).unwrap().events.len(), 1);
        assert_eq!(
            reader
                .read(
                    &fixture.store,
                    &fixture.config,
                    &fixture.directory,
                    "scope",
                    CASCADE,
                    None
                )
                .unwrap_err(),
            ReadError::Unavailable
        );
        fixture
            .store
            .write()
            .unwrap()
            .get_mut(SESSION)
            .unwrap()
            .starttime = "0".into();
        assert_eq!(
            fixture.read(&mut reader, None).unwrap_err(),
            ReadError::Unavailable
        );
    }

    #[test]
    fn format_zero_projects_only_the_descriptor_allowlist() {
        let fixture = Fixture::new();
        let db = fixture.create_db(CASCADE);
        let entry = message(&[(2, b"hello"), (12, b"CANARY-USER-CONFIG")]);
        insert(&db, 1, 14, step(14, &[(19, &entry)]));
        let call = message(&[
            (2, b"Read"),
            (3, br#"{"path":"visible"}"#),
            (6, b"CANARY-SIGNATURE"),
        ]);
        let answer = message(&[(1, b"reply"), (3, b"CANARY-THINKING"), (7, &call)]);
        let metadata = message(&[(1, &[8, 1]), (9, b"CANARY-ACCOUNTING")]);
        insert(&db, 2, 15, step(15, &[(5, &metadata), (20, &answer)]));
        let result = message(&[(1, b"result"), (7, b"CANARY-OUTPUT-URI")]);
        let generic = message(&[(2, &result)]);
        insert(
            &db,
            3,
            132,
            step(132, &[(5, &message(&[(4, &call)])), (140, &generic)]),
        );
        insert(
            &db,
            4,
            132,
            step(
                132,
                &[(
                    140,
                    &message(&[(2, &message(&[(1, b"CANARY-UNTAGGED-RESULT")]))]),
                )],
            ),
        );
        insert(&db, 5, 101, step(101, &[(19, b"CANARY-UNKNOWN")]));
        let page = fixture.read(&mut Reader::default(), None).unwrap();
        let output = serde_json::to_string(&page).unwrap();
        assert!(!output.contains("CANARY-"), "{output}");
        assert!(!output.contains(CASCADE));
        let events = serde_json::to_value(&page.events).unwrap();
        assert_eq!(events.as_array().unwrap().len(), 4);
        assert_eq!(events[0]["content"]["text"], "hello");
        assert_eq!(events[1]["content"]["text"], "reply");
        assert_eq!(events[1]["timestamp"], "1970-01-01T00:00:01Z");
        assert_eq!(events[2]["arguments"]["text"], r#"{"path":"visible"}"#);
        assert_eq!(events[3]["output"]["text"], "result");
        assert_eq!(page.ignored_records, 2);
    }

    #[test]
    fn live_wal_writer_keeps_a_page_snapshot_and_appends_stay_outside_the_cursor() {
        let fixture = Fixture::new();
        let mut writer = fixture.create_db(CASCADE);
        writer.pragma_update(None, "journal_mode", "WAL").unwrap();
        writer.pragma_update(None, "wal_autocheckpoint", 0).unwrap();
        let write = writer.transaction().unwrap();
        for i in 1..=70 {
            insert(&write, i, 14, user(&i.to_string()));
        }
        write.commit().unwrap();

        let mut reader = Reader::default();
        let first = fixture.read(&mut reader, None).unwrap();
        assert_eq!(first.events.len(), 64);
        let cursor = first.next_cursor.unwrap();
        let db = open_db(&fixture.directory, CASCADE).unwrap();
        let tx = db.connection.unchecked_transaction().unwrap();
        let count = |conn: &Connection| {
            conn.query_row("SELECT count(*) FROM steps", [], |r| r.get::<_, i64>(0))
                .unwrap()
        };
        assert_eq!(count(&tx), 70);
        let writer = std::thread::spawn(move || {
            insert(&writer, 71, 14, user("new"));
            writer
        })
        .join()
        .unwrap();
        assert_eq!(count(&tx), 70);
        tx.commit().unwrap();
        let page = fixture.read(&mut reader, Some(&cursor)).unwrap();
        assert_eq!(page.events.len(), 6);
        let last = serde_json::to_value(page.events.last().unwrap()).unwrap();
        assert_eq!(last["content"]["text"], "70");
        assert!(page.next_cursor.is_none());
        assert_eq!(count(&writer), 71);
        assert!(db.connection.execute("DELETE FROM steps", []).is_err());
        let current = fixture.read(&mut reader, None).unwrap();
        let pending = current.next_cursor.unwrap();
        writer
            .execute(
                "UPDATE steps SET step_payload=?1 WHERE idx=68",
                [user("edited")],
            )
            .unwrap();
        assert_eq!(
            fixture.read(&mut reader, Some(&pending)).unwrap_err(),
            ReadError::Changed
        );
    }

    #[test]
    fn changed_file_or_registration_refuses_an_existing_cursor() {
        let fixture = Fixture::new();
        let db = fixture.create_db(CASCADE);
        for i in 1..=65 {
            insert(&db, i, 14, user("hi"));
        }
        drop(db);
        let mut reader = Reader::default();
        let first = fixture.read(&mut reader, None).unwrap();
        let cursor = first.next_cursor.unwrap();
        assert_eq!(
            reader
                .read(
                    &fixture.store,
                    &fixture.config,
                    &fixture.directory,
                    "other-scope",
                    SESSION,
                    Some(&cursor)
                )
                .unwrap_err(),
            ReadError::InvalidCursor
        );
        let replacement = fixture.directory.join("replacement");
        fs::copy(&fixture.path, &replacement).unwrap();
        fs::rename(&replacement, &fixture.path).unwrap();
        assert_eq!(
            fixture.read(&mut reader, Some(&cursor)).unwrap_err(),
            ReadError::Changed
        );
        let first = fixture.read(&mut reader, None).unwrap();
        let cursor = first.next_cursor.unwrap();
        fixture
            .store
            .write()
            .unwrap()
            .get_mut(SESSION)
            .unwrap()
            .reg
            .push('x');
        assert_eq!(
            fixture.read(&mut reader, Some(&cursor)).unwrap_err(),
            ReadError::Changed
        );

        fs::rename(&fixture.path, &replacement).unwrap();
        symlink(&replacement, &fixture.path).unwrap();
        assert_eq!(
            fixture.read(&mut reader, None).unwrap_err(),
            ReadError::Unavailable
        );
    }

    #[test]
    fn oversized_and_malformed_payloads_do_not_escape_the_page_budget() {
        let fixture = Fixture::new();
        let db = fixture.create_db(CASCADE);
        let large = user(&"x".repeat(RECORD_BYTES));
        insert(&db, 1, 14, large);
        insert(&db, 2, 15, vec![8, 15, 162, 1, 255]);
        insert(&db, 3, 14, user(&"🦀".repeat(900)));
        insert(&db, 4, 14, user("short"));
        let page = fixture.read(&mut Reader::default(), None).unwrap();
        assert_eq!(page.oversized_records, 1);
        assert_eq!(page.malformed_records, 1);
        let events: Vec<Value> = page
            .events
            .into_iter()
            .map(|event| serde_json::to_value(event).unwrap())
            .collect();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["content"]["text"].as_str().unwrap().len(), 2048);
        assert_eq!(events[0]["content"]["truncated"], true);
    }

    #[test]
    fn turn_events_emit_kinds_only_and_withhold_text_and_error_canaries() {
        let fixture = Fixture::new();
        let db = fixture.create_db(CASCADE);
        let planner_canary = "AGY_PLANNER_CANARY_DO_NOT_LEAK";
        let error_canary = "AGY_ERROR_CANARY_DO_NOT_LEAK";

        let call = message(&[(2, b"read_file"), (3, b"{}")]);
        let planner_with_tool = step(15, &[(20, &message(&[(8, b"checking"), (7, &call)]))]);
        let planner_final = step(15, &[(20, &message(&[(8, planner_canary.as_bytes())]))]);
        let recoverable_err = step(
            17,
            &[(
                24,
                &message(&[(3, &message(&[(2, error_canary.as_bytes())]))]),
            )],
        );
        let mut fatal_24 = message(&[(3, &message(&[(1, error_canary.as_bytes())]))]);
        varint(&mut fatal_24, 5 << 3);
        varint(&mut fatal_24, 1);
        let fatal_err = step(17, &[(24, &fatal_24)]);
        let sys_msg = step(101, &[]);

        insert(&db, 1, 14, user("brief"));
        insert(&db, 2, 15, planner_with_tool);
        insert(&db, 3, 17, recoverable_err);
        insert(&db, 4, 15, planner_final);
        insert(&db, 5, 17, fatal_err);
        insert(&db, 6, 101, sys_msg);

        let page = Reader::default()
            .read_turn_events(
                &fixture.store,
                &fixture.config,
                &fixture.directory,
                SESSION,
                None,
            )
            .unwrap();
        let serialized = serde_json::to_string(&page).unwrap();
        assert!(!serialized.contains(planner_canary));
        assert!(!serialized.contains(error_canary));

        let events: Vec<Value> = page
            .events
            .into_iter()
            .map(|e| serde_json::to_value(e).unwrap())
            .collect();
        assert_eq!(events.len(), 6);
        assert_eq!(events[0]["kind"], "turn_started");
        assert_eq!(events[1]["kind"], "turn_started");
        assert_eq!(events[2]["kind"], "turn_started");
        assert_eq!(events[3]["kind"], "turn_completed");
        assert!(events[3].get("error").is_none());
        assert_eq!(events[4]["kind"], "turn_completed");
        assert_eq!(events[4]["error"], true);
        assert_eq!(events[5]["kind"], "turn_started");
    }

    #[test]
    fn g573_fuzz_project_turn_never_panics() {
        use crate::transcript::Record;
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut fatal_24 = message(&[(3, &message(&[(1, b"x")]))]);
        varint(&mut fatal_24, 5 << 3);
        varint(&mut fatal_24, 1);
        let call = message(&[(2, b"read_file"), (3, b"{}")]);
        let seeds = vec![
            (17, step(17, &[(24, &fatal_24)])),
            (15, step(15, &[(20, &message(&[(8, b"t"), (7, &call)]))])),
            (15, step(15, &[(20, &message(&[(8, b"t")]))])),
            (14, user("brief")),
        ];
        for (kind, base) in &seeds {
            for cut in 0..=base.len() {
                let r = std::panic::catch_unwind(|| step::project_turn(*kind, 0, &base[..cut]));
                assert!(r.is_ok(), "panic on truncation");
            }
        }
        for _ in 0..200_000 {
            let len = (next() % 64) as usize;
            let mut b: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            if next().is_multiple_of(2) {
                let (_, base) = &seeds[(next() % 4) as usize];
                let mut c = base.clone();
                let i = (next() as usize) % c.len();
                c[i] = next() as u8;
                b = c;
            }
            for kind in [14i64, 15, 17, 90, 101, 132] {
                let r = std::panic::catch_unwind(|| step::project_turn(kind, 0, &b));
                assert!(
                    matches!(r, Ok(Record::Malformed | Record::Events(_))),
                    "unexpected outcome on random input"
                );
            }
        }
    }
}
