use rusqlite::{Connection, OpenFlags};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use xmsg::backup::{
    backup_to_dir, verify_backup_dir, COMPLETED_FILENAME, EXCLUDED_ENTRIES, MANIFEST_FILENAME,
};

fn count_canary_in_tree(root: &Path, canary: &[u8]) -> usize {
    let mut hits = 0;
    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            hits += count_canary_in_tree(&path, canary);
        } else if path.is_file() {
            let bytes = fs::read(&path).unwrap();
            if bytes.windows(canary.len()).any(|w| w == canary) {
                hits += 1;
            }
        }
    }
    hits
}

#[test]
fn dcnm_online_backup_is_consistent_while_daemon_writes() {
    let dir = tempfile::tempdir().unwrap();
    let state_root = dir.path().join("state");
    fs::create_dir_all(&state_root).unwrap();
    let db_path = state_root.join("xmsg.db");
    let observe_path = state_root.join("xmsg.db.observe.sqlite");

    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch("PRAGMA journal_mode = WAL;").unwrap();
        xmsg::storage::init_db(&conn).unwrap();
        for i in 0..10 {
            conn.execute(
                "INSERT INTO messages(id, created_at, session_id, from_name, bytes, outcome) VALUES(?1, ?2, 's1', 'a', 10, 'queued')",
                rusqlite::params![format!("init-{i}"), 1700000000 + i],
            )
            .unwrap();
        }
    }
    {
        let obs = Connection::open(&observe_path).unwrap();
        obs.execute_batch(
            "PRAGMA journal_mode = DELETE;
             CREATE TABLE events(seq INTEGER PRIMARY KEY, body TEXT NOT NULL);",
        )
        .unwrap();
        obs.execute("INSERT INTO events(seq, body) VALUES(1, 'ok')", [])
            .unwrap();
    }

    let stop = Arc::new(AtomicBool::new(false));
    let writer_stop = stop.clone();
    let writer_db = db_path.clone();
    let writer = std::thread::spawn(move || {
        let conn = Connection::open(&writer_db).unwrap();
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        let mut seq = 0i64;
        while !writer_stop.load(Ordering::Relaxed) {
            conn.execute(
                "INSERT INTO messages(id, created_at, session_id, from_name, bytes, outcome) VALUES(?1, ?2, 's1', 'a', 10, 'queued')",
                rusqlite::params![format!("live-{seq}"), 1700001000 + seq],
            )
            .unwrap();
            seq += 1;
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        seq
    });

    std::thread::sleep(std::time::Duration::from_millis(20));
    let backup_dir = dir.path().join("backup-online");
    let manifest = backup_to_dir(&db_path, None, &backup_dir).unwrap();
    stop.store(true, Ordering::Relaxed);
    let written = writer.join().unwrap();

    assert_eq!(manifest.stores.len(), 2);
    let verified = verify_backup_dir(&backup_dir).unwrap();
    assert_eq!(verified, manifest);

    // Standalone open without -wal/-shm sidecars.
    assert!(!backup_dir.join("primary.sqlite-wal").exists());
    assert!(!backup_dir.join("primary.sqlite-shm").exists());
    let ro = Connection::open_with_flags(
        backup_dir.join("primary.sqlite"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let integrity: String = ro
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(integrity, "ok");
    let count: i64 = ro
        .query_row("SELECT COUNT(*) FROM messages", [], |r| r.get(0))
        .unwrap();
    assert!(count >= 10 && count <= 10 + written);
}

#[test]
fn dcnm_torn_set_and_tampered_hash_fail_verify() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("xmsg.db");
    {
        let conn = Connection::open(&db_path).unwrap();
        xmsg::storage::init_db(&conn).unwrap();
    }
    let backup_dir = dir.path().join("backup-set");
    backup_to_dir(&db_path, None, &backup_dir).unwrap();
    assert!(verify_backup_dir(&backup_dir).is_ok());

    // 1. Torn set: remove COMPLETED marker -> verify must fail.
    let marker = backup_dir.join(COMPLETED_FILENAME);
    let saved_marker = fs::read(&marker).unwrap();
    fs::remove_file(&marker).unwrap();
    let err = verify_backup_dir(&backup_dir).unwrap_err().to_string();
    assert!(err.contains("COMPLETED"), "{err}");
    fs::write(&marker, saved_marker).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(verify_backup_dir(&backup_dir).is_ok());

    // 2. Unexpected file in backup dir -> verify must fail.
    let stray = backup_dir.join("stray.txt");
    fs::write(&stray, b"stray").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&stray, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let err = verify_backup_dir(&backup_dir).unwrap_err().to_string();
    assert!(err.contains("unexpected file"), "{err}");
    fs::remove_file(&stray).unwrap();

    // 3. Tampered store file -> verify must fail on sha256 mismatch.
    let primary_copy = backup_dir.join("primary.sqlite");
    let mut bytes = fs::read(&primary_copy).unwrap();
    bytes[0] ^= 0xff;
    fs::write(&primary_copy, bytes).unwrap();
    let err = verify_backup_dir(&backup_dir).unwrap_err().to_string();
    assert!(err.contains("sha256 mismatch"), "{err}");
}

#[test]
fn dcnm_excluded_entries_and_keys_are_absent_with_planted_control() {
    let dir = tempfile::tempdir().unwrap();
    let state_root = dir.path().join("state");
    fs::create_dir_all(state_root.join("install")).unwrap();
    fs::create_dir_all(state_root.join("logs")).unwrap();
    fs::create_dir_all(state_root.join("enroll")).unwrap();
    let db_path = state_root.join("xmsg.db");
    {
        let conn = Connection::open(&db_path).unwrap();
        xmsg::storage::init_db(&conn).unwrap();
    }

    let canary = b"DCNM_EXCLUDED_SECRET_CANARY_KEY_9911";
    for rel in [
        "serve.lock",
        "owner.json",
        "install/claude",
        "staging-cache",
        "logs/xmsg.log",
        "enroll/leaf.key",
        "peers.json",
        "authority.sqlite",
    ] {
        fs::write(state_root.join(rel), canary).unwrap();
    }
    // Positive control: canary is present in the source state root.
    assert_eq!(count_canary_in_tree(&state_root, canary), 8);

    let backup_dir = dir.path().join("backup-out");
    let bin = env!("CARGO_BIN_EXE_xmsg");
    let out = Command::new(bin)
        .args(["backup", "--db-path"])
        .arg(&db_path)
        .arg(&backup_dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "backup failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let verify_out = Command::new(bin)
        .args(["backup", "--verify"])
        .arg(&backup_dir)
        .output()
        .unwrap();
    assert!(
        verify_out.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );

    // Excluded files and canary must be completely absent from backup_dir.
    assert_eq!(count_canary_in_tree(&backup_dir, canary), 0);
    let manifest_raw = fs::read_to_string(backup_dir.join(MANIFEST_FILENAME)).unwrap();
    for entry in EXCLUDED_ENTRIES {
        assert!(manifest_raw.contains(entry), "missing exclusion {entry}");
    }
}

#[cfg(unix)]
#[test]
fn dcnm_backup_enforces_private_modes_and_refuses_group_world_readable() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("xmsg.db");
    {
        let conn = Connection::open(&db_path).unwrap();
        xmsg::storage::init_db(&conn).unwrap();
    }

    let backup_dir = dir.path().join("backup-private");
    backup_to_dir(&db_path, None, &backup_dir).unwrap();

    let dir_mode = fs::metadata(&backup_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700, "backup dir must be 0700");

    for entry in fs::read_dir(&backup_dir).unwrap() {
        let entry = entry.unwrap();
        let mode = fs::metadata(entry.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "backup file {:?} must be 0600", entry.path());
    }

    // Existing world/group-readable target is refused by backup_to_dir and verify_backup_dir.
    let existing_open = dir.path().join("existing-open");
    fs::create_dir(&existing_open).unwrap();
    fs::set_permissions(&existing_open, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(backup_to_dir(&db_path, None, &existing_open).is_err());

    fs::set_permissions(
        backup_dir.join("primary.sqlite"),
        fs::Permissions::from_mode(0o640),
    )
    .unwrap();
    assert!(verify_backup_dir(&backup_dir).is_err());

    fs::set_permissions(
        backup_dir.join("primary.sqlite"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    fs::set_permissions(&backup_dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(verify_backup_dir(&backup_dir).is_err());
}

#[test]
fn dcnm_online_backup_makes_progress_under_sustained_writes() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("xmsg.db");
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch("PRAGMA journal_mode = WAL;").unwrap();
        xmsg::storage::init_db(&conn).unwrap();
        // Seed ~1500 pages so step(100) needs many steps and 10ms pauses.
        let pad = "x".repeat(2000);
        let tx = conn.unchecked_transaction().unwrap();
        for i in 0..3000 {
            tx.execute(
                "INSERT INTO messages(id, created_at, session_id, from_name, bytes, outcome) VALUES(?1, ?2, 's1', ?3, 2000, 'queued')",
                rusqlite::params![format!("seed-{i}"), 1700000000 + i, pad],
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }

    let stop = Arc::new(AtomicBool::new(false));
    let writer_stop = stop.clone();
    let writer_db = db_path.clone();
    let writer = std::thread::spawn(move || {
        let conn = Connection::open(&writer_db).unwrap();
        conn.execute_batch("PRAGMA synchronous = OFF;").unwrap();
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        let mut seq = 0i64;
        while !writer_stop.load(Ordering::Relaxed) {
            conn.execute(
                "INSERT INTO messages(id, created_at, session_id, from_name, bytes, outcome) VALUES(?1, ?2, 's1', 'a', 10, 'queued')",
                rusqlite::params![format!("sustained-{seq}"), 1700002000 + seq],
            )
            .unwrap();
            seq += 1;
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        seq
    });

    std::thread::sleep(std::time::Duration::from_millis(20));
    let backup_dir = dir.path().join("backup-sustained");
    let (tx, rx) = std::sync::mpsc::channel();
    let db_clone = db_path.clone();
    let bdir_clone = backup_dir.clone();
    std::thread::spawn(move || {
        let res = backup_to_dir(&db_clone, None, &bdir_clone);
        let _ = tx.send(res);
    });

    let res = rx.recv_timeout(std::time::Duration::from_secs(5));
    stop.store(true, Ordering::Relaxed);
    let _ = writer.join();
    let manifest = res
        .expect("online backup livelocked under sustained 1ms writes (timed out at 5s)")
        .unwrap();
    assert_eq!(verify_backup_dir(&backup_dir).unwrap(), manifest);

    let ro = Connection::open_with_flags(
        backup_dir.join("primary.sqlite"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let integrity: String = ro
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(integrity, "ok");
    let count: i64 = ro
        .query_row("SELECT COUNT(*) FROM messages", [], |r| r.get(0))
        .unwrap();
    assert!(count >= 3000, "expected >= 3000 rows, got {count}");
}

#[test]
fn dcnm_online_backup_final_step_held_lock_returns_err() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("xmsg.db");
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch("PRAGMA journal_mode = DELETE;").unwrap();
        xmsg::storage::init_db(&conn).unwrap();
        conn.execute(
            "INSERT INTO messages(id, created_at, session_id, from_name, bytes, outcome) VALUES('lock-1', 1700000000, 's1', 'a', 10, 'queued')",
            [],
        )
        .unwrap();
    }

    // Hold an exclusive lock on the DELETE-mode source DB so backup_step returns Busy.
    let holder = Connection::open(&db_path).unwrap();
    holder.execute_batch("BEGIN EXCLUSIVE;").unwrap();

    let backup_dir = dir.path().join("backup-locked");
    let res = backup_to_dir(&db_path, None, &backup_dir);
    assert!(
        res.is_err(),
        "backup must return Err when source remains exclusively locked, not silent Ok: {res:?}"
    );
    drop(holder);
}

#[test]
fn dcnm_collector_backup_with_concurrent_writer_never_hits_busy() {
    use xmsg::observe_collector_store::{NodePolicy, Store};
    use xmsg::observe_export::ExportPage;

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("xmsg.db");
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch("PRAGMA journal_mode = WAL;").unwrap();
        xmsg::storage::init_db(&conn).unwrap();
    }

    let collector_dir = dir.path().join("collector");
    let node = "collector.node";
    let seed_node = "seed-0";
    let store = Arc::new(
        Store::open(
            &collector_dir,
            vec![
                NodePolicy {
                    relay: None,
                    node: seed_node.into(),
                    labels: false,
                    supported: true,
                },
                NodePolicy {
                    relay: None,
                    node: node.into(),
                    labels: false,
                    supported: true,
                },
            ],
            Arc::new(|| 1700000000),
        )
        .unwrap(),
    );
    let scope = "a".repeat(64);
    // Seed 5000 rows in collector.sqlite (DELETE journal mode).
    let mut seed_seq = 1i64;
    for _batch in 0..25 {
        let events: Vec<_> = (0..200)
            .map(|_| {
                let s = seed_seq;
                seed_seq += 1;
                serde_json::json!({
                    "sequence": s,
                    "observed_at": 1700000000,
                    "persisted_at": 1700000000,
                    "kind": "message_recorded",
                    "available": "not_recorded",
                })
            })
            .collect();
        let next = seed_seq - 1;
        let page: ExportPage = serde_json::from_value(serde_json::json!({
            "v": 2,
            "node": seed_node,
            "epoch": "ep-1",
            "scope": scope,
            "events": events,
            "next": next,
            "has_more": false,
            "gaps": [],
            "available": true,
        }))
        .unwrap();
        store
            .ingest_page(seed_node, &store.cursor(seed_node).unwrap(), page)
            .unwrap();
    }
    let seq = 1i64;

    let stop = Arc::new(AtomicBool::new(false));
    let writer_stop = stop.clone();
    let writer_store = store.clone();
    let writer_scope = scope.clone();
    let writer = std::thread::spawn(move || {
        let mut s = seq;
        let mut commits = 0usize;
        while !writer_stop.load(Ordering::Relaxed) {
            let page: ExportPage = serde_json::from_value(serde_json::json!({
                "v": 2,
                "node": node,
                "epoch": "ep-1",
                "scope": writer_scope,
                "events": [{
                    "sequence": s,
                    "observed_at": 1700000000,
                    "persisted_at": 1700000000,
                    "kind": "message_recorded",
                    "available": "not_recorded",
                }],
                "next": s,
                "has_more": false,
                "gaps": [],
                "available": true,
            }))
            .unwrap();
            writer_store
                .ingest_page(node, &writer_store.cursor(node).unwrap(), page)
                .unwrap();
            s += 1;
            commits += 1;
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        commits
    });

    std::thread::sleep(std::time::Duration::from_millis(15));
    let backup_dir = dir.path().join("backup-collector");
    let manifest = backup_to_dir(&db_path, Some(&collector_dir), &backup_dir).unwrap();
    stop.store(true, Ordering::Relaxed);
    let commits = writer.join().unwrap();
    assert!(
        commits > 0,
        "expected concurrent collector commits during backup"
    );

    assert_eq!(manifest.stores.len(), 2);
    assert_eq!(verify_backup_dir(&backup_dir).unwrap(), manifest);
    let ro = Connection::open_with_flags(
        backup_dir.join("collector.sqlite"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let integrity: String = ro
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(integrity, "ok");

    // Also verify observe.sqlite (which previously had busy_timeout=50ms) waits across a >50ms
    // held read snapshot instead of failing with SQLITE_BUSY.
    let obs_dir = tempfile::tempdir().unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(obs_dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let obs_db = obs_dir.path().join("observe.sqlite");
    let primary = Arc::new(std::sync::Mutex::new(Connection::open(&db_path).unwrap()));
    let observer =
        xmsg::observe::Observer::start(&primary, &obs_db, "obs-node", Default::default());
    assert!(observer.flush_for_test(std::time::Duration::from_secs(2)));
    observer.publish(vec![xmsg::observe::Observation {
        kind: "message_recorded".into(),
        message_id: Some("obs-during-backup".into()),
        body_availability: "not_recorded".into(),
        ..Default::default()
    }]);
    assert!(observer.flush_for_test(std::time::Duration::from_secs(2)));

    let obs_lock = Connection::open(&obs_db).unwrap();
    obs_lock.execute_batch("BEGIN EXCLUSIVE;").unwrap();
    let releaser = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(150));
        obs_lock.execute_batch("ROLLBACK;").unwrap();
    });

    // At 50ms busy_timeout this read_page fails with Error::Unavailable; at 5000ms it waits.
    let page = observer.page(Default::default()).unwrap();
    releaser.join().unwrap();
    assert!(
        page.events
            .iter()
            .any(|e| e.observation.message_id.as_deref() == Some("obs-during-backup")),
        "published observation missing after busy wait"
    );
}

mod history_oracles {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::Command;

    use rusqlite::Connection;
    use sha2::{Digest, Sha256};
    use xmsg::backup::history::{
        check_raw_paths_not_sealed, enroll_source_capture_lease, import_backup_to_history,
        import_backup_to_history_with, init_history_root, inspect_history, resume_history,
        HistoryStep, Phase,
    };
    use xmsg::backup::{
        backup_to_dir, schema_fingerprint, verify_backup_for_history, BackupError, BackupManifest,
        CompletionMarker, SchemaCatalog, COMPLETED_FILENAME, MANIFEST_FILENAME,
    };
    use xmsg::install_paths::{
        check_not_sealed_history_path, FixtureHomeLookup, InstallError, Platform, ResolveEnv,
        SEALED_HISTORY_MARKER,
    };
    use xmsg::runtime_lock::{AuthorityLockGuard, StateLock};

    fn test_env<'a>(home: Option<&Path>, lookup: &'a FixtureHomeLookup) -> ResolveEnv<'a> {
        ResolveEnv {
            home: home.map(|p| p.as_os_str().to_os_string()),
            xdg_config_home: None,
            xdg_state_home: None,
            xdg_runtime_dir: None,
            darwin_user_temp_dir: None,
            system_tmp: std::path::PathBuf::from("/tmp"),
            platform: Platform::current(),
            euid: unsafe { libc::geteuid() },
            home_lookup: lookup,
        }
    }

    fn resign_manifest(backup_dir: &Path, manifest: &BackupManifest) {
        let mpath = backup_dir.join(MANIFEST_FILENAME);
        fs::set_permissions(&mpath, fs::Permissions::from_mode(0o600)).unwrap();
        let mbytes = serde_json::to_vec_pretty(manifest).unwrap();
        fs::write(&mpath, &mbytes).unwrap();
        let msha = hex::encode(Sha256::digest(&mbytes));

        let cpath = backup_dir.join(COMPLETED_FILENAME);
        fs::set_permissions(&cpath, fs::Permissions::from_mode(0o600)).unwrap();
        let marker = CompletionMarker {
            format_version: manifest.format_version,
            manifest_sha256: msha,
            completed_at_epoch: manifest.created_at_epoch,
        };
        fs::write(&cpath, serde_json::to_vec_pretty(&marker).unwrap()).unwrap();
    }

    #[test]
    fn o1_hot_journal_classification_and_no_spill_negative_control() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();

        // (a) Real hot rollback journal (spill + uncommitted pages -> SQLITE_READONLY_ROLLBACK).
        let hot_db = state_dir.join("hot.db");
        {
            let c = Connection::open(&hot_db).unwrap();
            c.execute_batch(
                "PRAGMA journal_mode = DELETE;
                 PRAGMA cache_size = 1;
                 CREATE TABLE t(id INTEGER PRIMARY KEY, payload TEXT);
                 INSERT INTO t(payload) VALUES ('initial');",
            )
            .unwrap();
        }
        let hot_journal = state_dir.join("hot.db-journal");
        {
            let c = Connection::open(&hot_db).unwrap();
            c.execute_batch(
                "PRAGMA journal_mode = DELETE;
                 PRAGMA cache_size = 1;
                 BEGIN IMMEDIATE;",
            )
            .unwrap();
            for i in 0..200 {
                c.execute(
                    "INSERT INTO t(payload) VALUES (?1)",
                    [format!("row-{i}-{}", "x".repeat(256))],
                )
                .unwrap();
            }
            let spilled_bytes = fs::read(&hot_journal).unwrap();
            assert!(!spilled_bytes.is_empty());
            c.execute_batch("ROLLBACK;").unwrap();
            drop(c);
            fs::write(&hot_journal, spilled_bytes).unwrap();
        }

        let err = backup_to_dir(&hot_db, None, &dir.path().join("bak-hot")).unwrap_err();
        assert!(
            matches!(err, BackupError::HotJournal(_)),
            "expected HotJournal for spilled uncommitted journal, got {err:?}"
        );

        // (b) Negative control: committed DB with a non-empty (8720-byte) no-spill journal header
        // succeeds (length-predicate-hot-journal mutant fails here).
        let clean_db = state_dir.join("clean.db");
        {
            let c = Connection::open(&clean_db).unwrap();
            xmsg::storage::init_db(&c).unwrap();
        }
        let clean_journal = state_dir.join("clean.db-journal");
        fs::write(&clean_journal, vec![0u8; 8720]).unwrap();
        let manifest = backup_to_dir(&clean_db, None, &dir.path().join("bak-clean")).unwrap();
        assert_eq!(manifest.stores.len(), 1);
    }

    #[test]
    fn o2_schema_catalog_migrated_variant_and_build_revision() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("xmsg.db");
        {
            // A real node's historical DDL (peer_mailbox from before 53afbb89 among others),
            // migrated forward.
            let c = Connection::open(&db_path).unwrap();
            c.execute_batch(UPGRADED_NODE_SCHEMA).unwrap();
            xmsg::storage::init_db(&c).unwrap();
        }

        let backup_dir = dir.path().join("bak");
        let mut manifest = backup_to_dir(&db_path, None, &backup_dir).unwrap();

        // (a) `unknown` build_revision must be refused (skip-build-revision mutant fails here).
        manifest.build_revision = "unknown".to_string();
        resign_manifest(&backup_dir, &manifest);
        let catalog = SchemaCatalog::current()
            .unwrap()
            .with_compatible_build("rev-compat-o2");
        assert!(matches!(
            verify_backup_for_history(&backup_dir, &catalog),
            Err(BackupError::IncompatibleBuild(_))
        ));

        // (b) Compatible build + migrated pre-53afbb89 primary passes (omit-migrated-variants fails here).
        manifest.build_revision = "rev-compat-o2".to_string();
        resign_manifest(&backup_dir, &manifest);
        verify_backup_for_history(&backup_dir, &catalog).unwrap();

        // (c) Manifest-consistent unknown table is refused by SchemaCatalog.
        let store_path = backup_dir.join(&manifest.stores[0].filename);
        fs::set_permissions(&store_path, fs::Permissions::from_mode(0o600)).unwrap();
        {
            let c = Connection::open(&store_path).unwrap();
            c.execute_batch("CREATE TABLE unexpected_extra(x INTEGER);")
                .unwrap();
            manifest.stores[0].schema_fingerprint = schema_fingerprint(&c).unwrap();
        }
        let bytes = fs::read(&store_path).unwrap();
        manifest.stores[0].size_bytes = bytes.len() as u64;
        manifest.stores[0].sha256 = hex::encode(Sha256::digest(&bytes));
        resign_manifest(&backup_dir, &manifest);
        assert!(matches!(
            verify_backup_for_history(&backup_dir, &catalog),
            Err(BackupError::SchemaCatalogMismatch { .. })
        ));
    }

    #[test]
    fn o3_multi_role_lock_reverse_release_and_custody() {
        let dir = tempfile::tempdir().unwrap();
        let state_root = dir.path().join("state");
        let collector_dir = dir.path().join("collector");
        fs::create_dir_all(&state_root).unwrap();
        fs::create_dir_all(&collector_dir).unwrap();
        fs::set_permissions(&state_root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&collector_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let primary_db = state_root.join("xmsg.db");
        {
            let c = Connection::open(&primary_db).unwrap();
            xmsg::storage::init_db(&c).unwrap();
        }

        // (a) serve.lock held -> refused.
        {
            let _serve = StateLock::try_acquire(&state_root).unwrap();
            let err =
                enroll_source_capture_lease(Some(&state_root), Some(&collector_dir), &primary_db)
                    .unwrap_err();
            assert!(matches!(err, BackupError::LockHeld(_)));
        }

        // (b) authority.lock held while serve.lock is free -> refused (lock-serve-only mutant fails),
        // and serve.lock taken during step 1 is released in reverse order so StateLock::try_acquire succeeds.
        {
            let _auth = AuthorityLockGuard::try_acquire(&collector_dir).unwrap();
            let err =
                enroll_source_capture_lease(Some(&state_root), Some(&collector_dir), &primary_db)
                    .unwrap_err();
            assert!(matches!(err, BackupError::LockHeld(_)));
            let _serve_after = StateLock::try_acquire(&state_root).unwrap();
        }

        // (c) Group/world-readable backup directory is refused.
        let backup_dir = dir.path().join("bak-open");
        backup_to_dir(&primary_db, None, &backup_dir).unwrap();
        fs::set_permissions(&backup_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let catalog = SchemaCatalog::current()
            .unwrap()
            .with_compatible_build("rev-o3");
        assert!(matches!(
            verify_backup_for_history(&backup_dir, &catalog),
            Err(BackupError::InvalidSet(_, _))
        ));
    }

    #[test]
    fn o4_c3_namespace_and_marker_fence_before_ca_and_openers() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let ns = home.join(".local/share/xmsg/sealed-history");
        let root = ns.join("node-1");
        fs::create_dir_all(&home).unwrap();
        let lookup = FixtureHomeLookup(Some(home.clone()));
        let env = test_env(Some(&home), &lookup);

        init_history_root(&root, &env).unwrap();

        // (a) Reserved namespace check refuses before initialize_ca_dir can create ca.crt/ca.key.
        let ca_dir = root.join("ca");
        let err = check_raw_paths_not_sealed(&[Some(&ca_dir)], &env).unwrap_err();
        assert!(matches!(err, InstallError::ReservedHistoryNamespace { .. }));
        assert!(!ca_dir.exists());

        // Real binary invocation with --enroll-ca-dir inside a marked .xmsg-history root
        // must refuse before initialize_ca_dir creates ca.crt/ca.key (check-quarantine-after-ca-init mutant).
        let bin = env!("CARGO_BIN_EXE_xmsg");
        let marked_ca_dir = root.join("marked-ca");
        fs::create_dir_all(&marked_ca_dir).unwrap();
        fs::set_permissions(&marked_ca_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let out = Command::new(bin)
            .env_clear()
            .env("HOME", &home)
            .args([
                "serve",
                "--listen",
                "127.0.0.1:0",
                "--enroll-ca-dir",
                marked_ca_dir.to_str().unwrap(),
                "--enroll-listen",
                "127.0.0.1:0",
                "--enroll-policy",
                root.join("policy.json").to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(
            !marked_ca_dir.join("root.crt").exists() && !marked_ca_dir.join("root.key").exists(),
            "initialize_ca_dir ran before reserved/marker fence"
        );

        // (b) Marked .xmsg-history root refuses even when UID has no passwd home (P1).
        let no_home_lookup = FixtureHomeLookup(None);
        let no_home_env = test_env(None, &no_home_lookup);
        assert!(matches!(
            init_history_root(&root, &no_home_env),
            Err(BackupError::HistoryUnavailable(_))
        ));
        assert!(matches!(
            check_not_sealed_history_path(&root.join("xmsg.db"), &no_home_env),
            Err(InstallError::ReservedHistoryNamespace { .. })
        ));
        let plain_db = dir.path().join("plain/xmsg.db");
        check_not_sealed_history_path(&plain_db, &no_home_env).unwrap();

        assert!(root.join(SEALED_HISTORY_MARKER).is_dir());
    }

    #[test]
    fn o5_history_import_isolates_active_paths_and_inspects_immutable() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let active_state = dir.path().join("active-state");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&active_state).unwrap();
        fs::set_permissions(&active_state, fs::Permissions::from_mode(0o700)).unwrap();

        let active_db = active_state.join("xmsg.db");
        {
            let c = Connection::open(&active_db).unwrap();
            xmsg::storage::init_db(&c).unwrap();
            c.execute(
                "INSERT INTO messages (id, created_at, session_id, from_name, bytes, outcome)
                 VALUES ('m-hist-1', 100, 's1', 'alice', 5, 'delivered')",
                [],
            )
            .unwrap();
        }

        let backup_dir = dir.path().join("bak");
        let mut manifest = backup_to_dir(&active_db, None, &backup_dir).unwrap();
        manifest.build_revision = "rev-compat-o5".to_string();
        resign_manifest(&backup_dir, &manifest);

        // Delete active_db so we can prove import never recreates or writes active_db.
        fs::remove_file(&active_db).unwrap();

        let lookup = FixtureHomeLookup(Some(home.clone()));
        let env = test_env(Some(&home), &lookup);
        let history_root = home.join(".local/share/xmsg/sealed-history/node-main");
        init_history_root(&history_root, &env).unwrap();

        let catalog = SchemaCatalog::current()
            .unwrap()
            .with_compatible_build("rev-compat-o5");
        import_backup_to_history(&history_root, &backup_dir, "set-001", &catalog, &env).unwrap();

        // publish-primary-at-active-path mutant would fail here:
        assert!(
            !active_db.exists(),
            "history import must never write active paths"
        );

        let inspected = inspect_history(&history_root, "set-001", &env).unwrap();
        assert_eq!(inspected.set_id, "set-001");
        assert_eq!(inspected.members.len(), 1);
        assert_eq!(inspected.members[0].basename, "primary.history");
        let sealed_file = history_root.join("sets/set-001/primary.history");
        assert_eq!(
            fs::metadata(&sealed_file).unwrap().permissions().mode() & 0o777,
            0o400
        );
    }

    /// Schema only (DDL and user_version, no rows) of a deployed node's primary database that an
    /// earlier main build created and later builds upgraded in place.
    const UPGRADED_NODE_SCHEMA: &str = include_str!("fixtures/primary-schema-upgraded-node.sql");

    #[test]
    fn p1_real_upgraded_node_schema_is_in_catalog() {
        let catalog = SchemaCatalog::current().unwrap();
        let fresh = Connection::open_in_memory().unwrap();
        xmsg::storage::init_db(&fresh).unwrap();
        catalog.verify_schema("primary", &fresh).unwrap();

        // Upgrading the real node to this build is this build's `init_db` on its schema.
        let node = Connection::open_in_memory().unwrap();
        node.execute_batch(UPGRADED_NODE_SCHEMA).unwrap();
        xmsg::storage::init_db(&node).unwrap();
        // Positive control that the fixture is a migrated node: its stored SQL differs from fresh.
        assert_ne!(
            schema_fingerprint(&node).unwrap(),
            schema_fingerprint(&fresh).unwrap()
        );
        catalog.verify_schema("primary", &node).unwrap();
    }

    fn fresh_primary_with(sql: &str) -> Connection {
        let c = Connection::open_in_memory().unwrap();
        xmsg::storage::init_db(&c).unwrap();
        c.execute_batch(sql).unwrap();
        c
    }

    #[test]
    fn q3_structural_catalog_refuses_tampered_primary_schemas() {
        let catalog = SchemaCatalog::current().unwrap();
        for (arm, sql, named) in [
            (
                "extra table",
                "CREATE TABLE unexpected_extra(x INTEGER)",
                "table unexpected_extra",
            ),
            (
                "extra column",
                "ALTER TABLE pairing_grants ADD COLUMN smuggled TEXT",
                "column pairing_grants.smuggled",
            ),
            (
                "dropped column",
                "ALTER TABLE session_activity_meta DROP COLUMN revision",
                "column session_activity_meta.revision",
            ),
            (
                "dropped index",
                "DROP INDEX executor_forward_audit_class_at",
                "index executor_forward_audit_class_at",
            ),
            (
                "index on other columns",
                "DROP INDEX executor_forward_audit_class_at;
                 CREATE INDEX executor_forward_audit_class_at ON executor_forward_audit(at, class);",
                "index executor_forward_audit_class_at columns",
            ),
        ] {
            let err = catalog
                .verify_schema("primary", &fresh_primary_with(sql))
                .unwrap_err();
            assert!(
                matches!(&err, BackupError::SchemaCatalogMismatch { detail, .. } if detail.contains(named)),
                "{arm}: {err}"
            );
        }
    }

    fn sealed_root_with_ca_dir() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let lookup = FixtureHomeLookup(Some(home.clone()));
        let env = test_env(Some(&home), &lookup);
        let root = home.join(".local/share/xmsg/sealed-history/node-1");
        init_history_root(&root, &env).unwrap();
        let ca = root.join("ca");
        fs::create_dir_all(&ca).unwrap();
        fs::set_permissions(&ca, fs::Permissions::from_mode(0o700)).unwrap();
        (dir, home, ca)
    }

    fn file_names(dir: &Path) -> Vec<std::ffi::OsString> {
        let mut names: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn p2_offline_enroll_ca_refuses_a_sealed_history_ca_dir() {
        let bin = env!("CARGO_BIN_EXE_xmsg");
        // (a) init must not write root material into a sealed-history root.
        let (_dir, home, ca) = sealed_root_with_ca_dir();
        let out = Command::new(bin)
            .env_clear()
            .env("HOME", &home)
            .args(["enroll-ca", "--enroll-ca-dir", ca.to_str().unwrap(), "init"])
            .output()
            .unwrap();
        assert!(
            file_names(&ca).is_empty(),
            "enroll-ca init wrote {:?} into a sealed-history root (status {:?})",
            file_names(&ca),
            out.status.code()
        );
        assert!(!out.status.success());

        // (b) bind and unbind must refuse a sealed CA dir before the CA or the database opens.
        for action in [
            &["bind", "alice", "provider", "sub"][..],
            &["unbind", "alice"][..],
        ] {
            let (dir, home, ca) = sealed_root_with_ca_dir();
            let outside = dir.path().join("outside-ca");
            let init = Command::new(bin)
                .env_clear()
                .env("HOME", &home)
                .args([
                    "enroll-ca",
                    "--enroll-ca-dir",
                    outside.to_str().unwrap(),
                    "init",
                ])
                .output()
                .unwrap();
            assert!(init.status.success(), "control: init outside the root");
            for f in ["root.crt", "root.key"] {
                fs::copy(outside.join(f), ca.join(f)).unwrap();
            }
            let before = file_names(&ca);
            let state = dir.path().join("state");
            fs::create_dir_all(&state).unwrap();
            fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
            let db = state.join("xmsg.db");
            let policy = dir.path().join("policy.json");
            fs::write(&policy, "{}").unwrap();
            let out = Command::new(bin)
                .env_clear()
                .env("HOME", &home)
                .args([
                    "enroll-ca",
                    "--enroll-ca-dir",
                    ca.to_str().unwrap(),
                    "--enroll-policy",
                    policy.to_str().unwrap(),
                    "--db-path",
                    db.to_str().unwrap(),
                ])
                .args(action)
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                !out.status.success() && stderr.contains("sealed-history"),
                "{action:?} with a sealed CA dir: status {:?}, stderr {stderr}",
                out.status.code()
            );
            assert!(
                !db.exists(),
                "{action:?} opened the database before refusing"
            );
            assert_eq!(file_names(&ca), before);
        }
    }

    /// A compatible backup and an initialized history root under a fixture home.
    struct Ledger {
        _dir: tempfile::TempDir,
        home: std::path::PathBuf,
        backup: std::path::PathBuf,
        root: std::path::PathBuf,
        catalog: SchemaCatalog,
    }

    impl Ledger {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let home = dir.path().join("home");
            let state = dir.path().join("state");
            fs::create_dir_all(&home).unwrap();
            fs::create_dir_all(&state).unwrap();
            fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
            let db = state.join("xmsg.db");
            xmsg::storage::init_db(&Connection::open(&db).unwrap()).unwrap();
            let backup = dir.path().join("bak");
            let mut manifest = backup_to_dir(&db, None, &backup).unwrap();
            manifest.build_revision = "rev-ledger".to_string();
            resign_manifest(&backup, &manifest);
            let root = home.join(".local/share/xmsg/sealed-history/node-1");
            let lookup = FixtureHomeLookup(Some(home.clone()));
            init_history_root(&root, &test_env(Some(&home), &lookup)).unwrap();
            let catalog = SchemaCatalog::current()
                .unwrap()
                .with_compatible_build("rev-ledger");
            Self {
                _dir: dir,
                home,
                backup,
                root,
                catalog,
            }
        }

        fn import(
            &self,
            set_id: &str,
            hook: &mut dyn FnMut(HistoryStep) -> Result<(), BackupError>,
        ) -> Result<BackupManifest, BackupError> {
            let lookup = FixtureHomeLookup(Some(self.home.clone()));
            let env = test_env(Some(&self.home), &lookup);
            import_backup_to_history_with(
                &self.root,
                &self.backup,
                set_id,
                &self.catalog,
                &env,
                hook,
            )
        }

        /// Imports, stopping as a crash would right after `at`.
        fn crash_at(&self, set_id: &str, at: HistoryStep) {
            let err = self
                .import(set_id, &mut |step| {
                    if step == at {
                        Err(BackupError::HistoryFenced("simulated crash".into()))
                    } else {
                        Ok(())
                    }
                })
                .unwrap_err();
            assert!(err.to_string().contains("simulated crash"), "{err}");
        }

        fn resume(&self) -> Result<Phase, BackupError> {
            let lookup = FixtureHomeLookup(Some(self.home.clone()));
            resume_history(&self.root, &test_env(Some(&self.home), &lookup))
        }

        fn inspect(&self, set_id: &str) -> Result<usize, BackupError> {
            let lookup = FixtureHomeLookup(Some(self.home.clone()));
            inspect_history(&self.root, set_id, &test_env(Some(&self.home), &lookup))
                .map(|s| s.members.len())
        }

        fn primary_file(&self) -> std::path::PathBuf {
            let name = fs::read_dir(&self.backup)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .find(|n| n.starts_with("primary"))
                .unwrap();
            self.backup.join(name)
        }
    }

    #[test]
    fn l3_member_swapped_after_verify_is_refused_before_sealing() {
        let l = Ledger::new();
        let member = l.primary_file();
        let err = l
            .import("set-1", &mut |step| {
                if step == HistoryStep::SelectorUpdated(Phase::ImportPending) {
                    // Swap the verified member for different bytes before the importer reads it.
                    fs::set_permissions(&member, fs::Permissions::from_mode(0o600)).unwrap();
                    let mut bytes = fs::read(&member).unwrap();
                    let last = bytes.len() - 1;
                    bytes[last] ^= 0xff;
                    fs::write(&member, bytes).unwrap();
                }
                Ok(())
            })
            .unwrap_err();
        assert!(
            matches!(err, BackupError::InvalidSet(_, ref why) if why.contains("do not match")),
            "{err:?}"
        );
        assert!(!l.root.join("sets/set-1/primary.history").exists());
        assert!(l.inspect("set-1").is_err());
        assert_eq!(l.resume().unwrap(), Phase::RolledBack);
    }

    #[test]
    fn l4a_crash_after_placement_leaves_a_pending_set_resume_releases() {
        let l = Ledger::new();
        l.crash_at("set-1", HistoryStep::MembersPlaced);
        assert!(
            l.inspect("set-1").is_err(),
            "a pending set is not inspectable"
        );
        // The interrupted publication is recorded, so the set ID is not blocked forever.
        assert!(matches!(
            l.import("set-1", &mut |_| Ok(())),
            Err(BackupError::HistoryFenced(_))
        ));
        assert_eq!(l.resume().unwrap(), Phase::RolledBack);
        l.import("set-1", &mut |_| Ok(())).unwrap();
        assert_eq!(l.inspect("set-1").unwrap(), 1);
    }

    #[test]
    fn l4b_resume_moves_the_objects_its_rollback_describes() {
        let l = Ledger::new();
        l.crash_at("set-1", HistoryStep::MembersPlaced);
        let placed = fs::read(l.root.join("sets/set-1/primary.history")).unwrap();
        assert_eq!(l.resume().unwrap(), Phase::RolledBack);
        assert!(
            !l.root.join("sets/set-1").exists(),
            "rolled-back set left in sets/"
        );
        let retained: Vec<_> = fs::read_dir(l.root.join("rolled-back"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(retained.len(), 1);
        assert_eq!(
            fs::read(retained[0].join("primary.history")).unwrap(),
            placed
        );
        // Resume is idempotent once rolled back.
        assert_eq!(l.resume().unwrap(), Phase::RolledBack);
    }

    #[test]
    fn l4c_next_receipt_with_old_selector_is_repaired_by_resume() {
        // Committed receipt published, selector still on the sealed receipt: adopt it.
        let l = Ledger::new();
        l.crash_at("set-1", HistoryStep::ReceiptPublished(Phase::Committed));
        assert!(
            l.inspect("set-1").is_err(),
            "an interrupted transition fences readers"
        );
        assert_eq!(l.resume().unwrap(), Phase::Committed);
        assert_eq!(l.inspect("set-1").unwrap(), 1);

        // Import-pending receipt published, selector on the prior head: adopt, then roll back.
        let l = Ledger::new();
        l.crash_at("set-1", HistoryStep::ReceiptPublished(Phase::ImportPending));
        assert_eq!(l.resume().unwrap(), Phase::RolledBack);
        l.import("set-1", &mut |_| Ok(())).unwrap();
        assert_eq!(l.inspect("set-1").unwrap(), 1);

        // A committed receipt whose sealed member no longer matches is not adopted.
        let l = Ledger::new();
        l.crash_at("set-1", HistoryStep::ReceiptPublished(Phase::Committed));
        let sealed = l.root.join("sets/set-1");
        fs::set_permissions(&sealed, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_file(sealed.join("primary.history")).unwrap();
        assert!(l.resume().is_err());
        assert!(l.inspect("set-1").is_err());
    }

    /// Publishes a linked receipt past the selector: `phase`, `operation_id` and `set_id` as
    /// given, with no members, as only a writer inside the marker directory could.
    fn craft_next_receipt(root: &Path, phase: u8, operation_id: &str, set_id: &str) {
        let put = |b: &mut Vec<u8>, s: &str| {
            b.extend_from_slice(&(s.len() as u32).to_be_bytes());
            b.extend_from_slice(s.as_bytes());
        };
        let marker = root.join(SEALED_HISTORY_MARKER);
        let sel = fs::read(marker.join("selector")).unwrap();
        let seq = u64::from_be_bytes(sel[22..30].try_into().unwrap());
        let mut r = b"XHST\x02\x01".to_vec();
        r.extend_from_slice(&sel[6..22]);
        r.extend_from_slice(&(seq + 1).to_be_bytes());
        r.extend_from_slice(&sel[30..62]);
        put(&mut r, operation_id);
        put(&mut r, set_id);
        r.push(phase);
        r.extend_from_slice(&[0u8; 32]);
        r.extend_from_slice(&0u32.to_be_bytes());
        r.push(0);
        let path = marker.join(format!("{:020}.receipt", seq + 1));
        fs::write(&path, &r).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[test]
    fn v1_crafted_import_pending_for_a_committed_set_is_not_adopted() {
        let l = Ledger::new();
        l.import("set-1", &mut |_| Ok(())).unwrap();
        assert_eq!(l.inspect("set-1").unwrap(), 1, "control: set-1 committed");
        craft_next_receipt(&l.root, Phase::ImportPending as u8, "import-set-1", "set-1");
        assert!(
            l.resume().is_err(),
            "receipt naming a committed set adopted"
        );
        assert!(l.root.join("sets/set-1/primary.history").exists());
        assert!(!l.root.join("rolled-back").exists());

        // A pending import for a set that is not committed, with the importer's operation ID,
        // is still adopted and rolled back (positive control for the same crafted shape).
        let l = Ledger::new();
        l.import("set-1", &mut |_| Ok(())).unwrap();
        craft_next_receipt(&l.root, Phase::ImportPending as u8, "import-set-2", "set-2");
        assert_eq!(l.resume().unwrap(), Phase::RolledBack);
        assert_eq!(l.inspect("set-1").unwrap(), 1);

        // A foreign operation ID is refused.
        let l = Ledger::new();
        craft_next_receipt(&l.root, Phase::ImportPending as u8, "other-op", "set-3");
        assert!(l.resume().is_err());
    }
}
