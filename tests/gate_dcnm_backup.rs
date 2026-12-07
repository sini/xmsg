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
