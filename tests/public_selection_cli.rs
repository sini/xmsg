use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use xmsg::public_selection::{self as ps, Harness, Key, Observation};

const BIN: &str = env!("CARGO_BIN_EXE_xmsg");
const UUID: &str = "33333333-3333-4333-8333-333333333333";

fn run(db: &Path, args: &[&str]) -> Output {
    Command::new(BIN)
        .args(["observe", "public", "--db-path"])
        .arg(db)
        .args(args)
        .env_remove("XMSG_PUBLIC_SELECTION_CONFIG")
        .output()
        .unwrap()
}

/// A node DB holding one recorded generation whose cwd is under a private root.
fn node(dir: &Path) -> (PathBuf, PathBuf, Key) {
    let private = dir.join("nix-config");
    std::fs::create_dir_all(&private).unwrap();
    let private = private.canonicalize().unwrap();
    let config_path = dir.join("selection.json");
    std::fs::write(
        &config_path,
        serde_json::json!({ "rules": ["repo"], "private_roots": [private] }).to_string(),
    )
    .unwrap();
    let config = ps::Config::load(&config_path).unwrap();
    let db_path = dir.join("xmsg.db");
    let mut db = rusqlite::Connection::open(&db_path).unwrap();
    xmsg::storage::init_db(&db).unwrap();
    let key = Key::new(UUID, "claude:4242:4242-start:1700000000");
    let observation = Observation {
        harness: Harness::Claude,
        key: key.clone(),
        tuple: "synthetic".into(),
        cwd: private,
        name: "nixos".into(),
        ancestors: vec![(4242, "4242-start".into())],
        position: None,
    };
    ps::reconcile(&mut db, &config, &[observation], 1).unwrap();
    (db_path, config_path, key)
}

fn verdict(db: &Path, config: &Path) -> serde_json::Value {
    let out = run(db, &["list", "--config", config.to_str().unwrap()]);
    assert!(out.status.success(), "{out:?}");
    let rows: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    rows[0]["verdict"].clone()
}

#[test]
fn cli_overrides_name_an_exact_recorded_generation() {
    let dir = tempfile::tempdir().unwrap();
    let (db, config, key) = node(dir.path());
    assert_eq!(verdict(&db, &config)["detail"], "private_root");

    // A generation the node never recorded is refused; nothing is written.
    let out = run(&db, &["set-public", UUID, "claude:4242:reused:1700000000"]);
    assert!(
        !out.status.success(),
        "CLI must refuse an unrecorded generation"
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("no recorded generation"));

    let out = run(
        &db,
        &[
            "set-public",
            UUID,
            &key.generation,
            "--activation",
            "backfill",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    let shown = verdict(&db, &config);
    assert_eq!(
        (shown["verdict"].as_str(), shown["detail"].as_str()),
        (Some("public"), Some("backfill"))
    );

    let out = run(&db, &["set-private", UUID, &key.generation]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(verdict(&db, &config)["detail"], "force_private");

    let rows = rusqlite::Connection::open(&db)
        .unwrap()
        .prepare("SELECT source,action,activation,actor FROM public_overrides ORDER BY seq")
        .unwrap()
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(
        (rows[0].0.as_str(), rows[0].1.as_str(), rows[0].2.as_str()),
        ("cli", "public", "backfill")
    );
    assert_eq!(
        (rows[1].1.as_str(), rows[1].2.as_str()),
        ("private", "forward")
    );
    let actor: serde_json::Value = serde_json::from_str(&rows[0].3).unwrap();
    assert!(
        actor["uid"].is_u64() && actor["pid"].is_u64() && actor["exe"].is_string(),
        "{actor}"
    );
}

#[test]
fn cli_never_creates_a_node_db() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("absent.db");
    let out = run(&db, &["clear", UUID, "claude:1:1:1"]);
    assert!(!out.status.success());
    assert!(!db.exists(), "the CLI created a node database");
}
