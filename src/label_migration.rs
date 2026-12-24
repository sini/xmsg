//! Offline label cutover. The versioned snapshot and the imported pins commit together.
use rusqlite::{params, Connection, Error, Result};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Serialize)]
pub struct Preview {
    pub applied: bool,
    pub reconciliation_required: bool,
    pub counts: BTreeMap<String, usize>,
    pub review: Vec<Route>,
}

#[derive(Serialize)]
pub struct Route {
    pub harness: String,
    pub id: String,
    pub previous: String,
    pub source: String,
    #[serde(skip)]
    user_name: Option<String>,
    #[serde(skip)]
    launch_closed: i64,
}

fn exists(db: &Connection, table: &str) -> Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?1)",
        [table],
        |r| r.get(0),
    )
}

fn conflict(reason: &str) -> Error {
    Error::SqliteFailure(
        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_MISMATCH),
        Some(format!(
            "label migration requires owner reconciliation: {reason}"
        )),
    )
}

fn atomic<T>(db: &Connection, work: impl FnOnce() -> Result<T>) -> Result<T> {
    // init_db also calls us inside its fresh-database transaction.
    db.execute_batch("SAVEPOINT label_cutover")?;
    let result = work().and_then(|value| {
        db.execute_batch("RELEASE label_cutover")?;
        Ok(value)
    });
    if result.is_err() {
        db.execute_batch("ROLLBACK TO label_cutover; RELEASE label_cutover")?;
    }
    result
}

fn prototype(db: &Connection) -> Result<bool> {
    Ok(exists(db, "claude_label_successions")? || exists(db, "claude_lineage_decisions")?)
}

fn changed(db: &Connection) -> Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM claude_labels)
          OR EXISTS(SELECT 1 FROM label_receipts)
          OR EXISTS(SELECT 1 FROM label_launches)
          OR EXISTS(SELECT session_id,generation,harness FROM label_migration_public_v2
                    EXCEPT SELECT session_id,generation,harness FROM public_generations WHERE name='')
          OR EXISTS(SELECT harness,id,source,label,revision FROM label_pins
                    EXCEPT SELECT harness,id,source,label,1 FROM label_migration_v2 WHERE source IN ('launch','legacy'))
          OR EXISTS(SELECT harness,id,source,label,1 FROM label_migration_v2 WHERE source IN ('launch','legacy')
                    EXCEPT SELECT harness,id,source,label,revision FROM label_pins)
          OR EXISTS(SELECT root_id,label FROM codex_roots
                    EXCEPT SELECT id,label FROM label_migration_v2 WHERE harness='codex')
          OR EXISTS(SELECT id,label FROM label_migration_v2 WHERE harness='codex'
                    EXCEPT SELECT root_id,label FROM codex_roots)",
        [],
        |r| r.get(0),
    )
}

fn inventory(db: &Connection) -> Result<Preview> {
    let applied = exists(db, "label_migration_v2")?;
    let held = prototype(db)?;
    let known_writer = !held && db.query_row(
        "SELECT user_version=?1 AND
           (SELECT group_concat(name, ',') FROM (SELECT name FROM pragma_table_info('claude_labels') ORDER BY cid))
             = 'id,label,user_name,launch_closed' FROM pragma_user_version",
        [crate::storage::SCHEMA_VERSION],
        |r| r.get::<_, Option<bool>>(0),
    )?.unwrap_or(false);
    let query = if applied {
        "SELECT harness,id,label,user_name,launch_closed,source FROM label_migration_v2 ORDER BY harness,id"
    } else {
        "SELECT 'claude' AS harness,id,label,user_name,launch_closed,NULL FROM claude_labels
         UNION ALL SELECT 'codex',root_id,label,NULL,0,NULL FROM codex_roots ORDER BY harness,id"
    };
    let mut counts = BTreeMap::new();
    let mut review = Vec::new();
    let mut statement = db.prepare(query)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let harness: String = row.get(0)?;
        let previous: String = row.get(2)?;
        let user_name: Option<String> = row.get(3)?;
        let launch_closed: i64 = row.get(4)?;
        let source = row.get::<_, Option<String>>(5)?.unwrap_or_else(|| {
            match harness.as_str() {
                "codex" if !previous.is_empty() => "legacy",
                "codex" => "empty",
                _ if user_name.as_deref() == Some(&previous) => "file_or_unproven",
                _ if known_writer && launch_closed == 1 && crate::labels::valid(&previous) => {
                    "launch"
                }
                _ => "unproven",
            }
            .to_owned()
        });
        *counts.entry(source.clone()).or_default() += 1;
        review.push(Route {
            harness,
            id: row.get(1)?,
            previous,
            source,
            user_name,
            launch_closed,
        });
    }
    Ok(Preview {
        applied,
        reconciliation_required: held || (applied && changed(db)?),
        counts,
        review,
    })
}

/// Read the original routes without initializing or modifying the database.
pub fn preview(db: &Connection) -> Result<Preview> {
    atomic(db, || inventory(db))
}

pub fn migrate(db: &Connection) -> Result<()> {
    atomic(db, || {
        if prototype(db)? {
            return Err(conflict("legacy succession tables present"));
        }
        if exists(db, "label_migration_v2")? {
            return Ok(());
        }
        let plan = inventory(db)?;
        db.execute_batch(
            "CREATE TABLE label_migration_v2(
               harness TEXT NOT NULL,id TEXT NOT NULL,label TEXT NOT NULL,user_name TEXT,
               launch_closed INTEGER NOT NULL,source TEXT NOT NULL,PRIMARY KEY(harness,id));
             CREATE TABLE label_migration_alerts_v2 AS SELECT * FROM no_listener_alerts;",
        )?;
        let mut save = db.prepare(
            "INSERT INTO label_migration_v2(harness,id,label,user_name,launch_closed,source)
             VALUES(?,?,?,?,?,?)",
        )?;
        for route in plan.review {
            save.execute(params![
                route.harness,
                route.id,
                route.previous,
                route.user_name,
                route.launch_closed,
                route.source
            ])?;
        }
        db.execute_batch(
            "INSERT INTO label_pins(harness,id,source,label,revision)
                SELECT harness,id,source,label,1 FROM label_migration_v2 WHERE source IN ('launch','legacy');
             CREATE TABLE label_migration_public_v2 AS
                SELECT session_id,generation,harness,name FROM public_generations g
                WHERE g.harness IN ('claude','codex','agy') AND g.name <> ''
                  AND NOT EXISTS(SELECT 1 FROM label_pins p WHERE p.harness=g.harness
                    AND p.id=g.session_id AND p.source='launch' AND p.label=g.name);
             UPDATE public_generations SET name='' WHERE (session_id,generation) IN
                (SELECT session_id,generation FROM label_migration_public_v2);
             DELETE FROM claude_labels;
             DELETE FROM no_listener_alerts;
             DELETE FROM location_cache;",
        )
    })
}

/// Restore the preflight snapshot only while all label writers are stopped.
pub fn rollback(db: &Connection) -> Result<()> {
    atomic(db, || {
        if !exists(db, "label_migration_v2")? {
            return Ok(());
        }
        if prototype(db)? || changed(db)? {
            return Err(conflict("label state changed after cutover"));
        }
        db.execute_batch(
            "DELETE FROM label_receipts;
             DELETE FROM label_launches;
             DELETE FROM label_pins;
             INSERT INTO claude_labels(id,label,user_name,launch_closed)
                SELECT id,label,user_name,launch_closed FROM label_migration_v2 WHERE harness='claude';
             DELETE FROM no_listener_alerts;
             INSERT INTO no_listener_alerts SELECT * FROM label_migration_alerts_v2;
             UPDATE public_generations AS g SET name=s.name FROM label_migration_public_v2 AS s
                WHERE g.session_id=s.session_id AND g.generation=s.generation AND g.harness=s.harness;
             DROP TABLE label_migration_public_v2;
             DROP TABLE label_migration_alerts_v2;
             DROP TABLE label_migration_v2;",
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{init_db, SCHEMA_N};

    fn legacy(db: &Connection) -> Result<()> {
        db.execute_batch(SCHEMA_N)?;
        db.execute_batch(crate::public_selection::SCHEMA)?;
        db.execute_batch(
            "PRAGMA user_version=3;
             INSERT INTO claude_labels VALUES
               ('launch','review',NULL,1),
               ('override','review','file spelling',1),
               ('equal','ambiguous','ambiguous',1),
               ('dormant','from-file','from-file',0),
               ('unknown','unverified',NULL,0),
               ('invalid','bad@name',NULL,1);
             INSERT INTO codex_roots(root_id,codex_home,owner_pid,owner_starttime,generation,label,cwd,registered_at)
               VALUES ('codex','/fixture',1,'123',3,'review-2','/fixture/review',2);
             INSERT INTO public_generations(session_id,generation,harness,tuple,cwd,name,ancestors,launch_join,recorded_at) VALUES
               ('launch','1','claude','[]','','review','[]','none',1),
               ('launch','2','claude','[]','','unverified','[]','none',1),
               ('dormant','1','claude','[]','','dormant','[]','none',1),
               ('codex','1','codex','[]','','review-2','[]','none',1),
               ('agy','1','agy','[]','','legacy','[]','none',1),
               ('bot','1','svc','[]','','bot','[]','none',1);
             INSERT INTO public_overrides(session_id,generation,source,action,activation,at,actor) VALUES
               ('codex','1','cli','public','forward',1,'owner'),
               ('agy','1','mc','private','forward',1,'owner');
             INSERT INTO no_listener_alerts VALUES ('from-file','request','sender',10,910);
             INSERT INTO location_cache VALUES ('from-file','elsewhere',10);",
        )
    }

    fn count(db: &Connection, table: &str) -> i64 {
        db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
            .unwrap()
    }

    #[test]
    fn preview_restart_and_rollback_keep_only_proven_launch_and_legacy_pins() -> Result<()> {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("labels.db");
        let db = Connection::open(&file)?;
        legacy(&db)?;
        let reader =
            Connection::open_with_flags(&file, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let plan = preview(&reader)?;
        assert!(!plan.applied && !plan.reconciliation_required);
        assert_eq!(plan.counts["launch"], 2);
        assert_eq!(plan.counts["legacy"], 1);
        assert_eq!(plan.counts["file_or_unproven"], 2);
        assert_eq!(plan.counts["unproven"], 2);
        assert!(!exists(&db, "label_pins")?);
        drop(reader);
        init_db(&db)?;
        assert_eq!(count(&db, "claude_labels"), 0);
        assert_eq!(count(&db, "no_listener_alerts"), 0);
        assert_eq!(count(&db, "location_cache"), 0);
        assert_eq!(count(&db, "messages"), 0);
        assert_eq!(count(&db, "public_overrides"), 2);
        let names = |db: &Connection| -> Result<String> {
            db.query_row("SELECT group_concat(name, ',') FROM (SELECT name FROM public_generations ORDER BY rowid)", [], |r| r.get(0))
        };
        assert_eq!(names(&db)?, "review,,,,,bot");
        assert_eq!(count(&db, "label_pins"), 3);
        for (harness, id, label, source) in [
            ("claude", "launch", "review", "launch"),
            ("claude", "override", "review", "launch"),
            ("codex", "codex", "review-2", "legacy"),
        ] {
            let pin: (String, String, i64) = db.query_row(
                "SELECT label,source,revision FROM label_pins WHERE harness=? AND id=?",
                [harness, id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            assert_eq!(pin, (label.into(), source.into(), 1));
        }
        db.execute("UPDATE label_pins SET witness='next-registration'", [])?;
        drop(db);
        let db = Connection::open(&file)?;
        init_db(&db)?;
        init_db(&db)?;
        let applied = preview(&db)?;
        assert!(applied.applied && !applied.reconciliation_required);
        assert_eq!(applied.counts, plan.counts);
        assert_eq!(count(&db, "label_pins"), 3);
        rollback(&db)?;
        assert_eq!(count(&db, "label_pins"), 0);
        assert_eq!(count(&db, "no_listener_alerts"), 1);
        assert_eq!(count(&db, "public_overrides"), 2);
        assert_eq!(names(&db)?, "review,unverified,dormant,review-2,legacy,bot");
        assert_eq!(
            serde_json::to_value(preview(&db)?).unwrap(),
            serde_json::to_value(plan).unwrap()
        );
        assert_eq!(
            db.query_row(
                "SELECT user_name FROM claude_labels WHERE id='override'",
                [],
                |r| r.get::<_, String>(0)
            )?,
            "file spelling"
        );
        init_db(&db)?;
        assert_eq!(count(&db, "label_pins"), 3);
        Ok(())
    }

    #[test]
    fn interrupted_upgrade_is_atomic_and_prototype_audits_block_cutover() -> Result<()> {
        let db = Connection::open_in_memory()?;
        legacy(&db)?;
        db.execute_batch(crate::labels::SCHEMA)?;
        for table in ["claude_label_successions", "claude_lineage_decisions"] {
            db.execute_batch(&format!(
                "CREATE TABLE {table}(id INTEGER); INSERT INTO {table} VALUES(1);"
            ))?;
            assert!(preview(&db)?.reconciliation_required);
            assert!(migrate(&db).is_err());
            assert_eq!(count(&db, table), 1);
            db.execute_batch(&format!("DROP TABLE {table}"))?;
        }
        db.execute_batch(
            "CREATE TRIGGER stop_cutover BEFORE DELETE ON no_listener_alerts
          BEGIN SELECT RAISE(ABORT,'interrupted cutover'); END;",
        )?;
        let outer = db.unchecked_transaction()?;
        assert!(migrate(&outer)
            .unwrap_err()
            .to_string()
            .contains("interrupted cutover"));
        assert!(!exists(&outer, "label_migration_v2")?);
        assert_eq!(count(&outer, "label_pins"), 0);
        assert_eq!(count(&outer, "claude_labels"), 6);
        assert_eq!(count(&outer, "no_listener_alerts"), 1);
        outer.execute_batch("DROP TRIGGER stop_cutover")?;
        migrate(&outer)?;
        outer.commit()?;
        assert_eq!(count(&db, "label_pins"), 3);
        Ok(())
    }

    #[test]
    fn rollback_never_overwrites_post_cutover_changes() -> Result<()> {
        let db = Connection::open_in_memory()?;
        legacy(&db)?;
        init_db(&db)?;
        for edit in [
            "UPDATE label_pins SET source='owner' WHERE id='launch'",
            "UPDATE label_pins SET label='new' WHERE id='launch'",
            "UPDATE label_pins SET revision=2 WHERE id='launch'",
            "DELETE FROM label_pins WHERE id='codex'",
            "INSERT INTO label_pins(harness,id,source,label,revision) VALUES('claude','new','self','review',1)",
            "INSERT INTO label_launches VALUES ('claude','launch','next',0)",
            "INSERT INTO label_receipts VALUES ('owner','actor','claude','launch','w','op','review',NULL,'owner',1,0,1)",
            "UPDATE codex_roots SET label='later'",
            "UPDATE public_generations SET name='later' WHERE harness='agy'",
        ] {
            let tx = db.unchecked_transaction()?;
            tx.execute_batch(edit)?;
            migrate(&tx)?;
            assert!(preview(&tx)?.reconciliation_required, "{edit}");
            assert!(rollback(&tx).is_err(), "{edit}");
            assert_eq!(count(&tx, "claude_labels"), 0);
            assert!(preview(&tx)?.reconciliation_required);
            tx.rollback()?;
        }
        rollback(&db)?;
        assert_eq!(count(&db, "claude_labels"), 6);
        Ok(())
    }
}
