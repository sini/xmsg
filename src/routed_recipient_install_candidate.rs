//! Isolated SQLite install/read candidate. The fixture provides synthetic identity
//! and scope. Authentication, external restore evidence and effect gates are held.

use std::{fs::OpenOptions, path::Path, time::Duration};

use rusqlite::{
    params, Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Binding<'a> {
    recipient: &'a str,
    original_node: &'a str,
    scope: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Decision {
    context: i64,
    allowed: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum Read {
    Installed(Decision),
    Unconfirmed,
}

struct AuthorityStore(Connection);

impl AuthorityStore {
    fn create_disposable(file: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        OpenOptions::new().write(true).create_new(true).open(file)?;
        let db = Connection::open_with_flags(file, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        db.pragma_update(None, "synchronous", "FULL")?;
        db.execute_batch(
            "CREATE TABLE recipient_install (
                recipient TEXT NOT NULL,
                original_node TEXT NOT NULL,
                scope TEXT NOT NULL,
                context INTEGER NOT NULL CHECK(context > 0),
                allowed INTEGER NOT NULL CHECK(allowed IN (0, 1)),
                PRIMARY KEY(recipient, original_node, scope)
            )",
        )?;
        Ok(Self(db))
    }

    fn begin_install(&mut self) -> rusqlite::Result<Transaction<'_>> {
        self.0
            .transaction_with_behavior(TransactionBehavior::Immediate)
    }

    fn install(
        tx: &Transaction<'_>,
        binding: Binding<'_>,
        decision: Decision,
    ) -> rusqlite::Result<()> {
        tx.execute(
            "INSERT INTO recipient_install (recipient, original_node, scope, context, allowed)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                binding.recipient,
                binding.original_node,
                binding.scope,
                decision.context,
                decision.allowed,
            ],
        )?;
        Ok(())
    }

    fn reopen_read_only(file: &Path) -> rusqlite::Result<Self> {
        let db = Connection::open_with_flags(file, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        db.busy_timeout(Duration::ZERO)?;
        Ok(Self(db))
    }

    fn read(&self, binding: Binding<'_>) -> rusqlite::Result<Read> {
        Ok(self
            .0
            .query_row(
                "SELECT context, allowed FROM recipient_install
             WHERE recipient = ?1 AND original_node = ?2 AND scope = ?3",
                params![binding.recipient, binding.original_node, binding.scope],
                |row| {
                    Ok(Decision {
                        context: row.get(0)?,
                        allowed: row.get(1)?,
                    })
                },
            )
            .optional()?
            .map_or(Read::Unconfirmed, Read::Installed))
    }
}

const EXACT: Binding<'static> = Binding {
    recipient: "fixture-recipient",
    original_node: "fixture-origin",
    scope: "send:service-fixture",
};
const APPROVED: Decision = Decision {
    context: 7,
    allowed: true,
};

#[test]
fn committed_recipient_binding_reads_back_after_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("candidate.sqlite");
    let mut store = AuthorityStore::create_disposable(&file).unwrap();
    let tx = store.begin_install().unwrap();
    AuthorityStore::install(&tx, EXACT, APPROVED).unwrap();
    tx.commit().unwrap();
    drop(store);

    let reopened = AuthorityStore::reopen_read_only(&file).unwrap();
    assert_eq!(reopened.read(EXACT).unwrap(), Read::Installed(APPROVED));
}

#[test]
fn aborted_recipient_install_is_unconfirmed_after_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("candidate.sqlite");
    let mut store = AuthorityStore::create_disposable(&file).unwrap();
    let tx = store.begin_install().unwrap();
    AuthorityStore::install(&tx, EXACT, APPROVED).unwrap();
    tx.rollback().unwrap();
    drop(store);

    let reopened = AuthorityStore::reopen_read_only(&file).unwrap();
    assert_eq!(reopened.read(EXACT).unwrap(), Read::Unconfirmed);
}

#[test]
fn missing_install_and_unmatched_binding_are_unconfirmed() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("candidate.sqlite");
    let mut store = AuthorityStore::create_disposable(&file).unwrap();
    assert_eq!(store.read(EXACT).unwrap(), Read::Unconfirmed);

    let tx = store.begin_install().unwrap();
    let denied = Decision {
        allowed: false,
        ..APPROVED
    };
    AuthorityStore::install(&tx, EXACT, denied).unwrap();
    tx.commit().unwrap();
    assert_eq!(store.read(EXACT).unwrap(), Read::Installed(denied));
    for unmatched in [
        Binding {
            recipient: "another-recipient",
            ..EXACT
        },
        Binding {
            original_node: "another-origin",
            ..EXACT
        },
        Binding {
            scope: "reply:service-fixture",
            ..EXACT
        },
    ] {
        assert_eq!(store.read(unmatched).unwrap(), Read::Unconfirmed);
    }
}
