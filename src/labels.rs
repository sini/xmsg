//! Registration-owned labels, caller attribution and management.
mod caller;
pub(crate) mod directory;
pub(crate) mod management;
use rusqlite::{params, Connection, OptionalExtension, Result};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, Weak};

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS label_pins(
 harness TEXT NOT NULL, id TEXT NOT NULL, source TEXT NOT NULL, label TEXT NOT NULL,
 revision INTEGER NOT NULL, witness TEXT NOT NULL DEFAULT '', lineage TEXT,
 PRIMARY KEY(harness,id));
CREATE INDEX IF NOT EXISTS label_lookup ON label_pins(label);
CREATE TABLE IF NOT EXISTS executor_launch_labels(
 nonce TEXT PRIMARY KEY,address TEXT NOT NULL,harness TEXT NOT NULL,
 registration TEXT NOT NULL,label TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS label_launches(
 harness TEXT NOT NULL,id TEXT NOT NULL,witness TEXT NOT NULL,rank INTEGER NOT NULL,
 PRIMARY KEY(harness,id,witness));
CREATE TABLE IF NOT EXISTS label_receipts(
 actor TEXT NOT NULL, principal TEXT NOT NULL, harness TEXT NOT NULL,id TEXT NOT NULL,
 witness TEXT NOT NULL,operation TEXT NOT NULL, input TEXT NOT NULL, expected TEXT,
 source TEXT NOT NULL,revision INTEGER NOT NULL,changed INTEGER NOT NULL,
 created INTEGER NOT NULL DEFAULT(unixepoch()),
 PRIMARY KEY(actor,principal,harness,id,witness,operation));";

struct Domain {
    db: Weak<Mutex<Connection>>,
    services: crate::svc::SvcStore,
}
static DOMAINS: LazyLock<Mutex<HashMap<usize, Domain>>> = LazyLock::new(Default::default);

pub fn bind_services(db: &Arc<Mutex<Connection>>, services: &crate::svc::SvcStore) {
    let conn = db.lock().unwrap();
    let mut domains = DOMAINS.lock().unwrap();
    domains.retain(|_, d| d.db.strong_count() != 0);
    domains.insert(
        std::ptr::from_ref(&*conn) as usize,
        Domain {
            db: Arc::downgrade(db),
            services: services.clone(),
        },
    );
}

pub(crate) fn valid(label: &str) -> bool {
    crate::client::valid_launch_label(label)
}

#[derive(Debug, PartialEq)]
struct Pin {
    source: String,
    label: String,
    revision: i64,
    witness: String,
    lineage: Option<String>,
}

fn read(db: &Connection, harness: &str, id: &str) -> Result<Option<Pin>> {
    db.query_row(
        "SELECT source,label,revision,witness,lineage FROM label_pins WHERE harness=? AND id=?",
        [harness, id],
        |r| {
            Ok(Pin {
                source: r.get(0)?,
                label: r.get(1)?,
                revision: r.get(2)?,
                witness: r.get(3)?,
                lineage: r.get(4)?,
            })
        },
    )
    .optional()
}

pub(crate) fn effective(db: &Connection, harness: &str, id: &str) -> Result<Option<String>> {
    Ok(read(db, harness, id)?
        .map(|p| p.label)
        .filter(|s| !s.is_empty()))
}

fn save(db: &Connection, harness: &str, id: &str, p: &Pin) -> Result<()> {
    db.execute(
        "INSERT INTO label_pins(harness,id,source,label,revision,witness,lineage)
       VALUES(?,?,?,?,?,?,?) ON CONFLICT(harness,id) DO UPDATE SET
       source=excluded.source,label=excluded.label,revision=excluded.revision,
       witness=excluded.witness,lineage=CASE WHEN excluded.source IN ('cwd','inherited') THEN excluded.lineage END",
        params![harness, id, p.source, p.label, p.revision, p.witness, p.lineage],
    )?;
    Ok(())
}

#[derive(Default)]
pub(crate) struct Launch<'a> {
    pub executor: Option<&'a str>,
    pub launcher: Option<&'a str>,
    pub environment: Option<&'a str>,
    pub codex_alias: Option<&'a str>,
}

/// Apply the supervisor's evidence once, after the live pane lookup and inside the pin transaction.
pub(crate) fn record_executor(
    state: &crate::http::AppState,
    nonce: &str,
    pid: u32,
    endpoint: &crate::team_brief::Endpoint,
    value: &str,
) -> Result<bool> {
    let id = &endpoint.session;
    let harness = endpoint.harness.as_str();
    let witness = &endpoint.registration;
    if !valid(value) || witness.is_empty() {
        return Ok(false);
    }
    let mut db = state.db.lock().map_err(|_| rusqlite::Error::InvalidQuery)?;
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let tagged: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM executor_launch_tags
         WHERE nonce=? AND address=? AND harness=? AND registration=?)",
        params![nonce, id, harness, witness],
        |r| r.get(0),
    )?;
    if !tagged || read(&tx, harness, id)?.is_none_or(|pin| pin.witness != *witness) {
        return Ok(false);
    }
    if harness == "claude" {
        let root = id.split('~').next().unwrap_or_default();
        if !crate::claim::get_active_claims_for_id(&tx, root)?
            .iter()
            .any(|claim| claim.pid == pid && claim.address() == *id && claim.reg() == *witness)
        {
            return Ok(false);
        }
    }
    let mut agy = (harness == "agy")
        .then(|| state.agy_store.write())
        .transpose()
        .map_err(|_| rusqlite::Error::InvalidQuery)?;
    let projected = if let Some(store) = agy.as_mut() {
        let Some(info) = store
            .get_mut(id)
            .filter(|info| info.pid == pid && info.reg == *witness)
        else {
            return Ok(false);
        };
        Some(&mut info.label)
    } else {
        None
    };
    let inserted = tx.execute(
        "INSERT OR IGNORE INTO executor_launch_labels VALUES(?,?,?,?,?)",
        params![nonce, id, harness, witness, value],
    )?;
    if inserted == 0 {
        return tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM executor_launch_labels
             WHERE nonce=? AND address=? AND harness=? AND registration=? AND label=?)",
            params![nonce, id, harness, witness, value],
            |r| r.get(0),
        );
    }
    // Keep consumed nonces while tagged, plus the most recent retired launch records.
    tx.execute("DELETE FROM executor_launch_labels
        WHERE rowid IN (SELECT rowid FROM executor_launch_labels ORDER BY rowid DESC LIMIT -1 OFFSET 2048)
        AND NOT EXISTS(SELECT 1 FROM executor_launch_tags t WHERE t.nonce=executor_launch_labels.nonce)",[])?;
    let label = register_with(
        &tx,
        harness,
        id,
        witness,
        Launch {
            executor: Some(value),
            ..Default::default()
        },
        None,
    )?;
    let Some(pin) = read(&tx, harness, id)? else {
        return Ok(false);
    };
    if pin.source != "owner" && (pin.source != "launch" || pin.label != value) {
        return Ok(false);
    }
    if harness == "codex" {
        let changed = tx.execute(
            "UPDATE codex_roots SET label=? WHERE root_id=? AND owner_pid=?
             AND 'codex:'||generation=? AND active=1 AND revoked=0",
            params![label, id, pid, witness],
        )?;
        if changed != 1 {
            return Ok(false);
        }
    }
    tx.commit()?;
    if let Some(slot) = projected {
        *slot = label;
    }
    crate::observe::inventory_changed(&db);
    Ok(true)
}

pub(crate) fn register(
    db: &Connection,
    harness: &str,
    id: &str,
    witness: &str,
    launch: Option<&str>,
    cwd: Option<&str>,
) -> Result<Option<String>> {
    register_with(
        db,
        harness,
        id,
        witness,
        Launch {
            environment: launch,
            ..Default::default()
        },
        cwd,
    )
}

pub(crate) fn register_with(
    db: &Connection,
    harness: &str,
    id: &str,
    witness: &str,
    evidence: Launch<'_>,
    cwd: Option<&str>,
) -> Result<Option<String>> {
    register_inner(db, harness, id, witness, evidence, cwd, None)
}

pub(crate) fn register_claude(
    db: &Connection,
    claim: &crate::claim::InstanceClaim,
    launch: Option<&str>,
    cwd: &str,
    parent: Option<&str>,
) -> Result<Option<String>> {
    register_inner(
        db,
        "claude",
        &claim.address(),
        &claim.reg(),
        Launch {
            environment: launch,
            ..Default::default()
        },
        Some(cwd),
        parent.filter(|_| claim.suffix == 1),
    )
}

fn register_inner(
    db: &Connection,
    harness: &str,
    id: &str,
    witness: &str,
    evidence: Launch<'_>,
    cwd: Option<&str>,
    parent: Option<&str>,
) -> Result<Option<String>> {
    let services = DOMAINS
        .lock()
        .unwrap()
        .get(&(std::ptr::from_ref(db) as usize))
        .filter(|d| d.db.strong_count() != 0)
        .map(|d| d.services.clone())
        .unwrap_or_default();
    let services = services.read().map_err(|_| rusqlite::Error::InvalidQuery)?;
    let eligible = |name: &&str| valid(name) && !services.contains_key(*name);
    let tx = db
        .is_autocommit()
        .then(|| db.unchecked_transaction())
        .transpose()?;
    let old = read(db, harness, id)?;
    let mut pin = Pin {
        witness: witness.into(),
        source: "cwd".into(),
        label: String::new(),
        revision: 0,
        lineage: old.as_ref().and_then(|p| p.lineage.clone()),
    };
    if let Some(previous) = &old {
        pin.revision = previous.revision;
        pin.label.clone_from(&previous.label);
        pin.source.clone_from(&previous.source);
    }
    if harness == "claude" && id.contains('~') && old.as_ref().is_some_and(|p| p.witness != witness)
    {
        pin.source = "cwd".into();
        pin.label.clear();
    }
    if pin.source == "cwd" {
        pin.label = cwd
            .and_then(|c| std::path::Path::new(c).file_name())
            .and_then(|n| n.to_str())
            .filter(|name| *name == pin.label || eligible(name))
            .unwrap_or_default()
            .into();
    }
    if pin.source != "owner" && !witness.is_empty() {
        let candidates = [
            evidence.executor,
            evidence.launcher,
            evidence.environment,
            evidence.codex_alias.filter(|_| harness == "codex"),
        ];
        if let Some((rank, name)) = candidates
            .into_iter()
            .enumerate()
            .find_map(|(r, n)| n.filter(eligible).map(|n| (r, n)))
        {
            let captured = db.execute("INSERT INTO label_launches VALUES(?,?,?,?)
              ON CONFLICT(harness,id,witness) DO UPDATE SET rank=excluded.rank WHERE excluded.rank<rank",
              params![harness,id,witness,rank as i64])?;
            if captured == 1 {
                pin.source = "launch".into();
                pin.label = name.into();
            }
        }
    }
    if let Some(parent) = parent.filter(|_| pin.source == "cwd" && pin.lineage.is_none()) {
        // All holders, including newly discovered forks, have been admitted in this transaction.
        let copy = db
            .query_row(
                "SELECT label FROM label_pins WHERE harness='claude' AND id=?1 AND source!='cwd'
             AND NOT EXISTS(SELECT 1 FROM instance_claims WHERE id=?1 AND released=0)",
                [parent],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        pin.lineage = Some(parent.into());
        if let Some(label) = copy.as_deref().filter(eligible) {
            pin.source = "inherited".into();
            pin.label = label.into();
        }
    }
    if old.as_ref() != Some(&pin) {
        if old
            .as_ref()
            .is_none_or(|o| o.source != pin.source || o.label != pin.label)
        {
            pin.revision += 1;
        }
        save(db, harness, id, &pin)?;
    }
    let cleared = crate::storage::reconcile_registered_label(
        db,
        old.as_ref().map(|p| p.label.as_str()),
        &pin.label,
    )?;
    if let Some(tx) = tx {
        tx.commit()?;
    }
    if (cleared || old.as_ref() != Some(&pin))
        && (db.is_autocommit() || evidence.executor.is_none())
    {
        crate::observe::inventory_changed(db);
    }
    Ok((!pin.label.is_empty()).then_some(pin.label))
}

// The transport supplies the verified principal and registration, never the request body.
#[allow(dead_code)]
pub(crate) mod writes {
    use super::*;
    use crate::{http::AppState, registry::Session};

    pub(crate) enum Authority<'a> {
        Owner { principal: &'a str, expected: u64 },
        WholeSession { expected: Option<u64> },
    }

    pub(crate) struct Target<'a> {
        pub session: &'a Session,
        pub registration: &'a str,
        pub codex_owner: Option<(i64, &'a str)>,
    }

    #[derive(Debug, PartialEq)]
    pub(crate) struct Receipt {
        pub address: String,
        pub label: String,
        pub source: String,
        pub revision: i64,
        pub changed: bool,
    }

    #[derive(Debug, PartialEq)]
    pub(crate) enum Error {
        Invalid,
        Denied,
        ReservedService,
        HumanLabelPinned,
        StaleRegistration,
        RevisionConflict,
        RequestConflict,
        Unavailable,
    }
    impl From<rusqlite::Error> for Error {
        fn from(_: rusqlite::Error) -> Self {
            Self::Unavailable
        }
    }

    pub(crate) fn set(
        state: &AppState,
        target: Target<'_>,
        authority: Authority<'_>,
        operation: &str,
        label: &str,
    ) -> std::result::Result<Receipt, Error> {
        let actor = match authority {
            Authority::Owner { .. } => "owner",
            Authority::WholeSession { .. } => "self",
        };
        let id = &target.session.session_id;
        let result = commit(
            &state.local(),
            state.idempotency_ttl,
            target,
            authority,
            operation,
            label,
            || true,
        );
        match &result {
            Ok(receipt) => tracing::info!(
                actor,
                id,
                revision = receipt.revision,
                changed = receipt.changed,
                "label write accepted"
            ),
            Err(reason) => tracing::info!(actor, id, ?reason, "label write refused"),
        }
        result
    }

    pub(super) fn commit(
        state: &crate::surface::Local<'_>,
        retention: std::time::Duration,
        target: Target<'_>,
        authority: Authority<'_>,
        operation: &str,
        label: &str,
        authorized: impl Fn() -> bool,
    ) -> std::result::Result<Receipt, Error> {
        let caller = target.session;
        let witness = target.registration;
        let harness = caller.harness.as_str();
        let id = caller.session_id.as_str();
        if !matches!(harness, "claude" | "codex" | "pi" | "agy")
            || id.is_empty()
            || id.contains(['/', '@'])
            || witness.is_empty()
        {
            return Err(Error::Denied);
        }
        let (source, principal, expected) = match authority {
            Authority::Owner {
                principal,
                expected,
            } if !principal.is_empty() => ("owner", principal, Some(expected)),
            Authority::Owner { .. } => return Err(Error::Denied),
            Authority::WholeSession { expected } => ("self", id, expected),
        };
        if !valid(label)
            || operation.is_empty()
            || operation.len() > 128
            || operation.chars().any(char::is_control)
        {
            return Err(Error::Invalid);
        }
        let mut db = state.db.lock().map_err(|_| Error::Unavailable)?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if crate::agent::lookup_local_reg(state, &tx, caller, target.codex_owner)
            .map_err(|_| Error::Unavailable)?
            .as_deref()
            != Some(witness)
        {
            return Err(Error::StaleRegistration);
        }
        if source == "self" && !super::caller::unique(state, &tx, caller) {
            return Err(Error::Denied);
        }
        if !authorized() {
            return Err(Error::Denied);
        }
        // The registry guards fence disconnects through the SQLite commit.
        let mut agy = (harness == "agy")
            .then(|| state.agy_store.write())
            .transpose()
            .map_err(|_| Error::Unavailable)?;
        let mut pi = (harness == "pi")
            .then(|| state.pi_store.write())
            .transpose()
            .map_err(|_| Error::Unavailable)?;
        let projected = if let Some(store) = agy.as_mut() {
            Some(
                &mut store
                    .get_mut(id)
                    .filter(|i| i.reg == witness && i.pid == caller.pid)
                    .ok_or(Error::StaleRegistration)?
                    .label,
            )
        } else if let Some(store) = pi.as_mut() {
            Some(
                &mut store
                    .get_mut(id)
                    .filter(|i| i.reg == witness && i.pid == caller.pid)
                    .ok_or(Error::StaleRegistration)?
                    .name,
            )
        } else {
            None
        };
        let services = state.svc_store.read().map_err(|_| Error::Unavailable)?;
        let mut pin = read(&tx, harness, id)?
            .filter(|p| p.witness == witness)
            .ok_or(Error::StaleRegistration)?;
        let address = format!("{id}@{}", state.node_name);
        let expected_text = expected.map(|v| v.to_string());
        let ttl = i64::try_from(retention.as_secs()).unwrap_or(i64::MAX);
        tx.execute(
            "DELETE FROM label_receipts WHERE created < unixepoch()-?",
            [ttl],
        )?;
        let recorded = tx
            .query_row(
                "SELECT input,expected,source,revision,changed FROM label_receipts
            WHERE actor=? AND principal=? AND harness=? AND id=? AND witness=? AND operation=?",
                [source, principal, harness, id, witness, operation],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                    ))
                },
            )
            .optional()?;
        if let Some((input, previous, source, revision, changed)) = recorded {
            if input != label || previous != expected_text {
                return Err(Error::RequestConflict);
            }
            return Ok(Receipt {
                address,
                label: input,
                source,
                revision,
                changed,
            });
        }
        if services.contains_key(label) {
            return Err(Error::ReservedService);
        }
        if source == "self" && matches!(pin.source.as_str(), "launch" | "owner" | "legacy") {
            return Err(Error::HumanLabelPinned);
        }
        if expected.is_some_and(|r| r != pin.revision as u64) {
            return Err(Error::RevisionConflict);
        }
        let changed = pin.label != label || pin.source != source;
        if changed {
            let previous = std::mem::replace(&mut pin.label, label.into());
            pin.source = source.into();
            pin.revision += 1;
            save(&tx, harness, id, &pin)?;
            crate::storage::reconcile_registered_label(&tx, Some(&previous), label)?;
            if harness == "codex" {
                tx.execute(
                    "UPDATE codex_roots SET label=? WHERE root_id=?",
                    [label, id],
                )?;
            }
        }
        tx.execute("INSERT INTO label_receipts(actor,principal,harness,id,witness,operation,input,expected,source,revision,changed)
            VALUES(?,?,?,?,?,?,?,?,?,?,?)",params![source,principal,harness,id,witness,operation,label,expected_text,source,pin.revision,changed])?;
        if !authorized() {
            return Err(Error::Denied);
        }
        tx.commit()?;
        if changed {
            if let Some(projected) = projected {
                *projected = Some(pin.label.clone());
            }
            crate::observe::inventory_changed(&db);
        }
        Ok(Receipt {
            address,
            label: pin.label,
            source: pin.source,
            revision: pin.revision,
            changed,
        })
    }
}

#[cfg(test)]
#[path = "labels_tests.rs"]
pub(crate) mod tests;

pub(crate) fn metadata(
    db: &Connection,
    harness: &str,
    id: &str,
    label: Option<&str>,
) -> Result<Option<crate::observe_export::LabelMeta>> {
    let Some(pin) = read(db, harness, id)? else {
        return Ok(None);
    };
    if pin.witness.is_empty() || pin.label != label.unwrap_or_default() {
        return Ok(None);
    }
    Ok(Some(crate::observe_export::LabelMeta {
        source: directory::spelling(directory::source(&pin.source)).into(),
        revision: pin.revision as u64,
        witness: crate::mesh::witness(harness, id, &pin.witness),
        shadowed: false,
    }))
}
