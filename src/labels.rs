//! Registration-owned labels. No transport advertises writes during the staged rollout.
use rusqlite::{params, Connection, OptionalExtension, Result};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, Weak};

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS label_pins(
 harness TEXT NOT NULL, id TEXT NOT NULL, source TEXT NOT NULL, label TEXT NOT NULL,
 revision INTEGER NOT NULL, witness TEXT NOT NULL DEFAULT '', lineage TEXT,
 PRIMARY KEY(harness,id));
CREATE INDEX IF NOT EXISTS label_lookup ON label_pins(label);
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
    !matches!(label, "" | "xmsg" | "system" | "." | "..")
        && !label.contains(['/', '\\', '@', '·'])
        && !label.starts_with("svc:")
        && !crate::claim::is_instance_ref(label)
        && label.chars().count() <= 64
        && crate::inbox::clean_label(label).as_deref() == Some(label)
}

#[derive(Debug, PartialEq)]
struct Pin {
    source: String,
    label: String,
    revision: i64,
    witness: String,
}

fn read(db: &Connection, harness: &str, id: &str) -> Result<Option<Pin>> {
    db.query_row(
        "SELECT source,label,revision,witness FROM label_pins WHERE harness=? AND id=?",
        [harness, id],
        |r| {
            Ok(Pin {
                source: r.get(0)?,
                label: r.get(1)?,
                revision: r.get(2)?,
                witness: r.get(3)?,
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
        "INSERT INTO label_pins(harness,id,source,label,revision,witness)
       VALUES(?,?,?,?,?,?) ON CONFLICT(harness,id) DO UPDATE SET
       source=excluded.source,label=excluded.label,revision=excluded.revision,
       witness=excluded.witness,lineage=CASE WHEN excluded.source='inherited' THEN lineage END",
        params![harness, id, p.source, p.label, p.revision, p.witness],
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
    if cleared || old.as_ref() != Some(&pin) {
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
        let result = commit(state, target, authority, operation, label);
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

    fn commit(
        state: &AppState,
        target: Target<'_>,
        authority: Authority<'_>,
        operation: &str,
        label: &str,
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
        if crate::agent::lookup_current_reg(state, &tx, caller, target.codex_owner)
            .map_err(|_| Error::Unavailable)?
            .as_deref()
            != Some(witness)
        {
            return Err(Error::StaleRegistration);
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
        let ttl = i64::try_from(state.idempotency_ttl.as_secs()).unwrap_or(i64::MAX);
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
