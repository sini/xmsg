//! Durable read checkpoints share the collector's writer lock and reset boundaries.
use super::*;
use rusqlite::OptionalExtension;

mod latest;
pub(crate) const SCHEMA: &str = "
CREATE INDEX IF NOT EXISTS read_latest ON events(node,epoch,receipt DESC,sequence DESC);
CREATE TABLE IF NOT EXISTS read_windows(token BLOB PRIMARY KEY,binding BLOB NOT NULL,window BLOB NOT NULL,expires INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS read_window_expiry ON read_windows(expires);
CREATE TABLE IF NOT EXISTS read_losses(node TEXT,epoch TEXT,version INTEGER NOT NULL,PRIMARY KEY(node,epoch));
CREATE TRIGGER IF NOT EXISTS read_loss AFTER DELETE ON events BEGIN
 INSERT INTO read_losses VALUES(old.node,old.epoch,1)
 ON CONFLICT(node,epoch) DO UPDATE SET version=version+1;
END;
CREATE TABLE IF NOT EXISTS read_tokens (
 token BLOB PRIMARY KEY, binding BLOB NOT NULL, node TEXT NOT NULL,
 scope TEXT NOT NULL, epoch TEXT NOT NULL, position INTEGER NOT NULL,
 fingerprint BLOB NOT NULL, expires INTEGER NOT NULL,
 UNIQUE(binding,node,scope,epoch,position,fingerprint)
);
CREATE INDEX IF NOT EXISTS read_expiry ON read_tokens(expires);
CREATE INDEX IF NOT EXISTS read_source ON read_tokens(node);
CREATE TABLE IF NOT EXISTS read_floor (
 node TEXT NOT NULL,epoch TEXT NOT NULL,position INTEGER NOT NULL,PRIMARY KEY(node,epoch)
);
CREATE TRIGGER IF NOT EXISTS read_eviction AFTER DELETE ON events BEGIN
 INSERT INTO read_floor VALUES(old.node,old.epoch,old.sequence)
 ON CONFLICT(node,epoch) DO UPDATE SET position=max(position,excluded.position);
END;
CREATE TRIGGER IF NOT EXISTS read_revoke AFTER DELETE ON nodes BEGIN
 DELETE FROM read_tokens WHERE node=old.node;
 DELETE FROM read_floor WHERE node=old.node;
END;
CREATE TRIGGER IF NOT EXISTS read_scope AFTER UPDATE OF scope ON nodes
WHEN new.scope IS NOT old.scope BEGIN
 DELETE FROM read_tokens WHERE node=old.node;
 DELETE FROM read_floor WHERE node=old.node;
END;";
const LIFETIME: i64 = 900;
pub(crate) const WINDOW: usize = 64;
pub(super) const SEEK: &str = "SELECT sequence,json,base,origin_hub FROM events
 WHERE node=? AND epoch=? AND sequence>? ORDER BY sequence LIMIT ?";

pub(super) fn prune(db: &Connection, now: i64) -> Result<(), StoreError> {
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='read_tokens')",
        [],
        |row| row.get::<_, bool>(0),
    )? {
        db.execute("DELETE FROM read_tokens WHERE expires<=?", [now])?;
        db.execute("DELETE FROM read_windows WHERE expires<=?", [now])?;
        db.execute("DELETE FROM read_losses WHERE NOT EXISTS (SELECT 1 FROM nodes WHERE nodes.node=read_losses.node AND nodes.epoch=read_losses.epoch)",[])?;
        db.execute("DELETE FROM read_floor WHERE NOT EXISTS (SELECT 1 FROM nodes WHERE nodes.node=read_floor.node AND nodes.epoch=read_floor.epoch)",[])?;
    }
    Ok(())
}

#[derive(Debug, PartialEq)]
pub(crate) enum Break {
    Reset,
    Epoch,
    Retention,
    Unavailable,
}

impl From<rusqlite::Error> for Break {
    fn from(_: rusqlite::Error) -> Self {
        Self::Unavailable
    }
}

pub(crate) struct Page {
    pub events: Vec<(ExportEvent, Vec<u8>)>,
    pub after: Vec<u8>,
    pub more: bool,
    pub epoch: String,
}

struct Selection<'a> {
    db: &'a Connection,
    key: String,
    epoch: String,
    scope: String,
    binding: &'a [u8],
    now: i64,
}

impl Selection<'_> {
    fn resolve(&self, token: &[u8]) -> Result<i64, Break> {
        if token.len() != 32 {
            return Err(Break::Reset);
        }
        let row: Option<(String, i64)> = self.db.query_row(
            "SELECT epoch,position FROM read_tokens WHERE token=? AND binding=? AND node=? AND scope=? AND expires>?",
            params![token, self.binding, self.key, self.scope, self.now],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).optional()?;
        let (epoch, seq) = row.ok_or(Break::Reset)?;
        if epoch != self.epoch {
            return Err(Break::Epoch);
        }
        Ok(seq)
    }

    fn issue(&self, position: i64, digest: &[u8]) -> Result<Vec<u8>, Break> {
        let key = params![
            self.binding,
            self.key,
            self.scope,
            self.epoch,
            position,
            digest
        ];
        let old: Option<(Vec<u8>, i64)> = self.db.query_row(
            "SELECT token,expires FROM read_tokens WHERE binding=? AND node=? AND scope=? AND epoch=? AND position=? AND fingerprint=?",
            key,
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).optional()?;
        if let Some((token, expires)) = old {
            if expires > self.now {
                return Ok(token);
            }
            self.db
                .execute("DELETE FROM read_tokens WHERE token=?", [token])?;
        }
        Ok(self.db.query_row(
            "INSERT INTO read_tokens VALUES(randomblob(32),?,?,?,?,?,?,?) RETURNING token",
            params![
                self.binding,
                self.key,
                self.scope,
                self.epoch,
                position,
                digest,
                self.now + LIFETIME
            ],
            |r| r.get(0),
        )?)
    }
}

impl Store {
    pub(crate) fn enable_read_checkpoints(&self) -> Result<(), StoreError> {
        let inner = self.lock()?;
        let db = inner.connection.as_ref().ok_or(StoreError::Storage)?;
        let tx = db.unchecked_transaction()?;
        tx.execute_batch(SCHEMA)?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn subscribe_reads(&self) -> Result<tokio::sync::watch::Receiver<u64>, Break> {
        Ok(self
            .lock()
            .map_err(|_| Break::Unavailable)?
            .changes
            .subscribe())
    }

    fn selected<T>(
        &self,
        node: &str,
        binding: &[u8],
        read: impl FnOnce(&Selection<'_>, &NodePolicy) -> Result<T, Break>,
    ) -> Result<T, Break> {
        let guard = self.lock().map_err(|_| Break::Unavailable)?;
        let state = guard
            .nodes
            .get(node)
            .filter(|s| s.validated)
            .ok_or(Break::Unavailable)?;
        let db = guard.connection.as_ref().ok_or(Break::Unavailable)?;
        let key = state.policy.storage_key();
        let cur = read_cursor(db, &key).map_err(|_| Break::Unavailable)?;
        let now = self.now().map_err(|_| Break::Unavailable)?;
        let selection = Selection {
            db,
            key,
            epoch: cur.epoch.ok_or(Break::Unavailable)?,
            scope: cur.scope.ok_or(Break::Unavailable)?,
            binding,
            now,
        };
        let tx = db.unchecked_transaction()?;
        let value = read(&selection, &state.policy)?;
        tx.execute(
            "DELETE FROM read_tokens WHERE rowid <= (SELECT max(rowid)-8192 FROM read_tokens)",
            [],
        )?;
        tx.commit()?;
        Ok(value)
    }

    pub(crate) fn directory_token(
        &self,
        node: &str,
        binding: &[u8],
        prior: Option<&[u8]>,
        fingerprint: &[u8],
    ) -> Result<Vec<u8>, Break> {
        self.selected(node, binding, |s, _| {
            if let Some(t) = prior {
                s.resolve(t)?;
            }
            s.issue(0, fingerprint)
        })
    }

    pub(crate) fn read_after(
        &self,
        node: &str,
        binding: &[u8],
        after: &[u8],
        limit: usize,
        project: impl Fn(&ExportEvent) -> Option<ExportEvent>,
    ) -> Result<Page, Break> {
        self.selected(node, binding, |s, policy| {
            let mut pos = if after.is_empty() {
                0
            } else {
                s.resolve(after)?
            };
            let floor: Option<i64> =
                s.db.query_row(
                    "SELECT position FROM read_floor WHERE node=? AND epoch=?",
                    params![s.key, s.epoch],
                    |r| r.get(0),
                )
                .optional()?;
            if !after.is_empty() && floor.is_some_and(|floor| pos < floor) {
                return Err(Break::Retention);
            }
            let mut stmt = s.db.prepare_cached(SEEK)?;
            let mut rows = stmt.query(params![s.key, s.epoch, pos, (WINDOW + 1) as i64])?;
            let mut events = vec![];
            let mut scanned = 0;
            let mut more = false;
            while let Some(row) = rows.next()? {
                if scanned == WINDOW || events.len() == limit {
                    more = true;
                    break;
                }
                scanned += 1;
                pos = row.get(0)?;
                if row.get::<_, i64>(2)? < s.now - TTL {
                    if !after.is_empty() {
                        return Err(Break::Retention);
                    }
                    continue;
                }
                if row.get::<_, Option<String>>(3)?.as_deref() != policy.origin_hub() {
                    return Err(Break::Unavailable);
                }
                let event =
                    crate::observe_collector_decode::decode_event(&row.get::<_, Vec<u8>>(1)?)
                        .map_err(|_| Break::Unavailable)?
                        .event;
                if let Some(value) = project(&event) {
                    events.push((value, s.issue(pos, &[])?));
                }
            }
            Ok(Page {
                events,
                after: s.issue(pos, &[])?,
                more,
                epoch: s.epoch.clone(),
            })
        })
    }
}
