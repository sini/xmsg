//! A window holds one source cut for both backward pages and forward Watch.
use super::*;
use serde::Deserialize;

#[derive(Serialize, Deserialize)]
struct Fence {
    after: Vec<u8>,
    losses: i64,
}

#[derive(Serialize, Deserialize)]
struct Cut {
    heads: Vec<Fence>,
    before: (i64, String, i64),
    cutoff: i64,
    expires: i64,
}

pub(crate) struct Window {
    pub rows: Vec<(String, String, i64, ExportEvent)>,
    pub before: Vec<u8>,
    pub watch_from: Vec<Vec<u8>>,
    pub retained_from: Option<i64>,
    pub truncated: bool,
}

impl Store {
    pub(crate) fn latest(
        &self,
        sources: &[(&str, &[u8])],
        before: &[u8],
        limit: usize,
        project: impl Fn(usize, &ExportEvent) -> Option<ExportEvent>,
    ) -> Result<Window, Break> {
        if sources.is_empty()
            || sources.len() > 8
            || !(1..=WINDOW).contains(&limit)
            || sources.windows(2).any(|pair| pair[0].0 >= pair[1].0)
        {
            return Err(Break::Reset);
        }
        let guard = self.lock().map_err(|_| Break::Unavailable)?;
        let db = guard.connection.as_ref().ok_or(Break::Unavailable)?;
        let now = self.now().map_err(|_| Break::Unavailable)?;
        let binding = Sha256::digest(serde_json::to_vec(sources).map_err(|_| Break::Unavailable)?);
        let tx = db.unchecked_transaction()?;
        let mut cut = if before.is_empty() {
            Cut {
                heads: Vec::new(),
                before: (i64::MAX, String::new(), 0),
                cutoff: now - TTL,
                expires: now + LIFETIME,
            }
        } else {
            let encoded: Vec<u8> = tx
                .query_row(
                    "SELECT window FROM read_windows WHERE token=? AND binding=? AND expires>?",
                    params![before, binding.as_slice(), now],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or(Break::Reset)?;
            serde_json::from_slice(&encoded).map_err(|_| Break::Reset)?
        };
        let mut candidates = vec![];
        let mut retained_from = None;
        let mut truncated = false;
        for (index, &(node, scope_binding)) in sources.iter().enumerate() {
            let state = guard
                .nodes
                .get(node)
                .filter(|s| s.validated)
                .ok_or(Break::Unavailable)?;
            let key = state.policy.storage_key();
            let cursor = read_cursor(db, &key).map_err(|_| Break::Unavailable)?;
            let selection = Selection {
                db,
                key,
                epoch: cursor.epoch.ok_or(Break::Unavailable)?,
                scope: cursor.scope.ok_or(Break::Unavailable)?,
                binding: scope_binding,
                now,
            };
            let losses: i64 = tx
                .query_row(
                    "SELECT version FROM read_losses WHERE node=? AND epoch=?",
                    params![selection.key, selection.epoch],
                    |row| row.get(0),
                )
                .optional()?
                .unwrap_or(0);
            if before.is_empty() {
                cut.heads.push(Fence {
                    after: selection.issue(cursor.next, &[])?,
                    losses,
                });
            }
            let fence = cut.heads.get(index).ok_or(Break::Reset)?;
            let high = selection.resolve(&fence.after)?;
            if losses != fence.losses {
                return Err(Break::Retention);
            }
            let earliest: Option<i64> = tx.query_row(
                "SELECT min(base) FROM events WHERE node=? AND base>=?",
                params![selection.key, now - TTL],
                |r| r.get(0),
            )?;
            if let Some(t) = earliest {
                retained_from = Some(retained_from.map_or(t, |old: i64| old.min(t)));
            }
            truncated |= tx.query_row(
                "SELECT truncated FROM nodes WHERE node=?",
                [&selection.key],
                |r| r.get::<_, bool>(0),
            )?;
            let mut stmt = tx.prepare_cached(
                "SELECT receipt,sequence,json,base,origin_hub FROM events
                 WHERE node=? AND epoch=? AND sequence<=? AND base>=? AND receipt<=?
                 AND (receipt,?,sequence)<(?,?,?) ORDER BY receipt DESC,sequence DESC LIMIT ?",
            )?;
            let mut rows = stmt.query(params![
                selection.key,
                selection.epoch,
                high,
                cut.cutoff,
                cut.before.0,
                node,
                cut.before.0,
                cut.before.1,
                cut.before.2,
                (WINDOW + 1) as i64
            ])?;
            while let Some(row) = rows.next()? {
                if row.get::<_, i64>(3)? < now - TTL {
                    return Err(Break::Retention);
                }
                if row.get::<_, Option<String>>(4)?.as_deref() != state.policy.origin_hub() {
                    return Err(Break::Unavailable);
                }
                let position = (
                    row.get::<_, i64>(0)?,
                    node.to_owned(),
                    row.get::<_, i64>(1)?,
                );
                candidates.push((
                    position,
                    index,
                    selection.epoch.clone(),
                    row.get::<_, Vec<u8>>(2)?,
                ));
            }
        }
        candidates.sort_unstable_by(|a, b| b.0.cmp(&a.0));
        let mut rows = vec![];
        let mut more = false;
        for (count, (position, index, epoch, bytes)) in candidates.into_iter().enumerate() {
            if rows.len() == limit || count == WINDOW {
                more = true;
                break;
            }
            let event = crate::observe_collector_decode::decode_event(&bytes)
                .map_err(|_| Break::Unavailable)?
                .event;
            if let Some(event) = project(index, &event) {
                rows.push((position.1.clone(), epoch, position.0, event));
            }
            cut.before = position;
        }
        let mut token = vec![];
        if more {
            let encoded = serde_json::to_vec(&cut).map_err(|_| Break::Unavailable)?;
            token = tx.query_row(
                "INSERT INTO read_windows VALUES(randomblob(32),?,?,?) RETURNING token",
                params![binding.as_slice(), encoded, cut.expires],
                |r| r.get(0),
            )?;
            tx.execute(
                "DELETE FROM read_windows WHERE rowid<=(SELECT max(rowid)-2048 FROM read_windows)",
                [],
            )?;
        }
        tx.commit()?;
        Ok(Window {
            rows,
            before: token,
            watch_from: cut.heads.into_iter().map(|f| f.after).collect(),
            retained_from,
            truncated,
        })
    }
}
