use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::transcript::{ReadError, Role, TextField};

const RETAINED_EVENTS: i64 = 128;
const RETAINED_STREAMS: i64 = 8;
const MAX_PAGE_EVENTS: i64 = 32;
const MAX_PAGE_BYTES: usize = 32 * 1024;
const MAX_AGE: i64 = 7 * 86400;

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS observe_harness_streams (
    root TEXT PRIMARY KEY, generation INTEGER NOT NULL, incarnation TEXT NOT NULL UNIQUE,
    position INTEGER NOT NULL, head INTEGER NOT NULL, touched INTEGER NOT NULL,
    anchor TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS observe_harness_rows (
    incarnation TEXT NOT NULL, offset INTEGER NOT NULL, display TEXT NOT NULL,
    PRIMARY KEY (incarnation, offset)
);
CREATE TABLE IF NOT EXISTS observe_harness_positions (
    incarnation TEXT NOT NULL, offset INTEGER NOT NULL, position INTEGER NOT NULL,
    PRIMARY KEY (incarnation, offset)
);
CREATE TABLE IF NOT EXISTS observe_harness_times (
    incarnation TEXT NOT NULL, offset INTEGER NOT NULL, timestamp TEXT NOT NULL,
    PRIMARY KEY (incarnation, offset)
);";

pub(crate) const OPEN_REFUSAL_HEADER: &str = "x-xmsg-harness-open-refusal";
pub(crate) const TIMESTAMPS_HEADER: &str = "x-xmsg-harness-timestamps";
pub(crate) const CODEX_PATH: &str = "/fed/v2/observe/harness-live";
pub(crate) const CLAUDE_PATH: &str = "/fed/v2/observe/harness-live/claude";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Harness {
    Codex,
    Claude,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum DisplayEvent {
    Message {
        role: Role,
        content: TextField,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        transport_id: Option<String>,
    },
    TurnStarted,
    TurnCompleted {
        error: bool,
    },
    TurnAborted,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Progress {
    root: String,
    generation: i64,
    pub incarnation: String,
    pub position: i64,
    pub head: i64,
    anchor: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Checkpoint {
    pub incarnation: String,
    pub offset: i64,
}

impl Checkpoint {
    pub(crate) fn is_row(&self) -> bool {
        self.offset > 0 && ulid::Ulid::from_string(&self.incarnation).is_ok()
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Row {
    pub offset: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    pub display: DisplayEvent,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Page {
    pub incarnation: String,
    pub watermark: i64,
    pub rows: Vec<Row>,
    pub gap: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Selection {
    pub session: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub timestamps: bool,
    pub checkpoint: Option<Checkpoint>,
}

impl Selection {
    pub fn validate(&self) -> Result<(), ReadError> {
        if !crate::claim::is_uuid_shaped(&self.session)
            || self
                .checkpoint
                .as_ref()
                .is_some_and(|c| c.offset < 0 || ulid::Ulid::from_string(&c.incarnation).is_err())
        {
            return Err(ReadError::InvalidCursor);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ActivityWitness {
    pub state_epoch: String,
    pub incarnation: u64,
}

impl ActivityWitness {
    pub(crate) fn from_activity(activity: &crate::activity::ActivityDescriptor) -> Option<Self> {
        (activity.is_valid() && activity.incarnation != 0).then(|| Self {
            state_epoch: activity.state_epoch.clone(),
            incarnation: activity.incarnation,
        })
    }

    pub(crate) fn valid(&self) -> bool {
        self.incarnation != 0
            && self.state_epoch.len() == 32
            && self
                .state_epoch
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Query {
    pub selection: Selection,
    pub activity: ActivityWitness,
}

impl Query {
    pub(crate) fn validate(&self) -> Result<(), ReadError> {
        self.selection.validate()?;
        self.activity
            .valid()
            .then_some(())
            .ok_or(ReadError::InvalidCursor)
    }

    pub(crate) fn activity_current(&self, fs: &crate::fed::FedState) -> bool {
        crate::activity::runtime_snapshot_state(&fs.db, &self.selection.session)
            .as_ref()
            .and_then(ActivityWitness::from_activity)
            .as_ref()
            == Some(&self.activity)
    }

    pub(crate) fn codex_current(&self, fs: &crate::fed::FedState) -> bool {
        if !crate::codex::runtime_initialized(&fs.db) {
            return false;
        }
        crate::codex::for_db(&fs.db)
            .try_lock()
            .is_ok_and(|runtime| {
                runtime.store.transcript_generation(&self.selection.session)
                    == Some(self.activity.incarnation)
            })
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Frame {
    pub v: u8,
    pub node: String,
    pub session: String,
    pub snapshot: bool,
    pub page: Page,
}

impl Frame {
    pub(crate) fn read_through(&self) -> Option<i64> {
        if self.snapshot {
            Some(self.page.watermark)
        } else {
            self.page.rows.last().map(|row| row.offset)
        }
    }

    pub(crate) fn valid_after(&self, checkpoint: Option<&Checkpoint>) -> bool {
        let page = &self.page;
        if page.watermark < 0
            || ulid::Ulid::from_string(&page.incarnation).is_err()
            || page.rows.len() > MAX_PAGE_EVENTS as usize
            || self.snapshot != checkpoint.is_none()
        {
            return false;
        }
        if page.gap {
            return checkpoint.is_some() && page.rows.is_empty();
        }
        if let Some(after) = checkpoint {
            if page.incarnation != after.incarnation
                || page.watermark < after.offset
                || page
                    .rows
                    .first()
                    .is_some_and(|row| Some(row.offset) != after.offset.checked_add(1))
                || (page.watermark != after.offset && page.rows.is_empty())
            {
                return false;
            }
        } else if page.rows.last().map_or(0, |row| row.offset) != page.watermark {
            return false;
        }
        page.rows
            .iter()
            .all(|row| row.offset > 0 && row.offset <= page.watermark)
            && page
                .rows
                .windows(2)
                .all(|pair| pair[0].offset.checked_add(1) == Some(pair[1].offset))
    }
}

pub(crate) type InputRow = (i64, Option<String>, DisplayEvent);

pub(crate) struct InputSpan {
    pub position: i64,
    pub anchor: String,
    pub rows: Vec<InputRow>,
}

/// Capture and release share this source proof. The Claude anchor binds the opened file
/// and the last complete record, independently of the harness activity incarnation.
pub(crate) struct Capture {
    pub page: Page,
    pub proof: ReleaseProof,
}

pub(crate) enum ReleaseProof {
    Codex,
    Claude(Option<(u64, String)>),
}

impl ReleaseProof {
    pub(crate) fn current(&self, fs: &crate::fed::FedState, query: &Query) -> bool {
        match self {
            Self::Codex => query.codex_current(fs),
            Self::Claude(anchor) => crate::harness_transcript::claude_live_project(
                fs,
                &query.selection.session,
                &query.activity,
            )
            .is_ok_and(|project| {
                anchor.as_ref().is_none_or(|(position, anchor)| {
                    crate::claude_transcript::live_current(
                        &project,
                        &query.selection.session,
                        *position,
                        anchor,
                    )
                })
            }),
        }
    }
}

pub(crate) fn read_display_span(
    source: &crate::transcript::Source,
    after: Option<u64>,
    decode: impl Fn(&[u8]) -> Result<crate::transcript::Record, ReadError>,
) -> Result<(u64, Vec<InputRow>), ReadError> {
    use crate::transcript::{EventKind, Record};
    let (mut position, bytes) = source.append_window(after)?;
    let mut display = Vec::new();
    for line in bytes.split_inclusive(|&byte| byte == b'\n') {
        if !line.ends_with(b"\n") {
            break;
        }
        let record_start = i64::try_from(position).map_err(|_| ReadError::Unavailable)?;
        position += line.len() as u64;
        let Record::Events(events) = decode(line)? else {
            continue;
        };
        display.extend(events.into_iter().filter_map(|event| {
            let display = match event.kind {
                EventKind::Message {
                    role,
                    mut content,
                    transport_id,
                } => {
                    content
                        .text
                        .retain(|c| !c.is_control() || matches!(c, '\n' | '\t'));
                    Some(DisplayEvent::Message {
                        role,
                        content,
                        transport_id: transport_id
                            .filter(|id| crate::transcript::valid_transport_id(id)),
                    })
                }
                EventKind::TurnStarted => Some(DisplayEvent::TurnStarted),
                EventKind::TurnCompleted { error, .. } => {
                    Some(DisplayEvent::TurnCompleted { error })
                }
                EventKind::TurnAborted => Some(DisplayEvent::TurnAborted),
                EventKind::ToolCall { .. } | EventKind::ToolResult { .. } => None,
            }?;
            Some((record_start, event.timestamp, display))
        }));
    }
    Ok((position, display))
}

pub(crate) fn capture(
    fs: &std::sync::Arc<crate::fed::FedState>,
    query: &Query,
    harness: Harness,
    current: impl Fn() -> bool,
) -> Result<Capture, ReadError> {
    if !current()
        || (harness == Harness::Codex
            && (!crate::harness_transcript::codex_enabled(&fs.db) || !query.codex_current(fs)))
    {
        return Err(ReadError::Unavailable);
    }
    let observer = super::for_db(&fs.db).ok_or(ReadError::Unavailable)?;
    let mut db =
        Connection::open_with_flags(&observer.path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
            .map_err(storage)?;
    db.busy_timeout(std::time::Duration::from_millis(250))
        .map_err(storage)?;
    let generation =
        i64::try_from(query.activity.incarnation).map_err(|_| ReadError::Unavailable)?;
    let project = (harness == Harness::Claude)
        .then(|| {
            crate::harness_transcript::claude_live_project(
                fs,
                &query.selection.session,
                &query.activity,
            )
        })
        .transpose()?;
    let epoch: String = db
        .query_row(
            "SELECT epoch FROM observer_meta WHERE singleton=1",
            [],
            |row| row.get(0),
        )
        .map_err(storage)?;
    let index_key = stream_key(
        &epoch,
        &query.selection.session,
        harness,
        &query.activity.state_epoch,
    );
    let previous = progress(&db, &index_key, generation)?;
    let upgrade = if let Some(old) = previous.as_ref().filter(|old| old.head > 0) {
        !db.query_row(
            "SELECT EXISTS (SELECT 1 FROM observe_harness_positions WHERE incarnation=?1 AND offset=?2)",
            params![old.incarnation, old.head], |row| row.get::<_, bool>(0),
        ).map_err(storage)?
    } else {
        false
    };
    let after = previous
        .as_ref()
        .filter(|_| !upgrade)
        .map(|s| {
            u64::try_from(s.position)
                .map(|offset| (offset, s.anchor.as_str()))
                .map_err(|_| ReadError::Changed)
        })
        .transpose()?;
    let fresh = query.selection.checkpoint.is_none();
    let read = |after| {
        if let Some(project) = &project {
            return crate::claude_transcript::read_live_span(
                project,
                &query.selection.session,
                after,
                fresh,
            );
        }
        let runtime = crate::codex::for_db(&fs.db);
        let runtime = runtime.try_lock().map_err(|_| ReadError::Busy)?;
        if runtime
            .store
            .transcript_generation(&query.selection.session)
            != Some(query.activity.incarnation)
        {
            return Err(ReadError::Unavailable);
        }
        crate::codex::transcript::read_live_span(
            &runtime.store,
            &runtime.config,
            &query.selection.session,
            after,
            fresh,
        )
    };
    let (span, reset) = match read(after) {
        Ok(span) => (span, upgrade),
        Err(ReadError::Changed) if after.is_some() => match read(None) {
            Ok(span) => (span, true),
            Err(ReadError::Changed) if query.selection.checkpoint.is_some() && current() => {
                let old = previous.as_ref().ok_or(ReadError::Changed)?;
                return Ok(Capture {
                    page: Page {
                        incarnation: old.incarnation.clone(),
                        watermark: old.head,
                        rows: Vec::new(),
                        gap: true,
                    },
                    proof: match harness {
                        Harness::Codex => ReleaseProof::Codex,
                        Harness::Claude => ReleaseProof::Claude(None),
                    },
                });
            }
            Err(error) => return Err(error),
        },
        Err(error) => return Err(error),
    };
    let state = match previous {
        Some(previous) if !reset && span.position == previous.position && span.rows.is_empty() => {
            previous
        }
        previous => {
            if !current() {
                return Err(ReadError::Unavailable);
            }
            append(
                &mut db,
                &index_key,
                generation,
                previous.as_ref(),
                span,
                reset,
            )?
        }
    };
    let page = page(&db, &state, query.selection.checkpoint.as_ref())?;
    if !current() {
        return Err(ReadError::Unavailable);
    }
    let claude = (harness == Harness::Claude)
        .then(|| {
            u64::try_from(state.position)
                .map(|position| (position, state.anchor))
                .map_err(|_| ReadError::Changed)
        })
        .transpose()?;
    Ok(Capture {
        page,
        proof: match harness {
            Harness::Codex => ReleaseProof::Codex,
            Harness::Claude => ReleaseProof::Claude(claude),
        },
    })
}

fn stream_key(epoch: &str, session: &str, harness: Harness, activity_epoch: &str) -> String {
    match harness {
        Harness::Codex => format!("{epoch}/{session}"),
        Harness::Claude => format!("{epoch}/claude/{activity_epoch}/{session}"),
    }
}

pub(super) fn retain(db: &Connection, cutoff: i64, now: i64) -> rusqlite::Result<()> {
    let cutoff = cutoff.max(now.saturating_sub(MAX_AGE));
    db.execute(
        "DELETE FROM observe_harness_streams WHERE touched < ?1",
        [cutoff],
    )?;
    db.execute(
        "DELETE FROM observe_harness_rows WHERE incarnation NOT IN (SELECT incarnation FROM observe_harness_streams)",
        [],
    )?;
    prune_times(db)?;
    Ok(())
}

fn prune_times(db: &Connection) -> rusqlite::Result<()> {
    db.execute("DELETE FROM observe_harness_times AS time WHERE NOT EXISTS
        (SELECT 1 FROM observe_harness_rows r WHERE r.incarnation=time.incarnation AND r.offset=time.offset)", [])?;
    Ok(())
}

fn storage(err: rusqlite::Error) -> ReadError {
    match err.sqlite_error_code() {
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
            ReadError::Busy
        }
        _ => ReadError::Unavailable,
    }
}

pub(crate) fn progress(
    db: &Connection,
    root: &str,
    generation: i64,
) -> Result<Option<Progress>, ReadError> {
    db.query_row(
        "SELECT incarnation, position, head, anchor FROM observe_harness_streams
         WHERE root=?1 AND generation=?2",
        params![root, generation],
        |row| {
            Ok(Progress {
                root: root.to_owned(),
                generation,
                incarnation: row.get(0)?,
                position: row.get(1)?,
                head: row.get(2)?,
                anchor: row.get(3)?,
            })
        },
    )
    .optional()
    .map_err(storage)
}

pub(crate) fn append(
    db: &mut Connection,
    root: &str,
    generation: i64,
    previous: Option<&Progress>,
    span: InputSpan,
    reset: bool,
) -> Result<Progress, ReadError> {
    let tx = db
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(storage)?;
    if progress(&tx, root, generation)?.as_ref() != previous {
        return Err(ReadError::Busy);
    }
    let mut next = previous
        .filter(|_| !reset)
        .cloned()
        .unwrap_or_else(|| Progress {
            root: root.to_owned(),
            generation,
            incarnation: ulid::Ulid::new().to_string(),
            position: 0,
            head: 0,
            anchor: String::new(),
        });
    if span.position < next.position || (span.position == next.position && !span.rows.is_empty()) {
        return Err(ReadError::Changed);
    }
    for (position, timestamp, display) in span.rows {
        next.head = next.head.checked_add(1).ok_or(ReadError::Unavailable)?;
        let display = serde_json::to_string(&display).map_err(|_| ReadError::Unavailable)?;
        tx.execute(
            "INSERT INTO observe_harness_rows (incarnation, offset, display) VALUES (?1,?2,?3)",
            params![next.incarnation, next.head, display],
        )
        .map_err(storage)?;
        if let Some(timestamp) = timestamp {
            tx.execute(
                "INSERT INTO observe_harness_times VALUES (?1,?2,?3)",
                params![next.incarnation, next.head, timestamp],
            )
            .map_err(storage)?;
        }
        tx.execute(
            "INSERT INTO observe_harness_positions VALUES (?1,?2,?3)",
            params![next.incarnation, next.head, position],
        )
        .map_err(storage)?;
    }
    next.position = span.position;
    next.anchor = span.anchor;
    let now = crate::storage::now_epoch_secs();
    tx.execute(
        "INSERT INTO observe_harness_streams VALUES (?1,?2,?3,?4,?5,?6,?7)
         ON CONFLICT(root) DO UPDATE SET generation=excluded.generation,
         incarnation=excluded.incarnation, position=excluded.position,
         head=excluded.head, touched=excluded.touched, anchor=excluded.anchor",
        params![
            root,
            generation,
            next.incarnation,
            next.position,
            next.head,
            now,
            next.anchor
        ],
    )
    .map_err(storage)?;
    tx.execute(
        "DELETE FROM observe_harness_streams WHERE root <> ?1 AND
         (touched < ?2 OR root IN (
             SELECT root FROM observe_harness_streams WHERE root <> ?1
             ORDER BY touched DESC, root LIMIT -1 OFFSET ?3))",
        params![root, now - MAX_AGE, RETAINED_STREAMS - 1],
    )
    .map_err(storage)?;
    tx.execute(
        "DELETE FROM observe_harness_rows WHERE incarnation NOT IN
         (SELECT incarnation FROM observe_harness_streams)
         OR (incarnation=?1 AND offset<=?2)",
        params![
            next.incarnation,
            next.head.saturating_sub(RETAINED_EVENTS).max(0)
        ],
    )
    .map_err(storage)?;
    tx.execute(
        "DELETE FROM observe_harness_positions WHERE incarnation NOT IN
         (SELECT incarnation FROM observe_harness_streams)
         OR (incarnation=?1 AND offset<=?2)",
        params![
            next.incarnation,
            next.head.saturating_sub(RETAINED_EVENTS).max(0)
        ],
    )
    .map_err(storage)?;
    prune_times(&tx).map_err(storage)?;
    tx.commit().map_err(storage)?;
    Ok(next)
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HistoryFence {
    pub before: Checkpoint,
    pub activity: ActivityWitness,
}

impl HistoryFence {
    pub(crate) fn validate(&self) -> bool {
        self.before.is_row() && self.activity.valid()
    }

    pub(crate) fn current(&self, fs: &crate::fed::FedState, session: &str) -> bool {
        crate::activity::runtime_snapshot_state(&fs.db, session)
            .as_ref()
            .and_then(ActivityWitness::from_activity)
            .as_ref()
            == Some(&self.activity)
    }

    pub(crate) fn claude_boundary(
        &self,
        fs: &crate::fed::FedState,
        session: &str,
    ) -> Result<crate::claude_transcript::PageBoundary, ReadError> {
        let observer = super::for_db(&fs.db).ok_or(ReadError::Unavailable)?;
        let db =
            Connection::open_with_flags(&observer.path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(storage)?;
        db.busy_timeout(std::time::Duration::from_millis(250))
            .map_err(storage)?;
        let generation =
            i64::try_from(self.activity.incarnation).map_err(|_| ReadError::Changed)?;
        let (before, position, anchor): (i64, i64, String) = db.query_row(
            "SELECT p.position,s.position,s.anchor FROM observe_harness_positions p
             JOIN observe_harness_streams s ON s.incarnation=p.incarnation
             JOIN observer_meta m ON m.singleton=1 AND s.root=(m.epoch || '/claude/' || ?1 || '/' || ?2)
             WHERE p.incarnation=?3 AND p.offset=?4 AND s.generation=?5",
            params![self.activity.state_epoch, session, self.before.incarnation, self.before.offset, generation],
            |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?)),
        ).optional().map_err(storage)?.ok_or(ReadError::Changed)?;
        Ok(crate::claude_transcript::PageBoundary {
            before: u64::try_from(before).map_err(|_| ReadError::Changed)?,
            position: u64::try_from(position).map_err(|_| ReadError::Changed)?,
            anchor,
        })
    }

    pub(crate) fn byte_before(
        &self,
        fs: &crate::fed::FedState,
        session: &str,
    ) -> Result<u64, ReadError> {
        let observer = super::for_db(&fs.db).ok_or(ReadError::Unavailable)?;
        let db =
            Connection::open_with_flags(&observer.path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(storage)?;
        db.busy_timeout(std::time::Duration::from_millis(250))
            .map_err(storage)?;
        let generation =
            i64::try_from(self.activity.incarnation).map_err(|_| ReadError::Changed)?;
        let position: i64 = db
            .query_row(
                "SELECT p.position FROM observe_harness_positions p
             JOIN observe_harness_streams s ON s.incarnation=p.incarnation
             JOIN observer_meta m ON m.singleton=1 AND s.root=(m.epoch || '/' || ?1)
             WHERE p.incarnation=?2 AND p.offset=?3 AND s.generation=?4",
                params![
                    session,
                    self.before.incarnation,
                    self.before.offset,
                    generation
                ],
                |row| row.get(0),
            )
            .optional()
            .map_err(storage)?
            .ok_or(ReadError::Changed)?;
        u64::try_from(position).map_err(|_| ReadError::Changed)
    }
}

pub(crate) fn page(
    db: &Connection,
    state: &Progress,
    checkpoint: Option<&Checkpoint>,
) -> Result<Page, ReadError> {
    let snapshot = db.unchecked_transaction().map_err(storage)?;
    let mut page = Page {
        incarnation: state.incarnation.clone(),
        watermark: state.head,
        rows: Vec::new(),
        gap: false,
    };
    let Some(current) = progress(&snapshot, &state.root, state.generation)? else {
        return Err(ReadError::Changed);
    };
    if current.incarnation != state.incarnation {
        return Err(ReadError::Changed);
    }
    let floor = current.head.saturating_sub(RETAINED_EVENTS).max(0);
    if checkpoint.is_some_and(|after| {
        after.incarnation != state.incarnation || after.offset > state.head || after.offset < floor
    }) {
        page.gap = true;
        return Ok(page);
    }
    if state.head < floor {
        return Err(ReadError::Changed);
    }
    let fence = state.head;
    let after = checkpoint.map_or(0, |cursor| cursor.offset);
    let order = if checkpoint.is_some() { "ASC" } else { "DESC" };
    let mut query = snapshot
        .prepare(&format!(
            "SELECT r.offset, r.display, t.timestamp FROM observe_harness_rows r
         LEFT JOIN observe_harness_times t USING (incarnation, offset)
         WHERE r.incarnation=?1 AND r.offset>?2 AND r.offset<=?3
         ORDER BY r.offset {order} LIMIT ?4",
        ))
        .map_err(storage)?;
    let mut rows = query
        .query(params![state.incarnation, after, fence, MAX_PAGE_EVENTS])
        .map_err(storage)?;
    let mut bytes = 256;
    while let Some(row) = rows.next().map_err(storage)? {
        let display: String = row.get(1).map_err(storage)?;
        let timestamp: Option<String> = row.get(2).map_err(storage)?;
        bytes += display.len() + 48 + timestamp.as_ref().map_or(0, |text| text.len() + 15);
        if bytes > MAX_PAGE_BYTES {
            break;
        }
        page.rows.push(Row {
            offset: row.get(0).map_err(storage)?,
            timestamp,
            display: serde_json::from_str(&display).map_err(|_| ReadError::Unavailable)?,
        });
    }
    if checkpoint.is_none() {
        page.rows.reverse();
    }
    Ok(page)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn span(position: i64, text: &str) -> InputSpan {
        InputSpan {
            position,
            anchor: format!("anchor-{position}"),
            rows: vec![(
                position.saturating_sub(1),
                None,
                DisplayEvent::Message {
                    role: crate::transcript::Role::Assistant,
                    content: crate::transcript::TextField::new(text),
                    transport_id: None,
                },
            )],
        }
    }

    #[test]
    fn snapshot_fences_following_commits_and_replay_keeps_offsets() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("stream.sqlite");
        let mut db = rusqlite::Connection::open(&database).unwrap();
        db.execute_batch(SCHEMA).unwrap();
        let at_snapshot = append(&mut db, "root", 1, None, span(20, "before"), false).unwrap();
        let snapshot = page(&db, &at_snapshot, None).unwrap();
        assert_eq!(snapshot.watermark, 1);
        assert_eq!(snapshot.rows[0].offset, 1);

        let newer = append(
            &mut db,
            "root",
            1,
            Some(&at_snapshot),
            span(40, "during handoff"),
            false,
        )
        .unwrap();
        drop(db);
        let db = rusqlite::Connection::open(&database).unwrap();
        let restored = progress(&db, "root", 1).unwrap().unwrap();
        assert_eq!(restored.position, 40);
        let checkpoint = Checkpoint {
            incarnation: snapshot.incarnation,
            offset: snapshot.watermark,
        };
        for _ in 0..2 {
            let replay = page(&db, &restored, Some(&checkpoint)).unwrap();
            assert_eq!(replay.rows.len(), 1);
            assert_eq!(replay.rows[0].offset, 2);
            assert_eq!(replay.watermark, newer.head);
            assert!(!replay.gap);
        }
    }

    #[test]
    fn stale_checkpoint_declares_gap_after_prune_or_replacement() {
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA).unwrap();
        let initial = append(&mut db, "root", 1, None, span(20, "first"), false).unwrap();
        let checkpoint = Checkpoint {
            incarnation: initial.incarnation.clone(),
            offset: initial.head,
        };
        let mut current = initial;
        for offset in 0..=RETAINED_EVENTS {
            current = append(
                &mut db,
                "root",
                1,
                Some(&current),
                span(21 + offset, "new"),
                false,
            )
            .unwrap();
        }
        let old = page(&db, &current, Some(&checkpoint)).unwrap();
        assert!(old.gap && old.rows.is_empty());
        let replacement = append(&mut db, "root", 2, None, span(2, "replacement"), false).unwrap();
        assert_ne!(replacement.incarnation, checkpoint.incarnation);
        let replaced = page(&db, &replacement, Some(&checkpoint)).unwrap();
        assert!(replaced.gap && replaced.rows.is_empty());
    }
}
