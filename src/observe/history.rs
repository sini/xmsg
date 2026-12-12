//! Source journal history. The caller must bind and authorize a stream before projecting rows.

use super::{
    Error, Event, JournalResult, Observer, MAX_EVENT_BYTES, MAX_PAGE_BYTES, MAX_PAGE_EVENTS,
};
use rusqlite::{params, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::{path::Path, sync::atomic::Ordering, time::Duration};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryCursor {
    pub epoch: String,
    pub watermark: i64,
    pub before: i64,
    pub capacity_losses: i64,
    pub ttl_losses: i64,
}

#[derive(Debug)]
pub struct HistoryPage {
    pub epoch: String,
    pub watermark: i64,
    pub events: Vec<Event>,
    pub next: Option<HistoryCursor>,
    pub gap: bool,
}

impl Observer {
    /// Read newest first from a single source snapshot. This is an unprojected storage API.
    pub fn history_page(
        &self,
        cursor: Option<&HistoryCursor>,
        limit: usize,
    ) -> Result<HistoryPage, Error> {
        self.history_page_for(cursor, limit, None)
    }

    pub(crate) fn history_page_for(
        &self,
        cursor: Option<&HistoryCursor>,
        limit: usize,
        thread: Option<&str>,
    ) -> Result<HistoryPage, Error> {
        if !(1..=MAX_PAGE_EVENTS).contains(&limit)
            || cursor.is_some_and(|cursor| {
                cursor.before < 1
                    || cursor.before > cursor.watermark
                    || cursor.epoch.is_empty()
                    || cursor.epoch.len() > 128
                    || cursor.capacity_losses < 0
                    || cursor.ttl_losses < 0
            })
        {
            return Err(Error::BadQuery);
        }
        if !self.shared.available.load(Ordering::Acquire) {
            return Err(Error::Unavailable);
        }
        read(&self.path, cursor, limit, thread).map_err(|_| Error::Unavailable)
    }
}

fn read(
    path: &Path,
    cursor: Option<&HistoryCursor>,
    limit: usize,
    thread: Option<&str>,
) -> JournalResult<HistoryPage> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    conn.busy_timeout(Duration::from_secs(5))?;
    let snapshot = conn.unchecked_transaction()?;
    let (node, epoch, capacity_losses, ttl_losses): (String, String, i64, i64) = snapshot
        .query_row(
            "SELECT node,epoch,capacity,ttl FROM observer_meta WHERE singleton=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )?;
    let head: i64 = snapshot.query_row(
        "SELECT coalesce((SELECT seq FROM sqlite_sequence WHERE name='observer_events'),0)",
        [],
        |row| row.get(0),
    )?;
    let mut result = HistoryPage {
        epoch,
        watermark: head,
        events: Vec::new(),
        next: None,
        gap: false,
    };
    if let Some(cursor) = cursor {
        if cursor.epoch != result.epoch
            || cursor.watermark > head
            || cursor.capacity_losses != capacity_losses
            || cursor.ttl_losses != ttl_losses
        {
            result.gap = true;
            return Ok(result);
        }
        result.watermark = cursor.watermark;
    }

    let mut statement = snapshot.prepare(
        "SELECT sequence,payload FROM observer_events
         WHERE sequence <= ?1 AND (?2 IS NULL OR sequence < ?2)
         AND (?4 IS NULL OR json_extract(payload, '$.thread_id') = ?4)
         ORDER BY sequence DESC LIMIT ?3",
    )?;
    let before = cursor.map(|cursor| cursor.before);
    let mut rows = statement.query(params![
        result.watermark,
        before,
        (limit + 1) as i64,
        thread
    ])?;
    let mut bytes = 1024;
    while let Some(row) = rows.next()? {
        let sequence: i64 = row.get(0)?;
        let payload: String = row.get(1)?;
        if payload.len() > MAX_EVENT_BYTES {
            return Err("oversized stored history event".into());
        }
        if result.events.len() == limit || bytes + payload.len() + 1 > MAX_PAGE_BYTES {
            let last = result.events.last().ok_or("empty bounded history page")?;
            result.next = Some(HistoryCursor {
                epoch: result.epoch.clone(),
                watermark: result.watermark,
                before: last.sequence,
                capacity_losses,
                ttl_losses,
            });
            break;
        }
        let event: Event = serde_json::from_str(&payload)?;
        if event.node != node || event.epoch != result.epoch || event.sequence != sequence {
            return Err("invalid stored history event".into());
        }
        bytes += payload.len() + 1;
        result.events.push(event);
    }
    Ok(result)
}
