//! Common bounded paging and projection schema for node-local harness transcripts.

use std::collections::HashMap;
use std::fs::File;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub(crate) const WINDOW_BYTES: u64 = 1024 * 1024;
pub(crate) const RECORD_BYTES: usize = 128 * 1024;
const TEXT_BYTES: usize = 2048;
const PAGE_EVENT_BYTES: usize = 31 * 1024;
const PAGE_EVENTS: usize = 64;
pub(crate) const PAGE_RECORDS: usize = 128;
const MAX_CURSORS: usize = 64;
const CURSOR_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ReadError {
    #[error("registered transcript unavailable")]
    Unavailable,
    #[error("Claude transcript unavailable: no complete root message in the last 1 MiB")]
    NoTailIdentity,
    #[error("transcript cursor invalid or expired")]
    InvalidCursor,
    #[error("transcript changed")]
    Changed,
    #[error("transcript cursor capacity reached")]
    Busy,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct TextField {
    pub text: String,
    pub truncated: bool,
}

impl TextField {
    pub(crate) fn empty() -> Self {
        Self {
            text: String::new(),
            truncated: false,
        }
    }

    pub(crate) fn append(&mut self, text: &str) {
        if self.truncated {
            return;
        }
        let mut end = text.len().min(TEXT_BYTES - self.text.len());
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        self.text.push_str(&text[..end]);
        self.truncated = end < text.len();
    }

    pub(crate) fn new(text: &str) -> Self {
        let mut field = Self::empty();
        field.append(text);
        field
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    User,
    Assistant,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EventKind {
    TurnStarted,
    TurnCompleted {
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        error: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        turn_id: Option<String>,
    },
    TurnAborted,
    Message {
        role: Role,
        content: TextField,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        transport_id: Option<String>,
    },
    ToolCall {
        name: String,
        arguments: TextField,
    },
    ToolResult {
        output: TextField,
    },
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Event {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    #[serde(flatten)]
    pub kind: EventKind,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    pub events: Vec<Event>,
    pub ignored_records: usize,
    pub oversized_records: usize,
    pub malformed_records: usize,
    pub earlier_window_omitted: bool,
    pub incomplete_tail: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub newest_first: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

#[derive(Deserialize, Serialize)]
pub(crate) enum Record {
    Events(Vec<Event>),
    Oversized,
    Malformed,
}

pub(crate) enum Source {
    File(File),
    #[cfg(test)]
    Virtual(std::sync::Arc<std::sync::Mutex<MeteredTail>>),
    Snapshot {
        bytes: Vec<u8>,
        earlier: bool,
    },
}

impl Source {
    pub(crate) fn check_live_position(&self, position: u64, fresh: bool) -> Result<(), ReadError> {
        // A fresh snapshot must fence the file tail, not the next window of a stale index.
        if fresh && self.end()?.saturating_sub(position) > WINDOW_BYTES {
            return Err(ReadError::Changed);
        }
        Ok(())
    }

    pub(crate) fn append_anchor(&self, position: u64) -> Result<String, ReadError> {
        let bytes = self.read(position.saturating_sub(4096), position)?;
        Ok(hex::encode(Sha256::digest(bytes)))
    }

    pub(crate) fn append_window(&self, after: Option<u64>) -> Result<(u64, Vec<u8>), ReadError> {
        if let Some(after) = after {
            let end = self.end()?;
            if end < after || (after != 0 && self.read(after - 1, after)? != b"\n") {
                return Err(ReadError::Changed);
            }
            let bytes = self.read(after, end.min(after.saturating_add(WINDOW_BYTES)))?;
            if bytes.len() as u64 == WINDOW_BYTES && !bytes.contains(&b'\n') {
                return Err(ReadError::Changed);
            }
            return Ok((after, bytes));
        }
        let (window, mut bytes) = Window::open_range(self, 0, None)?;
        if window.start > 0 && window.first_record == bytes.len() && !bytes.ends_with(b"\n") {
            return Err(ReadError::Changed);
        }
        bytes.drain(..window.first_record);
        Ok((window.start + window.first_record as u64, bytes))
    }

    pub(crate) fn end(&self) -> Result<u64, ReadError> {
        match self {
            #[cfg(test)]
            Self::Virtual(tail) => Ok(tail.lock().unwrap().end()),
            Self::File(file) => Ok(file.metadata().map_err(|_| ReadError::Unavailable)?.len()),
            Self::Snapshot { bytes, .. } => Ok(bytes.len() as u64),
        }
    }

    pub(crate) fn read(&self, start: u64, end: u64) -> Result<Vec<u8>, ReadError> {
        match self {
            #[cfg(test)]
            Self::Virtual(tail) => tail.lock().unwrap().read(start, end),
            Self::File(file) => read_window(file, start, end),
            Self::Snapshot { bytes, .. } => bytes
                .get(start as usize..end as usize)
                .map(<[u8]>::to_vec)
                .ok_or(ReadError::Changed),
        }
    }
}

#[derive(Clone, Copy)]
struct Window {
    start: u64,
    end: u64,
    first_record: usize,
    earlier: bool,
    digest: [u8; 32],
}

#[cfg(test)]
pub(crate) struct MeteredTail {
    pub prefix: u64,
    pub tail: Vec<u8>,
    pub reads: Vec<(u64, u64)>,
}

#[cfg(test)]
impl MeteredTail {
    pub(crate) fn shared(prefix: u64, tail: Vec<u8>) -> std::sync::Arc<std::sync::Mutex<Self>> {
        std::sync::Arc::new(std::sync::Mutex::new(Self {
            prefix,
            tail,
            reads: Vec::new(),
        }))
    }

    fn end(&self) -> u64 {
        self.prefix + self.tail.len() as u64
    }

    fn read(&mut self, start: u64, end: u64) -> Result<Vec<u8>, ReadError> {
        let len = end.checked_sub(start).ok_or(ReadError::Changed)?;
        assert!(len <= WINDOW_BYTES && end <= self.end());
        self.reads.push((self.end() - start, len));
        let mut bytes = vec![b' '; len as usize];
        if end > self.prefix {
            let offset = self.prefix.saturating_sub(start) as usize;
            bytes[offset..].copy_from_slice(
                &self.tail
                    [start.saturating_sub(self.prefix) as usize..(end - self.prefix) as usize],
            );
        }
        Ok(bytes)
    }
}

fn read_window(file: &File, start: u64, end: u64) -> Result<Vec<u8>, ReadError> {
    let metadata = file.metadata().map_err(|_| ReadError::Unavailable)?;
    if metadata.nlink() == 0 || metadata.len() < end {
        return Err(ReadError::Changed);
    }
    let size = end
        .checked_sub(start)
        .filter(|size| *size <= WINDOW_BYTES)
        .ok_or(ReadError::Changed)?;
    let mut bytes = vec![0; size as usize];
    file.read_exact_at(&mut bytes, start)
        .map_err(|_| ReadError::Changed)?;
    let metadata = file.metadata().map_err(|_| ReadError::Unavailable)?;
    if metadata.len() < end || metadata.nlink() == 0 {
        return Err(ReadError::Changed);
    }
    Ok(bytes)
}

impl Window {
    fn open_range(
        source: &Source,
        min_start: u64,
        max_end: Option<u64>,
    ) -> Result<(Self, Vec<u8>), ReadError> {
        let end = match max_end {
            Some(cap) => source.end()?.min(cap),
            None => source.end()?,
        };
        if end <= min_start {
            return Ok((
                Self {
                    start: min_start,
                    end: min_start,
                    first_record: 0,
                    earlier: matches!(source, Source::Snapshot { earlier: true, .. }),
                    digest: Sha256::digest(b"").into(),
                },
                Vec::new(),
            ));
        }
        let start = end.saturating_sub(WINDOW_BYTES).max(min_start);
        let bytes = source.read(start, end)?;
        let first_record = if start == 0 {
            0
        } else {
            if source.read(start - 1, start)? == b"\n" {
                0
            } else {
                bytes
                    .iter()
                    .position(|byte| *byte == b'\n')
                    .map_or(bytes.len(), |end| end + 1)
            }
        };
        let digest = Sha256::digest(&bytes).into();
        Ok((
            Self {
                start,
                end,
                first_record,
                earlier: start > min_start
                    || matches!(source, Source::Snapshot { earlier: true, .. }),
                digest,
            },
            bytes,
        ))
    }

    fn read(self, source: &Source) -> Result<Vec<u8>, ReadError> {
        let bytes = source.read(self.start, self.end)?;
        if self.digest != <[u8; 32]>::from(Sha256::digest(&bytes)) {
            return Err(ReadError::Changed);
        }
        Ok(bytes)
    }
}

#[derive(Clone, Copy)]
struct Position {
    byte: usize,
    event: usize,
}

#[derive(Clone)]
struct Cursor<K, B> {
    scope: String,
    key: K,
    binding: B,
    position: Position,
    window: Window,
    expires: Instant,
}

pub(crate) struct Pager<K, B> {
    cursors: HashMap<String, Cursor<K, B>>,
    newest_first: bool,
}

impl<K, B> Default for Pager<K, B> {
    fn default() -> Self {
        Self {
            cursors: HashMap::new(),
            newest_first: false,
        }
    }
}

impl<K: Clone + Eq, B: Clone + Eq> Pager<K, B> {
    pub(crate) fn newest_first() -> Self {
        Self {
            newest_first: true,
            ..Self::default()
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn read_range(
        &mut self,
        scope: &str,
        key: K,
        cursor: Option<&str>,
        min_start: u64,
        max_end: Option<u64>,
        open: impl FnOnce(Option<&B>) -> Result<(Source, B), ReadError>,
        verify: impl FnOnce(&B) -> Result<(), ReadError>,
        project: impl Fn(&Value) -> Result<Record, ReadError>,
    ) -> Result<Page, ReadError> {
        self.read_records(
            scope,
            key,
            cursor,
            min_start,
            max_end,
            open,
            verify,
            |line| decode_record(line, &project),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn read_records(
        &mut self,
        scope: &str,
        key: K,
        cursor: Option<&str>,
        min_start: u64,
        max_end: Option<u64>,
        open: impl FnOnce(Option<&B>) -> Result<(Source, B), ReadError>,
        verify: impl FnOnce(&B) -> Result<(), ReadError>,
        project: impl Fn(&[u8]) -> Result<Record, ReadError>,
    ) -> Result<Page, ReadError> {
        self.read_windows(
            scope,
            key,
            cursor,
            min_start,
            max_end,
            false,
            |prior, _| open(prior),
            verify,
            project,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn read_snapshots(
        &mut self,
        scope: &str,
        key: K,
        cursor: Option<&str>,
        open: impl FnOnce(Option<&B>, bool) -> Result<(Source, B), ReadError>,
        verify: impl FnOnce(&B) -> Result<(), ReadError>,
        project: impl Fn(&Value) -> Result<Record, ReadError>,
    ) -> Result<Page, ReadError> {
        self.read_windows(scope, key, cursor, 0, None, true, open, verify, |line| {
            decode_record(line, &project)
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn read_windows(
        &mut self,
        scope: &str,
        key: K,
        cursor: Option<&str>,
        min_start: u64,
        max_end: Option<u64>,
        snapshots: bool,
        open: impl FnOnce(Option<&B>, bool) -> Result<(Source, B), ReadError>,
        verify: impl FnOnce(&B) -> Result<(), ReadError>,
        project: impl Fn(&[u8]) -> Result<Record, ReadError>,
    ) -> Result<Page, ReadError> {
        let now = Instant::now();
        self.cursors.retain(|_, saved| saved.expires > now);
        if scope.is_empty() || scope.len() > 128 {
            return Err(ReadError::InvalidCursor);
        }
        let saved = if let Some(id) = cursor {
            if id.len() != 32 {
                return Err(ReadError::InvalidCursor);
            }
            let saved = self.cursors.get(id).ok_or(ReadError::InvalidCursor)?;
            if saved.scope != scope || saved.key != key {
                return Err(ReadError::InvalidCursor);
            }
            Some(saved.clone())
        } else {
            None
        };

        let older_snapshot = snapshots
            && self.newest_first
            && saved.as_ref().is_some_and(|saved| {
                saved.window.earlier && saved.position.byte <= saved.window.first_record
            });
        let (source, binding) = open(saved.as_ref().map(|saved| &saved.binding), older_snapshot)?;
        let first_page = saved.is_none();
        let (window, bytes, position, first_page) =
            if let Some(saved) = saved.filter(|_| !older_snapshot) {
                if saved.binding != binding {
                    return Err(ReadError::Changed);
                }
                let bytes = saved.window.read(&source)?;
                if self.newest_first && saved.position.byte <= saved.window.first_record {
                    // The older window owns the record that straddled the newer window.
                    let end = if saved.window.first_record < bytes.len() {
                        saved.window.start + saved.window.first_record as u64
                    } else {
                        saved.window.start
                    };
                    let (window, bytes) = Window::open_range(&source, min_start, Some(end))?;
                    let position = tail_position(&bytes);
                    (window, bytes, position, false)
                } else {
                    (saved.window, bytes, saved.position, false)
                }
            } else {
                let (window, bytes) = Window::open_range(&source, min_start, max_end)?;
                let position = if self.newest_first {
                    tail_position(&bytes)
                } else {
                    Position {
                        byte: window.first_record,
                        event: 0,
                    }
                };
                (window, bytes, position, first_page)
            };
        let (mut page, next) = if self.newest_first {
            project_tail(
                window,
                &bytes,
                position,
                first_page,
                min_start,
                !matches!(source, Source::Snapshot { .. }),
                snapshots,
                project,
            )?
        } else {
            project_page(window, &bytes, position, project)?
        };
        if !matches!(source, Source::Snapshot { .. }) {
            window.read(&source)?;
        }
        verify(&binding)?;
        if let Some(id) = cursor.filter(|_| !self.newest_first) {
            self.cursors.remove(id);
        }
        if let Some(position) = next {
            if self.cursors.len() >= MAX_CURSORS {
                return Err(ReadError::Busy);
            }
            let mut random = [0; 16];
            getrandom::fill(&mut random).map_err(|_| ReadError::Unavailable)?;
            let id = hex::encode(random);
            if self.cursors.contains_key(&id) {
                return Err(ReadError::Busy);
            }
            self.cursors.insert(
                id.clone(),
                Cursor {
                    scope: scope.to_owned(),
                    key,
                    binding,
                    position,
                    window,
                    expires: now + CURSOR_TTL,
                },
            );
            page.next_cursor = Some(id);
        }
        Ok(page)
    }
}

pub(crate) fn decode_record(
    line: &[u8],
    project: impl Fn(&Value) -> Result<Record, ReadError>,
) -> Result<Record, ReadError> {
    if line.len() > RECORD_BYTES {
        return Ok(Record::Oversized);
    }
    match serde_json::from_slice::<Value>(line) {
        Ok(row) => project(&row),
        Err(_) => Ok(Record::Malformed),
    }
}

fn project_page(
    window: Window,
    bytes: &[u8],
    mut position: Position,
    project: impl Fn(&[u8]) -> Result<Record, ReadError>,
) -> Result<(Page, Option<Position>), ReadError> {
    let mut page = Page {
        events: Vec::new(),
        ignored_records: 0,
        oversized_records: 0,
        malformed_records: 0,
        earlier_window_omitted: window.earlier,
        incomplete_tail: !bytes.is_empty() && !bytes.ends_with(b"\n"),
        newest_first: false,
        next_cursor: None,
    };
    let complete_end = bytes
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(0, |end| end + 1);
    let mut encoded = 0;
    'records: for _ in 0..PAGE_RECORDS {
        if position.byte >= complete_end || page.events.len() >= PAGE_EVENTS {
            break;
        }
        let record_len = bytes[position.byte..complete_end]
            .iter()
            .position(|byte| *byte == b'\n')
            .unwrap();
        let line = &bytes[position.byte..position.byte + record_len];
        let events = match project(line)? {
            Record::Events(events) => events,
            Record::Oversized => {
                page.oversized_records += 1;
                position.byte += record_len + 1;
                continue;
            }
            Record::Malformed => {
                page.malformed_records += 1;
                position.byte += record_len + 1;
                continue;
            }
        };
        if events.is_empty() {
            page.ignored_records += 1;
        }
        for event in events.into_iter().skip(position.event) {
            let cost = serde_json::to_vec(&event)
                .map_err(|_| ReadError::Unavailable)?
                .len()
                + 1;
            if page.events.len() >= PAGE_EVENTS || encoded + cost > PAGE_EVENT_BYTES {
                break 'records;
            }
            encoded += cost;
            page.events.push(event);
            position.event += 1;
        }
        position.byte += record_len + 1;
        position.event = 0;
    }
    Ok((page, (position.byte < complete_end).then_some(position)))
}

fn tail_position(bytes: &[u8]) -> Position {
    Position {
        byte: bytes
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(0, |end| end + 1),
        event: 0,
    }
}

#[allow(clippy::too_many_arguments)]
fn project_tail(
    window: Window,
    bytes: &[u8],
    mut position: Position,
    first_page: bool,
    min_start: u64,
    is_file: bool,
    snapshots: bool,
    project: impl Fn(&[u8]) -> Result<Record, ReadError>,
) -> Result<(Page, Option<Position>), ReadError> {
    let mut page = Page {
        events: Vec::new(),
        ignored_records: 0,
        oversized_records: 0,
        malformed_records: 0,
        earlier_window_omitted: false,
        incomplete_tail: first_page && !bytes.is_empty() && !bytes.ends_with(b"\n"),
        newest_first: true,
        next_cursor: None,
    };
    let mut encoded = 0;
    'records: for _ in 0..PAGE_RECORDS {
        if position.byte <= window.first_record || page.events.len() >= PAGE_EVENTS {
            break;
        }
        let end = position.byte - 1;
        let start = bytes[window.first_record..end]
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(window.first_record, |index| window.first_record + index + 1);
        match project(&bytes[start..end])? {
            Record::Oversized => page.oversized_records += 1,
            Record::Malformed => page.malformed_records += 1,
            Record::Events(events) => {
                if events.is_empty() {
                    page.ignored_records += 1;
                }
                for event in events.into_iter().rev().skip(position.event) {
                    let cost = serde_json::to_vec(&event)
                        .map_err(|_| ReadError::Unavailable)?
                        .len()
                        + 1;
                    if page.events.len() == PAGE_EVENTS || encoded + cost > PAGE_EVENT_BYTES {
                        break 'records;
                    }
                    encoded += cost;
                    page.events.push(event);
                    position.event += 1;
                }
            }
        }
        position = Position {
            byte: start,
            event: 0,
        };
    }
    page.events.reverse();
    let older_window = (is_file && window.start > min_start) || (snapshots && window.earlier);
    let next = (position.byte > window.first_record || older_window).then_some(position);
    Ok((page, next))
}

pub(crate) fn event(row: &Value, kind: EventKind) -> Event {
    let timestamp = row["timestamp"]
        .as_str()
        .filter(|value| {
            value.len() <= 40
                && time::OffsetDateTime::parse(
                    value,
                    &time::format_description::well_known::Rfc3339,
                )
                .is_ok()
        })
        .map(str::to_owned);
    Event { timestamp, kind }
}

pub(crate) fn valid_tool_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
}

pub(crate) const WIRE_PAGE_BYTES: usize = 32 * 1024;

pub(crate) fn valid_cursor(cursor: &str) -> bool {
    cursor.len() == 32
        && cursor
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

pub(crate) fn decode_wire_page(bytes: &[u8]) -> Result<Page, ReadError> {
    if bytes.len() > WIRE_PAGE_BYTES {
        return Err(ReadError::Unavailable);
    }
    let value: Value = serde_json::from_slice(bytes).map_err(|_| ReadError::Unavailable)?;
    let page: Page = serde_json::from_value(value.clone()).map_err(|_| ReadError::Unavailable)?;
    if serde_json::to_value(&page).map_err(|_| ReadError::Unavailable)? != value
        || page.events.len() > PAGE_EVENTS
        || page
            .next_cursor
            .as_deref()
            .is_some_and(|cursor| !valid_cursor(cursor))
        || [
            page.ignored_records,
            page.oversized_records,
            page.malformed_records,
        ]
        .into_iter()
        .any(|count| count > PAGE_RECORDS)
        || !page.events.iter().all(valid_wire_event)
    {
        return Err(ReadError::Unavailable);
    }
    Ok(page)
}

pub(crate) fn valid_transport_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 128 && id.bytes().all(|byte| byte.is_ascii_graphic())
}

fn valid_wire_event(event: &Event) -> bool {
    if event.timestamp.as_deref().is_some_and(|stamp| {
        stamp.len() > 40
            || time::OffsetDateTime::parse(stamp, &time::format_description::well_known::Rfc3339)
                .is_err()
    }) {
        return false;
    }
    match &event.kind {
        EventKind::TurnStarted | EventKind::TurnCompleted { .. } | EventKind::TurnAborted => true,
        EventKind::Message {
            content,
            transport_id,
            ..
        } => {
            content.text.len() <= TEXT_BYTES
                && transport_id.as_deref().is_none_or(valid_transport_id)
        }
        EventKind::ToolCall { name, arguments } => {
            valid_tool_name(name) && arguments.text.len() <= TEXT_BYTES
        }
        EventKind::ToolResult { output } => output.text.len() <= TEXT_BYTES,
    }
}

#[cfg(test)]
mod wire_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn u6_wire_accepts_only_bounded_projected_pages() {
        let mut page = json!({
            "events": [{"kind":"message","role":"user","content":{"text":"fixture","truncated":false}}],
            "ignored_records": 0,
            "oversized_records": 0,
            "malformed_records": 0,
            "earlier_window_omitted": false,
            "incomplete_tail": false
        });
        let decode = |page: &Value| decode_wire_page(&serde_json::to_vec(page).unwrap());
        assert!(decode(&page).is_ok());
        page["events"][0]["env"] = json!("fixture-unlisted-canary");
        assert!(decode(&page).is_err());
        page["events"][0].as_object_mut().unwrap().remove("env");
        page["events"][0]["content"]["text"] = json!("x".repeat(TEXT_BYTES + 1));
        assert!(decode(&page).is_err());
        page["events"][0]["content"]["text"] = json!("fixture");
        page["next_cursor"] = json!("/fixture/must-not-be-a-cursor");
        assert!(decode(&page).is_err());
        page.as_object_mut().unwrap().remove("next_cursor");
        page["events"] = json!(vec![page["events"][0].clone(); PAGE_EVENTS + 1]);
        assert!(decode(&page).is_err());
    }
}

#[cfg(test)]
mod tail_tests {
    use super::*;

    #[test]
    fn huge_transcript_bootstrap_reads_a_bounded_tail() {
        let end = u64::MAX - WINDOW_BYTES;
        let source = Source::Virtual(MeteredTail::shared(end - 5, b"\n1\n2\n".to_vec()));
        let (window, bytes) = Window::open_range(&source, 0, None).unwrap();
        assert_eq!(window.end, end);
        assert_eq!(window.start, end - WINDOW_BYTES);
        assert_eq!(bytes.len() as u64, WINDOW_BYTES);
        let (page, _) = project_tail(
            window,
            &bytes,
            tail_position(&bytes),
            true,
            0,
            true,
            false,
            |line| {
                decode_record(line, |row| {
                    Ok(Record::Events(vec![event(row, EventKind::TurnStarted)]))
                })
            },
        )
        .unwrap();
        assert_eq!(page.events.len(), 2);
    }

    #[test]
    fn newest_first_recovers_the_record_crossing_a_byte_window() {
        let mut tail = Vec::new();
        for index in 0..30 {
            use std::io::Write;
            writeln!(tail, "{index:50000}").unwrap();
        }
        let data = MeteredTail::shared(0, tail);
        let mut pager = Pager::newest_first();
        let mut read = |cursor: Option<&str>| {
            pager
                .read_records(
                    "scope",
                    (),
                    cursor,
                    0,
                    None,
                    |_| Ok((Source::Virtual(data.clone()), ())),
                    |_| Ok(()),
                    |line| {
                        decode_record(line, |row| {
                            Ok(Record::Events(vec![event(
                                row,
                                EventKind::TurnCompleted {
                                    error: false,
                                    turn_id: Some(row.to_string()),
                                },
                            )]))
                        })
                    },
                )
                .unwrap()
        };
        let tail = read(None);
        let head = read(tail.next_cursor.as_deref());
        assert!(head.next_cursor.is_none());
        let turns = head
            .events
            .into_iter()
            .chain(tail.events)
            .map(|row| match row.kind {
                EventKind::TurnCompleted {
                    turn_id: Some(id), ..
                } => id.parse::<u32>().unwrap(),
                _ => panic!("expected turn offset"),
            });
        assert!(turns.eq(0..30));
    }

    #[test]
    fn newest_first_can_split_one_record_across_pages() {
        let mut pager = Pager::newest_first();
        let mut read = |cursor: Option<&str>| {
            pager
                .read_records(
                    "scope",
                    (),
                    cursor,
                    0,
                    None,
                    |_| {
                        Ok((
                            Source::Snapshot {
                                bytes: b"[]\n".to_vec(),
                                earlier: false,
                            },
                            (),
                        ))
                    },
                    |_| Ok(()),
                    |line| {
                        decode_record(line, |_| {
                            Ok(Record::Events(
                                (0..90)
                                    .map(|index| {
                                        event(
                                            &Value::Null,
                                            EventKind::TurnCompleted {
                                                error: false,
                                                turn_id: Some(index.to_string()),
                                            },
                                        )
                                    })
                                    .collect(),
                            ))
                        })
                    },
                )
                .unwrap()
        };
        let tail = read(None);
        let head = read(tail.next_cursor.as_deref());
        assert!(head.next_cursor.is_none());
        let turns = head
            .events
            .into_iter()
            .chain(tail.events)
            .map(|row| match row.kind {
                EventKind::TurnCompleted {
                    turn_id: Some(id), ..
                } => id.parse::<u32>().unwrap(),
                _ => panic!("expected turn offset"),
            });
        assert!(turns.eq(0..90));
    }

    #[test]
    fn newest_first_paging_preserves_the_frozen_range() {
        let fixture = tempfile::NamedTempFile::new().unwrap();
        let file = fixture.as_file();
        let mut text = Vec::new();
        for index in 0..150 {
            use std::io::Write;
            writeln!(text, "{index}").unwrap();
        }
        file.write_all_at(&text, 0).unwrap();
        let mut pager = Pager::newest_first();
        let mut read = |cursor| {
            pager
                .read_records(
                    "scope",
                    (),
                    cursor,
                    0,
                    None,
                    |_| Ok((Source::File(file.try_clone().unwrap()), ())),
                    |_| Ok(()),
                    |line| {
                        decode_record(line, |row| {
                            Ok(Record::Events(vec![event(
                                row,
                                EventKind::Message {
                                    role: Role::Assistant,
                                    content: TextField::new(&row.to_string()),
                                    transport_id: None,
                                },
                            )]))
                        })
                    },
                )
                .unwrap()
        };
        let values = |page: &Page| {
            page.events
                .iter()
                .map(|event| match &event.kind {
                    EventKind::Message { content, .. } => content.text.parse::<usize>().unwrap(),
                    _ => panic!("expected message"),
                })
                .collect::<Vec<_>>()
        };
        let newest = read(None);
        assert_eq!(values(&newest), (86..150).collect::<Vec<_>>());
        file.write_all_at(b"150\n", text.len() as u64).unwrap();
        let cursor = newest.next_cursor.as_deref().unwrap();
        let older = read(Some(cursor));
        assert_eq!(values(&older), (22..86).collect::<Vec<_>>());
        assert_eq!(values(&read(Some(cursor))), values(&older));
        let oldest = read(older.next_cursor.as_deref());
        assert_eq!(values(&oldest), (0..22).collect::<Vec<_>>());
        assert!(oldest.next_cursor.is_none());
    }
}
