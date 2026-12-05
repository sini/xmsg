//! Node-local projection of a registered Codex root's rollout.

use std::collections::HashMap;
use std::fs::File;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::{open_readonly_rollout, CodexConfig, CodexStore};

const WINDOW_BYTES: u64 = 1024 * 1024;
const RECORD_BYTES: usize = 128 * 1024;
const TEXT_BYTES: usize = 2048;
const PAGE_EVENT_BYTES: usize = 31 * 1024;
const PAGE_EVENTS: usize = 64;
const PAGE_RECORDS: usize = 128;
const MAX_CURSORS: usize = 64;
const CURSOR_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ReadError {
    #[error("registered transcript unavailable")]
    Unavailable,
    #[error("transcript cursor invalid or expired")]
    InvalidCursor,
    #[error("transcript changed")]
    Changed,
    #[error("transcript cursor capacity reached")]
    Busy,
}

#[derive(Debug, Serialize)]
pub struct TextField {
    pub text: String,
    pub truncated: bool,
}

impl TextField {
    fn empty() -> Self {
        Self {
            text: String::new(),
            truncated: false,
        }
    }

    fn append(&mut self, text: &str) {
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

    fn new(text: &str) -> Self {
        let mut field = Self::empty();
        field.append(text);
        field
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    User,
    Assistant,
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EventKind {
    TurnStarted,
    TurnCompleted,
    TurnAborted,
    Message { role: Role, content: TextField },
    ToolCall { name: String, arguments: TextField },
    ToolResult { output: TextField },
}

#[derive(Debug, Serialize)]
pub struct Event {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    #[serde(flatten)]
    pub kind: EventKind,
}

#[derive(Debug, Serialize)]
pub struct Page {
    pub events: Vec<Event>,
    pub ignored_records: usize,
    pub oversized_records: usize,
    pub malformed_records: usize,
    pub earlier_window_omitted: bool,
    pub incomplete_tail: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

#[derive(Clone, Copy)]
struct Window {
    start: u64,
    end: u64,
    first_record: usize,
    digest: [u8; 32],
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
    fn open(file: &File) -> Result<(Self, Vec<u8>), ReadError> {
        let end = file.metadata().map_err(|_| ReadError::Unavailable)?.len();
        let start = end.saturating_sub(WINDOW_BYTES);
        let bytes = read_window(file, start, end)?;
        let first_record = if start == 0 {
            0
        } else {
            let mut preceding = [0];
            file.read_exact_at(&mut preceding, start - 1)
                .map_err(|_| ReadError::Changed)?;
            if preceding[0] == b'\n' {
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
                digest,
            },
            bytes,
        ))
    }

    fn read(self, file: &File) -> Result<Vec<u8>, ReadError> {
        let bytes = read_window(file, self.start, self.end)?;
        if self.digest != <[u8; 32]>::from(Sha256::digest(&bytes)) {
            return Err(ReadError::Changed);
        }
        Ok(bytes)
    }
}

#[derive(Clone)]
struct Cursor {
    scope: String,
    root_id: String,
    generation: u64,
    position: usize,
    window: Window,
    expires: Instant,
}

/// Holds only bounded, short-lived cursor metadata. Callers supply the authorization scope.
#[derive(Default)]
pub struct Reader {
    cursors: HashMap<String, Cursor>,
}

impl Reader {
    /// Read the first page of a bounded tail window or continue an existing read.
    ///
    /// The caller supplies an authenticated scope and enforces its access policy.
    pub fn read(
        &mut self,
        store: &CodexStore,
        config: &CodexConfig,
        scope: &str,
        root_id: &str,
        cursor: Option<&str>,
    ) -> Result<Page, ReadError> {
        let now = Instant::now();
        self.cursors.retain(|_, saved| saved.expires > now);
        if scope.is_empty() || scope.len() > 128 {
            return Err(ReadError::InvalidCursor);
        }
        if !crate::claim::is_uuid_shaped(root_id) {
            return Err(ReadError::Unavailable);
        }
        let saved = if let Some(id) = cursor {
            if id.len() != 32 {
                return Err(ReadError::InvalidCursor);
            }
            let saved = self.cursors.get(id).ok_or(ReadError::InvalidCursor)?;
            if saved.scope != scope || saved.root_id != root_id {
                return Err(ReadError::InvalidCursor);
            }
            Some(saved.clone())
        } else {
            None
        };

        let root = store
            .roots
            .get(root_id)
            .filter(|root| root.generation != 0 && !store.revoked_by_operator.contains(root_id))
            .ok_or(ReadError::Unavailable)?;
        if saved
            .as_ref()
            .is_some_and(|saved| saved.generation != root.generation)
        {
            return Err(ReadError::Changed);
        }

        let deadline = now + Duration::from_secs(2);
        root.watch
            .readonly_continuity(
                &config.proc_root,
                root.owner_pid,
                &root.owner_starttime,
                deadline,
            )
            .map_err(|_| ReadError::Unavailable)?;
        let (meta, file) =
            open_readonly_rollout(&root.codex_home, root_id, root_id, None, deadline)
                .map_err(|_| ReadError::Unavailable)?;
        if (meta.rollout_dev, meta.rollout_ino) != (root.rollout_dev, root.rollout_ino) {
            return Err(ReadError::Changed);
        }

        let (window, bytes, position) = if let Some(saved) = saved {
            (saved.window, saved.window.read(&file)?, saved.position)
        } else {
            let (window, bytes) = Window::open(&file)?;
            let position = window.first_record;
            (window, bytes, position)
        };
        let (mut page, next) = project_page(window, &bytes, position)?;
        root.watch
            .readonly_continuity(
                &config.proc_root,
                root.owner_pid,
                &root.owner_starttime,
                deadline,
            )
            .map_err(|_| ReadError::Unavailable)?;
        if let Some(id) = cursor {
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
                    root_id: root_id.to_owned(),
                    generation: root.generation,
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

fn project_page(
    window: Window,
    bytes: &[u8],
    mut position: usize,
) -> Result<(Page, Option<usize>), ReadError> {
    let mut page = Page {
        events: Vec::new(),
        ignored_records: 0,
        oversized_records: 0,
        malformed_records: 0,
        earlier_window_omitted: window.start != 0,
        incomplete_tail: !bytes.is_empty() && !bytes.ends_with(b"\n"),
        next_cursor: None,
    };
    let complete_end = bytes
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(0, |end| end + 1);
    let mut encoded = 0;
    for _ in 0..PAGE_RECORDS {
        if position >= complete_end || page.events.len() >= PAGE_EVENTS {
            break;
        }
        let record_len = bytes[position..complete_end]
            .iter()
            .position(|byte| *byte == b'\n')
            .unwrap();
        let line = &bytes[position..position + record_len];
        if record_len > RECORD_BYTES {
            page.oversized_records += 1;
        } else {
            match serde_json::from_slice::<Value>(line) {
                Err(_) => page.malformed_records += 1,
                Ok(row) => {
                    if let Some(event) = project_event(&row) {
                        let cost = serde_json::to_vec(&event)
                            .map_err(|_| ReadError::Unavailable)?
                            .len()
                            + 1;
                        if encoded + cost > PAGE_EVENT_BYTES {
                            break;
                        }
                        encoded += cost;
                        page.events.push(event);
                    } else {
                        page.ignored_records += 1;
                    }
                }
            }
        }
        position += record_len + 1;
    }
    Ok((page, (position < complete_end).then_some(position)))
}

fn project_event(row: &Value) -> Option<Event> {
    let payload = &row["payload"];
    let event_type = payload["type"].as_str()?;
    let kind = match (row["type"].as_str()?, event_type) {
        ("event_msg", "task_started") => EventKind::TurnStarted,
        ("event_msg", "task_complete") => EventKind::TurnCompleted,
        ("event_msg", "turn_aborted") => EventKind::TurnAborted,
        ("response_item", "message") => {
            let role = match payload["role"].as_str()? {
                "user" => Role::User,
                "assistant" => Role::Assistant,
                _ => return None,
            };
            EventKind::Message {
                role,
                content: content_text(&payload["content"])?,
            }
        }
        ("response_item", "function_call" | "custom_tool_call") => {
            let name = payload["name"].as_str()?;
            if name.is_empty()
                || name.len() > 128
                || !name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
            {
                return None;
            }
            let arguments = if event_type == "function_call" {
                &payload["arguments"]
            } else {
                &payload["input"]
            };
            EventKind::ToolCall {
                name: name.to_owned(),
                arguments: TextField::new(arguments.as_str()?),
            }
        }
        ("response_item", "function_call_output" | "custom_tool_call_output") => {
            EventKind::ToolResult {
                output: content_text(&payload["output"])?,
            }
        }
        _ => return None,
    };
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
    Some(Event { timestamp, kind })
}

fn content_text(value: &Value) -> Option<TextField> {
    if let Some(text) = value.as_str() {
        return Some(TextField::new(text));
    }
    let mut content = TextField::empty();
    let mut found = false;
    for part in value.as_array()? {
        if !matches!(
            part["type"].as_str(),
            Some("input_text" | "output_text" | "text")
        ) {
            continue;
        }
        if let Some(text) = part["text"].as_str() {
            content.append(text);
            found = true;
        }
    }
    found.then_some(content)
}
