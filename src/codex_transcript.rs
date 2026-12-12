//! Node-local projection of a registered Codex root's rollout.

use std::time::{Duration, Instant};

use serde_json::Value;

use crate::transcript::{decode_record, event, Pager, Record, Source, RECORD_BYTES};
pub use crate::transcript::{Event, EventKind, Page, ReadError, Role, TextField};

use super::{open_readonly_rollout, CodexConfig, CodexRootEntry, CodexStore};

/// Holds only bounded, short-lived cursor metadata. Callers enforce the access policy.
#[derive(Default)]
pub struct Reader {
    pager: Pager<String, u64>,
}

impl Reader {
    pub(crate) fn newest_first() -> Self {
        Self {
            pager: Pager::newest_first(),
        }
    }

    pub fn read(
        &mut self,
        store: &CodexStore,
        config: &CodexConfig,
        scope: &str,
        root_id: &str,
        cursor: Option<&str>,
    ) -> Result<Page, ReadError> {
        self.read_from(store, config, scope, root_id, cursor, 0)
    }

    pub fn read_from(
        &mut self,
        store: &CodexStore,
        config: &CodexConfig,
        scope: &str,
        root_id: &str,
        cursor: Option<&str>,
        min_byte: u64,
    ) -> Result<Page, ReadError> {
        self.read_projected(
            store,
            config,
            scope,
            root_id,
            cursor,
            min_byte,
            None,
            |line| {
                decode_record(line, |row| {
                    Ok(Record::Events(project_event(row).into_iter().collect()))
                })
            },
        )
    }

    pub(crate) fn read_turn_events(
        &mut self,
        store: &CodexStore,
        config: &CodexConfig,
        root_id: &str,
        cursor: Option<&str>,
    ) -> Result<Page, ReadError> {
        self.read_projected(
            store,
            config,
            "awaited-reply",
            root_id,
            cursor,
            0,
            None,
            project_turn_record,
        )
    }

    pub(crate) fn read_before(
        &mut self,
        store: &CodexStore,
        config: &CodexConfig,
        scope: &str,
        root_id: &str,
        cursor: Option<&str>,
        before: Option<u64>,
    ) -> Result<Page, ReadError> {
        self.read_projected(store, config, scope, root_id, cursor, 0, before, |line| {
            decode_record(line, |row| {
                Ok(Record::Events(project_event(row).into_iter().collect()))
            })
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn read_projected(
        &mut self,
        store: &CodexStore,
        config: &CodexConfig,
        scope: &str,
        root_id: &str,
        cursor: Option<&str>,
        min_byte: u64,
        max_byte: Option<u64>,
        project: impl Fn(&[u8]) -> Result<Record, ReadError>,
    ) -> Result<Page, ReadError> {
        let deadline = Instant::now() + Duration::from_secs(2);
        let root = || verified_root(store, root_id);
        let verify = || verify_writer(root()?, config, deadline);
        self.pager.read_records(
            scope,
            root_id.to_owned(),
            cursor,
            min_byte,
            max_byte,
            |previous| {
                let root = root()?;
                if previous.is_some_and(|previous| *previous != root.generation) {
                    return Err(ReadError::Changed);
                }
                verify()?;
                let source = verified_rollout(root, root_id, deadline)?;
                if let Some(end) = max_byte {
                    if end > source.end()? || (end > 0 && source.read(end - 1, end)? != b"\n") {
                        return Err(ReadError::Changed);
                    }
                }
                Ok((source, root.generation))
            },
            |_| verify(),
            project,
        )
    }

    /// Reads a recorded (possibly ended) Codex generation rollout without requiring a live process (S-8).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn read_ended(
        &mut self,
        codex_home: &std::path::Path,
        rollout_dev: u64,
        rollout_ino: u64,
        generation: u64,
        scope: &str,
        root_id: &str,
        cursor: Option<&str>,
        min_byte: u64,
        max_byte: u64,
    ) -> Result<Page, ReadError> {
        if !crate::claim::is_uuid_shaped(root_id) {
            return Err(ReadError::Unavailable);
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        self.pager.read_range(
            scope,
            root_id.to_owned(),
            cursor,
            min_byte,
            Some(max_byte),
            |previous| {
                if previous.is_some_and(|previous| *previous != generation) {
                    return Err(ReadError::Changed);
                }
                let (meta, file) =
                    open_readonly_rollout(codex_home, root_id, root_id, None, deadline)
                        .map_err(|_| ReadError::Unavailable)?;
                if (meta.rollout_dev, meta.rollout_ino) != (rollout_dev, rollout_ino) {
                    return Err(ReadError::Changed);
                }
                Ok((Source::File(file), generation))
            },
            |_| Ok(()),
            |row| Ok(Record::Events(project_event(row).into_iter().collect())),
        )
    }
}

fn verified_root<'a>(
    store: &'a CodexStore,
    root_id: &str,
) -> Result<&'a CodexRootEntry, ReadError> {
    if !crate::claim::is_uuid_shaped(root_id) {
        return Err(ReadError::Unavailable);
    }
    store
        .roots
        .get(root_id)
        .filter(|root| root.generation != 0 && !store.revoked_by_operator.contains(root_id))
        .ok_or(ReadError::Unavailable)
}

fn verify_writer(
    root: &CodexRootEntry,
    config: &CodexConfig,
    deadline: Instant,
) -> Result<(), ReadError> {
    root.watch
        .readonly_continuity(
            &config.proc_root,
            root.owner_pid,
            &root.owner_starttime,
            deadline,
        )
        .map_err(|_| ReadError::Unavailable)
}

fn verified_rollout(
    root: &CodexRootEntry,
    root_id: &str,
    deadline: Instant,
) -> Result<Source, ReadError> {
    let (meta, file) = open_readonly_rollout(&root.codex_home, root_id, root_id, None, deadline)
        .map_err(|_| ReadError::Unavailable)?;
    if (meta.rollout_dev, meta.rollout_ino) != (root.rollout_dev, root.rollout_ino) {
        return Err(ReadError::Changed);
    }
    Ok(Source::File(file))
}

pub(crate) fn read_live_span(
    store: &CodexStore,
    config: &CodexConfig,
    root_id: &str,
    after: Option<(u64, &str)>,
) -> Result<crate::observe::harness_live::InputSpan, ReadError> {
    use crate::observe::harness_live::DisplayEvent;
    let deadline = Instant::now() + Duration::from_secs(2);
    let root = verified_root(store, root_id)?;
    verify_writer(root, config, deadline)?;
    let source = verified_rollout(root, root_id, deadline)?;
    if let Some((position, expected)) = after {
        if source.append_anchor(position)? != expected {
            return Err(ReadError::Changed);
        }
    }
    let (start, bytes) = source.append_window(after.map(|(position, _)| position))?;
    let mut position = start;
    let mut display = Vec::new();
    for line in bytes.split_inclusive(|&byte| byte == b'\n') {
        if !line.ends_with(b"\n") {
            break;
        }
        let record_start = i64::try_from(position).map_err(|_| ReadError::Unavailable)?;
        position += line.len() as u64;
        let Record::Events(events) = decode_record(line, |row| {
            Ok(Record::Events(project_event(row).into_iter().collect()))
        })?
        else {
            continue;
        };
        display.extend(
            events
                .into_iter()
                .filter_map(|event| match event.kind {
                    EventKind::Message { role, mut content } => {
                        content
                            .text
                            .retain(|c| !c.is_control() || matches!(c, '\n' | '\t'));
                        Some(DisplayEvent::Message { role, content })
                    }
                    EventKind::TurnStarted => Some(DisplayEvent::TurnStarted),
                    EventKind::TurnCompleted { error, .. } => {
                        Some(DisplayEvent::TurnCompleted { error })
                    }
                    EventKind::TurnAborted => Some(DisplayEvent::TurnAborted),
                    EventKind::ToolCall { .. } | EventKind::ToolResult { .. } => None,
                })
                .map(|event| (record_start, event)),
        );
    }
    verify_writer(root, config, deadline)?;
    Ok(crate::observe::harness_live::InputSpan {
        position: i64::try_from(position).map_err(|_| ReadError::Unavailable)?,
        anchor: source.append_anchor(position)?,
        rows: display,
    })
}

fn project_turn_record(line: &[u8]) -> Result<Record, ReadError> {
    if line.len() > RECORD_BYTES {
        #[derive(serde::Deserialize)]
        struct Kind<'a> {
            #[serde(rename = "type")]
            kind: &'a str,
        }
        return Ok(match serde_json::from_slice::<Kind<'_>>(line) {
            Ok(row) if row.kind != "event_msg" => Record::Events(Vec::new()),
            _ => Record::Oversized,
        });
    }
    #[derive(serde::Deserialize)]
    struct Row<'a> {
        #[serde(rename = "type")]
        kind: &'a str,
        timestamp: Option<&'a str>,
        #[serde(borrow)]
        payload: Option<Payload<'a>>,
    }

    #[derive(serde::Deserialize)]
    struct Payload<'a> {
        #[serde(rename = "type")]
        kind: Option<&'a str>,
        turn_id: Option<&'a str>,
        error: Option<serde::de::IgnoredAny>,
    }

    let Ok(row) = serde_json::from_slice::<Row<'_>>(line) else {
        return Ok(Record::Malformed);
    };
    let kind = match (
        row.kind,
        row.payload
            .and_then(|payload| Some((payload.kind?, payload.error.is_some(), payload.turn_id))),
    ) {
        ("event_msg", Some(("task_started", _, _))) => EventKind::TurnStarted,
        ("event_msg", Some(("task_complete", error, turn_id))) => EventKind::TurnCompleted {
            error,
            turn_id: turn_id.filter(|id| id.len() <= 128).map(str::to_owned),
        },
        ("event_msg", Some(("turn_aborted", _, _))) => EventKind::TurnAborted,
        _ => return Ok(Record::Events(Vec::new())),
    };
    let timestamp = row
        .timestamp
        .filter(|timestamp| {
            timestamp.len() <= 40
                && time::OffsetDateTime::parse(
                    timestamp,
                    &time::format_description::well_known::Rfc3339,
                )
                .is_ok()
        })
        .map(str::to_owned);
    Ok(Record::Events(vec![Event { timestamp, kind }]))
}

fn project_turn_event(row: &Value) -> Option<Event> {
    if row["type"].as_str()? != "event_msg" {
        return None;
    }
    let payload = &row["payload"];
    let kind = match payload["type"].as_str()? {
        "task_started" => EventKind::TurnStarted,
        "task_complete" => EventKind::TurnCompleted {
            error: !payload["error"].is_null(),
            turn_id: None,
        },
        "turn_aborted" => EventKind::TurnAborted,
        _ => return None,
    };
    Some(event(row, kind))
}

fn project_event(row: &Value) -> Option<Event> {
    if let Some(turn) = project_turn_event(row) {
        return Some(turn);
    }
    let payload = &row["payload"];
    let event_type = payload["type"].as_str()?;
    let kind = match (row["type"].as_str()?, event_type) {
        ("response_item", "message") => {
            let role = match payload["role"].as_str()? {
                "user" => Role::User,
                "assistant" => Role::Assistant,
                _ => return None,
            };
            let content = content_text(&payload["content"])?;
            if matches!(role, Role::User)
                && [
                    "<environment_context>",
                    "<user_instructions>",
                    "# AGENTS.md instructions",
                ]
                .iter()
                .any(|marker| content.text.trim_start().starts_with(marker))
            {
                return None;
            }
            EventKind::Message { role, content }
        }
        ("response_item", "function_call" | "custom_tool_call") => {
            let name = payload["name"].as_str()?;
            if !crate::transcript::valid_tool_name(name) {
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
    Some(event(row, kind))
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
