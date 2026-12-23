//! Node-local projection of a registered Codex root's rollout.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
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
            |line, paired| {
                decode_record(line, |row| {
                    Ok(Record::Events(
                        project_event(row, paired).into_iter().collect(),
                    ))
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
            |line, _| project_turn_record(line),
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
        self.read_projected(
            store,
            config,
            scope,
            root_id,
            cursor,
            0,
            before,
            |line, paired| {
                decode_record(line, |row| {
                    Ok(Record::Events(
                        project_event(row, paired).into_iter().collect(),
                    ))
                })
            },
        )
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
        project: impl Fn(&[u8], &HashSet<(String, u64)>) -> Result<Record, ReadError>,
    ) -> Result<Page, ReadError> {
        let deadline = Instant::now() + Duration::from_secs(2);
        let root = || verified_root(store, root_id);
        let verify = || verify_writer(root()?, config, deadline);
        let paired = RefCell::new(HashSet::new());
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
                *paired.borrow_mut() =
                    collect_paired_user_turns_range(&source, min_byte, max_byte)?;
                Ok((source, root.generation))
            },
            |_| verify(),
            |line| project(line, &paired.borrow()),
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
        let paired = RefCell::new(HashSet::new());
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
                let source = Source::File(file);
                *paired.borrow_mut() =
                    collect_paired_user_turns_range(&source, min_byte, Some(max_byte))?;
                Ok((source, generation))
            },
            |_| Ok(()),
            |row| {
                Ok(Record::Events(
                    project_event(row, &paired.borrow()).into_iter().collect(),
                ))
            },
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
    fresh: bool,
) -> Result<crate::observe::harness_live::InputSpan, ReadError> {
    let deadline = Instant::now() + Duration::from_secs(2);
    let root = verified_root(store, root_id)?;
    verify_writer(root, config, deadline)?;
    let source = verified_rollout(root, root_id, deadline)?;
    if let Some((position, expected)) = after {
        source.check_live_position(position, fresh)?;
        if source.append_anchor(position)? != expected {
            return Err(ReadError::Changed);
        }
    }
    let (_, window_bytes) = source.append_window(after.map(|(position, _)| position))?;
    let paired = collect_paired_user_turns(&window_bytes);
    let (position, rows) = crate::observe::harness_live::read_display_span(
        &source,
        after.map(|(position, _)| position),
        |line| {
            decode_record(line, |row| {
                Ok(Record::Events(
                    project_event(row, &paired).into_iter().collect(),
                ))
            })
        },
    )?;
    verify_writer(root, config, deadline)?;
    Ok(crate::observe::harness_live::InputSpan {
        position: i64::try_from(position).map_err(|_| ReadError::Unavailable)?,
        anchor: source.append_anchor(position)?,
        rows,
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

fn is_injected_context_user_message(text: &str) -> bool {
    [
        "<environment_context>",
        "<user_instructions>",
        "# AGENTS.md instructions",
    ]
    .iter()
    .any(|marker| text.trim_start().starts_with(marker))
}

fn response_turn_key(row: &Value) -> Option<(String, u64)> {
    let payload = &row["payload"];
    let turn_id = payload["internal_chat_message_metadata_passthrough"]["turn_id"]
        .as_str()
        .or_else(|| row["metadata"]["retained_source"]["id"]["turn_id"].as_str())?;
    let order = row["metadata"]["user_input_order"].as_u64()?;
    Some((turn_id.to_owned(), order))
}

fn collect_paired_user_turns_range(
    source: &Source,
    min_byte: u64,
    max_byte: Option<u64>,
) -> Result<HashSet<(String, u64)>, ReadError> {
    let end = max_byte.unwrap_or(source.end()?);
    if end <= min_byte {
        return Ok(HashSet::new());
    }
    let start = end
        .saturating_sub(crate::transcript::WINDOW_BYTES)
        .max(min_byte);
    let bytes = source.read(start, end)?;
    Ok(collect_paired_user_turns(&bytes))
}

fn collect_paired_user_turns(bytes: &[u8]) -> HashSet<(String, u64)> {
    let mut response_orders: HashMap<String, Vec<u64>> = HashMap::new();
    let mut user_msg_counts: HashMap<String, u64> = HashMap::new();

    for line in bytes.split_inclusive(|&byte| byte == b'\n') {
        if !line.ends_with(b"\n") || line.len() > RECORD_BYTES {
            continue;
        }
        let Ok(row) = serde_json::from_slice::<Value>(line) else {
            continue;
        };
        let payload = &row["payload"];
        match (row["type"].as_str(), payload["type"].as_str()) {
            (Some("response_item"), Some("message"))
                if payload["role"].as_str() == Some("user") =>
            {
                let Some(content) = content_text(&payload["content"]) else {
                    continue;
                };
                if is_injected_context_user_message(&content.text) {
                    continue;
                }
                if let Some((turn_id, order)) = response_turn_key(&row) {
                    response_orders.entry(turn_id).or_default().push(order);
                }
            }
            (Some("event_msg"), Some("item_completed"))
                if payload["item"]["type"].as_str() == Some("UserMessage") =>
            {
                if content_text(&payload["item"]["content"]).is_none() {
                    continue;
                }
                if let Some(turn_id) = payload["turn_id"].as_str() {
                    *user_msg_counts.entry(turn_id.to_owned()).or_insert(0) += 1;
                }
            }
            _ => {}
        }
    }

    let mut paired = HashSet::new();
    for (turn_id, count) in user_msg_counts {
        let Some(mut orders) = response_orders.remove(&turn_id) else {
            continue;
        };
        if orders.len() as u64 != count {
            continue;
        }
        orders.sort_unstable();
        if orders
            .iter()
            .enumerate()
            .all(|(i, order)| *order == i as u64)
        {
            for ordinal in 0..count {
                paired.insert((turn_id.clone(), ordinal));
            }
        }
    }
    paired
}

fn project_event(row: &Value, paired: &HashSet<(String, u64)>) -> Option<Event> {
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
            if matches!(role, Role::User) && is_injected_context_user_message(&content.text) {
                return None;
            }
            if matches!(role, Role::User)
                && response_turn_key(row).is_some_and(|key| paired.contains(&key))
            {
                return None;
            }
            EventKind::Message {
                role,
                content,
                transport_id: None,
            }
        }
        ("event_msg", "item_completed")
            if payload["item"]["type"].as_str() == Some("UserMessage") =>
        {
            let content = content_text(&payload["item"]["content"])?;
            let transport_id = payload["item"]["client_id"]
                .as_str()
                .filter(|id| crate::transcript::valid_transport_id(id))
                .map(str::to_owned);
            EventKind::Message {
                role: Role::User,
                content,
                transport_id,
            }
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn project_lines(rows: &[Value]) -> Vec<Event> {
        let mut bytes = Vec::new();
        for row in rows {
            serde_json::to_writer(&mut bytes, row).unwrap();
            bytes.push(b'\n');
        }
        let paired = collect_paired_user_turns(&bytes);
        bytes
            .split_inclusive(|&b| b == b'\n')
            .filter_map(|line| {
                let row: Value = serde_json::from_slice(line).unwrap();
                project_event(&row, &paired)
            })
            .collect()
    }

    #[test]
    fn codex_user_messages_pair_by_turn_and_ordinal_including_two_inputs_in_one_turn() {
        let rows = vec![
            json!({
                "timestamp": "2026-12-17T09:51:57.662Z",
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "user",
                    "content": [{"type": "input_text", "text": "native first"}],
                    "internal_chat_message_metadata_passthrough": {"turn_id": "t1"}
                },
                "metadata": {"user_input_order": 0}
            }),
            json!({
                "timestamp": "2026-12-17T09:51:57.663Z",
                "type": "event_msg",
                "payload": {
                    "type": "item_completed",
                    "turn_id": "t1",
                    "item": {
                        "type": "UserMessage",
                        "id": "u0",
                        "content": [{"type": "text", "text": "native first"}]
                    }
                }
            }),
            json!({
                "timestamp": "2026-12-17T09:51:58.099Z",
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "user",
                    "content": [{"type": "input_text", "text": "same text"}],
                    "internal_chat_message_metadata_passthrough": {"turn_id": "t1"}
                },
                "metadata": {"user_input_order": 1}
            }),
            json!({
                "timestamp": "2026-12-17T09:51:58.599Z",
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "user",
                    "content": [{"type": "input_text", "text": "same text"}],
                    "internal_chat_message_metadata_passthrough": {"turn_id": "t1"}
                },
                "metadata": {"user_input_order": 2}
            }),
            json!({
                "timestamp": "2026-12-17T09:51:58.100Z",
                "type": "event_msg",
                "payload": {
                    "type": "item_completed",
                    "turn_id": "t1",
                    "item": {
                        "type": "UserMessage",
                        "id": "u1",
                        "client_id": "01XMSGID000000000000000001",
                        "content": [{"type": "text", "text": "same text"}]
                    }
                }
            }),
            json!({
                "timestamp": "2026-12-17T09:51:58.600Z",
                "type": "event_msg",
                "payload": {
                    "type": "item_completed",
                    "turn_id": "t1",
                    "item": {
                        "type": "UserMessage",
                        "id": "u2",
                        "client_id": "01XMSGID000000000000000002",
                        "content": [{"type": "text", "text": "same text"}]
                    }
                }
            }),
        ];
        let events = project_lines(&rows);
        assert_eq!(events.len(), 3, "response_item duplicates must be dropped");
        let projected: Vec<_> = events
            .into_iter()
            .map(|e| match e.kind {
                EventKind::Message {
                    role,
                    content,
                    transport_id,
                } => (matches!(role, Role::User), content.text, transport_id),
                other => panic!("unexpected event {other:?}"),
            })
            .collect();
        assert_eq!(
            projected,
            vec![
                (true, "native first".into(), None),
                (
                    true,
                    "same text".into(),
                    Some("01XMSGID000000000000000001".into())
                ),
                (
                    true,
                    "same text".into(),
                    Some("01XMSGID000000000000000002".into())
                ),
            ]
        );
    }

    #[test]
    fn mismatched_turn_counts_and_older_codex_keep_response_items() {
        let rows = vec![
            // Older Codex without item_completed
            json!({
                "timestamp": "2026-12-17T09:50:00.000Z",
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "user",
                    "content": [{"type": "input_text", "text": "older codex"}]
                }
            }),
            // Turn with mismatched counts (1 response_item vs 2 item_completed)
            json!({
                "timestamp": "2026-12-17T09:51:00.000Z",
                "type": "response_item",
                "payload": {
                    "type": "message",
                    "role": "user",
                    "content": [{"type": "input_text", "text": "mismatch"}],
                    "internal_chat_message_metadata_passthrough": {"turn_id": "t_bad"}
                },
                "metadata": {"user_input_order": 0}
            }),
            json!({
                "timestamp": "2026-12-17T09:51:00.001Z",
                "type": "event_msg",
                "payload": {
                    "type": "item_completed",
                    "turn_id": "t_bad",
                    "item": {
                        "type": "UserMessage",
                        "id": "b1",
                        "client_id": "01XMSGBAD1",
                        "content": [{"type": "text", "text": "mismatch"}]
                    }
                }
            }),
            json!({
                "timestamp": "2026-12-17T09:51:00.002Z",
                "type": "event_msg",
                "payload": {
                    "type": "item_completed",
                    "turn_id": "t_bad",
                    "item": {
                        "type": "UserMessage",
                        "id": "b2",
                        "content": [{"type": "text", "text": "extra"}]
                    }
                }
            }),
        ];
        let events = project_lines(&rows);
        assert_eq!(
            events.len(),
            4,
            "older codex and mismatched turn must keep all rows"
        );
    }
}
