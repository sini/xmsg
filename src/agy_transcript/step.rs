//! Allowlisted fields from Antigravity CLI's format-0 Cortex Step protobuf.

use time::{format_description::well_known::Rfc3339, OffsetDateTime};

use crate::transcript::{valid_tool_name, Event, EventKind, Record, Role, TextField};

const USER_INPUT: i64 = 14;
const PLANNER_RESPONSE: i64 = 15;
const ERROR_MESSAGE: i64 = 17;
const EPHEMERAL_MESSAGE: i64 = 90;
const SYSTEM_MESSAGE: i64 = 101;
const GENERIC: i64 = 132;
const MAX_FIELDS: usize = 4096;

pub(super) fn project(kind: i64, format: i64, bytes: &[u8]) -> Record {
    if format != 0 || !matches!(kind, USER_INPUT | PLANNER_RESPONSE | GENERIC) {
        return Record::Events(Vec::new());
    }
    events(kind, bytes).map_or(Record::Malformed, Record::Events)
}

/// Projects only turn-lifecycle kinds (`TurnStarted`, `TurnCompleted`) without message or error text.
pub(super) fn project_turn(kind: i64, format: i64, bytes: &[u8]) -> Record {
    if format != 0
        || !matches!(
            kind,
            USER_INPUT
                | PLANNER_RESPONSE
                | ERROR_MESSAGE
                | EPHEMERAL_MESSAGE
                | SYSTEM_MESSAGE
                | GENERIC
        )
    {
        return Record::Events(Vec::new());
    }
    turn_events(kind, bytes).map_or(Record::Malformed, Record::Events)
}

/// Projects oversized rows using only `step_type` and `step_format` without reading `step_payload`.
pub(super) fn project_oversized_turn(kind: i64, format: i64) -> Record {
    if format != 0 {
        return Record::Events(Vec::new());
    }
    match kind {
        USER_INPUT | PLANNER_RESPONSE | ERROR_MESSAGE | EPHEMERAL_MESSAGE | SYSTEM_MESSAGE
        | GENERIC => Record::Events(vec![Event {
            kind: EventKind::TurnStarted,
            timestamp: None,
        }]),
        _ => Record::Events(Vec::new()),
    }
}

fn turn_events(kind: i64, bytes: &[u8]) -> Option<Vec<Event>> {
    let step = WireMessage::parse(bytes)?;
    // Defense in depth: outer parse/field checks also reject mismatched payloads.
    if step.num(1) != Some(kind as u64) {
        return None;
    }
    let metadata = step.bytes(5).and_then(WireMessage::parse);
    let timestamp = metadata.as_ref().and_then(timestamp);
    let event_kind = match kind {
        USER_INPUT | EPHEMERAL_MESSAGE | SYSTEM_MESSAGE | GENERIC => EventKind::TurnStarted,
        PLANNER_RESPONSE => {
            let response = WireMessage::parse(step.bytes(20)?)?;
            if response.repeated(7).next().is_some() {
                EventKind::TurnStarted
            } else {
                EventKind::TurnCompleted {
                    error: false,
                    turn_id: None,
                }
            }
        }
        ERROR_MESSAGE => {
            let err = WireMessage::parse(step.bytes(24)?)?;
            if err.num(5) == Some(1) {
                EventKind::TurnCompleted {
                    error: true,
                    turn_id: None,
                }
            } else {
                EventKind::TurnStarted
            }
        }
        _ => return None,
    };
    Some(vec![Event {
        kind: event_kind,
        timestamp,
    }])
}

fn events(kind: i64, bytes: &[u8]) -> Option<Vec<Event>> {
    let step = WireMessage::parse(bytes)?;
    if step.num(1) != Some(kind as u64) {
        return None;
    }
    let metadata = step.bytes(5).and_then(WireMessage::parse);
    let timestamp = metadata.as_ref().and_then(timestamp);
    let mut events = Vec::new();
    let mut push = |kind| {
        events.push(Event {
            kind,
            timestamp: timestamp.clone(),
        })
    };
    match kind {
        USER_INPUT => {
            // CortexStepUserInput.user_response or the text alternative of TextOrScopeItem.
            let input = WireMessage::parse(step.bytes(19)?)?;
            let content = if let Some(text) = input.text(2).filter(|text| !text.is_empty()) {
                Some(TextField::new(text))
            } else {
                let mut content = TextField::empty();
                let mut found = false;
                for item in input.repeated(3) {
                    if let Some(text) = WireMessage::parse(item).and_then(|item| item.text(1)) {
                        content.append(text);
                        found = true;
                    }
                }
                found.then_some(content)
            };
            if let Some(content) = content {
                push(EventKind::Message {
                    role: Role::User,
                    content,
                    transport_id: None,
                });
            }
        }
        PLANNER_RESPONSE => {
            // Use the displayed response when present. Thinking has distinct fields.
            let response = WireMessage::parse(step.bytes(20)?)?;
            if let Some(text) = response
                .text(8)
                .filter(|text| !text.is_empty())
                .or_else(|| response.text(1).filter(|text| !text.is_empty()))
            {
                push(EventKind::Message {
                    role: Role::Assistant,
                    content: TextField::new(text),
                    transport_id: None,
                });
            }
            for call in response.repeated(7) {
                let call = WireMessage::parse(call)?;
                let Some(name) = call.text(2).filter(|name| valid_tool_name(name)) else {
                    continue;
                };
                push(EventKind::ToolCall {
                    name: name.to_owned(),
                    arguments: TextField::new(call.text(3).unwrap_or_default()),
                });
            }
        }
        GENERIC => {
            // A generic result is visible only when the step identifies a tool call.
            if metadata
                .as_ref()
                .and_then(|metadata| metadata.bytes(4))
                .and_then(WireMessage::parse)
                .and_then(|call| call.text(2))
                .is_some_and(valid_tool_name)
            {
                let generic = WireMessage::parse(step.bytes(140)?)?;
                if let Some(result) = generic.bytes(2).and_then(WireMessage::parse) {
                    if let Some(text) = result.text(1) {
                        push(EventKind::ToolResult {
                            output: TextField::new(text),
                        });
                    }
                }
            }
        }
        _ => return None,
    }
    Some(events)
}

fn timestamp(metadata: &WireMessage<'_>) -> Option<String> {
    let timestamp = WireMessage::parse(metadata.bytes(1)?)?;
    let seconds = timestamp.num(1).unwrap_or(0) as i64;
    let nanos = timestamp.num(2).unwrap_or(0);
    if nanos >= 1_000_000_000 {
        return None;
    }
    OffsetDateTime::from_unix_timestamp_nanos(
        i128::from(seconds) * 1_000_000_000 + i128::from(nanos),
    )
    .ok()?
    .format(&Rfc3339)
    .ok()
}

enum WireValue<'a> {
    Number(u64),
    Bytes(&'a [u8]),
}

struct WireMessage<'a>(Vec<(u64, WireValue<'a>)>);

impl<'a> WireMessage<'a> {
    fn parse(mut bytes: &'a [u8]) -> Option<Self> {
        let mut fields = Vec::new();
        let mut count = 0;
        while !bytes.is_empty() {
            count += 1;
            if count > MAX_FIELDS {
                return None;
            }
            let key = varint(&mut bytes)?;
            let tag = key >> 3;
            if tag == 0 || tag >= 1 << 29 {
                return None;
            }
            let value = match key & 7 {
                0 => WireValue::Number(varint(&mut bytes)?),
                1 => {
                    bytes = bytes.get(8..)?;
                    continue;
                }
                2 => {
                    let n = usize::try_from(varint(&mut bytes)?).ok()?;
                    let (value, rest) = bytes.split_at_checked(n)?;
                    bytes = rest;
                    WireValue::Bytes(value)
                }
                5 => {
                    bytes = bytes.get(4..)?;
                    continue;
                }
                _ => return None,
            };
            fields.push((tag, value));
        }
        Some(Self(fields))
    }

    fn field(&self, tag: u64) -> Option<&WireValue<'a>> {
        let mut values = self.0.iter().filter(|(id, _)| *id == tag);
        let (_, value) = values.next()?;
        values.next().is_none().then_some(value)
    }

    fn num(&self, tag: u64) -> Option<u64> {
        match self.field(tag)? {
            WireValue::Number(value) => Some(*value),
            _ => None,
        }
    }

    fn bytes(&self, tag: u64) -> Option<&'a [u8]> {
        match self.field(tag)? {
            WireValue::Bytes(value) => Some(value),
            _ => None,
        }
    }

    fn text(&self, tag: u64) -> Option<&'a str> {
        std::str::from_utf8(self.bytes(tag)?).ok()
    }

    fn repeated(&self, tag: u64) -> impl Iterator<Item = &'a [u8]> + '_ {
        self.0.iter().filter_map(move |(id, value)| match value {
            WireValue::Bytes(bytes) if *id == tag => Some(*bytes),
            _ => None,
        })
    }
}

fn varint(bytes: &mut &[u8]) -> Option<u64> {
    let mut value = 0;
    for shift in (0..64).step_by(7) {
        let (&byte, rest) = bytes.split_first()?;
        *bytes = rest;
        if shift == 63 && byte > 1 {
            return None;
        }
        value |= u64::from(byte & 0x7f) << shift;
        if byte < 0x80 {
            return Some(value);
        }
    }
    None
}
