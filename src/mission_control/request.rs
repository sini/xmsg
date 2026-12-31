use std::{fmt, marker::PhantomData};

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::authority::Scope;

const MAX_HELLO_CAPABILITIES: usize = 64;
const SAFE_INTEGER: u64 = (1 << 53) - 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Code {
    BadMessage,
    UnsupportedType,
    Unsupported,
    VersionMismatch,
    CapabilityUnavailable,
    NotFoundOrDenied,
    CaptureDisabled,
    StaleCursor,
    LiveStaleWitness,
    LiveDenied,
    LiveReplacement,
    LiveNoWitness,
    LiveBusy,
    LiveTimeout,
    LiveConnect,
    LiveSourceResponse,
    LiveAuthorityUnavailable,
    LiveAuditUnavailable,
    DuplicateSub,
    TooManySubscriptions,
    RateLimited,
    LeaseExpired,
    Revoked,
    PolicyChanged,
    Unauthenticated,
    Forbidden,
    Unavailable,
    Deferred,
    Internal,
}

impl Code {
    pub(super) fn for_live_client(self, detailed: bool) -> Self {
        if detailed {
            return self;
        }
        match self {
            Self::LiveStaleWitness
            | Self::LiveDenied
            | Self::LiveReplacement
            | Self::LiveNoWitness
            | Self::LiveBusy
            | Self::LiveTimeout
            | Self::LiveConnect
            | Self::LiveSourceResponse
            | Self::LiveAuthorityUnavailable
            | Self::LiveAuditUnavailable => Self::Unavailable,
            other => other,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Request {
    Hello {
        v: u8,
        id: u32,
        protocol: u64,
        capabilities: Vec<String>,
        #[serde(default)]
        require: Vec<String>,
        client: Option<Client>,
    },
    Subscribe {
        v: u8,
        id: u32,
        sub: String,
        scope: Scope,
        cursor: Option<String>,
    },
    Unsubscribe {
        v: u8,
        id: u32,
        sub: String,
    },
    PaneView {
        v: u8,
        id: u32,
        node: String,
        session_id: String,
        generation: u64,
    },
    ExistingPaneView {
        v: u8,
        id: u32,
        node: String,
        session_id: String,
    },
    ExistingPanePolicyGet {
        v: u8,
        id: u32,
        node: String,
        session_id: Option<String>,
    },
    ExistingPanePolicySet {
        v: u8,
        id: u32,
        node: String,
        all: Option<bool>,
        session_id: Option<String>,
        mode: Option<String>,
    },
    ExistingPaneStop {
        v: u8,
        id: u32,
        node: String,
        session_id: String,
        request_id: String,
        confirmation: Option<ExistingPaneStopConfirmation>,
    },
    ExistingPaneStopLookup {
        v: u8,
        id: u32,
        node: String,
        request_id: String,
    },
    History {
        v: u8,
        id: u32,
        scope: Scope,
        before: Option<String>,
        #[cfg(feature = "mc-contracts")]
        resume: Option<String>,
        limit: Option<u32>,
    },
    HarnessTranscript {
        v: u8,
        id: u32,
        node: String,
        session: String,
        cursor: Option<String>,
        #[serde(default, rename = "tail_v1")]
        newest_first: bool,
        live_before: Option<crate::observe::harness_live::Checkpoint>,
    },
    HarnessLive {
        v: u8,
        id: u32,
        sub: String,
        node: String,
        query: crate::observe::harness_live::Selection,
    },
    Transcript {
        v: u8,
        id: u32,
        node: String,
        message_id: String,
        after: Option<i64>,
    },
    MessageBody {
        v: u8,
        id: u32,
        node: String,
        message_id: String,
    },
    /// A page of message bodies (no `seq`) and exact replies (`seq`), answered per item.
    TextBatch {
        v: u8,
        id: u32,
        items: Vec<TextItem>,
    },
    /// Cross-source bounded decision-history fan-out.
    DecisionHistory {
        v: u8,
        id: u32,
        #[serde(default)]
        page_size: Option<u32>,
        #[serde(default)]
        cursors: std::collections::BTreeMap<String, String>,
        #[serde(default)]
        sources: Option<Vec<String>>,
        #[serde(default)]
        from_unix_ms: Option<i64>,
        #[serde(default)]
        until_unix_ms: Option<i64>,
    },
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ExistingPaneStopConfirmation {
    pub pid: u32,
    pub start_time: String,
    pub expires_at: i64,
    pub token: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TextItem {
    pub node: String,
    pub message_id: String,
    #[serde(default)]
    pub seq: Option<i64>,
    #[serde(default)]
    pub receipt: Option<crate::recipient_body::Receipt>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Client {
    name: String,
    version: String,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct RequestError {
    pub code: Code,
    pub reply: Option<u32>,
}

pub(super) fn decode(bytes: &[u8], depth: usize, strings: usize) -> Result<Request, RequestError> {
    decode_for_role(bytes, depth, strings, false)
}

pub(super) fn decode_for_role(
    bytes: &[u8],
    depth: usize,
    strings: usize,
    viewer: bool,
) -> Result<Request, RequestError> {
    decode_for_role_with_public(bytes, depth, strings, viewer, false, false)
}

pub(super) fn decode_for_role_with_public(
    bytes: &[u8],
    depth: usize,
    strings: usize,
    viewer: bool,
    allow_public_transcript: bool,
    allow_public_harness_transcript: bool,
) -> Result<Request, RequestError> {
    let bad = |reply| RequestError {
        code: Code::BadMessage,
        reply,
    };
    let value = bounded_json(bytes, depth, strings).map_err(|_| bad(None))?;
    let object = value.as_object().ok_or_else(|| bad(None))?;
    let id = object
        .get("id")
        .and_then(Value::as_u64)
        .filter(|id| (1..=i32::MAX as u64).contains(id))
        .map(|id| id as u32)
        .ok_or_else(|| bad(None))?;
    let reply = Some(id);
    if object.get("v").and_then(Value::as_u64) != Some(1) {
        return Err(bad(reply));
    }
    match object
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| bad(reply))?
    {
        "prepare"
        | "commit"
        | "lookup"
        | "choice_view"
        | "label_set"
        | "history"
        | "decision_history"
        | "pane_view"
        | "existing_pane_view"
        | "existing_pane_policy_get"
        | "existing_pane_policy_set"
        | "existing_pane_stop"
        | "existing_pane_stop_lookup"
        | "harness_live"
            if viewer =>
        {
            return Err(RequestError {
                code: Code::Forbidden,
                reply,
            })
        }
        "harness_transcript" if viewer && !allow_public_harness_transcript => {
            return Err(RequestError {
                code: Code::Forbidden,
                reply,
            })
        }
        "transcript" | "message_body" if viewer && !allow_public_transcript => {
            return Err(RequestError {
                code: Code::Forbidden,
                reply,
            })
        }
        "text_batch" if viewer => {
            return Err(RequestError {
                code: Code::Forbidden,
                reply,
            })
        }
        "hello"
        | "subscribe"
        | "unsubscribe"
        | "history"
        | "decision_history"
        | "pane_view"
        | "existing_pane_view"
        | "existing_pane_policy_get"
        | "existing_pane_policy_set"
        | "existing_pane_stop"
        | "existing_pane_stop_lookup"
        | "transcript"
        | "harness_transcript"
        | "harness_live"
        | "message_body"
        | "text_batch" => {}
        "prepare" | "commit" | "lookup" | "choice_view" | "label_set" => {
            return Err(RequestError {
                code: Code::Unsupported,
                reply,
            })
        }
        _ => {
            return Err(RequestError {
                code: Code::UnsupportedType,
                reply,
            })
        }
    }
    let request: Request = serde_json::from_value(value).map_err(|_| bad(reply))?;
    match &request {
        Request::Hello {
            capabilities,
            require,
            client,
            ..
        } => {
            if capabilities.len() > MAX_HELLO_CAPABILITIES
                || require.len() > MAX_HELLO_CAPABILITIES
                || !require.iter().all(|name| capabilities.contains(name))
                || client.as_ref().is_some_and(|client| {
                    client.name.len() > 64
                        || client.version.len() > 32
                        || !client.name.is_ascii()
                        || !client.version.is_ascii()
                })
            {
                return Err(bad(reply));
            }
        }
        Request::Subscribe {
            sub, scope, cursor, ..
        } => {
            if !valid_sub(sub)
                || !valid_scope(scope)
                || cursor.as_ref().is_some_and(|cursor| {
                    cursor.is_empty()
                        || cursor.len() > 512
                        || !cursor
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                })
            {
                return Err(bad(reply));
            }
        }
        Request::Unsubscribe { sub, .. } if !valid_sub(sub) => return Err(bad(reply)),
        Request::PaneView {
            node,
            session_id,
            generation,
            ..
        } if !valid_scope(&Scope::LiveView {
            node: node.clone(),
            session_id: session_id.clone(),
            generation: *generation,
        }) =>
        {
            return Err(bad(reply))
        }
        Request::ExistingPaneView {
            node, session_id, ..
        } if !super::authority::valid_node(node)
            || session_id.is_empty()
            || session_id.len() > 256
            || session_id.chars().any(char::is_control) =>
        {
            return Err(bad(reply))
        }
        Request::ExistingPanePolicyGet {
            node, session_id, ..
        } if !super::authority::valid_node(node)
            || session_id.as_deref().is_some_and(|s| {
                s.is_empty() || s.len() > 256 || s.chars().any(char::is_control)
            }) =>
        {
            return Err(bad(reply))
        }
        Request::ExistingPanePolicySet {
            node,
            all,
            session_id,
            mode,
            ..
        } if !super::authority::valid_node(node)
            || match (all, session_id.as_deref(), mode.as_deref()) {
                (Some(_), None, None) => false,
                (None, Some(s), Some(m)) => {
                    s.is_empty()
                        || s.len() > 256
                        || s.chars().any(char::is_control)
                        || !matches!(m, "on" | "off" | "unset")
                }
                _ => true,
            } =>
        {
            return Err(bad(reply))
        }
        Request::ExistingPaneStop {
            node,
            session_id,
            request_id,
            confirmation,
            ..
        } if !super::authority::valid_node(node)
            || session_id.is_empty()
            || session_id.len() > 256
            || session_id.chars().any(char::is_control)
            || request_id.is_empty()
            || request_id.len() > 128
            || request_id.chars().any(char::is_control)
            || confirmation.as_ref().is_some_and(|c| {
                c.pid == 0
                    || c.start_time.is_empty()
                    || c.start_time.len() > 128
                    || c.start_time.chars().any(char::is_control)
                    || c.token.is_empty()
                    || c.token.len() > 128
                    || c.token.chars().any(char::is_control)
            }) =>
        {
            return Err(bad(reply))
        }
        Request::ExistingPaneStopLookup {
            node, request_id, ..
        } if !super::authority::valid_node(node)
            || request_id.is_empty()
            || request_id.len() > 128
            || request_id.chars().any(char::is_control) =>
        {
            return Err(bad(reply))
        }
        Request::History {
            scope,
            before,
            limit,
            ..
        } if !valid_scope(scope)
            || before
                .as_ref()
                .is_some_and(|b| b.is_empty() || b.len() > 512 || !b.is_ascii())
            || limit.is_some_and(|l| l == 0 || l > 500) =>
        {
            return Err(bad(reply));
        }
        Request::HarnessLive {
            sub, node, query, ..
        } if !valid_sub(sub)
            || !super::authority::valid_node(node)
            || query.validate().is_err() =>
        {
            return Err(bad(reply));
        }
        Request::HarnessTranscript {
            node,
            session,
            cursor,
            newest_first,
            live_before,
            ..
        } if !super::authority::valid_node(node)
            || !crate::claim::is_uuid_shaped(session)
            || live_before
                .as_ref()
                .is_some_and(|before| !newest_first || !before.is_row())
            || cursor
                .as_deref()
                .is_some_and(|cursor| !crate::transcript::valid_cursor(cursor)) =>
        {
            return Err(bad(reply));
        }
        Request::Transcript {
            node,
            message_id,
            after,
            ..
        } if !super::authority::valid_node(node)
            || message_id.is_empty()
            || message_id.len() > 256
            || !message_id.bytes().all(|b| b.is_ascii_graphic())
            || after.is_some_and(|a| a < 0) =>
        {
            return Err(bad(reply));
        }
        Request::TextBatch { items, .. }
            if items.is_empty()
                || items.len() > crate::observe_texts::MAX_ITEMS
                || !items.iter().all(|item| {
                    super::authority::valid_node(&item.node)
                        && crate::observe_texts::TextQuery {
                            message_id: item.message_id.clone(),
                            seq: item.seq,
                            receipt: item.receipt.clone(),
                        }
                        .valid()
                }) =>
        {
            return Err(bad(reply));
        }
        Request::MessageBody {
            node, message_id, ..
        } if !super::authority::valid_node(node)
            || message_id.is_empty()
            || message_id.len() > 256
            || !message_id.bytes().all(|b| b.is_ascii_graphic()) =>
        {
            return Err(bad(reply));
        }
        Request::DecisionHistory {
            page_size,
            cursors,
            sources,
            from_unix_ms,
            until_unix_ms,
            ..
        } if page_size.is_some_and(|p| p == 0 || p > 50)
            || cursors.len() > 64
            || cursors.values().any(|c| c.len() > 8192)
            || sources.as_ref().is_some_and(|s| s.len() > 64)
            || matches!(
                (from_unix_ms, until_unix_ms),
                (Some(_), None) | (None, Some(_))
            )
            || matches!((from_unix_ms, until_unix_ms), (Some(from), Some(until)) if *from < 0 || from >= until) =>
        {
            return Err(bad(reply));
        }
        _ => {}
    }
    Ok(request)
}

fn valid_sub(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 32
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

pub(super) fn valid_scope(scope: &Scope) -> bool {
    match scope {
        Scope::Fleet | Scope::Attention => true,
        Scope::Node { node } | Scope::Executor { node } => super::authority::valid_node(node),
        Scope::Session { node, endpoint } => super::authority::valid_endpoint(node, endpoint),
        Scope::LiveView {
            node,
            session_id,
            generation,
        } => {
            super::authority::valid_node(node)
                && !session_id.is_empty()
                && session_id.len() <= 128
                && session_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
                && (1..=SAFE_INTEGER).contains(generation)
        }
    }
}

pub(super) fn bounded_json(
    bytes: &[u8],
    depth: usize,
    strings: usize,
) -> serde_json::Result<Value> {
    let mut parser = serde_json::Deserializer::from_slice(bytes);
    let value = JsonBound { depth, strings }.deserialize(&mut parser)?;
    parser.end()?;
    Ok(value)
}

#[derive(Clone, Copy)]
struct JsonBound {
    depth: usize,
    strings: usize,
}

impl<'de> DeserializeSeed<'de> for JsonBound {
    type Value = Value;

    fn deserialize<D: serde::Deserializer<'de>>(self, decoder: D) -> Result<Value, D::Error> {
        decoder.deserialize_any(BoundedVisitor(self, PhantomData))
    }
}

struct BoundedVisitor<'de>(JsonBound, PhantomData<&'de ()>);

impl<'de> Visitor<'de> for BoundedVisitor<'de> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("bounded JSON with unique keys and safe unsigned integers")
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Value, E> {
        if value > SAFE_INTEGER {
            return Err(E::custom("integer outside protocol range"));
        }
        Ok(value.into())
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Value, E> {
        if value.len() > self.0.strings {
            return Err(E::custom("string exceeds protocol bound"));
        }
        Ok(value.into())
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Value, A::Error> {
        let child = self.0.child()?;
        let mut map = Map::new();
        while let Some(key) = access.next_key::<String>()? {
            if key.len() > self.0.strings || map.contains_key(&key) {
                return Err(de::Error::custom("duplicate or oversized key"));
            }
            map.insert(key, access.next_value_seed(child)?);
        }
        Ok(Value::Object(map))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut access: A) -> Result<Value, A::Error> {
        let child = self.0.child()?;
        let mut values = Vec::new();
        while let Some(value) = access.next_element_seed(child)? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }
}

impl JsonBound {
    fn child<E: de::Error>(self) -> Result<Self, E> {
        let depth = self
            .depth
            .checked_sub(1)
            .ok_or_else(|| E::custom("JSON depth exceeds protocol bound"))?;
        Ok(Self { depth, ..self })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_accepts_the_full_catalog_and_bounds_optional_names() {
        let encode = |names: &[&str]| {
            serde_json::to_vec(&serde_json::json!({
                "v":1, "type":"hello", "id":1, "protocol":1, "capabilities": names,
                "require":["observe"]
            }))
            .unwrap()
        };
        let all = super::super::websocket::SERVER_CAPABILITIES;
        assert!(matches!(
            decode(&encode(all), 16, 4096),
            Ok(Request::Hello { .. })
        ));
        let mut with_unknown = all.to_vec();
        with_unknown.resize(MAX_HELLO_CAPABILITIES - 1, "future_optional");
        with_unknown.push("future_optional");
        assert!(matches!(
            decode(&encode(&with_unknown), 16, 4096),
            Ok(Request::Hello { .. })
        ));
        with_unknown.resize(MAX_HELLO_CAPABILITIES + 1, "future_optional");
        assert_eq!(
            decode(&encode(&with_unknown), 16, 4096).unwrap_err().code,
            Code::BadMessage
        );
    }

    #[test]
    fn rejects_duplicate_nested_fields_and_requires_explicit_version() {
        for invalid in [
            br#"{"v":1,"type":"subscribe","id":1,"sub":"a","scope":{"kind":"node","node":"a","node":"b"}}"#.as_slice(),
            br#"{"v":1,"type":"subscribe","id":1,"sub":"a","scope":{"kind":"fleet"},"token":"x"}"#,
            br#"{"type":"hello","id":1,"protocol":1,"capabilities":[]}"#,
        ] {
            assert_eq!(decode(invalid, 16, 4096).unwrap_err().code, Code::BadMessage);
        }
        assert!(matches!(
            decode(
                br#"{"v":1,"type":"subscribe","id":1,"sub":"a","scope":{"kind":"fleet"}}"#,
                16,
                4096
            ),
            Ok(Request::Subscribe { id: 1, .. })
        ));
    }

    #[test]
    fn harness_transcript_rejects_unknown_key_field() {
        let with_key = br#"{"v":1,"type":"harness_transcript","id":2,"node":"n1","session":"00000000-0000-4000-8000-000000000001","key":"instance:n1:00000000-0000-4000-8000-000000000001"}"#;
        assert_eq!(
            decode(with_key, 16, 4096).unwrap_err().code,
            Code::BadMessage
        );

        let without_key = br#"{"v":1,"type":"harness_transcript","id":2,"node":"n1","session":"00000000-0000-4000-8000-000000000001"}"#;
        assert!(matches!(
            decode(without_key, 16, 4096),
            Ok(Request::HarnessTranscript { id: 2, .. })
        ));
    }

    #[test]
    fn decision_history_request_decode_and_validation() {
        let valid = br#"{"v":1,"type":"decision_history","id":7,"page_size":10,"cursors":{"src-a":"abcd"},"from_unix_ms":1000,"until_unix_ms":2000}"#;
        assert!(matches!(
            decode(valid, 16, 4096),
            Ok(Request::DecisionHistory {
                id: 7,
                page_size: Some(10),
                ..
            })
        ));
        assert_eq!(
            decode_for_role(valid, 16, 4096, true).unwrap_err().code,
            Code::Forbidden
        );
        let bad_page_size = br#"{"v":1,"type":"decision_history","id":8,"page_size":51}"#;
        assert_eq!(
            decode(bad_page_size, 16, 4096).unwrap_err().code,
            Code::BadMessage
        );
        let bad_window =
            br#"{"v":1,"type":"decision_history","id":9,"from_unix_ms":2000,"until_unix_ms":1000}"#;
        assert_eq!(
            decode(bad_window, 16, 4096).unwrap_err().code,
            Code::BadMessage
        );
    }
}

#[cfg(test)]
#[test]
fn client_vectors_hit_the_production_decoder() {
    use std::{fs, path::Path};
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/mission-control/v1");
    for name in ["V-H1", "V-S1", "V-S2", "V-S4", "V-U1"] {
        let file = fs::read(root.join(format!("{name}.json"))).unwrap();
        let file = String::from_utf8(file).unwrap().replace("<C>", "Y3Vyc29y");
        assert!(decode(file.as_bytes(), 16, 4096).is_ok(), "{name}");
    }
    for name in [
        "V-I1", "V-I3", "V-I4", "V-I5", "V-I7", "V-I8", "V-I10", "V-I25", "V-I26",
    ] {
        let file = fs::read(root.join(format!("{name}.json"))).unwrap();
        let code = if name == "V-I10" {
            Code::UnsupportedType
        } else {
            Code::BadMessage
        };
        assert_eq!(decode(&file, 16, 4096).unwrap_err().code, code, "{name}");
    }
    let command = fs::read(root.join("V-I11.json")).unwrap();
    assert_eq!(
        decode(&command, 16, 4096).unwrap_err().code,
        Code::Unsupported
    );
    let choice = br#"{"v":1,"type":"choice_view","id":8,"node":"workstation","session_id":"example","generation":1,"turn_id":"t1","choice_id":"ch1"}"#;
    for (viewer, code) in [(true, Code::Forbidden), (false, Code::Unsupported)] {
        assert_eq!(
            decode_for_role(choice, 16, 4096, viewer).unwrap_err(),
            RequestError {
                code,
                reply: Some(8)
            }
        );
    }
    let version = fs::read(root.join("V-I2.json")).unwrap();
    assert!(matches!(
        decode(&version, 16, 4096),
        Ok(Request::Hello { protocol: 2, .. })
    ));
}

#[test]
fn live_error_detail_uses_negotiated_browser_capability() {
    for code in [
        Code::LiveConnect,
        Code::LiveAuditUnavailable,
        Code::LiveStaleWitness,
    ] {
        assert_eq!(code.for_live_client(true), code);
        assert_eq!(code.for_live_client(false), Code::Unavailable);
    }
    assert_eq!(Code::Forbidden.for_live_client(false), Code::Forbidden);
}

#[cfg(test)]
#[test]
fn every_request_variant_is_in_decoder_allowlist() {
    let cases: &[(&str, &str)] = &[
        (
            "hello",
            r#"{"v":1,"type":"hello","id":1,"protocol":1,"capabilities":[]}"#,
        ),
        (
            "subscribe",
            r#"{"v":1,"type":"subscribe","id":2,"sub":"s1","scope":{"kind":"fleet"}}"#,
        ),
        (
            "unsubscribe",
            r#"{"v":1,"type":"unsubscribe","id":3,"sub":"s1"}"#,
        ),
        (
            "pane_view",
            r#"{"v":1,"type":"pane_view","id":4,"node":"n1","session_id":"s1","generation":1}"#,
        ),
        (
            "existing_pane_view",
            r#"{"v":1,"type":"existing_pane_view","id":5,"node":"n1","session_id":"s1"}"#,
        ),
        (
            "existing_pane_policy_get",
            r#"{"v":1,"type":"existing_pane_policy_get","id":6,"node":"n1"}"#,
        ),
        (
            "existing_pane_policy_set",
            r#"{"v":1,"type":"existing_pane_policy_set","id":7,"node":"n1","all":true}"#,
        ),
        (
            "existing_pane_stop",
            r#"{"v":1,"type":"existing_pane_stop","id":15,"node":"n1","session_id":"s1","request_id":"req-1"}"#,
        ),
        (
            "existing_pane_stop_lookup",
            r#"{"v":1,"type":"existing_pane_stop_lookup","id":16,"node":"n1","request_id":"req-1"}"#,
        ),
        (
            "history",
            r#"{"v":1,"type":"history","id":8,"scope":{"kind":"fleet"}}"#,
        ),
        (
            "harness_transcript",
            r#"{"v":1,"type":"harness_transcript","id":9,"node":"n1","session":"00000000-0000-4000-8000-000000000001"}"#,
        ),
        (
            "harness_live",
            r#"{"v":1,"type":"harness_live","id":10,"sub":"l1","node":"n1","query":{"session":"00000000-0000-4000-8000-000000000001","checkpoint":null}}"#,
        ),
        (
            "transcript",
            r#"{"v":1,"type":"transcript","id":11,"node":"n1","message_id":"m1"}"#,
        ),
        (
            "message_body",
            r#"{"v":1,"type":"message_body","id":12,"node":"n1","message_id":"m1"}"#,
        ),
        (
            "text_batch",
            r#"{"v":1,"type":"text_batch","id":13,"items":[{"node":"n1","message_id":"m1"}]}"#,
        ),
        (
            "decision_history",
            r#"{"v":1,"type":"decision_history","id":14}"#,
        ),
    ];

    for (expected_type, raw) in cases {
        let req = decode_for_role_with_public(raw.as_bytes(), 16, 4096, false, false, false)
            .unwrap_or_else(|e| panic!("{expected_type} failed to decode: {e:?}"));
        let actual_type = match req {
            Request::Hello { .. } => "hello",
            Request::Subscribe { .. } => "subscribe",
            Request::Unsubscribe { .. } => "unsubscribe",
            Request::PaneView { .. } => "pane_view",
            Request::ExistingPaneView { .. } => "existing_pane_view",
            Request::ExistingPanePolicyGet { .. } => "existing_pane_policy_get",
            Request::ExistingPanePolicySet { .. } => "existing_pane_policy_set",
            Request::ExistingPaneStop { .. } => "existing_pane_stop",
            Request::ExistingPaneStopLookup { .. } => "existing_pane_stop_lookup",
            Request::History { .. } => "history",
            Request::HarnessTranscript { .. } => "harness_transcript",
            Request::HarnessLive { .. } => "harness_live",
            Request::Transcript { .. } => "transcript",
            Request::MessageBody { .. } => "message_body",
            Request::TextBatch { .. } => "text_batch",
            Request::DecisionHistory { .. } => "decision_history",
        };
        assert_eq!(actual_type, *expected_type);
    }
}
