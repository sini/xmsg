use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_EVENTS: usize = 200;
pub const MAX_EVENT_BYTES: usize = 4096;
pub const MAX_BYTES: usize = 256 * 1024;
pub const MAX_CANDIDATES: usize = 8 * (MAX_EVENTS + 1);
const TTL: i64 = 7 * 86400;
const MAX_TIME: i64 = 253_402_300_799;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("invalid observation export query")]
    BadQuery,
    #[error("invalid observation export source")]
    InvalidSource,
}

pub(crate) const REPLY_ID_HEADER: &str = "x-xmsg-observe-reply-id";
pub(crate) const CUSTOM_TITLE_HEADER: &str = "x-xmsg-observe-custom-title";
pub(crate) const SESSION_METADATA_HEADER: &str = "x-xmsg-observe-session-metadata";

#[derive(Clone, Debug)]
pub struct Scope {
    pub(crate) reply_transport_ids: bool,
    pub(crate) reply_transport_ids_requested: bool,
    pub(crate) label_details: bool,
    pub(crate) transcript_page: Option<crate::harness_transcript::PageProviders>,
    pub(crate) observe_transcript: bool,
    custom_title: bool,
    pub(crate) session_metadata: bool,
    pub(crate) recipient_receipts: bool,
    node: String,
    targets: Option<BTreeSet<String>>,
    effective_labels: bool,
    fingerprint: String,
}
impl Scope {
    pub fn new(
        node: &str,
        peer: &str,
        targets: Option<&[String]>,
        effective_labels: bool,
    ) -> Result<Self, Error> {
        Self::intersect_targets(node, peer, targets, None, effective_labels)
    }
    pub fn intersect_targets(
        node: &str,
        peer: &str,
        node_targets: Option<&[String]>,
        hub_targets: Option<&[String]>,
        effective_labels: bool,
    ) -> Result<Self, Error> {
        if !valid_node(node) || peer.is_empty() || peer.len() > 512 {
            return Err(Error::InvalidSource);
        }
        let canonicalize = |values: &[String]| -> Result<BTreeSet<String>, Error> {
            values
                .iter()
                .map(|value| canonical_endpoint(value, node).ok_or(Error::InvalidSource))
                .collect()
        };
        let node_set = node_targets.map(canonicalize).transpose()?;
        let hub_set = hub_targets.map(canonicalize).transpose()?;
        let targets = match (node_set, hub_set) {
            (Some(a), Some(b)) => Some(a.intersection(&b).cloned().collect()),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let encoded = serde_json::to_vec(&(1, node, peer, &targets, effective_labels))
            .map_err(|_| Error::InvalidSource)?;
        let fingerprint = hex::encode(Sha256::digest(encoded));
        Ok(Self {
            recipient_receipts: false,
            reply_transport_ids: false,
            reply_transport_ids_requested: false,
            label_details: false,
            transcript_page: None,
            observe_transcript: false,
            custom_title: false,
            session_metadata: false,
            node: node.into(),
            targets,
            effective_labels,
            fingerprint,
        })
    }
    pub fn targets_vec(&self) -> Option<Vec<String>> {
        self.targets
            .as_ref()
            .map(|set| set.iter().cloned().collect())
    }
    pub fn node(&self) -> &str {
        &self.node
    }
    pub(crate) fn covers(&self, earlier: &Self) -> bool {
        self.node == earlier.node
            && (!earlier.effective_labels || self.effective_labels)
            && match (&self.targets, &earlier.targets) {
                (None, _) => true,
                (Some(_), None) => false,
                (Some(current), Some(earlier)) => earlier.is_subset(current),
            }
    }

    pub(crate) fn with_reply_transport_ids(mut self, requested: bool, granted: bool) -> Self {
        self.reply_transport_ids_requested = requested;
        self.reply_transport_ids = requested && granted;
        self.observe_transcript = granted;
        if requested && !granted {
            // Preserve the legacy fingerprint for metadata omissions without an explicit denial.
            let mut hash = Sha256::new();
            hash.update(b"xmsg:observe:reply-transport-denied:v1:");
            hash.update(self.fingerprint.as_bytes());
            self.fingerprint = hex::encode(hash.finalize());
        }
        self
    }

    #[allow(dead_code)]
    pub(crate) fn with_session_metadata(mut self, enabled: bool) -> Self {
        self.session_metadata = enabled;
        self
    }

    pub(crate) fn with_custom_title(mut self, enabled: bool) -> Self {
        self.custom_title = enabled;
        self
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
    pub fn effective_labels(&self) -> bool {
        self.effective_labels
    }
    pub fn canonical_endpoint(&self, value: &str) -> Option<String> {
        canonical_endpoint(value, &self.node)
    }
    pub fn allows(&self, value: &str) -> bool {
        self.canonical_endpoint(value).is_some_and(|id| {
            self.targets
                .as_ref()
                .is_none_or(|targets| targets.contains(&id))
        })
    }
    pub fn has_targets(&self) -> bool {
        self.targets.is_some()
    }
}
fn version() -> u8 {
    0
}
fn default_limit() -> usize {
    100
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportQuery {
    #[serde(default = "version")]
    pub v: u8,
    pub epoch: Option<String>,
    #[serde(default)]
    pub after: i64,
    #[serde(default = "default_limit")]
    pub limit: usize,
    pub scope: Option<String>,
    #[serde(default)]
    pub labels: bool,
}
impl ExportQuery {
    pub fn validate(&self) -> Result<(), Error> {
        if self.v != 2
            || self.after < 0
            || !(1..=MAX_EVENTS).contains(&self.limit)
            || self
                .epoch
                .as_ref()
                .is_some_and(|epoch| epoch.is_empty() || epoch.len() > 128)
            || self.scope.as_ref().is_some_and(|scope| {
                scope.len() != 64
                    || !scope
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
            || (self.after > 0 && (self.epoch.is_none() || self.scope.is_none()))
        {
            return Err(Error::BadQuery);
        }
        Ok(())
    }
    pub fn journal_query(&self, scope: &Scope) -> Result<crate::observe::Query, Error> {
        self.validate()?;
        Ok(crate::observe::Query {
            epoch: self.epoch.clone(),
            after: Some(if self.scope_changed(scope) {
                0
            } else {
                self.after
            }),
            limit: Some(self.limit),
        })
    }
    fn scope_changed(&self, scope: &Scope) -> bool {
        self.scope
            .as_ref()
            .is_some_and(|value| value != scope.fingerprint())
    }
}

pub const MAX_REPLY_TEXT_BYTES: usize = 16 * 1024;
pub const MAX_REPLIES_PER_RESPONSE: usize = 64;
pub const MAX_REPLY_RESPONSE_BYTES: usize = 192 * 1024;

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Audience {
    #[default]
    Owner,
    Public,
}

impl Audience {
    pub fn is_owner(&self) -> bool {
        *self == Self::Owner
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplyQuery {
    #[serde(default = "version")]
    pub v: u8,
    pub message_id: String,
    #[serde(default)]
    pub after: Option<i64>,
    #[serde(default)]
    pub audience: Audience,
    #[serde(default)]
    pub private_counterparty: crate::mission_control::public_projection::PrivateCounterparty,
}

impl ReplyQuery {
    pub fn validate(&self) -> Result<(), Error> {
        if self.v != 2
            || self.message_id.is_empty()
            || self.message_id.len() > 256
            || !self.message_id.bytes().all(|b| b.is_ascii_graphic())
            || self.after.is_some_and(|after| after < 0)
        {
            return Err(Error::BadQuery);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExportReplyItem {
    pub seq: i64,
    pub message_id: String,
    pub created_at: i64,
    pub replier_session_id: String,
    pub text: String,
    pub truncated: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExportRepliesResponse {
    pub v: u8,
    pub node: String,
    pub message_id: String,
    pub replies: Vec<ExportReplyItem>,
    pub has_more: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoints: Option<(String, String)>,
}

/// Community X7 reply item (§2.4 gate P1): `endpoints` and `replier_session_id` are never released.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PublicReplyItem {
    pub seq: i64,
    pub created_at: i64,
    pub replier: String,
    pub text: String,
    pub truncated: bool,
}

/// Community X7 reply response (§2.4 gate P1).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PublicRepliesResponse {
    pub v: u8,
    pub node: String,
    pub message_id: String,
    pub replies: Vec<PublicReplyItem>,
    pub has_more: bool,
}

/// Extracts the local session ID from `raw` only if it belongs to `local_node` (or is unqualified).
/// Remote `@other_node` addresses return `None` so remote copies never claim local consent (S-6).
pub fn local_party_id<'a>(raw: &'a str, local_node: &str) -> Option<&'a str> {
    let addr = normalize_message_endpoint(raw);
    match addr.split_once('@') {
        Some((id, node)) => (node == local_node && !id.is_empty()).then_some(id),
        None => (!addr.is_empty()).then_some(addr),
    }
}

/// Renders a replier identity for community X7 responses under `private_counterparty` (P-2a/P-2b).
/// Reuses U3's `party_name` rule: filtered label, then canonical slug name, then `"Private"`.
/// Never falls back to a raw session ID (C4).
pub fn render_public_replier(
    conn: &rusqlite::Connection,
    config: &crate::public_selection::Config,
    local_node: &str,
    raw_replier: &str,
    mode: crate::mission_control::public_projection::PrivateCounterparty,
) -> String {
    use crate::mission_control::public_projection::{slug, valid_label, PrivateCounterparty};

    let local_id = local_party_id(raw_replier, local_node);
    let canonical_name = |id: &str| -> Option<String> {
        conn.query_row(
            "SELECT name FROM public_generations WHERE session_id=?1 ORDER BY recorded_at DESC, rowid DESC LIMIT 1",
            rusqlite::params![id],
            |r| r.get::<_, String>(0),
        )
        .ok()
        .filter(|name| slug(name))
    };
    let is_public = local_id.is_some_and(|id| {
        crate::public_selection::is_public_session(conn, config, id).unwrap_or(false)
    });
    if is_public {
        return local_id
            .and_then(canonical_name)
            .unwrap_or_else(|| "Private".to_owned());
    }
    match mode {
        PrivateCounterparty::Masked => "Private".to_owned(),
        PrivateCounterparty::Label => raw_replier
            .rsplit_once(" · ")
            .map(|(label, _)| label)
            .filter(|label| valid_label(label))
            .map(str::to_owned)
            .or_else(|| local_id.and_then(canonical_name))
            .unwrap_or_else(|| "Private".to_owned()),
    }
}

pub(crate) fn normalize_message_endpoint(raw: &str) -> &str {
    raw.rsplit_once(" · ").map_or(raw, |(_, addr)| addr)
}

fn truncate_reply_text(text: &str) -> (String, bool) {
    if text.len() <= MAX_REPLY_TEXT_BYTES {
        return (text.to_owned(), false);
    }
    let mut end = MAX_REPLY_TEXT_BYTES;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    (text[..end].to_owned(), true)
}

pub fn project_replies(
    scope: &Scope,
    message_id: &str,
    endpoints: Option<&(String, String)>,
    records: Vec<crate::storage::ReplyRecord>,
) -> ExportRepliesResponse {
    let normalized_endpoints = endpoints.map(|(from, to)| {
        (
            normalize_message_endpoint(from).to_owned(),
            normalize_message_endpoint(to).to_owned(),
        )
    });
    let endpoints_ok = if scope.has_targets() {
        normalized_endpoints
            .as_ref()
            .is_some_and(|(from, to)| scope.allows(from) && scope.allows(to))
    } else {
        true
    };
    let mut replies = Vec::new();
    let mut has_more = false;
    if !endpoints_ok {
        return ExportRepliesResponse {
            v: 2,
            node: scope.node().to_owned(),
            message_id: message_id.to_owned(),
            replies,
            has_more,
            endpoints: None,
        };
    }
    let mut total_bytes = 256usize;
    for rec in records {
        if !scope.allows(&rec.replier_session_id) {
            continue;
        }
        if replies.len() >= MAX_REPLIES_PER_RESPONSE {
            has_more = true;
            break;
        }
        let (text, truncated) = truncate_reply_text(&rec.text);
        let item = ExportReplyItem {
            seq: rec.seq,
            message_id: rec.message_id,
            created_at: rec.created_at,
            replier_session_id: rec.replier_session_id,
            text,
            truncated,
        };
        let item_bytes = serde_json::to_vec(&item)
            .map(|b| b.len())
            .unwrap_or(MAX_REPLY_TEXT_BYTES + 256)
            + 1;
        if total_bytes + item_bytes > MAX_REPLY_RESPONSE_BYTES {
            has_more = true;
            break;
        }
        total_bytes += item_bytes;
        replies.push(item);
    }
    ExportRepliesResponse {
        v: 2,
        node: scope.node().to_owned(),
        message_id: message_id.to_owned(),
        replies,
        has_more,
        endpoints: normalized_endpoints,
    }
}

/// Projects eligible, release-checked replies into the community X7 schema (`PublicRepliesResponse`).
pub fn project_public_replies(
    conn: &rusqlite::Connection,
    config: &crate::public_selection::Config,
    scope: &Scope,
    message_id: &str,
    endpoints: Option<&(String, String)>,
    records: Vec<crate::storage::ReplyRecord>,
    mode: crate::mission_control::public_projection::PrivateCounterparty,
) -> Option<(
    PublicRepliesResponse,
    Vec<(PublicReplyItem, crate::public_selection::Held)>,
)> {
    let normalized_endpoints = endpoints.map(|(from, to)| {
        (
            normalize_message_endpoint(from).to_owned(),
            normalize_message_endpoint(to).to_owned(),
        )
    });
    if scope.has_targets()
        && !normalized_endpoints
            .as_ref()
            .is_some_and(|(from, to)| scope.allows(from) && scope.allows(to))
    {
        return None;
    }

    let local_node = scope.node();
    let mut held_items = Vec::new();
    let mut has_more = false;
    let mut total_bytes = 256usize;

    for rec in records {
        if !scope.allows(&rec.replier_session_id) {
            continue;
        }
        let mut party_ids = Vec::new();
        if let Some(id) = local_party_id(&rec.replier_session_id, local_node) {
            party_ids.push(id);
        }
        if let Some((ref from, ref to)) = endpoints {
            if let Some(id) = local_party_id(from, local_node) {
                party_ids.push(id);
            }
            if let Some(id) = local_party_id(to, local_node) {
                party_ids.push(id);
            }
        }
        let record_key = format!("reply:{}", rec.seq);
        let keys =
            crate::public_selection::candidate_keys_for_parties(conn, &record_key, &party_ids)
                .ok()?;
        let Some(held) =
            crate::public_selection::Held::fetch(conn, config, &record_key, &keys).ok()?
        else {
            continue;
        };
        if held_items.len() >= MAX_REPLIES_PER_RESPONSE {
            has_more = true;
            break;
        }
        let (text, truncated) = truncate_reply_text(&rec.text);
        let replier =
            render_public_replier(conn, config, local_node, &rec.replier_session_id, mode);
        let mut item = PublicReplyItem {
            seq: rec.seq,
            created_at: rec.created_at,
            replier,
            text,
            truncated,
        };
        let mut item_bytes = serde_json::to_vec(&item)
            .map(|b| b.len())
            .unwrap_or(MAX_REPLY_TEXT_BYTES + 256)
            + 1;
        if held_items.is_empty() && total_bytes + item_bytes > crate::transcript::WIRE_PAGE_BYTES {
            let cap = crate::transcript::WIRE_PAGE_BYTES.saturating_sub(256);
            let full = item.text;
            let mut lo = 0usize;
            let mut hi = full.len();
            let mut best = 0usize;
            while lo <= hi {
                let mid = lo + (hi - lo) / 2;
                let mut end = mid;
                while end > 0 && !full.is_char_boundary(end) {
                    end -= 1;
                }
                item.text = full[..end].to_owned();
                item.truncated = true;
                let len = serde_json::to_vec(&item)
                    .map(|b| b.len() + 1)
                    .unwrap_or(usize::MAX);
                if len <= cap {
                    best = end;
                    lo = mid + 1;
                } else {
                    if mid == 0 {
                        break;
                    }
                    hi = mid - 1;
                }
            }
            item.text = full[..best].to_owned();
            item.truncated = true;
            item_bytes = serde_json::to_vec(&item)
                .map(|b| b.len() + 1)
                .unwrap_or(cap);
        }
        if total_bytes + item_bytes > crate::transcript::WIRE_PAGE_BYTES {
            has_more = true;
            break;
        }
        total_bytes += item_bytes;
        held_items.push((item, held));
    }

    if held_items.is_empty() {
        return None;
    }

    let response = PublicRepliesResponse {
        v: 2,
        node: local_node.to_owned(),
        message_id: message_id.to_owned(),
        replies: Vec::new(),
        has_more,
    };
    Some((response, held_items))
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotQuery {
    #[serde(default = "version")]
    pub v: u8,
    #[serde(default)]
    pub labels: bool,
}
impl SnapshotQuery {
    pub fn validate(&self) -> Result<(), Error> {
        if self.v != 2 {
            return Err(Error::BadQuery);
        }
        Ok(())
    }
}
macro_rules! closed_enum {
    ($name:ident {$($variant:ident),+ $(,)?}) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(rename_all="snake_case")]
        pub enum $name {$($variant),+}
    };
}
closed_enum!(EventKind {
    MessageRecorded,
    RecipientResolved,
    Arrival,
    OutcomeChanged,
    ReplyRecorded,
    ReplyPushOutcomeChanged,
    RecordRemoved,
    RecordTransferred,
    ActivityChanged,
    Gap,
    Unknown
});
closed_enum!(Outcome {
    Delivered,
    Queued,
    Pending,
    Failed,
    Done,
    Accepted,
    Relayed,
    Stored,
    Pushed,
    PushFailed,
    SenderGone,
    Expired,
    Unknown
});
closed_enum!(Reason {
    EpochChanged,
    CursorAhead,
    CursorEvicted,
    QueueLoss,
    SequenceGap,
    WriterRestart,
    WriterUnavailable,
    ScopeChanged,
    PolicyFiltered,
    SourceFiltered,
    Expired,
    CaptureUnavailable,
    CaptureOverflow,
    Outbound,
    QueueTransfer,
    Unknown
});
closed_enum!(Availability {
    NotRecorded,
    RetainedAtCapture
});
closed_enum!(EndpointKind {
    Instance,
    Subagent,
    Service,
    Unknown
});
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Harness {
    Claude,
    Codex,
    Agy,
    Pi,
    Opencode,
    Hermes,
    Declared(String),
    Unknown,
}

impl Harness {
    pub fn as_str(&self) -> &str {
        match self {
            Harness::Claude => "claude",
            Harness::Codex => "codex",
            Harness::Agy => "agy",
            Harness::Pi => "pi",
            Harness::Opencode => "opencode",
            Harness::Hermes => "hermes",
            Harness::Declared(name) => name.as_str(),
            Harness::Unknown => "unknown",
        }
    }
}

impl Serialize for Harness {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Harness {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        match value.as_str() {
            "claude" => Ok(Harness::Claude),
            "codex" => Ok(Harness::Codex),
            "agy" => Ok(Harness::Agy),
            "pi" => Ok(Harness::Pi),
            "opencode" => Ok(Harness::Opencode),
            "hermes" => Ok(Harness::Hermes),
            "unknown" => Ok(Harness::Unknown),
            other if crate::harnesses::valid_declared_name(other) => Ok(Harness::Declared(value)),
            other => Err(serde::de::Error::custom(format!(
                "invalid harness '{other}'"
            ))),
        }
    }
}
closed_enum!(RegistrationState {
    Registered,
    Released,
    Seen,
    Unknown
});
closed_enum!(SnapshotAvailability {
    Available,
    Partial,
    Unavailable
});
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportEvent {
    pub sequence: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_at: Option<i64>,
    pub observed_at: i64,
    pub persisted_at: i64,
    pub kind: EventKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reply_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pushed_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<Outcome>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<Reason>,
    pub available: Availability,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity: Option<crate::activity::ActivityDescriptor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_receipt: Option<crate::recipient_body::Receipt>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportGap {
    pub reason: Reason,
    pub unknown_loss: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportPage {
    pub v: u8,
    pub node: String,
    pub epoch: String,
    pub scope: String,
    pub events: Vec<ExportEvent>,
    pub next: i64,
    pub has_more: bool,
    pub gaps: Vec<ExportGap>,
    pub available: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LabelMeta {
    pub source: String,
    pub revision: u64,
    pub witness: String,
    pub shadowed: bool,
}
pub(crate) const LABEL_HEADER: &str = "x-xmsg-label-details";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotRecord {
    pub label_meta: Option<LabelMeta>,
    pub id: String,
    pub kind: EndpointKind,
    pub harness: Harness,
    pub state: RegistrationState,
    pub source_at: Option<i64>,
    pub label: Option<String>,
    pub custom_title: Option<String>,
    pub summary_title: Option<String>,
    pub model: Option<String>,
    pub effort: Option<String>,
    pub terminal: Option<String>,
    pub started_at: Option<i64>,
    pub last_active_at: Option<i64>,
    pub context: Option<crate::session_context::SessionContext>,
    pub activity: Option<crate::activity::ActivityDescriptor>,
}
pub(crate) const TRANSCRIPT_PAGE_HEADER: &str = "x-xmsg-observe-transcript-page";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TranscriptPageCapability {
    PageV1,
    Unavailable,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointDescriptor {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label_shadowed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label_witness: Option<String>,

    pub id: String,
    pub node: String,
    pub kind: EndpointKind,
    pub harness: Harness,
    pub state: RegistrationState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transcript_page: Option<TranscriptPageCapability>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary_title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effort: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_active_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<crate::session_context::SessionContext>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity: Option<crate::activity::ActivityDescriptor>,
}
impl EndpointDescriptor {
    pub(crate) fn valid_label_details(&self, enabled: bool) -> bool {
        match (&self.label_source, self.label_revision, &self.label_witness) {
            (None, None, None) => self.label_shadowed.is_none(),
            (Some(source), Some(revision), Some(witness)) => {
                enabled
                    && self.kind == EndpointKind::Instance
                    && self.state == RegistrationState::Registered
                    && matches!(
                        source.as_str(),
                        "owner" | "self" | "launch" | "copy" | "legacy" | "cwd"
                    )
                    && revision > 0
                    && revision < 1 << 53
                    && witness.len() == 64
                    && witness.bytes().all(|c| c.is_ascii_hexdigit())
            }
            _ => false,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoListenerAlert {
    pub label: String,
    pub message_id: String,
    pub sender: String,
    pub created_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportSnapshot {
    pub v: u8,
    pub node: String,
    pub scope: String,
    pub observed_at: i64,
    pub endpoints: Vec<EndpointDescriptor>,
    pub truncated: bool,
    pub available: SnapshotAvailability,
    pub activity: crate::activity::SnapshotActivity,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub no_listener_alerts: Vec<NoListenerAlert>,
}
fn valid_node(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}
pub fn valid_activity_endpoint(value: &str, expected_node: &str) -> Option<String> {
    if value.len() > 512 {
        return None;
    }
    let (key, node) = value.split_once('@').unwrap_or((value, expected_node));
    if !valid_node(node) || node != expected_node || key.starts_with("svc:") {
        return None;
    }
    let valid = if let Some((parent, child)) = crate::client::split_subaddress(key) {
        (crate::client::is_instance_ref(parent)
            || crate::client::validate_service_name(parent).is_ok())
            && crate::claim::validate_subagent_id(child).is_ok_and(|checked| checked == child)
    } else {
        crate::client::is_instance_ref(key)
    };
    valid.then(|| format!("{key}@{node}"))
}

fn canonical_endpoint(value: &str, local_node: &str) -> Option<String> {
    if value.len() > 512 {
        return None;
    }
    let (key, node) = value.split_once('@').unwrap_or((value, local_node));
    if !valid_node(node) {
        return None;
    }
    let key = key.strip_prefix("svc:").unwrap_or(key);
    let valid = if let Some((_, child)) = crate::client::split_subaddress(key) {
        crate::claim::validate_subagent_id(child).is_ok_and(|checked| checked == child)
    } else {
        crate::client::is_instance_ref(key) || crate::client::validate_service_name(key).is_ok()
    };
    valid.then(|| format!("{key}@{node}"))
}
fn valid_time(value: i64) -> bool {
    (0..=MAX_TIME).contains(&value)
}
pub(crate) fn correlation(value: &Option<String>) -> Option<String> {
    value
        .as_ref()
        .filter(|value| {
            !value.is_empty()
                && value.len() <= 512
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
        .cloned()
}
fn kind(value: &str) -> EventKind {
    match value {
        "message_recorded" => EventKind::MessageRecorded,
        "recipient_resolved" => EventKind::RecipientResolved,
        "arrival" => EventKind::Arrival,
        "outcome_changed" => EventKind::OutcomeChanged,
        "reply_recorded" => EventKind::ReplyRecorded,
        "reply_push_outcome_changed" => EventKind::ReplyPushOutcomeChanged,
        "record_removed" => EventKind::RecordRemoved,
        "record_transferred" => EventKind::RecordTransferred,
        "activity_changed" => EventKind::ActivityChanged,
        "gap" => EventKind::Gap,
        _ => EventKind::Unknown,
    }
}
fn outcome(value: &str) -> Outcome {
    match value {
        "delivered" => Outcome::Delivered,
        "queued" | "queued_for_parked" => Outcome::Queued,
        "pending" => Outcome::Pending,
        "failed" => Outcome::Failed,
        "done" => Outcome::Done,
        "accepted" => Outcome::Accepted,
        "relayed" => Outcome::Relayed,
        "stored" => Outcome::Stored,
        "pushed" => Outcome::Pushed,
        "push_failed" => Outcome::PushFailed,
        "sender_gone" => Outcome::SenderGone,
        "expired" => Outcome::Expired,
        _ => Outcome::Unknown,
    }
}
fn reason(value: &str) -> Reason {
    match value {
        "epoch_changed" => Reason::EpochChanged,
        "cursor_ahead" => Reason::CursorAhead,
        "cursor_evicted" => Reason::CursorEvicted,
        "queue_loss" => Reason::QueueLoss,
        "sequence_gap" => Reason::SequenceGap,
        "writer_restart" => Reason::WriterRestart,
        "writer_unavailable" => Reason::WriterUnavailable,
        "capture_unavailable" => Reason::CaptureUnavailable,
        "capture_overflow" => Reason::CaptureOverflow,
        "outbound" => Reason::Outbound,
        "queue_transfer" => Reason::QueueTransfer,
        _ => Reason::Unknown,
    }
}
fn encoded_size(value: &impl Serialize, limit: usize) -> Result<usize, Error> {
    struct Counter {
        bytes: usize,
        limit: usize,
    }
    impl std::io::Write for Counter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.bytes = self.bytes.saturating_add(buf.len());
            if self.bytes > self.limit {
                return Err(std::io::Error::other("observation export size limit"));
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut counter = Counter { bytes: 0, limit };
    serde_json::to_writer(&mut counter, value).map_err(|_| Error::InvalidSource)?;
    Ok(counter.bytes)
}
fn add_gap(gaps: &mut Vec<ExportGap>, reason: Reason, unknown_loss: bool) {
    let gap = ExportGap {
        reason,
        unknown_loss,
    };
    if !gaps.contains(&gap) {
        gaps.push(gap);
    }
}
pub fn project_page(
    source: crate::observe::Page,
    query: &ExportQuery,
    scope: &Scope,
    now: i64,
) -> Result<ExportPage, Error> {
    let journal_query = query.journal_query(scope)?;
    if !valid_time(now)
        || source.node != scope.node
        || source.epoch.is_empty()
        || source.epoch.len() > 128
        || !source
            .epoch
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        || (source.has_more && source.next >= source.head)
        || source.events.len() > query.limit
        || source.initial_omitted != 0
        || !source.available
        || source.floor < 1
        || source.floor > source.head.saturating_add(1)
    {
        return Err(Error::InvalidSource);
    }
    encoded_size(&source, MAX_BYTES)?;
    let requested_after = journal_query.after.unwrap_or(0);
    let reset = query
        .epoch
        .as_ref()
        .is_some_and(|epoch| epoch != &source.epoch)
        || requested_after > source.head;
    let after = if reset { 0 } else { requested_after };
    let mut previous = after;
    for event in &source.events {
        if event.node != source.node
            || event.epoch != source.epoch
            || event.sequence <= previous
            || event.sequence < source.floor
            || event.sequence > source.head
        {
            return Err(Error::InvalidSource);
        }
        encoded_size(event, MAX_EVENT_BYTES)?;
        previous = event.sequence;
    }
    if source.next != previous {
        return Err(Error::InvalidSource);
    }
    let mut output = ExportPage {
        v: 2,
        node: source.node,
        epoch: source.epoch,
        scope: scope.fingerprint.clone(),
        events: Vec::new(),
        next: after,
        has_more: source.has_more,
        gaps: Vec::new(),
        available: true,
    };
    for gap in &source.gaps {
        add_gap(&mut output.gaps, reason(&gap.reason), gap.unknown_loss);
    }
    if query.scope_changed(scope) {
        add_gap(&mut output.gaps, Reason::ScopeChanged, false);
    }
    let cutoff = now.saturating_sub(TTL);
    // Reserve every possible fixed marker before choosing the byte-bounded prefix.
    let mut reserved = output.clone();
    for marker in [
        Reason::PolicyFiltered,
        Reason::SourceFiltered,
        Reason::Expired,
    ] {
        add_gap(&mut reserved.gaps, marker, false);
    }
    let reserve_bytes =
        encoded_size(&reserved, MAX_BYTES)?.saturating_sub(encoded_size(&output, MAX_BYTES)?);
    for event in source.events {
        let observation = event.observation;
        if !valid_time(event.observed_at)
            || !valid_time(event.persisted_at)
            || event.observed_at > now
            || event.persisted_at > now
        {
            output.next = event.sequence;
            add_gap(&mut output.gaps, Reason::SourceFiltered, false);
            continue;
        }
        if event.observed_at < cutoff {
            output.next = event.sequence;
            add_gap(&mut output.gaps, Reason::Expired, false);
            continue;
        }
        let ev_kind = kind(&observation.kind);
        let (from, to, activity) = if ev_kind == EventKind::ActivityChanged {
            if observation.to.is_some() {
                output.next = event.sequence;
                add_gap(&mut output.gaps, Reason::SourceFiltered, false);
                continue;
            }
            let Some(valid_from) = observation
                .from
                .as_deref()
                .and_then(|value| valid_activity_endpoint(value, &scope.node))
            else {
                output.next = event.sequence;
                add_gap(&mut output.gaps, Reason::SourceFiltered, false);
                continue;
            };
            let Some(act) = observation
                .activity
                .filter(crate::activity::ActivityDescriptor::is_valid)
            else {
                output.next = event.sequence;
                add_gap(&mut output.gaps, Reason::SourceFiltered, false);
                continue;
            };
            if !scope.allows(&valid_from) {
                output.next = event.sequence;
                add_gap(&mut output.gaps, Reason::PolicyFiltered, false);
                continue;
            }
            (Some(valid_from), None, Some(act))
        } else {
            let from = observation
                .from
                .as_deref()
                .and_then(|value| scope.canonical_endpoint(value));
            let to = observation
                .to
                .as_deref()
                .and_then(|value| scope.canonical_endpoint(value));
            if scope.targets.as_ref().is_some_and(|targets| {
                !from.as_ref().is_some_and(|id| targets.contains(id))
                    || !to.as_ref().is_some_and(|id| targets.contains(id))
            }) {
                output.next = event.sequence;
                add_gap(&mut output.gaps, Reason::PolicyFiltered, false);
                continue;
            }
            (from, to, None)
        };
        let receipt = observation.recipient_receipt.filter(|receipt| {
            scope.recipient_receipts
                && receipt.valid()
                && from.as_ref() == Some(&receipt.sender)
                && to.as_ref() == Some(&receipt.recipient)
        });
        let projected = ExportEvent {
            sequence: event.sequence,
            source_at: observation.source_at.filter(|value| valid_time(*value)),
            observed_at: event.observed_at,
            persisted_at: event.persisted_at,
            kind: ev_kind,
            pushed_id: (scope.reply_transport_ids
                && from.is_some()
                && to.is_some()
                && observation.reply_id.is_some_and(|id| id > 0))
            .then(|| correlation(&observation.pushed_id))
            .flatten(),
            from,
            to,
            message_id: correlation(&observation.message_id),
            reply_id: observation.reply_id.filter(|id| *id > 0),
            thread_id: correlation(&observation.thread_id),
            outcome: observation.outcome.as_deref().map(outcome),
            reason: observation.reason.as_deref().map(reason),
            available: if observation.body_availability == "retained_at_capture" {
                Availability::RetainedAtCapture
            } else {
                Availability::NotRecorded
            },
            recipient_receipt: receipt,
            activity,
        };
        if encoded_size(&projected, MAX_EVENT_BYTES).is_err() {
            output.has_more = true;
            break;
        }
        let previous_next = output.next;
        output.next = projected.sequence;
        output.events.push(projected);
        if encoded_size(&output, MAX_BYTES - reserve_bytes).is_err() {
            output.events.pop();
            output.next = previous_next;
            output.has_more = true;
            break;
        }
    }
    encoded_size(&output, MAX_BYTES)?;
    Ok(output)
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryQuery {
    pub v: u8,
    pub thread: String,
    pub limit: usize,
    pub before: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct HistoryToken {
    scope: String,
    thread: String,
    cursor: crate::observe::history::HistoryCursor,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryExport {
    pub v: u8,
    pub node: String,
    pub epoch: String,
    pub thread: String,
    pub watermark: i64,
    pub events: Vec<ExportEvent>,
    pub before: Option<String>,
    pub gap: bool,
    pub end_of_available_history: bool,
}

impl HistoryQuery {
    pub fn validate(&self) -> Result<(), Error> {
        if self.v != crate::observe::history_membership::HISTORY_PAGE_VERSION
            || !(1..=100).contains(&self.limit)
            || self.thread.len() > 128
            || correlation(&Some(self.thread.clone())).is_none()
            || self.before.as_ref().is_some_and(|value| value.len() > 512)
        {
            return Err(Error::BadQuery);
        }
        Ok(())
    }
}

impl HistoryExport {
    pub fn validate(&self, node: &str, query: &HistoryQuery) -> Result<(), Error> {
        if self.node != node
            || self.v != query.v
            || self.thread != query.thread
            || self.epoch.is_empty()
            || self.epoch.len() > 128
            || self.watermark < 0
            || self.events.len() > query.limit
            || self.events.iter().any(|event| {
                event.thread_id.as_deref() != Some(query.thread.as_str())
                    || event.sequence <= 0
                    || event.sequence > self.watermark
            })
            || self
                .events
                .windows(2)
                .any(|pair| pair[0].sequence <= pair[1].sequence)
            || (self.gap && (!self.events.is_empty() || self.before.is_some()))
            || self.end_of_available_history != (!self.gap && self.before.is_none())
            || self.before.as_ref().is_some_and(|token| token.len() > 512)
        {
            return Err(Error::InvalidSource);
        }
        let prior: Option<HistoryToken> = query
            .before
            .as_deref()
            .map(serde_json::from_str)
            .transpose()
            .map_err(|_| Error::BadQuery)?;
        let next: Option<HistoryToken> = self
            .before
            .as_deref()
            .map(serde_json::from_str)
            .transpose()
            .map_err(|_| Error::InvalidSource)?;
        if !self.gap
            && prior.as_ref().is_some_and(|prior| {
                prior.thread != self.thread
                    || prior.cursor.epoch != self.epoch
                    || prior.cursor.watermark != self.watermark
                    || self
                        .events
                        .iter()
                        .any(|event| event.sequence >= prior.cursor.before)
            })
        {
            return Err(Error::InvalidSource);
        }
        if next.as_ref().is_some_and(|next| {
            next.thread != self.thread
                || next.cursor.epoch != self.epoch
                || next.cursor.watermark != self.watermark
                || next.cursor.before < 1
                || next.cursor.before > self.watermark
                || self
                    .events
                    .last()
                    .is_some_and(|event| next.cursor.before > event.sequence)
                || prior.as_ref().is_some_and(|prior| {
                    next.cursor.before >= prior.cursor.before || next.scope != prior.scope
                })
        }) {
            return Err(Error::InvalidSource);
        }
        Ok(())
    }
}

pub fn history_export(
    observer: &crate::observe::Observer,
    query: &HistoryQuery,
    scope: &Scope,
    now: i64,
) -> Result<HistoryExport, Error> {
    query.validate()?;
    let token: Option<HistoryToken> = query
        .before
        .as_deref()
        .map(serde_json::from_str)
        .transpose()
        .map_err(|_| Error::BadQuery)?;
    if token
        .as_ref()
        .is_some_and(|token| token.scope != scope.fingerprint() || token.thread != query.thread)
    {
        return Err(Error::BadQuery);
    }
    let page = observer
        .history_page_for(
            token.as_ref().map(|token| &token.cursor),
            query.limit,
            Some(&query.thread),
        )
        .map_err(|error| match error {
            crate::observe::Error::BadQuery => Error::BadQuery,
            crate::observe::Error::Unavailable => Error::InvalidSource,
        })?;
    let mut events = page.events;
    events.reverse();
    let projected = if let (Some(first), Some(last)) = (events.first(), events.last()) {
        let after = first.sequence - 1;
        let newest = last.sequence;
        let project_query = ExportQuery {
            v: 2,
            epoch: Some(page.epoch.clone()),
            after,
            limit: query.limit,
            scope: Some(scope.fingerprint().to_owned()),
            labels: false,
        };
        let mut projected = project_page(
            crate::observe::Page {
                node: observer.node().to_owned(),
                epoch: page.epoch.clone(),
                events,
                next: newest,
                floor: 1,
                head: page.watermark,
                has_more: false,
                gaps: Vec::new(),
                losses: Default::default(),
                available: true,
                initial_omitted: 0,
            },
            &project_query,
            scope,
            now,
        )?;
        if projected.has_more || projected.next != newest {
            return Err(Error::InvalidSource);
        }
        projected.events.reverse();
        projected.events
    } else {
        Vec::new()
    };
    let before = page
        .next
        .map(|cursor| {
            serde_json::to_string(&HistoryToken {
                scope: scope.fingerprint().to_owned(),
                thread: query.thread.clone(),
                cursor,
            })
        })
        .transpose()
        .map_err(|_| Error::InvalidSource)?;
    let result = HistoryExport {
        v: query.v,
        node: observer.node().to_owned(),
        epoch: page.epoch,
        thread: query.thread.clone(),
        watermark: page.watermark,
        events: projected,
        end_of_available_history: !page.gap && before.is_none(),
        before,
        gap: page.gap,
    };
    result.validate(scope.node(), query)?;
    encoded_size(&result, MAX_BYTES)?;
    Ok(result)
}

fn bounded_label(value: &str) -> String {
    let mut end = value.len().min(256);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_owned()
}
fn bounded_meta(value: &str, max_bytes: usize) -> Option<String> {
    let clean: String = value.trim().chars().filter(|c| !c.is_control()).collect();
    if clean.is_empty() {
        return None;
    }
    let mut end = clean.len().min(max_bytes);
    while !clean.is_char_boundary(end) {
        end -= 1;
    }
    Some(clean[..end].to_owned())
}
pub fn project_snapshot(
    scope: &Scope,
    candidates: Vec<SnapshotRecord>,
    observed_at: i64,
    partial: bool,
) -> Result<ExportSnapshot, Error> {
    project_snapshot_with_activity(
        scope,
        candidates,
        observed_at,
        partial,
        crate::activity::SnapshotActivity {
            status: crate::activity::ActivityStatus::Disabled,
            complete: true,
        },
    )
}

pub fn project_snapshot_with_activity(
    scope: &Scope,
    candidates: Vec<SnapshotRecord>,
    observed_at: i64,
    partial: bool,
    snapshot_activity: crate::activity::SnapshotActivity,
) -> Result<ExportSnapshot, Error> {
    if candidates.len() > MAX_CANDIDATES || !valid_time(observed_at) {
        return Err(Error::InvalidSource);
    }
    let mut endpoints: BTreeMap<String, EndpointDescriptor> = BTreeMap::new();
    let mut partial = partial;
    for candidate in candidates {
        let Some(id) = scope.canonical_endpoint(&candidate.id) else {
            partial = true;
            continue;
        };
        if !scope.allows(&id) {
            continue;
        }
        let node = id.split_once('@').ok_or(Error::InvalidSource)?.1.to_owned();
        let label = if scope.effective_labels {
            candidate.label.as_deref().map(bounded_label)
        } else {
            None
        };
        let custom_title = if scope.custom_title && scope.effective_labels {
            candidate.custom_title.as_deref().map(bounded_label)
        } else {
            None
        };
        let summary_title =
            if scope.session_metadata && scope.observe_transcript && scope.effective_labels {
                candidate.summary_title.as_deref().map(bounded_label)
            } else {
                None
            };
        let (model, effort, terminal, started_at, last_active_at) = if scope.session_metadata {
            (
                candidate
                    .model
                    .as_deref()
                    .and_then(|s| bounded_meta(s, 128)),
                candidate
                    .effort
                    .as_deref()
                    .and_then(|s| bounded_meta(s, 32)),
                candidate
                    .terminal
                    .as_deref()
                    .and_then(|s| bounded_meta(s, 64)),
                candidate
                    .started_at
                    .filter(|value| valid_time(*value) && *value <= observed_at),
                candidate
                    .last_active_at
                    .filter(|value| valid_time(*value) && *value <= observed_at),
            )
        } else {
            (None, None, None, None, None)
        };
        let source_at = candidate
            .source_at
            .filter(|value| valid_time(*value) && *value <= observed_at);
        let meta = candidate.label_meta.filter(|_| {
            scope.effective_labels
                && scope.label_details
                && candidate.state == RegistrationState::Registered
        });
        let descriptor = EndpointDescriptor {
            label_source: meta.as_ref().map(|m| m.source.clone()),
            label_revision: meta.as_ref().map(|m| m.revision),
            label_shadowed: meta.as_ref().and_then(|m| {
                (!m.shadowed || label.as_deref().is_some_and(|name| scope.allows(name)))
                    .then_some(m.shadowed)
            }),
            label_witness: meta.map(|m| m.witness),
            id: id.clone(),
            node,
            kind: candidate.kind,
            harness: candidate.harness.clone(),
            state: candidate.state,
            transcript_page: scope.transcript_page.map(|providers| {
                if candidate.kind == EndpointKind::Instance
                    && candidate.state == RegistrationState::Registered
                    && providers.supports(&candidate.harness)
                {
                    TranscriptPageCapability::PageV1
                } else {
                    TranscriptPageCapability::Unavailable
                }
            }),
            source_at,
            label,
            custom_title,
            summary_title,
            model,
            effort,
            terminal,
            started_at,
            last_active_at,
            context: candidate.context,
            activity: if snapshot_activity.status == crate::activity::ActivityStatus::Enabled {
                candidate
                    .activity
                    .filter(crate::activity::ActivityDescriptor::is_valid)
            } else {
                None
            },
        };
        if let Some(previous) = endpoints.get_mut(&id) {
            let identity_conflict =
                previous.kind != descriptor.kind || previous.harness != descriptor.harness;
            // A live registration supersedes a seen or released row for the same session.
            let inactive =
                |state| matches!(state, RegistrationState::Seen | RegistrationState::Released);
            let registered = !identity_conflict
                && descriptor.state == RegistrationState::Registered
                && inactive(previous.state);
            let superseded = !identity_conflict
                && previous.state == RegistrationState::Registered
                && inactive(descriptor.state);
            if registered {
                previous.state = RegistrationState::Registered;
                previous.label_source = descriptor.label_source.clone();
                previous.label_revision = descriptor.label_revision;
                previous.label_shadowed = descriptor.label_shadowed;
                previous.label_witness = descriptor.label_witness.clone();

                previous.transcript_page = descriptor.transcript_page;
                previous.label = descriptor.label.clone().or(previous.label.take());
                previous.custom_title = descriptor.custom_title.clone();
                previous.summary_title = descriptor
                    .summary_title
                    .clone()
                    .or(previous.summary_title.take());
                previous.model = descriptor.model.clone().or(previous.model.take());
                previous.effort = descriptor.effort.clone().or(previous.effort.take());
                previous.terminal = descriptor.terminal.clone().or(previous.terminal.take());
                previous.started_at = descriptor.started_at.or(previous.started_at);
                previous.last_active_at = descriptor.last_active_at.or(previous.last_active_at);
            } else if identity_conflict || (previous.state != descriptor.state && !superseded) {
                previous.kind = EndpointKind::Unknown;
                previous.harness = Harness::Unknown;
                previous.state = RegistrationState::Unknown;
                previous.transcript_page = scope
                    .transcript_page
                    .map(|_| TranscriptPageCapability::Unavailable);
                previous.label = None;
                previous.label_source = None;
                previous.label_revision = None;
                previous.label_shadowed = None;
                previous.label_witness = None;

                previous.custom_title = None;
                previous.summary_title = None;
                previous.model = None;
                previous.effort = None;
                previous.terminal = None;
                previous.started_at = None;
                previous.last_active_at = None;
                partial = true;
            } else {
                if previous.label.is_none() {
                    previous.label = descriptor.label.clone();
                }
                if !superseded && previous.custom_title.is_none() {
                    previous.custom_title = descriptor.custom_title.clone();
                }
            }
            if identity_conflict || previous.context != descriptor.context {
                previous.context = None;
            }
            previous.source_at = match (previous.source_at, descriptor.source_at) {
                (Some(a), Some(b)) => Some(a.min(b)),
                _ => None,
            };
        } else {
            endpoints.insert(id, descriptor);
        }
    }
    let mut output = ExportSnapshot {
        v: 2,
        node: scope.node.clone(),
        scope: scope.fingerprint.clone(),
        observed_at,
        endpoints: Vec::new(),
        truncated: false,
        available: if partial {
            SnapshotAvailability::Partial
        } else {
            SnapshotAvailability::Available
        },
        activity: snapshot_activity,
        no_listener_alerts: Vec::new(),
    };
    for descriptor in endpoints.into_values() {
        if output.endpoints.len() >= MAX_EVENTS {
            output.truncated = true;
            break;
        }
        output.endpoints.push(descriptor);
        if encoded_size(&output, MAX_BYTES).is_err() {
            output.endpoints.pop();
            output.truncated = true;
            break;
        }
    }
    if output.truncated {
        output.available = SnapshotAvailability::Partial;
    }
    encoded_size(&output, MAX_BYTES)?;
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observe::{Event, Gap, LossCounters, Observation, Page};
    use serde_json::{json, Value};
    const ID: &str = "11111111-1111-4111-8111-111111111111";
    const NOW: i64 = 2_000_000;
    fn scope(targets: Option<&[String]>, labels: bool) -> Scope {
        Scope::new("local.node", "collector", targets, labels).unwrap()
    }
    fn query() -> ExportQuery {
        serde_json::from_value(json!({"v": 2})).unwrap()
    }
    fn event(sequence: i64) -> Event {
        Event {
            node: "local.node".into(),
            epoch: "epoch".into(),
            sequence,
            observed_at: NOW,
            persisted_at: NOW,
            observation: Observation {
                recipient_receipt: None,
                source_at: Some(NOW),
                kind: "message_recorded".into(),
                from: Some(ID.into()),
                to: Some("svc:bot".into()),
                message_id: Some("01ARZ3NDEKTSV4RRFFQ69G5FAV".into()),
                reply_id: Some(42),
                pushed_id: None,
                thread_id: Some("01ARZ3NDEKTSV4RRFFQ69G5FAX".into()),
                outcome: Some("delivered".into()),
                reason: None,
                body_availability: "retained_at_capture".into(),
                activity: None,
            },
        }
    }
    fn page(events: Vec<Event>) -> Page {
        let next = events.last().map_or(0, |e| e.sequence);
        Page {
            node: "local.node".into(),
            epoch: "epoch".into(),
            events,
            next,
            floor: 1,
            head: next,
            has_more: false,
            gaps: vec![],
            losses: LossCounters::default(),
            available: true,
            initial_omitted: 0,
        }
    }
    fn wire(events: Vec<Event>, scope: &Scope) -> Value {
        serde_json::to_value(project_page(page(events), &query(), scope, NOW).unwrap()).unwrap()
    }
    fn candidate(id: &str) -> SnapshotRecord {
        SnapshotRecord {
            label_meta: None,
            id: id.into(),
            kind: EndpointKind::Instance,
            harness: Harness::Claude,
            state: RegistrationState::Registered,
            source_at: Some(NOW),
            label: Some("private label".into()),
            custom_title: None,
            summary_title: None,
            model: None,
            effort: None,
            terminal: None,
            started_at: None,
            last_active_at: None,
            context: None,
            activity: None,
        }
    }
    #[test]
    fn query_is_strict_bounded_and_explicit() {
        let s = scope(None, false);
        let q = query();
        assert_eq!(q.journal_query(&s).unwrap().after, Some(0));
        for bad in [
            json!({}),
            json!({"v":1}),
            json!({"epoch":""}),
            json!({"epoch":"x".repeat(129)}),
            json!({"after":-1}),
            json!({"after":1}),
            json!({"after":1,"epoch":"e"}),
            json!({"after":1,"scope":"a".repeat(64)}),
            json!({"limit":0}),
            json!({"limit":201}),
            json!({"scope":"A".repeat(64)}),
            json!({"scope":"a".repeat(63)}),
        ] {
            let q: ExportQuery = serde_json::from_value(bad.clone()).unwrap();
            assert!(q.validate().is_err(), "accepted invalid query: {bad}");
        }
        assert!(
            serde_json::from_value::<ExportQuery>(json!({"body":"canary"})).is_err(),
            "event query accepted unknown field"
        );
        assert!(serde_json::from_value::<ExportQuery>(json!({"after":u64::MAX})).is_err());
        assert!(
            serde_json::from_value::<SnapshotQuery>(json!({"after":0})).is_err(),
            "snapshot query accepted unknown field"
        );
        assert!(SnapshotQuery {
            v: 1,
            labels: false
        }
        .validate()
        .is_err());
        assert!(SnapshotQuery {
            v: 0,
            labels: false
        }
        .validate()
        .is_err());
        let q: ExportQuery = serde_json::from_value(
            json!({"v":2,"after":i64::MAX,"epoch":"e","scope":s.fingerprint()}),
        )
        .unwrap();
        assert!(q.validate().is_ok());
        assert_eq!(q.journal_query(&s).unwrap().after, Some(i64::MAX));
    }
    #[test]
    fn scope_is_stable_and_policy_sensitive() {
        let a = vec!["bot".into(), ID.into(), "bot".into()];
        let b = vec![format!("{ID}@local.node"), "bot@local.node".into()];
        let x = scope(Some(&a), false);
        let y = scope(Some(&b), false);
        assert_eq!(x.fingerprint(), y.fingerprint());
        assert_ne!(x.fingerprint(), scope(Some(&b), true).fingerprint());
        assert_ne!(
            x.fingerprint(),
            Scope::new("local.node", "other", Some(&b), false)
                .unwrap()
                .fingerprint()
        );
        assert_ne!(
            scope(None, false).fingerprint(),
            scope(Some(&[]), false).fingerprint()
        );
        assert_ne!(
            x.fingerprint(),
            scope(Some(&["other".into()]), false).fingerprint(),
            "target scope hash did not change"
        );
        assert_ne!(
            scope(None, false).fingerprint(),
            Scope::new("remote.node", "collector", None, false)
                .unwrap()
                .fingerprint(),
            "exporter scope hash did not change"
        );
        assert_eq!(x.fingerprint().len(), 64);
        assert!(Scope::new("bad/node", "peer", None, false).is_err());
        assert!(
            Scope::new(&"n".repeat(129), "peer", None, false).is_err(),
            "oversized node accepted"
        );
        assert!(Scope::new("local.node", "peer", Some(&["../private".into()]), false).is_err());
    }
    #[test]
    fn scoped_events_require_both_valid_allowed_endpoints() {
        let allowed = vec![ID.into(), "bot".into()];
        let s = scope(Some(&allowed), false);
        let positive = wire(vec![event(1)], &s);
        assert_eq!(positive["events"].as_array().unwrap().len(), 1);
        assert_eq!(positive["events"][0]["to"], "bot@local.node");
        for (from, to) in [
            (Some(ID), Some("bot@remote.node")),
            (Some("hidden"), Some("bot")),
            (None, Some("bot")),
            (Some(ID), None),
            (Some("/secret/token"), Some("bot")),
        ] {
            let mut e = event(1);
            e.observation.from = from.map(str::to_owned);
            e.observation.to = to.map(str::to_owned);
            let w = wire(vec![e], &s);
            assert_eq!(
                w["events"].as_array().unwrap().len(),
                0,
                "excluded endpoint leaked"
            );
            assert_eq!(w["next"], 1);
            assert_eq!(w["gaps"][0]["reason"], "policy_filtered");
            assert_eq!(w["gaps"][0]["unknown_loss"], false);
        }
        assert_eq!(
            wire(vec![event(1)], &scope(Some(&[]), false))["events"],
            json!([]),
            "empty targets leaked"
        );
        let remote = vec![format!("{ID}@remote.node"), "bot".into()];
        let mut e = event(1);
        e.observation.from = Some(format!("{ID}@remote.node"));
        assert_eq!(
            wire(vec![e], &scope(Some(&remote), false))["events"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        for suffix in ["~2", "/a1234567890123456", "~3/worker"] {
            let key = format!("{ID}{suffix}");
            let mut e = event(1);
            e.observation.from = Some(key.clone());
            assert_eq!(
                wire(vec![e], &scope(Some(&[key, "bot".into()]), false))["events"]
                    .as_array()
                    .unwrap()
                    .len(),
                1
            );
        }
    }
    #[test]
    fn wire_is_closed_and_excludes_internal_details() {
        let mut e = event(1);
        e.observation.outcome = Some("secret-outcome-canary".into());
        e.observation.reason = Some("secret-reason-canary".into());
        e.observation.kind = "secret-kind-canary".into();
        e.observation.message_id = Some("/private/body-canary".into());
        e.observation.thread_id = Some("token=private".into());
        e.observation.reply_id = Some(-1);
        e.observation.from = Some("/private/path".into());
        e.observation.to = Some("bad@node/path".into());
        e.observation.body_availability = "secret-availability-canary".into();
        let mut p = page(vec![e]);
        p.gaps.push(Gap {
            reason: "secret-gap-canary".into(),
            unknown_loss: true,
            count: Some(123456789),
        });
        let w = serde_json::to_value(project_page(p, &query(), &scope(None, false), NOW).unwrap())
            .unwrap();
        let v = &w["events"][0];
        assert_eq!(
            w["gaps"][0],
            json!({"reason":"unknown","unknown_loss":true})
        );
        assert_eq!(v["kind"], "unknown", "unknown kind leaked");
        assert_eq!(v["outcome"], "unknown", "unknown outcome leaked");
        assert_eq!(v["reason"], "unknown", "unknown reason leaked");
        assert_eq!(
            v["available"], "not_recorded",
            "availability schema changed"
        );
        for key in [
            "from",
            "to",
            "message_id",
            "reply_id",
            "thread_id",
            "node",
            "epoch",
            "body_availability",
        ] {
            assert!(v.get(key).is_none(), "forbidden event field: {key}");
        }
        let encoded = serde_json::to_string(&w).unwrap();
        assert!(
            !encoded.contains("canary") && !encoded.contains("private"),
            "private metadata leaked"
        );
        let keys = w
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>();
        assert_eq!(
            keys,
            vec![
                "available",
                "epoch",
                "events",
                "gaps",
                "has_more",
                "next",
                "node",
                "scope",
                "v"
            ]
        );
        assert!(serde_json::from_value::<ExportPage>(json!({"v":2,"node":"n","epoch":"e","scope":"s","events":[],"next":0,"has_more":false,"gaps":[],"available":true,"body":"canary"})).is_err());
    }
    #[test]
    fn ttl_and_extreme_times_never_extend_retention() {
        let mut expired = event(1);
        expired.observed_at = NOW - 7 * 86400 - 1;
        let mut edge = event(2);
        edge.observed_at = NOW - 7 * 86400;
        let mut invalid = event(3);
        invalid.persisted_at = i64::MAX;
        let mut invalid2 = event(4);
        invalid2.observed_at = i64::MIN;
        let mut source = event(5);
        source.observation.source_at = Some(i64::MAX);
        let mut future_observed = event(6);
        future_observed.observed_at = NOW + 1;
        let mut future_persisted = event(7);
        future_persisted.persisted_at = NOW + 1;
        let w = wire(
            vec![
                expired,
                edge,
                invalid,
                invalid2,
                source,
                future_observed,
                future_persisted,
            ],
            &scope(None, false),
        );
        assert_eq!(
            w["events"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e["sequence"].as_i64().unwrap())
                .collect::<Vec<_>>(),
            vec![2, 5],
            "expired metadata leaked"
        );
        assert!(
            w["events"][1].get("source_at").is_none(),
            "extreme source timestamp leaked"
        );
        assert_eq!(w["next"], 7);
        assert!(project_page(
            page(vec![event(1)]),
            &query(),
            &scope(None, false),
            i64::MIN
        )
        .is_err());
        assert!(project_page(
            page(vec![event(1)]),
            &query(),
            &scope(None, false),
            i64::MAX
        )
        .is_err());
    }
    #[test]
    fn reset_and_zero_visible_pages_have_truthful_cursors() {
        let s = scope(None, false);
        let mut q = query();
        q.after = 99;
        q.epoch = Some("epoch".into());
        q.scope = Some("a".repeat(64));
        assert_eq!(
            q.journal_query(&s).unwrap().after,
            Some(0),
            "scope mismatch did not reset"
        );
        let w =
            serde_json::to_value(project_page(page(vec![event(1)]), &q, &s, NOW).unwrap()).unwrap();
        assert_eq!(w["next"], 1);
        assert!(w["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["reason"] == "scope_changed"));
        q.scope = Some(s.fingerprint().into());
        for reason in ["epoch_changed", "cursor_ahead"] {
            let mut p = page(vec![event(1)]);
            p.gaps.push(Gap {
                reason: reason.into(),
                unknown_loss: true,
                count: None,
            });
            assert_eq!(project_page(p, &q, &s, NOW).unwrap().next, 1);
        }
        let mut p = page(vec![]);
        p.head = 99;
        p.next = 99;
        assert_eq!(project_page(p, &q, &s, NOW).unwrap().next, 99);
        let mut e = event(8);
        e.observed_at = 0;
        assert_eq!(wire(vec![e], &s)["next"], 8);
    }
    #[test]
    fn source_identity_order_rows_and_bytes_are_validated() {
        let s = scope(None, false);
        let mut cases = vec![
            page(vec![event(2), event(1)]),
            page(vec![event(1), event(1)]),
            page((1..=201).map(event).collect()),
        ];
        let mut p = page(vec![]);
        p.node = "remote.node".into();
        cases.push(p);
        let mut p = page(vec![event(1)]);
        p.events[0].epoch = "wrong".into();
        cases.push(p);
        let mut p = page(vec![event(1)]);
        p.events[0].node = "remote.node".into();
        cases.push(p);
        let mut p = page(vec![event(1)]);
        p.next = 0;
        cases.push(p);
        let mut p = page(vec![event(1)]);
        p.events[0].sequence = 0;
        cases.push(p);
        let mut p = page(vec![event(1)]);
        p.head = 0;
        cases.push(p);
        let mut p = page(vec![event(1)]);
        p.floor = 2;
        cases.push(p);
        let mut p = page(vec![event(1)]);
        p.available = false;
        cases.push(p);
        let mut p = page(vec![event(1)]);
        p.events[0].observation.reason = Some("x".repeat(4096));
        cases.push(p);
        let mut p = page(vec![]);
        p.gaps = (0..200)
            .map(|_| Gap {
                reason: "x".repeat(2000),
                unknown_loss: true,
                count: None,
            })
            .collect();
        cases.push(p);
        let mut p = page(vec![event(1)]);
        p.events.clear();
        p.next = 0;
        p.epoch = String::new();
        cases.push(p);
        let mut p = page(vec![event(1)]);
        p.events.clear();
        p.next = 0;
        p.epoch = "e".repeat(129);
        cases.push(p);
        let mut p = page(vec![event(1)]);
        p.events.clear();
        p.next = 0;
        p.epoch = "/private/epoch".into();
        cases.push(p);
        let mut p = page(vec![event(1)]);
        p.floor = 0;
        cases.push(p);
        let mut p = page(vec![]);
        p.floor = 2;
        cases.push(p);
        let mut p = page(vec![event(1)]);
        p.initial_omitted = 1;
        cases.push(p);
        for (i, p) in cases.into_iter().enumerate() {
            assert!(
                project_page(p, &query(), &s, NOW).is_err(),
                "invalid source accepted: {i}"
            );
        }
    }
    #[test]
    fn output_byte_boundary_preserves_unscanned_visible_record() {
        let s = Scope::new(&"a".repeat(128), "peer", None, false).unwrap();
        let mut events = Vec::new();
        for i in 1..=200 {
            let mut e = event(i);
            e.node = s.node().into();
            e.observation.from = Some(format!("{ID}/{}", "a".repeat(128)));
            e.observation.to = e.observation.from.clone();
            e.observation.message_id = Some("m".repeat(250));
            e.observation.thread_id = Some("t".repeat(250));
            events.push(e);
        }
        let mut p = page(events);
        p.node = s.node().into();
        let out = project_page(
            p,
            &ExportQuery {
                limit: 200,
                ..query()
            },
            &s,
            NOW,
        )
        .unwrap();
        let w = serde_json::to_value(&out).unwrap();
        assert!(
            serde_json::to_vec(&out).unwrap().len() <= 256 * 1024,
            "page byte limit exceeded"
        );
        assert!(out.events.len() < 200 && !out.events.is_empty());
        assert!(out.has_more);
        assert_eq!(
            out.next,
            out.events.last().unwrap().sequence,
            "cursor skipped visible record"
        );
        assert_eq!(w["next"].as_i64().unwrap() + 1, out.events.len() as i64 + 1);
    }
    #[test]
    fn reply_transport_id_is_opt_in_and_survives_collector_canonicalization() {
        let mut source = event(1);
        source.observation.kind = "reply_recorded".into();
        source.observation.pushed_id = Some("pushed-reply-id".into());
        let mut grant = scope(None, false);
        let legacy = wire(vec![source.clone()], &grant);
        assert!(legacy["events"][0].get("pushed_id").is_none());

        grant.reply_transport_ids = true;
        let annotated = wire(vec![source], &grant);
        assert_eq!(annotated["events"][0]["pushed_id"], "pushed-reply-id");
        let page =
            crate::observe_collector_decode::decode_page(&serde_json::to_vec(&annotated).unwrap())
                .unwrap();
        assert_eq!(
            page.page.events[0].pushed_id.as_deref(),
            Some("pushed-reply-id")
        );
        let stored = crate::observe_collector_decode::decode_event(
            &serde_json::to_vec(&page.page.events[0]).unwrap(),
        )
        .unwrap();
        assert_eq!(stored.event.pushed_id.as_deref(), Some("pushed-reply-id"));
        assert!(String::from_utf8(stored.canonical)
            .unwrap()
            .contains("pushed-reply-id"));
    }

    #[test]
    fn correlation_ids_are_bounded_opaque_bus_tokens() {
        let s = scope(None, false);
        for invalid in [
            String::new(),
            "id with space".into(),
            "/private/path".into(),
            "id@node".into(),
            "x".repeat(513),
        ] {
            let mut e = event(1);
            e.observation.message_id = Some(invalid.clone());
            e.observation.thread_id = Some(invalid);
            let w = wire(vec![e], &s);
            assert!(
                w["events"][0].get("message_id").is_none(),
                "invalid correlation id leaked"
            );
            assert!(
                w["events"][0].get("thread_id").is_none(),
                "invalid thread id leaked"
            );
        }
        let mut e = event(1);
        e.observation.message_id = Some("safe_message-1".into());
        e.observation.thread_id = Some("t".repeat(512));
        let w = wire(vec![e], &s);
        assert_eq!(w["events"][0]["message_id"], "safe_message-1");
        assert_eq!(w["events"][0]["thread_id"].as_str().unwrap().len(), 512);
    }
    #[test]
    fn impossible_raw_continuation_is_refused() {
        let scope = scope(None, false);
        let query = ExportQuery {
            limit: 1,
            ..query()
        };
        let mut impossible = page(vec![event(1)]);
        impossible.has_more = true;
        assert!(
            project_page(impossible, &query, &scope, NOW).is_err(),
            "impossible raw continuation accepted"
        );
        let mut valid = page(vec![event(1)]);
        valid.has_more = true;
        valid.head = 2;
        let result = project_page(valid, &query, &scope, NOW).unwrap();
        assert!(result.has_more);
        assert_eq!(result.next, 1);
    }
    #[test]
    fn nested_and_envelope_schemas_reject_extra_fields() {
        let scope = scope(None, false);
        let base = wire(vec![event(1)], &scope);
        let mut event_extra = base.clone();
        event_extra["events"][0]["body"] = json!("private-canary");
        assert!(
            serde_json::from_value::<ExportPage>(event_extra).is_err(),
            "event schema weakened"
        );
        let mut page_extra = base;
        page_extra["path"] = json!("private-canary");
        assert!(
            serde_json::from_value::<ExportPage>(page_extra).is_err(),
            "page schema weakened"
        );
        let mut p = page(vec![]);
        p.gaps.push(Gap {
            reason: "writer_restart".into(),
            unknown_loss: true,
            count: None,
        });
        let mut gap_extra =
            serde_json::to_value(project_page(p, &query(), &scope, NOW).unwrap()).unwrap();
        gap_extra["gaps"][0]["detail"] = json!("private-canary");
        assert!(
            serde_json::from_value::<ExportPage>(gap_extra).is_err(),
            "gap schema weakened"
        );
        let mut snapshot_extra = serde_json::to_value(
            project_snapshot(&scope, vec![candidate(ID)], NOW, false).unwrap(),
        )
        .unwrap();
        snapshot_extra["environment"] = json!("private-canary");
        assert!(
            serde_json::from_value::<ExportSnapshot>(snapshot_extra).is_err(),
            "snapshot envelope schema weakened"
        );
    }
    #[test]
    fn arrival_preserves_its_typed_export_kind_and_correlation() {
        let mut arrival = event(1);
        arrival.observation.kind = "arrival".into();
        arrival.observation.body_availability = "not_recorded".into();
        let value = wire(vec![arrival], &scope(None, false));
        assert_eq!(value["events"][0]["kind"], "arrival");
        assert_eq!(
            value["events"][0]["message_id"],
            "01ARZ3NDEKTSV4RRFFQ69G5FAV"
        );
        assert_eq!(value["events"][0]["available"], "not_recorded");
        let typed: ExportPage = serde_json::from_value(value).unwrap();
        assert_eq!(
            serde_json::to_value(typed).unwrap()["events"][0]["kind"],
            "arrival"
        );
    }

    #[test]
    fn known_classes_preserve_named_states() {
        let scope = scope(None, false);
        for kind in [
            "message_recorded",
            "recipient_resolved",
            "arrival",
            "outcome_changed",
            "reply_recorded",
            "reply_push_outcome_changed",
            "record_removed",
            "record_transferred",
            "gap",
        ] {
            let mut e = event(1);
            e.observation.kind = kind.into();
            let w = wire(vec![e], &scope);
            assert_eq!(w["events"][0]["kind"], kind, "known kind was lost");
            assert_eq!(
                w["events"][0]["available"], "retained_at_capture",
                "known availability was lost"
            );
        }
        for outcome in [
            "delivered",
            "queued",
            "pending",
            "failed",
            "done",
            "accepted",
            "relayed",
            "stored",
            "pushed",
            "push_failed",
            "sender_gone",
            "expired",
        ] {
            let mut e = event(1);
            e.observation.outcome = Some(outcome.into());
            assert_eq!(
                wire(vec![e], &scope)["events"][0]["outcome"],
                outcome,
                "known outcome was lost"
            );
        }
        let mut parked_reply = event(1);
        parked_reply.observation.outcome = Some("queued_for_parked".into());
        assert_eq!(
            wire(vec![parked_reply], &scope)["events"][0]["outcome"],
            "queued"
        );
        for reason in [
            "epoch_changed",
            "cursor_ahead",
            "cursor_evicted",
            "queue_loss",
            "sequence_gap",
            "writer_restart",
            "writer_unavailable",
            "capture_unavailable",
            "capture_overflow",
            "outbound",
            "queue_transfer",
        ] {
            let mut e = event(1);
            e.observation.reason = Some(reason.into());
            assert_eq!(
                wire(vec![e], &scope)["events"][0]["reason"],
                reason,
                "known reason was lost"
            );
        }
    }
    #[test]
    fn first_page_uses_explicit_zero_journal_cursor() {
        assert_eq!(
            query().journal_query(&scope(None, false)).unwrap().after,
            Some(0),
            "initial journal query selected implicit tail"
        );
    }
    #[test]
    fn canonical_endpoint_grammar_and_bounds_are_closed() {
        let scope = scope(None, false);
        for value in [
            "/private/path".into(),
            "bot@node/path".into(),
            format!("{ID}/with space"),
            format!("{ID}/ child"),
            format!("{ID}/child/other"),
            format!("{ID}/{}", "c".repeat(129)),
            format!("{ID}~{}2", "0".repeat(480)),
        ] {
            assert!(
                scope.canonical_endpoint(&value).is_none(),
                "invalid endpoint accepted: {value}"
            );
        }
        assert_eq!(
            scope.canonical_endpoint("svc:bot").as_deref(),
            Some("bot@local.node"),
            "service endpoint normalization failed"
        );
        assert_eq!(
            scope.canonical_endpoint("bot@remote.node").as_deref(),
            Some("bot@remote.node")
        );
    }
    #[test]
    fn invalid_source_times_are_omitted() {
        for invalid in [-1, i64::MIN, i64::MAX] {
            let mut e = event(1);
            e.observation.source_at = Some(invalid);
            let w = wire(vec![e], &scope(None, false));
            assert!(
                w["events"][0].get("source_at").is_none(),
                "invalid source timestamp leaked"
            );
        }
    }
    #[test]
    fn source_clock_skew_is_preserved_without_extending_ttl() {
        let mut e = event(1);
        e.observation.source_at = Some(NOW + 3600);
        let w = wire(vec![e], &scope(None, false));
        assert_eq!(
            w["events"][0]["source_at"],
            NOW + 3600,
            "source clock skew was hidden"
        );
    }
    #[test]
    fn snapshot_byte_boundary_is_partial_without_oversized_wire() {
        let records = (0..200)
            .map(|i| SnapshotRecord {
                label: Some("\u{1}".repeat(256)),
                ..candidate(&format!("svc{i}"))
            })
            .collect();
        let result = project_snapshot(&scope(None, true), records, NOW, false);
        assert!(result.is_ok(), "snapshot byte boundary must truncate");
        let out = result.unwrap();
        assert!(
            out.truncated && !out.endpoints.is_empty() && out.endpoints.len() < 200,
            "snapshot byte boundary was ignored"
        );
        assert!(
            serde_json::to_vec(&out).unwrap().len() <= 256 * 1024,
            "snapshot wire exceeded byte bound"
        );
        assert_eq!(serde_json::to_value(out).unwrap()["available"], "partial");
    }
    #[test]
    fn source_transcript_page_advertisement_matches_negotiated_descriptor() {
        let vector: Value = serde_json::from_str(include_str!(
            "../tests/vectors/mission-control/v1/transcript-page-descriptor.json"
        ))
        .unwrap();
        let db = std::sync::Arc::new(std::sync::Mutex::new(
            rusqlite::Connection::open_in_memory().unwrap(),
        ));
        crate::harness_transcript::install(
            &db,
            crate::harness_transcript::Config {
                codex: true,
                claude_projects: BTreeMap::new(),
                claude_project_roots: BTreeMap::new(),
                agy_conversations: None,
            },
        );
        let mut source = candidate(vector["id"].as_str().unwrap());
        source.harness = Harness::Codex;
        source.source_at = None;
        let mut scope = scope(None, false);
        let older = project_snapshot(&scope, vec![source.clone()], NOW, false).unwrap();
        assert!(serde_json::to_value(&older.endpoints[0])
            .unwrap()
            .get("transcript_page")
            .is_none());
        scope.transcript_page = Some(crate::harness_transcript::page_providers(&db));
        let current = project_snapshot(&scope, vec![source.clone()], NOW, false).unwrap();
        assert_eq!(serde_json::to_value(&current.endpoints[0]).unwrap(), vector);
        source.harness = Harness::Claude;
        let disabled = project_snapshot(&scope, vec![source], NOW, false).unwrap();
        assert_eq!(
            disabled.endpoints[0].transcript_page,
            Some(TranscriptPageCapability::Unavailable)
        );
    }

    #[test]
    fn snapshot_labels_require_effective_opt_in_and_utf8_bound() {
        let mut c = candidate(ID);
        c.label = Some("界".repeat(100));
        c.custom_title = c.label.clone();
        for labels in [false, true] {
            let w = serde_json::to_value(
                project_snapshot(
                    &scope(None, labels).with_custom_title(true),
                    vec![c.clone()],
                    NOW,
                    false,
                )
                .unwrap(),
            )
            .unwrap();
            let label = w["endpoints"][0].get("label");
            if labels {
                let label = label.unwrap().as_str().unwrap();
                assert!(label.len() <= 256, "label byte limit exceeded");
                assert_eq!(label.len(), 255);
            } else {
                assert!(label.is_none(), "label leaked without opt-in");
            }
            assert_eq!(w["endpoints"][0].get("custom_title"), label);
        }
        assert_eq!(
            project_snapshot(&scope(Some(&[]), true), vec![c], NOW, false)
                .unwrap()
                .endpoints
                .len(),
            0
        );
    }
    #[test]
    fn snapshot_conflicts_are_independently_conservative() {
        for field in ["kind", "harness", "state"] {
            let mut a = candidate(ID);
            a.custom_title = Some("private".into());
            let mut b = a.clone();
            match field {
                "kind" => b.kind = EndpointKind::Service,
                "harness" => b.harness = Harness::Codex,
                _ => b.state = RegistrationState::Unknown,
            }
            let out = project_snapshot(
                &scope(None, true).with_custom_title(true),
                vec![a, b],
                NOW,
                false,
            )
            .unwrap();
            let w = serde_json::to_value(out).unwrap();
            assert_eq!(
                w["endpoints"][0]["kind"], "unknown",
                "snapshot conflict was ignored: {field}"
            );
            assert_eq!(w["endpoints"][0]["harness"], "unknown");
            assert_eq!(w["endpoints"][0]["state"], "unknown");
            assert!(w["endpoints"][0].get("custom_title").is_none());
            assert!(
                w["endpoints"][0].get("label").is_none(),
                "conflict label leaked"
            );
        }
    }
    #[test]
    fn snapshot_duplicate_keeps_a_label() {
        let a = SnapshotRecord {
            label: None,
            ..candidate(ID)
        };
        let b = SnapshotRecord {
            label: Some("different".into()),
            custom_title: Some("title".into()),
            ..candidate(ID)
        };
        for rows in [vec![a.clone(), b.clone()], vec![b, a]] {
            let w = serde_json::to_value(
                project_snapshot(&scope(None, true).with_custom_title(true), rows, NOW, false)
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(w["endpoints"][0]["label"], "different", "label dropped");
            assert_eq!(w["endpoints"][0]["custom_title"], "title");
        }
    }
    #[test]
    fn snapshot_registered_supersedes_seen() {
        let live = candidate(ID);
        let seen = SnapshotRecord {
            state: RegistrationState::Seen,
            label: None,
            ..candidate(ID)
        };
        for rows in [vec![seen.clone(), live.clone()], vec![live, seen]] {
            let w = serde_json::to_value(
                project_snapshot(&scope(None, true), rows, NOW, false).unwrap(),
            )
            .unwrap();
            assert_eq!(w["endpoints"][0]["state"], "registered");
            assert_eq!(w["endpoints"][0]["harness"], "claude");
            assert_eq!(w["endpoints"][0]["label"], "private label");
        }
    }
    #[test]
    fn epoch_and_ahead_resets_are_independent() {
        let s = scope(None, false);
        for (epoch, after) in [("old", 1), ("epoch", 99)] {
            let q = ExportQuery {
                epoch: Some(epoch.into()),
                after,
                scope: Some(s.fingerprint().into()),
                ..query()
            };
            let result = project_page(page(vec![event(1)]), &q, &s, NOW);
            assert!(result.is_ok(), "reset did not backfill: {epoch}");
            assert_eq!(result.unwrap().next, 1);
        }
    }
    #[test]
    fn snapshot_is_bounded_sorted_partial_and_conservative_on_duplicates() {
        let s = scope(None, true);
        let mut a = candidate(ID);
        let mut b = a.clone();
        b.harness = Harness::Codex;
        b.kind = EndpointKind::Service;
        b.state = RegistrationState::Unknown;
        b.label = Some("other".into());
        let mut records = vec![candidate("bot"), b, a.clone()];
        let out = project_snapshot(&s, records.clone(), NOW, true).unwrap();
        records.reverse();
        assert_eq!(
            serde_json::to_value(&out).unwrap(),
            serde_json::to_value(project_snapshot(&s, records, NOW, true).unwrap()).unwrap()
        );
        let w = serde_json::to_value(out).unwrap();
        let first = &w["endpoints"][0];
        assert_eq!(first["kind"], "unknown", "conflicting identity fabricated");
        assert_eq!(first["harness"], "unknown");
        assert_eq!(first["state"], "unknown");
        assert!(first.get("label").is_none());
        assert_eq!(w["available"], "partial");
        let records = (0..201).map(|i| candidate(&format!("svc{i}"))).collect();
        let out = project_snapshot(&s, records, NOW, false).unwrap();
        assert_eq!(out.endpoints.len(), 200, "snapshot row limit exceeded");
        assert!(out.truncated);
        assert!(serde_json::to_vec(&out).unwrap().len() <= 256 * 1024);
        assert!(
            project_snapshot(&s, vec![a.clone(); 8 * 201 + 1], NOW, false).is_err(),
            "candidate work limit exceeded"
        );
        let future = SnapshotRecord {
            source_at: Some(i64::MAX),
            ..a.clone()
        };
        let future_wire =
            serde_json::to_value(project_snapshot(&s, vec![future], NOW, false).unwrap()).unwrap();
        assert!(
            future_wire["endpoints"][0].get("source_at").is_none(),
            "invalid snapshot timestamp leaked"
        );
        let mut schema =
            serde_json::to_value(project_snapshot(&s, vec![a.clone()], NOW, false).unwrap())
                .unwrap();
        schema["endpoints"][0]["cwd"] = json!("private-canary");
        assert!(
            serde_json::from_value::<ExportSnapshot>(schema).is_err(),
            "snapshot schema weakened"
        );
        a.source_at = Some(i64::MAX);
        a.id = "/private/path-canary".into();
        let w = serde_json::to_string(&project_snapshot(&s, vec![a], NOW, false).unwrap()).unwrap();
        assert!(!w.contains("canary"));
    }

    #[test]
    fn mixed_version_endpoint_descriptor_decodes_with_and_without_session_metadata() {
        let legacy_json = serde_json::json!({
            "id": "00000000-cccc-4111-8111-111111111111@node",
            "node": "node",
            "kind": "instance",
            "harness": "claude",
            "state": "registered"
        });
        let legacy: EndpointDescriptor = serde_json::from_value(legacy_json).unwrap();
        assert!(legacy.custom_title.is_none());
        assert!(legacy.summary_title.is_none());
        assert!(legacy.model.is_none());
        assert!(legacy.terminal.is_none());

        let mut rec = SnapshotRecord {
            label_meta: None,
            id: "00000000-cccc-4111-8111-111111111111".into(),
            kind: EndpointKind::Instance,
            harness: Harness::Claude,
            state: RegistrationState::Registered,
            source_at: Some(NOW - 5),
            label: Some("User Title".into()),
            custom_title: Some("Claude Title".into()),
            summary_title: Some("Generated Summary".into()),
            model: Some("claude-sonnet-4-6".into()),
            effort: Some("high".into()),
            terminal: Some("herdr".into()),
            started_at: Some(NOW - 60),
            last_active_at: Some(NOW - 2),
            context: None,
            activity: None,
        };
        let older_scope = Scope::new("node", "peer", None, true).unwrap();
        let older_snap = project_snapshot(&older_scope, vec![rec.clone()], NOW, false).unwrap();
        let older_val = serde_json::to_value(&older_snap.endpoints[0]).unwrap();
        assert!(older_val.get("model").is_none());
        assert!(older_val.get("summary_title").is_none());
        assert!(older_val.get("custom_title").is_none());

        let no_transcript_scope = Scope::new("node", "peer", None, true)
            .unwrap()
            .with_session_metadata(true);
        let no_tr_snap =
            project_snapshot(&no_transcript_scope, vec![rec.clone()], NOW, false).unwrap();
        assert_eq!(no_tr_snap.endpoints[0].label.as_deref(), Some("User Title"));
        assert!(no_tr_snap.endpoints[0].summary_title.is_none());
        assert!(no_tr_snap.endpoints[0].custom_title.is_none());
        let custom = older_scope.with_custom_title(true);
        let titles = project_snapshot(&custom, vec![rec.clone()], NOW, false).unwrap();
        assert_eq!(
            titles.endpoints[0].custom_title.as_deref(),
            Some("Claude Title")
        );
        assert!(titles.endpoints[0].summary_title.is_none());
        assert_eq!(
            no_tr_snap.endpoints[0].model.as_deref(),
            Some("claude-sonnet-4-6")
        );

        let full_scope = Scope::new("node", "peer", None, true)
            .unwrap()
            .with_reply_transport_ids(true, true)
            .with_session_metadata(true);
        let full_snap = project_snapshot(&full_scope, vec![rec.clone()], NOW, false).unwrap();
        assert_eq!(
            full_snap.endpoints[0].summary_title.as_deref(),
            Some("Generated Summary")
        );
        assert_eq!(full_snap.endpoints[0].terminal.as_deref(), Some("herdr"));
        assert_eq!(full_snap.endpoints[0].started_at, Some(NOW - 60));
        assert_eq!(full_snap.endpoints[0].last_active_at, Some(NOW - 2));
        let roundtrip: EndpointDescriptor =
            serde_json::from_value(serde_json::to_value(&full_snap.endpoints[0]).unwrap()).unwrap();
        assert_eq!(roundtrip.effort.as_deref(), Some("high"));
        rec.source_at = None;
    }
}
