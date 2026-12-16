//! Plane-A send: Mission Control posts one message, addressed to a conversation the collector
//! currently observes, either through its embedded xmsg leaf (in process, no socket) or to the
//! same-UID daemon's `http.sock`.

use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::command_wire::Target;
use super::executor_wire::{ExecutorBinding, HarnessAddressMirror, HarnessAddressState};
use super::protocol::{Node, Status};
use crate::activity::model::{ActivityReason, ActivityState};
use crate::observe_export::{EndpointKind, Harness, RegistrationState};

/// `mission_control.send`: where a plane-A send is posted. Exactly one transport.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SendConfig {
    /// An xmsg leaf embedded in the collector process, as the fixed service `mission-control`.
    Leaf(LeafSendConfig),
    /// The same-UID daemon's `http.sock`.
    HttpSocket(PathBuf),
}

/// The embedded leaf's federation identity and storage.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LeafSendConfig {
    pub cert: PathBuf,
    pub key: PathBuf,
    pub peers_file: PathBuf,
    pub state_dir: PathBuf,
    pub runtime_dir: PathBuf,
}

/// The embedded leaf's router while it runs; `None` while it starts, or after it failed or exited.
pub type LeafRouter = std::sync::Arc<std::sync::RwLock<Option<axum::Router>>>;

/// The fixed principal the embedded leaf attributes every send to.
pub const LEAF_PRINCIPAL: &str = "svc:mission-control";

/// The largest JSON-encoded send text: below the leaf's and the daemon's default `max_body`
/// (64 KiB) with room for the envelope and the federation hop, so no honest send is refused 413.
pub(super) const MAX_TEXT_JSON_BYTES: usize = 32 * 1024;

pub(super) fn text_fits(text: &str) -> bool {
    serde_json::to_string(text).is_ok_and(|encoded| encoded.len() <= MAX_TEXT_JSON_BYTES)
}

/// The fixed sender label. It is display only: the audit row is the attribution of record.
pub(super) const SENDER: &str = "mission-control";

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DisplayActor {
    pub key: String,
    pub name: String,
}

pub(super) fn display_actor(
    principal: &str,
    actor: &crate::owner_attested_send::Actor,
) -> Option<DisplayActor> {
    use sha2::{Digest as _, Sha256};
    let name = actor.display_name.clone()?;
    let identity = serde_json::to_vec(&(principal, &actor.issuer, &actor.subject)).ok()?;
    Some(DisplayActor {
        key: hex::encode(&Sha256::digest(identity)[..16]),
        name,
    })
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SendAttribution {
    pub actor: Option<DisplayActor>,
    pub state_epoch: String,
    pub incarnation: u64,
}

pub(super) fn projected_attribution(
    state: &super::authority::State,
    viewer: &super::authority::Record,
    node: &str,
    event: &crate::observe_export::ExportEvent,
) -> Option<serde_json::Value> {
    use rusqlite::OptionalExtension as _;
    let id = event.message_id.as_deref()?;
    let endpoint = event.to.as_deref()?;
    let (_, target_node) = endpoint.rsplit_once('@')?;
    let (sender, sender_node) = event.from.as_deref()?.rsplit_once('@')?;
    if event.reply_id.is_some()
        || !matches!(sender, SENDER | LEAF_PRINCIPAL)
        || (node != target_node && node != sender_node)
    {
        return None;
    }
    let current = state.command_record(&viewer.record_id).ok()?;
    if current.class != super::authority::Class::Browser
        || current.policy_generation != viewer.policy_generation
        || state.node_masked(node)
        || state.node_masked(target_node)
    {
        return None;
    }
    let (principal, request, snapshot): (String, String, Option<String>) = state
        .conn
        .query_row(
            "SELECT principal, request_id, send_display FROM audit
         WHERE action='command_settle' AND verb='send' AND outcome='admitted'
               AND message_id=?1 AND node=?2 AND endpoint=?3
         ORDER BY sequence DESC LIMIT 1",
            rusqlite::params![id, target_node, endpoint],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .ok()
        .flatten()?;
    let mine = principal == viewer.principal;
    if !mine && !super::authority::allows_message_body(&current, Some(node)) {
        return None;
    }
    let mut value = serde_json::json!({"mine": mine});
    if let Some(snapshot) =
        snapshot.and_then(|raw| serde_json::from_str::<SendAttribution>(&raw).ok())
    {
        if let Some(actor) = snapshot.actor {
            value["actor"] = serde_json::to_value(actor).ok()?;
        }
        if mine {
            value["request_id"] = serde_json::json!(request);
            value["state_epoch"] = serde_json::json!(snapshot.state_epoch);
            value["incarnation"] = serde_json::json!(snapshot.incarnation);
        }
    }
    Some(value)
}

const TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// Supported Mission Control browser send harnesses.
///
/// Immutable-ID evidence per enabled route:
/// - `Claude`: `<session_uuid>@<node>` (per-session UUID v4).
/// - `Codex`: `<root_id>@<node>` (`codex.rs` enforces `root_id == session_id` and UUID shape).
/// - `Agy`: `<conversation_id>@<node>` (per-conversation UUID v4).
///
/// `Pi`, `Opencode`, and `Hermes` stay disabled until their native-id and route follow-up.
fn sendable_harness(harness: &Harness) -> bool {
    matches!(harness, Harness::Claude | Harness::Codex | Harness::Agy)
}

/// Resolves a plane-A target against the collector's current record of its node. `Ok` is the
/// descriptor id the message goes to; `denied` is every non-match (absent, ambiguous, excluded
/// class, unverified registration, uncertain activity, other session); `target_changed` is an
/// exact match whose activity pair moved.
pub(super) fn resolve(node: Option<&Node>, target: &Target) -> Result<String, &'static str> {
    // A restored or lagging view is `Stale`, never `Healthy`.
    let node = node
        .filter(|node| node.node == target.node && node.status == Status::Healthy)
        .ok_or("denied")?;
    let mut matches = node
        .endpoints
        .iter()
        .filter(|endpoint| endpoint.descriptor.id == target.endpoint);
    let endpoint = matches.next().ok_or("denied")?;
    if matches.next().is_some() {
        return Err("denied");
    }
    let descriptor = &endpoint.descriptor;
    let key = descriptor
        .id
        .rsplit_once('@')
        .filter(|(_, at)| *at == target.node)
        .map(|(key, _)| key)
        .ok_or("denied")?;
    if descriptor.node != target.node
        || descriptor.kind != EndpointKind::Instance
        || descriptor.state != RegistrationState::Registered
        || !sendable_harness(&descriptor.harness)
        || !crate::client::is_uuid_shaped(key)
    {
        return Err("denied");
    }
    let activity = endpoint
        .activity
        .as_ref()
        .filter(|activity| endpoint.activity_stale == Some(false) && activity.is_valid())
        .ok_or("denied")?;
    if activity.state == ActivityState::Unknown
        && matches!(
            activity.reason,
            Some(
                ActivityReason::Contradictory
                    | ActivityReason::Unverified
                    | ActivityReason::RegistryUnavailable
                    | ActivityReason::IncarnationEnded
                    | ActivityReason::EvidenceLost
            )
        )
    {
        return Err("denied");
    }
    if target
        .selector
        .as_ref()
        .is_some_and(|selector| selector.session_id != key)
    {
        return Err("denied");
    }
    if activity.state_epoch != target.state_epoch
        || activity.incarnation != target.incarnation
        || target
            .selector
            .as_ref()
            .is_some_and(|selector| selector.generation != activity.incarnation)
    {
        return Err("target_changed");
    }
    Ok(descriptor.id.clone())
}

/// The conversation an executor row is attested to (M4): emitted only for a resolved harness
/// address that carries both attested fields and sits on the view's own node, and only while
/// [`resolve`] matches it exactly against that node's current record; the endpoint is `resolve`'s.
pub(super) fn executor_binding(
    nodes: &std::collections::BTreeMap<String, std::sync::Arc<Node>>,
    view_node: &str,
    harness: Option<&HarnessAddressMirror>,
) -> Option<ExecutorBinding> {
    let harness = harness.filter(|h| h.state == HarnessAddressState::Resolved)?;
    let address = harness.address.as_ref()?;
    let state_epoch = harness.state_epoch.clone()?;
    let incarnation = harness.incarnation?;
    // Equivalent control to `resolve`'s `@node` check: fail early before looking up the node.
    if address.rsplit_once('@').map(|(_, at)| at) != Some(view_node) {
        return None;
    }
    let target = Target {
        endpoint: address.clone(),
        incarnation,
        node: view_node.to_owned(),
        selector: None,
        state_epoch: state_epoch.clone(),
    };
    let endpoint = resolve(nodes.get(view_node).map(|node| node.as_ref()), &target).ok()?;
    Some(ExecutorBinding {
        endpoint,
        state_epoch,
        incarnation,
    })
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum SendOutcome {
    Admitted { id: String, address: String },
    Refused(&'static str),
    EffectUnknown,
}

/// One `POST /v1/messages`. Nothing written is `executor_unreachable`; anything after the first
/// byte that is not a clear answer is `effect_unknown`, and is never sent again.
pub(super) fn post(socket: &Path, to: &str, text: &str, key: &str) -> SendOutcome {
    let body = serde_json::json!({"to": to, "text": text, "from": SENDER, "idempotency_key": key})
        .to_string();
    let request = format!(
        "POST /v1/messages HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let Ok(mut stream) = UnixStream::connect(socket) else {
        return SendOutcome::Refused("executor_unreachable");
    };
    if stream.set_read_timeout(Some(TIMEOUT)).is_err()
        || stream.set_write_timeout(Some(TIMEOUT)).is_err()
    {
        return SendOutcome::Refused("executor_unreachable");
    }
    let bytes = request.as_bytes();
    let mut written = 0;
    while written < bytes.len() {
        match stream.write(&bytes[written..]) {
            Ok(n) if n > 0 => written += n,
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            _ if written == 0 => return SendOutcome::Refused("executor_unreachable"),
            _ => return SendOutcome::EffectUnknown,
        }
    }
    let mut response = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => response.extend_from_slice(&buffer[..n]),
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return SendOutcome::EffectUnknown,
        }
        if response.len() > MAX_RESPONSE_BYTES {
            return SendOutcome::EffectUnknown;
        }
        if complete(&response) {
            break;
        }
    }
    answer_raw(&response)
}

/// One `POST /v1/messages` through the embedded leaf's router, in process. The body carries no
/// `from`: the leaf attributes the sender to its own principal.
pub(super) async fn post_leaf(
    router: axum::Router,
    to: &str,
    text: &str,
    key: &str,
    author: Option<crate::owner_attested_send::Author>,
) -> SendOutcome {
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let body = serde_json::json!({"to": to, "text": text, "idempotency_key": key}).to_string();
    let Ok(mut request) = axum::http::Request::post("/v1/messages")
        .header(axum::http::header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(body))
    else {
        return SendOutcome::Refused("executor_unreachable");
    };
    if let Some(author) = author {
        request.extensions_mut().insert(author);
    }
    // The router runs the leaf's handler; a panic in it is an unknown effect, never a refusal.
    let answered = tokio::spawn(async move {
        let Ok(response) = router.oneshot(request).await;
        let status = response.status().as_u16();
        let body = http_body_util::Limited::new(response.into_body(), MAX_RESPONSE_BYTES)
            .collect()
            .await
            .map(|body| body.to_bytes());
        (status, body)
    })
    .await;
    match answered {
        Ok((status, Ok(body))) => answer(Some(status), &body),
        _ => SendOutcome::EffectUnknown,
    }
}

fn split(response: &[u8]) -> Option<(&str, &[u8])> {
    let at = response.windows(4).position(|w| w == b"\r\n\r\n")?;
    Some((
        std::str::from_utf8(&response[..at]).ok()?,
        &response[at + 4..],
    ))
}

fn content_length(head: &str) -> Option<usize> {
    head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse().ok())?
    })
}

fn complete(response: &[u8]) -> bool {
    split(response)
        .is_some_and(|(head, body)| content_length(head).is_some_and(|n| body.len() >= n))
}

fn answer_raw(response: &[u8]) -> SendOutcome {
    let Some((head, body)) = split(response) else {
        return SendOutcome::EffectUnknown;
    };
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok());
    let body = content_length(head).map_or(body, |n| &body[..n.min(body.len())]);
    answer(status, body)
}

/// The settlement of one answered send. Only the refusals a leaf or daemon makes before storing
/// (and the hub refusals the leaf maps to them) are `refused`; any other 4xx, a 413 included, can
/// follow a stored message and is `effect_unknown`.
fn answer(status: Option<u16>, body: &[u8]) -> SendOutcome {
    match status {
        Some(202) => serde_json::from_slice::<crate::client::wire::SendResult>(body).map_or(
            SendOutcome::EffectUnknown,
            |sent| SendOutcome::Admitted {
                id: sent.message_id,
                address: sent.address,
            },
        ),
        Some(400 | 403 | 404 | 409 | 410 | 429) => SendOutcome::Refused("denied"),
        _ => SendOutcome::EffectUnknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::activity::ActivityDescriptor;
    use crate::observe_export::{EndpointDescriptor, EndpointKind, RegistrationState};
    use serde_json::json;

    const ID: &str = "0199cecf-0123-7000-8000-000000000123";
    const EPOCH: &str = "0a1b2c3d4e5f60718293a4b5c6d7e8f9";

    #[test]
    fn observed_send_attribution_is_exact_scoped_and_presentation_only() {
        let mut config = super::super::tests::config("https://issuer.example");
        config.allowlist = Some(vec!["alice@example.org".into(), "other@example.org".into()]);
        config.validate().unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let authority = super::super::authority::Authority::open(
            dir.path(),
            config.authority_config(vec!["n1".into()]).unwrap(),
        )
        .unwrap();
        let login = |email: &str, subject: &str| {
            let claims = crate::enroll_ca::VerifiedClaims {
                provider: config.issuer.clone(),
                iss: config.issuer.clone(),
                sub: subject.into(),
                email: Some(email.into()),
                email_verified: true,
                hd: None,
                groups: Vec::new(),
                preferred_username: None,
                display_name: Some("Ada".into()),
            };
            authority
                .login_verified(&claims, &config.issuer, None, None)
                .unwrap()
        };
        let alice = login("alice@example.org", "alice-sub");
        let other = login("other@example.org", "other-sub");
        let machine = authority
            .mint_machine(
                &alice.record.principal,
                "fixture",
                vec![super::super::authority::Scope::Fleet],
                None,
                1,
            )
            .unwrap();
        let state = authority.locked().unwrap();
        let verified = state.send_actor(&alice.record).unwrap().unwrap();
        let actor = display_actor(&alice.record.principal, &verified).unwrap();
        assert_ne!(
            actor.key,
            display_actor(
                &other.record.principal,
                &state.send_actor(&other.record).unwrap().unwrap()
            )
            .unwrap()
            .key
        );
        let key = actor.key.clone();
        let snapshot = serde_json::to_string(&SendAttribution {
            actor: Some(actor),
            state_epoch: EPOCH.into(),
            incarnation: 4,
        })
        .unwrap();
        state.conn.execute(
            "INSERT INTO audit(at, action, principal, node, endpoint, verb, request_id, outcome, message_id, send_display)
             VALUES (1, 'command_settle', ?1, 'n1', 's@n1', 'send', 'req', 'admitted', 'msg', ?2)",
            rusqlite::params![alice.record.principal, snapshot],
        ).unwrap();
        let mut event: crate::observe_export::ExportEvent = serde_json::from_value(json!({
            "sequence": 1, "observed_at": 1, "persisted_at": 1, "kind": "message_recorded",
            "from": "mission-control@collector", "to": "s@n1", "message_id": "msg", "available": "not_recorded",
        })).unwrap();
        let mine = projected_attribution(&state, &alice.record, "n1", &event).unwrap();
        assert_eq!(
            mine,
            json!({"mine": true, "actor": {"key": key, "name": "Ada"},
            "request_id": "req", "state_epoch": EPOCH, "incarnation": 4})
        );
        let theirs = projected_attribution(&state, &other.record, "n1", &event).unwrap();
        assert_eq!(
            theirs,
            json!({"mine": false, "actor": {"key": key, "name": "Ada"}})
        );
        assert!(projected_attribution(&state, &machine.record, "n1", &event).is_none());
        assert!(projected_attribution(&state, &alice.record, "n2", &event).is_none());
        event.to = Some("sibling@n1".into());
        assert!(projected_attribution(&state, &alice.record, "n1", &event).is_none());
    }

    fn endpoint(id: &str, harness: Harness) -> super::super::protocol::Endpoint {
        super::super::protocol::Endpoint {
            descriptor: EndpointDescriptor {
                id: id.into(),
                node: "n1".into(),
                kind: EndpointKind::Instance,
                harness,
                state: RegistrationState::Registered,
                source_at: None,
                label: None,
                context: None,
                activity: None,
            },
            activity: Some(ActivityDescriptor {
                state: ActivityState::Idle,
                block: None,
                reason: None,
                state_epoch: EPOCH.into(),
                incarnation: 3,
                revision: 1,
                changed_at: 1,
                fresh_at: 1,
            }),
            activity_stale: Some(false),
        }
    }

    fn node(endpoints: Vec<super::super::protocol::Endpoint>) -> Node {
        serde_json::from_value(json!({
            "node":"n1","status":"healthy","delivery":"live","history_hidden":false,
            "endpoints":[],"endpoints_truncated":false,"exchanges":[],"source_gaps":[]
        }))
        .map(|mut node: Node| {
            node.endpoints = endpoints;
            node
        })
        .unwrap()
    }

    fn target(endpoint: &str) -> Target {
        serde_json::from_value(json!({
            "node":"n1","endpoint":endpoint,"state_epoch":EPOCH,"incarnation":3
        }))
        .unwrap()
    }

    /// C9: an executor row's binding is emitted only for a resolved harness address with both
    /// attested fields, on the view's own node, while `resolve` matches it exactly.
    #[test]
    fn c9_executor_binding_only_on_an_exact_resolved_match_on_the_same_node() {
        let mirror = |state: &str, address: &str, epoch: Option<&str>, incarnation: Option<u64>| {
            serde_json::from_value::<HarnessAddressMirror>(json!({
                "state":state,"address":address,"state_epoch":epoch,"incarnation":incarnation
            }))
            .unwrap()
        };
        let x1 = format!("{ID}@n1");
        let x2 = format!("{ID}@n2");
        let mut n2 = node(vec![endpoint(&x2, Harness::Claude)]);
        n2.node = "n2".into();
        n2.endpoints[0].descriptor.node = "n2".into();
        let nodes = std::collections::BTreeMap::from([
            (
                "n1".to_owned(),
                std::sync::Arc::new(node(vec![endpoint(&x1, Harness::Claude)])),
            ),
            ("n2".to_owned(), std::sync::Arc::new(n2)),
        ]);
        let bind = |m: HarnessAddressMirror| executor_binding(&nodes, "n1", Some(&m));
        assert_eq!(
            bind(mirror("resolved", &x1, Some(EPOCH), Some(3))),
            Some(ExecutorBinding {
                endpoint: x1.clone(),
                state_epoch: EPOCH.into(),
                incarnation: 3,
            })
        );
        assert_eq!(executor_binding(&nodes, "n1", None), None);
        // Only a resolved address binds, whatever else the row carries.
        for state in ["pending", "refused"] {
            assert_eq!(
                bind(mirror(state, &x1, Some(EPOCH), Some(3))),
                None,
                "{state}"
            );
        }
        // Both attested fields, or none.
        assert_eq!(bind(mirror("resolved", &x1, None, Some(3))), None);
        assert_eq!(bind(mirror("resolved", &x1, Some(EPOCH), None)), None);
        // An address on another node never binds a row of this node's executor, even where that
        // node's activity matches it exactly.
        assert_eq!(bind(mirror("resolved", &x2, Some(EPOCH), Some(3))), None);
        assert_eq!(
            executor_binding(
                &nodes,
                "n2",
                Some(&mirror("resolved", &x2, Some(EPOCH), Some(3)))
            )
            .map(|b| b.endpoint),
            Some(x2.clone()),
            "the same attestation binds on its own node"
        );
        // The activity moved, or the node is not known: no binding, never the address string.
        assert_eq!(bind(mirror("resolved", &x1, Some(EPOCH), Some(4))), None);
        assert_eq!(
            bind(mirror("resolved", &x1, Some(&"f".repeat(32)), Some(3))),
            None
        );
        // Codex and agy roots with verified registration and activity resolve just like Claude;
        // `~N` forks, `Unknown` harness, `Seen` registration, and stale nodes stay unbound.
        let codex = std::collections::BTreeMap::from([(
            "n1".to_owned(),
            std::sync::Arc::new(node(vec![endpoint(&x1, Harness::Codex)])),
        )]);
        assert_eq!(
            executor_binding(
                &codex,
                "n1",
                Some(&mirror("resolved", &x1, Some(EPOCH), Some(3)))
            ),
            Some(ExecutorBinding {
                endpoint: x1.clone(),
                state_epoch: EPOCH.to_owned(),
                incarnation: 3,
            })
        );
        let mut seen_codex = endpoint(&x1, Harness::Codex);
        seen_codex.descriptor.state = RegistrationState::Seen;
        let seen_only = std::collections::BTreeMap::from([(
            "n1".to_owned(),
            std::sync::Arc::new(node(vec![seen_codex])),
        )]);
        assert_eq!(
            executor_binding(
                &seen_only,
                "n1",
                Some(&mirror("resolved", &x1, Some(EPOCH), Some(3)))
            ),
            None
        );
        let fork_id = format!("{ID}~2@n1");
        let with_fork = std::collections::BTreeMap::from([(
            "n1".to_owned(),
            std::sync::Arc::new(node(vec![endpoint(&fork_id, Harness::Claude)])),
        )]);
        assert_eq!(
            executor_binding(
                &with_fork,
                "n1",
                Some(&mirror("resolved", &fork_id, Some(EPOCH), Some(3)))
            ),
            None
        );
        let mut stale_node = node(vec![endpoint(&x1, Harness::Claude)]);
        stale_node.status = Status::Stale;
        let stale_nodes =
            std::collections::BTreeMap::from([("n1".to_owned(), std::sync::Arc::new(stale_node))]);
        assert_eq!(
            executor_binding(
                &stale_nodes,
                "n1",
                Some(&mirror("resolved", &x1, Some(EPOCH), Some(3)))
            ),
            None
        );
        assert_eq!(
            executor_binding(
                &nodes,
                "n3",
                Some(&mirror(
                    "resolved",
                    &format!("{ID}@n3"),
                    Some(EPOCH),
                    Some(3)
                ))
            ),
            None
        );
    }

    #[test]
    fn resolve_matches_exactly_and_fails_closed() {
        let x = format!("{ID}@n1");
        let current = node(vec![endpoint(&x, Harness::Claude)]);
        assert_eq!(resolve(Some(&current), &target(&x)), Ok(x.clone()));
        assert_eq!(resolve(None, &target(&x)), Err("denied"));
        assert_eq!(
            resolve(Some(&current), &target(&x.to_uppercase())),
            Err("denied")
        );
        let mut stale = node(vec![endpoint(&x, Harness::Claude)]);
        stale.status = Status::Stale;
        assert_eq!(resolve(Some(&stale), &target(&x)), Err("denied"));
        for harness in [Harness::Codex, Harness::Agy] {
            let valid = node(vec![endpoint(&x, harness)]);
            assert_eq!(resolve(Some(&valid), &target(&x)), Ok(x.clone()));
        }
        // Unverified / non-registered Codex or unsupported/unknown/declared/service targets fail closed.
        let mut seen_codex = endpoint(&x, Harness::Codex);
        seen_codex.descriptor.state = RegistrationState::Seen;
        assert_eq!(
            resolve(Some(&node(vec![seen_codex])), &target(&x)),
            Err("denied")
        );
        let mut service_ep = endpoint(&x, Harness::Codex);
        service_ep.descriptor.kind = EndpointKind::Service;
        assert_eq!(
            resolve(Some(&node(vec![service_ep])), &target(&x)),
            Err("denied")
        );
        for harness in [
            Harness::Pi,
            Harness::Opencode,
            Harness::Hermes,
            Harness::Unknown,
            Harness::Declared("custom".into()),
        ] {
            let other = node(vec![endpoint(&x, harness)]);
            assert_eq!(resolve(Some(&other), &target(&x)), Err("denied"));
        }
        for (harness, id) in [
            (Harness::Claude, format!("{ID}~2@n1")),
            (Harness::Claude, format!("{ID}/child@n1")),
            (Harness::Opencode, format!("{ID}/ses_1@n1")),
            (Harness::Hermes, "20261216_002602_1ee3d4@n1".to_owned()),
            (Harness::Pi, "pi-non-uuid@n1".to_owned()),
        ] {
            let fork = node(vec![endpoint(&id, harness)]);
            assert_eq!(resolve(Some(&fork), &target(&id)), Err("denied"), "{id}");
        }
        let twice = node(vec![
            endpoint(&x, Harness::Claude),
            endpoint(&x, Harness::Claude),
        ]);
        assert_eq!(resolve(Some(&twice), &target(&x)), Err("denied"));
        for reason in [
            ActivityReason::Contradictory,
            ActivityReason::Unverified,
            ActivityReason::RegistryUnavailable,
            ActivityReason::IncarnationEnded,
            ActivityReason::EvidenceLost,
        ] {
            let mut uncertain = node(vec![endpoint(&x, Harness::Claude)]);
            let activity = uncertain.endpoints[0].activity.as_mut().unwrap();
            activity.state = ActivityState::Unknown;
            activity.reason = Some(reason);
            assert_eq!(resolve(Some(&uncertain), &target(&x)), Err("denied"));
        }
        let mut lagging = node(vec![endpoint(&x, Harness::Claude)]);
        lagging.endpoints[0].activity_stale = Some(true);
        assert_eq!(resolve(Some(&lagging), &target(&x)), Err("denied"));
        let mut moved = target(&x);
        moved.incarnation = 4;
        assert_eq!(resolve(Some(&current), &moved), Err("target_changed"));
        let mut moved = target(&x);
        moved.state_epoch = "f".repeat(32);
        assert_eq!(resolve(Some(&current), &moved), Err("target_changed"));
        let mut other_session = target(&x);
        other_session.selector = serde_json::from_value(
            json!({"kind":"execution","session_id":"exec-alpha","generation":3}),
        )
        .unwrap();
        assert_eq!(resolve(Some(&current), &other_session), Err("denied"));
        let mut same_session = target(&x);
        same_session.selector =
            serde_json::from_value(json!({"kind":"execution","session_id":ID,"generation":3}))
                .unwrap();
        assert_eq!(resolve(Some(&current), &same_session), Ok(x));
    }

    #[test]
    fn post_reads_the_daemon_answer() {
        let ok = b"HTTP/1.1 202 Accepted\r\ncontent-length: 57\r\n\r\n{\"message_id\":\"m1\",\"address\":\"a@n\",\"outcome\":\"delivered\"}";
        assert_eq!(
            answer_raw(ok),
            SendOutcome::Admitted {
                id: "m1".into(),
                address: "a@n".into()
            }
        );
        assert_eq!(
            answer_raw(b"HTTP/1.1 400 Bad Request\r\ncontent-length: 2\r\n\r\n{}"),
            SendOutcome::Refused("denied")
        );
        assert_eq!(
            answer_raw(b"HTTP/1.1 500 Oops\r\ncontent-length: 2\r\n\r\n{}"),
            SendOutcome::EffectUnknown
        );
        assert_eq!(answer_raw(b"HTTP/1.1 202"), SendOutcome::EffectUnknown);
        for refused in [400, 403, 404, 409, 410, 429] {
            assert_eq!(
                answer(Some(refused), b"{}"),
                SendOutcome::Refused("denied"),
                "{refused}"
            );
        }
        // A 413 can follow a stored message (a lost response body), so no unlisted 4xx refuses.
        for unknown in [401, 405, 408, 411, 413, 415, 422, 499] {
            assert_eq!(
                answer(Some(unknown), b"{}"),
                SendOutcome::EffectUnknown,
                "{unknown}"
            );
        }
        assert!(text_fits(&"x".repeat(MAX_TEXT_JSON_BYTES - 2)));
        assert!(!text_fits(&"x".repeat(MAX_TEXT_JSON_BYTES - 1)));
        assert!(!text_fits(&"\u{1}".repeat(MAX_TEXT_JSON_BYTES / 6 + 1)));
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            post(&dir.path().join("absent.sock"), "a@n", "t", "k"),
            SendOutcome::Refused("executor_unreachable")
        );
    }
}
