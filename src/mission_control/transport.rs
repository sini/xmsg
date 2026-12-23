use std::borrow::Cow;

use hyper::{header, Method, Request, StatusCode};
use serde::Serialize;
use sha2::{Digest, Sha256};

use super::admission::{self, Refusal, Route};
use super::authority::{Grants, Record, Scope};
use super::cursor::Partition;
use super::executor_wire::ExecutorView;
use super::hub::Snapshot;
use super::protocol::{Attention, Delta, Node, Projection};
use super::request;
use super::upstream::ReadHub;
use super::{response, Issuer, WebResponse};

const SNAPSHOT_PREFIX: &str = "/v1/mission-control/snapshot/";

#[derive(Serialize)]
pub(super) struct SnapshotMessage<'a> {
    pub(super) v: u8,
    pub(super) r#type: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) sub: Option<&'a str>,
    pub(super) part: u32,
    #[serde(rename = "final")]
    pub(super) final_part: bool,
    pub(super) stream_epoch: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) cursor: Option<&'a str>,
    pub(super) server_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) truncated: Option<bool>,
    pub(super) nodes: &'a [Node],
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) attention: Option<&'a [Attention]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) executor: Option<&'a super::executor_wire::ExecutorView>,
}

pub(super) fn grants(record: &Record) -> &[Scope] {
    match &record.grants {
        Grants::Owner => &[Scope::Fleet],
        Grants::Machine {
            scope, permissions, ..
        } => {
            if permissions.is_empty()
                || permissions.contains(&super::authority::Permission::Observe)
                || permissions.contains(&super::authority::Permission::ObserveFull)
            {
                scope
            } else {
                &[]
            }
        }
        Grants::Delegated { grant } => grant.read_scope.as_deref().unwrap_or_default(),
        Grants::Granted { scope, .. }
            if record
                .grants
                .has_permission(super::authority::Permission::Observe)
                || record
                    .grants
                    .has_permission(super::authority::Permission::ObserveFull) =>
        {
            scope
        }
        // Public roster scope arrives with the public projection; until then nothing.
        Grants::Granted { .. } | Grants::Community => &[],
    }
}

pub(super) fn project_executor_view(issuer: &Issuer, record: &Record, view: &mut ExecutorView) {
    if issuer.commands.is_remote(&view.node) {
        view.commands.retain(|verb| {
            verb == "decide"
                || issuer
                    .commands
                    .executor_command_allowed(record, verb, &view.node)
        });
    }
    view.allow_unsafe_launch = issuer
        .commands
        .executor_command_allowed(record, "dispatch", &view.node)
        && super::command::Commands::unsafe_launch_entitled(record, &view.node);
    let show_attach = record.class == super::authority::Class::Browser
        && matches!(record.grants, Grants::Owner)
        && matches!(
            view.available,
            super::executor_wire::ExecutorAvailability::Ok
        );
    let mut allowed_row = false;
    // Only a record that may answer a choice on this node sees one: its id, expiry and question
    // count. Viewers, the public observer and every other record get neither field.
    let may_choose = record.class != super::authority::Class::Community
        && issuer
            .commands
            .executor_command_allowed(record, "choose", &view.node);
    let may_decide = record.class != super::authority::Class::Community
        && issuer
            .commands
            .executor_command_allowed(record, "decide", &view.node);
    // Only the owner receives conversation bindings, revalidated against the current node record.
    let show_binding = matches!(record.grants, Grants::Owner);
    if show_binding {
        issuer.commands.bind_executor_view(view);
    }
    for session in &mut view.sessions {
        if !show_binding {
            session.binding = None;
        }
        if !show_attach {
            session.attach_command = None;
        }
        if !may_choose {
            session.pending_choice = None;
            session.last_choice = None;
        }
        if !may_decide {
            session.attention.last_decision = None;
        }
        if let Some(approval) = session.attention.pending_approval.as_mut() {
            if approval.action.is_some()
                && !action_allowed(
                    issuer,
                    record,
                    &view.node,
                    &session.session_id,
                    session.generation,
                )
            {
                approval.action = None;
            }
        }

        let Some(approval) = session
            .attention
            .pending_approval
            .as_mut()
            .filter(|approval| approval.approval_ref.is_some())
        else {
            continue;
        };
        if issuer.decide_allowed(
            record,
            &view.node,
            Some((&session.session_id, session.generation)),
        ) {
            allowed_row = true;
        } else {
            approval.approval_ref = None;
        }
    }
    view.commands.retain(|verb| {
        verb != "decide" || allowed_row || issuer.decide_allowed(record, &view.node, None)
    });
}

/// The action summary goes to the owner and to those who may decide that approval.
fn action_allowed(
    issuer: &Issuer,
    record: &Record,
    node: &str,
    session_id: &str,
    generation: u64,
) -> bool {
    matches!(record.grants, Grants::Owner)
        || issuer.decide_allowed(record, node, Some((session_id, generation)))
}

pub(super) fn project_executor_delta<'a>(
    issuer: &Issuer,
    record: &Record,
    delta: &'a Delta,
) -> Cow<'a, Delta> {
    let Delta::ExecutorChanged { view } = delta else {
        return Cow::Borrowed(delta);
    };
    let mut view = view.clone();
    project_executor_view(issuer, record, &mut view);
    Cow::Owned(Delta::ExecutorChanged { view })
}

pub(super) fn partition(scope: &Scope, record: &Record) -> Result<Partition, Refusal> {
    partition_for_client(scope, record, &[])
}

pub(super) fn partition_for_client(
    scope: &Scope,
    record: &Record,
    attention: &[&str],
) -> Result<Partition, Refusal> {
    // A changed attention vocabulary needs a snapshot even when no items changed.
    let bytes = if *scope == Scope::Attention && !attention.is_empty() {
        serde_json::to_vec(&(scope, attention))
    } else {
        serde_json::to_vec(scope)
    }
    .map_err(|_| Refusal::UNAVAILABLE)?;
    let partition = Partition::new(
        &bytes,
        record.record_id.as_bytes(),
        record.policy_generation,
    );
    Ok(if record.grants.is_coarse_projection(record.class) {
        partition.for_viewer()
    } else {
        partition
    })
}

pub(crate) fn is_snapshot(path: &str) -> bool {
    path.starts_with(SNAPSHOT_PREFIX)
}

pub(crate) async fn snapshot(
    issuer: &Issuer,
    hub: &ReadHub,
    request: Request<hyper::body::Incoming>,
) -> WebResponse {
    let head = request.method() == Method::HEAD;
    let result = snapshot_response(issuer, hub, request).await;
    let result = result.unwrap_or_else(error);
    if head {
        let (parts, _) = result.into_parts();
        WebResponse::from_parts(parts, http_body_util::Full::default())
    } else {
        result
    }
}

async fn snapshot_response(
    issuer: &Issuer,
    hub: &ReadHub,
    request: Request<hyper::body::Incoming>,
) -> Result<WebResponse, Refusal> {
    if !matches!(*request.method(), Method::GET | Method::HEAD) || request.uri().query().is_some() {
        return Err(Refusal::INVALID);
    }
    let path = request
        .uri()
        .path()
        .strip_prefix(SNAPSHOT_PREFIX)
        .ok_or(Refusal::INVALID)?;
    let scope = parse_scope(path)?;
    let record = admission::authenticate(issuer, Route::Snapshot, request.headers()).await?;
    let _slot = hub.budgets.take(
        &record,
        super::budgets::Mode::Snapshot,
        &issuer.config.session_limits,
    )?;
    let grants = grants(&record);
    if grants.is_empty() {
        return Err(Refusal::FORBIDDEN);
    }
    let masked = issuer.authority.masked_nodes()?;
    let projection = Projection {
        reply_transport_ids: false,
        endpoint_pages: false,
        endpoint_custom_title: false,
        endpoint_session_metadata: false,
        transcript_grant: false,
        viewer: record.grants.is_coarse_projection(record.class),
        scope: &scope,
        grants,
        masked: &|node| masked.contains(node),
        activity: true,
    };
    let (mut snapshot, epoch) = hub
        .snapshot(&projection)
        .map_err(|_| Refusal::UNAVAILABLE)?
        .ok_or(Refusal::NOT_FOUND)?;
    if let Some(view) = &mut snapshot.executor {
        project_executor_view(issuer, &record, view);
    }
    let audit_record = record.clone();
    let audit_scope = scope.clone();
    issuer
        .run_authority(move |authority| {
            authority.audit_grant_use(&audit_record, "grant_snapshot", Some(&audit_scope))
        })
        .await?;
    let key = partition(&scope, &record)?;
    let cursor = hub
        .cursor(snapshot.watermark, &key)
        .map_err(|_| Refusal::UNAVAILABLE)?;
    let digest = Sha256::digest(cursor.as_bytes());
    let etag = format!("\"{}\"", hex::encode(digest));
    let mut tags = request.headers().get_all(header::IF_NONE_MATCH).iter();
    let unchanged = tags
        .next()
        .is_some_and(|tag| tag.as_bytes() == etag.as_bytes())
        && tags.next().is_none();
    let mut result = if unchanged {
        response(StatusCode::NOT_MODIFIED, "application/json", "")
    } else {
        let body = encode_snapshot(
            &snapshot,
            &epoch,
            &cursor,
            issuer.config.session_limits.snapshot_max_bytes,
        )?;
        #[cfg(test)]
        if let Some(delay) = hub.snapshot_hold() {
            tokio::time::sleep(delay).await;
        }
        response(StatusCode::OK, "application/json", body)
    };
    result.headers_mut().insert(
        header::ETAG,
        header::HeaderValue::from_str(&etag).map_err(|_| Refusal::UNAVAILABLE)?,
    );
    Ok(result)
}

pub(super) fn encode_snapshot(
    snapshot: &Snapshot,
    epoch: &str,
    cursor: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, Refusal> {
    let stamp = crate::storage::now_epoch_secs().saturating_mul(1000);
    let render = |nodes: usize, attention: Option<usize>, truncated: bool| {
        serde_json::to_vec(&SnapshotMessage {
            v: 1,
            r#type: "snapshot",
            sub: None,
            part: 0,
            final_part: true,
            stream_epoch: epoch,
            cursor: Some(cursor),
            server_at: stamp,
            truncated: Some(truncated),
            nodes: &snapshot.nodes[..nodes],
            attention: snapshot
                .attention
                .as_ref()
                .zip(attention)
                .map(|(items, count)| &items[..count]),
            executor: snapshot.executor.as_ref(),
        })
        .map_err(|_| Refusal::UNAVAILABLE)
    };
    let nodes = snapshot.nodes.len();
    let attention = snapshot.attention.as_ref().map(Vec::len);
    let whole = render(nodes, attention, false)?;
    if whole.len() <= max_bytes {
        return Ok(whole);
    }
    let (mut low, mut high) = (0, attention.unwrap_or(nodes));
    let mut best = render(0, attention.map(|_| 0), true)?;
    if best.len() > max_bytes {
        return Err(Refusal::UNAVAILABLE);
    }
    while low < high {
        let count = low + (high - low).div_ceil(2);
        let candidate = render(
            if attention.is_some() { 0 } else { count },
            attention.map(|_| count),
            true,
        )?;
        if candidate.len() > max_bytes {
            high = count - 1;
        } else {
            low = count;
            best = candidate;
        }
    }
    Ok(best)
}

pub(super) fn parse_scope(value: &str) -> Result<Scope, Refusal> {
    let scope = match value {
        "fleet" => Scope::Fleet,
        "attention" => Scope::Attention,
        _ => {
            let mut segments = value.split('/');
            match (
                segments.next(),
                segments.next(),
                segments.next(),
                segments.next(),
            ) {
                (Some("node"), Some(node), None, None) => Scope::Node {
                    node: node.to_owned(),
                },
                (Some("executor"), Some(node), None, None) => Scope::Executor {
                    node: node.to_owned(),
                },
                (Some("session"), Some(node), Some(endpoint), None) => Scope::Session {
                    node: node.to_owned(),
                    endpoint: decode_segment(endpoint)?,
                },
                _ => return Err(Refusal::INVALID),
            }
        }
    };
    if !request::valid_scope(&scope) {
        return Err(Refusal::INVALID);
    }
    Ok(scope)
}

fn decode_segment(value: &str) -> Result<String, Refusal> {
    if value.len() > 3 * 512 {
        return Err(Refusal::INVALID);
    }
    let mut bytes = value.bytes();
    let mut output = Vec::new();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let hi = bytes
                .next()
                .and_then(|b| (b as char).to_digit(16))
                .ok_or(Refusal::INVALID)?;
            let lo = bytes
                .next()
                .and_then(|b| (b as char).to_digit(16))
                .ok_or(Refusal::INVALID)?;
            output.push(((hi << 4) | lo) as u8);
        } else {
            output.push(byte);
        }
    }
    String::from_utf8(output).map_err(|_| Refusal::INVALID)
}

pub(super) fn error(refusal: Refusal) -> WebResponse {
    let body =
        serde_json::json!({"v":1,"type":"error","code":refusal.code,"fatal":true}).to_string();
    let mut response = response(refusal.status, "application/json", body);
    if refusal == Refusal::RATE_LIMIT {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, header::HeaderValue::from_static("60"));
    }
    response
}

pub(crate) fn busy() -> WebResponse {
    error(Refusal::UNAVAILABLE)
}

#[cfg(test)]
mod decision_tests {
    use super::*;
    use crate::enroll_oidc::signed_fixture::Fixture;
    use crate::mission_control::authority::{Class, Permission};
    use crate::mission_control::executor_wire::ExecutorConfig;
    use crate::mission_control::tests::{config, issuer_with_config, transport_owner_records};
    use serde_json::json;

    #[tokio::test]
    async fn g3_only_a_scoped_browser_approver_receives_a_decision_reference() {
        let now = crate::storage::now_epoch_secs();
        let oidc = Fixture::new_at(now).await;
        let directory = tempfile::tempdir().unwrap();
        let mut settings = config(&oidc.issuer());
        settings.executor = Some(ExecutorConfig {
            lifecycle_socket: directory.path().join("lifecycle.sock"),
            node: "fixture.node".into(),
            observe: true,
            commands: vec!["decide".into(), "stop".into()],
            poll_ms: 5_000,
            approval_socket: Some(directory.path().join("approval.sock")),
            approval_credential_file: Some(directory.path().join("approval.credential")),
        });
        let issuer = issuer_with_config(&oidc, &directory, false, settings).await;
        let (owner, native_owner, delegated) = transport_owner_records(&issuer, &oidc.issuer());
        let (record, delegated) = (owner.record, delegated.record);
        let now = crate::storage::now_epoch_secs();
        let command = "tmux -S /private-owner-socket attach -t fixture";
        let session = |id: &str| {
            json!({
                "backend":"tmux","attach_command":command,
                "session_id":id,"generation":2,"team_id":"fixture-team",
                "harness":"claude","repo_identity":"fixture-repo","base_revision":"a".repeat(40),
                "state":"awaiting_approval","ready":true,"address":format!("{id}@fixture.node"), "observed_at":now*1000,
                "attention":{"state":"awaiting_approval","stop_reason":null,"not_supported":[],
                             "refused_permissions":0,
                             "pending_approval":{"tool_label":"execute","expires_at":now+30,"approval_ref":id}},
            })
        };
        let mut view: ExecutorView = serde_json::from_value(json!({
            "node":"fixture.node","delivery":"live","observed_at":now*1000,
            "available":{"state":"ok"},"truncated":false,
            "sessions":[session("in-scope"), session("outside")],"templates":[],
        }))
        .unwrap();
        issuer.observe_executor(&mut view);

        let approval_refs = |view: &ExecutorView| {
            view.sessions
                .iter()
                .map(|row| {
                    row.attention
                        .pending_approval
                        .as_ref()
                        .unwrap()
                        .approval_ref
                        .clone()
                })
                .collect::<Vec<_>>()
        };

        let mut approver = record.clone();
        approver.grants = Grants::Granted {
            preset: None,
            permissions: vec![Permission::Approve],
            scope: vec![Scope::Session {
                node: "fixture.node".into(),
                endpoint: "in-scope@fixture.node".into(),
            }],
            grant_name: "approve-one".into(),
        };
        let original = Delta::ExecutorChanged { view: view.clone() };
        let projected = project_executor_delta(&issuer, &approver, &original);
        let Delta::ExecutorChanged { view: scoped } = projected.as_ref() else {
            unreachable!()
        };
        assert_eq!(approval_refs(scoped), [Some("in-scope".into()), None]);
        assert!(scoped.commands.iter().any(|verb| verb == "decide"));
        assert!(!serde_json::to_string(scoped)
            .unwrap()
            .contains("private-owner-socket"));

        let mut operator = record.clone();
        operator.grants = Grants::Granted {
            preset: None,
            permissions: vec![Permission::Operate],
            scope: vec![Scope::Fleet],
            grant_name: "operate-only".into(),
        };
        let mut native = approver.clone();
        native.class = Class::Native;
        let mut machine = approver.clone();
        machine.class = Class::Machine;
        let mut viewer = record.clone();
        viewer.class = Class::Viewer;
        let mut machine_owner = record.clone();
        machine_owner.class = Class::Machine;
        for unauthorized in [
            &operator,
            &native,
            &delegated,
            &machine,
            &viewer,
            &native_owner.record,
            &machine_owner,
        ] {
            let mut projected = view.clone();
            project_executor_view(&issuer, unauthorized, &mut projected);
            assert_eq!(approval_refs(&projected), [None, None]);
            assert!(!projected.commands.iter().any(|verb| verb == "decide"));
            assert!(
                projected
                    .sessions
                    .iter()
                    .all(|row| row.attach_command.is_none()),
                "{:?} received an attach command",
                unauthorized.class
            );
            assert!(!serde_json::to_string(&project_executor_delta(
                &issuer,
                unauthorized,
                &original
            ))
            .unwrap()
            .contains("private-owner-socket"));
        }

        let mut owner_view = view.clone();
        project_executor_view(&issuer, &record, &mut owner_view);
        assert_eq!(approval_refs(&owner_view), approval_refs(&view));
        assert_eq!(
            owner_view.sessions[0].attach_command.as_deref(),
            Some(command)
        );
        assert!(project_executor_delta(&issuer, &record, &original)
            .history_nodes()
            .any(|node| node == "fixture.node"));
        owner_view.available = super::super::executor_wire::ExecutorAvailability::Unreachable;
        project_executor_view(&issuer, &record, &mut owner_view);
        assert!(owner_view
            .sessions
            .iter()
            .all(|row| row.attach_command.is_none()));
    }

    /// C4b: the action summary reaches only the owner and those who may decide that approval.
    #[tokio::test]
    async fn c4b_action_is_stripped_for_records_without_decide_authority() {
        let now = crate::storage::now_epoch_secs();
        let oidc = Fixture::new_at(now).await;
        let directory = tempfile::tempdir().unwrap();
        let mut settings = config(&oidc.issuer());
        settings.executor = Some(ExecutorConfig {
            lifecycle_socket: directory.path().join("lifecycle.sock"),
            node: "fixture.node".into(),
            observe: true,
            commands: vec!["decide".into()],
            poll_ms: 5_000,
            approval_socket: Some(directory.path().join("approval.sock")),
            approval_credential_file: Some(directory.path().join("approval.credential")),
        });
        let issuer = issuer_with_config(&oidc, &directory, false, settings).await;
        let (owner, _, _) = transport_owner_records(&issuer, &oidc.issuer());
        let owner = owner.record;
        let session = |id: &str| {
            json!({
                "session_id":id,"generation":2,"team_id":"fixture-team",
                "harness":"claude","repo_identity":"fixture-repo","base_revision":"a".repeat(40),
                "state":"awaiting_approval","ready":true,"address":format!("{id}@fixture.node"),
                "observed_at":now*1000,
                "attention":{"state":"awaiting_approval","stop_reason":null,"not_supported":[],
                             "refused_permissions":0,
                             "pending_approval":{"tool_label":"execute","expires_at":now+30,
                                                 "approval_ref":id,
                                                 "action":{"subject":"curl","more":2}}},
            })
        };
        let parsed = serde_json::from_value::<ExecutorView>(json!({
            "node":"fixture.node","delivery":"live","observed_at":now*1000,
            "available":{"state":"ok"},"truncated":false,
            "sessions":[session("in-scope"), session("outside")],"templates":[],
        }));
        assert!(
            parsed.is_ok(),
            "the view mirror refused action: {:?}",
            parsed.err()
        );
        let mut view = parsed.unwrap();
        issuer.observe_executor(&mut view);
        let action_keys = |record: &Record| {
            let mut projected = view.clone();
            project_executor_view(&issuer, record, &mut projected);
            let original = Delta::ExecutorChanged { view: view.clone() };
            let delta = project_executor_delta(&issuer, record, &original);
            let frames = [
                serde_json::to_string(&projected).unwrap(),
                serde_json::to_string(delta.as_ref()).unwrap(),
            ];
            frames
                .iter()
                .map(|frame| frame.matches("\"action\"").count())
                .collect::<Vec<_>>()
        };
        let mut granted = owner.clone();
        granted.grants = Grants::Granted {
            preset: None,
            permissions: vec![Permission::Observe, Permission::ExecutorObserve],
            scope: vec![Scope::Executor {
                node: "fixture.node".into(),
            }],
            grant_name: "executor-observer".into(),
        };
        assert!(granted.grants.allows_executor_node("fixture.node"));
        let mut approver = owner.clone();
        approver.grants = Grants::Granted {
            preset: None,
            permissions: vec![Permission::Approve],
            scope: vec![Scope::Session {
                node: "fixture.node".into(),
                endpoint: "in-scope@fixture.node".into(),
            }],
            grant_name: "approve-one".into(),
        };
        assert_eq!(
            action_keys(&granted),
            [0, 0],
            "a granted record without decide read action"
        );
        assert_eq!(action_keys(&owner), [2, 2], "the owner lost action");
        assert_eq!(
            action_keys(&approver),
            [1, 1],
            "the scoped approver's row lost action"
        );
    }

    /// ExecutorSessionRow.binding is owner-only across both initial snapshots and deltas;
    /// executor-only records must never receive `binding`.
    #[tokio::test]
    async fn c9_binding_is_owner_only_in_snapshot_and_delta() {
        let now = crate::storage::now_epoch_secs();
        let oidc = Fixture::new_at(now).await;
        let directory = tempfile::tempdir().unwrap();
        let mut settings = config(&oidc.issuer());
        settings.executor = Some(ExecutorConfig {
            lifecycle_socket: directory.path().join("lifecycle.sock"),
            node: "fixture.node".into(),
            observe: true,
            commands: vec!["decide".into()],
            poll_ms: 5_000,
            approval_socket: Some(directory.path().join("approval.sock")),
            approval_credential_file: Some(directory.path().join("approval.credential")),
        });
        let issuer = issuer_with_config(&oidc, &directory, false, settings).await;
        let (owner, _, _) = transport_owner_records(&issuer, &oidc.issuer());
        let owner = owner.record;
        let mut exec_only = owner.clone();
        exec_only.grants = Grants::Granted {
            preset: None,
            permissions: vec![Permission::Observe, Permission::ExecutorObserve],
            scope: vec![Scope::Executor {
                node: "fixture.node".into(),
            }],
            grant_name: "executor-observer".into(),
        };

        let view: ExecutorView = serde_json::from_value(json!({
            "node":"fixture.node","delivery":"live","observed_at":now*1000,
            "available":{"state":"ok"},"truncated":false,"templates":[],
            "sessions":[{
                "session_id":"s-1","generation":1,"team_id":"fixture-team",
                "harness":"claude","repo_identity":"fixture-repo","base_revision":"a".repeat(40),
                "state":"working","ready":true,"address":null,"observed_at":now*1000,
                "attention":{"state":"working","stop_reason":null,"not_supported":[],
                    "refused_permissions":0},
                "binding":{"endpoint":"0199cecf-0123-7000-8000-000000000123@fixture.node",
                    "state_epoch":"0a1b2c3d4e5f60718293a4b5c6d7e8f9","incarnation":3}
            }]
        }))
        .unwrap();
        assert!(view.sessions[0].binding.is_some());

        let mut owner_view = view.clone();
        project_executor_view(&issuer, &owner, &mut owner_view);
        assert!(owner_view.sessions[0].binding.is_some());

        let mut exec_view = view.clone();
        project_executor_view(&issuer, &exec_only, &mut exec_view);
        assert!(exec_view.sessions[0].binding.is_none());

        let original = Delta::ExecutorChanged { view: view.clone() };
        let owner_delta = project_executor_delta(&issuer, &owner, &original);
        assert!(serde_json::to_string(owner_delta.as_ref())
            .unwrap()
            .contains("\"binding\""));
        let exec_delta = project_executor_delta(&issuer, &exec_only, &original);
        assert!(!serde_json::to_string(exec_delta.as_ref())
            .unwrap()
            .contains("\"binding\""));
    }
}
