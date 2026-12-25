use sha2::{Digest, Sha256};

use super::protocol::{ActivityAuthority, Attention, AttentionDetail, AttentionKind, Node, Status};
use crate::activity::{ActivityDescriptor, ActivityState, BlockKind};

pub(super) struct ObservedCondition {
    pub status_since: i64,
    pub coverage_since: i64,
    pub unreachable: bool,
}

fn item(
    node: &Node,
    kind: AttentionKind,
    endpoint: Option<&str>,
    activity: Option<&ActivityDescriptor>,
    since: i64,
    unknown_loss: Option<bool>,
) -> Attention {
    let identity = serde_json::to_vec(&(
        kind,
        &node.node,
        endpoint,
        activity.map(|a| &a.state_epoch),
        activity.map(|a| a.incarnation),
        activity.and_then(|a| a.block),
    ))
    .expect("attention identity is JSON serializable");
    let digest = Sha256::digest(identity);
    Attention {
        id: format!("att_{}", hex::encode(&digest[..16])),
        kind,
        node: node.node.clone(),
        endpoint: endpoint.map(str::to_owned),
        since,
        detail: AttentionDetail {
            reason: activity.and_then(|a| a.reason),
            unknown_loss,
            delivery: node.delivery,
            label: None,
            message_id: None,
            sender: None,
        },
    }
}

pub(super) fn derive(node: &Node, condition: &ObservedCondition) -> Vec<Attention> {
    if node.status == Status::RemovedRetained {
        return Vec::new();
    }
    let mut items = Vec::new();
    let node_condition = if node.status == Status::Denied {
        Some(AttentionKind::NodeDenied)
    } else if condition.unreachable {
        Some(AttentionKind::NodeUnreachable)
    } else if node.status == Status::Stale {
        Some(AttentionKind::NodeStale)
    } else {
        None
    };
    if let Some(kind) = node_condition {
        items.push(item(node, kind, None, None, condition.status_since, None));
    }
    if node.history_hidden || node.status == Status::Denied {
        return items;
    }
    let unknown_loss = node.source_gaps.iter().any(|gap| gap.unknown_loss);
    if unknown_loss
        || node.endpoints_truncated
        || node.activity_authority == Some(ActivityAuthority::Incomplete)
    {
        items.push(item(
            node,
            AttentionKind::CoverageGap,
            None,
            None,
            condition.coverage_since,
            Some(unknown_loss),
        ));
    }
    if matches!(node.status, Status::Stale) || condition.unreachable {
        return items;
    }
    for endpoint in &node.endpoints {
        let Some(activity) = endpoint.activity.as_ref().filter(|activity| {
            activity.state == ActivityState::Blocked
                && endpoint.activity_stale != Some(true)
                && activity.is_valid()
        }) else {
            continue;
        };
        let kind = match activity.block.expect("valid blocked activity has a block") {
            BlockKind::Input => AttentionKind::BlockedInput,
            BlockKind::Permission => AttentionKind::BlockedPermission,
            BlockKind::ToolsDenied => AttentionKind::ToolsDenied,
        };
        items.push(item(
            node,
            kind,
            Some(&endpoint.descriptor.id),
            Some(activity),
            activity.changed_at.saturating_mul(1000),
            None,
        ));
    }
    for alert in &node.no_listener_alerts {
        let identity = serde_json::to_vec(&(
            AttentionKind::NoListener,
            &node.node,
            &alert.label,
            &alert.message_id,
        ))
        .expect("attention identity is JSON serializable");
        let digest = Sha256::digest(identity);
        items.push(Attention {
            id: format!("att_{}", hex::encode(&digest[..16])),
            kind: AttentionKind::NoListener,
            node: node.node.clone(),
            endpoint: None,
            since: alert.created_at.saturating_mul(1000),
            detail: AttentionDetail {
                reason: None,
                unknown_loss: None,
                delivery: node.delivery,
                label: Some(alert.label.clone()),
                message_id: Some(alert.message_id.clone()),
                sender: Some(alert.sender.clone()),
            },
        });
    }
    items
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::activity::hook::normalize_hook_payload;
    use crate::activity::{
        ActivityEngine, ActivityFrame, ActivityHarness, BindingOutcome, OwnerProof, OwnerResolver,
        ProofFlags,
    };
    use crate::mission_control::protocol::{Delivery, Endpoint};
    use crate::observe_export::{EndpointDescriptor, EndpointKind, Harness, RegistrationState};

    fn fixture_node(status: Status) -> Node {
        Node {
            node: "laptop".into(),
            status,
            delivery: Delivery::Delayed,
            last_success_at: None,
            last_source_at: None,
            via_hub: None,
            history_hidden: false,
            last_activity_at: None,
            activity_authority: None,
            endpoints: vec![],
            endpoints_truncated: false,
            exchanges: vec![],
            source_gaps: vec![],
            no_listener_alerts: vec![],
        }
    }

    #[test]
    fn unreachable_takes_precedence_and_ids_survive_new_clock_observations() {
        let node = fixture_node(Status::Stale);
        let mut condition = ObservedCondition {
            status_since: 10,
            coverage_since: 10,
            unreachable: true,
        };
        let first = derive(&node, &condition);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].kind, AttentionKind::NodeUnreachable);
        condition.status_since = 200;
        let second = derive(&node, &condition);
        assert_eq!(first[0].id, second[0].id);
        assert_eq!(
            derive(
                &Node {
                    status: Status::RemovedRetained,
                    ..node
                },
                &condition
            ),
            []
        );
    }

    #[test]
    fn vr6_requests_include_only_current_permission_and_input_blocks() {
        struct VerifiedClaude;
        const OWNER: OwnerProof = OwnerProof {
            pid: 123,
            started_at: 456,
        };
        impl OwnerResolver for VerifiedClaude {
            fn resolve(&self, _: &rusqlite::Connection, frame: &ActivityFrame) -> BindingOutcome {
                assert_eq!(frame.session, "claude");
                BindingOutcome::Verified {
                    address: "claude".into(),
                    incarnation: 1,
                    owner: OWNER,
                    has_pending_wake: false,
                }
            }

            fn is_owner_live(&self, owner: OwnerProof) -> bool {
                owner == OWNER
            }
        }

        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        crate::storage::init_db(&db).unwrap();
        let clock = tokio::time::Instant::now();
        let (mut reducer, _, _) = ActivityEngine::load_or_init(
            &mut db,
            true,
            ProofFlags {
                correlated_mode: true,
                ..ProofFlags::default()
            },
            &VerifiedClaude,
            100,
            clock,
        )
        .unwrap();

        let mut node = fixture_node(Status::Healthy);
        let condition = ObservedCondition {
            status_since: 100_000,
            coverage_since: 100_000,
            unreachable: false,
        };
        node.endpoints.push(Endpoint {
            descriptor: EndpointDescriptor {
                label_source: None,
                label_revision: None,
                label_shadowed: None,
                label_witness: None,
                transcript_page: None,
                id: "claude@laptop".into(),
                node: "laptop".into(),
                kind: EndpointKind::Instance,
                harness: Harness::Claude,
                state: RegistrationState::Registered,
                source_at: None,
                label: None,
                custom_title: None,
                summary_title: None,
                model: None,
                effort: None,
                terminal: None,
                started_at: None,
                last_active_at: None,
                context: None,
                activity: None,
            },
            activity: None,
            activity_stale: Some(false),
        });

        let mut ingest = |payload: &[u8], seconds| {
            let frame = normalize_hook_payload(ActivityHarness::Claude, payload, true, Some(OWNER));
            frame.and_then(|frame| {
                reducer
                    .ingest(&mut db, &frame, &VerifiedClaude, seconds, clock)
                    .unwrap()
                    .map(|transition| transition.descriptor)
            })
        };
        let background = ingest(
            br#"{"hook_event_name":"Stop","session_id":"claude","background_tasks":[{"status":"running"}],"session_crons":[{"id":"later"}]}"#,
            101,
        )
        .expect("background/wake hook must reach the reducer");
        assert!(matches!(
            background.state,
            ActivityState::Working | ActivityState::Idle
        ));
        node.endpoints[0].activity = Some(background);
        assert!(
            derive(&node, &condition).is_empty(),
            "background work created a request"
        );

        assert!(
            ingest(
                br#"{"hook_event_name":"Notification","session_id":"claude","notification_type":"idle_prompt"}"#,
                102,
            )
            .is_none(),
            "idle notification reached the activity projection"
        );
        assert!(derive(&node, &condition).is_empty());

        node.endpoints[0].activity = Some(
            ingest(
                br#"{"hook_event_name":"PermissionRequest","session_id":"claude","tool_name":"Bash","tool_use_id":"shell-1"}"#,
                103,
            )
            .unwrap(),
        );
        let permission = derive(&node, &condition);
        assert_eq!(permission.len(), 1);
        assert_eq!(permission[0].kind, AttentionKind::BlockedPermission);

        let mut input = node.endpoints[0].clone();
        input.descriptor.id = "input@laptop".into();
        input.activity = Some(
            ingest(
                br#"{"hook_event_name":"PermissionRequest","session_id":"claude","tool_name":"AskUserQuestion","tool_use_id":"ask-1"}"#,
                104,
            )
            .unwrap(),
        );
        let mut stale = node.endpoints[0].clone();
        stale.descriptor.id = "stale@laptop".into();
        stale.activity_stale = Some(true);
        node.endpoints.extend([input, stale]);

        let requests = derive(&node, &condition);
        assert_eq!(
            requests.iter().map(|item| item.kind).collect::<Vec<_>>(),
            [
                AttentionKind::BlockedPermission,
                AttentionKind::BlockedInput
            ]
        );

        assert!(ingest(
            br#"{"hook_event_name":"PostToolUse","session_id":"claude","tool_use_id":"unrelated"}"#,
            105,
        )
        .is_none());
        assert!(ingest(
            br#"{"hook_event_name":"PostToolUse","session_id":"claude","tool_use_id":"shell-1"}"#,
            106,
        ).is_none(), "another prompt still waits");
        node.endpoints[0].activity = Some(
            ingest(
                br#"{"hook_event_name":"PostToolUse","session_id":"claude","tool_use_id":"ask-1"}"#,
                107,
            )
            .unwrap(),
        );
        node.endpoints.truncate(1);
        assert!(derive(&node, &condition).is_empty());

        node.endpoints[0].activity = Some(ingest(
            br#"{"hook_event_name":"PermissionRequest","session_id":"claude","tool_name":"Bash","tool_use_id":"denied"}"#,
            108,
        ).unwrap());
        node.endpoints[0].activity = Some(ingest(
            br#"{"hook_event_name":"PermissionDenied","session_id":"claude","tool_use_id":"denied"}"#,
            109,
        ).unwrap());
        assert!(derive(&node, &condition).is_empty());

        node.endpoints[0].activity = Some(ingest(
            br#"{"hook_event_name":"PermissionRequest","session_id":"claude","tool_name":"Bash","tool_use_id":"resolved-in-terminal","prompt_id":"turn-1"}"#,
            110,
        ).unwrap());
        assert!(ingest(
            br#"{"hook_event_name":"PreToolUse","session_id":"claude","tool_use_id":"unrelated","prompt_id":"turn-2"}"#,
            111,
        ).is_none());
        assert!(ingest(
            br#"{"hook_event_name":"SubagentStop","session_id":"claude","agent_id":"unrelated-child"}"#,
            111,
        ).is_none());
        let checked = reducer.rows["claude"].clone();
        let project = tempfile::tempdir().unwrap();
        let directory = project.path().canonicalize().unwrap();
        let session = "00000000-0000-4000-8000-000000000001";
        let row = serde_json::json!({
            "type":"user","sessionId":session,"timestamp":"1970-01-01T00:01:51Z",
            "message":{"role":"user","content":[
                {"type":"text","text":"resolved-in-terminal"},
                {"type":"tool_result","tool_use_id":"unrelated"}
            ]}
        });
        let path = directory.join(format!("{session}.jsonl"));
        std::fs::write(&path, format!("{row}\n")).unwrap();
        let scan = || {
            crate::claude_transcript::permission_results(
                &directory,
                session,
                &checked.open_correlations,
                checked.changed_at,
            )
            .unwrap()
        };
        assert!(scan().is_empty());
        let mut result = row.clone();
        result["message"]["content"][1]["tool_use_id"] = "resolved-in-terminal".into();
        result["isSidechain"] = true.into();
        std::fs::write(&path, format!("{row}\n{result}\n")).unwrap();
        assert!(scan().is_empty());
        result["isSidechain"] = false.into();
        std::fs::write(&path, format!("{row}\n{result}\n")).unwrap();
        let found = scan();
        assert_eq!(found, ["resolved-in-terminal"]);
        node.endpoints[0].activity = Some(
            reducer
                .apply_claude_tail_resolution(&mut db, &checked, &found, 111, clock)
                .unwrap()
                .unwrap()
                .descriptor,
        );
        assert!(derive(&node, &condition).is_empty());

        let mut ingest = |payload: &[u8], seconds| {
            normalize_hook_payload(ActivityHarness::Claude, payload, true, Some(OWNER))
                .and_then(|frame| {
                    reducer
                        .ingest(&mut db, &frame, &VerifiedClaude, seconds, clock)
                        .unwrap()
                })
                .map(|transition| transition.descriptor)
        };
        ingest(
            br#"{"hook_event_name":"PermissionRequest","session_id":"claude","tool_name":"Bash","tool_use_id":"waiting","prompt_id":"turn-1"}"#,
            112,
        ).unwrap();
        node.endpoints[0].activity = Some(ingest(
            br#"{"hook_event_name":"PreToolUse","session_id":"claude","tool_use_id":"later","prompt_id":"turn-1"}"#,
            113,
        ).unwrap());
        assert!(derive(&node, &condition).is_empty());
        ingest(
            br#"{"hook_event_name":"PermissionRequest","session_id":"claude","tool_name":"Bash","tool_use_id":"cancelled"}"#,
            114,
        ).unwrap();
        node.endpoints[0].activity = Some(
            ingest(
                br#"{"hook_event_name":"Stop","session_id":"claude","background_tasks":[]}"#,
                115,
            )
            .unwrap(),
        );
        assert!(derive(&node, &condition).is_empty());
        node.endpoints[0].activity = Some(ingest(
            br#"{"hook_event_name":"PermissionRequest","session_id":"claude","tool_name":"Bash","tool_use_id":"never-cleared"}"#,
            116,
        ).unwrap());
        let limit = crate::activity::model::ACTIVITY_STALE_BLOCKED_SECS;
        let age = |reducer: &mut ActivityEngine, db: &mut rusqlite::Connection, seconds| {
            reducer
                .tick_aging(
                    db,
                    &VerifiedClaude,
                    116 + seconds as i64,
                    clock + std::time::Duration::from_secs(seconds),
                )
                .unwrap()
        };
        assert!(age(&mut reducer, &mut db, limit - 1).is_empty());
        assert_eq!(derive(&node, &condition).len(), 1);
        node.endpoints[0].activity =
            Some(age(&mut reducer, &mut db, limit).pop().unwrap().descriptor);
        assert_eq!(
            node.endpoints[0].activity.as_ref().unwrap().reason,
            Some(crate::activity::ActivityReason::Aged)
        );
        assert!(derive(&node, &condition).is_empty());

        node.history_hidden = true;
        let unreachable = ObservedCondition {
            unreachable: true,
            ..condition
        };
        let coverage = derive(&node, &unreachable);
        assert_eq!(coverage.len(), 1);
        assert_eq!(coverage[0].kind, AttentionKind::NodeUnreachable);
    }

    #[test]
    fn no_listener_alert_raises_owner_attention_and_clears_when_holder_returns() {
        use crate::mission_control::authority::Scope;
        use crate::mission_control::hub::Hub;
        use crate::mission_control::protocol::{Delta, Projection};
        use crate::observe_export::NoListenerAlert;

        let mut hub = Hub::new(crate::mission_control::hub::ReplayLimits {
            events: 100,
            bytes: 1024 * 1024,
            window: std::time::Duration::from_secs(3600),
            queue_bytes: 1024 * 1024,
            queue_messages: 100,
        })
        .unwrap();
        let now = std::time::Instant::now();
        let mut node = fixture_node(Status::Healthy);
        node.no_listener_alerts.push(NoListenerAlert {
            label: "genie-support".into(),
            message_id: "01MSG_WAIT".into(),
            sender: "matrix-xmsg".into(),
            created_at: 200,
        });
        let cond = ObservedCondition {
            status_since: 100_000,
            coverage_since: 100_000,
            unreachable: false,
        };
        let items = derive(&node, &cond);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].kind, AttentionKind::NoListener);
        assert_eq!(items[0].detail.label.as_deref(), Some("genie-support"));
        assert_eq!(items[0].detail.message_id.as_deref(), Some("01MSG_WAIT"));
        assert_eq!(items[0].detail.sender.as_deref(), Some("matrix-xmsg"));

        hub.apply(node.clone(), items, Vec::new(), 200_000, now)
            .unwrap();
        let attention_proj = Projection {
            scope: &Scope::Attention,
            grants: &[Scope::Attention],
            activity: false,
            endpoint_custom_title: false,
            endpoint_pages: false,
            endpoint_session_metadata: false,
            transcript_grant: false,
            reply_transport_ids: false,
            viewer: false,
            masked: &|_| false,
        };
        let snap = hub.snapshot(&attention_proj);
        let raised = snap.attention.unwrap();
        assert_eq!(raised.len(), 1);
        assert_eq!(raised[0].kind, AttentionKind::NoListener);
        assert_eq!(raised[0].detail.label.as_deref(), Some("genie-support"));
        assert_eq!(raised[0].detail.message_id.as_deref(), Some("01MSG_WAIT"));
        let before_clear = snap.watermark;

        // Label comes back live: alert clears.
        node.no_listener_alerts.clear();
        let cleared_items = derive(&node, &cond);
        assert!(cleared_items.is_empty());
        hub.apply(node, cleared_items, Vec::new(), 201_000, now)
            .unwrap();
        assert!(hub.snapshot(&attention_proj).attention.unwrap().is_empty());
        let replay = hub
            .project_after(before_clear, &attention_proj, 10, false, now)
            .unwrap();
        assert!(replay.events.iter().any(|e| matches!(
            &e.delta,
            Delta::AttentionCleared { removed, .. } if removed.kind == AttentionKind::NoListener
        )));
    }

    #[test]
    fn tools_denied_activity_raises_tools_denied_attention_and_clears_on_working() {
        let mut node = fixture_node(Status::Healthy);
        node.endpoints.push(Endpoint {
            descriptor: EndpointDescriptor {
                label_source: None,
                label_revision: None,
                label_shadowed: None,
                label_witness: None,
                transcript_page: None,
                id: "ep-agy".into(),
                node: "laptop".into(),
                kind: EndpointKind::Instance,
                harness: Harness::Agy,
                state: RegistrationState::Registered,
                source_at: None,
                label: None,
                custom_title: None,
                summary_title: None,
                model: None,
                effort: None,
                terminal: None,
                started_at: None,
                last_active_at: None,
                context: None,
                activity: None,
            },
            activity: Some(ActivityDescriptor {
                state: ActivityState::Blocked,
                block: Some(BlockKind::ToolsDenied),
                reason: None,
                state_epoch: "0123456789abcdef0123456789abcdef".into(),
                incarnation: 1,
                revision: 1,
                changed_at: 200,
                fresh_at: 200,
            }),
            activity_stale: Some(false),
        });
        let cond = ObservedCondition {
            status_since: 100_000,
            coverage_since: 100_000,
            unreachable: false,
        };
        let items = derive(&node, &cond);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].kind, AttentionKind::ToolsDenied);
        assert_eq!(items[0].endpoint.as_deref(), Some("ep-agy"));

        node.endpoints[0].activity.as_mut().unwrap().state = ActivityState::Working;
        node.endpoints[0].activity.as_mut().unwrap().block = None;
        let cleared = derive(&node, &cond);
        assert!(cleared.is_empty());
    }
}
