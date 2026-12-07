use super::*;
use crate::observe_export::{EndpointKind, Harness};
use crate::public_selection::{Activation, Why};
use serde_json::{json, Value};

pub(in crate::mission_control) fn source(node: &str) -> Source {
    let key = Key::new("internal-public-id", "internal-generation");
    let descriptor = serde_json::from_value(json!({
        "id":"raw-id-canary","node":node,"kind":EndpointKind::Instance,
        "harness":Harness::Codex,"state":RegistrationState::Registered,
        "label":"private-source-label-canary",
        "context":{
            "repo":"github.com/org/repo","branch":"work/feature","pr":"12",
            "worktree":"worktree-canary","task":"task-canary",
            "updated_at":1,"generation":1,"stale":false
        },
    }))
    .unwrap();
    Source {
        node: node.into(),
        healthy: true,
        endpoints: vec![SourceEndpoint {
            key: key.clone(),
            verdict: Verdict::Public(Activation::Forward),
            name: "public-session".into(),
            descriptor,
            started_at: 500,
        }],
        events: vec![SourceEvent {
            eligible_generation: Some(key.clone()),
            kind: EventKind::MessageRecorded,
            at: 600,
            from: Party {
                generation: Some(key),
                name: "ignored-public-input".into(),
                label: None,
            },
            to: Party {
                generation: Some(Key::new("private-id-canary", "1")),
                name: "private-fallback".into(),
                label: Some("private label".into()),
            },
            served_message_id: None,
        }],
    }
}

#[test]
fn u3_projects_only_closed_fields_and_explicitly_selected_parties() {
    let mut node = source("public.fixture");
    node.endpoints[0].descriptor.activity = Some(crate::activity::ActivityDescriptor {
        state: ActivityState::Working,
        block: None,
        reason: Some(crate::activity::ActivityReason::Background),
        state_epoch: "activity-epoch-canary".into(),
        incarnation: 123,
        revision: 111,
        changed_at: 10,
        fresh_at: 11,
    });
    let masked = HashSet::new();
    let poll = Poll { nodes: vec![node] };
    let result = serde_json::to_value(poll.project(PrivateCounterparty::Label, &masked)).unwrap();
    assert_eq!(
        result,
        json!({
            "nodes":[{"name":"public.fixture","healthy":true,"endpoints":[{
                "name":"public-session","harness":"codex","state":"registered","activity":"working",
                "context":{"repo":"github.com/org/repo","branch":"work/feature","pr":"12"},
                "started_at":500
            }]}],
            "events":[{"at":600,"kind":"message_recorded","from":"public-session","to":"private label"}]
        })
    );
    let raw = serde_json::to_string(&poll.nodes[0].endpoints[0].descriptor).unwrap();
    let mut invalid = source("public.fixture");
    let context = &mut invalid.endpoints[0]
        .descriptor
        .context
        .as_mut()
        .unwrap()
        .fields;
    context.repo = Some("/private/repo".into());
    context.branch = Some("../private/branch".into());
    context.pr = Some("/private/pr".into());
    let invalid = serde_json::to_value(
        Poll {
            nodes: vec![invalid],
        }
        .project(PrivateCounterparty::Label, &masked),
    )
    .unwrap();
    assert_eq!(invalid["nodes"][0]["endpoints"][0]["context"], json!({}));

    for canary in [
        "raw-id-canary",
        "private-source-label-canary",
        "worktree-canary",
        "task-canary",
        "activity-epoch-canary",
    ] {
        assert!(raw.contains(canary));
        assert!(!result.to_string().contains(canary));
    }
}

#[test]
fn u3_private_counterparty_modes_apply_to_metadata_and_reply_fields() {
    let mut node = source("public.fixture");
    let hidden = &mut node.events[0].to;
    let roster = BTreeMap::from([(&node.endpoints[0].key, "public-session")]);
    let reply = crate::observe_export::ExportReplyItem {
        seq: 1,
        created_at: 500,
        text: "synthetic reply".into(),
        truncated: false,
        message_id: "private-message-canary".into(),
        replier_session_id: "private-id-canary".into(),
    };
    for (mode, expected) in [
        (PrivateCounterparty::Label, "private label"),
        (PrivateCounterparty::Masked, "Private"),
    ] {
        let projected = project_reply(&reply, hidden, &roster, mode);
        assert_eq!(
            serde_json::to_value(projected).unwrap(),
            json!({
                "seq":1,"created_at":500,"text":"synthetic reply","truncated":false,"replier":expected
            })
        );
    }
    for invalid in ["invalid\nlabel".to_owned(), "x".repeat(129)] {
        hidden.label = Some(invalid);
        assert_eq!(
            party_name(hidden, &roster, PrivateCounterparty::Label),
            "private-fallback"
        );
    }
    hidden.label = None;
    assert_eq!(
        party_name(hidden, &roster, PrivateCounterparty::Label),
        "private-fallback"
    );
    let poll = Poll { nodes: vec![node] };
    let result =
        serde_json::to_value(poll.project(PrivateCounterparty::Masked, &Default::default()))
            .unwrap();
    assert_eq!(result["events"][0]["to"], "Private");
}

#[test]
fn u3_missing_stale_and_nonparty_keys_withhold_events() {
    let mut node = source("public.fixture");
    node.events[0].eligible_generation = None;
    let value = |node| -> Value {
        serde_json::to_value(
            Poll { nodes: vec![node] }.project(PrivateCounterparty::Label, &Default::default()),
        )
        .unwrap()
    };
    assert_eq!(value(node)["events"], json!([]));
    let mut node = source("public.fixture");
    node.events[0].from.generation = Some(Key::new("internal-public-id", "other-generation"));
    assert_eq!(value(node)["events"], json!([]));
    let mut node = source("public.fixture");
    node.endpoints[0].verdict = Verdict::Private(Why::ForcePrivate);
    assert_eq!(value(node), json!({"nodes":[],"events":[]}));
}
