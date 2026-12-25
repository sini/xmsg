use serde::{Deserialize, Serialize};

use super::authority::{valid_endpoint, Scope};
use crate::activity::{ActivityDescriptor, ActivityReason};
use crate::observe_export::{
    EndpointDescriptor, ExportEvent, ExportGap, Harness, RegistrationState,
};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Delivery {
    Live,
    Delayed,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Status {
    Loading,
    PendingRevalidation,
    Healthy,
    Stale,
    Denied,
    UnsupportedOutboundOnly,
    UnsupportedTransport,
    StorageFull,
    RemovedRetained,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ActivityAuthority {
    Disabled,
    Complete,
    Incomplete,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Endpoint {
    pub descriptor: EndpointDescriptor,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub activity: Option<ActivityDescriptor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub activity_stale: Option<bool>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Exchange {
    pub event: ExportEvent,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NodeStatus {
    pub node: String,
    pub status: Status,
    pub delivery: Delivery,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_success_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_source_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via_hub: Option<String>,
    pub history_hidden: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Node {
    pub node: String,
    pub status: Status,
    pub delivery: Delivery,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_success_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_source_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via_hub: Option<String>,
    pub history_hidden: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_activity_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub activity_authority: Option<ActivityAuthority>,
    pub endpoints: Vec<Endpoint>,
    pub endpoints_truncated: bool,
    pub exchanges: Vec<Exchange>,
    pub source_gaps: Vec<ExportGap>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub no_listener_alerts: Vec<crate::observe_export::NoListenerAlert>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum AttentionKind {
    BlockedInput,
    BlockedPermission,
    NodeStale,
    NodeUnreachable,
    NodeDenied,
    CoverageGap,
    NoListener,
    ToolsDenied,
}

impl AttentionKind {
    pub(super) fn capability(self) -> Option<&'static str> {
        match self {
            Self::BlockedInput
            | Self::BlockedPermission
            | Self::NodeStale
            | Self::NodeUnreachable
            | Self::NodeDenied
            | Self::CoverageGap => None,
            Self::NoListener => Some("attention_no_listener"),
            Self::ToolsDenied => Some("attention_tools_denied"),
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Attention {
    pub id: String,
    pub kind: AttentionKind,
    pub node: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    pub since: i64,
    pub detail: AttentionDetail,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AttentionDetail {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<ActivityReason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unknown_loss: Option<bool>,
    pub delivery: Delivery,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(super) enum Delta {
    NodeStatus(NodeStatus),
    EndpointUpserted {
        node: String,
        #[serde(flatten)]
        endpoint: Box<Endpoint>,
    },
    EndpointRemoved {
        node: String,
        id: String,
    },
    Exchange {
        node: String,
        event: ExportEvent,
    },
    ActivityChanged {
        node: String,
        event: ExportEvent,
    },
    SourceGap {
        node: String,
        gap: ExportGap,
    },
    AttentionUpserted {
        item: Attention,
    },
    AttentionCleared {
        id: String,
        cleared_at: i64,
        #[serde(skip)]
        removed: Attention,
    },
    ExecutorChanged {
        #[serde(flatten)]
        view: super::executor_wire::ExecutorView,
    },
}

impl Delta {
    pub(super) fn coalesce_key(&self) -> Option<(u8, &str, &str)> {
        match self {
            Self::NodeStatus(status) => Some((0, &status.node, "")),
            Self::EndpointUpserted { node, endpoint } => Some((1, node, &endpoint.descriptor.id)),
            Self::EndpointRemoved { node, id } => Some((1, node, id)),
            Self::ActivityChanged { node, event } => Some((2, node, event.from.as_deref()?)),
            Self::AttentionUpserted { item } => Some((3, &item.id, "")),
            Self::AttentionCleared { id, .. } => Some((3, id, "")),
            Self::ExecutorChanged { view } => Some((4, &view.node, "")),
            Self::Exchange { .. } | Self::SourceGap { .. } => None,
        }
    }

    pub(super) fn node(&self) -> &str {
        match self {
            Self::NodeStatus(status) => &status.node,
            Self::EndpointUpserted { node, .. }
            | Self::EndpointRemoved { node, .. }
            | Self::Exchange { node, .. }
            | Self::ActivityChanged { node, .. }
            | Self::SourceGap { node, .. } => node,
            Self::AttentionUpserted { item } | Self::AttentionCleared { removed: item, .. } => {
                &item.node
            }
            Self::ExecutorChanged { view } => &view.node,
        }
    }

    pub(super) fn history_nodes(&self) -> impl Iterator<Item = &str> {
        let exchange = match self {
            Self::Exchange { event, .. } => Some(event),
            _ => None,
        };
        self.contains_history()
            .then(|| self.node())
            .into_iter()
            .chain(exchange.into_iter().flat_map(counterpart_nodes))
    }

    pub(super) fn contains_history(&self) -> bool {
        if let Self::ExecutorChanged { view } = self {
            return view.attach_node().is_some();
        }
        !matches!(self, Self::NodeStatus(_) | Self::AttentionCleared { .. })
    }
}

fn counterpart_nodes(event: &ExportEvent) -> impl Iterator<Item = &str> {
    [event.from.as_deref(), event.to.as_deref()]
        .into_iter()
        .flatten()
        .filter_map(|id| id.rsplit_once('@').map(|(_, node)| node))
}

impl Node {
    pub(super) fn history_nodes(&self) -> impl Iterator<Item = &str> {
        (!self.history_hidden)
            .then_some(self.node.as_str())
            .into_iter()
            .chain(
                self.exchanges
                    .iter()
                    .flat_map(|exchange| counterpart_nodes(&exchange.event)),
            )
    }

    pub(super) fn wire_status(&self) -> NodeStatus {
        NodeStatus {
            node: self.node.clone(),
            status: self.status,
            delivery: self.delivery,
            last_success_at: self.last_success_at,
            last_source_at: self.last_source_at,
            via_hub: self.via_hub.clone(),
            history_hidden: self.history_hidden,
        }
    }
}

pub(super) fn scope_node(scope: &Scope) -> Option<&str> {
    match scope {
        Scope::Fleet | Scope::Attention => None,
        Scope::Node { node }
        | Scope::Session { node, .. }
        | Scope::Executor { node }
        | Scope::LiveView { node, .. } => Some(node),
    }
}

fn allows_endpoint(scope: &Scope, node: &str, id: &str) -> bool {
    scope_node(scope).is_none_or(|name| name == node)
        && match scope {
            Scope::Session { endpoint, .. } => endpoint == id,
            Scope::LiveView { .. } => false,
            Scope::Fleet | Scope::Node { .. } | Scope::Executor { .. } | Scope::Attention => true,
        }
}

pub(super) struct Projection<'a> {
    pub(super) reply_transport_ids: bool,
    pub(super) endpoint_pages: bool,
    pub(super) endpoint_custom_title: bool,
    pub(super) endpoint_session_metadata: bool,
    pub(super) transcript_grant: bool,
    pub viewer: bool,
    pub scope: &'a Scope,
    pub grants: &'a [Scope],
    pub masked: &'a (dyn Fn(&str) -> bool + Sync),
    pub activity: bool,
}

impl Projection<'_> {
    pub(super) fn node_allowed(&self, node: &str) -> bool {
        scope_node(self.scope).is_none_or(|name| name == node)
            && self.grants.iter().any(|scope| {
                self.grant_matches(scope) && scope_node(scope).is_none_or(|name| name == node)
            })
    }

    fn grant_matches(&self, grant: &Scope) -> bool {
        grant != &Scope::Attention || self.scope == &Scope::Attention
    }

    fn endpoint_granted(&self, node: &str, id: &str) -> bool {
        id.rsplit_once('@')
            .is_some_and(|(_, origin)| origin == node)
            && self
                .grants
                .iter()
                .any(|scope| self.grant_matches(scope) && allows_endpoint(scope, node, id))
    }

    pub(super) fn endpoint_allowed(&self, node: &str, id: &str) -> bool {
        !(self.masked)(node)
            && allows_endpoint(self.scope, node, id)
            && self.endpoint_granted(node, id)
    }

    pub(super) fn observes_mask(&self, node: &str) -> bool {
        self.node_allowed(node)
            || (!self.viewer
                && matches!(self.scope, Scope::Node { .. } | Scope::Session { .. })
                && self.grants.iter().any(|grant| match grant {
                    Scope::Fleet => true,
                    Scope::Node { node: granted } | Scope::Session { node: granted, .. } => {
                        granted == node
                    }
                    _ => false,
                }))
    }

    fn event_in_scope(&self, node: &str, event: &ExportEvent) -> bool {
        self.node_allowed(node)
            && !(self.masked)(node)
            && match self.scope {
                Scope::Session { endpoint, .. } => {
                    [event.from.as_deref(), event.to.as_deref()].contains(&Some(endpoint.as_str()))
                }
                Scope::Attention | Scope::LiveView { .. } => false,
                Scope::Fleet | Scope::Node { .. } | Scope::Executor { .. } => true,
            }
    }

    fn event_allowed(&self, node: &str, event: &ExportEvent) -> bool {
        self.event_in_scope(node, event)
            && [event.from.as_deref(), event.to.as_deref()]
                .into_iter()
                .flatten()
                .all(|id| self.endpoint_granted(node, id))
    }

    pub(super) fn project_exchange(&self, node: &str, event: &ExportEvent) -> Option<ExportEvent> {
        if self.viewer
            || matches!(self.scope, Scope::Executor { .. })
            || !self.event_in_scope(node, event)
        {
            return None;
        }
        let mut projected = event.clone();
        let mut visible = false;
        let mut local = false;
        let mut redacted = false;
        for endpoint in [&mut projected.from, &mut projected.to] {
            let Some(id) = endpoint.as_deref() else {
                continue;
            };
            let (_, origin) = id.rsplit_once('@')?;
            if !valid_endpoint(origin, id) {
                return None;
            }
            let allowed = !(self.masked)(origin)
                && self.grants.iter().any(|grant| {
                    matches!(
                        grant,
                        Scope::Fleet | Scope::Node { .. } | Scope::Session { .. }
                    ) && allows_endpoint(grant, origin, id)
                });
            if allowed {
                visible = true;
                local |= origin == node;
            } else if origin == node {
                return None;
            } else {
                *endpoint = Some("other node".into());
                redacted = true;
            }
        }

        // A session grant on the reporting node requires that session's participation.
        let reporting_granted = self.grants.iter().any(|grant| match grant {
            Scope::Fleet => true,
            Scope::Node { node: granted } => granted == node,
            Scope::Session { node: granted, .. } => {
                granted == node && (local || (event.from.is_none() && event.to.is_none()))
            }
            _ => false,
        });
        if redacted || !self.reply_transport_ids {
            projected.pushed_id = None;
        }
        if redacted {
            projected.recipient_receipt = None;
        }
        (reporting_granted && (!redacted || visible)).then_some(projected)
    }

    pub(super) fn project_delta(&self, delta: &Delta) -> Option<Delta> {
        if matches!(self.scope, Scope::Executor { .. }) {
            return match delta {
                Delta::ExecutorChanged { view }
                    if self.node_allowed(&view.node) && !(self.masked)(&view.node) =>
                {
                    Some(delta.clone())
                }
                _ => None,
            };
        }
        if self.scope == &Scope::Attention {
            return match delta {
                Delta::AttentionUpserted { item } => self
                    .project_attention(item)
                    .map(|item| Delta::AttentionUpserted { item }),
                Delta::AttentionCleared {
                    id,
                    cleared_at,
                    removed,
                } => self
                    .project_attention(removed)
                    .map(|removed| Delta::AttentionCleared {
                        id: id.clone(),
                        cleared_at: *cleared_at,
                        removed,
                    }),
                _ => None,
            };
        }
        match delta {
            Delta::NodeStatus(status) if self.node_allowed(&status.node) => {
                let mut status = status.clone();
                status.history_hidden |= (self.masked)(&status.node);
                if self.viewer {
                    status = NodeStatus {
                        node: status.node,
                        status: status.status,
                        delivery: status.delivery,
                        history_hidden: status.history_hidden,
                        last_success_at: None,
                        last_source_at: None,
                        via_hub: None,
                    };
                }
                Some(Delta::NodeStatus(status))
            }
            Delta::EndpointUpserted { node, endpoint }
                if self.endpoint_allowed(node, &endpoint.descriptor.id) =>
            {
                Some(Delta::EndpointUpserted {
                    node: node.clone(),
                    endpoint: Box::new(self.project_endpoint(node, endpoint)),
                })
            }
            Delta::EndpointRemoved { node, id } if self.endpoint_allowed(node, id) => {
                Some(delta.clone())
            }
            Delta::Exchange { node, event } => {
                self.project_exchange(node, event)
                    .map(|event| Delta::Exchange {
                        node: node.clone(),
                        event,
                    })
            }
            Delta::ActivityChanged { node, event }
                if !self.viewer && self.activity && self.event_allowed(node, event) =>
            {
                Some(delta.clone())
            }
            Delta::SourceGap { node, .. }
                if !self.viewer && self.node_allowed(node) && !(self.masked)(node) =>
            {
                Some(delta.clone())
            }
            _ => None,
        }
    }

    pub(super) fn project_endpoint(&self, node: &str, endpoint: &Endpoint) -> Endpoint {
        if self.viewer {
            let source = &endpoint.descriptor;
            let activity = endpoint.activity.as_ref().filter(|value| {
                self.activity
                    && endpoint.activity_stale != Some(true)
                    && source.state != RegistrationState::Released
                    && value.is_valid()
            });
            return Endpoint {
                descriptor: EndpointDescriptor {
                    label_source: None,
                    label_revision: None,
                    label_shadowed: None,
                    label_witness: None,
                    transcript_page: None,
                    id: source.id.clone(),
                    node: node.to_owned(),
                    kind: source.kind,
                    harness: match &source.harness {
                        Harness::Declared(_) => Harness::Unknown,
                        kind => kind.clone(),
                    },
                    state: source.state,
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
                activity: activity.map(|value| ActivityDescriptor {
                    state: value.state,
                    block: value.block,
                    reason: None,
                    state_epoch: "00000000000000000000000000000000".into(),
                    incarnation: 0,
                    revision: value.changed_at as u64,
                    changed_at: value.changed_at,
                    fresh_at: value.changed_at,
                }),
                activity_stale: None,
            };
        }
        let mut endpoint = endpoint.clone();
        self.redact_endpoint(&mut endpoint);
        endpoint
    }

    fn redact_endpoint(&self, endpoint: &mut Endpoint) {
        if !self.endpoint_custom_title {
            endpoint.descriptor.custom_title = None;
        }
        if !self.endpoint_pages {
            endpoint.descriptor.transcript_page = None;
        }
        if !self.endpoint_session_metadata {
            endpoint.descriptor.summary_title = None;
            endpoint.descriptor.model = None;
            endpoint.descriptor.effort = None;
            endpoint.descriptor.terminal = None;
            endpoint.descriptor.started_at = None;
            endpoint.descriptor.last_active_at = None;
        } else if !self.transcript_grant {
            endpoint.descriptor.summary_title = None;
        }
        if !self.activity {
            endpoint.activity = None;
            endpoint.activity_stale = None;
            endpoint.descriptor.activity = None;
        }
    }

    fn attention_allowed(&self, node: &str, endpoint: Option<&str>) -> bool {
        self.scope == &Scope::Attention
            && self.node_allowed(node)
            && endpoint.is_none_or(|id| self.activity && self.endpoint_allowed(node, id))
    }

    pub(super) fn project_attention(&self, item: &Attention) -> Option<Attention> {
        if !self.attention_allowed(&item.node, item.endpoint.as_deref()) {
            return None;
        }
        if !self.viewer {
            return Some(item.clone());
        }
        if item.kind == AttentionKind::CoverageGap
            && !self.grants.iter().any(|grant| {
                !matches!(grant, Scope::Session { .. })
                    && scope_node(grant).is_none_or(|node| node == item.node)
            })
        {
            return None;
        }
        Some(Attention {
            id: item.id.clone(),
            kind: item.kind,
            node: item.node.clone(),
            endpoint: item.endpoint.clone(),
            since: item.since,
            detail: AttentionDetail {
                reason: None,
                unknown_loss: None,
                delivery: item.detail.delivery,
                label: item.detail.label.clone(),
                message_id: item.detail.message_id.clone(),
                sender: item.detail.sender.clone(),
            },
        })
    }

    pub(super) fn project_node(&self, node: &Node) -> Option<Node> {
        let name = &node.node;
        if matches!(self.scope, Scope::Attention | Scope::Executor { .. })
            || !self.node_allowed(name)
        {
            return None;
        }
        if self.viewer {
            let history_hidden = node.history_hidden || (self.masked)(name);
            let endpoints = if history_hidden || node.status == Status::RemovedRetained {
                Vec::new()
            } else {
                node.endpoints
                    .iter()
                    .filter(|ep| self.endpoint_allowed(name, &ep.descriptor.id))
                    .map(|ep| self.project_endpoint(name, ep))
                    .collect()
            };
            return Some(Node {
                node: name.clone(),
                status: node.status,
                delivery: node.delivery,
                last_success_at: None,
                last_source_at: None,
                via_hub: None,
                history_hidden,
                last_activity_at: None,
                activity_authority: None,
                endpoints,
                endpoints_truncated: false,
                exchanges: Vec::new(),
                source_gaps: Vec::new(),
                no_listener_alerts: Vec::new(),
            });
        }
        let mut projected = node.clone();
        projected.history_hidden |= (self.masked)(name);
        if projected.history_hidden || projected.status == Status::RemovedRetained {
            projected.endpoints.clear();
            projected.exchanges.clear();
            projected.source_gaps.clear();
            projected.no_listener_alerts.clear();
            projected.endpoints_truncated = false;
            projected.activity_authority = None;
            return Some(projected);
        }
        projected
            .endpoints
            .retain(|ep| self.endpoint_allowed(name, &ep.descriptor.id));
        if matches!(self.scope, Scope::Fleet) {
            projected.exchanges.clear();
        } else {
            projected.exchanges.retain_mut(|exchange| {
                let Some(event) = self.project_exchange(name, &exchange.event) else {
                    return false;
                };
                exchange.event = event;
                true
            });
        }
        if !self.activity {
            projected.activity_authority = None;
        }
        for endpoint in &mut projected.endpoints {
            self.redact_endpoint(endpoint);
        }
        Some(projected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observe_export::{Availability, EventKind};

    #[test]
    fn cross_node_counterparts_follow_grants_in_deltas_and_snapshots() {
        use crate::mission_control::authority::{Class, GrantPreset, Grants, Record};
        use crate::mission_control::transport::grants;

        let a = Scope::Node { node: "n1".into() };
        let b = Scope::Node { node: "n2".into() };
        let record = |class, grants| Record {
            record_id: "record".into(),
            class,
            session_id: "session".into(),
            principal: "principal".into(),
            on_behalf_of: None,
            parent_record: None,
            grants,
            policy_generation: 1,
            created_at: 0,
            last_used_at: 0,
            idle_expires_at: 100,
            absolute_expires_at: 100,
            revoked: false,
        };
        let scoped = |scope| {
            record(
                Class::Browser,
                Grants::Granted {
                    preset: Some(GrantPreset::Operator),
                    permissions: GrantPreset::Operator.permissions(),
                    scope,
                    grant_name: "scoped-operator".into(),
                },
            )
        };
        let event = ExportEvent {
            recipient_receipt: None,
            sequence: 1,
            source_at: None,
            observed_at: 1,
            persisted_at: 1,
            kind: EventKind::MessageRecorded,
            from: Some("a@n1".into()),
            to: Some("private@n2".into()),
            message_id: Some("m1".into()),
            reply_id: None,
            pushed_id: None,
            thread_id: Some("m1".into()),
            outcome: None,
            reason: None,
            available: Availability::NotRecorded,
            activity: None,
        };
        let node = Node {
            node: "n1".into(),
            status: Status::Healthy,
            delivery: Delivery::Live,
            last_success_at: None,
            last_source_at: None,
            via_hub: None,
            history_hidden: false,
            last_activity_at: None,
            activity_authority: None,
            endpoints: vec![],
            endpoints_truncated: false,
            exchanges: vec![Exchange {
                event: event.clone(),
            }],
            source_gaps: vec![],
            no_listener_alerts: vec![],
        };
        let owner = record(Class::Browser, Grants::Owner);
        let operator = scoped(vec![a.clone()]);
        let both = scoped(vec![a.clone(), b.clone()]);
        let executor_only_there = scoped(vec![a.clone(), Scope::Executor { node: "n2".into() }]);
        let viewer = record(
            Class::Viewer,
            Grants::Granted {
                preset: Some(GrantPreset::Viewer),
                permissions: GrantPreset::Viewer.permissions(),
                scope: vec![a.clone()],
                grant_name: "viewer".into(),
            },
        );

        for (label, principal, scope, masked, expected) in [
            (
                "fleet owner",
                &owner,
                &Scope::Fleet,
                false,
                Some("private@n2"),
            ),
            (
                "owner node subscription",
                &owner,
                &a,
                false,
                Some("private@n2"),
            ),
            (
                "single-node operator",
                &operator,
                &a,
                false,
                Some("other node"),
            ),
            ("two-node operator", &both, &a, false, Some("private@n2")),
            ("masked counterpart", &both, &a, true, Some("other node")),
            (
                "executor-only counterpart grant",
                &executor_only_there,
                &a,
                false,
                Some("other node"),
            ),
            ("viewer embargo", &viewer, &a, false, None),
        ] {
            let projection = Projection {
                reply_transport_ids: false,
                endpoint_pages: false,
                endpoint_custom_title: false,
                endpoint_session_metadata: false,
                transcript_grant: false,
                viewer: principal.class == Class::Viewer,
                scope,
                grants: grants(principal),
                masked: &|node| masked && node == "n2",
                activity: true,
            };
            let projected = projection.project_delta(&Delta::Exchange {
                node: node.node.clone(),
                event: event.clone(),
            });
            if let Some(expected) = expected {
                let Some(Delta::Exchange {
                    event: projected, ..
                }) = projected
                else {
                    panic!("{label}: missing exchange");
                };
                assert_eq!(projected.from.as_deref(), Some("a@n1"), "{label}");
                assert_eq!(projected.to.as_deref(), Some(expected), "{label}");
                if scope == &a {
                    let snapshot = projection.project_node(&node).unwrap();
                    assert_eq!(snapshot.exchanges.len(), 1, "{label}");
                    assert_eq!(
                        snapshot.exchanges[0].event.to.as_deref(),
                        Some(expected),
                        "{label}"
                    );
                }
            } else {
                assert!(projected.is_none(), "{label}");
                assert!(
                    projection
                        .project_node(&node)
                        .is_none_or(|snapshot| snapshot.exchanges.is_empty()),
                    "{label}"
                );
            }
        }

        let projection = Projection {
            reply_transport_ids: false,
            endpoint_pages: false,
            endpoint_custom_title: false,
            endpoint_session_metadata: false,
            transcript_grant: false,
            viewer: false,
            scope: &a,
            grants: grants(&operator),
            masked: &|_| false,
            activity: true,
        };
        let arrival = ExportEvent {
            kind: EventKind::Arrival,
            from: event.to.clone(),
            to: event.from.clone(),
            ..event.clone()
        };
        let Some(Delta::Exchange {
            event: incoming, ..
        }) = projection.project_delta(&Delta::Exchange {
            node: node.node.clone(),
            event: arrival,
        })
        else {
            panic!("missing incoming exchange");
        };
        assert_eq!(incoming.from.as_deref(), Some("other node"));
        assert_eq!(incoming.to.as_deref(), Some("a@n1"));

        // Reporting from a permitted node does not make an entirely hidden exchange visible.
        let foreign = ExportEvent {
            from: Some("other@n3".into()),
            ..event
        };
        assert!(projection
            .project_delta(&Delta::Exchange {
                node: node.node,
                event: foreign
            })
            .is_none());
    }

    #[test]
    fn custom_title_requires_negotiation_on_snapshots_and_deltas() {
        let endpoint = Endpoint {
            descriptor: serde_json::from_value(serde_json::json!({
                "id": "a@n1", "node": "n1", "kind": "instance", "harness": "claude",
                "state": "registered", "label": "route", "custom_title": "display",
                "summary_title": "transcript",
            }))
            .unwrap(),
            activity: None,
            activity_stale: None,
        };
        let node = Node {
            node: "n1".into(),
            status: Status::Healthy,
            delivery: Delivery::Live,
            last_success_at: None,
            last_source_at: None,
            via_hub: None,
            history_hidden: false,
            last_activity_at: None,
            activity_authority: None,
            endpoints: vec![endpoint.clone()],
            endpoints_truncated: false,
            exchanges: vec![],
            source_gaps: vec![],
            no_listener_alerts: vec![],
        };
        let delta = Delta::EndpointUpserted {
            node: node.node.clone(),
            endpoint: Box::new(endpoint),
        };
        for (viewer, negotiated, expected) in [
            (false, false, None),
            (false, true, Some("display")),
            (true, true, None),
        ] {
            let projection = Projection {
                scope: &Scope::Fleet,
                grants: &[Scope::Fleet],
                masked: &|_| false,
                activity: true,
                endpoint_pages: true,
                endpoint_custom_title: negotiated,
                endpoint_session_metadata: true,
                transcript_grant: false,
                reply_transport_ids: false,
                viewer,
            };
            let snapshot = projection.project_node(&node).unwrap();
            let Some(Delta::EndpointUpserted { endpoint, .. }) = projection.project_delta(&delta)
            else {
                panic!("missing endpoint");
            };
            for projected in [&snapshot.endpoints[0], &endpoint] {
                assert_eq!(projected.descriptor.custom_title.as_deref(), expected);
                assert_eq!(
                    projected.descriptor.label.as_deref(),
                    (!viewer).then_some("route")
                );
                assert!(projected.descriptor.summary_title.is_none());
            }
        }
    }

    #[test]
    fn all_event_paths_mask_nested_counterpart() {
        let session = Scope::Session {
            node: "laptop".into(),
            endpoint: "reader@laptop".into(),
        };
        let event = ExportEvent {
            recipient_receipt: None,
            sequence: 1,
            source_at: None,
            observed_at: 1,
            persisted_at: 1,
            kind: EventKind::MessageRecorded,
            from: Some("reader@laptop".into()),
            to: Some("private@laptop".into()),
            message_id: None,
            reply_id: None,
            pushed_id: None,
            thread_id: None,
            outcome: None,
            reason: None,
            available: Availability::NotRecorded,
            activity: None,
        };
        let delta = Delta::Exchange {
            node: "laptop".into(),
            event,
        };
        for (grants, masked, allowed) in [
            (&[Scope::Fleet][..], false, true),
            (std::slice::from_ref(&session), false, false),
            (&[Scope::Fleet][..], true, false),
        ] {
            let projection = Projection {
                reply_transport_ids: false,
                endpoint_pages: false,
                endpoint_custom_title: false,
                endpoint_session_metadata: false,
                transcript_grant: false,
                viewer: false,
                scope: &session,
                grants,
                masked: &|_| masked,
                activity: true,
            };
            assert_eq!(projection.project_delta(&delta).is_some(), allowed);
        }
    }
}
