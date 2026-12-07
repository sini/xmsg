//! Community metadata is projected from source-owned generations, never from the owner hub.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde::{Deserialize, Serialize};

use crate::activity::ActivityState;
use crate::observe_export::{EndpointDescriptor, EventKind, RegistrationState};
use crate::public_selection::{Key, Verdict};

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum PrivateCounterparty {
    #[default]
    Label,
    Masked,
}

#[derive(Default)]
pub(super) struct Poll {
    pub(super) nodes: Vec<Source>,
}

pub(super) struct Source {
    pub(super) node: String,
    pub(super) healthy: bool,
    pub(super) endpoints: Vec<SourceEndpoint>,
    pub(super) events: Vec<SourceEvent>,
}

pub(super) struct SourceEndpoint {
    pub(super) key: Key,
    pub(super) verdict: Verdict,
    pub(super) name: String,
    pub(super) descriptor: EndpointDescriptor,
    pub(super) started_at: i64,
}

pub(super) struct Party {
    pub(super) generation: Option<Key>,
    pub(super) name: String,
    pub(super) label: Option<String>,
}

pub(super) struct SourceEvent {
    pub(super) eligible_generation: Option<Key>,
    pub(super) at: i64,
    pub(super) kind: EventKind,
    pub(super) from: Party,
    pub(super) to: Party,
    pub(super) served_message_id: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct Roster {
    nodes: Vec<Node>,
    events: Vec<Event>,
    #[serde(skip)]
    generations: BTreeMap<(String, String), Key>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct Node {
    name: String,
    healthy: bool,
    endpoints: Vec<Endpoint>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct Endpoint {
    name: String,
    harness: String,
    state: RegistrationState,
    #[serde(skip_serializing_if = "Option::is_none")]
    activity: Option<ActivityState>,
    context: Context,
    started_at: i64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct Context {
    #[serde(skip_serializing_if = "Option::is_none")]
    repo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    branch: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pr: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct Event {
    at: i64,
    kind: EventKind,
    from: String,
    to: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    message_id: Option<String>,
}

#[derive(Serialize)]
pub(super) struct Removed<'a> {
    node: &'a str,
    name: &'a str,
}

impl Roster {
    pub(super) fn nodes(&self) -> impl Iterator<Item = &str> {
        self.nodes.iter().map(|node| node.name.as_str())
    }

    pub(super) fn removed_since<'a>(&self, previous: &'a Self) -> Vec<Removed<'a>> {
        previous
            .generations
            .iter()
            .filter(|(identity, generation)| self.generations.get(*identity) != Some(*generation))
            .map(|((node, name), _)| Removed { node, name })
            .collect()
    }
}

pub(crate) fn slug(value: &str) -> bool {
    !matches!(value, "" | "." | "..")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

pub(crate) fn valid_label(label: &str) -> bool {
    !label.is_empty() && label.len() <= 128 && !label.chars().any(char::is_control)
}

fn context(fields: Option<&crate::session_context::SessionContext>) -> Context {
    let fields = fields
        .map(|context| &context.fields)
        .cloned()
        .unwrap_or_default();
    Context {
        repo: fields
            .repo
            .clone()
            .filter(|value| value.len() <= 128 && crate::session_context::repo_slug(value)),
        branch: fields
            .branch
            .clone()
            .filter(|value| value.len() <= 128 && value.split('/').all(slug)),
        pr: fields
            .pr
            .clone()
            .filter(|value| value.len() <= 32 && slug(value)),
    }
}

fn party_name(party: &Party, public: &BTreeMap<&Key, &str>, mode: PrivateCounterparty) -> String {
    if let Some(name) = party.generation.as_ref().and_then(|key| public.get(key)) {
        return (*name).to_owned();
    }
    match mode {
        PrivateCounterparty::Masked => "Private".to_owned(),
        PrivateCounterparty::Label => party
            .label
            .as_deref()
            .filter(|label| valid_label(label))
            .or_else(|| slug(&party.name).then_some(party.name.as_str()))
            .unwrap_or("Private")
            .to_owned(),
    }
}

impl Poll {
    pub(super) fn project(&self, mode: PrivateCounterparty, masked: &HashSet<String>) -> Roster {
        let mut roster = Roster {
            nodes: Vec::new(),
            events: Vec::new(),
            generations: BTreeMap::new(),
        };
        let mut seen_nodes = BTreeSet::new();
        let duplicate_nodes: BTreeSet<_> = self
            .nodes
            .iter()
            .filter_map(|source| (!seen_nodes.insert(&source.node)).then_some(&source.node))
            .collect();
        for source in &self.nodes {
            if !slug(&source.node)
                || masked.contains(&source.node)
                || duplicate_nodes.contains(&source.node)
            {
                continue;
            }
            let mut keys = BTreeSet::new();
            let mut names = BTreeSet::new();
            if source
                .endpoints
                .iter()
                .any(|endpoint| !keys.insert(&endpoint.key) || !names.insert(&endpoint.name))
            {
                continue;
            }
            let mut public = BTreeMap::new();
            let mut endpoints = Vec::new();
            for endpoint in &source.endpoints {
                if !endpoint.verdict.is_public()
                    || endpoint.descriptor.node != source.node
                    || !slug(&endpoint.name)
                    || endpoint.name.len() > 128
                {
                    continue;
                }
                public.insert(&endpoint.key, endpoint.name.as_str());
                roster.generations.insert(
                    (source.node.clone(), endpoint.name.clone()),
                    endpoint.key.clone(),
                );
                endpoints.push(Endpoint {
                    name: endpoint.name.clone(),
                    harness: {
                        let harness = endpoint.descriptor.harness.as_str();
                        if crate::harnesses::valid_wire_name(harness) {
                            harness.to_owned()
                        } else {
                            "unknown".to_owned()
                        }
                    },
                    state: endpoint.descriptor.state,
                    activity: endpoint
                        .descriptor
                        .activity
                        .as_ref()
                        .map(|activity| activity.state),
                    context: context(endpoint.descriptor.context.as_ref()),
                    started_at: endpoint.started_at,
                });
            }
            if endpoints.is_empty() {
                continue;
            }
            roster.nodes.push(Node {
                name: source.node.clone(),
                healthy: source.healthy,
                endpoints,
            });
            roster
                .events
                .extend(source.events.iter().filter_map(|event| {
                    let eligible = event.eligible_generation.as_ref()?;
                    if !public.contains_key(eligible)
                        || (event.from.generation.as_ref() != Some(eligible)
                            && event.to.generation.as_ref() != Some(eligible))
                    {
                        return None;
                    }
                    Some(Event {
                        at: event.at,
                        kind: event.kind,
                        from: party_name(&event.from, &public, mode),
                        to: party_name(&event.to, &public, mode),
                        message_id: event.served_message_id.clone(),
                    })
                }));
        }
        roster
    }
}

#[cfg(test)]
#[derive(Serialize)]
struct Reply {
    seq: i64,
    created_at: i64,
    text: String,
    truncated: bool,
    replier: String,
}

#[cfg(test)]
fn project_reply(
    reply: &crate::observe_export::ExportReplyItem,
    replier: &Party,
    public: &BTreeMap<&Key, &str>,
    mode: PrivateCounterparty,
) -> Reply {
    Reply {
        seq: reply.seq,
        created_at: reply.created_at,
        text: reply.text.clone(),
        truncated: reply.truncated,
        replier: party_name(replier, public, mode),
    }
}

#[cfg(test)]
#[path = "public_projection_tests.rs"]
pub(super) mod tests;
