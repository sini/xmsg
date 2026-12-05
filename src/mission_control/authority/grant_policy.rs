use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{bounded, valid_scopes, Scope};

#[derive(Clone, Debug, Deserialize)]
#[serde(transparent)]
pub(crate) struct GrantConfigEntry(BTreeMap<String, Value>);

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum GrantPreset {
    Owner,
    Operator,
    Viewer,
}

impl GrantPreset {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Operator => "operator",
            Self::Viewer => "viewer",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum GrantSelector {
    Email(String),
    Group(String),
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GrantEntry {
    pub name: String,
    pub selector: GrantSelector,
    pub preset: GrantPreset,
    pub scope: Vec<Scope>,
    pub expires_at: Option<i64>,
    pub legacy_viewer: bool,
}

impl GrantEntry {
    pub(crate) fn legacy_owner(email: &str) -> Self {
        Self {
            name: format!("allowlist[{email}]"),
            selector: GrantSelector::Email(email.into()),
            preset: GrantPreset::Owner,
            scope: vec![Scope::Fleet],
            expires_at: None,
            legacy_viewer: false,
        }
    }

    pub(crate) fn tier(&self) -> u8 {
        match self.selector {
            GrantSelector::Email(_) => 2,
            GrantSelector::Group(_) => 3,
        }
    }

    pub(crate) fn same_power(&self, other: &Self) -> bool {
        self.preset == other.preset && self.scope == other.scope
    }

    pub(crate) fn expiry_limit(&self) -> i64 {
        self.expires_at.unwrap_or(i64::MAX)
    }

    pub(crate) fn is_active(&self, at: i64) -> bool {
        self.expires_at.is_none_or(|expiry| expiry > at)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GrantPolicy {
    pub entries: Vec<GrantEntry>,
    pub groups_claim: String,
}

impl Default for GrantPolicy {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            groups_claim: "groups".into(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct GrantPolicyError(String);

impl GrantPolicyError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct GrantDecision {
    pub chosen: GrantEntry,
    pub coalesced: Vec<String>,
    pub shadowed: Vec<String>,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct GrantConflict {
    pub entries: Vec<String>,
    pub shadowed: Vec<String>,
    pub legacy_viewer_only: bool,
}

fn deferred_unit(key: &str) -> Option<&'static str> {
    match key {
        "permissions"
        | "subject"
        | "machine_permissions"
        | "delegated_rate_ceiling"
        | "delegated_wildcards" => Some("G2"),
        "approver" | "decide" => Some("G3"),
        "shared_uid" | "allow_same_lineage" => Some("G4"),
        "machine_approvals" | "delegated_approvals" | "delegated_decide" => Some("G5"),
        "per_principal_attribution" => Some("G6"),
        _ => None,
    }
}

fn unknown_entry_value(entry: &str, key: &str) -> GrantPolicyError {
    match deferred_unit(key) {
        Some(unit) => GrantPolicyError::new(format!("{entry}: {key} requires unit {unit}")),
        None => GrantPolicyError::new(format!("{entry}: unknown grant field {key:?}")),
    }
}

impl GrantPolicy {
    pub(crate) fn new(
        entries: Vec<GrantConfigEntry>,
        groups_claim: String,
        nodes: &[String],
    ) -> Result<Self, GrantPolicyError> {
        if !bounded(&groups_claim, 256) {
            return Err(GrantPolicyError::new("invalid grants_groups_claim"));
        }
        let entries = entries
            .into_iter()
            .enumerate()
            .map(|(index, GrantConfigEntry(raw))| parse_entry(index, raw, nodes))
            .collect::<Result<Vec<_>, _>>()?;
        Self::validate_static(entries.iter())?;
        Ok(Self {
            entries,
            groups_claim,
        })
    }

    pub(crate) fn groups_claim(&self) -> Option<&str> {
        self.entries
            .iter()
            .any(|entry| matches!(entry.selector, GrantSelector::Group(_)))
            .then_some(self.groups_claim.as_str())
    }

    pub(crate) fn validate_static<'a>(
        entries: impl IntoIterator<Item = &'a GrantEntry>,
    ) -> Result<(), GrantPolicyError> {
        let mut emails = BTreeMap::<&str, &GrantEntry>::new();
        for entry in entries {
            if let GrantSelector::Email(email) = &entry.selector {
                if let Some(old) = emails.insert(email, entry) {
                    if !old.same_power(entry) {
                        return Err(GrantPolicyError::new(format!(
                            "grant entries {:?} and {:?} conflict at the email tier",
                            old.name, entry.name
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    pub(crate) fn matching<'a, 'email>(
        &'a self,
        emails: impl IntoIterator<Item = &'email str>,
        groups: &[String],
        at: i64,
    ) -> Vec<&'a GrantEntry> {
        let emails: Vec<_> = emails.into_iter().collect();
        self.entries
            .iter()
            .filter(|entry| {
                entry.is_active(at)
                    && match &entry.selector {
                        GrantSelector::Email(key) => emails.contains(&key.as_str()),
                        GrantSelector::Group(key) => groups.contains(key),
                    }
            })
            .collect()
    }

    pub(crate) fn resolve(matches: &[&GrantEntry]) -> Result<Option<GrantDecision>, GrantConflict> {
        let Some(tier) = matches.iter().map(|entry| entry.tier()).min() else {
            return Ok(None);
        };
        let legacy = matches.iter().any(|entry| entry.legacy_viewer);
        let (winning, shadowed): (Vec<_>, Vec<_>) = matches
            .iter()
            .copied()
            .partition(|entry| legacy || entry.tier() == tier);
        let shadowed = shadowed
            .into_iter()
            .map(|entry| entry.name.clone())
            .collect();
        let (index, first) = winning
            .iter()
            .enumerate()
            .min_by(|(_, left), (_, right)| {
                (left.tier(), &left.name, &left.selector).cmp(&(
                    right.tier(),
                    &right.name,
                    &right.selector,
                ))
            })
            .expect("at least one winning grant");
        if winning.iter().any(|entry| !first.same_power(entry)) {
            return Err(GrantConflict {
                entries: winning.iter().map(|entry| entry.name.clone()).collect(),
                shadowed,
                legacy_viewer_only: legacy
                    && winning
                        .iter()
                        .all(|entry| entry.preset != GrantPreset::Owner),
            });
        }
        let mut chosen = (*first).clone();
        chosen.expires_at = winning.iter().filter_map(|entry| entry.expires_at).min();
        let coalesced = winning
            .iter()
            .enumerate()
            .filter(|(position, _)| *position != index)
            .map(|(_, entry)| entry.name.clone())
            .collect();
        Ok(Some(GrantDecision {
            chosen,
            coalesced,
            shadowed,
        }))
    }
}

fn parse_entry(
    index: usize,
    mut raw: BTreeMap<String, Value>,
    nodes: &[String],
) -> Result<GrantEntry, GrantPolicyError> {
    let default_name = format!("grants[{index}]");
    let name = match raw.remove("name") {
        None => default_name,
        Some(Value::String(name)) if bounded(&name, 256) => name,
        _ => {
            return Err(GrantPolicyError::new(format!(
                "{default_name}: invalid name"
            )))
        }
    };
    let error = |message| GrantPolicyError::new(format!("{name}: {message}"));
    if raw.contains_key("permissions") {
        return Err(unknown_entry_value(&name, "permissions"));
    }

    let mut selector = match raw.remove("match") {
        Some(Value::Object(selector)) => selector,
        _ => return Err(error("match requires exactly one email or group selector")),
    };
    for key in selector.keys() {
        if !matches!(key.as_str(), "email" | "group") {
            return Err(unknown_entry_value(&name, key));
        }
    }
    let selector = match (selector.remove("email"), selector.remove("group")) {
        (Some(Value::String(email)), None) if bounded(&email, 320) => GrantSelector::Email(email),
        (None, Some(Value::String(group))) if bounded(&group, 320) => GrantSelector::Group(group),
        _ => {
            return Err(error(
                "match requires exactly one non-empty email or group selector",
            ))
        }
    };

    let preset = match raw.remove("preset").as_ref().and_then(Value::as_str) {
        Some("owner") => GrantPreset::Owner,
        Some("operator") => GrantPreset::Operator,
        Some("viewer") => GrantPreset::Viewer,
        Some("approver") => return Err(unknown_entry_value(&name, "approver")),
        _ => return Err(error("preset requires owner, operator or viewer")),
    };
    let mut scope: Vec<Scope> = match raw.remove("scope") {
        None if preset == GrantPreset::Owner => vec![Scope::Fleet],
        Some(value) => serde_json::from_value(value).map_err(|_| error("invalid scope"))?,
        None => return Err(error("scope is required")),
    };
    if !valid_scopes(nodes, &scope) {
        return Err(error(
            "scope must be non-empty and name only configured nodes",
        ));
    }
    if preset == GrantPreset::Owner && scope != [Scope::Fleet] {
        return Err(error(
            "the owner preset requires exactly fleet scope; a scoped owner requires unit G2",
        ));
    }
    scope.sort_unstable();
    scope.dedup();

    let expires_at = match raw.remove("expires_at") {
        Some(Value::String(value)) if value == "never" => None,
        Some(Value::Number(value)) => Some(
            value
                .as_i64()
                .filter(|at| *at > 0)
                .ok_or_else(|| error("expires_at requires a positive Unix time or \"never\""))?,
        ),
        _ => {
            return Err(error(
                "expires_at requires a positive Unix time or \"never\"",
            ))
        }
    };
    if let Some(key) = raw.keys().next() {
        return Err(unknown_entry_value(&name, key));
    }
    Ok(GrantEntry {
        name,
        selector,
        preset,
        scope,
        expires_at,
        legacy_viewer: false,
    })
}

#[cfg(test)]
mod tests;
