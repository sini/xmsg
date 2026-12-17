use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{bounded, valid_scopes, Scope};

#[derive(Clone, Debug, Deserialize)]
#[serde(transparent)]
pub(crate) struct GrantConfigEntry(BTreeMap<String, Value>);

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Permission {
    Observe,
    ObserveFull,
    History,
    ExecutorObserve,
    LiveView,
    Transcript,
    ObserveTranscript,
    TerminalView,
    TerminalInput,
    Dispatch,
    LaunchUnsafe,
    Send,
    Operate,
    Steer,
    Interrupt,
    Resume,
    Stop,
    #[serde(rename = "decide")]
    RetiredDecide,
    Approve,
    DeclineHeld,
    Device,
    Admin,
}

impl Permission {
    const OWNER_PERMISSIONS: &'static [Self] = &[
        Self::Observe,
        Self::ObserveFull,
        Self::History,
        Self::ExecutorObserve,
        Self::LiveView,
        Self::Transcript,
        Self::TerminalView,
        Self::TerminalInput,
        Self::Dispatch,
        Self::LaunchUnsafe,
        Self::Send,
        Self::Operate,
        Self::Steer,
        Self::Interrupt,
        Self::Resume,
        Self::Stop,
        Self::Approve,
        Self::Device,
        Self::Admin,
    ];

    pub(crate) fn is_host_owner_effect(self) -> bool {
        matches!(
            self,
            Self::LiveView
                | Self::TerminalView
                | Self::TerminalInput
                | Self::Dispatch
                | Self::LaunchUnsafe
                | Self::Send
                | Self::Operate
                | Self::Steer
                | Self::Interrupt
                | Self::Resume
                | Self::Stop
                | Self::Approve
                | Self::DeclineHeld
        )
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum GrantPreset {
    Owner,
    Operator,
    Viewer,
    Approver,
}

impl GrantPreset {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Operator => "operator",
            Self::Viewer => "viewer",
            Self::Approver => "approver",
        }
    }

    pub(crate) fn permissions(self) -> Vec<Permission> {
        let mut perms = match self {
            Self::Owner => Permission::OWNER_PERMISSIONS.to_vec(),
            Self::Operator => Permission::OWNER_PERMISSIONS
                .iter()
                .copied()
                .filter(|p| {
                    !matches!(
                        p,
                        Permission::Admin
                            | Permission::Approve
                            | Permission::LaunchUnsafe
                            | Permission::Transcript
                    )
                })
                .collect(),
            Self::Viewer => vec![Permission::Observe],
            Self::Approver => vec![
                Permission::ObserveFull,
                Permission::ExecutorObserve,
                Permission::Approve,
            ],
        };
        perms.sort_unstable();
        perms.dedup();
        perms
    }
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum GrantSelector {
    Subject { iss: String, sub: String },
    Email(String),
    Group(String),
    Reviewer(String),
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TranscriptTarget {
    pub node: String,
    pub endpoint: String,
    pub origin: String,
    pub registration: String,
    pub activity: crate::observe::harness_live::ActivityWitness,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GrantEntry {
    pub name: String,
    pub selector: GrantSelector,
    pub preset: Option<GrantPreset>,
    #[serde(default)]
    pub permissions: Vec<Permission>,
    pub scope: Vec<Scope>,
    pub expires_at: Option<i64>,
    pub legacy_viewer: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transcript_targets: Vec<TranscriptTarget>,
}

impl GrantEntry {
    pub(crate) fn legacy_owner(email: &str) -> Self {
        Self {
            name: format!("allowlist[{email}]"),
            selector: GrantSelector::Email(email.into()),
            preset: Some(GrantPreset::Owner),
            permissions: GrantPreset::Owner.permissions(),
            scope: vec![Scope::Fleet],
            expires_at: None,
            legacy_viewer: false,
            transcript_targets: Vec::new(),
        }
    }

    pub(crate) fn tier(&self) -> u8 {
        match self.selector {
            GrantSelector::Subject { .. } => 1,
            GrantSelector::Email(_) => 2,
            GrantSelector::Group(_) => 3,
            GrantSelector::Reviewer(_) => 4,
        }
    }

    pub(crate) fn has_permission(&self, permission: Permission) -> bool {
        if self.permissions.is_empty() {
            self.preset
                .is_some_and(|preset| preset.permissions().contains(&permission))
        } else {
            self.permissions.contains(&permission)
        }
    }

    pub(crate) fn effective_permissions(&self) -> Vec<Permission> {
        if self.permissions.is_empty() {
            self.preset.map_or_else(Vec::new, GrantPreset::permissions)
        } else {
            self.permissions.clone()
        }
    }

    pub(crate) fn backfill_permissions(&mut self) {
        if self.permissions.is_empty() {
            if let Some(preset) = self.preset {
                self.permissions = preset.permissions();
            }
        }
    }

    fn preset_rank(&self) -> u8 {
        match self.preset {
            Some(GrantPreset::Owner) => 0,
            Some(GrantPreset::Operator) => 1,
            Some(GrantPreset::Viewer) => 2,
            Some(GrantPreset::Approver) => 3,
            None => 4,
        }
    }

    pub(crate) fn same_power(&self, other: &Self) -> bool {
        self.permissions == other.permissions && self.scope == other.scope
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
        let mut subjects = BTreeMap::<(&str, &str), &GrantEntry>::new();
        let mut emails = BTreeMap::<&str, &GrantEntry>::new();
        let mut reviewers = BTreeMap::<&str, &GrantEntry>::new();
        let mut names = BTreeMap::<&str, &GrantEntry>::new();
        for entry in entries {
            if let Some(old) = names.insert(&entry.name, entry) {
                if matches!(&entry.selector, GrantSelector::Reviewer(_))
                    || matches!(&old.selector, GrantSelector::Reviewer(_))
                {
                    return Err(GrantPolicyError::new(format!(
                        "duplicate reviewer grant name {:?}",
                        entry.name
                    )));
                }
            }
            match &entry.selector {
                GrantSelector::Subject { iss, sub } => {
                    if let Some(old) = subjects.insert((iss.as_str(), sub.as_str()), entry) {
                        if !old.same_power(entry) {
                            return Err(GrantPolicyError::new(format!(
                                "grant entries {:?} and {:?} conflict at the subject tier",
                                old.name, entry.name
                            )));
                        }
                    }
                }
                GrantSelector::Email(email) => {
                    if let Some(old) = emails.insert(email, entry) {
                        if !old.same_power(entry) {
                            return Err(GrantPolicyError::new(format!(
                                "grant entries {:?} and {:?} conflict at the email tier",
                                old.name, entry.name
                            )));
                        }
                    }
                }
                GrantSelector::Reviewer(label) => {
                    if entry.expires_at.is_none() {
                        return Err(GrantPolicyError::new(format!(
                            "{:?}: reviewer expiry must be finite",
                            entry.name
                        )));
                    }
                    if let Some(prior) = reviewers.insert(label, entry) {
                        return Err(GrantPolicyError::new(format!(
                            "grant entries {:?} and {:?} repeat reviewer label",
                            prior.name, entry.name
                        )));
                    }
                }
                GrantSelector::Group(_) => {}
            }
        }
        Ok(())
    }

    pub(crate) fn matching<'a, 'email>(
        &'a self,
        subject: Option<(&str, &str)>,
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
                        GrantSelector::Subject { iss, sub } => {
                            subject.is_some_and(|(i, s)| i == iss && s == sub)
                        }
                        GrantSelector::Email(key) => emails.contains(&key.as_str()),
                        GrantSelector::Group(key) => groups.contains(key),
                        GrantSelector::Reviewer(_) => false,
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
                (left.tier(), left.preset_rank(), &left.name, &left.selector).cmp(&(
                    right.tier(),
                    right.preset_rank(),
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
                        .all(|entry| entry.preset != Some(GrantPreset::Owner)),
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

    let mut selector = match raw.remove("match") {
        Some(Value::Object(selector)) => selector,
        _ => {
            return Err(error(
                "match requires exactly one subject, email, group or reviewer selector",
            ))
        }
    };
    for key in selector.keys() {
        if !matches!(key.as_str(), "subject" | "email" | "group" | "reviewer") {
            return Err(unknown_entry_value(&name, key));
        }
    }
    let selector =
        match (
            selector.remove("subject"),
            selector.remove("email"),
            selector.remove("group"),
            selector.remove("reviewer"),
        ) {
            (Some(subject_val), None, None, None) => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct SubjectSelector {
                    iss: String,
                    sub: String,
                }
                let parsed: SubjectSelector = serde_json::from_value(subject_val)
                    .map_err(|_| error("subject selector requires iss and sub"))?;
                if !bounded(&parsed.iss, 2_048) || !bounded(&parsed.sub, 512) {
                    return Err(error(
                        "subject selector requires bounded non-empty iss and sub",
                    ));
                }
                GrantSelector::Subject {
                    iss: parsed.iss,
                    sub: parsed.sub,
                }
            }
            (None, Some(Value::String(email)), None, None) if bounded(&email, 320) => {
                GrantSelector::Email(email)
            }
            (None, None, Some(Value::String(group)), None) if bounded(&group, 320) => {
                GrantSelector::Group(group)
            }
            (None, None, None, Some(Value::String(label)))
                if bounded(&label, 128)
                    && label.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
                    }) =>
            {
                GrantSelector::Reviewer(label)
            }
            _ => return Err(error(
                "match requires exactly one non-empty subject, email, group or reviewer selector",
            )),
        };

    let (preset, permissions) = match (raw.remove("preset"), raw.remove("permissions")) {
        (Some(preset_val), None) => {
            let preset = match preset_val.as_str() {
                Some("owner") => GrantPreset::Owner,
                Some("operator") => GrantPreset::Operator,
                Some("viewer") => GrantPreset::Viewer,
                Some("approver") => GrantPreset::Approver,
                _ => return Err(error("preset requires owner, operator, viewer or approver")),
            };
            (Some(preset), preset.permissions())
        }
        (None, Some(perms_val)) => {
            let mut perms: Vec<Permission> = serde_json::from_value(perms_val)
                .map_err(|_| error("permissions must be an array of valid permission names"))?;
            if perms.is_empty() {
                return Err(error("permissions must be non-empty"));
            }
            if perms.contains(&Permission::RetiredDecide) {
                return Err(error("permission decide was removed; use approve"));
            }
            perms.sort_unstable();
            perms.dedup();
            (None, perms)
        }
        (Some(_), Some(_)) => return Err(error("specify either preset or permissions, not both")),
        (None, None) => return Err(error("requires either preset or permissions")),
    };
    let mut scope: Vec<Scope> = match raw.remove("scope") {
        None if preset == Some(GrantPreset::Owner) => vec![Scope::Fleet],
        Some(value) => serde_json::from_value(value).map_err(|_| error("invalid scope"))?,
        None => return Err(error("scope is required")),
    };
    if !valid_scopes(nodes, &scope) {
        return Err(error(
            "scope must be non-empty and name only configured nodes",
        ));
    }
    scope.sort_unstable();
    scope.dedup();

    let transcript_targets: Vec<TranscriptTarget> = raw
        .remove("transcript_targets")
        .map_or(Ok(Vec::new()), |value| {
            serde_json::from_value(value).map_err(|_| error("invalid transcript targets"))
        })?;
    if permissions.contains(&Permission::ObserveTranscript) {
        if !permissions.contains(&Permission::Observe) || !permissions.contains(&Permission::ObserveFull)
            || scope.len() != transcript_targets.len()
            || scope.iter().any(|scope| !matches!(scope, Scope::Session { node, endpoint }
                if transcript_targets.iter().filter(|target| target.node == *node && target.endpoint == *endpoint).count() == 1))
            || transcript_targets.iter().any(|target|
                !target.activity.valid()
                    || !crate::harness_transcript::valid_fingerprint(&target.origin)
                    || !crate::harness_transcript::valid_fingerprint(&target.registration)
                    || !target.endpoint.split_once('@').is_some_and(|(session, node)|
                        node == target.node && crate::claim::is_uuid_shaped(session)))
        {
            return Err(error("observe_transcript requires observe, observe_full and one pinned transcript target per exact session scope"));
        }
    } else if !transcript_targets.is_empty() {
        return Err(error("transcript targets require observe_transcript"));
    }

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
        permissions,
        scope,
        expires_at,
        legacy_viewer: false,
        transcript_targets,
    })
}

#[cfg(test)]
mod tests;
