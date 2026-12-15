use super::{
    audit, bounded, decode, encode, fresh, generation_after, handle_digest, issue, now, opaque,
    persist_record, set_generation, valid_scopes, Authority, AuthorityConfig, AuthorityError,
    Class, GrantPolicy, Grants, InvalidationReason, Issued, NewRecord, Record, Result, Scope,
    State, Stored,
};
use crate::enroll_ca::VerifiedClaims;
use rusqlite::{params, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    time::Instant,
};

const MAX_VIEWER_SECS: i64 = 90 * 86_400;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct ViewerPolicy {
    pub(crate) viewer_allowlist: Vec<AllowlistEntry>,
    pub(crate) viewer_groups: Vec<GroupEntry>,
    pub(crate) viewer_groups_claim: String,
    pub(crate) viewer_max_secs: u64,
}

impl Default for ViewerPolicy {
    fn default() -> Self {
        Self {
            viewer_allowlist: Vec::new(),
            viewer_groups: Vec::new(),
            viewer_groups_claim: "groups".into(),
            viewer_max_secs: MAX_VIEWER_SECS as u64,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AllowlistEntry {
    email: String,
    scope: Vec<Scope>,
    expires_at: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GroupEntry {
    group: String,
    scope: Vec<Scope>,
    expires_at: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
enum Rule {
    Email(String),
    Group(String),
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct ViewerGrant {
    scope: Vec<Scope>,
    expires_at: i64,
    rules: Vec<Rule>,
    groups_claim: Option<String>,
}

impl ViewerGrant {
    fn arm(&self) -> &'static str {
        match (self.rules.first(), self.rules.last()) {
            (Some(Rule::Email(_)), Some(Rule::Group(_))) => "allowlist_and_groups",
            (Some(Rule::Email(_)), _) => "allowlist",
            _ => "groups",
        }
    }
}

impl ViewerPolicy {
    pub(super) fn normalized(mut self, config: &AuthorityConfig, at: i64) -> Result<Self> {
        if !bounded(&self.viewer_groups_claim, 256) {
            return Err(AuthorityError::ViewerPolicy("invalid viewer_groups_claim"));
        }
        if !(1..=MAX_VIEWER_SECS as u64).contains(&self.viewer_max_secs) {
            return Err(AuthorityError::ViewerPolicy(
                "viewer_max_secs must be between 1 and 7,776,000",
            ));
        }
        let expiry_limit = at.saturating_add(self.viewer_max_secs as i64);
        let normalize_scope = |scope: &mut Vec<Scope>, expiry: i64| -> Result<()> {
            if !valid_scopes(&config.nodes, scope) {
                return Err(AuthorityError::ViewerPolicy(
                    "each viewer entry requires a non-empty scope over configured nodes",
                ));
            }
            if expiry <= 0 || expiry > expiry_limit {
                return Err(AuthorityError::ViewerPolicy(
                    "viewer expires_at must be a Unix time within viewer_max_secs",
                ));
            }
            scope.sort_unstable();
            scope.dedup();
            Ok(())
        };
        for entry in &mut self.viewer_allowlist {
            if !bounded(&entry.email, 320) {
                return Err(AuthorityError::ViewerPolicy(
                    "invalid viewer allowlist email",
                ));
            }
            if config.allowlist.contains(&entry.email) {
                return Err(AuthorityError::ViewerPolicy(
                    "an email cannot appear in both owner and viewer allowlists",
                ));
            }
            normalize_scope(&mut entry.scope, entry.expires_at)?;
        }
        for entry in &mut self.viewer_groups {
            if !bounded(&entry.group, 320) {
                return Err(AuthorityError::ViewerPolicy("invalid viewer group name"));
            }
            normalize_scope(&mut entry.scope, entry.expires_at)?;
        }
        self.viewer_allowlist.sort_unstable_by(|a, b| {
            (&a.email, &a.scope, a.expires_at).cmp(&(&b.email, &b.scope, b.expires_at))
        });
        self.viewer_allowlist.dedup();
        self.viewer_groups.sort_unstable_by(|a, b| {
            (&a.group, &a.scope, a.expires_at).cmp(&(&b.group, &b.scope, b.expires_at))
        });
        self.viewer_groups.dedup();
        if self
            .viewer_allowlist
            .windows(2)
            .any(|pair| pair[0].email == pair[1].email && pair[0].scope != pair[1].scope)
        {
            return Err(AuthorityError::ViewerPolicy(
                "duplicate viewer allowlist entries must have identical scopes",
            ));
        }
        if self
            .viewer_groups
            .windows(2)
            .any(|pair| pair[0].group == pair[1].group && pair[0].scope != pair[1].scope)
        {
            return Err(AuthorityError::ViewerPolicy(
                "duplicate viewer group entries must have identical scopes",
            ));
        }
        Ok(self)
    }

    pub(super) fn groups_claim(&self) -> Option<&str> {
        (!self.viewer_groups.is_empty()).then_some(self.viewer_groups_claim.as_str())
    }

    pub(super) fn grant_entries(
        &self,
    ) -> impl Iterator<Item = super::grant_policy::GrantEntry> + '_ {
        use super::grant_policy::{GrantEntry, GrantPreset, GrantSelector};
        self.viewer_allowlist
            .iter()
            .map(|entry| GrantEntry {
                name: format!("viewer_allowlist[{}]", entry.email),
                selector: GrantSelector::Email(entry.email.clone()),
                preset: Some(GrantPreset::Viewer),
                permissions: GrantPreset::Viewer.permissions(),
                scope: entry.scope.clone(),
                expires_at: Some(entry.expires_at),
                legacy_viewer: true,
                transcript_targets: Vec::new(),
            })
            .chain(self.viewer_groups.iter().map(|entry| GrantEntry {
                name: format!("viewer_groups[{}]", entry.group),
                selector: GrantSelector::Group(entry.group.clone()),
                preset: Some(GrantPreset::Viewer),
                permissions: GrantPreset::Viewer.permissions(),
                scope: entry.scope.clone(),
                expires_at: Some(entry.expires_at),
                legacy_viewer: true,
                transcript_targets: Vec::new(),
            }))
    }

    fn matches<'a>(
        &'a self,
        email: Option<&'a str>,
        groups: &'a [String],
        groups_claim: Option<&'a str>,
        at: i64,
    ) -> impl Iterator<Item = (Rule, &'a [Scope], i64)> {
        self.viewer_allowlist
            .iter()
            .filter(move |entry| Some(entry.email.as_str()) == email && entry.expires_at > at)
            .map(|entry| {
                (
                    Rule::Email(entry.email.clone()),
                    entry.scope.as_slice(),
                    entry.expires_at,
                )
            })
            .chain(
                self.viewer_groups
                    .iter()
                    .filter(move |entry| {
                        groups_claim == self.groups_claim()
                            && groups_claim.is_some()
                            && groups.contains(&entry.group)
                            && entry.expires_at > at
                    })
                    .map(|entry| {
                        (
                            Rule::Group(entry.group.clone()),
                            entry.scope.as_slice(),
                            entry.expires_at,
                        )
                    }),
            )
    }

    fn select(
        &self,
        email: Option<&str>,
        groups: &[String],
        groups_claim: Option<&str>,
        at: i64,
    ) -> Result<Option<ViewerGrant>> {
        let mut entries = self.matches(email, groups, groups_claim, at);
        let Some((rule, scope, mut expires_at)) = entries.next() else {
            return Ok(None);
        };
        let mut rules = vec![rule];
        for (rule, entry_scope, expiry) in entries {
            if entry_scope != scope {
                return Err(AuthorityError::ViewerPolicy(
                    "matching viewer entries must have identical scopes",
                ));
            }
            rules.push(rule);
            expires_at = expires_at.min(expiry);
        }
        rules.sort_unstable();
        rules.dedup();
        let groups_claim = rules
            .iter()
            .any(|rule| matches!(rule, Rule::Group(_)))
            .then(|| self.viewer_groups_claim.clone());
        Ok(Some(ViewerGrant {
            scope: scope.to_vec(),
            expires_at,
            rules,
            groups_claim,
        }))
    }

    fn retains(&self, grant: &ViewerGrant, at: i64) -> bool {
        let email = grant.rules.iter().find_map(|rule| match rule {
            Rule::Email(email) => Some(email.as_str()),
            Rule::Group(_) => None,
        });
        let groups = grant
            .rules
            .iter()
            .filter_map(|rule| match rule {
                Rule::Group(group) => Some(group.clone()),
                Rule::Email(_) => None,
            })
            .collect::<Vec<_>>();
        matches!(
            self.select(email, &groups, grant.groups_claim.as_deref(), at),
            Ok(Some(current))
                if current.scope == grant.scope
                    && current.rules == grant.rules
                    && current.groups_claim == grant.groups_claim
                    && current.expires_at >= grant.expires_at
        )
    }
}

fn viewer_audit(
    tx: &Transaction<'_>,
    at: i64,
    action: &str,
    principal: Option<&str>,
    record_id: Option<&str>,
    arm: Option<&str>,
    scope: Option<&[Scope]>,
) -> Result<()> {
    let scope = scope.map(|scope| encode(&scope)).transpose()?;
    tx.execute(
        "INSERT INTO audit(at, action, principal, record_id, via, read_scope)
         SELECT ?1, ?2, ?3, ?4, ?5, ?6
         WHERE ?4 IS NULL OR NOT EXISTS (
             SELECT 1 FROM audit WHERE record_id = ?4 AND action = ?2
                 AND read_scope IS ?6 AND at >= ?1 - ?1 % 60 AND at < ?1 - ?1 % 60 + 60
         )",
        params![at, action, principal, record_id, arm, scope],
    )?;
    Ok(())
}

fn viewer_identity(tx: &Transaction<'_>, issuer: &str, subject: &str) -> Result<Option<String>> {
    tx.query_row(
        "SELECT principal FROM viewers WHERE issuer = ?1 AND subject = ?2",
        params![issuer, subject],
        |row| row.get(0),
    )
    .optional()
    .map_err(Into::into)
}

fn viewer_principal(
    tx: &Transaction<'_>,
    issuer: &str,
    subject: &str,
    grant: &ViewerGrant,
) -> Result<String> {
    let principal = if let Some(principal) = viewer_identity(tx, issuer, subject)? {
        principal
    } else {
        let principal = opaque()?;
        tx.execute(
            "INSERT INTO viewers(principal, issuer, subject) VALUES (?1, ?2, ?3)",
            params![principal, issuer, subject],
        )?;
        principal
    };
    for rule in &grant.rules {
        let Rule::Email(email) = rule else { continue };
        tx.execute(
            "INSERT OR IGNORE INTO viewer_emails(email, principal) VALUES (?1, ?2)",
            params![email, principal],
        )?;
        let bound: String = tx.query_row(
            "SELECT principal FROM viewer_emails WHERE email = ?1",
            [email],
            |row| row.get(0),
        )?;
        if bound != principal {
            return Err(AuthorityError::Denied);
        }
    }
    Ok(principal)
}

impl Authority {
    /// A live viewer or community cookie: neither may pair a device or command.
    pub(in crate::mission_control) fn read_only_cookie(&self, handle: &str) -> bool {
        let (Ok(digest), Ok(state)) = (handle_digest(handle), self.locked()) else {
            return false;
        };
        state
            .by_digest
            .get(&digest)
            .and_then(|id| state.records.get(id))
            .is_some_and(|entry| {
                matches!(entry.record.class, Class::Viewer | Class::Community)
                    && fresh(&entry.record, now())
            })
    }

    pub(crate) fn login_verified(
        &self,
        claims: &VerifiedClaims,
        configured_issuer: &str,
        groups_claim: Option<&str>,
        refresh: Option<&[u8]>,
    ) -> Result<Issued> {
        let at = now();
        let email = claims
            .email
            .as_deref()
            .filter(|email| claims.email_verified && bounded(email, 320));
        if !bounded(&claims.iss, 2_048) || !bounded(&claims.sub, 512) {
            return Err(AuthorityError::Denied);
        }
        let mut state = self.locked()?;
        if !state.grant_policy.entries.is_empty() {
            return Err(AuthorityError::Denied);
        }
        let generation = state.last_generation;
        let configured_viewer = claims.iss == configured_issuer;
        if configured_viewer && groups_claim != state.viewer_policy.groups_claim() {
            let tx = state.conn.transaction()?;
            viewer_audit(
                &tx,
                at,
                "viewer_policy_changed_during_login",
                None,
                None,
                None,
                None,
            )?;
            tx.commit()?;
            return Err(AuthorityError::Denied);
        }
        let grant = if configured_viewer {
            state
                .viewer_policy
                .select(email, &claims.groups, groups_claim, at)
        } else {
            Ok(None)
        };
        let conflict_rules = if grant.is_err() {
            state
                .viewer_policy
                .matches(email, &claims.groups, groups_claim, at)
                .map(|(rule, _, _)| rule)
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        let State { conn, records, .. } = &mut *state;
        let tx = conn.transaction()?;
        let owner: Option<(String, String)> = tx
            .query_row(
                "SELECT principal, email FROM owners WHERE issuer = ?1 AND subject = ?2",
                params![claims.iss, claims.sub],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let owner_match = owner
            .as_ref()
            .is_some_and(|(_, email)| self.allowlist.contains(email))
            || email.is_some_and(|value| self.allowlist.contains(value));
        let grant = match grant {
            Err(error) => {
                let principal = viewer_identity(&tx, &claims.iss, &claims.sub)?;
                tx.execute(
                    "INSERT INTO audit(at, action, principal, outcome) VALUES (?1, ?2, ?3, ?4)",
                    params![
                        at,
                        if owner_match {
                            "role_conflict"
                        } else {
                            "viewer_policy_conflict"
                        },
                        principal.as_deref().or(email),
                        encode(&conflict_rules)?,
                    ],
                )?;
                tx.commit()?;
                return Err(if owner_match {
                    AuthorityError::RoleConflict
                } else {
                    error
                });
            }
            Ok(grant) => grant,
        };
        let Some(grant) = grant else {
            let principal = viewer_identity(&tx, &claims.iss, &claims.sub)?;
            if !owner_match {
                viewer_audit(
                    &tx,
                    at,
                    "viewer_login_refused",
                    principal.as_deref(),
                    None,
                    None,
                    None,
                )?;
                tx.commit()?;
                return Err(AuthorityError::Denied);
            }
            if principal.as_ref().is_some_and(|principal| {
                records.values().any(|entry| {
                    entry.record.class == Class::Viewer
                        && &entry.record.principal == principal
                        && fresh(&entry.record, at)
                })
            }) {
                viewer_audit(
                    &tx,
                    at,
                    "role_conflict",
                    principal.as_deref(),
                    None,
                    None,
                    None,
                )?;
                tx.commit()?;
                return Err(AuthorityError::RoleConflict);
            }
            tx.commit()?;
            return self.login_owner(
                &mut state,
                email.ok_or(AuthorityError::Denied)?,
                (&claims.iss, &claims.sub),
                claims.display_name.as_deref(),
                refresh,
                at,
            );
        };
        if owner_match {
            viewer_audit(
                &tx,
                at,
                "role_conflict",
                owner
                    .as_ref()
                    .map(|(principal, _)| principal.as_str())
                    .or(email),
                None,
                Some(grant.arm()),
                Some(&grant.scope),
            )?;
            tx.commit()?;
            return Err(AuthorityError::RoleConflict);
        }

        let principal = match viewer_principal(&tx, &claims.iss, &claims.sub, &grant) {
            Ok(principal) => principal,
            Err(AuthorityError::Denied) => {
                tx.rollback()?;
                let tx = state.conn.transaction()?;
                viewer_audit(
                    &tx,
                    at,
                    "viewer_binding_refused",
                    None,
                    None,
                    Some(grant.arm()),
                    Some(&grant.scope),
                )?;
                tx.commit()?;
                return Err(AuthorityError::Denied);
            }
            Err(error) => return Err(error),
        };
        let absolute = grant
            .expires_at
            .min(at.saturating_add(self.config.session_absolute_secs as i64));
        let issued = issue(
            &tx,
            &principal,
            generation,
            at,
            NewRecord {
                class: Class::Viewer,
                parent_record: None,
                grants: Grants::Machine {
                    name: "viewer".into(),
                    scope: grant.scope.clone(),
                    rate: u32::MAX,
                    permissions: Vec::new(),
                },
                idle: at
                    .saturating_add(self.config.session_idle_secs as i64)
                    .min(absolute),
                absolute,
            },
        )?;
        tx.execute(
            "INSERT INTO viewer_records(record_id, grant) VALUES (?1, ?2)",
            params![issued.0.record.record_id, encode(&grant)?],
        )?;
        viewer_audit(
            &tx,
            at,
            "viewer_login",
            Some(&principal),
            Some(&issued.0.record.record_id),
            Some(grant.arm()),
            Some(&grant.scope),
        )?;
        tx.commit()?;
        Ok(state.install(issued))
    }

    pub(in crate::mission_control) fn audit_viewer_subscription(
        &self,
        record: &Record,
        scope: &Scope,
    ) -> Result<()> {
        if self.locked()?.grant_name(&record.record_id)?.is_some() {
            return self.audit_grant_use(record, "grant_subscribe", Some(scope));
        }
        self.audit_viewer_subscription_at(record, scope, now())
    }

    fn audit_viewer_subscription_at(&self, record: &Record, scope: &Scope, at: i64) -> Result<()> {
        if record.class != Class::Viewer {
            return Ok(());
        }
        let mut state = self.locked()?;
        if !state.records.get(&record.record_id).is_some_and(|entry| {
            fresh(&entry.record, at)
                && record.policy_generation == state.record_generation(&entry.record)
        }) {
            return Err(AuthorityError::Denied);
        }
        let tx = state.conn.transaction()?;
        let grant: String = tx.query_row(
            "SELECT grant FROM viewer_records WHERE record_id = ?1",
            [&record.record_id],
            |row| row.get(0),
        )?;
        let grant: ViewerGrant = decode(&grant)?;
        viewer_audit(
            &tx,
            at,
            "viewer_subscribe",
            Some(&record.principal),
            Some(&record.record_id),
            Some(grant.arm()),
            Some(std::slice::from_ref(scope)),
        )?;
        tx.commit()?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn apply_viewer_policy(&self, policy: ViewerPolicy) -> Result<()> {
        self.apply_login_policy(policy, None)
    }

    pub(crate) fn apply_login_policy(
        &self,
        policy: ViewerPolicy,
        grant_policy: Option<GrantPolicy>,
    ) -> Result<()> {
        let mut state = self.locked()?;
        let at = now();
        let policy = policy.normalized(&self.config, at)?;
        let grant_policy = grant_policy.unwrap_or_else(|| state.grant_policy.clone());
        super::general::validate_policy(&self.config, &policy, &grant_policy)?;
        let generation = state.last_generation;
        let State { conn, records, .. } = &mut *state;
        let tx = conn.transaction()?;
        let (generation, revoked) = persist_viewer_policy(&tx, records, &policy, generation, at)?;
        let (generation, revoked_grants) = super::general::persist_general_policy(
            &tx,
            records,
            &self.config,
            &policy,
            &grant_policy,
            generation,
            at,
        )?;
        let (generation, revoked_owners) = super::general::reconcile_email_owners(
            &tx,
            records,
            &self.config,
            &grant_policy,
            generation,
            at,
        )?;
        tx.commit()?;
        let mut revoked_ids = HashSet::new();
        for record in revoked
            .into_iter()
            .chain(revoked_grants)
            .chain(revoked_owners)
        {
            revoked_ids.insert(record.record_id.clone());
            let entry = records
                .get_mut(&record.record_id)
                .expect("record was loaded");
            entry.record = record;
        }
        state.viewer_policy = policy;
        state.grant_policy = grant_policy;
        state.last_generation = generation;
        state.invalidate(
            |registration| {
                revoked_ids
                    .contains(&registration.record_id)
                    .then_some(InvalidationReason::PolicyChanged)
            },
            Instant::now(),
            self.cutoff(),
        );
        Ok(())
    }
}

pub(super) fn persist_viewer_policy(
    tx: &Transaction<'_>,
    records: &HashMap<String, Stored>,
    policy: &ViewerPolicy,
    generation: i64,
    at: i64,
) -> Result<(i64, Vec<Record>)> {
    let previous: Option<String> = tx
        .query_row("SELECT policy FROM viewer_policy WHERE id = 1", [], |row| {
            row.get(0)
        })
        .optional()?;
    let serialized = encode(policy)?;
    if previous.as_deref() == Some(serialized.as_str()) {
        return Ok((generation, Vec::new()));
    }
    tx.execute(
        "INSERT INTO viewer_policy(id, policy) VALUES (1, ?1)
         ON CONFLICT(id) DO UPDATE SET policy = excluded.policy",
        [&serialized],
    )?;
    if previous.is_none() && policy == &ViewerPolicy::default() {
        return Ok((generation, Vec::new()));
    }
    let generation = generation_after(generation)?;
    set_generation(tx, generation)?;
    audit(tx, at, "viewer_policy_applied", None, None)?;
    let mut revoked = Vec::new();
    for entry in records.values() {
        if entry.record.class != Class::Viewer || entry.record.revoked {
            continue;
        }
        let has_general_provenance: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM general_records WHERE record_id=?1)",
            [&entry.record.record_id],
            |row| row.get(0),
        )?;
        if has_general_provenance {
            continue;
        }
        let grant: Option<String> = tx
            .query_row(
                "SELECT grant FROM viewer_records WHERE record_id = ?1",
                [&entry.record.record_id],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(grant) = grant {
            if policy.retains(&decode(&grant)?, at) {
                continue;
            }
        }
        let mut record = entry.record.clone();
        record.revoked = true;
        record.policy_generation = generation;
        persist_record(tx, &entry.digest, &record)?;
        audit(
            tx,
            at,
            "viewer_policy_revoked",
            Some(&record.principal),
            Some(&record.record_id),
        )?;
        revoked.push(record);
    }
    Ok((generation, revoked))
}

#[cfg(test)]
mod tests;
