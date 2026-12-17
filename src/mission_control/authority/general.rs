use super::grant_policy::{GrantDecision, GrantEntry, GrantSelector};
use super::*;
use crate::enroll_ca::VerifiedClaims;
pub(super) mod invites;

#[cfg(test)]
mod selection_tests;
#[derive(Clone, Deserialize, Serialize)]
struct SelectorProof {
    issuer: String,
    subject: String,
    email: Option<String>,
    #[serde(default)]
    bound_emails: Vec<String>,
    #[serde(default)]
    email_conflicted: bool,
    viewer_claim: Option<String>,
    viewer_groups: Vec<String>,
    grant_claim: Option<String>,
    grant_groups: Vec<String>,
    configured_issuer: String,
}

#[derive(Deserialize, Serialize)]
struct RecordGrant {
    proof: SelectorProof,
    chosen: GrantEntry,
}

fn decode_record_grant(raw: &str) -> Result<RecordGrant> {
    let mut decoded: RecordGrant = decode(raw)?;
    decoded.chosen.backfill_permissions();
    Ok(decoded)
}

fn legacy_entries(config: &AuthorityConfig, viewer: &ViewerPolicy) -> Vec<GrantEntry> {
    config
        .allowlist
        .iter()
        .map(|email| GrantEntry::legacy_owner(email))
        .chain(viewer.grant_entries())
        .collect()
}

pub(super) fn validate_policy(
    config: &AuthorityConfig,
    viewer: &ViewerPolicy,
    policy: &GrantPolicy,
) -> Result<()> {
    let legacy = legacy_entries(config, viewer);
    GrantPolicy::validate_static(policy.entries.iter().chain(&legacy))
        .map_err(|error| AuthorityError::GrantPolicy(error.to_string()))
}

fn grant_effects(entry: &GrantEntry) -> &'static str {
    if entry.permissions.iter().any(|p| p.is_host_owner_effect()) {
        "effects run with host-owner authority"
    } else {
        "read-only"
    }
}

pub(super) fn log_policy(config: &AuthorityConfig, viewer: &ViewerPolicy, policy: &GrantPolicy) {
    for entry in policy.entries.iter().chain(&legacy_entries(config, viewer)) {
        let effects = grant_effects(entry);
        tracing::info!(
            grant = entry.name,
            tier = entry.tier(),
            preset = entry.preset.map_or("custom", GrantPreset::name),
            permissions = ?entry.permissions,
            scope = ?entry.scope,
            effects,
            "Mission Control grant configured"
        );
    }
}

impl SelectorProof {
    fn refresh_email_bindings(&mut self, conn: &Connection) -> Result<()> {
        let mut query = conn.prepare(
            "SELECT e.email FROM general_emails e JOIN general_principals p USING(principal)
             WHERE p.issuer = ?1 AND p.subject = ?2
             UNION SELECT email FROM owners WHERE issuer = ?1 AND subject = ?2
             UNION SELECT e.email FROM owner_email_aliases e JOIN owners o USING(principal)
             WHERE o.issuer = ?1 AND o.subject = ?2
             UNION SELECT e.email FROM viewer_emails e JOIN viewers v USING(principal)
             WHERE v.issuer = ?1 AND v.subject = ?2
             ORDER BY email",
        )?;
        self.bound_emails = query
            .query_map(params![self.issuer, self.subject], |row| row.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        self.email_conflicted = match self.email.as_deref() {
            Some(email) => !email_available(conn, self, email)?,
            None => false,
        };
        Ok(())
    }

    fn emails(&self) -> impl Iterator<Item = &str> {
        self.email
            .as_deref()
            .filter(|_| !self.email_conflicted)
            .into_iter()
            .chain(self.bound_emails.iter().map(String::as_str))
    }

    fn resolve(
        &self,
        config: &AuthorityConfig,
        viewer: &ViewerPolicy,
        policy: &GrantPolicy,
        at: i64,
    ) -> std::result::Result<Option<GrantDecision>, super::grant_policy::GrantConflict> {
        let current_issuer = self.issuer == self.configured_issuer;
        let groups_for = |expected: Option<&str>, key: Option<&str>, values: &[String]| {
            if current_issuer && expected.is_some() && key == expected {
                values.to_vec()
            } else {
                Vec::new()
            }
        };
        let group_values = groups_for(
            policy.groups_claim(),
            self.grant_claim.as_deref(),
            &self.grant_groups,
        );
        let viewer_values = groups_for(
            viewer.groups_claim(),
            self.viewer_claim.as_deref(),
            &self.viewer_groups,
        );
        let legacy = legacy_entries(config, viewer);
        let mut matches = policy.matching(
            Some((self.issuer.as_str(), self.subject.as_str())),
            self.emails(),
            &group_values,
            at,
        );
        matches.extend(legacy.iter().filter(|entry| {
            entry.is_active(at)
                && match &entry.selector {
                    GrantSelector::Subject { iss, sub } => {
                        iss == &self.issuer && sub == &self.subject
                    }
                    GrantSelector::Email(email) => {
                        (!entry.legacy_viewer || current_issuer)
                            && self.emails().any(|candidate| candidate == email)
                    }
                    GrantSelector::Group(group) => viewer_values.contains(group),
                    GrantSelector::Reviewer(_) => false,
                }
        }));
        GrantPolicy::resolve(&matches)
    }
}

fn audit_decision(
    tx: &Transaction<'_>,
    at: i64,
    action: &str,
    principal: Option<&str>,
    record: Option<&str>,
    chosen: Option<&GrantEntry>,
    detail: Option<String>,
) -> Result<()> {
    let (name, arm, scope) = match chosen {
        Some(grant) => (
            Some(grant.name.as_str()),
            Some(match grant.selector {
                GrantSelector::Subject { .. } => "subject",
                GrantSelector::Email(_) => "email",
                GrantSelector::Group(_) => "group",
                GrantSelector::Reviewer(_) => "reviewer",
            }),
            Some(encode(&grant.scope)?),
        ),
        None => (None, None, None),
    };
    tx.execute(
        "INSERT INTO audit(at, action, principal, record_id, grant_name, via, read_scope, outcome)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![at, action, principal, record, name, arm, scope, detail],
    )?;
    Ok(())
}

fn email_available(conn: &Connection, proof: &SelectorProof, email: &str) -> Result<bool> {
    let occupied: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM owners WHERE email = ?1 AND (issuer <> ?2 OR subject <> ?3))
         OR EXISTS(SELECT 1 FROM owner_email_aliases e JOIN owners o USING(principal)
                   WHERE e.email = ?1 AND (o.issuer <> ?2 OR o.subject <> ?3))
         OR EXISTS(SELECT 1 FROM viewer_emails e JOIN viewers v USING(principal)
                   WHERE e.email = ?1 AND (v.issuer <> ?2 OR v.subject <> ?3))
         OR EXISTS(SELECT 1 FROM general_emails e JOIN general_principals g USING(principal)
                   WHERE e.email = ?1 AND (g.issuer <> ?2 OR g.subject <> ?3))",
        params![email, proof.issuer, proof.subject],
        |row| row.get(0),
    )?;
    Ok(!occupied)
}

fn bind_principal(
    tx: &Transaction<'_>,
    proof: &SelectorProof,
    grant: &GrantEntry,
) -> Result<String> {
    let email = match &grant.selector {
        GrantSelector::Email(email) => Some(email.as_str()),
        GrantSelector::Subject { .. } | GrantSelector::Group(_) | GrantSelector::Reviewer(_) => {
            None
        }
    };
    let (lookup, insert) = match (grant.preset, email) {
        (Some(GrantPreset::Owner), Some(_)) => (
            "SELECT principal FROM owners WHERE issuer=?1 AND subject=?2",
            "INSERT INTO owners(principal, issuer, subject, email, entitled) VALUES (?1, ?2, ?3, ?4, 1)",
        ),
        (Some(GrantPreset::Viewer), _) => (
            "SELECT principal FROM viewers WHERE issuer=?1 AND subject=?2",
            "INSERT INTO viewers(principal, issuer, subject) VALUES (?1, ?2, ?3)",
        ),
        _ => (
            "SELECT principal FROM general_principals WHERE issuer=?1 AND subject=?2",
            "INSERT INTO general_principals(principal, issuer, subject, email) VALUES (?1, ?2, ?3, ?4)",
        ),
    };
    let bound: Option<String> = tx
        .query_row(lookup, params![proof.issuer, proof.subject], |row| {
            row.get(0)
        })
        .optional()?;
    let principal = if let Some(principal) = bound {
        if grant.preset == Some(GrantPreset::Owner) && email.is_some() {
            tx.execute(
                "UPDATE owners SET entitled=1 WHERE principal=?1",
                [&principal],
            )?;
        }
        principal
    } else {
        let principal = opaque()?;
        if grant.preset == Some(GrantPreset::Viewer) {
            tx.execute(insert, params![principal, proof.issuer, proof.subject])?;
        } else {
            tx.execute(
                insert,
                params![
                    principal,
                    proof.issuer,
                    proof.subject,
                    email.or(proof.email.as_deref())
                ],
            )?;
        }
        principal
    };
    Ok(principal)
}

fn bind_winning_emails<'a>(
    tx: &Transaction<'_>,
    principal: &str,
    decision: &GrantDecision,
    proof: &SelectorProof,
    entries: impl Iterator<Item = &'a GrantEntry>,
    at: i64,
) -> Result<()> {
    let chosen = &decision.chosen;
    let statement = match chosen.preset {
        Some(GrantPreset::Owner) if matches!(chosen.selector, GrantSelector::Email(_)) => {
            "INSERT OR IGNORE INTO owner_email_aliases(email, principal) VALUES (?1, ?2)"
        }
        Some(GrantPreset::Viewer) => {
            "INSERT OR IGNORE INTO viewer_emails(email, principal) VALUES (?1, ?2)"
        }
        _ => "INSERT OR IGNORE INTO general_emails(email, principal) VALUES (?1, ?2)",
    };
    if let GrantSelector::Email(email) = &chosen.selector {
        tx.execute(statement, params![email, principal])?;
    }
    for entry in entries.filter(|entry| {
        decision.coalesced.contains(&entry.name)
            && entry.is_active(at)
            && entry.same_power(chosen)
            && (!entry.legacy_viewer || proof.issuer == proof.configured_issuer)
    }) {
        if let GrantSelector::Email(email) = &entry.selector {
            if proof.emails().any(|candidate| candidate == email) {
                tx.execute(statement, params![email, principal])?;
            }
        }
    }
    Ok(())
}

fn general_grants(chosen: &GrantEntry) -> (Class, Grants) {
    match chosen.preset {
        Some(GrantPreset::Owner) if chosen.scope == [Scope::Fleet] => {
            (Class::Browser, Grants::Owner)
        }
        Some(GrantPreset::Viewer) => (
            Class::Viewer,
            Grants::Machine {
                name: "viewer".into(),
                scope: chosen.scope.clone(),
                rate: u32::MAX,
                permissions: Vec::new(),
            },
        ),
        _ => (
            Class::Browser,
            Grants::Granted {
                preset: chosen.preset,
                permissions: chosen.permissions.clone(),
                scope: chosen.scope.clone(),
                grant_name: chosen.name.clone(),
            },
        ),
    }
}

fn issue_general(
    tx: &Transaction<'_>,
    config: &AuthorityConfig,
    principal: &str,
    generation: i64,
    at: i64,
    chosen: &GrantEntry,
    proof: SelectorProof,
) -> Result<(Issued, [u8; 32])> {
    let (class, grants) = general_grants(chosen);
    let absolute = at
        .saturating_add(config.session_absolute_secs as i64)
        .min(chosen.expiry_limit());
    let issued = issue(
        tx,
        principal,
        generation,
        at,
        NewRecord {
            class,
            parent_record: None,
            grants,
            idle: at
                .saturating_add(config.session_idle_secs as i64)
                .min(absolute),
            absolute,
        },
    )?;
    tx.execute(
        "INSERT INTO general_records(record_id, grant_name, decision) VALUES (?1, ?2, ?3)",
        params![
            issued.0.record.record_id,
            chosen.name,
            encode(&RecordGrant {
                proof,
                chosen: chosen.clone()
            })?
        ],
    )?;
    Ok(issued)
}

impl Authority {
    pub(crate) fn groups_claims(&self) -> Result<(Option<String>, Option<String>)> {
        let state = self.locked()?;
        Ok((
            state.viewer_policy.groups_claim().map(str::to_owned),
            state.grant_policy.groups_claim().map(str::to_owned),
        ))
    }

    pub(crate) fn login_with_grants(
        &self,
        claims: &VerifiedClaims,
        configured_issuer: &str,
        viewer_claim: Option<&str>,
        grant_claim: Option<&str>,
        grant_groups: &[String],
        refresh: Option<&[u8]>,
    ) -> Result<Issued> {
        let at = now();
        if !bounded(&claims.iss, 2048)
            || !bounded(&claims.sub, 512)
            || claims
                .groups
                .iter()
                .chain(grant_groups)
                .any(|group| !bounded(group, 320))
        {
            return Err(AuthorityError::Denied);
        }
        let mut state = self.locked()?;
        if state.grant_policy.entries.is_empty() {
            drop(state);
            return self.login_verified(claims, configured_issuer, viewer_claim, refresh);
        }
        let mut proof = SelectorProof {
            issuer: claims.iss.clone(),
            subject: claims.sub.clone(),
            email: claims
                .email
                .as_ref()
                .filter(|email| claims.email_verified && bounded(email, 320))
                .cloned(),
            bound_emails: Vec::new(),
            email_conflicted: false,
            viewer_claim: viewer_claim.map(str::to_owned),
            viewer_groups: claims.groups.clone(),
            grant_claim: grant_claim.map(str::to_owned),
            grant_groups: grant_groups.to_vec(),
            configured_issuer: configured_issuer.into(),
        };
        let next = state.last_generation;
        let policy = state.grant_policy.clone();
        let viewer = state.viewer_policy.clone();
        if claims.iss == configured_issuer
            && (grant_claim != policy.groups_claim() || viewer_claim != viewer.groups_claim())
        {
            let tx = state.conn.transaction()?;
            audit_decision(
                &tx,
                at,
                "grant_claim_policy_changed",
                None,
                None,
                None,
                None,
            )?;
            tx.commit()?;
            return Err(AuthorityError::Denied);
        }
        let tx = state.conn.transaction()?;
        proof.refresh_email_bindings(&tx)?;
        let existing = tx
            .query_row(
                "SELECT principal FROM general_principals WHERE issuer = ?1 AND subject = ?2
                 UNION ALL SELECT principal FROM owners WHERE issuer = ?1 AND subject = ?2
                 UNION ALL SELECT principal FROM viewers WHERE issuer = ?1 AND subject = ?2
                 LIMIT 1",
                params![proof.issuer, proof.subject],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        let legacy = legacy_entries(&self.config, &viewer);
        if let Some(email) = proof.email.as_deref().filter(|_| proof.email_conflicted) {
            for entry in policy.entries.iter().chain(&legacy).filter(|entry| {
                entry.is_active(at)
                    && (!entry.legacy_viewer || proof.issuer == configured_issuer)
                    && matches!(&entry.selector, GrantSelector::Email(selector) if selector == email)
            }) {
                audit_decision(
                    &tx,
                    at,
                    "grant_binding_refused",
                    existing.as_deref(),
                    None,
                    Some(entry),
                    None,
                )?;
            }
        }
        let decision = match proof.resolve(&self.config, &viewer, &policy, at) {
            Ok(Some(decision)) => decision,
            Ok(None) => {
                audit_decision(
                    &tx,
                    at,
                    "grant_login_refused",
                    existing.as_deref(),
                    None,
                    None,
                    None,
                )?;
                tx.commit()?;
                return Err(AuthorityError::Denied);
            }
            Err(conflict) => {
                let legacy_viewer_only = conflict.legacy_viewer_only;
                let detail = serde_json::json!({"conflicting": conflict.entries, "shadowed": conflict.shadowed});
                audit_decision(
                    &tx,
                    at,
                    if legacy_viewer_only {
                        "viewer_policy_conflict"
                    } else {
                        "role_conflict"
                    },
                    existing.as_deref(),
                    None,
                    None,
                    Some(detail.to_string()),
                )?;
                tx.commit()?;
                return Err(if legacy_viewer_only {
                    AuthorityError::Denied
                } else {
                    AuthorityError::RoleConflict
                });
            }
        };
        let chosen = &decision.chosen;
        if chosen.preset == Some(GrantPreset::Owner) {
            let legacy_viewer: Option<String> = tx.query_row(
                "SELECT v.principal FROM records r
                    JOIN viewers v ON v.principal = json_extract(r.record, '$.principal')
                    LEFT JOIN viewer_records vr ON vr.record_id = r.id
                    LEFT JOIN general_records g ON g.record_id = r.id
                    WHERE v.issuer=?1 AND v.subject=?2
                      AND (vr.record_id IS NOT NULL OR json_extract(g.decision, '$.chosen.legacy_viewer'))
                      AND NOT json_extract(r.record, '$.revoked')
                      AND json_extract(r.record, '$.absolute_expires_at') > ?3
                      AND json_extract(r.record, '$.idle_expires_at') > ?3
                LIMIT 1",
                params![proof.issuer, proof.subject, at],
                |row| row.get(0),
            ).optional()?;
            if let Some(principal) = legacy_viewer {
                audit_decision(
                    &tx,
                    at,
                    "role_conflict",
                    Some(&principal),
                    None,
                    Some(chosen),
                    None,
                )?;
                tx.commit()?;
                return Err(AuthorityError::RoleConflict);
            }
        }
        let principal = bind_principal(&tx, &proof, chosen)?;
        bind_winning_emails(
            &tx,
            &principal,
            &decision,
            &proof,
            policy.entries.iter().chain(&legacy),
            at,
        )?;
        proof.refresh_email_bindings(&tx)?;
        let (class, _) = general_grants(chosen);
        if let Some(refresh) = refresh.filter(|_| class != Class::Viewer) {
            if chosen.preset == Some(GrantPreset::Owner)
                && matches!(chosen.selector, GrantSelector::Email(_))
            {
                save_refresh(&tx, &principal, refresh, at)?;
            } else {
                save_general_refresh(&tx, &principal, refresh, at)?;
            }
        }
        if chosen.preset == Some(GrantPreset::Owner) {
            super::store_verified_send_name(
                &tx,
                &claims.iss,
                &claims.sub,
                claims.display_name.as_deref(),
            )?;
        }
        let issued = issue_general(&tx, &self.config, &principal, next, at, chosen, proof)?;
        let detail = serde_json::json!({
            "coalesced": decision.coalesced,
            "shadowed": decision.shadowed
        });
        audit_decision(
            &tx,
            at,
            "grant_login",
            Some(&principal),
            Some(&issued.0.record.record_id),
            Some(chosen),
            Some(detail.to_string()),
        )?;
        tx.commit()?;
        Ok(state.install(issued))
    }

    pub(in crate::mission_control) fn audit_grant_use(
        &self,
        record: &Record,
        action: &str,
        scope: Option<&Scope>,
    ) -> Result<()> {
        let mut state = self.locked()?;
        let Some(name) = state.grant_name(&record.record_id)? else {
            return Ok(());
        };
        let tx = state.conn.transaction()?;
        let scope = scope.map(|scope| encode(&[scope])).transpose()?;
        tx.execute(
            "INSERT INTO audit(at, action, principal, record_id, grant_name, read_scope) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![now(), action, record.principal, record.record_id, name, scope],
        )?;
        tx.commit()?;
        Ok(())
    }
}

impl State {
    pub(super) fn native_parent_lease(&self, id: &str) -> Result<bool> {
        self.conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM native_parent_leases WHERE record_id=?1)",
                [id],
                |row| row.get(0),
            )
            .map_err(Into::into)
    }

    pub(in crate::mission_control) fn transcript_target(
        &self,
        record: &Record,
        node: &str,
        endpoint: &str,
        at: i64,
    ) -> Option<super::grant_policy::TranscriptTarget> {
        let (_, raw) = self.general_grant(&record.record_id).ok()??;
        let saved = decode_record_grant(&raw).ok()?;
        if !saved.chosen.is_active(at) {
            return None;
        }
        saved
            .chosen
            .transcript_targets
            .into_iter()
            .find(|target| target.node == node && target.endpoint == endpoint)
    }

    pub(super) fn general_grant(&self, id: &str) -> Result<Option<(String, String)>> {
        self.conn
            .query_row(
                "SELECT grant_name, decision FROM general_records WHERE record_id = ?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(Into::into)
    }

    pub(super) fn record_entitled(&self, record: &Record, at: i64) -> Result<bool> {
        if at <= 0 {
            return Ok(false);
        }
        if record.class == Class::Native
            && self.native_parent_lease(&record.record_id)?
            && !record
                .parent_record
                .as_ref()
                .and_then(|id| self.records.get(id))
                .is_some_and(|parent| {
                    parent.record.class == Class::Browser
                        && parent.record.principal == record.principal
                        && parent.record.grants == record.grants
                        && !parent.record.revoked
                        && at < parent.record.absolute_expires_at
                })
        {
            return Ok(false);
        }
        if let Some((_, saved)) = self.general_grant(&record.record_id)? {
            let saved = decode_record_grant(&saved)?;
            let sql = match (&saved.chosen.preset, &saved.chosen.selector) {
                (_, GrantSelector::Reviewer(_)) => {
                    "SELECT EXISTS(SELECT 1 FROM reviewer_principals WHERE principal=?1 AND ?2='urn:xmsg:mission-control:reviewer' AND label=?3)"
                }
                (Some(GrantPreset::Viewer), _) => {
                    "SELECT EXISTS(SELECT 1 FROM viewers WHERE principal=?1 AND issuer=?2 AND subject=?3)"
                }
                (Some(GrantPreset::Owner), GrantSelector::Email(_)) => {
                    "SELECT EXISTS(SELECT 1 FROM owners WHERE principal=?1 AND issuer=?2 AND subject=?3 AND entitled=1)"
                }
                _ => {
                    "SELECT EXISTS(SELECT 1 FROM general_principals WHERE principal=?1 AND issuer=?2 AND subject=?3)"
                }
            };
            let present: bool = self.conn.query_row(
                sql,
                params![record.principal, saved.proof.issuer, saved.proof.subject],
                |row| row.get(0),
            )?;
            if !present {
                return Ok(false);
            }
            return Ok(true);
        }
        match record.class {
            Class::Viewer => Ok(true),
            Class::Machine | Class::Delegated => {
                Ok(self.machine_admin_expiry(record, at)?.is_some())
            }
            Class::Community => self.community_entitled(record),
            Class::Browser | Class::Native => {
                Ok(self.email_owner_expiry(owner_for(record), at)?.is_some())
            }
        }
    }
}

impl State {
    pub(super) fn machine_admin_expiry(&self, record: &Record, at: i64) -> Result<Option<i64>> {
        let principal = owner_for(record);
        let allowlist: String =
            self.conn
                .query_row("SELECT allowlist FROM metadata WHERE id=1", [], |row| {
                    row.get(0)
                })?;
        let config = AuthorityConfig {
            allowlist: decode(&allowlist)?,
            ..AuthorityConfig::default()
        };
        if let Some(decision) = resolve_email_owner_decision(
            &self.conn,
            &config,
            &self.viewer_policy,
            &self.grant_policy,
            principal,
            at,
        )? {
            return Ok(machine_within_minter(record, &decision.chosen)
                .then_some(decision.chosen.expiry_limit()));
        }
        if record.parent_record.is_none() {
            return Ok(None);
        }
        Ok(self
            .admin_record_grant(principal, at)?
            .and_then(|(admin, minter)| {
                machine_within_minter(record, &minter).then_some(admin.absolute_expires_at)
            }))
    }

    pub(super) fn email_owner_expiry(&self, principal: &str, at: i64) -> Result<Option<i64>> {
        let allowlist: String =
            self.conn
                .query_row("SELECT allowlist FROM metadata WHERE id=1", [], |row| {
                    row.get(0)
                })?;
        let config = AuthorityConfig {
            allowlist: decode(&allowlist)?,
            ..AuthorityConfig::default()
        };
        email_owner_expiry(
            &self.conn,
            &config,
            &self.viewer_policy,
            &self.grant_policy,
            principal,
            at,
        )
    }

    pub(super) fn minter_grant(&self, principal: &str, at: i64) -> Result<Option<GrantEntry>> {
        let allowlist: String =
            self.conn
                .query_row("SELECT allowlist FROM metadata WHERE id=1", [], |row| {
                    row.get(0)
                })?;
        let config = AuthorityConfig {
            allowlist: decode(&allowlist)?,
            ..AuthorityConfig::default()
        };
        if let Some(decision) = resolve_email_owner_decision(
            &self.conn,
            &config,
            &self.viewer_policy,
            &self.grant_policy,
            principal,
            at,
        )? {
            return Ok(Some(decision.chosen));
        }
        Ok(self
            .admin_record_grant(principal, at)?
            .map(|(_, entry)| entry))
    }

    pub(super) fn admin_record(&self, principal: &str, at: i64) -> Result<Option<Record>> {
        Ok(self
            .admin_record_grant(principal, at)?
            .map(|(record, _)| record))
    }

    fn admin_record_grant(&self, principal: &str, at: i64) -> Result<Option<(Record, GrantEntry)>> {
        let allowlist: String =
            self.conn
                .query_row("SELECT allowlist FROM metadata WHERE id=1", [], |row| {
                    row.get(0)
                })?;
        let config = AuthorityConfig {
            allowlist: decode(&allowlist)?,
            ..AuthorityConfig::default()
        };
        let mut stmt = self.conn.prepare(
            "SELECT r.id, g.decision FROM general_records g JOIN records r ON r.id = g.record_id
             WHERE json_extract(r.record, '$.principal') = ?1
               AND json_extract(r.record, '$.class') = 'browser'
               AND json_extract(r.record, '$.revoked') = 0
               AND json_extract(r.record, '$.absolute_expires_at') > ?2
             ORDER BY json_extract(r.record, '$.absolute_expires_at') DESC, r.id",
        )?;
        let mut rows = stmt.query(params![principal, at])?;
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            let Some(record) = self.records.get(&id).map(|entry| &entry.record) else {
                continue;
            };
            if record.revoked || record.absolute_expires_at <= at {
                continue;
            }
            let decision: String = row.get(1)?;
            let mut saved = decode_record_grant(&decision)?;
            if !saved.chosen.has_permission(Permission::Admin) {
                continue;
            }
            saved.proof.refresh_email_bindings(&self.conn)?;
            if matches!(saved.proof.resolve(&config, &self.viewer_policy, &self.grant_policy, at),
                Ok(Some(current)) if current.chosen == saved.chosen)
            {
                return Ok(Some((record.clone(), saved.chosen)));
            }
        }
        Ok(None)
    }
}

fn resolve_email_owner_decision(
    conn: &Connection,
    config: &AuthorityConfig,
    viewer: &ViewerPolicy,
    policy: &GrantPolicy,
    principal: &str,
    at: i64,
) -> Result<Option<GrantDecision>> {
    let mut owner_stmt = conn
        .prepare("SELECT issuer, subject, email FROM owners WHERE principal=?1 AND entitled=1")?;
    let owner_rows = owner_stmt
        .query_map([principal], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    if owner_rows.is_empty() {
        return Ok(None);
    }
    let mut alias_stmt = conn.prepare(
        "SELECT a.email FROM owner_email_aliases a JOIN owners o USING(principal)
         WHERE o.principal=?1 AND o.entitled=1",
    )?;
    let mut emails: HashSet<String> = owner_rows
        .iter()
        .map(|(_, _, email)| email.clone())
        .collect();
    for alias in alias_stmt.query_map([principal], |row| row.get::<_, String>(0))? {
        emails.insert(alias?);
    }
    let subjects: HashSet<(String, String)> = owner_rows
        .into_iter()
        .map(|(issuer, subject, _)| (issuer, subject))
        .collect();
    let legacy = legacy_entries(config, viewer);
    let matched = policy
        .entries
        .iter()
        .chain(&legacy)
        .filter(|entry| {
            entry.is_active(at)
                && match &entry.selector {
                    GrantSelector::Subject { iss, sub } => {
                        subjects.contains(&(iss.clone(), sub.clone()))
                    }
                    GrantSelector::Email(value) => emails.contains(value),
                    GrantSelector::Group(_) | GrantSelector::Reviewer(_) => false,
                }
        })
        .collect::<Vec<_>>();
    Ok(match GrantPolicy::resolve(&matched) {
        Ok(Some(decision)) if decision.chosen.has_permission(Permission::Admin) => Some(decision),
        _ => None,
    })
}

fn machine_within_minter(record: &Record, minter: &GrantEntry) -> bool {
    let Grants::Machine {
        scope, permissions, ..
    } = &record.grants
    else {
        return true;
    };
    if !scope
        .iter()
        .all(|requested| super::scope_contained(requested, &minter.scope))
    {
        return false;
    }
    let minter_perms = minter.effective_permissions();
    if permissions.is_empty() {
        minter_perms.contains(&Permission::ObserveFull)
    } else {
        permissions.iter().all(|perm| minter_perms.contains(perm))
    }
}

fn email_owner_expiry(
    conn: &Connection,
    config: &AuthorityConfig,
    viewer: &ViewerPolicy,
    policy: &GrantPolicy,
    principal: &str,
    at: i64,
) -> Result<Option<i64>> {
    Ok(
        resolve_email_owner_decision(conn, config, viewer, policy, principal, at)?
            .map(|decision| decision.chosen.expiry_limit()),
    )
}

pub(super) fn persist_general_policy(
    tx: &Transaction<'_>,
    records: &HashMap<String, Stored>,
    config: &AuthorityConfig,
    viewer: &ViewerPolicy,
    policy: &GrantPolicy,
    generation: i64,
    at: i64,
) -> Result<(i64, Vec<Record>)> {
    let encoded = encode(policy)?;
    let previous: Option<String> = tx
        .query_row(
            "SELECT policy FROM general_policy WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .optional()?;
    let mut generation = generation;
    let changed =
        previous.as_deref() != Some(&encoded) && (previous.is_some() || !policy.entries.is_empty());
    let mut revoke = Vec::new();
    for entry in records.values().filter(|entry| !entry.record.revoked) {
        let saved: Option<String> = tx
            .query_row(
                "SELECT decision FROM general_records WHERE record_id = ?1",
                [&entry.record.record_id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(saved) = saved else {
            continue;
        };
        let mut saved = decode_record_grant(&saved)?;
        let matches = if matches!(saved.chosen.selector, GrantSelector::Reviewer(_)) {
            policy
                .entries
                .iter()
                .any(|current| current.is_active(at) && *current == saved.chosen)
        } else {
            saved.proof.refresh_email_bindings(tx)?;
            saved
                .proof
                .resolve(config, viewer, policy, at)
                .is_ok_and(|decision| {
                    decision.is_some_and(|decision| {
                        let mut current = decision.chosen;
                        if current.legacy_viewer
                            && saved.chosen.legacy_viewer
                            && current.expiry_limit() >= saved.chosen.expiry_limit()
                        {
                            current.expires_at = saved.chosen.expires_at;
                        }
                        current == saved.chosen
                    })
                })
        };
        if !matches {
            revoke.push(entry);
        }
    }
    invites::revoke_removed_invites(tx, policy, at)?;
    let revoked_parent_ids: HashSet<_> = revoke
        .iter()
        .map(|entry| entry.record.record_id.as_str())
        .collect();
    let descendants: Vec<_> = records
        .values()
        .filter(|entry| {
            !entry.record.revoked
                && matches!(entry.record.class, Class::Machine | Class::Delegated)
                && entry
                    .record
                    .parent_record
                    .as_deref()
                    .is_some_and(|id| revoked_parent_ids.contains(id))
        })
        .collect();
    revoke.extend(descendants);
    if changed {
        tx.execute(
            "INSERT INTO general_policy(id, policy) VALUES (1, ?1)
             ON CONFLICT(id) DO UPDATE SET policy = excluded.policy",
            [encoded],
        )?;
        for entry in records.values().filter(|entry| {
            !entry.record.revoked
                && matches!(entry.record.class, Class::Machine | Class::Delegated)
                && entry.record.parent_record.is_none()
        }) {
            if resolve_email_owner_decision(
                tx,
                config,
                viewer,
                policy,
                owner_for(&entry.record),
                at,
            )?
            .is_none_or(|decision| {
                decision.chosen.expiry_limit() < entry.record.absolute_expires_at
                    || !machine_within_minter(&entry.record, &decision.chosen)
            }) {
                revoke.push(entry);
            }
        }
    }
    if changed || !revoke.is_empty() {
        generation = generation_after(generation)?;
        set_generation(tx, generation)?;
        audit(tx, at, "grant_policy_applied", None, None)?;
    }
    let mut revoked = Vec::with_capacity(revoke.len());
    for entry in revoke {
        let mut record = entry.record.clone();
        record.revoked = true;
        record.policy_generation = generation;
        persist_record(tx, &entry.digest, &record)?;
        audit(
            tx,
            at,
            "grant_policy_revoked",
            Some(&record.principal),
            Some(&record.record_id),
        )?;
        revoked.push(record);
    }
    Ok((generation, revoked))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use std::os::unix::fs::PermissionsExt;

    const ISSUER: &str = "https://identity.example.test";

    pub(super) fn policy(entries: Value) -> GrantPolicy {
        GrantPolicy::new(
            serde_json::from_value(entries).unwrap(),
            "operators".into(),
            &["here".into(), "there".into()],
        )
        .unwrap()
    }

    pub(super) fn fixture(grant_policy: GrantPolicy) -> (tempfile::TempDir, AuthorityConfig) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let config = AuthorityConfig {
            allowlist: vec!["owner@example.test".into()],
            grant_policy,
            nodes: vec!["here".into(), "there".into()],
            ..AuthorityConfig::default()
        };
        (dir, config)
    }

    pub(super) fn login(
        authority: &Authority,
        email: Option<&str>,
        subject: &str,
        groups: &[&str],
    ) -> Result<Issued> {
        let claims = VerifiedClaims {
            provider: ISSUER.into(),
            iss: ISSUER.into(),
            sub: subject.into(),
            email: email.map(str::to_owned),
            email_verified: email.is_some(),
            hd: None,
            groups: Vec::new(),
            display_name: None,
            preferred_username: None,
        };
        authority.login_with_grants(
            &claims,
            ISSUER,
            None,
            Some("operators"),
            &groups
                .iter()
                .map(|group| (*group).into())
                .collect::<Vec<_>>(),
            None,
        )
    }

    #[test]
    fn held_decline_authority_uses_current_owner_scope_and_explicit_delegate_grant() {
        let (dir, config) = fixture(policy(json!([{
            "name": "local-owner",
            "match": {"group": "local-owners"},
            "preset": "owner",
            "scope": [{"kind": "node", "node": "here"}],
            "expires_at": "never"
        }])));
        let authority = Authority::open(dir.path(), config.clone()).unwrap();
        let owner = login(&authority, None, "local-owner", &["local-owners"]).unwrap();
        let native = authority.issue_native(&owner.record.record_id).unwrap();
        let fleet_owner =
            login(&authority, Some("owner@example.test"), "fleet-owner", &[]).unwrap();
        let here = super::super::Target {
            node: "here".into(),
            endpoint: "worker@here".into(),
        };
        let there = super::super::Target {
            node: "there".into(),
            endpoint: "worker@there".into(),
        };
        let delegate = |verbs: &[&str]| {
            authority
                .mint_delegated(
                    &fleet_owner.record.principal,
                    super::super::DelegatedGrant {
                        holder: "delegate".into(),
                        verbs: verbs.iter().map(|v| (*v).into()).collect(),
                        targets: vec![here.clone()],
                        presenter: None,
                        expires_at: now() + 60,
                        rate: 1,
                        read_scope: None,
                        confirm_verbs: Vec::new(),
                    },
                )
                .unwrap()
        };
        let sender = delegate(&["send"]);
        let decider = delegate(&["decline_held"]);
        let permitted = |record: &Record, target: &super::super::Target| {
            authority
                .locked()
                .unwrap()
                .command_decline_record(&record.record_id, target)
                .is_ok()
        };
        assert!(permitted(&owner.record, &here));
        assert!(permitted(&native.record, &here));
        assert!(!permitted(&owner.record, &there));
        assert!(!permitted(&native.record, &there));
        assert!(!permitted(&sender.record, &here));
        assert!(permitted(&decider.record, &here));
        assert!(!permitted(&decider.record, &there));

        authority.revoke(&decider.record.record_id).unwrap();
        assert!(!permitted(&decider.record, &here));

        // Reload removes the scoped owner policy before the same actor commits or looks up.
        drop(authority);
        let authority = Authority::open(
            dir.path(),
            AuthorityConfig {
                grant_policy: GrantPolicy::default(),
                ..config
            },
        )
        .unwrap();
        let state = authority.locked().unwrap();
        assert!(state
            .command_decline_record(&owner.record.record_id, &here)
            .is_err());
        assert!(state
            .command_decline_record(&native.record.record_id, &here)
            .is_err());
    }

    #[test]
    fn g3_finite_group_owner_survives_restart_without_legacy_binding() {
        let expires_at = now() + 120;
        let (dir, config) = fixture(policy(json!([{
            "name":"group-owner", "match":{"group":"owners"}, "preset":"owner", "expires_at":expires_at
        }])));
        let authority = Authority::open(dir.path(), config.clone()).unwrap();
        assert!(matches!(
            login(&authority, None, "not-owner", &[]),
            Err(AuthorityError::Denied)
        ));
        let owner = login(&authority, None, "group-owner", &["owners"]).unwrap();
        assert_eq!(owner.record.grants, Grants::Owner);
        let machine = authority
            .mint_machine(
                &owner.record.principal,
                "finite-owner-machine",
                vec![Scope::Fleet],
                None,
                10,
            )
            .unwrap();
        assert_eq!(machine.record.absolute_expires_at, expires_at);
        assert_eq!(
            machine.record.parent_record.as_deref(),
            Some(owner.record.record_id.as_str())
        );
        assert!(authority.admit(&machine.handle, Carrier::Bearer).is_ok());
        authority.edit_fixture_record(&owner.record.record_id, |record| record.revoked = true);
        assert!(
            authority.admit(&machine.handle, Carrier::Bearer).is_err(),
            "machine use must recheck the minting grant before its own expiry"
        );
        authority.edit_fixture_record(&owner.record.record_id, |record| record.revoked = false);
        assert!(authority
            .admit_at(&machine.handle, Carrier::Bearer, expires_at)
            .is_err());
        let native = authority.issue_native(&owner.record.record_id).unwrap();
        assert_eq!(native.record.absolute_expires_at, expires_at);
        assert!(authority
            .admit_at(&native.handle, Carrier::Bearer, expires_at)
            .is_err());
        let another = login(&authority, None, "other-owner", &["owners"]).unwrap();
        let other_native = authority.issue_native(&another.record.record_id).unwrap();
        authority.revoke(&another.record.record_id).unwrap();
        assert!(authority
            .admit(&other_native.handle, Carrier::Bearer)
            .is_err());
        assert_eq!(owner.record.absolute_expires_at, expires_at);
        assert_eq!(
            authority
                .locked()
                .unwrap()
                .conn
                .query_row("SELECT count(*) FROM owners", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
        drop(authority);

        let authority = Authority::open(dir.path(), config).unwrap();
        assert!(authority.admit(&owner.handle, Carrier::Cookie).is_ok());
        assert!(authority
            .admit_at(&owner.handle, Carrier::Cookie, expires_at)
            .is_err());
        let rows = authority.audit_records().unwrap();
        let login = rows
            .iter()
            .find(|row| {
                row.action == "grant_login"
                    && row.principal.as_deref() == Some(&owner.record.principal)
            })
            .unwrap();
        assert_eq!(login.grant_name.as_deref(), Some("group-owner"));
        let identity = login.identity.as_ref().unwrap();
        assert_eq!(identity.iss, ISSUER);
        assert_eq!(identity.sub, "group-owner");
        assert_eq!(identity.email, None);
    }

    #[test]
    fn g4_email_winner_shadows_conflicting_groups_and_audits_names() {
        let (dir, mut config) = fixture(policy(json!([
            {"name":"email-owner", "match":{"email":"owner@example.test"}, "preset":"owner", "expires_at":"never"},
            {"name":"operators", "match":{"group":"operate"}, "preset":"operator", "scope":[{"kind":"fleet"}], "expires_at":"never"},
            {"name":"readers", "match":{"group":"read"}, "preset":"viewer", "scope":[{"kind":"fleet"}], "expires_at":"never"}
        ])));
        config.allowlist.clear();
        let operator = config
            .grant_policy
            .entries
            .iter()
            .find(|entry| entry.name == "operators")
            .unwrap();
        assert_eq!(
            grant_effects(operator),
            "effects run with host-owner authority"
        );
        let authority = Authority::open(dir.path(), config).unwrap();
        let owner = login(
            &authority,
            Some("owner@example.test"),
            "owner",
            &["operate", "read"],
        )
        .unwrap();
        assert_eq!(owner.record.grants, Grants::Owner);
        let rows = authority.audit_records().unwrap();
        let event = rows.iter().find(|row| row.action == "grant_login").unwrap();
        assert_eq!(event.grant_name.as_deref(), Some("email-owner"));
        let metadata: Value = serde_json::from_str(event.outcome.as_deref().unwrap()).unwrap();
        let shadowed = metadata["shadowed"].as_array().unwrap();
        assert!(shadowed.contains(&json!("operators")));
        assert!(shadowed.contains(&json!("readers")));
        assert!(matches!(
            login(
                &authority,
                Some("reviewer@example.test"),
                "reviewer",
                &["operate", "read"]
            ),
            Err(AuthorityError::RoleConflict)
        ));
        let second = login(
            &authority,
            Some("owner@example.test"),
            "second-subject",
            &["operate"],
        )
        .unwrap();
        assert!(matches!(
            second.record.grants,
            Grants::Granted {
                preset: Some(GrantPreset::Operator),
                ..
            }
        ));
    }

    #[test]
    fn g8_added_email_grant_revokes_group_operator_and_native_after_restart() {
        let broad = json!({"name":"admins", "match":{"group":"admins"}, "preset":"operator",
            "scope":[{"kind":"fleet"}], "expires_at":"never"});
        let (dir, mut config) = fixture(policy(json!([broad.clone()])));
        let authority = Authority::open(dir.path(), config.clone()).unwrap();
        let owner = authority
            .login("owner@example.test", ISSUER, "legacy-owner", None)
            .unwrap();
        let operator = login(
            &authority,
            Some("operator@example.test"),
            "operator",
            &["admins"],
        )
        .unwrap();
        let native = authority.issue_native(&operator.record.record_id).unwrap();
        assert_eq!(native.record.grants, operator.record.grants);
        assert_eq!(
            native.record.absolute_expires_at,
            operator.record.absolute_expires_at
        );
        assert!(authority
            .mint_machine(
                &operator.record.principal,
                "machine",
                vec![Scope::Fleet],
                None,
                1
            )
            .is_err());
        drop(authority);

        let authority = Authority::open(dir.path(), config.clone()).unwrap();
        assert!(authority.admit(&native.handle, Carrier::Bearer).is_ok());
        config.grant_policy = policy(json!([broad, {
            "name":"only-here", "match":{"email":"operator@example.test"}, "preset":"viewer",
            "scope":[{"kind":"node","node":"here"}], "expires_at":"never"
        }]));
        authority
            .apply_login_policy(
                config.viewer_policy.clone(),
                Some(config.grant_policy.clone()),
            )
            .unwrap();
        assert!(authority.admit(&operator.handle, Carrier::Cookie).is_err());
        assert!(authority.admit(&native.handle, Carrier::Bearer).is_err());
        assert_eq!(
            authority
                .admit(&owner.handle, Carrier::Cookie)
                .unwrap()
                .policy_generation,
            owner.record.policy_generation,
        );
        let viewer = login(
            &authority,
            Some("operator@example.test"),
            "operator",
            &["admins"],
        )
        .unwrap();
        assert_eq!(viewer.record.class, Class::Viewer);
        drop(authority);

        let authority = Authority::open(dir.path(), config).unwrap();
        assert!(authority.admit(&native.handle, Carrier::Bearer).is_err());
        assert!(authority.admit(&viewer.handle, Carrier::Cookie).is_ok());
    }

    #[test]
    fn g3_g8_email_owner_loses_minting_authority_on_apply_and_restart() {
        let initial = policy(json!([
            {"name":"selected", "match":{"email":"owner@example.test"}, "preset":"owner", "expires_at":"never"},
            {"name":"operators", "match":{"group":"operators"}, "preset":"operator",
             "scope":[{"kind":"fleet"}], "expires_at":"never"}
        ]));
        let (dir, mut config) = fixture(initial);
        config.allowlist.clear();
        let authority = Authority::open(dir.path(), config.clone()).unwrap();
        let owner = login(
            &authority,
            Some("owner@example.test"),
            "owner",
            &["operators"],
        )
        .unwrap();
        let machine = authority
            .mint_machine(
                &owner.record.principal,
                "machine",
                vec![Scope::Node {
                    node: "here".into(),
                }],
                None,
                1,
            )
            .unwrap();
        assert!(authority.admit(&machine.handle, Carrier::Bearer).is_ok());
        assert!(
            matches!(machine.record.grants, Grants::Machine { ref scope, .. }
            if scope == &[Scope::Node { node: "here".into() }])
        );
        config.grant_policy = policy(json!([
            {"name":"selected", "match":{"email":"owner@example.test"}, "preset":"viewer",
             "scope":[{"kind":"node","node":"here"}], "expires_at":"never"},
            {"name":"operators", "match":{"group":"operators"}, "preset":"operator",
             "scope":[{"kind":"fleet"}], "expires_at":"never"}
        ]));
        authority
            .apply_login_policy(
                config.viewer_policy.clone(),
                Some(config.grant_policy.clone()),
            )
            .unwrap();
        let assert_revoked = |authority: &Authority| {
            assert!(authority.admit(&owner.handle, Carrier::Cookie).is_err());
            assert!(authority.admit(&machine.handle, Carrier::Bearer).is_err());
            assert!(authority
                .mint_machine(
                    &owner.record.principal,
                    "second",
                    vec![Scope::Fleet],
                    None,
                    1
                )
                .is_err());
            let entitled: bool = authority
                .locked()
                .unwrap()
                .conn
                .query_row(
                    "SELECT entitled FROM owners WHERE principal=?1",
                    [&owner.record.principal],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(!entitled);
        };
        assert_revoked(&authority);
        drop(authority);
        let authority = Authority::open(dir.path(), config).unwrap();
        assert_revoked(&authority);
        let viewer = login(
            &authority,
            Some("owner@example.test"),
            "owner",
            &["operators"],
        )
        .unwrap();
        assert_eq!(viewer.record.class, Class::Viewer);
    }
}

pub(super) fn reconcile_email_owners(
    tx: &Transaction<'_>,
    records: &HashMap<String, Stored>,
    config: &AuthorityConfig,
    policy: &GrantPolicy,
    mut generation: i64,
    at: i64,
) -> Result<(i64, Vec<Record>)> {
    let owners = {
        let mut select = tx.prepare("SELECT DISTINCT principal FROM owners WHERE entitled=1")?;
        let rows = select.query_map([], |row| row.get::<_, String>(0))?;
        rows.collect::<std::result::Result<Vec<_>, _>>()?
    };
    let viewer = ViewerPolicy::default();
    let mut removed = Vec::new();
    for principal in &owners {
        if resolve_email_owner_decision(tx, config, &viewer, policy, principal, at)?.is_none() {
            removed.push(principal.as_str());
        }
    }
    if removed.is_empty() {
        return Ok((generation, Vec::new()));
    }
    generation = generation_after(generation)?;
    set_generation(tx, generation)?;
    let mut revoked = Vec::new();
    for principal in removed {
        tx.execute(
            "UPDATE owners SET entitled=0 WHERE principal=?1",
            [&principal],
        )?;
        tx.execute("DELETE FROM refresh_tokens WHERE owner=?1", [&principal])?;
        for entry in records
            .values()
            .filter(|entry| !entry.record.revoked && affected(&entry.record, principal))
        {
            let mut record = entry.record.clone();
            record.revoked = true;
            record.policy_generation = generation;
            persist_record(tx, &entry.digest, &record)?;
            revoked.push(record);
        }
        audit(tx, at, "owner_removed", Some(principal), None)?;
    }
    Ok((generation, revoked))
}

#[cfg(test)]
mod expiry_tests {
    use super::tests::{fixture, login, policy};
    use super::*;
    use serde_json::json;
    use std::net::{Ipv4Addr, TcpListener, TcpStream};

    #[tokio::test]
    async fn g8_apply_revokes_when_effective_expiry_moves_in_either_direction() {
        let t = now() + 300;
        let entry = |expires_at| {
            policy(json!([{
                "name":"operators", "match":{"group":"operators"}, "preset":"operator",
                "scope":[{"kind":"fleet"}], "expires_at":expires_at
            }]))
        };
        let (dir, config) = fixture(entry(t));
        let authority = Authority::open(dir.path(), config).unwrap();
        for expiry in [t - 60, t + 60] {
            let issued = login(
                &authority,
                Some("operator@example.test"),
                "operator",
                &["operators"],
            )
            .unwrap();
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let _peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (socket, _) = listener.accept().unwrap();
            let mut live = authority
                .register(
                    &issued.record,
                    Instant::now() + Duration::from_secs(5),
                    socket,
                )
                .unwrap();
            authority
                .apply_login_policy(ViewerPolicy::default(), Some(entry(expiry)))
                .unwrap();
            let reason = tokio::time::timeout(Duration::from_secs(2), live.invalidated())
                .await
                .expect("changed expiry must invalidate the live grant")
                .unwrap()
                .reason;
            assert_eq!(reason, InvalidationReason::PolicyChanged);
            assert!(authority.admit(&issued.handle, Carrier::Cookie).is_err());
        }
    }
}

#[cfg(test)]
mod lifetime_gate_probes {
    use super::tests::{fixture, login, policy};
    use super::*;
    use serde_json::json;

    // GP2: a pre-grants owner record must not outlive its only owner entry's finite expires_at.
    #[test]
    fn gp_pre_grants_owner_record_ends_at_finite_owner_entry_expiry() {
        let (dir, mut config) = fixture(GrantPolicy::default());
        let authority = Authority::open(dir.path(), config.clone()).unwrap();
        let legacy = login(&authority, Some("owner@example.test"), "owner", &[]).unwrap();
        assert_eq!(legacy.record.grants, Grants::Owner);
        drop(authority);
        let t = now() + 60;
        config.allowlist = Vec::new();
        config.grant_policy = policy(json!([{
            "name":"owner", "match":{"email":"owner@example.test"}, "preset":"owner", "expires_at":t
        }]));
        let authority = Authority::open(dir.path(), config).unwrap();
        assert!(
            authority
                .admit_at(&legacy.handle, Carrier::Cookie, t - 1)
                .is_ok(),
            "control"
        );
        let claims = VerifiedClaims {
            provider: "https://identity.example.test".into(),
            iss: "https://identity.example.test".into(),
            sub: "owner".into(),
            email: Some("owner@example.test".into()),
            email_verified: true,
            hd: None,
            groups: Vec::new(),
            display_name: None,
            preferred_username: None,
        };
        let fresh_login = authority
            .login_with_grants(
                &claims,
                "https://identity.example.test",
                None,
                None,
                &[],
                None,
            )
            .unwrap();
        assert!(
            authority
                .admit_at(&fresh_login.handle, Carrier::Cookie, t + 1)
                .is_err(),
            "control: grants record ends at T"
        );
        assert!(
            authority
                .admit_at(&legacy.handle, Carrier::Cookie, t + 1)
                .is_err(),
            "GP2: owners row admits a legacy owner record past the entry's expires_at"
        );
    }

    // GP4: F19 — a machine minted by a grants owner stays valid while the principal holds admin.
    #[test]
    fn gp_grants_owner_machine_survives_minting_session_idle_while_principal_holds_admin() {
        let (dir, config) = fixture(policy(json!([{
            "name":"group-owner", "match":{"group":"owners"}, "preset":"owner", "expires_at":"never"
        }])));
        let authority = Authority::open(dir.path(), config).unwrap();
        let first = login(&authority, None, "go", &["owners"]).unwrap();
        let machine = authority
            .mint_machine(&first.record.principal, "m", vec![Scope::Fleet], None, 10)
            .unwrap();
        let after = first.record.idle_expires_at + 1;
        assert!(
            authority
                .admit_at(&machine.handle, Carrier::Bearer, after - 2)
                .is_ok(),
            "control"
        );
        let second = login(&authority, None, "go", &["owners"]).unwrap();
        assert_eq!(second.record.principal, first.record.principal);
        assert!(
            authority
                .admit_at(&second.handle, Carrier::Cookie, after - 2)
                .is_ok(),
            "control: extend second session"
        );
        assert!(
            authority
                .admit_at(&second.handle, Carrier::Cookie, after)
                .is_ok(),
            "control: principal still owner"
        );
        assert!(
            authority.admit_at(&machine.handle, Carrier::Bearer, after).is_ok(),
            "GP4: machine dies with the minting browser session's idle although the principal holds admin"
        );
        authority.revoke(&first.record.record_id).unwrap();
        assert!(
            authority
                .admit_at(&machine.handle, Carrier::Bearer, after)
                .is_ok(),
            "revoking one browser must not revoke a machine whose principal still holds admin"
        );
    }
}

#[cfg(test)]
mod native_tests;

#[cfg(test)]
mod email_owner_machine_tests {
    use super::tests::{fixture, login, policy};
    use super::*;
    use serde_json::json;

    fn check_email_owner_machine(check: impl Fn(&Authority, &Issued, &Issued, i64)) {
        let mixed = policy(json!([{
            "name": "operators", "match": {"group": "ops"}, "preset": "operator",
            "scope": [{"kind": "fleet"}], "expires_at": "never"
        }]));
        for grants in [GrantPolicy::default(), mixed] {
            let (directory, config) = fixture(grants);
            let authority = Authority::open(directory.path(), config).unwrap();
            let owner = login(&authority, Some("owner@example.test"), "owner", &[]).unwrap();
            let requested_expiry = owner.record.absolute_expires_at + 86_400;
            let machine = authority
                .mint_machine(
                    &owner.record.principal,
                    "machine",
                    vec![Scope::Fleet],
                    Some(requested_expiry),
                    10,
                )
                .unwrap();
            check(&authority, &owner, &machine, requested_expiry);
        }
    }

    #[test]
    fn gp6_email_owner_machine_keeps_its_requested_expiry_in_mixed_policy() {
        check_email_owner_machine(|_, _, machine, requested_expiry| {
            assert_eq!(
                machine.record.absolute_expires_at, requested_expiry,
                "email owner machine expiry must follow its grant"
            );
        });
    }

    #[test]
    fn gp7_email_owner_machine_survives_revocation_of_browser_session() {
        check_email_owner_machine(|authority, owner, machine, _| {
            assert!(authority.admit(&machine.handle, Carrier::Bearer).is_ok());
            authority.revoke(&owner.record.record_id).unwrap();
            assert!(
                authority.admit(&machine.handle, Carrier::Bearer).is_ok(),
                "email owner machine must survive browser revocation"
            );
        });
    }
}
