//! The community principal: a login from a community-only identity provider. It carries the
//! fixed read-only community capabilities, never a grant, and is keyed by the exact
//! `(provider, iss, sub)`. Off unless `community.enable` is set.

use super::*;
use crate::enroll_ca::VerifiedClaims;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
#[allow(
    clippy::enum_variant_names,
    reason = "the spec's names: public_roster and siblings"
)]
pub(crate) enum CommunityCapability {
    PublicRoster,
    PublicMessages,
    PublicTranscripts,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct CommunityConfig {
    pub enable: bool,
    /// The owner may remove any of the closed set; nothing can be added to it.
    pub capabilities: Vec<CommunityCapability>,
    pub private_counterparty: super::super::public_projection::PrivateCounterparty,
    pub idle_purge_days: u64,
    pub records_per_principal: usize,
    pub pending_flows: usize,
    pub logins_per_minute: usize,
    pub flows_per_ip: usize,
    pub token_exchanges: usize,
    /// A header carrying the client address, set by a trusted proxy. Unset: the TCP peer.
    pub trusted_proxy_header: Option<String>,
    pub content_reads_per_principal_per_min: usize,
    pub content_reads_per_minute: usize,
    pub content_page_max_bytes: usize,
    pub content_bytes_per_principal_per_min: usize,
    pub content_bytes_per_minute: usize,
    pub audit_retention_days: u64,
    pub audit_max_rows: usize,
}

impl Default for CommunityConfig {
    fn default() -> Self {
        Self {
            enable: false,
            capabilities: vec![
                CommunityCapability::PublicRoster,
                CommunityCapability::PublicMessages,
                CommunityCapability::PublicTranscripts,
            ],
            private_counterparty: Default::default(),
            idle_purge_days: 30,
            records_per_principal: 4,
            pending_flows: 256,
            logins_per_minute: 30,
            flows_per_ip: 8,
            token_exchanges: 4,
            trusted_proxy_header: None,
            content_reads_per_principal_per_min: 10,
            content_reads_per_minute: 120,
            // 64 KiB >= transcript::WIRE_PAGE_BYTES (32 KiB) so ordinary public pages fit.
            content_page_max_bytes: 64 * 1024,
            content_bytes_per_principal_per_min: 512 * 1024,
            content_bytes_per_minute: 4 * 1024 * 1024,
            audit_retention_days: 30,
            audit_max_rows: 50_000,
        }
    }
}

impl CommunityConfig {
    pub(crate) fn valid(&self) -> bool {
        (1..=3_650).contains(&self.idle_purge_days)
            && (1..=64).contains(&self.records_per_principal)
            && (1..=tokio::sync::Semaphore::MAX_PERMITS).contains(&self.pending_flows)
            && (1..=self.pending_flows).contains(&self.flows_per_ip)
            && self.logins_per_minute > 0
            && (1..=tokio::sync::Semaphore::MAX_PERMITS).contains(&self.token_exchanges)
            && self
                .trusted_proxy_header
                .as_deref()
                .is_none_or(|name| hyper::header::HeaderName::from_bytes(name.as_bytes()).is_ok())
            && self.content_reads_per_principal_per_min > 0
            && self.content_reads_per_minute >= self.content_reads_per_principal_per_min
            && self.content_page_max_bytes >= crate::transcript::WIRE_PAGE_BYTES
            && self.content_bytes_per_principal_per_min >= self.content_page_max_bytes
            && self.content_bytes_per_minute >= self.content_bytes_per_principal_per_min
            && (1..=3_650).contains(&self.audit_retention_days)
            && self.audit_max_rows > 0
    }
}

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS community_principals (
    provider TEXT NOT NULL, issuer TEXT NOT NULL, subject TEXT NOT NULL,
    principal TEXT UNIQUE NOT NULL, config_digest TEXT NOT NULL,
    created_at INTEGER NOT NULL, last_seen_at INTEGER NOT NULL,
    PRIMARY KEY(provider, issuer, subject)
);
CREATE TABLE IF NOT EXISTS community_revoked (
    provider TEXT NOT NULL, issuer TEXT NOT NULL, subject TEXT NOT NULL,
    revoked_at INTEGER NOT NULL, PRIMARY KEY(provider, issuer, subject)
);
CREATE TABLE IF NOT EXISTS community_records (
    record_id TEXT PRIMARY KEY REFERENCES records(id), provider TEXT NOT NULL,
    issuer TEXT NOT NULL, subject TEXT NOT NULL, config_digest TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS community_records_identity
    ON community_records(provider, issuer, subject);
CREATE TABLE IF NOT EXISTS community_reads (
    principal TEXT NOT NULL,
    path TEXT NOT NULL,
    node TEXT NOT NULL,
    target TEXT NOT NULL,
    minute INTEGER NOT NULL,
    outcome TEXT NOT NULL,
    count INTEGER NOT NULL,
    bytes INTEGER NOT NULL,
    last_at INTEGER NOT NULL,
    PRIMARY KEY(principal, path, node, target, minute, outcome)
);
CREATE INDEX IF NOT EXISTS community_reads_minute
    ON community_reads(minute, last_at);
CREATE TABLE IF NOT EXISTS community_audit_meta (
    key TEXT PRIMARY KEY,
    value INTEGER NOT NULL
);
";

pub(crate) fn valid_provider_id(id: &str) -> bool {
    (1..=32).contains(&id.len())
        && id
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

fn valid_identity(provider: &str, issuer: &str, subject: &str) -> bool {
    valid_provider_id(provider) && bounded(issuer, 2_048) && bounded(subject, 512)
}

fn tombstoned(conn: &Connection, provider: &str, issuer: &str, subject: &str) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM community_revoked
                       WHERE provider=?1 AND issuer=?2 AND subject=?3)",
        params![provider, issuer, subject],
        |row| row.get(0),
    )?)
}

/// Deletes principal rows idle past the purge horizon and prunes `community_reads`.
/// Tombstones are never purged.
pub(super) fn purge(tx: &Transaction<'_>, config: &CommunityConfig, at: i64) -> Result<()> {
    let horizon = at.saturating_sub(config.idle_purge_days.saturating_mul(86_400) as i64);
    let purged = tx.execute(
        "DELETE FROM community_principals WHERE last_seen_at < ?1",
        [horizon],
    )?;
    if purged > 0 {
        tx.execute(
            "INSERT INTO audit(at, action, outcome) VALUES (?1, 'community_purged', ?2)",
            params![at, purged.to_string()],
        )?;
    }
    let _ = prune_reads(tx, config, at)?;
    Ok(())
}

pub(super) struct CommunityRead<'a> {
    pub(super) principal: &'a str,
    pub(super) path: &'a str,
    pub(super) node: &'a str,
    pub(super) target: &'a str,
    pub(super) bytes: usize,
    pub(super) outcome: &'a str,
    pub(super) at: i64,
}

const REFUSAL_TARGET_CAP: i64 = 6;

pub(super) fn record_read(conn: &Connection, read: &CommunityRead<'_>) -> Result<()> {
    let minute = read.at.div_euclid(60);
    let byte_count = i64::try_from(read.bytes).unwrap_or(i64::MAX);
    // D1/C4: keep exact (node, target) for `ok` rows, and fold refusal rows beyond
    // REFUSAL_TARGET_CAP distinct (node, target) pairs per (principal, path, minute) into
    // node="*", target="*" so varying node names cannot unbind audit volume.
    let (node, target) = if read.outcome == "ok" || (read.node == "*" && read.target == "*") {
        (read.node, read.target)
    } else {
        let already_present: bool = conn.query_row(
            "SELECT EXISTS(
                 SELECT 1 FROM community_reads
                 WHERE principal=?1 AND path=?2 AND node=?3 AND target=?4 AND minute=?5 AND outcome=?6
             )",
            params![read.principal, read.path, read.node, read.target, minute, read.outcome],
            |r| r.get(0),
        )?;
        if already_present {
            (read.node, read.target)
        } else {
            let distinct: i64 = conn.query_row(
                "SELECT COUNT(DISTINCT node || char(0) || target) FROM community_reads
                 WHERE principal=?1 AND path=?2 AND minute=?3 AND outcome != 'ok'
                   AND NOT (node = '*' AND target = '*')",
                params![read.principal, read.path, minute],
                |r| r.get(0),
            )?;
            if distinct >= REFUSAL_TARGET_CAP {
                ("*", "*")
            } else {
                (read.node, read.target)
            }
        }
    };
    conn.execute(
        "INSERT INTO community_reads(principal, path, node, target, minute, outcome, count, bytes, last_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7, ?8)
         ON CONFLICT(principal, path, node, target, minute, outcome) DO UPDATE SET
             count = count + 1,
             bytes = bytes + excluded.bytes,
             last_at = CASE WHEN excluded.last_at > last_at THEN excluded.last_at ELSE last_at END",
        params![
            read.principal,
            read.path,
            node,
            target,
            minute,
            read.outcome,
            byte_count,
            read.at
        ],
    )?;
    Ok(())
}

pub(super) fn prune_reads(conn: &Connection, config: &CommunityConfig, at: i64) -> Result<usize> {
    let horizon = at.saturating_sub(config.audit_retention_days.saturating_mul(86_400) as i64);
    let mut pruned = conn.execute("DELETE FROM community_reads WHERE last_at < ?1", [horizon])?;
    let total: i64 = conn.query_row("SELECT COUNT(*) FROM community_reads", [], |r| r.get(0))?;
    let cap = i64::try_from(config.audit_max_rows).unwrap_or(i64::MAX);
    if total > cap {
        let excess = total - cap;
        pruned += conn.execute(
            "DELETE FROM community_reads WHERE rowid IN (
                 SELECT rowid FROM community_reads
                 ORDER BY last_at ASC, minute ASC, rowid ASC
                 LIMIT ?1
             )",
            [excess],
        )?;
    }
    if pruned > 0 {
        conn.execute(
            "INSERT INTO community_audit_meta(key, value) VALUES ('community_reads_pruned', ?1)
             ON CONFLICT(key) DO UPDATE SET value = value + excluded.value",
            [i64::try_from(pruned).unwrap_or(i64::MAX)],
        )?;
    }
    Ok(pruned)
}

pub(super) fn reads_pruned(conn: &Connection) -> Result<u64> {
    let count: Option<i64> = conn
        .query_row(
            "SELECT value FROM community_audit_meta WHERE key = 'community_reads_pruned'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    Ok(count.unwrap_or(0).max(0) as u64)
}

/// `community.enable = false` revokes every community record at apply.
pub(super) fn disabled_records(
    tx: &Transaction<'_>,
    records: &HashMap<String, Stored>,
    config: &CommunityConfig,
    at: i64,
) -> Result<Vec<Record>> {
    if config.enable {
        return Ok(Vec::new());
    }
    let mut revoked = Vec::new();
    for entry in records
        .values()
        .filter(|entry| entry.record.class == Class::Community && !entry.record.revoked)
    {
        let mut record = entry.record.clone();
        record.revoked = true;
        persist_record(tx, &entry.digest, &record)?;
        revoked.push(record);
    }
    if !revoked.is_empty() {
        audit(tx, at, "community_disabled", None, None)?;
    }
    Ok(revoked)
}

pub(super) fn touch(tx: &Transaction<'_>, record_id: &str, at: i64) -> Result<()> {
    tx.execute(
        "UPDATE community_principals SET last_seen_at = MAX(last_seen_at, ?2)
         WHERE EXISTS (SELECT 1 FROM community_records c WHERE c.record_id = ?1
             AND c.provider = community_principals.provider
             AND c.issuer = community_principals.issuer
             AND c.subject = community_principals.subject)",
        params![record_id, at],
    )?;
    Ok(())
}

impl State {
    /// The community arm of `record_entitled`: a live principal row, no exact tombstone, and the
    /// record's provider configuration digest still current.
    pub(super) fn community_entitled(&self, record: &Record) -> Result<bool> {
        if !self.community_enabled || record.grants != Grants::Community {
            return Ok(false);
        }
        let Some((provider, issuer, subject, digest)) = self
            .conn
            .query_row(
                "SELECT provider, issuer, subject, config_digest FROM community_records
                 WHERE record_id = ?1",
                [&record.record_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                },
            )
            .optional()?
        else {
            return Ok(false);
        };
        if self.community_providers.get(&provider) != Some(&digest) {
            return Ok(false);
        }
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM community_principals
                           WHERE provider=?1 AND issuer=?2 AND subject=?3 AND principal=?4)",
            params![provider, issuer, subject, record.principal],
            |row| row.get::<_, bool>(0),
        )? && !tombstoned(&self.conn, &provider, &issuer, &subject)?)
    }
}

impl Authority {
    /// Admits a verified community-provider identity as `(Community, Community)`. It never
    /// consults the grants, owners, viewers or any email binding.
    pub(crate) fn login_community(
        &self,
        provider: &str,
        config_digest: &str,
        claims: &VerifiedClaims,
    ) -> Result<Issued> {
        self.login_community_at(provider, config_digest, claims, now())
    }

    pub(super) fn login_community_at(
        &self,
        provider: &str,
        config_digest: &str,
        claims: &VerifiedClaims,
        at: i64,
    ) -> Result<Issued> {
        let (issuer, subject) = (claims.iss.as_str(), claims.sub.as_str());
        if !valid_identity(provider, issuer, subject) || !bounded(config_digest, 128) {
            return Err(AuthorityError::Denied);
        }
        let community = &self.config.community;
        let mut guard = self.locked()?;
        let state = &mut *guard;
        let current = state.community_providers.get(provider).map(String::as_str);
        let tx = state.conn.transaction()?;
        purge(&tx, community, at)?;
        if !community.enable
            || current != Some(config_digest)
            || tombstoned(&tx, provider, issuer, subject)?
        {
            audit(&tx, at, "community_login_refused", None, None)?;
            tx.commit()?;
            return Err(AuthorityError::Denied);
        }
        let bound: Option<String> = tx
            .query_row(
                "SELECT principal FROM community_principals
                 WHERE provider=?1 AND issuer=?2 AND subject=?3",
                params![provider, issuer, subject],
                |row| row.get(0),
            )
            .optional()?;
        let principal = match bound {
            Some(principal) => {
                tx.execute(
                    "UPDATE community_principals SET last_seen_at=?2, config_digest=?3
                     WHERE principal=?1",
                    params![principal, at, config_digest],
                )?;
                principal
            }
            None => {
                let principal = opaque()?;
                tx.execute(
                    "INSERT INTO community_principals(provider, issuer, subject, principal,
                         config_digest, created_at, last_seen_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
                    params![provider, issuer, subject, principal, config_digest, at],
                )?;
                principal
            }
        };
        // Per person, not per record: the oldest live records give way to the new one.
        let mut live: Vec<_> = state
            .records
            .values()
            .filter(|entry| {
                entry.record.class == Class::Community
                    && entry.record.principal == principal
                    && fresh(&entry.record, at)
            })
            .collect();
        live.sort_unstable_by_key(|entry| {
            (entry.record.created_at, entry.record.record_id.clone())
        });
        let excess = (live.len() + 1).saturating_sub(community.records_per_principal);
        let mut evicted = Vec::new();
        for entry in live.into_iter().take(excess) {
            let mut record = entry.record.clone();
            record.revoked = true;
            persist_record(&tx, &entry.digest, &record)?;
            audit(
                &tx,
                at,
                "community_record_evicted",
                Some(&principal),
                Some(&record.record_id),
            )?;
            evicted.push(record);
        }
        let absolute = at.saturating_add(self.config.session_absolute_secs as i64);
        let issued = issue(
            &tx,
            &principal,
            state.generation,
            at,
            NewRecord {
                class: Class::Community,
                parent_record: None,
                grants: Grants::Community,
                idle: at
                    .saturating_add(self.config.session_idle_secs as i64)
                    .min(absolute),
                absolute,
            },
        )?;
        tx.execute(
            "INSERT INTO community_records(record_id, provider, issuer, subject, config_digest)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                issued.0.record.record_id,
                provider,
                issuer,
                subject,
                config_digest
            ],
        )?;
        audit(
            &tx,
            at,
            "community_login",
            Some(&principal),
            Some(&issued.0.record.record_id),
        )?;
        tx.commit()?;
        let change = Instant::now();
        let mut withdrawn = HashSet::new();
        for record in evicted {
            let id = record.record_id.clone();
            withdrawn.insert(id.clone());
            state
                .records
                .get_mut(&id)
                .ok_or(AuthorityError::Storage)?
                .record = record;
        }
        state.invalidate(
            |registration| {
                withdrawn
                    .contains(&registration.record_id)
                    .then_some(InvalidationReason::Revoked)
            },
            change,
            self.cutoff(),
        );
        Ok(state.install(issued))
    }

    /// The capabilities a community record carries; empty for every other record.
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "the public projection reads these")
    )]
    pub(crate) fn community_capabilities(&self, record: &Record) -> Vec<CommunityCapability> {
        if record.class == Class::Community && record.grants == Grants::Community {
            self.config.community.capabilities.clone()
        } else {
            Vec::new()
        }
    }

    pub(crate) fn community_record_entitled(&self, record: &Record) -> bool {
        if record.class != Class::Community || record.grants != Grants::Community {
            return false;
        }
        let at = now();
        if !fresh(record, at) {
            return false;
        }
        self.state
            .lock()
            .ok()
            .and_then(|state| state.record_entitled(record, at).ok())
            .unwrap_or(false)
    }

    /// Sets each community provider's current configuration digest. A record minted under a
    /// digest no longer current, or under a removed provider, ends with 4403.
    pub(crate) fn apply_community_providers(
        &self,
        providers: HashMap<String, String>,
    ) -> Result<()> {
        if providers
            .iter()
            .any(|(id, digest)| !valid_provider_id(id) || !bounded(digest, 128))
        {
            return Err(AuthorityError::Invalid);
        }
        let mut guard = self.locked()?;
        let state = &mut *guard;
        let at = now();
        let changed: Vec<String> = state
            .community_providers
            .iter()
            .filter(|(id, digest)| providers.get(*id) != Some(*digest))
            .map(|(id, _)| id.clone())
            .collect();
        state.community_providers = providers;
        if changed.is_empty() {
            return Ok(());
        }
        let tx = state.conn.transaction()?;
        for id in &changed {
            tx.execute(
                "INSERT INTO audit(at, action, via) VALUES (?1, 'community_provider_changed', ?2)",
                params![at, id],
            )?;
        }
        tx.commit()?;
        let mut withdrawn = HashSet::new();
        for registration in state.live.values() {
            let Some(entry) = state.records.get(&registration.record_id) else {
                continue;
            };
            if entry.record.class == Class::Community && !state.community_entitled(&entry.record)? {
                withdrawn.insert(registration.record_id.clone());
            }
        }
        state.invalidate(
            |registration| {
                withdrawn
                    .contains(&registration.record_id)
                    .then_some(InvalidationReason::PolicyChanged)
            },
            Instant::now(),
            self.cutoff(),
        );
        Ok(())
    }

    /// Audits a verified identity an entry's admission filter refused. No identity is stored.
    pub(crate) fn community_admit_refused(&self, provider: &str) -> Result<()> {
        self.community_event(provider, "community_admit_refused")
    }

    /// Audits an entry whose issuer could not be discovered; the entry stays disabled.
    pub(crate) fn community_provider_unavailable(&self, provider: &str) -> Result<()> {
        self.community_event(provider, "community_provider_unavailable")
    }

    fn community_event(&self, provider: &str, action: &str) -> Result<()> {
        let mut state = self.locked()?;
        let tx = state.conn.transaction()?;
        tx.execute(
            "INSERT INTO audit(at, action, via) VALUES (?1, ?2, ?3)",
            params![now(), action, provider],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Tombstones the exact identity and revokes every record it holds. A tombstone outlives
    /// the idle purge and matches no other issuer or provider.
    pub(crate) fn community_revoke(
        &self,
        provider: &str,
        issuer: &str,
        subject: &str,
    ) -> Result<()> {
        if !valid_identity(provider, issuer, subject) {
            return Err(AuthorityError::Invalid);
        }
        let mut guard = self.locked()?;
        let state = &mut *guard;
        let at = now();
        let tx = state.conn.transaction()?;
        tx.execute(
            "INSERT OR IGNORE INTO community_revoked(provider, issuer, subject, revoked_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![provider, issuer, subject, at],
        )?;
        let ids: Vec<String> = {
            let mut query = tx.prepare(
                "SELECT record_id FROM community_records
                 WHERE provider=?1 AND issuer=?2 AND subject=?3",
            )?;
            let rows = query.query_map(params![provider, issuer, subject], |row| row.get(0))?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        let mut changed = Vec::new();
        for id in &ids {
            if let Some(entry) = state.records.get(id).filter(|entry| !entry.record.revoked) {
                let mut record = entry.record.clone();
                record.revoked = true;
                persist_record(&tx, &entry.digest, &record)?;
                changed.push(record);
            }
        }
        let principal: Option<String> = tx
            .query_row(
                "SELECT principal FROM community_principals
                 WHERE provider=?1 AND issuer=?2 AND subject=?3",
                params![provider, issuer, subject],
                |row| row.get(0),
            )
            .optional()?;
        audit(&tx, at, "community_revoked", principal.as_deref(), None)?;
        tx.commit()?;
        let change = Instant::now();
        let mut revoked = HashSet::new();
        for record in changed {
            let id = record.record_id.clone();
            revoked.insert(id.clone());
            state
                .records
                .get_mut(&id)
                .ok_or(AuthorityError::Storage)?
                .record = record;
        }
        state.invalidate(
            |registration| {
                revoked
                    .contains(&registration.record_id)
                    .then_some(InvalidationReason::Revoked)
            },
            change,
            self.cutoff(),
        );
        Ok(())
    }

    /// Removes the exact tombstone. Revoked records stay revoked; the next login admits.
    pub(crate) fn community_restore(
        &self,
        provider: &str,
        issuer: &str,
        subject: &str,
    ) -> Result<()> {
        if !valid_identity(provider, issuer, subject) {
            return Err(AuthorityError::Invalid);
        }
        let mut state = self.locked()?;
        let tx = state.conn.transaction()?;
        let removed = tx.execute(
            "DELETE FROM community_revoked WHERE provider=?1 AND issuer=?2 AND subject=?3",
            params![provider, issuer, subject],
        )?;
        if removed == 0 {
            return Err(AuthorityError::Denied);
        }
        audit(&tx, now(), "community_restored", None, None)?;
        tx.commit()?;
        Ok(())
    }
}
