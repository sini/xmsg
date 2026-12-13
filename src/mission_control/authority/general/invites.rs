use super::*;

pub(in crate::mission_control) const REVIEWER_ISSUER: &str = "urn:xmsg:mission-control:reviewer";

pub(in crate::mission_control) struct InvitePreview {
    pub label: String,
    pub preset: Option<GrantPreset>,
    pub expires_at: i64,
}

#[derive(Debug)]
pub(in crate::mission_control) struct PendingInvite {
    pub invite_id: String,
    pub grant_name: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub minted_by: String,
}

#[derive(Debug)]
pub(in crate::mission_control) struct ReviewerSession {
    pub record_id: String,
    pub label: String,
    pub grant_name: String,
    pub created_at: i64,
    pub last_used_at: i64,
    pub expires_at: i64,
}

fn transcript_grant_digest(grant: &GrantEntry) -> Result<Option<Vec<u8>>> {
    use sha2::{Digest, Sha256};
    if grant.has_permission(Permission::ObserveTranscript) {
        Ok(Some(Sha256::digest(encode(grant)?.as_bytes()).to_vec()))
    } else {
        Ok(None)
    }
}

fn invite_grant<'a>(
    policy: &'a GrantPolicy,
    name: &str,
    at: i64,
) -> Option<(&'a GrantEntry, &'a str)> {
    policy
        .entries
        .iter()
        .filter(|entry| entry.name == name && entry.is_active(at))
        .find_map(|entry| match &entry.selector {
            GrantSelector::Reviewer(label) => Some((entry, label.as_str())),
            _ => None,
        })
}

impl State {
    pub(in crate::mission_control) fn reviewer_record(&self, record: &Record) -> Result<bool> {
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM reviewer_principals WHERE principal=?1)",
            [&record.principal],
            |row| row.get(0),
        )?)
    }

    pub(in crate::mission_control) fn invite_manager(&self, id: &str, at: i64) -> Result<Record> {
        let record = self.command_record(id)?;
        if record.class != Class::Browser
            || record.grants != Grants::Owner
            || !fresh(&record, at)
            || self.reviewer_record(&record)?
        {
            return Err(AuthorityError::Denied);
        }
        Ok(record)
    }
}

impl Authority {
    pub(in crate::mission_control) fn is_reviewer(&self, record: &Record) -> Result<bool> {
        self.locked()?.reviewer_record(record)
    }

    pub(in crate::mission_control) fn can_manage_invites(&self, id: &str) -> bool {
        self.locked()
            .and_then(|state| state.invite_manager(id, now()))
            .is_ok()
    }

    pub(in crate::mission_control) fn invite_mint_refused(
        &self,
        record: Option<&Record>,
        reason: &str,
    ) -> Result<()> {
        self.locked()?.conn.execute(
            "INSERT INTO audit(at,action,principal,record_id,outcome) VALUES(?1,'invite_mint_refused',?2,?3,?4)",
            params![now(), record.map(|r| r.principal.as_str()), record.map(|r| r.record_id.as_str()), reason],
        )?;
        Ok(())
    }

    pub(in crate::mission_control) fn mint_invite(
        &self,
        manager: &str,
        grant_name: &str,
        ttl: u64,
        cap: u32,
    ) -> Result<String> {
        let at = now();
        let mut state = self.locked()?;
        let owner = state.invite_manager(manager, at)?;
        let (grant, label) =
            invite_grant(&state.grant_policy, grant_name, at).ok_or(AuthorityError::Denied)?;
        let label = label.to_owned();
        let grant_digest = transcript_grant_digest(grant)?;
        let expiry = at.saturating_add(ttl as i64).min(grant.expiry_limit());
        let tx = state
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let pending: u32 = tx.query_row(
            "SELECT count(*) FROM reviewer_invites WHERE state='pending' AND expires_at > ?1",
            [at],
            |row| row.get(0),
        )?;
        if pending >= cap {
            return Err(AuthorityError::Denied);
        }
        let token = opaque()?;
        let digest = handle_digest(&token)?;
        let id = opaque()?;
        tx.execute(
            "INSERT INTO reviewer_invites(digest,invite_id,grant_name,label,minted_by,minted_record,created_at,expires_at,state)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,'pending')",
            params![digest.as_slice(),id,grant_name,label,owner.principal,manager,at,expiry],
        )?;
        if let Some(grant_digest) = grant_digest {
            tx.execute(
                "INSERT INTO reviewer_transcript_invites(invite_id,grant_digest) VALUES(?1,?2)",
                params![id, grant_digest],
            )?;
        }
        tx.execute(
            "INSERT INTO audit(at,action,principal,record_id,grant_name,outcome) VALUES(?1,'invite_mint',?2,?3,?4,?5)",
            params![at,owner.principal,manager,grant_name,id],
        )?;
        tx.commit()?;
        Ok(token)
    }

    pub(in crate::mission_control) fn invite_preview(
        &self,
        token: &str,
    ) -> Result<Option<InvitePreview>> {
        let Ok(digest) = handle_digest(token) else {
            return Ok(None);
        };
        let state = self.locked()?;
        let at = now();
        let row: Option<(String, String, i64, Option<Vec<u8>>)> = state.conn.query_row(
            "SELECT grant_name,label,expires_at,grant_digest FROM reviewer_invites LEFT JOIN reviewer_transcript_invites USING(invite_id) WHERE digest=?1 AND state='pending' AND expires_at>?2",
            params![digest.as_slice(),at], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)),
        ).optional()?;
        Ok(row.and_then(|(grant, label, expires_at, pinned)| {
            let (entry, current) = invite_grant(&state.grant_policy, &grant, at)?;
            (current == label && transcript_grant_digest(entry).ok()? == pinned).then(|| {
                InvitePreview {
                    label,
                    preset: entry.preset,
                    expires_at: expires_at.min(entry.expiry_limit()),
                }
            })
        }))
    }

    pub(in crate::mission_control) fn redeem_invite(&self, token: &str) -> Result<Issued> {
        let digest = handle_digest(token).map_err(|_| AuthorityError::Denied)?;
        let at = now();
        let mut state = self.locked()?;
        let generation = state.last_generation;
        let policy = state.grant_policy.clone();
        let tx = state
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let Some((id, name, label, pinned)) = tx
            .query_row(
                "SELECT invite_id,grant_name,label,grant_digest FROM reviewer_invites LEFT JOIN reviewer_transcript_invites USING(invite_id) WHERE digest=?1",
                [digest.as_slice()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Option<Vec<u8>>>(3)?,
                    ))
                },
            )
            .optional()?
        else {
            tracing::warn!("Mission Control reviewer invite was not recognized");
            return Err(AuthorityError::Denied);
        };
        let grant = invite_grant(&policy, &name, at)
            .filter(|(entry, current)| {
                *current == label && transcript_grant_digest(entry).ok().as_ref() == Some(&pinned)
            })
            .map(|(entry, _)| entry);
        let changed = if grant.is_some() {
            tx.execute(
                "UPDATE reviewer_invites SET state='redeemed' WHERE digest=?1 AND state='pending' AND expires_at>?2",
                params![digest.as_slice(),at],
            )?
        } else {
            0
        };
        let Some(grant) = grant.filter(|_| changed == 1) else {
            tx.execute(
                "INSERT INTO audit(at,action,grant_name,outcome) VALUES(?1,'invite_redeem_refused',?2,?3)",
                params![at,name,id],
            )?;
            tx.commit()?;
            return Err(AuthorityError::Denied);
        };
        tx.execute(
            "INSERT INTO reviewer_principals(principal,label,created_at) VALUES(?1,?2,?3) ON CONFLICT(label) DO NOTHING",
            params![opaque()?,label,at],
        )?;
        let principal: String = tx.query_row(
            "SELECT principal FROM reviewer_principals WHERE label=?1",
            [&label],
            |row| row.get(0),
        )?;
        let proof = SelectorProof {
            issuer: REVIEWER_ISSUER.into(),
            subject: label,
            email: None,
            bound_emails: Vec::new(),
            email_conflicted: false,
            viewer_claim: None,
            viewer_groups: Vec::new(),
            grant_claim: None,
            grant_groups: Vec::new(),
            configured_issuer: REVIEWER_ISSUER.into(),
        };
        let issued = issue_general(&tx, &self.config, &principal, generation, at, grant, proof)?;
        let record_id = &issued.0.record.record_id;
        tx.execute(
            "UPDATE reviewer_invites SET redeemed_record=?1 WHERE digest=?2",
            params![record_id, digest.as_slice()],
        )?;
        tx.execute(
            "INSERT INTO audit(at,action,principal,record_id,grant_name,outcome) VALUES(?1,'invite_redeem',?2,?3,?4,?5)",
            params![at,principal,record_id,name,id],
        )?;
        audit_decision(
            &tx,
            at,
            "grant_login",
            Some(&principal),
            Some(record_id),
            Some(grant),
            None,
        )?;
        tx.commit()?;
        Ok(state.install(issued))
    }

    pub(in crate::mission_control) fn list_invites(
        &self,
        manager: &str,
    ) -> Result<(Vec<PendingInvite>, Vec<ReviewerSession>)> {
        let state = self.locked()?;
        let at = now();
        state.invite_manager(manager, at)?;
        let pending = state
            .conn
            .prepare(
                "SELECT invite_id,grant_name,created_at,expires_at,minted_by FROM reviewer_invites
             WHERE state='pending' AND expires_at>?1 ORDER BY created_at,invite_id",
            )?
            .query_map([at], |row| {
                Ok(PendingInvite {
                    invite_id: row.get(0)?,
                    grant_name: row.get(1)?,
                    created_at: row.get(2)?,
                    expires_at: row.get(3)?,
                    minted_by: row.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        let mut sessions = Vec::new();
        for stored in state.records.values() {
            let record = &stored.record;
            if !fresh(record, at) || !state.reviewer_record(record)? {
                continue;
            }
            let Some((grant_name, raw)) = state.general_grant(&record.record_id)? else {
                continue;
            };
            let saved = decode_record_grant(&raw)?;
            sessions.push(ReviewerSession {
                record_id: record.record_id.clone(),
                label: saved.proof.subject,
                grant_name,
                created_at: record.created_at,
                last_used_at: record.last_used_at,
                expires_at: record.absolute_expires_at,
            });
        }
        sessions.sort_by(|a, b| a.record_id.cmp(&b.record_id));
        Ok((pending, sessions))
    }

    pub(in crate::mission_control) fn revoke_invite(&self, manager: &str, id: &str) -> Result<()> {
        let mut state = self.locked()?;
        let at = now();
        let owner = state.invite_manager(manager, at)?;
        let tx = state.conn.transaction()?;
        let changed = tx.execute(
            "UPDATE reviewer_invites SET state='revoked' WHERE invite_id=?1 AND state='pending' AND expires_at>?2",
            params![id,at],
        )?;
        if changed != 1 {
            return Err(AuthorityError::Denied);
        }
        tx.execute(
            "INSERT INTO audit(at,action,principal,record_id,outcome) VALUES(?1,'invite_revoke',?2,?3,?4)",
            params![at,owner.principal,manager,id],
        )?;
        tx.commit()?;
        Ok(())
    }
}

pub(super) fn revoke_removed_invites(
    tx: &Transaction<'_>,
    policy: &GrantPolicy,
    at: i64,
) -> Result<()> {
    let mut rows = tx.prepare("SELECT invite_id,grant_name,label FROM reviewer_invites WHERE state='pending' AND expires_at>?1")?;
    let entries = rows
        .query_map([at], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for (id, name, label) in entries {
        if !invite_grant(policy, &name, at).is_some_and(|(_, current)| current == label) {
            tx.execute(
                "UPDATE reviewer_invites SET state='revoked' WHERE invite_id=?1",
                [&id],
            )?;
            tx.execute(
                "INSERT INTO audit(at,action,grant_name,outcome) VALUES(?1,'invite_revoke',?2,?3)",
                params![at, name, id],
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;

    fn grant(name: &str, preset: &str, label: &str, expires_at: i64) -> serde_json::Value {
        json!({"name":name,"match":{"reviewer":label},"preset":preset,
            "scope":[{"kind":"fleet"}],"expires_at":expires_at})
    }

    fn fixture() -> (tempfile::TempDir, AuthorityConfig, Arc<Authority>, Issued) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let expires = now() + 900;
        let policy = GrantPolicy::new(
            serde_json::from_value(json!([
                grant("review-owner","owner","r-owner",expires),
                grant("review-operator","operator","r-operator",expires),
                grant("review-approver","approver","r-approver",expires),
                grant("review-viewer","viewer","r-viewer",expires),
                {"name":"ordinary","match":{"email":"ordinary@example.org"},"preset":"owner","expires_at":"never"}
            ])).unwrap(),
            "groups".into(),
            &[],
        ).unwrap();
        let config = AuthorityConfig {
            allowlist: vec!["owner@example.org".into()],
            grant_policy: policy,
            ..AuthorityConfig::default()
        };
        let authority = Authority::open(dir.path(), config.clone()).unwrap();
        let owner = authority
            .login("owner@example.org", "https://id.example", "owner", None)
            .unwrap();
        (dir, config, authority, owner)
    }

    #[test]
    fn reviewer_entries_are_exact_finite_unique_and_never_oidc_matches() {
        let (dir, config, authority, owner) = fixture();
        let id = &owner.record.record_id;
        for name in ["unknown", "ordinary"] {
            assert!(authority.mint_invite(id, name, 900, 16).is_err());
        }
        for (name, preset, class) in [
            ("review-viewer", GrantPreset::Viewer, Class::Viewer),
            ("review-approver", GrantPreset::Approver, Class::Browser),
            ("review-operator", GrantPreset::Operator, Class::Browser),
            ("review-owner", GrantPreset::Owner, Class::Browser),
        ] {
            let link = authority.mint_invite(id, name, 900, 16).unwrap();
            let reviewer = authority.redeem_invite(&link).unwrap();
            let record = authority.admit(&reviewer.handle, Carrier::Cookie).unwrap();
            assert_eq!(record.class, class);
            assert_eq!(
                record.grants,
                general_grants(
                    config
                        .grant_policy
                        .entries
                        .iter()
                        .find(|entry| entry.preset == Some(preset) && entry.name == name)
                        .unwrap()
                )
                .1
            );
            assert!(!authority.can_manage_invites(&record.record_id));
        }
        let policy = &config.grant_policy;
        assert!(policy
            .matching(Some((REVIEWER_ISSUER, "r-owner")), ["r-owner"], &[], now())
            .is_empty());
        for invalid in [
            json!([
                grant("a", "owner", "same", now() + 900),
                grant("b", "owner", "same", now() + 900)
            ]),
            json!([{"name":"never","match":{"reviewer":"test"},"preset":"owner","expires_at":"never"}]),
        ] {
            assert!(GrantPolicy::new(
                serde_json::from_value(invalid).unwrap(),
                "groups".into(),
                &[]
            )
            .is_err());
        }
        assert!(dir.path().join("authority.sqlite").is_file());
    }

    #[test]
    fn reviewer_invite_spend_is_atomic_and_pending_cap_ignores_expired_rows() {
        let (dir, _, authority, owner) = fixture();
        let id = &owner.record.record_id;
        let token = authority.mint_invite(id, "review-viewer", 900, 1).unwrap();
        assert!(authority.mint_invite(id, "review-viewer", 900, 1).is_err());
        assert_eq!(
            authority
                .invite_preview(&token)
                .unwrap()
                .map(|preview| preview.label)
                .as_deref(),
            Some("r-viewer")
        );
        assert_eq!(
            authority
                .invite_preview(&token)
                .unwrap()
                .map(|preview| preview.label)
                .as_deref(),
            Some("r-viewer")
        );
        let db = std::fs::read(dir.path().join("authority.sqlite")).unwrap();
        let contains = |bytes: &[u8]| bytes.windows(token.len()).any(|w| w == token.as_bytes());
        assert!(!contains(&db));
        let mut planted = db.clone();
        planted.extend(token.as_bytes());
        assert!(contains(&planted));
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let race: Vec<_> = (0..2)
            .map(|_| {
                let (authority, token, barrier) =
                    (authority.clone(), token.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    authority.redeem_invite(&token).is_ok()
                })
            })
            .collect();
        assert_eq!(
            race.into_iter()
                .map(|thread| usize::from(thread.join().unwrap()))
                .sum::<usize>(),
            1
        );
        assert!(authority.redeem_invite(&token).is_err());
        let expired = authority.mint_invite(id, "review-viewer", 900, 1).unwrap();
        authority
            .locked()
            .unwrap()
            .conn
            .execute(
                "UPDATE reviewer_invites SET expires_at=?1 WHERE state='pending'",
                [now() - 1],
            )
            .unwrap();
        assert!(authority.redeem_invite(&expired).is_err());
        assert!(authority.mint_invite(id, "review-viewer", 900, 1).is_ok());
    }

    #[test]
    fn reviewer_survives_reopen_and_unrelated_apply_but_shortening_ends_it() {
        let (dir, mut config, authority, owner) = fixture();
        let token = authority
            .mint_invite(&owner.record.record_id, "review-approver", 900, 16)
            .unwrap();
        let reviewer = authority.redeem_invite(&token).unwrap();
        assert!(authority.admit(&reviewer.handle, Carrier::Cookie).is_ok());
        drop(authority);
        let authority = Authority::open(dir.path(), config.clone()).unwrap();
        assert!(authority.admit(&reviewer.handle, Carrier::Cookie).is_ok());
        config.grant_policy.entries[0].expires_at = Some(now() + 700);
        authority
            .apply_login_policy(
                config.viewer_policy.clone(),
                Some(config.grant_policy.clone()),
            )
            .unwrap();
        assert!(authority.admit(&reviewer.handle, Carrier::Cookie).is_ok());
        config.grant_policy.entries[2].expires_at = Some(now() + 600);
        authority
            .apply_login_policy(
                config.viewer_policy.clone(),
                Some(config.grant_policy.clone()),
            )
            .unwrap();
        assert!(authority.admit(&reviewer.handle, Carrier::Cookie).is_err());
    }

    #[tokio::test]
    async fn reviewer_owner_cannot_mint_or_issue_native_and_reviewer_revoke_is_scoped() {
        let (_dir, _, authority, owner) = fixture();
        let id = &owner.record.record_id;
        let token = authority.mint_invite(id, "review-owner", 900, 16).unwrap();
        let reviewer = authority.redeem_invite(&token).unwrap();
        assert_eq!(reviewer.record.grants, Grants::Owner);
        assert_eq!(
            authority
                .locked()
                .unwrap()
                .owner_send_identity(&reviewer.record)
                .unwrap(),
            None,
        );
        let reviewer_id = &reviewer.record.record_id;
        assert!(authority
            .mint_invite(reviewer_id, "review-owner", 900, 16)
            .is_err());
        assert!(authority.issue_native(reviewer_id).is_err());
        assert!(authority.revoke_reviewer(id, id).is_err());
        assert!(authority.admit(&owner.handle, Carrier::Cookie).is_ok());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let _peer = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (socket, _) = listener.accept().unwrap();
        let record = authority.admit(&reviewer.handle, Carrier::Cookie).unwrap();
        let mut stream = authority
            .register(
                &record,
                Instant::now() + std::time::Duration::from_secs(15),
                socket,
            )
            .unwrap();
        assert!(authority.revoke_reviewer(id, reviewer_id).is_ok());
        let invalidation =
            tokio::time::timeout(std::time::Duration::from_secs(1), stream.invalidated())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(invalidation.reason, InvalidationReason::Revoked);
        assert!(authority.admit(&reviewer.handle, Carrier::Cookie).is_err());
        let revoke = authority.mint_invite(id, "review-owner", 900, 16).unwrap();
        let (pending, _) = authority.list_invites(id).unwrap();
        assert_eq!(pending.len(), 1);
        authority.revoke_invite(id, &pending[0].invite_id).unwrap();
        assert!(authority.redeem_invite(&revoke).is_err());
        let rows = authority.audit_records().unwrap();
        let invite_id = pending[0].invite_id.as_str();
        assert!(
            rows.iter().any(|row| row.action == "invite_mint"
                && row.principal.as_deref() == Some(owner.record.principal.as_str())
                && row.record_id.as_deref() == Some(id)
                && row.grant_name.as_deref() == Some("review-owner")
                && row.outcome.as_deref() == Some(invite_id)),
            "invite_mint audit missing"
        );
        assert!(
            rows.iter().any(|row| row.action == "invite_revoke"
                && row.principal.as_deref() == Some(owner.record.principal.as_str())
                && row.record_id.as_deref() == Some(id)
                && row.outcome.as_deref() == Some(invite_id)),
            "invite_revoke audit missing"
        );
        assert!(
            rows.iter().any(|row| row.action == "reviewer_revoke"
                && row.principal.as_deref() == Some(reviewer.record.principal.as_str())
                && row.record_id.as_deref() == Some(reviewer_id)
                && row.outcome.as_deref() == Some(owner.record.principal.as_str())),
            "reviewer_revoke audit missing"
        );
        assert!(
            rows.iter().any(|row| row.action == "invite_redeem_refused"
                && row.principal.is_none()
                && row.grant_name.as_deref() == Some("review-owner")
                && row.outcome.as_deref() == Some(invite_id)),
            "invite_redeem_refused audit missing"
        );
        let state = authority.locked().unwrap();
        for table in [
            "general_principals",
            "general_emails",
            "viewers",
            "viewer_emails",
            "general_refresh_tokens",
        ] {
            assert_eq!(
                state
                    .conn
                    .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| row
                        .get::<_, i64>(0))
                    .unwrap(),
                0
            );
        }
        assert_eq!(
            state
                .conn
                .query_row("SELECT count(*) FROM owners", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            1
        );
    }

    #[test]
    fn reviewer_approver_carrier_and_audit_name_the_reviewer() {
        let (_dir, _, authority, owner) = fixture();
        let token = authority
            .mint_invite(&owner.record.record_id, "review-approver", 900, 16)
            .unwrap();
        let reviewer = authority.redeem_invite(&token).unwrap();
        let state = authority.locked().unwrap();
        let carrier = state
            .approval_decision_carrier(&reviewer.record.record_id)
            .unwrap()
            .unwrap();
        let serde_json::Value::Object(carrier) = serde_json::to_value(carrier).unwrap() else {
            panic!("expected carrier object");
        };
        assert_eq!(carrier["issuer"], REVIEWER_ISSUER);
        assert_eq!(carrier["subject"], "r-approver");
        assert_eq!(carrier["actor"], reviewer.record.principal);
        assert_ne!(carrier["actor"], owner.record.principal);
        let actor: String = state
            .conn
            .query_row(
                "SELECT principal FROM audit WHERE action='invite_redeem'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(actor, reviewer.record.principal);
    }
    #[test]
    fn unknown_invite_token_does_not_write_audit_and_session_expiry_is_bounded() {
        let (_dir, config, authority, owner) = fixture();
        let count = |a: &Authority| -> i64 {
            a.locked()
                .unwrap()
                .conn
                .query_row("SELECT count(*) FROM audit", [], |r| r.get(0))
                .unwrap()
        };
        let before = count(&authority);
        assert!(authority.redeem_invite(&opaque().unwrap()).is_err());
        assert_eq!(
            count(&authority),
            before,
            "unknown token wrote an audit row"
        );
        let token = authority
            .mint_invite(&owner.record.record_id, "review-owner", 900, 16)
            .unwrap();
        let reviewer = authority.redeem_invite(&token).unwrap();
        let entry = config
            .grant_policy
            .entries
            .iter()
            .find(|e| e.name == "review-owner")
            .unwrap();
        assert!(
            reviewer.record.absolute_expires_at <= entry.expiry_limit(),
            "outlives entry"
        );
    }
}
