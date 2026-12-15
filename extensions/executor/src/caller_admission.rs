use crate::{
    caller_policy::{
        CallerEligibility, CallerRecordReference, CallerRuntimeFacts, MissingTrustProperty,
        TrustedCallerContext,
    },
    control::ErrorCode,
};
use rusqlite::OptionalExtension;
use std::{collections::HashMap, sync::Mutex};

pub(crate) struct CallerAdmission {
    context: TrustedCallerContext,
    reference: CallerRecordReference,
}
impl CallerAdmission {
    pub(crate) fn receipt(&self) -> serde_json::Value {
        self.reference.journal_receipt()
    }
    pub(crate) fn record_id(&self) -> &str {
        self.reference.id()
    }
    pub(crate) fn record_revision(&self) -> u64 {
        self.reference.revision()
    }
}
struct State {
    provider: CallerEligibility,
    facts: Option<CallerRuntimeFacts>,
    references: HashMap<i64, CallerAdmission>,
}
pub(crate) struct CallerAuthority {
    state: Mutex<State>,
}
fn error(property: MissingTrustProperty) -> ErrorCode {
    match property {
        MissingTrustProperty::ScopedCallerEvidence => ErrorCode::CallerScopeUnproven,
        MissingTrustProperty::ProtectedPolicyStore => ErrorCode::CallerPolicyStoreUnproven,
        MissingTrustProperty::ExactCallerQualification => ErrorCode::CallerQualificationUnavailable,
    }
}
fn storage(_: impl std::fmt::Display) -> ErrorCode {
    ErrorCode::Storage
}

impl CallerAuthority {
    pub(crate) fn reviewed() -> Self {
        Self {
            state: Mutex::new(State {
                provider: CallerEligibility::reviewed(),
                facts: None,
                references: HashMap::new(),
            }),
        }
    }
    /// Owner trust: the caller is `xmsg-executor call` (this executable) run by the owner's UID.
    pub(crate) fn owner_trust(executor_sha256: &str, configuration_sha256: &str) -> Self {
        Self {
            state: Mutex::new(State {
                provider: CallerEligibility::owner_trust(),
                facts: Some(CallerRuntimeFacts {
                    host: String::new(),
                    uid: xmsg::client::current_uid(),
                    operating_system: String::new(),
                    architecture: String::new(),
                    kernel: String::new(),
                    executor_sha256: executor_sha256.into(),
                    caller_artifact_sha256: executor_sha256.into(),
                    caller_configuration_sha256: configuration_sha256.into(),
                    caller_pin_id: "owner".into(),
                    caller_runtime_version: env!("CARGO_PKG_VERSION").into(),
                    caller_mode: "owner-trust".into(),
                    caller_protocol: "xmsg-executor-call-v1".into(),
                }),
                references: HashMap::new(),
            }),
        }
    }
    pub(crate) fn qualify(
        &self,
        db: &rusqlite::Connection,
        context: TrustedCallerContext,
        revision: u64,
        now: i64,
    ) -> Result<CallerAdmission, ErrorCode> {
        let state = self.state.lock().map_err(storage)?;
        state.provider.require_protected_store().map_err(error)?;
        let facts = current_facts(
            state
                .facts
                .as_ref()
                .ok_or(ErrorCode::CallerArtifactUnproven)?,
        )?;
        let reference = state
            .provider
            .qualify(&context, &facts, revision, now)
            .map_err(error)?;
        require_not_revoked(db, &reference)?;
        Ok(CallerAdmission { context, reference })
    }
    pub(crate) fn bind(&self, id: i64, admission: CallerAdmission) -> Result<(), ErrorCode> {
        let mut state = self.state.lock().map_err(storage)?;
        if state.references.contains_key(&id) {
            return Err(ErrorCode::RequestConflict);
        }
        state.references.insert(id, admission);
        Ok(())
    }
    pub(crate) fn discard(&self, id: i64) {
        if let Ok(mut state) = self.state.lock() {
            state.references.remove(&id);
        }
    }
    pub(crate) fn admission_policy_revision(
        &self,
        db: &rusqlite::Connection,
        id: i64,
    ) -> Option<u64> {
        let receipt: String = db
            .query_row(
                "SELECT receipt FROM caller_receipts WHERE admission_id=?1",
                [id],
                |r| r.get(0),
            )
            .ok()?;
        let parsed: serde_json::Value = serde_json::from_str(&receipt).ok()?;
        parsed["policy_revision"].as_u64()
    }
    pub(crate) fn require(
        &self,
        db: &rusqlite::Connection,
        id: i64,
        revision: u64,
        now: i64,
    ) -> Result<(), ErrorCode> {
        let state = self.state.lock().map_err(storage)?;
        state.provider.require_protected_store().map_err(error)?;
        let facts = current_facts(
            state
                .facts
                .as_ref()
                .ok_or(ErrorCode::CallerArtifactUnproven)?,
        )?;
        if state.provider.is_owner_trust() {
            let (principal, receipt, digest) = admission_receipt(db, id)?;
            let record = state
                .provider
                .trusted_receipt(&receipt, &principal, &digest, &facts, revision)
                .map_err(error)?;
            return require_record_not_revoked(db, record, 1);
        }
        let reference = state
            .references
            .get(&id)
            .ok_or(ErrorCode::CallerReferenceUnavailable)?;
        let (principal, receipt, digest) = admission_receipt(db, id)?;
        if principal != reference.context.principal()
            || receipt != reference.receipt()
            || receipt["context"]["binding"]["input_digest"] != digest
            || receipt["context"]["principal"] != principal
        {
            return Err(ErrorCode::AttestationBinding);
        }
        require_not_revoked(db, &reference.reference)?;
        state
            .provider
            .revalidate(
                &reference.reference,
                &reference.context,
                &facts,
                revision,
                now,
            )
            .map_err(error)
    }
    #[cfg(test)]
    pub(crate) fn fixture(executor_sha256: &str) -> Self {
        let (host, kernel) = crate::runtime_policy::runtime_envelope().unwrap();
        let facts = CallerRuntimeFacts {
            host,
            uid: xmsg::client::current_uid(),
            operating_system: std::env::consts::OS.into(),
            architecture: std::env::consts::ARCH.into(),
            kernel,
            executor_sha256: executor_sha256.into(),
            caller_artifact_sha256: "f".repeat(64),
            caller_configuration_sha256: "d".repeat(64),
            caller_pin_id: "fixture-caller-pin".into(),
            caller_runtime_version: "fixture-runtime".into(),
            caller_mode: "fixture-approval-channel-only".into(),
            caller_protocol: "fixture-cli-v1".into(),
        };
        let (provider, _, _) =
            CallerEligibility::fixture_integration("worker", facts.clone()).unwrap();
        Self {
            state: Mutex::new(State {
                provider,
                facts: Some(facts),
                references: HashMap::new(),
            }),
        }
    }
    #[cfg(test)]
    pub(crate) fn fixture_add_principal(&self, principal: &str) -> Result<(), ErrorCode> {
        let mut state = self.state.lock().map_err(storage)?;
        let facts = state
            .facts
            .clone()
            .ok_or(ErrorCode::CallerArtifactUnproven)?;
        state
            .provider
            .fixture_add_principal(principal, facts)
            .map_err(error)
    }
    #[cfg(test)]
    pub(crate) fn fixture_add_principal_with_scope(
        &self,
        principal: &str,
        matched_pid: u32,
        matched_start: &str,
    ) -> Result<(), ErrorCode> {
        let mut state = self.state.lock().map_err(storage)?;
        let facts = state
            .facts
            .clone()
            .ok_or(ErrorCode::CallerArtifactUnproven)?;
        state
            .provider
            .fixture_add_principal_with_scope(principal, facts, matched_pid, matched_start)
            .map_err(error)
    }
    #[cfg(test)]
    pub(crate) fn fixture_policy_revision(
        &self,
        db: &rusqlite::Connection,
        revision: u64,
    ) -> Result<(), ErrorCode> {
        let mut state = self.state.lock().map_err(storage)?;
        let State {
            provider,
            references,
            ..
        } = &mut *state;
        for (id, admission) in references {
            provider
                .fixture_policy_revision(&mut admission.reference, revision)
                .map_err(error)?;
            let changed = db
                .execute(
                    "UPDATE caller_receipts SET receipt=?1 WHERE admission_id=?2",
                    rusqlite::params![
                        serde_json::to_string(&admission.receipt()).map_err(storage)?,
                        id
                    ],
                )
                .map_err(crate::journal::metadata_error)?;
            if changed != 1 {
                return Err(ErrorCode::CallerReferenceUnavailable);
            }
        }
        Ok(())
    }
    #[cfg(test)]
    pub(crate) fn fixture_expiry_before_admission(&self, expires_at: i64) -> Result<(), ErrorCode> {
        let mut state = self.state.lock().map_err(storage)?;
        if !state.references.is_empty() {
            return Err(ErrorCode::RequestConflict);
        }
        state
            .provider
            .fixture_expiry_before_admission(expires_at)
            .map_err(error)
    }
    #[cfg(test)]
    pub(crate) fn fixture_forget_references(&self) {
        self.state.lock().unwrap().references.clear();
    }
    #[cfg(test)]
    pub(crate) fn fixture_replace_reference_record(&self, id: i64) -> Result<(), ErrorCode> {
        let mut state = self.state.lock().map_err(storage)?;
        let reference = state
            .references
            .get(&id)
            .ok_or(ErrorCode::CallerReferenceUnavailable)?
            .reference
            .clone();
        state.provider.fixture_replace(&reference).map_err(error)
    }
    #[cfg(test)]
    pub(crate) fn restore_fixture(&self, db: &rusqlite::Connection) -> Result<(), ErrorCode> {
        let rows = {
            let mut query=db.prepare("SELECT a.id,a.principal,a.payload,c.receipt FROM admissions a JOIN caller_receipts c ON c.admission_id=a.id").map_err(crate::journal::metadata_error)?;
            let rows = query
                .query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                })
                .map_err(crate::journal::metadata_error)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(crate::journal::metadata_error)?;
            rows
        };
        let mut state = self.state.lock().map_err(storage)?;
        let facts = current_facts(
            state
                .facts
                .as_ref()
                .ok_or(ErrorCode::CallerArtifactUnproven)?,
        )?;
        for (id, principal, payload, raw) in rows {
            if state.references.contains_key(&id) {
                continue;
            }
            let request: crate::protocol::ControlRequest =
                serde_json::from_str(&payload).map_err(storage)?;
            let digest = crate::journal::input_digest(&request)?;
            let receipt: serde_json::Value = serde_json::from_str(&raw).map_err(storage)?;
            let revision = receipt["policy_revision"]
                .as_u64()
                .ok_or(ErrorCode::AttestationBinding)?;
            let (context, reference) = state
                .provider
                .fixture_restore(
                    &receipt,
                    &principal,
                    &digest,
                    &facts,
                    revision,
                    crate::runtime_process::unix_now()?,
                )
                .map_err(error)?;
            state
                .references
                .insert(id, CallerAdmission { context, reference });
        }
        Ok(())
    }
}

fn admission_receipt(
    db: &rusqlite::Connection,
    id: i64,
) -> Result<(String, serde_json::Value, String), ErrorCode> {
    let (principal,payload,receipt):(String,String,String)=db.query_row("SELECT a.principal,a.payload,c.receipt FROM admissions a JOIN caller_receipts c ON c.admission_id=a.id WHERE a.id=?1",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(crate::journal::metadata_error)?.ok_or(ErrorCode::CallerReferenceUnavailable)?;
    let receipt: serde_json::Value =
        serde_json::from_str(&receipt).map_err(|_| ErrorCode::CallerQualificationUnavailable)?;
    let request: crate::protocol::ControlRequest =
        serde_json::from_str(&payload).map_err(storage)?;
    let digest = if principal.starts_with(crate::control::REMOTE_PRINCIPAL_PREFIX)
        && crate::journal::is_remote_effect(&request)
    {
        let context = &receipt["context"];
        let invalid = ErrorCode::CallerQualificationUnavailable;
        let remote = crate::control::RemoteCaller {
            principal: principal.clone(),
            peer: context["scope"]["peer"].as_str().ok_or(invalid)?.into(),
            requested_at: context["requested_at"].as_i64().ok_or(invalid)?,
        };
        if !remote.valid() {
            return Err(invalid);
        }
        let recomputed = crate::journal::remote_input_digest(&request, &remote)?;
        let stored: String = db
            .query_row(
                "SELECT input_digest FROM requests WHERE principal=?1 AND request_id=?2",
                rusqlite::params![principal, request.request_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(crate::journal::metadata_error)?
            .ok_or(invalid)?;
        if recomputed != stored {
            return Err(invalid);
        }
        recomputed
    } else if principal == crate::auth::OWNER_PRINCIPAL
        && request.action.verb() == crate::protocol::Verb::Dispatch
        && db
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM admissions a
                    JOIN stall_lead_bindings b ON b.session_id=a.session_id AND b.generation=1
                    WHERE a.id=?1
                )",
                [id],
                |row| row.get::<_, bool>(0),
            )
            .map_err(crate::journal::metadata_error)?
    {
        crate::journal::lead_input_digest(&request)?
    } else {
        crate::journal::input_digest(&request)?
    };
    Ok((principal, receipt, digest))
}

fn require_not_revoked(
    db: &rusqlite::Connection,
    reference: &CallerRecordReference,
) -> Result<(), ErrorCode> {
    require_record_not_revoked(db, reference.id(), reference.revision())
}
pub(crate) fn require_record_not_revoked(
    db: &rusqlite::Connection,
    record_id: &str,
    record_revision: u64,
) -> Result<(), ErrorCode> {
    let revoked:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM caller_revocations WHERE record_id=?1 AND record_revision=?2)",rusqlite::params![record_id,i64::try_from(record_revision).map_err(storage)?],|r|r.get(0)).map_err(storage)?;
    if revoked {
        Err(ErrorCode::CallerQualificationUnavailable)
    } else {
        Ok(())
    }
}

fn current_facts(template: &CallerRuntimeFacts) -> Result<CallerRuntimeFacts, ErrorCode> {
    let mut facts = template.clone();
    let (host, kernel) = crate::runtime_policy::runtime_envelope()?;
    facts.host = host;
    facts.kernel = kernel;
    facts.uid = xmsg::client::current_uid();
    facts.operating_system = std::env::consts::OS.into();
    facts.architecture = std::env::consts::ARCH.into();
    Ok(facts)
}
