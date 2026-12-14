use crate::{
    capability::ResolvedDispatch,
    control::ErrorCode,
    eligibility::{EffectFacts, Eligibility},
    runtime_config::{ExecutableArtifact, RuntimeConfig},
};
use std::sync::Arc;

struct ProgramArtifacts {
    pin_id: String,
    adapter: Option<ExecutableArtifact>,
    native: Option<ExecutableArtifact>,
}
fn observe_programs(configuration: &RuntimeConfig) -> Vec<ProgramArtifacts> {
    configuration
        .programs
        .iter()
        .map(|p| ProgramArtifacts {
            pin_id: p.pin_id.clone(),
            adapter: p.adapter.observe_verified().ok(),
            native: p.native.observe_verified().ok(),
        })
        .collect()
}

pub(crate) struct RuntimePolicy {
    pub(crate) configuration: RuntimeConfig,
    eligibility: Eligibility,
    executor: Option<Arc<ExecutableArtifact>>,
    programs: Vec<ProgramArtifacts>,
    pub(crate) callers: Arc<crate::caller_admission::CallerAuthority>,
}

impl RuntimePolicy {
    pub(crate) fn reviewed(configuration: RuntimeConfig) -> Result<Self, ErrorCode> {
        configuration.validate()?;
        let eligibility = Eligibility::reviewed();
        let executor = std::env::current_exe()
            .ok()
            .and_then(|p| ExecutableArtifact::observe(&p).ok())
            .map(Arc::new);
        let (eligibility, callers) = match (&executor, configuration.owner_trust) {
            (Some(executor), true) => owner_trust(&configuration, executor)?,
            _ => (
                eligibility,
                crate::caller_admission::CallerAuthority::reviewed(),
            ),
        };
        let programs = if eligibility.is_empty() {
            vec![]
        } else {
            observe_programs(&configuration)
        };
        Ok(Self {
            configuration,
            eligibility,
            executor,
            programs,
            callers: Arc::new(callers),
        })
    }

    pub(crate) fn current_owner_eligibility_revision(&self) -> Option<u64> {
        self.eligibility.current_owner_revision()
    }

    pub(crate) fn advance_owner_eligibility_revision(&self, previous: u64, next: u64) {
        self.eligibility.advance_owner_revision(previous, next);
    }

    pub(crate) fn require(
        &self,
        resolved: &ResolvedDispatch,
        revision: u64,
        now: i64,
        emergency_disabled: bool,
    ) -> Result<(), ErrorCode> {
        self.require_at(resolved, revision, &|| Ok(now), emergency_disabled)
    }

    pub(crate) fn require_at(
        &self,
        resolved: &ResolvedDispatch,
        revision: u64,
        clock: &dyn Fn() -> Result<i64, ErrorCode>,
        emergency_disabled: bool,
    ) -> Result<(), ErrorCode> {
        if emergency_disabled {
            return Err(ErrorCode::ProfileDenied);
        }
        if resolved.required_capabilities.iter().any(|capability| {
            matches!(
                capability,
                crate::capability::Capability::ConfirmedInterrupt
                    | crate::capability::Capability::ApprovalRequiredProvenance
                    | crate::capability::Capability::StoredResume
            )
        }) {
            return Err(ErrorCode::NotSupported);
        }
        if self.eligibility.is_empty() {
            return Err(ErrorCode::NotSupported);
        }
        let program = self.configuration.program_for(resolved)?;
        let digest = self.configuration.effective_digest(resolved)?;
        // Under owner trust the records come from this same configuration, so the digest binds nothing.
        if !self.configuration.owner_trust
            && digest != resolved.qualification.effective_config_digest
        {
            return Err(ErrorCode::InvalidConfiguration);
        }
        let executor = self
            .executor
            .as_ref()
            .ok_or(ErrorCode::AttestationUnavailable)?;
        executor.unchanged()?;
        let observed = self
            .programs
            .iter()
            .find(|p| p.pin_id == program.pin_id)
            .ok_or(ErrorCode::InvalidConfiguration)?;
        let adapter = observed
            .adapter
            .as_ref()
            .ok_or(ErrorCode::InvalidConfiguration)?;
        let native = observed
            .native
            .as_ref()
            .ok_or(ErrorCode::InvalidConfiguration)?;
        adapter.unchanged()?;
        native.unchanged()?;
        if adapter.sha256 != program.adapter.sha256 || native.sha256 != program.native.sha256 {
            return Err(ErrorCode::InvalidConfiguration);
        }
        let (host, kernel) = runtime_envelope()?;
        let now = clock()?;
        if now <= 0 {
            return Err(ErrorCode::DeadlineExpired);
        }
        self.eligibility.require(&EffectFacts {
            key: &resolved.qualification,
            adapter_sha256: &program.adapter.sha256,
            native_sha256: &program.native.sha256,
            executor_sha256: &executor.sha256,
            required_capabilities: &resolved.required_capabilities,
            host: &host,
            uid: xmsg::client::current_uid(),
            operating_system: std::env::consts::OS,
            architecture: std::env::consts::ARCH,
            kernel: &kernel,
            policy_revision: revision,
            now,
            emergency_disabled,
        })
    }

    #[cfg(test)]
    pub(crate) fn fixture_records(&self) -> Vec<crate::eligibility::AdapterQualification> {
        self.eligibility.fixture_records()
    }
    #[cfg(test)]
    pub(crate) fn fixture(
        configuration: RuntimeConfig,
        records: Vec<crate::eligibility::AdapterQualification>,
        executor: Arc<ExecutableArtifact>,
    ) -> Self {
        let programs = observe_programs(&configuration);
        let callers = Arc::new(crate::caller_admission::CallerAuthority::fixture(
            &executor.sha256,
        ));
        Self {
            configuration,
            eligibility: Eligibility::fixture(records),
            executor: Some(executor),
            programs,
            callers,
        }
    }
    #[cfg(test)]
    pub(crate) fn fixture_with_adapter_records(
        &self,
        configuration: RuntimeConfig,
        records: Vec<crate::eligibility::AdapterQualification>,
        executor: Arc<ExecutableArtifact>,
    ) -> Self {
        let mut policy = Self::fixture(configuration, records, executor);
        policy.callers = self.callers.clone();
        policy
    }
}

/// Owner trust qualifies each configured dispatch template on this host from the owner's own
/// configuration. The sha256 pins still bind the programs, and a policy revision bump or an
/// owner-disable still refuses every record.
fn owner_trust(
    configuration: &RuntimeConfig,
    executor: &ExecutableArtifact,
) -> Result<(Eligibility, crate::caller_admission::CallerAuthority), ErrorCode> {
    use sha2::{Digest, Sha256};
    let (host, kernel) = runtime_envelope()?;
    let records = configuration
        .control
        .defaults
        .iter()
        .map(|template| {
            let program = configuration.program_for(&template.resolved)?;
            Ok(crate::eligibility::AdapterQualification {
                key: template.resolved.qualification.clone(),
                adapter_sha256: program.adapter.sha256.clone(),
                native_sha256: program.native.sha256.clone(),
                executor_sha256: executor.sha256.clone(),
                // Lets a SAFE profile park a native permission request for the approval channel;
                // deciding it still needs that channel's credential and confirmation.
                capabilities: vec![crate::capability::Capability::PendingApproval],
                host: host.clone(),
                uid: xmsg::client::current_uid(),
                operating_system: std::env::consts::OS.into(),
                architecture: std::env::consts::ARCH.into(),
                kernel: kernel.clone(),
                policy_revision: configuration.control.revision,
                expires_at: i64::MAX,
                revoked: false,
            })
        })
        .collect::<Result<Vec<_>, ErrorCode>>()?;
    let control =
        serde_json::to_vec(&configuration.control).map_err(|_| ErrorCode::InvalidConfiguration)?;
    Ok((
        Eligibility::owner_trust(records, configuration.control.revision),
        crate::caller_admission::CallerAuthority::owner_trust(
            &executor.sha256,
            &hex::encode(Sha256::digest(control)),
        ),
    ))
}

pub(crate) fn runtime_envelope() -> Result<(String, String), ErrorCode> {
    let mut value: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut value) } != 0 {
        return Err(ErrorCode::AttestationUnavailable);
    }
    let host = unsafe { std::ffi::CStr::from_ptr(value.nodename.as_ptr()) }
        .to_str()
        .map_err(|_| ErrorCode::AttestationUnavailable)?
        .to_owned();
    let kernel = unsafe { std::ffi::CStr::from_ptr(value.release.as_ptr()) }
        .to_str()
        .map_err(|_| ErrorCode::AttestationUnavailable)?
        .to_owned();
    if host.is_empty() || kernel.is_empty() {
        return Err(ErrorCode::AttestationUnavailable);
    }
    Ok((host, kernel))
}
