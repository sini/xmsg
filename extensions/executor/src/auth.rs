use crate::protocol::{Target, Verb};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub(crate) mod daemon;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub principal: String,
    pub verb: Verb,
    pub target: GrantTarget,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum GrantTarget {
    Team {
        team_id: String,
    },
    Session {
        session_id: String,
        generation: u64,
    },
    Turn {
        session_id: String,
        generation: u64,
        turn_id: String,
    },
    /// Every execution and turn on this executor, whoever dispatched it; opt-in, never `dispatch`.
    NodeSessions {},
}
impl GrantTarget {
    pub(crate) fn matches(&self, target: &Target) -> bool {
        match (self, target) {
            (Self::NodeSessions {}, Target::Execution { .. } | Target::Turn { .. }) => true,
            (Self::Team { team_id: a }, Target::Team { team_id: b }) => a == b,
            (
                Self::Session {
                    session_id: a,
                    generation: ga,
                },
                Target::Execution {
                    session_id: b,
                    generation: gb,
                },
            ) => a == b && ga == gb,
            (
                Self::Session {
                    session_id: a,
                    generation: ga,
                },
                Target::Turn {
                    session_id: b,
                    generation: gb,
                    ..
                },
            ) => a == b && ga == gb,
            (
                Self::Turn {
                    session_id: a,
                    generation: ga,
                    turn_id: ta,
                },
                Target::Turn {
                    session_id: b,
                    generation: gb,
                    turn_id: tb,
                },
            ) => a == b && ga == gb && ta == tb,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PeerWitness {
    pub(crate) uid: u32,
    pub(crate) pid: Option<u32>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CallBinding {
    pub(crate) peer: PeerWitness,
    pub(crate) call_nonce: u64,
    pub(crate) input_digest: String,
}
#[derive(Debug, Clone)]
pub(crate) struct TrustedPrincipal {
    id: String,
    binding: CallBinding,
    authority_stamp: Option<Box<xmsg::client::caller_attribution::AuthorityStamp>>,
    attestor_epoch: Option<String>,
    context_digest: Option<String>,
    remote: Option<crate::control::RemoteCaller>,
}
mod sealed {
    pub trait Sealed {}
}
pub(crate) trait HostAttestor: sealed::Sealed + Send + Sync {
    fn attest(&self, binding: &CallBinding) -> Result<TrustedPrincipal, crate::control::ErrorCode>;
}
pub(crate) struct Unavailable;
impl sealed::Sealed for Unavailable {}
impl HostAttestor for Unavailable {
    fn attest(&self, _: &CallBinding) -> Result<TrustedPrincipal, crate::control::ErrorCode> {
        Err(crate::control::ErrorCode::AttestationUnavailable)
    }
}

/// The one principal every same-UID caller becomes under owner trust.
pub(crate) const OWNER_PRINCIPAL: &str = "owner";
/// Owner trust: the peer UID is the whole proof, as it is for a Claude Code subagent.
pub(crate) struct OwnerUid;
impl sealed::Sealed for OwnerUid {}
impl HostAttestor for OwnerUid {
    fn attest(&self, binding: &CallBinding) -> Result<TrustedPrincipal, crate::control::ErrorCode> {
        if binding.peer.uid != xmsg::client::current_uid() {
            return Err(crate::control::ErrorCode::PeerUid);
        }
        Ok(TrustedPrincipal {
            id: OWNER_PRINCIPAL.into(),
            binding: binding.clone(),
            authority_stamp: None,
            attestor_epoch: None,
            context_digest: None,
            remote: None,
        })
    }
}

pub(crate) fn principal(
    attestor: &dyn HostAttestor,
    binding: &CallBinding,
    expected_uid: u32,
) -> Result<TrustedPrincipal, crate::control::ErrorCode> {
    if binding.peer.uid != expected_uid {
        return Err(crate::control::ErrorCode::PeerUid);
    }
    let principal = attestor.attest(binding)?;
    if principal.binding != *binding {
        return Err(crate::control::ErrorCode::AttestationBinding);
    }
    Ok(principal)
}
impl TrustedPrincipal {
    #[cfg(test)]
    pub(crate) fn fixture_without_attestor_context(mut self) -> Self {
        self.authority_stamp = None;
        self.attestor_epoch = None;
        self.context_digest = None;
        self
    }
    #[cfg(test)]
    pub(crate) fn fixture_attested(id: &str, reg_digest: &str, epoch: &str) -> Self {
        Self::fixture_attested_with_pid(id, reg_digest, epoch, std::process::id())
    }
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn fixture_dispatcher_scope() -> (u32, String) {
        let pid = std::process::id();
        let start = crate::journal::read_proc_stat(pid)
            .expect("live dispatcher process")
            .starttime
            .expect("dispatcher start time");
        (pid, start)
    }
    #[cfg(test)]
    pub(crate) fn fixture_attested_with_pid(
        id: &str,
        reg_digest: &str,
        epoch: &str,
        peer_pid: u32,
    ) -> Self {
        #[cfg(target_os = "linux")]
        let (matched_pid, matched_start) = Self::fixture_dispatcher_scope();
        #[cfg(not(target_os = "linux"))]
        let (matched_pid, matched_start) = (std::process::id(), "fixture-start".into());
        Self {
            id: id.to_owned(),
            binding: CallBinding {
                peer: PeerWitness {
                    uid: xmsg::client::current_uid(),
                    pid: Some(peer_pid),
                },
                call_nonce: 1,
                input_digest: "0".repeat(64),
            },
            authority_stamp: Some(Box::new(xmsg::client::caller_attribution::AuthorityStamp {
                source: "claude".into(),
                matched_pid,
                matched_start,
                registration_digest: reg_digest.to_owned(),
                root_generation: None,
                child_generation: None,
            })),
            attestor_epoch: Some(epoch.to_owned()),
            context_digest: Some("b".repeat(64)),
            remote: None,
        }
    }
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn with_matched_scope(mut self, pid: u32, start: &str) -> Self {
        if let Some(stamp) = self.authority_stamp.as_deref_mut() {
            stamp.matched_pid = pid;
            stamp.matched_start = start.to_owned();
        }
        self
    }
    /// Narrows an owner-qualified connection to the remote principal its daemon named. The
    /// result is never `owner`: it finds only the grants written for that principal.
    pub(crate) fn remote(
        owner: Self,
        remote: crate::control::RemoteCaller,
    ) -> Result<Self, crate::control::ErrorCode> {
        if owner.id != OWNER_PRINCIPAL
            || owner.authority_stamp.is_some()
            || owner.attestor_epoch.is_some()
            || owner.context_digest.is_some()
            || owner.remote.is_some()
            || !remote.valid()
        {
            return Err(crate::control::ErrorCode::CallerScopeUnproven);
        }
        Ok(Self {
            id: remote.principal.clone(),
            binding: owner.binding,
            authority_stamp: None,
            attestor_epoch: None,
            context_digest: None,
            remote: Some(remote),
        })
    }
    pub(crate) fn remote_caller(&self) -> Option<&crate::control::RemoteCaller> {
        self.remote.as_ref()
    }
    pub(crate) fn id(&self) -> &str {
        &self.id
    }
    pub(crate) fn binding(&self) -> &CallBinding {
        &self.binding
    }
    pub(crate) fn authority_stamp(
        &self,
    ) -> Option<&xmsg::client::caller_attribution::AuthorityStamp> {
        self.authority_stamp.as_deref()
    }
    pub(crate) fn attestor_epoch(&self) -> Option<&str> {
        self.attestor_epoch.as_deref()
    }
    pub(crate) fn context_digest(&self) -> Option<&str> {
        self.context_digest.as_deref()
    }
}

pub struct ProvisionedCredentials {
    owner: [u8; 32],
    approval: [u8; 32],
}
impl std::fmt::Debug for ProvisionedCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProvisionedCredentials([redacted])")
    }
}
impl ProvisionedCredentials {
    pub fn from_bytes(owner: &[u8], approval: &[u8]) -> Result<Self, crate::control::ErrorCode> {
        if !(32..=128).contains(&owner.len())
            || !(32..=128).contains(&approval.len())
            || owner == approval
            || owner
                .iter()
                .chain(approval)
                .any(|b| matches!(b, b'\r' | b'\n'))
        {
            return Err(crate::control::ErrorCode::InvalidConfiguration);
        }
        Ok(Self {
            owner: Sha256::digest(owner).into(),
            approval: Sha256::digest(approval).into(),
        })
    }
    pub(crate) fn verify(&self, provided: &[u8], role: CredentialRole) -> bool {
        let candidate: [u8; 32] = Sha256::digest(provided).into();
        let expected = match role {
            CredentialRole::Owner => self.owner,
            CredentialRole::ApprovalChannel => self.approval,
        };
        candidate
            .iter()
            .zip(expected)
            .fold(0u8, |difference, (a, b)| difference | (a ^ b))
            == 0
    }
}
#[derive(Clone, Copy)]
pub(crate) enum CredentialRole {
    Owner,
    ApprovalChannel,
}

#[cfg(test)]
pub(crate) mod fake {
    use super::*;
    pub(crate) struct FakeAttestor {
        pub(crate) principal: String,
        pub(crate) wrong_binding: bool,
    }
    impl sealed::Sealed for FakeAttestor {}
    impl HostAttestor for FakeAttestor {
        fn attest(
            &self,
            binding: &CallBinding,
        ) -> Result<TrustedPrincipal, crate::control::ErrorCode> {
            let mut binding = binding.clone();
            if self.wrong_binding {
                binding.call_nonce = binding.call_nonce.wrapping_add(1);
            }
            Ok(TrustedPrincipal {
                id: self.principal.clone(),
                binding,
                authority_stamp: Some(Box::new(xmsg::client::caller_attribution::AuthorityStamp {
                    source: "claude".into(),
                    matched_pid: 44,
                    matched_start: "fixture-start".into(),
                    registration_digest: hex::encode(Sha256::digest(self.principal.as_bytes())),
                    root_generation: None,
                    child_generation: None,
                })),
                attestor_epoch: Some("a".repeat(32)),
                context_digest: Some("b".repeat(64)),
                remote: None,
            })
        }
    }
}
