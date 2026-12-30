//! Staged executor runtime; caller and adapter qualification remain default-denied.

pub mod acp;
pub mod approval;
mod approval_operator;
#[cfg(test)]
mod approver_role_tests;
#[allow(dead_code)]
mod caller_admission;
#[allow(dead_code)]
mod caller_policy;
pub mod capability;
mod choice;
mod claude_settings;
#[allow(dead_code)]
mod content_delivery;
#[allow(dead_code)]
mod eligibility;
pub mod framing;
#[cfg(test)]
#[path = "../tests/support/half_close.rs"]
mod half_close;
mod handoff;
pub mod launch_environment;
#[allow(dead_code)]
mod lifecycle;
mod lifecycle_client;
pub mod operator;
#[cfg(test)]
mod owner_trust_tests;
#[cfg(test)]
mod proof_processes;
pub mod protocol;
#[cfg(test)]
mod remote_principal_tests;
#[allow(dead_code)]
mod resume;
pub mod runtime_config;
#[allow(dead_code)]
mod runtime_policy;
#[allow(dead_code)]
mod runtime_process;
#[cfg(test)]
#[allow(dead_code)]
pub(crate) mod test_socket;

pub mod auth;
#[allow(dead_code)]
pub mod content;
#[allow(dead_code)]
mod content_admission;
pub mod control;
mod journal;
mod live_events;
mod teammate_stall;
pub mod unix;
pub mod workspace;
// Host effects stay disabled until caller and adapter qualification is verified.
#[allow(dead_code)]
mod execution;
#[allow(dead_code)]
mod existing_pane;
#[allow(dead_code)]
mod membership;
mod multiplexer;
mod pane_view;
#[allow(dead_code)]
mod supervisor;
