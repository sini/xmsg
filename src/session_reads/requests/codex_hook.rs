use super::*;
use tokio::sync::oneshot;

pub use super::hook_common::{sigterm, Host, Outcome, Pending, PermissionHookAdapter};

const VERIFIED_VERSION: &str = "0.179.0";

/// Extracts the semantic version from `codex --version` output (e.g. `"codex-cli 0.179.0"`).
pub fn parse_codex_version(raw: &str) -> Option<&str> {
    raw.split_whitespace()
        .find(|s| s.chars().next().is_some_and(|c| c.is_ascii_digit()))
}

/// Publish the invocation. None means fall back to the terminal prompt: the
/// version is not the verified one, or the input lacks `session_id`, `turn_id`, or `tool_name`.
pub async fn begin(version: &str, input: &str, host: Host) -> Result<Option<Pending>, Status> {
    super::hook_common::begin_for(VERIFIED_VERSION, "turn_id", version, input, host).await
}

/// A staged adapter for one live Codex PermissionRequest invocation.
pub struct CodexHook(PermissionHookAdapter);

impl CodexHook {
    pub fn new(
        version: &str,
        request: RequestRef,
        witness: Witness,
        reply: oneshot::Sender<PermissionDecision>,
    ) -> Self {
        Self(PermissionHookAdapter::new(
            VERIFIED_VERSION,
            version,
            request,
            witness,
            reply,
        ))
    }

    pub async fn withdraw(&self, source: &Source) -> Result<(), Status> {
        self.0.withdraw(source).await
    }
}

impl Adapter for CodexHook {
    fn current(&self, request: &RequestRef) -> Option<Witness> {
        self.0.current(request)
    }

    fn answer(
        &self,
        request: &RequestRef,
        expected: &Witness,
        choice: PermissionDecision,
    ) -> Answer {
        self.0.answer(request, expected, choice)
    }
}
