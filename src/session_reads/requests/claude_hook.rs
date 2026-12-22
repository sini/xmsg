use super::*;
use tokio::sync::oneshot;

pub use super::hook_common::{sigterm, Host, Outcome, Pending, PermissionHookAdapter};

const VERIFIED_VERSION: &str = "2.1.347";

/// Extracts the leading semantic version from `claude --version` output (e.g. `"2.1.347 (Claude Code)"`).
pub fn parse_claude_version(raw: &str) -> Option<&str> {
    raw.split_whitespace().next().filter(|s| !s.is_empty())
}

/// Publish the invocation. None means fall back to the terminal prompt: the
/// version is not the verified one, or the input lacks the session or prompt id.
pub async fn begin(version: &str, input: &str, host: Host) -> Result<Option<Pending>, Status> {
    super::hook_common::begin_for(VERIFIED_VERSION, "prompt_id", version, input, host).await
}

/// A staged adapter for one live Claude PermissionRequest invocation.
pub struct ClaudeHook(PermissionHookAdapter);

impl ClaudeHook {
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

impl Adapter for ClaudeHook {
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
