use super::*;
use tokio::sync::oneshot;

const VERIFIED_VERSION: &str = "2.1.347";

/// A staged adapter for one live PermissionRequest invocation.
pub struct ClaudeHook {
    request: RequestRef,
    pending: Mutex<Option<(Witness, oneshot::Sender<PermissionDecision>)>>,
}

impl ClaudeHook {
    /// The hook host supplies the verified executable version and native witness.
    /// Dropping the receiver on terminal cancellation disables this capability.
    pub fn new(
        version: &str,
        request: RequestRef,
        witness: Witness,
        reply: oneshot::Sender<PermissionDecision>,
    ) -> Self {
        Self {
            request,
            pending: Mutex::new((version == VERIFIED_VERSION).then_some((witness, reply))),
        }
    }

    pub async fn withdraw(&self, source: &Source) -> Result<(), Status> {
        self.pending.lock().map_err(unavailable)?.take();
        source.remove(self.request.clone()).await
    }
}

impl Adapter for ClaudeHook {
    fn current(&self, request: &RequestRef) -> Option<Witness> {
        if request != &self.request {
            return None;
        }
        let pending = self.pending.lock().ok()?;
        let (witness, reply) = pending.as_ref()?;
        (!reply.is_closed()).then(|| witness.clone())
    }

    fn answer(
        &self,
        request: &RequestRef,
        expected: &Witness,
        choice: PermissionDecision,
    ) -> Answer {
        if request != &self.request
            || !matches!(
                choice,
                PermissionDecision::AllowOnce | PermissionDecision::Deny
            )
        {
            return Answer::Stale;
        }
        let Ok(mut pending) = self.pending.lock() else {
            return Answer::Unknown;
        };
        if !pending
            .as_ref()
            .is_some_and(|(witness, _)| witness == expected)
        {
            return Answer::Stale;
        }
        let (_, reply) = pending.take().unwrap();
        if reply.send(choice).is_err() {
            return Answer::Stale;
        }
        // PermissionRequest has no tool_use_id on this version.
        Answer::Unknown
    }
}
