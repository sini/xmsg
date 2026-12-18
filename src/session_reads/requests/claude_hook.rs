use super::*;
use sha2::{Digest, Sha256};
use std::future::Future;
use std::path::{Component, Path};
use tokio::sync::oneshot;

const VERIFIED_VERSION: &str = "2.1.347";

/// The hook host for one `PermissionRequest` invocation. Run it as the hook
/// command: `begin` after reading stdin, serve the Requests source, then `finish`.
/// Nothing here approves anything; an unsupported version, bad input, SIGTERM
/// (Claude's own terminal answer) or a timeout prints nothing, so Claude shows its
/// normal terminal prompt under local policy.
pub struct Host {
    pub source_id: String,
    pub scope: String,
    pub target: DecisionTarget,
    pub db: Connection,
    pub authorize: Box<Authorize>,
}

pub enum Outcome {
    /// Not a verified invocation; nothing was published.
    Fallback,
    /// The invocation ended first (SIGTERM); the request was withdrawn.
    Withdrawn,
    TimedOut,
    /// One decision was handed over. Claude never says whether it applied it.
    Decided(PermissionDecision),
}

impl Outcome {
    /// What the hook prints on stdout. None leaves the native prompt in charge.
    pub fn stdout(&self) -> Option<String> {
        let (behavior, message) = match self {
            Outcome::Decided(PermissionDecision::AllowOnce) => ("allow", None),
            Outcome::Decided(PermissionDecision::Deny) => ("deny", Some("Denied via xmsg")),
            _ => return None,
        };
        let mut decision = serde_json::json!({ "behavior": behavior });
        if let Some(message) = message {
            decision["message"] = message.into();
        }
        Some(
            serde_json::json!({"hookSpecificOutput": {
                "hookEventName": "PermissionRequest", "decision": decision}})
            .to_string(),
        )
    }
}

pub struct Pending {
    pub source: Source,
    pub request: RequestRef,
    pub witness: Witness,
    pub action: ReviewAction,
    pub resource: request_scope::Resource,
    pub resource_ref: Vec<u8>,
    pub allowed: Vec<PermissionDecision>,
    hook: Arc<ClaudeHook>,
    receive: oneshot::Receiver<PermissionDecision>,
}

/// Extracts the leading semantic version from `claude --version` output (e.g. `"2.1.347 (Claude Code)"`).
pub fn parse_claude_version(raw: &str) -> Option<&str> {
    raw.split_whitespace().next().filter(|s| !s.is_empty())
}

/// SIGTERM is how Claude 2.1.347 ends the hook when the terminal answers first.
pub fn sigterm() -> std::io::Result<tokio::signal::unix::Signal> {
    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
}

fn digest(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_le_bytes());
        h.update(p);
    }
    h.finalize().into()
}

// shortcut: lexical containment only, no symlink resolution; resolve before trusting.
fn relation(cwd: &str, file: &str) -> WorkspaceRelation {
    let (cwd, file) = (Path::new(cwd), Path::new(file));
    let plain = |p: &Path| p.is_absolute() && !p.components().any(|c| c == Component::ParentDir);
    if plain(cwd) && plain(file) && file.starts_with(cwd) {
        WorkspaceRelation::Inside
    } else {
        WorkspaceRelation::Outside
    }
}

/// Publish the invocation. None means fall back to the terminal prompt: the
/// version is not the verified one, or the input lacks the session or prompt id.
pub async fn begin(version: &str, input: &str, host: Host) -> Result<Option<Pending>, Status> {
    if version != VERIFIED_VERSION {
        return Ok(None);
    }
    let Ok(v) = serde_json::from_str::<serde_json::Value>(input) else {
        return Ok(None);
    };
    let text = |k: &str| v.get(k).and_then(|x| x.as_str()).filter(|x| !x.is_empty());
    let (Some(session), Some(prompt), Some(tool)) =
        (text("session_id"), text("prompt_id"), text("tool_name"))
    else {
        return Ok(None);
    };
    let args = v.get("tool_input").cloned().unwrap_or_default().to_string();
    let content = digest(&[
        session.as_bytes(),
        prompt.as_bytes(),
        tool.as_bytes(),
        args.as_bytes(),
    ]);
    // The nonce makes each invocation its own incarnation; a replayed identical call is new.
    let nonce = opaque()?;
    let request = RequestRef {
        source_id: host.source_id.clone(),
        target: Some(host.target.clone()),
        request_id: hex::encode(&nonce).into_bytes(),
        revision: hex::encode(&content[..16]).into_bytes(),
    };
    let file = v
        .pointer("/tool_input/file_path")
        .and_then(|x| x.as_str())
        .filter(|_| tool == "Read");
    let (action, resource, relation) = match (tool, file) {
        ("Read", Some(f)) => (
            ReviewAction::Read,
            request_scope::Resource::File,
            relation(text("cwd").unwrap_or(""), f),
        ),
        ("Edit" | "Write" | "MultiEdit", _) => (
            ReviewAction::Edit,
            request_scope::Resource::File,
            WorkspaceRelation::Unspecified,
        ),
        ("WebFetch" | "WebSearch", _) => (
            ReviewAction::Fetch,
            request_scope::Resource::Network,
            WorkspaceRelation::Unspecified,
        ),
        _ => (
            ReviewAction::Execute,
            request_scope::Resource::Process,
            WorkspaceRelation::Unspecified,
        ),
    };
    let witness = Witness {
        binding: digest(&[&nonce, &content]),
        relation,
    };
    let (send, receive) = oneshot::channel();
    let hook = Arc::new(ClaudeHook::new(
        version,
        request.clone(),
        witness.clone(),
        send,
    ));
    let source = Source::new(
        host.db,
        host.source_id,
        host.scope,
        host.target,
        host.authorize,
        hook.clone(),
    )?;
    let resource_ref = hex::encode(&content[..16]).into_bytes();
    let allowed = vec![PermissionDecision::AllowOnce, PermissionDecision::Deny];
    source
        .publish(PendingRequest {
            request: Some(request.clone()),
            action: action.into(),
            capability: RequestCapability::Decide.into(),
            scope: Some(RequestScope {
                resource: resource.into(),
                extent: request_scope::Extent::SingleRequest.into(),
                // Opaque reference; raw arguments never leave the hook.
                resource_ref: resource_ref.clone(),
            }),
            allowed: allowed.iter().map(|&d| i32::from(d)).collect(),
            ..Default::default()
        })
        .await?;
    Ok(Some(Pending {
        source,
        request,
        witness,
        action,
        resource,
        resource_ref,
        allowed,
        hook,
        receive,
    }))
}

impl Pending {
    pub fn hook(&self) -> Arc<ClaudeHook> {
        self.hook.clone()
    }

    /// Wait for one decision, the invocation's end, or the deadline. `cancel` is
    /// `sigterm().recv()`; stdin EOF is not a cancellation signal on this version.
    pub async fn finish(self, cancel: impl Future, wait: Duration) -> Outcome {
        let outcome = tokio::select! {
            biased;
            Ok(choice) = self.receive => return Outcome::Decided(choice),
            _ = cancel => Outcome::Withdrawn,
            _ = tokio::time::sleep(wait) => Outcome::TimedOut,
        };
        let _ = self.hook.withdraw(&self.source).await;
        outcome
    }
}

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
