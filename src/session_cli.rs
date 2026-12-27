//! Local operator consumer of the staged Sessions contract.
use crate::session_reads::wire::{
    self,
    command::Action,
    command_result::Result as Reply,
    compact_capability::{Readiness, Support},
    compaction_detail::Outcome,
    Approval, Command, CommandResult, ExecutionRef, ExecutionState, ExecutionStatus, OperationKey,
};
use serde_json::json;
use std::{
    io::{self, Write},
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(clap::Subcommand, Debug)]
pub enum Session {
    /// Show the verified context epoch and compact capability
    Status(Target),
    /// Review in-place compaction (planned, currently unsupported)
    Compact(Target),
}
#[derive(clap::Args, Debug)]
pub struct Target {
    /// Exact local execution, SESSION@GENERATION
    execution: String,
    /// Authenticated local executor lifecycle socket
    #[arg(long, env = "XMSG_MCP_EXECUTOR_LIFECYCLE_SOCKET")]
    socket: PathBuf,
}

impl Target {
    fn reference(&self) -> Result<ExecutionRef, String> {
        let (id, g) = self
            .execution
            .rsplit_once('@')
            .ok_or("expected SESSION@GENERATION")?;
        let generation = g
            .parse::<u64>()
            .ok()
            .filter(|v| *v > 0)
            .ok_or("invalid generation")?;
        if id.is_empty() || id.len() > 128 || id.chars().any(char::is_control) {
            return Err("invalid session".into());
        }
        Ok(ExecutionRef {
            session: Some(wire::SessionRef {
                node: "local".into(),
                session_id: id.into(),
            }),
            generation,
            turn_id: None,
        })
    }
    fn status(&self) -> Result<ExecutionStatus, String> {
        let execution = self.reference()?;
        let session = &execution.session.as_ref().unwrap().session_id;
        let id = ulid::Ulid::new().to_string();
        let request = json!({"request": {
            "version": 1, "request_id": id, "verb": "status",
            "target": {"kind":"execution","session_id":session,"generation":execution.generation},
            "args": {"max_events":1,"max_text_bytes":1024}
        }});
        let reply = crate::session_launches::executor_exchange(&self.socket, request)
            .map_err(|_| "executor status unavailable")?;
        let result = &reply["result"];
        let status = &result["status"];
        if reply["status"] != "ok"
            || result["request_id"] != id
            || result["receipt"]["authorization"]["state"] != "allowed"
            || status["session_id"] != *session
            || status["generation"] != execution.generation
        {
            return Err("executor refused status or execution changed".into());
        }
        let mut context = wire::ContextStatus::unsupported();
        if !status["context"].is_null() {
            let progress: crate::client::session_controls::ContextProgress =
                serde_json::from_value(status["context"].clone())
                    .map_err(|_| "invalid executor context")?;
            let occupancy = progress
                .occupancy
                .clone()
                .map(crate::session_reads::to_wire_occupancy);
            context.apply_progress(&execution, progress);
            context.occupancy = occupancy;
        }
        let state = match status["state"].as_str() {
            Some("running" | "background" | "working") => ExecutionState::Running,
            Some("closed" | "stopped" | "failed") => ExecutionState::Exited,
            _ => ExecutionState::Unknown,
        };
        Ok(ExecutionStatus {
            execution: Some(execution),
            state: state.into(),
            context: Some(context),
        })
    }
}

trait Controls {
    fn prepare(&mut self, command: &Command) -> Result<CommandResult, String>;
    fn commit(&mut self, approval: &Approval) -> Result<CommandResult, String>;
    fn lookup(&mut self, key: &OperationKey) -> Result<CommandResult, String>;
}

// No qualified adapter exists on the local lifecycle channel yet.
struct Local;
impl Controls for Local {
    fn prepare(&mut self, command: &Command) -> Result<CommandResult, String> {
        crate::session_reads::unsupported_compaction(command)
            .ok_or_else(|| "unsupported action".into())
    }
    fn commit(&mut self, _: &Approval) -> Result<CommandResult, String> {
        Err("unsupported (no adapter)".into())
    }
    fn lookup(&mut self, _: &OperationKey) -> Result<CommandResult, String> {
        Err("unsupported (no adapter)".into())
    }
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(u64::MAX, |d| d.as_millis() as u64)
}
fn capability(status: &ExecutionStatus) -> String {
    let Some(c) = status.context.as_ref().and_then(|ctx| ctx.compact.as_ref()) else {
        return "unsupported (not advertised)".into();
    };
    if c.support == Support::Supported as i32 {
        return format!("supported ({:?})", c.readiness());
    }
    match c.reason() {
        wire::CompactUnsupportedReason::DisabledByConfig => {
            let switch = match c.harness.as_deref() {
                Some("claude") => "compact_claude_enabled",
                _ => "compact_codex_enabled",
            };
            format!("unsupported (disabled_by_config: {switch} is false)")
        }
        wire::CompactUnsupportedReason::NotManaged => {
            "unsupported (not_managed: hand-started TUI is not managed)".into()
        }
        wire::CompactUnsupportedReason::MethodNotAdvertised => {
            "unsupported (method_not_advertised: thread/compact/start unavailable)".into()
        }
        other => {
            let reason = other
                .as_str_name()
                .trim_start_matches("COMPACT_UNSUPPORTED_REASON_")
                .replace('_', " ")
                .to_lowercase();
            format!("unsupported ({reason})")
        }
    }
}
fn compact(
    status: &ExecutionStatus,
    controls: &mut impl Controls,
    confirm: impl FnOnce(&str) -> bool,
) -> Result<String, String> {
    let ctx = status
        .context
        .as_ref()
        .ok_or("unsupported (not advertised)")?;
    let cap = ctx.compact.as_ref().ok_or("unsupported (not advertised)")?;
    if cap.support != Support::Supported as i32 {
        return Err(capability(status));
    }
    let execution = status
        .execution
        .as_ref()
        .filter(|e| e.turn_id.is_none() && e.generation > 0 && e.session.is_some())
        .ok_or("missing exact execution")?;
    let epoch = ctx
        .context_epoch
        .filter(|n| *n > 0)
        .ok_or("no verified context epoch")?;
    if status.state != ExecutionState::Running as i32
        || cap.readiness != Readiness::Idle as i32
        || cap.capability_revision.is_empty()
        || cap.approval_required.is_none()
    {
        return Err("execution not ready".into());
    }
    let key = OperationKey {
        operation_id: ulid::Ulid::new().to_string(),
    };
    let command = Command {
        key: Some(key.clone()),
        action: Some(Action::Compact(wire::CompactArgs {
            execution: Some(execution.clone()),
            expected_context_epoch: epoch,
            capability_revision: cap.capability_revision.clone(),
            reason: wire::compact_args::Reason::Operator.into(),
        })),
    };
    let bound = |d: &wire::CompactionDetail| {
        d.key.as_ref() == Some(&key)
            && d.execution.as_ref() == Some(execution)
            && d.expected_context_epoch == epoch
    };
    let prepared = controls.prepare(&command)?;
    let Some(Reply::Prepared(approval)) = prepared.result else {
        return Err("compaction preparation refused".into());
    };
    let Some(Outcome::Prepared(detail)) = prepared.compaction.filter(bound).and_then(|d| d.outcome)
    else {
        return Err("unbound review".into());
    };
    if approval.command.as_ref() != Some(&command)
        || approval.intent.is_empty()
        || approval.expires_unix_ms <= now()
        || approval.expires_unix_ms != detail.expires_unix_ms
    {
        return Err("invalid or expired review".into());
    }
    if cap.approval_required == Some(true) {
        let decision = detail
            .decision_id
            .filter(|s| !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control))
            .ok_or("missing human decision request")?;
        if !confirm(&decision) {
            return Err("cancelled before commit".into());
        }
    }
    if approval.expires_unix_ms <= now() {
        return Err("expired review".into());
    }
    // A lost Commit reply is resolved only through the same key.
    let result = controls.commit(&approval);
    if matches!(
        result.as_ref().ok().and_then(|r| r.result.as_ref()),
        Some(Reply::Failure(_))
    ) {
        return Err("commit refused".into());
    }
    let unknown = || format!("outcome unknown for {}. Do not resubmit", key.operation_id);
    let result = controls.lookup(&key).map_err(|_| unknown())?;
    let Some(Reply::Receipt(receipt)) = result.result else {
        return Err(unknown());
    };
    if receipt.command.as_ref() != Some(&command) {
        return Err(unknown());
    }
    let detail = result.compaction.filter(bound).and_then(|d| d.outcome);
    match detail {
        Some(Outcome::Admitted(admitted))
            if admitted.phase == wire::compact_admitted::Phase::Submitted as i32
                && receipt.effect == wire::Effect::Admitted as i32 =>
        {
            Ok(format!(
                "compaction submitted (completion unknown) operation {}",
                key.operation_id
            ))
        }
        Some(Outcome::Completed(done)) if receipt.effect == wire::Effect::Confirmed as i32 => {
            let marker = done
                .marker
                .filter(|m| m.execution.as_ref() == Some(execution) && m.marker_id.len() == 16)
                .ok_or_else(unknown)?;
            if done.observed_unix_ms == 0
                || done.previous_context_epoch != epoch
                || epoch.checked_add(1) != Some(done.context_epoch)
            {
                return Err(unknown());
            }
            Ok(format!(
                "context compacted (epoch {}) marker {} operation {}",
                done.context_epoch,
                hex::encode(marker.marker_id),
                key.operation_id
            ))
        }
        _ => Err(unknown()),
    }
}
impl Session {
    pub fn run(self) -> Result<(), String> {
        let target = match &self {
            Self::Compact(t) | Self::Status(t) => t,
        };
        let status = target.status()?;
        if matches!(self, Self::Status(_)) {
            let epoch = status
                .context
                .as_ref()
                .and_then(|c| c.context_epoch)
                .map_or_else(|| "unverified".into(), |n| n.to_string());
            let occ = format_occupancy(status.context.as_ref().and_then(|c| c.occupancy.as_ref()));
            println!(
                "{} context epoch {epoch}, {occ}, compact {}",
                target.execution,
                capability(&status)
            );
        } else {
            let result = compact(&status, &mut Local, |decision| {
                eprint!("Compacting {} may lose detail and cost quota. Approve {decision} through the approval channel, then type yes to commit: ",target.execution);
                let mut answer = String::new();
                io::stderr().flush().is_ok()
                    && io::stdin().read_line(&mut answer).is_ok()
                    && answer.trim() == "yes"
            })?;
            println!("{result}");
        }
        Ok(())
    }
}

pub(crate) fn format_occupancy(occ: Option<&wire::ContextOccupancy>) -> String {
    let Some(occ) = occ else {
        return "context unknown".to_string();
    };
    let support = wire::OccupancySupport::try_from(occ.support)
        .unwrap_or(wire::OccupancySupport::UnavailableYet);
    match support {
        wire::OccupancySupport::Unsupported => match occ.unsupported_reason.as_deref() {
            Some(reason) if !reason.trim().is_empty() => format!("context unsupported ({reason})"),
            _ => "context unsupported".to_string(),
        },
        wire::OccupancySupport::UnavailableYet | wire::OccupancySupport::Unspecified => {
            "context unknown".to_string()
        }
        wire::OccupancySupport::Supported => {
            let pct = occ
                .used_ratio
                .map(|r| format!("{}%", (r.clamp(0.0, 1.0) * 100.0).round() as u64))
                .unwrap_or_else(|| "unknown".to_string());
            let win = occ
                .window_tokens
                .map(|w| {
                    if w >= 1000 && w % 1000 == 0 {
                        format!(" of {}k", w / 1000)
                    } else {
                        format!(" of {w}")
                    }
                })
                .unwrap_or_default();
            let basis = match wire::WindowBasis::try_from(occ.basis)
                .unwrap_or(wire::WindowBasis::Unknown)
            {
                wire::WindowBasis::Effective => " effective",
                wire::WindowBasis::Advertised => " advertised",
                wire::WindowBasis::CodexNativeBaseline => " codex-native",
                _ => "",
            };
            let stale = if occ.stale { " stale" } else { "" };
            let native = occ
                .native_used_ratio
                .map(|r| {
                    let npct = (r.clamp(0.0, 1.0) * 100.0).round() as u64;
                    let nbasis = match wire::WindowBasis::try_from(occ.native_basis)
                        .unwrap_or(wire::WindowBasis::Unknown)
                    {
                        wire::WindowBasis::Effective => " effective",
                        wire::WindowBasis::CodexNativeBaseline => " codex-native",
                        wire::WindowBasis::Advertised => " advertised",
                        _ => "",
                    };
                    format!(" (native {npct}%{nbasis})")
                })
                .unwrap_or_default();
            format!("context {pct}{win}{basis}{native}{stale}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Default)]
    struct Fake {
        review: Option<Approval>,
        commits: usize,
        lookups: usize,
        wrong: bool,
        short: bool,
    }
    impl Controls for Fake {
        fn prepare(&mut self, cmd: &Command) -> Result<CommandResult, String> {
            let expires = now() + 30000;
            let approval = Approval {
                command: Some(cmd.clone()),
                intent: vec![7],
                expires_unix_ms: expires,
            };
            self.review = Some(approval.clone());
            let Some(Action::Compact(args)) = &cmd.action else {
                panic!()
            };
            Ok(CommandResult {
                result: Some(Reply::Prepared(approval)),
                compaction: Some(wire::CompactionDetail {
                    key: cmd.key.clone(),
                    execution: args.execution.clone(),
                    expected_context_epoch: 1,
                    receipt_revision: Some(1),
                    outcome: Some(Outcome::Prepared(wire::CompactPrepared {
                        expires_unix_ms: expires,
                        decision_id: Some("human-1".into()),
                    })),
                }),
                review_detail: None,
            })
        }
        fn commit(&mut self, approval: &Approval) -> Result<CommandResult, String> {
            assert_eq!(Some(approval), self.review.as_ref());
            self.commits += 1;
            Err("lost response".into())
        }
        fn lookup(&mut self, key: &OperationKey) -> Result<CommandResult, String> {
            self.lookups += 1;
            let cmd = self.review.as_ref().unwrap().command.clone().unwrap();
            assert_eq!(cmd.key.as_ref(), Some(key));
            let Some(Action::Compact(args)) = &cmd.action else {
                panic!()
            };
            let mut execution = args.execution.clone();
            if self.wrong {
                execution.as_mut().unwrap().generation += 1;
            }
            Ok(CommandResult {
                compaction: Some(wire::CompactionDetail {
                    execution: args.execution.clone(),
                    expected_context_epoch: 1,
                    key: Some(key.clone()),
                    receipt_revision: Some(3),
                    outcome: Some(Outcome::Completed(wire::CompactCompleted {
                        previous_context_epoch: 1,
                        context_epoch: 2,
                        marker: Some(wire::ContextMarkerRef {
                            execution,
                            marker_id: vec![9; if self.short { 15 } else { 16 }],
                        }),
                        observed_unix_ms: now(),
                    })),
                }),
                result: Some(Reply::Receipt(wire::CommandReceipt {
                    command: Some(cmd),
                    effect: wire::Effect::Confirmed.into(),
                })),
                review_detail: None,
            })
        }
    }
    #[test]
    fn compact_cli_binds_review_and_recovers_only_by_lookup() {
        let mut fake = Fake::default();
        let mut status = ExecutionStatus {
            execution: Some(ExecutionRef {
                session: Some(wire::SessionRef {
                    node: "local".into(),
                    session_id: "s".into(),
                }),
                generation: 1,
                turn_id: None,
            }),
            state: ExecutionState::Running.into(),
            context: Some(wire::ContextStatus::unsupported()),
        };
        assert_eq!(
            compact(&status, &mut fake, |_| panic!()),
            Err("unsupported (no adapter)".into())
        );
        assert!(fake.review.is_none());
        status.context = Some(wire::ContextStatus {
            context_epoch: Some(1),
            compact: Some(wire::CompactCapability {
                support: Support::Supported.into(),
                readiness: Readiness::Idle.into(),
                approval_required: Some(true),
                capability_revision: vec![1],
                ..Default::default()
            }),
            last_marker: None,
            occupancy: None,
        });
        assert!(compact(&status, &mut fake, |_| false).is_err());
        assert_eq!(fake.commits, 0);
        assert!(compact(&status, &mut fake, |id| id == "human-1")
            .unwrap()
            .contains("epoch 2"));
        assert_eq!((fake.commits, fake.lookups), (1, 1));
        fake.wrong = true;
        assert!(compact(&status, &mut fake, |_| true)
            .unwrap_err()
            .contains("unknown"));
        assert_eq!((fake.commits, fake.lookups), (2, 2));
        fake.wrong = false;
        fake.short = true;
        assert!(compact(&status, &mut fake, |_| true)
            .unwrap_err()
            .contains("unknown"));

        // Typed unsupported reasons surface the switch name and default-off state.
        let mut s_cfg = status.clone();
        s_cfg.context.as_mut().unwrap().compact = Some(wire::CompactCapability {
            support: Support::Unsupported.into(),
            reason: wire::CompactUnsupportedReason::DisabledByConfig.into(),
            ..Default::default()
        });
        assert_eq!(
            capability(&s_cfg),
            "unsupported (disabled_by_config: compact_codex_enabled is false)"
        );
        s_cfg.context.as_mut().unwrap().compact = Some(wire::CompactCapability {
            harness: Some("claude".into()),
            support: Support::Unsupported.into(),
            reason: wire::CompactUnsupportedReason::DisabledByConfig.into(),
            ..Default::default()
        });
        assert_eq!(
            capability(&s_cfg),
            "unsupported (disabled_by_config: compact_claude_enabled is false)"
        );
        s_cfg.context.as_mut().unwrap().compact = Some(wire::CompactCapability {
            support: Support::Unsupported.into(),
            reason: wire::CompactUnsupportedReason::NotManaged.into(),
            ..Default::default()
        });
        assert_eq!(
            capability(&s_cfg),
            "unsupported (not_managed: hand-started TUI is not managed)"
        );
        s_cfg.context.as_mut().unwrap().compact = Some(wire::CompactCapability {
            support: Support::Unsupported.into(),
            reason: wire::CompactUnsupportedReason::MethodNotAdvertised.into(),
            ..Default::default()
        });
        assert_eq!(
            capability(&s_cfg),
            "unsupported (method_not_advertised: thread/compact/start unavailable)"
        );
    }
    #[test]
    fn local_operator_status_checks_exact_target_and_uses_no_claimed_actor() {
        use std::io::{BufRead, BufReader};
        let dir = tempfile::tempdir().unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let target = Target {
            execution: "s@3".into(),
            socket: dir.path().canonicalize().unwrap().join("lifecycle"),
        };
        let listener = std::os::unix::net::UnixListener::bind(&target.socket).unwrap();
        std::fs::set_permissions(&target.socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        let server = std::thread::spawn(move || {
            for epoch in [4, 0] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                let frame: serde_json::Value = serde_json::from_str(&line).unwrap();
                assert_eq!(frame.as_object().unwrap().len(), 1);
                let req = &frame["request"];
                assert_eq!(req["verb"], "status");
                assert_eq!(
                    req["target"],
                    json!({"kind":"execution","session_id":"s","generation":3})
                );
                writeln!(stream,"{}",json!({"status":"ok","result":{"request_id":req["request_id"],"receipt":{"authorization":{"state":"allowed"}},"status":{"session_id":"s","generation":3,"state":"background","context":{"epoch":epoch}}}})).unwrap();
            }
        });
        let status = target.status().unwrap();
        assert_eq!(target.status().unwrap_err(), "invalid executor context");
        server.join().unwrap();
        assert_eq!(capability(&status), "unsupported (no adapter)");
        assert_eq!(status.context.unwrap().context_epoch, Some(4));
    }
}
