use crate::{
    acp::{Command, Driver},
    capability::{Capability, ResolvedDispatch},
    control::ErrorCode,
    execution::ExecutionIdentity,
    journal::{self, Journal},
    protocol::{Action, ControlRequest, Target},
};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const MAX_QUEUED: i64 = 32;

/// Stored bytes of command-inventory updates (`available_commands_update`) per generation. The
/// inventory is adapter state that agents re-announce while idle, so it is charged here instead of
/// against `max_content_bytes`: an announcement matching the last stored inventory is skipped, one
/// matching an earlier stored inventory for the generation replaces that older row at the latest
/// cursor without growing stored bytes, and a new list that would cross this bound replaces the
/// earlier lists so only the latest is kept. A list larger than the bound on its own is not
/// stored: the last valid list stays, and the omission is counted in
/// `command_inventory_omissions`.
pub(crate) const MAX_COMMAND_INVENTORY_BYTES: i64 = 256 * 1024;
const COMMAND_INVENTORY_ROW: &str = "COALESCE(json_extract(event,'$.native_event.event') IN('unknown_notification','native_child_observed') AND json_extract(event,'$.native_event.raw.update.sessionUpdate')='available_commands_update',0)";

fn command_inventory(event: &crate::acp::Event) -> bool {
    let raw = match event {
        crate::acp::Event::UnknownNotification { raw: Some(raw), .. }
        | crate::acp::Event::NativeChildObserved { raw } => raw,
        _ => return false,
    };
    raw.pointer("/update/sessionUpdate")
        .and_then(serde_json::Value::as_str)
        == Some("available_commands_update")
}

fn command_inventory_hash(value: &serde_json::Value) -> Result<[u8; 32], ErrorCode> {
    Ok(Sha256::digest(serde_json::to_vec(value).map_err(storage)?).into())
}

pub(crate) fn require_action_capability(
    request: &ControlRequest,
    resolved: &mut ResolvedDispatch,
) -> Result<(), ErrorCode> {
    let needed = match &request.action {
        Action::Steer(_) => Some(Capability::StrictSteer),
        Action::Resume(args) => match args.kind {
            crate::protocol::ResumeKind::Reconnect => Some(Capability::Reconnect),
            crate::protocol::ResumeKind::LoadStoredConversation => {
                return Err(ErrorCode::NotSupported)
            }
        },
        _ => None,
    };
    if let Some(capability) = needed {
        if !resolved.required_capabilities.contains(&capability) {
            resolved.required_capabilities.push(capability);
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "lifecycle_tests.rs"]
pub(crate) mod tests;
#[cfg(test)]
pub(crate) fn fixture_content_gate() -> crate::content_admission::ManagedContentFixture {
    tests::content_gate_fixture()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct NativeBinding {
    pub(crate) identity: ExecutionIdentity,
    pub(crate) native_session_id: String,
    pub(crate) transport_epoch: String,
    pub(crate) native_mode: String,
    pub(crate) native_model_id: String,
    pub(crate) expires_at: i64,
}

#[derive(Debug, Clone)]
pub(crate) struct NativeSubmission {
    pub(crate) admission_id: i64,
    pub(crate) binding: NativeBinding,
    pub(crate) command: Command,
}

pub(crate) fn initialize(db: &Connection) -> Result<(), ErrorCode> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS native_bindings(session_id TEXT NOT NULL,generation INTEGER NOT NULL,binding TEXT NOT NULL,turn_sequence INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(session_id,generation));
      CREATE TABLE IF NOT EXISTS native_operations(admission_id INTEGER PRIMARY KEY,session_id TEXT NOT NULL,generation INTEGER NOT NULL,transport_epoch TEXT NOT NULL,enqueued_sequence INTEGER NOT NULL,state TEXT NOT NULL,command TEXT,rpc_id TEXT);
      CREATE TABLE IF NOT EXISTS interrupts(session_id TEXT NOT NULL,generation INTEGER NOT NULL,turn_id TEXT NOT NULL,state TEXT NOT NULL,updated_at INTEGER NOT NULL,PRIMARY KEY(session_id,generation));").map_err(crate::journal::metadata_error)
}

fn storage(_: impl std::fmt::Display) -> ErrorCode {
    ErrorCode::Storage
}
fn integer(value: u64) -> Result<i64, ErrorCode> {
    i64::try_from(value).map_err(storage)
}

pub(crate) fn binding(
    db: &Connection,
    session: &str,
    generation: u64,
) -> Result<NativeBinding, ErrorCode> {
    let raw: String = db
        .query_row(
            "SELECT binding FROM native_bindings WHERE session_id=?1 AND generation=?2",
            params![session, integer(generation)?],
            |r| r.get(0),
        )
        .optional()
        .map_err(crate::journal::metadata_error)?
        .ok_or(ErrorCode::UnknownTarget)?;
    serde_json::from_str(&raw).map_err(storage)
}

pub(crate) fn effect_request(
    db: &Connection,
    id: i64,
) -> Result<(String, ControlRequest, Target), ErrorCode> {
    let row: Option<(String, String, String, Option<String>)> = db
        .query_row(
            "SELECT principal,payload,target,session_id FROM admissions WHERE id=?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(crate::journal::metadata_error)?;
    let (principal, request, target, session) = row.ok_or(ErrorCode::UnknownTarget)?;
    let request: ControlRequest = serde_json::from_str(&request).map_err(storage)?;
    let target = if matches!(request.action, Action::Dispatch(_) | Action::Replace(_)) {
        let session_id = session.ok_or(ErrorCode::UnknownTarget)?;
        let generation: i64 = db
            .query_row(
                "SELECT generation FROM executions WHERE admission_id=?1 AND session_id=?2",
                params![id, session_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(crate::journal::metadata_error)?
            .ok_or(ErrorCode::UnknownTarget)?;
        Target::Execution {
            session_id,
            generation: u64::try_from(generation).map_err(storage)?,
        }
    } else {
        serde_json::from_str(&target).map_err(storage)?
    };
    Ok((principal, request, target))
}

fn initial_prompt(id: &str, parent: &str, session: &str, generation: u64, brief: &str) -> String {
    format!("xmsg message {id} from {parent} for execution {session}/g{generation}. {brief} When done, reply to this message ID using xmsg Reply with completes=true and a request_id.")
}

fn render_replacement_prompt(record: &crate::protocol::ReplacementRecord) -> String {
    let reason = match record.reason {
        crate::protocol::ReplaceReason::ContextExhausted => "context_exhausted",
        crate::protocol::ReplaceReason::Operator => "operator",
        crate::protocol::ReplaceReason::Interrupted => {
            return format!(
                "Lane replacement (interrupted, generation {} -> {}).\nThe previous turn was interrupted; do not resume it.\nYour worktree is {} at {}, dirty={}.\nWait for the next message before doing any work.",
                record.from_generation,
                record.to_generation,
                record.worktree,
                record.result_revision,
                record.dirty,
            )
        }
    };
    let note = record.note.as_deref().unwrap_or("none");
    format!(
        "Lane replacement ({reason}, generation {} -> {}).\nOriginal brief: {}\nLast result summary: {}\nNote: {note}\nYour worktree is {} at {}, dirty={}.",
        record.from_generation,
        record.to_generation,
        record.task.brief,
        record.last_result.summary,
        record.worktree,
        record.result_revision,
        record.dirty,
    )
}

fn addressed(target: &Target) -> Result<(&str, u64), ErrorCode> {
    match target {
        Target::Execution {
            session_id,
            generation,
        }
        | Target::Turn {
            session_id,
            generation,
            ..
        } => Ok((session_id, *generation)),
        _ => Err(ErrorCode::UnknownTarget),
    }
}

impl Journal {
    pub(crate) fn observe_native(
        &mut self,
        native: &NativeBinding,
        driver: &Driver,
        event: &crate::acp::Event,
        rpc: Option<&crate::framing::RequestId>,
        clock: &dyn Fn() -> Result<i64, ErrorCode>,
    ) -> Result<Option<crate::approval::NativePending>, ErrorCode> {
        if matches!(event, crate::acp::Event::PendingPermission { .. }) {
            return self.permission_event(native, driver, event, clock);
        }
        if let crate::acp::Event::PendingChoice { request_id, .. } = event {
            return self
                .record_pending_choice(native, driver, request_id, clock)
                .map(|_| None);
        }
        let policy = self.runtime_policy.clone();
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(journal::metadata_error)?;
        if binding(&tx, &native.identity.session_id, native.identity.generation)? != *native {
            return Err(ErrorCode::PendingMismatch);
        }
        let generation = integer(native.identity.generation)?;
        let active: Option<String> = tx
            .query_row(
                "SELECT active_turn FROM sessions WHERE id=?1 AND generation=?2",
                params![native.identity.session_id, generation],
                |r| r.get(0),
            )
            .optional()
            .map_err(crate::journal::metadata_error)?
            .ok_or(ErrorCode::StaleGeneration)?;
        let mut selected = journal::resolved_for_target(
            &tx,
            &Target::Execution {
                session_id: native.identity.session_id.clone(),
                generation: native.identity.generation,
            },
        )?;
        if matches!(event, crate::acp::Event::SteeringOutcome { .. })
            && !selected
                .required_capabilities
                .contains(&Capability::StrictSteer)
        {
            selected.required_capabilities.push(Capability::StrictSteer);
        }
        let configuration = journal::config(&tx)?;
        let original:i64=tx.query_row("SELECT admission_id FROM executions WHERE session_id=?1 AND generation=?2 AND identity=?3",params![native.identity.session_id,generation,serde_json::to_string(&native.identity).map_err(storage)?],|r|r.get(0)).optional().map_err(storage)?.ok_or(ErrorCode::StaleGeneration)?;
        let profile_id: String = tx
            .query_row(
                "SELECT profile_id FROM sessions WHERE id=?1",
                [&native.identity.session_id],
                |r| r.get(0),
            )
            .map_err(journal::metadata_error)?;
        let runtime_disabled = journal::runtime_disabled(&tx).unwrap_or(true);
        let profile_enabled = journal::profile(&configuration, &profile_id).is_ok();
        let qualified = profile_enabled
            && policy.as_deref().is_some_and(|p| {
                let caller_revision = if !runtime_disabled {
                    p.callers
                        .admission_policy_revision(&tx, original)
                        .unwrap_or(configuration.revision)
                } else {
                    configuration.revision
                };
                let elig_revision = if !runtime_disabled {
                    p.current_owner_eligibility_revision()
                        .unwrap_or(caller_revision)
                } else {
                    configuration.revision
                };
                p.require_at(&selected, elig_revision, clock, runtime_disabled)
                    .and_then(|()| p.callers.require(&tx, original, caller_revision, clock()?))
                    .is_ok()
            });
        let inventory = command_inventory(event);
        let mut replace_inventory_cursor: Option<i64> = None;
        if inventory {
            let incoming = command_inventory_hash(&serde_json::to_value(event).map_err(storage)?)?;
            let mut stored = tx
                .prepare(&format!(
                    "SELECT cursor,json_extract(event,'$.native_event') FROM execution_events WHERE session_id=?1 AND generation=?2 AND {COMMAND_INVENTORY_ROW} ORDER BY cursor DESC"
                ))
                .map_err(crate::journal::metadata_error)?;
            let mut rows = stored
                .query(params![native.identity.session_id, generation])
                .map_err(crate::journal::metadata_error)?;
            let mut is_latest = true;
            while let Some(row) = rows.next().map_err(crate::journal::metadata_error)? {
                let row_cursor: i64 = row.get(0).map_err(crate::journal::metadata_error)?;
                let raw: String = row.get(1).map_err(crate::journal::metadata_error)?;
                if let Ok(existing) = serde_json::from_str::<serde_json::Value>(&raw) {
                    if command_inventory_hash(&existing)? == incoming {
                        if is_latest {
                            return Ok(None);
                        }
                        replace_inventory_cursor = Some(row_cursor);
                        break;
                    }
                }
                is_latest = false;
            }
        }
        let at = clock()?;
        let encoded=serde_json::to_string(&serde_json::json!({"observed_at":at,"transport_epoch":native.transport_epoch,"native_event":event})).map_err(storage)?;
        let size = i64::try_from(encoded.len()).map_err(storage)?;
        if inventory && size > MAX_COMMAND_INVENTORY_BYTES {
            // A list that alone exceeds its bound is not stored; the last valid list stays.
            tx.execute("INSERT INTO command_inventory_omissions VALUES(?1,?2,1,?3,?4) ON CONFLICT(session_id,generation) DO UPDATE SET count=count+1,bytes=excluded.bytes,last_at=excluded.last_at",params![native.identity.session_id,generation,size,at]).map_err(crate::journal::metadata_error)?;
            tx.commit().map_err(journal::metadata_error)?;
            return Ok(None);
        }
        if let Some(old_cursor) = replace_inventory_cursor {
            tx.execute(
                "DELETE FROM execution_events WHERE session_id=?1 AND generation=?2 AND cursor=?3",
                params![native.identity.session_id, generation, old_cursor],
            )
            .map_err(crate::journal::metadata_error)?;
        }
        let bytes:i64=tx.query_row(&format!("SELECT COALESCE(SUM(length(CAST(event AS BLOB))),0) FROM execution_events WHERE session_id=?1 AND generation=?2 AND {COMMAND_INVENTORY_ROW}=?3"),params![native.identity.session_id,generation,inventory],|r|r.get(0)).map_err(crate::journal::metadata_error)?;
        let limit = if inventory {
            MAX_COMMAND_INVENTORY_BYTES
        } else {
            i64::from(selected.budget.max_content_bytes)
        };
        if bytes.checked_add(size).is_none_or(|n| n > limit) {
            if !inventory {
                return Err(ErrorCode::ResourceLimit);
            }
            tx.execute(&format!("DELETE FROM execution_events WHERE session_id=?1 AND generation=?2 AND {COMMAND_INVENTORY_ROW}"),params![native.identity.session_id,generation]).map_err(crate::journal::metadata_error)?;
        }
        let cursor:i64=tx.query_row("SELECT MAX(e.cursor,COALESCE((SELECT MAX(v.cursor) FROM execution_events v WHERE v.session_id=e.session_id AND v.generation=e.generation),0))+1 FROM executions e WHERE e.session_id=?1 AND e.generation=?2",params![native.identity.session_id,generation],|r|r.get(0)).map_err(crate::journal::metadata_error)?;
        tx.execute(
            "INSERT INTO execution_events VALUES(?1,?2,?3,?4)",
            params![native.identity.session_id, generation, cursor, encoded],
        )
        .map_err(crate::journal::metadata_error)?;
        tx.execute(
            "UPDATE executions SET cursor=?1 WHERE session_id=?2 AND generation=?3",
            params![cursor, native.identity.session_id, generation],
        )
        .map_err(crate::journal::metadata_error)?;
        match event {
            crate::acp::Event::PromptFinished {
                turn_id,
                quiescence_unproven,
                stop_reason,
            } => {
                if active.as_deref() != Some(turn_id.as_str()) {
                    return Err(ErrorCode::StaleTurn);
                }
                let key = serde_json::to_string(rpc.ok_or(ErrorCode::PendingMismatch)?)
                    .map_err(storage)?;
                let changed=tx.execute("UPDATE native_operations SET state=?1 WHERE session_id=?2 AND generation=?3 AND transport_epoch=?4 AND rpc_id=?5 AND state='submitted' AND json_extract(command,'$.command')='prompt' AND json_extract(command,'$.turn_id')=?6",params![if qualified && !quiescence_unproven {"turn_ended"} else {"unknown"},native.identity.session_id,generation,native.transport_epoch,key,turn_id]).map_err(crate::journal::metadata_error)?;
                let content_changed=tx.execute("UPDATE native_content SET state=?1 WHERE session_id=?2 AND generation=?3 AND transport_epoch=?4 AND rpc_id=?5 AND state='submitted' AND json_extract(command,'$.turn_id')=?6",params![if qualified && !quiescence_unproven {"turn_ended"} else {"unknown"},native.identity.session_id,generation,native.transport_epoch,key,turn_id]).map_err(crate::journal::metadata_error)?;
                if changed + content_changed != 1 {
                    return Err(ErrorCode::PendingMismatch);
                }
                tx.execute("UPDATE approvals SET consumed=1 WHERE session_id=?1 AND generation=?2 AND turn_id=?3",params![native.identity.session_id,generation,turn_id]).map_err(crate::journal::metadata_error)?;
                tx.execute("UPDATE native_pending SET state=?1 WHERE session_id=?2 AND generation=?3 AND turn_id=?4 AND state IN('pending','decision_recorded')",params![if qualified && !quiescence_unproven {"turn_ended"} else {"unknown"},native.identity.session_id,generation,turn_id]).map_err(crate::journal::metadata_error)?;
                tx.execute("UPDATE native_choices SET state=?1 WHERE session_id=?2 AND generation=?3 AND turn_id=?4 AND state IN('pending','decision_recorded')",params![if qualified && !quiescence_unproven {"turn_ended"} else {"unknown"},native.identity.session_id,generation,turn_id]).map_err(crate::journal::metadata_error)?;
                let interrupt = if stop_reason == "cancelled" {
                    "protocol_cancelled"
                } else if qualified && !quiescence_unproven {
                    "turn_finished"
                } else {
                    "stop_unqualified"
                };
                set_interrupt(&tx, native, Some(turn_id), interrupt, at)?;
                if qualified && !quiescence_unproven {
                    if stop_reason == "refusal" {
                        crate::teammate_stall::record(
                            &tx,
                            &native.identity,
                            crate::teammate_stall::Reason::ProviderRefusal,
                            &format!("{cursor}"),
                            at,
                        )?;
                    } else if stop_reason != "cancelled" {
                        crate::teammate_stall::record(
                            &tx,
                            &native.identity,
                            crate::teammate_stall::Reason::IdleUnfinished,
                            &format!("{cursor}"),
                            at,
                        )?;
                    }
                    tx.execute("UPDATE sessions SET active_turn=NULL,state='background' WHERE id=?1 AND generation=?2 AND active_turn=?3",params![native.identity.session_id,generation,turn_id]).map_err(crate::journal::metadata_error)?;
                } else {
                    mark_unknown(&tx, native)?;
                }
            }
            crate::acp::Event::SteeringOutcome {
                turn_id, outcome, ..
            } => {
                if active.as_deref() != Some(turn_id.as_str()) {
                    return Err(ErrorCode::StaleTurn);
                }
                let key = serde_json::to_string(rpc.ok_or(ErrorCode::PendingMismatch)?)
                    .map_err(storage)?;
                let state = if qualified {
                    match outcome {
                        crate::acp::SteeringOutcome::Injected => "injected",
                        crate::acp::SteeringOutcome::PromptRequired => "not_injected",
                        crate::acp::SteeringOutcome::Unknown => "unknown",
                    }
                } else {
                    "unknown"
                };
                let changed=tx.execute("UPDATE native_operations SET state=?1 WHERE session_id=?2 AND generation=?3 AND transport_epoch=?4 AND rpc_id=?5 AND state='submitted' AND json_extract(command,'$.command')='steer'",params![state,native.identity.session_id,generation,native.transport_epoch,key]).map_err(crate::journal::metadata_error)?;
                if changed != 1 {
                    return Err(ErrorCode::PendingMismatch);
                }
            }
            crate::acp::Event::RequestFailed { turn_id, .. } => {
                if let Some(turn) = turn_id {
                    mark_unknown(&tx, native)?;
                    set_interrupt(&tx, native, Some(turn), "prompt_failed", at)?;
                }
                if let Some(rpc) = rpc {
                    tx.execute("UPDATE native_operations SET state='unknown' WHERE session_id=?1 AND generation=?2 AND transport_epoch=?3 AND rpc_id=?4",params![native.identity.session_id,generation,native.transport_epoch,serde_json::to_string(rpc).map_err(storage)?]).map_err(storage)?;
                }
            }
            crate::acp::Event::ModeObserved { mode_id, .. } if mode_id != &native.native_mode => {
                mark_unknown(&tx, native)?
            }
            crate::acp::Event::ModelObserved { model_id, .. }
                if model_id != &native.native_model_id =>
            {
                mark_unknown(&tx, native)?
            }
            _ => {}
        }
        tx.commit().map_err(journal::metadata_error)?;
        Ok(None)
    }
    pub(crate) fn native_transport_unknown(
        &mut self,
        native: &NativeBinding,
    ) -> Result<(), ErrorCode> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(journal::metadata_error)?;
        if binding(&tx, &native.identity.session_id, native.identity.generation)? != *native {
            return Err(ErrorCode::PendingMismatch);
        }
        tx.execute(
            "UPDATE sessions SET state='unknown' WHERE id=?1 AND generation=?2",
            params![
                native.identity.session_id,
                integer(native.identity.generation)?
            ],
        )
        .map_err(crate::journal::metadata_error)?;
        tx.execute("UPDATE executions SET state='unknown' WHERE session_id=?1 AND generation=?2 AND identity=?3 AND state!='stopped'",params![native.identity.session_id,integer(native.identity.generation)?,serde_json::to_string(&native.identity).map_err(storage)?]).map_err(storage)?;
        tx.execute("UPDATE native_operations SET state='unknown' WHERE session_id=?1 AND generation=?2 AND transport_epoch=?3 AND state IN('submitting','submitted')",params![native.identity.session_id,integer(native.identity.generation)?,native.transport_epoch]).map_err(storage)?;
        tx.execute("UPDATE native_content SET state='unknown' WHERE session_id=?1 AND generation=?2 AND transport_epoch=?3 AND state IN('submitting','submitted')",params![native.identity.session_id,integer(native.identity.generation)?,native.transport_epoch]).map_err(storage)?;
        crate::approval::settle_lost_approvals(
            &tx,
            &native.identity.session_id,
            integer(native.identity.generation)?,
            Some(&native.transport_epoch),
        )?;
        tx.execute("UPDATE native_choices SET state='unknown' WHERE session_id=?1 AND generation=?2 AND transport_epoch=?3 AND state IN('pending','decision_recorded','response_submitting')",params![native.identity.session_id,integer(native.identity.generation)?,native.transport_epoch]).map_err(storage)?;
        set_interrupt(
            &tx,
            native,
            None,
            "transport_lost",
            crate::runtime_process::unix_now()?,
        )?;
        tx.commit().map_err(crate::journal::metadata_error)
    }

    // Only the runtime holding the frames may cross the submitting -> unknown fence.
    pub(crate) fn settle_unwritten(&mut self, id: Option<i64>) -> Result<(), ErrorCode> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(journal::metadata_error)?;
        tx.execute(
            "UPDATE sessions SET active_turn=NULL, state=CASE WHEN state='working' THEN 'background' ELSE state END
             WHERE EXISTS (SELECT 1 FROM native_operations n WHERE n.session_id=sessions.id
               AND n.generation=sessions.generation AND n.state='submitting' AND n.rpc_id IS NULL
               AND (?1 IS NULL OR n.admission_id=?1) AND json_extract(n.command,'$.command')='prompt'
               AND json_extract(n.command,'$.turn_id')=sessions.active_turn)",
            [id],
        ).map_err(journal::metadata_error)?;
        tx.execute(
            "UPDATE native_operations SET state='not_written' WHERE state='submitting'
             AND rpc_id IS NULL AND (?1 IS NULL OR admission_id=?1)",
            [id],
        )
        .map_err(journal::metadata_error)?;
        tx.commit().map_err(journal::metadata_error)
    }

    #[cfg(test)]
    pub(crate) fn submit_native(
        &mut self,
        id: i64,
        driver: &mut Driver,
        epoch: &str,
        clock: &dyn Fn() -> Result<i64, ErrorCode>,
        writer: &mut crate::supervisor::DeadlineIo<'_, impl std::io::Write + std::os::fd::AsRawFd>,
    ) -> Result<bool, ErrorCode> {
        self.submit_native_with_brief(id, driver, epoch, clock, writer, None)
    }

    pub(crate) fn submit_native_with_brief(
        &mut self,
        id: i64,
        driver: &mut Driver,
        epoch: &str,
        clock: &dyn Fn() -> Result<i64, ErrorCode>,
        writer: &mut crate::supervisor::DeadlineIo<'_, impl std::io::Write + std::os::fd::AsRawFd>,
        permit: Option<(&xmsg::client::ExecutorBrief, &crate::content::BriefClaim)>,
    ) -> Result<bool, ErrorCode> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        #[cfg(test)]
        let deadline = driver
            .fixture_first_write_deadline
            .take()
            .unwrap_or(deadline);
        writer.limit_to(deadline);
        let Some(submission) = self.reserve_native_with_brief(
            id,
            driver,
            epoch,
            clock,
            permit.map(|(receipt, _)| receipt),
        )?
        else {
            return Ok(false);
        };
        // Cancellation preparation also consumes parked choices. Publish it only after commit.
        let mut staged = driver.clone();
        let frames = match staged.begin_frames(submission.command.clone()) {
            Ok(frames) => frames,
            Err(_) => {
                self.db.execute("UPDATE native_operations SET state='not_supported' WHERE admission_id=?1 AND state='submitting'",[id]).map_err(crate::journal::metadata_error)?;
                if let Command::Prompt { turn_id, .. } = &submission.command {
                    if driver.active_turn_id() != Some(turn_id.as_str()) {
                        self.db.execute("UPDATE sessions SET active_turn=NULL WHERE id=?1 AND generation=?2 AND active_turn=?3",params![submission.binding.identity.session_id,integer(submission.binding.identity.generation)?,turn_id]).map_err(crate::journal::metadata_error)?;
                    }
                }
                return Err(ErrorCode::NotSupported);
            }
        };
        let res = self.write_reserved_frames(&submission, frames, clock, writer, || {
            if permit.is_some_and(|(_, claim)| !claim.current()) {
                return Err(ErrorCode::PendingMismatch);
            }
            *driver = staged;
            Ok(())
        });
        if let Err(err) = res {
            if !matches!(
                err,
                ErrorCode::JournalBusy
                    | ErrorCode::PendingMismatch
                    | ErrorCode::DeadlineExpired
                    | ErrorCode::RequestConflict
            ) {
                driver.transport_lost();
            }
        }
        res
    }

    pub(crate) fn write_reserved_native(
        &mut self,
        submission: &NativeSubmission,
        frame: crate::framing::Frame,
        clock: &dyn Fn() -> Result<i64, ErrorCode>,
        writer: &mut crate::supervisor::DeadlineIo<'_, impl std::io::Write + std::os::fd::AsRawFd>,
    ) -> Result<bool, ErrorCode> {
        self.write_reserved_frames(submission, vec![frame], clock, writer, || Ok(()))
    }

    /// Writes a reserved operation's frames in order; the last one is the operation itself.
    pub(crate) fn write_reserved_frames(
        &mut self,
        submission: &NativeSubmission,
        frames: Vec<crate::framing::Frame>,
        clock: &dyn Fn() -> Result<i64, ErrorCode>,
        writer: &mut crate::supervisor::DeadlineIo<'_, impl std::io::Write + std::os::fd::AsRawFd>,
        fenced: impl FnOnce() -> Result<(), ErrorCode>,
    ) -> Result<bool, ErrorCode> {
        let frame = frames.last().ok_or(ErrorCode::Storage)?.clone();
        let id = submission.admission_id;
        let epoch = &submission.binding.transport_epoch;
        let policy = self.runtime_policy.clone();
        let deadline = writer.deadline();
        let reserved = crate::runtime_process::retry_metadata(self, deadline, |journal| {
            let tx = journal
                .db
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(journal::metadata_error)?;
            let (principal, request, target) = effect_request(&tx, id)?;
            Self::require_native_effect(
                policy.as_deref(),
                &tx,
                &principal,
                &request,
                &target,
                id,
                clock,
            )?;
            let current = binding(
                &tx,
                &submission.binding.identity.session_id,
                submission.binding.identity.generation,
            )?;
            if current != submission.binding || current.transport_epoch != *epoch {
                return Err(ErrorCode::PendingMismatch);
            }
            let now = clock()?;
            if current.expires_at <= now || request.deadline.is_some_and(|at| at <= now) {
                return Err(ErrorCode::DeadlineExpired);
            }
            let submitting:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM native_operations WHERE admission_id=?1 AND state='submitting' AND transport_epoch=?2)",params![id,epoch],|r|r.get(0)).map_err(journal::metadata_error)?;
            if !submitting {
                return Err(ErrorCode::RequestConflict);
            }
            if matches!(submission.command, Command::Prompt { .. }) {
                check_owned_prompt_write(&tx, &submission.binding)?;
            }
            tx.execute(
                "UPDATE native_operations SET state='unknown' WHERE admission_id=?1 AND state IN ('submitting','unknown') AND transport_epoch=?2",
                params![id, epoch],
            )
            .map_err(journal::metadata_error)?;
            if std::time::Instant::now() >= deadline {
                return Err(ErrorCode::DeadlineExpired);
            }
            tx.commit().map_err(journal::metadata_error)
        });
        if let Err(error) = reserved {
            let code = match error {
                crate::supervisor::SupervisorError::Journal(code) => code,
                _ => ErrorCode::Storage,
            };
            if matches!(code, ErrorCode::JournalBusy | ErrorCode::DeadlineExpired) {
                self.settle_unwritten(Some(id))?;
            } else {
                let _ = self.native_write_unknown(submission);
            }
            return Err(code);
        }
        let result = (|| {
            fenced()?;
            for frame in &frames {
                crate::framing::write_frame(writer, frame).map_err(|_| ErrorCode::Storage)?;
            }
            let rpc = match &frame {
                crate::framing::Frame::Request(r) => {
                    Some(serde_json::to_string(&r.id).map_err(storage)?)
                }
                _ => None,
            };
            let tx2 = self
                .db
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(journal::metadata_error)?;
            tx2.execute("UPDATE native_operations SET state='submitted',rpc_id=?1 WHERE admission_id=?2 AND state='unknown' AND transport_epoch=?3",params![rpc,id,epoch]).map_err(journal::metadata_error)?;
            tx2.commit().map_err(journal::metadata_error)
        })();
        if let Err(error) = result {
            let _ = self.native_write_unknown(submission);
            return Err(error);
        }
        Ok(true)
    }

    fn native_write_unknown(&mut self, submission: &NativeSubmission) -> Result<(), ErrorCode> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(journal::metadata_error)?;
        let current = binding(
            &tx,
            &submission.binding.identity.session_id,
            submission.binding.identity.generation,
        )?;
        if current != submission.binding {
            return Err(ErrorCode::PendingMismatch);
        }
        let changed = tx
            .execute(
                "UPDATE native_operations SET state='unknown' WHERE admission_id=?1 AND state IN ('submitting','unknown') AND transport_epoch=?2",
                params![submission.admission_id, submission.binding.transport_epoch],
            )
            .map_err(journal::metadata_error)?;
        if changed == 1 {
            tx.execute(
                "UPDATE sessions SET state='unknown' WHERE id=?1 AND generation=?2",
                params![
                    submission.binding.identity.session_id,
                    integer(submission.binding.identity.generation)?
                ],
            )
            .map_err(journal::metadata_error)?;
        }
        tx.commit().map_err(journal::metadata_error)
    }

    pub(crate) fn require_native_effect(
        policy: Option<&crate::runtime_policy::RuntimePolicy>,
        db: &rusqlite::Transaction<'_>,
        principal: &str,
        request: &ControlRequest,
        target: &Target,
        admission_id: i64,
        clock: &dyn Fn() -> Result<i64, ErrorCode>,
    ) -> Result<ResolvedDispatch, ErrorCode> {
        let now = clock()?;
        let configuration = journal::config(db)?;
        let mut selected = if matches!(request.action, Action::Dispatch(_) | Action::Replace(_)) {
            let (session, generation) = addressed(target)?;
            let current: bool = db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sessions WHERE id=?1 AND generation=?2)",
                    params![session, integer(generation)?],
                    |r| r.get(0),
                )
                .map_err(crate::journal::metadata_error)?;
            if !current {
                return Err(ErrorCode::StaleGeneration);
            }
            crate::execution::revalidate_dispatch(db, admission_id, now)?
        } else {
            let (current, _) =
                journal::admit_new(db, &configuration, principal, request, now, true, true)?;
            if current != *target {
                return Err(ErrorCode::StaleGeneration);
            }
            journal::resolved_for_target(db, target)?
        };
        require_action_capability(request, &mut selected)?;
        let policy = policy.ok_or(ErrorCode::NotSupported)?;
        policy.require_at(
            &selected,
            configuration.revision,
            clock,
            journal::runtime_disabled(db)?,
        )?;
        policy
            .callers
            .require(db, admission_id, configuration.revision, clock()?)?;
        let (session, generation) = addressed(target)?;
        let original: i64 = db
            .query_row(
                "SELECT admission_id FROM executions WHERE session_id=?1 AND generation=?2",
                params![session, integer(generation)?],
                |r| r.get(0),
            )
            .map_err(crate::journal::metadata_error)?;
        if original != admission_id {
            policy
                .callers
                .require(db, original, configuration.revision, clock()?)?;
        }
        let at = clock()?;
        if request.deadline.is_some_and(|deadline| deadline <= at) {
            return Err(ErrorCode::DeadlineExpired);
        }
        Ok(selected)
    }

    pub(crate) fn bind_native(
        &mut self,
        native: &NativeBinding,
        now: i64,
        backend: Option<&std::process::Child>,
    ) -> Result<Option<crate::execution::LaunchGap>, ErrorCode> {
        if native.native_session_id.is_empty()
            || native.native_session_id.len() > 128
            || native.transport_epoch.len() != 32
            || !native
                .transport_epoch
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
            || native.expires_at <= now
        {
            return Err(ErrorCode::InvalidConfiguration);
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(journal::metadata_error)?;
        let identity = serde_json::to_string(&native.identity).map_err(storage)?;
        let id: i64 = tx.query_row("SELECT admission_id FROM executions WHERE session_id=?1 AND generation=?2 AND identity=?3 AND state IN('spawn_intent','running')",params![native.identity.session_id,integer(native.identity.generation)?,identity],|r|r.get(0)).optional().map_err(storage)?.ok_or(ErrorCode::StaleGeneration)?;
        let selected = crate::execution::revalidate_dispatch(&tx, id, now)?;
        let configuration = journal::config(&tx)?;
        if native.native_mode != selected.qualification.native_mode {
            return Err(ErrorCode::ProfileDenied);
        }
        self.runtime_policy
            .as_deref()
            .ok_or(ErrorCode::NotSupported)?
            .callers
            .require(&tx, id, configuration.revision, now)?;
        if self
            .runtime_policy
            .as_deref()
            .ok_or(ErrorCode::NotSupported)?
            .configuration
            .program_for(&selected)?
            .native_model_id
            != native.native_model_id
        {
            return Err(ErrorCode::ProfileDenied);
        }
        self.runtime_policy
            .as_deref()
            .ok_or(ErrorCode::NotSupported)?
            .require(
                &selected,
                configuration.revision,
                now,
                journal::runtime_disabled(&tx)?,
            )?;
        let prior: Option<String> = tx
            .query_row(
                "SELECT binding FROM native_bindings WHERE session_id=?1 AND generation=?2",
                params![
                    native.identity.session_id,
                    integer(native.identity.generation)?
                ],
                |r| r.get(0),
            )
            .optional()
            .map_err(crate::journal::metadata_error)?;
        let raw = serde_json::to_string(native).map_err(storage)?;
        if prior.as_ref().is_some_and(|p| p != &raw) {
            return Err(ErrorCode::RequestConflict);
        }
        tx.execute(
            "INSERT OR IGNORE INTO native_bindings(session_id,generation,binding) VALUES(?1,?2,?3)",
            params![
                native.identity.session_id,
                integer(native.identity.generation)?,
                raw
            ],
        )
        .map_err(crate::journal::metadata_error)?;
        if selected.harness == crate::protocol::Harness::Claude
            && configuration.compact_claude_enabled
        {
            tx.execute(
                "INSERT OR IGNORE INTO context_epochs(session_id,generation,epoch) VALUES(?1,?2,1)",
                params![
                    native.identity.session_id,
                    integer(native.identity.generation)?
                ],
            )
            .map_err(crate::journal::metadata_error)?;
        }
        // ACP has answered and the runtime still owns the unreaped child.
        let gap = if let (None, Some(child)) = (prior, backend) {
            crate::execution::complete_headless_launch(&tx, &native.identity, id, now, || {
                let pid = child.id();
                (
                    pid,
                    crate::supervisor::process_start(pid),
                    crate::supervisor::launch_boot_id(),
                )
            })?
        } else {
            None
        };
        tx.commit().map_err(crate::journal::metadata_error)?;
        Ok(gap)
    }

    pub(crate) fn queue_native(
        &mut self,
        id: i64,
        clock: &dyn Fn() -> Result<i64, ErrorCode>,
    ) -> Result<(), ErrorCode> {
        self.queue_native_checked(id, clock, true)
    }

    pub(crate) fn queue_native_checked(
        &mut self,
        id: i64,
        clock: &dyn Fn() -> Result<i64, ErrorCode>,
        enqueue: bool,
    ) -> Result<(), ErrorCode> {
        let policy = self.runtime_policy.clone();
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(journal::metadata_error)?;
        let (principal, request, target) = effect_request(&tx, id)?;
        if !matches!(
            request.action,
            Action::Dispatch(_)
                | Action::Replace(_)
                | Action::Send(_)
                | Action::Steer(_)
                | Action::Interrupt(_)
        ) {
            return Err(ErrorCode::NotSupported);
        }
        let selected = Self::require_native_effect(
            policy.as_deref(),
            &tx,
            &principal,
            &request,
            &target,
            id,
            clock,
        )?;
        let now = clock()?;
        let (session, generation) = addressed(&target)?;
        let native = binding(&tx, session, generation)?;
        if native.expires_at <= now {
            return Err(ErrorCode::DeadlineExpired);
        }
        let existing: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM native_operations WHERE admission_id=?1)",
                [id],
                |r| r.get(0),
            )
            .map_err(crate::journal::metadata_error)?;
        if existing {
            return Ok(());
        }
        let (count,bytes):(i64,i64) = tx.query_row("SELECT COUNT(*),COALESCE(SUM(length(CAST(a.payload AS BLOB))),0) FROM native_operations n JOIN admissions a ON a.id=n.admission_id WHERE n.session_id=?1 AND n.generation=?2 AND n.state='queued'",params![session,integer(generation)?],|r|Ok((r.get(0)?,r.get(1)?))).map_err(storage)?;
        let content: i64 = tx.query_row("SELECT COALESCE(SUM(bytes),0) FROM execution_content WHERE session_id=?1 AND generation=?2",params![session,integer(generation)?],|r|r.get(0)).map_err(storage)?;
        let mut size = serde_json::to_vec(&request).map_err(storage)?.len();
        if let Action::Dispatch(args) = &request.action {
            if let Some(message_id) = &args.requested.initial_message {
                let parent:String = tx.query_row(
                    "SELECT address FROM stall_lead_bindings WHERE session_id=?1 AND generation=?2",
                    params![session,integer(generation)?],|row|row.get(0)
                ).map_err(journal::metadata_error)?;
                size = size.max(
                    initial_prompt(message_id, &parent, session, generation, &args.brief).len(),
                );
            }
        }
        let size = i64::try_from(size).map_err(storage)?;
        if count >= MAX_QUEUED
            || bytes
                .checked_add(content)
                .and_then(|n| n.checked_add(size))
                .is_none_or(|n| n > i64::from(selected.budget.max_content_bytes))
        {
            return Err(ErrorCode::ResourceLimit);
        }
        if !enqueue {
            return Ok(());
        }
        let sequence: i64 = tx
            .query_row(
                "SELECT turn_sequence FROM native_bindings WHERE session_id=?1 AND generation=?2",
                params![session, integer(generation)?],
                |r| r.get(0),
            )
            .map_err(crate::journal::metadata_error)?;
        tx.execute(
            "INSERT INTO native_operations VALUES(?1,?2,?3,?4,?5,'queued',NULL,NULL)",
            params![
                id,
                session,
                integer(generation)?,
                native.transport_epoch,
                sequence
            ],
        )
        .map_err(crate::journal::metadata_error)?;
        tx.commit().map_err(crate::journal::metadata_error)
    }

    #[cfg(test)]
    pub(crate) fn reserve_native(
        &mut self,
        id: i64,
        driver: &Driver,
        transport_epoch: &str,
        clock: &dyn Fn() -> Result<i64, ErrorCode>,
    ) -> Result<Option<NativeSubmission>, ErrorCode> {
        self.reserve_native_with_brief(id, driver, transport_epoch, clock, None)
    }

    pub(crate) fn reserve_native_with_brief(
        &mut self,
        id: i64,
        driver: &Driver,
        transport_epoch: &str,
        clock: &dyn Fn() -> Result<i64, ErrorCode>,
        brief: Option<&xmsg::client::ExecutorBrief>,
    ) -> Result<Option<NativeSubmission>, ErrorCode> {
        let policy = self.runtime_policy.clone();
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(journal::metadata_error)?;
        let (principal, request, target) = effect_request(&tx, id)?;
        let selected = Self::require_native_effect(
            policy.as_deref(),
            &tx,
            &principal,
            &request,
            &target,
            id,
            clock,
        )?;
        let now = clock()?;
        let (session, generation) = addressed(&target)?;
        let native = binding(&tx, session, generation)?;
        let running:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM executions WHERE session_id=?1 AND generation=?2 AND identity=?3 AND state='running')",params![session,integer(generation)?,serde_json::to_string(&native.identity).map_err(storage)?],|r|r.get(0)).map_err(storage)?;
        if !running {
            return Err(ErrorCode::UnknownTarget);
        }
        let (epoch,sequence,state):(String,i64,String) = tx.query_row("SELECT transport_epoch,enqueued_sequence,state FROM native_operations WHERE admission_id=?1 AND session_id=?2 AND generation=?3",params![id,session,integer(generation)?],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(storage)?.ok_or(ErrorCode::UnknownTarget)?;
        if state != "queued" {
            return Err(ErrorCode::RequestConflict);
        }
        if epoch != native.transport_epoch
            || transport_epoch != native.transport_epoch
            || driver.native_session_id() != Some(native.native_session_id.as_str())
            || driver.turn_is_unknown()
        {
            return Err(ErrorCode::PendingMismatch);
        }
        if native.expires_at <= now {
            return Err(ErrorCode::DeadlineExpired);
        }
        if native.native_mode != selected.qualification.native_mode
            || !driver.approval_mode_observed()
        {
            return Err(ErrorCode::ProfileDenied);
        }
        if driver.observed_model_id() != Some(native.native_model_id.as_str())
            || policy
                .as_deref()
                .ok_or(ErrorCode::NotSupported)?
                .configuration
                .program_for(&selected)?
                .native_model_id
                != native.native_model_id
        {
            return Err(ErrorCode::ProfileDenied);
        }
        let active: Option<String> = tx
            .query_row(
                "SELECT active_turn FROM sessions WHERE id=?1 AND generation=?2",
                params![session, integer(generation)?],
                |r| r.get(0),
            )
            .map_err(crate::journal::metadata_error)?;
        let state: String = tx
            .query_row(
                "SELECT state FROM sessions WHERE id=?1 AND generation=?2",
                params![session, integer(generation)?],
                |r| r.get(0),
            )
            .map_err(crate::journal::metadata_error)?;
        if state == "cancelling" && !matches!(request.action, Action::Interrupt(_)) {
            return Err(ErrorCode::StaleTurn);
        }
        if active.is_some()
            && matches!(&request.action, Action::Send(args) if args.prefer_live.is_none())
            && reserve_prompt_turn(&tx, &native, false)?.is_none()
        {
            drop(tx);
            self.refuse_prompt(&native, PromptOrigin::Lifecycle(id), now)?;
            return Ok(None);
        }
        if active.as_deref() != driver.active_turn_id() {
            return Err(ErrorCode::StaleTurn);
        }
        let command = match &request.action {
            Action::Dispatch(args) => {
                if active.is_some() {
                    return Ok(None);
                }
                Command::Prompt {
                    native_session_id: native.native_session_id.clone(),
                    turn_id: format!("turn-{id}"),
                    text: match (&args.requested.initial_message, brief) {
                        (None, None) => args.brief.clone(),
                        (Some(id), Some(receipt))
                            if receipt.submit && *id == receipt.message_id =>
                        {
                            let bound:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM stall_lead_bindings WHERE session_id=?1 AND generation=?2 AND address=?3)",
                                params![session,integer(generation)?,receipt.parent], |row|row.get(0)).map_err(journal::metadata_error)?;
                            if !bound {
                                return Err(ErrorCode::PendingMismatch);
                            }
                            let text = initial_prompt(
                                id,
                                &receipt.parent,
                                session,
                                generation,
                                &args.brief,
                            );
                            if text.len() > selected.budget.max_content_bytes as usize {
                                return Err(ErrorCode::ResourceLimit);
                            }
                            text
                        }
                        _ => return Err(ErrorCode::PendingMismatch),
                    },
                }
            }
            Action::Replace(_) => {
                if active.is_some() {
                    return Ok(None);
                }
                let raw: String = tx
                    .query_row(
                        "SELECT record FROM replacements WHERE admission_id=?1 AND record IS NOT NULL",
                        [id],
                        |r| r.get(0),
                    )
                    .map_err(crate::journal::metadata_error)?;
                let record: crate::protocol::ReplacementRecord =
                    serde_json::from_str(&raw).map_err(storage)?;
                Command::Prompt {
                    native_session_id: native.native_session_id.clone(),
                    turn_id: format!("turn-{id}"),
                    text: render_replacement_prompt(&record),
                }
            }
            Action::Send(args) => {
                if let Some(prefer) = &args.prefer_live {
                    if prefer.deadline <= now {
                        return Err(ErrorCode::DeadlineExpired);
                    }
                    if active.is_some() {
                        let mut live = selected.clone();
                        if !live
                            .required_capabilities
                            .contains(&Capability::StrictSteer)
                        {
                            live.required_capabilities.push(Capability::StrictSteer);
                        }
                        let configuration = journal::config(&tx)?;
                        match policy
                            .as_deref()
                            .ok_or(ErrorCode::NotSupported)?
                            .require_at(
                                &live,
                                configuration.revision,
                                clock,
                                journal::runtime_disabled(&tx)?,
                            ) {
                            Ok(()) => Command::Steer {
                                native_session_id: native.native_session_id.clone(),
                                turn_id: active.clone().ok_or(ErrorCode::StaleTurn)?,
                                text: args.text.clone(),
                            },
                            Err(ErrorCode::NotSupported) if prefer.next_turn_allowance > 0 => {
                                return Ok(None)
                            }
                            Err(error) => return Err(error),
                        }
                    } else {
                        let current:i64=tx.query_row("SELECT turn_sequence FROM native_bindings WHERE session_id=?1 AND generation=?2",params![session,integer(generation)?],|r|r.get(0)).map_err(storage)?;
                        if current.saturating_sub(sequence) >= i64::from(prefer.next_turn_allowance)
                        {
                            return Err(ErrorCode::DeadlineExpired);
                        }
                        Command::Prompt {
                            native_session_id: native.native_session_id.clone(),
                            turn_id: format!("turn-{id}"),
                            text: args.text.clone(),
                        }
                    }
                } else if active.is_some() {
                    return Ok(None);
                } else {
                    Command::Prompt {
                        native_session_id: native.native_session_id.clone(),
                        turn_id: format!("turn-{id}"),
                        text: args.text.clone(),
                    }
                }
            }
            Action::Steer(args) => Command::Steer {
                native_session_id: native.native_session_id.clone(),
                turn_id: active.clone().ok_or(ErrorCode::StaleTurn)?,
                text: args.text.clone(),
            },
            Action::Interrupt(_) => Command::Cancel {
                native_session_id: native.native_session_id.clone(),
                turn_id: active.clone().ok_or(ErrorCode::StaleTurn)?,
            },
            _ => return Err(ErrorCode::NotSupported),
        };
        if let Command::Prompt { turn_id, .. } = &command {
            if reserve_prompt_turn(&tx, &native, true)?.is_none() {
                drop(tx);
                self.refuse_prompt(&native, PromptOrigin::Lifecycle(id), now)?;
                return Ok(None);
            }
            tx.execute(
                "UPDATE sessions SET active_turn=?1,state='working' WHERE id=?2 AND generation=?3",
                params![turn_id, session, integer(generation)?],
            )
            .map_err(crate::journal::metadata_error)?;
        }
        tx.execute("UPDATE native_operations SET state='submitting',command=?1 WHERE admission_id=?2 AND state='queued'",params![serde_json::to_string(&command).map_err(storage)?,id]).map_err(storage)?;
        tx.commit().map_err(crate::journal::metadata_error)?;
        Ok(Some(NativeSubmission {
            admission_id: id,
            binding: native,
            command,
        }))
    }
}

pub(crate) enum PromptOrigin<'a> {
    Lifecycle(i64),
    Content {
        message_id: &'a str,
        admission_id: i64,
    },
}

fn prompt_budget(
    db: &rusqlite::Connection,
    native: &NativeBinding,
) -> Result<(i64, Option<i64>), ErrorCode> {
    db.query_row(
        "SELECT n.turn_sequence, json_extract(a.resolved,'$.budget.max_prompt_turns')
         FROM native_bindings n JOIN executions e USING (session_id,generation)
         JOIN admissions a ON a.id=e.admission_id
         WHERE n.session_id=?1 AND n.generation=?2 AND e.identity=?3",
        params![
            native.identity.session_id,
            integer(native.identity.generation)?,
            serde_json::to_string(&native.identity).map_err(storage)?
        ],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .map_err(storage)
}

pub(crate) fn reserve_prompt_turn(
    tx: &rusqlite::Transaction<'_>,
    native: &NativeBinding,
    reserve: bool,
) -> Result<Option<i64>, ErrorCode> {
    let (used, cap) = prompt_budget(tx, native)?;
    if turn_budget_fenced(tx, native)?
        || !cap.is_some_and(|cap| (1..=16).contains(&cap) && (0..cap).contains(&used))
    {
        return Ok(None);
    }
    if reserve {
        tx.execute(
            "UPDATE native_bindings SET turn_sequence=turn_sequence+1 WHERE session_id=?1 AND generation=?2",
            params![native.identity.session_id, integer(native.identity.generation)?],
        ).map_err(crate::journal::metadata_error)?;
    }
    Ok(Some(used + i64::from(reserve)))
}

pub(crate) fn turn_budget_fenced(
    db: &rusqlite::Connection,
    native: &NativeBinding,
) -> Result<bool, ErrorCode> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM native_operations WHERE session_id=?1 AND generation=?2 AND state='turn_budget_refused'
         UNION ALL SELECT 1 FROM native_content WHERE session_id=?1 AND generation=?2 AND state='turn_budget_refused')",
        params![native.identity.session_id, integer(native.identity.generation)?],
        |row| row.get(0),
    ).map_err(crate::journal::metadata_error)
}

pub(crate) fn check_owned_prompt_write(
    db: &rusqlite::Transaction<'_>,
    native: &NativeBinding,
) -> Result<(), ErrorCode> {
    let running: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM executions e JOIN sessions s ON s.id=e.session_id AND s.generation=e.generation
         WHERE e.session_id=?1 AND e.generation=?2 AND e.identity=?3 AND e.state='running'
         AND s.state NOT IN('cancelling','unknown','ended','failed'))",
        params![native.identity.session_id, integer(native.identity.generation)?,
            serde_json::to_string(&native.identity).map_err(storage)?],
        |row| row.get(0),
    ).map_err(crate::journal::metadata_error)?;
    if !running || turn_budget_fenced(db, native)? {
        return Err(ErrorCode::StaleTurn);
    }
    Ok(())
}

impl Journal {
    pub(crate) fn refuse_prompt(
        &mut self,
        native: &NativeBinding,
        origin: PromptOrigin<'_>,
        now: i64,
    ) -> Result<(), ErrorCode> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(journal::metadata_error)?;
        if turn_budget_fenced(&tx, native)? {
            return Err(ErrorCode::ResourceLimit);
        }
        let (used, cap) = prompt_budget(&tx, native)?;
        let generation = integer(native.identity.generation)?;
        let evidence = serde_json::to_string(&crate::control::TurnBudgetRefusal {
            error: ErrorCode::ResourceLimit,
            max_prompt_turns: cap,
            used,
            generation,
        })
        .map_err(storage)?;
        let (changed, admission_id) = match origin {
            PromptOrigin::Lifecycle(id) => (tx.execute(
                "UPDATE native_operations SET state='turn_budget_refused',command=?1 WHERE admission_id=?2 AND state='queued'",
                params![evidence,id],
            ).map_err(crate::journal::metadata_error)?, id),
            PromptOrigin::Content { message_id, admission_id } => (tx.execute(
                "INSERT OR IGNORE INTO native_content VALUES(?1,?2,?3,?4,?5,'turn_budget_refused',?6,NULL)",
                params![message_id,native.identity.session_id,generation,native.transport_epoch,admission_id,evidence],
            ).map_err(crate::journal::metadata_error)?, admission_id),
        };
        if changed != 1 {
            return Err(ErrorCode::RequestConflict);
        }
        tx.execute("UPDATE sessions SET state='cancelling' WHERE id=?1 AND generation=?2 AND state NOT IN('unknown','ended','failed')",
            params![native.identity.session_id,generation]).map_err(crate::journal::metadata_error)?;
        tx.execute("INSERT INTO audit(principal,request_id,event,at) SELECT principal,request_id,?2,?3 FROM admissions WHERE id=?1",
            params![admission_id,evidence,now]).map_err(crate::journal::metadata_error)?;
        tx.commit().map_err(crate::journal::metadata_error)?;
        Err(ErrorCode::ResourceLimit)
    }

    pub(crate) fn settle_refused_operation(
        &mut self,
        id: i64,
        error: ErrorCode,
        clock: &dyn Fn() -> Result<i64, ErrorCode>,
    ) -> Result<(), ErrorCode> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(journal::metadata_error)?;
        let at = clock().unwrap_or(0);
        let evidence = serde_json::to_string(&error).map_err(storage)?;
        let updated = tx
            .execute(
                "UPDATE native_operations SET state='refused',command=?1 WHERE admission_id=?2 AND state='queued'",
                params![evidence, id],
            )
            .map_err(journal::metadata_error)?;
        let settled_rows = if updated > 0 {
            updated
        } else {
            let exists: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM native_operations WHERE admission_id=?1)",
                    [id],
                    |r| r.get(0),
                )
                .map_err(journal::metadata_error)?;
            if !exists {
                let row: Option<(String, String, Option<String>)> = tx
                    .query_row(
                        "SELECT target,session_id FROM admissions WHERE id=?1",
                        [id],
                        |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)),
                    )
                    .optional()
                    .map_err(journal::metadata_error)?
                    .map(|(target, sid)| (target, sid.unwrap_or_default(), None));
                let (session_id, generation, transport_epoch) =
                    if let Some((raw_target, fallback_sid, _)) = row {
                        if let Ok(target) =
                            serde_json::from_str::<crate::protocol::Target>(&raw_target)
                        {
                            match addressed(&target) {
                                Ok((s, g)) => {
                                    let epoch = binding(&tx, s, g)
                                        .map(|b| b.transport_epoch)
                                        .unwrap_or_default();
                                    (s.to_string(), integer(g).unwrap_or(0), epoch)
                                }
                                Err(_) => (fallback_sid, 0, String::new()),
                            }
                        } else {
                            (fallback_sid, 0, String::new())
                        }
                    } else {
                        (String::new(), 0, String::new())
                    };
                tx.execute(
                    "INSERT OR IGNORE INTO native_operations VALUES(?1,?2,?3,?4,0,'refused',?5,NULL)",
                    params![id, session_id, generation, transport_epoch, evidence],
                )
                .map_err(journal::metadata_error)?
            } else {
                0
            }
        };
        if settled_rows > 0 {
            tx.execute(
                "INSERT INTO audit(principal,request_id,event,at) SELECT principal,request_id,?2,?3 FROM admissions WHERE id=?1",
                params![id, format!("operation_refused:{error}"), at],
            )
            .map_err(journal::metadata_error)?;
        }
        tx.commit().map_err(journal::metadata_error)
    }
}

fn mark_unknown(tx: &rusqlite::Transaction<'_>, native: &NativeBinding) -> Result<(), ErrorCode> {
    let generation = integer(native.identity.generation)?;
    tx.execute(
        "UPDATE sessions SET state='unknown' WHERE id=?1 AND generation=?2",
        params![native.identity.session_id, generation],
    )
    .map_err(crate::journal::metadata_error)?;
    tx.execute("UPDATE executions SET state='unknown' WHERE session_id=?1 AND generation=?2 AND state!='stopped'",params![native.identity.session_id,generation]).map_err(crate::journal::metadata_error)?;
    tx.execute("UPDATE native_operations SET state='unknown' WHERE session_id=?1 AND generation=?2 AND transport_epoch=?3 AND state IN('submitting','submitted')",params![native.identity.session_id,generation,native.transport_epoch]).map_err(crate::journal::metadata_error)?;
    tx.execute("UPDATE native_content SET state='unknown' WHERE session_id=?1 AND generation=?2 AND transport_epoch=?3 AND state IN('submitting','submitted')",params![native.identity.session_id,generation,native.transport_epoch]).map_err(crate::journal::metadata_error)?;
    crate::approval::settle_lost_approvals(
        tx,
        &native.identity.session_id,
        generation,
        Some(&native.transport_epoch),
    )?;
    tx.execute("UPDATE native_choices SET state='unknown' WHERE session_id=?1 AND generation=?2 AND transport_epoch=?3 AND state IN('pending','decision_recorded','response_submitting')",params![native.identity.session_id,generation,native.transport_epoch]).map_err(crate::journal::metadata_error)?;
    Ok(())
}

/// Moves this generation's open interrupt record (for `turn`, when named) to `state`. A finished
/// or replaced interrupt is closed and never reopened.
fn set_interrupt(
    tx: &rusqlite::Transaction<'_>,
    native: &NativeBinding,
    turn: Option<&String>,
    state: &str,
    at: i64,
) -> Result<(), ErrorCode> {
    // Transport loss also closes over the earlier open outcomes; every other event only answers
    // a still-requested interrupt.
    let from = if state == "transport_lost" {
        "'requested','protocol_cancelled','prompt_failed','stop_unqualified'"
    } else {
        "'requested'"
    };
    tx.execute(
        &format!("UPDATE interrupts SET state=?1,updated_at=?2 WHERE session_id=?3 AND generation=?4 AND (?5 IS NULL OR turn_id=?5) AND state IN({from})"),
        params![state, at, native.identity.session_id, integer(native.identity.generation)?, turn],
    )
    .map_err(crate::journal::metadata_error)?;
    Ok(())
}
