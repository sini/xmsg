//! Typed choices in the journal: parked `elicitation/create` forms and their `choose` answers.
//!
//! Separate from approvals by construction: its own table and ids, never `approvals` or
//! `native_pending`, so a choice can never satisfy `prepare_decision` nor an approval a choice.
//! The journal keeps metadata only (ids, binding, state, select names and sha256 digests); the
//! message and labels stay in the live driver. The `choose` admission holds the answer values
//! only while the choice is in flight; once it settles they are emptied (`native_choices_scrub`).

use crate::{
    acp::{form, Driver, Event},
    control::ErrorCode,
    framing::RequestId,
    journal::Journal,
    lifecycle::NativeBinding,
    protocol::{Action, ControlRequest, Target},
};
use rusqlite::{params, OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};

const MAX_PARKED_CHOICES: i64 = 32;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChoiceRecord {
    pub(crate) choice_id: String,
    /// The prompt admission whose turn asked.
    pub(crate) admission_id: i64,
    pub(crate) request_id: RequestId,
    pub(crate) binding: NativeBinding,
    pub(crate) turn_id: String,
    pub(crate) tool_call_id: Option<String>,
    pub(crate) request_digest: String,
    pub(crate) selects: Vec<form::SelectShape>,
    pub(crate) policy_revision: u64,
    pub(crate) expires_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) answer_digest: Option<String>,
    /// The `choose` admission whose answer is written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) decision_admission: Option<i64>,
}

/// Choice states in which the `choose` admission's answers are still needed to write the frame.
const IN_FLIGHT: &str = "'pending','decision_recorded','response_submitting'";

pub(crate) fn initialize(db: &rusqlite::Connection) -> Result<(), ErrorCode> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS native_choices(choice_id TEXT PRIMARY KEY,session_id TEXT NOT NULL,generation INTEGER NOT NULL,transport_epoch TEXT NOT NULL,turn_id TEXT NOT NULL,native_request_id TEXT NOT NULL,record TEXT NOT NULL,state TEXT NOT NULL,UNIQUE(session_id,generation,transport_epoch,turn_id,native_request_id));")
        .map_err(crate::journal::metadata_error)?;
    // Metadata only once a choice settles: every move out of the in-flight states, at any site,
    // empties the `choose` admission's answers in the same transaction. The replay digest
    // (`requests.input_digest`) and the choice row's answer digest stay. The second statement
    // scrubs choices a journal settled before this trigger existed.
    let scrub = "UPDATE admissions SET payload=json_set(payload,'$.args.answers',json('{}')) WHERE verb='\"choose\"'";
    db.execute_batch(&format!(
        "CREATE TRIGGER IF NOT EXISTS native_choices_scrub AFTER UPDATE OF state ON native_choices
           WHEN NEW.state NOT IN({IN_FLIGHT}) AND json_extract(NEW.record,'$.decision_admission') IS NOT NULL
           BEGIN {scrub} AND id=json_extract(NEW.record,'$.decision_admission'); END;
         {scrub} AND id IN(SELECT json_extract(record,'$.decision_admission') FROM native_choices WHERE state NOT IN({IN_FLIGHT}));"
    ))
    .map_err(crate::journal::metadata_error)
}

fn storage(_: impl std::fmt::Display) -> ErrorCode {
    ErrorCode::Storage
}

/// The owner profile's flag for this session; off (or no profile) refuses every choice.
fn require_flag(tx: &rusqlite::Connection, session: &str) -> Result<(), ErrorCode> {
    let profile: String = tx
        .query_row(
            "SELECT profile_id FROM sessions WHERE id=?1",
            [session],
            |r| r.get(0),
        )
        .optional()
        .map_err(crate::journal::metadata_error)?
        .ok_or(ErrorCode::UnknownTarget)?;
    let configuration = crate::journal::config(tx)?;
    if !crate::journal::profile(&configuration, &profile)?.typed_choices {
        return Err(ErrorCode::NotSupported);
    }
    Ok(())
}

/// The binding, live-turn and policy checks a parked approval gets, minus the approval capability.
fn require_current_choice(
    tx: &Transaction<'_>,
    record: &ChoiceRecord,
    policy: Option<&crate::runtime_policy::RuntimePolicy>,
    clock: &dyn Fn() -> Result<i64, ErrorCode>,
) -> Result<(), ErrorCode> {
    let session = &record.binding.identity.session_id;
    let generation = i64::try_from(record.binding.identity.generation).map_err(storage)?;
    let active: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM sessions WHERE id=?1 AND generation=?2 AND active_turn=?3 AND state NOT IN('unknown','cancelling','ended','failed'))",params![session,generation,record.turn_id],|r|r.get(0)).map_err(crate::journal::metadata_error)?;
    if !active {
        return Err(ErrorCode::StaleTurn);
    }
    if crate::lifecycle::binding(tx, session, record.binding.identity.generation)? != record.binding
    {
        return Err(ErrorCode::PendingMismatch);
    }
    let (principal, original, target) = crate::lifecycle::effect_request(tx, record.admission_id)?;
    let selected = Journal::require_native_effect(
        policy,
        tx,
        &principal,
        &original,
        &target,
        record.admission_id,
        clock,
    )?;
    let configuration = crate::journal::config(tx)?;
    if record.policy_revision != configuration.revision {
        return Err(ErrorCode::PendingMismatch);
    }
    policy.ok_or(ErrorCode::NotSupported)?.require_at(
        &selected,
        configuration.revision,
        clock,
        crate::journal::runtime_disabled(tx)?,
    )
}

/// The live driver holds this record's question: the row was parked on this transport epoch, and
/// the driver's outstanding request under its native id carries the journaled request digest. A
/// new driver numbers its requests afresh, so the native id alone can name another question.
fn live_choice(record: &ChoiceRecord, driver: &Driver, epoch: &str) -> Result<(), ErrorCode> {
    if record.binding.transport_epoch != epoch {
        return Err(ErrorCode::PendingMismatch);
    }
    match driver.outstanding_choice(&record.request_id) {
        Some(Event::PendingChoice { request_digest, .. })
            if request_digest == record.request_digest =>
        {
            Ok(())
        }
        _ => Err(ErrorCode::PendingMismatch),
    }
}

/// Answers one `ReadChoice` on the runtime's supervisor socket. A refused read writes no reply,
/// so the daemon reads EOF and reports `not_found` with no content.
pub(crate) fn answer_read_choice(
    journal: &Journal,
    driver: &Driver,
    binding: &NativeBinding,
    request: &crate::supervisor::SupervisorRequest,
    stream: &mut std::os::unix::net::UnixStream,
    deadline: std::time::Instant,
) -> Result<(), crate::supervisor::SupervisorError> {
    let crate::supervisor::SupervisorRequest::ReadChoice {
        identity,
        transport_epoch,
        choice_id,
    } = request
    else {
        return Ok(());
    };
    if *identity != binding.identity {
        return Ok(());
    }
    if let Some(reply) = journal.read_live_choice(binding, driver, transport_epoch, choice_id) {
        crate::supervisor::frame_until(stream, &reply, deadline)?;
    }
    Ok(())
}

/// What the daemon resolved for a `choice` read before it asks the session's runtime.
pub(crate) struct ChoiceRead {
    request_id: String,
    target: Target,
    policy_revision: String,
    runtime_root: std::path::PathBuf,
    record: ChoiceRecord,
}

impl ChoiceRead {
    /// Asks the runtime for the live form. Every failure to get it reads `not_found`, with no
    /// content: a missing or dead runtime, a timeout, EOF, or a runtime-side refusal.
    pub(crate) fn ask(
        self,
        deadline: std::time::Instant,
    ) -> Result<crate::control::ControlReply, ErrorCode> {
        let form = crate::supervisor::read_choice(
            &self.runtime_root,
            &self.record.binding.identity,
            &self.record.binding.transport_epoch,
            &self.record.choice_id,
            deadline,
        )
        .map_err(|_| ErrorCode::NotFound)?;
        use crate::protocol::{
            Admission, Authorization, ObservedEffect, OperationReceipt, Submission,
        };
        Ok(crate::control::ControlReply {
            request_id: self.request_id.clone(),
            replayed: false,
            historical: false,
            receipt: OperationReceipt {
                request_id: self.request_id,
                target: Some(self.target),
                authorization: Authorization::Allowed {
                    policy_revision: self.policy_revision,
                },
                admission: Admission::NotAdmitted,
                submission: Submission::NotAttempted,
                observed_effect: ObservedEffect::NotObserved,
            },
            dispatch: None,
            lead_address: None,
            initial_message_id: None,
            decision: None,
            pre_launch_failure: None,
            status: None,
            result: None,
            reconnect: None,
            turn_budget_refusal: None,
            list: None,
            events: None,
            handoff_receipt: None,
            choice: Some(crate::protocol::ChoiceView {
                choice_id: self.record.choice_id,
                expires_at: self.record.expires_at,
                message: form.message,
                selects: form.selects,
            }),
        })
    }
}

/// Checks a `choose` request against its parked choice and returns the answer digest. Mirrors
/// `approval::prepare_decision`: state, session, generation, turn, digest, expiry, policy
/// revision, the live-turn binding, and every required select answered from offered values.
pub(crate) fn prepare_choice(
    tx: &Transaction<'_>,
    request: &ControlRequest,
    clock: &dyn Fn() -> Result<i64, ErrorCode>,
    policy: Option<&crate::runtime_policy::RuntimePolicy>,
) -> Result<String, ErrorCode> {
    let Action::Choose(args) = &request.action else {
        return Err(ErrorCode::PendingMismatch);
    };
    let Some(Target::Turn {
        session_id,
        generation,
        turn_id,
    }) = &request.target
    else {
        return Err(ErrorCode::PendingMismatch);
    };
    require_flag(tx, session_id)?;
    let (raw, state): (String, String) = tx
        .query_row(
            "SELECT record,state FROM native_choices WHERE choice_id=?1",
            [&args.choice_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(crate::journal::metadata_error)?
        .ok_or(ErrorCode::PendingMismatch)?;
    let record: ChoiceRecord = serde_json::from_str(&raw).map_err(storage)?;
    require_current_choice(tx, &record, policy, clock)?;
    match state.as_str() {
        "pending" => {}
        "withdrawn" => return Err(ErrorCode::ChoiceWithdrawn),
        _ => return Err(ErrorCode::AlreadyConsumed),
    }
    if record.binding.identity.session_id != *session_id
        || record.binding.identity.generation != *generation
        || record.turn_id != *turn_id
        || record.request_digest != args.request_digest
        || record.policy_revision.to_string() != args.policy_revision
        || record.expires_at != args.expires_at
    {
        return Err(ErrorCode::PendingMismatch);
    }
    if record.expires_at <= clock()? {
        return Err(ErrorCode::DeadlineExpired);
    }
    form::check_answers(&record.selects, &record.request_digest, &args.answers)
        .map_err(|_| ErrorCode::PendingMismatch)?;
    Ok(form::answer_digest(&args.answers))
}

/// Records the admitted answer's digest; the supervisor writes the frame from the admission.
pub(crate) fn record_choice_decision(
    tx: &Transaction<'_>,
    choice_id: &str,
    admission_id: i64,
    answer_digest: String,
) -> Result<(), ErrorCode> {
    let raw: String = tx
        .query_row(
            "SELECT record FROM native_choices WHERE choice_id=?1 AND state='pending'",
            [choice_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(crate::journal::metadata_error)?
        .ok_or(ErrorCode::AlreadyConsumed)?;
    let mut record: ChoiceRecord = serde_json::from_str(&raw).map_err(storage)?;
    record.answer_digest = Some(answer_digest);
    record.decision_admission = Some(admission_id);
    let changed = tx
        .execute(
            "UPDATE native_choices SET state='decision_recorded',record=?1 WHERE choice_id=?2 AND state='pending'",
            params![serde_json::to_string(&record).map_err(storage)?, choice_id],
        )
        .map_err(crate::journal::metadata_error)?;
    if changed != 1 {
        return Err(ErrorCode::AlreadyConsumed);
    }
    Ok(())
}

impl Journal {
    /// The daemon half of the `choice` read, in one read transaction that writes nothing: the
    /// caller's current `choose` grant, the profile flag, and the checks `prepare_choice` makes
    /// before it looks at answers, each refusing with the code `choose` would get.
    pub(crate) fn choice_read(
        &mut self,
        principal: &crate::auth::TrustedPrincipal,
        request: &ControlRequest,
        args: &crate::protocol::ChoiceArgs,
        now: i64,
    ) -> Result<ChoiceRead, ErrorCode> {
        let Some(
            target @ Target::Turn {
                session_id,
                generation,
                turn_id,
            },
        ) = &request.target
        else {
            return Err(ErrorCode::UnknownTarget);
        };
        let policy = self.runtime_policy.clone();
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(crate::journal::metadata_error)?;
        let configuration = crate::journal::config(&tx)?;
        if !crate::journal::has_current_grant(
            &tx,
            &configuration,
            principal.id(),
            crate::protocol::Verb::Choose,
            target,
        )? {
            return Err(ErrorCode::GrantDenied);
        }
        require_flag(&tx, session_id)?;
        let (raw, state): (String, String) = tx
            .query_row(
                "SELECT record,state FROM native_choices WHERE choice_id=?1",
                [&args.choice_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(crate::journal::metadata_error)?
            .ok_or(ErrorCode::NotFound)?;
        let record: ChoiceRecord = serde_json::from_str(&raw).map_err(storage)?;
        if record.binding.identity.session_id != *session_id {
            return Err(ErrorCode::NotFound);
        }
        if record.binding.identity.generation != *generation {
            return Err(ErrorCode::StaleGeneration);
        }
        if record.turn_id != *turn_id {
            return Err(ErrorCode::StaleTurn);
        }
        require_current_choice(&tx, &record, policy.as_deref(), &|| Ok(now))?;
        match state.as_str() {
            "pending" => {}
            "withdrawn" => return Err(ErrorCode::ChoiceWithdrawn),
            _ => return Err(ErrorCode::AlreadyConsumed),
        }
        if record.expires_at <= now {
            return Err(ErrorCode::DeadlineExpired);
        }
        Ok(ChoiceRead {
            request_id: request.request_id.clone(),
            target: target.clone(),
            policy_revision: configuration.revision.to_string(),
            runtime_root: policy
                .ok_or(ErrorCode::NotSupported)?
                .configuration
                .paths
                .runtime_root
                .clone(),
            record,
        })
    }

    /// The runtime half of the `choice` read: the pending row's live form from this runtime's
    /// driver, or nothing. Shares `live_choice` with `submit_choice`.
    pub(crate) fn read_live_choice(
        &self,
        binding: &NativeBinding,
        driver: &Driver,
        transport_epoch: &str,
        choice_id: &str,
    ) -> Option<crate::supervisor::SupervisorChoice> {
        if transport_epoch != binding.transport_epoch {
            return None;
        }
        let raw: String = self
            .db
            .query_row(
                "SELECT record FROM native_choices WHERE choice_id=?1 AND session_id=?2 AND generation=?3 AND state='pending'",
                params![
                    choice_id,
                    binding.identity.session_id,
                    i64::try_from(binding.identity.generation).ok()?
                ],
                |r| r.get(0),
            )
            .ok()?;
        let record: ChoiceRecord = serde_json::from_str(&raw).ok()?;
        live_choice(&record, driver, transport_epoch).ok()?;
        Some(crate::supervisor::SupervisorChoice {
            identity: binding.identity.clone(),
            choice_id: record.choice_id,
            form: driver.choice_view(&record.request_id)?,
        })
    }

    /// Parks one typed choice from the driver's metadata event.
    pub(crate) fn record_pending_choice(
        &mut self,
        native: &NativeBinding,
        driver: &Driver,
        id: &RequestId,
        clock: &dyn Fn() -> Result<i64, ErrorCode>,
    ) -> Result<ChoiceRecord, ErrorCode> {
        let Some(Event::PendingChoice {
            request_id,
            native_session_id,
            turn_id,
            tool_call_id,
            request_digest,
            selects,
        }) = driver.outstanding_choice(id)
        else {
            return Err(ErrorCode::PendingMismatch);
        };
        if native_session_id != native.native_session_id
            || driver.observed_model_id() != Some(native.native_model_id.as_str())
            || !driver.approval_mode_observed()
        {
            return Err(ErrorCode::PendingMismatch);
        }
        let policy = self.runtime_policy.clone();
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(crate::journal::metadata_error)?;
        if crate::lifecycle::binding(&tx, &native.identity.session_id, native.identity.generation)?
            != *native
        {
            return Err(ErrorCode::PendingMismatch);
        }
        let generation = i64::try_from(native.identity.generation).map_err(storage)?;
        let (state, active): (String, Option<String>) = tx
            // A second guard: after a generation bump the live-turn check below also refuses.
            .query_row(
                "SELECT state,active_turn FROM sessions WHERE id=?1 AND generation=?2",
                params![native.identity.session_id, generation],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(crate::journal::metadata_error)?
            .ok_or(ErrorCode::StaleGeneration)?;
        if matches!(state.as_str(), "cancelling" | "unknown" | "ended")
            || active.as_deref() != Some(turn_id.as_str())
        {
            return Err(ErrorCode::StaleTurn);
        }
        require_flag(&tx, &native.identity.session_id)?;
        let admission = crate::content_delivery::prompt_admission(&tx, native, &turn_id)?;
        let (principal, original, target) = crate::lifecycle::effect_request(&tx, admission)?;
        let selected = Journal::require_native_effect(
            policy.as_deref(),
            &tx,
            &principal,
            &original,
            &target,
            admission,
            clock,
        )?;
        let configuration = crate::journal::config(&tx)?;
        policy
            .as_deref()
            .ok_or(ErrorCode::NotSupported)?
            .require_at(
                &selected,
                configuration.revision,
                clock,
                crate::journal::runtime_disabled(&tx)?,
            )?;
        let now = clock()?;
        let expires_at = original
            .deadline
            .unwrap_or(native.expires_at)
            .min(native.expires_at);
        if expires_at <= now {
            return Err(ErrorCode::DeadlineExpired);
        }
        let rpc = serde_json::to_string(&request_id).map_err(storage)?;
        let prior: Option<(String, String)> = tx.query_row("SELECT record,state FROM native_choices WHERE session_id=?1 AND generation=?2 AND transport_epoch=?3 AND turn_id=?4 AND native_request_id=?5",params![native.identity.session_id,generation,native.transport_epoch,turn_id,rpc],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(crate::journal::metadata_error)?;
        if let Some((raw, state)) = prior {
            let previous: ChoiceRecord = serde_json::from_str(&raw).map_err(storage)?;
            if previous.request_digest != request_digest {
                return Err(ErrorCode::RequestConflict);
            }
            if state != "pending" {
                return Err(ErrorCode::AlreadyConsumed);
            }
            return Ok(previous);
        }
        let count: i64 = tx.query_row("SELECT COUNT(*) FROM native_choices WHERE session_id=?1 AND generation=?2 AND state IN('pending','decision_recorded')",params![native.identity.session_id,generation],|r|r.get(0)).map_err(crate::journal::metadata_error)?;
        if count >= MAX_PARKED_CHOICES {
            return Err(ErrorCode::ResourceLimit);
        }
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(storage)?;
        let record = ChoiceRecord {
            choice_id: hex::encode(random),
            admission_id: admission,
            request_id,
            binding: native.clone(),
            turn_id,
            tool_call_id,
            request_digest,
            selects,
            policy_revision: configuration.revision,
            expires_at,
            answer_digest: None,
            decision_admission: None,
        };
        tx.execute(
            "INSERT INTO native_choices VALUES(?1,?2,?3,?4,?5,?6,?7,'pending')",
            params![
                record.choice_id,
                native.identity.session_id,
                generation,
                native.transport_epoch,
                record.turn_id,
                rpc,
                serde_json::to_string(&record).map_err(storage)?
            ],
        )
        .map_err(storage)?;
        tx.execute("INSERT INTO audit(principal,request_id,event,at) VALUES(?1,?2,'native_choice_created',?3)",params![principal,record.choice_id,now]).map_err(crate::journal::metadata_error)?;
        crate::teammate_stall::record(
            &tx,
            &native.identity,
            crate::teammate_stall::Reason::AwaitingChoice,
            &record.choice_id,
            now,
        )?;
        tx.commit().map_err(crate::journal::metadata_error)?;
        Ok(record)
    }

    /// Writes the admitted answer in two phases, as an approval decision is written: the row
    /// moves to `response_submitting`, then to `response_submitted` with the frame, or `unknown`.
    pub(crate) fn submit_choice(
        &mut self,
        choice_id: &str,
        driver: &mut Driver,
        epoch: &str,
        clock: &dyn Fn() -> Result<i64, ErrorCode>,
        writer: &mut crate::supervisor::DeadlineIo<'_, impl std::io::Write + std::os::fd::AsRawFd>,
    ) -> Result<(), ErrorCode> {
        writer.limit_to(std::time::Instant::now() + std::time::Duration::from_secs(2));
        let policy = self.runtime_policy.clone();
        let refuse = |db: &rusqlite::Connection| {
            db.execute(
                "UPDATE native_choices SET state='unknown' WHERE choice_id=?1 AND state IN('decision_recorded','response_submitting')",
                [choice_id],
            )
            .map_err(crate::journal::metadata_error)
        };
        let prepared = (|| {
            let tx = self
                .db
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(crate::journal::metadata_error)?;
            let (raw, state): (String, String) = tx
                .query_row(
                    "SELECT record,state FROM native_choices WHERE choice_id=?1",
                    [choice_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(crate::journal::metadata_error)?
                .ok_or(ErrorCode::PendingMismatch)?;
            if state != "decision_recorded" {
                return Err(ErrorCode::AlreadyConsumed);
            }
            let record: ChoiceRecord = serde_json::from_str(&raw).map_err(storage)?;
            live_choice(&record, driver, epoch)?;
            require_current_choice(&tx, &record, policy.as_deref(), clock)?;
            let payload: String = tx
                .query_row(
                    "SELECT payload FROM admissions WHERE id=?1",
                    [record
                        .decision_admission
                        .ok_or(ErrorCode::PendingMismatch)?],
                    |r| r.get(0),
                )
                .map_err(crate::journal::metadata_error)?;
            let request: ControlRequest = serde_json::from_str(&payload).map_err(storage)?;
            let Action::Choose(args) = request.action else {
                return Err(ErrorCode::PendingMismatch);
            };
            if Some(form::answer_digest(&args.answers)) != record.answer_digest {
                return Err(ErrorCode::PendingMismatch);
            }
            tx.execute("UPDATE native_choices SET state='response_submitting' WHERE choice_id=?1 AND state='decision_recorded'",[choice_id]).map_err(crate::journal::metadata_error)?;
            tx.commit().map_err(crate::journal::metadata_error)?;
            Ok((record, args.answers))
        })();
        let (record, answers) = match prepared {
            Ok(prepared) => prepared,
            Err(ErrorCode::JournalBusy) => return Err(ErrorCode::JournalBusy),
            Err(error) => {
                refuse(&self.db)?;
                return Err(error);
            }
        };
        let frame = match driver.answer_choice(&record.request_id, &answers) {
            Ok(frame) => frame,
            Err(_) => {
                refuse(&self.db)?;
                return Err(ErrorCode::PendingMismatch);
            }
        };
        let tx2_deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut write_attempted;
        let result = loop {
            write_attempted = false;
            let attempt = (|| {
                let tx = self
                    .db
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(crate::journal::metadata_error)?;
                let current: String = tx
                    .query_row(
                        "SELECT state FROM native_choices WHERE choice_id=?1",
                        [choice_id],
                        |r| r.get(0),
                    )
                    .map_err(crate::journal::metadata_error)?;
                if current != "response_submitting" {
                    return Err(ErrorCode::AlreadyConsumed);
                }
                require_current_choice(&tx, &record, policy.as_deref(), clock)?;
                tx.execute(
                    "UPDATE native_choices SET state='unknown' WHERE choice_id=?1 AND state='response_submitting'",
                    [choice_id],
                )
                .map_err(crate::journal::metadata_error)?;
                tx.commit().map_err(crate::journal::metadata_error)
            })();
            match attempt {
                Err(ErrorCode::JournalBusy) if std::time::Instant::now() < tx2_deadline => {
                    std::thread::sleep(
                        tx2_deadline
                            .saturating_duration_since(std::time::Instant::now())
                            .min(std::time::Duration::from_millis(10)),
                    );
                }
                other => break other,
            }
        };
        let result = match result {
            Ok(()) => {
                write_attempted = true;
                crate::framing::write_frame(writer, &frame).map_err(storage)?;
                let tx3 = self
                    .db
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(crate::journal::metadata_error)?;
                tx3.execute(
                    "UPDATE native_choices SET state='response_submitted' WHERE choice_id=?1 AND state='unknown'",
                    [choice_id],
                )
                .map_err(crate::journal::metadata_error)?;
                tx3.commit().map_err(crate::journal::metadata_error)
            }
            Err(err) => Err(err),
        };
        if let Err(error) = result {
            if write_attempted {
                driver.transport_lost();
            }
            let _ = refuse(&self.db);
            if write_attempted {
                let _ = self.native_transport_unknown(&record.binding);
            }
            return Err(error);
        }
        Ok(())
    }

    /// The adapter withdrew a parked choice (`$/cancel_request`); a later `choose` is refused.
    pub(crate) fn withdraw_choice(
        &mut self,
        native: &NativeBinding,
        request_id: &RequestId,
    ) -> Result<(), ErrorCode> {
        self.db.execute("UPDATE native_choices SET state='withdrawn' WHERE session_id=?1 AND generation=?2 AND transport_epoch=?3 AND native_request_id=?4 AND state IN('pending','decision_recorded')",params![native.identity.session_id,i64::try_from(native.identity.generation).map_err(storage)?,native.transport_epoch,serde_json::to_string(request_id).map_err(storage)?]).map_err(storage)?;
        Ok(())
    }

    /// Takes this transport's parked choices whose expiry has passed, so each is answered cancel.
    pub(crate) fn expire_native_choices(
        &mut self,
        native: &NativeBinding,
        now: i64,
    ) -> Result<Vec<ChoiceRecord>, ErrorCode> {
        let generation = i64::try_from(native.identity.generation).map_err(storage)?;
        let records: Vec<(String, String)> = {
            let mut statement = self.db.prepare("SELECT choice_id,record FROM native_choices WHERE session_id=?1 AND generation=?2 AND transport_epoch=?3 AND state IN('pending','decision_recorded')").map_err(crate::journal::metadata_error)?;
            let rows = statement
                .query_map(
                    params![
                        native.identity.session_id,
                        generation,
                        native.transport_epoch
                    ],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(crate::journal::metadata_error)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(crate::journal::metadata_error)?;
            rows
        };
        let mut expired = Vec::new();
        for (choice_id, raw) in records {
            let record: ChoiceRecord = serde_json::from_str(&raw).map_err(storage)?;
            if record.expires_at > now {
                continue;
            }
            self.db.execute("UPDATE native_choices SET state='expired' WHERE choice_id=?1 AND state IN('pending','decision_recorded')",[choice_id]).map_err(crate::journal::metadata_error)?;
            expired.push(record);
        }
        Ok(expired)
    }
}

#[cfg(test)]
#[path = "choice_tests.rs"]
mod tests;
