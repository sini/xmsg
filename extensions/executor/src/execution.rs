use crate::{
    capability::ResolvedDispatch,
    control::ErrorCode,
    journal::{self, Journal},
    membership::{CommitOutcome, ContentRecord, ContentStore, MembershipError, ProxyBinding},
    protocol::{Action, ControlRequest, Target, Verb},
};
use rusqlite::{params, OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};

pub(crate) const SUPERVISOR_PROTOCOL_VERSION: u16 = 2;
pub(crate) type StopSigtermReservation = (Option<i64>, Option<String>);

pub(crate) struct HarnessAddressUpdate<'a> {
    pub(crate) state: crate::protocol::HarnessAddressState,
    pub(crate) address: Option<&'a str>,
    pub(crate) pid: Option<u32>,
    pub(crate) start: Option<u64>,
    pub(crate) boot: Option<&'a str>,
    pub(crate) reason: Option<&'a str>,
    /// The attested activity `(state_epoch, incarnation)` of a resolved address.
    pub(crate) activity: Option<(&'a str, u64)>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExecutionIdentity {
    pub session_id: String,
    pub generation: u64,
    pub launch_nonce: String,
    pub policy_revision: u64,
    pub protocol_version: u16,
    pub build_version: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionState {
    Reserved,
    SpawnIntent,
    Running,
    Unknown,
    Stopped,
    Failed,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionObservation {
    pub identity: ExecutionIdentity,
    pub state: ExecutionState,
    pub cursor: u64,
    pub diagnostic_pid: Option<u32>,
}

pub(crate) struct LaunchLease {
    pub(crate) admission_id: i64,
    pub(crate) identity: ExecutionIdentity,
    pub(crate) resolved: ResolvedDispatch,
    pub(crate) service_id: [u8; 16],
}
pub(crate) fn storage(_: impl std::fmt::Debug) -> ErrorCode {
    ErrorCode::Storage
}
fn nonce() -> Result<[u8; 16], ErrorCode> {
    let mut n = [0; 16];
    getrandom::fill(&mut n).map_err(storage)?;
    Ok(n)
}
pub(crate) fn integer(n: u64) -> Result<i64, ErrorCode> {
    i64::try_from(n).map_err(|_| ErrorCode::InvalidConfiguration)
}

/// The limit a generation's runtime recorded before it ended itself.
pub(crate) fn runtime_exit_cause(
    db: &rusqlite::Connection,
    session: &str,
    generation: u64,
) -> Result<Option<crate::protocol::RuntimeExitCause>, ErrorCode> {
    Ok(db
        .query_row(
            "SELECT cause FROM runtime_exit_causes WHERE session_id=?1 AND generation=?2",
            params![session, integer(generation)?],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(crate::journal::metadata_error)?
        // A cause this build cannot read is left out, never an error for the session.
        .and_then(|cause| serde_json::from_value(serde_json::Value::String(cause)).ok()))
}

/// Records why a runtime is ending itself. A row of its own, so it is written even when the
/// generation's content budget is exhausted.
pub(crate) fn record_runtime_exit_cause(
    db: &rusqlite::Connection,
    identity: &ExecutionIdentity,
    cause: crate::protocol::RuntimeExitCause,
) -> Result<(), ErrorCode> {
    db.execute(
        "INSERT OR REPLACE INTO runtime_exit_causes VALUES(?1,?2,?3)",
        params![
            identity.session_id,
            integer(identity.generation)?,
            cause.as_str()
        ],
    )
    .map_err(crate::journal::metadata_error)?;
    Ok(())
}

pub(crate) fn initialize(db: &rusqlite::Connection) -> Result<(), ErrorCode> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS executions(session_id TEXT NOT NULL,generation INTEGER NOT NULL,admission_id INTEGER NOT NULL UNIQUE,identity TEXT NOT NULL,service_id TEXT NOT NULL,state TEXT NOT NULL,cursor INTEGER NOT NULL DEFAULT 0,diagnostic_pid INTEGER,workspace TEXT,PRIMARY KEY(session_id,generation));
      CREATE TABLE IF NOT EXISTS execution_effects(admission_id INTEGER PRIMARY KEY,operation TEXT NOT NULL,identity TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS execution_closes(session_id TEXT NOT NULL,generation INTEGER NOT NULL,exit_code INTEGER,fallback INTEGER NOT NULL,PRIMARY KEY(session_id,generation));
      CREATE TABLE IF NOT EXISTS execution_content(session_id TEXT NOT NULL,generation INTEGER NOT NULL,message_id TEXT NOT NULL,record TEXT NOT NULL,bytes INTEGER NOT NULL,PRIMARY KEY(session_id,generation,message_id));
      CREATE TABLE IF NOT EXISTS execution_events(session_id TEXT NOT NULL,generation INTEGER NOT NULL,cursor INTEGER NOT NULL,event TEXT NOT NULL,PRIMARY KEY(session_id,generation,cursor));
      CREATE TABLE IF NOT EXISTS command_inventory_omissions(session_id TEXT NOT NULL,generation INTEGER NOT NULL,count INTEGER NOT NULL,bytes INTEGER NOT NULL,last_at INTEGER NOT NULL,PRIMARY KEY(session_id,generation));
      CREATE TABLE IF NOT EXISTS terminal_brief_delivery(session_id TEXT NOT NULL,generation INTEGER NOT NULL,state TEXT NOT NULL,PRIMARY KEY(session_id,generation));
      CREATE TABLE IF NOT EXISTS terminal_brief_delivery_failures(session_id TEXT NOT NULL,generation INTEGER NOT NULL,failure TEXT NOT NULL,PRIMARY KEY(session_id,generation));
      CREATE TABLE IF NOT EXISTS runtime_exit_causes(session_id TEXT NOT NULL,generation INTEGER NOT NULL,cause TEXT NOT NULL,PRIMARY KEY(session_id,generation));
      CREATE TABLE IF NOT EXISTS observe_drops(session_id TEXT NOT NULL,generation INTEGER NOT NULL,count INTEGER NOT NULL,last_at INTEGER NOT NULL,PRIMARY KEY(session_id,generation));
      CREATE TABLE IF NOT EXISTS workspace_cleanups(session_id TEXT NOT NULL,generation INTEGER NOT NULL,outcome TEXT NOT NULL,reason TEXT,dirty_entries INTEGER,destination TEXT,at INTEGER NOT NULL,PRIMARY KEY(session_id,generation));
      CREATE TABLE IF NOT EXISTS pre_launch_failures(admission_id INTEGER PRIMARY KEY,code TEXT NOT NULL,observed_at INTEGER NOT NULL,detail TEXT);
      CREATE TABLE IF NOT EXISTS startup_failures(session_id TEXT NOT NULL,generation INTEGER NOT NULL,failure TEXT NOT NULL,PRIMARY KEY(session_id,generation));
      CREATE TABLE IF NOT EXISTS terminal_onboarding(session_id TEXT NOT NULL,generation INTEGER NOT NULL,screen TEXT NOT NULL,PRIMARY KEY(session_id,generation));
      CREATE TABLE IF NOT EXISTS bus_registration_failures(session_id TEXT NOT NULL,generation INTEGER NOT NULL,report TEXT NOT NULL,PRIMARY KEY(session_id,generation));
      CREATE TABLE IF NOT EXISTS execution_terminals(session_id TEXT NOT NULL,generation INTEGER NOT NULL,record TEXT NOT NULL,PRIMARY KEY(session_id,generation));
      CREATE TABLE IF NOT EXISTS execution_pane_bindings(session_id TEXT NOT NULL,generation INTEGER NOT NULL,record TEXT NOT NULL,PRIMARY KEY(session_id,generation));
      CREATE TABLE IF NOT EXISTS bus_addresses(session_id TEXT NOT NULL,generation INTEGER NOT NULL,address TEXT NOT NULL,PRIMARY KEY(session_id,generation));
      CREATE TABLE IF NOT EXISTS harness_addresses(session_id TEXT NOT NULL,generation INTEGER NOT NULL,address TEXT,pid INTEGER,start INTEGER,boot TEXT,state TEXT NOT NULL,reason TEXT,PRIMARY KEY(session_id,generation));
      CREATE TABLE IF NOT EXISTS handoff_receipts(principal TEXT NOT NULL,request_id TEXT NOT NULL,handoff_id TEXT NOT NULL,phase TEXT NOT NULL,input_digest TEXT NOT NULL,receipt TEXT NOT NULL,PRIMARY KEY(principal,request_id));
      CREATE UNIQUE INDEX IF NOT EXISTS handoff_receipts_phase ON handoff_receipts(handoff_id,phase);
      CREATE TABLE IF NOT EXISTS replacements(admission_id INTEGER PRIMARY KEY,session_id TEXT NOT NULL,from_generation INTEGER NOT NULL,reason TEXT NOT NULL,note TEXT,state TEXT NOT NULL,record TEXT,next_workspace TEXT,created_at INTEGER NOT NULL);
      CREATE UNIQUE INDEX IF NOT EXISTS replacements_active ON replacements(session_id) WHERE state IN('admitted','stopped');").map_err(storage)?;
    // A journal created before a column was recorded gains it in place.
    for (table, column) in [
        ("pre_launch_failures", "detail TEXT"),
        // The supervisor's start time, read at launch, so a restarted serve can tell its process
        // group from a later one that reused the pid.
        ("executions", "diagnostic_start INTEGER"),
        ("executions", "diagnostic_boot TEXT"),
        (
            "executions",
            "stop_sigterm_attempted INTEGER NOT NULL DEFAULT 0",
        ),
        ("harness_addresses", "activity_epoch TEXT"),
        ("harness_addresses", "activity_incarnation INTEGER"),
    ] {
        let name = column.split(' ').next().unwrap_or(column);
        let present: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?1) WHERE name=?2)",
                [table, name],
                |r| r.get(0),
            )
            .map_err(crate::journal::metadata_error)?;
        if !present {
            db.execute(&format!("ALTER TABLE {table} ADD COLUMN {column}"), [])
                .map_err(crate::journal::metadata_error)?;
        }
    }
    Ok(())
}

/// Longest pre-launch failure detail kept; the detail is a fixed error text, never file contents.
pub(crate) const MAX_PRE_LAUNCH_DETAIL: usize = 256;

impl Journal {
    pub(crate) fn fail_before_launch(
        &mut self,
        admission: i64,
        code: ErrorCode,
        detail: Option<&str>,
        now: i64,
    ) -> Result<(), ErrorCode> {
        let detail = detail.map(|detail| {
            let mut end = detail.len().min(MAX_PRE_LAUNCH_DETAIL);
            while !detail.is_char_boundary(end) {
                end -= 1;
            }
            &detail[..end]
        });
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(crate::journal::metadata_error)?;
        let verb: Option<String> = tx.query_row(
            // A launch that failed after its reservation (no process left running, no startup
            // failure recorded) is recorded too, so its status never reads starting forever.
            "SELECT a.verb FROM admissions a WHERE a.id=?1 AND a.verb IN('\"dispatch\"','\"replace\"') AND NOT EXISTS(SELECT 1 FROM executions e WHERE e.admission_id=a.id AND (e.state NOT IN('reserved','unknown') OR EXISTS(SELECT 1 FROM startup_failures s WHERE s.session_id=e.session_id AND s.generation=e.generation)))",
            [admission],
            |r| r.get(0),
        ).optional().map_err(crate::journal::metadata_error)?;
        if let Some(_verb) = verb {
            let changed = tx
                .execute(
                    "INSERT OR IGNORE INTO pre_launch_failures(admission_id,code,observed_at,detail) VALUES(?1,?2,?3,?4)",
                    params![
                        admission,
                        serde_json::to_string(&code).map_err(storage)?,
                        now,
                        detail
                    ],
                )
                .map_err(crate::journal::metadata_error)?;
            if changed == 1 {
                tx.execute("INSERT INTO audit(principal,request_id,event,at) SELECT principal,request_id,'pre_launch_failed',?2 FROM admissions WHERE id=?1",params![admission,now]).map_err(crate::journal::metadata_error)?;
                tx.execute("UPDATE sessions SET state='failed' WHERE id=(SELECT session_id FROM admissions WHERE id=?1)",[admission]).map_err(crate::journal::metadata_error)?;
                // Never spawned: settle the reserved execution row as failed so it matches sessions.
                tx.execute("UPDATE executions SET state='failed' WHERE admission_id=?1 AND state='reserved'",[admission]).map_err(crate::journal::metadata_error)?;
            }
        }
        tx.commit().map_err(crate::journal::metadata_error)
    }
}

pub(crate) fn pre_launch_failure(
    db: &rusqlite::Connection,
    session: &str,
) -> Result<Option<crate::control::PreLaunchFailure>, ErrorCode> {
    let row:Option<(i64,String,Option<String>)>=db.query_row("SELECT f.admission_id,f.code,f.detail FROM pre_launch_failures f JOIN admissions a ON a.id=f.admission_id WHERE a.session_id=?1 ORDER BY f.admission_id DESC LIMIT 1",[session],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(crate::journal::metadata_error)?;
    row.map(|(admission_id, code, detail)| {
        Ok(crate::control::PreLaunchFailure::Failed {
            admission_id,
            code: serde_json::from_str(&code).map_err(storage)?,
            submission: crate::control::PreLaunchSubmission::NotAttempted,
            detail,
        })
    })
    .transpose()
}

/// Deserializes a stored replacement record, lifting any legacy nested prior record into
/// `prior_generation` and stripping the nested `last_result.replacement` field.
fn normalize_replacement_record(
    raw: &str,
) -> Result<crate::protocol::ReplacementRecord, ErrorCode> {
    let mut rec: crate::protocol::ReplacementRecord = serde_json::from_str(raw).map_err(storage)?;
    if let Some(prior) = rec.last_result.replacement.take() {
        rec.prior_generation.get_or_insert(prior.from_generation);
    }
    Ok(rec)
}

pub(crate) fn journal_reports(
    db: &rusqlite::Connection,
    target: &Target,
    now: i64,
) -> Result<
    (
        crate::protocol::StatusReport,
        crate::protocol::NormalizedResult,
    ),
    ErrorCode,
> {
    use crate::protocol::{
        NormalizedResult, ObservationSource, Outcome, SessionState, StatusReport,
    };
    let session = match target {
        Target::Session { session_id }
        | Target::Execution { session_id, .. }
        | Target::Turn { session_id, .. } => session_id,
        _ => return Err(ErrorCode::UnknownTarget),
    };
    let (current_generation, current_turn, current_state): (i64, Option<String>, String) = db
        .query_row(
            "SELECT generation,active_turn,state FROM sessions WHERE id=?1",
            [session],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(crate::journal::metadata_error)?
        .ok_or(ErrorCode::UnknownTarget)?;
    let current_generation = u64::try_from(current_generation).map_err(storage)?;
    let generation = match target {
        Target::Execution { generation, .. } | Target::Turn { generation, .. } => *generation,
        Target::Session { .. } => current_generation,
        _ => return Err(ErrorCode::UnknownTarget),
    };
    let is_historical = generation < current_generation;
    let (turn, state) = if is_historical {
        let hist_state: String = db
            .query_row(
                "SELECT state FROM executions WHERE session_id=?1 AND generation=?2",
                params![session, integer(generation)?],
                |r| r.get(0),
            )
            .optional()
            .map_err(crate::journal::metadata_error)?
            .unwrap_or_else(|| "stopped".to_owned());
        (None, hist_state)
    } else {
        (current_turn, current_state)
    };
    let close: Option<(Option<i32>, bool)> = db
        .query_row(
            "SELECT exit_code,fallback FROM execution_closes WHERE session_id=?1 AND generation=?2",
            params![session, integer(generation)?],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(crate::journal::metadata_error)?;
    let (exit_code, fallback) = close.unwrap_or_default();
    let interrupt = db
        .query_row(
            "SELECT turn_id,state FROM interrupts WHERE session_id=?1 AND generation=?2",
            params![session, integer(generation)?],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()
        .map_err(crate::journal::metadata_error)?
        .map(|(turn_id, state)| {
            Ok::<_, ErrorCode>(crate::protocol::InterruptStatus {
                turn_id,
                state: serde_json::from_value(serde_json::Value::String(state)).map_err(storage)?,
            })
        })
        .transpose()?;
    let interrupt_open = interrupt.as_ref().is_some_and(|i| i.state.open());
    // An open interrupt outranks the label a readopt or a late event left (running, working,
    // background, awaiting approval): only an ended execution reads otherwise.
    let state = if interrupt_open && !matches!(state.as_str(), "failed" | "ended" | "stopped") {
        "unknown".to_owned()
    } else {
        state
    };
    let (status, outcome, summary, remaining) = match state.as_str() {
        "admitted" | "reserved" | "spawn_intent" => (
            SessionState::Starting,
            Outcome::Working,
            "journal records a starting intent",
            "await qualified native execution",
        ),
        "foreground" | "working" => (
            SessionState::Working,
            Outcome::Working,
            "journal records an active native turn",
            "verify task outcome and artifacts",
        ),
        "awaiting_approval" | "needs_human" => (
            SessionState::AwaitingApproval,
            Outcome::AwaitingApproval,
            "journal records a native request awaiting approval review",
            "check current request eligibility before review",
        ),
        "running" => (
            SessionState::Working,
            Outcome::Working,
            "journal records a running supervisor",
            "verify task outcome and artifacts",
        ),
        "background" => (
            SessionState::Background,
            Outcome::Working,
            "native turn ended; task completion remains unverified",
            "verify task outcome and artifacts",
        ),
        "failed" => (
            SessionState::Failed,
            Outcome::Failed,
            "journal records a terminal pre-launch failure",
            "resolve configuration before a deliberately new request",
        ),
        "ended" | "stopped" if exit_code.is_some() && !fallback => (
            SessionState::Closed,
            Outcome::Unknown,
            "adapter exited after graceful close",
            "verify final task outcome and artifacts",
        ),
        "ended" | "stopped" => (
            SessionState::Stopped,
            Outcome::Unknown,
            "journal is terminal; task outcome remains unverified",
            "verify final outcome and artifacts",
        ),
        _ if interrupt_open => (
            SessionState::Unknown,
            Outcome::Unknown,
            "execution effect is unknown after an interrupt",
            "replace (interrupted) to continue; the conversation restarts",
        ),
        _ => (
            SessionState::Unknown,
            Outcome::Unknown,
            "execution effect is unknown",
            "reconcile the owned execution without replacement launch",
        ),
    };
    let attention = attention(db, session, generation, &state, now)?;
    let (address, running, pid): (Option<String>, bool, Option<i64>) = if is_historical {
        (None, false, None)
    } else {
        db.query_row(
            "SELECT (SELECT address FROM bus_addresses WHERE session_id=?1 AND generation=?2),EXISTS(SELECT 1 FROM executions WHERE session_id=?1 AND generation=?2 AND state='running'),(SELECT diagnostic_pid FROM executions WHERE session_id=?1 AND generation=?2)",
            params![session, integer(generation)?],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(crate::journal::metadata_error)?
    };
    let harness_address = if is_historical {
        None
    } else {
        db.query_row(
            "SELECT state,address,reason,activity_epoch,activity_incarnation FROM harness_addresses WHERE session_id=?1 AND generation=?2",
            params![session, integer(generation)?],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<i64>>(4)?,
                ))
            },
        )
        .optional()
        .map_err(crate::journal::metadata_error)?
        .and_then(|(state, addr, reason, epoch, incarnation)| {
            let state = match state.as_str() {
                "pending" => crate::protocol::HarnessAddressState::Pending,
                "resolved" => crate::protocol::HarnessAddressState::Resolved,
                "refused" => crate::protocol::HarnessAddressState::Refused,
                _ => return None,
            };
            // The attestation is reported only with a resolved address, and only whole.
            let attested = matches!(state, crate::protocol::HarnessAddressState::Resolved)
                .then_some(epoch.zip(incarnation.and_then(|i| u64::try_from(i).ok())))
                .flatten();
            Some(crate::protocol::HarnessAddressReport {
                state,
                address: addr,
                reason,
                state_epoch: attested.as_ref().map(|(epoch, _)| epoch.clone()),
                incarnation: attested.map(|(_, incarnation)| incarnation),
            })
        })
    };
    // A runtime that died is never reported ready, even before serve records its exit.
    let alive = pid
        .and_then(|pid| i32::try_from(pid).ok())
        .is_none_or(|pid| {
            (unsafe { libc::kill(pid, 0) }) == 0
                || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
        });
    // Only a running execution whose runtime lives has a session to attach to.
    let attach = if running && alive {
        db.query_row(
            "SELECT record FROM execution_terminals WHERE session_id=?1 AND generation=?2",
            params![session, integer(generation)?],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(crate::journal::metadata_error)?
        .map(|raw| serde_json::from_str(&raw).map_err(storage))
        .transpose()?
    } else {
        None
    };
    let startup_failure = db
        .query_row(
            "SELECT failure FROM startup_failures WHERE session_id=?1 AND generation=?2",
            params![session, integer(generation)?],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(crate::journal::metadata_error)?
        // A row this build cannot read is dropped from status, never an error for the session.
        .and_then(|raw| serde_json::from_str(&raw).ok());
    // Only a running teammate is retrying; a stopped one keeps no stale refusal.
    let registration = if running {
        db.query_row(
            "SELECT report FROM bus_registration_failures WHERE session_id=?1 AND generation=?2",
            params![session, integer(generation)?],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(crate::journal::metadata_error)?
        // A row this build cannot read is left out of status, never an error for the session.
        .and_then(|raw| serde_json::from_str(&raw).ok())
    } else {
        None
    };
    let observe_drops = db
        .query_row(
            "SELECT count FROM observe_drops WHERE session_id=?1 AND generation=?2",
            params![session, integer(generation)?],
            |r| r.get::<_, i64>(0),
        )
        .optional()
        .map_err(crate::journal::metadata_error)?
        .and_then(|count| u64::try_from(count).ok())
        .filter(|count| *count > 0);
    let exit_cause = runtime_exit_cause(db, session, generation)?;
    let brief_delivery: Option<crate::protocol::BriefDelivery> = db
        .query_row(
            "SELECT state FROM terminal_brief_delivery WHERE session_id=?1 AND generation=?2",
            params![session, integer(generation)?],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(storage)?
        .map(|state| serde_json::from_str(&state).map_err(storage))
        .transpose()?;
    let brief_delivery_failure = Journal::terminal_brief_delivery_failure(db, session, generation)?;
    let brief_ready =
        brief_delivery.is_none_or(|state| state == crate::protocol::BriefDelivery::Submitted);
    let last_choice = db
        .query_row(
            "SELECT choice_id,state FROM native_choices WHERE session_id=?1 AND generation=?2 AND state!='pending' ORDER BY rowid DESC LIMIT 1",
            params![session, integer(generation)?],
            |r| {
                Ok(crate::protocol::LastChoice {
                    choice_id: r.get(0)?,
                    state: r.get(1)?,
                })
            },
        )
        .optional()
        .map_err(crate::journal::metadata_error)?;
    let replacement_status: Option<(i64, i64, String, String)> = db
        .query_row(
            "SELECT admission_id,from_generation,state,reason FROM replacements WHERE session_id=?1 ORDER BY admission_id DESC LIMIT 1",
            [session],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(crate::journal::metadata_error)?;
    let status_replacement = replacement_status
        .map(|(rep_admission_id, from_gen, st, rsn)| {
            let from_generation = u64::try_from(from_gen).map_err(storage)?;
            let state = if st == "recorded" {
                let pre_launch_failed: bool = db
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM pre_launch_failures WHERE admission_id=?1)",
                        [rep_admission_id],
                        |r| r.get(0),
                    )
                    .map_err(crate::journal::metadata_error)?;
                if pre_launch_failed {
                    crate::protocol::ReplacementState::LaunchFailed
                } else {
                    let exec_state: Option<String> = db
                        .query_row(
                            "SELECT state FROM executions WHERE admission_id=?1",
                            [rep_admission_id],
                            |r| r.get(0),
                        )
                        .optional()
                        .map_err(crate::journal::metadata_error)?;
                    match exec_state.as_deref() {
                        Some("unknown") => crate::protocol::ReplacementState::LaunchUnknown,
                        Some(_) => crate::protocol::ReplacementState::Launched,
                        None => crate::protocol::ReplacementState::Recorded,
                    }
                }
            } else {
                serde_json::from_str(&format!("\"{st}\"")).map_err(storage)?
            };
            Ok(crate::protocol::StatusReplacement {
                from_generation,
                to_generation: from_generation + 1,
                state,
                reason: serde_json::from_str(&rsn).map_err(storage)?,
            })
        })
        .transpose()?;
    let incoming_record: Option<crate::protocol::ReplacementRecord> = if generation > 1 {
        let raw: Option<Option<String>> = db
            .query_row(
                "SELECT record FROM replacements WHERE session_id=?1 AND from_generation=?2 AND state='recorded' ORDER BY admission_id DESC LIMIT 1",
                params![session, integer(generation - 1)?],
                |r| r.get(0),
            )
            .optional()
            .map_err(crate::journal::metadata_error)?;
        raw.flatten()
            .map(|r| normalize_replacement_record(&r))
            .transpose()?
    } else {
        None
    };
    let outgoing_record: Option<crate::protocol::ReplacementRecord> = {
        let raw: Option<Option<String>> = db
            .query_row(
                "SELECT record FROM replacements WHERE session_id=?1 AND from_generation=?2 AND state='recorded' ORDER BY admission_id DESC LIMIT 1",
                params![session, integer(generation)?],
                |r| r.get(0),
            )
            .optional()
            .map_err(crate::journal::metadata_error)?;
        raw.flatten()
            .map(|r| normalize_replacement_record(&r))
            .transpose()?
    };
    let dispatch: Option<String> = db
        .query_row(
            "SELECT resolved FROM admissions WHERE session_id=?1 AND verb='\"dispatch\"'",
            [session],
            |row| row.get(0),
        )
        .optional()
        .map_err(crate::journal::metadata_error)?;
    let dispatch = dispatch
        .map(|raw| serde_json::from_str::<ResolvedDispatch>(&raw).map_err(storage))
        .transpose()?;
    let trust_profile = dispatch.as_ref().map(|resolved| resolved.profile.mode);
    let harness = dispatch.as_ref().map(|resolved| &resolved.harness);
    let is_codex = harness == Some(&crate::protocol::Harness::Codex);
    let is_claude = harness == Some(&crate::protocol::Harness::Claude);
    let bound_live = (is_codex || is_claude)
        && crate::lifecycle::binding(db, session, generation)
            .is_ok_and(|b| !b.native_session_id.is_empty());
    let is_tmux_managed_codex = is_codex
        && dispatch.as_ref().is_some_and(|resolved| {
            matches!(
                resolved.environment.backend,
                crate::protocol::EnvironmentBackend::Multiplexer {
                    adapter: crate::protocol::MultiplexerKind::Tmux
                        | crate::protocol::MultiplexerKind::Herdr,
                }
            )
        })
        && db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM execution_terminals WHERE session_id=?1 AND generation=?2)",
                params![session, integer(generation)?],
                |r| r.get::<_, bool>(0),
            )
            .unwrap_or(false);
    let mut context = journal::compaction::history::progress(db, session, generation)?;
    if let Some(ref mut progress) = context {
        if is_codex || is_claude {
            if let Ok(cfg) = crate::journal::config(db) {
                let idle = running && alive && turn.is_none() && !interrupt_open;
                let approval_required = cfg.approval.is_some();
                progress.compact = Some(if is_codex {
                    let commit_path_live = bound_live
                        && is_tmux_managed_codex
                        && journal::compaction::history::is_codex_commit_path_live(
                            db, session, generation,
                        );
                    journal::compaction::discover_codex_capability(
                        &cfg,
                        bound_live || is_tmux_managed_codex,
                        commit_path_live,
                        commit_path_live,
                        idle,
                        approval_required,
                        journal::compaction::capability_revision(&cfg),
                    )
                } else {
                    let claude_compact_advertised =
                        crate::lifecycle::binding(db, session, generation)
                            .ok()
                            .filter(|b| !b.native_session_id.is_empty())
                            .is_some_and(|b| {
                                journal::compaction::claude_compact_advertised(
                                    db,
                                    session,
                                    generation,
                                    &b.native_session_id,
                                )
                            });
                    journal::compaction::discover_claude_capability(
                        &cfg,
                        bound_live,
                        bound_live,
                        claude_compact_advertised,
                        idle,
                        approval_required,
                        journal::compaction::capability_revision(&cfg),
                    )
                });
            }
        }
    }
    let base = incoming_record
        .as_ref()
        .map(|record| record.result_revision.clone())
        .or_else(|| dispatch.map(|resolved| resolved.workspace.base_revision));
    let result_revision = outgoing_record.map(|r| r.result_revision);
    let background = status == SessionState::Background;
    Ok((
        StatusReport {
            context,
            session_id: session.clone(),
            generation,
            trust_profile,
            turn_id: turn.clone(),
            state: status,
            observed_at: now,
            source: ObservationSource::Journal,
            attention,
            ready: running && alive && address.is_some() && brief_ready,
            brief_delivery,
            brief_delivery_failure,
            ready_for_work: running
                && alive
                && address.is_some()
                && brief_ready
                && background
                && turn.is_none()
                && !interrupt_open,
            interrupt,
            address,
            replacement: status_replacement,
            exit_code,
            close_fallback: fallback.then_some(crate::protocol::CloseFallback::Stop),
            startup_failure,
            registration,
            observe_drops,
            exit_cause,
            attach,
            harness_address,
            last_choice,
        },
        NormalizedResult {
            session_id: session.clone(),
            generation,
            trust_profile,
            turn_id: turn,
            outcome,
            summary: summary.into(),
            evidence_refs: vec![format!("journal:session:{session}:generation:{generation}")],
            artifact_refs: vec![],
            base_revision: base,
            result_revision,
            remaining_work: vec![remaining.into()],
            provenance: "journal".into(),
            replacement: incoming_record,
        },
    ))
}
/// Classifies the journal state and the stop reason of the last ended turn. ACP carries no
/// question frame and the executor schedules no wake, so those two are declared unsupported
/// rather than guessed from text.
fn attention(
    db: &rusqlite::Connection,
    session: &str,
    generation: u64,
    state: &str,
    now: i64,
) -> Result<crate::protocol::Attention, ErrorCode> {
    use crate::protocol::{Attention, AttentionSignal, AttentionState};
    let generation = integer(generation)?;
    let stop_reason: Option<String> = if state == "background" {
        db.query_row("SELECT json_extract(event,'$.native_event.stop_reason') FROM execution_events WHERE session_id=?1 AND generation=?2 AND json_extract(event,'$.native_event.event')='prompt_finished' ORDER BY cursor DESC LIMIT 1",params![session,generation],|r|r.get(0)).optional().map_err(crate::journal::metadata_error)?.flatten()
    } else {
        None
    };
    let attention_state = match (state, stop_reason.as_deref()) {
        // awaiting_approval is never cleared by a decision or at expiry, so ask the pending record.
        ("awaiting_approval" | "needs_human", _) => {
            let live: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM native_pending p JOIN approvals a ON a.id=p.approval_id WHERE p.session_id=?1 AND p.generation=?2 AND p.state='pending' AND a.expires_at>?3)",params![session,generation,now],|r|r.get(0)).map_err(crate::journal::metadata_error)?;
            let newest: Option<String> = db.query_row("SELECT state FROM native_pending WHERE session_id=?1 AND generation=?2 ORDER BY rowid DESC LIMIT 1",params![session,generation],|r|r.get(0)).optional().map_err(crate::journal::metadata_error)?;
            match (live, newest.as_deref()) {
                (true, _) => AttentionState::AwaitingApproval,
                (
                    false,
                    Some("decision_recorded" | "response_submitting" | "response_submitted"),
                ) => AttentionState::Working,
                _ => AttentionState::Unknown,
            }
        }
        ("admitted" | "reserved" | "spawn_intent" | "running" | "foreground" | "working", _) => {
            AttentionState::Working
        }
        ("background", Some("max_tokens")) => AttentionState::ContextExhausted,
        ("background", Some(_)) => AttentionState::TurnEnded,
        ("failed" | "ended" | "stopped", _) => AttentionState::Ended,
        _ => AttentionState::Unknown,
    };
    let refusals: Option<(i64, String)> = db
        .query_row(
            "SELECT count,last FROM permission_refusals WHERE session_id=?1 AND generation=?2",
            params![session, generation],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(crate::journal::metadata_error)?;
    let (refused_permissions, last_refused_permission) = match refusals {
        Some((count, last)) => (
            u64::try_from(count).map_err(storage)?,
            Some(serde_json::from_str(&last).map_err(storage)?),
        ),
        None => (0, None),
    };
    let last_decision = db.query_row("SELECT d.approval_id,d.decision,d.decider,(SELECT MAX(at) FROM audit WHERE request_id=d.approval_id AND event='native_decision_recorded'),(SELECT state FROM native_pending WHERE approval_id=d.approval_id),rd.role,rd.session_address,rd.epoch FROM decisions d LEFT JOIN role_decisions rd ON rd.approval_id=d.approval_id WHERE d.session_id=?1 AND d.generation=?2 AND d.decision!='\"refused\"' ORDER BY d.rowid DESC LIMIT 1",params![session,generation],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,Option<i64>>(3)?,r.get::<_,Option<String>>(4)?,r.get::<_,Option<String>>(5)?,r.get::<_,Option<String>>(6)?,r.get::<_,Option<i64>>(7)?))).optional().map_err(crate::journal::metadata_error)?.map(|(approval_id,decision,decider,decided_at,pending_state,role,role_session,role_epoch)| -> Result<_, ErrorCode> {
        let delivery = match pending_state.as_deref() {
            Some("response_submitted") => Some(crate::approval::ApprovalDelivery::Submitted),
            Some("unknown") => Some(crate::approval::ApprovalDelivery::Unknown),
            Some(
                "pending" | "decision_recorded" | "response_submitting" | "cancelled" | "expired"
                | "withdrawn" | "turn_ended",
            ) => Some(crate::approval::ApprovalDelivery::NotSubmitted),
            _ => None,
        };
        let decider = match (role, role_session, role_epoch) {
            (Some(role), Some(session), Some(epoch)) if epoch >= 0 => {
                crate::approval::DecisionAuthority::Role {
                    door: crate::approval::DecisionDoor::ApprovalChannel,
                    role,
                    session,
                    epoch: epoch as u64,
                }
            }
            _ => serde_json::from_str(&decider).map_err(storage)?,
        };
        Ok(crate::approval::LastDecision {
            approval_id,
            decision: serde_json::from_str(&decision).map_err(storage)?,
            decider,
            decided_at,
            delivery,
        })
    }).transpose()?;
    let pending_approval = if attention_state == AttentionState::AwaitingApproval {
        let row: Option<(String, String, i64)> = db
            .query_row(
                "SELECT p.approval_id,p.record,a.expires_at FROM native_pending p JOIN approvals a ON a.id=p.approval_id WHERE p.session_id=?1 AND p.generation=?2 AND p.state='pending' AND a.expires_at>?3 ORDER BY p.rowid ASC LIMIT 1",
                params![session, generation, now],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(crate::journal::metadata_error)?;
        row.map(|(approval_id, record, expires_at)| {
            let native = serde_json::from_str::<crate::approval::NativePending>(&record).ok();
            let tool_label = native
                .as_ref()
                .map(|p| coarse_tool_label(&p.raw))
                .unwrap_or_else(|| "permission".to_owned());
            crate::protocol::PendingApprovalSummary {
                tool_label,
                expires_at,
                approval_ref: Some(approval_id),
                action: native.and_then(|p| xmsg::approval_action::summarize(&p.raw)),
            }
        })
    } else {
        crate::journal::compaction::pending_for_approval(
            db,
            session,
            u64::try_from(generation).unwrap_or(0),
            None,
            now.saturating_mul(1000),
        )?
        .map(|pending| crate::protocol::PendingApprovalSummary {
            tool_label: "context_compaction".to_owned(),
            expires_at: pending.expires_at,
            approval_ref: Some(pending.approval_id),
            action: xmsg::approval_action::summarize(&pending.raw),
        })
    };
    // The newest unexpired pending choice, as `pending_approval` takes the parked request: the
    // journal's metadata only, so the message, labels and values never reach a status reader.
    let pending_choice = db
        .query_row(
            "SELECT record FROM native_choices WHERE session_id=?1 AND generation=?2 AND state='pending' AND json_extract(record,'$.expires_at')>?3 ORDER BY rowid DESC LIMIT 1",
            params![session, generation, now],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(crate::journal::metadata_error)?
        .map(|raw| -> Result<_, ErrorCode> {
            let record: crate::choice::ChoiceRecord =
                serde_json::from_str(&raw).map_err(storage)?;
            Ok(crate::protocol::PendingChoiceSummary {
                choice_id: record.choice_id,
                turn_id: record.turn_id,
                expires_at: record.expires_at,
                request_digest: record.request_digest,
                policy_revision: record.policy_revision.to_string(),
                selects: record.selects,
            })
        })
        .transpose()?;
    use crate::teammate_stall::Reason;
    let stall_reason = match (&attention_state, stop_reason.as_deref()) {
        (AttentionState::AwaitingApproval, _) => Some(Reason::AwaitingApproval),
        (AttentionState::TurnEnded, Some("refusal")) => Some(Reason::ProviderRefusal),
        (AttentionState::TurnEnded | AttentionState::ContextExhausted, Some(stop))
            if stop != "cancelled" =>
        {
            Some(Reason::IdleUnfinished)
        }
        (AttentionState::Working, _) => Some(Reason::AwaitingChoice),
        (AttentionState::Ended, _) => Some(Reason::ProcessExit),
        _ => None,
    };
    let stall = stall_reason
        .map(|reason| crate::teammate_stall::status(db, session, generation, reason, now))
        .transpose()?
        .flatten();
    let blocked = db
        .query_row(
            "SELECT screen FROM terminal_onboarding WHERE session_id=?1 AND generation=?2",
            params![session, generation],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(crate::journal::metadata_error)?
        // A row this build cannot read is dropped from status, never an error for the session.
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .map(|screen| crate::protocol::AttentionBlock {
            reason: crate::protocol::BlockReason::OwnerOnboardingRequired,
            screen,
        });
    Ok(Attention {
        state: attention_state,
        stall,
        stop_reason,
        not_supported: vec![
            AttentionSignal::AwaitingAnswer,
            AttentionSignal::ScheduledWake,
        ],
        refused_permissions,
        last_refused_permission,
        last_decision,
        pending_approval,
        pending_choice,
        blocked,
    })
}

fn coarse_tool_label(raw: &serde_json::Value) -> String {
    match raw
        .get("toolCall")
        .and_then(|c| c.get("kind"))
        .and_then(serde_json::Value::as_str)
    {
        Some(
            kind @ ("read" | "edit" | "delete" | "move" | "search" | "execute" | "think" | "fetch"
            | "switch_mode" | "other"),
        ) => kind.to_owned(),
        _ => "permission".to_owned(),
    }
}
struct DispatchRecord {
    admission_id: i64,
    principal: String,
    request: ControlRequest,
    resolved: ResolvedDispatch,
    session_id: String,
    generation: u64,
}
fn dispatch(tx: &Transaction<'_>, id: i64) -> Result<DispatchRecord, ErrorCode> {
    let failed: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM pre_launch_failures WHERE admission_id=?1)",
            [id],
            |r| r.get(0),
        )
        .map_err(crate::journal::metadata_error)?;
    if failed {
        return Err(ErrorCode::PreLaunchFailed);
    }
    let row: Option<(String, String, String, String, String)> = tx
        .query_row(
            "SELECT principal,verb,payload,resolved,session_id FROM admissions WHERE id=?1 AND verb IN('\"dispatch\"','\"replace\"')",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .map_err(crate::journal::metadata_error)?;
    let (principal, verb, payload, resolved, session_id) = row.ok_or(ErrorCode::UnknownTarget)?;
    let resolved: ResolvedDispatch = if verb == "\"replace\"" {
        let rec_raw: Option<String> = tx
            .query_row(
                "SELECT record FROM replacements WHERE admission_id=?1 AND state='recorded' AND record IS NOT NULL",
                [id],
                |r| r.get(0),
            )
            .optional()
            .map_err(crate::journal::metadata_error)?;
        let rec_raw = rec_raw.ok_or(ErrorCode::UnknownTarget)?;
        let rec: crate::protocol::ReplacementRecord =
            serde_json::from_str(&rec_raw).map_err(storage)?;
        let orig_resolved: String = tx
            .query_row(
                "SELECT resolved FROM admissions WHERE session_id=?1 AND verb='\"dispatch\"'",
                [&session_id],
                |r| r.get(0),
            )
            .map_err(crate::journal::metadata_error)?;
        let mut resolved: ResolvedDispatch =
            serde_json::from_str(&orig_resolved).map_err(storage)?;
        resolved.workspace.base_revision = rec.result_revision;
        resolved
    } else {
        serde_json::from_str(&resolved).map_err(storage)?
    };
    let generation: i64 = tx
        .query_row(
            "SELECT generation FROM sessions WHERE id=?1",
            [&session_id],
            |r| r.get(0),
        )
        .map_err(crate::journal::metadata_error)?;
    Ok(DispatchRecord {
        admission_id: id,
        principal,
        request: serde_json::from_str(&payload).map_err(storage)?,
        resolved,
        session_id,
        generation: u64::try_from(generation).map_err(storage)?,
    })
}
fn authorize(tx: &Transaction<'_>, record: &DispatchRecord, now: i64) -> Result<u64, ErrorCode> {
    if record.request.deadline.is_some_and(|d| d <= now) {
        return Err(ErrorCode::DeadlineExpired);
    }
    let template_identity = match &record.request.action {
        Action::Dispatch(args) => args.requested.template_identity.as_deref(),
        Action::Replace(_) => None,
        _ => return Err(ErrorCode::GrantDenied),
    };
    let cfg = journal::config(tx)?;
    let (team, profile_id): (String, String) = tx
        .query_row(
            "SELECT team_id,profile_id FROM sessions WHERE id=?1 AND generation=?2",
            params![record.session_id, integer(record.generation)?],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(crate::journal::metadata_error)?
        .ok_or(ErrorCode::StaleGeneration)?;
    let current = cfg
        .defaults
        .iter()
        .find(|d| d.team_id == team && d.profile_id == profile_id)
        .ok_or(ErrorCode::ProfileDenied)?;
    journal::require_template_identity(&cfg, current, template_identity)?;
    let profile = journal::profile(&cfg, &profile_id)?;
    if profile.project != record.resolved.environment.project
        || profile.harness != record.resolved.harness
        || profile.environment != record.resolved.environment.id
        || profile.mode != record.resolved.profile.mode
    {
        return Err(ErrorCode::ProfileDenied);
    }
    let mut permitted = current.resolved.clone();
    permitted.budget = record.resolved.budget.clone();
    permitted.required_capabilities = record.resolved.required_capabilities.clone();
    // The dispatch's own base was checked against the repository at admission and is again at launch.
    permitted.workspace.base_revision = record.resolved.workspace.base_revision.clone();
    if permitted != record.resolved
        || !current
            .resolved
            .required_capabilities
            .iter()
            .all(|c| record.resolved.required_capabilities.contains(c))
        || record.resolved.budget.worker_slots > current.resolved.budget.worker_slots
        || record.resolved.budget.reviewer_slots > current.resolved.budget.reviewer_slots
        || record.resolved.budget.max_wall_ms > current.resolved.budget.max_wall_ms
        || record.resolved.budget.max_content_bytes > current.resolved.budget.max_content_bytes
        || record
            .resolved
            .budget
            .exceeds_turn_cap(&current.resolved.budget)
    {
        return Err(ErrorCode::ProfileDenied);
    }
    let target = Target::Team { team_id: team };
    if !cfg.grants.iter().any(|g| {
        g.principal == record.principal && g.verb == Verb::Dispatch && g.target.matches(&target)
    }) {
        return Err(ErrorCode::GrantDenied);
    }
    if matches!(record.request.action, Action::Replace(_)) {
        let Some(rep_target) = record.request.target.as_ref() else {
            return Err(ErrorCode::UnknownTarget);
        };
        if !journal::has_current_grant(tx, &cfg, &record.principal, Verb::Replace, rep_target)? {
            return Err(ErrorCode::GrantDenied);
        }
    }
    let slots: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM sessions WHERE state NOT IN('ended','failed')",
            [],
            |r| r.get(0),
        )
        .map_err(crate::journal::metadata_error)?;
    if slots > i64::from(record.resolved.budget.worker_slots) {
        return Err(ErrorCode::ResourceLimit);
    }
    Ok(cfg.revision)
}

fn require_launch_eligibility(
    policy: Option<&crate::runtime_policy::RuntimePolicy>,
    tx: &Transaction<'_>,
    record: &DispatchRecord,
    revision: u64,
    now: i64,
) -> Result<(), ErrorCode> {
    if let Some(policy) = policy {
        policy.require(
            &record.resolved,
            revision,
            now,
            journal::runtime_disabled(tx)?,
        )?;
        policy
            .callers
            .require(tx, record.admission_id, revision, now)?;
    }
    Ok(())
}

pub(crate) fn revalidate_dispatch(
    tx: &Transaction<'_>,
    admission_id: i64,
    now: i64,
) -> Result<ResolvedDispatch, ErrorCode> {
    let record = dispatch(tx, admission_id)?;
    authorize(tx, &record, now)?;
    Ok(record.resolved)
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LaunchGap {
    MissingStart,
    MissingBoot,
}

impl LaunchGap {
    pub(crate) fn event(self) -> &'static str {
        match self {
            Self::MissingStart => "launch_attribution:missing_start",
            Self::MissingBoot => "launch_attribution:missing_boot",
        }
    }
}

pub(crate) fn complete_headless_launch(
    tx: &Transaction<'_>,
    identity: &ExecutionIdentity,
    admission: i64,
    now: i64,
    observe: impl FnOnce() -> (u32, Option<u64>, Option<String>),
) -> Result<Option<LaunchGap>, ErrorCode> {
    let recorded: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM public_launch_records WHERE session_id=?1 AND generation=?2)",
        params![identity.session_id, integer(identity.generation)?],
        |r| r.get(0),
    ).map_err(journal::metadata_error)?;
    if recorded {
        return Ok(None);
    }
    let (pid, start, boot) = observe();
    let gap = record_public_launch(tx, identity, pid, start, boot)?;
    if let Some(reason) = gap {
        let row = dispatch(tx, admission)?;
        journal::audit(
            tx,
            &row.principal,
            &row.request.request_id,
            reason.event(),
            now,
        )?;
    }
    Ok(gap)
}

fn record_public_launch(
    tx: &Transaction<'_>,
    id: &ExecutionIdentity,
    pid: u32,
    start: Option<u64>,
    boot: Option<String>,
) -> Result<Option<LaunchGap>, ErrorCode> {
    let configuration = journal::config(tx)?;
    if configuration.revision != id.policy_revision {
        return Ok(None);
    }
    let Some(start) = start else {
        return Ok(Some(LaunchGap::MissingStart));
    };
    let Some(boot) = boot else {
        return Ok(Some(LaunchGap::MissingBoot));
    };
    let (team, profile_id): (String, String) = tx
        .query_row(
            "SELECT team_id,profile_id FROM sessions WHERE id=?1 AND generation=?2",
            params![id.session_id, integer(id.generation)?],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(journal::metadata_error)?;
    let profile = journal::profile(&configuration, &profile_id)?;
    let mut templates = configuration
        .defaults
        .iter()
        .filter(|d| d.team_id == team && d.profile_id == profile_id);
    let label = templates
        .next()
        .and_then(|d| d.launch_label.as_deref())
        .filter(|_| templates.next().is_none());
    tx.execute(
        "INSERT INTO public_launch_records(session_id,generation,profile_id,profile_revision,pid,proc_start,boot_id,launch_label)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        params![id.session_id, integer(id.generation)?, profile.id, profile.revision, i64::from(pid), start.to_string(), boot, label],
    ).map_err(journal::metadata_error)?;
    Ok(None)
}

/// A missing witness, changed registration or refusal ends this publication.
pub(crate) async fn publish_launch_label(
    pending: &mut Option<xmsg::client::PendingLaunchLabel>,
    options: &xmsg::client::ClientOptions,
    binding: &xmsg::client::ExecutorLaunchBinding,
) {
    use xmsg::client::ClientError;
    let Some(label) = pending.as_mut() else {
        return;
    };
    let retry = match label.publish(options, binding).await {
        Err(ClientError::Timeout | ClientError::Disconnected) => true,
        Err(ClientError::Io(e)) => matches!(
            e.kind(),
            std::io::ErrorKind::Interrupted
                | std::io::ErrorKind::WouldBlock
                | std::io::ErrorKind::TimedOut
                | std::io::ErrorKind::NotFound
                | std::io::ErrorKind::ConnectionRefused
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::UnexpectedEof
        ),
        _ => false,
    };
    if !retry {
        *pending = None;
    }
}

impl Journal {
    pub(crate) fn launch_label(
        &self,
        identity: &ExecutionIdentity,
    ) -> Result<Option<xmsg::client::PendingLaunchLabel>, ErrorCode> {
        let label: Option<String> = self.db.query_row(
            "SELECT launch_label FROM public_launch_records WHERE session_id=? AND generation=?",
            params![identity.session_id, integer(identity.generation)?],
            |row| row.get(0),
        ).optional().map_err(journal::metadata_error)?.flatten();
        Ok(label.map(xmsg::client::PendingLaunchLabel::new))
    }

    fn authorize_tx(
        tx: &Transaction<'_>,
        policy: &crate::runtime_policy::RuntimePolicy,
        admission: i64,
        identity: &ExecutionIdentity,
        clock: &dyn Fn() -> Result<i64, ErrorCode>,
        passed_env_names: &[String],
    ) -> Result<DispatchRecord, ErrorCode> {
        let valid: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM executions WHERE admission_id=?1 AND identity=?2 AND state='spawn_intent')",
                params![admission, serde_json::to_string(identity).map_err(storage)?],
                |r| r.get(0),
            )
            .map_err(storage)?;
        if !valid {
            return Err(ErrorCode::RequestConflict);
        }
        let row = dispatch(tx, admission)?;
        let revision = authorize(tx, &row, clock()?)?;
        if revision != identity.policy_revision {
            return Err(ErrorCode::RequestConflict);
        }
        policy.require_at(
            &row.resolved,
            revision,
            clock,
            journal::runtime_disabled(tx)?,
        )?;
        policy.callers.require(tx, admission, revision, clock()?)?;
        if !passed_env_names.is_empty() {
            let names = serde_json::to_string(passed_env_names).map_err(storage)?;
            journal::audit(
                tx,
                &row.principal,
                &row.request.request_id,
                &format!("launch_env_names:{names}"),
                clock()?,
            )?;
        }
        clock()?;
        Ok(row)
    }

    pub(crate) fn spawn_native_in_tx<T>(
        &mut self,
        admission: i64,
        identity: &ExecutionIdentity,
        clock: &dyn Fn() -> Result<i64, ErrorCode>,
        passed_env_names: &[String],
        launch_fn: impl FnOnce() -> Result<T, crate::supervisor::SupervisorError>,
    ) -> Result<Result<T, crate::supervisor::SupervisorError>, ErrorCode> {
        let policy = self.runtime_policy.clone().ok_or(ErrorCode::NotSupported)?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(journal::metadata_error)?;
        let _row = Self::authorize_tx(&tx, &policy, admission, identity, clock, passed_env_names)?;
        match launch_fn() {
            Ok(result) => {
                tx.commit().map_err(journal::metadata_error)?;
                Ok(Ok(result))
            }
            Err(err) => Ok(Err(err)),
        }
    }

    pub(crate) fn spawn_native_backend(
        &mut self,
        admission: i64,
        identity: &ExecutionIdentity,
        clock: &dyn Fn() -> Result<i64, ErrorCode>,
        command: &mut std::process::Command,
        passed_env_names: &[String],
    ) -> Result<std::process::Child, ErrorCode> {
        let policy = self.runtime_policy.clone().ok_or(ErrorCode::NotSupported)?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(journal::metadata_error)?;
        let row = Self::authorize_tx(&tx, &policy, admission, identity, clock, passed_env_names)?;
        let mut child =
            xmsg::client::caller_attribution::with_fd_inheritance_gate(|| command.spawn())
                .map_err(storage)?;
        let recorded = (|| {
            if row.resolved.environment.backend == crate::protocol::EnvironmentBackend::Headless {
                let pid = child.id();
                record_public_launch(
                    &tx,
                    identity,
                    pid,
                    crate::supervisor::process_start(pid),
                    crate::supervisor::launch_boot_id(),
                )?;
            }
            tx.commit().map_err(crate::journal::metadata_error)
        })();
        if let Err(error) = recorded {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
        Ok(child)
    }
    pub(crate) fn write_bootstrap_frame(
        &mut self,
        admission: i64,
        identity: &ExecutionIdentity,
        clock: &dyn Fn() -> Result<i64, ErrorCode>,
        frame: &crate::framing::Frame,
        writer: &mut crate::supervisor::DeadlineIo<'_, impl std::io::Write + std::os::fd::AsRawFd>,
    ) -> Result<(), ErrorCode> {
        writer.limit_to(std::time::Instant::now() + std::time::Duration::from_secs(2));
        let policy = self.runtime_policy.clone().ok_or(ErrorCode::NotSupported)?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(crate::journal::metadata_error)?;
        let current:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM executions WHERE admission_id=?1 AND identity=?2 AND state='spawn_intent')",params![admission,serde_json::to_string(identity).map_err(storage)?],|r|r.get(0)).map_err(storage)?;
        if !current {
            return Err(ErrorCode::RequestConflict);
        }
        let row = dispatch(&tx, admission)?;
        let revision = authorize(&tx, &row, clock()?)?;
        if revision != identity.policy_revision {
            return Err(ErrorCode::RequestConflict);
        }
        policy.require_at(
            &row.resolved,
            revision,
            clock,
            journal::runtime_disabled(&tx)?,
        )?;
        policy.callers.require(&tx, admission, revision, clock()?)?;
        let at = clock()?;
        if row.request.deadline.is_some_and(|d| d <= at) {
            return Err(ErrorCode::DeadlineExpired);
        }
        tx.commit().map_err(crate::journal::metadata_error)?;
        crate::framing::write_frame(writer, frame).map_err(|_| ErrorCode::Storage)
    }
    pub(crate) fn dispatch_identity(
        &mut self,
        id: i64,
        now: i64,
    ) -> Result<(String, u64), ErrorCode> {
        let tx = self
            .db
            .transaction()
            .map_err(crate::journal::metadata_error)?;
        let row = dispatch(&tx, id)?;
        authorize(&tx, &row, now)?;
        Ok((row.session_id, row.generation))
    }
    pub(crate) fn reserve_launch(&mut self, id: i64, now: i64) -> Result<LaunchLease, ErrorCode> {
        let policy = self.runtime_policy.clone();
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(crate::journal::metadata_error)?;
        let row = dispatch(&tx, id)?;
        let revision = authorize(&tx, &row, now)?;
        require_launch_eligibility(policy.as_deref(), &tx, &row, revision, now)?;
        let existing: Option<(String, String, String)> = tx
            .query_row(
                "SELECT identity,service_id,state FROM executions WHERE admission_id=?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(crate::journal::metadata_error)?;
        let (identity, service_id) = if let Some((identity, service, state)) = existing {
            if state != "reserved" {
                return Err(ErrorCode::RequestConflict);
            }
            let mut identity: ExecutionIdentity =
                serde_json::from_str(&identity).map_err(storage)?;
            if identity.session_id != row.session_id || identity.generation != row.generation {
                return Err(ErrorCode::StaleGeneration);
            }
            identity.policy_revision = revision;
            let raw = hex::decode(service).map_err(storage)?;
            let service_id = raw.try_into().map_err(storage)?;
            (identity, service_id)
        } else {
            (
                ExecutionIdentity {
                    session_id: row.session_id.clone(),
                    generation: row.generation,
                    launch_nonce: hex::encode(nonce()?),
                    policy_revision: revision,
                    protocol_version: SUPERVISOR_PROTOCOL_VERSION,
                    build_version: env!("CARGO_PKG_VERSION").into(),
                },
                nonce()?,
            )
        };
        let next_workspace: Option<String> = if matches!(row.request.action, Action::Replace(_)) {
            tx.query_row(
                "SELECT next_workspace FROM replacements WHERE admission_id=?1 AND state='recorded'",
                [id],
                |r| r.get(0),
            )
            .optional()
            .map_err(crate::journal::metadata_error)?
            .flatten()
        } else {
            None
        };
        tx.execute("INSERT INTO executions(session_id,generation,admission_id,identity,service_id,state,workspace) VALUES(?1,?2,?3,?4,?5,'reserved',?6) ON CONFLICT(session_id,generation) DO UPDATE SET identity=excluded.identity",params![identity.session_id,integer(identity.generation)?,id,serde_json::to_string(&identity).map_err(storage)?,hex::encode(service_id),next_workspace]).map_err(storage)?;
        tx.commit().map_err(crate::journal::metadata_error)?;
        Ok(LaunchLease {
            admission_id: id,
            identity,
            resolved: row.resolved,
            service_id,
        })
    }
    pub(crate) fn commit_spawn_intent(
        &mut self,
        lease: &LaunchLease,
        now: i64,
    ) -> Result<(), ErrorCode> {
        let policy = self.runtime_policy.clone();
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(crate::journal::metadata_error)?;
        let row = dispatch(&tx, lease.admission_id)?;
        let revision = authorize(&tx, &row, now)?;
        require_launch_eligibility(policy.as_deref(), &tx, &row, revision, now)?;
        if row.session_id != lease.identity.session_id
            || row.generation != lease.identity.generation
            || revision != lease.identity.policy_revision
            || row.resolved != lease.resolved
        {
            return Err(ErrorCode::RequestConflict);
        }
        let changed=tx.execute("UPDATE executions SET state='spawn_intent' WHERE session_id=?1 AND generation=?2 AND identity=?3 AND state='reserved'",params![lease.identity.session_id,integer(lease.identity.generation)?,serde_json::to_string(&lease.identity).map_err(storage)?]).map_err(storage)?;
        if changed != 1 {
            return Err(ErrorCode::RequestConflict);
        }
        tx.execute(
            "UPDATE sessions SET state='unknown' WHERE id=?1",
            [&lease.identity.session_id],
        )
        .map_err(crate::journal::metadata_error)?;
        tx.commit().map_err(crate::journal::metadata_error)
    }
    pub(crate) fn mark_running(
        &mut self,
        id: &ExecutionIdentity,
        pid: u32,
        cursor: u64,
        now: i64,
    ) -> Result<(), ErrorCode> {
        self.record_running(id, pid, cursor, now, false)
    }
    /// Re-adopts a live supervisor's execution. The session keeps the state it recorded
    /// (working, background, awaiting_approval); only one still reading `unknown` becomes running.
    pub(crate) fn readopt_running(
        &mut self,
        id: &ExecutionIdentity,
        pid: u32,
        cursor: u64,
        now: i64,
    ) -> Result<(), ErrorCode> {
        self.record_running(id, pid, cursor, now, true)
    }
    fn record_running(
        &mut self,
        id: &ExecutionIdentity,
        pid: u32,
        cursor: u64,
        now: i64,
        readopt: bool,
    ) -> Result<(), ErrorCode> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(crate::journal::metadata_error)?;
        let (admission, state, diagnostic_pid): (i64, String, Option<i64>) = tx
            .query_row(
                "SELECT admission_id,state,diagnostic_pid FROM executions WHERE session_id=?1 AND generation=?2 AND identity=?3",
                params![
                    id.session_id,
                    integer(id.generation)?,
                    serde_json::to_string(id).map_err(storage)?
                ],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(storage)?;
        let mut record = dispatch(&tx, admission)?;
        record.request.deadline = None;
        // Re-adopting a previously-running supervisor (`running` or `unknown` with the matching
        // recorded `diagnostic_pid`) re-attaches to a process started under the old policy
        // revision; new spawns and incomplete launches (`spawn_intent`) still require a matching
        // current authorization.
        let had_reached_running = state == "running"
            || (state == "unknown"
                && tx
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM audit a JOIN admissions m ON m.principal=a.principal AND m.request_id=a.request_id WHERE m.id=?1 AND a.event='execution_running')",
                        params![admission],
                        |r| r.get::<_, bool>(0),
                    )
                    .map_err(storage)?);
        if !(readopt && had_reached_running && diagnostic_pid == Some(i64::from(pid)))
            && authorize(&tx, &record, now)? != id.policy_revision
        {
            return Err(ErrorCode::RequestConflict);
        }
        let changed=tx.execute("UPDATE executions SET state='running',diagnostic_pid=?1,cursor=?2 WHERE session_id=?3 AND generation=?4 AND identity=?5 AND state IN('spawn_intent','running','unknown') AND cursor<=?2",params![i64::from(pid),integer(cursor)?,id.session_id,integer(id.generation)?,serde_json::to_string(id).map_err(storage)?]).map_err(storage)?;
        if changed != 1 {
            return Err(ErrorCode::StaleGeneration);
        }
        if state != "unknown" {
            tx.execute(
                "INSERT INTO audit(principal,request_id,event,at)
                 SELECT a.principal,a.request_id,'execution_running',?2
                 FROM admissions a
                 WHERE a.id=?1
                   AND NOT EXISTS(
                       SELECT 1 FROM audit e
                       WHERE e.principal=a.principal
                         AND e.request_id=a.request_id
                         AND e.event='execution_running'
                   )",
                params![admission, now],
            )
            .map_err(storage)?;
        }
        tx.execute(
            if readopt {
                "UPDATE sessions SET state='running' WHERE id=?1 AND generation=?2 AND state='unknown'"
            } else {
                "UPDATE sessions SET state='running' WHERE id=?1 AND generation=?2"
            },
            params![id.session_id, integer(id.generation)?],
        )
        .map_err(crate::journal::metadata_error)?;
        tx.commit().map_err(crate::journal::metadata_error)
    }
    /// Records where a multiplexer launch put its session, while the launch is still the
    /// current spawn intent.
    pub(crate) fn terminal_attach(
        &self,
        id: &ExecutionIdentity,
    ) -> Result<Option<crate::protocol::TerminalAttach>, ErrorCode> {
        let record: Option<String> = self.db.query_row(
            "SELECT t.record FROM execution_terminals t JOIN executions e USING(session_id,generation)
             WHERE t.session_id=?1 AND t.generation=?2 AND e.identity=?3",
            params![id.session_id, integer(id.generation)?, serde_json::to_string(id).map_err(storage)?],
            |row| row.get(0),
        ).optional().map_err(journal::metadata_error)?;
        record
            .map(|value| serde_json::from_str(&value).map_err(storage))
            .transpose()
    }

    pub(crate) fn record_terminal(
        &mut self,
        id: &ExecutionIdentity,
        attach: &crate::protocol::TerminalAttach,
        pane_binding: Option<&crate::pane_view::Binding>,
        proc_start: Option<u64>,
    ) -> Result<(), ErrorCode> {
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(journal::metadata_error)?;
        let changed = tx.execute(
            "INSERT INTO execution_terminals SELECT ?1,?2,?3 WHERE EXISTS(SELECT 1 FROM executions WHERE session_id=?1 AND generation=?2 AND identity=?4 AND state='spawn_intent')",
            params![
                id.session_id,
                integer(id.generation)?,
                serde_json::to_string(attach).map_err(storage)?,
                serde_json::to_string(id).map_err(storage)?
            ],
        )
        .map_err(journal::metadata_error)?;
        if changed != 1 {
            return Err(ErrorCode::RequestConflict);
        }
        if let Some(binding) = pane_binding {
            tx.execute(
                "INSERT INTO execution_pane_bindings VALUES(?1,?2,?3)",
                params![
                    id.session_id,
                    integer(id.generation)?,
                    serde_json::to_string(binding).map_err(storage)?
                ],
            )
            .map_err(journal::metadata_error)?;
        }
        let gap = record_public_launch(
            &tx,
            id,
            attach.pid,
            proc_start,
            crate::supervisor::launch_boot_id(),
        )?;
        if let Some(reason) = gap {
            let (principal, request): (String, String) = tx
                .query_row(
                    "SELECT a.principal,a.request_id FROM executions e JOIN admissions a ON a.id=e.admission_id WHERE e.session_id=?1 AND e.generation=?2",
                    params![id.session_id, integer(id.generation)?],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(journal::metadata_error)?;
            journal::audit(
                &tx,
                &principal,
                &request,
                reason.event(),
                crate::runtime_process::unix_now()?,
            )?;
        }
        let is_codex_terminal: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM executions e JOIN admissions a ON a.id=e.admission_id WHERE e.session_id=?1 AND e.generation=?2 AND json_extract(a.resolved,'$.harness')='codex')",
                params![id.session_id, integer(id.generation)?],
                |r| r.get(0),
            )
            .map_err(journal::metadata_error)?;
        if is_codex_terminal {
            tx.execute(
                "INSERT OR IGNORE INTO context_epochs(session_id,generation,epoch) VALUES(?1,?2,1)",
                params![id.session_id, integer(id.generation)?],
            )
            .map_err(journal::metadata_error)?;
        }
        tx.commit().map_err(journal::metadata_error)
    }

    pub(crate) fn execution_running(&self, id: &ExecutionIdentity) -> Result<bool, ErrorCode> {
        self.db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM executions WHERE session_id=?1 AND generation=?2 AND identity=?3 AND state='running')",
                params![
                    id.session_id,
                    integer(id.generation)?,
                    serde_json::to_string(id).map_err(storage)?
                ],
                |r| r.get(0),
            )
            .map_err(journal::metadata_error)
    }

    pub(crate) fn ingest_managed_codex_telemetry_events(
        &mut self,
        id: &ExecutionIdentity,
        events: &[crate::multiplexer::ManagedCodexTelemetryEvent],
        now_ms: i64,
    ) -> Result<(), ErrorCode> {
        let mut active_binding =
            crate::lifecycle::binding(&self.db, &id.session_id, id.generation).ok();
        let bind_thread = |j: &mut Self,
                           tid: &str|
         -> Result<crate::lifecycle::NativeBinding, ErrorCode> {
            let binding = crate::lifecycle::NativeBinding {
                identity: id.clone(),
                native_session_id: tid.to_owned(),
                transport_epoch: format!("managed-codex:{}", id.generation),
                native_mode: String::new(),
                native_model_id: String::new(),
                expires_at: i64::MAX,
            };
            let raw = serde_json::to_string(&binding).map_err(storage)?;
            j.db.execute(
                "INSERT OR IGNORE INTO native_bindings(session_id,generation,binding) VALUES(?1,?2,?3)",
                params![id.session_id, integer(id.generation)?, raw],
            )
            .map_err(journal::metadata_error)?;
            let stored = crate::lifecycle::binding(&j.db, &id.session_id, id.generation)?;
            journal::compaction::history::baseline(j, &stored)?;
            Ok(stored)
        };
        let next_pos = |j: &Self| -> i64 {
            j.db.query_row(
                "SELECT cursor + 1 FROM executions WHERE session_id=?1 AND generation=?2",
                params![id.session_id, integer(id.generation).unwrap_or(0)],
                |r| r.get(0),
            )
            .unwrap_or(1)
        };
        let mut pending_compact_frames: Vec<serde_json::Value> = Vec::new();
        let flush_compact = |j: &mut Self,
                             binding: &Option<crate::lifecycle::NativeBinding>,
                             pending: &mut Vec<serde_json::Value>|
         -> Result<(), ErrorCode> {
            if pending.is_empty() {
                return Ok(());
            }
            if let Some(ref b) = binding {
                let pos = next_pos(j);
                let _ = journal::compaction::history::observe_open_codex_compaction(
                    j, b, pos, pending,
                )?;
            }
            pending.clear();
            Ok(())
        };

        for ev in events {
            match ev {
                crate::multiplexer::ManagedCodexTelemetryEvent::ThreadStarted(tid) => {
                    if active_binding.is_none() && !tid.is_empty() {
                        active_binding = Some(bind_thread(self, tid)?);
                    }
                }
                crate::multiplexer::ManagedCodexTelemetryEvent::CommitPath(live) => {
                    journal::compaction::history::set_codex_commit_path_live(
                        self,
                        &id.session_id,
                        id.generation,
                        *live,
                        now_ms,
                    )?;
                }
                crate::multiplexer::ManagedCodexTelemetryEvent::TokenUsage(
                    observed_at_ms,
                    frame,
                ) => {
                    flush_compact(self, &active_binding, &mut pending_compact_frames)?;
                    if active_binding.is_none() {
                        if let Some(tid) = frame
                            .pointer("/params/threadId")
                            .and_then(serde_json::Value::as_str)
                            .filter(|s| !s.is_empty())
                        {
                            active_binding = Some(bind_thread(self, tid)?);
                        }
                    }
                    if let Some(ref binding) = active_binding {
                        let _ = journal::compaction::history::record_codex_thread_token_usage(
                            self,
                            binding,
                            frame,
                            *observed_at_ms,
                            now_ms,
                        )?;
                    }
                }
                crate::multiplexer::ManagedCodexTelemetryEvent::CompactFrame(frame) => {
                    pending_compact_frames.push(frame.clone());
                    if frame.get("method").and_then(serde_json::Value::as_str)
                        == Some("turn/completed")
                    {
                        flush_compact(self, &active_binding, &mut pending_compact_frames)?;
                    }
                }
                crate::multiplexer::ManagedCodexTelemetryEvent::CompactBaseline {
                    thread_id,
                    baseline_turn_id,
                } => {
                    journal::compaction::history::record_codex_compact_baseline(
                        self,
                        &id.session_id,
                        id.generation,
                        thread_id,
                        baseline_turn_id.as_deref(),
                    )?;
                }
                crate::multiplexer::ManagedCodexTelemetryEvent::CompactRecoveryMatch {
                    thread_id,
                    turn_id,
                    item_id,
                } => {
                    flush_compact(self, &active_binding, &mut pending_compact_frames)?;
                    if let Some(ref binding) = active_binding {
                        if binding.native_session_id == *thread_id {
                            let pos = next_pos(self);
                            let _ = journal::compaction::history::reconcile_open_codex_from_match(
                                self, binding, pos, turn_id, item_id,
                            )?;
                        }
                    }
                }
                crate::multiplexer::ManagedCodexTelemetryEvent::CompactRecoveryExhausted => {
                    flush_compact(self, &active_binding, &mut pending_compact_frames)?;
                    if let Some(ref binding) = active_binding {
                        journal::compaction::history::mark_open_codex_unknown(self, binding)?;
                    }
                }
            }
        }
        flush_compact(self, &active_binding, &mut pending_compact_frames)?;
        Ok(())
    }

    pub(crate) fn open_codex_compaction_thread_id(
        &self,
        id: &ExecutionIdentity,
    ) -> Result<Option<String>, ErrorCode> {
        let gen = integer(id.generation)?;
        let open: bool = self
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM compactions WHERE session_id=?1 AND generation=?2 AND state IN ('submitted','unknown'))",
                params![&id.session_id, gen],
                |r| r.get(0),
            )
            .map_err(journal::metadata_error)?;
        if !open {
            return Ok(None);
        }
        let Ok(binding) = crate::lifecycle::binding(&self.db, &id.session_id, id.generation) else {
            return Ok(None);
        };
        if binding.native_session_id.is_empty() {
            return Ok(None);
        }
        Ok(Some(binding.native_session_id))
    }

    pub(crate) fn set_bus_address(
        &mut self,
        id: &ExecutionIdentity,
        address: Option<&str>,
    ) -> Result<(), ErrorCode> {
        let generation = integer(id.generation)?;
        let identity = serde_json::to_string(id).map_err(storage)?;
        match address {
            Some(address) => self.db.execute(
                "INSERT INTO bus_addresses SELECT ?1,?2,?3 WHERE EXISTS(SELECT 1 FROM executions WHERE session_id=?1 AND generation=?2 AND identity=?4) ON CONFLICT(session_id,generation) DO UPDATE SET address=excluded.address",
                params![id.session_id, generation, address, identity],
            ),
            None => self.db.execute(
                "DELETE FROM bus_addresses WHERE session_id=?1 AND generation=?2 AND EXISTS(SELECT 1 FROM executions WHERE session_id=?1 AND generation=?2 AND identity=?3)",
                params![id.session_id, generation, identity],
            ),
        }
        .map(drop)
        .map_err(journal::metadata_error)
    }
    pub(crate) fn terminal_brief_delivery_failure(
        db: &rusqlite::Connection,
        session: &str,
        generation: u64,
    ) -> Result<Option<crate::protocol::BriefDeliveryFailureReason>, ErrorCode> {
        let failed_state =
            serde_json::to_string(&crate::protocol::BriefDelivery::BriefDeliveryFailed)
                .map_err(storage)?;
        db.query_row(
            "SELECT f.failure
             FROM terminal_brief_delivery_failures f
             JOIN terminal_brief_delivery d
               ON d.session_id = f.session_id AND d.generation = f.generation
             WHERE f.session_id = ?1 AND f.generation = ?2 AND d.state = ?3",
            params![session, integer(generation)?, failed_state],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(storage)?
        .map(|raw| serde_json::from_str(&raw).map_err(storage))
        .transpose()
    }

    pub(crate) fn set_terminal_brief_delivery(
        &mut self,
        id: &ExecutionIdentity,
        state: crate::protocol::BriefDelivery,
        reason: Option<crate::protocol::BriefDeliveryFailureReason>,
    ) -> Result<(), ErrorCode> {
        let identity = serde_json::to_string(id).map_err(storage)?;
        let state_json = serde_json::to_string(&state).map_err(storage)?;
        let gen_i64 = integer(id.generation)?;
        let reason_json = reason
            .filter(|_| state == crate::protocol::BriefDelivery::BriefDeliveryFailed)
            .map(|r| serde_json::to_string(&r))
            .transpose()
            .map_err(storage)?;
        let tx = self.db.transaction().map_err(journal::metadata_error)?;
        tx.execute(
            "INSERT INTO terminal_brief_delivery SELECT ?1,?2,?3
             WHERE EXISTS(SELECT 1 FROM executions WHERE session_id=?1 AND generation=?2 AND identity=?4)
             ON CONFLICT(session_id,generation) DO UPDATE SET state=excluded.state",
            params![id.session_id, gen_i64, state_json, identity],
        )
        .map_err(journal::metadata_error)?;
        if let Some(reason_json) = reason_json {
            tx.execute(
                "INSERT INTO terminal_brief_delivery_failures SELECT ?1,?2,?3
                 WHERE EXISTS(SELECT 1 FROM executions WHERE session_id=?1 AND generation=?2 AND identity=?4)
                 ON CONFLICT(session_id,generation) DO UPDATE SET failure=excluded.failure",
                params![id.session_id, gen_i64, reason_json, identity],
            )
            .map_err(journal::metadata_error)?;
        } else {
            tx.execute(
                "DELETE FROM terminal_brief_delivery_failures
                 WHERE session_id=?1 AND generation=?2
                   AND EXISTS(SELECT 1 FROM executions WHERE session_id=?1 AND generation=?2 AND identity=?3)",
                params![id.session_id, gen_i64, identity],
            )
            .map_err(journal::metadata_error)?;
        }
        tx.commit().map_err(journal::metadata_error)
    }

    pub(crate) fn set_harness_address(
        &mut self,
        id: &ExecutionIdentity,
        update: &HarnessAddressUpdate<'_>,
    ) -> Result<(), ErrorCode> {
        let generation = integer(id.generation)?;
        let identity = serde_json::to_string(id).map_err(storage)?;
        let state_str = match update.state {
            crate::protocol::HarnessAddressState::Pending => "pending",
            crate::protocol::HarnessAddressState::Resolved => "resolved",
            crate::protocol::HarnessAddressState::Refused => "refused",
        };
        let pid_i64 = update.pid.map(i64::from);
        let start_i64 = update.start.map(integer).transpose()?;
        let activity_incarnation = update
            .activity
            .map(|(_, incarnation)| integer(incarnation))
            .transpose()?;
        self.db
            .execute(
                "INSERT INTO harness_addresses(session_id,generation,address,pid,start,boot,state,reason,activity_epoch,activity_incarnation) SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?10,?11 WHERE EXISTS(SELECT 1 FROM executions WHERE session_id=?1 AND generation=?2 AND identity=?9) ON CONFLICT(session_id,generation) DO UPDATE SET address=excluded.address,pid=excluded.pid,start=excluded.start,boot=excluded.boot,state=excluded.state,reason=excluded.reason,activity_epoch=excluded.activity_epoch,activity_incarnation=excluded.activity_incarnation",
                params![
                    id.session_id,
                    generation,
                    update.address,
                    pid_i64,
                    start_i64,
                    update.boot,
                    state_str,
                    update.reason,
                    identity,
                    update.activity.map(|(epoch, _)| epoch),
                    activity_incarnation,
                ],
            )
            .map(drop)
            .map_err(journal::metadata_error)
    }
    /// Records the first-run screen holding this generation's starter back, or clears it.
    pub(crate) fn set_terminal_onboarding(
        &mut self,
        id: &ExecutionIdentity,
        screen: Option<crate::protocol::OnboardingScreen>,
    ) -> Result<(), ErrorCode> {
        let generation = integer(id.generation)?;
        let identity = serde_json::to_string(id).map_err(storage)?;
        match screen {
            Some(screen) => self.db.execute(
                "INSERT INTO terminal_onboarding SELECT ?1,?2,?3 WHERE EXISTS(SELECT 1 FROM executions WHERE session_id=?1 AND generation=?2 AND identity=?4) ON CONFLICT(session_id,generation) DO UPDATE SET screen=excluded.screen",
                params![id.session_id, generation, serde_json::to_string(&screen).map_err(storage)?, identity],
            ),
            None => self.db.execute(
                "DELETE FROM terminal_onboarding WHERE session_id=?1 AND generation=?2 AND EXISTS(SELECT 1 FROM executions WHERE session_id=?1 AND generation=?2 AND identity=?3)",
                params![id.session_id, generation, identity],
            ),
        }
        .map(drop)
        .map_err(journal::metadata_error)
    }
    pub(crate) fn record_startup_failure(
        &mut self,
        id: &ExecutionIdentity,
        failure: &crate::protocol::StartupFailure,
    ) -> Result<(), ErrorCode> {
        self.db
            .execute(
                "INSERT OR REPLACE INTO startup_failures(session_id,generation,failure) VALUES(?1,?2,?3)",
                params![
                    id.session_id,
                    integer(id.generation)?,
                    serde_json::to_string(failure).map_err(storage)?
                ],
            )
            .map_err(crate::journal::metadata_error)?;
        Ok(())
    }
    pub(crate) fn set_bus_registration_failure(
        &mut self,
        id: &ExecutionIdentity,
        report: Option<&crate::protocol::RegistrationReport>,
    ) -> Result<(), ErrorCode> {
        let generation = integer(id.generation)?;
        let identity = serde_json::to_string(id).map_err(storage)?;
        match report {
            Some(report) => self.db.execute(
                "INSERT INTO bus_registration_failures SELECT ?1,?2,?3 WHERE EXISTS(SELECT 1 FROM executions WHERE session_id=?1 AND generation=?2 AND identity=?4) ON CONFLICT(session_id,generation) DO UPDATE SET report=excluded.report",
                params![id.session_id, generation, serde_json::to_string(report).map_err(storage)?, identity],
            ),
            None => self.db.execute(
                "DELETE FROM bus_registration_failures WHERE session_id=?1 AND generation=?2",
                params![id.session_id, generation],
            ),
        }
        .map(drop)
        .map_err(journal::metadata_error)
    }
    pub(crate) fn mark_execution(
        &mut self,
        id: &ExecutionIdentity,
        stopped: bool,
    ) -> Result<(), ErrorCode> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(crate::journal::metadata_error)?;
        tx.execute(
            "UPDATE executions SET state=?1 WHERE session_id=?2 AND generation=?3 AND identity=?4",
            params![
                if stopped { "stopped" } else { "unknown" },
                id.session_id,
                integer(id.generation)?,
                serde_json::to_string(id).map_err(storage)?
            ],
        )
        .map_err(crate::journal::metadata_error)?;
        tx.execute(
            if stopped {
                "UPDATE sessions SET state='ended', active_turn=CASE WHEN active_turn LIKE 'compact-%' THEN NULL ELSE active_turn END WHERE id=?1 AND generation=?2"
            } else {
                "UPDATE sessions SET state='unknown' WHERE id=?1 AND generation=?2"
            },
            params![id.session_id, integer(id.generation)?],
        )
        .map_err(crate::journal::metadata_error)?;
        tx.commit().map_err(crate::journal::metadata_error)
    }
    pub(crate) fn execution(
        &self,
        session: &str,
        generation: u64,
    ) -> Result<Option<ExecutionObservation>, ErrorCode> {
        let row:Option<(String,String,i64,Option<u32>)>=self.db.query_row("SELECT identity,state,cursor,diagnostic_pid FROM executions WHERE session_id=?1 AND generation=?2",params![session,integer(generation)?],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional().map_err(storage)?;
        row.map(|(id, state, cursor, pid)| {
            Ok(ExecutionObservation {
                identity: serde_json::from_str(&id).map_err(storage)?,
                state: serde_json::from_value(serde_json::Value::String(state)).map_err(storage)?,
                cursor: u64::try_from(cursor).map_err(storage)?,
                diagnostic_pid: pid,
            })
        })
        .transpose()
    }
    pub(crate) fn proxy_binding(&self, id: &ExecutionIdentity) -> Result<ProxyBinding, ErrorCode> {
        let (service,resolved):(String,String)=self.db.query_row("SELECT e.service_id,a.resolved FROM executions e JOIN admissions a ON a.id=e.admission_id WHERE e.session_id=?1 AND e.generation=?2 AND e.identity=?3 AND e.state='running'",params![id.session_id,integer(id.generation)?,serde_json::to_string(id).map_err(storage)?],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(journal::metadata_error)?.ok_or(ErrorCode::StaleGeneration)?;
        let resolved: ResolvedDispatch = serde_json::from_str(&resolved).map_err(storage)?;
        ProxyBinding::new(
            id.session_id.clone(),
            id.generation,
            hex::decode(service)
                .map_err(storage)?
                .try_into()
                .map_err(storage)?,
            resolved.budget.max_content_bytes as usize,
        )
        .map_err(storage)
    }
}
impl ContentStore for &crate::control::ControlService {
    fn commit(
        &mut self,
        binding: &ProxyBinding,
        content: &ContentRecord,
    ) -> Result<CommitOutcome, MembershipError> {
        let mut journal = self.journal.lock().map_err(|_| MembershipError::Storage)?;
        journal.commit(binding, content)
    }
}

impl ContentStore for Journal {
    fn commit(
        &mut self,
        binding: &ProxyBinding,
        content: &ContentRecord,
    ) -> Result<CommitOutcome, MembershipError> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| MembershipError::Storage)?;
        let limit:Option<i64>=tx.query_row("SELECT json_extract(a.resolved,'$.budget.max_content_bytes') FROM executions e JOIN admissions a ON a.id=e.admission_id JOIN sessions s ON s.id=e.session_id WHERE e.session_id=?1 AND e.generation=?2 AND s.generation=e.generation AND e.state='running'",params![binding.session_id(),i64::try_from(binding.generation()).map_err(|_|MembershipError::InvalidBinding)?],|r|r.get(0)).optional().map_err(|_|MembershipError::Storage)?;
        let limit = limit.ok_or(MembershipError::StaleGeneration)?;
        let serialized =
            serde_json::to_string(content).map_err(|_| MembershipError::InvalidContent)?;
        let prior:Option<String>=tx.query_row("SELECT record FROM execution_content WHERE session_id=?1 AND generation=?2 AND message_id=?3",params![binding.session_id(),i64::try_from(binding.generation()).map_err(|_|MembershipError::InvalidBinding)?,content.message_id],|r|r.get(0)).optional().map_err(|_|MembershipError::Storage)?;
        if let Some(prior) = prior {
            if prior != serialized {
                return Err(MembershipError::MessageConflict);
            }
            tx.commit().map_err(|_| MembershipError::Storage)?;
            return Ok(CommitOutcome::Duplicate);
        }
        let total:i64=tx.query_row("SELECT COALESCE(SUM(bytes),0) FROM execution_content WHERE session_id=?1 AND generation=?2",params![binding.session_id(),i64::try_from(binding.generation()).map_err(|_|MembershipError::InvalidBinding)?],|r|r.get(0)).map_err(|_|MembershipError::Storage)?;
        let bytes = i64::try_from(serialized.len()).map_err(|_| MembershipError::ContentLimit)?;
        if total.checked_add(bytes).is_none_or(|n| n > limit) {
            return Err(MembershipError::ContentLimit);
        }
        tx.execute(
            "INSERT INTO execution_content VALUES(?1,?2,?3,?4,?5)",
            params![
                binding.session_id(),
                i64::try_from(binding.generation()).map_err(|_| MembershipError::InvalidBinding)?,
                content.message_id,
                serialized,
                bytes
            ],
        )
        .map_err(|_| MembershipError::Storage)?;
        tx.commit().map_err(|_| MembershipError::Storage)?;
        Ok(CommitOutcome::Inserted)
    }
}

impl Journal {
    pub(crate) fn validate_bootstrap(
        &mut self,
        admission: i64,
        identity: &ExecutionIdentity,
        workspace: &std::path::Path,
        now: i64,
    ) -> Result<ResolvedDispatch, ErrorCode> {
        let policy = self.runtime_policy.clone().ok_or(ErrorCode::NotSupported)?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(journal::metadata_error)?;
        let raw:Option<String>=tx.query_row("SELECT workspace FROM executions WHERE admission_id=?1 AND identity=?2 AND state='spawn_intent'",params![admission,serde_json::to_string(identity).map_err(storage)?],|r|r.get(0)).optional().map_err(storage)?.ok_or(ErrorCode::UnknownTarget)?;
        let stored: crate::workspace::OwnedWorkspaceIdentity =
            serde_json::from_str(&raw.ok_or(ErrorCode::UnknownTarget)?).map_err(storage)?;
        if stored.path() != workspace || identity.protocol_version != SUPERVISOR_PROTOCOL_VERSION {
            return Err(ErrorCode::RequestConflict);
        }
        let selected = revalidate_dispatch(&tx, admission, now)?;
        let configuration = journal::config(&tx)?;
        if configuration.revision != identity.policy_revision {
            return Err(ErrorCode::RequestConflict);
        }
        policy
            .callers
            .require(&tx, admission, configuration.revision, now)?;
        policy.require(
            &selected,
            configuration.revision,
            now,
            journal::runtime_disabled(&tx)?,
        )?;
        Ok(selected)
    }
    pub(crate) fn validate_reserved(
        &mut self,
        lease: &LaunchLease,
        now: i64,
    ) -> Result<(), ErrorCode> {
        let policy = self.runtime_policy.clone();
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(crate::journal::metadata_error)?;
        let row = dispatch(&tx, lease.admission_id)?;
        let rev = authorize(&tx, &row, now)?;
        require_launch_eligibility(policy.as_deref(), &tx, &row, rev, now)?;
        if row.session_id != lease.identity.session_id
            || row.generation != lease.identity.generation
            || rev != lease.identity.policy_revision
            || row.resolved != lease.resolved
        {
            return Err(ErrorCode::RequestConflict);
        }
        let exists:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM executions WHERE session_id=?1 AND generation=?2 AND identity=?3 AND state='reserved')",params![lease.identity.session_id,integer(lease.identity.generation)?,serde_json::to_string(&lease.identity).map_err(storage)?],|r|r.get(0)).map_err(storage)?;
        if !exists {
            return Err(ErrorCode::RequestConflict);
        }
        Ok(())
    }
    pub(crate) fn authorize_stop(
        &mut self,
        id: i64,
        now: i64,
    ) -> Result<ExecutionIdentity, ErrorCode> {
        self.authorize_stop_verb(id, now, false)
    }
    pub(crate) fn authorize_stop_for_replace(
        &mut self,
        id: i64,
        now: i64,
    ) -> Result<ExecutionIdentity, ErrorCode> {
        self.authorize_stop_verb(id, now, true)
    }
    fn check_stop_entitlement(
        runtime_policy: Option<&crate::runtime_policy::RuntimePolicy>,
        tx: &rusqlite::Transaction<'_>,
        id: i64,
        now: i64,
        for_replace: bool,
    ) -> Result<(String, u64, ControlRequest), ErrorCode> {
        let expected_verb = if for_replace {
            "\"replace\""
        } else {
            "\"stop\""
        };
        let row: Option<(String, String, String)> = tx
            .query_row(
                "SELECT principal,payload,target FROM admissions WHERE id=?1 AND verb=?2",
                params![id, expected_verb],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(crate::journal::metadata_error)?;
        let (principal, payload, target) = row.ok_or(ErrorCode::UnknownTarget)?;
        let request: ControlRequest = serde_json::from_str(&payload).map_err(storage)?;
        let target: Target = serde_json::from_str(&target).map_err(storage)?;
        if request.deadline.is_some_and(|d| d <= now) {
            return Err(ErrorCode::DeadlineExpired);
        }
        let Target::Execution {
            session_id,
            generation,
        } = &target
        else {
            return Err(ErrorCode::StaleGeneration);
        };
        let profile_id: Option<String> = tx
            .query_row(
                "SELECT profile_id FROM sessions WHERE id=?1 AND generation=?2",
                params![session_id, integer(*generation)?],
                |r| r.get(0),
            )
            .optional()
            .map_err(crate::journal::metadata_error)?;
        let cfg = journal::config(tx)?;
        journal::profile(&cfg, &profile_id.ok_or(ErrorCode::StaleGeneration)?)?;
        let verb = if for_replace {
            Verb::Replace
        } else {
            Verb::Stop
        };
        if !journal::has_current_grant(tx, &cfg, &principal, verb, &target)? {
            return Err(ErrorCode::GrantDenied);
        }
        if crate::control::forwarded_namespace(&principal).is_some() {
            let policy = runtime_policy.ok_or(ErrorCode::GrantDenied)?;
            policy
                .callers
                .require(tx, id, cfg.revision, now)
                .map_err(|error| match error {
                    ErrorCode::CallerScopeUnproven
                    | ErrorCode::CallerPolicyStoreUnproven
                    | ErrorCode::CallerArtifactUnproven
                    | ErrorCode::CallerQualificationUnavailable
                    | ErrorCode::CallerReferenceUnavailable
                    | ErrorCode::AttestationBinding => ErrorCode::GrantDenied,
                    other => other,
                })?;
        }
        Ok((session_id.clone(), *generation, request))
    }

    /// Reserves the one-shot graceful SIGTERM escalation for an admitted Stop after rechecking
    /// exact generation/effect entitlement and ensuring it is never replayed after a restart.
    pub(crate) fn reserve_stop_sigterm(
        &mut self,
        id: i64,
        now: i64,
        for_replace: bool,
        pid: u32,
    ) -> Result<Option<StopSigtermReservation>, ErrorCode> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(journal::metadata_error)?;
        let Ok((session_id, generation, _)) =
            Self::check_stop_entitlement(self.runtime_policy.as_deref(), &tx, id, now, for_replace)
        else {
            return Ok(None);
        };
        let gen_i64 = integer(generation)?;
        type ExecutionDiagRow = (String, Option<i64>, Option<i64>, Option<String>, i64);
        let row: Option<ExecutionDiagRow> = tx
            .query_row(
                "SELECT state,diagnostic_pid,diagnostic_start,diagnostic_boot,stop_sigterm_attempted
                 FROM executions WHERE session_id=?1 AND generation=?2",
                params![session_id, gen_i64],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(crate::journal::metadata_error)?;
        let Some((state, diag_pid, diag_start, diag_boot, attempted)) = row else {
            return Ok(None);
        };
        if !matches!(state.as_str(), "running" | "unknown" | "spawn_intent")
            || diag_pid != Some(i64::from(pid))
            || attempted != 0
        {
            return Ok(None);
        }
        let changed = tx
            .execute(
                "UPDATE executions SET stop_sigterm_attempted=1
                 WHERE session_id=?1 AND generation=?2 AND stop_sigterm_attempted=0",
                params![session_id, gen_i64],
            )
            .map_err(crate::journal::metadata_error)?;
        if changed != 1 {
            return Ok(None);
        }
        tx.commit().map_err(journal::metadata_error)?;
        Ok(Some((diag_start, diag_boot)))
    }

    fn authorize_stop_verb(
        &mut self,
        id: i64,
        now: i64,
        for_replace: bool,
    ) -> Result<ExecutionIdentity, ErrorCode> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(journal::metadata_error)?;
        let (session_id, generation, request) = Self::check_stop_entitlement(
            self.runtime_policy.as_deref(),
            &tx,
            id,
            now,
            for_replace,
        )?;
        let identity:String=tx.query_row("SELECT identity FROM executions WHERE session_id=?1 AND generation=?2 AND state IN('running','unknown','spawn_intent')",params![session_id,integer(generation)?],|r|r.get(0)).optional().map_err(storage)?.ok_or(ErrorCode::UnknownTarget)?;
        if !for_replace {
            let operation = if matches!(request.action, Action::GracefulStop(_)) {
                "close"
            } else {
                "stop"
            };
            let recorded = tx.execute(
                "INSERT INTO execution_effects(admission_id,operation,identity) VALUES(?1,?2,?3)
                 ON CONFLICT(admission_id) DO UPDATE SET operation=
                   CASE execution_effects.operation WHEN 'close_fallback_pending' THEN 'stop' ELSE excluded.operation END
                 WHERE (execution_effects.operation='close_fallback_pending'
                    OR (execution_effects.operation='close' AND excluded.operation='close'))
                   AND execution_effects.identity=excluded.identity",
                params![id, operation, identity],
            )
            .map_err(crate::journal::metadata_error)?;
            if recorded != 1 {
                return Err(ErrorCode::RequestConflict);
            }
        } else {
            tx.execute(
                "INSERT OR IGNORE INTO execution_effects(admission_id,operation,identity) VALUES(?1,'replace_stop',?2)",
                params![id, identity],
            )
            .map_err(crate::journal::metadata_error)?;
        }
        tx.commit().map_err(journal::metadata_error)?;
        serde_json::from_str(&identity).map_err(storage)
    }
}

impl Journal {
    pub(crate) fn close_fallback(
        &mut self,
        admission: i64,
        identity: &ExecutionIdentity,
    ) -> Result<(), ErrorCode> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(journal::metadata_error)?;
        let changed = tx.execute(
            "UPDATE execution_effects SET operation='close_fallback_pending' WHERE admission_id=?1 AND identity=?2 AND operation='close'",
            params![admission, serde_json::to_string(identity).map_err(storage)?],
        ).map_err(journal::metadata_error)?;
        if changed != 1 {
            return Err(ErrorCode::RequestConflict);
        }
        tx.execute(
            "INSERT INTO execution_closes VALUES(?1,?2,NULL,1)",
            params![identity.session_id, integer(identity.generation)?],
        )
        .map_err(journal::metadata_error)?;
        tx.commit().map_err(journal::metadata_error)
    }

    /// Settles a graceful close still pending when its runtime is gone without having recorded
    /// one: the close ends as its Stop fallback, so its status names `close_fallback` and the
    /// admission is never left waiting for a runtime that cannot claim it.
    pub(crate) fn settle_pending_close(&mut self, id: &ExecutionIdentity) -> Result<(), ErrorCode> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(journal::metadata_error)?;
        let identity = serde_json::to_string(id).map_err(storage)?;
        let generation = integer(id.generation)?;
        let graceful = "SELECT a.id FROM admissions a WHERE a.verb='\"stop\"' AND json_extract(a.payload,'$.args.mode')='graceful' AND json_extract(a.target,'$.session_id')=?1 AND json_extract(a.target,'$.generation')=?2";
        let claimed = tx
            .execute(
                &format!("UPDATE execution_effects SET operation='stop' WHERE operation IN('close','close_fallback_pending') AND identity=?3 AND admission_id IN({graceful})"),
                params![id.session_id, generation, identity],
            )
            .map_err(journal::metadata_error)?;
        let unclaimed = tx
            .execute(
                &format!("INSERT INTO execution_effects(admission_id,operation,identity) SELECT x.id,'stop',?3 FROM ({graceful}) x WHERE NOT EXISTS(SELECT 1 FROM execution_effects e WHERE e.admission_id=x.id)"),
                params![id.session_id, generation, identity],
            )
            .map_err(journal::metadata_error)?;
        if claimed + unclaimed > 0 {
            tx.execute(
                "INSERT OR IGNORE INTO execution_closes VALUES(?1,?2,NULL,1)",
                params![id.session_id, generation],
            )
            .map_err(journal::metadata_error)?;
        }
        tx.commit().map_err(journal::metadata_error)
    }

    pub(crate) fn close_finished(
        &mut self,
        identity: &ExecutionIdentity,
        exit_code: i32,
    ) -> Result<(), ErrorCode> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(journal::metadata_error)?;
        let generation = integer(identity.generation)?;
        let changed = tx.execute(
            "UPDATE executions SET state='stopped' WHERE session_id=?1 AND generation=?2 AND identity=?3 AND state='running'",
            params![identity.session_id, generation, serde_json::to_string(identity).map_err(storage)?],
        ).map_err(journal::metadata_error)?;
        if changed != 1 {
            return Err(ErrorCode::RequestConflict);
        }
        tx.execute(
            "UPDATE sessions SET state='ended', active_turn=NULL WHERE id=?1 AND generation=?2",
            params![identity.session_id, generation],
        )
        .map_err(crate::journal::metadata_error)?;
        tx.execute(
            "INSERT INTO execution_closes VALUES(?1,?2,?3,0)",
            params![identity.session_id, generation, exit_code],
        )
        .map_err(journal::metadata_error)?;
        tx.commit().map_err(journal::metadata_error)
    }

    pub(crate) fn administrative_stop_needed(
        &mut self,
        id: &ExecutionIdentity,
    ) -> Result<bool, ErrorCode> {
        let tx = self.db.transaction().map_err(journal::metadata_error)?;
        let disabled: bool = tx
            .query_row(
                "SELECT disabled FROM runtime_control WHERE singleton=1",
                [],
                |row| row.get(0),
            )
            .map_err(journal::metadata_error)?;
        if disabled {
            return Ok(true);
        }
        let cfg = journal::config(&tx)?;
        let profile: Option<String> = tx
            .query_row(
                "SELECT profile_id FROM sessions WHERE id=?1 AND generation=?2",
                params![id.session_id, integer(id.generation)?],
                |r| r.get(0),
            )
            .optional()
            .map_err(crate::journal::metadata_error)?;
        let profile = profile.ok_or(ErrorCode::StaleGeneration)?;
        Ok(!cfg.profiles.iter().any(|p| p.id == profile && p.enabled))
    }
}

impl Journal {
    pub(crate) fn mark_stopped(
        &mut self,
        id: &ExecutionIdentity,
        cursor: u64,
    ) -> Result<(), ErrorCode> {
        self.mark_stopped_inner(id, cursor, None)
    }

    pub(crate) fn mark_exited(
        &mut self,
        id: &ExecutionIdentity,
        cursor: u64,
        now: i64,
    ) -> Result<(), ErrorCode> {
        self.mark_stopped_inner(id, cursor, Some(now))
    }

    fn mark_stopped_inner(
        &mut self,
        id: &ExecutionIdentity,
        cursor: u64,
        exit_at: Option<i64>,
    ) -> Result<(), ErrorCode> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(journal::metadata_error)?;
        if let Some(now) = exit_at {
            crate::teammate_stall::record_exit(&tx, id, now)?;
        }
        let changed=tx.execute("UPDATE executions SET state='stopped',cursor=?1 WHERE session_id=?2 AND generation=?3 AND identity=?4 AND cursor<=?1",params![integer(cursor)?,id.session_id,integer(id.generation)?,serde_json::to_string(id).map_err(storage)?]).map_err(journal::metadata_error)?;
        if changed != 1 {
            return Err(ErrorCode::RequestConflict);
        }
        tx.execute(
            "UPDATE sessions SET state='ended', active_turn=CASE WHEN active_turn LIKE 'compact-%' THEN NULL ELSE active_turn END WHERE id=?1 AND generation=?2",
            params![id.session_id, integer(id.generation)?],
        )
        .map_err(journal::metadata_error)?;
        crate::approval::settle_lost_approvals(&tx, &id.session_id, integer(id.generation)?, None)?;
        // The process is gone: no frame is written before `response_submitting`, and a
        // choice caught writing may or may not have been delivered.
        tx.execute(
            "UPDATE native_choices SET state='cancelled' WHERE session_id=?1 AND generation=?2 AND state IN('pending','decision_recorded')",
            params![id.session_id, integer(id.generation)?],
        )
        .map_err(journal::metadata_error)?;
        tx.execute(
            "UPDATE native_choices SET state='unknown' WHERE session_id=?1 AND generation=?2 AND state='response_submitting'",
            params![id.session_id, integer(id.generation)?],
        )
        .map_err(journal::metadata_error)?;
        tx.commit().map_err(journal::metadata_error)
    }
}

#[cfg(test)]
mod tests {
    // A journal from before the failure detail gains the column and keeps its rows.
    #[test]
    fn an_older_pre_launch_failures_table_gains_the_detail_column() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE pre_launch_failures(admission_id INTEGER PRIMARY KEY,code TEXT NOT NULL,observed_at INTEGER NOT NULL); INSERT INTO pre_launch_failures VALUES(1,'\"storage\"',5);").unwrap();
        super::initialize(&db).unwrap();
        super::initialize(&db).unwrap();
        let row: (String, Option<String>) = db
            .query_row(
                "SELECT code,detail FROM pre_launch_failures WHERE admission_id=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(row, ("\"storage\"".into(), None));
    }
}
