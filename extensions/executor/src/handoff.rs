use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{params, OptionalExtension, Transaction, TransactionBehavior};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use xmsg::client::ListResult;

use crate::auth::TrustedPrincipal;
use crate::control::{ControlReply, ErrorCode, OwnerConfig};
use crate::execution::{integer, journal_reports, storage};
use crate::journal::{
    audit, config, metadata_error, multiplexer_session, replay, resolved_for_target,
    runtime_disabled, Journal,
};
#[cfg(target_os = "linux")]
use crate::journal::{pid_in_execution_lineage_with, read_proc_stat, ProcStatError};
use crate::protocol::{
    Admission, Authorization, ControlRequest, ExecRef, HandoffListCoverage, HandoffListEntry,
    HandoffProcessIdentity, HandoffReceipt, HandoffVerdict, ObservedEffect, OperationReceipt,
    Submission, Target, VerifyHandoffArgs, VerifyHandoffPhase,
};
use crate::supervisor::{boot_id, owned_group_gone, process_start};

const LIST_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_HTTP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

pub(crate) struct VerifyHandoffContext {
    pub(crate) chain_tag: String,
    pub(crate) list_socket: PathBuf,
    pub(crate) node: String,
}

pub(crate) enum Tx1Outcome {
    Replay(Box<ControlReply>),
    Proceed(VerifyHandoffContext),
}

pub(crate) enum DaemonListObservation {
    Ok { observed_at: i64, list: ListResult },
    Unavailable { observed_at: i64 },
}

fn phase_str(phase: VerifyHandoffPhase) -> &'static str {
    match phase {
        VerifyHandoffPhase::PreExit => "pre_exit",
        VerifyHandoffPhase::AfterExit => "after_exit",
    }
}

pub(crate) fn verify_handoff_tx1(
    journal: &mut Journal,
    principal: &TrustedPrincipal,
    input: &str,
    request: &ControlRequest,
    args: &VerifyHandoffArgs,
    now: i64,
) -> Result<Tx1Outcome, ErrorCode> {
    let tx = journal
        .db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(metadata_error)?;
    if let Some(reply) = replay(&tx, principal.id(), &request.request_id, input)? {
        audit(
            &tx,
            principal.id(),
            &request.request_id,
            "historical_replay",
            now,
        )?;
        tx.commit().map_err(metadata_error)?;
        return Ok(Tx1Outcome::Replay(Box::new(reply)));
    }
    if runtime_disabled(&tx)? {
        return Err(ErrorCode::ProfileDenied);
    }

    let configuration = config(&tx)?;
    check_lineage(&tx, &configuration, principal, args)?;

    let pred_team = resolved_team(&tx, &args.predecessor.session_id)
        .or_else(|_| resolved_team(&tx, &args.successor.session_id))
        .ok();
    let chain_tag = pred_team
        .as_deref()
        .and_then(|team| team_chain_tag(&configuration, team))
        .ok_or(ErrorCode::NotSupported)?;

    let bus = journal
        .runtime_policy
        .as_ref()
        .and_then(|p| p.configuration.bus.as_ref())
        .ok_or(ErrorCode::NotSupported)?;
    let list_socket = bus.list_socket.clone().ok_or(ErrorCode::NotSupported)?;
    let node = bus.node.clone();

    if handoff_key_exists(&tx, &args.handoff_id, args.phase)? {
        return Err(ErrorCode::RequestConflict);
    }

    tx.commit().map_err(metadata_error)?;
    Ok(Tx1Outcome::Proceed(VerifyHandoffContext {
        chain_tag,
        list_socket,
        node,
    }))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_handoff_tx2(
    journal: &mut Journal,
    principal: &TrustedPrincipal,
    input: &str,
    request: &ControlRequest,
    args: &VerifyHandoffArgs,
    ctx: &VerifyHandoffContext,
    daemon_obs: DaemonListObservation,
    now: i64,
) -> Result<ControlReply, ErrorCode> {
    let tx = journal
        .db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(metadata_error)?;
    if let Some(reply) = replay(&tx, principal.id(), &request.request_id, input)? {
        audit(
            &tx,
            principal.id(),
            &request.request_id,
            "historical_replay",
            now,
        )?;
        tx.commit().map_err(metadata_error)?;
        return Ok(reply);
    }
    if handoff_key_exists(&tx, &args.handoff_id, args.phase)? {
        return Err(ErrorCode::RequestConflict);
    }

    let configuration = config(&tx)?;
    let receipt = evaluate_checks(&tx, args, ctx, &daemon_obs, now)?;

    let reply = ControlReply {
        request_id: request.request_id.clone(),
        replayed: false,
        historical: false,
        receipt: OperationReceipt {
            request_id: request.request_id.clone(),
            target: request.target.clone(),
            authorization: Authorization::Allowed {
                policy_revision: configuration.revision.to_string(),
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
        handoff_receipt: Some(receipt.clone()),
        choice: None,
    };

    let receipt_json = serde_json::to_string(&receipt).map_err(storage)?;
    if let Err(err) = tx.execute(
        "INSERT INTO handoff_receipts(principal,request_id,handoff_id,phase,input_digest,receipt) VALUES(?1,?2,?3,?4,?5,?6)",
        params![
            principal.id(),
            request.request_id,
            args.handoff_id,
            phase_str(args.phase),
            input,
            receipt_json,
        ],
    ) {
        if let rusqlite::Error::SqliteFailure(sqlite_err, _) = &err {
            if sqlite_err.code == rusqlite::ErrorCode::ConstraintViolation {
                return Err(ErrorCode::RequestConflict);
            }
        }
        return Err(storage(err));
    }

    let reply_json = serde_json::to_string(&reply).map_err(storage)?;
    let fp = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(
        format!("{}:{}:{}", principal.id(), input, receipt_json).as_bytes(),
    ));
    tx.execute(
        "INSERT INTO requests VALUES(?1,?2,?3,?4,?5)",
        params![principal.id(), request.request_id, input, fp, reply_json],
    )
    .map_err(metadata_error)?;
    audit(
        &tx,
        principal.id(),
        &request.request_id,
        "verify_handoff",
        now,
    )?;
    tx.commit().map_err(metadata_error)?;
    Ok(reply)
}

fn handoff_key_exists(
    tx: &Transaction<'_>,
    handoff_id: &str,
    phase: VerifyHandoffPhase,
) -> Result<bool, ErrorCode> {
    tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM handoff_receipts WHERE handoff_id=?1 AND phase=?2)",
        params![handoff_id, phase_str(phase)],
        |r| r.get(0),
    )
    .map_err(metadata_error)
}

fn resolved_team(tx: &Transaction<'_>, session_id: &str) -> Result<String, ErrorCode> {
    tx.query_row(
        "SELECT team_id FROM sessions WHERE id=?1",
        [session_id],
        |r| r.get(0),
    )
    .optional()
    .map_err(metadata_error)?
    .ok_or(ErrorCode::UnknownTarget)
}

fn team_chain_tag(cfg: &OwnerConfig, team_id: &str) -> Option<String> {
    cfg.defaults
        .iter()
        .find(|d| d.team_id == team_id)
        .and_then(|d| d.chain_tag.clone())
}

#[cfg(not(target_os = "linux"))]
fn check_lineage(
    _tx: &Transaction<'_>,
    _cfg: &OwnerConfig,
    _principal: &TrustedPrincipal,
    _args: &VerifyHandoffArgs,
) -> Result<(), ErrorCode> {
    Err(ErrorCode::AttestationUnavailable)
}

#[cfg(target_os = "linux")]
fn check_lineage(
    tx: &Transaction<'_>,
    cfg: &OwnerConfig,
    principal: &TrustedPrincipal,
    args: &VerifyHandoffArgs,
) -> Result<(), ErrorCode> {
    let caller_pid = principal
        .binding()
        .peer
        .pid
        .ok_or(ErrorCode::AttestationUnavailable)?;
    let matched = principal
        .authority_stamp()
        .map(|s| (s.matched_pid, s.matched_start.as_str()));

    match args.phase {
        VerifyHandoffPhase::PreExit => {
            if !in_execution_lineage(tx, &args.predecessor, principal.id(), caller_pid, matched)? {
                return Err(ErrorCode::AttestationBinding);
            }
            let team = resolved_team(tx, &args.predecessor.session_id)
                .map_err(|_| ErrorCode::AttestationBinding)?;
            if team_chain_tag(cfg, &team).is_none() {
                return Err(ErrorCode::NotSupported);
            }
            Ok(())
        }
        VerifyHandoffPhase::AfterExit => {
            if !in_execution_lineage(tx, &args.successor, principal.id(), caller_pid, matched)? {
                return Err(ErrorCode::AttestationBinding);
            }
            let identity = load_exec_identity(tx, &args.predecessor)?;
            match eval_identity_table(&identity) {
                IdentityCheck::Row1Unrecorded => Err(ErrorCode::AttestationBinding),
                IdentityCheck::Row2DifferentBoot | IdentityCheck::Row4Reused => Ok(()),
                IdentityCheck::Row3NoProcess { pid, .. } => {
                    let caller_stat = read_proc_stat(caller_pid)
                        .map_err(|_| ErrorCode::AttestationUnavailable)?;
                    if caller_stat.pgrp == i64::from(pid) {
                        return Err(ErrorCode::AttestationBinding);
                    }
                    Ok(())
                }
                IdentityCheck::Row5Alive { pid } => {
                    if pid_in_execution_lineage_with(caller_pid, pid, read_proc_stat)? {
                        return Err(ErrorCode::AttestationBinding);
                    }
                    if let Some((matched_pid, matched_start)) = matched {
                        if matched_pid > 0 && !matched_start.is_empty() {
                            if let Ok(stat) = read_proc_stat(matched_pid) {
                                if stat.starttime.as_deref() == Some(matched_start)
                                    && pid_in_execution_lineage_with(
                                        matched_pid,
                                        pid,
                                        read_proc_stat,
                                    )?
                                {
                                    return Err(ErrorCode::AttestationBinding);
                                }
                            }
                        }
                    }
                    Ok(())
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn in_execution_lineage(
    tx: &Transaction<'_>,
    exec: &ExecRef,
    principal: &str,
    caller_pid: u32,
    matched: Option<(u32, &str)>,
) -> Result<bool, ErrorCode> {
    let mut stmt = tx
        .prepare("SELECT address FROM bus_addresses WHERE session_id=?1")
        .map_err(metadata_error)?;
    let addresses: Vec<String> = stmt
        .query_map([&exec.session_id], |r| r.get(0))
        .map_err(metadata_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(metadata_error)?;
    if addresses
        .iter()
        .any(|addr| principal == addr || principal.starts_with(&format!("{addr}/")))
    {
        return Ok(true);
    }

    let gen_i64 = integer(exec.generation)?;
    let mut exec_stmt = tx
        .prepare("SELECT diagnostic_pid FROM executions WHERE session_id=?1 AND generation=?2 AND diagnostic_pid IS NOT NULL")
        .map_err(metadata_error)?;
    let exec_pids: Vec<i64> = exec_stmt
        .query_map(params![exec.session_id, gen_i64], |r| r.get(0))
        .map_err(metadata_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(metadata_error)?;
    if exec_pids.is_empty() {
        return Ok(false);
    }

    for raw_pid in &exec_pids {
        let exec_pid = u32::try_from(*raw_pid).map_err(|_| ErrorCode::AttestationUnavailable)?;
        if pid_in_execution_lineage_with(caller_pid, exec_pid, read_proc_stat)? {
            return Ok(true);
        }
    }
    if let Some((matched_pid, matched_start)) = matched {
        if matched_pid > 0 && !matched_start.is_empty() {
            match read_proc_stat(matched_pid) {
                Ok(stat) if stat.starttime.as_deref() == Some(matched_start) => {
                    for raw_pid in &exec_pids {
                        let exec_pid = u32::try_from(*raw_pid)
                            .map_err(|_| ErrorCode::AttestationUnavailable)?;
                        if pid_in_execution_lineage_with(matched_pid, exec_pid, read_proc_stat)? {
                            return Ok(true);
                        }
                    }
                }
                Ok(_) => {}
                Err(ProcStatError::NotFound) => return Ok(false),
                Err(ProcStatError::Unreadable) => return Err(ErrorCode::AttestationUnavailable),
            }
        }
    }
    Ok(false)
}

#[derive(Default)]
struct ExecIdentityRow {
    pid: Option<i64>,
    start: Option<u64>,
    boot: Option<String>,
}

// The pids are read only by the Linux lineage check.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
enum IdentityCheck {
    Row1Unrecorded,
    Row2DifferentBoot,
    Row3NoProcess { pid: u32, group_gone: bool },
    Row4Reused,
    Row5Alive { pid: u32 },
}

fn load_exec_identity(tx: &Transaction<'_>, exec: &ExecRef) -> Result<ExecIdentityRow, ErrorCode> {
    let row: Option<(Option<i64>, Option<i64>, Option<String>)> = tx
        .query_row(
            "SELECT diagnostic_pid,diagnostic_start,diagnostic_boot FROM executions WHERE session_id=?1 AND generation=?2",
            params![exec.session_id, integer(exec.generation)?],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(metadata_error)?;
    let Some((pid, start, boot)) = row else {
        return Ok(ExecIdentityRow::default());
    };
    Ok(ExecIdentityRow {
        pid,
        start: start.and_then(|s| u64::try_from(s).ok()),
        boot,
    })
}

fn eval_identity_table(row: &ExecIdentityRow) -> IdentityCheck {
    let (Some(raw_pid), Some(start), Some(boot)) = (row.pid, row.start, row.boot.as_deref()) else {
        return IdentityCheck::Row1Unrecorded;
    };
    let Ok(pid) = u32::try_from(raw_pid) else {
        return IdentityCheck::Row1Unrecorded;
    };
    if pid <= 1 {
        return IdentityCheck::Row1Unrecorded;
    }
    if boot_id().as_deref() != Some(boot) {
        return IdentityCheck::Row2DifferentBoot;
    }
    match process_start(pid) {
        None => {
            let gone = owned_group_gone(pid, Duration::ZERO).unwrap_or(false);
            IdentityCheck::Row3NoProcess {
                pid,
                group_gone: gone,
            }
        }
        Some(actual_start) if actual_start != start => IdentityCheck::Row4Reused,
        Some(_) => IdentityCheck::Row5Alive { pid },
    }
}

type HarnessAddressRow = (
    String,
    Option<String>,
    Option<i64>,
    Option<i64>,
    Option<String>,
);

pub(crate) fn verify_successor_harness_address(
    tx: &Transaction<'_>,
    successor: &ExecRef,
) -> Result<Option<String>, ErrorCode> {
    let row: Option<HarnessAddressRow> = tx
        .query_row(
            "SELECT state,address,pid,start,boot FROM harness_addresses WHERE session_id=?1 AND generation=?2",
            params![successor.session_id, integer(successor.generation)?],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .map_err(metadata_error)?;
    let Some((state, address, pid, start, boot)) = row else {
        return Ok(None);
    };
    if state != "resolved" {
        return Ok(None);
    }
    let (Some(address), Some(raw_pid), Some(raw_start), Some(boot)) = (address, pid, start, boot)
    else {
        return Ok(None);
    };
    if address.is_empty() {
        return Ok(None);
    }
    let Ok(pid) = u32::try_from(raw_pid) else {
        return Ok(None);
    };
    let Ok(start) = u64::try_from(raw_start) else {
        return Ok(None);
    };
    if boot_id().as_deref() != Some(boot.as_str()) {
        return Ok(None);
    }
    if process_start(pid) != Some(start) {
        return Ok(None);
    }
    Ok(Some(address))
}

fn evaluate_checks(
    tx: &Transaction<'_>,
    args: &VerifyHandoffArgs,
    ctx: &VerifyHandoffContext,
    daemon_obs: &DaemonListObservation,
    now: i64,
) -> Result<HandoffReceipt, ErrorCode> {
    let (observed_at, list_opt) = match daemon_obs {
        DaemonListObservation::Ok { observed_at, list } => (*observed_at, Some(list)),
        DaemonListObservation::Unavailable { observed_at } => (*observed_at, None),
    };

    let mut receipt = HandoffReceipt {
        handoff_id: args.handoff_id.clone(),
        predecessor: args.predecessor.clone(),
        successor: args.successor.clone(),
        expected_base: args.expected_base.clone(),
        phase: args.phase,
        observed_at,
        verdict: HandoffVerdict::Fail,
        failed_check: None,
        successor_base: None,
        successor_harness_address: None,
        list_total: list_opt.map(|l| l.total as u64),
        list_truncated: list_opt.map(|l| l.truncated),
        list_coverage: list_opt.and_then(|l| {
            l.coverage.as_ref().map(|c| HandoffListCoverage {
                complete: c.complete,
                unanswered: c.unanswered.clone(),
                tag_incapable: c.tag_incapable.clone(),
            })
        }),
        list_entry: list_opt.and_then(|l| {
            if l.recipients.len() == 1 {
                l.recipients.first().map(|e| HandoffListEntry {
                    address: e.address.clone(),
                    node: e.node.clone(),
                    status: e.status.clone(),
                })
            } else {
                None
            }
        }),
        predecessor_identity: None,
        identity_row: None,
        close_kind: None,
    };

    fn fail_receipt(mut receipt: HandoffReceipt, name: &str) -> HandoffReceipt {
        if receipt.failed_check.is_none() {
            receipt.failed_check = Some(name.to_owned());
        }
        receipt
    }

    // 1. Shared binding checks
    let pred_state: Option<String> = tx
        .query_row(
            "SELECT state FROM executions WHERE session_id=?1 AND generation=?2",
            params![
                args.predecessor.session_id,
                integer(args.predecessor.generation)?
            ],
            |r| r.get(0),
        )
        .optional()
        .map_err(metadata_error)?;
    let succ_state: Option<String> = tx
        .query_row(
            "SELECT state FROM executions WHERE session_id=?1 AND generation=?2",
            params![
                args.successor.session_id,
                integer(args.successor.generation)?
            ],
            |r| r.get(0),
        )
        .optional()
        .map_err(metadata_error)?;
    let (Some(pred_state), Some(_succ_state)) = (pred_state, succ_state) else {
        return Ok(fail_receipt(receipt, "binding_missing_execution"));
    };

    let pred_resolved = resolved_for_target(
        tx,
        &Target::Session {
            session_id: args.predecessor.session_id.clone(),
        },
    )
    .ok();
    let succ_resolved = resolved_for_target(
        tx,
        &Target::Session {
            session_id: args.successor.session_id.clone(),
        },
    )
    .ok();
    let (Some(pred_res), Some(succ_res)) = (pred_resolved, succ_resolved) else {
        return Ok(fail_receipt(receipt, "binding_missing_execution"));
    };
    let pred_team = resolved_team(tx, &args.predecessor.session_id).ok();
    let succ_team = resolved_team(tx, &args.successor.session_id).ok();
    let (Some(pred_team), Some(succ_team)) = (pred_team, succ_team) else {
        return Ok(fail_receipt(receipt, "binding_missing_execution"));
    };
    if pred_team != succ_team {
        return Ok(fail_receipt(receipt, "binding_team"));
    }
    if pred_res.workspace.repo_identity != succ_res.workspace.repo_identity
        || pred_res.workspace.destination_selector != succ_res.workspace.destination_selector
    {
        return Ok(fail_receipt(receipt, "binding_workspace"));
    }

    let (succ_status, succ_result) = journal_reports(
        tx,
        &Target::Execution {
            session_id: args.successor.session_id.clone(),
            generation: args.successor.generation,
        },
        now,
    )?;
    receipt.successor_base = succ_result.base_revision.clone();
    if receipt.successor_base.as_deref() != Some(args.expected_base.as_str()) {
        return Ok(fail_receipt(receipt, "binding_base"));
    }
    if multiplexer_session(tx, &args.predecessor.session_id)? {
        return Ok(fail_receipt(receipt, "multiplexer_predecessor"));
    }

    // 2. Phase-specific checks
    match args.phase {
        VerifyHandoffPhase::PreExit => {
            if !succ_status.ready_for_work {
                return Ok(fail_receipt(receipt, "successor_not_ready"));
            }
            let Some(addr) = verify_successor_harness_address(tx, &args.successor)? else {
                return Ok(fail_receipt(receipt, "successor_harness_address"));
            };
            receipt.successor_harness_address = Some(addr);

            let identity = load_exec_identity(tx, &args.predecessor)?;
            match eval_identity_table(&identity) {
                IdentityCheck::Row5Alive { .. } => {}
                _ => return Ok(fail_receipt(receipt, "predecessor_live")),
            }
        }
        VerifyHandoffPhase::AfterExit => {
            if pred_state != "stopped" && pred_state != "failed" {
                return Ok(fail_receipt(receipt, "predecessor_not_terminal"));
            }
            let close_fallback: Option<i64> = tx
                .query_row(
                    "SELECT fallback FROM execution_closes WHERE session_id=?1 AND generation=?2",
                    params![
                        args.predecessor.session_id,
                        integer(args.predecessor.generation)?
                    ],
                    |r| r.get(0),
                )
                .optional()
                .map_err(metadata_error)?;
            receipt.close_kind = Some(match close_fallback {
                Some(0) => "graceful".to_owned(),
                Some(_) => "fallback".to_owned(),
                None => pred_state.clone(),
            });

            let identity = load_exec_identity(tx, &args.predecessor)?;
            receipt.predecessor_identity = Some(HandoffProcessIdentity {
                pid: identity.pid,
                start: identity.start,
                boot: identity.boot.clone(),
            });
            match eval_identity_table(&identity) {
                IdentityCheck::Row1Unrecorded => {
                    receipt.identity_row = Some(1);
                    return Ok(fail_receipt(receipt, "identity_unrecorded"));
                }
                IdentityCheck::Row2DifferentBoot => {
                    receipt.identity_row = Some(2);
                }
                IdentityCheck::Row3NoProcess { group_gone, .. } => {
                    receipt.identity_row = Some(3);
                    if !group_gone {
                        return Ok(fail_receipt(receipt, "group_alive"));
                    }
                }
                IdentityCheck::Row4Reused => {
                    receipt.identity_row = Some(4);
                    return Ok(fail_receipt(receipt, "identity_ambiguous"));
                }
                IdentityCheck::Row5Alive { .. } => {
                    receipt.identity_row = Some(5);
                    return Ok(fail_receipt(receipt, "group_alive"));
                }
            }

            let Some(addr) = verify_successor_harness_address(tx, &args.successor)? else {
                return Ok(fail_receipt(receipt, "successor_harness_address"));
            };
            receipt.successor_harness_address = Some(addr);
        }
    }

    // 3. Tag check (§2.4)
    let Some(list) = list_opt else {
        return Ok(fail_receipt(receipt, "tag_unavailable"));
    };
    if list.truncated || !list.coverage.as_ref().is_some_and(|c| c.complete) {
        return Ok(fail_receipt(receipt, "tag_incomplete"));
    }
    if list.total != 1 || list.recipients.len() != 1 {
        return Ok(fail_receipt(receipt, "tag_holders"));
    }
    let entry = &list.recipients[0];
    if entry.node != ctx.node {
        return Ok(fail_receipt(receipt, "tag_not_local"));
    }
    if Some(entry.address.as_str()) != receipt.successor_harness_address.as_deref() {
        return Ok(fail_receipt(receipt, "tag_mismatch"));
    }

    receipt.verdict = HandoffVerdict::Pass;
    Ok(receipt)
}

pub(crate) fn query_daemon_list(
    list_socket: &Path,
    chain_tag: &str,
    node: &str,
    now: i64,
) -> DaemonListObservation {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(_) => return DaemonListObservation::Unavailable { observed_at: now },
    };
    let result = runtime.block_on(async {
        tokio::time::timeout(
            LIST_TIMEOUT,
            fetch_recipients_http(list_socket, chain_tag, node),
        )
        .await
    });
    match result {
        Ok(Ok(list)) => DaemonListObservation::Ok {
            observed_at: now,
            list,
        },
        _ => DaemonListObservation::Unavailable { observed_at: now },
    }
}

async fn fetch_recipients_http(
    socket: &Path,
    chain_tag: &str,
    node: &str,
) -> Result<ListResult, ()> {
    let mut stream = UnixStream::connect(socket).await.map_err(|_| ())?;
    let cred = stream.peer_cred().map_err(|_| ())?;
    if cred.uid() != xmsg::client::current_uid() {
        return Err(());
    }
    let path = format!(
        "/v1/recipients?tag={}&node={}&limit=500",
        percent_encode(chain_tag),
        percent_encode(node)
    );
    let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.map_err(|_| ())?;

    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                if raw.len() + n > MAX_HTTP_RESPONSE_BYTES {
                    return Err(());
                }
                raw.extend_from_slice(&buf[..n]);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return Err(()),
        }
    }

    let (headers_bytes, body_bytes) = split_http_response(&raw).ok_or(())?;
    let headers_str = std::str::from_utf8(headers_bytes).map_err(|_| ())?;
    let mut lines = headers_str.lines();
    let status_line = lines.next().ok_or(())?;
    if !status_line.starts_with("HTTP/1.1 200") && !status_line.starts_with("HTTP/1.0 200") {
        return Err(());
    }
    let is_chunked = lines.any(|line| {
        if let Some((k, v)) = line.split_once(':') {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        } else {
            false
        }
    });
    let payload = if is_chunked {
        decode_chunked(body_bytes).ok_or(())?
    } else {
        body_bytes.to_vec()
    };
    serde_json::from_slice(&payload).map_err(|_| ())
}

fn split_http_response(raw: &[u8]) -> Option<(&[u8], &[u8])> {
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some((&raw[..pos], &raw[pos + 4..]));
    }
    if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
        return Some((&raw[..pos], &raw[pos + 2..]));
    }
    None
}

fn decode_chunked(mut input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = input.windows(2).position(|w| w == b"\r\n")?;
        let size_line = std::str::from_utf8(&input[..line_end]).ok()?;
        let size_hex = size_line.split(';').next()?.trim();
        let size = usize::from_str_radix(size_hex, 16).ok()?;
        input = &input[line_end + 2..];
        if size == 0 {
            return Some(out);
        }
        if input.len() < size + 2 {
            return None;
        }
        out.extend_from_slice(&input[..size]);
        if &input[size..size + 2] != b"\r\n" {
            return None;
        }
        input = &input[size + 2..];
    }
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
#[path = "handoff_tests.rs"]
mod tests;
