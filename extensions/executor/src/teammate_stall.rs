use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};

use crate::{control::ErrorCode, execution::ExecutionIdentity, journal};

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NoticeLimits {
    pub per_session: u32,
    pub attempts: u32,
    pub retention_days: u32,
    pub idle_after_secs: u32,
    pub input_wait_secs: u32,
}

impl Default for NoticeLimits {
    fn default() -> Self {
        Self {
            per_session: 3,
            attempts: 3,
            retention_days: 7,
            idle_after_secs: 600,
            input_wait_secs: 300,
        }
    }
}

impl NoticeLimits {
    pub(crate) fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// When a stall recorded at `last_activity` falls due; 0 for reasons reported at once.
    fn due_at(&self, reason: Reason, last_activity: i64) -> i64 {
        let bound = match reason {
            Reason::AwaitingApproval | Reason::AwaitingChoice => self.input_wait_secs,
            Reason::IdleUnfinished => self.idle_after_secs,
            Reason::ProviderRefusal | Reason::ProcessExit => return 0,
        };
        last_activity.saturating_add(i64::from(bound))
    }
}

// n is the stall and s is the session at its current generation.
const CURRENT: &str = "
    (((n.reason='awaiting_approval' AND n.due_at<=?1 AND s.state IN ('awaiting_approval','needs_human')
      AND EXISTS (SELECT 1 FROM native_pending p JOIN approvals a ON a.id=p.approval_id
        WHERE p.session_id=n.session_id AND p.generation=n.generation
          AND p.approval_id=n.event_key AND p.state='pending' AND a.consumed=0 AND a.expires_at>?1))
     OR (n.reason='provider_refusal' AND s.state='background'
      AND EXISTS (SELECT 1 FROM execution_events e
        WHERE e.session_id=n.session_id AND e.generation=n.generation AND CAST(e.cursor AS TEXT)=n.event_key
          AND json_extract(e.event,'$.native_event.stop_reason')='refusal'
          AND e.cursor=(SELECT MAX(v.cursor) FROM execution_events v
            WHERE v.session_id=n.session_id AND v.generation=n.generation
              AND json_extract(v.event,'$.native_event.event')='prompt_finished')))
     OR (n.reason='idle_unfinished' AND n.due_at<=?1 AND s.state='background'
      AND EXISTS (SELECT 1 FROM execution_events e
        WHERE e.session_id=n.session_id AND e.generation=n.generation AND CAST(e.cursor AS TEXT)=n.event_key
          AND e.cursor=(SELECT MAX(v.cursor) FROM execution_events v
            WHERE v.session_id=n.session_id AND v.generation=n.generation
              AND json_extract(v.event,'$.native_event.event')='prompt_finished')))
     OR (n.reason='awaiting_choice' AND n.due_at<=?1 AND EXISTS (SELECT 1 FROM native_choices c
        WHERE c.choice_id=n.event_key AND c.session_id=n.session_id AND c.generation=n.generation
          AND c.state='pending' AND json_extract(c.record,'$.expires_at')>?1))
     OR (n.reason='process_exit' AND s.state IN ('ended','stopped','failed')
      AND NOT EXISTS (SELECT 1 FROM teammate_stalls newer
        WHERE newer.session_id=n.session_id AND newer.generation=n.generation
          AND newer.reason=n.reason AND newer.rowid>n.rowid)))
     -- Status reads an open interrupt as unknown, with no input or idle stall to page for.
     AND (n.reason IN ('provider_refusal','process_exit') OR NOT EXISTS (SELECT 1 FROM interrupts i
        WHERE i.session_id=n.session_id AND i.generation=n.generation
          AND i.state NOT IN ('turn_finished','replaced'))))";

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    ProviderRefusal,
    AwaitingApproval,
    ProcessExit,
    IdleUnfinished,
    AwaitingChoice,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stall {
    pub reason: Reason,
    pub last_activity: i64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub notice_registration_refused: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub notice_exhausted: bool,
}

impl Reason {
    fn code(self) -> &'static str {
        match self {
            Self::ProviderRefusal => "provider_refusal",
            Self::AwaitingApproval => "awaiting_approval",
            Self::ProcessExit => "process_exit",
            Self::IdleUnfinished => "idle_unfinished",
            Self::AwaitingChoice => "awaiting_choice",
        }
    }
}

pub(crate) fn initialize(db: &Connection) -> Result<(), ErrorCode> {
    let tx = db
        .unchecked_transaction()
        .map_err(journal::metadata_error)?;
    let reason_budget: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='stall_notice_reason_budget')",
            [],
            |row| row.get(0),
        )
        .map_err(journal::metadata_error)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS teammate_stalls(
            id TEXT PRIMARY KEY, session_id TEXT NOT NULL, generation INTEGER NOT NULL,
            reason TEXT NOT NULL, last_activity INTEGER NOT NULL,
            lead TEXT, attempted INTEGER);
         CREATE TABLE IF NOT EXISTS stall_lead_bindings(
            session_id TEXT NOT NULL, generation INTEGER NOT NULL, address TEXT NOT NULL,
            PRIMARY KEY(session_id,generation));
         CREATE INDEX IF NOT EXISTS teammate_stalls_session
            ON teammate_stalls(session_id,generation,reason);
         CREATE TABLE IF NOT EXISTS stall_notice_registration(
            singleton INTEGER PRIMARY KEY CHECK(singleton=1), refused INTEGER NOT NULL);
         INSERT OR IGNORE INTO stall_notice_registration VALUES(1,0);
         CREATE TABLE IF NOT EXISTS stall_notice_reason_budget(
            session_id TEXT NOT NULL, reason TEXT NOT NULL, started INTEGER NOT NULL,
            PRIMARY KEY(session_id,reason));",
    )
    .map_err(journal::metadata_error)?;
    let migrated: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('teammate_stalls') WHERE name='event_key')",
        [], |row| row.get(0),
    ).map_err(journal::metadata_error)?;
    if !migrated {
        tx.execute_batch(
            "ALTER TABLE teammate_stalls ADD COLUMN event_key TEXT;
             ALTER TABLE teammate_stalls ADD COLUMN recorded_at INTEGER NOT NULL DEFAULT 0;
             ALTER TABLE teammate_stalls ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0;
             ALTER TABLE teammate_stalls ADD COLUMN next_attempt INTEGER NOT NULL DEFAULT 0;
             UPDATE teammate_stalls SET recorded_at=last_activity;",
        )
        .map_err(journal::metadata_error)?;
    }
    let due_migrated: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('teammate_stalls') WHERE name='due_at')",
            [],
            |row| row.get(0),
        )
        .map_err(journal::metadata_error)?;
    if !due_migrated {
        tx.execute_batch(
            "ALTER TABLE teammate_stalls ADD COLUMN due_at INTEGER NOT NULL DEFAULT 0;",
        )
        .map_err(journal::metadata_error)?;
    }
    if !reason_budget {
        // Carry the budget already spent into the per-reason table, so an upgrade resets none.
        tx.execute_batch(
            "INSERT OR IGNORE INTO stall_notice_reason_budget
                SELECT session_id,reason,count(*) FROM teammate_stalls
                 WHERE attempted IS NOT NULL GROUP BY session_id,reason;",
        )
        .map_err(journal::metadata_error)?;
    }
    tx.commit().map_err(journal::metadata_error)
}

pub(crate) fn prune(db: &Connection, now: i64, session: Option<&str>) -> Result<(), ErrorCode> {
    let cutoff = now.saturating_sub(
        i64::from(journal::config(db)?.stall_notice_limits.retention_days) * 86_400,
    );
    db.execute(&format!(
        "DELETE FROM teammate_stalls AS n WHERE n.recorded_at<?2 AND (?3 IS NULL OR n.session_id=?3)
          AND (n.reason='process_exit' OR NOT EXISTS (
            SELECT 1 FROM sessions s WHERE s.id=n.session_id AND s.generation=n.generation AND {CURRENT}
          ))"
    ), params![now, cutoff, session]).map_err(journal::metadata_error)?;
    if session.is_none() {
        db.execute(
            "DELETE FROM stall_notice_reason_budget AS b WHERE NOT EXISTS (SELECT 1 FROM sessions s WHERE s.id=b.session_id)",
            [],
        ).map_err(journal::metadata_error)?;
    }
    Ok(())
}

pub(crate) fn record(
    db: &Connection,
    identity: &ExecutionIdentity,
    reason: Reason,
    event: &str,
    last_activity: i64,
) -> Result<(), ErrorCode> {
    record_at(db, identity, reason, event, last_activity, last_activity)
}

fn record_at(
    db: &Connection,
    identity: &ExecutionIdentity,
    reason: Reason,
    event: &str,
    last_activity: i64,
    at: i64,
) -> Result<(), ErrorCode> {
    let team: String = db
        .query_row(
            "SELECT team_id FROM sessions WHERE id=?1",
            [&identity.session_id],
            |r| r.get(0),
        )
        .map_err(journal::metadata_error)?;
    let policy = journal::config(db)?;
    let lead = policy.stall_leads.get(&team);
    let key = serde_json::to_vec(&(
        "executor-stall-v1",
        &identity.session_id,
        identity.generation,
        reason.code(),
        event,
    ))
    .map_err(|_| ErrorCode::Storage)?;
    prune(db, at, Some(&identity.session_id))?;
    db.execute(
        "INSERT OR IGNORE INTO teammate_stalls(id,session_id,generation,reason,last_activity,lead,event_key,recorded_at,due_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        params![
            hex::encode(Sha256::digest(key)),
            identity.session_id,
            i64::try_from(identity.generation).map_err(|_| ErrorCode::Storage)?,
            reason.code(),
            last_activity,
            lead,
            event,
            at,
            policy.stall_notice_limits.due_at(reason, last_activity),
        ],
    )
    .map_err(journal::metadata_error)?;
    db.execute(
        "DELETE FROM teammate_stalls WHERE session_id=?1 AND generation=?2 AND reason=?3
           AND rowid NOT IN (SELECT rowid FROM teammate_stalls WHERE session_id=?1 AND generation=?2
             AND reason=?3 ORDER BY rowid DESC LIMIT 16)",
        params![
            identity.session_id,
            i64::try_from(identity.generation).map_err(|_| ErrorCode::Storage)?,
            reason.code()
        ],
    )
    .map_err(journal::metadata_error)?;
    Ok(())
}

pub(crate) fn status(
    db: &Connection,
    session: &str,
    generation: i64,
    reason: Reason,
    now: i64,
) -> Result<Option<Stall>, ErrorCode> {
    let policy = journal::config(db)?;
    let leads = serde_json::to_string(&policy.stall_leads).map_err(|_| ErrorCode::Storage)?;
    db.query_row(
        &format!(
            "SELECT n.last_activity,
                    ({CURRENT}) AND coalesce(bound.address,l.value) IS NOT NULL AND n.attempted IS NULL
                        AND n.attempts<?5 AND (n.attempts>0 OR coalesce(b.started,0)<?7)
                        AND (SELECT refused FROM stall_notice_registration WHERE singleton=1),
                    ({CURRENT}) AND coalesce(n.attempted=0,n.attempts>=?5)
               FROM teammate_stalls n
               LEFT JOIN sessions s ON s.id=n.session_id AND s.generation=n.generation
               LEFT JOIN stall_lead_bindings bound
                      ON bound.session_id=n.session_id AND bound.generation=n.generation
               LEFT JOIN json_each(?6) l ON l.key=s.team_id
               LEFT JOIN stall_notice_reason_budget b ON b.session_id=n.session_id AND b.reason=n.reason
              WHERE n.session_id=?2 AND n.generation=?3 AND n.reason=?4 AND n.due_at<=?1
                -- A choice row outlives its answer, and its attention state stays working.
                AND (n.reason<>'awaiting_choice' OR {CURRENT})
              ORDER BY ({CURRENT}) DESC,n.rowid DESC LIMIT 1"
        ),
        params![
            now,
            session,
            generation,
            reason.code(),
            policy.stall_notice_limits.attempts,
            leads,
            policy.stall_notice_limits.per_session
        ],
        |r| {
            Ok(Stall {
                reason,
                last_activity: r.get(0)?,
                notice_registration_refused: r.get::<_, Option<bool>>(1)?.unwrap_or(false),
                notice_exhausted: r.get::<_, Option<bool>>(2)?.unwrap_or(false),
            })
        },
    )
    .optional()
    .map_err(journal::metadata_error)
}

pub(crate) fn record_exit(
    db: &Connection,
    id: &ExecutionIdentity,
    now: i64,
) -> Result<(), ErrorCode> {
    let generation = i64::try_from(id.generation).map_err(|_| ErrorCode::Storage)?;
    let key = serde_json::to_string(id).map_err(|_| ErrorCode::Storage)?;
    let planned: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM execution_effects WHERE identity=?1
          AND operation IN ('stop','close','close_fallback_pending','replace_stop'))",
            [&key],
            |r| r.get(0),
        )
        .map_err(journal::metadata_error)?;
    if planned {
        return Ok(());
    }
    let at: Option<i64> = db
        .query_row(
            "SELECT json_extract(event,'$.observed_at') FROM execution_events
         WHERE session_id=?1 AND generation=?2 ORDER BY cursor DESC LIMIT 1",
            params![id.session_id, generation],
            |r| r.get(0),
        )
        .optional()
        .map_err(journal::metadata_error)?
        .flatten();
    record_at(db, id, Reason::ProcessExit, "exit", at.unwrap_or(now), now)
}

const NOTICE_SUPPRESSED: i64 = 2;

type Notice = (String, String, String, i64, String, i64, u32);

fn next_notice(
    db: &Connection,
    policy: &crate::control::OwnerConfig,
    now: i64,
) -> Result<Option<Notice>, ErrorCode> {
    let leads = serde_json::to_string(&policy.stall_leads).map_err(|_| ErrorCode::Storage)?;
    db.query_row(
        &format!(
            "SELECT n.id,coalesce(bound.address,l.value),n.session_id,n.generation,n.reason,n.last_activity,n.attempts
           FROM teammate_stalls n JOIN sessions s ON s.id=n.session_id AND s.generation=n.generation
           LEFT JOIN stall_lead_bindings bound ON bound.session_id=n.session_id AND bound.generation=n.generation
           LEFT JOIN json_each(?2) l ON l.key=s.team_id
           LEFT JOIN stall_notice_reason_budget b ON b.session_id=n.session_id AND b.reason=n.reason
          WHERE n.attempted IS NULL AND n.next_attempt<=?1 AND n.attempts<?3
            AND coalesce(bound.address,l.value) IS NOT NULL
            AND (n.attempts>0 OR coalesce(b.started,0)<?4)
            AND (n.reason<>'process_exit' OR n.recorded_at>=?5) AND {CURRENT}
          ORDER BY n.next_attempt,n.rowid LIMIT 1",
        ),
        params![
            now,
            leads,
            policy.stall_notice_limits.attempts,
            policy.stall_notice_limits.per_session,
            now.saturating_sub(i64::from(policy.stall_notice_limits.retention_days) * 86_400)
        ],
        |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
            ))
        },
    )
    .optional()
    .map_err(journal::metadata_error)
}

#[cfg(test)]
pub(crate) fn notify_one(
    service: &crate::control::ControlService,
    send: &mut impl FnMut(&str, &str, &str) -> bool,
) -> Result<(), ErrorCode> {
    notify_one_at(service, crate::runtime_process::unix_now()?, send)
}

#[cfg(test)]
pub(crate) fn notify_one_at(
    service: &crate::control::ControlService,
    now: i64,
    send: &mut impl FnMut(&str, &str, &str) -> bool,
) -> Result<(), ErrorCode> {
    notify_one_at_with_liveness(service, now, &mut |_| None, send)
}

pub(crate) fn notify_one_at_with_liveness(
    service: &crate::control::ControlService,
    now: i64,
    is_live: &mut impl FnMut(&str) -> Option<bool>,
    send: &mut impl FnMut(&str, &str, &str) -> bool,
) -> Result<(), ErrorCode> {
    // Commit the attempt before submission so a crash cannot reset its retry count.
    let (id, lead, bound, session, generation, reason, at, attempt, max_attempts) = {
        let mut journal = service.journal.lock().map_err(|_| ErrorCode::Storage)?;
        let tx = journal
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(journal::metadata_error)?;
        let policy = journal::config(&tx)?;
        let Some((id, lead, session, generation, reason, at, attempts)) =
            next_notice(&tx, &policy, now)?
        else {
            return Ok(());
        };
        if attempts == 0 {
            tx.execute(
                "INSERT INTO stall_notice_reason_budget VALUES(?1,?2,1)
                   ON CONFLICT(session_id,reason) DO UPDATE SET started=started+1",
                [&session, &reason],
            )
            .map_err(journal::metadata_error)?;
        }
        let attempt = attempts + 1;
        let backoff = 5_i64 << attempts.min(5);
        tx.execute(
            "UPDATE teammate_stalls SET lead=?1,attempts=?2,next_attempt=?3 WHERE id=?4",
            params![lead, attempt, now.saturating_add(backoff), id],
        )
        .map_err(journal::metadata_error)?;
        let leads = serde_json::to_string(&policy.stall_leads).map_err(|_| ErrorCode::Storage)?;
        let current_lead: Option<(String, bool)> = tx
            .query_row(
                &format!(
                    "SELECT coalesce(bound.address,l.value),bound.address IS NOT NULL FROM teammate_stalls n
               JOIN sessions s ON s.id=n.session_id AND s.generation=n.generation
               LEFT JOIN stall_lead_bindings bound ON bound.session_id=n.session_id AND bound.generation=n.generation
               LEFT JOIN json_each(?2) l ON l.key=s.team_id
              WHERE n.id=?3 AND n.attempted IS NULL AND n.attempts<=?4
                AND coalesce(bound.address,l.value) IS NOT NULL AND {CURRENT}"
                ),
                params![now, leads, id, policy.stall_notice_limits.attempts],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(journal::metadata_error)?;
        tx.commit().map_err(journal::metadata_error)?;
        let Some((lead, bound)) = current_lead else {
            return Ok(());
        };
        (
            id,
            lead,
            bound,
            session,
            generation,
            reason,
            at,
            attempt,
            policy.stall_notice_limits.attempts,
        )
    };

    // Perform network/liveness I/O outside both the journal mutex and any SQLite transaction.
    let key = serde_json::to_vec(&("executor-stall-destination-v1", &id, &lead))
        .map_err(|_| ErrorCode::Storage)?;
    let liveness = if bound { is_live(&lead) } else { Some(true) };
    let sent = liveness == Some(true)
        && send(
            &lead,
            &format!(
                "Executor attention: {session}#{generation} · {reason} · last activity {at}. See Mission Control."
            ),
            &hex::encode(Sha256::digest(key)),
        );
    let attempted = match liveness {
        Some(false) => Some(NOTICE_SUPPRESSED),
        _ => (sent || attempt >= max_attempts).then_some(i64::from(sent)),
    };

    let mut journal = service.journal.lock().map_err(|_| ErrorCode::Storage)?;
    let tx = journal
        .db
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(journal::metadata_error)?;
    tx.execute(
        "UPDATE teammate_stalls SET lead=?1,attempted=?2 WHERE id=?3 AND attempted IS NULL",
        params![lead, attempted, id],
    )
    .map_err(journal::metadata_error)?;
    tx.commit().map_err(journal::metadata_error)
}

pub(crate) fn run_notices(
    service: std::sync::Arc<crate::control::ControlService>,
    bus: crate::content::BusConfig,
    stop: &'static std::sync::atomic::AtomicBool,
) {
    let Ok(mut options) = bus.client_options() else {
        return;
    };
    options.service = "executor-stall-notices".into();
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return;
    };
    use std::time::{Duration, Instant};

    const NOTICE_SEND_TIMEOUT: Duration = Duration::from_secs(5);
    let mut retry_at = Instant::now();
    let mut refused_backoff =
        crate::content::RetryBackoff::new(Duration::from_secs(5), Duration::from_secs(60));
    let mut transport_backoff =
        crate::content::RetryBackoff::new(Duration::from_millis(250), Duration::from_secs(30));
    while !stop.load(std::sync::atomic::Ordering::Acquire) {
        if Instant::now() < retry_at {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        }
        let pending = service
            .journal
            .lock()
            .ok()
            .and_then(|journal| {
                let policy = journal::config(&journal.db).ok()?;
                let now = crate::runtime_process::unix_now().ok()?;
                next_notice(&journal.db, &policy, now).ok().flatten()
            })
            .is_some();
        if !pending {
            std::thread::sleep(Duration::from_secs(1));
            continue;
        }
        match runtime.block_on(xmsg::client::RegisteredService::register(options.clone())) {
            Ok(client) => {
                set_registration_refused(&service, false);
                refused_backoff.reset();
                transport_backoff.reset();
                while !stop.load(std::sync::atomic::Ordering::Acquire) && client.health().is_ok() {
                    let mut send_timed_out = false;
                    if let Ok(now) = crate::runtime_process::unix_now() {
                        let _ = notify_one_at_with_liveness(
                            &service,
                            now,
                            &mut |address| {
                                if address
                                    .rsplit_once('@')
                                    .is_none_or(|(_, node)| node != bus.node)
                                {
                                    return Some(false);
                                }
                                let listed = runtime
                                    .block_on(async {
                                        tokio::time::timeout(
                                            Duration::from_millis(500),
                                            client.list(xmsg::client::ListQuery {
                                                node: Some(bus.node.clone()),
                                                status: Some("live".into()),
                                                limit: Some(500),
                                                ..Default::default()
                                            }),
                                        )
                                        .await
                                    })
                                    .ok()?
                                    .ok()?;
                                if listed.recipients.iter().any(|row| row.address == address) {
                                    Some(true)
                                } else if listed.truncated {
                                    None
                                } else {
                                    Some(false)
                                }
                            },
                            &mut |to, text, key| match send_notice_with_timeout(
                                &runtime,
                                &client,
                                to,
                                text,
                                key,
                                NOTICE_SEND_TIMEOUT,
                            ) {
                                Ok(()) => true,
                                Err(timed_out) => {
                                    send_timed_out = timed_out;
                                    false
                                }
                            },
                        );
                    }
                    if send_timed_out {
                        break;
                    }
                    std::thread::sleep(Duration::from_secs(1));
                }
                if client.health().is_err() {
                    retry_at = Instant::now() + transport_backoff.next_delay();
                }
            }
            Err(xmsg::client::ClientError::Refused { .. }) => {
                if set_registration_refused(&service, true) {
                    eprintln!("xmsg-executor: stall notice registration refused; check --svc-exe executor-stall-notices");
                }
                retry_at = Instant::now() + refused_backoff.next_delay();
            }
            Err(_) => {
                retry_at = Instant::now() + transport_backoff.next_delay();
            }
        }
    }
}

pub(crate) fn send_notice_with_timeout(
    runtime: &tokio::runtime::Runtime,
    client: &xmsg::client::RegisteredService,
    to: &str,
    text: &str,
    key: &str,
    deadline: std::time::Duration,
) -> Result<(), bool> {
    match runtime
        .block_on(async { tokio::time::timeout(deadline, client.send(to, text, Some(key))).await })
    {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(_)) => Err(false),
        Err(_) => Err(true),
    }
}

fn set_registration_refused(service: &crate::control::ControlService, refused: bool) -> bool {
    service
        .journal
        .lock()
        .ok()
        .and_then(|journal| {
            journal.db.execute(
            "UPDATE stall_notice_registration SET refused=?1 WHERE singleton=1 AND refused<>?1",
            [refused],
        ).ok()
        })
        .is_some_and(|changed| changed != 0)
}

#[cfg(test)]
mod daemon_recovery_tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;

    #[test]
    fn notice_send_times_out_on_half_open_socket_and_retries_same_key() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let reg_sock = dir.path().join("register.sock");
        let agent_sock = dir.path().join("agent.sock");

        let reg_listener = UnixListener::bind(&reg_sock).unwrap();
        std::fs::set_permissions(&reg_sock, std::fs::Permissions::from_mode(0o600)).unwrap();
        let reg_handle = std::thread::spawn(move || {
            let (mut s, _) = reg_listener.accept().unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut line = String::new();
            let _ = r.read_line(&mut line);
            let _ = s.write_all(
                b"{\"status\":\"ok\",\"address\":\"executor-stall-notices@n1\",\"node\":\"n1\"}\n",
            );
            let _ = s.flush();
            s
        });

        // First agent.sock accepts send and holds it open without replying (half-open).
        let agent_listener = UnixListener::bind(&agent_sock).unwrap();
        std::fs::set_permissions(&agent_sock, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (hold_tx, hold_rx) = std::sync::mpsc::channel();
        let agent_handle = std::thread::spawn(move || {
            let (s1, _) = agent_listener.accept().unwrap();
            let mut r1 = BufReader::new(s1.try_clone().unwrap());
            let mut line1 = String::new();
            let _ = r1.read_line(&mut line1);
            // Wait until test observes timeout before dropping held socket.
            let _ = hold_rx.recv();
            drop(s1);
            // Second attempt gets a real reply and captures the idempotency_key.
            let (mut s2, _) = agent_listener.accept().unwrap();
            let mut r2 = BufReader::new(s2.try_clone().unwrap());
            let mut line2 = String::new();
            let _ = r2.read_line(&mut line2);
            let req: serde_json::Value = serde_json::from_str(&line2).unwrap();
            let _ = s2.write_all(
                b"{\"status\":\"ok\",\"message_id\":\"m1\",\"address\":\"lead@n1\",\"outcome\":\"delivered\"}\n",
            );
            let _ = s2.flush();
            req["idempotency_key"].as_str().unwrap().to_owned()
        });

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut opts = crate::content::BusConfig {
            node: "n1".into(),
            register_socket: reg_sock,
            agent_socket: agent_sock,
            xmsg_executable: None,
            list_socket: None,
            auto_input: false,
        }
        .client_options()
        .unwrap();
        opts.service = "executor-stall-notices".into();
        let client = rt
            .block_on(xmsg::client::RegisteredService::register(opts))
            .unwrap();
        let _reg_conn = reg_handle.join().unwrap();

        let err = send_notice_with_timeout(
            &rt,
            &client,
            "lead@n1",
            "stall notice",
            "stall-key-1",
            std::time::Duration::from_millis(50),
        )
        .unwrap_err();
        assert!(err, "half-open socket must hit send deadline");
        let _ = hold_tx.send(());

        send_notice_with_timeout(
            &rt,
            &client,
            "lead@n1",
            "stall notice",
            "stall-key-1",
            std::time::Duration::from_secs(2),
        )
        .unwrap();
        let seen_key = agent_handle.join().unwrap();
        assert_eq!(seen_key, "stall-key-1");
    }
}
