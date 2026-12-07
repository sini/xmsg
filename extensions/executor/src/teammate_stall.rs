use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};

use crate::{control::ErrorCode, execution::ExecutionIdentity, journal};

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    ProviderRefusal,
    AwaitingApproval,
    ProcessExit,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stall {
    pub reason: Reason,
    pub last_activity: i64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub notice_registration_refused: bool,
}

impl Reason {
    fn code(self) -> &'static str {
        match self {
            Self::ProviderRefusal => "provider_refusal",
            Self::AwaitingApproval => "awaiting_approval",
            Self::ProcessExit => "process_exit",
        }
    }
}

pub(crate) fn initialize(db: &Connection) -> Result<(), ErrorCode> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS teammate_stalls(
            id TEXT PRIMARY KEY, session_id TEXT NOT NULL, generation INTEGER NOT NULL,
            reason TEXT NOT NULL, last_activity INTEGER NOT NULL,
            lead TEXT, attempted INTEGER);
         CREATE INDEX IF NOT EXISTS teammate_stalls_session
            ON teammate_stalls(session_id,generation,reason);
         CREATE INDEX IF NOT EXISTS teammate_stalls_pending
            ON teammate_stalls(last_activity) WHERE lead IS NOT NULL AND attempted IS NULL;
         CREATE TABLE IF NOT EXISTS stall_notice_registration(
            singleton INTEGER PRIMARY KEY CHECK(singleton=1), refused INTEGER NOT NULL);
         INSERT OR IGNORE INTO stall_notice_registration VALUES(1,0);",
    )
    .map_err(journal::metadata_error)
}

pub(crate) fn record(
    db: &Connection,
    identity: &ExecutionIdentity,
    reason: Reason,
    event: &str,
    last_activity: i64,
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
    db.execute(
        "INSERT OR IGNORE INTO teammate_stalls VALUES (?1,?2,?3,?4,?5,?6,NULL)",
        params![
            hex::encode(Sha256::digest(key)),
            identity.session_id,
            i64::try_from(identity.generation).map_err(|_| ErrorCode::Storage)?,
            reason.code(),
            last_activity,
            lead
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
) -> Result<Option<Stall>, ErrorCode> {
    db.query_row(
        "SELECT last_activity, lead IS NOT NULL AND attempted IS NULL
             AND (SELECT refused FROM stall_notice_registration WHERE singleton=1)
         FROM teammate_stalls
         WHERE session_id=?1 AND generation=?2 AND reason=?3 ORDER BY rowid DESC LIMIT 1",
        params![session, generation, reason.code()],
        |r| {
            Ok(Stall {
                reason,
                last_activity: r.get(0)?,
                notice_registration_refused: r.get(1)?,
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
    record(db, id, Reason::ProcessExit, "exit", at.unwrap_or(now))
}

pub(crate) fn notify_one(
    service: &crate::control::ControlService,
    send: &mut impl FnMut(&str, &str, &str) -> bool,
) -> Result<(), ErrorCode> {
    let notice = {
        let journal = service.journal.lock().map_err(|_| ErrorCode::Storage)?;
        journal.db.query_row(
            "SELECT n.id,n.lead,n.session_id,n.generation,n.reason,n.last_activity,s.team_id
             FROM teammate_stalls n JOIN sessions s ON s.id=n.session_id
             WHERE n.lead IS NOT NULL AND n.attempted IS NULL AND s.generation=n.generation ORDER BY n.last_activity,n.rowid LIMIT 1",
            [],
            |r| Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,
                r.get::<_,i64>(3)?,r.get::<_,String>(4)?,r.get::<_,i64>(5)?,r.get::<_,String>(6)?)),
        ).optional().map_err(journal::metadata_error)?
    };
    let Some((key, lead, session, generation, reason, at, team)) = notice else {
        return Ok(());
    };
    let allowed = {
        let journal = service.journal.lock().map_err(|_| ErrorCode::Storage)?;
        journal::config(&journal.db)?.stall_leads.get(&team) == Some(&lead)
    };
    let sent = allowed && send(&lead, &format!(
        "Executor attention: {session}#{generation} · {reason} · last activity {at}. See Mission Control."
    ), &key);
    let journal = service.journal.lock().map_err(|_| ErrorCode::Storage)?;
    journal
        .db
        .execute(
            "UPDATE teammate_stalls SET attempted=?1 WHERE id=?2 AND attempted IS NULL",
            params![sent, key],
        )
        .map_err(journal::metadata_error)?;
    Ok(())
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

    let mut retry_at = Instant::now();
    let mut backoff = Duration::from_secs(5);
    while !stop.load(std::sync::atomic::Ordering::Acquire) {
        if Instant::now() < retry_at {
            std::thread::sleep(Duration::from_secs(1));
            continue;
        }
        let pending = service
            .journal
            .lock()
            .ok()
            .and_then(|journal| {
                journal
                    .db
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM teammate_stalls n JOIN sessions s
                 ON s.id=n.session_id AND s.generation=n.generation
                 WHERE n.lead IS NOT NULL AND n.attempted IS NULL)",
                        [],
                        |r| r.get::<_, bool>(0),
                    )
                    .ok()
            })
            .unwrap_or(false);
        if !pending {
            std::thread::sleep(std::time::Duration::from_secs(1));
            continue;
        }
        match runtime.block_on(xmsg::client::RegisteredService::register(options.clone())) {
            Ok(client) => {
                set_registration_refused(&service, false);
                backoff = Duration::from_secs(5);
                while !stop.load(std::sync::atomic::Ordering::Acquire) && client.health().is_ok() {
                    let _ = notify_one(&service, &mut |to, text, key| {
                        runtime.block_on(client.send(to, text, Some(key))).is_ok()
                    });
                    std::thread::sleep(Duration::from_secs(1));
                }
            }
            Err(xmsg::client::ClientError::Refused { .. }) => {
                if set_registration_refused(&service, true) {
                    eprintln!("xmsg-executor: stall notice registration refused; check --svc-exe executor-stall-notices");
                }
                retry_at = Instant::now() + backoff;
                backoff = (backoff * 2).min(Duration::from_secs(60));
            }
            Err(_) => {}
        }
        std::thread::sleep(Duration::from_secs(1));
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
