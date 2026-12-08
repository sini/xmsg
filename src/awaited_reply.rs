use std::sync::Arc;
use std::time::{Duration, Instant};

use rusqlite::{params, Connection};
use time::OffsetDateTime;

use crate::codex;
use crate::codex::transcript::{EventKind, Reader};
use crate::http::{AppState, ResolvedTarget};

fn millis(timestamp: OffsetDateTime) -> i64 {
    (timestamp.unix_timestamp_nanos() / 1_000_000) as i64
}

pub(crate) fn open(db: &Connection, message_id: &str) -> rusqlite::Result<()> {
    db.execute(
        "INSERT OR IGNORE INTO awaited_replies (message_id, opened_at_ms) VALUES (?1, ?2)",
        params![message_id, millis(OffsetDateTime::now_utc())],
    )?;
    Ok(())
}

pub(crate) fn is_open(db: &Connection, message_id: &str) -> rusqlite::Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM awaited_replies WHERE message_id = ?1 AND closed = 0)",
        [message_id],
        |row| row.get(0),
    )
}

pub(crate) fn complete(
    db: &Connection,
    parent_id: &str,
    replier_harness: &str,
    replier_session: &str,
) -> rusqlite::Result<()> {
    db.execute(
        "WITH RECURSIVE ancestry(id) AS (
            SELECT ?1
            UNION
            SELECT r.message_id FROM replies r JOIN ancestry a ON r.pushed_message_id = a.id
         )
         UPDATE awaited_replies SET closed = 1
         WHERE closed = 0 AND message_id IN (
             SELECT m.id FROM ancestry a JOIN messages m ON m.id = a.id
             WHERE m.recipient_harness = ?2 AND m.session_id = ?3
                AND (m.return_harness <> ?2 OR m.return_session_id <> ?3)
         )",
        params![parent_id, replier_harness, replier_session],
    )?;
    Ok(())
}

pub(crate) fn release_awaited(
    db: &Connection,
    message_id: &str,
    sender_harness: &str,
    sender_session: &str,
) -> rusqlite::Result<bool> {
    let matched = db.execute(
        "UPDATE awaited_replies SET closed = 1 WHERE message_id = ?1 AND EXISTS (
            SELECT 1 FROM messages WHERE id = ?1
                AND return_harness = ?2 AND return_session_id = ?3 AND return_host = ''
         )",
        params![message_id, sender_harness, sender_session],
    )?;
    Ok(matched != 0)
}

pub(crate) fn note_stop(
    db: &Connection,
    root: &str,
    generation: u64,
    turn_id: &str,
) -> rusqlite::Result<()> {
    db.execute(
        "UPDATE awaited_replies SET stop_generation = ?2, stop_turn_id = ?3
         WHERE closed = 0 AND message_id IN (
             SELECT id FROM messages WHERE session_id = ?1 AND recipient_harness = 'codex'
         )",
        params![root, generation as i64, turn_id],
    )?;
    Ok(())
}

pub(crate) fn note_prompt(db: &Connection, root: &str) -> rusqlite::Result<()> {
    db.execute(
        "UPDATE awaited_replies SET last_prompt_ms = ?2, stop_generation = NULL, stop_turn_id = NULL
         WHERE closed = 0 AND message_id IN (
             SELECT id FROM messages WHERE session_id = ?1 AND recipient_harness = 'codex'
         )",
        params![root, millis(OffsetDateTime::now_utc())],
    )?;
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Assignment {
    id: String,
    root: String,
    generation: u64,
    sender_harness: String,
    sender_id: String,
    opened_ms: i64,
    stop_turn_id: Option<String>,
}

const ELIGIBLE: &str = "
    SELECT m.id, m.session_id, c.generation, m.return_harness AS sender_harness, m.return_session_id AS sender_id,
           max(a.opened_at_ms, a.delivered_at_ms, coalesce(a.last_prompt_ms, 0), c.registered_at * 1000) AS after_ms, CASE WHEN a.stop_generation = c.generation THEN a.stop_turn_id END AS stop_turn_id
      FROM awaited_replies a
      JOIN messages m ON m.id = a.message_id
      JOIN codex_roots c ON c.root_id = m.session_id
     WHERE a.closed = 0 AND a.delivered_at_ms IS NOT NULL AND m.recipient_harness = 'codex' AND m.outcome = 'delivered'
       AND m.return_host = '' AND m.return_harness IS NOT NULL AND m.return_session_id IS NOT NULL
       AND c.active = 1 AND c.revoked = 0
       AND NOT EXISTS (
           SELECT 1 FROM awaited_reply_notices n WHERE n.message_id = m.id AND n.generation = c.generation
       )
       AND NOT EXISTS (
           SELECT 1 FROM executor_launch_tags e WHERE e.address = m.session_id AND e.harness = 'codex'
               AND e.registration = ('codex:' || c.generation)
       )
       AND NOT EXISTS (
           SELECT 1 FROM codex_handoff h WHERE h.root_id = c.root_id
               AND h.root_generation = c.generation AND h.state = 'inflight'
       )";

fn eligible(db: &Connection, after: &str) -> rusqlite::Result<Vec<Assignment>> {
    let mut statement = db.prepare(&format!("{ELIGIBLE} AND m.id > ?1 ORDER BY m.id LIMIT 8"))?;
    let rows = statement.query_map([after], |row| {
        Ok(Assignment {
            id: row.get(0)?,
            root: row.get(1)?,
            generation: row.get::<_, i64>(2)? as u64,
            sender_harness: row.get(3)?,
            sender_id: row.get(4)?,
            opened_ms: row.get(5)?,
            stop_turn_id: row.get(6)?,
        })
    })?;
    rows.collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Boundary {
    completed_ms: i64,
    error: bool,
}

fn current_boundary(state: &AppState, assignment: &Assignment) -> Option<Boundary> {
    let runtime = codex::for_state(state);
    let runtime = runtime.lock().ok()?;
    if runtime.store.transcript_generation(&assignment.root) != Some(assignment.generation) {
        return None;
    }
    let since = runtime
        .store
        .transcript_registered_at_ms(&assignment.root)?;
    let after_ms = assignment.opened_ms.max(since);
    let config = &runtime.config;

    let mut reader = Reader::default();
    let mut cursor = None;
    let mut terminal = None;
    for _ in 0..32 {
        let page = reader
            .read_turn_events(&runtime.store, config, &assignment.root, cursor.as_deref())
            .ok()?;
        if page.incomplete_tail || page.malformed_records != 0 || page.oversized_records != 0 {
            return None;
        }
        for event in page.events {
            let timestamp = event.timestamp.as_deref().and_then(|timestamp| {
                OffsetDateTime::parse(timestamp, &time::format_description::well_known::Rfc3339)
                    .ok()
                    .map(millis)
            });
            match event.kind {
                EventKind::TurnStarted | EventKind::TurnAborted => terminal = None,
                EventKind::TurnCompleted { error, turn_id } => {
                    terminal = timestamp
                        .filter(|completed_ms| *completed_ms > after_ms)
                        .filter(|_| {
                            error
                                || turn_id.as_ref().is_some_and(|turn| {
                                    assignment.stop_turn_id.as_ref() == Some(turn)
                                })
                        })
                        .map(|completed_ms| Boundary {
                            completed_ms,
                            error,
                        });
                }
                _ => {}
            }
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            return terminal;
        }
    }
    None
}

fn claim(db: &Connection, assignment: &Assignment) -> rusqlite::Result<bool> {
    let changed = db.execute(
        &format!(
            "INSERT OR IGNORE INTO awaited_reply_notices (message_id, generation, outcome)
             SELECT eligible.id, eligible.generation, 'attempted' FROM ({ELIGIBLE}) AS eligible
             WHERE eligible.id = ?1 AND eligible.generation = ?2
               AND eligible.sender_harness = ?3 AND eligible.sender_id = ?4
               AND eligible.stop_turn_id IS ?5 AND eligible.after_ms = ?6"
        ),
        params![
            assignment.id,
            assignment.generation as i64,
            assignment.sender_harness,
            assignment.sender_id,
            assignment.stop_turn_id,
            assignment.opened_ms,
        ],
    )?;
    Ok(changed == 1)
}

fn try_claim(state: &AppState, assignment: &Assignment) -> bool {
    let runtime = codex::for_state(state);
    let Ok(runtime) = runtime.try_lock() else {
        return false;
    };
    if runtime.store.transcript_generation(&assignment.root) != Some(assignment.generation) {
        return false;
    }
    let Ok(db) = state.db.try_lock() else {
        return false;
    };
    claim(&db, assignment).unwrap_or(false)
}

async fn deliver(
    state: &AppState,
    assignment: &Assignment,
    idle: Boundary,
    target: ResolvedTarget,
) {
    let notice_id = format!("awaited-reply-{}-{}", assignment.id, assignment.generation);
    let body = format!(
        "Awaited reply to {} remains open. {}@{} has been idle since {}.",
        assignment.id,
        assignment.root,
        state.node_name,
        crate::storage::utc_rfc3339(idle.completed_ms / 1000),
    );
    let outcome = match tokio::time::timeout(
        Duration::from_secs(5),
        crate::surface::deliver_awaited_notice(
            &state.local(),
            &target,
            &notice_id,
            &body,
            &state.node_name,
            &assignment.id,
        ),
    )
    .await
    {
        Ok(Ok((_, _, outcome))) => outcome,
        Ok(Err(_)) => "failed",
        Err(_) => "unknown",
    };
    if let Ok(db) = state.db.lock() {
        let _ = db.execute(
            "UPDATE awaited_reply_notices SET outcome = ?3 WHERE message_id = ?1 AND generation = ?2",
            params![assignment.id, assignment.generation as i64, outcome],
        );
    }
}

struct Observation {
    generation: u64,
    boundary: Boundary,
    first_seen: Instant,
    last_seen: Instant,
}

impl Observation {
    fn new(generation: u64, boundary: Boundary, now: Instant) -> Self {
        Self {
            generation,
            boundary,
            first_seen: now,
            last_seen: now,
        }
    }
}

/// Run one daemon-owned notice worker. Evidence and grace are scoped to this process.
pub async fn run(state: Arc<AppState>, grace: Duration) {
    run_worker(state, grace, |_| {}).await;
}

#[cfg(feature = "test-hooks")]
pub async fn run_with_release_hook_for_test(
    state: Arc<AppState>,
    grace: Duration,
    before_release: impl Fn(&str),
) {
    run_worker(state, grace, before_release).await;
}

async fn run_worker(state: Arc<AppState>, grace: Duration, before_release: impl Fn(&str)) {
    let mut cursor = String::new();
    let mut observations = std::collections::HashMap::<String, Observation>::new();
    let mut timer = tokio::time::interval(Duration::from_secs(2));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        timer.tick().await;
        let now = Instant::now();
        observations.retain(|_, observation| {
            now.duration_since(observation.last_seen)
                < grace.saturating_add(Duration::from_secs(60))
        });
        let assignments = state
            .db
            .lock()
            .ok()
            .and_then(|db| eligible(&db, &cursor).ok());
        let Some(assignments) = assignments else {
            continue;
        };
        if assignments.is_empty() {
            cursor.clear();
        }
        for assignment in assignments {
            cursor.clone_from(&assignment.id);
            let read = {
                let state = state.clone();
                let assignment = assignment.clone();
                tokio::task::spawn_blocking(move || current_boundary(&state, &assignment))
            };
            let Ok(Some(idle)) = read.await else {
                observations.remove(&assignment.id);
                continue;
            };
            if observations.len() >= 2048 && !observations.contains_key(&assignment.id) {
                continue;
            }
            let observation = observations
                .entry(assignment.id.clone())
                .or_insert_with(|| Observation::new(assignment.generation, idle, now));
            if (observation.generation, observation.boundary) != (assignment.generation, idle) {
                *observation = Observation::new(assignment.generation, idle, now);
            }
            observation.last_seen = now;
            if now.duration_since(observation.first_seen) < grace {
                continue;
            }
            let target = crate::http::resolve_target_session(&state, &assignment.sender_id).await;
            before_release(&assignment.id);
            let state_for_read = state.clone();
            let assignment_for_read = assignment.clone();
            let still_idle = tokio::task::spawn_blocking(move || {
                current_boundary(&state_for_read, &assignment_for_read)
            })
            .await
            .ok()
            .flatten()
                == Some(idle);
            let claimed = still_idle && try_claim(&state, &assignment);
            if claimed {
                observations.remove(&assignment.id);
                if let Ok(target) = target {
                    if target.session().session_id == assignment.sender_id
                        && target.recipient_harness() == assignment.sender_harness
                    {
                        deliver(&state, &assignment, idle, target).await;
                        continue;
                    }
                }
                if let Ok(db) = state.db.lock() {
                    let _ = db.execute(
                        "UPDATE awaited_reply_notices SET outcome='unreachable' WHERE message_id=?1 AND generation=?2",
                        params![assignment.id, assignment.generation as i64],
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn delivered_assignment() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        crate::storage::init_db(&db).unwrap();
        db.execute_batch(
            "INSERT INTO codex_roots
                 (root_id, codex_home, owner_pid, owner_starttime, generation, label, registered_at)
             VALUES ('worker', '/scratch', 123, '456', 1, 'worker', 1);
             INSERT INTO messages
                 (id, created_at, session_id, from_name, bytes, outcome, recipient_harness,
                  return_harness, return_session_id, thread_id)
             VALUES ('brief', 1, 'worker', 'sender', 1, 'queued', 'codex', 'codex', 'lead', 'brief');",
        ).unwrap();
        open(&db, "brief").unwrap();
        db.execute(
            "UPDATE messages SET outcome = 'delivered' WHERE id = 'brief'",
            [],
        )
        .unwrap();
        db
    }

    #[test]
    fn recipient_completion_follows_ancestry_and_sender_cannot_close() {
        let db = delivered_assignment();
        db.execute_batch(
            "INSERT INTO messages
                 (id, created_at, session_id, from_name, bytes, outcome, recipient_harness,
                  return_harness, return_session_id, thread_id)
             VALUES ('plan-id', 2, 'lead', 'worker', 1, 'delivered', 'codex', 'codex', 'worker', 'brief');
             INSERT INTO replies (message_id, created_at, replier_session_id, text, pushed_message_id)
             VALUES ('brief', 2, 'worker', 'plan', 'plan-id'),
                    ('plan-id', 3, 'lead', 'follow-up', 'follow-up-id')",
        ).unwrap();
        complete(&db, "follow-up-id", "codex", "lead").unwrap();
        complete(&db, "follow-up-id", "claude", "worker").unwrap();
        complete(&db, "unrelated", "codex", "worker").unwrap();
        assert_eq!(eligible(&db, "").unwrap().len(), 1);
        complete(&db, "follow-up-id", "codex", "worker").unwrap();
        assert!(eligible(&db, "").unwrap().is_empty());
    }

    #[test]
    fn claim_rechecks_generation_release_and_activity() {
        let db = delivered_assignment();
        let chosen = eligible(&db, "").unwrap().pop().unwrap();
        assert!(!release_awaited(&db, "brief", "codex", "worker").unwrap());
        db.execute(
            "UPDATE codex_roots SET generation=2 WHERE root_id='worker'",
            [],
        )
        .unwrap();
        assert!(!claim(&db, &chosen).unwrap());
        let chosen = eligible(&db, "").unwrap().pop().unwrap();
        db.execute(
            "UPDATE awaited_replies SET last_prompt_ms = opened_at_ms+10000",
            [],
        )
        .unwrap();
        assert!(!claim(&db, &chosen).unwrap());
        let chosen = eligible(&db, "").unwrap().pop().unwrap();
        db.execute_batch(
            "INSERT INTO codex_handoff VALUES ('next', 'worker', 2, 'hook', 'inflight', 1)",
        )
        .unwrap();
        assert!(!claim(&db, &chosen).unwrap());
        db.execute("DELETE FROM codex_handoff", []).unwrap();
        assert!(release_awaited(&db, "brief", "codex", "lead").unwrap());
        assert!(!claim(&db, &chosen).unwrap());
    }

    #[test]
    fn notices_are_once_per_generation_and_managed_roots_are_excluded() {
        let db = delivered_assignment();
        let chosen = eligible(&db, "").unwrap().pop().unwrap();
        db.execute_batch(
            "INSERT INTO executor_launch_tags VALUES ('nonce', 'worker', 'codex', 'codex:1')",
        )
        .unwrap();
        assert!(!claim(&db, &chosen).unwrap());
        db.execute("DELETE FROM executor_launch_tags", []).unwrap();
        assert!(claim(&db, &chosen).unwrap());
        assert!(!claim(&db, &chosen).unwrap());
        db.execute(
            "UPDATE codex_roots SET generation=2 WHERE root_id='worker'",
            [],
        )
        .unwrap();
        let next = eligible(&db, "").unwrap().pop().unwrap();
        assert!(claim(&db, &next).unwrap());
        db.execute("DELETE FROM messages WHERE id='brief'", [])
            .unwrap();
        for table in ["awaited_replies", "awaited_reply_notices"] {
            assert_eq!(
                db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r
                    .get::<_, i64>(0))
                    .unwrap(),
                0
            );
        }
    }
}
