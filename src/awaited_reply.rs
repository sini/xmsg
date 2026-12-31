use std::sync::Arc;
use std::time::{Duration, Instant};

use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};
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
    complete_registered(db, parent_id, replier_harness, replier_session, "", None)
}

pub(crate) fn complete_registered(
    db: &Connection,
    parent_id: &str,
    replier_harness: &str,
    replier_session: &str,
    reply_id: &str,
    registration: Option<&str>,
) -> rusqlite::Result<()> {
    let mut statement = db.prepare(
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
                AND (m.return_host = '' OR EXISTS (
                    SELECT 1 FROM awaited_bindings b WHERE b.message_id=m.id
                    AND b.node=m.return_host AND b.recipient=m.session_id
                    AND b.registration=?4 AND b.terminal='open' AND ?5<>''
                ))
         ) RETURNING message_id",
    )?;
    let closed = statement
        .query_map(
            params![
                parent_id,
                replier_harness,
                replier_session,
                registration,
                reply_id
            ],
            |r| r.get::<_, String>(0),
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for root in closed {
        crate::awaited_stream::complete(db, &root, reply_id)?;
    }
    Ok(())
}

pub(crate) fn collect_continued_claude_candidates(
    db: &Connection,
    parent_id: &str,
    replier_session: &str,
) -> rusqlite::Result<Vec<(String, String)>> {
    let mut statement = db.prepare(
        "WITH RECURSIVE ancestry(id) AS (
            SELECT ?1
            UNION
            SELECT r.message_id FROM replies r JOIN ancestry a ON r.pushed_message_id = a.id
         )
         SELECT m.id, m.session_id
         FROM ancestry a
         JOIN messages m ON m.id = a.id
         JOIN awaited_replies w ON w.message_id = m.id
         WHERE w.closed = 0
           AND m.recipient_harness = 'claude'
           AND m.session_id <> ?2
           AND (m.return_harness <> 'claude' OR m.return_session_id <> ?2)",
    )?;
    let rows = statement
        .query_map(params![parent_id, replier_session], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>();
    rows
}

pub(crate) fn close_continued_claude_candidates(
    db: &Connection,
    roots: &[String],
    reply_id: &str,
) -> rusqlite::Result<()> {
    for root in roots {
        let changed = db.execute(
            "UPDATE awaited_replies SET closed = 1 WHERE message_id = ?1 AND closed = 0",
            params![root],
        )?;
        if changed > 0 {
            crate::awaited_stream::complete(db, root, reply_id)?;
        }
    }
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
             SELECT id FROM messages WHERE session_id = ?1 AND recipient_harness IN ('codex', 'claude')
         )",
        params![root, millis(OffsetDateTime::now_utc())],
    )?;
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Assignment {
    id: String,
    recipient_harness: String,
    root: String,
    generation: u64,
    registration: String,
    sender_harness: String,
    sender_id: String,
    opened_ms: i64,
    stop_turn_id: Option<String>,
}

fn reg_generation(reg: &str) -> u64 {
    let digest = Sha256::digest(reg.as_bytes());
    let raw = u64::from_le_bytes(digest[..8].try_into().unwrap());
    (raw & (i64::MAX as u64)).max(1)
}

fn opaque(registration: &str) -> String {
    hex::encode(Sha256::digest(registration.as_bytes()))
}

fn claude_registration(
    db: &Connection,
    entry: &crate::registry::SessionFileEntry,
) -> Option<String> {
    let claim =
        crate::claim::get_active_claim_for_proc(db, entry.pid, &entry.proc_start).ok()??;
    (claim.address() == entry.session_id && !crate::claim::is_claim_uncertain(db, &claim).ok()?)
        .then(|| claim.reg())
}

pub(crate) fn watch_registration(
    local: &crate::surface::Local<'_>,
    db: &Connection,
    session: &crate::registry::Session,
) -> Option<String> {
    current_registration(local, db, session).map(|reg| opaque(&reg))
}

fn current_registration(
    local: &crate::surface::Local<'_>,
    db: &Connection,
    session: &crate::registry::Session,
) -> Option<String> {
    let id = &session.session_id;
    let proc_root = &local.agy_config.proc_root;
    let registration = match session.harness.as_str() {
        "claude" => {
            let entry = claude_live_entry(local.sessions_dirs, proc_root, id)?;
            if entry.pid != session.pid {
                return None;
            }
            claude_registration(db, &entry)?
        }
        "agy" => {
            let store = local.agy_store.try_read().ok()?;
            let info = store.get(id)?;
            if info.pid != session.pid
                || info.session_key != *id
                || info.reg.is_empty()
                || !info.has_credentials()
                || !crate::claim::is_uuid_shaped(&info.conversation_id)
                || !crate::agy::is_agy_session_alive(proc_root, info)
            {
                return None;
            }
            info.reg.clone()
        }
        "codex" => {
            let (generation,start):(i64,String)=db.query_row(
                "SELECT generation,owner_starttime FROM codex_roots WHERE root_id=?1 AND owner_pid=?2 AND active=1 AND revoked=0 AND restart_pending=0",
                params![id,session.pid],|r|Ok((r.get(0)?,r.get(1)?))
            ).ok()?;
            let generation = u64::try_from(generation).ok()?;
            if !crate::codex::observe_admitted_root(
                local.db,
                id,
                session.pid,
                &start,
                generation,
                Instant::now() + Duration::from_millis(100),
            )? {
                return None;
            }
            format!("codex:{generation}")
        }
        _ => return None,
    };
    Some(registration)
}

pub(crate) fn target_registration(
    local: &crate::surface::Local<'_>,
    db: &Connection,
    target: &ResolvedTarget,
) -> Option<String> {
    if target.is_parked() {
        return None;
    }
    let session = target.session();
    let raw = current_registration(local, db, session)?;
    match target {
        ResolvedTarget::Claude(_, _) => {
            if crate::activity::runtime_for_db(local.db)?
                .engine
                .try_lock()
                .ok()?
                .snapshot_activity()
                .status
                != crate::activity::ActivityStatus::Enabled
            {
                return None;
            }
        }
        ResolvedTarget::Agy(_) => {
            crate::harness_transcript::config_for_db(local.db)?.agy_conversations?;
        }
        ResolvedTarget::Codex(snapshot, _) if raw == format!("codex:{}", snapshot.generation) => {}
        _ => return None,
    };
    let managed:bool=db.query_row(
        "SELECT EXISTS(SELECT 1 FROM executor_launch_tags WHERE address=?1 AND harness=?2 AND registration=?3)",
        params![session.session_id,session.harness,raw],|r|r.get(0)
    ).ok()?;
    (!managed).then(|| opaque(&raw))
}

const ELIGIBLE: &str = "
    SELECT m.id, m.session_id, c.generation, m.return_harness AS sender_harness, m.return_session_id AS sender_id,
           max(a.opened_at_ms, a.delivered_at_ms, coalesce(a.last_prompt_ms, 0), c.registered_at * 1000) AS after_ms, CASE WHEN a.stop_generation = c.generation THEN a.stop_turn_id END AS stop_turn_id
      FROM awaited_replies a
      JOIN messages m ON m.id = a.message_id
      JOIN codex_roots c ON c.root_id = m.session_id
     WHERE a.closed = 0 AND a.delivered_at_ms IS NOT NULL AND m.recipient_harness = 'codex' AND m.outcome = 'delivered'
       AND m.return_harness IS NOT NULL AND m.return_session_id IS NOT NULL
       AND (m.return_host = '' OR (m.return_harness='fed' AND EXISTS (
           SELECT 1 FROM awaited_bindings b WHERE b.message_id=m.id AND b.node=m.return_host
             AND b.recipient=m.session_id AND b.terminal='open'
       )))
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

const ELIGIBLE_BY_HARNESS: &str = "
    SELECT m.id, m.session_id, m.return_harness, m.return_session_id,
           max(a.opened_at_ms, a.delivered_at_ms, coalesce(a.last_prompt_ms, 0)) AS after_ms
      FROM awaited_replies a
      JOIN messages m ON m.id = a.message_id
     WHERE a.closed = 0 AND a.delivered_at_ms IS NOT NULL AND m.recipient_harness = ?1 AND m.outcome = 'delivered'
       AND m.return_harness IS NOT NULL AND m.return_session_id IS NOT NULL
       AND (m.return_host = '' OR (m.return_harness='fed' AND EXISTS (
           SELECT 1 FROM awaited_bindings b WHERE b.message_id=m.id AND b.node=m.return_host
             AND b.recipient=m.session_id AND b.terminal='open'
       )))";

fn is_notice_or_executor_blocked(
    db: &Connection,
    id: &str,
    generation: u64,
    session_key: &str,
    harness: &str,
    registration: &str,
) -> Option<bool> {
    db.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM awaited_reply_notices WHERE message_id = ?1 AND generation = ?2
        ) OR EXISTS(
            SELECT 1 FROM executor_launch_tags WHERE address = ?3 AND harness = ?4 AND registration = ?5
        )",
        params![id, generation as i64, session_key, harness, registration],
        |row| row.get(0),
    )
    .ok()
}

fn claude_live_entry(
    sessions_dirs: &[std::path::PathBuf],
    proc_root: &std::path::Path,
    session_key: &str,
) -> Option<crate::registry::SessionFileEntry> {
    let sessions = crate::registry::read_session_entries(sessions_dirs);
    let mut matches = sessions.into_iter().filter(|s| s.session_id == session_key);
    let entry = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    if !crate::registry::is_pid_live_in(proc_root, entry.pid, &entry.proc_start) {
        return None;
    }
    Some(entry)
}

fn claude_assignment_eligible(
    db: &Connection,
    sessions_dirs: &[std::path::PathBuf],
    proc_root: &std::path::Path,
    (id, session_key, sender_harness, sender_id, base_after_ms): (&str, &str, &str, &str, i64),
) -> Option<Assignment> {
    let entry = claude_live_entry(sessions_dirs, proc_root, session_key)?;
    let registration = format!("claude:{}:{}", entry.pid, entry.proc_start);
    let generation = reg_generation(&registration);
    if is_notice_or_executor_blocked(db, id, generation, session_key, "claude", &registration)? {
        return None;
    }
    Some(Assignment {
        id: id.to_owned(),
        recipient_harness: "claude".to_owned(),
        root: session_key.to_owned(),
        generation,
        registration,
        sender_harness: sender_harness.to_owned(),
        sender_id: sender_id.to_owned(),
        opened_ms: base_after_ms.max(entry.started_at as i64),
        stop_turn_id: None,
    })
}

fn agy_assignment_eligible(
    db: &Connection,
    agy_store: &crate::agy::AgyStore,
    proc_root: &std::path::Path,
    (id, session_key, sender_harness, sender_id, base_after_ms): (&str, &str, &str, &str, i64),
) -> Option<Assignment> {
    let sessions = agy_store.read().ok()?;
    let info = sessions.get(session_key).filter(|info| {
        info.session_key == session_key
            && info.has_credentials()
            && crate::claim::is_uuid_shaped(&info.conversation_id)
            && crate::agy::is_agy_session_alive(proc_root, info)
    })?;
    let generation = reg_generation(&info.reg);
    let blocked: bool = db
        .query_row(
            "SELECT EXISTS(
                SELECT 1 FROM awaited_reply_notices WHERE message_id = ?1 AND generation = ?2
            ) OR EXISTS(
                SELECT 1 FROM executor_launch_tags WHERE address = ?3 AND harness = 'agy' AND registration = ?4
            )",
            params![id, generation as i64, session_key, info.reg],
            |row| row.get(0),
        )
        .ok()?;
    if blocked {
        return None;
    }
    Some(Assignment {
        id: id.to_owned(),
        recipient_harness: "agy".to_owned(),
        root: session_key.to_owned(),
        generation,
        registration: info.reg.clone(),
        sender_harness: sender_harness.to_owned(),
        sender_id: sender_id.to_owned(),
        opened_ms: base_after_ms.max(info.registered_at.saturating_mul(1000)),
        stop_turn_id: None,
    })
}

const AGY_SCAN_PAGES_PER_TICK: usize = 16;

#[cfg(test)]
fn eligible(
    db: &Connection,
    agy_store: &crate::agy::AgyStore,
    proc_root: &std::path::Path,
    after: &str,
) -> rusqlite::Result<Vec<Assignment>> {
    let mut cursor = after.to_owned();
    eligible_next(db, agy_store, proc_root, &[], &mut cursor)
}

fn eligible_next(
    db: &Connection,
    agy_store: &crate::agy::AgyStore,
    proc_root: &std::path::Path,
    sessions_dirs: &[std::path::PathBuf],
    cursor: &mut String,
) -> rusqlite::Result<Vec<Assignment>> {
    let mut statement = db.prepare(&format!("{ELIGIBLE} AND m.id > ?1 ORDER BY m.id LIMIT 8"))?;
    let mut out: Vec<Assignment> = statement
        .query_map([cursor.as_str()], |row| {
            let generation = row.get::<_, i64>(2)? as u64;
            Ok(Assignment {
                id: row.get(0)?,
                recipient_harness: "codex".to_owned(),
                root: row.get(1)?,
                generation,
                registration: format!("codex:{generation}"),
                sender_harness: row.get(3)?,
                sender_id: row.get(4)?,
                opened_ms: row.get(5)?,
                stop_turn_id: row.get(6)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    let mut agy_stmt = db.prepare(&format!(
        "{ELIGIBLE_BY_HARNESS} AND m.id > ?2 ORDER BY m.id LIMIT 8"
    ))?;
    let mut agy_cursor = cursor.clone();
    let mut agy_surviving = 0usize;
    let mut agy_exhausted = true;
    for _ in 0..AGY_SCAN_PAGES_PER_TICK {
        let page: Vec<(String, String, String, String, i64)> = agy_stmt
            .query_map(params!["agy", &agy_cursor], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if page.is_empty() {
            agy_exhausted = true;
            break;
        }
        agy_exhausted = page.len() < 8;
        for (id, session_key, sender_harness, sender_id, base_after_ms) in page {
            agy_cursor = id.clone();
            if let Some(assignment) = agy_assignment_eligible(
                db,
                agy_store,
                proc_root,
                (
                    &id,
                    &session_key,
                    &sender_harness,
                    &sender_id,
                    base_after_ms,
                ),
            ) {
                out.push(assignment);
                agy_surviving += 1;
            }
        }
        if agy_surviving >= 8 || agy_exhausted {
            break;
        }
    }

    let mut claude_stmt = db.prepare(&format!(
        "{ELIGIBLE_BY_HARNESS} AND m.id > ?2 ORDER BY m.id LIMIT 8"
    ))?;
    let mut claude_cursor = cursor.clone();
    let mut claude_surviving = 0usize;
    let mut claude_exhausted = true;
    for _ in 0..AGY_SCAN_PAGES_PER_TICK {
        let page: Vec<(String, String, String, String, i64)> = claude_stmt
            .query_map(params!["claude", &claude_cursor], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if page.is_empty() {
            claude_exhausted = true;
            break;
        }
        claude_exhausted = page.len() < 8;
        for (id, session_key, sender_harness, sender_id, base_after_ms) in page {
            claude_cursor = id.clone();
            if let Some(assignment) = claude_assignment_eligible(
                db,
                sessions_dirs,
                proc_root,
                (
                    &id,
                    &session_key,
                    &sender_harness,
                    &sender_id,
                    base_after_ms,
                ),
            ) {
                out.push(assignment);
                claude_surviving += 1;
            }
        }
        if claude_surviving >= 8 || claude_exhausted {
            break;
        }
    }

    out.sort_by(|a, b| a.id.cmp(&b.id));
    out.truncate(8);
    if out.is_empty() {
        if agy_exhausted && claude_exhausted {
            cursor.clear();
        } else if !agy_exhausted {
            *cursor = agy_cursor;
        } else {
            *cursor = claude_cursor;
        }
    }
    Ok(out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Boundary {
    completed_ms: i64,
    error: bool,
}

fn current_boundary(state: &AppState, assignment: &Assignment) -> Option<Boundary> {
    match assignment.recipient_harness.as_str() {
        "codex" => current_codex_boundary(state, assignment),
        "agy" => current_agy_boundary(state, assignment),
        "claude" => current_claude_boundary(state, assignment),
        _ => None,
    }
}

fn current_claude_boundary(state: &AppState, assignment: &Assignment) -> Option<Boundary> {
    let entry = claude_live_entry(
        &state.sessions_dirs,
        &state.agy_config.proc_root,
        &assignment.root,
    )?;
    let registration = format!("claude:{}:{}", entry.pid, entry.proc_start);
    if registration != assignment.registration {
        return None;
    }
    let expected_incarnation = entry.proc_start.parse::<u64>().unwrap_or(0).max(1);
    let (desc, stop_failed) =
        crate::activity::runtime_snapshot_state_with_stop_failure(&state.db, &assignment.root)?;
    if desc.state != crate::activity::ActivityState::Idle
        || desc.reason.is_some()
        || desc.block.is_some()
        || desc.incarnation != expected_incarnation
    {
        return None;
    }
    let completed_ms = desc.changed_at.saturating_add(1).saturating_mul(1000);
    if completed_ms <= assignment.opened_ms {
        return None;
    }
    Some(Boundary {
        completed_ms,
        error: stop_failed,
    })
}

fn current_agy_boundary(state: &AppState, assignment: &Assignment) -> Option<Boundary> {
    let conversations = crate::harness_transcript::config_for_db(&state.db)
        .and_then(|cfg| cfg.agy_conversations)?;
    let since = {
        let sessions = state.agy_store.read().ok()?;
        let info = sessions.get(&assignment.root).filter(|info| {
            info.session_key == assignment.root
                // Defense in depth: registered_at fence also blocks evidence from prior registrations.
                && info.reg == assignment.registration
                && info.has_credentials()
                && crate::claim::is_uuid_shaped(&info.conversation_id)
                // Defense in depth: eligible() also filters dead sessions before scheduling.
                && crate::agy::is_agy_session_alive(&state.agy_config.proc_root, info)
        })?;
        info.registered_at.saturating_mul(1000)
    };
    let after_ms = assignment.opened_ms.max(since);
    let mut reader = crate::agy_transcript::Reader::default();
    let page = reader
        .read_turn_events(
            &state.agy_store,
            &state.agy_config,
            &conversations,
            &assignment.root,
            None,
        )
        .ok()?;
    if page.incomplete_tail || page.malformed_records != 0 || page.oversized_records != 0 {
        return None;
    }
    let mut terminal = None;
    for event in page.events {
        let timestamp = event.timestamp.as_deref().and_then(|timestamp| {
            OffsetDateTime::parse(timestamp, &time::format_description::well_known::Rfc3339)
                .ok()
                .map(millis)
        });
        match event.kind {
            EventKind::TurnStarted | EventKind::TurnAborted => terminal = None,
            EventKind::TurnCompleted { error, .. } => {
                terminal = timestamp
                    .filter(|completed_ms| *completed_ms > after_ms)
                    .map(|completed_ms| Boundary {
                        completed_ms,
                        error,
                    });
            }
            _ => {}
        }
    }
    terminal
}

fn current_codex_boundary(state: &AppState, assignment: &Assignment) -> Option<Boundary> {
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

fn claim_for_harness(
    db: &Connection,
    assignment: &Assignment,
    harness: &str,
) -> rusqlite::Result<bool> {
    let changed = db.execute(
        &format!(
            "INSERT OR IGNORE INTO awaited_reply_notices (message_id, generation, outcome)
             SELECT eligible.id, ?3, 'attempted' FROM ({ELIGIBLE_BY_HARNESS}) AS eligible
             WHERE eligible.id = ?2
               AND eligible.return_harness = ?4 AND eligible.return_session_id = ?5
               AND eligible.after_ms <= ?7
               AND NOT EXISTS (
                   SELECT 1 FROM awaited_reply_notices n WHERE n.message_id = eligible.id AND n.generation = ?3
               )
               AND NOT EXISTS (
                   SELECT 1 FROM executor_launch_tags e WHERE e.address = eligible.session_id AND e.harness = ?1
                       AND e.registration = ?6
               )"
        ),
        params![
            harness,
            assignment.id,
            assignment.generation as i64,
            assignment.sender_harness,
            assignment.sender_id,
            assignment.registration,
            assignment.opened_ms,
        ],
    )?;
    Ok(changed == 1)
}

fn claim_notice(
    db: &Connection,
    assignment: &Assignment,
    registration: &str,
    idle_ms: i64,
) -> rusqlite::Result<bool> {
    let attempt = |db: &Connection| match assignment.recipient_harness.as_str() {
        "codex" => claim(db, assignment),
        harness => claim_for_harness(db, assignment, harness),
    };
    if assignment.sender_harness != "fed" {
        return attempt(db);
    }
    let tx = db.unchecked_transaction()?;
    let bound:bool=tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM awaited_bindings b JOIN messages m ON m.id=b.message_id
         WHERE b.message_id=?1 AND b.recipient=?2 AND b.registration=?3 AND b.terminal='open'
         AND b.node=m.return_host AND b.recipient=m.session_id
         AND NOT EXISTS(SELECT 1 FROM executor_launch_tags WHERE address=b.recipient AND harness=m.recipient_harness AND registration=?4))",
        params![assignment.id,assignment.root,opaque(registration),registration], |row|row.get(0),
    )?;
    if !bound
        || !attempt(&tx)?
        || !crate::awaited_stream::stall(&tx, &assignment.id, assignment.generation, idle_ms)?
    {
        return Ok(false);
    }
    tx.commit()?;
    Ok(true)
}

fn try_claim(state: &AppState, assignment: &Assignment, idle_ms: i64) -> bool {
    match assignment.recipient_harness.as_str() {
        "codex" => {
            let runtime = codex::for_state(state);
            let Ok(runtime) = runtime.try_lock() else {
                return false;
            };
            if runtime.store.transcript_generation(&assignment.root) != Some(assignment.generation)
            {
                return false;
            }
            let Ok(db) = state.db.try_lock() else {
                return false;
            };
            claim_notice(&db, assignment, &assignment.registration, idle_ms).unwrap_or(false)
        }
        "agy" => {
            let Ok(sessions) = state.agy_store.try_read() else {
                return false;
            };
            let valid = sessions.get(&assignment.root).is_some_and(|info| {
                info.session_key == assignment.root
                    // Defense in depth: registered_at fence also blocks evidence from prior registrations.
                    && info.reg == assignment.registration
                    && info.has_credentials()
                    && crate::claim::is_uuid_shaped(&info.conversation_id)
                    // Defense in depth: eligible() also filters dead sessions before scheduling.
                    && crate::agy::is_agy_session_alive(&state.agy_config.proc_root, info)
            });
            if !valid {
                return false;
            }
            let Ok(db) = state.db.try_lock() else {
                return false;
            };
            claim_notice(&db, assignment, &assignment.registration, idle_ms).unwrap_or(false)
        }
        "claude" => {
            let Ok(db) = state.db.try_lock() else {
                return false;
            };
            let Some(entry) = claude_live_entry(
                &state.sessions_dirs,
                &state.agy_config.proc_root,
                &assignment.root,
            ) else {
                return false;
            };
            if format!("claude:{}:{}", entry.pid, entry.proc_start) != assignment.registration {
                return false;
            }
            let registration = if assignment.sender_harness == "fed" {
                let Some(reg) = claude_registration(&db, &entry) else {
                    return false;
                };
                reg
            } else {
                assignment.registration.clone()
            };
            claim_notice(&db, assignment, &registration, idle_ms).unwrap_or(false)
        }
        _ => false,
    }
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
        let assignments = state.db.lock().ok().and_then(|db| {
            eligible_next(
                &db,
                &state.agy_store,
                &state.agy_config.proc_root,
                &state.sessions_dirs,
                &mut cursor,
            )
            .ok()
        });
        let Some(assignments) = assignments else {
            continue;
        };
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
            let target = if assignment.sender_harness == "fed" {
                None
            } else {
                crate::http::resolve_target_session(&state, &assignment.sender_id)
                    .await
                    .ok()
            };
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
            let claimed = still_idle && try_claim(&state, &assignment, idle.completed_ms);
            if claimed {
                observations.remove(&assignment.id);
                if assignment.sender_harness == "fed" {
                    continue;
                }
                if let Some(target) = target {
                    if crate::claim::matches_session_or_continued_successor(
                        &state.db,
                        &state.agy_config.proc_root,
                        &state.sessions_dirs,
                        &state.node_name,
                        (&assignment.sender_harness, &assignment.sender_id),
                        (target.recipient_harness(), &target.session().session_id),
                        state.reply_ttl.as_secs() as i64,
                    )
                    .await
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

    #[tokio::test]
    async fn watched_target_requires_live_capable_registration() {
        let dir = tempfile::tempdir().unwrap();
        let id = "22222222-2222-4222-8222-222222222222";
        let (state, runtime, ..) = claude_test_state(dir.path(), id);
        let target = crate::http::resolve_target_session(&state, id)
            .await
            .unwrap();
        let db = state.db.lock().unwrap();
        let active = || target_registration(&state.local(), &db, &target);
        let reg = active().expect("live Claude target should support a watch");
        assert_eq!(
            reg,
            watch_registration(&state.local(), &db, target.session()).unwrap()
        );
        assert!(target_registration(
            &state.local(),
            &db,
            &ResolvedTarget::Svc(target.session().clone())
        )
        .is_none());
        crate::activity::unregister_runtime(&state.db);
        assert!(
            active().is_none(),
            "watch admitted without an activity provider"
        );
        crate::activity::register_runtime(&state.db, runtime);
        assert_eq!(active().as_deref(), Some(reg.as_str()));
        let claim = crate::claim::get_active_claims_for_id(&db, id)
            .unwrap()
            .remove(0);
        db.execute(
            "INSERT INTO executor_launch_tags VALUES ('nonce',?1,'claude',?2)",
            params![id, claim.reg()],
        )
        .unwrap();
        assert!(active().is_none(), "managed target acquired a watch");
        db.execute("DELETE FROM executor_launch_tags", []).unwrap();
        db.execute("UPDATE instance_claims SET released=1 WHERE id=?1", [id])
            .unwrap();
        assert!(active().is_none(), "retired registration acquired a watch");
        crate::activity::unregister_runtime(&state.db);
    }

    #[test]
    fn remote_watch_claims_stall_and_completion_on_the_bound_registration() {
        let db = delivered_assignment();
        let binding = opaque("codex:1");
        db.execute_batch("UPDATE messages SET return_host='origin',return_harness='fed';
             INSERT INTO messages(id,created_at,session_id,from_name,bytes,outcome,recipient_harness,return_harness,return_session_id,thread_id)
             VALUES ('plan-id',2,'lead','worker',4,'delivered','fed','codex','worker','brief');
             INSERT INTO replies(message_id,created_at,replier_session_id,text,pushed_message_id)
             VALUES ('brief',2,'worker','plan','plan-id'),('plan-id',3,'lead','continue','followup-id');").unwrap();
        crate::awaited_stream::authorize(&db, "origin", "i:lead", &crate::fed::PeersMap::empty())
            .unwrap();
        crate::awaited_stream::bind(&db, "brief", "origin", "i:lead", "worker", &binding).unwrap();
        let choose = || {
            eligible(
                &db,
                &crate::agy::new_agy_store(),
                std::path::Path::new("/nonexistent"),
                "",
            )
            .unwrap()
            .pop()
            .unwrap()
        };
        let chosen = choose();
        assert_eq!(chosen.sender_harness, "fed");
        db.execute("UPDATE codex_roots SET generation=2", [])
            .unwrap();
        let moved = choose();
        assert!(
            !claim_notice(&db, &moved, &moved.registration, 100).unwrap(),
            "replacement registration inherited an open watch"
        );
        db.execute("UPDATE codex_roots SET generation=1", [])
            .unwrap();
        db.execute_batch("CREATE TEMP TRIGGER refuse_event BEFORE INSERT ON awaited_events BEGIN SELECT RAISE(ABORT,'fail event'); END;").unwrap();
        assert!(claim_notice(&db, &chosen, &chosen.registration, 100).is_err());
        assert_eq!(
            choose(),
            chosen,
            "failed event must roll back the stall claim"
        );
        db.execute_batch("DROP TRIGGER refuse_event").unwrap();
        assert!(claim_notice(&db, &chosen, &chosen.registration, 100).unwrap());
        assert!(!claim_notice(&db, &chosen, &chosen.registration, 100).unwrap());
        let finish = |parent: &str, reg: &str, reply: &str| {
            let tx = db.unchecked_transaction().unwrap();
            complete_registered(&tx, parent, "codex", "worker", reply, Some(reg)).unwrap();
            tx.commit().unwrap();
        };
        finish("unrelated", &binding, "wrong-ancestry");
        finish("followup-id", &opaque("codex:2"), "wrong-generation");
        assert!(
            is_open(&db, "brief").unwrap(),
            "unverified completion closed the watch"
        );
        finish("followup-id", &binding, "actual-reply");
        finish("followup-id", &binding, "retry");
        assert!(!is_open(&db, "brief").unwrap());
        let rows:(String,String,String,i64)=db.query_row(
            "SELECT terminal,reply_id,(SELECT group_concat(kind,',') FROM (SELECT kind FROM awaited_events ORDER BY seq)),(SELECT idle_ms FROM awaited_events WHERE seq=1)
             FROM awaited_bindings WHERE message_id='brief'",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
        assert_eq!(
            rows,
            (
                "completed".into(),
                "actual-reply".into(),
                "stall,completed".into(),
                100
            )
        );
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
        assert_eq!(
            eligible(
                &db,
                &crate::agy::new_agy_store(),
                std::path::Path::new("/nonexistent"),
                ""
            )
            .unwrap()
            .len(),
            1
        );
        complete(&db, "follow-up-id", "codex", "worker").unwrap();
        assert!(eligible(
            &db,
            &crate::agy::new_agy_store(),
            std::path::Path::new("/nonexistent"),
            ""
        )
        .unwrap()
        .is_empty());
    }

    #[test]
    fn claim_rechecks_generation_release_and_activity() {
        let db = delivered_assignment();
        let chosen = eligible(
            &db,
            &crate::agy::new_agy_store(),
            std::path::Path::new("/nonexistent"),
            "",
        )
        .unwrap()
        .pop()
        .unwrap();
        assert!(!release_awaited(&db, "brief", "codex", "worker").unwrap());
        db.execute(
            "UPDATE codex_roots SET generation=2 WHERE root_id='worker'",
            [],
        )
        .unwrap();
        assert!(!claim(&db, &chosen).unwrap());
        let chosen = eligible(
            &db,
            &crate::agy::new_agy_store(),
            std::path::Path::new("/nonexistent"),
            "",
        )
        .unwrap()
        .pop()
        .unwrap();
        db.execute(
            "UPDATE awaited_replies SET last_prompt_ms = opened_at_ms+10000",
            [],
        )
        .unwrap();
        assert!(!claim(&db, &chosen).unwrap());
        let chosen = eligible(
            &db,
            &crate::agy::new_agy_store(),
            std::path::Path::new("/nonexistent"),
            "",
        )
        .unwrap()
        .pop()
        .unwrap();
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
        let chosen = eligible(
            &db,
            &crate::agy::new_agy_store(),
            std::path::Path::new("/nonexistent"),
            "",
        )
        .unwrap()
        .pop()
        .unwrap();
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
        let next = eligible(
            &db,
            &crate::agy::new_agy_store(),
            std::path::Path::new("/nonexistent"),
            "",
        )
        .unwrap()
        .pop()
        .unwrap();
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

    fn claude_test_state(
        sessions_dir: &std::path::Path,
        session_id: &str,
    ) -> (
        Arc<AppState>,
        crate::activity::ActivityRuntime,
        crate::activity::DbOwnerResolver,
        crate::activity::OwnerProof,
        String,
    ) {
        let mut db = Connection::open_in_memory().unwrap();
        crate::storage::init_db(&db).unwrap();
        let pid = std::process::id();
        let proc_root = std::path::Path::new(crate::process::LIVE_PROC_ROOT);
        let started_at: u64 = crate::process::starttime(proc_root, pid)
            .unwrap()
            .parse()
            .unwrap();
        let session_file = sessions_dir.join(format!("{pid}.json"));
        let cwd = sessions_dir.to_path_buf();
        let sock_path = sessions_dir.join("claude.sock");
        // Real Claude Code session files store `startedAt` in wall-clock epoch ms and
        // `procStart` in process start ticks (distinct from ms).
        let started_at_ms = (crate::storage::now_epoch_secs() - 10).max(1) as u64 * 1000;
        std::fs::write(
            &session_file,
            serde_json::to_vec(&serde_json::json!({
                "pid": pid,
                "sessionId": session_id,
                "cwd": cwd.to_str().unwrap(),
                "status": "idle",
                "startedAt": started_at_ms,
                "updatedAt": started_at_ms,
                "procStart": started_at.to_string(),
                "messagingSocketPath": sock_path.to_str().unwrap(),
                "kind": "interactive",
                "entrypoint": "cli",
                "harness": "claude"
            }))
            .unwrap(),
        )
        .unwrap();

        let resolver = crate::activity::DbOwnerResolver {
            sessions_dirs: vec![sessions_dir.to_path_buf()],
        };
        let now_secs = crate::storage::now_epoch_secs();
        let (engine, _, _) = crate::activity::ActivityEngine::load_or_init(
            &mut db,
            true,
            crate::activity::ProofFlags::default(),
            &resolver,
            now_secs,
            tokio::time::Instant::now(),
        )
        .unwrap();
        let db_arc = Arc::new(std::sync::Mutex::new(db));
        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        let rt = crate::activity::ActivityRuntime {
            engine: Arc::new(std::sync::Mutex::new(engine)),
            tx,
        };
        crate::activity::register_runtime(&db_arc, rt.clone());

        let state = Arc::new(AppState {
            sessions_dirs: vec![sessions_dir.to_path_buf()],
            agy_config: Default::default(),
            agy_store: crate::agy::new_agy_store(),
            pi_store: crate::pi::new_pi_store(),
            pi_notify_tx: tokio::sync::broadcast::channel(16).0,
            svc_store: crate::svc::new_svc_store(),
            svc_notify_tx: tokio::sync::broadcast::channel(16).0,
            node_name: "node-claude".into(),
            max_body: 65536,
            max_attachment_bytes: 65536,
            request_counter: std::sync::atomic::AtomicU64::new(1),
            db: db_arc,
            notify_tx: tokio::sync::broadcast::channel(16).0,
            reply_ttl: Duration::from_secs(60),
            idempotency_ttl: Duration::from_secs(60),
            long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
            fed_state: None,
        });
        let reg = format!("claude:{pid}:{started_at}");
        (
            state,
            rt,
            resolver,
            crate::activity::OwnerProof { pid, started_at },
            reg,
        )
    }

    fn ingest_claude(
        state: &AppState,
        rt: &crate::activity::ActivityRuntime,
        resolver: &crate::activity::DbOwnerResolver,
        frame: &crate::activity::ActivityFrame,
    ) {
        let mut db = state.db.lock().unwrap();
        let mut engine = rt.engine.lock().unwrap();
        let _ = engine.ingest(
            &mut db,
            frame,
            resolver,
            crate::storage::now_epoch_secs(),
            tokio::time::Instant::now(),
        );
    }

    #[test]
    fn claude_stop_fail_closed_on_absent_active_pending_unknown_and_subagent() {
        let dir = tempfile::tempdir().unwrap();
        let sid = "11111111-1111-4111-8111-111111111111";
        let (state, rt, resolver, owner, reg) = claude_test_state(dir.path(), sid);
        let assignment = Assignment {
            id: "brief-1".into(),
            recipient_harness: "claude".into(),
            root: sid.into(),
            generation: reg_generation(&reg),
            registration: reg,
            sender_harness: "codex".into(),
            sender_id: "lead".into(),
            opened_ms: 1,
            stop_turn_id: None,
        };

        // Subagent Stop (with agent_id) is silent and does not emit an activity frame.
        let sub_out = crate::agent::run_claude_hook(
            &serde_json::json!({
                "hook_event_name": "Stop",
                "session_id": sid,
                "agent_id": "sub-1",
                "background_tasks": [],
                "session_crons": []
            })
            .to_string(),
            Some(std::path::Path::new("/nonexistent/agent.sock")),
        )
        .unwrap();
        assert_eq!(sub_out, "{}");
        assert!(current_claude_boundary(&state, &assignment).is_none());

        // Absent (missing background_tasks / session_crons) -> fail closed (None)
        let f_absent = crate::activity::hook::normalize_hook_payload(
            crate::activity::ActivityHarness::Claude,
            serde_json::json!({"hook_event_name": "Stop", "session_id": sid})
                .to_string()
                .as_bytes(),
            false,
            Some(owner),
        )
        .unwrap();
        ingest_claude(&state, &rt, &resolver, &f_absent);
        assert!(current_claude_boundary(&state, &assignment).is_none());

        // P2: stop_hook_active: true -> fail closed (no notice; stop hook is driving continuation)
        let f_hook_active = crate::activity::hook::normalize_hook_payload(
            crate::activity::ActivityHarness::Claude,
            serde_json::json!({
                "hook_event_name": "Stop",
                "session_id": sid,
                "stop_hook_active": true,
                "background_tasks": [],
                "session_crons": []
            })
            .to_string()
            .as_bytes(),
            false,
            Some(owner),
        )
        .unwrap();
        ingest_claude(&state, &rt, &resolver, &f_hook_active);
        assert!(current_claude_boundary(&state, &assignment).is_none());

        // Active background task -> fail closed (None)
        let f_active = crate::activity::hook::normalize_hook_payload(
            crate::activity::ActivityHarness::Claude,
            serde_json::json!({
                "hook_event_name": "Stop",
                "session_id": sid,
                "background_tasks": [{"id": "t1", "status": "running"}],
                "session_crons": []
            })
            .to_string()
            .as_bytes(),
            false,
            Some(owner),
        )
        .unwrap();
        ingest_claude(&state, &rt, &resolver, &f_active);
        assert!(current_claude_boundary(&state, &assignment).is_none());

        // Pending scheduled wake -> fail closed (None)
        let f_wake = crate::activity::hook::normalize_hook_payload(
            crate::activity::ActivityHarness::Claude,
            serde_json::json!({
                "hook_event_name": "Stop",
                "session_id": sid,
                "background_tasks": [],
                "session_crons": [{"id": "c1"}]
            })
            .to_string()
            .as_bytes(),
            false,
            Some(owner),
        )
        .unwrap();
        ingest_claude(&state, &rt, &resolver, &f_wake);
        assert!(current_claude_boundary(&state, &assignment).is_none());

        // Unknown top-level field on Stop -> fail closed (None)
        let f_unknown = crate::activity::hook::normalize_hook_payload(
            crate::activity::ActivityHarness::Claude,
            serde_json::json!({
                "hook_event_name": "Stop",
                "session_id": sid,
                "background_tasks": [],
                "session_crons": [],
                "unexpected_pending_signal": true
            })
            .to_string()
            .as_bytes(),
            false,
            Some(owner),
        )
        .unwrap();
        ingest_claude(&state, &rt, &resolver, &f_unknown);
        assert!(current_claude_boundary(&state, &assignment).is_none());

        crate::activity::unregister_runtime(&state.db);
    }

    #[test]
    fn claude_12_07_replay_stop_failure_prompt_clear_and_canary_free() {
        let dir = tempfile::tempdir().unwrap();
        let sid = "22222222-2222-4222-8222-222222222222";
        let (state, rt, resolver, owner, reg) = claude_test_state(dir.path(), sid);

        // Configure fixture Claude project transcript with an isApiErrorMessage record containing a canary.
        let proj_dir = dir.path().join("proj");
        std::fs::create_dir_all(&proj_dir).unwrap();
        let err_canary = "CANARY-CLAUDE-API-ERR-SECRET";
        let ts = crate::storage::utc_rfc3339(crate::storage::now_epoch_secs() + 10);
        let jsonl = format!(
            "{}\n{}\n",
            serde_json::json!({
                "type": "user",
                "sessionId": sid,
                "timestamp": ts,
                "message": {"role": "user", "content": "CANARY-BRIEF-SECRET"}
            }),
            serde_json::json!({
                "type": "assistant",
                "sessionId": sid,
                "isApiErrorMessage": true,
                "error": "rate_limit",
                "timestamp": ts,
                "message": {"role": "assistant", "content": [{"type": "text", "text": err_canary}]}
            })
        );
        std::fs::write(proj_dir.join(format!("{sid}.jsonl")), jsonl).unwrap();
        let cfg = crate::harness_transcript::Config {
            codex: false,
            claude_projects: std::collections::BTreeMap::from([(
                dir.path().to_path_buf(),
                proj_dir,
            )]),
            claude_project_roots: Default::default(),
            agy_conversations: None,
        };
        crate::harness_transcript::install(&state.db, cfg);

        {
            let db = state.db.lock().unwrap();
            db.execute(
                "INSERT INTO messages
                     (id, created_at, session_id, from_name, bytes, outcome, recipient_harness,
                      return_harness, return_session_id, thread_id)
                 VALUES ('brief-c', 1, ?1, 'lead@node', 1, 'delivered', 'claude', 'codex', 'lead', 'brief-c')",
                [sid],
            )
            .unwrap();
            open(&db, "brief-c").unwrap();
            db.execute(
                "UPDATE awaited_replies SET opened_at_ms = 1, delivered_at_ms = 1 WHERE message_id = 'brief-c'",
                [],
            )
            .unwrap();
            // Plan reply (without closing brief-c) leaves assignment open.
            db.execute(
                "INSERT INTO replies (message_id, created_at, replier_session_id, text, pushed_message_id)
                 VALUES ('brief-c', 2, ?1, 'plan: ready to proceed', 'plan-c')",
                [sid],
            )
            .unwrap();
            assert!(is_open(&db, "brief-c").unwrap());
        }

        let mut cursor = String::new();
        let chosen = {
            let db = state.db.lock().unwrap();
            eligible_next(
                &db,
                &state.agy_store,
                &state.agy_config.proc_root,
                &state.sessions_dirs,
                &mut cursor,
            )
            .unwrap()
        };
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].registration, reg);

        // StopFailure marks errored boundary; transcript corroboration sets error=true without leaking canary.
        let f_err = crate::activity::hook::normalize_hook_payload(
            crate::activity::ActivityHarness::Claude,
            serde_json::json!({"hook_event_name": "StopFailure", "session_id": sid})
                .to_string()
                .as_bytes(),
            false,
            Some(owner),
        )
        .unwrap();
        ingest_claude(&state, &rt, &resolver, &f_err);
        let b_err = current_claude_boundary(&state, &chosen[0]).unwrap();
        assert!(b_err.error, "isApiErrorMessage must corroborate error=true");

        // UserPromptSubmit clears stop state.
        let f_prompt = crate::activity::hook::normalize_hook_payload(
            crate::activity::ActivityHarness::Claude,
            serde_json::json!({"hook_event_name": "UserPromptSubmit", "session_id": sid})
                .to_string()
                .as_bytes(),
            false,
            Some(owner),
        )
        .unwrap();
        ingest_claude(&state, &rt, &resolver, &f_prompt);
        assert!(current_claude_boundary(&state, &chosen[0]).is_none());

        // Idle Stop with empty background_tasks and session_crons notifies once.
        let f_idle = crate::activity::hook::normalize_hook_payload(
            crate::activity::ActivityHarness::Claude,
            serde_json::json!({
                "hook_event_name": "Stop",
                "session_id": sid,
                "background_tasks": [],
                "session_crons": []
            })
            .to_string()
            .as_bytes(),
            false,
            Some(owner),
        )
        .unwrap();
        ingest_claude(&state, &rt, &resolver, &f_idle);
        let b_idle = current_claude_boundary(&state, &chosen[0]).unwrap();
        assert!(try_claim(&state, &chosen[0], b_idle.completed_ms));
        assert!(
            !try_claim(&state, &chosen[0], b_idle.completed_ms),
            "must notify at most once per registration"
        );

        let notice_body = format!(
            "Awaited reply to {} remains open. {}@{} has been idle since {}.",
            chosen[0].id,
            chosen[0].root,
            state.node_name,
            crate::storage::utc_rfc3339(b_idle.completed_ms / 1000),
        );
        assert!(!notice_body.contains("CANARY-"));
        crate::activity::unregister_runtime(&state.db);
    }
}
