//! Source-side projection. The durable outbox is also the replay log for a lost wake-up.
use super::*;
use crate::lifecycle::{binding, NativeBinding};
use xmsg::client::session_controls::ContextProgress;

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS context_epochs(
 session_id TEXT NOT NULL,generation INTEGER NOT NULL,epoch INTEGER NOT NULL CHECK(epoch>0),
 marker BLOB,continuous INTEGER NOT NULL DEFAULT 1,PRIMARY KEY(session_id,generation));
CREATE TABLE IF NOT EXISTS context_markers(
 session_id TEXT NOT NULL,generation INTEGER NOT NULL,boundary TEXT NOT NULL,
 cursor INTEGER NOT NULL, evidence TEXT NOT NULL, marker TEXT NOT NULL,
 digest TEXT UNIQUE, retained INTEGER NOT NULL DEFAULT 1,
 PRIMARY KEY(session_id,generation,boundary), UNIQUE(session_id,generation,cursor));
CREATE TABLE IF NOT EXISTS context_candidates(
 digest TEXT PRIMARY KEY, boundary TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS context_success(
 digest TEXT PRIMARY KEY,binding TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS context_occupancy(
 session_id TEXT NOT NULL, generation INTEGER NOT NULL, context_epoch INTEGER NOT NULL,
 support TEXT NOT NULL, source TEXT NOT NULL, basis TEXT NOT NULL,
 used_tokens INTEGER, window_tokens INTEGER, used_ratio REAL,
 observed_at INTEGER, received_at INTEGER, unsupported_reason TEXT,
 native_used_ratio REAL, native_basis TEXT NOT NULL DEFAULT 'unknown',
 PRIMARY KEY(session_id,generation));
CREATE TABLE IF NOT EXISTS codex_commit_paths(
 session_id TEXT NOT NULL,generation INTEGER NOT NULL,
 live INTEGER NOT NULL DEFAULT 0,updated_at INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(session_id,generation));";

pub(crate) fn progress(
    db: &Connection,
    session: &str,
    generation: u64,
) -> Result<Option<ContextProgress>> {
    let row = db
        .query_row(
            "SELECT epoch,marker FROM context_epochs WHERE session_id=? AND generation=? AND continuous=1",
            params![session, sql_u64(generation)?],
            |r| {
                Ok((
                    r.get::<_, std::num::NonZeroI64>(0)?
                        .try_into()
                        .map_err(|_| rusqlite::Error::InvalidQuery)?,
                    r.get::<_, Option<[u8; 16]>>(1)?,
                ))
            },
        )
        .optional()
        .map_err(metadata_error)?;
    let Some((epoch, marker_id)): Option<(std::num::NonZeroU64, Option<[u8; 16]>)> = row else {
        return Ok(None);
    };
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    let occupancy = load_occupancy(db, session, generation, epoch.get(), now_ms)?;
    Ok(Some(ContextProgress {
        epoch,
        marker_id,
        compact: None,
        occupancy,
    }))
}

fn load_occupancy(
    db: &Connection,
    session: &str,
    generation: u64,
    current_epoch: u64,
    now_ms: i64,
) -> Result<Option<xmsg::client::session_controls::ContextOccupancy>> {
    use xmsg::client::session_controls::{
        ContextOccupancy, OccupancySource, OccupancySupport, WindowBasis,
    };
    let parse_basis = |s: &str| match s {
        "effective" => WindowBasis::Effective,
        "advertised" => WindowBasis::Advertised,
        "codex_native_baseline" => WindowBasis::CodexNativeBaseline,
        _ => WindowBasis::Unknown,
    };
    let occ = db
        .query_row(
            "SELECT context_epoch, support, source, basis, used_tokens, window_tokens,
                    used_ratio, observed_at, received_at, unsupported_reason,
                    native_used_ratio, native_basis
             FROM context_occupancy
             WHERE session_id=? AND generation=?",
            params![session, sql_u64(generation)?],
            |r| {
                let epoch_val: i64 = r.get(0)?;
                let support_s: String = r.get(1)?;
                let source_s: String = r.get(2)?;
                let basis_s: String = r.get(3)?;
                let used_tokens: Option<i64> = r.get(4)?;
                let window_tokens: Option<i64> = r.get(5)?;
                let used_ratio: Option<f64> = r.get(6)?;
                let observed_at: Option<i64> = r.get(7)?;
                let received_at: Option<i64> = r.get(8)?;
                let unsupported_reason: Option<String> = r.get(9)?;
                let native_used_ratio: Option<f64> = r.get(10)?;
                let native_basis_s: String = r.get(11)?;
                let support = match support_s.as_str() {
                    "supported" => OccupancySupport::Supported,
                    "unsupported" => OccupancySupport::Unsupported,
                    _ => OccupancySupport::UnavailableYet,
                };
                let source = match source_s.as_str() {
                    "claude_statusline" => OccupancySource::ClaudeStatusline,
                    "claude_sdk_context_usage" => OccupancySource::ClaudeSdkContextUsage,
                    "codex_token_usage" => OccupancySource::CodexTokenUsage,
                    "adapter" => OccupancySource::Adapter,
                    _ => OccupancySource::None,
                };
                let basis = parse_basis(basis_s.as_str());
                let native_basis = parse_basis(native_basis_s.as_str());
                Ok(ContextOccupancy {
                    used_tokens: used_tokens.and_then(|v| u64::try_from(v).ok()),
                    window_tokens: window_tokens.and_then(|v| u64::try_from(v).ok()),
                    used_ratio,
                    basis,
                    source,
                    support,
                    unsupported_reason,
                    observed_at,
                    received_at,
                    stale: false,
                    context_epoch: u64::try_from(epoch_val).ok(),
                    native_used_ratio,
                    native_basis,
                })
            },
        )
        .optional()
        .map_err(metadata_error)?;
    Ok(occ.map(|o| o.for_epoch(current_epoch).with_staleness(now_ms)))
}

pub(crate) fn record_occupancy(
    j: &mut Journal,
    session: &str,
    generation: u64,
    occ: &xmsg::client::session_controls::ContextOccupancy,
) -> Result<()> {
    let tx = immediate(j)?;
    record_occupancy_tx(&tx, session, generation, occ)?;
    tx.commit().map_err(metadata_error)
}

fn record_occupancy_tx(
    tx: &Transaction,
    session: &str,
    generation: u64,
    occ: &xmsg::client::session_controls::ContextOccupancy,
) -> Result<()> {
    let epoch = occ.context_epoch.unwrap_or(1);
    let support = serde_json::to_string(&occ.support).map_err(storage)?;
    let source = serde_json::to_string(&occ.source).map_err(storage)?;
    let basis = serde_json::to_string(&occ.basis).map_err(storage)?;
    let native_basis = serde_json::to_string(&occ.native_basis).map_err(storage)?;
    tx.execute(
        "INSERT INTO context_occupancy(
            session_id, generation, context_epoch, support, source, basis,
            used_tokens, window_tokens, used_ratio, observed_at, received_at,
            unsupported_reason, native_used_ratio, native_basis
         ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
         ON CONFLICT(session_id, generation) DO UPDATE SET
            context_epoch=excluded.context_epoch,
            support=excluded.support,
            source=excluded.source,
            basis=excluded.basis,
            used_tokens=excluded.used_tokens,
            window_tokens=excluded.window_tokens,
            used_ratio=excluded.used_ratio,
            observed_at=excluded.observed_at,
            received_at=excluded.received_at,
            unsupported_reason=excluded.unsupported_reason,
            native_used_ratio=excluded.native_used_ratio,
            native_basis=excluded.native_basis",
        params![
            session,
            sql_u64(generation)?,
            sql_u64(epoch)?,
            support.trim_matches('"'),
            source.trim_matches('"'),
            basis.trim_matches('"'),
            occ.used_tokens.and_then(|v| i64::try_from(v).ok()),
            occ.window_tokens.and_then(|v| i64::try_from(v).ok()),
            occ.used_ratio,
            occ.observed_at,
            occ.received_at,
            occ.unsupported_reason,
            occ.native_used_ratio,
            native_basis.trim_matches('"'),
        ],
    )
    .map_err(metadata_error)?;
    Ok(())
}

pub(crate) fn record_codex_thread_token_usage(
    j: &mut Journal,
    native: &NativeBinding,
    frame: &serde_json::Value,
    observed_at_ms: i64,
    received_at_ms: i64,
) -> Result<bool> {
    use xmsg::client::session_controls::{
        codex_native_ratio, ContextOccupancy, OccupancySource, OccupancySupport, WindowBasis,
    };
    if frame["method"] != "thread/tokenUsage/updated" {
        return Ok(false);
    }
    let params = &frame["params"];
    if params["threadId"].as_str() != Some(native.native_session_id.as_str()) {
        return Ok(false);
    }
    let tu = &params["tokenUsage"];
    let Some(used_tokens) = tu["last"]["totalTokens"].as_u64() else {
        return Ok(false);
    };
    let window_tokens = tu["modelContextWindow"].as_u64();
    let used_ratio = window_tokens
        .filter(|&w| w > 0)
        .map(|w| (used_tokens as f64 / w as f64).clamp(0.0, 1.0));
    let native_used_ratio = window_tokens.and_then(|w| codex_native_ratio(used_tokens, w));
    let tx = immediate(j)?;
    let epoch: u64 = tx
        .query_row(
            "SELECT epoch FROM context_epochs WHERE session_id=? AND generation=? AND continuous=1",
            params![
                &native.identity.session_id,
                sql_u64(native.identity.generation)?
            ],
            |r| r.get::<_, i64>(0),
        )
        .optional()
        .map_err(metadata_error)?
        .and_then(|e| u64::try_from(e).ok())
        .unwrap_or(1);
    let existing: Option<(i64, Option<i64>)> = tx
        .query_row(
            "SELECT context_epoch, observed_at FROM context_occupancy WHERE session_id=? AND generation=?",
            params![
                &native.identity.session_id,
                sql_u64(native.identity.generation)?
            ],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(metadata_error)?;
    if let Some((prev_epoch, prev_observed)) = existing {
        if let Ok(prev_u64) = u64::try_from(prev_epoch) {
            if prev_u64 > epoch
                || (prev_u64 == epoch && prev_observed.is_some_and(|ts| ts > observed_at_ms))
            {
                return Ok(false);
            }
        }
    }
    let occ = ContextOccupancy {
        used_tokens: Some(used_tokens),
        window_tokens,
        used_ratio,
        basis: if used_ratio.is_some() {
            WindowBasis::Advertised
        } else {
            WindowBasis::Unknown
        },
        source: OccupancySource::CodexTokenUsage,
        support: if used_ratio.is_some() {
            OccupancySupport::Supported
        } else {
            OccupancySupport::UnavailableYet
        },
        unsupported_reason: None,
        observed_at: Some(observed_at_ms),
        received_at: Some(received_at_ms),
        stale: false,
        context_epoch: Some(epoch),
        native_used_ratio,
        native_basis: if native_used_ratio.is_some() {
            WindowBasis::CodexNativeBaseline
        } else {
            WindowBasis::Unknown
        },
    };
    record_occupancy_tx(
        &tx,
        &native.identity.session_id,
        native.identity.generation,
        &occ,
    )?;
    tx.commit().map_err(metadata_error)?;
    Ok(true)
}

pub(crate) fn set_codex_commit_path_live(
    j: &mut Journal,
    session: &str,
    generation: u64,
    live: bool,
    at_ms: i64,
) -> Result<()> {
    let tx = immediate(j)?;
    tx.execute(
        "INSERT INTO codex_commit_paths(session_id,generation,live,updated_at) VALUES(?1,?2,?3,?4)
         ON CONFLICT(session_id,generation) DO UPDATE SET live=excluded.live,updated_at=excluded.updated_at",
        params![session, sql_u64(generation)?, i64::from(live), at_ms],
    )
    .map_err(metadata_error)?;
    tx.commit().map_err(metadata_error)
}

pub(crate) fn is_codex_commit_path_live(db: &Connection, session: &str, generation: u64) -> bool {
    let Ok(g) = sql_u64(generation) else {
        return false;
    };
    db.query_row(
        "SELECT live FROM codex_commit_paths WHERE session_id=?1 AND generation=?2",
        params![session, g],
        |r| r.get::<_, i64>(0),
    )
    .optional()
    .ok()
    .flatten()
    .is_some_and(|v| v == 1)
}

pub(crate) fn observe_open_codex_compaction(
    j: &mut Journal,
    native: &NativeBinding,
    position: i64,
    frames: &[serde_json::Value],
) -> Result<Option<ContextCompacted>> {
    if frames.is_empty() {
        return Ok(None);
    }
    let open: Option<(String, Option<String>)> =
        j.db.query_row(
            "SELECT c.digest,
                    (SELECT json_extract(f.value,'$.params.turnId')
                     FROM json_each(?3) f
                     WHERE json_extract(f.value,'$.method') IN ('item/completed','turn/completed')
                     LIMIT 1)
             FROM compactions c
             WHERE c.session_id=?1 AND c.generation=?2 AND c.state IN ('submitted','unknown')
             ORDER BY c.rowid DESC
             LIMIT 1",
            params![
                &native.identity.session_id,
                sql_u64(native.identity.generation)?,
                serde_json::to_string(frames).map_err(storage)?,
            ],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(metadata_error)?;
    let Some((digest, turn_id)) = open else {
        return Ok(None);
    };
    if let Some(Some(baseline_turn_id)) = load_codex_compact_baseline(
        j,
        &native.identity.session_id,
        native.identity.generation,
        &native.native_session_id,
    )? {
        if turn_id.as_deref() == Some(baseline_turn_id.as_str()) {
            return Ok(None);
        }
    }
    observe_codex(j, native, &digest, turn_id.as_deref(), position, frames)
}

pub(crate) fn record_codex_compact_baseline(
    j: &mut Journal,
    session_id: &str,
    generation: u64,
    thread_id: &str,
    baseline_turn_id: Option<&str>,
) -> Result<()> {
    let gen = sql_u64(generation)?;
    let tx = immediate(j)?;
    tx.execute(
        "CREATE TABLE IF NOT EXISTS codex_compact_baselines(
            session_id TEXT NOT NULL,
            generation INTEGER NOT NULL,
            thread_id TEXT NOT NULL,
            baseline_state TEXT NOT NULL,
            baseline_turn_id TEXT,
            PRIMARY KEY(session_id, generation)
        )",
        [],
    )
    .map_err(metadata_error)?;
    let (state, turn_id) = match baseline_turn_id.filter(|s| !s.is_empty()) {
        Some(tid) => ("turn", Some(tid)),
        None => ("none", None),
    };
    tx.execute(
        "INSERT INTO codex_compact_baselines(session_id, generation, thread_id, baseline_state, baseline_turn_id)
         VALUES(?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(session_id, generation) DO UPDATE SET
           thread_id=excluded.thread_id,
           baseline_state=excluded.baseline_state,
           baseline_turn_id=excluded.baseline_turn_id",
        params![session_id, gen, thread_id, state, turn_id],
    )
    .map_err(metadata_error)?;
    tx.commit().map_err(metadata_error)
}

pub(crate) fn mark_open_codex_unknown(j: &mut Journal, native: &NativeBinding) -> Result<()> {
    let gen = sql_u64(native.identity.generation)?;
    let tx = immediate(j)?;
    tx.execute(
        "UPDATE compactions SET state='unknown' WHERE session_id=?1 AND generation=?2 AND state='submitted'",
        params![&native.identity.session_id, gen],
    )
    .map_err(metadata_error)?;
    tx.commit().map_err(metadata_error)
}

/// `Ok(None)` = no stored baseline (or thread_id mismatch);
/// `Ok(Some(None))` = explicit empty thread (`"none"`);
/// `Ok(Some(Some(turn_id)))` = stored pre-submission newest turn id.
fn load_codex_compact_baseline(
    j: &Journal,
    session_id: &str,
    generation: u64,
    thread_id: &str,
) -> Result<Option<Option<String>>> {
    let gen = sql_u64(generation)?;
    let exists: bool = j
        .db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='codex_compact_baselines')",
            [],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if !exists {
        return Ok(None);
    }
    let row: Option<(String, String, Option<String>)> = j
        .db
        .query_row(
            "SELECT thread_id, baseline_state, baseline_turn_id FROM codex_compact_baselines WHERE session_id=?1 AND generation=?2",
            params![session_id, gen],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(metadata_error)?;
    let Some((btid, state, turn_id)) = row else {
        return Ok(None);
    };
    if btid != thread_id {
        return Ok(None);
    }
    match state.as_str() {
        "none" => Ok(Some(None)),
        "turn" => Ok(turn_id.filter(|s| !s.is_empty()).map(Some)),
        _ => Ok(None),
    }
}

pub(crate) fn reconcile_open_codex_from_match(
    j: &mut Journal,
    native: &NativeBinding,
    position: i64,
    turn_id: &str,
    item_id: &str,
) -> Result<Option<ContextCompacted>> {
    if turn_id.is_empty() || item_id.is_empty() {
        return Ok(None);
    }
    let gen = sql_u64(native.identity.generation)?;
    let digest: Option<String> = j
        .db
        .query_row(
            "SELECT digest FROM compactions WHERE session_id=?1 AND generation=?2 AND state IN ('submitted','unknown') ORDER BY rowid DESC LIMIT 1",
            params![&native.identity.session_id, gen],
            |r| r.get(0),
        )
        .optional()
        .map_err(metadata_error)?;
    let Some(digest) = digest else {
        return Ok(None);
    };
    let Some(baseline) = load_codex_compact_baseline(
        j,
        &native.identity.session_id,
        native.identity.generation,
        &native.native_session_id,
    )?
    else {
        mark_open_codex_unknown(j, native)?;
        return Ok(None);
    };
    if baseline.as_deref() == Some(turn_id) {
        return Ok(None);
    }
    let already_recorded: bool = j
        .db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM context_markers WHERE session_id=?1 AND generation=?2 AND evidence=?3)",
            params![&native.identity.session_id, gen, item_id],
            |r| r.get(0),
        )
        .map_err(metadata_error)?;
    if already_recorded {
        return Ok(None);
    }
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(1)
        .max(1);
    let frames = [
        serde_json::json!({
            "method": "turn/started",
            "params": {
                "threadId": native.native_session_id,
                "turn": {"id": turn_id, "status": "inProgress"}
            }
        }),
        serde_json::json!({
            "method": "item/started",
            "params": {
                "threadId": native.native_session_id,
                "turnId": turn_id,
                "startedAtMs": now_ms,
                "item": {"id": item_id, "type": CODEX_COMPACT_ITEM_TYPE}
            }
        }),
        serde_json::json!({
            "method": "item/completed",
            "params": {
                "threadId": native.native_session_id,
                "turnId": turn_id,
                "completedAtMs": now_ms,
                "item": {"id": item_id, "type": CODEX_COMPACT_ITEM_TYPE}
            }
        }),
        serde_json::json!({
            "method": "turn/completed",
            "params": {
                "threadId": native.native_session_id,
                "turnId": turn_id,
                "turn": {"id": turn_id, "status": "completed"}
            }
        }),
    ];
    observe_codex(j, native, &digest, Some(turn_id), position, &frames)
}

/// Reconciles an open (`submitted` or `unknown`) compaction from a `turns` array (newest-last or
/// newest-first), stopping at the recorded pre-submission baseline turn id.
pub(crate) fn reconcile_open_codex_from_turns(
    j: &mut Journal,
    native: &NativeBinding,
    position: i64,
    turns: &[serde_json::Value],
) -> Result<Option<ContextCompacted>> {
    let gen = sql_u64(native.identity.generation)?;
    let open: bool = j
        .db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM compactions WHERE session_id=?1 AND generation=?2 AND state IN ('submitted','unknown'))",
            params![&native.identity.session_id, gen],
            |r| r.get(0),
        )
        .map_err(metadata_error)?;
    if !open {
        return Ok(None);
    }
    let Some(baseline) = load_codex_compact_baseline(
        j,
        &native.identity.session_id,
        native.identity.generation,
        &native.native_session_id,
    )?
    else {
        mark_open_codex_unknown(j, native)?;
        return Ok(None);
    };
    let mut existing_markers = std::collections::HashSet::<String>::new();
    {
        let mut stmt = j
            .db
            .prepare("SELECT evidence FROM context_markers WHERE session_id=?1 AND generation=?2")
            .map_err(metadata_error)?;
        let rows = stmt
            .query_map(params![&native.identity.session_id, gen], |r| {
                r.get::<_, String>(0)
            })
            .map_err(metadata_error)?;
        for row in rows {
            existing_markers.insert(row.map_err(metadata_error)?);
        }
    }
    let mut candidates: Vec<(&str, &str)> = Vec::new();
    // `turns` from `thread/read` is oldest-first: only consider turns strictly after `baseline`.
    let mut seen_baseline = baseline.is_none();
    for turn in turns {
        let Some(turn_id) = turn["id"].as_str().filter(|s| !s.is_empty()) else {
            continue;
        };
        if let Some(ref btid) = baseline {
            if turn_id == btid {
                seen_baseline = true;
                continue;
            }
        }
        if !seen_baseline || turn["status"] != "completed" {
            continue;
        }
        let Some(items) = turn["items"].as_array() else {
            continue;
        };
        for it in items {
            if it["type"] == CODEX_COMPACT_ITEM_TYPE {
                if let Some(item_id) = it["id"]
                    .as_str()
                    .filter(|s| !s.is_empty() && !existing_markers.contains(*s))
                {
                    candidates.push((turn_id, item_id));
                }
            }
        }
    }
    if !seen_baseline || candidates.len() > 1 {
        mark_open_codex_unknown(j, native)?;
        return Ok(None);
    }
    let Some(&(turn_id, item_id)) = candidates.first() else {
        return Ok(None);
    };
    reconcile_open_codex_from_match(j, native, position, turn_id, item_id)
}

/// Reconciles an open (`submitted` or `unknown`) compaction from `thread/read` (`includeTurns: true`),
/// reusing `observe_codex` on the matching finished compaction turn and ignoring already-recorded or
/// unrelated turns.
pub(crate) fn reconcile_open_codex_from_thread_read(
    j: &mut Journal,
    native: &NativeBinding,
    position: i64,
    thread_read: &serde_json::Value,
) -> Result<Option<ContextCompacted>> {
    let th = &thread_read["result"]["thread"];
    if th["id"] != native.native_session_id {
        return Ok(None);
    }
    let Some(turns) = th["turns"].as_array() else {
        return Ok(None);
    };
    reconcile_open_codex_from_turns(j, native, position, turns)
}

fn key(native: &NativeBinding) -> Result<String> {
    Ok(hex::encode(Sha256::digest(
        serde_json::to_vec(&(
            &native.identity,
            &native.native_session_id,
            &native.transport_epoch,
        ))
        .map_err(storage)?,
    )))
}
pub(super) fn binding_key(db: &Connection, e: &ExecutionRef) -> Result<String> {
    key(&binding(db, &e.session_id, e.generation)?)
}

fn current(tx: &Transaction, native: &NativeBinding) -> Result<i64> {
    let id = &native.identity;
    if native.native_session_id.is_empty()
        || native.transport_epoch.is_empty()
        || binding(tx, &id.session_id, id.generation)? != *native
    {
        return Err(ErrorCode::PendingMismatch);
    }
    tx.query_row(
        "SELECT e.cursor FROM executions e
         JOIN sessions s ON e.session_id=s.id AND e.generation=s.generation
         WHERE e.session_id=? AND e.generation=? AND e.identity=? AND e.state='running'",
        params![
            id.session_id,
            sql_u64(id.generation)?,
            serde_json::to_string(id).map_err(storage)?
        ],
        |r| r.get(0),
    )
    .optional()
    .map_err(metadata_error)?
    .ok_or(ErrorCode::StaleGeneration)
}

// Only the qualified adapter may establish the first verified baseline.
pub(crate) fn baseline(j: &mut Journal, native: &NativeBinding) -> Result<()> {
    let tx = immediate(j)?;
    current(&tx, native)?;
    tx.execute(
        "INSERT OR IGNORE INTO context_epochs(session_id,generation,epoch) VALUES(?,?,1)",
        params![
            native.identity.session_id,
            sql_u64(native.identity.generation)?
        ],
    )
    .map_err(metadata_error)?;
    tx.commit().map_err(metadata_error)
}

pub(crate) use xmsg::client::session_controls::{CompactionCause as Cause, ContextCompacted};
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Boundary {
    pub native_id: String,
    pub position: i64,
    pub at_ms: i64,
}
pub(crate) enum Evidence<'a> {
    Acknowledged,
    TerminalSuccess(&'a str),
    Manual(&'a str, Boundary),
    Automatic(Boundary),
}

/// Pinned Codex app-server compaction protocol constants.
/// Verified against both:
/// - codex 0.169.1 (`ClientRequest.json` -> `Thread/compact/startRequest`, `ServerNotification.json` -> `ContextCompactionThreadItem`)
/// - codex 0.179.0 (`ClientRequest.json` -> `Thread/compact/startRequest`, `ServerNotification.json` -> `ContextCompactionThreadItem`)
pub(crate) const CODEX_COMPACT_METHOD: &str = "thread/compact/start";
pub(crate) const CODEX_COMPACT_ITEM_TYPE: &str = "contextCompaction";
pub(crate) const CODEX_ADAPTER_REVISION: &str = "codex-compact-v1";
pub(crate) const CLAUDE_COMPACT_COMMAND: &str = "/compact";
pub(crate) const CLAUDE_ADAPTER_REVISION: &str = "claude-compact-v1";
/// Pinned against `claude-agent-acp` 0.108.0 (`v1/acp-agent.js`, `context-compaction.js`,
/// `tool-calls/reporters/compaction.js`, `slash-commands.js`) and Claude Code 2.1.327
/// (`reports/xmsg/claude-acp-compaction-scout-v0.md`).
pub(crate) const CLAUDE_ACP_PINNED_VERSION: &str = "0.108.0";
pub(crate) const CLAUDE_PINNED_VERSION: &str = "2.1.327";
pub(crate) const CLAUDE_ACP_TOOL_NAME: &str = "compact";
pub(crate) const CODEX_PINNED_SCHEMAS: &[(&str, &str, &str)] = &[
    (
        "0.169.1",
        "ClientRequest.json#Thread/compact/startRequest",
        "ServerNotification.json#ContextCompactionThreadItem",
    ),
    (
        "0.179.0",
        "ClientRequest.json#Thread/compact/startRequest",
        "ServerNotification.json#ContextCompactionThreadItem",
    ),
];

fn pending(tx: &Transaction, digest: &str, native: &NativeBinding) -> Result<(Review, String)> {
    let (raw, state): (String, String) = tx
        .query_row(
            "SELECT review,state FROM compactions WHERE digest=? AND state IN ('submitted','unknown')",
            [digest],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(metadata_error)?
        .ok_or(ErrorCode::PendingMismatch)?;
    let review: Review = serde_json::from_str(&raw).map_err(storage)?;
    if review.digest()? != digest || review.binding.as_ref() != Some(&key(native)?) {
        return Err(ErrorCode::PendingMismatch);
    }
    Ok((review, state))
}

fn event_ts_ms(frame: &serde_json::Value, key: &str) -> Option<i64> {
    frame["params"][key]
        .as_i64()
        .or_else(|| frame["emittedAtMs"].as_i64())
}

/// The manager must prove the turn fence independently. `thread/compact/start` returns `{}` with no turn ID.
pub(crate) fn observe_codex(
    j: &mut Journal,
    native: &NativeBinding,
    digest: &str,
    fenced_turn: Option<&str>,
    position: i64,
    frames: &[serde_json::Value],
) -> Result<Option<ContextCompacted>> {
    let Some(turn) = fenced_turn.filter(|t| !t.is_empty()) else {
        return Ok(None);
    };
    let core: Vec<&serde_json::Value> = frames
        .iter()
        .filter(|f| {
            matches!(
                f["method"].as_str(),
                Some("turn/started" | "item/started" | "item/completed" | "turn/completed")
            )
        })
        .collect();
    let [start, opened, closed, terminal] = core.as_slice() else {
        return Ok(None);
    };
    let item = &opened["params"]["item"];
    let end = &terminal["params"]["turn"];
    let (Some(id), Some(begin), Some(at)) = (
        item["id"].as_str(),
        event_ts_ms(opened, "startedAtMs"),
        event_ts_ms(closed, "completedAtMs"),
    ) else {
        return Ok(None);
    };
    if id.is_empty()
        || begin <= 0
        || at < begin
        || core
            .iter()
            .any(|f| f["params"]["threadId"] != native.native_session_id)
        || start["method"] != "turn/started"
        || start["params"]["turn"]["id"] != turn
        || start["params"]["turn"]["status"] != "inProgress"
        || opened["method"] != "item/started"
        || opened["params"]["turnId"] != turn
        || item["type"] != CODEX_COMPACT_ITEM_TYPE
        || closed["method"] != "item/completed"
        || closed["params"]["turnId"] != turn
        || closed["params"]["item"] != *item
        || terminal["method"] != "turn/completed"
        || end["id"] != turn
        || end["status"] != "completed"
        || end["items"]
            .as_array()
            .is_some_and(|items| items.as_slice() != std::slice::from_ref(item))
    {
        return Ok(None);
    }
    observe(j, native, Evidence::TerminalSuccess(digest))?;
    observe(
        j,
        native,
        Evidence::Manual(
            digest,
            Boundary {
                native_id: id.into(),
                position,
                at_ms: at,
            },
        ),
    )
}

/// Reconciles completion from `thread/read` (`includeTurns: true`) for `Lookup`.
pub(crate) fn observe_codex_thread_read(
    j: &mut Journal,
    native: &NativeBinding,
    digest: &str,
    fenced_turn: Option<&str>,
    position: i64,
    at_ms: i64,
    thread_read: &serde_json::Value,
) -> Result<Option<ContextCompacted>> {
    let Some(turn_id) = fenced_turn.filter(|t| !t.is_empty()) else {
        return Ok(None);
    };
    let th = &thread_read["result"]["thread"];
    if th["id"] != native.native_session_id {
        return Ok(None);
    }
    let Some(turns) = th["turns"].as_array() else {
        return Ok(None);
    };
    let Some(turn) = turns
        .iter()
        .find(|t| t["id"] == turn_id && t["status"] == "completed")
    else {
        return Ok(None);
    };
    let Some(items) = turn["items"].as_array() else {
        return Ok(None);
    };
    let Some(item_id) = items
        .iter()
        .find(|it| it["type"] == CODEX_COMPACT_ITEM_TYPE)
        .and_then(|it| it["id"].as_str())
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    observe(j, native, Evidence::TerminalSuccess(digest))?;
    observe(
        j,
        native,
        Evidence::Manual(
            digest,
            Boundary {
                native_id: item_id.into(),
                position,
                at_ms,
            },
        ),
    )
}

fn acp_update_params(frame: &serde_json::Value) -> Option<&serde_json::Value> {
    if frame.get("method").and_then(serde_json::Value::as_str) == Some("session/update") {
        frame.get("params")
    } else if frame.get("sessionId").is_some() && frame.get("update").is_some() {
        Some(frame)
    } else {
        None
    }
}

/// Extracts `(tool_call_id, at_ms, post_tokens)` from a `claude-agent-acp` 0.108.0 `tool_call` or
/// `tool_call_update` frame only when it is a completed manual compaction in `session_id`.
pub(crate) fn claude_acp_compact_boundary(
    frame: &serde_json::Value,
    session_id: &str,
) -> Option<(String, Option<i64>, Option<u64>)> {
    let params = acp_update_params(frame)?;
    if params.get("sessionId").and_then(serde_json::Value::as_str) != Some(session_id) {
        return None;
    }
    let update = params.get("update")?;
    let kind = update
        .get("sessionUpdate")
        .and_then(serde_json::Value::as_str)?;
    if !matches!(kind, "tool_call" | "tool_call_update") {
        return None;
    }
    if update
        .pointer("/_meta/claudeCode/toolName")
        .and_then(serde_json::Value::as_str)
        != Some(CLAUDE_ACP_TOOL_NAME)
    {
        return None;
    }
    if update.get("status").and_then(serde_json::Value::as_str) != Some("completed") {
        return None;
    }
    let raw_output = update.get("rawOutput")?;
    if raw_output
        .get("trigger")
        .and_then(serde_json::Value::as_str)
        != Some("manual")
    {
        return None;
    }
    let tool_call_id = update
        .get("toolCallId")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())?
        .to_owned();
    let at_ms = frame
        .get("emittedAtMs")
        .and_then(serde_json::Value::as_i64)
        .filter(|t| *t > 0);
    let post_tokens = raw_output
        .get("postTokens")
        .and_then(serde_json::Value::as_u64);
    Some((tool_call_id, at_ms, post_tokens))
}

/// Provider-reported `rawOutput.postTokens` from a completed manual `claude-acp` compaction
/// boundary, for `ContextOccupancy` consumers. Returns `None` for no-op or non-manual updates.
pub(crate) fn claude_acp_post_tokens(frame: &serde_json::Value, session_id: &str) -> Option<u64> {
    claude_acp_compact_boundary(frame, session_id).and_then(|(_, _, post_tokens)| post_tokens)
}

/// Observes `claude-agent-acp` 0.108.0 frames for a fenced `session/prompt` (`"/compact"`).
/// ACP emits no user echo for `/compact`, so `SUBMITTED` is recorded on prompt acceptance.
/// `COMPLETED` is credited only when a `tool_call`/`tool_call_update` with
/// `_meta.claudeCode.toolName == "compact"`, `status == "completed"`, `rawOutput.trigger == "manual"`,
/// and matching `sessionId` is observed after our prompt and before `stopReason == "end_turn"` of
/// that same prompt. A no-op `"success"` without `rawOutput`, `automatic`/`idle` triggers, another
/// session's update, or a lost/non-`end_turn` response leaves completion unresolved (`Ok(None)`).
pub(crate) fn observe_claude(
    j: &mut Journal,
    native: &NativeBinding,
    digest: &str,
    position: i64,
    fallback_at_ms: i64,
    frames: &[serde_json::Value],
) -> Result<Option<ContextCompacted>> {
    let sid = &native.native_session_id;
    let mut boundary_seen: Option<(String, i64)> = None;
    let mut prompt_end_turn = false;
    for frame in frames {
        if frame.get("method").and_then(serde_json::Value::as_str) == Some("session/prompt") {
            // Another prompt turn began before this prompt completed.
            break;
        }
        if frame.get("error").is_some() {
            return Ok(None);
        }
        if let Some(stop_reason) = frame
            .pointer("/result/stopReason")
            .and_then(serde_json::Value::as_str)
        {
            prompt_end_turn = stop_reason == "end_turn";
            break;
        }
        if boundary_seen.is_none() {
            if let Some((tool_call_id, at_ms, _post_tokens)) =
                claude_acp_compact_boundary(frame, sid)
            {
                boundary_seen = Some((tool_call_id, at_ms.unwrap_or(fallback_at_ms)));
            }
        }
    }
    if !prompt_end_turn {
        return Ok(None);
    }
    let Some((boundary_id, at_ms)) = boundary_seen else {
        return Ok(None);
    };
    {
        let tx = immediate(j)?;
        tx.execute(
            "INSERT OR IGNORE INTO compact_submissions(digest,thread_id,ack_at_ms) VALUES(?,?,?)",
            params![digest, sid, at_ms.max(1)],
        )
        .map_err(metadata_error)?;
        tx.commit().map_err(metadata_error)?;
    }
    observe(j, native, Evidence::TerminalSuccess(digest))?;
    observe(
        j,
        native,
        Evidence::Manual(
            digest,
            Boundary {
                native_id: boundary_id,
                position,
                at_ms,
            },
        ),
    )
}

pub(crate) fn observe(
    j: &mut Journal,
    native: &NativeBinding,
    event: Evidence<'_>,
) -> Result<Option<ContextCompacted>> {
    let tx = immediate(j)?;
    let cursor = current(&tx, native)?;
    let session = &native.identity.session_id;
    let generation = native.identity.generation;
    let g = sql_u64(generation)?;
    let (digest, boundary) = match event {
        Evidence::Acknowledged => return Ok(None),
        Evidence::TerminalSuccess(d) => {
            let witnessed: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM context_success WHERE digest=? AND binding=?)",
                    params![d, key(native)?],
                    |row| row.get(0),
                )
                .map_err(metadata_error)?;
            if witnessed {
                return Ok(None);
            }
            pending(&tx, d, native)?;
            tx.execute(
                "INSERT OR IGNORE INTO context_success VALUES(?,?)",
                params![d, key(native)?],
            )
            .map_err(metadata_error)?;
            let candidate: Option<String> = tx
                .query_row(
                    "SELECT boundary FROM context_candidates WHERE digest=?",
                    [d],
                    |row| row.get(0),
                )
                .optional()
                .map_err(metadata_error)?;
            let Some(raw) = candidate else {
                tx.commit().map_err(metadata_error)?;
                return Ok(None);
            };
            (Some(d), serde_json::from_str(&raw).map_err(storage)?)
        }
        Evidence::Manual(d, b) => (Some(d), b),
        Evidence::Automatic(b) => (None, b),
    };
    crate::protocol::token(&boundary.native_id, "boundary")
        .map_err(|_| ErrorCode::PendingMismatch)?;
    let evidence = serde_json::to_string(&(key(native)?, digest, &boundary)).map_err(storage)?;
    let existing: Option<(String, String)> = tx
        .query_row(
            "SELECT evidence,marker FROM context_markers
         WHERE session_id=? AND generation=? AND boundary=?",
            params![session, g, boundary.native_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(metadata_error)?;
    if let Some((old, marker)) = existing {
        if old != evidence {
            return Err(ErrorCode::PendingMismatch);
        }
        return Ok(Some(serde_json::from_str(&marker).map_err(storage)?));
    }
    let before = progress(&tx, session, generation)?
        .ok_or(ErrorCode::UnknownTarget)?
        .epoch
        .get();
    if boundary.at_ms <= 0 {
        return Err(ErrorCode::PendingMismatch);
    }
    let occupied:bool=tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM execution_events WHERE session_id=? AND generation=? AND cursor>=?)",
        params![session, g, boundary.position],
        |r| r.get(0),
    ).map_err(metadata_error)?;
    if occupied || cursor.checked_add(1) != Some(boundary.position) {
        if let Some(d) = digest {
            pending(&tx, d, native)?;
        }
        // No proven order: suspend epoch claims and replay until a new verified execution.
        tx.execute(
            "UPDATE context_epochs SET continuous=0 WHERE session_id=? AND generation=?",
            params![session, g],
        )
        .map_err(metadata_error)?;
        tx.commit().map_err(metadata_error)?;
        return Err(ErrorCode::PendingMismatch);
    }
    let (cause, execution) = if let Some(d) = digest {
        let (review, pending_state) = pending(&tx, d, native)?;
        let succeeded: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM context_success WHERE digest=? AND binding=?)",
                params![d, key(native)?],
                |r| r.get(0),
            )
            .map_err(metadata_error)?;
        if !succeeded {
            let raw = serde_json::to_string(&boundary).map_err(storage)?;
            tx.execute(
                "INSERT OR IGNORE INTO context_candidates VALUES(?,?)",
                params![d, raw],
            )
            .map_err(metadata_error)?;
            let stored: String = tx
                .query_row(
                    "SELECT boundary FROM context_candidates WHERE digest=?",
                    [d],
                    |row| row.get(0),
                )
                .map_err(metadata_error)?;
            if stored != raw {
                return Err(ErrorCode::PendingMismatch);
            }
            tx.commit().map_err(metadata_error)?;
            return Ok(None);
        }
        tx.execute("DELETE FROM context_candidates WHERE digest=?", [d])
            .map_err(metadata_error)?;
        transition(&tx, &review, &pending_state, "completed")?;
        (Cause::Manual, review.command.execution)
    } else {
        (
            Cause::Automatic,
            ExecutionRef {
                node: config(&tx)?.local_host,
                session_id: session.clone(),
                generation,
                turn_id: None,
            },
        )
    };
    let mut marker_id = [0; 16];
    getrandom::fill(&mut marker_id).map_err(storage)?;
    let marker = ContextCompacted {
        execution,
        before,
        after: before.checked_add(1).ok_or(ErrorCode::ResourceLimit)?,
        marker_id,
        position: boundary.position,
        at_ms: boundary.at_ms,
        cause,
    };
    tx.execute(
        "INSERT INTO context_markers(session_id,generation,boundary,cursor,evidence,marker,digest) VALUES(?,?,?,?,?,?,?)",
        params![
            session,
            g,
            boundary.native_id,
            boundary.position,
            evidence,
            serde_json::to_string(&marker).map_err(storage)?,
            digest,
        ],
    )
    .map_err(metadata_error)?;
    tx.execute(
        "UPDATE context_epochs SET epoch=?,marker=? WHERE session_id=? AND generation=?",
        params![sql_u64(marker.after)?, marker_id.as_slice(), session, g],
    )
    .map_err(metadata_error)?;
    tx.execute(
        "UPDATE executions SET cursor=? WHERE session_id=? AND generation=?",
        params![boundary.position, session, g],
    )
    .map_err(metadata_error)?;
    tx.commit().map_err(metadata_error)?;
    Ok(Some(marker))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Checkpoint {
    execution: ExecutionRef,
    pub position: i64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Item {
    Event(crate::protocol::LiveKind, String),
    ContextCompacted(ContextCompacted),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Row {
    pub checkpoint: Checkpoint,
    pub item: Item,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Batch {
    Rows(Vec<Row>),
    Gap,
}

pub(crate) fn page(
    j: &mut Journal,
    actor: &TrustedPrincipal,
    e: &ExecutionRef,
    before: Option<&Checkpoint>,
    limit: usize,
) -> Result<Batch> {
    read_batch(j, actor, e, before, limit, false)
}

// Each poll resumes from the last applied row. A wake-up is never a checkpoint.
pub(crate) fn watch(
    j: &mut Journal,
    actor: &TrustedPrincipal,
    e: &ExecutionRef,
    after: &Checkpoint,
    limit: usize,
) -> Result<Batch> {
    read_batch(j, actor, e, Some(after), limit, true)
}
fn read_batch(
    j: &mut Journal,
    actor: &TrustedPrincipal,
    e: &ExecutionRef,
    checkpoint: Option<&Checkpoint>,
    limit: usize,
    forward: bool,
) -> Result<Batch> {
    if !(1..=50).contains(&limit) || e.turn_id.is_some() {
        return Err(ErrorCode::MalformedFrame);
    }
    let tx = j.db.transaction().map_err(metadata_error)?;
    let cfg = config(&tx)?;
    let target = Target::Execution {
        session_id: e.session_id.clone(),
        generation: e.generation,
    };
    if (cfg.local_host != e.node && e.node != "local")
        || actor.remote_caller().is_some()
        || crate::control::forwarded_namespace(actor.id()).is_some()
        || !has_current_grant(&tx, &cfg, actor.id(), Verb::Events, &target)?
        || !has_current_grant(&tx, &cfg, actor.id(), Verb::Status, &target)?
    {
        return Err(ErrorCode::GrantDenied);
    }
    let (generation, _, profile_id) = session(&tx, &e.session_id)?;
    profile(&cfg, &profile_id)?;
    if generation != e.generation || checkpoint.is_some_and(|c| c.execution != *e) {
        return Ok(Batch::Gap);
    }
    let g = sql_u64(generation)?;
    if progress(&tx, &e.session_id, generation)?.is_none() {
        return Ok(Batch::Gap);
    }
    let head: i64 = tx
        .query_row(
            "SELECT cursor FROM executions WHERE session_id=? AND generation=?",
            params![e.session_id, g],
            |r| r.get(0),
        )
        .map_err(metadata_error)?;
    let mut cursor = match checkpoint {
        Some(c) if (0..=head).contains(&c.position) => c.position,
        Some(_) => return Ok(Batch::Gap),
        None => head.checked_add(1).ok_or(ErrorCode::ResourceLimit)?,
    };
    let mut rows = Vec::new();
    for _ in 0..limit {
        if forward && cursor == head || !forward && cursor <= 1 {
            break;
        }
        cursor += if forward { 1 } else { -1 };
        let values: (Option<String>, Option<String>) = tx
            .query_row(
                "SELECT (SELECT event FROM execution_events
                     WHERE session_id=?1 AND generation=?2 AND cursor=?3),
                    (SELECT marker FROM context_markers
                     WHERE retained=1 AND session_id=?1 AND generation=?2 AND cursor=?3)",
                params![e.session_id, g, cursor],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(metadata_error)?;
        let item = match values {
            (Some(event), None) => {
                let (kind, text) = crate::live_events::project(&event);
                Item::Event(
                    kind,
                    crate::live_events::bounded(&text, crate::live_events::ROW_TEXT_BYTES),
                )
            }
            (None, Some(raw)) => {
                let marker: ContextCompacted = serde_json::from_str(&raw).map_err(storage)?;
                if marker.execution != *e || marker.position != cursor {
                    return Ok(Batch::Gap);
                }
                Item::ContextCompacted(marker)
            }
            _ => return Ok(Batch::Gap),
        };
        rows.push(Row {
            checkpoint: Checkpoint {
                execution: e.clone(),
                position: cursor,
            },
            item,
        })
    }
    Ok(Batch::Rows(rows))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Completion {
    pub before: u64,
    pub after: u64,
    pub marker_id: [u8; 16],
    pub at_ms: i64,
}
impl From<&ContextCompacted> for Completion {
    fn from(marker: &ContextCompacted) -> Self {
        Self {
            before: marker.before,
            after: marker.after,
            marker_id: marker.marker_id,
            at_ms: marker.at_ms,
        }
    }
}
pub(super) fn completion(tx: &Transaction, r: &Review) -> Result<Completion> {
    let raw: String = tx
        .query_row(
            "SELECT marker FROM context_markers WHERE digest=?",
            [r.digest()?],
            |row| row.get(0),
        )
        .map_err(metadata_error)?;
    let marker: ContextCompacted = serde_json::from_str(&raw).map_err(storage)?;
    if marker.execution != r.command.execution || marker.cause != Cause::Manual {
        return Err(ErrorCode::Storage);
    }
    Ok(Completion::from(&marker))
}
