use rusqlite::{
    params,
    types::{FromSql, FromSqlError, FromSqlResult, ValueRef},
    Connection, OptionalExtension, Result, Row,
};

const MAINTENANCE_BATCH: i64 = 256;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS command_intents (
    hash BLOB PRIMARY KEY NOT NULL CHECK(length(hash) = 32),
    principal TEXT NOT NULL,
    record_id TEXT NOT NULL,
    transport TEXT NOT NULL,
    request_id TEXT NOT NULL,
    request_json TEXT NOT NULL,
    digest TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed INTEGER NOT NULL CHECK(consumed IN (0, 1))
);
CREATE INDEX IF NOT EXISTS command_intents_unused_expiry
    ON command_intents(expires_at, record_id) WHERE consumed = 0;
CREATE INDEX IF NOT EXISTS command_intents_consumed_request
    ON command_intents(principal, request_id) WHERE consumed = 1;
CREATE TABLE IF NOT EXISTS command_reservations (
    principal TEXT NOT NULL,
    record_id TEXT NOT NULL,
    request_id TEXT NOT NULL,
    request_json TEXT NOT NULL,
    digest TEXT NOT NULL,
    receipt_id TEXT NOT NULL UNIQUE,
    requested_at INTEGER NOT NULL,
    state TEXT NOT NULL CHECK(state IN (
        'reserved', 'held', 'submitting', 'admitted', 'refused', 'effect_unknown'
    )),
    code TEXT,
    at INTEGER NOT NULL,
    held_at INTEGER,
    pending_hold INTEGER NOT NULL CHECK(pending_hold IN (0, 1)),
    PRIMARY KEY (principal, request_id),
    CHECK((state = 'refused') = (code IS NOT NULL)),
    CHECK((state = 'held') = (held_at IS NOT NULL))
);
CREATE TABLE IF NOT EXISTS command_executor_receipts (
    receipt_id TEXT PRIMARY KEY NOT NULL,
    body TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS command_executor_receipts_purge
AFTER DELETE ON command_reservations
BEGIN
    DELETE FROM command_executor_receipts WHERE receipt_id = OLD.receipt_id;
END;
CREATE INDEX IF NOT EXISTS command_reservations_state_record
    ON command_reservations(state, record_id);
CREATE INDEX IF NOT EXISTS command_reservations_final_retention
    ON command_reservations(at, requested_at)
    WHERE state IN ('admitted', 'refused', 'effect_unknown');
CREATE TRIGGER IF NOT EXISTS command_reservations_purge_consumed
AFTER DELETE ON command_reservations
BEGIN
    DELETE FROM command_intents
    WHERE consumed = 1 AND principal = OLD.principal AND request_id = OLD.request_id;
END;
";

pub(super) fn migrate(conn: &mut Connection) -> Result<()> {
    let tx = conn.transaction()?;
    tx.execute_batch(SCHEMA)?;
    tx.commit()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum State {
    Reserved,
    Held,
    Submitting,
    Admitted,
    Refused,
    EffectUnknown,
}

impl State {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Reserved => "reserved",
            Self::Held => "held",
            Self::Submitting => "submitting",
            Self::Admitted => "admitted",
            Self::Refused => "refused",
            Self::EffectUnknown => "effect_unknown",
        }
    }
}

impl FromSql for State {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        Ok(match value.as_str()? {
            "reserved" => Self::Reserved,
            "held" => Self::Held,
            "submitting" => Self::Submitting,
            "admitted" => Self::Admitted,
            "refused" => Self::Refused,
            "effect_unknown" => Self::EffectUnknown,
            _ => return Err(FromSqlError::InvalidType),
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Intent {
    pub hash: [u8; 32],
    pub principal: String,
    pub record_id: String,
    pub transport: String,
    pub request_id: String,
    pub request_json: String,
    pub digest: String,
    pub expires_at: i64,
    pub consumed: bool,
}

pub(super) fn insert_intent(conn: &Connection, intent: &Intent) -> Result<()> {
    conn.execute(
        "INSERT INTO command_intents
         (hash, principal, record_id, transport, request_id, request_json, digest, expires_at, consumed)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        params![
            &intent.hash[..],
            intent.principal,
            intent.record_id,
            intent.transport,
            intent.request_id,
            intent.request_json,
            intent.digest,
            intent.expires_at,
            intent.consumed,
        ],
    )?;
    Ok(())
}

pub(super) fn intent(conn: &Connection, hash: &[u8; 32]) -> Result<Option<Intent>> {
    conn.query_row(
        "SELECT principal, record_id, transport, request_id, request_json, digest, expires_at, consumed
         FROM command_intents WHERE hash = ?",
        [&hash[..]],
        |row| {
            Ok(Intent {
                hash: *hash,
                principal: row.get(0)?,
                record_id: row.get(1)?,
                transport: row.get(2)?,
                request_id: row.get(3)?,
                request_json: row.get(4)?,
                digest: row.get(5)?,
                expires_at: row.get(6)?,
                consumed: row.get(7)?,
            })
        },
    )
    .optional()
}

pub(super) fn consume_intent(conn: &Connection, hash: &[u8; 32]) -> Result<bool> {
    Ok(conn.execute(
        "UPDATE command_intents SET consumed = 1 WHERE hash = ? AND consumed = 0",
        [&hash[..]],
    )? == 1)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Reservation {
    pub principal: String,
    pub record_id: String,
    pub request_id: String,
    pub request_json: String,
    pub digest: String,
    pub receipt_id: String,
    pub requested_at: i64,
    pub state: State,
    pub code: Option<String>,
    pub at: i64,
    pub held_at: Option<i64>,
    pub pending_hold: bool,
    pub executor_json: Option<String>,
}

pub(super) fn insert_reservation(conn: &Connection, row: &Reservation) -> Result<bool> {
    Ok(conn.execute(
        "INSERT INTO command_reservations
         (principal, record_id, request_id, request_json, digest, receipt_id, requested_at,
          state, code, at, held_at, pending_hold)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(principal, request_id) DO NOTHING",
        params![
            row.principal,
            row.record_id,
            row.request_id,
            row.request_json,
            row.digest,
            row.receipt_id,
            row.requested_at,
            row.state.as_str(),
            row.code,
            row.at,
            row.held_at,
            row.pending_hold,
        ],
    )? == 1)
}

fn reservation_row(row: &Row<'_>) -> Result<Reservation> {
    Ok(Reservation {
        principal: row.get(0)?,
        record_id: row.get(1)?,
        request_id: row.get(2)?,
        request_json: row.get(3)?,
        digest: row.get(4)?,
        receipt_id: row.get(5)?,
        requested_at: row.get(6)?,
        state: row.get(7)?,
        code: row.get(8)?,
        at: row.get(9)?,
        held_at: row.get(10)?,
        pending_hold: row.get(11)?,
        executor_json: row.get(12)?,
    })
}

pub(super) fn reservation(
    conn: &Connection,
    principal: &str,
    request_id: &str,
) -> Result<Option<Reservation>> {
    conn.query_row(
        "SELECT principal, record_id, request_id, request_json, digest, receipt_id, requested_at,
                state, code, at, held_at, pending_hold,
                (SELECT body FROM command_executor_receipts e WHERE e.receipt_id = command_reservations.receipt_id)
         FROM command_reservations WHERE principal = ? AND request_id = ?",
        params![principal, request_id],
        reservation_row,
    )
    .optional()
}

pub(super) fn admitted_reservations(conn: &Connection) -> Result<Vec<Reservation>> {
    let mut stmt = conn.prepare(
        "SELECT principal, record_id, request_id, request_json, digest, receipt_id, requested_at,
                state, code, at, held_at, pending_hold,
                (SELECT body FROM command_executor_receipts e WHERE e.receipt_id = command_reservations.receipt_id)
         FROM command_reservations
         WHERE state = 'admitted'
         ORDER BY requested_at ASC
         LIMIT 256",
    )?;
    let rows = stmt.query_map([], reservation_row)?;
    rows.collect()
}

pub(super) fn update_executor_receipt(
    conn: &Connection,
    receipt_id: &str,
    body: &str,
    now: i64,
) -> Result<bool> {
    let updated_row = conn.execute(
        "UPDATE command_reservations SET at = ?2 WHERE receipt_id = ?1 AND state = 'admitted'",
        params![receipt_id, now],
    )? == 1;
    if !updated_row {
        return Ok(false);
    }
    conn.execute(
        "UPDATE command_executor_receipts SET body = ?2 WHERE receipt_id = ?1",
        params![receipt_id, body],
    )?;
    Ok(true)
}

#[cfg(feature = "mc-contracts")]
pub(super) fn reservation_by_receipt(
    conn: &Connection,
    receipt_id: &str,
) -> Result<Option<Reservation>> {
    conn.query_row(
        "SELECT principal, record_id, request_id, request_json, digest, receipt_id, requested_at,
                state, code, at, held_at, pending_hold, NULL
         FROM command_reservations WHERE receipt_id = ?",
        [receipt_id],
        reservation_row,
    )
    .optional()
}

#[cfg(feature = "mc-contracts")]
pub(super) fn held_decline_intent_conflicts(
    conn: &Connection,
    actor: &str,
    key: &str,
    digest: &str,
    now: i64,
) -> Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM command_intents
         WHERE principal=?1 AND request_id=?2 AND expires_at>?3 AND digest<>?4)",
        params![actor, key, now, digest],
        |row| row.get(0),
    )
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Transition<'a> {
    pub from: State,
    pub to: State,
    pub code: Option<&'a str>,
    pub now: i64,
    pub held_at: Option<i64>,
}

pub(super) fn transition(
    conn: &Connection,
    principal: &str,
    request_id: &str,
    change: Transition<'_>,
) -> Result<bool> {
    use State::*;
    match (change.from, change.to) {
        (Reserved, Held | Submitting | Refused | EffectUnknown)
        | (Held, Submitting | Refused)
        | (Submitting, Admitted | Refused | EffectUnknown) => {}
        _ => return Ok(false),
    }
    let changed = conn.execute(
        "UPDATE command_reservations
         SET state = ?, code = ?, at = ?, held_at = ?, pending_hold = 0
         WHERE principal = ? AND request_id = ? AND state = ?",
        params![
            change.to.as_str(),
            change.code,
            change.now,
            change.held_at,
            principal,
            request_id,
            change.from.as_str(),
        ],
    )? == 1;
    if changed && matches!(change.to, Admitted | Refused | EffectUnknown) {
        scrub_choice_answers(conn, Some((principal, request_id)))?;
    }
    Ok(changed)
}

#[cfg(any(test, feature = "mc-contracts"))]
#[derive(Debug, PartialEq, Eq)]
pub(super) enum HeldDeclineCommit {
    Committed,
    Replay,
    Conflict,
    Stale,
    Expired,
}

/// Only called after the owning authority has verified current decline and read rights.
#[cfg(any(test, feature = "mc-contracts"))]
pub(super) fn commit_held_decline(
    conn: &mut Connection,
    expected: &Reservation,
    operation: &Reservation,
    now: i64,
    expires_at: i64,
    record_fact: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<()>,
) -> Result<HeldDeclineCommit> {
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if let Some(existing) = reservation(&tx, &operation.principal, &operation.request_id)? {
        return Ok(if existing.digest == operation.digest {
            HeldDeclineCommit::Replay
        } else {
            HeldDeclineCommit::Conflict
        });
    }
    if now >= expires_at {
        return Ok(HeldDeclineCommit::Expired);
    }
    let current = reservation(&tx, &expected.principal, &expected.request_id)?;
    if expected.state != State::Held || current.as_ref() != Some(expected) {
        return Ok(HeldDeclineCommit::Stale);
    }
    if !transition(
        &tx,
        &expected.principal,
        &expected.request_id,
        Transition {
            from: State::Held,
            to: State::Refused,
            code: Some("declined"),
            now,
            held_at: None,
        },
    )? {
        return Ok(HeldDeclineCommit::Stale);
    }
    if !insert_reservation(&tx, operation)? {
        return Err(rusqlite::Error::InvalidQuery);
    }
    record_fact(&tx)?;
    tx.commit()?;
    Ok(HeldDeclineCommit::Committed)
}

#[cfg(any(test, feature = "mc-contracts"))]
#[derive(Debug, PartialEq, Eq)]
pub(super) struct HeldDeclineFact {
    pub sequence: i64,
    pub settled_at: i64,
    pub receipt_id: String,
    pub node: String,
    pub endpoint: String,
    pub state_epoch: String,
    pub incarnation: u64,
}

#[cfg(any(test, feature = "mc-contracts"))]
pub(super) struct HeldDeclinePage {
    pub facts: Vec<HeldDeclineFact>,
    pub through: i64,
    pub has_more: bool,
    pub gap: bool,
}

#[cfg(any(test, feature = "mc-contracts"))]
pub(super) struct HeldDeclineWindow<'a> {
    pub scopes_json: &'a str,
    pub masks_json: &'a str,
    pub filter_json: &'a str,
    pub from_ms: i64,
    pub until_ms: i64,
    pub before: Option<i64>,
    pub through: Option<i64>,
    pub limit: u32,
}

/// Terminal facts only. Filter scope before the source watermark, limit, or row projection.
#[cfg(any(test, feature = "mc-contracts"))]
pub(super) fn held_decline_page(
    conn: &Connection,
    window: HeldDeclineWindow<'_>,
) -> Result<HeldDeclinePage> {
    const VISIBLE: &str = "
        WITH visible AS (
            SELECT sequence, receipt_id, node, endpoint,
                   json_extract(decision_fact, '$.state_epoch') AS epoch,
                   json_extract(decision_fact, '$.incarnation') AS gen,
                   json_extract(decision_fact, '$.settled_unix_ms') AS at_ms
            FROM audit a
            WHERE action = 'held_intent_declined' AND decision_fact IS NOT NULL
              AND at >= ?4 / 1000 AND at <= ?5 / 1000
              AND EXISTS (SELECT 1 FROM json_each(?1) s
                   WHERE json_extract(s.value, '$.kind') = 'fleet'
                      OR (json_extract(s.value, '$.node') = a.node
                          AND (json_extract(s.value, '$.kind') = 'node'
                            OR (json_extract(s.value, '$.kind') = 'session'
                              AND json_extract(s.value, '$.endpoint') = a.endpoint))))
              AND NOT EXISTS (SELECT 1 FROM json_each(?2) m WHERE m.value = a.node)
              AND (?3 = 'null' OR (
                  a.node = json_extract(?3, '$.node')
                  AND a.endpoint = json_extract(?3, '$.endpoint')
                  AND json_extract(a.decision_fact, '$.state_epoch') = json_extract(?3, '$.state_epoch')
                  AND json_extract(a.decision_fact, '$.incarnation') = json_extract(?3, '$.incarnation')))
              AND json_extract(decision_fact, '$.settled_unix_ms') >= ?4
              AND json_extract(decision_fact, '$.settled_unix_ms') < ?5
        )";
    let through = match window.through {
        Some(value) => value,
        None => conn.query_row(
            &format!("{VISIBLE} SELECT COALESCE(MAX(sequence), 0) FROM visible"),
            params![
                window.scopes_json,
                window.masks_json,
                window.filter_json,
                window.from_ms,
                window.until_ms
            ],
            |row| row.get(0),
        )?,
    };
    if let Some(before) = window.before {
        let present: bool = conn.query_row(
            &format!("{VISIBLE} SELECT EXISTS(SELECT 1 FROM visible WHERE sequence = ?6)"),
            params![
                window.scopes_json,
                window.masks_json,
                window.filter_json,
                window.from_ms,
                window.until_ms,
                before
            ],
            |row| row.get(0),
        )?;
        if !present {
            return Ok(HeldDeclinePage {
                facts: Vec::new(),
                through,
                has_more: false,
                gap: true,
            });
        }
    }
    let limit = window.limit.clamp(1, 50);
    let upper = window.before.unwrap_or(through.saturating_add(1));
    let mut stmt = conn.prepare(&format!(
        "{VISIBLE} SELECT sequence, at_ms, receipt_id, node, endpoint, epoch, gen
         FROM visible WHERE sequence < ?6 AND sequence <= ?7
         ORDER BY sequence DESC LIMIT ?8",
    ))?;
    let mut facts = stmt
        .query_map(
            params![
                window.scopes_json,
                window.masks_json,
                window.filter_json,
                window.from_ms,
                window.until_ms,
                upper,
                through,
                limit + 1,
            ],
            |row| {
                Ok(HeldDeclineFact {
                    sequence: row.get(0)?,
                    settled_at: row.get(1)?,
                    receipt_id: row.get(2)?,
                    node: row.get(3)?,
                    endpoint: row.get(4)?,
                    state_epoch: row.get(5)?,
                    incarnation: u64::try_from(row.get::<_, i64>(6)?)
                        .map_err(|_| rusqlite::Error::InvalidQuery)?,
                })
            },
        )?
        .collect::<Result<Vec<_>>>()?;
    let has_more = facts.len() > limit as usize;
    facts.truncate(limit as usize);
    Ok(HeldDeclinePage {
        facts,
        through,
        has_more,
        gap: false,
    })
}

#[cfg(any(test, feature = "mc-contracts"))]
#[derive(Debug, PartialEq, Eq)]
pub(super) struct ExecutorDecisionFact {
    pub sequence: i64,
    pub settled_at: i64,
    pub kind: String,
    pub outcome: String,
    pub receipt_id: String,
    pub request_id: String,
    pub node: String,
    pub session_id: String,
    pub generation: u64,
    pub turn_id: Option<String>,
    pub actor: String,
    pub delegation_ref: Option<String>,
}

#[cfg(any(test, feature = "mc-contracts"))]
pub(super) struct ExecutorDecisionPage {
    pub facts: Vec<ExecutorDecisionFact>,
    pub through: i64,
    pub has_more: bool,
    pub gap: bool,
}

#[cfg(any(test, feature = "mc-contracts"))]
pub(super) struct ExecutorDecisionWindow<'a> {
    pub scopes_json: &'a str,
    pub masks_json: &'a str,
    pub filter_json: &'a str,
    pub from_ms: i64,
    pub until_ms: i64,
    pub before: Option<i64>,
    pub through: Option<i64>,
    pub limit: u32,
}

/// Terminal executor decisions and choices only. Newest-first with bounded `before` cursor.
#[cfg(any(test, feature = "mc-contracts"))]
pub(super) fn executor_decision_page(
    conn: &Connection,
    window: ExecutorDecisionWindow<'_>,
) -> Result<ExecutorDecisionPage> {
    const VISIBLE: &str = "
        WITH visible AS (
            SELECT sequence, receipt_id, request_id, node,
                   json_extract(decision_fact, '$.kind') AS kind,
                   json_extract(decision_fact, '$.outcome') AS outcome,
                   json_extract(decision_fact, '$.session_id') AS session_id,
                   json_extract(decision_fact, '$.generation') AS gen,
                   json_extract(decision_fact, '$.turn_id') AS turn_id,
                   json_extract(decision_fact, '$.settled_unix_ms') AS at_ms,
                   json_extract(decision_fact, '$.actor') AS actor,
                   json_extract(decision_fact, '$.delegation_ref') AS delegation_ref
            FROM audit a
            WHERE action IN ('command_decide', 'remote_executor_outcome', 'command_choose')
              AND decision_fact IS NOT NULL
              AND at >= ?4 / 1000 AND at <= ?5 / 1000
              AND EXISTS (SELECT 1 FROM json_each(?1) s
                   WHERE json_extract(s.value, '$.kind') = 'fleet'
                      OR (json_extract(s.value, '$.node') = a.node
                          AND (json_extract(s.value, '$.kind') = 'node'
                            OR (json_extract(s.value, '$.kind') = 'session'
                              AND json_extract(s.value, '$.endpoint') = json_extract(a.decision_fact, '$.session_id')))))
              AND NOT EXISTS (SELECT 1 FROM json_each(?2) m WHERE m.value = a.node)
              AND (?3 = 'null' OR (
                  a.node = json_extract(?3, '$.node')
                  AND json_extract(a.decision_fact, '$.session_id') = json_extract(?3, '$.session_id')
                  AND json_extract(a.decision_fact, '$.generation') = json_extract(?3, '$.generation')
                  AND (json_extract(?3, '$.turn_id') IS NULL
                       OR json_extract(a.decision_fact, '$.turn_id') = json_extract(?3, '$.turn_id'))))
              AND json_extract(decision_fact, '$.settled_unix_ms') >= ?4
              AND json_extract(decision_fact, '$.settled_unix_ms') < ?5
        )";
    let through = match window.through {
        Some(value) => value,
        None => conn.query_row(
            &format!("{VISIBLE} SELECT COALESCE(MAX(sequence), 0) FROM visible"),
            params![
                window.scopes_json,
                window.masks_json,
                window.filter_json,
                window.from_ms,
                window.until_ms
            ],
            |row| row.get(0),
        )?,
    };
    if let Some(before) = window.before {
        let present: bool = conn.query_row(
            &format!("{VISIBLE} SELECT EXISTS(SELECT 1 FROM visible WHERE sequence = ?6)"),
            params![
                window.scopes_json,
                window.masks_json,
                window.filter_json,
                window.from_ms,
                window.until_ms,
                before
            ],
            |row| row.get(0),
        )?;
        if !present {
            return Ok(ExecutorDecisionPage {
                facts: Vec::new(),
                through,
                has_more: false,
                gap: true,
            });
        }
    }
    let limit = window.limit.clamp(1, 50);
    let upper = window.before.unwrap_or(through.saturating_add(1));
    let mut stmt = conn.prepare(&format!(
        "{VISIBLE} SELECT sequence, at_ms, kind, outcome, receipt_id, request_id, node, session_id, gen, turn_id, actor, delegation_ref
         FROM visible WHERE sequence < ?6 AND sequence <= ?7
         ORDER BY sequence DESC LIMIT ?8",
    ))?;
    let mut facts = stmt
        .query_map(
            params![
                window.scopes_json,
                window.masks_json,
                window.filter_json,
                window.from_ms,
                window.until_ms,
                upper,
                through,
                limit + 1,
            ],
            |row| {
                Ok(ExecutorDecisionFact {
                    sequence: row.get(0)?,
                    settled_at: row.get(1)?,
                    kind: row.get(2)?,
                    outcome: row.get(3)?,
                    receipt_id: row.get(4)?,
                    request_id: row.get(5)?,
                    node: row.get(6)?,
                    session_id: row.get(7)?,
                    generation: u64::try_from(row.get::<_, i64>(8)?)
                        .map_err(|_| rusqlite::Error::InvalidQuery)?,
                    turn_id: row.get(9)?,
                    actor: row.get(10)?,
                    delegation_ref: row.get(11)?,
                })
            },
        )?
        .collect::<Result<Vec<_>>>()?;
    let has_more = facts.len() > limit as usize;
    facts.truncate(limit as usize);
    Ok(ExecutorDecisionPage {
        facts,
        through,
        has_more,
        gap: false,
    })
}

/// A settled `choose` keeps metadata only: its picked values leave the reservation and its
/// consumed intent in the transaction that writes the final state. Its digests cover
/// `answer_digest`, never the values, so replay is unchanged. `None` scrubs every settled row.
/// The store runs with `secure_delete`, so the freed pages that held the values are zeroed.
pub(super) fn scrub_choice_answers(conn: &Connection, request: Option<(&str, &str)>) -> Result<()> {
    let (principal, request_id) = request.unzip();
    conn.execute(
        "UPDATE command_reservations
         SET request_json = json_remove(request_json, '$.executor.params.answers')
         WHERE state IN ('admitted', 'refused', 'effect_unknown')
           AND json_extract(request_json, '$.verb') = 'choose'
           AND json_type(request_json, '$.executor.params.answers') IS NOT NULL
           AND (?1 IS NULL OR (principal = ?1 AND request_id = ?2))",
        params![principal, request_id],
    )?;
    conn.execute(
        "UPDATE command_intents
         SET request_json = json_remove(request_json, '$.executor.params.answers')
         WHERE consumed = 1
           AND json_extract(request_json, '$.verb') = 'choose'
           AND json_type(request_json, '$.executor.params.answers') IS NOT NULL
           AND EXISTS (SELECT 1 FROM command_reservations r
                       WHERE r.principal = command_intents.principal
                         AND r.request_id = command_intents.request_id
                         AND r.state IN ('admitted', 'refused', 'effect_unknown'))
           AND (?1 IS NULL OR (principal = ?1 AND request_id = ?2))",
        params![principal, request_id],
    )?;
    Ok(())
}

fn count(row: &Row<'_>) -> Result<usize> {
    let value: i64 = row.get(0)?;
    usize::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(0, value))
}

pub(super) fn count_reserved(conn: &Connection, record_id: Option<&str>) -> Result<usize> {
    conn.query_row(
        "SELECT count(*) FROM command_reservations
         WHERE state = 'reserved' AND (?1 IS NULL OR record_id = ?1)",
        [record_id],
        count,
    )
}

pub(super) fn count_holds(conn: &Connection, record_id: Option<&str>) -> Result<usize> {
    conn.query_row(
        "SELECT count(*) FROM command_reservations
         WHERE (state = 'held' OR (state = 'reserved' AND pending_hold = 1))
           AND (?1 IS NULL OR record_id = ?1)",
        [record_id],
        count,
    )
}

pub(super) fn count_active_intents_for_principal(
    conn: &Connection,
    principal: &str,
    now: i64,
) -> Result<usize> {
    conn.query_row(
        "SELECT count(*) FROM command_intents
         WHERE principal = ?1 AND consumed = 0 AND expires_at > ?2",
        params![principal, now],
        count,
    )
}

pub(super) fn count_unused_intents(conn: &Connection, record_id: Option<&str>) -> Result<usize> {
    conn.query_row(
        "SELECT count(*) FROM command_intents
         WHERE consumed = 0 AND (?1 IS NULL OR record_id = ?1)",
        [record_id],
        count,
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Recovery {
    pub reserved: usize,
    pub submitting: usize,
}

pub(super) fn recover(conn: &mut Connection, now: i64) -> Result<Recovery> {
    let tx = conn.transaction()?;
    let reserved = tx.execute(
        "UPDATE command_reservations
         SET state = 'effect_unknown', code = NULL, at = ?, pending_hold = 0
         WHERE state = 'reserved'",
        [now],
    )?;
    let submitting = tx.execute(
        "UPDATE command_reservations SET state = 'effect_unknown', at = ? WHERE state = 'submitting'",
        [now],
    )?;
    scrub_choice_answers(&tx, None)?;
    tx.commit()?;
    Ok(Recovery {
        reserved,
        submitting,
    })
}

pub(super) fn held_candidates(conn: &Connection, after: i64) -> Result<Vec<(i64, Reservation)>> {
    let mut statement = conn.prepare(
        "SELECT rowid, principal, record_id, request_id, request_json, digest, receipt_id,
         requested_at, state, code, at, held_at, pending_hold
         FROM command_reservations WHERE rowid > ? AND state = 'held' ORDER BY rowid LIMIT 256",
    )?;
    let mut rows = statement.query([after])?;
    let mut held = Vec::new();
    while let Some(row) = rows.next()? {
        held.push((
            row.get(0)?,
            Reservation {
                principal: row.get(1)?,
                record_id: row.get(2)?,
                request_id: row.get(3)?,
                request_json: row.get(4)?,
                digest: row.get(5)?,
                receipt_id: row.get(6)?,
                requested_at: row.get(7)?,
                state: row.get(8)?,
                code: row.get(9)?,
                at: row.get(10)?,
                held_at: row.get(11)?,
                pending_hold: row.get(12)?,
                executor_json: None,
            },
        ));
    }
    Ok(held)
}

pub(super) fn compact(conn: &Connection, cutoff: i64, now: i64) -> Result<usize> {
    conn.execute(
        "DELETE FROM command_intents WHERE rowid IN (
             SELECT rowid FROM command_intents WHERE consumed = 0 AND expires_at <= ?
             ORDER BY expires_at LIMIT ?
         )",
        params![now, MAINTENANCE_BATCH],
    )?;
    conn.execute(
        "DELETE FROM command_reservations WHERE rowid IN (
             SELECT rowid FROM command_reservations
             WHERE state IN ('admitted', 'refused', 'effect_unknown')
               AND requested_at < ?1 AND at < ?1
             ORDER BY at LIMIT ?2
         )",
        params![cutoff, MAINTENANCE_BATCH],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open() -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn).unwrap();
        conn
    }

    fn row(principal: &str, id: &str, state: State) -> Reservation {
        Reservation {
            principal: principal.into(),
            record_id: "record".into(),
            request_id: id.into(),
            request_json: "{}".into(),
            digest: "digest".into(),
            receipt_id: format!("r_{principal}_{id}"),
            requested_at: 100,
            state,
            code: None,
            at: 110,
            held_at: (state == State::Held).then_some(110),
            pending_hold: false,
            executor_json: None,
        }
    }

    fn binding(principal: &str, hash_byte: u8, expires_at: i64) -> Intent {
        Intent {
            hash: [hash_byte; 32],
            principal: principal.into(),
            record_id: "record".into(),
            transport: "http".into(),
            request_id: "one".into(),
            request_json: "{}".into(),
            digest: "digest".into(),
            expires_at,
            consumed: false,
        }
    }

    #[test]
    fn held_decline_atomic_receipt_and_lost_response_replay() {
        let mut conn = open();
        conn.execute("CREATE TABLE history_facts(receipt_id TEXT UNIQUE)", [])
            .unwrap();
        let hold = row("sender", "original", State::Held);
        let op = row("owner", "decline", State::Admitted);
        let record = |tx: &rusqlite::Transaction<'_>| {
            tx.execute("INSERT INTO history_facts VALUES (?1)", [&hold.receipt_id])?;
            Ok(())
        };
        insert_reservation(&conn, &hold).unwrap();
        assert!(commit_held_decline(&mut conn, &hold, &op, 111, 115, |tx| {
            record(tx)?;
            Err(rusqlite::Error::InvalidQuery)
        })
        .is_err());
        assert_eq!(
            reservation(&conn, "sender", "original").unwrap(),
            Some(hold.clone())
        );
        assert!(reservation(&conn, "owner", "decline").unwrap().is_none());

        assert_eq!(
            commit_held_decline(&mut conn, &hold, &op, 111, 115, record).unwrap(),
            HeldDeclineCommit::Committed
        );
        assert_eq!(
            commit_held_decline(&mut conn, &hold, &op, 116, 115, |_| unreachable!()).unwrap(),
            HeldDeclineCommit::Replay
        );
        let mut conflicting = op.clone();
        conflicting.digest = "changed-intent".into();
        assert_eq!(
            commit_held_decline(&mut conn, &hold, &conflicting, 114, 115, |_| unreachable!())
                .unwrap(),
            HeldDeclineCommit::Conflict
        );
        let original = reservation(&conn, "sender", "original").unwrap().unwrap();
        assert_eq!(original.state, State::Refused);
        assert_eq!(original.code.as_deref(), Some("declined"));
        assert_eq!(reservation(&conn, "owner", "decline").unwrap(), Some(op));
        let fact_count: i64 = conn
            .query_row("SELECT count(*) FROM history_facts", [], |r| r.get(0))
            .unwrap();
        assert_eq!(fact_count, 1);
    }

    #[test]
    fn held_decline_loses_to_released_or_expired_hold() {
        for winner in [State::Submitting, State::Refused] {
            let mut conn = open();
            let hold = row("sender", "original", State::Held);
            assert!(insert_reservation(&conn, &hold).unwrap());
            let op = row("owner", "decline", State::Admitted);
            assert!(transition(
                &conn,
                &hold.principal,
                &hold.request_id,
                Transition {
                    from: State::Held,
                    to: winner,
                    code: (winner == State::Refused).then_some("confirmation_expired"),
                    now: 115,
                    held_at: None,
                }
            )
            .unwrap());
            assert_eq!(
                commit_held_decline(&mut conn, &hold, &op, 114, 115, |_| unreachable!()).unwrap(),
                HeldDeclineCommit::Stale
            );
            assert_eq!(
                commit_held_decline(&mut conn, &hold, &op, 115, 115, |_| unreachable!()).unwrap(),
                HeldDeclineCommit::Expired
            );
            assert!(reservation(&conn, "owner", "decline").unwrap().is_none());
            assert_eq!(
                reservation(&conn, "sender", "original")
                    .unwrap()
                    .unwrap()
                    .state,
                winner
            );
        }
    }

    #[test]
    fn held_decline_racing_expiry_cannot_write_a_second_terminal_fact() {
        use std::sync::mpsc;
        use std::time::Duration;

        let dir = tempfile::tempdir().unwrap();
        let filename = dir.path().join("race.sqlite");
        let mut conn = Connection::open(&filename).unwrap();
        migrate(&mut conn).unwrap();
        conn.execute("CREATE TABLE history_facts(receipt_id TEXT UNIQUE)", [])
            .unwrap();
        let hold = row("sender", "original", State::Held);
        let operation = row("owner", "decline", State::Admitted);
        insert_reservation(&conn, &hold).unwrap();
        let (started, wait_start) = mpsc::channel();
        let (busy, wait_busy) = mpsc::channel();
        let (settled, wait_settled) = mpsc::channel();
        std::thread::scope(|scope| {
            let contender = scope.spawn(move || {
                let expiry = Connection::open(&filename).unwrap();
                expiry.busy_timeout(Duration::ZERO).unwrap();
                let expire = || {
                    transition(
                        &expiry,
                        "sender",
                        "original",
                        Transition {
                            from: State::Held,
                            to: State::Refused,
                            code: Some("confirmation_expired"),
                            now: 115,
                            held_at: None,
                        },
                    )
                };
                wait_start.recv_timeout(Duration::from_secs(5)).unwrap();
                assert_eq!(
                    expire().unwrap_err().sqlite_error_code(),
                    Some(rusqlite::ErrorCode::DatabaseBusy)
                );
                busy.send(()).unwrap();
                wait_settled.recv_timeout(Duration::from_secs(5)).unwrap();
                assert!(!expire().unwrap());
            });
            assert_eq!(
                commit_held_decline(&mut conn, &hold, &operation, 114, 115, |tx| {
                    started.send(()).unwrap();
                    wait_busy.recv_timeout(Duration::from_secs(5)).unwrap();
                    tx.execute("INSERT INTO history_facts VALUES (?1)", [&hold.receipt_id])?;
                    Ok(())
                })
                .unwrap(),
                HeldDeclineCommit::Committed
            );
            settled.send(()).unwrap();
            contender.join().unwrap();
        });
        let original = reservation(&conn, "sender", "original").unwrap().unwrap();
        assert_eq!(original.code.as_deref(), Some("declined"));
        let facts: i64 = conn
            .query_row("SELECT count(*) FROM history_facts", [], |row| row.get(0))
            .unwrap();
        assert_eq!(facts, 1);
    }

    #[test]
    fn held_decline_history_fences_the_exact_source_window() {
        let conn = open();
        conn.execute_batch(
            "CREATE TABLE audit(sequence INTEGER PRIMARY KEY, receipt_id TEXT, at INTEGER,
                action TEXT, node TEXT, endpoint TEXT, decision_fact TEXT);",
        )
        .unwrap();
        let add = |id, receipt, action, endpoint, at| {
            let fact = serde_json::json!({
                "settled_unix_ms": at, "state_epoch": "epoch", "incarnation": 1
            })
            .to_string();
            conn.execute(
                "INSERT INTO audit VALUES (?1,?2,0,?3,'here',?4,?5)",
                params![id, receipt, action, endpoint, fact],
            )
            .unwrap();
        };
        add(1, "one", "held_intent_declined", "worker@here", 10);
        add(2, "hidden", "held_intent_declined", "other@here", 10);
        add(3, "prior", "command_commit", "worker@here", 11);
        add(4, "two", "held_intent_declined", "worker@here", 11);
        add(5, "outside", "held_intent_declined", "worker@here", 15);
        let window = HeldDeclineWindow {
            scopes_json: r#"[{"kind":"session","node":"here","endpoint":"worker@here"}]"#,
            masks_json: "[]",
            filter_json: "null",
            from_ms: 10,
            until_ms: 12,
            before: None,
            through: None,
            limit: 1,
        };
        let page = held_decline_page(&conn, HeldDeclineWindow { ..window }).unwrap();
        assert_eq!(page.facts[0].receipt_id, "two");
        assert_eq!(page.through, 4);
        assert!(page.has_more);
        add(6, "later", "held_intent_declined", "worker@here", 11);
        let next = held_decline_page(
            &conn,
            HeldDeclineWindow {
                before: Some(page.facts[0].sequence),
                through: Some(page.through),
                ..window
            },
        )
        .unwrap();
        assert_eq!(next.facts[0].receipt_id, "one");
        assert!(!next.has_more);
        conn.execute("DELETE FROM audit WHERE sequence = 4", [])
            .unwrap();
        let gap = held_decline_page(
            &conn,
            HeldDeclineWindow {
                before: Some(4),
                through: Some(4),
                ..window
            },
        )
        .unwrap();
        assert!(gap.gap);
        assert!(gap.facts.is_empty());
    }

    #[test]
    fn migration_preserves_other_tables_and_reservations_are_principal_scoped() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE existing(id INTEGER); INSERT INTO existing VALUES (42);")
            .unwrap();
        migrate(&mut conn).unwrap();
        migrate(&mut conn).unwrap();
        assert_eq!(
            conn.query_row("SELECT id FROM existing", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            42
        );
        let a = row("a", "one", State::Reserved);
        assert!(insert_reservation(&conn, &a).unwrap());
        assert!(!insert_reservation(&conn, &a).unwrap());
        let b = row("b", "one", State::Reserved);
        assert!(insert_reservation(&conn, &b).unwrap());
        assert_eq!(reservation(&conn, "a", "one").unwrap(), Some(a));
        assert_eq!(reservation(&conn, "b", "one").unwrap(), Some(b));
    }

    #[test]
    fn compaction_keeps_live_rows_and_respects_both_final_timestamps() {
        let conn = open();
        for (principal, state) in [
            ("old_final", State::Admitted),
            ("reserved", State::Reserved),
            ("held", State::Held),
            ("submitting", State::Submitting),
            ("recent_decision", State::Admitted),
            ("recent_request", State::Admitted),
        ] {
            let mut entry = row(principal, "one", state);
            match principal {
                "recent_decision" => entry.at = 150,
                "recent_request" => entry.requested_at = 150,
                _ => {}
            }
            assert!(insert_reservation(&conn, &entry).unwrap());
        }
        let retained = binding("old_final", 1, 115);
        let unconsumed = binding("old_final", 2, 300);
        let expired = binding("other", 3, 120);
        let live = binding("held", 4, 115);
        for entry in [&retained, &unconsumed, &expired, &live] {
            insert_intent(&conn, entry).unwrap();
        }
        assert!(consume_intent(&conn, &retained.hash).unwrap());
        assert!(!consume_intent(&conn, &retained.hash).unwrap());
        assert!(consume_intent(&conn, &live.hash).unwrap());
        assert_eq!(count_unused_intents(&conn, Some("record")).unwrap(), 2);
        assert_eq!(compact(&conn, 150, 200).unwrap(), 1);
        assert_eq!(count_unused_intents(&conn, Some("record")).unwrap(), 1);
        assert!(reservation(&conn, "old_final", "one").unwrap().is_none());
        for principal in [
            "reserved",
            "held",
            "submitting",
            "recent_decision",
            "recent_request",
        ] {
            assert!(reservation(&conn, principal, "one").unwrap().is_some());
        }
        assert!(intent(&conn, &retained.hash).unwrap().is_none());
        assert!(intent(&conn, &expired.hash).unwrap().is_none());
        assert_eq!(intent(&conn, &unconsumed.hash).unwrap(), Some(unconsumed));
        assert!(intent(&conn, &live.hash).unwrap().unwrap().consumed);
    }

    #[test]
    fn startup_releases_charges_once_and_keeps_receipt_identity() {
        let mut conn = open();
        let mut abandoned = row("a", "one", State::Reserved);
        abandoned.pending_hold = true;
        let submitting = row("a", "two", State::Submitting);
        let held = row("a", "three", State::Held);
        for entry in [&abandoned, &submitting, &held] {
            assert!(insert_reservation(&conn, entry).unwrap());
        }
        assert_eq!(count_reserved(&conn, Some("record")).unwrap(), 1);
        assert_eq!(count_reserved(&conn, Some("other")).unwrap(), 0);
        assert_eq!(count_holds(&conn, None).unwrap(), 2);
        assert_eq!(
            recover(&mut conn, 200).unwrap(),
            Recovery {
                reserved: 1,
                submitting: 1,
            }
        );
        assert_eq!(
            recover(&mut conn, 201).unwrap(),
            Recovery {
                reserved: 0,
                submitting: 0,
            }
        );
        assert_eq!(count_reserved(&conn, None).unwrap(), 0);
        assert_eq!(count_holds(&conn, None).unwrap(), 1);
        let refused = reservation(&conn, "a", "one").unwrap().unwrap();
        assert_eq!(refused.receipt_id, abandoned.receipt_id);
        assert_eq!(
            (refused.state, refused.code.as_deref(), refused.at),
            (State::EffectUnknown, None, 200)
        );
        let unknown = reservation(&conn, "a", "two").unwrap().unwrap();
        assert_eq!(unknown.receipt_id, submitting.receipt_id);
        assert_eq!((unknown.state, unknown.at), (State::EffectUnknown, 200));
        assert_eq!(reservation(&conn, "a", "three").unwrap(), Some(held));
        assert!(!transition(
            &conn,
            "a",
            "two",
            Transition {
                from: State::Submitting,
                to: State::Admitted,
                code: None,
                now: 210,
                held_at: None,
            },
        )
        .unwrap());
    }
}
