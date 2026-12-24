//! Node-side message body capture (opt-in) and its on-demand export.
//!
//! With `--capture-message-bodies` a node keeps the text of each send it accepts in its own
//! database, for `--message-body-retention-secs`, so an owner's Mission Control can show it
//! on request. The policy row exists only while capture is on: no row means nothing is
//! stored and nothing is exported. Startup with capture off deletes every stored body.

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::observe_export::{Error, Scope};

/// Per-message cap on the stored text; longer bodies are cut on a char boundary and marked.
pub const MAX_MESSAGE_BODY_BYTES: usize = 16 * 1024;
pub const DEFAULT_RETENTION_SECS: u64 = 7 * 86400;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum CaptureScope {
    #[default]
    #[value(name = "all")]
    All,
    #[value(name = "owner_attested_outbound")]
    OwnerAttestedOutbound,
}

impl CaptureScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::OwnerAttestedOutbound => "owner_attested_outbound",
        }
    }

    pub fn from_db(value: &str) -> Option<Self> {
        match value {
            "all" => Some(Self::All),
            "owner_attested_outbound" => Some(Self::OwnerAttestedOutbound),
            _ => None,
        }
    }
}

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS message_bodies (
    message_id TEXT PRIMARY KEY,
    created_at INTEGER NOT NULL,
    text TEXT NOT NULL,
    truncated INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_message_bodies_created_at ON message_bodies(created_at);
CREATE TRIGGER IF NOT EXISTS message_body_public_consent_deleted
AFTER DELETE ON message_bodies
BEGIN
    DELETE FROM public_stamps WHERE record='body:' || OLD.message_id;
    DELETE FROM public_party_generations WHERE record='body:' || OLD.message_id;
END;
CREATE TRIGGER IF NOT EXISTS message_body_public_consent_replaced
AFTER UPDATE OF created_at, text, truncated ON message_bodies
BEGIN
    DELETE FROM public_stamps WHERE record='body:' || OLD.message_id;
    DELETE FROM public_party_generations WHERE record='body:' || OLD.message_id;
END;
CREATE TABLE IF NOT EXISTS message_body_policy (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    retention_secs INTEGER NOT NULL,
    scope TEXT NOT NULL DEFAULT 'all'
);
CREATE TABLE IF NOT EXISTS message_body_senders (
    message_id TEXT PRIMARY KEY REFERENCES message_bodies(message_id) ON DELETE CASCADE,
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    capture_scope TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS message_body_audit (
    sequence INTEGER PRIMARY KEY, at INTEGER NOT NULL, peer TEXT NOT NULL,
    route TEXT NOT NULL, message_id TEXT NOT NULL, disposition TEXT NOT NULL,
    response_bytes INTEGER NOT NULL
);";

pub(crate) fn ensure_policy_scope_column(conn: &Connection) -> rusqlite::Result<()> {
    let has_scope: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('message_body_policy') WHERE name = 'scope')",
        [],
        |row| row.get(0),
    )?;
    if !has_scope {
        conn.execute(
            "ALTER TABLE message_body_policy ADD COLUMN scope TEXT NOT NULL DEFAULT 'all'",
            [],
        )?;
    }
    Ok(())
}

/// Applies the daemon's capture policy at startup under `CaptureScope::All`.
pub fn install(conn: &Connection, retention_secs: Option<u64>) -> rusqlite::Result<usize> {
    install_with_scope(conn, retention_secs.map(|r| (r, CaptureScope::All)))
}

/// Applies the daemon's capture policy at startup. `None` turns capture off and deletes
/// every stored body; `Some((retention, scope))` turns it on with `scope` and purges expired bodies.
/// Returns how many bodies were deleted.
pub fn install_with_scope(
    conn: &Connection,
    policy: Option<(u64, CaptureScope)>,
) -> rusqlite::Result<usize> {
    conn.execute_batch(SCHEMA)?;
    ensure_policy_scope_column(conn)?;
    let tx = conn.unchecked_transaction()?;
    let deleted = match policy {
        None => {
            tx.execute("DELETE FROM message_body_policy", [])?;
            tx.execute("DELETE FROM message_bodies", [])?
        }
        Some((retention, scope)) => {
            tx.execute(
                "INSERT OR REPLACE INTO message_body_policy(singleton, retention_secs, scope) VALUES (1, ?1, ?2)",
                params![i64::try_from(retention).unwrap_or(i64::MAX), scope.as_str()],
            )?;
            purge(&tx)?
        }
    };
    tx.commit()?;
    Ok(deleted)
}

fn policy(conn: &Connection) -> rusqlite::Result<Option<(i64, CaptureScope)>> {
    let row = conn
        .query_row(
            "SELECT retention_secs, scope FROM message_body_policy WHERE singleton = 1",
            [],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()?;
    Ok(row.and_then(|(ret, scope)| CaptureScope::from_db(&scope).map(|s| (ret, s))))
}

fn retention(conn: &Connection) -> rusqlite::Result<Option<i64>> {
    Ok(policy(conn)?.map(|(ret, _)| ret))
}

fn cutoff(retention: i64) -> i64 {
    crate::storage::now_epoch_secs().saturating_sub(retention)
}

pub(crate) const CAPTURE_DISABLED_HEADER: &str = "xmsg-message-capture";

/// Stores an accepted send's body when capture is on in `CaptureScope::All`; a no-op when
/// capture is off or narrowed to `CaptureScope::OwnerAttestedOutbound`.
pub fn capture(
    conn: &Connection,
    message_id: &str,
    text: &str,
    created_at: i64,
) -> rusqlite::Result<()> {
    let Some((_, CaptureScope::All)) = policy(conn)? else {
        return Ok(());
    };
    store(conn, message_id, text, created_at).map(|_| ())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn capture_send(
    conn: &Connection,
    state: &crate::http::AppState,
    message_id: &str,
    text: &str,
    created_at: i64,
    sender: Option<&crate::registry::Session>,
    local_addressee: Option<&crate::http::ResolvedTarget>,
    owner_author: Option<&crate::owner_attested_send::Author>,
) -> rusqlite::Result<()> {
    let Some((_, scope)) = policy(conn)? else {
        return Ok(());
    };
    let attested_owner = owner_author
        .map(|author| (&author.actor.issuer, &author.actor.subject))
        .filter(|(issuer, subject)| !issuer.is_empty() && !subject.is_empty());
    if scope == CaptureScope::OwnerAttestedOutbound && attested_owner.is_none() {
        return Ok(());
    }
    let inserted = store(conn, message_id, text, created_at)?;
    if let Some((issuer, subject)) = attested_owner {
        conn.execute(
            "INSERT OR REPLACE INTO message_body_senders(message_id, issuer, subject, capture_scope)
             VALUES (?1, ?2, ?3, ?4)",
            params![message_id, issuer.as_str(), subject.as_str(), scope.as_str()],
        )?;
    } else {
        conn.execute(
            "DELETE FROM message_body_senders WHERE message_id = ?1",
            [message_id],
        )?;
    }
    if inserted {
        crate::public_selection::stamp_record_for_attested_parties(
            conn,
            state,
            &format!("body:{message_id}"),
            [
                sender,
                local_addressee
                    .filter(|target| !target.is_parked())
                    .map(crate::http::ResolvedTarget::session),
            ],
        )?;
    }
    Ok(())
}

fn store(
    conn: &Connection,
    message_id: &str,
    text: &str,
    created_at: i64,
) -> rusqlite::Result<bool> {
    if retention(conn)?.is_none() {
        return Ok(false);
    }
    let (text, truncated) = truncate(text);
    let inserted = conn.execute(
        "INSERT INTO message_bodies(message_id, created_at, text, truncated) VALUES (?1, ?2, ?3, ?4) ON CONFLICT(message_id) DO NOTHING",
        params![message_id, created_at, text, truncated],
    )? != 0;
    if !inserted {
        // An earlier attempt's capture time or parties cannot authorize replacement bytes.
        conn.execute(
            "UPDATE message_bodies SET created_at=?2,text=?3,truncated=?4 WHERE message_id=?1",
            params![message_id, created_at, text, truncated],
        )?;
    }
    Ok(inserted)
}

/// Drops the body of a send that was not delivered, with its message record.
pub fn forget(conn: &Connection, message_id: &str) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM message_bodies WHERE message_id = ?1",
        [message_id],
    )?;
    Ok(())
}

/// Deletes bodies past the retention window (all of them when capture is off).
pub fn purge(conn: &Connection) -> rusqlite::Result<usize> {
    let recipient = crate::recipient_body::purge(conn)?;
    let own = match retention(conn)? {
        Some(retention) => conn.execute(
            "DELETE FROM message_bodies WHERE created_at < ?1",
            [cutoff(retention)],
        ),
        None => conn.execute("DELETE FROM message_bodies", []),
    }?;
    Ok(own.saturating_add(recipient))
}

pub(crate) fn truncate(text: &str) -> (&str, bool) {
    if text.len() <= MAX_MESSAGE_BODY_BYTES {
        return (text, false);
    }
    let mut end = MAX_MESSAGE_BODY_BYTES;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    (&text[..end], true)
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageQuery {
    #[serde(default)]
    pub v: u8,
    pub message_id: String,
    #[serde(default)]
    pub audience: crate::observe_export::Audience,
}

impl MessageQuery {
    pub fn validate(&self) -> Result<(), Error> {
        if self.v != 2
            || self.message_id.is_empty()
            || self.message_id.len() > 256
            || !self.message_id.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(Error::BadQuery);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExportMessageBody {
    pub created_at: i64,
    pub text: String,
    pub truncated: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExportMessageBodyResponse {
    pub v: u8,
    pub node: String,
    pub message_id: String,
    pub body: Option<ExportMessageBody>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoints: Option<(String, String)>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReadError {
    /// Capture is off on this node: nothing is stored, so nothing is exported.
    Disabled,
    Unavailable,
}

/// Reads one message's body for an authenticated peer under `scope`, applying the same
/// both-endpoints `targets` rule as reply text, and commits a `released` (or `empty`)
/// audit row before returning: an audit that cannot be written releases nothing.
pub fn export(
    conn: &Connection,
    scope: &Scope,
    peer: &str,
    route: &str,
    message_id: &str,
) -> Result<ExportMessageBodyResponse, ReadError> {
    let refuse = |disposition: &str| {
        let _ = audit(conn, peer, route, message_id, disposition, 0);
    };
    let Some(retention) = retention(conn).map_err(|_| ReadError::Unavailable)? else {
        refuse("disabled");
        return Err(ReadError::Disabled);
    };
    let stored = stored_body(conn, message_id, retention)?;
    let endpoints = crate::storage::get_message_endpoints(conn, message_id)
        .map_err(|_| ReadError::Unavailable)?
        .map(|(from, to)| {
            (
                crate::observe_export::normalize_message_endpoint(&from).to_owned(),
                crate::observe_export::normalize_message_endpoint(&to).to_owned(),
            )
        });
    let allowed = !scope.has_targets()
        || endpoints
            .as_ref()
            .is_some_and(|(from, to)| scope.allows(from) && scope.allows(to));
    let response = ExportMessageBodyResponse {
        v: 2,
        node: scope.node().to_owned(),
        message_id: message_id.to_owned(),
        body: stored.filter(|_| allowed),
        endpoints: endpoints.filter(|_| allowed),
    };
    let bytes = serde_json::to_vec(&response)
        .map_err(|_| ReadError::Unavailable)?
        .len();
    let disposition = if response.body.is_some() {
        "released"
    } else {
        "empty"
    };
    audit(conn, peer, route, message_id, disposition, bytes).map_err(|_| ReadError::Unavailable)?;
    Ok(response)
}

/// Sender-scoped readback of an owner-attested outbound message body captured under
/// `CaptureScope::OwnerAttestedOutbound`. Does not fall back to `CaptureScope::All` rows,
/// does not widen federation `Scope` export, and commits a `message_body_audit` row before
/// returning.
pub fn export_sender_readback(
    conn: &Connection,
    node: &str,
    peer: &str,
    route: &str,
    message_id: &str,
    sender_issuer: &str,
    sender_subject: &str,
) -> Result<ExportMessageBodyResponse, ReadError> {
    let refuse = |disposition: &str| {
        let _ = audit(conn, peer, route, message_id, disposition, 0);
    };
    let Some((retention, _scope)) = policy(conn).map_err(|_| ReadError::Unavailable)? else {
        refuse("disabled");
        return Err(ReadError::Disabled);
    };
    let stored = if sender_issuer.is_empty() || sender_subject.is_empty() {
        None
    } else {
        conn.query_row(
            "SELECT m.created_at, m.text, m.truncated
             FROM message_bodies m
             JOIN message_body_senders s ON s.message_id = m.message_id
             WHERE m.message_id = ?1
               AND m.created_at >= ?2
               AND s.capture_scope = ?3
               AND s.issuer = ?4
               AND s.subject = ?5",
            params![
                message_id,
                cutoff(retention),
                CaptureScope::OwnerAttestedOutbound.as_str(),
                sender_issuer,
                sender_subject,
            ],
            |r| {
                Ok(ExportMessageBody {
                    created_at: r.get(0)?,
                    text: r.get(1)?,
                    truncated: r.get(2)?,
                })
            },
        )
        .optional()
        .map_err(|_| ReadError::Unavailable)?
    };
    let endpoints = if stored.is_some() {
        crate::storage::get_message_endpoints(conn, message_id)
            .map_err(|_| ReadError::Unavailable)?
            .map(|(from, to)| {
                (
                    crate::observe_export::normalize_message_endpoint(&from).to_owned(),
                    crate::observe_export::normalize_message_endpoint(&to).to_owned(),
                )
            })
    } else {
        None
    };
    let response = ExportMessageBodyResponse {
        v: 2,
        node: node.to_owned(),
        message_id: message_id.to_owned(),
        body: stored,
        endpoints,
    };
    let bytes = serde_json::to_vec(&response)
        .map_err(|_| ReadError::Unavailable)?
        .len();
    let disposition = if response.body.is_some() {
        "released"
    } else {
        "empty"
    };
    audit(conn, peer, route, message_id, disposition, bytes).map_err(|_| ReadError::Unavailable)?;
    Ok(response)
}

#[cfg(test)]
pub(crate) fn store_sender_body_for_test(
    conn: &Connection,
    message_id: &str,
    text: &str,
    created_at: i64,
    author: &crate::owner_attested_send::Author,
) -> rusqlite::Result<()> {
    store(conn, message_id, text, created_at)?;
    conn.execute(
        "INSERT OR REPLACE INTO message_body_senders(message_id, issuer, subject, capture_scope)
         VALUES (?1, ?2, ?3, ?4)",
        params![
            message_id,
            author.actor.issuer.as_str(),
            author.actor.subject.as_str(),
            CaptureScope::OwnerAttestedOutbound.as_str(),
        ],
    )?;
    Ok(())
}

fn stored_body(
    conn: &Connection,
    message_id: &str,
    retention: i64,
) -> Result<Option<ExportMessageBody>, ReadError> {
    conn
        .query_row(
            "SELECT created_at, text, truncated FROM message_bodies WHERE message_id = ?1 AND created_at >= ?2",
            params![message_id, cutoff(retention)],
            |r| {
                Ok(ExportMessageBody {
                    created_at: r.get(0)?,
                    text: r.get(1)?,
                    truncated: r.get(2)?,
                })
            },
        )
        .optional()
        .map_err(|_| ReadError::Unavailable)
}

/// Authenticated source reply; the collector releases only `body` to the browser.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct PublicMessageBodyResponse {
    pub(crate) v: u8,
    pub(crate) node: String,
    pub(crate) message_id: String,
    pub(crate) body: ExportMessageBody,
    pub(crate) witness: crate::public_selection::Key,
    pub(crate) consent_epoch: i64,
    pub(crate) endpoints: (String, String),
}

impl PublicMessageBodyResponse {
    pub(crate) fn valid_for(&self, node: &str, message_id: &str) -> bool {
        self.v == 2
            && self.node == node
            && self.message_id == message_id
            && self.body.text.len() <= MAX_MESSAGE_BODY_BYTES
            && !self.witness.generation.is_empty()
            && [&self.endpoints.0, &self.endpoints.1]
                .into_iter()
                .any(|endpoint| {
                    crate::observe_export::local_party_id(endpoint, node)
                        == Some(self.witness.session_id.as_str())
                })
    }
}

#[derive(PartialEq, Eq)]
pub(crate) struct PublicCapture {
    response: PublicMessageBodyResponse,
}

pub(crate) fn capture_public(
    conn: &Connection,
    scope: &Scope,
    message_id: &str,
) -> rusqlite::Result<Option<PublicCapture>> {
    use crate::{observe_export, public_selection, storage};

    let Some(retention) = retention(conn)? else {
        return Ok(None);
    };
    let Some(config) = public_selection::stored_config(conn)? else {
        return Ok(None);
    };
    let Some(message) = storage::get_message(conn, message_id)? else {
        return Ok(None);
    };
    if !matches!(
        message.outcome.as_str(),
        "accepted" | "delivered" | "queued"
    ) {
        return Ok(None);
    }
    let Some((from, to)) = storage::get_message_endpoints(conn, message_id)? else {
        return Ok(None);
    };
    let endpoints = (
        observe_export::normalize_message_endpoint(&from).to_owned(),
        observe_export::normalize_message_endpoint(&to).to_owned(),
    );
    if scope.has_targets() && !(scope.allows(&endpoints.0) && scope.allows(&endpoints.1)) {
        return Ok(None);
    }
    let local_parties: Vec<_> = [&endpoints.0, &endpoints.1]
        .into_iter()
        .filter_map(|endpoint| observe_export::local_party_id(endpoint, scope.node()))
        .collect();
    let record = format!("body:{message_id}");
    let mut witnesses =
        public_selection::candidate_keys_for_parties(conn, &record, &local_parties)?;
    witnesses.sort_by(|a, b| (&a.session_id, &a.generation).cmp(&(&b.session_id, &b.generation)));
    for witness in witnesses {
        if !public_selection::releasable(conn, &config, &record, std::slice::from_ref(&witness))? {
            continue;
        }
        let Some(body) =
            stored_body(conn, message_id, retention).map_err(|_| rusqlite::Error::InvalidQuery)?
        else {
            return Ok(None);
        };
        return Ok(Some(PublicCapture {
            response: PublicMessageBodyResponse {
                v: 2,
                node: scope.node().to_owned(),
                message_id: message_id.to_owned(),
                body,
                witness,
                consent_epoch: public_selection::epoch(conn)?,
                endpoints,
            },
        }));
    }
    Ok(None)
}

impl PublicCapture {
    pub(crate) fn matches_response(&self, response: &PublicMessageBodyResponse) -> bool {
        self.response == *response
    }

    pub(crate) fn release(
        self,
        conn: &Connection,
        scope: &Scope,
        peer: &str,
    ) -> rusqlite::Result<Option<Vec<u8>>> {
        let tx = conn.unchecked_transaction()?;
        if capture_public(&tx, scope, &self.response.message_id)?.as_ref() != Some(&self) {
            return Ok(None);
        }
        let bytes =
            serde_json::to_vec(&self.response).map_err(|_| rusqlite::Error::InvalidQuery)?;
        crate::public_selection::record_public_read(
            &tx,
            peer,
            &self.response.witness.session_id,
            &self.response.witness.generation,
            "message_body_ok",
            bytes.len(),
            crate::storage::now_epoch_secs(),
        )?;
        tx.commit()?;
        Ok(Some(bytes))
    }
}

pub(crate) fn audit(
    conn: &Connection,
    peer: &str,
    route: &str,
    message_id: &str,
    disposition: &str,
    bytes: usize,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO message_body_audit(at, peer, route, message_id, disposition, response_bytes) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            crate::storage::now_epoch_secs(),
            peer,
            route,
            message_id,
            disposition,
            bytes as i64
        ],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        crate::storage::init_db(&conn).unwrap();
        conn
    }

    fn count(conn: &Connection) -> i64 {
        conn.query_row("SELECT count(*) FROM message_bodies", [], |r| r.get(0))
            .unwrap()
    }

    #[test]
    fn msgbody_capture_off_stores_nothing_and_refuses_export() {
        let conn = db();
        install(&conn, None).unwrap();
        capture(
            &conn,
            "m-1",
            "MSGBODY_OFF_CANARY",
            crate::storage::now_epoch_secs(),
        )
        .unwrap();
        assert_eq!(count(&conn), 0, "capture off stored a body");
        let scope = Scope::new("n1", "collector", None, false).unwrap();
        assert_eq!(
            export(&conn, &scope, "collector", "direct", "m-1"),
            Err(ReadError::Disabled)
        );
        // Positive control: the same capture with the opt-in on stores the body.
        install(&conn, Some(DEFAULT_RETENTION_SECS)).unwrap();
        capture(
            &conn,
            "m-1",
            "MSGBODY_OFF_CANARY",
            crate::storage::now_epoch_secs(),
        )
        .unwrap();
        assert_eq!(count(&conn), 1);
    }

    fn body_bus(capture_on: bool) -> (tempfile::TempDir, std::sync::Arc<crate::http::AppState>) {
        use std::sync::{atomic::AtomicU64, Arc, Mutex};
        let conn = db();
        install(&conn, capture_on.then_some(DEFAULT_RETENTION_SECS)).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let state = Arc::new(crate::http::AppState {
            max_attachment_bytes: 8 * 1024 * 1024,
            sessions_dirs: vec![dir.path().join("sessions")],
            agy_config: crate::agy::AgyConfig {
                presence_dir: dir.path().join("presence"),
                brain_dir: dir.path().join("brain"),
                ..Default::default()
            },
            agy_store: crate::agy::new_agy_store(),
            pi_store: crate::pi::new_pi_store(),
            pi_notify_tx: tokio::sync::broadcast::channel(16).0,
            svc_store: crate::svc::new_svc_store(),
            svc_notify_tx: tokio::sync::broadcast::channel(16).0,
            node_name: "msgbody-host".into(),
            max_body: 65536,
            request_counter: AtomicU64::new(1),
            db: Arc::new(Mutex::new(conn)),
            notify_tx: tokio::sync::broadcast::channel(16).0,
            reply_ttl: std::time::Duration::from_secs(3600),
            idempotency_ttl: std::time::Duration::from_secs(86400),
            long_poll_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
            fed_state: None,
        });
        (dir, state)
    }

    /// Sends through the bus to `to`; "pi-msgbody" is a live pi session (this test process).
    #[cfg(target_os = "linux")]
    async fn send_through_the_bus(capture_on: bool, to: &str, text: &str) -> Connection {
        use std::sync::Arc;
        let (_dir, state) = body_bus(capture_on);
        let pid = std::process::id();
        let start =
            crate::process::starttime(std::path::Path::new(crate::process::LIVE_PROC_ROOT), pid)
                .unwrap();
        let session = crate::claim::mint_uuid_v4();
        crate::labels::register(
            &state.db.lock().unwrap(),
            "pi",
            &session,
            "mint:body",
            Some("pi-msgbody"),
            None,
        )
        .unwrap();
        state.pi_store.write().unwrap().insert(
            session.clone(),
            crate::pi::PiSessionInfo {
                pid,
                session_id: session,
                name: Some("pi-msgbody".into()),
                starttime: start,
                registered_at: 1000,
                cwd: "/tmp".into(),
                reg: "mint:body".into(),
            },
        );
        let sender = crate::surface::Sender::Anonymous("msgbody-sender".into());
        let sent = crate::surface::send(&state, &sender, to, text, None).await;
        assert_eq!(sent.is_ok(), to == "pi-msgbody", "{:?}", sent.err());
        let state = Arc::try_unwrap(state).ok().unwrap();
        Arc::try_unwrap(state.db)
            .ok()
            .unwrap()
            .into_inner()
            .unwrap()
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn msgbody_an_accepted_send_is_captured_only_with_the_opt_in() {
        let on = send_through_the_bus(true, "pi-msgbody", "MSGBODY_SEND_BODY").await;
        let rows: Vec<(String, String)> = on
            .prepare(
                "SELECT m.id, b.text FROM messages m JOIN message_bodies b ON b.message_id = m.id",
            )
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(
            rows.len(),
            1,
            "the send's body was not captured under its message id"
        );
        assert_eq!(rows[0].1, "MSGBODY_SEND_BODY");
        let off = send_through_the_bus(false, "pi-msgbody", "MSGBODY_SEND_BODY").await;
        let messages: i64 = off
            .query_row("SELECT count(*) FROM messages", [], |r| r.get(0))
            .unwrap();
        assert_eq!(messages, 1, "control: the send was recorded");
        assert_eq!(count(&off), 0, "capture off stored the send's body");
        // A send that is not delivered leaves neither its record nor its body.
        let failed = send_through_the_bus(true, "nobody-here", "MSGBODY_SEND_BODY").await;
        assert_eq!(count(&failed), 0, "an undelivered send kept its body");
    }

    #[tokio::test]
    async fn public_body_stamps_only_its_attested_parties_at_capture() {
        use crate::{
            public_selection::{self, Config, Harness, Key, Observation},
            registry::{Session, SessionsQuery},
            surface::{send, Sender},
        };
        const PUBLIC: &str = "11111111-1111-4111-8111-111111111111";
        const PRIVATE: &str = "22222222-2222-4222-8222-222222222222";
        const OTHER: &str = "33333333-3333-4333-8333-333333333333";

        for capture_on in [true, false] {
            let (dir, mut state) = body_bus(capture_on);
            let shared = dir.path().join("shared");
            let private = dir.path().join("private");
            for root_dir in [&shared, &private] {
                std::fs::create_dir(root_dir).unwrap();
            }
            let shared = shared.canonicalize().unwrap();
            let private = private.canonicalize().unwrap();
            let pid = std::process::id();
            let proc_root = &state.agy_config.proc_root;
            let start = crate::process::starttime(proc_root, pid).unwrap();
            let boot = crate::process_identity::launch_boot_id().unwrap();
            let mut config: Config = serde_json::from_value(serde_json::json!({
                "public_roots":[shared],
            }))
            .unwrap();
            let observations: Vec<_> = [PUBLIC, PRIVATE, OTHER]
                .into_iter()
                .map(|id| {
                    let session =
                        crate::agy::AgySessionInfo::new(id.into(), pid, start.clone(), None);
                    let key = Key::new(id, &session.reg);
                    state.agy_store.write().unwrap().insert(id.into(), session);
                    Observation {
                        harness: Harness::Agy,
                        key,
                        tuple: format!("fixture-{id}"),
                        cwd: if id == PUBLIC {
                            shared.clone()
                        } else {
                            private.clone()
                        },
                        name: id.into(),
                        ancestors: vec![],
                        position: None,
                        pid: Some(pid),
                        proc_start: Some(start.clone()),
                        boot_id: Some(boot.clone()),
                    }
                })
                .collect();
            let now = crate::storage::now_epoch_secs();
            public_selection::reconcile(&mut state.db.lock().unwrap(), &config, &observations, now)
                .unwrap();
            let sessions = crate::agy::list_agy_sessions(
                &state.agy_config,
                &state.agy_store,
                &SessionsQuery::default(),
            );
            let caller = |id| -> Session {
                sessions
                    .iter()
                    .find(|session| session.session_id == id)
                    .unwrap()
                    .clone()
            };
            let outbound = send(
                &state,
                &Sender::Session(caller(PUBLIC)),
                PRIVATE,
                "outbound",
                None,
            )
            .await
            .unwrap();
            let inbound = send(
                &state,
                &Sender::Session(caller(PRIVATE)),
                PUBLIC,
                "inbound",
                None,
            )
            .await
            .unwrap();
            let same_thread = send(
                &state,
                &Sender::Session(caller(PRIVATE)),
                OTHER,
                "private exchange",
                None,
            )
            .await
            .unwrap();
            let mut stale_sender = caller(PUBLIC);
            stale_sender.pid = pid.saturating_add(1);
            let stale = send(
                &state,
                &Sender::Session(stale_sender),
                PRIVATE,
                "stale sender",
                None,
            )
            .await
            .unwrap();

            // Re-registration can reuse the same process before the public poll sees it.
            let registration = state.agy_store.read().unwrap()[PUBLIC].reg.clone();
            state
                .agy_store
                .write()
                .unwrap()
                .get_mut(PUBLIC)
                .unwrap()
                .reg = "new-registration".into();
            let unresolved_generation = send(
                &state,
                &Sender::Session(caller(PRIVATE)),
                PUBLIC,
                "new registration before the poll",
                None,
            )
            .await
            .unwrap();
            state
                .agy_store
                .write()
                .unwrap()
                .get_mut(PUBLIC)
                .unwrap()
                .reg = registration;

            let record = |id: &str| format!("body:{id}");
            let stamped = |db: &Connection, id: &str| -> Vec<String> {
                db.prepare(
                    "SELECT session_id FROM public_stamps WHERE record=?1 ORDER BY session_id",
                )
                .unwrap()
                .query_map([record(id)], |row| row.get(0))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap()
            };
            {
                let mut db = state.db.lock().unwrap();
                db.execute(
                    "UPDATE messages SET thread_id=?1 WHERE id=?2",
                    params![outbound.message_id, same_thread.message_id],
                )
                .unwrap();
                for message in [&outbound, &inbound] {
                    assert_eq!(
                        stamped(&db, &message.message_id),
                        if capture_on { vec![PUBLIC] } else { vec![] }
                    );
                }
                for message in [&same_thread, &stale, &unresolved_generation] {
                    assert!(stamped(&db, &message.message_id).is_empty());
                }
                let parties = public_selection::candidate_keys_for_parties(
                    &db,
                    &record(&inbound.message_id),
                    &[PUBLIC, PRIVATE, OTHER],
                )
                .unwrap();
                assert_eq!(parties.len(), if capture_on { 2 } else { 0 });
                assert!(!parties.contains(&observations[2].key));
                if capture_on {
                    assert!(parties.contains(&observations[0].key));
                    assert!(parties.contains(&observations[1].key));
                }
                config.public_roots.push(private);
                public_selection::reconcile(&mut db, &config, &observations, now + 1).unwrap();
                assert!(stamped(&db, &same_thread.message_id).is_empty());
                assert!(stamped(&db, &stale.message_id).is_empty());
                public_selection::stamp(&db, "msg:imported-body", &[observations[0].key.clone()])
                    .unwrap();
                capture(&db, "imported-body", "owner-only copy", now).unwrap();
                assert!(stamped(&db, "imported-body").is_empty());
                assert!(public_selection::candidate_keys_for_parties(
                    &db,
                    &record("imported-body"),
                    &[PUBLIC],
                )
                .unwrap()
                .is_empty());
                // Plant a matching process witness to isolate the parked-route check.
                let parked = crate::http::ResolvedTarget::Parked {
                    session: caller(PUBLIC),
                    expires_at: now + 60,
                };
                capture_send(
                    &db,
                    &state,
                    "parked-fixture",
                    "parked body",
                    now,
                    None,
                    Some(&parked),
                    None,
                )
                .unwrap();
                assert!(stamped(&db, "parked-fixture").is_empty());
                assert!(public_selection::candidate_keys_for_parties(
                    &db,
                    &record("parked-fixture"),
                    &[PUBLIC]
                )
                .unwrap()
                .is_empty());
                assert_eq!(count(&db), if capture_on { 7 } else { 0 });

                // Deletion or replacement invalidates the old capture's proof.
                forget(&db, &inbound.message_id).unwrap();
                assert!(stamped(&db, &inbound.message_id).is_empty());
                assert!(public_selection::candidate_keys_for_parties(
                    &db,
                    &record(&inbound.message_id),
                    &[PUBLIC, PRIVATE],
                )
                .unwrap()
                .is_empty());
                capture_send(
                    &db,
                    &state,
                    &outbound.message_id,
                    "replacement bytes",
                    now + 1,
                    Some(&caller(PUBLIC)),
                    Some(&crate::http::ResolvedTarget::Agy(caller(PRIVATE))),
                    None,
                )
                .unwrap();
                assert!(stamped(&db, &outbound.message_id).is_empty());
                assert!(public_selection::candidate_keys_for_parties(
                    &db,
                    &record(&outbound.message_id),
                    &[PUBLIC, PRIVATE],
                )
                .unwrap()
                .is_empty());
            }

            if capture_on {
                let id = send_after_cached_route_fails(
                    &mut state,
                    &Sender::Session(caller(PUBLIC)),
                    PRIVATE,
                )
                .await;
                let db = state.db.lock().unwrap();
                assert_eq!(stamped(&db, &id), vec![PUBLIC]);
                assert_eq!(
                    public_selection::candidate_keys_for_parties(
                        &db,
                        &record(&id),
                        &[PUBLIC, PRIVATE],
                    )
                    .unwrap(),
                    vec![observations[0].key.clone()]
                );
            }
        }
    }

    async fn send_after_cached_route_fails(
        app: &mut std::sync::Arc<crate::http::AppState>,
        sender: &crate::surface::Sender,
        recipient: &str,
    ) -> String {
        use crate::fed::{FedState, PeersMap, RateLimiter};
        use std::sync::{atomic::AtomicU64, Arc};

        let mut peers = PeersMap::empty();
        peers
            .insert(
                serde_json::from_value(serde_json::json!({
                    "name":"unreachable.fixture", "address":"127.0.0.1:0",
                    "pin":"a".repeat(64), "allow":["send","list"],
                }))
                .unwrap(),
            )
            .unwrap();
        let fed = Arc::new(FedState {
            discovery: Default::default(),
            node_name: app.node_name.clone(),
            peers: Arc::new(peers).into(),
            cert_der: vec![],
            cert_chain_der: vec![],
            key_der: vec![],
            rate_limiter: Arc::new(RateLimiter::new(600, 200)),
            db: app.db.clone(),
            sessions_dirs: app.sessions_dirs.clone(),
            agy_config: app.agy_config.clone(),
            agy_store: app.agy_store.clone(),
            pi_store: app.pi_store.clone(),
            pi_notify_tx: app.pi_notify_tx.clone(),
            svc_store: app.svc_store.clone(),
            svc_notify_tx: app.svc_notify_tx.clone(),
            notify_tx: app.notify_tx.clone(),
            max_body: app.max_body,
            max_attachment_bytes: app.max_attachment_bytes,
            is_leaf: false,
            leaf_principal: None,
            outbound_replies_pushed: Arc::new(AtomicU64::new(0)),
            dynamic_tls: Default::default(),
            reply_ttl: app.reply_ttl,
            list_queries: Default::default(),
            plugin_snapshot_cache: Default::default(),
        });
        Arc::get_mut(app).unwrap().fed_state = Some(fed.clone());
        crate::mesh::remember(app, recipient, "unreachable.fixture");
        assert!(matches!(
            crate::mesh::resolve(app, &fed, recipient).await.unwrap(),
            crate::mesh::Dest::Peer { cached: true, .. }
        ));
        let result = crate::surface::send(app, sender, recipient, "cached route fallback", None)
            .await
            .unwrap();
        assert_eq!(result.address, format!("{recipient}@{}", app.node_name));
        assert!(crate::storage::cached_location(
            &app.db.lock().unwrap(),
            recipient,
            crate::storage::now_epoch_secs(),
            crate::mesh::CACHE_TTL_SECS,
        )
        .unwrap()
        .is_none());
        result.message_id
    }

    /// A service addressee must match the exact live registration.
    #[tokio::test]
    async fn public_body_service_stamp_binds_exact_registration() {
        use crate::{
            public_selection::{self, Config, Harness, Key, Observation},
            surface::{send, Sender},
        };
        const SERVICE: &str = "gate574-service";
        let (dir, state) = body_bus(true);
        let shared = dir.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        let shared = shared.canonicalize().unwrap();
        let proc_root = state.agy_config.proc_root.clone();
        let pid = std::process::id();
        let start = crate::process::starttime(&proc_root, pid).unwrap();
        let ppid = std::os::unix::process::parent_id();
        let pstart = crate::process::starttime(&proc_root, ppid).unwrap();
        let boot = crate::process_identity::launch_boot_id().unwrap();
        let config: Config =
            serde_json::from_value(serde_json::json!({"public_roots":[shared]})).unwrap();
        let now = crate::storage::now_epoch_secs();
        let entry = |p: u32, s: &str, at: i64| crate::svc::SvcSessionInfo {
            session_id: SERVICE.into(),
            name: SERVICE.into(),
            pid: p,
            starttime: s.into(),
            cwd: shared.to_string_lossy().into_owned(),
            registered_at: at,
            token: 1,
            liveness: None,
        };
        state
            .svc_store
            .write()
            .unwrap()
            .insert(SERVICE.into(), entry(pid, &start, now));
        let registration = format!("{pid}:{start}:{now}");
        let obs = vec![Observation {
            harness: Harness::Svc,
            key: Key::new(SERVICE, &registration),
            tuple: registration.clone(),
            cwd: shared.clone(),
            name: SERVICE.into(),
            ancestors: vec![],
            position: None,
            pid: Some(pid),
            proc_start: Some(start.clone()),
            boot_id: Some(boot),
        }];
        public_selection::reconcile(&mut state.db.lock().unwrap(), &config, &obs, now).unwrap();
        let stamped = |id: &str| -> Vec<String> {
            let db = state.db.lock().unwrap();
            let mut st = db
                .prepare("SELECT session_id||'|'||generation FROM public_stamps WHERE record=?1")
                .unwrap();
            let rows = st
                .query_map([format!("body:{id}")], |r| r.get(0))
                .unwrap()
                .collect::<rusqlite::Result<Vec<String>>>()
                .unwrap();
            rows
        };
        let anon = Sender::Anonymous("gate574".into());
        // A: control, consistent registration.
        let a = send(&state, &anon, SERVICE, "control", None).await.unwrap();
        // B: same process re-registers (registered_at moves) before the public poll.
        state
            .svc_store
            .write()
            .unwrap()
            .insert(SERVICE.into(), entry(pid, &start, now + 7));
        let b = send(&state, &anon, SERVICE, "re-registered", None)
            .await
            .unwrap();
        // C: the name is now held by another live process (stale public row).
        state
            .svc_store
            .write()
            .unwrap()
            .insert(SERVICE.into(), entry(ppid, &pstart, now));
        let c = send(&state, &anon, SERVICE, "replaced", None)
            .await
            .unwrap();
        let (sa, sb, sc) = (
            stamped(&a.message_id),
            stamped(&b.message_id),
            stamped(&c.message_id),
        );
        assert_eq!(
            sa,
            vec![format!("{SERVICE}|{registration}")],
            "control arm did not stamp"
        );
        assert!(
            sb.is_empty(),
            "re-registered service stamped the old generation"
        );
        assert!(
            sc.is_empty(),
            "replaced service stamped the stale generation"
        );
    }

    #[test]
    fn msgbody_turning_capture_off_deletes_stored_bodies() {
        let conn = db();
        install(&conn, Some(DEFAULT_RETENTION_SECS)).unwrap();
        let now = crate::storage::now_epoch_secs();
        capture(&conn, "m-1", "one", now).unwrap();
        capture(&conn, "m-2", "two", now).unwrap();
        assert_eq!(count(&conn), 2);
        assert_eq!(install(&conn, Some(DEFAULT_RETENTION_SECS)).unwrap(), 0);
        assert_eq!(count(&conn), 2, "restart with capture on kept fresh bodies");
        assert_eq!(install(&conn, None).unwrap(), 2);
        assert_eq!(count(&conn), 0, "capture off left stored bodies behind");
    }

    #[test]
    fn msgbody_retention_purge_and_read_window() {
        let conn = db();
        install(&conn, Some(3600)).unwrap();
        let now = crate::storage::now_epoch_secs();
        capture(&conn, "old", "OLD_BODY", now - 7200).unwrap();
        capture(&conn, "new", "NEW_BODY", now).unwrap();
        let scope = Scope::new("n1", "collector", None, false).unwrap();
        // An expired body is not exported even before the purge runs.
        let old = export(&conn, &scope, "collector", "direct", "old").unwrap();
        assert!(old.body.is_none(), "expired body exported");
        // The existing reply purge path removes it.
        crate::storage::purge_replies(&conn, 604800).unwrap();
        let left: Vec<String> = conn
            .prepare("SELECT message_id FROM message_bodies")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(left, vec!["new".to_string()]);
        let new = export(&conn, &scope, "collector", "direct", "new").unwrap();
        assert_eq!(new.body.unwrap().text, "NEW_BODY");
    }

    #[test]
    fn msgbody_size_cap_truncates_on_char_boundary_and_marks_it() {
        let conn = db();
        install(&conn, Some(DEFAULT_RETENTION_SECS)).unwrap();
        let long = format!("é{}", "x".repeat(MAX_MESSAGE_BODY_BYTES));
        capture(&conn, "big", &long, crate::storage::now_epoch_secs()).unwrap();
        capture(&conn, "small", "short", crate::storage::now_epoch_secs()).unwrap();
        let scope = Scope::new("n1", "collector", None, false).unwrap();
        let big = export(&conn, &scope, "collector", "direct", "big")
            .unwrap()
            .body
            .unwrap();
        assert!(big.truncated);
        assert!(big.text.len() <= MAX_MESSAGE_BODY_BYTES);
        assert!(big.text.len() >= MAX_MESSAGE_BODY_BYTES - 1);
        let small = export(&conn, &scope, "collector", "direct", "small")
            .unwrap()
            .body
            .unwrap();
        assert!(!small.truncated);
        assert_eq!(small.text, "short");
    }

    #[test]
    fn msgbody_targets_need_both_endpoints_and_audit_is_fail_closed() {
        let conn = db();
        install(&conn, Some(DEFAULT_RETENTION_SECS)).unwrap();
        let now = crate::storage::now_epoch_secs();
        conn.execute(
            "INSERT INTO messages(id,created_at,session_id,from_name,bytes,outcome) VALUES('m-t',?1,'receiver','alice · sender@n1',1,'queued')",
            [now],
        )
        .unwrap();
        capture(&conn, "m-t", "TARGETS_BODY", now).unwrap();
        let one = vec!["sender".to_string()];
        let both = vec!["sender".to_string(), "receiver".to_string()];
        let narrow = Scope::new("n1", "collector", Some(&one), false).unwrap();
        let wide = Scope::new("n1", "collector", Some(&both), false).unwrap();
        let hidden = export(&conn, &narrow, "collector", "direct", "m-t").unwrap();
        assert!(
            hidden.body.is_none(),
            "either-endpoint targets released the body"
        );
        let shown = export(&conn, &wide, "collector", "direct", "m-t").unwrap();
        assert_eq!(shown.body.unwrap().text, "TARGETS_BODY");
        let dispositions: Vec<String> = conn
            .prepare("SELECT disposition FROM message_body_audit ORDER BY sequence")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(dispositions, vec!["empty", "released"]);
        conn.execute_batch("DROP TABLE message_body_audit").unwrap();
        assert_eq!(
            export(&conn, &wide, "collector", "direct", "m-t"),
            Err(ReadError::Unavailable),
            "a failed audit released the body"
        );
    }

    fn test_author(issuer: &str, subject: &str) -> crate::owner_attested_send::Author {
        crate::owner_attested_send::Author {
            actor: crate::owner_attested_send::Actor {
                issuer: issuer.to_owned(),
                subject: subject.to_owned(),
                display_name: Some("Owner".to_owned()),
            },
            node: "dest.node".to_owned(),
            endpoint: "sess@dest.node".to_owned(),
            state_epoch: "a".repeat(32),
            incarnation: 1,
        }
    }

    #[test]
    fn narrow_scope_captures_only_attested_outbound_and_never_upgrades_legacy_all_rows() {
        let (_dir, state) = body_bus(true);
        let now = crate::storage::now_epoch_secs();
        let owner_a = test_author("https://issuer.test", "owner-a");

        // 1. Capture under `all` (both unattested `capture` and attested `capture_send`).
        {
            let db = state.db.lock().unwrap();
            install_with_scope(&db, Some((60, CaptureScope::All))).unwrap();
            capture(&db, "legacy-unattested", "LEGACY_UNATTESTED", now).unwrap();
            capture_send(
                &db,
                &state,
                "legacy-attested",
                "LEGACY_ATTESTED",
                now,
                None,
                None,
                Some(&owner_a),
            )
            .unwrap();
            assert_eq!(count(&db), 2);
        }

        // 2. Switch policy from `all` -> `owner_attested_outbound`: older rows must NOT become
        //    readable via narrow sender readback.
        {
            let db = state.db.lock().unwrap();
            install_with_scope(&db, Some((60, CaptureScope::OwnerAttestedOutbound))).unwrap();
            for legacy_id in ["legacy-unattested", "legacy-attested"] {
                let res = export_sender_readback(
                    &db,
                    "leaf.node",
                    "mc",
                    "mc_sender_readback",
                    legacy_id,
                    "https://issuer.test",
                    "owner-a",
                )
                .unwrap();
                assert!(
                    res.body.is_none(),
                    "switching all -> narrow exposed legacy row {legacy_id}"
                );
            }

            // 3. Under `owner_attested_outbound`, unattested `capture_send` and `capture` (pushed
            //    reply) persist NO body; only attested `capture_send` persists.
            let before = count(&db);
            capture(&db, "pushed-reply", "REPLY_SHOULD_NOT_STORE", now).unwrap();
            capture_send(
                &db,
                &state,
                "unattested-send",
                "NO_AUTHOR",
                now,
                None,
                None,
                None,
            )
            .unwrap();
            assert_eq!(
                count(&db),
                before,
                "narrow mode stored unattested send or pushed reply"
            );

            capture_send(
                &db,
                &state,
                "attested-live",
                "ATTESTED_LIVE",
                now,
                None,
                None,
                Some(&owner_a),
            )
            .unwrap();
            capture_send(
                &db,
                &state,
                "attested-expired",
                "ATTESTED_EXPIRED",
                now - 120,
                None,
                None,
                Some(&owner_a),
            )
            .unwrap();

            let own = export_sender_readback(
                &db,
                "leaf.node",
                "mc",
                "mc_sender_readback",
                "attested-live",
                "https://issuer.test",
                "owner-a",
            )
            .unwrap();
            assert_eq!(own.body.unwrap().text, "ATTESTED_LIVE");

            let cross = export_sender_readback(
                &db,
                "leaf.node",
                "mc",
                "mc_sender_readback",
                "attested-live",
                "https://issuer.test",
                "owner-b",
            )
            .unwrap();
            assert!(cross.body.is_none(), "cross-owner readback succeeded");

            let expired = export_sender_readback(
                &db,
                "leaf.node",
                "mc",
                "mc_sender_readback",
                "attested-expired",
                "https://issuer.test",
                "owner-a",
            )
            .unwrap();
            assert!(expired.body.is_none(), "expired body was exported");

            // 4. Disabling retention deletes everything and refuses readback.
            install_with_scope(&db, None).unwrap();
            assert_eq!(count(&db), 0);
            assert_eq!(
                export_sender_readback(
                    &db,
                    "leaf.node",
                    "mc",
                    "mc_sender_readback",
                    "attested-live",
                    "https://issuer.test",
                    "owner-a",
                ),
                Err(ReadError::Disabled)
            );
        }
    }
}
