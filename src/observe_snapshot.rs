use crate::fed::FedState;
use crate::observe_export::{EndpointKind, Harness, RegistrationState, SnapshotRecord};
use crate::session_context::{project, Surface};

const SOURCE_ROWS: usize = 201;
/// Maximum age of cached `plugin_sessions` rows reused when `state.db.try_lock()` contends
/// (2x the ~30s remote collector snapshot pull cadence; any good read replaces it).
pub(crate) const PLUGIN_CACHE_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(60);

#[derive(Clone)]
struct PluginSessionRow {
    id: String,
    source: String,
    source_at: Option<i64>,
    stored: Option<String>,
}

#[derive(Clone)]
struct CachedPluginRows {
    database: Option<std::path::PathBuf>,
    rows: Vec<PluginSessionRow>,
    read_at: std::time::Instant,
}

/// The last good primary-lock read (the database path and the `plugin_sessions` rows), reused
/// across momentary `state.db` lock contention.
#[derive(Default)]
pub struct PluginSnapshotCache(std::sync::Mutex<Option<CachedPluginRows>>);

impl PluginSnapshotCache {
    fn store(
        &self,
        database: &Option<std::path::PathBuf>,
        rows: &[PluginSessionRow],
        read_at: std::time::Instant,
    ) {
        if let Ok(mut guard) = self.0.lock() {
            *guard = Some(CachedPluginRows {
                database: database.clone(),
                rows: rows.to_vec(),
                read_at,
            });
        }
    }

    /// The cached read if it is at most [`PLUGIN_CACHE_MAX_AGE`] old, else `None`.
    fn load_fresh(&self, now: std::time::Instant) -> Option<CachedPluginRows> {
        let guard = self.0.lock().ok()?;
        guard
            .as_ref()
            .filter(|cached| now.saturating_duration_since(cached.read_at) <= PLUGIN_CACHE_MAX_AGE)
            .cloned()
    }
}

fn harness(reg: &crate::harnesses::HarnessRegistry, value: &str) -> Harness {
    match value {
        "claude" => Harness::Claude,
        "codex" => Harness::Codex,
        "agy" => Harness::Agy,
        "pi" => Harness::Pi,
        "opencode" => Harness::Opencode,
        "hermes" => Harness::Hermes,
        other if reg.is_declared(other) => Harness::Declared(other.to_string()),
        _ => Harness::Unknown,
    }
}

fn label(value: &str) -> String {
    value.chars().take(256).collect()
}

/// Claude session names by claimed address, joined as `xmsg list` joins them: a session file's
/// `name` counts only for the claim whose pid and process start it matches.
///
/// Also returns whether the Claude inventory may be missing a session: a session file could not
/// be read, a claim lookup failed, or a valid session file has no live claim. Claims are minted by
/// a claim scan, which this read-only path never runs.
fn claude_labels(
    connection: &rusqlite::Connection,
    sessions_dirs: &[std::path::PathBuf],
) -> (std::collections::HashMap<String, String>, bool) {
    let mut labels = std::collections::HashMap::new();
    let (entries, mut incomplete) = crate::registry::read_session_entries_flagged(sessions_dirs);
    for entry in entries {
        if !crate::registry::validate_session_file_entry(&entry) {
            continue;
        }
        let Ok(claims) = crate::claim::get_all_claims_for_id(connection, &entry.session_id) else {
            incomplete = true;
            continue;
        };
        let mut live = false;
        for claim in claims {
            if claim.pid == entry.pid && claim.proc_start == entry.proc_start {
                live |= !claim.released;
                if let Some(name) = entry.name.as_deref() {
                    labels.insert(claim.address(), name.to_string());
                }
            }
        }
        incomplete |= !live;
    }
    (labels, incomplete)
}

/// Records why a snapshot is `partial`. The snapshot starts complete and each source adds its own
/// term, so a source that never reports reads as an omission only if it adds one.
#[derive(Default)]
struct Omissions(Vec<&'static str>);

impl Omissions {
    fn note(&mut self, omitted: bool, reason: &'static str) {
        if omitted {
            self.0.push(reason);
        }
    }
}

pub(crate) fn collect(state: &std::sync::Arc<FedState>) -> (Vec<SnapshotRecord>, bool) {
    collect_at(state, std::time::Instant::now())
}

pub(crate) fn collect_at(
    state: &std::sync::Arc<FedState>,
    now: std::time::Instant,
) -> (Vec<SnapshotRecord>, bool) {
    let harnesses = crate::harnesses::for_db(&state.db);
    let mut records = Vec::new();
    let mut omitted = Omissions::default();
    // One acquisition serves the database path and the connection-local plugin table: a busy lock
    // leaves both unread, and the missing connection below reports it. Drop the `state.db` guard
    // before `runtime_snapshot_state` re-locks it for activity reads.
    let (database, plugin_rows) = match state.db.try_lock() {
        Ok(db) => {
            let database = db
                .path()
                .filter(|name| !name.is_empty())
                .map(std::path::PathBuf::from);
            let result = (|| -> rusqlite::Result<Vec<PluginSessionRow>> {
                let mut statement = db.prepare(
                    "SELECT substr(address,1,513),substr(harness,1,33),registered_at,substr(session,1,257) FROM plugin_sessions ORDER BY registered_at DESC LIMIT 201",
                )?;
                let mut rows = statement.query([])?;
                let mut out = Vec::new();
                while let Some(row) = rows.next()? {
                    out.push(PluginSessionRow {
                        id: row.get(0)?,
                        source: row.get(1)?,
                        source_at: row.get(2)?,
                        stored: row.get(3)?,
                    });
                }
                Ok(out)
            })();
            match result {
                Ok(rows) => {
                    state.plugin_snapshot_cache.store(&database, &rows, now);
                    (database, rows)
                }
                Err(_) => {
                    omitted.note(true, "plugin_sessions query failed");
                    (database, Vec::new())
                }
            }
        }
        // A fresh cache of the last good read stands in for both, so momentary contention does
        // not make the snapshot partial; with no fresh cache the missing connection reports it.
        Err(_) => state
            .plugin_snapshot_cache
            .load_fresh(now)
            .map(|cached| (cached.database, cached.rows))
            .unwrap_or_default(),
    };
    omitted.note(
        plugin_rows.len() >= SOURCE_ROWS,
        "plugin_sessions filled its bound",
    );
    let connection = database.and_then(|database| {
        let connection = rusqlite::Connection::open_with_flags(
            database,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .ok()?;
        connection
            .busy_timeout(std::time::Duration::from_millis(25))
            .ok()?;
        Some(connection)
    });
    omitted.note(
        connection.is_none(),
        "primary database busy, without a path, or not readable",
    );
    if let Some(connection) = connection.as_ref() {
        let (claude_labels, unclaimed) = claude_labels(connection, &state.sessions_dirs);
        omitted.note(
            unclaimed,
            "a Claude session file has no live claim or could not be read",
        );
        for (sql, kind, registration) in [
            (
                "SELECT substr(id,1,513),substr(harness,1,33),last_live,NULL FROM instance_seen ORDER BY id LIMIT 201",
                EndpointKind::Instance,
                RegistrationState::Seen,
            ),
            (
                "SELECT substr(root_id,1,513),'codex',registered_at,substr(label,1,257) FROM codex_roots ORDER BY root_id LIMIT 201",
                EndpointKind::Instance,
                RegistrationState::Seen,
            ),
            (
                "SELECT substr(id || CASE WHEN suffix>1 THEN '~'||suffix ELSE '' END,1,513),'claude',created_at,NULL FROM instance_claims WHERE released=0 ORDER BY created_at DESC LIMIT 201",
                EndpointKind::Instance,
                RegistrationState::Registered,
            ),
        ] {
            let result = (|| -> rusqlite::Result<()> {
                let mut statement = connection.prepare(sql)?;
                let mut rows = statement.query([])?;
                let mut read = 0;
                while let Some(row) = rows.next()? {
                    read += 1;
                    let id: String = row.get(0)?;
                    let source: String = row.get(1)?;
                    let context = project(connection, &id, &source, Surface::Observe);
                    let activity = crate::activity::runtime_snapshot_state(&state.db, &id);
                    let stored: Option<String> = row.get(3)?;
                    let label = stored.or_else(|| {
                        (source == "claude")
                            .then(|| claude_labels.get(&id).map(|name| label(name)))
                            .flatten()
                    });
                    records.push(SnapshotRecord {
                        id,
                        kind,
                        harness: harness(&harnesses, &source),
                        state: registration,
                        source_at: row.get(2)?,
                        label,
                        context,
                        activity,
                    });
                }
                omitted.note(read >= SOURCE_ROWS, "a SQL source filled its bound");
                Ok(())
            })();
            omitted.note(result.is_err(), "a SQL source query failed");
        }
    }
    for PluginSessionRow {
        id,
        source,
        source_at,
        stored,
    } in plugin_rows
    {
        let context = connection
            .as_ref()
            .and_then(|db| project(db, &id, &source, Surface::Observe));
        let activity = crate::activity::runtime_snapshot_state(&state.db, &id);
        records.push(SnapshotRecord {
            id,
            kind: EndpointKind::Instance,
            harness: harness(&harnesses, &source),
            state: RegistrationState::Registered,
            source_at,
            label: stored.as_deref().filter(|s| !s.is_empty()).map(label),
            context,
            activity,
        });
    }
    let store = state.svc_store.try_read();
    omitted.note(store.is_err(), "svc store busy");
    omitted.note(
        store.as_ref().is_ok_and(|store| store.len() > SOURCE_ROWS),
        "svc store over its bound",
    );
    if let Ok(store) = store {
        for value in store.values().take(SOURCE_ROWS) {
            records.push(SnapshotRecord {
                id: value.name.clone(),
                kind: EndpointKind::Service,
                harness: Harness::Unknown,
                state: RegistrationState::Registered,
                source_at: Some(value.registered_at),
                label: Some(label(&value.name)),
                context: None,
                activity: None,
            });
        }
    }
    let store = state.agy_store.try_read();
    omitted.note(store.is_err(), "agy store busy");
    omitted.note(
        store.as_ref().is_ok_and(|store| store.len() > SOURCE_ROWS),
        "agy store over its bound",
    );
    if let Ok(store) = store {
        for value in store.values().take(SOURCE_ROWS) {
            records.push(SnapshotRecord {
                id: value.conversation_id.clone(),
                kind: EndpointKind::Instance,
                harness: Harness::Agy,
                state: RegistrationState::Registered,
                source_at: Some(value.registered_at),
                label: value.label.as_deref().map(label),
                context: connection
                    .as_ref()
                    .and_then(|db| project(db, &value.conversation_id, "agy", Surface::Observe)),
                activity: crate::activity::runtime_snapshot_state(
                    &state.db,
                    &value.conversation_id,
                ),
            });
        }
    }
    let store = state.pi_store.try_read();
    omitted.note(store.is_err(), "pi store busy");
    omitted.note(
        store.as_ref().is_ok_and(|store| store.len() > SOURCE_ROWS),
        "pi store over its bound",
    );
    if let Ok(store) = store {
        for value in store.values().take(SOURCE_ROWS) {
            records.push(SnapshotRecord {
                id: value.session_id.clone(),
                kind: EndpointKind::Instance,
                harness: Harness::Pi,
                state: RegistrationState::Registered,
                source_at: Some(value.registered_at),
                label: value.name.as_deref().map(label),
                context: connection
                    .as_ref()
                    .and_then(|db| project(db, &value.session_id, "pi", Surface::Observe)),
                activity: crate::activity::runtime_snapshot_state(&state.db, &value.session_id),
            });
        }
    }
    #[cfg(any(test, feature = "test-hooks"))]
    crate::observe_fed::test_hooks::controls(state)
        .snapshot_candidates
        .store(records.len(), std::sync::atomic::Ordering::SeqCst);
    if !omitted.0.is_empty() {
        tracing::debug!(reasons = ?omitted.0, "observe snapshot is partial");
    }
    (records, !omitted.0.is_empty())
}
