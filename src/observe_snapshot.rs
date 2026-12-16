use crate::fed::FedState;
use crate::observe_export::{EndpointKind, Harness, RegistrationState, SnapshotRecord};
use crate::session_context::{project, Surface};

const SOURCE_ROWS: usize = 201;
// A full scan of 200 admitted roots needs time to recheck their owner descriptors.
const CODEX_REGISTRATION_SCAN_BUDGET: std::time::Duration = std::time::Duration::from_secs(1);
pub(crate) const INVENTORY_FRESHNESS: std::time::Duration = std::time::Duration::from_secs(15);
pub(crate) const INVENTORY_RECONCILE_INTERVAL: std::time::Duration =
    std::time::Duration::from_secs(10);
/// Maximum age of cached `plugin_sessions` rows reused when `state.db.try_lock()` contends
/// (2x the ~30s remote collector snapshot pull cadence; any good read replaces it).
pub(crate) const PLUGIN_CACHE_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(60);

#[derive(Clone)]
struct PluginSessionRow {
    id: String,
    source: String,
    source_at: Option<i64>,
    stored: Option<String>,
    activity: Option<crate::activity::ActivityDescriptor>,
}

struct CachedPluginRows {
    rows: Vec<PluginSessionRow>,
    read_at: std::time::Instant,
}

/// Cached `plugin_sessions` rows reused across momentary `state.db` lock contention.
#[derive(Default)]
pub struct PluginSnapshotCache(std::sync::Mutex<Option<CachedPluginRows>>);

impl PluginSnapshotCache {
    fn store(&self, rows: &[PluginSessionRow], read_at: std::time::Instant) {
        if let Ok(mut guard) = self.0.lock() {
            *guard = Some(CachedPluginRows {
                rows: rows.to_vec(),
                read_at,
            });
        }
    }

    fn load_fresh(&self, now: std::time::Instant) -> Vec<PluginSessionRow> {
        let Ok(guard) = self.0.lock() else {
            return Vec::new();
        };
        guard
            .as_ref()
            .filter(|cached| now.saturating_duration_since(cached.read_at) <= PLUGIN_CACHE_MAX_AGE)
            .map(|cached| cached.rows.clone())
            .unwrap_or_default()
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
fn claude_labels(
    connection: &rusqlite::Connection,
    sessions_dirs: &[std::path::PathBuf],
) -> (std::collections::HashMap<String, String>, bool) {
    let mut labels = std::collections::HashMap::new();
    let (entries, partial) = crate::registry::read_session_entries_for_inventory(sessions_dirs);
    for entry in entries {
        let Some(name) = entry.name.as_deref() else {
            continue;
        };
        if !crate::registry::validate_session_file_entry(&entry) {
            continue;
        }
        let claims =
            crate::claim::get_all_claims_for_id(connection, &entry.session_id).unwrap_or_default();
        for claim in claims {
            if claim.pid == entry.pid && claim.proc_start == entry.proc_start {
                labels.insert(claim.address(), name.to_string());
            }
        }
    }
    (labels, partial)
}

pub(crate) fn collect(state: &std::sync::Arc<FedState>) -> (Vec<SnapshotRecord>, bool) {
    collect_at(state, std::time::Instant::now())
}

pub(crate) fn collect_at(
    state: &std::sync::Arc<FedState>,
    now: std::time::Instant,
) -> (Vec<SnapshotRecord>, bool) {
    let (records, _) = scan_at(state, now);
    // The legacy catalog cannot enumerate registrations outside its known sources.
    (records, true)
}

pub(crate) fn scan_at(
    state: &std::sync::Arc<FedState>,
    now: std::time::Instant,
) -> (Vec<SnapshotRecord>, bool) {
    let harnesses = crate::harnesses::for_db(&state.db);
    let mut records = Vec::new();
    let mut partial = false;
    let database = crate::observe::for_db(&state.db)
        .and_then(|observer| observer.primary_path().map(std::path::Path::to_path_buf))
        .or_else(|| {
            state.db.try_lock().ok().and_then(|connection| {
                connection
                    .path()
                    .filter(|name| !name.is_empty())
                    .map(std::path::PathBuf::from)
            })
        });
    // Drop the `state.db` guard before `runtime_snapshot_state` re-locks it for activity reads.
    let plugin_rows = match state.db.try_lock() {
        Ok(mut db) => {
            let result = (|| -> rusqlite::Result<Vec<PluginSessionRow>> {
                let rows = {
                    let mut statement = db.prepare(
                        "SELECT substr(address,1,513),substr(harness,1,33),registered_at,substr(session,1,257),
                                CASE WHEN json_extract(activity,'$.descriptor.state_epoch') =
                                  (SELECT state_epoch FROM session_activity_meta WHERE singleton = 1)
                                  THEN activity END
                         FROM plugin_sessions ORDER BY registered_at DESC LIMIT 201",
                    )?;
                    let rows = statement.query_map([], |row| {
                        Ok((
                            PluginSessionRow {
                                id: row.get(0)?,
                                source: row.get(1)?,
                                source_at: row.get(2)?,
                                stored: row.get(3)?,
                                activity: None,
                            },
                            row.get::<_, Option<String>>(4)?,
                        ))
                    })?;
                    rows.collect::<rusqlite::Result<Vec<_>>>()?
                };
                rows.into_iter()
                    .map(|(mut row, report)| {
                        row.activity = crate::activity::project_poll_activity(
                            &mut db,
                            &row.id,
                            report.as_deref(),
                            now,
                        )?;
                        Ok(row)
                    })
                    .collect()
            })();
            match result {
                Ok(rows) => {
                    state.plugin_snapshot_cache.store(&rows, now);
                    rows
                }
                Err(_) => {
                    partial = true;
                    Vec::new()
                }
            }
        }
        Err(_) => {
            partial = true;
            let mut rows = state.plugin_snapshot_cache.load_fresh(now);
            for row in &mut rows {
                row.activity = None;
            }
            rows
        }
    };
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
    let mut unverified_codex = std::collections::HashSet::new();
    if let Some(connection) = connection.as_ref() {
        let (claude_labels, labels_partial) = claude_labels(connection, &state.sessions_dirs);
        partial |= labels_partial;
        partial |= crate::claim::has_uncertain_claims(connection).unwrap_or(true);
        for (sql, kind, registration) in [
            (
                "SELECT substr(id,1,513),substr(harness,1,33),last_live,NULL,NULL,NULL,NULL FROM instance_seen ORDER BY id LIMIT 201",
                EndpointKind::Instance,
                RegistrationState::Seen,
            ),
            (
                "SELECT substr(root_id,1,513),'codex',registered_at,substr(label,1,257),CASE WHEN active=1 AND revoked=0 AND restart_pending=0 THEN generation END,owner_pid,owner_starttime FROM codex_roots ORDER BY root_id LIMIT 201",
                EndpointKind::Instance,
                RegistrationState::Seen,
            ),
            (
                "SELECT substr(id || CASE WHEN suffix>1 THEN '~'||suffix ELSE '' END,1,513),'claude',created_at,NULL,NULL,NULL,NULL FROM instance_claims WHERE released=0 ORDER BY created_at DESC LIMIT 201",
                EndpointKind::Instance,
                RegistrationState::Registered,
            ),
        ] {
            let deadline = std::time::Instant::now() + CODEX_REGISTRATION_SCAN_BUDGET;
            let result = (|| -> rusqlite::Result<()> {
                let mut statement = connection.prepare(sql)?;
                let mut rows = statement.query([])?;
                while let Some(row) = rows.next()? {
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
                    let generation = row.get::<_, Option<i64>>(4)?
                        .and_then(|generation| u64::try_from(generation).ok());
                    let registration = if let Some(generation) = generation {
                        let admitted = if activity.as_ref().is_none_or(|value| value.incarnation == generation) {
                            crate::codex::observe_admitted_root(
                                &state.db, &id, row.get(5)?, &row.get::<_, String>(6)?, generation, deadline,
                            )
                        } else {
                            Some(false)
                        };
                        match admitted {
                            Some(true) => RegistrationState::Registered,
                            Some(false) => registration,
                            None => {
                                partial = true;
                                unverified_codex.insert(id);
                                continue;
                            }
                        }
                    } else {
                        registration
                    };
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
                Ok(())
            })();
            partial |= result.is_err();
        }
    } else {
        partial = true;
    }
    records.retain(|record| {
        record.harness != Harness::Codex || !unverified_codex.contains(&record.id)
    });
    for PluginSessionRow {
        id,
        source,
        source_at,
        stored,
        activity,
    } in plugin_rows
    {
        let context = connection
            .as_ref()
            .and_then(|db| project(db, &id, &source, Surface::Observe));
        let activity = if harnesses.is_declared(&source) {
            activity
        } else {
            crate::activity::runtime_snapshot_state(&state.db, &id)
        };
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
    if let Ok(store) = state.svc_store.try_read() {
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
    } else {
        partial = true;
    }
    if let Ok(store) = state.agy_store.try_read() {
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
    } else {
        partial = true;
    }
    if let Ok(store) = state.pi_store.try_read() {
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
    } else {
        partial = true;
    }
    partial |= records.len() > crate::observe_export::MAX_EVENTS;
    #[cfg(any(test, feature = "test-hooks"))]
    crate::observe_fed::test_hooks::controls(state)
        .snapshot_candidates
        .store(records.len(), std::sync::atomic::Ordering::SeqCst);
    (records, partial)
}

pub(crate) struct InventoryPage {
    pub records: Vec<SnapshotRecord>,
    pub partial: bool,
    pub activity: crate::activity::SnapshotActivity,
    pub observed_at: i64,
    pub revision: u64,
}

impl InventoryPage {
    pub(crate) fn project(
        &self,
        scope: &crate::observe_export::Scope,
    ) -> Result<crate::observe_export::ExportSnapshot, crate::observe_export::Error> {
        let mut records = self.records.clone();
        let mut activity = self.activity;
        let stale = crate::storage::now_epoch_secs().saturating_sub(self.observed_at)
            >= INVENTORY_FRESHNESS.as_secs() as i64;
        let partial = self.partial || stale;
        activity.complete &= !partial;
        if stale {
            for record in &mut records {
                record.activity = None;
            }
        }
        crate::observe_export::project_snapshot_with_activity(
            scope,
            records,
            self.observed_at,
            partial,
            activity,
        )
    }
}

#[derive(Clone)]
pub(crate) struct Inventory(tokio::sync::watch::Receiver<Option<std::sync::Arc<InventoryPage>>>);

impl Inventory {
    pub(crate) fn start(
        fed: &std::sync::Arc<FedState>,
        mut dirty: tokio::sync::watch::Receiver<u64>,
        interval: std::time::Duration,
    ) -> Self {
        let (published, latest) = tokio::sync::watch::channel(None);
        let min_spacing = (interval / 4).min(std::time::Duration::from_secs(1));
        let fed = std::sync::Arc::downgrade(fed);
        tokio::spawn(async move {
            let mut periodic = tokio::time::interval(interval);
            periodic.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut previous: Option<std::sync::Arc<InventoryPage>> = None;
            let mut next_scan = tokio::time::Instant::now();
            loop {
                tokio::select! {
                    () = published.closed() => break,
                    _ = periodic.tick() => {},
                    result = dirty.changed() => if result.is_err() { break; },
                }
                tokio::time::sleep_until(next_scan).await;
                dirty.borrow_and_update();
                next_scan = tokio::time::Instant::now() + min_spacing;
                let Some(fed) = fed.upgrade() else { break };
                let Ok((mut records, partial, activity, observed_at)) =
                    tokio::task::spawn_blocking(move || {
                        #[cfg(any(test, feature = "test-hooks"))]
                        {
                            let controls = crate::observe_fed::test_hooks::controls(&fed);
                            controls
                                .inventory_scans
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            controls.before_inventory_scan.pause_blocking();
                        }
                        let observed_at = crate::storage::now_epoch_secs();
                        let (records, partial) = scan_at(&fed, std::time::Instant::now());
                        let activity = crate::activity::runtime_snapshot_activity(&fed.db);
                        (records, partial, activity, observed_at)
                    })
                    .await
                else {
                    continue;
                };
                records.sort_by(|a, b| (&a.id, &a.harness).cmp(&(&b.id, &b.harness)));
                let revision = previous.as_ref().map_or(1, |old| {
                    old.revision.saturating_add(u64::from(
                        old.records != records
                            || old.partial != partial
                            || old.activity != activity,
                    ))
                });
                let page = std::sync::Arc::new(InventoryPage {
                    records,
                    partial,
                    activity,
                    revision,
                    observed_at,
                });
                published.send_replace(Some(page.clone()));
                previous = Some(page);
            }
        });
        Self(latest)
    }

    pub(crate) async fn read(&self) -> Option<std::sync::Arc<InventoryPage>> {
        self.0.clone().wait_for(Option::is_some).await.ok()?.clone()
    }

    #[cfg(test)]
    pub(crate) async fn wait_after(&self, revision: u64) -> Option<std::sync::Arc<InventoryPage>> {
        self.0
            .clone()
            .wait_for(|page| page.as_ref().is_some_and(|page| page.revision > revision))
            .await
            .ok()?
            .clone()
    }
}
