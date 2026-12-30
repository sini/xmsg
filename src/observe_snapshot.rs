use crate::fed::FedState;
use crate::observe_export::{EndpointKind, Harness, RegistrationState, SnapshotRecord};
use crate::session_context::{project, Surface};

const SOURCE_ROWS: usize = 201;
// A full scan of 200 admitted roots needs time to recheck their owner descriptors.
pub(crate) const CODEX_REGISTRATION_SCAN_BUDGET: std::time::Duration =
    std::time::Duration::from_secs(1);

#[cfg(test)]
thread_local! {
    pub(crate) static TEST_SCAN_BUDGET: std::cell::Cell<Option<std::time::Duration>> =
        const { std::cell::Cell::new(None) };
}

fn codex_registration_scan_budget() -> std::time::Duration {
    #[cfg(test)]
    if let Some(budget) = TEST_SCAN_BUDGET.with(std::cell::Cell::get) {
        return budget;
    }
    CODEX_REGISTRATION_SCAN_BUDGET
}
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

#[derive(Default)]
struct ClaudeSessionMeta {
    effective_label: Option<String>,
    custom_title: Option<String>,
    summary_title: Option<String>,
    terminal: Option<String>,
    started_at: Option<i64>,
    last_active_at: Option<i64>,
}

fn read_claude_index_titles(
    project_dir: &std::path::Path,
) -> std::collections::HashMap<String, (Option<String>, Option<String>)> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let mut out = std::collections::HashMap::new();
    let index_path = project_dir.join("sessions-index.json");
    let Ok(file) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(&index_path)
    else {
        return out;
    };
    let Ok(meta) = file.metadata() else {
        return out;
    };
    if !meta.is_file() || meta.uid() != crate::agent::current_uid() || meta.len() > 512 * 1024 {
        return out;
    }
    let mut buf = Vec::new();
    if file.take(512 * 1024).read_to_end(&mut buf).is_err() {
        return out;
    }
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&buf) else {
        return out;
    };
    let entries = val
        .get("entries")
        .and_then(|v| v.as_array())
        .or_else(|| val.as_array());
    let Some(entries) = entries else {
        return out;
    };
    for item in entries {
        let Some(sid) = item.get("sessionId").and_then(|v| v.as_str()) else {
            continue;
        };
        let custom = item
            .get("customTitle")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let summary = item
            .get("summary")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if custom.is_some() || summary.is_some() {
            out.insert(sid.to_string(), (custom, summary));
        }
    }
    out
}

/// Claude labels and metadata tied to the live claim by pid and process start.
fn claude_labels(
    connection: &rusqlite::Connection,
    sessions_dirs: &[std::path::PathBuf],
) -> (std::collections::HashMap<String, ClaudeSessionMeta>, bool) {
    let mut labels = std::collections::HashMap::new();
    let (entries, partial) = crate::registry::read_session_entries_for_inventory(sessions_dirs);
    type IndexTitleMap = std::collections::HashMap<String, (Option<String>, Option<String>)>;
    let mut index_cache: std::collections::HashMap<std::path::PathBuf, IndexTitleMap> =
        std::collections::HashMap::new();
    for entry in entries {
        if !crate::registry::validate_session_file_entry(&entry) {
            continue;
        }
        let claims = crate::claim::get_active_claims_for_id(connection, &entry.session_id)
            .unwrap_or_default();
        let matching: Vec<_> = claims
            .into_iter()
            .filter(|claim| claim.pid == entry.pid && claim.proc_start == entry.proc_start)
            .collect();
        if matching.is_empty() {
            continue;
        }
        let mut custom_title = None;
        let mut summary_title = None;
        if !entry.cwd.is_empty() {
            let encoded = crate::registry::encode_claude_project_dir(&entry.cwd);
            for dir in sessions_dirs {
                if let Some(root) = dir.parent() {
                    let project_dir = root.join("projects").join(&encoded);
                    let titles = index_cache
                        .entry(project_dir.clone())
                        .or_insert_with(|| read_claude_index_titles(&project_dir));
                    if let Some((custom, summary)) = titles.get(&entry.session_id) {
                        if custom_title.is_none() {
                            custom_title = custom.clone();
                        }
                        if summary_title.is_none() {
                            summary_title = summary.clone();
                        }
                    }
                }
            }
        }
        let terminal = entry
            .env
            .as_ref()
            .and_then(|e| e.kind.terminal_label())
            .map(str::to_string);
        let to_secs = |raw: u64| -> Option<i64> {
            let v = i64::try_from(raw).ok().filter(|&n| n > 0)?;
            // Claude session files use milliseconds; normalize to epoch seconds when > 1e12.
            Some(if v > 1_000_000_000_000 { v / 1000 } else { v })
        };
        let started_at = to_secs(entry.started_at);
        let last_active_at = to_secs(entry.updated_at);
        for claim in matching {
            labels.insert(
                claim.address(),
                ClaudeSessionMeta {
                    effective_label: crate::claim::effective_label(connection, &claim)
                        .unwrap_or_default(),
                    custom_title: custom_title.clone(),
                    summary_title: summary_title.clone(),
                    terminal: terminal.clone(),
                    started_at,
                    last_active_at,
                },
            );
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
    let (records, partial, _) = scan_at_with_alerts(state, now);
    (records, partial)
}

pub(crate) fn scan_at_with_alerts(
    state: &std::sync::Arc<FedState>,
    now: std::time::Instant,
) -> (
    Vec<SnapshotRecord>,
    bool,
    Vec<crate::observe_export::NoListenerAlert>,
) {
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
        Ok(db) => {
            let epoch = match crate::activity::poll_snapshot_epoch(&state.db) {
                Ok(epoch) => epoch,
                Err(()) => {
                    partial = true;
                    None
                }
            };
            let result = (|| -> rusqlite::Result<Vec<PluginSessionRow>> {
                let mut statement = db.prepare(
                    "SELECT substr(address,1,513),substr(harness,1,33),registered_at,substr(session,1,257),activity FROM plugin_sessions ORDER BY registered_at DESC LIMIT 201",
                )?;
                let rows = statement.query_map([], |row| {
                    let report: Option<String> = row.get(4)?;
                    Ok(PluginSessionRow {
                        id: row.get(0)?,
                        source: row.get(1)?,
                        source_at: row.get(2)?,
                        stored: row.get(3)?,
                        activity: report.as_deref().zip(epoch.as_deref()).and_then(
                            |(report, epoch)| {
                                crate::activity::project_poll_activity(report, epoch, now)
                            },
                        ),
                    })
                })?;
                rows.collect()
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
    let mut session_meta_map = std::collections::HashMap::new();
    if let Some(connection) = connection.as_ref() {
        let (claude_labels, labels_partial) = claude_labels(connection, &state.sessions_dirs);
        session_meta_map =
            crate::session_context::load_all_metadata(connection).unwrap_or_default();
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
            let deadline = std::time::Instant::now() + codex_registration_scan_budget();
            let result = (|| -> rusqlite::Result<()> {
                let mut statement = connection.prepare(sql)?;
                let mut rows = statement.query([])?;
                while let Some(row) = rows.next()? {
                    let id: String = row.get(0)?;
                    let source: String = row.get(1)?;
                    let context = project(connection, &id, &source, Surface::Observe);
                    let activity = crate::activity::runtime_snapshot_state(&state.db, &id);
                    let stored: Option<String> = row.get(3)?;
                    let claude_meta = (source == "claude")
                        .then(|| claude_labels.get(&id))
                        .flatten();
                    let resolved_label = stored.filter(|s| !s.is_empty()).or_else(|| {
                        claude_meta
                            .and_then(|m| m.effective_label.as_deref())
                            .map(label)
                    });
                    let summary_title = claude_meta
                        .and_then(|m| m.summary_title.as_deref())
                        .map(label);
                    let db_meta = session_meta_map.get(&id);
                    let source_at = row.get(2)?;
                    let started_at = db_meta
                        .and_then(|m| m.started_at)
                        .or_else(|| claude_meta.and_then(|m| m.started_at))
                        .or(source_at);
                    let last_active_at = db_meta
                        .and_then(|m| m.last_active_at)
                        .or_else(|| activity.as_ref().map(|a| a.changed_at))
                        .or_else(|| claude_meta.and_then(|m| m.last_active_at))
                        .or(source_at);
                    let terminal = db_meta
                        .and_then(|m| m.terminal.clone())
                        .or_else(|| claude_meta.and_then(|m| m.terminal.clone()));
                    let model = db_meta.and_then(|m| m.model.clone());
                    let effort = db_meta.and_then(|m| m.effort.clone());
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
                    records.push(SnapshotRecord {label_meta:None,
                        id,
                        kind,
                        harness: harness(&harnesses, &source),
                        state: registration,
                        source_at,
                        label: resolved_label,
                        custom_title: claude_meta.and_then(|m| m.custom_title.as_deref()).map(label),
                        summary_title,
                        model,
                        effort,
                        terminal,
                        started_at,
                        last_active_at,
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
            label_meta: None,
            id,
            kind: EndpointKind::Instance,
            harness: harness(&harnesses, &source),
            state: RegistrationState::Registered,
            source_at,
            label: stored.as_deref().filter(|s| !s.is_empty()).map(label),
            custom_title: None,
            summary_title: None,
            model: None,
            effort: None,
            terminal: None,
            started_at: source_at,
            last_active_at: activity.as_ref().map(|a| a.changed_at).or(source_at),
            context,
            activity,
        });
    }
    if let Ok(store) = state.svc_store.try_read() {
        for value in store.values().take(SOURCE_ROWS) {
            records.push(SnapshotRecord {
                label_meta: None,
                id: value.name.clone(),
                kind: EndpointKind::Service,
                harness: Harness::Unknown,
                state: RegistrationState::Registered,
                source_at: Some(value.registered_at),
                label: Some(label(&value.name)),
                custom_title: None,
                summary_title: None,
                model: None,
                effort: None,
                terminal: None,
                started_at: Some(value.registered_at),
                last_active_at: None,
                context: None,
                activity: None,
            });
        }
    } else {
        partial = true;
    }
    if let Ok(store) = state.agy_store.try_read() {
        for value in store.values().take(SOURCE_ROWS) {
            let act = crate::activity::runtime_snapshot_state(&state.db, &value.conversation_id);
            let db_meta = session_meta_map.get(&value.conversation_id);
            records.push(SnapshotRecord {
                label_meta: None,
                id: value.conversation_id.clone(),
                kind: EndpointKind::Instance,
                harness: Harness::Agy,
                state: RegistrationState::Registered,
                source_at: Some(value.registered_at),
                label: value.label.as_deref().map(label),
                custom_title: None,
                summary_title: None,
                model: db_meta.and_then(|m| m.model.clone()),
                effort: db_meta.and_then(|m| m.effort.clone()),
                terminal: db_meta.and_then(|m| m.terminal.clone()),
                started_at: Some(value.registered_at),
                last_active_at: act
                    .as_ref()
                    .map(|a| a.changed_at)
                    .or(Some(value.registered_at)),
                context: connection
                    .as_ref()
                    .and_then(|db| project(db, &value.conversation_id, "agy", Surface::Observe)),
                activity: act,
            });
        }
    } else {
        partial = true;
    }
    if let Ok(store) = state.pi_store.try_read() {
        for value in store.values().take(SOURCE_ROWS) {
            let act = crate::activity::runtime_snapshot_state(&state.db, &value.session_id);
            records.push(SnapshotRecord {
                label_meta: None,
                id: value.session_id.clone(),
                kind: EndpointKind::Instance,
                harness: Harness::Pi,
                state: RegistrationState::Registered,
                source_at: Some(value.registered_at),
                label: value.name.as_deref().map(label),
                custom_title: None,
                summary_title: None,
                model: None,
                effort: None,
                terminal: None,
                started_at: Some(value.registered_at),
                last_active_at: act
                    .as_ref()
                    .map(|a| a.changed_at)
                    .or(Some(value.registered_at)),
                context: connection
                    .as_ref()
                    .and_then(|db| project(db, &value.session_id, "pi", Surface::Observe)),
                activity: act,
            });
        }
    } else {
        partial = true;
    }
    if let Some(db) = connection.as_ref() {
        let services: std::collections::HashSet<_> = records
            .iter()
            .filter(|r| r.kind == EndpointKind::Service)
            .map(|r| r.id.clone())
            .collect();
        for record in &mut records {
            if record.kind != EndpointKind::Instance
                || record.state != RegistrationState::Registered
            {
                continue;
            }
            let harness = record.harness.as_str();
            match crate::labels::metadata(db, harness, &record.id, record.label.as_deref()) {
                Ok(Some(mut meta)) => {
                    meta.shadowed = record
                        .label
                        .as_ref()
                        .is_some_and(|name| services.contains(name));
                    record.label_meta = Some(meta);
                }
                Ok(None) => {}
                Err(_) => partial = true,
            }
        }
    }
    partial |= records.len() > crate::observe_export::MAX_EVENTS;
    #[cfg(any(test, feature = "test-hooks"))]
    crate::observe_fed::test_hooks::controls(state)
        .snapshot_candidates
        .store(records.len(), std::sync::atomic::Ordering::SeqCst);
    let no_listener_alerts = connection
        .as_ref()
        .and_then(|conn| {
            crate::storage::read_active_no_listener_alerts(conn, crate::storage::now_epoch_secs())
                .ok()
        })
        .unwrap_or_default()
        .into_iter()
        .filter(|r| {
            !records
                .iter()
                .any(|rec| rec.label.as_deref() == Some(r.label.as_str()))
        })
        .map(|r| crate::observe_export::NoListenerAlert {
            label: r.label,
            message_id: r.message_id,
            sender: r.sender,
            created_at: r.created_at,
        })
        .collect();
    (records, partial, no_listener_alerts)
}

pub(crate) struct InventoryPage {
    pub records: Vec<SnapshotRecord>,
    pub partial: bool,
    pub activity: crate::activity::SnapshotActivity,
    pub no_listener_alerts: Vec<crate::observe_export::NoListenerAlert>,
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
        let mut snapshot = crate::observe_export::project_snapshot_with_activity(
            scope,
            records,
            self.observed_at,
            partial,
            activity,
        )?;
        if scope.effective_labels() {
            snapshot.no_listener_alerts = self.no_listener_alerts.clone();
        }
        Ok(snapshot)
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
                let Ok((mut records, partial, activity, no_listener_alerts, observed_at)) =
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
                        let (records, partial, no_listener_alerts) =
                            scan_at_with_alerts(&fed, std::time::Instant::now());
                        let activity = crate::activity::runtime_snapshot_activity(&fed.db);
                        (records, partial, activity, no_listener_alerts, observed_at)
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
                            || old.activity != activity
                            || old.no_listener_alerts != no_listener_alerts,
                    ))
                });
                let page = std::sync::Arc::new(InventoryPage {
                    records,
                    partial,
                    activity,
                    no_listener_alerts,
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
