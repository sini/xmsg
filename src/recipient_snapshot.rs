use std::collections::BTreeMap;

use serde::Serialize;

use crate::client::wire::{NodeStatus, Recipient};
use crate::error::AppError;
use crate::http::AppState;
use crate::surface::ListQuery;

const MAX_ROWS: usize = 1000;

#[derive(Debug, Serialize)]
pub(crate) struct Snapshot {
    read_only: bool,
    partial: bool,
    truncated: bool,
    recipients: Vec<SnapshotRecipient>,
    nodes: Vec<NodeStatus>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    harness_exe_drift: Vec<HarnessExeDrift>,
}

#[derive(Debug, Serialize)]
struct HarnessExeDrift {
    harness: &'static str,
    strict: bool,
    canonical_path: String,
    observed_at: i64,
}

#[derive(Debug, Serialize)]
struct SnapshotRecipient {
    #[serde(flatten)]
    recipient: Recipient,
    #[serde(skip_serializing_if = "Option::is_none")]
    process_liveness: Option<ProcessLiveness>,
}

#[derive(Debug, Serialize)]
struct ProcessLiveness {
    state: &'static str,
    reason: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    start_time: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    shared_pid_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    activity_state: Option<&'static str>,
}

#[derive(Clone)]
enum Identity {
    Process {
        pid: u32,
        start: String,
        claude: bool,
    },
    Service(crate::svc::SvcSessionInfo),
    Missing,
}

struct Candidate {
    recipient: Recipient,
    identity: Identity,
}

fn query_has_live_subagent(db: &rusqlite::Connection, id: &str) -> Option<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM subagents WHERE parent = ?1 AND stopped_at IS NULL)",
        [id],
        |r| r.get::<_, bool>(0),
    )
    .ok()
}

fn resolve_activity_state(
    db_arc: &std::sync::Arc<std::sync::Mutex<rusqlite::Connection>>,
    id: &str,
    harness: Option<&str>,
    has_live_subagent: Option<bool>,
) -> &'static str {
    match has_live_subagent {
        None => "unknown",
        Some(true) => "working",
        Some(false) => {
            match crate::activity::runtime_snapshot_state_with_stop_failure(db_arc, id) {
                Some((_, true)) => "unknown",
                Some((desc, false))
                    if matches!(harness, Some("codex" | "opencode" | "pi"))
                        && desc.state == crate::activity::ActivityState::Idle =>
                {
                    "unknown"
                }
                Some((desc, false)) => match desc.state {
                    crate::activity::ActivityState::Idle
                        if !matches!(
                            desc.reason,
                            Some(
                                crate::activity::ActivityReason::Background
                                    | crate::activity::ActivityReason::ScheduledWake
                            )
                        ) =>
                    {
                        "idle"
                    }
                    crate::activity::ActivityState::Idle
                    | crate::activity::ActivityState::Working
                    | crate::activity::ActivityState::Blocked => "working",
                    crate::activity::ActivityState::Unknown => "unknown",
                },
                None => "unknown",
            }
        }
    }
}

fn observe_process(
    proc_root: &std::path::Path,
    identity: &Identity,
    expose_process: bool,
    pid_counts: &std::collections::HashMap<u32, usize>,
    activity_state: Option<&'static str>,
) -> ProcessLiveness {
    use crate::process::StartTimeProbe;
    let (state, reason) = match identity {
        Identity::Missing => ("unknown", "missing_identity"),
        Identity::Service(info) => crate::svc::observe_svc_process(proc_root, info),
        Identity::Process { pid, start, .. } if *pid == 0 || start.is_empty() || start == "0" => {
            ("unknown", "missing_identity")
        }
        Identity::Process { pid, start, claude } => {
            match crate::process::probe_starttime(proc_root, *pid) {
                Ok(StartTimeProbe::Known(current)) => {
                    let matches = if *claude {
                        crate::process::claude_start_token_matches(proc_root, &current, start)
                    } else {
                        current == *start
                    };
                    if matches {
                        ("live", "identity_match")
                    } else {
                        ("gone", "identity_mismatch")
                    }
                }
                Ok(StartTimeProbe::Gone) => ("gone", "identity_gone"),
                Ok(StartTimeProbe::Unavailable) => ("unknown", "backend_unavailable"),
                Err(_) => ("unknown", "probe_error"),
            }
        }
    };
    let (pid, start_time, shared_pid_count) = match identity {
        Identity::Process { pid, start, .. }
            if expose_process && *pid > 0 && !start.is_empty() && start != "0" =>
        {
            (
                Some(*pid),
                Some(start.clone()),
                Some(pid_counts.get(pid).copied().unwrap_or(1)),
            )
        }
        _ => (None, None, None),
    };
    ProcessLiveness {
        state,
        reason,
        pid,
        start_time,
        shared_pid_count,
        activity_state: expose_process.then_some(activity_state).flatten(),
    }
}

struct Catalog<'a> {
    node: &'a str,
    user: String,
    query: &'a ListQuery,
    rows: BTreeMap<(String, String), Candidate>,
    all_live_pids: BTreeMap<(String, String), u32>,
    truncated: bool,
}

impl Catalog<'_> {
    fn add(&mut self, mut row: Recipient, identity: Identity) {
        if row.address.is_empty() || row.address.len() > 512 {
            return;
        }
        if row.status == "registered" {
            if let Identity::Process { pid, start, .. } = &identity {
                if *pid > 0 && !start.is_empty() && start != "0" {
                    self.all_live_pids
                        .insert((row.address.clone(), row.kind.clone()), *pid);
                }
            }
        }
        row.label = row.label.as_deref().and_then(crate::inbox::clean_label);
        row.label = row.label.map(|label| label.chars().take(256).collect());
        if self
            .query
            .kind
            .as_ref()
            .is_some_and(|kind| *kind != row.kind)
            || self.query.name.as_ref().is_some_and(|name| {
                row.label.as_ref() != Some(name) && !(row.kind == "service" && row.address == *name)
            })
        {
            return;
        }
        row.address = format!("{}@{}", row.address, self.node);
        row.node = self.node.to_owned();
        row.user.clone_from(&self.user);
        let key = (row.address.clone(), row.kind.clone());
        match self.rows.entry(key) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(Candidate {
                    recipient: row,
                    identity,
                });
            }
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                let candidate = entry.get_mut();
                let existing = &mut candidate.recipient;
                let seen = existing.last_seen.max(row.last_seen);
                let prefer_new = (row.status == "registered" && existing.status != "registered")
                    || (row.status == existing.status
                        && (row.registered_at, row.last_seen, &row.harness, &row.label)
                            > (
                                existing.registered_at,
                                existing.last_seen,
                                &existing.harness,
                                &existing.label,
                            ));
                if prefer_new {
                    *existing = row;
                    candidate.identity = identity;
                }
                existing.last_seen = seen;
            }
        }
        if self.rows.len() > MAX_ROWS {
            self.truncated = true;
            self.rows.pop_last();
        }
    }
}

fn row(
    id: String,
    kind: &str,
    harness: String,
    label: Option<String>,
    registered_at: Option<i64>,
    last_seen: Option<i64>,
) -> Recipient {
    Recipient {
        address: id,
        kind: kind.to_owned(),
        harness: Some(harness),
        label,
        label_source: None,
        label_revision: None,
        label_shadowed: None,
        status: if registered_at.is_some() {
            "registered"
        } else {
            "seen"
        }
        .to_owned(),
        node: String::new(),
        user: String::new(),
        registered_at,
        last_seen,
        context: None,
        tags: Vec::new(),
    }
}

#[cfg(test)]
pub(crate) fn collect(
    state: &AppState,
    query: &ListQuery,
    liveness: bool,
    include_context: bool,
) -> Result<Snapshot, AppError> {
    collect_for_id(state, query, liveness, include_context, None)
}

pub(crate) fn collect_for_id(
    state: &AppState,
    query: &ListQuery,
    liveness: bool,
    include_context: bool,
    target_id: Option<&str>,
) -> Result<Snapshot, AppError> {
    if query.host.is_some()
        || query
            .node
            .as_deref()
            .is_some_and(|node| node != "local" && node != state.node_name)
    {
        return Err(AppError::BadRequest(
            "read-only snapshots are local-only; use xmsg list for a live remote listing (which can reconcile and deliver queued work), or the fleet view when deployed".into(),
        ));
    }
    if query.status.is_some() || query.within.is_some() {
        return Err(AppError::BadRequest(
            "read-only snapshots report registered / last seen, partial; status and within filters require a live listing".into(),
        ));
    }
    if query.tag.is_some() {
        return Err(AppError::BadRequest(
            "read-only snapshots do not carry tags; use a live listing for tag filtering".into(),
        ));
    }
    if query
        .kind
        .as_deref()
        .is_some_and(|kind| !matches!(kind, "service" | "instance" | "subagent"))
    {
        return Err(AppError::BadRequest(
            "kind must be service, instance or subagent".into(),
        ));
    }
    let short_target = target_id.map(|id| {
        id.strip_suffix(&format!("@{}", state.node_name))
            .unwrap_or(id)
    });
    let mut catalog = Catalog {
        node: &state.node_name,
        user: state.fed_state.as_ref().map_or_else(
            || crate::node::own_user(None),
            |fed| crate::fed::own_user(fed),
        ),
        query,
        rows: BTreeMap::new(),
        all_live_pids: BTreeMap::new(),
        truncated: false,
    };
    {
        let db = state
            .db
            .lock()
            .map_err(|e| AppError::Internal(e.to_string()))?;

        // Unlimited active-PID pass so shared_pid_count is exact regardless of MAX_ROWS or filters.
        for live_sql in [
            "SELECT substr(id,1,513) || CASE WHEN suffix>1 THEN '~'||suffix ELSE '' END, pid, proc_start FROM instance_claims WHERE released=0 AND pid IS NOT NULL AND proc_start IS NOT NULL",
            "SELECT substr(root_id,1,513), owner_pid, owner_starttime FROM codex_roots WHERE active=1 AND revoked=0 AND owner_pid IS NOT NULL AND owner_starttime IS NOT NULL",
            "SELECT substr(s.address,1,513), p.pid, p.starttime FROM plugin_sessions s JOIN plugin_procs p ON s.conn=p.conn",
        ] {
            let mut stmt = db
                .prepare(live_sql)
                .map_err(|e| AppError::Internal(e.to_string()))?;
            let rows = stmt
                .query_map([], |record| {
                    let addr: String = record.get(0)?;
                    let pid = record
                        .get::<_, Option<i64>>(1)?
                        .and_then(|p| u32::try_from(p).ok());
                    let start: Option<String> = record.get(2)?;
                    Ok((addr, pid, start))
                })
                .map_err(|e| AppError::Internal(e.to_string()))?;
            for r in rows {
                let (addr, pid, start) = r.map_err(|e| AppError::Internal(e.to_string()))?;
                if !addr.is_empty() && addr.len() <= 512 {
                    if let (Some(pid), Some(start)) = (pid, start) {
                        if pid > 0 && !start.is_empty() && start != "0" {
                            catalog
                                .all_live_pids
                                .insert((addr, "instance".to_owned()), pid);
                        }
                    }
                }
            }
        }

        if let Some(tid) = short_target {
            for sql in [
                "SELECT substr(id,1,513) || CASE WHEN suffix>1 THEN '~'||suffix ELSE '' END, 'instance', 'claude', NULL, CASE WHEN released=0 THEN created_at END, NULL, pid, proc_start FROM instance_claims WHERE id=?1 OR (suffix>1 AND (id||'~'||suffix)=?1) ORDER BY created_at DESC",
                "SELECT substr(id,1,513), 'instance', substr(harness,1,32), NULL, NULL, last_live, NULL, NULL FROM instance_seen WHERE id=?1",
                "SELECT substr(root_id,1,513), 'instance', 'codex', substr(label,1,257), CASE WHEN active=1 AND revoked=0 THEN registered_at END, NULL, owner_pid, owner_starttime FROM codex_roots WHERE root_id=?1",
                "SELECT substr(s.address,1,513), 'instance', substr(s.harness,1,32), substr(s.session,1,257), s.registered_at, NULL, p.pid, p.starttime FROM plugin_sessions s LEFT JOIN plugin_procs p ON s.conn=p.conn WHERE s.address=?1",
                "SELECT substr(parent||'/'||COALESCE(name,agent_id),1,513), 'subagent', COALESCE((SELECT substr(harness,1,32) FROM instance_seen WHERE id=parent),'unknown'), substr(name,1,257), NULL, NULLIF(MAX(last_active,COALESCE(stopped_at,0)),0), NULL, NULL FROM subagents WHERE (parent||'/'||COALESCE(name,agent_id))=?1",
            ] {
                let mut statement = db
                    .prepare(sql)
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                let records = statement
                    .query_map([tid], |record| {
                        let row = row(
                            record.get(0)?,
                            &record.get::<_, String>(1)?,
                            record.get(2)?,
                            record.get(3)?,
                            record.get(4)?,
                            record.get(5)?,
                        );
                        let pid = record
                            .get::<_, Option<i64>>(6)?
                            .and_then(|pid| u32::try_from(pid).ok());
                        let start: Option<String> = record.get(7)?;
                        let identity = match (row.registered_at, pid, start) {
                            (Some(_), Some(pid), Some(start)) => Identity::Process {
                                pid,
                                start,
                                claude: row.harness.as_deref() == Some("claude"),
                            },
                            _ => Identity::Missing,
                        };
                        Ok((row, identity))
                    })
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                for record in records {
                    let (row, identity) = record.map_err(|e| AppError::Internal(e.to_string()))?;
                    catalog.add(row, identity);
                }
            }
        } else {
            for sql in [
                "SELECT substr(id,1,513) || CASE WHEN suffix>1 THEN '~'||suffix ELSE '' END, 'instance', 'claude', NULL, CASE WHEN released=0 THEN created_at END, NULL, pid, proc_start FROM instance_claims ORDER BY 1,created_at DESC LIMIT ?1",
                "SELECT substr(id,1,513), 'instance', substr(harness,1,32), NULL, NULL, last_live, NULL, NULL FROM instance_seen ORDER BY id LIMIT ?1",
                "SELECT substr(root_id,1,513), 'instance', 'codex', substr(label,1,257), CASE WHEN active=1 AND revoked=0 THEN registered_at END, NULL, owner_pid, owner_starttime FROM codex_roots ORDER BY root_id LIMIT ?1",
                "SELECT substr(s.address,1,513), 'instance', substr(s.harness,1,32), substr(s.session,1,257), s.registered_at, NULL, p.pid, p.starttime FROM plugin_sessions s LEFT JOIN plugin_procs p ON s.conn=p.conn ORDER BY s.address LIMIT ?1",
                "SELECT substr(parent||'/'||COALESCE(name,agent_id),1,513), 'subagent', COALESCE((SELECT substr(harness,1,32) FROM instance_seen WHERE id=parent),'unknown'), substr(name,1,257), NULL, NULLIF(MAX(last_active,COALESCE(stopped_at,0)),0), NULL, NULL FROM subagents ORDER BY parent,agent_id LIMIT ?1",
            ] {
                let mut statement = db
                    .prepare(sql)
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                let records = statement
                    .query_map([(MAX_ROWS + 1) as i64], |record| {
                        let row = row(
                            record.get(0)?,
                            &record.get::<_, String>(1)?,
                            record.get(2)?,
                            record.get(3)?,
                            record.get(4)?,
                            record.get(5)?,
                        );
                        let pid = record
                            .get::<_, Option<i64>>(6)?
                            .and_then(|pid| u32::try_from(pid).ok());
                        let start: Option<String> = record.get(7)?;
                        let identity = match (row.registered_at, pid, start) {
                            (Some(_), Some(pid), Some(start)) => Identity::Process {
                                pid,
                                start,
                                claude: row.harness.as_deref() == Some("claude"),
                            },
                            _ => Identity::Missing,
                        };
                        Ok((row, identity))
                    })
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                let mut count = 0;
                for record in records {
                    let (row, identity) = record.map_err(|e| AppError::Internal(e.to_string()))?;
                    catalog.add(row, identity);
                    count += 1;
                }
                catalog.truncated |= count > MAX_ROWS;
            }
        }
    }
    {
        let store = state
            .agy_store
            .read()
            .map_err(|e| AppError::Internal(e.to_string()))?;
        for info in store.values() {
            let id = if info.session_key.is_empty() {
                &info.conversation_id
            } else {
                &info.session_key
            };
            if short_target.is_some_and(|tid| tid != id) {
                if !id.is_empty()
                    && id.len() <= 512
                    && info.pid > 0
                    && !info.starttime.is_empty()
                    && info.starttime != "0"
                {
                    catalog
                        .all_live_pids
                        .insert((id.clone(), "instance".to_owned()), info.pid);
                }
                continue;
            }
            catalog.add(
                row(
                    id.clone(),
                    "instance",
                    "agy".into(),
                    info.label.clone(),
                    Some(info.registered_at),
                    None,
                ),
                Identity::Process {
                    pid: info.pid,
                    start: info.starttime.clone(),
                    claude: false,
                },
            );
        }
    }
    {
        let store = state
            .pi_store
            .read()
            .map_err(|e| AppError::Internal(e.to_string()))?;
        for info in store.values() {
            if short_target.is_some_and(|tid| tid != info.session_id) {
                if !info.session_id.is_empty()
                    && info.session_id.len() <= 512
                    && info.pid > 0
                    && !info.starttime.is_empty()
                    && info.starttime != "0"
                {
                    catalog
                        .all_live_pids
                        .insert((info.session_id.clone(), "instance".to_owned()), info.pid);
                }
                continue;
            }
            catalog.add(
                row(
                    info.session_id.clone(),
                    "instance",
                    "pi".into(),
                    info.name.clone(),
                    Some(info.registered_at),
                    None,
                ),
                Identity::Process {
                    pid: info.pid,
                    start: info.starttime.clone(),
                    claude: false,
                },
            );
        }
    }
    {
        let store = state
            .svc_store
            .read()
            .map_err(|e| AppError::Internal(e.to_string()))?;
        for info in store.values() {
            if short_target.is_some_and(|tid| tid != info.session_id) {
                continue;
            }
            catalog.add(
                row(
                    info.session_id.clone(),
                    "service",
                    "svc".into(),
                    None,
                    Some(info.registered_at),
                    None,
                ),
                Identity::Service(info.clone()),
            );
        }
    }
    let mut harness_exe_drift = Vec::new();
    if liveness {
        let codex_drift = {
            let rt_arc = crate::codex::for_state(state);
            let rt = rt_arc
                .lock()
                .map_err(|e| AppError::Internal(e.to_string()))?;
            if rt.config.is_enabled() {
                crate::process::live_exe_drift(&rt.config.exe_drift, &rt.config.proc_root)
            } else {
                None
            }
        };
        if let Some(rec) = codex_drift {
            harness_exe_drift.push(HarnessExeDrift {
                harness: "codex",
                strict: rec.strict,
                canonical_path: rec.canonical_path.to_string_lossy().into_owned(),
                observed_at: rec.observed_at,
            });
        }
        if !state.agy_config.trusted_agy_exes.is_empty() {
            if let Some(rec) = crate::process::live_exe_drift(
                &state.agy_config.exe_drift,
                &state.agy_config.proc_root,
            ) {
                harness_exe_drift.push(HarnessExeDrift {
                    harness: "agy",
                    strict: rec.strict,
                    canonical_path: rec.canonical_path.to_string_lossy().into_owned(),
                    observed_at: rec.observed_at,
                });
            }
        }
    }
    let mut subagent_state_by_addr: std::collections::HashMap<String, Option<bool>> =
        std::collections::HashMap::new();
    if include_context {
        use crate::session_context::{project, Surface};
        let db = state
            .db
            .lock()
            .map_err(|e| AppError::Internal(e.to_string()))?;
        for candidate in catalog.rows.values_mut() {
            let row = &mut candidate.recipient;
            if row.status == "registered" && row.kind != "service" {
                let id = row.address.rsplit_once('@').map_or("", |(id, _)| id);
                row.context = project(
                    &db,
                    id,
                    row.harness.as_deref().unwrap_or_default(),
                    Surface::Local,
                );
                let has_subagent = query_has_live_subagent(&db, id);
                subagent_state_by_addr.insert(row.address.clone(), has_subagent);
            }
        }
    }
    let mut activity_by_addr = std::collections::HashMap::new();
    if include_context && liveness {
        for candidate in catalog.rows.values() {
            let row = &candidate.recipient;
            if row.status == "registered" && row.kind != "service" {
                let id = row.address.rsplit_once('@').map_or("", |(id, _)| id);
                let act_state = resolve_activity_state(
                    &state.db,
                    id,
                    row.harness.as_deref(),
                    subagent_state_by_addr.get(&row.address).copied().flatten(),
                );
                activity_by_addr.insert((row.address.clone(), row.kind.clone()), act_state);
            }
        }
    }
    let mut pid_counts: std::collections::HashMap<u32, usize> = std::collections::HashMap::new();
    for pid in catalog.all_live_pids.values() {
        *pid_counts.entry(*pid).or_insert(0) += 1;
    }
    Ok(Snapshot {
        read_only: true,
        partial: true,
        truncated: catalog.truncated,
        recipients: catalog
            .rows
            .into_values()
            .map(|candidate| {
                let act_state = activity_by_addr
                    .get(&(
                        candidate.recipient.address.clone(),
                        candidate.recipient.kind.clone(),
                    ))
                    .copied();
                SnapshotRecipient {
                    process_liveness: liveness.then(|| {
                        observe_process(
                            &state.agy_config.proc_root,
                            &candidate.identity,
                            include_context,
                            &pid_counts,
                            act_state,
                        )
                    }),
                    recipient: candidate.recipient,
                }
            })
            .collect(),
        nodes: vec![NodeStatus::ok(&state.node_name)],
        harness_exe_drift,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_pid_count_counts_before_filter_and_respects_same_uid_limit() {
        let query = ListQuery {
            name: Some("target".into()),
            node: None,
            kind: None,
            status: None,
            within: None,
            host: None,
            tag: None,
            limit: None,
            label_details: false,
        };
        let mut catalog = Catalog {
            node: "local",
            user: "owner".into(),
            query: &query,
            rows: BTreeMap::new(),
            all_live_pids: BTreeMap::new(),
            truncated: false,
        };
        catalog.add(
            row(
                "s1".into(),
                "instance",
                "codex".into(),
                Some("target".into()),
                Some(10),
                None,
            ),
            Identity::Process {
                pid: 4242,
                start: "100".into(),
                claude: false,
            },
        );
        catalog.add(
            row(
                "s2".into(),
                "instance",
                "codex".into(),
                Some("other".into()),
                Some(10),
                None,
            ),
            Identity::Process {
                pid: 4242,
                start: "100".into(),
                claude: false,
            },
        );
        assert_eq!(catalog.rows.len(), 1);
        let mut pid_counts = std::collections::HashMap::new();
        for pid in catalog.all_live_pids.values() {
            *pid_counts.entry(*pid).or_insert(0) += 1;
        }
        let candidate = catalog.rows.values().next().unwrap();
        let same_uid = observe_process(
            std::path::Path::new("/proc"),
            &candidate.identity,
            true,
            &pid_counts,
            None,
        );
        assert_eq!(same_uid.pid, Some(4242));
        assert_eq!(same_uid.start_time.as_deref(), Some("100"));
        assert_eq!(same_uid.shared_pid_count, Some(2));

        let non_same_uid = observe_process(
            std::path::Path::new("/proc"),
            &candidate.identity,
            false,
            &pid_counts,
            Some("idle"),
        );
        assert_eq!(non_same_uid.pid, None);
        assert_eq!(non_same_uid.start_time, None);
        assert_eq!(non_same_uid.shared_pid_count, None);
        assert_eq!(non_same_uid.activity_state, None);
    }

    #[test]
    fn collect_counts_active_codex_across_1005_ended_rows_and_gates_pid_on_include_context() {
        let tmp = tempfile::tempdir().unwrap();
        let proc_root = tmp.path().join("proc");
        let pid_dir = proc_root.join("4242");
        std::fs::create_dir_all(&pid_dir).unwrap();
        std::fs::write(
            pid_dir.join("stat"),
            "4242 (codex) S 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 100 0 0 0 0 0 0 0 0 0 0\n",
        )
        .unwrap();

        let conn = rusqlite::Connection::open_in_memory().unwrap();
        crate::storage::init_db(&conn).unwrap();
        let state = AppState {
            max_attachment_bytes: 8 * 1024 * 1024,
            sessions_dirs: vec![tmp.path().join("sessions")],
            agy_config: crate::agy::AgyConfig {
                proc_root,
                ..Default::default()
            },
            agy_store: crate::agy::new_agy_store(),
            pi_store: crate::pi::new_pi_store(),
            pi_notify_tx: tokio::sync::broadcast::channel(4).0,
            svc_store: crate::svc::new_svc_store(),
            svc_notify_tx: tokio::sync::broadcast::channel(4).0,
            node_name: "test-host".to_string(),
            max_body: 65536,
            request_counter: std::sync::atomic::AtomicU64::new(1),
            db: std::sync::Arc::new(std::sync::Mutex::new(conn)),
            notify_tx: tokio::sync::broadcast::channel(4).0,
            reply_ttl: std::time::Duration::from_secs(60),
            idempotency_ttl: std::time::Duration::from_secs(60),
            long_poll_semaphore: std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
            fed_state: None,
        };
        let _ = crate::codex::for_state(&state);
        {
            let db = state.db.lock().unwrap();
            let tx = db.unchecked_transaction().unwrap();
            for i in 0..1005 {
                tx.execute(
                    "INSERT INTO codex_roots(root_id,codex_home,generation,label,registered_at,active,revoked,owner_pid,owner_starttime) VALUES(?1,'/tmp/c',1,?2,10,0,0,4242,'100')",
                    rusqlite::params![format!("ended-{i:04}"), format!("ended-{i:04}")],
                )
                .unwrap();
            }
            for (id, label) in [("a-codex-a", "target"), ("z-codex-b", "other")] {
                tx.execute(
                    "INSERT INTO codex_roots(root_id,codex_home,generation,label,registered_at,active,revoked,owner_pid,owner_starttime) VALUES(?1,'/tmp/c',1,?2,20,1,0,4242,'100')",
                    rusqlite::params![id, label],
                )
                .unwrap();
            }
            tx.execute(
                "INSERT INTO instance_claims(id,suffix,created_at,released,pid,proc_start) VALUES('z-claude',1,30,0,4343,'200')",
                [],
            )
            .unwrap();
            tx.commit().unwrap();
        }

        // Filtered collect() still counts both active codex_roots before filters and across >1000 ended rows.
        let filtered = ListQuery {
            name: Some("target".into()),
            node: None,
            kind: Some("instance".into()),
            status: None,
            within: None,
            host: None,
            tag: None,
            limit: None,
            label_details: false,
        };
        let snap = collect(&state, &filtered, true, true).unwrap();
        assert_eq!(snap.recipients.len(), 1);
        let liveness = snap.recipients[0].process_liveness.as_ref().unwrap();
        assert_eq!(liveness.pid, Some(4242));
        assert_eq!(liveness.shared_pid_count, Some(2));

        // Direct ID lookup finds both z-codex-a and z-claude cleanly without truncation.
        let by_id = ListQuery {
            name: None,
            node: None,
            kind: Some("instance".into()),
            status: None,
            within: None,
            host: None,
            tag: None,
            limit: None,
            label_details: false,
        };
        let codex_one = collect_for_id(&state, &by_id, true, true, Some("z-codex-b")).unwrap();
        assert!(!codex_one.truncated);
        assert_eq!(codex_one.recipients.len(), 1);
        assert_eq!(
            codex_one.recipients[0]
                .process_liveness
                .as_ref()
                .unwrap()
                .shared_pid_count,
            Some(2),
            "recipient={:?}",
            codex_one.recipients[0]
        );
        let claude_one = collect_for_id(&state, &by_id, true, true, Some("z-claude")).unwrap();
        assert!(!claude_one.truncated);
        assert_eq!(claude_one.recipients.len(), 1);

        // include_context = false never exposes pid, start_time, or shared_pid_count.
        let hidden = collect(&state, &filtered, true, false).unwrap();
        let hidden_live = hidden.recipients[0].process_liveness.as_ref().unwrap();
        assert_eq!(hidden_live.pid, None);
        assert_eq!(hidden_live.start_time, None);
        assert_eq!(hidden_live.shared_pid_count, None);
        assert_eq!(hidden_live.activity_state, None);

        // Live subagent (stopped_at IS NULL) marks session working even when main turn is unknown/idle.
        {
            let db = state.db.lock().unwrap();
            db.execute(
                "INSERT INTO subagents(parent,agent_id,bound_at,last_active,stopped_at) VALUES('z-claude','sub-1',10,10,NULL)",
                [],
            )
            .unwrap();
        }
        let sub_snap = collect_for_id(&state, &by_id, true, true, Some("z-claude")).unwrap();
        assert_eq!(
            sub_snap.recipients[0]
                .process_liveness
                .as_ref()
                .unwrap()
                .activity_state,
            Some("working")
        );
        // Without subagent and without activity record -> unknown
        let unk_snap = collect_for_id(&state, &by_id, true, true, Some("z-codex-b")).unwrap();
        assert_eq!(
            unk_snap.recipients[0]
                .process_liveness
                .as_ref()
                .unwrap()
                .activity_state,
            Some("unknown")
        );

        // Exercise real ActivityEngine states: idle, working, blocked, background, StopFailure, Codex idle, and subagent query failure.
        {
            let db = state.db.lock().unwrap();
            db.execute("DELETE FROM subagents WHERE parent='z-claude'", [])
                .unwrap();
        }
        struct TestOwnerResolver;
        impl crate::activity::OwnerResolver for TestOwnerResolver {
            fn resolve(
                &self,
                _conn: &rusqlite::Connection,
                frame: &crate::activity::ActivityFrame,
            ) -> crate::activity::BindingOutcome {
                crate::activity::BindingOutcome::Verified {
                    address: frame.session.clone(),
                    incarnation: 1,
                    owner: frame.owner.unwrap(),
                    has_pending_wake: false,
                }
            }
            fn is_owner_live(&self, _owner: crate::activity::OwnerProof) -> bool {
                true
            }
        }
        let resolver = TestOwnerResolver;
        let (engine, _, _) = {
            let mut db = state.db.lock().unwrap();
            crate::activity::ActivityEngine::load_or_init(
                &mut db,
                true,
                Default::default(),
                &resolver,
                crate::storage::now_epoch_secs(),
                tokio::time::Instant::now(),
            )
            .unwrap()
        };
        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        crate::activity::register_runtime(
            &state.db,
            crate::activity::ActivityRuntime {
                engine: std::sync::Arc::new(std::sync::Mutex::new(engine)),
                tx,
            },
        );
        let feed_wake = |addr: &str,
                         harness: crate::activity::ActivityHarness,
                         event: &str,
                         pid: u32,
                         started_at: u64,
                         bg: crate::activity::BackgroundPresence,
                         wake: crate::activity::WakePresence,
                         seq: u64| {
            let rt = crate::activity::runtime_for_db(&state.db).unwrap();
            let mut g = rt.engine.lock().unwrap();
            let mut db = state.db.lock().unwrap();
            let frame = crate::activity::ActivityFrame {
                action: "activity_hook".into(),
                schema_version: 1,
                harness,
                event: event.into(),
                session: addr.into(),
                owner: Some(crate::activity::OwnerProof { pid, started_at }),
                native_seq: None,
                event_id: Some(format!("ev-{seq}")),
                correlation: None,
                prompt_id: None,
                block: (event == "permission_request")
                    .then_some(crate::activity::BlockKind::Permission),
                background: bg,
                wake,
                failed: None,
            };
            let _ = g
                .ingest(
                    &mut db,
                    &frame,
                    &resolver,
                    crate::storage::now_epoch_secs(),
                    tokio::time::Instant::now(),
                )
                .unwrap();
        };
        let feed = |addr: &str,
                    harness: crate::activity::ActivityHarness,
                    event: &str,
                    pid: u32,
                    started_at: u64,
                    bg: crate::activity::BackgroundPresence,
                    seq: u64| {
            feed_wake(
                addr,
                harness,
                event,
                pid,
                started_at,
                bg,
                crate::activity::WakePresence::Absent,
                seq,
            );
        };
        let get_act = |id: &str| {
            collect_for_id(&state, &by_id, true, true, Some(id))
                .unwrap()
                .recipients[0]
                .process_liveness
                .as_ref()
                .unwrap()
                .activity_state
        };

        // Claude turn started -> working; permission -> working; stop -> idle; stop with bg -> working; StopFailure -> unknown
        feed(
            "z-claude",
            crate::activity::ActivityHarness::Claude,
            "user_prompt_submit",
            4343,
            200,
            crate::activity::BackgroundPresence::None,
            1,
        );
        assert_eq!(get_act("z-claude"), Some("working"));
        feed(
            "z-claude",
            crate::activity::ActivityHarness::Claude,
            "permission_request",
            4343,
            200,
            crate::activity::BackgroundPresence::None,
            2,
        );
        assert_eq!(get_act("z-claude"), Some("working"));
        feed(
            "z-claude",
            crate::activity::ActivityHarness::Claude,
            "stop",
            4343,
            200,
            crate::activity::BackgroundPresence::None,
            3,
        );
        assert_eq!(get_act("z-claude"), Some("idle"));
        feed(
            "z-claude",
            crate::activity::ActivityHarness::Claude,
            "stop",
            4343,
            200,
            crate::activity::BackgroundPresence::Active,
            4,
        );
        assert_eq!(get_act("z-claude"), Some("working"));
        feed(
            "z-claude",
            crate::activity::ActivityHarness::Claude,
            "stop_failure",
            4343,
            200,
            crate::activity::BackgroundPresence::None,
            5,
        );
        assert_eq!(get_act("z-claude"), Some("unknown"));

        // Codex idle -> unknown (no background info)
        feed(
            "z-codex-b",
            crate::activity::ActivityHarness::Codex,
            "stop",
            4242,
            100,
            crate::activity::BackgroundPresence::None,
            6,
        );
        assert_eq!(get_act("z-codex-b"), Some("unknown"));

        // Daemon unknown state (Claude stop without background info) -> unknown
        feed(
            "z-claude",
            crate::activity::ActivityHarness::Claude,
            "stop",
            4343,
            200,
            crate::activity::BackgroundPresence::Absent,
            7,
        );
        assert_eq!(get_act("z-claude"), Some("unknown"));

        // Scheduled wake -> working
        feed_wake(
            "z-claude",
            crate::activity::ActivityHarness::Claude,
            "stop",
            4343,
            200,
            crate::activity::BackgroundPresence::None,
            crate::activity::WakePresence::Pending,
            8,
        );
        assert_eq!(get_act("z-claude"), Some("working"));

        // OpenCode and Pi idle -> unknown (no background info)
        {
            let db = state.db.lock().unwrap();
            for (idx, (id, harness, pid, started_at)) in [
                ("z-opencode", "opencode", 4444_i64, "300"),
                ("z-pi", "pi", 4545_i64, "400"),
            ]
            .into_iter()
            .enumerate()
            {
                let conn_id = (idx + 10) as i64;
                db.execute(
                    "INSERT INTO plugin_sessions(conn,address,harness,session,registered_at,pid) VALUES(?1,?2,?3,?2,30,?4)",
                    rusqlite::params![conn_id, id, harness, pid],
                )
                .unwrap();
                db.execute(
                    "INSERT INTO plugin_procs(conn,pid,starttime) VALUES(?1,?2,?3)",
                    rusqlite::params![conn_id, pid, started_at],
                )
                .unwrap();
            }
        }
        feed(
            "z-opencode",
            crate::activity::ActivityHarness::Opencode,
            "session.status.idle",
            4444,
            300,
            crate::activity::BackgroundPresence::None,
            9,
        );
        assert_eq!(get_act("z-opencode"), Some("unknown"));
        feed(
            "z-pi",
            crate::activity::ActivityHarness::Pi,
            "agent_end",
            4545,
            400,
            crate::activity::BackgroundPresence::None,
            10,
        );
        assert_eq!(get_act("z-pi"), Some("unknown"));

        // Subagent query failure -> unknown (even when Claude is idle)
        feed(
            "z-claude",
            crate::activity::ActivityHarness::Claude,
            "stop",
            4343,
            200,
            crate::activity::BackgroundPresence::None,
            11,
        );
        assert_eq!(get_act("z-claude"), Some("idle"));
        let empty_conn = rusqlite::Connection::open_in_memory().unwrap();
        let failed_sub = query_has_live_subagent(&empty_conn, "z-claude");
        assert_eq!(failed_sub, None);
        assert_eq!(
            resolve_activity_state(&state.db, "z-claude", Some("claude"), failed_sub),
            "unknown"
        );
        crate::activity::unregister_runtime(&state.db);
    }
}
