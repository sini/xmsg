//! Mesh resolution (XA6): a bare reference resolves over the send's view, which is every
//! node in the peers file, direct peers and dial-out clients alike, and this node (D-6).
//!
//! - **A bare instance ID** is first looked for on the sender's own user's nodes, and only
//!   those (A17): one live listing is the destination, two are `ambiguous`, and parked-only
//!   listings are one destination, queued at (A14, A16). With none, it resolves over the
//!   full view.
//! - **Over the full view**, a node that could not be asked (unreachable, timed out, a
//!   disconnected dial-out client, or withholding `list` from this node) makes a bare
//!   reference `unavailable` (A-9, D-6, gate v0 C4), except that for an ID, a node of the
//!   match's own user does not block it (P-1). IDs listed under two users are `ambiguous`
//!   (A8a); within one user a live listing beats a parked one (A16).
//! - **A name** never takes A17 or P-1 (D-7): services first everywhere in the view (A11),
//!   then instance labels, and only a unique one (A7).
//!
//! "Who holds this ID" is the `/fed/v2` `list` read for that ID: one fan-out per uncached
//! send (A-12's cost). A remote ID that took a live delivery is cached on this node for
//! `CACHE_TTL_SECS`; a send routed by the cache is live-only (gate v0 C9).

use std::collections::BTreeSet;
use std::sync::Arc;

use crate::error::AppError;
use crate::fed::LabelSelection;
use crate::fed::{FedListEntry, FedState, NodeStatus, PeerConfig};
use crate::http::{AppState, ResolvedTarget};
use crate::storage;
use crate::surface::Local;

/// The location cache's lifetime (A-12): 60 s.
pub const CACHE_TTL_SECS: i64 = 60;

/// Where a bare reference goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Dest {
    /// This node, resolving the reference locally.
    Local,
    /// The peer keyed `node`, and the recipient's own ID or service name there. `cached`
    /// marks a location read from the cache (live-only); `id` marks an instance ID listed
    /// live there, the only kind cached.
    Peer {
        node: String,
        key: String,
        cached: bool,
        id: bool,
    },
}

/// One node's answer: its listing, or that it could not be asked.
struct Answer {
    node: String,
    /// The user the peers file binds the node to (A16, D-8); this node's own for itself.
    user: Option<String>,
    entries: Vec<FedListEntry>,
    asked: bool,
    local: bool,
}

/// One recipient matching the reference.
struct Listing<'a> {
    node: &'a str,
    user: &'a str,
    entry: &'a FedListEntry,
    local: bool,
}

impl Listing<'_> {
    fn address(&self) -> String {
        format!("{}@{}", self.entry.id, self.node)
    }

    fn dest(&self, id: bool) -> Dest {
        if self.local {
            Dest::Local
        } else {
            Dest::Peer {
                node: self.node.to_string(),
                key: self.entry.id.clone(),
                cached: false,
                id,
            }
        }
    }
}

/// The user a peer entry names (A16): its one identity's user, a pinned node's own name,
/// or none when the entry names several identities.
pub(crate) fn peer_user(peer: &PeerConfig) -> Option<String> {
    match (&peer.pin, peer.identities.as_deref()) {
        (Some(pin), _) => crate::node::node_name_from_pin(pin).ok(),
        (None, Some([uri])) => crate::node::user_from_uri(uri).ok(),
        _ => None,
    }
}

fn answer(
    node: String,
    user: Option<String>,
    entries: Vec<FedListEntry>,
    st: NodeStatus,
) -> Answer {
    Answer {
        node,
        user,
        entries,
        asked: st.status == "ok",
        local: false,
    }
}

/// Instance entries whose ID is `r`, from the nodes that answered. Only a UUID-shaped `r`
/// (optionally `~n`) is an ID (A11); any other is a name, whatever a node lists.
fn id_matches<'a>(answers: &'a [Answer], r: &str) -> Vec<Listing<'a>> {
    if !crate::claim::is_instance_ref(r) {
        return Vec::new();
    }
    answers
        .iter()
        .filter(|a| a.asked)
        .flat_map(|a| {
            a.entries
                .iter()
                .filter(move |e| e.kind == "instance" && e.id == r)
                .map(move |e| Listing {
                    node: &a.node,
                    user: &e.user,
                    entry: e,
                    local: a.local,
                })
        })
        .collect()
}

fn addresses(ls: &[Listing]) -> String {
    ls.iter()
        .map(Listing::address)
        .collect::<Vec<_>>()
        .join(", ")
}

/// One user's listings of an ID (A16): a live one beats parked ones, two live ones are
/// `ambiguous`, and parked-only listings are one destination.
fn within_user(ls: &[Listing]) -> Result<Dest, AppError> {
    let live: Vec<&Listing> = ls.iter().filter(|l| l.entry.status == "live").collect();
    match live.as_slice() {
        [one] => Ok(one.dest(true)),
        [] => Ok(ls
            .iter()
            .min_by_key(|l| (!l.local, l.node))
            .expect("at least one listing")
            .dest(false)),
        _ => Err(AppError::Ambiguous(
            live.iter()
                .map(|l| l.address())
                .collect::<Vec<_>>()
                .join(", "),
        )),
    }
}

fn unavailable(nodes: &[&Answer]) -> AppError {
    let names: Vec<&str> = nodes.iter().map(|a| a.node.as_str()).collect();
    AppError::Unavailable(format!(
        "could not ask {} for a bare reference; address it with @node",
        names.join(", ")
    ))
}

/// Resolves the bare reference `r` over the view of `fs`'s peers. A node with no peers
/// resolves locally only.
pub(crate) async fn resolve(
    state: &AppState,
    fs: &Arc<FedState>,
    r: &str,
) -> Result<Dest, AppError> {
    if is_name(r) {
        return Err(AppError::Internal(
            "name dispatch requires a bound selection".into(),
        ));
    }
    let peers = fs.current_peers();
    if peers.is_empty() {
        return Ok(Dest::Local);
    }
    if let Some(node) = cached(state, r)? {
        if peers
            .get_peer_config(&node)
            .is_some_and(|peer| !peer.is_observe_only())
        {
            return Ok(Dest::Peer {
                node,
                key: r.to_string(),
                cached: true,
                id: true,
            });
        }
    }

    // Every node is asked at once; A17 awaits only the sender's user's nodes first.
    let me = crate::fed::own_user(fs);
    let mut own = Vec::new();
    let mut rest = Vec::new();
    for (key, cfg) in peers.iter().filter(|(_, cfg)| !cfg.is_observe_only()) {
        let (fs, k) = (fs.clone(), key.clone());
        let name = r.to_string();
        let asked = tokio::spawn(async move { crate::fed::list_peer_named(&fs, &k, &name).await });
        let user = peer_user(cfg);
        if user.as_deref() == Some(me.as_str()) {
            own.push((key.clone(), user, asked));
        } else {
            rest.push((key.clone(), user, asked));
        }
    }
    let local_entries = crate::surface::listing(&state.local(), state.reply_ttl, &me).await;
    let mut answers = vec![Answer {
        node: state.node_name.clone(),
        user: Some(me.clone()),
        entries: local_entries?,
        asked: true,
        local: true,
    }];
    for (key, user, asked) in own {
        let (entries, st) = asked.await.map_err(|e| AppError::Internal(e.to_string()))?;
        answers.push(answer(key, user, entries, st));
    }

    // A17: the sender's own user first, for an instance ID.
    let own_ids = id_matches(&answers, r);
    if !own_ids.is_empty() {
        let dest = within_user(&own_ids);
        for (_, _, asked) in &rest {
            asked.abort();
        }
        return dest;
    }

    for (key, user, asked) in rest {
        let (entries, st) = asked.await.map_err(|e| AppError::Internal(e.to_string()))?;
        answers.push(answer(key, user, entries, st));
    }
    let unasked: Vec<&Answer> = answers.iter().filter(|a| !a.asked).collect();

    // An instance ID over the full view (A8, A8a, P-1).
    let ids = id_matches(&answers, r);
    if !ids.is_empty() {
        let users: BTreeSet<&str> = ids.iter().map(|l| l.user).collect();
        let blocking: Vec<&Answer> = match users.iter().next() {
            Some(u) if users.len() == 1 => unasked
                .iter()
                .copied()
                .filter(|a| a.user.as_deref() != Some(*u))
                .collect(),
            _ => unasked.clone(),
        };
        if !blocking.is_empty() {
            return Err(unavailable(&blocking));
        }
        if users.len() > 1 {
            return Err(AppError::Ambiguous(addresses(&ids)));
        }
        return within_user(&ids);
    }

    if !unasked.is_empty() {
        return Err(unavailable(&unasked));
    }
    Err(AppError::NotFound(r.into()))
}

fn db_err(e: impl std::fmt::Display) -> AppError {
    AppError::Internal(format!("database error: {e}"))
}

fn cached(state: &AppState, id: &str) -> Result<Option<String>, AppError> {
    let db = state.db.lock().map_err(db_err)?;
    storage::cached_location(&db, id, storage::now_epoch_secs(), CACHE_TTL_SECS).map_err(db_err)
}

/// Caches a remote instance's location after a live delivery there (A-12).
pub(crate) fn remember(state: &AppState, id: &str, node: &str) {
    if let Ok(db) = state.db.lock() {
        let _ = storage::cache_location(&db, id, node, storage::now_epoch_secs());
    }
}

/// A failed delivery invalidates the location (A-12).
pub(crate) fn forget(state: &AppState, id: &str) {
    if let Ok(db) = state.db.lock() {
        let _ = storage::forget_location(&db, id);
    }
}

pub(crate) fn is_name(r: &str) -> bool {
    !crate::claim::is_instance_ref(r) && crate::claim::split_subaddress(r).is_none()
}

pub(crate) fn witness(harness: &str, id: &str, reg: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(format!("{harness}\0{id}\0{reg}")))
}

#[derive(Debug)]
pub(crate) struct Choice {
    pub dest: Dest,
    pub selection: Option<LabelSelection>,
    pub service: bool,
}

struct View {
    node: String,
    route: Dest,
    entries: Vec<FedListEntry>,
}

fn stale() -> AppError {
    AppError::Unavailable("label registration changed before admission".into())
}

fn choose(views: Vec<View>, label: &str, scope: &str) -> Result<Option<Choice>, AppError> {
    use std::collections::BTreeMap;
    let mut services = BTreeMap::new();
    let mut holders = BTreeMap::new();
    let mut uncertain = false;
    for view in views {
        for entry in view.entries {
            let address = format!("{}@{}", entry.id, view.node);
            if entry.kind == "service" && entry.id == label && entry.status == "live" {
                services.insert(address, view.route.clone());
            } else if entry.kind == "instance" && entry.label.as_deref() == Some(label) {
                match entry.status.as_str() {
                    "parked" | "pinned" | "inactive" => continue,
                    "live" => {}
                    _ => {
                        uncertain = true;
                        continue;
                    }
                }
                if !crate::claim::is_instance_ref(&entry.id)
                    || entry
                        .witness
                        .as_ref()
                        .is_some_and(|w| w.len() != 64 || !w.bytes().all(|c| c.is_ascii_hexdigit()))
                    || (view.route == Dest::Local && entry.witness.is_none())
                {
                    uncertain = true;
                    continue;
                }
                let legacy_start = if entry.witness.is_none() {
                    entry.registered_at
                } else {
                    None
                };
                let generation = (entry.harness, entry.witness, legacy_start);
                let slot = holders
                    .entry(address)
                    .or_insert_with(|| (view.route.clone(), entry.id, generation.clone()));
                if slot.2 != generation {
                    uncertain = true;
                }
            }
        }
    }
    if services.len() > 1 {
        return Err(AppError::Ambiguous(
            services.into_keys().take(6).collect::<Vec<_>>().join(", "),
        ));
    }
    if let Some((_, dest)) = services.pop_first() {
        return Ok(Some(Choice {
            dest,
            selection: None,
            service: true,
        }));
    }
    if uncertain {
        return Err(stale());
    }
    if holders.len() > 1 {
        return Err(crate::resolution_failure::ambiguous(
            label,
            holders.into_keys().collect(),
            scope,
            false,
        ));
    }
    Ok(holders
        .pop_first()
        .map(|(_, (dest, id, (_, token, _)))| Choice {
            dest,
            selection: token.map(|witness| LabelSelection { id, witness }),
            service: false,
        }))
}

async fn local_view(local: &Local<'_>) -> Result<View, AppError> {
    let entries = crate::surface::listing_live(local, local.reply_ttl, "").await?;
    let db = local.db.lock().map_err(db_err)?;
    if crate::claim::has_uncertain_claims(&db).map_err(db_err)? {
        return Err(AppError::Unavailable(
            "unresolved registration liveness".into(),
        ));
    }
    Ok(View {
        node: local.node_name.into(),
        route: Dest::Local,
        entries,
    })
}

pub(crate) async fn resolve_name(
    local: &Local<'_>,
    fs: Option<&Arc<FedState>>,
    label: &str,
    scope: &str,
    alert: Option<(&str, &str)>,
) -> Result<Choice, AppError> {
    let mut asks = tokio::task::JoinSet::new();
    let mut remote_pin = false;
    let policy = fs.map(|f| f.current_peers());
    if let (Some(fs), Some(peers)) = (fs, &policy) {
        let filter = crate::fed::ListFilter {
            name: Some(label.into()),
            resolution: true,
            ..Default::default()
        };
        for (key, _) in peers.iter().filter(|(_, c)| !c.is_observe_only()) {
            let (fs, key, filter) = (fs.clone(), key.clone(), filter.clone());
            let name = label.to_owned();
            let canonical = peers.canonical_name(&key).unwrap_or(&key).to_string();

            asks.spawn(async move {
                let (entries, status, _) = crate::fed::list_peer_for_list(&fs, &key, &filter).await;
                (canonical, key, name, entries, status)
            });
        }
        for member in peers.routed_members() {
            let Some(hub) = peers.route_for(&member) else {
                return Err(stale());
            };
            let (fs, hub, filter) = (fs.clone(), hub.to_owned(), filter.clone());
            let key = format!("{label}@{member}");
            asks.spawn(async move {
                let (entries, status, _) =
                    crate::fed::list_routed_member(&fs, &member, &filter).await;
                (member, hub, key, entries, status)
            });
        }
    }
    let mut views = Vec::new();
    while let Some(reply) = asks.join_next().await {
        let (node, peer, key, entries, status) = reply.map_err(db_err)?;
        if status.status != "ok" || crate::fed::is_truncated(&status) {
            return Err(AppError::Unavailable(format!(
                "could not ask {node} for a complete bare reference; address it with @node"
            )));
        }
        remote_pin |= entries.iter().any(|e| {
            e.kind == "instance"
                && matches!(e.status.as_str(), "parked" | "pinned")
                && e.label.as_deref() == Some(label)
        });
        views.push(View {
            node,
            route: Dest::Peer {
                node: peer,
                key,
                cached: false,
                id: false,
            },
            entries,
        });
    }
    views.push(local_view(local).await?);
    if let (Some(fs), Some(peers)) = (fs, policy) {
        if !Arc::ptr_eq(&peers, &fs.current_peers()) {
            return Err(stale());
        }
    }
    let live = views.iter().flat_map(|v| &v.entries).any(|e| {
        e.status == "live"
            && ((e.kind == "service" && e.id == label)
                || (e.kind == "instance" && e.label.as_deref() == Some(label)))
    });
    let chosen = choose(views, label, scope);
    let db = local.db.lock().map_err(db_err)?;
    if fs.is_some() {
        storage::reconcile_federated_no_listener_alert(&db, label, remote_pin, live)
            .map_err(db_err)?;
    } else if live {
        storage::reconcile_no_listener_alerts(&db, [label]).map_err(db_err)?;
    }
    if let Some(choice) = chosen? {
        return Ok(choice);
    }
    if !remote_pin && !storage::has_pinned_label(&db, label).map_err(db_err)? {
        return Err(AppError::NotFound(label.into()));
    }
    if let Some((id, sender)) = alert {
        let record = if remote_pin {
            storage::record_federated_no_listener_alert
        } else {
            storage::record_no_listener_alert
        };
        record(&db, label, id, sender, storage::now_epoch_secs()).map_err(db_err)?;
    }
    Err(AppError::NoListener(label.into()))
}

pub(crate) fn check(
    local: &Local<'_>,
    db: &rusqlite::Connection,
    label: &str,
    target: &ResolvedTarget,
    selection: &LabelSelection,
) -> Result<(), AppError> {
    let s = target.session();
    if target.is_parked()
        || s.session_id != selection.id
        || s.name.as_deref() != Some(label)
        || local.svc_store.read().map_err(db_err)?.contains_key(label)
    {
        return Err(stale());
    }
    let id = &s.session_id;
    let root = &local.agy_config.proc_root;
    let harness = s.harness.as_str();
    let reg = match target {
        ResolvedTarget::Claude(_, _) => {
            let base = id.split('~').next().ok_or_else(stale)?;
            let claim = crate::claim::get_active_claims_for_id(db, base)
                .map_err(db_err)?
                .into_iter()
                .find(|c| c.address() == *id && c.pid == s.pid)
                .ok_or_else(stale)?;
            if crate::claim::is_claim_uncertain(db, &claim).map_err(db_err)?
                || !crate::registry::is_pid_live_in(root, claim.pid, &claim.proc_start)
            {
                return Err(stale());
            }
            claim.reg()
        }
        ResolvedTarget::Agy(_) => {
            let info = local
                .agy_store
                .read()
                .map_err(db_err)?
                .get(id)
                .cloned()
                .filter(|i| i.pid == s.pid && i.label.as_deref() == Some(label))
                .ok_or_else(stale)?;
            if !crate::agy::is_agy_session_alive(root, &info) {
                return Err(stale());
            }
            info.reg
        }
        ResolvedTarget::Pi(_) if harness == "pi" => {
            let info = local
                .pi_store
                .read()
                .map_err(db_err)?
                .get(id)
                .cloned()
                .filter(|i| i.pid == s.pid && i.name.as_deref() == Some(label))
                .ok_or_else(stale)?;
            if !crate::pi::is_pi_session_alive(root, &info) {
                return Err(stale());
            }
            info.reg
        }
        ResolvedTarget::Pi(_) => crate::plugin::session_reg(db, id)
            .map_err(db_err)?
            .ok_or_else(stale)?,
        ResolvedTarget::Codex(snap, _) => {
            let ok: bool = db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM codex_roots WHERE root_id=? AND generation=?
                  AND owner_pid=? AND active=1 AND revoked=0 AND restart_pending=0 AND label=?)",
                    rusqlite::params![id, snap.generation as i64, s.pid, label],
                    |r| r.get(0),
                )
                .map_err(db_err)?;
            if !ok
                || !crate::process::starttime(root, s.pid).is_ok_and(|v| v == snap.owner_starttime)
            {
                return Err(stale());
            }
            format!("codex:{}", snap.generation)
        }
        _ => return Err(stale()),
    };
    if reg.is_empty() || witness(harness, id, &reg) != selection.witness {
        return Err(stale());
    }
    if matches!(harness, "claude" | "codex" | "agy" | "pi") {
        let matches:bool=db.query_row(
            "SELECT EXISTS(SELECT 1 FROM label_pins WHERE harness=? AND id=? AND witness=? AND label=?)",
            [harness,id,&reg,label],|r|r.get(0),
        ).map_err(db_err)?;
        if !matches {
            return Err(stale());
        }
    }
    Ok(())
}

pub(crate) async fn resolve_here(
    local: &Local<'_>,
    label: &str,
    scope: &str,
    expected: Option<&LabelSelection>,
) -> Result<(ResolvedTarget, Option<LabelSelection>), AppError> {
    let choice = resolve_name(local, None, label, scope, None)
        .await
        .map_err(|e| if expected.is_some() { stale() } else { e })?;
    if expected.is_some() && expected != choice.selection.as_ref() {
        return Err(stale());
    }
    if choice.service {
        return crate::http::resolve_service_target(
            &local.agy_config.proc_root,
            local.svc_store,
            label,
        )
        .map(|t| (t, None));
    }
    let selected = choice.selection.ok_or_else(stale)?;
    let target = crate::http::resolve_target(
        local.sessions_dirs,
        local.agy_config,
        local.agy_store,
        local.pi_store,
        local.svc_store,
        local.db,
        local.node_name,
        &selected.id,
        local.reply_ttl,
    )
    .await
    .map_err(|_| stale())?;
    check(
        local,
        &*local.db.lock().map_err(db_err)?,
        label,
        &target,
        &selected,
    )?;
    Ok((target, Some(selected)))
}

#[cfg(test)]
mod label_tests {
    use super::*;
    const ID: &str = "11111111-1111-4111-8111-111111111111";

    fn entry(reg: &str) -> FedListEntry {
        FedListEntry {
            id: ID.into(),
            kind: "instance".into(),
            harness: Some("pi".into()),
            label: Some("review".into()),
            status: "live".into(),
            user: "local".into(),
            registered_at: Some(1),
            last_seen: None,
            context: None,
            label_source: None,
            label_revision: None,
            label_shadowed: None,
            tags: vec![],
            witness: Some(witness("pi", ID, reg)),
        }
    }

    #[test]
    fn duplicate_registration_collapses_but_conflicting_or_uncertain_holders_refuse() {
        let resolve = |entries| {
            choose(
                vec![View {
                    node: "local".into(),
                    route: Dest::Local,
                    entries,
                }],
                "review",
                "reader",
            )
        };
        let a = entry("one");
        assert_eq!(
            resolve(vec![a.clone(), a.clone()])
                .unwrap()
                .unwrap()
                .selection
                .unwrap()
                .id,
            ID
        );
        assert!(matches!(
            resolve(vec![a.clone(), entry("two")]),
            Err(AppError::Unavailable(_))
        ));
        for status in ["parked", "pinned", "unknown"] {
            let mut item = a.clone();
            item.status = status.into();
            let result = resolve(vec![item]);
            if status == "unknown" {
                assert!(matches!(result, Err(AppError::Unavailable(_))))
            } else {
                assert!(result.unwrap().is_none())
            }
        }
    }

    #[tokio::test]
    async fn admission_never_substitutes_a_replacement_registration() {
        let state = crate::labels::tests::test_app_state();
        let local = state.local();
        let pid = std::process::id();
        let starttime = crate::process::starttime(&state.agy_config.proc_root, pid).unwrap();
        let install = |reg: &str| {
            let db = state.db.lock().unwrap();
            crate::labels::register(&db, "pi", ID, reg, Some("review"), None).unwrap();
            state.pi_store.write().unwrap().insert(
                ID.into(),
                crate::pi::PiSessionInfo {
                    session_id: ID.into(),
                    pid,
                    name: Some("review".into()),
                    starttime: starttime.clone(),
                    registered_at: 1,
                    cwd: "/work".into(),
                    reg: reg.into(),
                },
            );
        };
        install("first");
        let (target, selection) = resolve_here(&local, "review", "local", None).await.unwrap();
        let bound = selection.unwrap();
        check(&local, &state.db.lock().unwrap(), "review", &target, &bound).unwrap();
        install("second");
        assert!(matches!(
            check(&local, &state.db.lock().unwrap(), "review", &target, &bound),
            Err(AppError::Unavailable(_))
        ));
        assert!(matches!(
            resolve_here(&local, "review", "local", Some(&bound)).await,
            Err(AppError::Unavailable(_))
        ));
        let (_, new) = resolve_here(&local, "review", "local", None).await.unwrap();
        assert_ne!(new.unwrap(), bound);
        assert_eq!(
            state
                .db
                .lock()
                .unwrap()
                .query_row("SELECT count(*) FROM messages", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
}
