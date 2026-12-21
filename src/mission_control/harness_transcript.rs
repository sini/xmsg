use super::authority::{Class, Grants, Permission, Record};
use super::request::Code;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const CURSOR_TTL: Duration = Duration::from_secs(60);
const MAX_CURSORS: usize = 64;

pub(super) fn entitled(record: &Record, node: &str) -> bool {
    use super::authority::Scope;
    if record.revoked || !matches!(record.class, Class::Browser | Class::Native) {
        return false;
    }
    match &record.grants {
        Grants::Owner => true,
        Grants::Granted { scope, .. } => {
            record.grants.has_permission(Permission::Observe)
                && record.grants.has_permission(Permission::ObserveFull)
                && record.grants.has_permission(Permission::ObserveTranscript)
                && scope.iter().any(|scope| {
                    matches!(scope, Scope::Session { node: allowed, .. }
                    if node.is_empty() || node == allowed)
                })
        }
        Grants::Machine { .. } | Grants::Delegated { .. } | Grants::Community => false,
    }
}

fn entitled_session(record: &Record, node: &str, session: &str) -> bool {
    use super::authority::Scope;
    entitled(record, node)
        && match &record.grants {
            Grants::Owner => true,
            Grants::Granted { scope, .. } => {
                let endpoint = format!("{session}@{node}");
                scope.iter().any(|scope| matches!(scope,
                Scope::Session { node: allowed, endpoint: target } if allowed == node && target == &endpoint))
            }
            Grants::Machine { .. } | Grants::Delegated { .. } | Grants::Community => false,
        }
}

fn authorize_read(
    state: &super::authority::State,
    record: &Record,
    node: &str,
    session: &str,
    client: &crate::observe_collector_net::Client,
    registration: &super::upstream::HarnessRegistration,
) -> Result<
    (
        Record,
        Option<crate::harness_transcript::ExpectedTranscript>,
    ),
    Code,
> {
    let (current, at) = state
        .command_record_with_time(&record.record_id)
        .map_err(|_| Code::NotFoundOrDenied)?;
    if !entitled_session(&current, node, session)
        || state.node_masked(node)
        || current.policy_generation != record.policy_generation
    {
        return Err(Code::NotFoundOrDenied);
    }
    if current.grants == Grants::Owner {
        return Ok((current, None));
    }
    let pin = state
        .transcript_target(&current, node, &format!("{session}@{node}"), at)
        .ok_or(Code::NotFoundOrDenied)?;
    if client.harness_origin(node).as_deref() != Some(pin.origin.as_str())
        || registration.activity.as_ref() != Some(&pin.activity)
    {
        return Err(Code::StaleCursor);
    }
    Ok((
        current,
        Some(crate::harness_transcript::ExpectedTranscript {
            activity: pin.activity,
            registration: pin.registration,
        }),
    ))
}

#[derive(Clone, PartialEq, Eq)]
struct Binding {
    record: String,
    generation: i64,
    node: String,
    session: String,
    route: String,
}

impl Binding {
    fn new(record: &Record, node: &str, session: &str, route: &str) -> Self {
        Self {
            record: record.record_id.clone(),
            generation: record.policy_generation,
            node: node.to_owned(),
            session: session.to_owned(),
            route: route.to_owned(),
        }
    }
}

#[derive(Clone)]
pub(super) struct Continuation {
    pub scope: String,
    pub cursor: Option<String>,
    pub page: u32,
    newest_first: bool,
    expires: Instant,
}

struct Saved {
    binding: Binding,
    continuation: Continuation,
}

#[derive(Default)]
struct State {
    cursors: HashMap<String, Saved>,
    records: HashSet<String>,
    nodes: HashSet<String>,
}

#[derive(Default)]
pub(super) struct Pages {
    state: Arc<Mutex<State>>,
}

pub(super) struct InFlight {
    state: Arc<Mutex<State>>,
    binding: Binding,
}

impl Drop for InFlight {
    fn drop(&mut self) {
        if let Ok(mut state) = self.state.lock() {
            state.records.remove(&self.binding.record);
            state.nodes.remove(&self.binding.node);
        }
    }
}

impl Pages {
    pub(super) fn start(
        &self,
        record: &Record,
        node: &str,
        session: &str,
        route: &str,
        cursor: Option<&str>,
        lease: Duration,
    ) -> Result<(Continuation, InFlight), Code> {
        if !entitled(record, node) {
            return Err(Code::Forbidden);
        }
        self.start_inner(record, node, session, route, cursor, lease)
    }

    pub(super) fn start_public(
        &self,
        record: &Record,
        node: &str,
        session: &str,
        route: &str,
        cursor: Option<&str>,
        lease: Duration,
    ) -> Result<(Continuation, InFlight), Code> {
        self.start_inner(record, node, session, route, cursor, lease)
    }

    fn start_inner(
        &self,
        record: &Record,
        node: &str,
        session: &str,
        route: &str,
        cursor: Option<&str>,
        lease: Duration,
    ) -> Result<(Continuation, InFlight), Code> {
        let binding = Binding::new(record, node, session, route);
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| Code::Internal)?;
        state
            .cursors
            .retain(|_, saved| saved.continuation.expires > now);
        if state.records.contains(&binding.record) || state.nodes.contains(node) {
            return Err(Code::RateLimited);
        }
        if lease.is_zero() {
            return Err(Code::LeaseExpired);
        }
        let continuation = match cursor {
            Some(cursor) => {
                let saved = state.cursors.get(cursor).ok_or(Code::StaleCursor)?;
                if saved.binding != binding {
                    return Err(Code::StaleCursor);
                }
                if saved.continuation.newest_first {
                    saved.continuation.clone()
                } else {
                    state
                        .cursors
                        .remove(cursor)
                        .ok_or(Code::StaleCursor)?
                        .continuation
                }
            }
            None => Continuation {
                scope: token()?,
                cursor: None,
                page: 1,
                newest_first: false,
                expires: now + CURSOR_TTL.min(lease),
            },
        };
        state.records.insert(binding.record.clone());
        state.nodes.insert(binding.node.clone());
        Ok((
            continuation,
            InFlight {
                state: self.state.clone(),
                binding,
            },
        ))
    }
}

impl InFlight {
    pub(super) fn next(
        &self,
        mut page: Continuation,
        cursor: String,
        lease: Duration,
    ) -> Result<String, Code> {
        let mut state = self.state.lock().map_err(|_| Code::Internal)?;
        let now = Instant::now();
        state
            .cursors
            .retain(|_, saved| saved.continuation.expires > now);
        if state.cursors.len() >= MAX_CURSORS {
            return Err(Code::RateLimited);
        }
        page.expires = page.expires.min(now + lease.min(CURSOR_TTL));
        if page.expires <= now {
            return Err(Code::StaleCursor);
        }
        page.cursor = Some(cursor);
        page.page = page.page.checked_add(1).ok_or(Code::StaleCursor)?;
        let handle = token()?;
        if state.cursors.contains_key(&handle) {
            return Err(Code::Internal);
        }
        state.cursors.insert(
            handle.clone(),
            Saved {
                binding: self.binding.clone(),
                continuation: page,
            },
        );
        Ok(handle)
    }
}

fn token() -> Result<String, Code> {
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(|_| Code::Unavailable)?;
    Ok(hex::encode(random))
}

pub(super) struct Capture {
    pub page: crate::transcript::Page,
    node: String,
    session: String,
    route: String,
    live_registration: Option<super::upstream::HarnessRegistration>,
    index: u32,
    _in_flight: InFlight,
}

fn audit(
    state: &super::authority::State,
    record: &Record,
    node: &str,
    session: &str,
    action: &str,
    outcome: &str,
) -> Result<(), Code> {
    state
        .conn
        .execute(
            "INSERT INTO audit (at,action,principal,record_id,node,endpoint,verb,outcome)
         VALUES (?1,?2,?3,?4,?5,?6,'harness_transcript',?7)",
            rusqlite::params![
                crate::storage::now_epoch_secs(),
                action,
                record.principal,
                record.record_id,
                node,
                session,
                outcome
            ],
        )
        .map_err(|_| Code::Unavailable)?;
    Ok(())
}

fn remaining(lease_at: i64, record: &Record) -> Duration {
    let now = crate::storage::now_epoch_secs().saturating_mul(1000);
    let current = record
        .absolute_expires_at
        .min(record.idle_expires_at)
        .saturating_mul(1000);
    Duration::from_millis(lease_at.min(current).saturating_sub(now).max(0) as u64)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn capture(
    issuer: &super::Issuer,
    hub: &super::upstream::ReadHub,
    record: &Record,
    lease_at: i64,
    node: String,
    session: String,
    cursor: Option<String>,
    newest_first: bool,
    live_before: Option<crate::observe::harness_live::Checkpoint>,
) -> Result<Capture, Code> {
    use crate::observe_collector_net::Error;
    if !entitled_session(record, &node, &session) {
        return Err(Code::Forbidden);
    }
    let (client, route, registration) = hub
        .harness_source(&node, &session, live_before.is_some())
        .ok_or(Code::NotFoundOrDenied)?;
    let fence = live_before
        .map(|before| {
            Ok(crate::observe::harness_live::HistoryFence {
                before,
                activity: registration.activity.clone().ok_or(Code::StaleCursor)?,
            })
        })
        .transpose()?;
    let ((mut continuation, in_flight), expected) = {
        let state = issuer.authority.locked().map_err(|_| Code::Unavailable)?;
        let (current, expected) =
            authorize_read(&state, record, &node, &session, &client, &registration)?;
        if fence.is_some()
            && registration.harness == crate::observe_export::Harness::Claude
            && expected.is_some()
        {
            return Err(Code::NotFoundOrDenied);
        }
        hub.budgets
            .take(
                &current,
                super::budgets::Mode::Transcript,
                &issuer.config.session_limits,
            )
            .map_err(|_| Code::RateLimited)?;
        let page = hub.harness_pages.start(
            &current,
            &node,
            &session,
            &route,
            cursor.as_deref(),
            remaining(lease_at, &current),
        )?;
        audit(
            &state,
            &current,
            &node,
            &session,
            "harness_transcript_intent",
            &format!("started:{}", page.0.page),
        )?;
        (page, expected)
    };
    if continuation.page == 1 {
        continuation.newest_first = newest_first;
    }
    let query = crate::harness_transcript::Query {
        session: session.clone(),
        scope: continuation.scope.clone(),
        cursor: continuation.cursor.clone(),
        page: continuation.page,
        newest_first: continuation.newest_first,
        live_before: fence,
        expected,
        audience: crate::observe_export::Audience::Owner,
    };
    let result = client
        .harness_transcript(&node, &query, || {
            let state = issuer.authority.locked().map_err(|_| Error::Unavailable)?;
            let (current, expected) =
                authorize_read(&state, record, &node, &session, &client, &registration).map_err(
                    |code| match code {
                        Code::StaleCursor => Error::StaleCursor,
                        _ => Error::Denied,
                    },
                )?;
            if remaining(lease_at, &current).is_zero() {
                return Err(Error::Denied);
            }
            let same_source = hub
                .harness_source(&node, &session, query.live_before.is_some())
                .is_some_and(|(candidate, current_route, current_registration)| {
                    Arc::ptr_eq(&client, &candidate)
                        && route == current_route
                        && registration == current_registration
                });
            if !same_source || expected != query.expected {
                return Err(Error::StaleCursor);
            }
            Ok(())
        })
        .await;
    let mut page = match result {
        Ok(page) => page,
        Err(error) => {
            let state = issuer.authority.locked().map_err(|_| Code::Unavailable)?;
            audit(
                &state,
                record,
                &node,
                &session,
                "harness_transcript_complete",
                &format!("refused:{}", query.page),
            )?;
            return Err(match error {
                Error::Denied | Error::Configuration => Code::NotFoundOrDenied,
                Error::StaleCursor => Code::StaleCursor,
                Error::LegacyHarnessTranscript if query.live_before.is_some() => Code::Unsupported,
                Error::Pending | Error::RateLimited(_) => Code::RateLimited,
                _ => Code::Unavailable,
            });
        }
    };
    continuation.newest_first = page.newest_first;
    page.next_cursor = page
        .next_cursor
        .take()
        .map(|cursor| in_flight.next(continuation, cursor, remaining(lease_at, record)))
        .transpose()?;
    Ok(Capture {
        page,
        node,
        session,
        route,
        live_registration: query.live_before.as_ref().map(|_| registration),
        index: query.page,
        _in_flight: in_flight,
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn capture_public(
    issuer: &super::Issuer,
    hub: &super::upstream::ReadHub,
    record: &Record,
    lease_at: i64,
    node: String,
    session: String,
    cursor: Option<String>,
    newest_first: bool,
) -> Result<Capture, Code> {
    use crate::observe_collector_net::Error;
    if !issuer.authority.community_record_entitled(record)
        || !issuer
            .authority
            .community_capabilities(record)
            .contains(&super::authority::CommunityCapability::PublicTranscripts)
    {
        return Err(Code::NotFoundOrDenied);
    }
    let (client, route) = hub
        .public_harness_transcript_client(&node, &session)
        .ok_or(Code::NotFoundOrDenied)?;
    let (mut continuation, in_flight) = {
        let state = issuer.authority.locked().map_err(|_| Code::Unavailable)?;
        let current = state
            .community_record(&record.record_id)
            .map_err(|_| Code::NotFoundOrDenied)?;
        if state.node_masked(&node)
            || current.policy_generation != record.policy_generation
            || !issuer
                .authority
                .community_capabilities(&current)
                .contains(&super::authority::CommunityCapability::PublicTranscripts)
        {
            return Err(Code::NotFoundOrDenied);
        }
        hub.budgets
            .take_community_read(&current, &issuer.config.community)
            .map_err(|_| Code::RateLimited)?;
        hub.harness_pages.start_public(
            &current,
            &node,
            &session,
            &route,
            cursor.as_deref(),
            remaining(lease_at, &current),
        )?
    };
    if continuation.page == 1 {
        continuation.newest_first = newest_first;
    }
    let query = crate::harness_transcript::Query {
        session: session.clone(),
        scope: continuation.scope.clone(),
        cursor: continuation.cursor.clone(),
        page: continuation.page,
        newest_first: continuation.newest_first,
        live_before: None,
        expected: None,
        audience: crate::observe_export::Audience::Public,
    };
    let result = client
        .harness_transcript(&node, &query, || {
            let state = issuer.authority.locked().map_err(|_| Error::Unavailable)?;
            let current = state
                .community_record(&record.record_id)
                .map_err(|_| Error::Denied)?;
            if state.node_masked(&node)
                || current.policy_generation != record.policy_generation
                || remaining(lease_at, &current).is_zero()
                || !issuer
                    .authority
                    .community_capabilities(&current)
                    .contains(&super::authority::CommunityCapability::PublicTranscripts)
                || !hub
                    .public_harness_transcript_client(&node, &session)
                    .is_some_and(|(candidate, current_route)| {
                        Arc::ptr_eq(&client, &candidate) && route == current_route
                    })
            {
                return Err(Error::Denied);
            }
            Ok(())
        })
        .await;
    let mut page = match result {
        Ok(page) => page,
        Err(error) => {
            return Err(match error {
                Error::EndpointNotFound
                | Error::Denied
                | Error::Configuration
                | Error::StaleCursor => Code::NotFoundOrDenied,
                Error::Pending | Error::RateLimited(_) => Code::RateLimited,
                _ => Code::Unavailable,
            });
        }
    };
    continuation.newest_first = page.newest_first;
    page.next_cursor = page
        .next_cursor
        .take()
        .map(|cursor| in_flight.next(continuation, cursor, remaining(lease_at, record)))
        .transpose()?;
    Ok(Capture {
        page,
        node,
        session,
        route,
        live_registration: None,
        index: query.page,
        _in_flight: in_flight,
    })
}

impl Capture {
    pub(super) fn complete_public(
        &self,
        issuer: &super::Issuer,
        hub: &super::upstream::ReadHub,
        state: &super::authority::State,
        record: &Record,
        bytes: usize,
    ) -> Result<(), super::request::Code> {
        let Ok(current) = state.community_record(&record.record_id) else {
            return Err(super::request::Code::NotFoundOrDenied);
        };
        if !issuer
            .authority
            .community_capabilities(&current)
            .contains(&super::authority::CommunityCapability::PublicTranscripts)
            || state.node_masked(&self.node)
            || current.policy_generation != record.policy_generation
            || !hub
                .public_harness_transcript_client(&self.node, &self.session)
                .is_some_and(|(_, route)| route == self.route)
        {
            return Err(super::request::Code::NotFoundOrDenied);
        }
        if hub
            .budgets
            .charge_community_bytes(&current, bytes, &issuer.config.community)
            .is_err()
        {
            return Err(super::request::Code::RateLimited);
        }
        if state
            .audit_community_read(
                &current,
                "harness_transcript",
                &self.node,
                &self.session,
                bytes,
                "ok",
            )
            .is_err()
        {
            return Err(super::request::Code::NotFoundOrDenied);
        }
        Ok(())
    }

    pub(super) fn complete(
        &self,
        hub: &super::upstream::ReadHub,
        state: &super::authority::State,
        record: &Record,
        bytes: usize,
    ) -> bool {
        hub.harness_source(&self.node, &self.session, self.live_registration.is_some())
            .is_some_and(|(client, route, registration)| {
                if route != self.route
                    || self
                        .live_registration
                        .as_ref()
                        .is_some_and(|expected| *expected != registration)
                {
                    return false;
                }
                let Ok((current, expected)) = authorize_read(
                    state,
                    record,
                    &self.node,
                    &self.session,
                    &client,
                    &registration,
                ) else {
                    return false;
                };
                if self.live_registration.is_some()
                    && registration.harness == crate::observe_export::Harness::Claude
                    && expected.is_some()
                {
                    return false;
                }
                audit(
                    state,
                    &current,
                    &self.node,
                    &self.session,
                    "harness_transcript_complete",
                    &format!("ok:{}:{bytes}", self.index),
                )
                .is_ok()
            })
    }
}

#[derive(Clone)]
pub(super) struct LiveBinding {
    pub node: String,
    session: String,
    route: String,
    registration: super::upstream::HarnessRegistration,
    client: Arc<crate::observe_collector_net::Client>,
}

impl LiveBinding {
    pub(super) fn current(
        &self,
        hub: &super::upstream::ReadHub,
        state: &super::authority::State,
        record: &Record,
    ) -> bool {
        hub.harness_source(&self.node, &self.session, true)
            .is_some_and(|(client, route, registration)| {
                Arc::ptr_eq(&self.client, &client)
                    && route == self.route
                    && registration == self.registration
                    && self.authorized(state, record, &registration)
            })
    }

    fn authorized(
        &self,
        state: &super::authority::State,
        record: &Record,
        registration: &super::upstream::HarnessRegistration,
    ) -> bool {
        authorize_read(
            state,
            record,
            &self.node,
            &self.session,
            &self.client,
            registration,
        )
        .is_ok_and(|(_, expected)| {
            expected.is_none_or(|pin| {
                registration.harness == crate::observe_export::Harness::Codex
                    && crate::harness_transcript::registration_fingerprint(&format!(
                        "codex:{}",
                        pin.activity.incarnation
                    )) == pin.registration
            })
        })
    }

    fn rebind_for_retry(
        &mut self,
        issuer: &super::Issuer,
        hub: &super::upstream::ReadHub,
        record: &Record,
        previous: &crate::observe::harness_live::ActivityWitness,
    ) -> Result<crate::observe::harness_live::ActivityWitness, Code> {
        let state = issuer.authority.locked().map_err(|_| Code::Unavailable)?;
        let (client, route, registration) = hub
            .harness_source(&self.node, &self.session, true)
            .ok_or(Code::LiveDenied)?;
        let activity = registration.activity.clone().ok_or(Code::LiveNoWitness)?;
        if !Arc::ptr_eq(&self.client, &client)
            || route != self.route
            || registration.harness != self.registration.harness
            || registration.source_at != self.registration.source_at
            || registration.context != self.registration.context
        {
            return Err(Code::LiveDenied);
        }
        if activity.incarnation != previous.incarnation {
            return Err(Code::LiveReplacement);
        }
        if !self.authorized(&state, record, &registration) {
            return Err(Code::LiveDenied);
        }
        self.registration = registration;
        Ok(activity)
    }

    pub(super) fn complete(
        &self,
        hub: &super::upstream::ReadHub,
        state: &super::authority::State,
        record: &Record,
        bytes: usize,
    ) -> bool {
        self.current(hub, state, record)
            && audit(
                state,
                record,
                &self.node,
                &self.session,
                "harness_live_frame",
                &bytes.to_string(),
            )
            .is_ok()
    }
}

pub(super) async fn open_live(
    issuer: &super::Issuer,
    hub: &super::upstream::ReadHub,
    record: &Record,
    node: String,
    selection: crate::observe::harness_live::Selection,
) -> Result<
    (
        LiveBinding,
        crate::observe_collector_net::HarnessLiveConnection,
    ),
    Code,
> {
    open_live_inner(issuer, hub, record, node, selection, false).await
}

#[allow(dead_code)]
pub(super) async fn open_live_for_grpc(
    issuer: &super::Issuer,
    hub: &super::upstream::ReadHub,
    record: &Record,
    node: String,
    selection: crate::observe::harness_live::Selection,
) -> Result<
    (
        LiveBinding,
        crate::observe_collector_net::HarnessLiveConnection,
    ),
    Code,
> {
    open_live_inner(issuer, hub, record, node, selection, true).await
}

async fn open_live_inner(
    issuer: &super::Issuer,
    hub: &super::upstream::ReadHub,
    record: &Record,
    node: String,
    selection: crate::observe::harness_live::Selection,
    allow_native: bool,
) -> Result<
    (
        LiveBinding,
        crate::observe_collector_net::HarnessLiveConnection,
    ),
    Code,
> {
    if (!allow_native && record.class != Class::Browser)
        || !entitled_session(record, &node, &selection.session)
    {
        return Err(Code::Forbidden);
    }
    let (client, route, registration) = hub
        .harness_source(&node, &selection.session, true)
        .ok_or(Code::NotFoundOrDenied)?;
    let mut activity = registration.activity.clone().ok_or(Code::Unsupported)?;
    let mut binding = LiveBinding {
        node,
        session: selection.session.clone(),
        route,
        registration,
        client,
    };
    #[cfg(test)]
    let probe = hub.live_open_lock_probe.lock().unwrap().take();
    #[cfg(test)]
    if let Some(probe) = &probe {
        probe.0.wait();
    }
    {
        let state = issuer
            .authority
            .locked()
            .map_err(|_| Code::LiveAuthorityUnavailable)?;
        #[cfg(test)]
        if let Some(probe) = &probe {
            probe.1.wait();
        }
        if !binding.current(hub, &state, record) {
            return Err(Code::NotFoundOrDenied);
        }
        hub.budgets
            .take(
                record,
                super::budgets::Mode::Transcript,
                &issuer.config.session_limits,
            )
            .map_err(|_| Code::RateLimited)?;
        audit(
            &state,
            record,
            &binding.node,
            &binding.session,
            "harness_live_open",
            "read",
        )
        .map_err(|_| Code::LiveAuditUnavailable)?;
    }
    let harness = match binding.registration.harness {
        crate::observe_export::Harness::Claude => crate::observe::harness_live::Harness::Claude,
        crate::observe_export::Harness::Codex => crate::observe::harness_live::Harness::Codex,
        _ => return Err(Code::Unsupported),
    };
    use crate::observe_collector_net::Error;

    let mut retried = false;
    loop {
        let result = binding
            .client
            .harness_live(
                &binding.node,
                harness,
                crate::observe::harness_live::Query {
                    selection: selection.clone(),
                    activity: activity.clone(),
                },
            )
            .await;
        let error = match result {
            Ok(connection) => return Ok((binding, connection)),
            Err(error) => error,
        };
        let refresh = matches!(error, Error::LiveStaleWitness);
        let transient = matches!(
            error,
            Error::Pending | Error::RateLimited(_) | Error::Timeout
        );
        if retried || !(refresh || transient) {
            return Err(match error {
                Error::LiveConnect => Code::LiveConnect,
                Error::LiveSourceResponse => Code::LiveSourceResponse,
                Error::LiveStaleWitness => Code::LiveStaleWitness,
                Error::Denied => Code::LiveDenied,
                Error::LiveReplacement => Code::LiveReplacement,
                Error::LiveWitnessMissing => Code::LiveNoWitness,
                Error::Pending | Error::RateLimited(_) => Code::LiveBusy,
                Error::Timeout => Code::LiveTimeout,
                other => super::upstream::fetch_code(other),
            });
        }
        retried = true;
        let delay = match error {
            Error::RateLimited(seconds) => Duration::from_secs(seconds.clamp(1, 5)),
            _ => {
                crate::backoff::Backoff::new(Duration::from_millis(150), Duration::from_millis(300))
                    .delay()
            }
        };
        tokio::time::sleep(delay).await;
        let observed = binding.rebind_for_retry(issuer, hub, record, &activity)?;
        if refresh && observed == activity {
            tokio::time::timeout(
                Duration::from_secs(5),
                hub.refresh_harness_projection(&binding.node),
            )
            .await
            .map_err(|_| Code::LiveTimeout)?
            .map_err(|error| match error {
                Error::Denied => Code::LiveDenied,
                Error::Pending | Error::RateLimited(_) => Code::LiveBusy,
                Error::Timeout => Code::LiveTimeout,
                other => super::upstream::fetch_code(other),
            })?;
            let refreshed = binding.rebind_for_retry(issuer, hub, record, &activity)?;
            if refreshed == activity {
                return Err(Code::LiveStaleWitness);
            }
            activity = refreshed;
        } else {
            activity = observed;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn u6_cursor_is_one_use_lease_capped_and_bound_to_the_full_selection() {
        let mut record = Record {
            record_id: "owner-record".into(),
            class: Class::Browser,
            session_id: "login".into(),
            principal: "owner".into(),
            on_behalf_of: None,
            parent_record: None,
            grants: Grants::Owner,
            policy_generation: 7,
            created_at: 1,
            last_used_at: 1,
            idle_expires_at: 100,
            absolute_expires_at: 100,
            revoked: false,
        };
        let pages = Pages::default();
        let lease = Duration::from_secs(3);
        let start = Instant::now();
        let (page, flight) = pages
            .start(&record, "a", "session", "direct", None, lease)
            .unwrap();
        assert!(page.expires <= start + lease + Duration::from_millis(50));
        let scope = page.scope.clone();
        assert!(matches!(
            pages.start(&record, "b", "session", "direct", None, lease),
            Err(Code::RateLimited)
        ));
        let mut second = record.clone();
        second.record_id = "other-owner".into();
        assert!(matches!(
            pages.start(&second, "a", "session", "direct", None, lease),
            Err(Code::RateLimited)
        ));
        let handle = flight.next(page, "source-cursor".into(), lease).unwrap();
        drop(flight);
        for (owner, node, session, route) in [
            (&second, "a", "session", "direct"),
            (&record, "b", "session", "direct"),
            (&record, "a", "different", "direct"),
            (&record, "a", "session", "relay"),
        ] {
            assert!(matches!(
                pages.start(owner, node, session, route, Some(&handle), lease),
                Err(Code::StaleCursor)
            ));
        }
        record.policy_generation += 1;
        assert!(matches!(
            pages.start(&record, "a", "session", "direct", Some(&handle), lease),
            Err(Code::StaleCursor)
        ));
        record.policy_generation -= 1;
        let (page, flight) = pages
            .start(&record, "a", "session", "direct", Some(&handle), lease)
            .unwrap();
        assert_eq!(page.cursor.as_deref(), Some("source-cursor"));
        assert_eq!(page.scope, scope);
        assert_eq!(page.page, 2);
        drop(flight);
        assert!(matches!(
            pages.start(&record, "a", "session", "direct", Some(&handle), lease),
            Err(Code::StaleCursor)
        ));

        let (page, flight) = pages
            .start(&record, "a", "session", "direct", None, lease)
            .unwrap();
        let handle = flight.next(page, "source-cursor".into(), lease).unwrap();
        drop(flight);
        pages
            .state
            .lock()
            .unwrap()
            .cursors
            .get_mut(&handle)
            .unwrap()
            .continuation
            .expires = Instant::now();
        assert!(matches!(
            pages.start(&record, "a", "session", "direct", Some(&handle), lease),
            Err(Code::StaleCursor)
        ));
    }

    #[test]
    fn u6_request_rejects_viewer_and_nonopaque_selection() {
        let mut msg = serde_json::json!({
            "v": 1, "type": "harness_transcript", "id": 1,
            "node": "fixture.node", "session": "33333333-3333-4333-8333-333333333333",
            "cursor": "a".repeat(32)
        });
        let decode = |msg: &serde_json::Value, viewer| {
            super::super::request::decode_for_role(
                &serde_json::to_vec(msg).unwrap(),
                16,
                1024,
                viewer,
            )
        };
        assert!(decode(&msg, false).is_ok());
        assert_eq!(decode(&msg, true).unwrap_err().code, Code::Forbidden);
        msg["session"] = serde_json::json!("/tmp/transcript-fixture");
        assert_eq!(decode(&msg, false).unwrap_err().code, Code::BadMessage);
    }
}
