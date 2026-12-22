//! Staged, single-scope Sessions request authority. No listener is enabled here.
use super::{rpc, wire::*};
use prost::Message;
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tonic::{Request, Response, Status};

pub mod claude_hook;
pub mod codex_hook;
mod controls;
pub mod daemon;
mod feed;
mod hook_common;
#[cfg(test)]
mod tests;

const RETENTION: Duration = Duration::from_secs(300);
const MAX_PENDING: usize = 256;
const MAX_CHANGES: usize = 256;
const MAX_FRAME: usize = 65536;

/// Supplied only by the authenticating transport, never decoded from the body.
#[derive(Clone, PartialEq, Eq)]
pub struct Peer(pub Vec<u8>);

/// A current decision for this source's exact scope and actor. Rotate the fence
/// on changes to membership, visibility or delegation, including regrant.
#[derive(Clone, PartialEq, Eq)]
pub struct Access {
    pub fence: Vec<u8>,
    pub review: bool,
    pub history: bool,
    pub delegation: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Witness {
    /// Adapter-private binding of native revision, resolved object and workspace.
    pub binding: [u8; 32],
    pub relation: WorkspaceRelation,
}

pub enum Answer {
    Applied,
    Stale,
    Unknown,
}

/// The adapter must compare and consume the same pending native request atomically
/// with the witness check. Return None for observation-only providers.
pub trait Adapter: Send + Sync {
    fn current(&self, request: &RequestRef) -> Option<Witness>;
    fn answer(
        &self,
        request: &RequestRef,
        expected: &Witness,
        choice: PermissionDecision,
    ) -> Answer;
}

#[derive(Clone)]
pub struct Source(Arc<Inner>);

type Authorize = dyn Fn(&Peer) -> Option<Access> + Send + Sync;

struct Inner {
    clock: Box<dyn Fn() -> i64 + Send + Sync>,
    source: String,
    scope: String,
    target: DecisionTarget,
    authorize: Box<Authorize>,
    adapter: Arc<dyn Adapter>,
    state: Mutex<State>,
    wake: tokio::sync::watch::Sender<()>,
}

struct State {
    db: Connection,
    seq: u64,
    rows: BTreeMap<u64, Row>,
    changes: VecDeque<Delta>,
    cursors: VecDeque<Cursor>,
}

struct Row {
    pending: PendingRequest,
    witness: Option<Witness>,
    retired: Option<u64>,
    nonce: Vec<u8>,
}

struct Delta {
    seq: u64,
    at: Instant,
    change: request_change::Change,
    retired: Option<u64>,
}

struct Cursor {
    token: Vec<u8>,
    at: Instant,
    peer: Peer,
    access: Access,
    position: Position,
}

#[derive(Clone)]
enum Position {
    Snapshot {
        cut: u64,
        before: u64,
    },
    Live(u64),
    History {
        before: i64,
        from: i64,
        until: i64,
        query: DecisionPageRequest,
    },
}

fn unavailable<E>(_: E) -> Status {
    Status::unavailable("request source unavailable")
}
fn denied() -> Status {
    Status::permission_denied("request scope unavailable")
}
fn invalid() -> Status {
    Status::invalid_argument("invalid request selection")
}
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}
fn opaque() -> Result<Vec<u8>, Status> {
    let mut bytes = vec![0; 24];
    getrandom::fill(&mut bytes).map_err(unavailable)?;
    Ok(bytes)
}
fn peer<T>(req: &Request<T>) -> Result<Peer, Status> {
    req.extensions().get::<Peer>().cloned().ok_or_else(denied)
}
fn bounded(b: &[u8]) -> bool {
    (1..=128).contains(&b.len())
}

impl Source {
    /// One dedicated database per configured source/scope. Run on the blocking pool.
    pub fn new(
        db: Connection,
        source: String,
        scope: String,
        target: DecisionTarget,
        authorize: impl Fn(&Peer) -> Option<Access> + Send + Sync + 'static,
        adapter: Arc<dyn Adapter>,
    ) -> Result<Self, Status> {
        let valid = match &target.selector {
            Some(decision_target::Selector::Endpoint(e)) => {
                !e.node.is_empty()
                    && !e.endpoint.is_empty()
                    && !e.state_epoch.is_empty()
                    && e.incarnation > 0
            }
            Some(decision_target::Selector::Execution(e)) => {
                e.generation > 0
                    && e.turn_id.as_ref().is_some_and(|t| !t.is_empty())
                    && e.session
                        .as_ref()
                        .is_some_and(|s| !s.node.is_empty() && !s.session_id.is_empty())
            }
            None => false,
        };
        if !valid
            || target.encoded_len() > 1024
            || !bounded(source.as_bytes())
            || !bounded(scope.as_bytes())
        {
            return Err(invalid());
        }
        controls::init(&db, &source, &scope, &target)?;
        Ok(Self(Arc::new(Inner {
            clock: Box::new(now),
            source,
            scope,
            target,
            authorize: Box::new(authorize),
            adapter,
            state: Mutex::new(State {
                db,
                seq: 0,
                rows: BTreeMap::new(),
                changes: VecDeque::new(),
                cursors: VecDeque::new(),
            }),
            wake: tokio::sync::watch::channel(()).0,
        })))
    }

    fn access(&self, actor: &Peer) -> Result<Access, Status> {
        if !bounded(&actor.0) {
            return Err(denied());
        }
        (self.0.authorize)(actor)
            .filter(|a| bounded(&a.fence) && a.delegation.as_deref().is_none_or(bounded))
            .ok_or_else(denied)
    }

    async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Self, &mut State) -> Result<T, Status> + Send + 'static,
    ) -> Result<T, Status> {
        let source = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut state = source.0.state.lock().map_err(unavailable)?;
            state.prune();
            f(&source, &mut state)
        })
        .await
        .map_err(unavailable)?
    }
}

impl State {
    fn prune(&mut self) {
        while self
            .changes
            .front()
            .is_some_and(|c| c.at.elapsed() >= RETENTION)
            || self.changes.len() > MAX_CHANGES
        {
            if let Some(key) = self.changes.pop_front().and_then(|c| c.retired) {
                self.rows.remove(&key);
            }
        }
        while self
            .cursors
            .front()
            .is_some_and(|c| c.at.elapsed() >= RETENTION)
            || self.cursors.len() > 2048
        {
            self.cursors.pop_front();
        }
    }

    fn token(
        &mut self,
        peer: &Peer,
        access: &Access,
        position: Position,
    ) -> Result<Vec<u8>, Status> {
        let token = opaque()?;
        self.cursors.push_back(Cursor {
            token: token.clone(),
            at: Instant::now(),
            peer: peer.clone(),
            access: access.clone(),
            position,
        });
        self.prune();
        Ok(token)
    }

    fn resolve(&self, peer: &Peer, access: &Access, token: &[u8]) -> Option<Position> {
        self.cursors
            .iter()
            .find(|c| {
                c.token == token
                    && c.peer == *peer
                    && c.access == *access
                    && c.at.elapsed() < RETENTION
            })
            .map(|c| c.position.clone())
    }

    fn active(&self, key: &RequestRef) -> Option<u64> {
        self.rows.iter().find_map(|(seq, row)| {
            (row.retired.is_none() && row.pending.request.as_ref() == Some(key)).then_some(*seq)
        })
    }
}
