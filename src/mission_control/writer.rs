use std::io;
use std::net::TcpStream;
use std::time::{Duration, Instant};

use super::admission::Refusal;
use super::authority::{Live, Record};
use super::hub::Sequenced;
use super::upstream::ReadHub;
use super::Issuer;

#[cfg(test)]
#[derive(Default)]
pub(crate) struct ProjectionGate {
    entered: std::sync::atomic::AtomicBool,
    pub(super) snapshot: bool,
    pub(crate) ready: tokio::sync::Notify,
    pub(crate) release: tokio::sync::Notify,
}

#[cfg(test)]
impl ProjectionGate {
    pub(super) fn with_snapshot(snapshot: bool) -> Self {
        Self {
            snapshot,
            ..Self::default()
        }
    }
}

pub(super) struct CommandReader {
    pub issuer: std::sync::Arc<Issuer>,
    pub record: Record,
    pub receiver: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<super::command::Reply>>,
    pub overloaded: std::sync::Arc<tokio::sync::Notify>,
}

pub(super) struct SessionWriter {
    pub live: std::sync::Arc<Live>,
    pub lease_at: i64,
    pub limits: super::limits::ReadLimits,
    pub commands: Option<CommandReader>,
    pub destination_receipts: bool,
    pub decision_decider: bool,
    pub attention_capabilities: Vec<&'static str>,
    #[cfg(feature = "mc-contracts")]
    pub reads: Option<super::grpc_read::edge::Edge>,
    #[cfg(test)]
    gate: Option<std::sync::Arc<ProjectionGate>>,
}

impl SessionWriter {
    pub(super) async fn register(
        issuer: &Issuer,
        record: &Record,
        abort: TcpStream,
        maximum_lease: Duration,
    ) -> Result<Self, Refusal> {
        let wall = crate::storage::now_epoch_secs();
        let lease_at = record
            .absolute_expires_at
            .min(record.idle_expires_at)
            .min(wall.saturating_add(maximum_lease.as_secs() as i64));
        let lease = Instant::now()
            .checked_add(maximum_lease)
            .ok_or(Refusal::UNAVAILABLE)?;
        let record = record.clone();
        let live = issuer
            .authority_io()?
            .run(move |authority| authority.register(&record, lease, abort))
            .await?;
        Ok(Self {
            live: std::sync::Arc::new(live),
            lease_at: lease_at.saturating_mul(1000),
            limits: issuer.config.session_limits.clone(),
            commands: None,
            destination_receipts: false,
            decision_decider: false,
            attention_capabilities: Vec::new(),
            #[cfg(feature = "mc-contracts")]
            reads: None,
            #[cfg(test)]
            gate: issuer.authority.projection_gate(),
        })
    }

    #[cfg(test)]
    pub(super) async fn queued_projection_gate(&self, scoped: bool, snapshot: bool) {
        if let Some(gate) = self
            .gate
            .as_ref()
            .filter(|gate| scoped && gate.snapshot == snapshot)
        {
            if !gate.entered.swap(true, std::sync::atomic::Ordering::SeqCst) {
                gate.ready.notify_one();
                gate.release.notified().await;
            }
        }
    }

    pub(super) fn supports_attention(&self, item: &super::protocol::Attention) -> bool {
        item.kind
            .capability()
            .is_none_or(|name| self.attention_capabilities.contains(&name))
    }

    pub(super) fn still_live(&self) -> bool {
        self.live
            .authorize_payload(std::iter::empty(), || true, || ())
            .is_ok()
    }

    pub(super) fn handoff<'a, T>(
        &self,
        nodes: impl IntoIterator<Item = &'a str>,
        source: Option<(&ReadHub, &Sequenced)>,
        write: impl FnOnce() -> T,
    ) -> io::Result<T> {
        self.live
            .authorize_payload_by_state(
                nodes,
                |_state| {
                    #[cfg(feature = "mc-contracts")]
                    if self
                        .reads
                        .as_ref()
                        .is_some_and(|edge| !edge.current(_state))
                    {
                        return false;
                    }
                    source.is_none_or(|(hub, sequence)| hub.current(sequence))
                },
                write,
            )
            .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "session write fenced"))
    }
}
