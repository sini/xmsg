use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::admission::Refusal;
use super::authority::{Class, CommunityConfig, Grants, Record};
use super::limits::ReadLimits;

#[derive(Default)]
pub(super) struct Budgets(Mutex<Counts>);

#[derive(Default)]
struct Bucket {
    live: usize,
    attempts: VecDeque<Instant>,
}

#[derive(Default)]
struct CommunityBucket {
    reads: VecDeque<Instant>,
    bytes: VecDeque<(Instant, usize)>,
}

#[derive(Default)]
struct Counts {
    connections: usize,
    community_connections: usize,
    principals: HashMap<String, Bucket>,
    records: HashMap<String, Bucket>,
    transcript_records: HashMap<String, Bucket>,
    community_global_reads: VecDeque<Instant>,
    community_global_bytes: VecDeque<(Instant, usize)>,
    community_principals: HashMap<String, CommunityBucket>,
}

pub(super) struct Slot {
    counts: Arc<Budgets>,
    key: String,
    mode: Mode,
    community: bool,
}

#[derive(Clone, Copy)]
pub(super) enum Mode {
    Upgrade,
    Stream,
    Snapshot,
    Transcript,
}

const WINDOW: Duration = Duration::from_secs(60);

impl Budgets {
    pub(super) fn take(
        self: &Arc<Self>,
        record: &Record,
        mode: Mode,
        limits: &ReadLimits,
    ) -> Result<Slot, Refusal> {
        let mut counts = self.0.lock().map_err(|_| Refusal::UNAVAILABLE)?;
        let now = Instant::now();
        let relevant = |bucket: &mut Bucket| {
            while bucket
                .attempts
                .front()
                .is_some_and(|at| now.saturating_duration_since(*at) >= WINDOW)
            {
                bucket.attempts.pop_front();
            }
            bucket.live != 0 || !bucket.attempts.is_empty()
        };
        counts.principals.retain(|_, value| relevant(value));
        counts.records.retain(|_, value| relevant(value));
        counts.transcript_records.retain(|_, value| relevant(value));
        let community = record.class == Class::Community;
        if matches!(mode, Mode::Upgrade)
            && (counts.connections >= limits.connections_global
                || (community && counts.community_connections >= limits.connections_global / 4))
        {
            return Err(Refusal::RATE_LIMIT);
        }
        let key = if matches!(mode, Mode::Upgrade) {
            &record.principal
        } else {
            &record.record_id
        };
        let bucket = match mode {
            Mode::Upgrade => counts.principals.entry(key.clone()).or_default(),
            Mode::Transcript => counts.transcript_records.entry(key.clone()).or_default(),
            Mode::Stream | Mode::Snapshot => counts.records.entry(key.clone()).or_default(),
        };
        match mode {
            Mode::Upgrade
                if bucket.live >= limits.connections_per_principal
                    || bucket.attempts.len() >= limits.upgrades_per_principal_per_min =>
            {
                return Err(Refusal::RATE_LIMIT)
            }
            Mode::Stream if bucket.live >= limits.streams_per_token => {
                return Err(Refusal::RATE_LIMIT)
            }
            Mode::Snapshot | Mode::Stream
                if bucket.attempts.len()
                    >= http_rate(record, limits.http_requests_per_token_per_min) =>
            {
                return Err(Refusal::RATE_LIMIT);
            }
            Mode::Transcript
                if bucket.attempts.len()
                    >= http_rate(record, limits.transcript_requests_per_token_per_min) =>
            {
                return Err(Refusal::RATE_LIMIT);
            }
            _ => {}
        }
        if !matches!(mode, Mode::Snapshot | Mode::Transcript) {
            bucket.live += 1;
        }
        bucket.attempts.push_back(now);
        if matches!(mode, Mode::Upgrade) {
            counts.connections += 1;
            if community {
                counts.community_connections += 1;
            }
        }
        Ok(Slot {
            counts: Arc::clone(self),
            key: key.clone(),
            mode,
            community,
        })
    }

    /// Reserves one community content read keyed by `record.principal` (never `record_id`).
    pub(super) fn take_community_read(
        &self,
        record: &Record,
        community: &CommunityConfig,
    ) -> Result<(), Refusal> {
        let mut counts = self.0.lock().map_err(|_| Refusal::UNAVAILABLE)?;
        let now = Instant::now();
        prune_instants(&mut counts.community_global_reads, now);
        counts.community_principals.retain(|_, bucket| {
            prune_instants(&mut bucket.reads, now);
            prune_bytes(&mut bucket.bytes, now);
            !bucket.reads.is_empty() || !bucket.bytes.is_empty()
        });
        if counts.community_global_reads.len() >= community.content_reads_per_minute {
            return Err(Refusal::RATE_LIMIT);
        }
        let principal_reads = counts
            .community_principals
            .get(&record.principal)
            .map_or(0, |b| b.reads.len());
        if principal_reads >= community.content_reads_per_principal_per_min {
            return Err(Refusal::RATE_LIMIT);
        }
        counts.community_global_reads.push_back(now);
        counts
            .community_principals
            .entry(record.principal.clone())
            .or_default()
            .reads
            .push_back(now);
        Ok(())
    }

    /// Charges `bytes` against per-page, per-principal-minute, and global-minute community budgets.
    pub(super) fn charge_community_bytes(
        &self,
        record: &Record,
        bytes: usize,
        community: &CommunityConfig,
    ) -> Result<(), Refusal> {
        if bytes > community.content_page_max_bytes {
            return Err(Refusal::RATE_LIMIT);
        }
        let mut counts = self.0.lock().map_err(|_| Refusal::UNAVAILABLE)?;
        let now = Instant::now();
        prune_bytes(&mut counts.community_global_bytes, now);
        counts.community_principals.retain(|_, bucket| {
            prune_instants(&mut bucket.reads, now);
            prune_bytes(&mut bucket.bytes, now);
            !bucket.reads.is_empty() || !bucket.bytes.is_empty()
        });
        let global_sum = sum_bytes(&counts.community_global_bytes);
        if global_sum.saturating_add(bytes) > community.content_bytes_per_minute {
            return Err(Refusal::RATE_LIMIT);
        }
        let principal_sum = counts
            .community_principals
            .get(&record.principal)
            .map_or(0, |b| sum_bytes(&b.bytes));
        if principal_sum.saturating_add(bytes) > community.content_bytes_per_principal_per_min {
            return Err(Refusal::RATE_LIMIT);
        }
        counts.community_global_bytes.push_back((now, bytes));
        counts
            .community_principals
            .entry(record.principal.clone())
            .or_default()
            .bytes
            .push_back((now, bytes));
        Ok(())
    }
}

fn prune_instants(entries: &mut VecDeque<Instant>, now: Instant) {
    while entries
        .front()
        .is_some_and(|at| now.saturating_duration_since(*at) >= WINDOW)
    {
        entries.pop_front();
    }
}

fn prune_bytes(entries: &mut VecDeque<(Instant, usize)>, now: Instant) {
    while entries
        .front()
        .is_some_and(|(at, _)| now.saturating_duration_since(*at) >= WINDOW)
    {
        entries.pop_front();
    }
}

fn sum_bytes(entries: &VecDeque<(Instant, usize)>) -> usize {
    entries
        .iter()
        .fold(0usize, |acc, &(_, n)| acc.saturating_add(n))
}

fn http_rate(record: &Record, maximum: usize) -> usize {
    match &record.grants {
        Grants::Machine { rate, .. } => (*rate as usize).min(maximum),
        _ => maximum,
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let Ok(mut counts) = self.counts.0.lock() else {
            return;
        };
        let bucket = match self.mode {
            Mode::Upgrade => {
                counts.connections = counts.connections.saturating_sub(1);
                if self.community {
                    counts.community_connections = counts.community_connections.saturating_sub(1);
                }
                counts.principals.get_mut(&self.key)
            }
            Mode::Stream => counts.records.get_mut(&self.key),
            Mode::Snapshot | Mode::Transcript => None,
        };
        if let Some(bucket) = bucket {
            bucket.live = bucket.live.saturating_sub(1);
        }
    }
}
