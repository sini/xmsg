//! Community sign-in budgets. They are separate from the owner's flow map and draw at most a
//! quarter of the global handshake pool, so a full community load leaves the owner's share.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hyper::header::HeaderMap;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::authority::CommunityConfig;

const WINDOW: Duration = Duration::from_secs(60);

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    FlowsFull,
    PerSource,
    Rate,
    Handshakes,
    Exchanges,
}

#[derive(Default)]
struct Flows {
    live: usize,
    by_source: HashMap<IpAddr, usize>,
    starts: VecDeque<Instant>,
}

pub(crate) struct LoginBudget {
    config: CommunityConfig,
    flows: Arc<Mutex<Flows>>,
    handshakes: Arc<Semaphore>,
    exchanges: Arc<Semaphore>,
}

/// One live community flow; dropping it (flow consumed or expired) frees its slots.
pub(crate) struct FlowPermit {
    flows: Arc<Mutex<Flows>>,
    source: IpAddr,
}

impl Drop for FlowPermit {
    fn drop(&mut self) {
        let Ok(mut flows) = self.flows.lock() else {
            return;
        };
        flows.live = flows.live.saturating_sub(1);
        if let Some(count) = flows.by_source.get_mut(&self.source) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                flows.by_source.remove(&self.source);
            }
        }
    }
}

pub(crate) struct HandshakePermit {
    _community: OwnedSemaphorePermit,
}

impl LoginBudget {
    /// `global_size` is the collector's `pending_handshakes_global`. Every request already holds
    /// one permit of that pool for its lifetime, so a community handshake takes no second one:
    /// at most a quarter of the requests in flight are community handshakes, none below four.
    pub(crate) fn new(config: CommunityConfig, global_size: usize) -> Self {
        Self {
            handshakes: Arc::new(Semaphore::new(global_size / 4)),
            exchanges: Arc::new(Semaphore::new(config.token_exchanges)),
            config,
            flows: Arc::default(),
        }
    }

    /// The client address a per-source cap keys on: the TCP peer, unless a trusted proxy
    /// header is configured explicitly, in which case the address that proxy appended.
    pub(crate) fn source(&self, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
        self.config
            .trusted_proxy_header
            .as_deref()
            // The trusted proxy appends its line last; earlier lines are client-supplied.
            .and_then(|name| headers.get_all(name).iter().next_back())
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.rsplit(',').next())
            .and_then(|last| last.trim().parse().ok())
            .unwrap_or(peer)
    }

    pub(crate) fn handshake(&self) -> Result<HandshakePermit, Refused> {
        let community = Arc::clone(&self.handshakes)
            .try_acquire_owned()
            .map_err(|_| Refused::Handshakes)?;
        Ok(HandshakePermit {
            _community: community,
        })
    }

    pub(crate) fn begin(&self, source: IpAddr, now: Instant) -> Result<FlowPermit, Refused> {
        let mut flows = self.flows.lock().map_err(|_| Refused::FlowsFull)?;
        while flows
            .starts
            .front()
            .is_some_and(|at| now.saturating_duration_since(*at) >= WINDOW)
        {
            flows.starts.pop_front();
        }
        if flows.live >= self.config.pending_flows {
            return Err(Refused::FlowsFull);
        }
        if flows.by_source.get(&source).copied().unwrap_or(0) >= self.config.flows_per_ip {
            return Err(Refused::PerSource);
        }
        if flows.starts.len() >= self.config.logins_per_minute {
            return Err(Refused::Rate);
        }
        flows.starts.push_back(now);
        flows.live += 1;
        *flows.by_source.entry(source).or_default() += 1;
        Ok(FlowPermit {
            flows: Arc::clone(&self.flows),
            source,
        })
    }

    pub(crate) fn exchange(&self) -> Result<OwnedSemaphorePermit, Refused> {
        Arc::clone(&self.exchanges)
            .try_acquire_owned()
            .map_err(|_| Refused::Exchanges)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// The budget and a model of the collector's request pool, of which every request (the
    /// community's included) holds one permit.
    fn budget(config: CommunityConfig, global: usize) -> (LoginBudget, Arc<Semaphore>) {
        (
            LoginBudget::new(config, global),
            Arc::new(Semaphore::new(global)),
        )
    }

    /// A community request: its pool lease, then the handshake permit.
    fn community_request(
        budget: &LoginBudget,
        pool: &Arc<Semaphore>,
    ) -> Option<(OwnedSemaphorePermit, HandshakePermit)> {
        let lease = Arc::clone(pool).try_acquire_owned().ok()?;
        budget.handshake().ok().map(|permit| (lease, permit))
    }

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
    }

    /// L-1 at every pool size: the community holds at most a quarter (none below four), so the
    /// owner always keeps a handshake.
    #[test]
    fn l1_owner_keeps_a_handshake_at_every_pool_size() {
        for (global, community) in [(1, 0), (2, 0), (3, 0), (4, 1), (64, 16)] {
            let (budget, pool) = budget(CommunityConfig::default(), global);
            let held: Vec<_> = std::iter::from_fn(|| community_request(&budget, &pool)).collect();
            assert_eq!(held.len(), community, "global {global}");
            assert_eq!(
                pool.available_permits(),
                global - community,
                "global {global}"
            );
        }
    }

    /// L-3 with a trusted header sent as two lines: the proxy's appended line decides, not a
    /// line the client supplied first.
    #[test]
    fn l3_trusted_header_takes_the_last_line() {
        let (budget, _) = budget(
            CommunityConfig {
                trusted_proxy_header: Some("x-forwarded-for".into()),
                ..CommunityConfig::default()
            },
            64,
        );
        let mut headers = HeaderMap::new();
        headers.append("x-forwarded-for", "198.51.100.66".parse().unwrap());
        headers.append("x-forwarded-for", "203.0.113.9".parse().unwrap());
        assert_eq!(
            budget.source(ip(1), &headers),
            "203.0.113.9".parse::<IpAddr>().unwrap()
        );
    }

    /// L-1 (login half): a saturated community load leaves the owner's share of the global
    /// handshake pool, and the owner's flow map is not this one.
    #[test]
    fn l1_community_saturation_leaves_the_owner_handshake_reserve() {
        let (budget, global) = budget(CommunityConfig::default(), 64);
        let held: Vec<_> = std::iter::from_fn(|| community_request(&budget, &global)).collect();
        assert_eq!(held.len(), 16, "a quarter of the global pool");
        assert_eq!(budget.handshake().err(), Some(Refused::Handshakes));
        let owner: Vec<_> = (0..48)
            .map(|_| Arc::clone(&global).try_acquire_owned())
            .collect();
        assert!(
            owner.iter().all(Result::is_ok),
            "the owner keeps the other three quarters"
        );
        drop(owner);
        let exchanges: Vec<_> = std::iter::from_fn(|| budget.exchange().ok()).collect();
        assert_eq!(exchanges.len(), 4);
        assert_eq!(budget.exchange().err(), Some(Refused::Exchanges));
    }

    #[test]
    fn community_flow_caps_rate_and_release() {
        let config = CommunityConfig {
            pending_flows: 4,
            flows_per_ip: 2,
            logins_per_minute: 5,
            ..CommunityConfig::default()
        };
        let (budget, _) = budget(config, 64);
        let now = Instant::now();
        let a = [budget.begin(ip(1), now), budget.begin(ip(1), now)];
        assert!(a.iter().all(Result::is_ok));
        assert_eq!(budget.begin(ip(1), now).err(), Some(Refused::PerSource));
        let b = [budget.begin(ip(2), now), budget.begin(ip(2), now)];
        assert!(b.iter().all(Result::is_ok));
        assert_eq!(budget.begin(ip(3), now).err(), Some(Refused::FlowsFull));
        drop(a);
        drop(b);
        let c = budget.begin(ip(3), now);
        assert!(c.is_ok(), "consumed flows free their slots");
        drop(c);
        assert_eq!(budget.begin(ip(4), now).err(), Some(Refused::Rate));
        assert!(
            budget.begin(ip(4), now + WINDOW).is_ok(),
            "the window slides"
        );
    }

    /// L-3: the per-source cap keys on the TCP peer; a forwarded header counts only when a
    /// trusted proxy header is configured.
    #[test]
    fn l3_per_source_keys_on_the_tcp_peer_unless_a_proxy_header_is_trusted() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            "198.51.100.7, 203.0.113.9".parse().unwrap(),
        );
        let (untrusted, _) = budget(CommunityConfig::default(), 64);
        assert_eq!(untrusted.source(ip(1), &headers), ip(1));
        let now = Instant::now();
        let held: Vec<_> = (0..8).map(|_| untrusted.begin(ip(1), now)).collect();
        assert!(held.iter().all(Result::is_ok));
        let spoofed = untrusted.source(ip(1), &headers);
        assert_eq!(
            untrusted.begin(spoofed, now).err(),
            Some(Refused::PerSource),
            "a spoofed header does not open a new per-source bucket"
        );
        let (trusted, _) = budget(
            CommunityConfig {
                trusted_proxy_header: Some("x-forwarded-for".into()),
                ..CommunityConfig::default()
            },
            64,
        );
        assert_eq!(
            trusted.source(ip(1), &headers),
            "203.0.113.9".parse::<IpAddr>().unwrap()
        );
        assert_eq!(trusted.source(ip(1), &HeaderMap::new()), ip(1));
    }
}
