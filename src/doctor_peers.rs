use std::collections::BTreeMap;
use std::future::{poll_fn, Future};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::fed::{FedState, PeerConfig};

const MAX_PEERS: usize = 32;
const CONCURRENT_PEERS: usize = 4;
const PEER_TIMEOUT: Duration = Duration::from_secs(2);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(8);
const OFFSET_TOLERANCE: f64 = 120.0;

#[derive(Clone, Debug, Serialize)]
pub(crate) struct Certificate {
    subject: String,
    issuer: String,
    not_after: i64,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct Peer {
    name: String,
    reachability: &'static str,
    reason: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    dial_detail: Option<String>,
    leaf: Option<Certificate>,
    expiry: &'static str,
    offset_state: &'static str,
    observed_offset_seconds: Option<f64>,
    offset_uncertainty_seconds: Option<f64>,
}

impl Peer {
    fn new(name: &str) -> Self {
        Self {
            name: name.chars().take(512).collect(),
            reachability: "unknown",
            reason: "not_attempted",
            dial_detail: None,
            leaf: None,
            expiry: "unknown",
            offset_state: "unknown",
            observed_offset_seconds: None,
            offset_uncertainty_seconds: None,
        }
    }
}

fn informational_reason(peer: &PeerConfig) -> Option<&'static str> {
    if peer.leaf && (peer.address.is_empty() || peer.has_placeholder_address()) {
        Some("outbound_only")
    } else if peer.is_observe_only() {
        Some("observe_only")
    } else if peer.is_inbound_placeholder() {
        Some("inbound_only")
    } else {
        None
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct Report {
    available: bool,
    ambiguous_aliases: bool,
    own_leaf: Option<Certificate>,
    own_expiry: &'static str,
    peers: Vec<Peer>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    stalled_leaf_ack_seconds: BTreeMap<String, u64>,
    partial: bool,
    truncated: bool,
    budget_exhausted: bool,
}

fn expiry_state(not_before: i64, not_after: i64, now: i64) -> &'static str {
    if not_after <= now {
        return "expired";
    }
    let Some(lifetime) = not_after.checked_sub(not_before).filter(|value| *value > 0) else {
        return "unknown";
    };
    let warning_window = (7 * 86400).min(lifetime / 3);
    let remaining = not_after.saturating_sub(now);
    if remaining <= warning_window {
        "expiring"
    } else {
        "valid"
    }
}

fn certificate(der: &[u8], now: i64) -> Option<(Certificate, &'static str)> {
    let (_, parsed) = x509_parser::parse_x509_certificate(der).ok()?;
    let not_after = parsed.validity().not_after.timestamp();
    let expiry = expiry_state(parsed.validity().not_before.timestamp(), not_after, now);
    Some((
        Certificate {
            subject: parsed.subject().to_string().chars().take(512).collect(),
            issuer: parsed.issuer().to_string().chars().take(512).collect(),
            not_after,
        },
        expiry,
    ))
}

fn wall_seconds() -> Option<f64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|value| value.as_secs_f64())
}

fn observed_offset(
    date: &str,
    wall_before: f64,
    wall_after: f64,
    elapsed: Duration,
) -> Option<(f64, f64, &'static str)> {
    let parsed = chrono::DateTime::parse_from_rfc2822(date).ok()?;
    if date.len() != 29 || parsed.format("%a, %d %b %Y %H:%M:%S GMT").to_string() != date {
        return None;
    }
    let elapsed = elapsed.as_secs_f64();
    if (wall_after - wall_before - elapsed).abs() > 0.1 {
        return None;
    }
    let offset = parsed.timestamp() as f64 - (wall_before + elapsed / 2.0);
    let uncertainty = elapsed / 2.0 + 1.0;
    let state = if offset.abs() - uncertainty > OFFSET_TOLERANCE {
        "beyond_tolerance"
    } else if offset.abs() + uncertainty <= OFFSET_TOLERANCE {
        "within_tolerance"
    } else {
        "unknown"
    };
    Some((offset, uncertainty, state))
}

type Probe = Pin<Box<dyn Future<Output = usize> + Send>>;

async fn next_probe(probes: &mut Vec<Probe>) -> usize {
    poll_fn(|context| {
        for index in 0..probes.len() {
            if let Poll::Ready(result) = probes[index].as_mut().poll(context) {
                drop(probes.swap_remove(index));
                return Poll::Ready(result);
            }
        }
        Poll::Pending
    })
    .await
}

async fn probe(fed: Arc<FedState>, peer: PeerConfig, progress: Arc<Mutex<Peer>>) {
    if let Some(reason) = informational_reason(&peer) {
        progress.lock().unwrap().reason = reason;
        return;
    }
    if peer.leaf || !crate::discovery::dial::is_direct(&fed, &peer) {
        progress.lock().unwrap().reason = "not_dialable";
        return;
    }
    let work = async {
        let crate::discovery::dial::PreparedDirect {
            stream: tls,
            authority,
        } = match crate::discovery::dial::resolve_dial(&fed, &peer)
            .await
            .and_then(|dial| dial.into_direct())
        {
            Ok(tls) => tls,
            Err(error) => {
                let mut row = progress.lock().unwrap();
                match crate::discovery::dial::classify_dial_error(&peer.address, &error) {
                    crate::discovery::dial::DialFailureKind::Config { detail } => {
                        row.reason = "tls_configuration";
                        row.dial_detail = Some(detail);
                    }
                    crate::discovery::dial::DialFailureKind::Dns { host, detail } => {
                        row.reachability = "unreachable";
                        row.reason = "dns_failed";
                        row.dial_detail = Some(format!("{host}: {detail}"));
                    }
                    crate::discovery::dial::DialFailureKind::Tcp { detail, .. } => {
                        row.reachability = "unreachable";
                        row.reason = "tcp_failed";
                        row.dial_detail = Some(detail);
                    }
                    crate::discovery::dial::DialFailureKind::Tls { detail } => {
                        row.reachability = "unreachable";
                        row.reason = "tls_failed";
                        row.dial_detail = Some(detail);
                    }
                }
                return;
            }
        };
        {
            let mut row = progress.lock().unwrap();
            row.reachability = "reachable";
            row.reason = "authenticated_tls";
            let leaf = tls
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|chain| chain.first());
            if let Some((leaf, expiry)) =
                leaf.and_then(|leaf| certificate(leaf.as_ref(), crate::storage::now_epoch_secs()))
            {
                row.leaf = Some(leaf);
                row.expiry = expiry;
            }
        }
        let io = hyper_util::rt::TokioIo::new(tls);
        let (mut sender, connection) = match hyper::client::conn::http1::Builder::new()
            .max_buf_size(16 * 1024)
            .handshake(io)
            .await
        {
            Ok(connection) => connection,
            Err(_) => {
                progress.lock().unwrap().reason = "head_failed";
                return;
            }
        };
        let request = match hyper::Request::builder()
            .method("HEAD")
            .uri("/")
            .header("host", &peer.name)
            .header(
                "user-agent",
                concat!("xmsg-doctor/", env!("CARGO_PKG_VERSION")),
            )
            .header("connection", "close")
            .body(http_body_util::Empty::<bytes::Bytes>::new())
        {
            Ok(request) => request,
            Err(_) => {
                progress.lock().unwrap().reason = "head_failed";
                return;
            }
        };
        let wall_before = wall_seconds();
        let started = Instant::now();
        if authority.check().is_err() {
            progress.lock().unwrap().reason = "peer_denied";
            return;
        }
        let response = sender.send_request(request);
        tokio::pin!(connection);
        tokio::pin!(response);
        let response = tokio::select! {
            result = &mut response => result,
            _ = &mut connection => response.await,
        };
        if authority.check().is_err() {
            progress.lock().unwrap().reason = "peer_denied";
            return;
        }
        let elapsed = started.elapsed();
        let wall_after = wall_seconds();
        let response = match response {
            Ok(response) => response,
            Err(_) => {
                progress.lock().unwrap().reason = "head_failed";
                return;
            }
        };
        if response.status() != hyper::StatusCode::NOT_FOUND {
            progress.lock().unwrap().reason = "unexpected_status";
            return;
        }
        let mut dates = response.headers().get_all(hyper::header::DATE).iter();
        let date = dates.next().and_then(|value| value.to_str().ok());
        let offset = match (date, dates.next(), wall_before, wall_after) {
            (Some(date), None, Some(before), Some(after)) => {
                observed_offset(date, before, after, elapsed)
            }
            _ => None,
        };
        let Some((offset, uncertainty, state)) = offset else {
            progress.lock().unwrap().reason = "date_unavailable";
            return;
        };
        let mut row = progress.lock().unwrap();
        row.offset_state = state;
        row.observed_offset_seconds = Some(offset);
        row.offset_uncertainty_seconds = Some(uncertainty);
    };
    if tokio::time::timeout(PEER_TIMEOUT, work).await.is_err() {
        let mut row = progress.lock().unwrap();
        if row.reachability != "reachable" {
            row.reachability = "unreachable";
        }
        row.reason = "peer_timeout";
    }
}

pub(crate) async fn collect(fed: Option<Arc<FedState>>) -> Report {
    collect_with_probe(fed, tokio::time::Instant::now() + TOTAL_TIMEOUT, probe).await
}

async fn collect_with_probe<F>(
    fed: Option<Arc<FedState>>,
    deadline: tokio::time::Instant,
    mut schedule: impl FnMut(Arc<FedState>, PeerConfig, Arc<Mutex<Peer>>) -> F,
) -> Report
where
    F: Future<Output = ()> + Send + 'static,
{
    let Some(fed) = fed else {
        return Report {
            available: false,
            ambiguous_aliases: false,
            own_leaf: None,
            own_expiry: "unknown",
            peers: Vec::new(),
            stalled_leaf_ack_seconds: BTreeMap::new(),
            partial: true,
            truncated: false,
            budget_exhausted: false,
        };
    };
    let own = fed
        .cert_chain()
        .first()
        .and_then(|leaf| certificate(leaf.as_ref(), crate::storage::now_epoch_secs()));
    let (own_leaf, own_expiry) = match own {
        Some((leaf, expiry)) => (Some(leaf), expiry),
        None => (None, "unknown"),
    };
    let current = fed.current_peers();
    let ambiguous_aliases = !current.ambiguous_alias_classes().is_empty();
    let mut configured = current
        .iter()
        .map(|(_, peer)| peer.clone())
        .collect::<Vec<_>>();
    configured.sort_by(|left, right| left.name.cmp(&right.name));
    let truncated = configured.len() > MAX_PEERS;
    configured.truncate(MAX_PEERS);
    let progress = configured
        .iter()
        .map(|peer| {
            let mut row = Peer::new(&peer.name);
            if let Some(reason) = informational_reason(peer) {
                row.reason = reason;
            }
            Arc::new(Mutex::new(row))
        })
        .collect::<Vec<_>>();
    let mut completed = configured
        .iter()
        .map(|peer| informational_reason(peer).is_some())
        .collect::<Vec<_>>();
    let mut pending = Vec::<Probe>::new();
    let mut next = 0;
    while next < configured.len() || !pending.is_empty() {
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        while next < configured.len() && pending.len() < CONCURRENT_PEERS {
            if completed[next] {
                next += 1;
                continue;
            }
            let index = next;
            let fed = fed.clone();
            let peer = configured[index].clone();
            let progress = progress[index].clone();
            let work = schedule(fed, peer, progress);
            pending.push(Box::pin(async move {
                work.await;
                index
            }));
            next += 1;
        }
        if pending.is_empty() {
            continue;
        }
        match tokio::time::timeout_at(deadline, next_probe(&mut pending)).await {
            Ok(index) => completed[index] = true,
            Err(_) => break,
        }
    }
    drop(pending);
    // Informational rows are already complete, even if catalogue setup used the entire budget.
    let budget_exhausted = completed.contains(&false);
    let peers = progress
        .into_iter()
        .enumerate()
        .map(|(index, progress)| {
            let mut row = progress.lock().unwrap().clone();
            if !completed[index] {
                row.reason = "budget_exhausted";
            }
            row
        })
        .collect::<Vec<_>>();
    let partial = truncated
        || budget_exhausted
        || own_expiry == "unknown"
        || peers.iter().any(|peer| {
            peer.reason != "outbound_only"
                && peer.reason != "observe_only"
                && peer.reason != "inbound_only"
                && (peer.reachability == "unknown"
                    || peer.expiry == "unknown"
                    || peer.offset_state == "unknown")
        });
    Report {
        available: true,
        ambiguous_aliases,
        own_leaf,
        own_expiry,
        peers,
        stalled_leaf_ack_seconds: fed.svc_store.stalled_leaf_ack_ages(MAX_PEERS),
        partial,
        truncated,
        budget_exhausted,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_warning_is_capped_by_one_third_of_lifetime() {
        assert_eq!(expiry_state(0, 900, 599), "valid");
        assert_eq!(expiry_state(0, 900, 600), "expiring");
        assert_eq!(expiry_state(0, 900, 900), "expired");
        assert_eq!(expiry_state(0, 30 * 86400, 24 * 86400), "expiring");
        assert_eq!(expiry_state(0, 30 * 86400, 22 * 86400), "valid");
    }

    #[test]
    fn observed_offset_accounts_for_uncertainty_and_rejects_wall_clock_jumps() {
        let date = "Sun, 15 Nov 2026 12:00:00 GMT";
        let timestamp = chrono::DateTime::parse_from_rfc2822(date)
            .unwrap()
            .timestamp() as f64;
        assert_eq!(
            observed_offset(date, timestamp, timestamp + 0.2, Duration::from_millis(200))
                .unwrap()
                .2,
            "within_tolerance"
        );
        assert_eq!(
            observed_offset(
                date,
                timestamp - 600.0,
                timestamp - 599.8,
                Duration::from_millis(200)
            )
            .unwrap()
            .2,
            "beyond_tolerance"
        );
        assert_eq!(
            observed_offset(
                date,
                timestamp - 120.0,
                timestamp - 119.8,
                Duration::from_millis(200)
            )
            .unwrap()
            .2,
            "unknown"
        );
        assert!(observed_offset(
            date,
            timestamp,
            timestamp + 10.2,
            Duration::from_millis(200)
        )
        .is_none());
        assert!(observed_offset("bad date", timestamp, timestamp, Duration::ZERO).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn outbound_only_leaves_never_enter_the_probe_pool() {
        let (_directory, state) = crate::locator::tests::fixture();
        for include_direct in [false, true] {
            let mut fed = crate::fed::test_fed(&state);
            fed.cert_der = crate::fed::generate_self_signed_ed25519("doctor.example")
                .unwrap()
                .0;
            let mut peers = crate::fed::PeersMap::empty();
            for (name, address, leaf) in [
                ("empty", "", true),
                ("placeholder", "leaf.invalid:443", true),
                ("direct", "127.0.0.1:443", false),
            ] {
                if !leaf && !include_direct {
                    continue;
                }
                peers
                    .insert(PeerConfig {
                        name: name.into(),
                        address: address.into(),
                        leaf,
                        allow: vec!["send".into()],
                        pin: Some("ab".repeat(32)),
                        ..Default::default()
                    })
                    .unwrap();
            }
            fed.peers = Arc::new(peers).into();
            let fed = Arc::new(fed);
            let expired = collect_with_probe(
                Some(fed.clone()),
                tokio::time::Instant::now(),
                |_, _, _| -> std::future::Ready<()> {
                    panic!("scheduled a probe after the deadline")
                },
            )
            .await;
            assert_eq!(
                expired.budget_exhausted, include_direct,
                "only unfinished probes exhaust the network budget"
            );
            assert_eq!(expired.partial, include_direct);
            assert_eq!(expired.peers.len(), 2 + usize::from(include_direct));
            for row in expired.peers {
                assert_eq!(
                    row.reason,
                    if row.name == "direct" {
                        "budget_exhausted"
                    } else {
                        "outbound_only"
                    }
                );
            }

            let mut scheduled = Vec::new();
            collect_with_probe(
                Some(fed),
                tokio::time::Instant::now() + TOTAL_TIMEOUT,
                |_, peer, _| {
                    scheduled.push(peer.name);
                    std::future::ready(())
                },
            )
            .await;
            if include_direct {
                assert_eq!(scheduled, ["direct"]);
            } else {
                assert!(scheduled.is_empty(), "{scheduled:?}");
            }
        }
    }

    #[tokio::test]
    async fn owned_pool_drops_pending_probe_futures() {
        struct Dropped(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for Dropped {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = dropped.clone();
        let guard = Dropped(flag);
        let mut pending: Vec<Probe> = vec![
            Box::pin(async move {
                let _guard = guard;
                std::future::pending::<usize>().await
            }),
            Box::pin(async { 7 }),
        ];
        assert_eq!(next_probe(&mut pending).await, 7);
        drop(pending);
        assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
    }
}
