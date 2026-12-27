//! Shared failure pacing for active client connections.

use std::time::Duration;

pub struct Backoff {
    initial: Duration,
    maximum: Duration,
    next: Duration,
}

impl Backoff {
    pub fn new(initial: Duration, maximum: Duration) -> Self {
        let initial = initial.min(maximum);
        Self {
            initial,
            maximum,
            next: initial,
        }
    }

    pub fn reset(&mut self) {
        self.next = self.initial;
    }

    pub fn delay(&mut self) -> Duration {
        self.sample(getrandom::u64().unwrap_or(u64::MAX))
    }

    pub fn sample(&mut self, entropy: u64) -> Duration {
        let unit = (entropy >> 11) as f64 / (1u64 << 53) as f64;
        let delay = self.next.mul_f64(0.5 + unit * 0.5);
        self.next = self.next.saturating_mul(2).min(self.maximum);
        delay
    }
}

pub fn is_precommit_contention_code(code: &str) -> bool {
    matches!(code, "deadline_expired" | "journal_busy")
}

pub fn jittered_backoff(base: Duration, cap: Duration, attempt: usize) -> Duration {
    let shift = attempt.saturating_sub(1).min(10) as u32;
    let scaled = base.saturating_mul(1u32 << shift).min(cap);
    Backoff::new(scaled, cap).delay()
}

pub const TRANSIENT_SOCKET_RETRY_BUDGET: Duration = Duration::from_secs(2);

pub fn is_transient_connect_error(err: &std::io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::ENOBUFS | libc::EAGAIN | libc::EADDRNOTAVAIL | libc::EINTR)
    ) || matches!(
        err.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
    )
}

pub fn is_transient_bind_error(err: &std::io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::ENOBUFS | libc::EAGAIN | libc::EINTR)
    ) || matches!(
        err.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
    )
}

pub async fn retry_transient_io<T, F, Fut>(
    budget: Duration,
    is_transient: impl Fn(&std::io::Error) -> bool,
    mut op: F,
) -> std::io::Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::io::Result<T>>,
{
    let deadline = tokio::time::Instant::now() + budget;
    let mut backoff = Backoff::new(Duration::from_millis(10), Duration::from_millis(250));
    loop {
        match op().await {
            Ok(val) => return Ok(val),
            Err(err) if is_transient(&err) => {
                let delay = backoff.delay();
                let Some(next_attempt) = tokio::time::Instant::now().checked_add(delay) else {
                    return Err(err);
                };
                if next_attempt >= deadline {
                    return Err(err);
                }
                tokio::time::sleep(delay).await;
                if tokio::time::Instant::now() >= deadline {
                    return Err(err);
                }
            }
            Err(err) => return Err(err),
        }
    }
}

pub async fn connect_tcp_with_retry<A: tokio::net::ToSocketAddrs + Clone>(
    addr: A,
) -> std::io::Result<tokio::net::TcpStream> {
    retry_transient_io(
        TRANSIENT_SOCKET_RETRY_BUDGET,
        is_transient_connect_error,
        || {
            let addr = addr.clone();
            async move { tokio::net::TcpStream::connect(addr).await }
        },
    )
    .await
}

pub async fn bind_tcp_with_retry<A: tokio::net::ToSocketAddrs + Clone>(
    addr: A,
) -> std::io::Result<tokio::net::TcpListener> {
    retry_transient_io(
        TRANSIENT_SOCKET_RETRY_BUDGET,
        is_transient_bind_error,
        || {
            let addr = addr.clone();
            async move { tokio::net::TcpListener::bind(addr).await }
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn backoff_jitters_each_step_stays_capped_and_resets() {
        let mut delay = Backoff::new(Duration::from_millis(100), Duration::from_millis(300));
        assert_eq!(delay.sample(0), Duration::from_millis(50));
        assert_eq!(delay.sample(u64::MAX), Duration::from_millis(200));
        assert_eq!(delay.sample(0), Duration::from_millis(150));
        assert_eq!(delay.sample(u64::MAX), Duration::from_millis(300));
        delay.reset();
        assert_eq!(delay.sample(u64::MAX), Duration::from_millis(100));
    }

    #[tokio::test]
    async fn transient_connect_retries_enobufs_eagain_eaddrnotavail_and_keeps_econnrefused_final() {
        let attempts = AtomicUsize::new(0);
        let res = retry_transient_io(
            TRANSIENT_SOCKET_RETRY_BUDGET,
            is_transient_connect_error,
            || {
                let n = attempts.fetch_add(1, Ordering::Relaxed);
                async move {
                    match n {
                        0 => Err(std::io::Error::from_raw_os_error(libc::ENOBUFS)),
                        1 => Err(std::io::Error::from_raw_os_error(libc::EAGAIN)),
                        2 => Err(std::io::Error::from_raw_os_error(libc::EADDRNOTAVAIL)),
                        _ => Ok("connected"),
                    }
                }
            },
        )
        .await;
        assert_eq!(res.unwrap(), "connected");
        assert_eq!(attempts.load(Ordering::Relaxed), 4);

        let refused_attempts = AtomicUsize::new(0);
        let err = retry_transient_io::<(), _, _>(
            TRANSIENT_SOCKET_RETRY_BUDGET,
            is_transient_connect_error,
            || {
                refused_attempts.fetch_add(1, Ordering::Relaxed);
                async { Err(std::io::Error::from_raw_os_error(libc::ECONNREFUSED)) }
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ECONNREFUSED));
        assert_eq!(refused_attempts.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn transient_bind_retries_enobufs_and_keeps_eaddrinuse_and_eaddrnotavail_final() {
        let attempts = AtomicUsize::new(0);
        let res = retry_transient_io(
            TRANSIENT_SOCKET_RETRY_BUDGET,
            is_transient_bind_error,
            || {
                let n = attempts.fetch_add(1, Ordering::Relaxed);
                async move {
                    if n < 2 {
                        Err(std::io::Error::from_raw_os_error(libc::ENOBUFS))
                    } else {
                        Ok("bound")
                    }
                }
            },
        )
        .await;
        assert_eq!(res.unwrap(), "bound");
        assert_eq!(attempts.load(Ordering::Relaxed), 3);

        for fatal in [libc::EADDRINUSE, libc::EADDRNOTAVAIL] {
            let fatal_attempts = AtomicUsize::new(0);
            let err = retry_transient_io::<(), _, _>(
                TRANSIENT_SOCKET_RETRY_BUDGET,
                is_transient_bind_error,
                || {
                    fatal_attempts.fetch_add(1, Ordering::Relaxed);
                    async move { Err(std::io::Error::from_raw_os_error(fatal)) }
                },
            )
            .await
            .unwrap_err();
            assert_eq!(err.raw_os_error(), Some(fatal));
            assert_eq!(fatal_attempts.load(Ordering::Relaxed), 1);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn retry_transient_io_enforces_strict_elapsed_bound_and_zero_budget() {
        // 1. Zero budget: single attempt, no sleep, returns transient error immediately.
        let start = tokio::time::Instant::now();
        let zero_attempts = AtomicUsize::new(0);
        let err =
            retry_transient_io::<(), _, _>(Duration::ZERO, is_transient_connect_error, || {
                zero_attempts.fetch_add(1, Ordering::Relaxed);
                async { Err(std::io::Error::from_raw_os_error(libc::EAGAIN)) }
            })
            .await
            .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EAGAIN));
        assert_eq!(zero_attempts.load(Ordering::Relaxed), 1);
        assert_eq!(start.elapsed(), Duration::ZERO);

        // 2. Definitive error: single attempt, no sleep even with non-zero budget.
        let def_attempts = AtomicUsize::new(0);
        let def_start = tokio::time::Instant::now();
        let err = retry_transient_io::<(), _, _>(
            Duration::from_millis(50),
            is_transient_connect_error,
            || {
                def_attempts.fetch_add(1, Ordering::Relaxed);
                async { Err(std::io::Error::from_raw_os_error(libc::ECONNREFUSED)) }
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ECONNREFUSED));
        assert_eq!(def_attempts.load(Ordering::Relaxed), 1);
        assert_eq!(def_start.elapsed(), Duration::ZERO);

        // 3. Strict elapsed bound: budget=15ms never sleeps to deadline or starts an attempt at >= deadline.
        let bound_start = tokio::time::Instant::now();
        let bound_attempts = AtomicUsize::new(0);
        let err = retry_transient_io::<(), _, _>(
            Duration::from_millis(15),
            is_transient_connect_error,
            || {
                bound_attempts.fetch_add(1, Ordering::Relaxed);
                async { Err(std::io::Error::from_raw_os_error(libc::ENOBUFS)) }
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENOBUFS));
        assert_eq!(bound_attempts.load(Ordering::Relaxed), 2);
        assert!(bound_start.elapsed() < Duration::from_millis(15));

        // 4. Caller deadline via tokio::time::timeout interrupts a slow op/backoff cleanly.
        let caller_attempts = AtomicUsize::new(0);
        let timed = tokio::time::timeout(
            Duration::from_millis(5),
            retry_transient_io::<(), _, _>(
                Duration::from_millis(500),
                is_transient_connect_error,
                || {
                    caller_attempts.fetch_add(1, Ordering::Relaxed);
                    async { Err(std::io::Error::from_raw_os_error(libc::EAGAIN)) }
                },
            ),
        )
        .await;
        assert!(timed.is_err());
        assert_eq!(caller_attempts.load(Ordering::Relaxed), 1);
    }
}
