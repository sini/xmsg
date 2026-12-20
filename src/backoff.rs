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

#[cfg(test)]
mod tests {
    use super::*;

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
}
