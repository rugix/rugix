//! Utilities for rate-limiting.

use std::sync::Mutex;
use std::time::Duration;
use std::time::Instant;

/// Rate limiter allowing an action at most once per period.
#[derive(Debug)]
pub(crate) struct RateLimiter {
    /// Instant of the last allowed action.
    last: Mutex<Option<Instant>>,
    /// Minimal time between actions.
    min_period: Duration,
}

impl RateLimiter {
    /// Create a new [`RateLimiter`] with the given minimal period.
    pub(crate) fn new(min_period: Duration) -> Self {
        Self {
            last: Mutex::default(),
            min_period,
        }
    }

    /// Whether the action may happen now, which then counts as its last occurrence.
    pub(crate) fn allow(&self) -> bool {
        let mut last = self.last.lock().unwrap();
        if last.is_some_and(|last| last.elapsed() < self.min_period) {
            return false;
        }
        *last = Some(Instant::now());
        true
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::RateLimiter;

    /// Verifies that actions within the period are refused.
    #[test]
    fn actions_within_the_period_are_refused() {
        let limiter = RateLimiter::new(Duration::from_secs(3600));
        assert!(limiter.allow());
        assert!(!limiter.allow());
        assert!(RateLimiter::new(Duration::ZERO).allow());
    }
}
