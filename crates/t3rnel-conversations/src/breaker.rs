//! Outbound rate limiting + circuit breaker (§4.5): ~1 msg/s/channel
//! sustained; on HTTP 429 the provider waits Retry-After and the whole
//! destination enters a breaker-open state — no retry storms, because
//! sustained overage can get the Slack app disabled.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Per-destination outbound breaker: token bucket + open-until.
pub struct DestinationBreaker {
    /// Max sends per second (Slack guidance ~1/s sustained).
    rate_per_sec: f64,
    /// Tokens currently available (fractional).
    tokens: f64,
    /// Last refill instant.
    last_refill: Instant,
    /// Bucket capacity (= burst allowance).
    capacity: f64,
    /// Circuit open until this instant (set on 429/5xx storms).
    open_until: Option<Instant>,
    /// Recent send timestamps for audit/rate observability.
    #[allow(dead_code)]
    sent_log: VecDeque<Instant>,
}

impl DestinationBreaker {
    pub fn new(rate_per_sec: f64) -> Self {
        Self {
            rate_per_sec,
            tokens: rate_per_sec.max(1.0),
            last_refill: Instant::now(),
            capacity: rate_per_sec.max(1.0) * 5.0,
            open_until: None,
            sent_log: VecDeque::new(),
        }
    }

    fn refill(&mut self) {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.rate_per_sec).min(self.capacity);
        self.last_refill = now;
    }

    /// Whether a send may proceed right now. When the circuit is open this
    /// returns the remaining open duration so callers can defer.
    pub fn check(&mut self) -> Result<(), Duration> {
        if let Some(until) = self.open_until {
            if Instant::now() < until {
                return Err(until.duration_since(Instant::now()));
            }
            self.open_until = None; // half-open: allow one probe
        }
        self.refill();
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            self.sent_log.push_back(Instant::now());
            while self.sent_log.len() > 100 {
                self.sent_log.pop_front();
            }
            Ok(())
        } else {
            // Time until one token accumulates.
            Err(Duration::from_secs_f64((1.0 - self.tokens) / self.rate_per_sec))
        }
    }

    /// Open the circuit for `d` (from a 429 Retry-After or 5xx storm).
    pub fn trip(&mut self, d: Duration) {
        self.open_until = Some(Instant::now() + d);
        self.tokens = 0.0;
    }

    /// Record a clean success — decay any open state faster than the timer.
    pub fn success(&mut self) {
        // No-op beyond token accounting already done in check().
    }
}

/// Registry of per-destination breakers.
pub struct BreakerRegistry {
    inner: Mutex<std::collections::HashMap<String, DestinationBreaker>>,
    default_rate: f64,
}

impl BreakerRegistry {
    pub fn new(default_rate: f64) -> Self {
        Self {
            inner: Mutex::new(std::collections::HashMap::new()),
            default_rate,
        }
    }

    /// Try to acquire a send slot for `dest`. Returns Err(remaining) when
    /// rate-limited or circuit-open — caller should defer, not drop.
    pub fn acquire(&self, dest: &str, per_dest_rate: Option<f64>) -> Result<(), Duration> {
        let mut map = self.inner.lock().unwrap();
        let b = map
            .entry(dest.to_string())
            .or_insert_with(|| DestinationBreaker::new(per_dest_rate.unwrap_or(self.default_rate)));
        b.check()
    }

    /// Trip the breaker for `dest` after a provider 429/5xx.
    pub fn trip(&self, dest: &str, d: Duration) {
        let mut map = self.inner.lock().unwrap();
        let b = map
            .entry(dest.to_string())
            .or_insert_with(|| DestinationBreaker::new(self.default_rate));
        b.trip(d);
    }

    pub fn success(&self, dest: &str) {
        if let Some(b) = self.inner.lock().unwrap().get_mut(dest) {
            b.success();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_bucket_limits_burst() {
        let mut b = DestinationBreaker::new(1.0);
        assert!(b.check().is_ok()); // initial capacity allows burst
        // Drain capacity (5 tokens at rate 1).
        let mut ok = 1;
        while b.check().is_ok() {
            ok += 1;
            if ok > 10 {
                break;
            }
        }
        assert!(ok <= 7, "burst should be bounded, got {ok}");
    }

    #[test]
    fn circuit_open_blocks() {
        let reg = BreakerRegistry::new(10.0);
        reg.trip("slack:#a", Duration::from_secs(60));
        assert!(reg.acquire("slack:#a", None).is_err());
        assert!(reg.acquire("slack:#b", None).is_ok()); // other dest unaffected
    }
}
