// SPDX-License-Identifier: LicenseRef-Proprietary
// Copyright (c) Teratech Solutions (Pvt) Ltd. All rights reserved.

//! Token-bucket rate limiter with escalating backoff.
//!
//! Ported from the parked t3rnel-social crate. One limiter is shared across
//! every provider so a platform's own 429 feeds back into the same budget the
//! fabric consults before the next call.

use crate::error::{SocialError, SocialResult};
use dashmap::DashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tracing::warn;

#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    pub max_requests: u32,
    pub window_duration: Duration,
    pub backoff_durations: Vec<Duration>,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            max_requests: 100,
            window_duration: Duration::from_secs(3600),
            backoff_durations: vec![
                Duration::from_secs(3600),
                Duration::from_secs(10800),
                Duration::from_secs(28800),
                Duration::from_secs(86400),
                Duration::from_secs(172800),
            ],
        }
    }
}

#[derive(Debug, Clone)]
struct RateLimitBucket {
    /// Fractional so partial refill accumulates instead of being discarded.
    tokens: f64,
    last_refill: Instant,
    backoff_until: Option<Instant>,
    backoff_index: usize,
}

impl RateLimitBucket {
    fn new(max_tokens: u32) -> Self {
        Self {
            tokens: f64::from(max_tokens),
            last_refill: Instant::now(),
            backoff_until: None,
            backoff_index: 0,
        }
    }

    fn try_consume(&mut self, config: &RateLimitConfig) -> SocialResult<()> {
        if let Some(backoff_until) = self.backoff_until {
            if Instant::now() < backoff_until {
                return Err(SocialError::RateLimited(
                    backoff_until
                        .saturating_duration_since(Instant::now())
                        .as_secs() as u32,
                ));
            }
            self.backoff_until = None;
            self.backoff_index = 0;
            self.tokens = self.tokens.max(1.0);
        }

        let elapsed = self.last_refill.elapsed();
        let refill_amount = (elapsed.as_secs_f64() / config.window_duration.as_secs_f64())
            * f64::from(config.max_requests);
        self.tokens = (self.tokens + refill_amount).min(f64::from(config.max_requests));
        self.last_refill = Instant::now();

        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Ok(())
        } else {
            Err(SocialError::RateLimited(
                config.window_duration.as_secs() as u32,
            ))
        }
    }

    fn trigger_backoff(&mut self, config: &RateLimitConfig) {
        if self.backoff_index < config.backoff_durations.len() {
            let backoff_duration = config.backoff_durations[self.backoff_index];
            self.backoff_until = Some(Instant::now() + backoff_duration);
            self.backoff_index += 1;
            warn!(
                "Rate limit backoff triggered: index={}, duration={:?}",
                self.backoff_index - 1,
                backoff_duration
            );
        }
    }

    fn reset(&mut self, config: &RateLimitConfig) {
        self.tokens = f64::from(config.max_requests);
        self.last_refill = Instant::now();
        self.backoff_until = None;
        self.backoff_index = 0;
    }
}

#[derive(Clone)]
pub struct SharedRateLimiter {
    buckets: Arc<DashMap<String, Arc<RwLock<RateLimitBucket>>>>,
    config: RateLimitConfig,
}

impl SharedRateLimiter {
    pub fn new(config: RateLimitConfig) -> Self {
        Self {
            buckets: Arc::new(DashMap::new()),
            config,
        }
    }

    pub async fn try_acquire(&self, key: &str) -> SocialResult<()> {
        let bucket = self
            .buckets
            .entry(key.to_string())
            .or_insert_with(|| Arc::new(RwLock::new(RateLimitBucket::new(self.config.max_requests))))
            .clone();

        let mut bucket_guard = bucket.write().await;
        bucket_guard.try_consume(&self.config)
    }

    pub async fn record_rate_limit(&self, key: &str) {
        if let Some(bucket) = self.buckets.get(key) {
            let mut bucket_guard = bucket.write().await;
            bucket_guard.trigger_backoff(&self.config);
        }
    }

    pub async fn reset_key(&self, key: &str) {
        if let Some(bucket) = self.buckets.get(key) {
            let mut bucket_guard = bucket.write().await;
            bucket_guard.reset(&self.config);
        }
    }

    pub async fn backoff_remaining(&self, key: &str) -> Option<u32> {
        if let Some(bucket) = self.buckets.get(key) {
            let bucket_guard = bucket.read().await;
            bucket_guard
                .backoff_until
                .map(|until| until.saturating_duration_since(Instant::now()).as_secs() as u32)
        } else {
            None
        }
    }
}
