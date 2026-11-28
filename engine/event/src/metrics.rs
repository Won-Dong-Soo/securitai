//! Pipeline counters and latency sampling.

use serde::Serialize;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// Number of latency samples retained for percentiles.
pub const LATENCY_SAMPLE_CAPACITY: usize = 1_024;

#[derive(Debug, Clone)]
struct LatencySampler {
    samples: VecDeque<u64>,
    total: u64,
    count: u64,
    max: u64,
}

impl Default for LatencySampler {
    fn default() -> Self {
        Self {
            samples: VecDeque::with_capacity(LATENCY_SAMPLE_CAPACITY),
            total: 0,
            count: 0,
            max: 0,
        }
    }
}

impl LatencySampler {
    fn record(&mut self, micros: u64) {
        self.total += micros;
        self.count += 1;
        self.max = self.max.max(micros);
        if self.samples.len() == LATENCY_SAMPLE_CAPACITY {
            self.samples.pop_front();
        }
        self.samples.push_back(micros);
    }

    fn percentile(&self, percentile: f64) -> f64 {
        if self.samples.is_empty() {
            return 0.0;
        }
        let mut sorted: Vec<u64> = self.samples.iter().copied().collect();
        sorted.sort_unstable();
        let index = ((sorted.len() as f64 - 1.0) * percentile).round() as usize;
        sorted[index.min(sorted.len() - 1)] as f64 / 1_000.0
    }
}

/// Snapshot handed to `status` / `diagnostics` and the dashboard.
#[derive(Debug, Clone, Default, Serialize)]
pub struct EventMetricsSnapshot {
    pub received: u64,
    pub rejected: u64,
    pub duplicates: u64,
    pub admitted: u64,
    pub dropped: u64,
    pub processed: u64,
    pub failed_attempts: u64,
    pub dead_lettered: u64,
    pub queue_depth: usize,
    pub queue_capacity: usize,
    pub avg_processing_ms: f64,
    pub p50_processing_ms: f64,
    pub p95_processing_ms: f64,
    pub max_processing_ms: f64,
}

#[derive(Debug, Default)]
pub struct EventMetrics {
    received: AtomicU64,
    rejected: AtomicU64,
    duplicates: AtomicU64,
    processed: AtomicU64,
    failed_attempts: AtomicU64,
    dead_lettered: AtomicU64,
    latency: Mutex<LatencySampler>,
}

impl EventMetrics {
    pub fn record_received(&self) {
        self.received.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_rejected(&self) {
        self.rejected.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_duplicate(&self) {
        self.duplicates.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_processed(&self, elapsed: std::time::Duration) {
        self.processed.fetch_add(1, Ordering::Relaxed);
        let micros = elapsed.as_micros().min(u64::MAX as u128) as u64;
        let mut sampler = self
            .latency
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        sampler.record(micros);
    }

    pub fn record_failed_attempt(&self) {
        self.failed_attempts.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_dead_letter(&self) {
        self.dead_lettered.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> EventMetricsSnapshot {
        let sampler = self
            .latency
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let avg = if sampler.count == 0 {
            0.0
        } else {
            sampler.total as f64 / sampler.count as f64 / 1_000.0
        };
        EventMetricsSnapshot {
            received: self.received.load(Ordering::Relaxed),
            rejected: self.rejected.load(Ordering::Relaxed),
            duplicates: self.duplicates.load(Ordering::Relaxed),
            admitted: 0,
            dropped: 0,
            processed: self.processed.load(Ordering::Relaxed),
            failed_attempts: self.failed_attempts.load(Ordering::Relaxed),
            dead_lettered: self.dead_lettered.load(Ordering::Relaxed),
            queue_depth: 0,
            queue_capacity: 0,
            avg_processing_ms: avg,
            p50_processing_ms: sampler.percentile(0.50),
            p95_processing_ms: sampler.percentile(0.95),
            max_processing_ms: sampler.max as f64 / 1_000.0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn empty_snapshot_is_zeroed() {
        let metrics = EventMetrics::default();
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.processed, 0);
        assert_eq!(snapshot.p95_processing_ms, 0.0);
    }

    #[test]
    fn latency_percentiles_are_monotonic() {
        let metrics = EventMetrics::default();
        for millis in 1..=100u64 {
            metrics.record_processed(Duration::from_micros(millis * 1_000));
        }
        let snapshot = metrics.snapshot();
        assert!(snapshot.p50_processing_ms <= snapshot.p95_processing_ms);
        assert!(snapshot.p95_processing_ms <= snapshot.max_processing_ms);
        assert!((snapshot.max_processing_ms - 100.0).abs() < 1.0);
    }

    #[test]
    fn sampler_stays_bounded() {
        let metrics = EventMetrics::default();
        for _ in 0..(LATENCY_SAMPLE_CAPACITY * 2) {
            metrics.record_processed(Duration::from_micros(500));
        }
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.processed, (LATENCY_SAMPLE_CAPACITY * 2) as u64);
        assert!((snapshot.avg_processing_ms - 0.5).abs() < 0.1);
    }
}
