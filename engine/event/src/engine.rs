//! Event engine: validate → de-duplicate → queue → process with retries.

use crate::dedup::DedupCache;
use crate::metrics::{EventMetrics, EventMetricsSnapshot};
use crate::queue::{EventQueue, QueueFull, QueueStats};
use securitai_core::{validate_event, EventId, Priority, SecurityEvent};
use serde::Serialize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use thiserror::Error;

/// Retry behaviour for a failing handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    pub max_attempts: u32,
    pub backoff_ms: u64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            backoff_ms: 5,
        }
    }
}

/// What happened to an event handed to [`EventEngine::ingest`].
#[derive(Debug, Clone, PartialEq)]
pub enum IngestOutcome {
    Accepted { event_id: EventId },
    Duplicate { event_id: EventId },
    Rejected { event_id: EventId, reason: String },
    QueueFull { event_id: EventId },
}

impl IngestOutcome {
    pub fn event_id(&self) -> EventId {
        match self {
            IngestOutcome::Accepted { event_id }
            | IngestOutcome::Duplicate { event_id }
            | IngestOutcome::Rejected { event_id, .. }
            | IngestOutcome::QueueFull { event_id } => *event_id,
        }
    }

    pub fn accepted(&self) -> bool {
        matches!(self, IngestOutcome::Accepted { .. })
    }
}

/// Event that exhausted its retries. Kept in memory so operators can inspect
/// it; it is never re-queued automatically.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DeadLetterEntry {
    pub event_id: EventId,
    pub event_type: String,
    pub attempts: u32,
    pub error: String,
}

#[derive(Debug, Clone, Error)]
#[error("event {event_id} failed after {attempts} attempt(s): {error}")]
pub struct ProcessingFailure {
    pub event_id: EventId,
    pub attempts: u32,
    pub error: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProcessSummary {
    pub processed: u64,
    pub failed: u64,
    pub dead_lettered: u64,
}

const MAX_DEAD_LETTERS: usize = 256;

/// The queue + policy wrapper that every adapter feeds.
pub struct EventEngine {
    queue: EventQueue,
    dedup: Mutex<DedupCache>,
    metrics: EventMetrics,
    retry: RetryPolicy,
    dead_letters: Mutex<Vec<DeadLetterEntry>>,
    shutdown: AtomicBool,
}

impl EventEngine {
    pub fn new(capacity: usize, dedup_window_secs: u64) -> Self {
        Self::with_retry_policy(capacity, dedup_window_secs, RetryPolicy::default())
    }

    pub fn with_retry_policy(
        capacity: usize,
        dedup_window_secs: u64,
        retry: RetryPolicy,
    ) -> Self {
        Self {
            queue: EventQueue::new(capacity),
            dedup: Mutex::new(DedupCache::new(dedup_window_secs)),
            metrics: EventMetrics::default(),
            retry: RetryPolicy {
                max_attempts: retry.max_attempts.max(1),
                backoff_ms: retry.backoff_ms,
            },
            dead_letters: Mutex::new(Vec::new()),
            shutdown: AtomicBool::new(false),
        }
    }

    /// Validates and enqueues an event.
    pub async fn ingest(&self, event: SecurityEvent) -> IngestOutcome {
        self.metrics.record_received();
        let event_id = event.event_id;

        if let Err(error) = validate_event(&event) {
            self.metrics.record_rejected();
            return IngestOutcome::Rejected {
                event_id,
                reason: error.to_string(),
            };
        }

        {
            let mut dedup = self
                .dedup
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if !dedup.check_and_insert(&event, securitai_core::time::now_millis()) {
                self.metrics.record_duplicate();
                return IngestOutcome::Duplicate { event_id };
            }
        }

        match self.queue.push(event).await {
            Ok(()) => IngestOutcome::Accepted { event_id },
            Err(QueueFull { .. }) => IngestOutcome::QueueFull { event_id },
        }
    }

    /// Pops and processes one event. Returns `None` when the queue is empty.
    pub async fn process_next<F>(&self, mut handler: F) -> Option<Result<(), ProcessingFailure>>
    where
        F: FnMut(&SecurityEvent) -> Result<(), String>,
    {
        let event = self.queue.pop().await?;
        Some(self.process_event(event, &mut handler).await)
    }

    async fn process_event<F>(
        &self,
        event: SecurityEvent,
        handler: &mut F,
    ) -> Result<(), ProcessingFailure>
    where
        F: FnMut(&SecurityEvent) -> Result<(), String>,
    {
        let started = Instant::now();
        let mut last_error = String::from("handler never ran");
        for attempt in 1..=self.retry.max_attempts {
            match handler(&event) {
                Ok(()) => {
                    self.metrics.record_processed(started.elapsed());
                    return Ok(());
                }
                Err(error) => {
                    last_error = error;
                    self.metrics.record_failed_attempt();
                    if attempt < self.retry.max_attempts && self.retry.backoff_ms > 0 {
                        tokio::time::sleep(std::time::Duration::from_millis(
                            self.retry.backoff_ms * attempt as u64,
                        ))
                        .await;
                    }
                }
            }
        }

        self.metrics.record_dead_letter();
        let failure = ProcessingFailure {
            event_id: event.event_id,
            attempts: self.retry.max_attempts,
            error: last_error,
        };
        {
            let mut dead_letters = self
                .dead_letters
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if dead_letters.len() == MAX_DEAD_LETTERS {
                dead_letters.remove(0);
            }
            dead_letters.push(DeadLetterEntry {
                event_id: failure.event_id,
                event_type: event.event_type.as_str().to_string(),
                attempts: failure.attempts,
                error: failure.error.clone(),
            });
        }
        // A permanently failing event is removed from the pipeline instead of
        // being retried forever; the dead letter keeps it inspectable.
        self.metrics.record_processed(started.elapsed());
        Err(failure)
    }

    /// Drains at most `max_events` pending events.
    pub async fn drain<F>(&self, mut handler: F, max_events: usize) -> ProcessSummary
    where
        F: FnMut(&SecurityEvent) -> Result<(), String>,
    {
        let mut summary = ProcessSummary::default();
        for _ in 0..max_events {
            match self.process_next(&mut handler).await {
                Some(Ok(())) => summary.processed += 1,
                Some(Err(_)) => {
                    summary.processed += 1;
                    summary.failed += 1;
                    summary.dead_lettered += 1;
                }
                None => break,
            }
        }
        summary
    }

    /// Runs the consumer loop until [`EventEngine::stop`] is called.
    pub async fn run<F>(self: Arc<Self>, mut handler: F)
    where
        F: FnMut(&SecurityEvent) -> Result<(), String>,
    {
        while !self.shutdown.load(Ordering::Relaxed) {
            let event = match tokio::time::timeout(
                std::time::Duration::from_millis(250),
                self.queue.pop(),
            )
            .await
            {
                Ok(Some(event)) => event,
                Ok(None) => break,
                Err(_) => continue,
            };
            // A stop request must not process the event that woke the loop.
            if self.shutdown.load(Ordering::Relaxed) {
                break;
            }
            let _ = self.process_event(event, &mut handler).await;
        }
    }

    pub fn stop(&self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }

    pub fn is_stopped(&self) -> bool {
        self.shutdown.load(Ordering::Relaxed)
    }

    pub fn queue_stats(&self) -> QueueStats {
        self.queue.stats()
    }

    pub fn dead_letters(&self) -> Vec<DeadLetterEntry> {
        self.dead_letters
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub fn duplicates_suppressed(&self) -> u64 {
        self.dedup
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .duplicates_suppressed()
    }

    /// Metrics merged with the live queue gauges.
    pub fn metrics(&self) -> EventMetricsSnapshot {
        let stats = self.queue.stats();
        let mut snapshot = self.metrics.snapshot();
        snapshot.queue_depth = stats.depth;
        snapshot.queue_capacity = stats.capacity;
        snapshot.admitted = stats.admitted;
        snapshot.dropped = stats.dropped;
        snapshot.duplicates = self.duplicates_suppressed();
        snapshot
    }

    pub fn retry_policy(&self) -> RetryPolicy {
        self.retry
    }

    pub fn priority_of(event: &SecurityEvent) -> Priority {
        event.priority
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use securitai_core::{EventSource, EventType, SecurityEvent};

    fn valid_event() -> SecurityEvent {
        SecurityEvent::new(EventSource::Endpoint, EventType::ProcessExecution)
            .with_feature("path", "/usr/bin/true")
    }

    #[tokio::test]
    async fn rejects_schema_invalid_events() {
        let engine = EventEngine::new(16, 0);
        let invalid = SecurityEvent::new(EventSource::Endpoint, EventType::FileCreated);
        match engine.ingest(invalid).await {
            IngestOutcome::Rejected { reason, .. } => {
                assert!(reason.contains("features.path"), "{reason}")
            }
            other => panic!("expected rejection, got {other:?}"),
        }
        assert_eq!(engine.metrics().rejected, 1);
    }

    #[tokio::test]
    async fn suppresses_duplicates_within_window() {
        let engine = EventEngine::with_retry_policy(16, 30, RetryPolicy::default());
        assert!(engine.ingest(valid_event()).await.accepted());
        assert!(matches!(
            engine.ingest(valid_event()).await,
            IngestOutcome::Duplicate { .. }
        ));
        assert_eq!(engine.metrics().duplicates, 1);
    }

    #[tokio::test]
    async fn retries_then_dead_letters_a_failing_event() {
        let engine = EventEngine::with_retry_policy(
            16,
            0,
            RetryPolicy {
                max_attempts: 2,
                backoff_ms: 1,
            },
        );
        engine.ingest(valid_event()).await;
        let mut attempts = 0;
        let result = engine
            .process_next(|_| {
                attempts += 1;
                Err("storage unavailable".to_string())
            })
            .await
            .expect("an event was queued");
        let failure = result.unwrap_err();
        assert_eq!(attempts, 2);
        assert_eq!(failure.attempts, 2);
        assert_eq!(engine.dead_letters().len(), 1);
        assert_eq!(engine.metrics().dead_lettered, 1);
        assert_eq!(engine.metrics().failed_attempts, 2);
    }

    #[tokio::test]
    async fn recovers_when_a_retry_succeeds() {
        let engine = EventEngine::with_retry_policy(
            16,
            0,
            RetryPolicy {
                max_attempts: 3,
                backoff_ms: 1,
            },
        );
        engine.ingest(valid_event()).await;
        let mut attempts = 0;
        let result = engine
            .process_next(|_| {
                attempts += 1;
                if attempts == 2 {
                    Ok(())
                } else {
                    Err("transient".to_string())
                }
            })
            .await
            .expect("an event was queued");
        assert!(result.is_ok());
        assert_eq!(attempts, 2);
        assert!(engine.dead_letters().is_empty());
        assert_eq!(engine.metrics().processed, 1);
    }

    #[tokio::test]
    async fn drain_stops_at_limit_and_reports_counts() {
        let engine = EventEngine::new(16, 0);
        for index in 0..3 {
            let event = valid_event().with_feature("index", index);
            engine.ingest(event).await;
        }
        let summary = engine
            .drain(|_| Ok(()), 2)
            .await;
        assert_eq!(summary.processed, 2);
        assert_eq!(engine.queue_stats().depth, 1);
    }

    #[tokio::test]
    async fn queue_full_is_reported_not_panicked() {
        let engine = EventEngine::new(1, 0);
        let first = valid_event().with_priority(Priority::Critical);
        assert!(engine.ingest(first).await.accepted());
        let second = valid_event()
            .with_priority(Priority::Low)
            .with_feature("index", 2);
        assert!(matches!(
            engine.ingest(second).await,
            IngestOutcome::QueueFull { .. }
        ));
        assert_eq!(engine.metrics().dropped, 1);
    }

    #[tokio::test]
    async fn run_loop_processes_until_stopped() {
        let engine = Arc::new(EventEngine::with_retry_policy(
            16,
            0,
            RetryPolicy {
                max_attempts: 1,
                backoff_ms: 0,
            },
        ));
        for index in 0..3 {
            let event = valid_event().with_feature("index", index);
            engine.ingest(event).await;
        }
        let counter = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let loop_engine = engine.clone();
        let loop_counter = counter.clone();
        let worker = tokio::spawn(async move {
            loop_engine
                .run(move |_| {
                    loop_counter.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })
                .await;
        });

        for _ in 0..100 {
            if counter.load(Ordering::SeqCst) == 3 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        engine.stop();
        // Push one more event so the loop wakes and observes the stop flag.
        engine.ingest(valid_event().with_feature("wake", true)).await;
        tokio::time::timeout(std::time::Duration::from_secs(2), worker)
            .await
            .expect("worker should stop")
            .unwrap();
        assert_eq!(counter.load(Ordering::SeqCst), 3);
    }
}
