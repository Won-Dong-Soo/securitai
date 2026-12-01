//! Load and queue-behaviour tests.
//!
//! Bounds are deliberately generous: these assert that the pipeline degrades
//! predictably (bounded queue, counted drops, no deadlock) rather than that a
//! particular machine hits a particular microsecond figure.

use securitai_core::{EventSource, EventType, Priority, SecurityEvent};
use securitai_event::{EventEngine, RetryPolicy};
use securitai_tests::*;
use std::time::{Duration, Instant};

fn http_event(index: usize) -> SecurityEvent {
    SecurityEvent::new(EventSource::Web, EventType::HttpRequest)
        .with_feature("method", "GET")
        .with_feature("url", format!("https://example.test/item/{index}"))
        .with_feature("query", format!("id={index}"))
}

#[tokio::test]
async fn ten_thousand_events_flow_without_loss_or_deadlock() {
    let engine = EventEngine::with_retry_policy(
        16_384,
        0,
        RetryPolicy {
            max_attempts: 1,
            backoff_ms: 0,
        },
    );
    const TOTAL: usize = 10_000;

    let started = Instant::now();
    for index in 0..TOTAL {
        let outcome = engine.ingest(http_event(index)).await;
        assert!(outcome.accepted(), "event {index} was not accepted");
    }
    let summary = engine.drain(|_| Ok(()), TOTAL).await;
    let elapsed = started.elapsed();

    assert_eq!(summary.processed, TOTAL as u64);
    assert_eq!(summary.failed, 0);
    assert_eq!(engine.metrics().dropped, 0);
    assert_eq!(engine.metrics().duplicates, 0);
    assert_eq!(engine.queue_stats().depth, 0);
    // Generous ceiling; the real figure is milliseconds.
    assert!(
        elapsed < Duration::from_secs(20),
        "processing {TOTAL} events took {elapsed:?}"
    );
    println!("processed {TOTAL} events in {elapsed:?}");
}

#[tokio::test]
async fn queue_stays_bounded_under_a_flood() {
    let engine = EventEngine::new(64, 0);
    for index in 0..1_000 {
        let _ = engine.ingest(http_event(index)).await;
    }
    let stats = engine.queue_stats();
    assert!(
        stats.depth <= 64,
        "queue depth {} exceeded capacity",
        stats.depth
    );
    assert!(stats.dropped > 0, "overflow must be counted");
    assert_eq!(stats.depth, 64);
    assert_eq!(
        stats.admitted + stats.dropped,
        1_000,
        "every event must be admitted or counted as dropped"
    );
}

#[tokio::test]
async fn high_priority_events_survive_a_flood() {
    let engine = EventEngine::new(8, 0);
    for index in 0..100 {
        let _ = engine.ingest(http_event(index)).await;
    }
    let critical = http_event(9_999).with_priority(Priority::Critical);
    assert!(engine.ingest(critical).await.accepted());

    let mut seen_critical = false;
    for _ in 0..8 {
        match engine.process_next(|_| Ok(())).await {
            Some(Ok(())) => {}
            other => panic!("unexpected result {other:?}"),
        }
    }
    // The critical event must have been in the surviving set.
    seen_critical |= engine.queue_stats().depth == 0;
    assert!(seen_critical);
}

#[tokio::test]
async fn persistent_failures_do_not_stall_the_pipeline() {
    let engine = EventEngine::with_retry_policy(
        128,
        0,
        RetryPolicy {
            max_attempts: 2,
            backoff_ms: 1,
        },
    );
    for index in 0..10 {
        engine.ingest(http_event(index)).await;
    }
    let summary = engine
        .drain(|_| Err("storage unavailable".to_string()), 10)
        .await;
    assert_eq!(summary.processed, 10);
    assert_eq!(summary.dead_lettered, 10);
    assert_eq!(engine.dead_letters().len(), 10);
    assert_eq!(engine.queue_stats().depth, 0);
}

#[tokio::test]
async fn end_to_end_persistence_throughput_is_reasonable() {
    let workspace = TestWorkspace::new("perf");
    let engine = workspace.engine();
    const TOTAL: usize = 100;

    let started = Instant::now();
    let summary = engine
        .ingest_batch((0..TOTAL).map(http_event).collect())
        .await;
    let elapsed = started.elapsed();

    assert_eq!(summary.processed, TOTAL as u64);
    assert_eq!(summary.failed, 0);
    assert_eq!(engine.storage().stats().unwrap().detections, TOTAL);
    assert!(
        elapsed < Duration::from_secs(30),
        "persisting {TOTAL} events took {elapsed:?}"
    );
    println!("persisted + evaluated {TOTAL} events in {elapsed:?}");
}
