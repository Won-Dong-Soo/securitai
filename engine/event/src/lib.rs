//! Securitai Security — event engine.
//!
//! Responsibilities (spec §5.1):
//! * schema validation before analysis,
//! * asynchronous, bounded, priority-aware ingestion,
//! * duplicate suppression inside a configurable window,
//! * retry with backoff and a dead-letter list so one bad event cannot stall
//!   or crash the pipeline,
//! * latency and queue metrics.

pub mod dedup;
pub mod engine;
pub mod metrics;
pub mod queue;

pub use engine::{
    DeadLetterEntry, EventEngine, IngestOutcome, ProcessSummary, ProcessingFailure, RetryPolicy,
};
pub use metrics::EventMetricsSnapshot;
pub use queue::{QueueFull, QueueStats};
