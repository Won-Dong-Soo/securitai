//! Bounded, priority-aware asynchronous event queue.
//!
//! Ordering: higher [`Priority`] first, FIFO inside the same priority.
//! Overflow: when the queue is full the lowest-priority pending event is
//! evicted to admit a higher-priority one; if the new event is not more
//! important than everything already queued it is dropped and counted. The
//! queue therefore never grows past `capacity` and never silently discards the
//! most important events.

use securitai_core::{Priority, SecurityEvent};
use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering as AtomicOrdering};
use tokio::sync::{Mutex, Notify};

/// Returned by [`EventQueue::push`] when the event could not be admitted.
#[derive(Debug, Clone, PartialEq)]
pub struct QueueFull {
    pub event: SecurityEvent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct QueueStats {
    pub capacity: usize,
    pub depth: usize,
    pub admitted: u64,
    pub dropped: u64,
    pub high_watermark: u64,
}

#[derive(Debug)]
struct PendingEvent {
    event: SecurityEvent,
    priority: Priority,
    sequence: u64,
}

impl PartialEq for PendingEvent {
    fn eq(&self, other: &Self) -> bool {
        self.priority == other.priority && self.sequence == other.sequence
    }
}

impl Eq for PendingEvent {}

impl PartialOrd for PendingEvent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for PendingEvent {
    fn cmp(&self, other: &Self) -> Ordering {
        // Higher priority wins; for equal priority the *earlier* sequence wins,
        // which is why the sequence comparison is inverted.
        self.priority
            .cmp(&other.priority)
            .then_with(|| other.sequence.cmp(&self.sequence))
    }
}

/// Multi-producer / single-consumer queue used by the engine.
pub struct EventQueue {
    state: Mutex<BinaryHeap<PendingEvent>>,
    notify: Notify,
    capacity: usize,
    sequence: AtomicU64,
    depth: AtomicI64,
    admitted: AtomicU64,
    dropped: AtomicU64,
    high_watermark: AtomicU64,
}

impl EventQueue {
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            state: Mutex::new(BinaryHeap::with_capacity(capacity.min(1_024))),
            notify: Notify::new(),
            capacity,
            sequence: AtomicU64::new(0),
            depth: AtomicI64::new(0),
            admitted: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            high_watermark: AtomicU64::new(0),
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Current depth. Read from an atomic so status output never blocks on the
    /// queue mutex.
    pub fn depth(&self) -> usize {
        self.depth.load(AtomicOrdering::Relaxed).max(0) as usize
    }

    pub fn stats(&self) -> QueueStats {
        QueueStats {
            capacity: self.capacity,
            depth: self.depth(),
            admitted: self.admitted.load(AtomicOrdering::Relaxed),
            dropped: self.dropped.load(AtomicOrdering::Relaxed),
            high_watermark: self.high_watermark.load(AtomicOrdering::Relaxed),
        }
    }

    /// Enqueues an event, applying the overflow policy described above.
    pub async fn push(&self, event: SecurityEvent) -> Result<(), QueueFull> {
        let priority = event.priority;
        let mut heap = self.state.lock().await;

        if heap.len() >= self.capacity {
            let lowest = heap.iter().map(|pending| pending.priority).min();
            let evictable = lowest
                .filter(|lowest| priority > *lowest)
                .and_then(|lowest| heap.iter().position(|pending| pending.priority == lowest));

            match evictable {
                Some(index) => {
                    let mut items = std::mem::take(&mut *heap).into_vec();
                    items.swap_remove(index);
                    *heap = BinaryHeap::from(items);
                    self.dropped.fetch_add(1, AtomicOrdering::Relaxed);
                    self.depth.fetch_sub(1, AtomicOrdering::Relaxed);
                }
                None => {
                    self.dropped.fetch_add(1, AtomicOrdering::Relaxed);
                    return Err(QueueFull { event });
                }
            }
        }

        let sequence = self.sequence.fetch_add(1, AtomicOrdering::Relaxed);
        heap.push(PendingEvent {
            event,
            priority,
            sequence,
        });
        let depth = self.depth.fetch_add(1, AtomicOrdering::Relaxed) + 1;
        self.admitted.fetch_add(1, AtomicOrdering::Relaxed);
        let depth = depth.max(0) as u64;
        self.high_watermark
            .fetch_max(depth, AtomicOrdering::Relaxed);
        drop(heap);

        self.notify.notify_one();
        Ok(())
    }

    /// Waits for the next event in priority order.
    pub async fn pop(&self) -> Option<SecurityEvent> {
        loop {
            // Register interest before checking so a push between the check and
            // the await cannot be lost.
            let notified = self.notify.notified();
            {
                let mut heap = self.state.lock().await;
                if let Some(pending) = heap.pop() {
                    self.depth.fetch_sub(1, AtomicOrdering::Relaxed);
                    return Some(pending.event);
                }
            }
            notified.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use securitai_core::{EventSource, EventType};

    fn event(priority: Priority) -> SecurityEvent {
        SecurityEvent::new(EventSource::Endpoint, EventType::ProcessExecution)
            .with_priority(priority)
            .with_feature("path", "/usr/bin/true")
    }

    #[tokio::test]
    async fn pops_highest_priority_first_and_fifo_within_priority() {
        let queue = EventQueue::new(16);
        queue.push(event(Priority::Normal)).await.unwrap();
        let critical_a = event(Priority::Critical);
        let critical_b = event(Priority::Critical);
        let critical_a_id = critical_a.event_id;
        let critical_b_id = critical_b.event_id;
        queue.push(critical_a).await.unwrap();
        queue.push(event(Priority::Low)).await.unwrap();
        queue.push(critical_b).await.unwrap();

        assert_eq!(queue.pop().await.unwrap().event_id, critical_a_id);
        assert_eq!(queue.pop().await.unwrap().event_id, critical_b_id);
        assert_eq!(queue.pop().await.unwrap().priority, Priority::Normal);
        assert_eq!(queue.pop().await.unwrap().priority, Priority::Low);
    }

    #[tokio::test]
    async fn overflow_evicts_lowest_priority() {
        let queue = EventQueue::new(2);
        queue.push(event(Priority::Low)).await.unwrap();
        queue.push(event(Priority::Normal)).await.unwrap();
        queue.push(event(Priority::Critical)).await.unwrap();

        let stats = queue.stats();
        assert_eq!(stats.depth, 2);
        assert_eq!(stats.dropped, 1);
        assert_eq!(queue.pop().await.unwrap().priority, Priority::Critical);
        assert_eq!(queue.pop().await.unwrap().priority, Priority::Normal);
    }

    #[tokio::test]
    async fn overflow_rejects_event_when_nothing_less_important_queued() {
        let queue = EventQueue::new(1);
        queue.push(event(Priority::Critical)).await.unwrap();
        let rejected = queue.push(event(Priority::High)).await.unwrap_err();
        assert_eq!(rejected.event.priority, Priority::High);
        assert_eq!(queue.stats().dropped, 1);
        assert_eq!(queue.depth(), 1);
    }

    #[tokio::test]
    async fn pop_blocks_until_push() {
        let queue = std::sync::Arc::new(EventQueue::new(4));
        let producer = {
            let queue = queue.clone();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                queue.push(event(Priority::Normal)).await.unwrap();
            })
        };
        let popped = tokio::time::timeout(std::time::Duration::from_secs(2), queue.pop())
            .await
            .expect("pop should be woken by push");
        assert!(popped.is_some());
        producer.await.unwrap();
    }

    #[tokio::test]
    async fn stats_track_depth_and_watermark() {
        let queue = EventQueue::new(4);
        for _ in 0..3 {
            queue.push(event(Priority::Normal)).await.unwrap();
        }
        let stats = queue.stats();
        assert_eq!(stats.depth, 3);
        assert_eq!(stats.high_watermark, 3);
        assert_eq!(stats.admitted, 3);
        queue.pop().await.unwrap();
        assert_eq!(queue.depth(), 2);
    }
}
