//! Deduplicating FIFO and priority [`RequestQueue`] with retry reclamation.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::{StorageError, atomic_write, read_bounded};
use crate::crawlee::request::CrawlRequest;

/// Dequeue ordering mode for [`RequestQueue`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum QueueOrder {
    /// Strict first-in, first-out ordering.
    #[default]
    Fifo,
    /// Higher [`CrawlRequest::priority`] dequeues first, breaking ties FIFO.
    Priority,
}

/// Outcome of reclaiming an in-progress request via [`RequestQueue::reclaim_request`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReclaimOutcome {
    /// Request was re-enqueued with an incremented retry counter.
    Requeued {
        /// New retry count recorded on the re-enqueued request.
        retry_count: u32,
    },
    /// Request exhausted its retry budget (or had `no_retry = true`) and was retired.
    Exhausted,
    /// No in-progress request matched the supplied `unique_key`.
    NotInProgress,
}

/// Summary returned by [`RequestQueue::add_requests`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EnqueueReport {
    /// Number of unique requests added to the pending queue.
    pub added: usize,
    /// Number of requests skipped because their `unique_key` was already known.
    pub deduplicated: usize,
}

#[derive(Serialize, Deserialize)]
struct RequestQueueSnapshot {
    order: QueueOrder,
    next_seq: u64,
    pending: Vec<(i64, u64, CrawlRequest)>,
    in_progress: BTreeMap<String, CrawlRequest>,
    handled: BTreeSet<String>,
    known: BTreeSet<String>,
}

/// Deduplicating FIFO or priority crawl request queue with retry reclamation and
/// atomic JSON persistence.
#[derive(Clone, Debug, Default)]
pub struct RequestQueue {
    order: QueueOrder,
    next_seq: u64,
    pending: BTreeMap<(i64, u64), CrawlRequest>,
    in_progress: BTreeMap<String, CrawlRequest>,
    handled: BTreeSet<String>,
    known: BTreeSet<String>,
}

impl RequestQueue {
    /// Creates an empty FIFO [`RequestQueue`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty [`RequestQueue`] using `order`.
    #[must_use]
    pub fn with_order(order: QueueOrder) -> Self {
        Self {
            order,
            ..Self::default()
        }
    }

    fn sort_key(&mut self, priority: i32) -> (i64, u64) {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let rank = match self.order {
            QueueOrder::Fifo => 0,
            QueueOrder::Priority => -i64::from(priority),
        };
        (rank, seq)
    }

    /// Enqueues `request` if its [`CrawlRequest::unique_key`] has not been seen before.
    ///
    /// Returns `true` if newly added, or `false` if deduplicated.
    pub fn add_request(&mut self, request: CrawlRequest) -> bool {
        if !self.known.insert(request.unique_key.clone()) {
            return false;
        }
        let key = self.sort_key(request.priority);
        self.pending.insert(key, request);
        true
    }

    /// Enqueues a batch of requests, returning how many were added versus deduplicated.
    pub fn add_requests(
        &mut self,
        requests: impl IntoIterator<Item = CrawlRequest>,
    ) -> EnqueueReport {
        let mut report = EnqueueReport::default();
        for request in requests {
            if self.add_request(request) {
                report.added += 1;
            } else {
                report.deduplicated += 1;
            }
        }
        report
    }

    /// Pops the next pending request and marks it in-progress.
    pub fn fetch_next_request(&mut self) -> Option<CrawlRequest> {
        let (_, request) = self.pending.pop_first()?;
        self.in_progress
            .insert(request.unique_key.clone(), request.clone());
        Some(request)
    }

    /// Marks an in-progress request as completed. Returns `true` if it was in-progress.
    pub fn mark_request_as_handled(&mut self, unique_key: &str) -> bool {
        if self.in_progress.remove(unique_key).is_some() {
            self.handled.insert(unique_key.to_owned());
            true
        } else {
            false
        }
    }

    /// Reclaims a failed in-progress request, re-enqueuing it unless `no_retry` is
    /// set or `max_retries` has been exhausted.
    pub fn reclaim_request(&mut self, unique_key: &str) -> ReclaimOutcome {
        let Some(mut request) = self.in_progress.remove(unique_key) else {
            return ReclaimOutcome::NotInProgress;
        };
        if !request.can_retry() {
            self.handled.insert(unique_key.to_owned());
            return ReclaimOutcome::Exhausted;
        }
        request.retry_count = request.retry_count.saturating_add(1);
        let retry_count = request.retry_count;
        let key = self.sort_key(request.priority);
        self.pending.insert(key, request);
        ReclaimOutcome::Requeued { retry_count }
    }

    /// Number of queued requests awaiting fetch.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Number of requests currently checked out and awaiting completion or reclamation.
    #[must_use]
    pub fn in_progress_count(&self) -> usize {
        self.in_progress.len()
    }

    /// Number of handled (or retry-exhausted) requests.
    #[must_use]
    pub fn handled_count(&self) -> usize {
        self.handled.len()
    }

    /// Returns `true` when there are no pending requests.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// Returns `true` when both pending and in-progress queues are empty.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.pending.is_empty() && self.in_progress.is_empty()
    }

    /// Atomically persists the full queue state to `path` as JSON (temp file + rename).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if serialization or atomic disk persistence fails.
    pub fn save_to(&self, path: &Path) -> std::result::Result<(), StorageError> {
        let snapshot = RequestQueueSnapshot {
            order: self.order,
            next_seq: self.next_seq,
            pending: self
                .pending
                .iter()
                .map(|((rank, seq), req)| (*rank, *seq, req.clone()))
                .collect(),
            in_progress: self.in_progress.clone(),
            handled: self.handled.clone(),
            known: self.known.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&snapshot)?;
        atomic_write(path, &bytes)
    }

    /// Loads a previously saved [`RequestQueue`] from `path`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if reading fails, the file exceeds [`super::MAX_STORAGE_BYTES`],
    /// or JSON decoding fails.
    pub fn load_from(path: &Path) -> std::result::Result<Self, StorageError> {
        let bytes = read_bounded(path)?;
        let snapshot: RequestQueueSnapshot = serde_json::from_slice(&bytes)?;
        let pending = snapshot
            .pending
            .into_iter()
            .map(|(rank, seq, req)| ((rank, seq), req))
            .collect();
        Ok(Self {
            order: snapshot.order,
            next_seq: snapshot.next_seq,
            pending,
            in_progress: snapshot.in_progress,
            handled: snapshot.handled,
            known: snapshot.known,
        })
    }
}
