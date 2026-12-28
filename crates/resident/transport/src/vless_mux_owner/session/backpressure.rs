use super::*;
use std::time::Duration;
use tokio::sync::Notify;
use tokio::sync::mpsc::error::TrySendError;

// The wire has no per-SID window. Only a shared carrier may evict a stalled SID.
pub(in crate::vless_mux_owner) const STALL_GRACE: Duration = Duration::from_millis(100);
// Do not extend a shared read stall for every wake or tiny datagram.
// A busy reader may drain multiple duplex buffers without ever reaching
// the low-water mark. Count payload leaving this SID's FIFO, not its charge.
const DRAIN_QUANTUM: usize = 64 * 1024;
const BUDGET_GRACE: Duration = Duration::from_millis(5);
// Only readers that sustained a quantum of drain while already at the
// ceiling qualify for extra scheduling slack. Never add time per frame.
const BUSY_GRACE: Duration = Duration::from_millis(20);
const MIN_CHARGE: usize = 512; // Bound metadata even for empty datagrams.

pub(in crate::vless_mux_owner) fn sid_budget(resources: VlessMuxOwnerResourceProfile) -> usize {
    resources.logical_buffer_bytes() * 8
}

pub(super) struct Downlink {
    pub(super) tx: mpsc::Sender<Bytes>,
    pub(super) wake: Arc<DownlinkWake>,
}

pub(super) struct DownlinkWake {
    staged_armed: AtomicBool,
    ready: Arc<Notify>,
}

impl DownlinkWake {
    pub(super) fn consumed(&self) {
        if self.staged_armed.load(Ordering::Acquire)
            && self.staged_armed.swap(false, Ordering::AcqRel)
        {
            self.ready.notify_one();
        }
    }
}

struct Staged {
    tx: mpsc::Sender<Bytes>,
    wake: Arc<DownlinkWake>,
    frames: VecDeque<Bytes>,
    charge: usize,
    last_progress: time::Instant,
    budget_wait: Option<BudgetWait>,
    // A terminal marker after all queued payloads does not need a channel slot.
    end: bool,
}

struct BudgetWait {
    until: time::Instant,
    drained: usize,
}

impl BudgetWait {
    fn forwarded(&mut self, len: usize, now: time::Instant) {
        self.drained += len;
        if self.drained >= DRAIN_QUANTUM {
            self.until = now + BUSY_GRACE;
            self.drained = 0;
        }
    }
}

impl Staged {
    fn arm(&self) {
        self.wake.staged_armed.store(true, Ordering::Release);
        // A consumer can free the slot between try_send and arming the notification.
        if self.tx.capacity() != 0 || self.tx.is_closed() {
            self.wake.consumed();
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Finish {
    End,
    Closed,
    Slow,
}

pub(super) struct Backpressure {
    staged: HashMap<u16, Staged>,
    ready: Arc<Notify>,
    charge: usize,
    limit: usize,
    metrics: Arc<VlessMuxOwnerMetrics>,
}

impl Backpressure {
    pub(super) fn new(
        resources: VlessMuxOwnerResourceProfile,
        metrics: Arc<VlessMuxOwnerMetrics>,
    ) -> Self {
        Self {
            staged: HashMap::new(),
            ready: Arc::new(Notify::new()),
            charge: 0,
            limit: sid_budget(resources),
            metrics,
        }
    }

    pub(super) fn channel(&self, depth: usize) -> (Downlink, mpsc::Receiver<Bytes>) {
        let (tx, rx) = mpsc::channel(depth);
        let wake = Arc::new(DownlinkWake {
            staged_armed: AtomicBool::new(false),
            ready: Arc::clone(&self.ready),
        });
        (Downlink { tx, wake }, rx)
    }

    pub(super) fn pending(&self) -> bool {
        !self.staged.is_empty()
    }

    pub(super) fn end(&mut self, sid: u16) -> Option<Finish> {
        if let Some(queue) = self.staged.get_mut(&sid) {
            queue.end = true;
            None
        } else {
            Some(Finish::End)
        }
    }

    // Returns a payload only on the slow path. Never allow a Keep to jump the FIFO.
    pub(super) fn deliver(
        &self,
        sid: u16,
        dst: &Downlink,
        bytes: Bytes,
    ) -> Result<Option<Bytes>, Finish> {
        if let Some(queue) = self.staged.get(&sid) {
            return Ok((!queue.end).then_some(bytes));
        }
        match dst.tx.try_send(bytes) {
            Ok(()) => Ok(None),
            Err(TrySendError::Full(bytes)) => {
                self.metrics.queue_full.fetch_add(1, Ordering::Relaxed);
                Ok(Some(bytes))
            }
            Err(TrySendError::Closed(_)) => Err(Finish::Closed),
        }
    }

    pub(super) fn victim(&self, sid: u16, len: usize) -> Option<u16> {
        let cost = len.max(MIN_CHARGE);
        if self.staged.get(&sid).map_or(0, |q| q.charge) + cost > self.limit {
            return Some(sid);
        }
        if self.charge + cost <= self.limit * 2 {
            return None;
        }
        self.staged
            .iter()
            .max_by_key(|(_, q)| (q.charge, std::cmp::Reverse(q.last_progress)))
            .map(|(&id, _)| id)
    }

    pub(super) fn capacity_deadline(&mut self, sid: u16, len: usize) -> Option<time::Instant> {
        let victim = self.victim(sid, len)?;
        let queue = self.staged.get_mut(&victim)?;
        let now = time::Instant::now();
        let wait = queue.budget_wait.get_or_insert_with(|| {
            self.metrics
                .cumulative_budget_waits
                .fetch_add(1, Ordering::Relaxed);
            BudgetWait {
                until: (now + BUDGET_GRACE).min(queue.last_progress + STALL_GRACE),
                drained: 0,
            }
        });
        if wait.until > now {
            return Some(wait.until);
        }
        // A command or a delayed poll may have won select! after the
        // receiver made room. Drain it (or observe Closed) before eviction.
        if queue.tx.capacity() != 0 || queue.tx.is_closed() {
            queue.wake.ready.notify_one();
            return Some(now);
        }
        None
    }

    pub(super) fn stage(&mut self, sid: u16, dst: &Downlink, bytes: Bytes, single: bool) {
        let cost = bytes.len().max(MIN_CHARGE);
        let queue = self.staged.entry(sid).or_insert_with(|| Staged {
            tx: dst.tx.clone(),
            wake: Arc::clone(&dst.wake),
            frames: VecDeque::new(),
            charge: 0,
            last_progress: time::Instant::now(),
            budget_wait: None,
            end: false,
        });
        // Bound retained storage for small slices sharing a large decoder allocation.
        // Single mode can retain at most one new slice plus its decoded batch.
        queue.frames.push_back(if single {
            bytes
        } else {
            Bytes::copy_from_slice(&bytes)
        });
        queue.charge += cost;
        self.charge += cost;
        let current = self
            .metrics
            .current_staged_bytes
            .fetch_add(cost, Ordering::Relaxed)
            + cost;
        update_high_water(&self.metrics.high_water_staged_bytes, current);
        if queue.frames.len() == 1 {
            queue.arm();
        }
    }

    pub(super) fn remove(&mut self, sid: u16) {
        if let Some(q) = self.staged.remove(&sid) {
            q.wake.staged_armed.store(false, Ordering::Release);
            self.release(q.charge);
        }
    }

    fn release(&mut self, charge: usize) {
        if charge != 0 {
            self.charge -= charge;
            self.metrics
                .current_staged_bytes
                .fetch_sub(charge, Ordering::Relaxed);
        }
    }

    // Nothing is taken from the FIFO before the await. Losing select! to Open,
    // LocalEnd or stop cancels the reservation without consuming a payload.
    pub(super) async fn advance(
        &mut self,
        single: bool,
        capacity_deadline: Option<time::Instant>,
    ) -> Vec<(u16, Finish)> {
        let mut finished = Vec::new();
        let mut released = 0;
        if single {
            if let Some((&sid, q)) = self.staged.iter_mut().next() {
                match q.tx.reserve().await {
                    Ok(slot) => {
                        if let Some(bytes) = q.frames.pop_front() {
                            released = bytes.len().max(MIN_CHARGE);
                            q.charge -= released;
                            let len = bytes.len();
                            slot.send(bytes);
                            q.last_progress = time::Instant::now();
                            if let Some(wait) = &mut q.budget_wait {
                                wait.forwarded(len, q.last_progress);
                            }
                        }
                    }
                    Err(_) => return vec![(sid, Finish::Closed)],
                }
            }
        } else if let Some(deadline) = self
            .staged
            .values()
            .map(|q| q.last_progress + STALL_GRACE)
            .chain(capacity_deadline)
            .min()
        {
            tokio::select! {
                _ = self.ready.notified() => {}
                _ = time::sleep_until(deadline) => {}
            }
        }
        // Notifications coalesce. Recheck every blocked SID, including at timeout,
        // before deciding that a consumer made no progress.
        self.staged.retain(|&sid, q| {
            while !q.frames.is_empty() {
                match q.tx.try_reserve() {
                    Ok(slot) => {
                        if let Some(bytes) = q.frames.pop_front() {
                            let cost = bytes.len().max(MIN_CHARGE);
                            q.charge -= cost;
                            released += cost;
                            let len = bytes.len();
                            slot.send(bytes);
                            q.last_progress = time::Instant::now();
                            if let Some(wait) = &mut q.budget_wait {
                                wait.forwarded(len, q.last_progress);
                            }
                        }
                    }
                    Err(TrySendError::Full(_)) => {
                        if q.charge <= self.limit / 2 {
                            q.budget_wait = None;
                        }
                        if !single && q.last_progress.elapsed() >= STALL_GRACE {
                            finished.push((sid, Finish::Slow));
                        } else {
                            q.arm();
                        }
                        return true;
                    }
                    Err(TrySendError::Closed(_)) => {
                        finished.push((sid, Finish::Closed));
                        return true;
                    }
                }
            }
            q.wake.staged_armed.store(false, Ordering::Release);
            if q.end {
                finished.push((sid, Finish::End));
            }
            false
        });
        self.release(released);
        finished
    }
}

impl Drop for Backpressure {
    fn drop(&mut self) {
        self.release(self.charge);
    }
}
