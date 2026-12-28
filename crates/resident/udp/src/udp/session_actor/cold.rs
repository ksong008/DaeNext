//! Overflow for the first proxy exchange only. The 32-slot channel is unchanged.
//! At readiness its existing contents precede the overflow, then later arrivals.
//! No packet bypasses that boundary, including batched and deferred POST frames.
use super::*;
use mpsc::error::TrySendError;
use std::collections::VecDeque;
use std::sync::Weak;

const PACKETS: usize = 128;
const BYTES: usize = 256 * 1024;
const LIFETIME: Duration = Duration::from_millis(500);

type Packet = ManagedUdpPacket;

#[derive(Default)]
struct Overflow {
    packets: VecDeque<Packet>,
    bytes: usize,
    // None accepts loans. Some(n) means sealed, behind n ordinary packets.
    ahead: Option<usize>,
}

pub(super) struct Startup {
    pub(super) deadline: time::Instant,
    metrics: Arc<ResidentDataplaneMetrics>,
    queue: Mutex<Overflow>,
}

impl Startup {
    pub(super) fn new(metrics: Arc<ResidentDataplaneMetrics>) -> Arc<Self> {
        Arc::new(Self {
            deadline: time::Instant::now() + LIFETIME,
            metrics,
            queue: Mutex::default(),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Overflow> {
        self.queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    // The shard owns the sole sender. Serialize its first sends with sealing so
    // the receiver's count of older channel entries is an exact FIFO boundary.
    pub(super) fn send(
        &self,
        tx: &mpsc::Sender<Packet>,
        packet: Packet,
    ) -> Result<(), TrySendError<Packet>> {
        let mut queue = self.lock();
        if queue.ahead.is_some() || tx.is_closed() {
            return tx.try_send(packet);
        }
        let packet = if queue.packets.is_empty() {
            match tx.try_send(packet) {
                Err(TrySendError::Full(packet)) => packet,
                other => return other,
            }
        } else {
            packet
        };
        let bytes = packet.payload.retained_capacity();
        if time::Instant::now() >= self.deadline
            || queue.packets.len() >= PACKETS
            || bytes > BYTES - queue.bytes
            || !self.metrics.try_borrow_udp_cold(bytes)
        {
            return Err(TrySendError::Full(packet));
        }
        queue.bytes += bytes;
        queue.packets.push_back(packet);
        Ok(())
    }

    fn discard(&self, expired: bool) -> usize {
        let mut queue = self.lock();
        queue.ahead = Some(0);
        let pending = std::mem::take(&mut queue.packets);
        queue.bytes = 0;
        drop(queue);
        let count = pending.len();
        for packet in pending {
            self.metrics
                .udp_cold_discarded(packet.payload.len(), expired);
            self.metrics
                .return_udp_cold(packet.payload.retained_capacity());
        }
        count
    }

    // Expiry must run even when the first exchange is blocked in transport I/O.
    // Only the borrowed tail expires. Neither the handshake nor the original
    // channel gets a shorter timeout. The timer does not own the backlog.
    pub(super) async fn watch(
        weak: Weak<Self>,
        deadline: time::Instant,
        driver: impl Future<Output = ()>,
    ) {
        tokio::pin!(driver);
        tokio::select! {
            biased;
            _ = time::sleep_until(deadline) => {
                if let Some(start) = weak.upgrade() { start.discard(true); }
                driver.await;
            }
            _ = &mut driver => {}
        }
    }
}

impl Drop for Startup {
    fn drop(&mut self) {
        self.discard(false);
    }
}

pub(super) struct Inbox {
    pub(super) rx: mpsc::Receiver<Packet>,
    startup: Option<Arc<Startup>>,
    ready: bool,
}

impl Inbox {
    pub(super) fn new(rx: mpsc::Receiver<Packet>, startup: Option<Arc<Startup>>) -> Self {
        Self {
            rx,
            startup,
            ready: false,
        }
    }

    pub(super) fn finish_start(&mut self, success: bool) {
        if self.ready {
            return;
        }
        self.ready = true;
        if let Some(start) = &self.startup {
            if !success {
                start.discard(false);
            }
            let mut queue = start.lock();
            queue.ahead = Some(self.rx.len());
            if queue.packets.is_empty() {
                drop(queue);
                self.startup = None;
            }
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.rx.is_empty()
            && self
                .startup
                .as_ref()
                .is_none_or(|s| s.lock().packets.is_empty())
    }

    fn borrowed(&mut self) -> Option<Packet> {
        let start = self.startup.as_ref()?;
        let mut queue = start.lock();
        let ahead = queue.ahead.as_mut()?;
        if *ahead > 0 {
            *ahead -= 1;
            return None;
        }
        let packet = queue.packets.pop_front();
        if let Some(p) = &packet {
            // The original payload permit still covers the in-flight batch.
            start.metrics.return_udp_cold(p.payload.retained_capacity());
        }
        if queue.packets.is_empty() {
            drop(queue);
            self.startup = None;
        }
        packet
    }

    pub(super) async fn receive(&mut self, handoff: Option<&input::Handoff>) -> Option<Packet> {
        match self.borrowed() {
            Some(packet) => Some(packet),
            None => input::receive(&mut self.rx, handoff).await,
        }
    }

    pub(super) fn close(&mut self) -> usize {
        self.rx.close();
        self.startup.take().map_or(0, |s| s.discard(false))
    }
}

impl BatchInput<Packet> for Inbox {
    fn take_packet(&mut self) -> Option<Packet> {
        self.borrowed().or_else(|| self.rx.try_recv().ok())
    }
}
