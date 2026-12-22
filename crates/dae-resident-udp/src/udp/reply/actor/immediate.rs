use super::*;
use std::sync::{Mutex, Weak};

struct Cached {
    dst: SocketAddr,
    socket: Weak<tokio::net::UdpSocket>,
    used: time::Instant,
}

// The actor retains exclusive ownership of the cache. Advertise only a
// completely drained lane. Serialize a single nonblocking send with enqueue
// and publication so a later datagram cannot pass a queued one.
#[derive(Default)]
pub(super) struct Immediate(Mutex<Option<Cached>>);

impl Immediate {
    pub(super) fn enqueue<T>(&self, submit: impl FnOnce() -> T) -> T {
        let mut cached = self.0.lock().unwrap_or_else(|p| p.into_inner());
        *cached = None;
        submit()
    }

    pub(super) fn publish(
        &self,
        queue: &mpsc::Receiver<UdpReplyRequest>,
        cache: &mut UdpReplySocketCache,
        dst: SocketAddr,
    ) {
        let mut cached = self.0.lock().unwrap_or_else(|p| p.into_inner());
        if queue.is_empty() {
            *cached = cache.get(dst).map(|socket| Cached {
                dst,
                socket: Arc::downgrade(&socket),
                used: time::Instant::now(),
            });
        }
    }

    pub(super) fn evict_idle(&self, cache: &mut UdpReplySocketCache, idle: Duration) -> usize {
        let mut cached = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let now = time::Instant::now();
        if let Some(entry) = cached.as_ref() {
            if now.saturating_duration_since(entry.used) < idle {
                cache.get(entry.dst);
            } else {
                *cached = None;
            }
        }
        cache.evict_idle(now, idle)
    }

    pub(super) fn try_send(
        &self,
        dst: SocketAddr,
        peer: SocketAddr,
        bytes: &[u8],
        metrics: &ResidentDataplaneMetrics,
    ) -> bool {
        let Ok(mut cached) = self.0.try_lock() else {
            return false;
        };
        let Some(entry) = cached.as_mut().filter(|e| e.dst == dst) else {
            return false;
        };
        let Some(socket) = entry.socket.upgrade() else {
            return false;
        };
        metrics.udp_reply_send_syscall(1);
        match socket.try_send_to(bytes, peer) {
            Ok(n) if n == bytes.len() => {
                entry.used = time::Instant::now();
                metrics.udp_reply_sent();
                true
            }
            result => {
                if result.is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock) {
                    metrics.udp_reply_send_would_block();
                }
                *cached = None;
                false
            }
        }
    }
}
