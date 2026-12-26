//! Receive slab reservations selected before binding, also used by replacement sockets.
use dae_resident_core::{ResidentRuntimeProfile, ResidentRuntimeProfileSelection};
use std::{
    future::Future,
    io,
    io::IoSliceMut,
    net::UdpSocket,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

pub(super) fn socket_receive_bytes() -> usize {
    receive_bytes_for(ResidentRuntimeProfileSelection::selected().profile)
}

fn receive_bytes_for(profile: ResidentRuntimeProfile) -> usize {
    match profile {
        ResidentRuntimeProfile::LowMemory => 512 * 1024,
        ResidentRuntimeProfile::Balanced => 1024 * 1024,
        ResidentRuntimeProfile::HighPerformance => 2 * 1024 * 1024,
    }
}

pub(super) fn selected_segments() -> usize {
    segments_for_profile(ResidentRuntimeProfileSelection::selected().profile)
}

fn segments_for_profile(profile: ResidentRuntimeProfile) -> usize {
    match profile {
        ResidentRuntimeProfile::LowMemory => 1,
        ResidentRuntimeProfile::Balanced => 64,
        ResidentRuntimeProfile::HighPerformance => 64,
    }
}

pub(crate) fn tiered_runtime(inner: Arc<dyn quinn::Runtime>) -> Arc<dyn quinn::Runtime> {
    Arc::new(ReceiveTierRuntime {
        inner,
        segments: selected_segments(),
    })
}

#[derive(Debug)]
struct ReceiveTierRuntime {
    inner: Arc<dyn quinn::Runtime>,
    segments: usize,
}

impl quinn::Runtime for ReceiveTierRuntime {
    fn new_timer(&self, instant: std::time::Instant) -> Pin<Box<dyn quinn::AsyncTimer>> {
        self.inner.new_timer(instant)
    }
    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        self.inner.spawn(future);
    }
    fn now(&self) -> std::time::Instant {
        self.inner.now()
    }
    fn wrap_udp_socket(&self, socket: UdpSocket) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
        let inner = self.inner.wrap_udp_socket(socket)?;
        let segments = inner.max_receive_segments().min(self.segments);
        if segments >= inner.max_receive_segments() {
            return Ok(inner);
        }
        #[cfg(not(target_os = "linux"))]
        return Ok(inner);
        // Linux may deliver a whole GRO train. Keep that datagram in a
        // single bounded buffer and expose individual segments to Quinn.
        #[cfg(target_os = "linux")]
        Ok(Arc::new(ReceiveTierSocket {
            inner,
            segments,
            pending: Default::default(),
        }))
    }
}

const GRO_BUFFER_BYTES: usize = 64 * 1024;

pub(super) fn scratch_reserve() -> u64 {
    if cfg!(target_os = "linux") && selected_segments() == 1 {
        GRO_BUFFER_BYTES as u64
    } else {
        0
    }
}

// One datagram may span multiple Quinn polls. No descriptor borrows from
// the previous poll. Carry only the original metadata and the unread bytes.
struct PendingGro {
    data: Box<[u8]>,
    packet: quinn::udp::RecvMeta,
    offset: usize,
}
impl std::fmt::Debug for PendingGro {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingGro")
            .field("remaining", &self.packet.len.saturating_sub(self.offset))
            .finish()
    }
}
impl Default for PendingGro {
    fn default() -> Self {
        Self {
            data: vec![0; GRO_BUFFER_BYTES].into_boxed_slice(),
            packet: Default::default(),
            offset: 0,
        }
    }
}
impl PendingGro {
    fn split(&mut self, bufs: &mut [IoSliceMut<'_>], meta: &mut [quinn::udp::RecvMeta]) -> usize {
        let mut count = 0;
        while self.offset < self.packet.len && count < bufs.len().min(meta.len()) {
            let start = self.offset;
            self.offset = self
                .packet
                .len
                .min(start.saturating_add(self.packet.stride.max(1)));
            let bytes = &self.data[start..self.offset];
            // Drop an oversized segment as a unit, never deliver a prefix.
            if bytes.len() > bufs[count].len() {
                continue;
            }
            bufs[count][..bytes.len()].copy_from_slice(bytes);
            meta[count] = quinn::udp::RecvMeta {
                len: bytes.len(),
                stride: bytes.len(),
                ..self.packet
            };
            count += 1;
        }
        count
    }
}
#[derive(Debug)]
struct ReceiveTierSocket {
    pending: std::sync::Mutex<PendingGro>,
    inner: Arc<dyn quinn::AsyncUdpSocket>,
    segments: usize,
}
impl quinn::AsyncUdpSocket for ReceiveTierSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }
    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        self.inner.try_send(transmit)
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if pending.offset >= pending.packet.len {
            let mut received = [quinn::udp::RecvMeta::default()];
            let mut input = [IoSliceMut::new(&mut pending.data)];
            let n = std::task::ready!(self.inner.poll_recv(cx, &mut input, &mut received))?;
            if n == 0 {
                return Poll::Ready(Ok(0));
            }
            if received[0].len > GRO_BUFFER_BYTES
                || (received[0].len != 0 && received[0].stride == 0)
            {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid UDP receive metadata",
                )));
            }
            pending.packet = received[0];
            pending.offset = 0;
        }
        let count = pending.split(bufs, meta);
        if count == 0 {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        Poll::Ready(Ok(count))
    }
    fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.inner.local_addr()
    }
    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }
    fn max_receive_segments(&self) -> usize {
        self.segments
    }
    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[cfg(test)]
#[path = "../../tests/unit/quic_endpoint/receive_tier.rs"]
mod tests;
