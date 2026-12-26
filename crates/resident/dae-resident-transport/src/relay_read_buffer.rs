use std::io;
use std::pin::Pin;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, ReadBuf};
use tokio::time::{self, Sleep};

use dae_resident_core::{PooledBuffer, effective_process_memory_capacity};

// Shared by TLS and Shadowsocks. Only optional growth consumes this budget.
// Base records and idle pool retention have independent limits. Leave most of
// the effective host/cgroup capacity for sockets, maps and other live flows.
struct GrowthBudget {
    limit: usize,
    available: AtomicUsize,
}

static GROWTH: LazyLock<GrowthBudget> = LazyLock::new(|| {
    let capacity = effective_process_memory_capacity()
        .map(|m| m.bytes())
        .unwrap_or(128 << 20);
    let limit = (capacity / 16).min(256 << 20) as usize;
    GrowthBudget {
        limit,
        available: AtomicUsize::new(limit),
    }
});

fn growth_bytes(from: usize, to: usize) -> usize {
    PooledBuffer::allocation_size(to) - PooledBuffer::allocation_size(from)
}

const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const GROWN_IDLE_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(test)]
#[path = "../tests/unit/relay_read_buffer.rs"]
mod tests;

#[derive(Default)]
pub(crate) struct RelayIdleTimer {
    timer: Option<Pin<Box<Sleep>>>,
    waiting: bool,
}

impl RelayIdleTimer {
    pub(crate) fn reset(&mut self) {
        self.waiting = false;
    }

    pub(crate) fn elapsed(&mut self, cx: &mut Context<'_>) -> bool {
        self.elapsed_after(cx, IDLE_TIMEOUT)
    }

    fn elapsed_after(&mut self, cx: &mut Context<'_>, timeout: Duration) -> bool {
        use std::future::Future;

        if !self.waiting {
            let deadline = time::Instant::now() + timeout;
            match self.timer.as_mut() {
                Some(timer) => timer.as_mut().reset(deadline),
                None => self.timer = Some(Box::pin(time::sleep_until(deadline))),
            }
            self.waiting = true;
        }
        self.timer
            .as_mut()
            .is_some_and(|timer| timer.as_mut().poll(cx).is_ready())
    }
}

/// Scratch space for relay reads. A parked read can release the buffer because
/// AsyncRead promises that Pending has not consumed any bytes into the caller's buffer.
pub struct RelayReadBuffer {
    bytes: PooledBuffer,
    initial_size: usize,
    size: usize,
    idle: RelayIdleTimer,
    filled_once: bool,
    end: Option<io::Result<()>>,
}

impl RelayReadBuffer {
    /// Process-wide optional growth in bytes (used, limit), across all generations.
    pub fn growth_budget() -> (usize, usize) {
        (
            GROWTH.limit - GROWTH.available.load(Ordering::Relaxed),
            GROWTH.limit,
        )
    }

    pub fn new(initial_size: usize) -> Self {
        assert_ne!(initial_size, 0);
        Self {
            bytes: PooledBuffer::default(),
            initial_size,
            size: initial_size,
            idle: RelayIdleTimer::default(),
            filled_once: false,
            end: None,
        }
    }

    pub fn grow_after_write(&mut self, written: usize, limit: usize) {
        // Avoid growing for a single full record or short burst.
        let filled = written == self.size && written < limit && self.end.is_none();
        if filled && self.filled_once {
            let extra = growth_bytes(self.size, limit);
            // A denied reader continues at its current size. Never wait for a
            // permit while holding bytes that another relay may be awaiting.
            if GROWTH
                .available
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |free| {
                    free.checked_sub(extra)
                })
                .is_ok()
            {
                self.size = limit;
            }
            self.filled_once = false;
        } else {
            self.filled_once = filled;
        }
    }

    pub fn bytes(&self, count: usize) -> &[u8] {
        &self.bytes[..count]
    }

    pub fn storage_mut(&mut self) -> &mut [u8] {
        &mut self.bytes
    }

    pub fn take_storage(&mut self) -> PooledBuffer {
        std::mem::take(&mut self.bytes)
    }

    pub async fn read_with(
        &mut self,
        reader: &mut (impl AsyncRead + Unpin),
        payload: impl for<'a> Fn(&'a mut [u8]) -> &'a mut [u8],
    ) -> io::Result<usize> {
        std::future::poll_fn(|cx| {
            self.poll_read_with(cx, |cx, data| {
                let mut target = ReadBuf::new(payload(data));
                Pin::new(&mut *reader)
                    .poll_read(cx, &mut target)
                    .map_ok(|()| target.filled().len())
            })
        })
        .await
    }

    pub fn poll_read_with<T>(
        &mut self,
        cx: &mut Context<'_>,
        read: impl FnOnce(&mut Context<'_>, &mut [u8]) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let had_buffer = self.bytes.capacity() != 0;
        self.bytes.resize(self.size, 0);
        let result = read(cx, &mut self.bytes);
        if result.is_pending() {
            self.poll_idle(cx, had_buffer);
        } else {
            self.idle.reset();
        }
        result
    }

    pub async fn read(&mut self, reader: &mut (impl AsyncRead + Unpin)) -> io::Result<usize> {
        self.read_inner(reader, false).await
    }

    pub async fn read_available(
        &mut self,
        reader: &mut (impl AsyncRead + Unpin),
    ) -> io::Result<usize> {
        self.read_inner(reader, true).await
    }

    async fn read_inner(
        &mut self,
        reader: &mut (impl AsyncRead + Unpin),
        gather: bool,
    ) -> io::Result<usize> {
        if let Some(end) = self.end.take() {
            return end.map(|()| 0);
        }
        std::future::poll_fn(|cx| {
            let had_buffer = self.bytes.capacity() != 0;
            self.bytes.resize(self.size, 0);
            let mut read = ReadBuf::new(&mut self.bytes);
            loop {
                let before = read.filled().len();
                match Pin::new(&mut *reader).poll_read(cx, &mut read) {
                    Poll::Ready(Ok(())) if read.filled().len() > before => {
                        self.idle.reset();
                        if !gather || read.remaining() == 0 {
                            return Poll::Ready(Ok(read.filled().len()));
                        }
                    }
                    Poll::Ready(end) if before == 0 => return Poll::Ready(end.map(|()| 0)),
                    Poll::Ready(end) => {
                        self.end = Some(end);
                        return Poll::Ready(Ok(before));
                    }
                    Poll::Pending if before != 0 => return Poll::Ready(Ok(before)),
                    Poll::Pending => {
                        self.poll_idle(cx, had_buffer);
                        return Poll::Pending;
                    }
                }
            }
        })
        .await
    }

    fn poll_idle(&mut self, cx: &mut Context<'_>, had_buffer: bool) {
        if !had_buffer {
            self.release();
            return;
        }
        let timeout = if self.size > self.initial_size {
            GROWN_IDLE_TIMEOUT
        } else {
            IDLE_TIMEOUT
        };
        if self.idle.elapsed_after(cx, timeout) {
            self.release();
        }
    }

    fn release(&mut self) {
        self.bytes = PooledBuffer::default();
        self.return_growth();
        self.filled_once = false;
        self.idle.reset();
    }

    fn return_growth(&mut self) {
        if self.size > self.initial_size {
            let extra = growth_bytes(self.initial_size, self.size);
            GROWTH.available.fetch_add(extra, Ordering::Relaxed);
            self.size = self.initial_size;
        }
    }
}

impl Drop for RelayReadBuffer {
    fn drop(&mut self) {
        self.return_growth();
    }
}
