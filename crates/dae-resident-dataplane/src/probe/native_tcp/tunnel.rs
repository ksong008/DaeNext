use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::task::JoinHandle;
use tokio::time::{self, Sleep};

use super::super::super::{RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE, SharedResidentStopSignal};

pub(super) trait NativeTcpTunnel: AsyncRead + AsyncWrite + Unpin + Send {
    fn poll_cleanup(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
}

pub(super) fn boxed_native_tcp_tunnel<T>(stream: T) -> Box<dyn NativeTcpTunnel>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    Box::new(PlainNativeTcpTunnel { stream })
}

pub(super) async fn cleanup_native_tcp_tunnel(tunnel: &mut dyn NativeTcpTunnel) -> io::Result<()> {
    std::future::poll_fn(|cx| tunnel.poll_cleanup(cx)).await
}

struct PlainNativeTcpTunnel<T> {
    stream: T,
}

impl<T> NativeTcpTunnel for PlainNativeTcpTunnel<T>
where
    T: AsyncRead + AsyncWrite + Unpin + Send,
{
    fn poll_cleanup(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl<T> AsyncRead for PlainNativeTcpTunnel<T>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<T> AsyncWrite for PlainNativeTcpTunnel<T>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Give each relay a bounded duplex stream and the tunnel's stop signal.
/// The caller completes any required setup before allocating the relay.
pub(super) fn spawn_native_tcp_relay<F>(
    relay: impl FnOnce(DuplexStream, SharedResidentStopSignal) -> F,
) -> Box<dyn NativeTcpTunnel>
where
    F: Future<Output = ()> + Send + 'static,
{
    let (probe, stream) = tokio::io::duplex(64 * 1024);
    let stop = crate::ResidentStopSignal::shared();
    let run = relay(stream, stop.clone());
    let completed = stop.clone();
    let task = tokio::spawn(async move {
        run.await;
        completed.store(true, Ordering::Relaxed);
    });
    Box::new(SpawnedNativeTcpTunnel::new(probe, task, stop))
}

struct SpawnedNativeTcpTunnel<T = DuplexStream> {
    stream: T,
    task: Option<JoinHandle<()>>,
    stop: SharedResidentStopSignal,
    cleanup_grace: Duration,
    cleanup_deadline: Option<Pin<Box<Sleep>>>,
    abort_requested: bool,
}

impl<T> SpawnedNativeTcpTunnel<T> {
    fn new(stream: T, task: JoinHandle<()>, stop: SharedResidentStopSignal) -> Self {
        Self::with_cleanup_grace(stream, task, stop, RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE)
    }

    fn with_cleanup_grace(
        stream: T,
        task: JoinHandle<()>,
        stop: SharedResidentStopSignal,
        cleanup_grace: Duration,
    ) -> Self {
        Self {
            stream,
            task: Some(task),
            stop,
            cleanup_grace,
            cleanup_deadline: None,
            abort_requested: false,
        }
    }

    fn poll_task_join(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let Some(task) = self.task.as_mut() else {
            return Poll::Ready(());
        };
        match Pin::new(task).poll(cx) {
            Poll::Ready(_) => {
                self.task = None;
                Poll::Ready(())
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T> NativeTcpTunnel for SpawnedNativeTcpTunnel<T>
where
    T: AsyncRead + AsyncWrite + Unpin + Send,
{
    fn poll_cleanup(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stop.store(true, Ordering::Release);
        if self.cleanup_deadline.is_none() {
            self.cleanup_deadline = Some(Box::pin(time::sleep(self.cleanup_grace)));
        }
        let shutdown = Pin::new(&mut self.stream).poll_shutdown(cx);
        if self.poll_task_join(cx).is_ready() {
            return match shutdown {
                Poll::Ready(result) => Poll::Ready(result),
                Poll::Pending => Poll::Ready(Ok(())),
            };
        }

        let cleanup_expired = self
            .cleanup_deadline
            .as_mut()
            .is_some_and(|deadline| deadline.as_mut().poll(cx).is_ready());
        if cleanup_expired && !self.abort_requested {
            if let Some(task) = self.task.as_ref() {
                task.abort();
            }
            self.abort_requested = true;
        }
        if self.abort_requested && self.poll_task_join(cx).is_ready() {
            return Poll::Ready(match shutdown {
                Poll::Ready(result) => result,
                Poll::Pending => Ok(()),
            });
        }
        Poll::Pending
    }
}

impl<T> Drop for SpawnedNativeTcpTunnel<T> {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(task) = self.task.as_ref() {
            task.abort();
        }
    }
}

impl<T> AsyncRead for SpawnedNativeTcpTunnel<T>
where
    T: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<T> AsyncWrite for SpawnedNativeTcpTunnel<T>
where
    T: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/probe/native_tcp/tunnel/tests.rs"]
mod tests;
