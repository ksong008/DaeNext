use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;

use super::*;
use transport::try_socket_addr_candidates;

#[derive(Default)]
pub(super) struct DatagramRelay {
    pub(super) batch: Option<Box<super::datagram_batch::DatagramBatch>>,
    pub(super) batch_limit: usize,
    pub(super) socket: Option<Arc<tokio::net::UdpSocket>>,
    pub(super) remote_candidates: Vec<SocketAddr>,
    pub(super) selected_index: usize,
}

// One reusable receive area per worker. Only synchronous receive and decode
// borrow it. A pending socket and a task migrating between workers own none.
thread_local! {
    static RESPONSE_SCRATCH: std::cell::Cell<Vec<u8>> = const { std::cell::Cell::new(Vec::new()) };
}

struct ResponseScratch(Vec<u8>);

impl ResponseScratch {
    fn receive(socket: &tokio::net::UdpSocket) -> std::io::Result<(Self, SocketAddr)> {
        let mut scratch = Self(RESPONSE_SCRATCH.take());
        scratch.0.reserve_exact(UDP_DATAGRAM_RESPONSE_CAPACITY);
        let (_, from) = socket.try_recv_buf_from(&mut scratch.0)?;
        Ok((scratch, from))
    }
}

impl Drop for ResponseScratch {
    fn drop(&mut self) {
        self.0.clear();
        RESPONSE_SCRATCH.set(std::mem::take(&mut self.0));
    }
}

impl DatagramRelay {
    pub(super) fn begin_dns_send(&self, packet: Vec<u8>, recycle: bool) -> Option<ProxyDnsUdpSend> {
        let socket = Arc::clone(self.socket.as_ref()?);
        let remote = *self.remote_candidates.get(self.selected_index)?;
        Some(ProxyDnsUdpSend {
            reset_on_cancel: false,
            future: Box::pin(async move {
                let result = socket
                    .send_to(&packet, remote)
                    .await
                    .map(|_| ())
                    .map_err(|error| format!("send DNS UDP datagram: {error}"));
                ProxyDnsUdpSendCompletion {
                    result,
                    reset_session: false,
                    scratch: recycle.then_some(packet),
                }
            }),
        })
    }

    pub(super) async fn send(
        &mut self,
        binding: &ResidentProxyBinding,
        request: &[u8],
        label: &str,
    ) -> Result<(), String> {
        self.ensure_open(binding).await?;
        self.send_packet(request, binding.effective_socket_mark(), label)
            .await
    }

    pub(super) async fn open_candidates(
        &mut self,
        candidates: Vec<SocketAddr>,
        mark: u32,
        label: &str,
    ) -> Result<(), String> {
        self.socket = None;
        self.remote_candidates = candidates;
        self.selected_index = 0;
        self.select_open_candidate(0, mark, label).await
    }

    pub(super) async fn send_packet(
        &mut self,
        request: &[u8],
        mark: u32,
        label: &str,
    ) -> Result<(), String> {
        if self.batch_limit != 0 {
            return self.enqueue(|out| {
                out.extend_from_slice(request);
                Ok(())
            });
        }
        if self.socket.is_none() || self.remote_candidates.is_empty() {
            return Err(format!("{label} UDP relay is not initialized"));
        }
        let remote = self.remote_candidates[self.selected_index];
        let socket = self
            .socket
            .as_ref()
            .ok_or_else(|| format!("{label} UDP relay socket is not initialized"))?;
        match socket.send_to(request, remote).await {
            Ok(_) => Ok(()),
            Err(first_err) => {
                self.socket = None;
                let next = self.selected_index.saturating_add(1);
                if next >= self.remote_candidates.len() {
                    return Err(format!(
                        "send {label} UDP datagram to {remote}: {first_err}"
                    ));
                }
                let remaining = &self.remote_candidates[next..];
                let context = format!(
                    "send {label} UDP datagram after candidate {remote} failed: {first_err}"
                );
                let (selected, socket) =
                    try_socket_addr_candidates(remaining, &context, |candidate| async move {
                        let socket = open_marked_tokio_udp_socket(candidate, mark).await?;
                        socket
                            .send_to(request, candidate)
                            .await
                            .map_err(|err| format!("send {label} UDP datagram: {err}"))?;
                        Ok::<_, String>(socket)
                    })
                    .await
                    .map_err(|err| err.to_string())?;
                self.selected_index = next
                    + remaining
                        .iter()
                        .position(|candidate| *candidate == selected)
                        .ok_or_else(|| {
                            format!("{label} UDP relay selected an unknown address candidate")
                        })?;
                self.socket = Some(Arc::new(socket));
                Ok(())
            }
        }
    }

    pub(super) fn poll_response_with<T, F>(
        &mut self,
        label: &str,
        decode: F,
    ) -> Result<Option<T>, String>
    where
        F: FnOnce(&[u8]) -> Result<T, String>,
    {
        let Some(socket) = self.socket.as_ref() else {
            return Ok(None);
        };
        match ResponseScratch::receive(socket) {
            Ok((scratch, from)) => {
                if from != self.remote_candidates[self.selected_index] {
                    return Ok(None);
                }
                decode(&scratch.0).map(Some)
            }
            Err(err) if response_receive_is_pending(&err) => Ok(None),
            Err(err) => Err(format!("receive {label} UDP datagram: {err}")),
        }
    }

    pub(super) async fn wait_response_with<T, F>(
        &mut self,
        label: &str,
        decode: F,
    ) -> Result<T, String>
    where
        F: FnOnce(&[u8]) -> Result<T, String>,
    {
        let Some(socket) = self.socket.as_ref() else {
            return Err(format!("{label} UDP relay socket is not initialized"));
        };
        loop {
            socket
                .readable()
                .await
                .map_err(|err| format!("await {label} UDP response readiness: {err}"))?;
            match ResponseScratch::receive(socket) {
                Ok((scratch, from)) => {
                    if from == self.remote_candidates[self.selected_index] {
                        return decode(&scratch.0);
                    }
                }
                // try_recv_buf_from clears stale reactor readiness.
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(err) => return Err(format!("receive {label} UDP datagram: {err}")),
            }
        }
    }

    // Only the send batch still needs the actor's idle reclamation timer.
    pub(super) fn response_buffer_reclaim_deadline(
        &self,
        timeout: Duration,
    ) -> Option<time::Instant> {
        self.batch.as_ref()?.last_flush.map(|used| used + timeout)
    }

    pub(super) fn has_response_buffer(&self) -> bool {
        self.batch.is_some()
    }

    pub(super) fn reclaim_response_buffer(&mut self) -> bool {
        self.batch_limit == 0 && self.batch.take().is_some()
    }

    pub(super) async fn ensure_open(
        &mut self,
        binding: &ResidentProxyBinding,
    ) -> Result<(), String> {
        if self.socket.is_some() && !self.remote_candidates.is_empty() {
            return Ok(());
        }
        let proxy = binding.plan();
        let candidates = resolve_proxy_udp_socket_addr_candidates_async(proxy).await?;
        self.open_candidates(candidates, binding.effective_socket_mark(), "proxy")
            .await
    }

    pub(super) fn is_open(&self) -> bool {
        self.socket.is_some() && !self.remote_candidates.is_empty()
    }

    async fn select_open_candidate(
        &mut self,
        start_index: usize,
        mark: u32,
        label: &str,
    ) -> Result<(), String> {
        self.select_open_candidate_with(start_index, mark, label, |remote, mark| {
            open_marked_tokio_udp_socket(remote, mark)
        })
        .await
    }

    async fn select_open_candidate_with<F, Fut>(
        &mut self,
        start_index: usize,
        mark: u32,
        label: &str,
        mut open: F,
    ) -> Result<(), String>
    where
        F: FnMut(SocketAddr, u32) -> Fut,
        Fut: Future<Output = Result<tokio::net::UdpSocket, String>>,
    {
        let remaining = self
            .remote_candidates
            .get(start_index..)
            .ok_or_else(|| format!("open {label} UDP relay: no address candidates remain"))?;
        let (selected, socket) =
            try_socket_addr_candidates(remaining, &format!("open {label} UDP relay"), |remote| {
                open(remote, mark)
            })
            .await
            .map_err(|err| err.to_string())?;
        self.selected_index = start_index
            + remaining
                .iter()
                .position(|candidate| *candidate == selected)
                .ok_or_else(|| {
                    format!("{label} UDP relay selected an unknown address candidate")
                })?;
        self.socket = Some(Arc::new(socket));
        Ok(())
    }
}

fn response_receive_is_pending(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::TimedOut
    )
}

pub(super) async fn open_marked_tokio_udp_socket(
    remote: SocketAddr,
    mark: u32,
) -> Result<tokio::net::UdpSocket, String> {
    let bind = match remote {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0),
    };
    let socket = UdpSocket::bind(bind).map_err(|err| format!("bind UDP relay socket: {err}"))?;
    if mark != 0 {
        set_socket_mark(socket.as_raw_fd(), mark)
            .map_err(|err| format!("set UDP relay SO_MARK {mark}: {err}"))?;
    }
    apply_resident_udp_socket_buffer_tuning(&socket);
    socket
        .set_nonblocking(true)
        .map_err(|err| format!("set UDP relay socket nonblocking: {err}"))?;
    tokio::net::UdpSocket::from_std(socket)
        .map_err(|err| format!("adopt UDP relay socket into tokio: {err}"))
}

#[cfg(test)]
#[path = "../../../tests/unit/udp/session_executor/datagram.rs"]
mod tests;
