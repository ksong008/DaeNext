use super::*;
use std::collections::HashMap;
use std::io;
use std::os::fd::AsRawFd;

pub(super) struct UdpReplySocketCache {
    capacity: usize,
    tick: u64,
    entries: HashMap<SocketAddr, UdpReplySocketEntry>,
}

struct UdpReplySocketEntry {
    socket: Arc<tokio::net::UdpSocket>,
    last_used: u64,
    last_used_at: time::Instant,
}

impl UdpReplySocketCache {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            capacity,
            tick: 0,
            entries: HashMap::new(),
        }
    }

    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(super) fn get(&mut self, original_dst: SocketAddr) -> Option<Arc<tokio::net::UdpSocket>> {
        self.tick = self.tick.wrapping_add(1);
        let entry = self.entries.get_mut(&original_dst)?;
        entry.last_used = self.tick;
        entry.last_used_at = time::Instant::now();
        Some(Arc::clone(&entry.socket))
    }

    fn insert(
        &mut self,
        original_dst: SocketAddr,
        socket: Arc<tokio::net::UdpSocket>,
    ) -> Arc<tokio::net::UdpSocket> {
        self.tick = self.tick.wrapping_add(1);
        if let Some(entry) = self.entries.get_mut(&original_dst) {
            entry.last_used = self.tick;
            entry.last_used_at = time::Instant::now();
            return Arc::clone(&entry.socket);
        }
        if self.entries.len() >= self.capacity {
            self.evict_oldest();
        }
        self.entries.insert(
            original_dst,
            UdpReplySocketEntry {
                socket: Arc::clone(&socket),
                last_used: self.tick,
                last_used_at: time::Instant::now(),
            },
        );
        socket
    }

    fn remove(&mut self, original_dst: SocketAddr) {
        self.entries.remove(&original_dst);
    }

    fn evict_oldest(&mut self) {
        let Some(oldest) = self
            .entries
            .iter()
            .min_by_key(|(_, entry)| entry.last_used)
            .map(|(addr, _)| *addr)
        else {
            return;
        };
        self.entries.remove(&oldest);
    }

    pub(super) fn evict_idle(&mut self, now: time::Instant, idle_timeout: Duration) -> usize {
        let before = self.entries.len();
        self.entries
            .retain(|_, entry| now.saturating_duration_since(entry.last_used_at) < idle_timeout);
        before.saturating_sub(self.entries.len())
    }
}

pub(super) async fn send_udp_reply(
    cache: &mut UdpReplySocketCache,
    metrics: &ResidentDataplaneMetrics,
    request: &UdpReplyRequest,
) -> Result<(), UdpReplyError> {
    if time::Instant::now() >= request.deadline {
        return Err(UdpReplyError::ResponseTimedOut);
    }
    let socket = reply_socket(cache, request.original_dst)?;
    match time::timeout_at(
        request.deadline,
        send_udp_reply_when_writable(&socket, request.peer, &request.payload, metrics),
    )
    .await
    {
        Ok(Ok(())) => {
            metrics.udp_reply_sent();
            return Ok(());
        }
        Err(_) => return Err(UdpReplyError::ResponseTimedOut),
        Ok(Err(err)) if err.kind() == io::ErrorKind::WouldBlock => {
            return Err(UdpReplyError::ResponseTimedOut);
        }
        Ok(Err(_)) => {}
    }

    cache.remove(request.original_dst);
    metrics.udp_reply_socket_recreated();
    let socket = reply_socket(cache, request.original_dst)?;
    match time::timeout_at(
        request.deadline,
        send_udp_reply_when_writable(&socket, request.peer, &request.payload, metrics),
    )
    .await
    {
        Ok(Ok(())) => {
            metrics.udp_reply_sent();
            Ok(())
        }
        Ok(Err(err)) => Err(UdpReplyError::Socket(format!(
            "send transparent UDP reply after socket recreation: {err}"
        ))),
        Err(_) => Err(UdpReplyError::ResponseTimedOut),
    }
}

pub(super) async fn send_udp_reply_batch(
    cache: &mut UdpReplySocketCache,
    metrics: &ResidentDataplaneMetrics,
    requests: &[UdpReplyRequest],
    results: &mut Vec<Result<(), UdpReplyError>>,
) {
    // The actor caps batches at 32. Walk only unclaimed indices, preserving
    // the order within each socket even for interleaved destinations.
    debug_assert!(requests.len() <= 32);
    results.clear();
    results.resize_with(requests.len(), || Err(UdpReplyError::ResponseTimedOut));
    let mut pending = (1_u64 << requests.len()) - 1;
    let mut slots = [0_u8; 32];
    while pending != 0 {
        let original_dst = requests[pending.trailing_zeros() as usize].original_dst;
        let mut candidates = pending;
        let mut count = 0;
        let now = time::Instant::now();
        while candidates != 0 {
            let index = candidates.trailing_zeros() as usize;
            candidates &= candidates - 1;
            let request = &requests[index];
            if request.original_dst == original_dst {
                pending &= !(1_u64 << index);
                if request.deadline > now {
                    slots[count] = index as u8;
                    count += 1;
                }
            }
        }
        if count == 0 {
            continue;
        }
        let indices = &slots[..count];
        if indices.len() == 1 {
            let index = indices[0] as usize;
            results[index] = send_udp_reply(cache, metrics, &requests[index]).await;
            continue;
        }
        let socket = match reply_socket(cache, original_dst) {
            Ok(socket) => socket,
            Err(err) => {
                let error = err.to_string();
                for &index in indices {
                    results[index as usize] = Err(UdpReplyError::Socket(error.clone()));
                }
                continue;
            }
        };
        let Some(earliest_deadline) = indices
            .iter()
            .map(|index| requests[*index as usize].deadline)
            .min()
        else {
            continue;
        };
        let sent = match time::timeout_at(earliest_deadline, socket.writable()).await {
            Ok(Ok(())) if time::Instant::now() < earliest_deadline => {
                metrics.udp_reply_send_syscall(indices.len());
                match try_sendmmsg_by(socket.as_raw_fd(), indices.len(), |i| {
                    let request = &requests[indices[i] as usize];
                    UdpSendMessage {
                        payload: &request.payload,
                        peer: Some(request.peer),
                    }
                }) {
                    Ok(sent) => sent,
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        metrics.udp_reply_send_would_block();
                        0
                    }
                    Err(_) => {
                        cache.remove(original_dst);
                        metrics.udp_reply_socket_recreated();
                        0
                    }
                }
            }
            _ => 0,
        };
        if sent != 0 {
            metrics.udp_reply_sent_count(sent);
            for &index in &indices[..sent] {
                results[index as usize] = Ok(());
            }
        }
        if sent < indices.len() {
            if sent != 0 {
                metrics.udp_reply_partial_failure();
            }
            for &index in &indices[sent..] {
                let index = index as usize;
                results[index] = send_udp_reply(cache, metrics, &requests[index]).await;
            }
        }
    }
}

fn reply_socket(
    cache: &mut UdpReplySocketCache,
    original_dst: SocketAddr,
) -> Result<Arc<tokio::net::UdpSocket>, UdpReplyError> {
    if let Some(socket) = cache.get(original_dst) {
        return Ok(socket);
    }
    let socket = open_transparent_udp_socket_bound_in_netns(PRODUCTION_NETNS, original_dst)
        .map_err(|err| {
            UdpReplyError::Socket(format!("open transparent UDP reply socket: {err}"))
        })?;
    apply_resident_udp_socket_buffer_tuning(&socket);
    socket.set_nonblocking(true).map_err(|err| {
        UdpReplyError::Socket(format!(
            "set transparent UDP reply socket nonblocking: {err}"
        ))
    })?;
    let socket = tokio::net::UdpSocket::from_std(socket).map_err(|err| {
        UdpReplyError::Socket(format!("register transparent UDP reply socket: {err}"))
    })?;
    Ok(cache.insert(original_dst, Arc::new(socket)))
}

async fn send_udp_reply_when_writable(
    socket: &tokio::net::UdpSocket,
    peer: SocketAddr,
    payload: &[u8],
    metrics: &ResidentDataplaneMetrics,
) -> io::Result<()> {
    loop {
        socket.writable().await?;
        metrics.udp_reply_send_syscall(1);
        match socket.try_send_to(payload, peer) {
            Ok(written) if written == payload.len() => return Ok(()),
            Ok(written) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    format!(
                        "partial UDP reply write: wrote {written} of {} bytes",
                        payload.len()
                    ),
                ));
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                metrics.udp_reply_send_would_block();
            }
            Err(err) => return Err(err),
        }
    }
}

#[cfg(test)]
#[path = "../../../../tests/unit/udp/reply/actor/socket.rs"]
mod tests;
