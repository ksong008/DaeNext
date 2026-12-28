use super::*;
use smallvec::SmallVec;

impl UdpSessionExecutor {
    pub(in crate::udp) fn packet_up_submission(&self) -> String {
        if let Self::VlessXhttpH2(session) | Self::VlessXhttpH3(session) = self
            && let Some((submitted, total)) = session.packet_up_submission()
        {
            return format!("; xHTTP PacketUp submitted {submitted}/{total} bytes");
        }
        String::new()
    }

    pub(in crate::udp) fn use_actor_packet_up(&mut self) {
        if let Self::VlessXhttpH2(session) | Self::VlessXhttpH3(session) = self {
            session.use_actor_packet_up();
        }
    }

    pub(in crate::udp) fn earliest_post_start(&self) -> Option<time::Instant> {
        match self {
            Self::VlessXhttpH2(session) | Self::VlessXhttpH3(session) => {
                session.earliest_post_start()
            }
            _ => None,
        }
    }

    pub(in crate::udp) fn packet_up_post_limit(&self) -> Option<usize> {
        match self {
            Self::VlessXhttpH2(session) | Self::VlessXhttpH3(session) => {
                session.packet_up_post_limit()
            }
            _ => None,
        }
    }

    fn batch_relay(&mut self) -> Option<&mut DatagramRelay> {
        match self {
            Self::ShadowsocksAead(session) => Some(&mut session.relay),
            Self::Shadowsocks2022(session) => Some(&mut session.relay),
            Self::Socks5(session) => Some(&mut session.relay),
            _ => None,
        }
    }
    pub(in crate::udp) fn begin_datagram_batch(&mut self, limit: usize) -> bool {
        if let Self::VlessXhttpH2(session) | Self::VlessXhttpH3(session) = self {
            return session.begin_packet_up_batch(limit);
        }
        self.batch_relay()
            .is_some_and(|relay| relay.begin_batch(limit))
    }
    pub(in crate::udp) async fn flush_datagram_batch(
        &mut self,
        mark: u32,
    ) -> SmallVec<[Result<(), String>; 1]> {
        if let Self::VlessXhttpH2(session) | Self::VlessXhttpH3(session) = self {
            return session.flush_packet_up_batch().await;
        }
        match self.batch_relay() {
            Some(relay) => relay.flush_batch(mark).await,
            None => SmallVec::new(),
        }
    }
}

/// Only allocated by a relay which has actually batched datagrams. Offsets
/// survive Vec growth. No borrowed pointer is retained between writable polls.
#[derive(Default)]
pub(super) struct DatagramBatch {
    bytes: Vec<u8>,
    ends: [usize; 32],
    count: usize,
    small_runs: u8,
    pub(super) last_flush: Option<time::Instant>,
}

impl DatagramBatch {
    pub(super) fn len(&self) -> usize {
        self.count
    }

    fn packet(&self, i: usize) -> &[u8] {
        let start = if i == 0 { 0 } else { self.ends[i - 1] };
        &self.bytes[start..self.ends[i]]
    }

    fn reset(&mut self) {
        const NORMAL: usize = 16 * 1024;
        let used = self.bytes.len();
        self.count = 0;
        self.bytes.clear();
        if self.bytes.capacity() > 256 * 1024 {
            self.bytes = Vec::new();
            self.small_runs = 0;
        } else if self.bytes.capacity() > NORMAL * 2 && used <= NORMAL {
            self.small_runs += 1;
            if self.small_runs >= 8 {
                self.bytes.shrink_to(NORMAL);
                self.small_runs = 0;
            }
        } else {
            self.small_runs = 0;
        }
    }
}

impl DatagramRelay {
    pub(super) fn enqueue(
        &mut self,
        encode: impl FnOnce(&mut Vec<u8>) -> Result<(), String>,
    ) -> Result<(), String> {
        let batch = self.batch.get_or_insert_with(Box::default);
        if batch.len() >= self.batch_limit.min(batch.ends.len()) {
            return Err(format!(
                "UDP outbound batch exceeds {} packets",
                self.batch_limit
            ));
        }
        let start = batch.bytes.len();
        encode(&mut batch.bytes).inspect_err(|_| batch.bytes.truncate(start))?;
        batch.ends[batch.count] = batch.bytes.len();
        batch.count += 1;
        Ok(())
    }

    fn begin_batch(&mut self, limit: usize) -> bool {
        // The syscall adapter has fixed 32-slot arrays. Profile limits may be
        // smaller, and scalar diagnostic builds must bypass batching entirely.
        let limit = limit.clamp(1, 32);
        if limit == 1 || cfg!(feature = "test-scalar-udp-send") {
            return false;
        }
        self.batch_limit = limit;
        if let Some(batch) = &mut self.batch
            && batch.len() != 0
        {
            batch.reset();
        }
        true
    }

    async fn flush_batch(&mut self, mark: u32) -> SmallVec<[Result<(), String>; 1]> {
        self.batch_limit = 0;
        let Some(mut batch) = self.batch.take() else {
            return SmallVec::new();
        };
        let mut results = SmallVec::with_capacity(batch.len());
        while results.len() < batch.len() {
            let start = results.len();
            if batch.len() - start == 1 || cfg!(feature = "test-scalar-udp-send") {
                results.push(self.send_batch_packet(batch.packet(start), mark).await);
                continue;
            }
            let remote = self.remote_candidates.get(self.selected_index).copied();
            let sent = match (&self.socket, remote) {
                (Some(socket), Some(remote)) => {
                    socket
                        .async_io(tokio::io::Interest::WRITABLE, || {
                            try_sendmmsg_by(socket.as_raw_fd(), batch.len() - start, |i| {
                                UdpSendMessage {
                                    payload: batch.packet(start + i),
                                    peer: Some(remote),
                                }
                            })
                        })
                        .await
                }
                _ => Err(std::io::Error::other("UDP outbound batch has no socket")),
            };
            match sent {
                Ok(count) if count > 0 => results.extend((0..count).map(|_| Ok(()))),
                // Only the unaccepted suffix falls back to normal candidate
                // failover. A successful sendmmsg prefix is never replayed.
                _ => {
                    for i in start..batch.len() {
                        results.push(self.send_batch_packet(batch.packet(i), mark).await);
                    }
                }
            }
        }
        batch.reset();
        batch.last_flush = Some(time::Instant::now());
        self.batch = Some(batch);
        results
    }

    async fn send_batch_packet(&mut self, packet: &[u8], mark: u32) -> Result<(), String> {
        if self.socket.is_none() {
            self.open_candidates(self.remote_candidates.clone(), mark, "batched proxy")
                .await?;
        }
        self.send_packet(packet, mark, "batched proxy").await
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/udp/session_executor/datagram_batch.rs"]
mod tests;
