use super::*;

pub(crate) const TLS_RELAY_INITIAL_BYTES: usize = 16 * 1024;

pub(crate) struct TlsDownloadBuffer {
    buffer: dae_resident_transport::RelayReadBuffer,
    limit: usize,
}

impl TlsDownloadBuffer {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            buffer: dae_resident_transport::RelayReadBuffer::new(TLS_RELAY_INITIAL_BYTES),
            limit,
        }
    }

    pub(crate) async fn read(
        &mut self,
        stream: &mut (impl AsyncRead + Unpin),
    ) -> std::io::Result<&[u8]> {
        let read = if self.limit > TLS_RELAY_INITIAL_BYTES {
            self.buffer.read_available(stream).await?
        } else {
            self.buffer.read(stream).await?
        };
        Ok(self.buffer.bytes(read))
    }

    pub(crate) fn grow_after_write(&mut self, read: usize) {
        self.buffer.grow_after_write(read, self.limit);
    }
}

pub(crate) fn tls_relay_buffer_limit() -> usize {
    static LIMIT: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *LIMIT.get_or_init(|| TcpRelayResourceProfile::selected().tcp_relay_buffer_bytes())
}

#[cfg(test)]
#[path = "../tests/unit/tls_download/tests.rs"]
mod tests;
