use std::io::IoSlice;

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const DNS_TCP_FRAME_READ_CHUNK_SIZE: usize = 32 * 1024;

#[derive(Default)]
pub struct DnsTcpFrameReader {
    buffered: BytesMut,
}

impl DnsTcpFrameReader {
    pub async fn read_frame<S>(&mut self, stream: &mut S) -> Result<Option<Vec<u8>>, String>
    where
        S: AsyncRead + Unpin,
    {
        loop {
            if self.buffered.len() >= 2 {
                let len = u16::from_be_bytes([self.buffered[0], self.buffered[1]]) as usize;
                if len == 0 {
                    return Err("DNS TCP frame has empty payload".to_owned());
                }
                let frame_len = 2 + len;
                if self.buffered.len() >= frame_len {
                    let frame = self.buffered.split_to(frame_len);
                    return Ok(Some(frame[2..].to_vec()));
                }
            }

            let read_limit = if self.buffered.len() < 2 {
                DNS_TCP_FRAME_READ_CHUNK_SIZE
            } else {
                let len = u16::from_be_bytes([self.buffered[0], self.buffered[1]]) as usize;
                (2 + len).saturating_sub(self.buffered.len())
            };
            self.buffered.reserve(read_limit.max(1));
            let mut limited = stream.take(read_limit.max(1) as u64);
            let read = limited
                .read_buf(&mut self.buffered)
                .await
                .map_err(|err| format!("read DNS TCP frame: {err}"))?;
            if read != 0 {
                continue;
            }
            if self.buffered.is_empty() {
                return Ok(None);
            }
            return Err("read DNS TCP frame: early eof".to_owned());
        }
    }
}

pub async fn read_dns_tcp_payload_async<S>(stream: &mut S) -> Result<Option<Vec<u8>>, String>
where
    S: AsyncRead + Unpin,
{
    DnsTcpFrameReader::default().read_frame(stream).await
}

pub async fn write_dns_tcp_payload_async<S>(stream: &mut S, payload: &[u8]) -> Result<(), String>
where
    S: AsyncWrite + Unpin,
{
    let len = u16::try_from(payload.len())
        .map_err(|_| format!("DNS TCP response exceeds frame limit: {}", payload.len()))?;
    let length = len.to_be_bytes();
    if stream.is_write_vectored() {
        let slices = [IoSlice::new(&length), IoSlice::new(payload)];
        let written = stream
            .write_vectored(&slices)
            .await
            .map_err(|err| format!("write DNS TCP response frame: {err}"))?;
        if written == 0 {
            return Err("write DNS TCP response frame returned zero bytes".to_owned());
        }
        let frame_len = length.len().saturating_add(payload.len());
        if written < length.len() {
            stream
                .write_all(&length[written..])
                .await
                .map_err(|err| format!("write DNS TCP response length remainder: {err}"))?;
            stream
                .write_all(payload)
                .await
                .map_err(|err| format!("write DNS TCP response payload: {err}"))?;
        } else if written < frame_len {
            stream
                .write_all(&payload[written - length.len()..])
                .await
                .map_err(|err| format!("write DNS TCP response payload remainder: {err}"))?;
        }
    } else {
        let mut frame = Vec::with_capacity(length.len().saturating_add(payload.len()));
        frame.extend_from_slice(&length);
        frame.extend_from_slice(payload);
        stream
            .write_all(&frame)
            .await
            .map_err(|err| format!("write DNS TCP response frame: {err}"))?;
    }
    stream
        .flush()
        .await
        .map_err(|err| format!("flush DNS TCP response: {err}"))
}

#[cfg(test)]
#[path = "../tests/unit/dns_tcp_wire/tests.rs"]
mod tests;
