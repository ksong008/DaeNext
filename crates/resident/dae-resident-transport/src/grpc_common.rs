use super::*;

mod open_stream;
pub use self::open_stream::*;

pub fn grpc_authority(proxy: &ResidentProxyPlan) -> String {
    if proxy.stream_host.is_empty() {
        proxy.server_name.clone()
    } else {
        proxy.stream_host.clone()
    }
}

pub fn grpc_request_path(service_name: &str, mode: GrpcMode) -> String {
    dae_outbound_stream::shared_transport::grpc_request_path(service_name, mode)
}

pub fn grpc_h2_request(proxy: &ResidentProxyPlan) -> Result<http::Request<()>, String> {
    let authority = grpc_authority(proxy);
    let scheme = if proxy.tls == "none" { "http" } else { "https" };
    let uri = format!(
        "{scheme}://{}{}",
        authority,
        grpc_request_path(&proxy.stream_path, proxy.grpc_mode)
    );
    http::Request::builder()
        .method(http::Method::POST)
        .version(http::Version::HTTP_2)
        .uri(uri)
        .header(http::header::CONTENT_TYPE, GRPC_CONTENT_TYPE_APPLICATION)
        .header(GRPC_TE_HEADER, GRPC_TE_TRAILERS)
        .header(GRPC_ENCODING_HEADER, GRPC_IDENTITY_ENCODING)
        .header(GRPC_ACCEPT_ENCODING_HEADER, GRPC_IDENTITY_ENCODING)
        .header(http::header::USER_AGENT, "dae-rust-native-resident")
        .body(())
        .map_err(|err| format!("build gRPC HTTP/2 request: {err}"))
}

pub async fn send_grpc_hunk(
    send_stream: &mut h2::SendStream<Bytes>,
    payload: &[u8],
    end_stream: bool,
) -> Result<(), String> {
    send_grpc_data(send_stream, payload, end_stream, GrpcMode::Gun).await
}

pub async fn send_grpc_data(
    send_stream: &mut h2::SendStream<Bytes>,
    payload: &[u8],
    end_stream: bool,
    mode: GrpcMode,
) -> Result<(), String> {
    // A single Hunk has the same wire shape in Gun and Multi modes.
    let _ = mode;
    let mut buffer = PooledBuffer::with_capacity(GRPC_HUNK_IN_PLACE_PREFIX_BYTES + payload.len());
    buffer.resize(GRPC_HUNK_IN_PLACE_PREFIX_BYTES, 0);
    buffer.extend_from_slice(payload);
    let hunk = grpc_hunk_from_prefixed_payload(buffer, GRPC_HUNK_IN_PLACE_PREFIX_BYTES)?;
    send_h2_data(send_stream, hunk, end_stream).await
}

pub const GRPC_HUNK_IN_PLACE_PREFIX_BYTES: usize = 16;

pub fn grpc_hunk_from_prefixed_payload<B: AsRef<[u8]> + AsMut<[u8]> + Send + 'static>(
    mut buffer: B,
    payload_start: usize,
) -> Result<Bytes, String> {
    let buffer_slice = buffer.as_mut();
    if payload_start > buffer_slice.len() {
        return Err("gRPC payload start exceeds owned buffer".to_owned());
    }
    let payload_len = buffer_slice.len() - payload_start;
    let mut encoded_len = [0_u8; 10];
    let encoded_len_bytes = encode_grpc_varint(payload_len as u64, &mut encoded_len);
    let message_header_len = 1 + encoded_len_bytes;
    let message_start = payload_start
        .checked_sub(message_header_len)
        .ok_or_else(|| "gRPC owned buffer has no protobuf prefix room".to_owned())?;
    let message_len = message_header_len
        .checked_add(payload_len)
        .ok_or_else(|| "gRPC message length overflow".to_owned())?;
    let message_len = u32::try_from(message_len)
        .map_err(|_| "gRPC message length exceeds the HTTP/2 frame contract".to_owned())?;
    let frame_start = message_start
        .checked_sub(5)
        .ok_or_else(|| "gRPC owned buffer has no frame prefix room".to_owned())?;

    buffer_slice[message_start] = 0x0a;
    buffer_slice[message_start + 1..message_start + message_header_len]
        .copy_from_slice(&encoded_len[..encoded_len_bytes]);
    buffer_slice[frame_start] = 0;
    buffer_slice[frame_start + 1..frame_start + 5].copy_from_slice(&message_len.to_be_bytes());
    let end = buffer_slice.len();
    Ok(Bytes::from_owner(buffer).slice(frame_start..end))
}

fn encode_grpc_varint(mut value: u64, output: &mut [u8; 10]) -> usize {
    let mut written = 0;
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        output[written] = byte;
        written += 1;
        if value == 0 {
            return written;
        }
    }
}

pub async fn send_h2_data(
    send_stream: &mut h2::SendStream<Bytes>,
    data: Bytes,
    end_stream: bool,
) -> Result<(), String> {
    send_h2_data_with_context(send_stream, data, end_stream, "gRPC HTTP/2").await
}

pub async fn send_h2_data_with_context(
    send_stream: &mut h2::SendStream<Bytes>,
    mut data: Bytes,
    end_stream: bool,
    context: &str,
) -> Result<(), String> {
    if data.is_empty() {
        return send_stream
            .send_data(data, end_stream)
            .map_err(|err| format!("send {context} data: {err}"));
    }

    while !data.is_empty() {
        while send_stream.capacity() == 0 {
            send_stream.reserve_capacity(data.len());
            let Some(capacity) = time::timeout(
                RESIDENT_CONNECT_TIMEOUT,
                poll_fn(|cx| send_stream.poll_capacity(cx)),
            )
            .await
            .map_err(|_| format!("{context} send capacity wait timeout"))?
            else {
                return Err(format!(
                    "{context} send stream closed before capacity became available"
                ));
            };
            capacity.map_err(|err| format!("reserve {context} send capacity: {err}"))?;
        }

        let chunk_len = send_stream.capacity().min(data.len());
        let chunk = data.split_to(chunk_len);
        let chunk_ends_stream = end_stream && data.is_empty();
        send_stream
            .send_data(chunk, chunk_ends_stream)
            .map_err(|err| format!("send {context} data: {err}"))?;
    }

    Ok(())
}

pub struct GrpcHunkReadBuffer {
    bytes: Vec<u8>,
    offset: usize,
    mode: GrpcMode,
    // MultiHunk fields borrow this frame until the last field is consumed.
    pending: VecDeque<std::range::Range<usize>>,
    idle: crate::relay_read_buffer::RelayIdleTimer,
}

impl Default for GrpcHunkReadBuffer {
    fn default() -> Self {
        Self::with_mode(GrpcMode::Gun)
    }
}

impl GrpcHunkReadBuffer {
    pub fn with_mode(mode: GrpcMode) -> Self {
        Self {
            bytes: Vec::new(),
            offset: 0,
            mode,
            pending: VecDeque::new(),
            idle: crate::relay_read_buffer::RelayIdleTimer::default(),
        }
    }

    pub async fn read_data(
        &mut self,
        response: &mut GrpcH2Response,
    ) -> Result<Option<Bytes>, String> {
        let mut read = std::pin::pin!(response.next_data());
        self.idle.reset();
        poll_fn(|cx| {
            use std::future::Future;

            let result = read.as_mut().poll(cx);
            if result.is_pending()
                && self.is_empty()
                && (self.bytes.capacity() != 0 || self.pending.capacity() != 0)
                && self.idle.elapsed(cx)
            {
                self.pending = VecDeque::new();
                self.bytes = Vec::new();
                self.offset = 0;
            }
            result
        })
        .await
    }

    pub fn extend_from_slice(&mut self, data: &[u8]) {
        self.compact_if_worthwhile();
        self.bytes.extend_from_slice(data);
    }

    pub fn is_empty(&self) -> bool {
        self.as_slice().is_empty() && self.pending.is_empty()
    }

    pub fn pop_payload(&mut self) -> Result<Option<Vec<u8>>, String> {
        self.next_payload()
            .map(|payload| payload.map(<[u8]>::to_vec))
    }

    pub fn next_payload(&mut self) -> Result<Option<&[u8]>, String> {
        if let Some(range) = self.pending.pop_front() {
            return Ok(Some(&self.bytes[range]));
        }
        let Some((message_start, message_len, consumed)) = (|| {
            let buffer = self.as_slice();
            if buffer.len() < 5 {
                return Ok(None);
            }
            if buffer[0] != 0 {
                return Err("compressed gRPC hunk is not admitted by resident relay".to_owned());
            }
            let len = u32::from_be_bytes([buffer[1], buffer[2], buffer[3], buffer[4]]) as usize;
            if len > RESIDENT_WEBSOCKET_MAX_MESSAGE_BYTES {
                return Err(format!(
                    "gRPC hunk exceeds {} bytes",
                    RESIDENT_WEBSOCKET_MAX_MESSAGE_BYTES
                ));
            }
            if buffer.len() < 5 + len {
                return Ok(None);
            }
            Ok(Some((self.offset + 5, len, 5 + len)))
        })()?
        else {
            return Ok(None);
        };
        let message = &self.bytes[message_start..message_start + message_len];
        let payload = match self.mode {
            GrpcMode::Gun => grpc_hunk_payload_ref(message)
                .map_err(|err| format!("decode gRPC Hunk protobuf payload: {err}"))?,
            GrpcMode::Multi => {
                let mut fields = grpc_multi_hunk_payloads(message)
                    .map_err(|err| format!("decode gRPC MultiHunk protobuf payloads: {err}"))?
                    .into_iter();
                let first = fields.next().unwrap_or_default();
                for field in fields {
                    let range = self
                        .bytes
                        .subslice_range(field)
                        .ok_or_else(|| "MultiHunk field outside gRPC frame".to_owned())?;
                    self.pending.push_back(range);
                }
                first
            }
        };
        self.offset += consumed;
        Ok(Some(payload))
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes[self.offset..]
    }

    fn compact_if_worthwhile(&mut self) {
        if self.offset == 0 || !self.pending.is_empty() {
            return;
        }
        if self.offset >= self.bytes.len() {
            self.bytes.clear();
            self.offset = 0;
            return;
        }
        if self.offset >= 8192 && self.offset * 2 >= self.bytes.len() {
            self.bytes.drain(..self.offset);
            self.offset = 0;
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/grpc_common.rs"]
mod tests;
