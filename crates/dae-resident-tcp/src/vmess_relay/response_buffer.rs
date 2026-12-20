use super::*;

const RESIDENT_VMESS_RESPONSE_BUFFER_LIMIT: usize = 128 * 1024;

pub struct VmessAeadResponseBuffer {
    request: dae_outbound_stream::vmess::VMessAeadTcpRequest,
    reader: Option<dae_outbound_stream::vmess::VMessAeadTcpResponseReader>,
    bytes: Vec<u8>,
    offset: usize,
}

impl VmessAeadResponseBuffer {
    pub fn new(request: dae_outbound_stream::vmess::VMessAeadTcpRequest) -> Self {
        Self {
            request,
            reader: None,
            bytes: Vec::new(),
            offset: 0,
        }
    }

    pub fn response_header_received(&self) -> bool {
        self.reader.is_some()
    }

    pub(super) fn finish(&self, label: &str) -> Result<(), String> {
        if !self.response_header_received() {
            return Err(format!("{label} closed before the response header"));
        }
        if self.offset != self.bytes.len()
            || self
                .reader
                .as_ref()
                .is_some_and(|reader| reader.has_pending_chunk())
        {
            return Err(format!("{label} closed with an incomplete response chunk"));
        }
        Ok(())
    }

    pub fn extend_from_slice(&mut self, input: &[u8]) -> Result<(), String> {
        self.compact_if_worthwhile();
        let buffered = self
            .bytes
            .len()
            .saturating_sub(self.offset)
            .saturating_add(input.len());
        if buffered > RESIDENT_VMESS_RESPONSE_BUFFER_LIMIT {
            return Err(format!(
                "VMess response buffer exceeded {} bytes",
                RESIDENT_VMESS_RESPONSE_BUFFER_LIMIT
            ));
        }
        self.bytes.extend_from_slice(input);
        if self.reader.is_none() {
            debug_assert_eq!(self.offset, 0);
            self.reader = aead_tcp_response_reader_from_buffer(&mut self.bytes, &self.request)
                .map_err(|err| format!("decode VMess AEAD response header: {err}"))?;
        }
        Ok(())
    }

    pub fn next_chunk(&mut self) -> Result<Option<&[u8]>, String> {
        let Some(reader) = self.reader.as_mut() else {
            return Ok(None);
        };
        reader
            .try_read_chunk_in_place_from_buffer(&mut self.bytes, &mut self.offset)
            .map_err(|err| format!("decode VMess AEAD response chunk: {err}"))
    }

    fn compact_if_worthwhile(&mut self) {
        if self.offset == 0 {
            return;
        }
        if self.offset >= self.bytes.len() {
            self.bytes.clear();
            self.offset = 0;
            return;
        }
        if self.offset >= 8 * 1024 && self.offset * 2 >= self.bytes.len() {
            let remaining = self.bytes.len() - self.offset;
            self.bytes.copy_within(self.offset.., 0);
            self.bytes.truncate(remaining);
            self.offset = 0;
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/vmess_relay/response_buffer/tests.rs"]
mod tests;
