use super::*;

pub fn read_client_initial_from_stream(
    stream: &mut TcpStream,
    cipher: &str,
    password: &str,
) -> Result<(Socks5Address, Vec<u8>), OutboundError> {
    let spec = cipher_spec(cipher)?;
    let mut salt = vec![0_u8; spec.salt_len];
    stream
        .read_exact(&mut salt)
        .map_err(|err| OutboundError::BadShadowsocks(err.to_string()))?;
    let mut decoder = AeadStreamCodec::new(cipher, password, &salt)?;
    let plain = read_encrypted_chunk(stream, &mut decoder)?;
    let (target, consumed) = Socks5Address::decode(&plain)?;
    Ok((target, plain[consumed..].to_vec()))
}

pub fn read_encrypted_chunk_from_stream<S>(
    stream: &mut S,
    decoder: &mut AeadStreamCodec,
) -> Result<Vec<u8>, OutboundError>
where
    S: Read,
{
    read_encrypted_chunk(stream, decoder)
}

pub async fn read_encrypted_chunk_from_async_stream<S>(
    stream: &mut S,
    decoder: &mut AeadStreamCodec,
) -> Result<Vec<u8>, OutboundError>
where
    S: AsyncRead + Unpin,
{
    let mut encrypted_len = [0_u8; 2 + TAG_LEN];
    stream
        .read_exact(&mut encrypted_len)
        .await
        .map_err(|err| OutboundError::BadShadowsocks(err.to_string()))?;
    let len_plain = decoder.decrypt_next(&encrypted_len)?;
    if len_plain.len() != 2 {
        return Err(OutboundError::BadShadowsocks(
            "bad decrypted chunk length".to_owned(),
        ));
    }
    let payload_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
    let payload_len = checked_chunk_len(payload_len)?;
    let mut encrypted_payload = vec![0_u8; payload_len + TAG_LEN];
    stream
        .read_exact(&mut encrypted_payload)
        .await
        .map_err(|err| OutboundError::BadShadowsocks(err.to_string()))?;
    decoder.decrypt_next(&encrypted_payload)
}

pub async fn read_encrypted_chunk_in_place_from_async_stream<S>(
    stream: &mut S,
    decoder: &mut AeadStreamCodec,
    buffer: &mut [u8; SHADOWSOCKS_AEAD_TCP_DOWNLOAD_BUFFER_SIZE],
) -> Result<usize, OutboundError>
where
    S: AsyncRead + Unpin,
{
    let mut encrypted_len = [0_u8; 2 + TAG_LEN];
    stream
        .read_exact(&mut encrypted_len)
        .await
        .map_err(|err| OutboundError::BadShadowsocks(err.to_string()))?;
    let len_plain = decoder.decrypt_next_in_place(&mut encrypted_len)?;
    if len_plain != 2 {
        return Err(OutboundError::BadShadowsocks(
            "bad decrypted chunk length".to_owned(),
        ));
    }
    let payload_len = u16::from_be_bytes([encrypted_len[0], encrypted_len[1]]) as usize;
    let payload_len = checked_chunk_len(payload_len)?;
    stream
        .read_exact(&mut buffer[..payload_len + TAG_LEN])
        .await
        .map_err(|err| OutboundError::BadShadowsocks(err.to_string()))?;
    let plain_len = decoder.decrypt_next_in_place(&mut buffer[..payload_len + TAG_LEN])?;
    if plain_len != payload_len {
        return Err(OutboundError::BadShadowsocks(
            "bad decrypted chunk payload length".to_owned(),
        ));
    }
    Ok(plain_len)
}

impl Default for AeadStreamFrameReader {
    fn default() -> Self {
        Self::new()
    }
}

impl AeadStreamFrameReader {
    pub fn new() -> Self {
        Self {
            wire: vec![0_u8; SHADOWSOCKS_AEAD_TCP_UPLOAD_BUFFER_SIZE],
            start: 0,
            end: 0,
            pending_payload_len: None,
            plaintext_start: 0,
            plaintext_len: 0,
            plaintext_frames: 0,
        }
    }

    pub async fn read_batch<S>(
        &mut self,
        stream: &mut S,
        decoder: &mut AeadStreamCodec,
    ) -> Result<usize, OutboundError>
    where
        S: AsyncRead + Unpin,
    {
        if self.plaintext_frames != 0 {
            return Err(OutboundError::BadShadowsocks(
                "previous Shadowsocks AEAD plaintext was not consumed".to_owned(),
            ));
        }
        self.plaintext_start = self.start;
        self.plaintext_len = 0;
        let mut attempted_ready_fill = false;
        loop {
            if self.pending_payload_len.is_none() && self.available() < 2 + TAG_LEN {
                if self.plaintext_frames != 0 {
                    if !attempted_ready_fill {
                        attempted_ready_fill = true;
                        if self.try_fill_ready(stream).await? {
                            continue;
                        }
                    }
                    return Ok(self.plaintext_len);
                }
                self.fill(stream).await?;
                continue;
            }

            if self.pending_payload_len.is_none() {
                let length_end = self.start + 2 + TAG_LEN;
                let length_plain_len =
                    decoder.decrypt_next_in_place(&mut self.wire[self.start..length_end])?;
                if length_plain_len != 2 {
                    return Err(OutboundError::BadShadowsocks(
                        "bad decrypted chunk length".to_owned(),
                    ));
                }
                let payload_len =
                    u16::from_be_bytes([self.wire[self.start], self.wire[self.start + 1]]) as usize;
                self.start += 2 + TAG_LEN;
                if payload_len > MAX_CHUNK_LEN {
                    return Err(OutboundError::BadShadowsocks(format!(
                        "chunk too large: {payload_len}"
                    )));
                }
                self.pending_payload_len = Some(payload_len);
            }

            if let Some(payload_len) = self.pending_payload_len {
                let payload_wire_len = payload_len + TAG_LEN;
                if self.available() < payload_wire_len {
                    if self.plaintext_frames != 0 {
                        if !attempted_ready_fill {
                            attempted_ready_fill = true;
                            if self.try_fill_ready(stream).await? {
                                continue;
                            }
                        }
                        return Ok(self.plaintext_len);
                    }
                    self.fill(stream).await?;
                    continue;
                }

                let payload_start = self.start;
                let payload_end = payload_start + payload_wire_len;
                let plain_len =
                    decoder.decrypt_next_in_place(&mut self.wire[payload_start..payload_end])?;
                if plain_len != payload_len {
                    return Err(OutboundError::BadShadowsocks(
                        "bad decrypted chunk payload length".to_owned(),
                    ));
                }
                let plaintext_end = self.plaintext_start + self.plaintext_len;
                self.wire
                    .copy_within(payload_start..payload_start + plain_len, plaintext_end);
                self.plaintext_len += plain_len;
                self.plaintext_frames += 1;
                self.start += payload_wire_len;
                self.pending_payload_len = None;
                if self.plaintext_frames == SHADOWSOCKS_AEAD_TCP_BATCH_FRAMES {
                    return Ok(self.plaintext_len);
                }
            }
        }
    }

    pub fn plaintext(&self) -> &[u8] {
        assert_ne!(
            self.plaintext_frames, 0,
            "Shadowsocks AEAD plaintext is not ready"
        );
        &self.wire[self.plaintext_start..self.plaintext_start + self.plaintext_len]
    }

    pub fn consume_plaintext(&mut self) {
        assert_ne!(
            self.plaintext_frames, 0,
            "Shadowsocks AEAD plaintext is not ready"
        );
        self.plaintext_len = 0;
        self.plaintext_frames = 0;
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
        }
    }

    fn available(&self) -> usize {
        self.end - self.start
    }

    fn grow_full_buffer(&mut self) {
        if self.end == self.wire.len()
            && self.wire.len() < SHADOWSOCKS_AEAD_TCP_WIRE_READ_BUFFER_SIZE
        {
            self.wire
                .resize(SHADOWSOCKS_AEAD_TCP_WIRE_READ_BUFFER_SIZE, 0);
        }
    }

    async fn fill<S>(&mut self, stream: &mut S) -> Result<(), OutboundError>
    where
        S: AsyncRead + Unpin,
    {
        self.grow_full_buffer();
        if self.end == self.wire.len() && self.start != 0 {
            self.wire.copy_within(self.start..self.end, 0);
            self.end -= self.start;
            self.start = 0;
            self.plaintext_start = 0;
        }
        if self.end == self.wire.len() {
            return Err(OutboundError::BadShadowsocks(
                "Shadowsocks AEAD wire read buffer exhausted".to_owned(),
            ));
        }
        let read = stream
            .read(&mut self.wire[self.end..])
            .await
            .map_err(|err| OutboundError::BadShadowsocks(err.to_string()))?;
        if read == 0 {
            return Err(OutboundError::BadShadowsocks(
                "failed to fill whole buffer while reading Shadowsocks AEAD frame".to_owned(),
            ));
        }
        self.end += read;
        Ok(())
    }

    async fn try_fill_ready<S>(&mut self, stream: &mut S) -> Result<bool, OutboundError>
    where
        S: AsyncRead + Unpin,
    {
        self.grow_full_buffer();
        if self.end == self.wire.len() {
            return Ok(false);
        }
        let mut buffer = ReadBuf::new(&mut self.wire[self.end..]);
        let result =
            poll_fn(|cx| Poll::Ready(Pin::new(&mut *stream).poll_read(cx, &mut buffer))).await;
        match result {
            Poll::Pending => return Ok(false),
            Poll::Ready(result) => {
                result.map_err(|err| OutboundError::BadShadowsocks(err.to_string()))?;
            }
        }
        let read = buffer.filled().len();
        if read == 0 {
            return Ok(false);
        }
        self.end += read;
        Ok(true)
    }
}
