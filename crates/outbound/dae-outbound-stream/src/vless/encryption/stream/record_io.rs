use super::*;

#[derive(Debug)]
pub(super) enum ReadState {
    ServerRandom {
        buffer: [u8; 16],
        filled: usize,
    },
    PeerPadding {
        buffer: Vec<u8>,
        filled: usize,
    },
    Header {
        buffer: [u8; RECORD_HEADER_LEN],
        filled: usize,
    },
    Body {
        header: [u8; RECORD_HEADER_LEN],
        buffer: Vec<u8>,
        filled: usize,
    },
    Eof,
}

impl<S> VlessEncryptedStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_record_buffer_idle(&mut self, cx: &mut Context<'_>) {
        let read_drained = self.read_plain_offset >= self.read_plain.len();
        let write_drained = self.pending_offset >= self.pending_write.len();
        if !(read_drained && self.read_plain.capacity() != 0
            || write_drained && self.pending_write.capacity() != 0)
        {
            self.waiting_on_record = false;
            return;
        }
        if !self.waiting_on_record {
            let deadline = tokio::time::Instant::now() + RECORD_BUFFER_IDLE_TIMEOUT;
            match self.record_buffer_idle.as_mut() {
                Some(timer) => timer.as_mut().reset(deadline),
                None => {
                    self.record_buffer_idle = Some(Box::pin(tokio::time::sleep_until(deadline)))
                }
            }
            self.waiting_on_record = true;
        }
        if self
            .record_buffer_idle
            .as_mut()
            .unwrap()
            .as_mut()
            .poll(cx)
            .is_ready()
        {
            if read_drained {
                self.read_plain = Vec::new();
                self.read_plain_offset = 0;
            }
            if write_drained {
                self.pending_write = Vec::new();
                self.pending_offset = 0;
            }
            self.waiting_on_record = false;
        }
    }

    fn poll_read_record(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        target: &mut ReadBuf<'_>,
    ) -> Poll<Result<()>> {
        self.as_mut().get_mut().activate_vision_raw_read_handoff();
        if self.vision_raw_read_handoff_active && self.read_plain_offset >= self.read_plain.len() {
            let this = self.as_mut().get_mut();
            let before = target.filled().len();
            let result = Pin::new(&mut this.inner).poll_read(cx, target);
            if matches!(&result, Poll::Ready(Ok(())))
                && let Some(ctr) = &mut this.read_ctr
            {
                this.vision_read_header_mask
                    .apply(ctr, &mut target.filled_mut()[before..], true);
            }
            return result;
        }
        if self.read_plain_offset < self.read_plain.len() {
            let remaining = &self.read_plain[self.read_plain_offset..];
            let copied = remaining.len().min(target.remaining());
            target.put_slice(&remaining[..copied]);
            self.read_plain_offset += copied;
            return Poll::Ready(Ok(()));
        }
        loop {
            let state = std::mem::replace(&mut self.read_state, ReadState::Eof);
            match state {
                ReadState::Eof => return Poll::Ready(Ok(())),
                ReadState::ServerRandom {
                    mut buffer,
                    mut filled,
                } => {
                    let mut read_buf = ReadBuf::new(&mut buffer[filled..]);
                    match Pin::new(&mut self.inner).poll_read(cx, &mut read_buf) {
                        Poll::Pending => {
                            self.read_state = ReadState::ServerRandom { buffer, filled };
                            return Poll::Pending;
                        }
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Ready(Ok(())) => {
                            let read = read_buf.filled().len();
                            filled += read;
                            if filled != buffer.len() {
                                if read == 0 {
                                    self.read_state = ReadState::Eof;
                                    return Poll::Ready(Err(Error::new(
                                        ErrorKind::UnexpectedEof,
                                        "VLESS Encryption server random truncated",
                                    )));
                                }
                                self.read_state = ReadState::ServerRandom { buffer, filled };
                                continue;
                            }
                            let aead = AeadState::new(
                                self.write_aead.algorithm(),
                                &buffer,
                                &self.united_key,
                            )?;
                            self.read_aead = Some(aead);
                            if self.client.spec.mode.random_records() {
                                self.read_ctr = Some(AesCtr::new(&self.united_key, &buffer));
                            }
                            self.read_state = ReadState::Header {
                                buffer: [0; RECORD_HEADER_LEN],
                                filled: 0,
                            };
                            continue;
                        }
                    }
                }
                ReadState::PeerPadding {
                    mut buffer,
                    mut filled,
                } => {
                    if buffer.is_empty() {
                        self.read_state = ReadState::Header {
                            buffer: [0; RECORD_HEADER_LEN],
                            filled: 0,
                        };
                        continue;
                    }
                    let mut read_buf = ReadBuf::new(&mut buffer[filled..]);
                    match Pin::new(&mut self.inner).poll_read(cx, &mut read_buf) {
                        Poll::Pending => {
                            self.read_state = ReadState::PeerPadding { buffer, filled };
                            return Poll::Pending;
                        }
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Ready(Ok(())) => {
                            let read = read_buf.filled().len();
                            filled += read;
                            if filled != buffer.len() {
                                if read == 0 {
                                    self.read_state = ReadState::Eof;
                                    return Poll::Ready(Err(Error::new(
                                        ErrorKind::UnexpectedEof,
                                        "VLESS Encryption peer padding truncated",
                                    )));
                                }
                                self.read_state = ReadState::PeerPadding { buffer, filled };
                                continue;
                            }
                            let aead = self
                                .read_aead
                                .as_mut()
                                .ok_or_else(|| io_other("VLESS Encryption peer AEAD missing"));
                            if let Err(error) =
                                aead.and_then(|aead| aead.open_next(&buffer, &[]).map(|_| ()))
                            {
                                return Poll::Ready(Err(error));
                            }
                            self.read_state = ReadState::Header {
                                buffer: [0; RECORD_HEADER_LEN],
                                filled: 0,
                            };
                            continue;
                        }
                    }
                }
                ReadState::Header {
                    mut buffer,
                    mut filled,
                } => {
                    let mut read_buf = ReadBuf::new(&mut buffer[filled..]);
                    match Pin::new(&mut self.inner).poll_read(cx, &mut read_buf) {
                        Poll::Pending => {
                            self.read_state = ReadState::Header { buffer, filled };
                            return Poll::Pending;
                        }
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Ready(Ok(())) => {
                            let read = read_buf.filled().len();
                            filled += read;
                            if filled != buffer.len() {
                                if read == 0 {
                                    self.read_state = ReadState::Eof;
                                    if filled == 0 {
                                        return Poll::Ready(Ok(()));
                                    }
                                    return Poll::Ready(Err(Error::new(
                                        ErrorKind::UnexpectedEof,
                                        "VLESS Encryption record header truncated",
                                    )));
                                }
                                self.read_state = ReadState::Header { buffer, filled };
                                continue;
                            }
                            if let Some(ctr) = &mut self.read_ctr {
                                ctr.apply(&mut buffer);
                            }
                            let length = u16::from_be_bytes([buffer[3], buffer[4]]) as usize;
                            if buffer[..3] != [23, 3, 3] || !(17..=MAX_RECORD_LEN).contains(&length)
                            {
                                let ticket_evicted = self.evict_used_ticket();
                                return Poll::Ready(Err(io_other(if ticket_evicted {
                                    "VLESS Encryption record header invalid; cached ticket evicted"
                                } else {
                                    "VLESS Encryption record header invalid"
                                })));
                            }
                            let mut body = std::mem::take(&mut self.read_plain);
                            // Fully consumed bytes may be overwritten by this record.
                            self.read_plain_offset = 0;
                            body.resize(length, 0);
                            self.read_state = ReadState::Body {
                                header: buffer,
                                buffer: body,
                                filled: 0,
                            };
                            continue;
                        }
                    }
                }
                ReadState::Body {
                    header,
                    mut buffer,
                    mut filled,
                } => {
                    let mut read_buf = ReadBuf::new(&mut buffer[filled..]);
                    match Pin::new(&mut self.inner).poll_read(cx, &mut read_buf) {
                        Poll::Pending => {
                            self.read_state = ReadState::Body {
                                header,
                                buffer,
                                filled,
                            };
                            return Poll::Pending;
                        }
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Ready(Ok(())) => {
                            let read = read_buf.filled().len();
                            filled += read;
                            if filled != buffer.len() {
                                if read == 0 {
                                    self.read_state = ReadState::Eof;
                                    return Poll::Ready(Err(Error::new(
                                        ErrorKind::UnexpectedEof,
                                        "VLESS Encryption record body truncated",
                                    )));
                                }
                                self.read_state = ReadState::Body {
                                    header,
                                    buffer,
                                    filled,
                                };
                                continue;
                            }
                            let stream = &mut *self;
                            let plaintext = stream
                                .read_aead
                                .as_mut()
                                .ok_or_else(|| io_other("VLESS Encryption peer AEAD missing"))
                                .and_then(|aead| {
                                    aead.open_record(
                                        &mut buffer,
                                        &header,
                                        &stream.united_key,
                                        target,
                                    )
                                });
                            match plaintext {
                                Ok(()) => {
                                    self.read_plain = buffer;
                                    self.read_plain_offset = 0;
                                    self.read_state = ReadState::Header {
                                        buffer: [0; RECORD_HEADER_LEN],
                                        filled: 0,
                                    };
                                    if !self.read_plain.is_empty() {
                                        // Return the plaintext produced by this record in the
                                        // same poll.  Continuing here can consume the next
                                        // record and then return Pending with `read_plain`
                                        // buffered but no new socket wakeup, leaving callers
                                        // (notably the Vision relay) asleep forever after the
                                        // peer's final response record.
                                        let copied = self.read_plain.len().min(target.remaining());
                                        target.put_slice(&self.read_plain[..copied]);
                                        self.read_plain_offset = copied;
                                    }
                                    return Poll::Ready(Ok(()));
                                }
                                Err(error) => return Poll::Ready(Err(error)),
                            }
                        }
                    }
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for VlessEncryptedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        target: &mut ReadBuf<'_>,
    ) -> Poll<Result<()>> {
        let result = self.as_mut().poll_read_record(cx, target);
        if result.is_pending() {
            self.poll_record_buffer_idle(cx);
        } else {
            self.waiting_on_record = false;
        }
        result
    }
}

impl<S> AsyncWrite for VlessEncryptedStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<Result<usize>> {
        self.waiting_on_record = false;
        while self.pending_offset < self.pending_write.len() {
            let this = self.as_mut().get_mut();
            let pending = &this.pending_write[this.pending_offset..];
            match Pin::new(&mut this.inner).poll_write(cx, pending) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(Error::new(
                        ErrorKind::WriteZero,
                        "VLESS Encryption inner write returned zero",
                    )));
                }
                Poll::Ready(Ok(written)) => {
                    this.pending_offset += written;
                }
            }
        }
        self.pending_write.clear();
        self.pending_offset = 0;
        self.as_mut().get_mut().activate_vision_raw_write_handoff();
        if self.vision_raw_write_handoff_active {
            let this = self.as_mut().get_mut();
            if let Some(ctr) = &mut this.write_ctr {
                let take = input.len().min(MAX_RECORD_PAYLOAD);
                this.pending_write.extend_from_slice(&input[..take]);
                this.vision_write_header_mask
                    .apply(ctr, &mut this.pending_write, false);
                return Poll::Ready(Ok(take));
            }
            return Pin::new(&mut this.inner).poll_write(cx, input);
        }
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = input.len().min(MAX_RECORD_PAYLOAD);
        match self.build_record(&input[..take]) {
            Ok(()) => Poll::Ready(Ok(take)),
            Err(error) => Poll::Ready(Err(error)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        while self.pending_offset < self.pending_write.len() {
            let this = self.as_mut().get_mut();
            let pending = &this.pending_write[this.pending_offset..];
            match Pin::new(&mut this.inner).poll_write(cx, pending) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(Error::new(
                        ErrorKind::WriteZero,
                        "VLESS Encryption inner flush write returned zero",
                    )));
                }
                Poll::Ready(Ok(written)) => this.pending_offset += written,
            }
        }
        self.pending_write.clear();
        self.pending_offset = 0;
        self.as_mut().get_mut().activate_vision_raw_write_handoff();
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}
