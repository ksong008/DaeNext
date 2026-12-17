use std::io;
use std::num::NonZeroU32;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::pbkdf2::{PBKDF2_HMAC_SHA256, derive};
use bytes::{Buf, Bytes, BytesMut};
use chacha20poly1305::{KeyInit, Tag, XChaCha20Poly1305, aead::AeadInPlace};
use futures_util::{Sink, SinkExt, Stream};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio_util::codec::{Decoder, Encoder, Framed};
use zeroize::Zeroizing;

use super::{MieruProfile, invalid};
use crate::socks5::{
    Socks5Address,
    handshake::{Socks5Command, parse_server_reply, request},
};

const NONCE: usize = 24;
const TAG: usize = 16;
const HEADER: usize = 32;
const MAX_DATA: usize = 32 * 1024;
const MAX_CONTROL: usize = 1024;
const OPEN: u8 = 2;
const OPENED: u8 = 3;
const CLOSE: u8 = 4;
const CLOSED: u8 = 5;
const UPLOAD: u8 = 6;
const DOWNLOAD: u8 = 7;

fn now() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(io::Error::other)
}

fn increase(nonce: &mut [u8; NONCE]) {
    for byte in nonce.iter_mut().rev() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            break;
        }
    }
}

struct Frame<'a> {
    kind: u8,
    data: &'a [u8],
}

struct Header {
    kind: u8,
    prefix: usize,
    size: usize,
    suffix: usize,
}

struct Wire {
    cipher: XChaCha20Poly1305,
    id: u32,
    send_seq: u32,
    recv_seq: u32,
    send_nonce: [u8; NONCE],
    recv_nonce: Option<[u8; NONCE]>,
    header: Option<Header>,
}

impl Wire {
    fn new(profile: &MieruProfile) -> io::Result<Self> {
        let time = now()?;
        let epoch = (time + 60) / 120 * 120;
        let salt = Sha256::digest(epoch.to_be_bytes());
        let mut key = Zeroizing::new([0; 32]);
        derive(
            PBKDF2_HMAC_SHA256,
            NonZeroU32::new(64).unwrap(),
            &salt,
            profile.secret.as_ref(),
            key.as_mut(),
        );
        let mut random = [0; NONCE + 4];
        getrandom::fill(&mut random).map_err(|error| io::Error::other(error.to_string()))?;
        let id = u32::from_be_bytes(random[NONCE..].try_into().unwrap()).max(1);
        let mut send_nonce: [u8; NONCE] = random[..NONCE].try_into().unwrap();
        let hint = Sha256::new()
            .chain_update(profile.username.as_bytes())
            .chain_update(&send_nonce[..16])
            .finalize();
        send_nonce[20..].copy_from_slice(&hint[..4]);
        Ok(Self {
            cipher: XChaCha20Poly1305::new((&*key).into()),
            id,
            send_seq: 0,
            recv_seq: 0,
            send_nonce,
            recv_nonce: None,
            header: None,
        })
    }

    fn append_encrypted(&mut self, plaintext: &[u8], dst: &mut BytesMut) -> io::Result<()> {
        let start = dst.len();
        dst.extend_from_slice(plaintext);
        let tag = self
            .cipher
            .encrypt_in_place_detached((&self.send_nonce).into(), &[], &mut dst[start..])
            .map_err(|_| invalid("Mieru encryption failed"))?;
        dst.extend_from_slice(&tag);
        increase(&mut self.send_nonce);
        Ok(())
    }

    fn decrypt(&mut self, nonce: &mut [u8; NONCE], buffer: &mut [u8]) -> io::Result<()> {
        let (body, tag) = buffer.split_at_mut(buffer.len() - TAG);
        self.cipher
            .decrypt_in_place_detached((&*nonce).into(), &[], body, Tag::from_slice(tag))
            .map_err(|_| invalid("Mieru authentication failed"))?;
        increase(nonce);
        Ok(())
    }

    fn parse_header(&mut self, header: &[u8]) -> io::Result<Header> {
        let timestamp = u32::from_be_bytes(header[2..6].try_into().unwrap());
        let session = u32::from_be_bytes(header[6..10].try_into().unwrap());
        let seq = u32::from_be_bytes(header[10..14].try_into().unwrap());
        if session != self.id
            || seq != self.recv_seq
            || timestamp.abs_diff((now()? / 60) as u32) > 1
        {
            return Err(invalid("invalid Mieru session metadata"));
        }
        self.recv_seq = self
            .recv_seq
            .checked_add(1)
            .ok_or_else(|| invalid("Mieru receive sequence exhausted"))?;
        let kind = header[0];
        let (size, prefix, suffix, limit) = match kind {
            OPENED | CLOSE | CLOSED if kind != OPENED || header[14] == 0 => (
                u16::from_be_bytes([header[15], header[16]]),
                0,
                header[17],
                MAX_CONTROL,
            ),
            DOWNLOAD => (
                u16::from_be_bytes([header[22], header[23]]),
                header[21],
                header[24],
                MAX_DATA,
            ),
            _ => return Err(invalid("unsupported Mieru response segment")),
        };
        let size = usize::from(size);
        if size > limit || (matches!(kind, CLOSE | CLOSED) && size != 0) {
            return Err(invalid("invalid Mieru segment length"));
        }
        if matches!(kind, CLOSE | CLOSED) {
            match header[14] {
                0 => {}
                1 => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "Mieru quota exhausted",
                    ));
                }
                status => {
                    return Err(io::Error::other(format!(
                        "Mieru peer closed session with status {status}"
                    )));
                }
            }
        }
        Ok(Header {
            kind,
            prefix: prefix.into(),
            size,
            suffix: suffix.into(),
        })
    }
}

impl Encoder<Frame<'_>> for Wire {
    type Error = io::Error;

    fn encode(&mut self, frame: Frame<'_>, dst: &mut BytesMut) -> io::Result<()> {
        let mut header = [0; HEADER];
        header[0] = frame.kind;
        header[2..6].copy_from_slice(&((now()? / 60) as u32).to_be_bytes());
        header[6..10].copy_from_slice(&self.id.to_be_bytes());
        header[10..14].copy_from_slice(&self.send_seq.to_be_bytes());
        let len = (frame.data.len() as u16).to_be_bytes();
        if frame.kind == UPLOAD {
            header[14..18].copy_from_slice(&self.recv_seq.to_be_bytes());
            header[18..20].copy_from_slice(&4096_u16.to_be_bytes());
            header[22..24].copy_from_slice(&len);
        } else {
            header[15..17].copy_from_slice(&len);
        }
        if self.send_seq == 0 {
            dst.extend_from_slice(&self.send_nonce);
        }
        self.send_seq = self
            .send_seq
            .checked_add(1)
            .ok_or_else(|| invalid("Mieru send sequence exhausted"))?;
        self.append_encrypted(&header, dst)?;
        if !frame.data.is_empty() {
            self.append_encrypted(frame.data, dst)?;
        }
        Ok(())
    }
}

impl Decoder for Wire {
    type Item = (u8, Bytes);
    type Error = io::Error;

    fn decode(&mut self, src: &mut BytesMut) -> io::Result<Option<Self::Item>> {
        if self.header.is_none() {
            let first = self.recv_nonce.is_none();
            let needed = HEADER + TAG + if first { NONCE } else { 0 };
            if src.len() < needed {
                return Ok(None);
            }
            let mut nonce = self.recv_nonce.take().unwrap_or_else(|| {
                let nonce = src[..NONCE].try_into().unwrap();
                src.advance(NONCE);
                nonce
            });
            let mut header = src.split_to(HEADER + TAG);
            self.decrypt(&mut nonce, &mut header)?;
            self.recv_nonce = Some(nonce);
            self.header = Some(self.parse_header(&header[..HEADER])?);
        }
        let header = self.header.as_ref().unwrap();
        let encrypted_size = if header.size == 0 {
            0
        } else {
            header.size + TAG
        };
        if src.len() < header.prefix + encrypted_size + header.suffix {
            return Ok(None);
        }
        let header = self.header.take().unwrap();
        src.advance(header.prefix);
        let mut payload = src.split_to(encrypted_size);
        src.advance(header.suffix);
        if encrypted_size != 0 {
            let mut nonce = self.recv_nonce.take().unwrap();
            self.decrypt(&mut nonce, &mut payload)?;
            self.recv_nonce = Some(nonce);
            payload.truncate(header.size);
        }
        Ok(Some((header.kind, payload.freeze())))
    }

    fn decode_eof(&mut self, src: &mut BytesMut) -> io::Result<Option<Self::Item>> {
        let frame = self.decode(src)?;
        if frame.is_none() && (self.header.is_some() || !src.is_empty()) {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated Mieru segment",
            ));
        }
        Ok(frame)
    }
}

pub struct MieruStream<S> {
    wire: Framed<S, Wire>,
    plaintext: Bytes,
    received_close: bool,
    sent_close: bool,
}

pub async fn open_session<S: AsyncRead + AsyncWrite + Unpin>(
    carrier: S,
    profile: &MieruProfile,
    command: Socks5Command,
    target: &str,
) -> io::Result<MieruStream<S>> {
    let target = Socks5Address::parse(target).map_err(io::Error::other)?;
    let request = request(command, &target).map_err(io::Error::other)?;
    let mut stream = MieruStream {
        wire: Framed::new(carrier, Wire::new(profile)?),
        plaintext: Bytes::new(),
        received_close: false,
        sent_close: false,
    };
    stream
        .wire
        .send(Frame {
            kind: OPEN,
            data: &request,
        })
        .await?;
    let mut header = [0; 4];
    stream.read_exact(&mut header).await?;
    let len = match header[3] {
        1 => 4,
        4 => 16,
        3 => stream.read_u8().await? as usize,
        _ => return Err(invalid("invalid Mieru SOCKS5 response address")),
    };
    let mut reply = header.to_vec();
    if header[3] == 3 {
        reply.push(len as u8);
    }
    let offset = reply.len();
    reply.resize(offset + len + 2, 0);
    stream.read_exact(&mut reply[offset..]).await?;
    parse_server_reply(&reply).map_err(io::Error::other)?;
    Ok(stream)
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for MieruStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !self.plaintext.is_empty() {
                let count = self.plaintext.len().min(out.remaining());
                out.put_slice(&self.plaintext.split_to(count));
                return Poll::Ready(Ok(()));
            }
            if self.received_close {
                if !self.sent_close {
                    ready!(Pin::new(&mut self.wire).poll_ready(cx))?;
                    Pin::new(&mut self.wire).start_send(Frame {
                        kind: CLOSED,
                        data: &[],
                    })?;
                    self.sent_close = true;
                }
                return Pin::new(&mut self.wire).poll_flush(cx);
            }
            match ready!(Pin::new(&mut self.wire).poll_next(cx)).transpose()? {
                Some((OPENED | DOWNLOAD, bytes)) => self.plaintext = bytes,
                Some((CLOSE | CLOSED, _)) => self.received_close = true,
                _ => return Poll::Ready(Ok(())),
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for MieruStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.received_close || self.sent_close {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let count = MAX_DATA.min(data.len());
        ready!(Pin::new(&mut self.wire).poll_ready(cx))?;
        Pin::new(&mut self.wire).start_send(Frame {
            kind: UPLOAD,
            data: &data[..count],
        })?;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.wire).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.sent_close {
            ready!(Pin::new(&mut self.wire).poll_ready(cx))?;
            let kind = if self.received_close { CLOSED } else { CLOSE };
            Pin::new(&mut self.wire).start_send(Frame { kind, data: &[] })?;
            self.sent_close = true;
        }
        Pin::new(&mut self.wire).poll_close(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server_reply() -> (BytesMut, Wire) {
        let profile =
            MieruProfile::parse("mierus://u:p@proxy.example?port=30775&protocol=TCP").unwrap();
        let mut server = Wire::new(&profile).unwrap();
        let mut client = Wire::new(&profile).unwrap();
        client.id = server.id;
        client.cipher = server.cipher.clone();
        let mut bytes = BytesMut::new();
        server
            .encode(
                Frame {
                    kind: OPENED,
                    data: b"reply",
                },
                &mut bytes,
            )
            .unwrap();
        (bytes, client)
    }

    #[test]
    fn close_status_distinguishes_eof_quota_and_unknown_peer_errors() {
        let (_, mut wire) = server_reply();
        let mut header = [0; HEADER];
        header[2..6].copy_from_slice(&((now().unwrap() / 60) as u32).to_be_bytes());
        header[6..10].copy_from_slice(&wire.id.to_be_bytes());
        for kind in [CLOSE, CLOSED] {
            header[0] = kind;
            for status in [0, 1, 17] {
                header[10..14].copy_from_slice(&wire.recv_seq.to_be_bytes());
                header[14] = status;
                let result = wire.parse_header(&header);
                match status {
                    0 => assert!(result.is_ok()),
                    1 => assert_eq!(
                        result.err().unwrap().kind(),
                        io::ErrorKind::PermissionDenied
                    ),
                    _ => assert!(result.err().unwrap().to_string().contains("status 17")),
                }
            }
        }
        header[10..14].copy_from_slice(&wire.recv_seq.to_be_bytes());
        header[16] = 1;
        assert_eq!(
            wire.parse_header(&header).err().unwrap().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn decodes_a_segment_fragmented_at_every_byte() {
        let (wire, mut client) = server_reply();
        let mut buffer = BytesMut::new();
        for (index, byte) in wire.iter().enumerate() {
            buffer.extend_from_slice(&[*byte]);
            let frame = client.decode(&mut buffer).unwrap();
            if index + 1 == wire.len() {
                assert_eq!(frame, Some((OPENED, Bytes::from_static(b"reply"))));
            } else {
                assert!(frame.is_none());
            }
        }
        assert!(buffer.is_empty());
        assert!(client.decode_eof(&mut buffer).unwrap().is_none());
    }

    #[test]
    fn rejects_truncated_and_unauthenticated_segments() {
        let (mut wire, mut client) = server_reply();
        wire.truncate(NONCE + HEADER + TAG);
        assert_eq!(
            client.decode_eof(&mut wire).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );

        let (mut wire, mut client) = server_reply();
        let last = wire.len() - 1;
        wire[last] ^= 1;
        assert_eq!(
            client.decode(&mut wire).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
