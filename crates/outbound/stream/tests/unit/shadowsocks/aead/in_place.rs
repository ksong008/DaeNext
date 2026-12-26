use super::*;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::ReadBuf;

struct CountingReader {
    bytes: Vec<u8>,
    offset: usize,
    max_read: usize,
    reads: usize,
}

impl CountingReader {
    fn new(bytes: Vec<u8>, max_read: usize) -> Self {
        Self {
            bytes,
            offset: 0,
            max_read,
            reads: 0,
        }
    }
}

struct PendingAfterFirstRead {
    bytes: Vec<u8>,
    offset: usize,
    first_read_len: usize,
    returned_pending: bool,
    polls: usize,
}

impl AsyncRead for PendingAfterFirstRead {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.polls += 1;
        if self.offset == self.first_read_len && !self.returned_pending {
            self.returned_pending = true;
            return Poll::Pending;
        }
        let max_read = if self.offset == 0 {
            self.first_read_len
        } else {
            usize::MAX
        };
        let read = self
            .bytes
            .len()
            .saturating_sub(self.offset)
            .min(max_read)
            .min(buffer.remaining());
        if read != 0 {
            let start = self.offset;
            let end = start + read;
            buffer.put_slice(&self.bytes[start..end]);
            self.offset = end;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for CountingReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.reads += 1;
        let read = self
            .bytes
            .len()
            .saturating_sub(self.offset)
            .min(self.max_read)
            .min(buffer.remaining());
        if read != 0 {
            let start = self.offset;
            let end = start + read;
            buffer.put_slice(&self.bytes[start..end]);
            self.offset = end;
        }
        Poll::Ready(Ok(()))
    }
}

fn encrypted_chunks(payloads: &[Vec<u8>]) -> (Vec<u8>, AeadStreamCodec) {
    let salt = [0x35_u8; 16];
    let mut encoder = AeadStreamCodec::new("aes-128-gcm", "password", &salt).unwrap();
    let decoder = AeadStreamCodec::new("aes-128-gcm", "password", &salt).unwrap();
    let mut wire = Vec::new();
    for payload in payloads {
        wire.extend_from_slice(&encoder.encrypt_chunk(payload).unwrap());
    }
    (wire, decoder)
}

#[test]
fn in_place_stream_chunks_match_allocating_wire_for_every_cipher() {
    for cipher in ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"] {
        let spec = cipher_spec(cipher).unwrap();
        let salt = vec![0x35; spec.salt_len];
        let mut allocating = AeadStreamCodec::new(cipher, "password", &salt).unwrap();
        let mut in_place = AeadStreamCodec::new(cipher, "password", &salt).unwrap();
        let mut buffer = [0_u8; SHADOWSOCKS_AEAD_TCP_UPLOAD_BUFFER_SIZE];

        for payload_len in [1, 4097, MAX_CHUNK_LEN] {
            let payload = vec![payload_len as u8; payload_len];
            let expected = allocating.encrypt_chunk(&payload).unwrap();
            in_place.chunk_payload_buffer(&mut buffer)[..payload_len].copy_from_slice(&payload);
            let wire_len = in_place
                .encrypt_chunk_in_place(&mut buffer, payload_len)
                .unwrap();
            assert_eq!(&buffer[..wire_len], expected);
        }
    }
}

#[test]
fn in_place_stream_batches_match_sequential_wire_for_every_cipher() {
    for cipher in ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"] {
        let spec = cipher_spec(cipher).unwrap();
        let salt = vec![0x46; spec.salt_len];
        for payload_len in [
            1,
            MAX_CHUNK_LEN,
            MAX_CHUNK_LEN + 1,
            MAX_CHUNK_LEN * 2,
            MAX_CHUNK_LEN * 3 + 417,
            MAX_CHUNK_LEN * SHADOWSOCKS_AEAD_TCP_BATCH_FRAMES,
        ] {
            let payload = vec![payload_len as u8; payload_len];
            let mut sequential = AeadStreamCodec::new(cipher, "password", &salt).unwrap();
            let mut expected = Vec::new();
            for chunk in payload.chunks(MAX_CHUNK_LEN) {
                expected.extend_from_slice(&sequential.encrypt_chunk(chunk).unwrap());
            }

            let mut batched = AeadStreamCodec::new(cipher, "password", &salt).unwrap();
            let mut buffer = [0_u8; SHADOWSOCKS_AEAD_TCP_BATCH_UPLOAD_BUFFER_SIZE];
            batched.batch_payload_buffer(&mut buffer)[..payload_len].copy_from_slice(&payload);
            let wire_len = batched
                .encrypt_batch_in_place(&mut buffer, payload_len)
                .unwrap();
            assert_eq!(
                &buffer[..wire_len],
                expected,
                "{cipher} payload_len={payload_len}"
            );
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn frame_reader_retains_multiple_records_from_one_read() {
    let payloads = vec![vec![0x11; 1024], vec![0x22; 4097], vec![0x33; 8192]];
    let expected = payloads.concat();
    let (wire, mut decoder) = encrypted_chunks(&payloads);
    let mut source = CountingReader::new(wire, usize::MAX);
    let mut reader = AeadStreamFrameReader::new();

    let read = reader.read_batch(&mut source, &mut decoder).await.unwrap();
    assert_eq!(read, expected.len());
    assert_eq!(reader.plaintext(), expected);
    reader.consume_plaintext();
    assert_eq!(source.reads, 2);
}

#[tokio::test(flavor = "current_thread")]
async fn frame_reader_coalesces_one_additional_ready_read() {
    let payloads = vec![vec![0x21; 1024], vec![0x22; 512]];
    let expected = payloads.concat();
    let (wire, mut decoder) = encrypted_chunks(&payloads);
    let first_wire_len = 2 + TAG_LEN + payloads[0].len() + TAG_LEN;
    let mut source = CountingReader::new(wire, first_wire_len);
    let mut reader = AeadStreamFrameReader::new();

    let read = reader.read_batch(&mut source, &mut decoder).await.unwrap();
    assert_eq!(read, expected.len());
    assert_eq!(reader.plaintext(), expected);
    reader.consume_plaintext();
    assert_eq!(source.reads, 2);
}

#[tokio::test(flavor = "current_thread")]
async fn frame_reader_does_not_wait_after_completed_frame() {
    let payloads = vec![vec![0x31; 1024], vec![0x32; 2048]];
    let (wire, mut decoder) = encrypted_chunks(&payloads);
    let first_wire_len = 2 + TAG_LEN + payloads[0].len() + TAG_LEN;
    let mut source = PendingAfterFirstRead {
        bytes: wire,
        offset: 0,
        first_read_len: first_wire_len,
        returned_pending: false,
        polls: 0,
    };
    let mut reader = AeadStreamFrameReader::new();

    let first_read = reader.read_batch(&mut source, &mut decoder).await.unwrap();
    assert_eq!(reader.plaintext(), payloads[0]);
    assert_eq!(first_read, payloads[0].len());
    assert_eq!(source.polls, 2);
    reader.consume_plaintext();

    let second_read = reader.read_batch(&mut source, &mut decoder).await.unwrap();
    assert_eq!(reader.plaintext(), payloads[1]);
    assert_eq!(second_read, payloads[1].len());
    reader.consume_plaintext();
}

#[tokio::test(flavor = "current_thread")]
async fn frame_reader_handles_fragmented_records() {
    let payloads = vec![vec![0x41; 31], vec![0x42; 1024]];
    let expected = payloads.concat();

    for max_read in 1..=64 {
        let (wire, mut decoder) = encrypted_chunks(&payloads);
        let mut source = CountingReader::new(wire, max_read);
        let mut reader = AeadStreamFrameReader::new();
        let mut observed = Vec::new();
        while observed.len() < expected.len() {
            let read = reader.read_batch(&mut source, &mut decoder).await.unwrap();
            observed.extend_from_slice(&reader.plaintext()[..read]);
            reader.consume_plaintext();
        }
        assert_eq!(observed, expected, "max_read={max_read}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn frame_reader_reports_truncated_payload_as_eof() {
    let payloads = vec![vec![0x51; 1024]];
    let (mut wire, mut decoder) = encrypted_chunks(&payloads);
    wire.truncate(wire.len() - 3);
    let mut source = CountingReader::new(wire, usize::MAX);
    let mut reader = AeadStreamFrameReader::new();

    let error = reader
        .read_batch(&mut source, &mut decoder)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("failed to fill whole buffer"));
}

#[tokio::test(flavor = "current_thread")]
async fn frame_reader_batches_four_maximum_records() {
    let payloads = vec![vec![0x61; MAX_CHUNK_LEN]; SHADOWSOCKS_AEAD_TCP_BATCH_FRAMES];
    let expected = payloads.concat();
    let (wire, mut decoder) = encrypted_chunks(&payloads);
    assert_eq!(wire.len(), SHADOWSOCKS_AEAD_TCP_WIRE_READ_BUFFER_SIZE);
    let mut source = CountingReader::new(wire, usize::MAX);
    let mut reader = AeadStreamFrameReader::new();

    let read = reader.read_batch(&mut source, &mut decoder).await.unwrap();
    assert_eq!(read, expected.len());
    assert_eq!(reader.plaintext(), expected);
    reader.consume_plaintext();
    assert_eq!(source.reads, 2);
    assert_eq!(
        reader.wire.len(),
        SHADOWSOCKS_AEAD_TCP_WIRE_READ_BUFFER_SIZE
    );
}
