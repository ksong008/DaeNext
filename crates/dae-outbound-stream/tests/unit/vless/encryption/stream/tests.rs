use super::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use std::task::Poll;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct ChunkedIo {
    read_data: Vec<u8>,
    read_offset: usize,
    writes: Vec<u8>,
    max_write: usize,
}

impl ChunkedIo {
    fn new(read_data: Vec<u8>, max_write: usize) -> Self {
        Self {
            read_data,
            read_offset: 0,
            writes: Vec::new(),
            max_write: max_write.max(1),
        }
    }
}

impl AsyncRead for ChunkedIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        target: &mut ReadBuf<'_>,
    ) -> Poll<Result<()>> {
        if self.read_offset >= self.read_data.len() {
            return Poll::Ready(Ok(()));
        }
        let available = self.read_data.len() - self.read_offset;
        let copied = available.min(target.remaining());
        target.put_slice(&self.read_data[self.read_offset..self.read_offset + copied]);
        self.read_offset += copied;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ChunkedIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<Result<usize>> {
        let copied = input.len().min(self.max_write);
        self.writes.extend_from_slice(&input[..copied]);
        Poll::Ready(Ok(copied))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn test_client() -> VlessEncryptionClient {
    let public_key = URL_SAFE_NO_PAD.encode([0x42_u8; 32]);
    VlessEncryptionClient::parse(&format!("mlkem768x25519plus.native.1rtt.{public_key}"))
        .expect("fixture encryption must parse")
        .expect("fixture encryption must be admitted")
}

#[tokio::test(flavor = "current_thread")]
async fn poisoned_ticket_cache_starts_a_full_handshake_and_recovers_shared_clones() {
    let public_key = URL_SAFE_NO_PAD.encode([0x42_u8; 32]);
    let client = VlessEncryptionClient::parse(&format!(
        "mlkem768x25519plus.native.0rtt.{public_key}.100-35-35"
    ))
    .unwrap()
    .unwrap();
    let shared = client.clone();
    *client.ticket_guard() = Some(VlessEncryptionTicket {
        expires_at: Instant::now() + Duration::from_secs(60),
        pfs_key: [0x33; 64],
        ticket: [0x55; 16],
    });
    let cached = VlessEncryptedStream::handshake(ChunkedIo::new(Vec::new(), 10000), client.clone())
        .await
        .unwrap();
    assert!(cached.used_cached_ticket_identity.is_some());
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = client.ticket.lock().unwrap();
        panic!("injected ticket poison");
    }));
    assert_full_handshake_without_cached_ticket(client).await;
    assert!(shared.ticket_guard().is_none());
    assert!(!shared.ticket.is_poisoned());
}

#[tokio::test(flavor = "current_thread")]
async fn expired_ticket_is_removed_and_full_handshake_starts() {
    let public_key = URL_SAFE_NO_PAD.encode([0x42_u8; 32]);
    let client = VlessEncryptionClient::parse(&format!(
        "mlkem768x25519plus.native.0rtt.{public_key}.100-35-35"
    ))
    .unwrap()
    .unwrap();
    *client.ticket_guard() = Some(VlessEncryptionTicket {
        expires_at: Instant::now(),
        pfs_key: [0x33; 64],
        ticket: [0x55; 16],
    });
    let shared = client.clone();
    assert_full_handshake_without_cached_ticket(client).await;
    assert!(shared.ticket_guard().is_none());
}

async fn assert_full_handshake_without_cached_ticket(client: VlessEncryptionClient) {
    let (io, mut peer) = tokio::io::duplex(4096);
    let handshake = tokio::spawn(VlessEncryptedStream::handshake(io, client));
    // The full PFS hello is > 1,216 bytes. The cached 0-RTT branch would
    // return before emitting a hello and never satisfy this read.
    let mut hello = vec![0; 1217];
    tokio::time::timeout(Duration::from_secs(1), peer.read_exact(&mut hello))
        .await
        .unwrap()
        .unwrap();
    drop(peer);
    assert_eq!(
        handshake.await.unwrap().err().unwrap().kind(),
        std::io::ErrorKind::UnexpectedEof
    );
}

fn test_stream<S>(inner: S, read_state: ReadState) -> VlessEncryptedStream<S> {
    let client = test_client();
    VlessEncryptedStream {
        inner,
        write_aead: AeadState::new(AeadAlgorithm::Aes, b"fixture-write", &[0x11; 32]).unwrap(),
        read_aead: Some(AeadState::new(AeadAlgorithm::Aes, b"fixture-read", &[0x22; 32]).unwrap()),
        united_key: SecretVec::from(vec![0x33; 64]),
        write_ctr: None,
        read_ctr: None,
        prewrite: Vec::new(),
        pending_write: Vec::new(),
        pending_offset: 0,
        read_state,
        read_plain: Vec::new(),
        read_plain_offset: 0,
        record_buffer_idle: None,
        waiting_on_record: false,
        vision_raw_read_handoff_requested: false,
        vision_raw_read_handoff_active: false,
        vision_raw_write_handoff_requested: false,
        vision_raw_write_handoff_active: false,
        vision_read_header_mask: VisionRecordHeaderMask::default(),
        vision_write_header_mask: VisionRecordHeaderMask::default(),
        used_cached_ticket_identity: None,
        client,
    }
}

#[tokio::test(start_paused = true)]
async fn record_idle_releases_drained_storage_and_preserves_partial_records() {
    fn header() -> ReadState {
        ReadState::Header {
            buffer: [0; RECORD_HEADER_LEN],
            filled: 0,
        }
    }
    let mut writer = test_stream(ChunkedIo::new(Vec::new(), usize::MAX), ReadState::Eof);
    let first = vec![0x56; MAX_RECORD_PAYLOAD];
    writer.write_all(&first).await.unwrap();
    writer.flush().await.unwrap();
    let second_offset = writer.inner.writes.len();
    writer.write_all(b"record after idle").await.unwrap();
    writer.flush().await.unwrap();
    let wire = writer.inner.writes;

    let (io, mut peer) = tokio::io::duplex(wire.len());
    let mut reader = test_stream(io, header());
    reader.read_aead =
        Some(AeadState::new(AeadAlgorithm::Aes, b"fixture-write", &[0x11; 32]).unwrap());
    reader.write_all(b"before idle").await.unwrap();
    reader.flush().await.unwrap();
    let split = second_offset + RECORD_HEADER_LEN + 1;
    peer.write_all(&wire[..split]).await.unwrap();
    let mut output = vec![0; first.len()];
    reader.read_exact(&mut output).await.unwrap();
    assert_eq!(output, first);
    assert!(reader.pending_write.capacity() > 0);

    let mut received = [0; b"record after idle".len()];
    assert!(
        tokio::time::timeout(
            RECORD_BUFFER_IDLE_TIMEOUT + Duration::from_secs(1),
            reader.read_exact(&mut received),
        )
        .await
        .is_err()
    );
    assert_eq!(reader.read_plain.capacity(), 0);
    assert_eq!(reader.pending_write.capacity(), 0);
    assert!(matches!(reader.read_state, ReadState::Body { .. }));
    reader.write_all(b"still pending").await.unwrap();
    assert!(
        tokio::time::timeout(
            RECORD_BUFFER_IDLE_TIMEOUT + Duration::from_secs(1),
            reader.read_exact(&mut received),
        )
        .await
        .is_err()
    );
    assert!(reader.pending_offset < reader.pending_write.len());
    peer.write_all(&wire[split..]).await.unwrap();
    reader.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"record after idle");

    reader.flush().await.unwrap();
    let mut peer_reader = test_stream(peer, header());
    peer_reader.read_aead =
        Some(AeadState::new(AeadAlgorithm::Aes, b"fixture-write", &[0x11; 32]).unwrap());
    let mut output = [0; b"before idlestill pending".len()];
    peer_reader.read_exact(&mut output).await.unwrap();
    assert_eq!(&output, b"before idlestill pending");
}

#[tokio::test(flavor = "current_thread")]
async fn partial_inner_writes_are_drained_without_lost_wakeup() {
    let mut stream = test_stream(ChunkedIo::new(Vec::new(), 1), ReadState::Eof);
    tokio::time::timeout(
        Duration::from_secs(1),
        stream.write_all(b"partial-write-fixture"),
    )
    .await
    .expect("write_all must not wait for a wakeup after a partial write")
    .expect("write_all must succeed");
    stream.flush().await.expect("flush must drain the record");
    assert!(!stream.into_inner().writes.is_empty());
}

#[tokio::test]
async fn sixteen_kib_records_preserve_large_writes_and_short_inner_writes() {
    for size in [8193_usize, 16383, 16384, 16385, 65537] {
        let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let mut stream = test_stream(ChunkedIo::new(Vec::new(), 7), ReadState::Eof);
        stream.write_all(&payload).await.unwrap();
        stream.flush().await.unwrap();
        let wire = stream.into_inner().writes;
        let mut aead = AeadState::new(AeadAlgorithm::Aes, b"fixture-write", &[0x11; 32]).unwrap();
        let mut cursor = 0;
        let mut recovered = Vec::new();
        let mut records = 0;
        while cursor < wire.len() {
            let header = &wire[cursor..cursor + RECORD_HEADER_LEN];
            let len = u16::from_be_bytes([header[3], header[4]]) as usize;
            assert!(len <= 16384 + AEAD_TAG_LEN);
            assert!(len + RECORD_HEADER_LEN <= MAX_RECORD_LEN);
            recovered.extend_from_slice(
                &aead
                    .open_next(
                        &wire[cursor + RECORD_HEADER_LEN..cursor + RECORD_HEADER_LEN + len],
                        header,
                    )
                    .unwrap(),
            );
            cursor += RECORD_HEADER_LEN + len;
            records += 1;
        }
        assert_eq!(recovered, payload);
        assert_eq!(records, size.div_ceil(16384));
    }
}

pub(super) static SECRET_WIPE_CALLS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[test]
fn record_aead_matches_rustcrypto_and_authenticates_before_advancing_read_buf() {
    use aes_gcm::aead::{Aead, Payload};
    use std::mem::MaybeUninit;

    let payload = b"out-of-place-record-payload";
    let aad = [23, 3, 3, 0, (payload.len() + AEAD_TAG_LEN) as u8];
    let key = derive_key_bytes(b"fixture", &[0x11; 32]);
    let nonce = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    for algorithm in [AeadAlgorithm::Aes, AeadAlgorithm::ChaCha] {
        let input = Payload {
            msg: payload,
            aad: &aad,
        };
        let expected = match algorithm {
            AeadAlgorithm::Aes => {
                aes_gcm::Aes256Gcm::new((&key).into()).encrypt((&nonce).into(), input)
            }
            AeadAlgorithm::ChaCha => chacha20poly1305::ChaCha20Poly1305::new((&key).into())
                .encrypt((&nonce).into(), input),
        }
        .unwrap();
        let make = || AeadState::new(algorithm, b"fixture", &[0x11; 32]).unwrap();

        let mut encoded = vec![0xaa, 0xbb];
        make()
            .seal_next_append(payload, &aad, &mut encoded)
            .unwrap();
        assert_eq!(&encoded[2..], expected);

        let mut storage = [MaybeUninit::uninit(); 64];
        let mut output = ReadBuf::uninit(&mut storage);
        output.put_slice(b"prefix");
        make().open_next_into(&expected, &aad, &mut output).unwrap();
        assert_eq!(&output.filled()[6..], payload);

        let mut corrupted = expected.clone();
        *corrupted.last_mut().unwrap() ^= 1;
        assert!(
            make()
                .open_next_into(&corrupted, &aad, &mut output)
                .is_err()
        );
        assert_eq!(output.filled().len(), 6 + payload.len());

        let mut ciphertext = expected;
        make().open_next_in_place(&mut ciphertext, &aad).unwrap();
        assert_eq!(ciphertext, payload);
    }
}

#[test]
fn short_record_is_rejected_before_advancing_nonce_or_output() {
    let mut aead = AeadState::new(AeadAlgorithm::Aes, b"fixture", &[0x11; 32]).unwrap();
    let mut storage = [0_u8; 32];
    let mut output = ReadBuf::new(&mut storage);
    output.put_slice(b"prefix");
    for length in [0, AEAD_TAG_LEN - 1] {
        let mut ciphertext = vec![0; length];
        let error = aead
            .open_next_into(&ciphertext, &[], &mut output)
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "VLESS Encryption record is shorter than its AEAD tag"
        );
        let error = aead
            .open_record(&mut ciphertext, &[], &[0x11; 32], &mut output)
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "VLESS Encryption record is shorter than its AEAD tag"
        );
        assert_eq!(aead.nonce, [0; 12]);
        assert_eq!(output.filled(), b"prefix");
        assert_eq!(ciphertext, vec![0; length]);
    }
}

#[tokio::test]
async fn nonce_wrap_rekeys_both_directions_from_the_encrypted_record() {
    for algorithm in [AeadAlgorithm::Aes, AeadAlgorithm::ChaCha] {
        let initial = || AeadState::new(algorithm, b"fixture-write", &[0x11; 32]).unwrap();
        let mut writer = test_stream(ChunkedIo::new(Vec::new(), usize::MAX), ReadState::Eof);
        writer.write_aead = initial();
        writer.write_aead.nonce = MAX_NONCE;
        writer.write_all(b"wrapping record").await.unwrap();
        writer.write_all(b"record after reset").await.unwrap();
        writer.flush().await.unwrap();

        let wire = writer.into_inner().writes;
        let first_record_len = RECORD_HEADER_LEN + b"wrapping record".len() + AEAD_TAG_LEN;
        let (first_record, next_record) = wire.split_at(first_record_len);
        let (next_header, next_ciphertext) = next_record.split_at(RECORD_HEADER_LEN);
        let mut independently_rekeyed =
            AeadState::new(algorithm, first_record, &[0x33; 64]).unwrap();
        assert_eq!(
            independently_rekeyed
                .open_next(next_ciphertext, next_header)
                .unwrap(),
            b"record after reset",
        );

        let state = ReadState::Header {
            buffer: [0; RECORD_HEADER_LEN],
            filled: 0,
        };
        let mut reader = test_stream(ChunkedIo::new(wire, 7), state);
        let mut read_aead = initial();
        read_aead.nonce = MAX_NONCE;
        reader.read_aead = Some(read_aead);
        let mut received = Vec::new();
        reader.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"wrapping recordrecord after reset");
        assert_eq!(reader.read_aead.unwrap().nonce[11], 1);
    }
}

#[test]
fn record_writer_reuses_pending_allocation() {
    let mut stream = test_stream(ChunkedIo::new(Vec::new(), usize::MAX), ReadState::Eof);
    stream.build_record(&[0x31; 256]).unwrap();
    let allocation = stream.pending_write.as_ptr();
    let capacity = stream.pending_write.capacity();

    stream.build_record(&[0x72; 256]).unwrap();
    assert_eq!(stream.pending_write.as_ptr(), allocation);
    assert_eq!(stream.pending_write.capacity(), capacity);
}

#[tokio::test(flavor = "current_thread")]
async fn clean_record_boundary_eof_returns_without_spinning() {
    let mut stream = test_stream(
        ChunkedIo::new(Vec::new(), 8),
        ReadState::Header {
            buffer: [0; RECORD_HEADER_LEN],
            filled: 0,
        },
    );
    let mut output = [0_u8; 32];
    let read = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut output))
        .await
        .expect("clean EOF must not spin")
        .expect("clean EOF read must succeed");
    assert_eq!(read, 0);
}

#[tokio::test(flavor = "current_thread")]
async fn partial_record_eof_is_reported_as_unexpected_eof() {
    let mut stream = test_stream(
        ChunkedIo::new(vec![23], 8),
        ReadState::Header {
            buffer: [0; RECORD_HEADER_LEN],
            filled: 0,
        },
    );
    let mut output = [0_u8; 32];
    let error = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut output))
        .await
        .expect("partial EOF must not spin")
        .expect_err("partial record must fail");
    assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
}

#[test]
fn invalid_record_evicts_only_a_ticket_consumed_by_this_stream() {
    let mut stream = test_stream(ChunkedIo::new(Vec::new(), 8), ReadState::Eof);
    *stream
        .client
        .ticket
        .lock()
        .expect("ticket mutex must be available") = Some(VlessEncryptionTicket {
        expires_at: Instant::now() + Duration::from_secs(600),
        pfs_key: [0x44; 64],
        ticket: [0x55; 16],
    });
    assert!(!stream.evict_used_ticket());
    assert!(
        stream
            .client
            .ticket
            .lock()
            .expect("ticket mutex must be available")
            .is_some()
    );
    let consumed_identity = cached_ticket_identity(
        stream
            .client
            .ticket
            .lock()
            .expect("ticket mutex must be available")
            .as_ref()
            .expect("ticket must be present"),
    );
    stream.used_cached_ticket_identity = Some(consumed_identity);
    assert!(stream.evict_used_ticket());
    assert!(
        stream
            .client
            .ticket
            .lock()
            .expect("ticket mutex must be available")
            .is_none()
    );
}

#[test]
fn invalid_record_does_not_evict_a_newer_shared_ticket() {
    let mut stream = test_stream(ChunkedIo::new(Vec::new(), 8), ReadState::Eof);
    let consumed = VlessEncryptionTicket {
        expires_at: Instant::now() + Duration::from_secs(30),
        pfs_key: [0x44; 64],
        ticket: [0x55; 16],
    };
    stream.used_cached_ticket_identity = Some(cached_ticket_identity(&consumed));
    *stream
        .client
        .ticket
        .lock()
        .expect("ticket mutex must be available") = Some(VlessEncryptionTicket {
        expires_at: Instant::now() + Duration::from_secs(30),
        pfs_key: [0x66; 64],
        ticket: [0x77; 16],
    });

    assert!(!stream.evict_used_ticket());
    assert!(
        stream
            .client
            .ticket
            .lock()
            .expect("ticket mutex must be available")
            .is_some()
    );
}

#[test]
fn secret_owners_cleanse_on_drop() {
    let before = SECRET_WIPE_CALLS.load(std::sync::atomic::Ordering::Relaxed);
    drop(SecretVec::from(vec![0x5a; 64]));
    drop(SecretArray::<32>::from([0xa5; 32]));
    let after = SECRET_WIPE_CALLS.load(std::sync::atomic::Ordering::Relaxed);
    assert!(after >= before + 2);
}

#[test]
fn vision_random_record_mask_survives_fragmented_headers_and_bodies() {
    let mut plain = Vec::new();
    for (len, byte) in [(29, 9), (41, 11)] {
        plain.extend_from_slice(&[23, 3, 3, 0, len]);
        plain.extend(std::iter::repeat_n(byte, usize::from(len)));
    }
    // Vision continues the same CTR position after skipping the AEAD layer.
    let mut writer = AesCtr::new(b"test", &[7; 16]);
    let mut reader = AesCtr::new(b"test", &[7; 16]);
    writer.apply(&mut [0; 15]);
    reader.apply(&mut [0; 15]);
    let mut encoded = plain.clone();
    let mut write_mask = VisionRecordHeaderMask::default();
    for part in encoded.chunks_mut(3) {
        write_mask.apply(&mut writer, part, false);
    }
    assert_ne!(encoded[..5], plain[..5]);
    assert_ne!(encoded[34..39], plain[34..39]);
    assert_eq!(encoded[5..34], plain[5..34]);
    assert_eq!(encoded[39..], plain[39..]);

    let mut read_mask = VisionRecordHeaderMask::default();
    for part in encoded.chunks_mut(7) {
        read_mask.apply(&mut reader, part, true);
    }
    assert_eq!(encoded, plain);
}
