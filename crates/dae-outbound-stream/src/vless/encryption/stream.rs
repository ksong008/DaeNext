mod record_io;

use super::kdf::derive_key_bytes;
use super::{
    VlessEncryptionClient, VlessEncryptionMode, VlessEncryptionRtt, VlessEncryptionSpec,
    VlessEncryptionTicket,
};
use aes::Aes256;
use aes::cipher::{BlockEncrypt, KeyInit as BlockKeyInit};
use boring::aead::{AeadCtx, Algorithm};
use foreign_types::ForeignType;
use getrandom::fill as random_fill;
use record_io::ReadState;
use std::future::Future;
use std::io::{self, Error, ErrorKind, Result};
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::boring_mlkem::{DecapsulationKey, EncapsulationKey};
use x25519_dalek::{PublicKey, StaticSecret};

// Keep the encrypted record within the 16 KiB TLS-style payload ceiling.
const MAX_RECORD_PAYLOAD: usize = 16 * 1024;
const RECORD_HEADER_LEN: usize = 5;
const AEAD_TAG_LEN: usize = 16;
const MAX_RECORD_LEN: usize = 16_640;
const RECORD_BUFFER_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_NONCE: [u8; 12] = [0xff; 12];
const SERVER_PFS_RESPONSE_LEN: usize = 1088 + 32 + 16;

#[cfg(test)]
static SECRET_WIPE_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn cleanse_secret(bytes: &mut [u8]) {
    unsafe {
        boring_sys::OPENSSL_cleanse(bytes.as_mut_ptr().cast(), bytes.len());
    }
    #[cfg(test)]
    SECRET_WIPE_CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

struct SecretVec(Vec<u8>);

impl SecretVec {
    fn new() -> Self {
        Self(Vec::new())
    }

    fn extend_from_slice(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }
}

impl From<Vec<u8>> for SecretVec {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl Deref for SecretVec {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for SecretVec {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for SecretVec {
    fn drop(&mut self) {
        cleanse_secret(&mut self.0);
    }
}

struct SecretArray<const N: usize>([u8; N]);

impl<const N: usize> SecretArray<N> {
    fn zeroed() -> Self {
        Self([0; N])
    }

    fn copied(&self) -> [u8; N] {
        self.0
    }
}

impl<const N: usize> From<[u8; N]> for SecretArray<N> {
    fn from(bytes: [u8; N]) -> Self {
        Self(bytes)
    }
}

impl<const N: usize> Deref for SecretArray<N> {
    type Target = [u8; N];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<const N: usize> DerefMut for SecretArray<N> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<const N: usize> Drop for SecretArray<N> {
    fn drop(&mut self) {
        cleanse_secret(&mut self.0);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AeadAlgorithm {
    Aes,
    ChaCha,
}

impl AeadAlgorithm {
    fn preferred() -> Self {
        // Prefer AES-GCM where the CPU accelerates both AES and GHASH.
        // Both algorithms use the existing VLESS Encryption wire format.
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        if std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
        {
            return Self::Aes;
        }
        #[cfg(target_arch = "aarch64")]
        if std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull")
        {
            return Self::Aes;
        }
        Self::ChaCha
    }
}

struct AeadState {
    cipher: AeadCtx,
    algorithm: AeadAlgorithm,
    nonce: [u8; 12],
}

impl AeadState {
    fn new(algorithm: AeadAlgorithm, context: &[u8], key_material: &[u8]) -> Result<Self> {
        let key = SecretArray::from(derive_key_bytes(context, key_material));
        let backend = match algorithm {
            AeadAlgorithm::Aes => Algorithm::aes_256_gcm(),
            AeadAlgorithm::ChaCha => Algorithm::chacha20_poly1305(),
        };
        let cipher = AeadCtx::new(&backend, &key[..], AEAD_TAG_LEN)
            .map_err(|_| io_other("VLESS Encryption could not initialize AEAD"))?;
        Ok(Self {
            cipher,
            algorithm,
            nonce: [0; 12],
        })
    }

    fn algorithm(&self) -> AeadAlgorithm {
        self.algorithm
    }

    fn nonce_next(nonce: &mut [u8; 12]) -> [u8; 12] {
        for index in (0..12).rev() {
            nonce[index] = nonce[index].wrapping_add(1);
            if nonce[index] != 0 {
                break;
            }
        }
        *nonce
    }

    fn seal_next(&mut self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let mut ciphertext = Vec::new();
        self.seal_next_append(plaintext, aad, &mut ciphertext)?;
        Ok(ciphertext)
    }

    fn seal_next_append(
        &mut self,
        plaintext: &[u8],
        aad: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<()> {
        let nonce = Self::nonce_next(&mut self.nonce);
        let length = plaintext.len() + AEAD_TAG_LEN;
        output.reserve(length);
        let slot = &mut output.spare_capacity_mut()[..length];
        let mut written = 0;
        // SAFETY: The reserved output is writable for `length` bytes and does not
        // overlap the inputs. BoringSSL initializes the reported bytes on success.
        let ok = unsafe {
            boring_sys::EVP_AEAD_CTX_seal(
                self.cipher.as_ptr(),
                slot.as_mut_ptr().cast(),
                &mut written,
                slot.len(),
                nonce.as_ptr(),
                nonce.len(),
                plaintext.as_ptr(),
                plaintext.len(),
                aad.as_ptr(),
                aad.len(),
            )
        };
        if ok != 1 || written != length {
            let _ = boring::error::ErrorStack::get();
            return Err(Error::new(
                ErrorKind::InvalidData,
                "VLESS Encryption seal failed",
            ));
        }
        // SAFETY: The successful seal initialized exactly `written` spare bytes.
        unsafe { output.set_len(output.len() + written) };
        Ok(())
    }

    fn open_next(&mut self, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let nonce = Self::nonce_next(&mut self.nonce);
        self.open_with_nonce(&nonce, ciphertext, aad)
    }

    fn open_next_in_place(&mut self, ciphertext: &mut Vec<u8>, aad: &[u8]) -> Result<()> {
        let nonce = Self::nonce_next(&mut self.nonce);
        self.open_in_place(&nonce, ciphertext, aad)
    }

    fn payload_len(record_len: usize) -> Result<usize> {
        record_len
            .checked_sub(AEAD_TAG_LEN)
            .ok_or_else(|| io_other("VLESS Encryption record is shorter than its AEAD tag"))
    }

    fn open_in_place(
        &mut self,
        nonce: &[u8; 12],
        ciphertext: &mut Vec<u8>,
        aad: &[u8],
    ) -> Result<()> {
        let payload_len = Self::payload_len(ciphertext.len())?;
        let (payload, tag) = ciphertext.split_at_mut(payload_len);
        self.cipher
            .open_in_place_mut(nonce, payload, tag, aad)
            .map_err(|_| io_other("VLESS Encryption open failed"))?;
        ciphertext.truncate(payload_len);
        Ok(())
    }

    fn open_with_nonce(
        &mut self,
        nonce: &[u8; 12],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        let mut plaintext = ciphertext.to_vec();
        self.open_in_place(nonce, &mut plaintext, aad)?;
        Ok(plaintext)
    }

    fn open_next_into(
        &mut self,
        ciphertext: &[u8],
        aad: &[u8],
        output: &mut ReadBuf<'_>,
    ) -> Result<()> {
        let length = Self::payload_len(ciphertext.len())?;
        let nonce = Self::nonce_next(&mut self.nonce);
        let (ciphertext, tag) = ciphertext.split_at(length);
        // SAFETY: The destination has room for the full record and is disjoint
        // from the inputs. BoringSSL writes but does not read the destination.
        let ok = unsafe {
            let slot = &mut output.unfilled_mut()[..length];
            boring_sys::EVP_AEAD_CTX_open_gather(
                self.cipher.as_ptr(),
                slot.as_mut_ptr().cast(),
                nonce.as_ptr(),
                nonce.len(),
                ciphertext.as_ptr(),
                ciphertext.len(),
                tag.as_ptr(),
                tag.len(),
                aad.as_ptr(),
                aad.len(),
            )
        };
        if ok != 1 {
            let _ = boring::error::ErrorStack::get();
            return Err(io_other("VLESS Encryption open failed"));
        }
        // SAFETY: Authentication succeeded and BoringSSL initialized the output.
        unsafe { output.assume_init(length) };
        output.advance(length);
        Ok(())
    }

    fn open_record(
        &mut self,
        ciphertext: &mut Vec<u8>,
        header: &[u8],
        key_material: &[u8],
        output: &mut ReadBuf<'_>,
    ) -> Result<()> {
        let payload_len = Self::payload_len(ciphertext.len())?;
        let next_cipher = if self.nonce == MAX_NONCE {
            let mut context = Vec::with_capacity(header.len() + ciphertext.len());
            context.extend_from_slice(header);
            context.extend_from_slice(ciphertext);
            Some(Self::new(self.algorithm(), &context, key_material)?)
        } else {
            None
        };
        if payload_len <= output.remaining() {
            self.open_next_into(ciphertext, header, output)?;
            ciphertext.clear();
        } else {
            self.open_next_in_place(ciphertext, header)?;
        }
        if let Some(next_cipher) = next_cipher {
            *self = next_cipher;
        }
        Ok(())
    }
}

struct AesCtr {
    cipher: Aes256,
    counter: [u8; 16],
    block: [u8; 16],
    offset: usize,
}

impl AesCtr {
    /// Xray's camouflage CTR uses the fixed BLAKE3 derive-key context
    /// `VLESS`, with the caller-provided material as the derive input.
    /// Keeping this separate from the AEAD context is important: the relay
    /// public-key XOR and the `random` record-header camouflage are not
    /// derived from their wire context bytes.
    fn new(key_material: &[u8], iv: &[u8; 16]) -> Self {
        let mut key = derive_key_bytes(b"VLESS", key_material);
        let state = Self {
            cipher: Aes256::new_from_slice(&key).expect("VLESS CTR key length"),
            counter: *iv,
            block: [0; 16],
            offset: 16,
        };
        cleanse_secret(&mut key);
        state
    }

    fn apply(&mut self, data: &mut [u8]) {
        for byte in data {
            if self.offset == 16 {
                self.block = self.counter;
                self.cipher.encrypt_block((&mut self.block).into());
                self.offset = 0;
                for index in (0..16).rev() {
                    self.counter[index] = self.counter[index].wrapping_add(1);
                    if self.counter[index] != 0 {
                        break;
                    }
                }
            }
            *byte ^= self.block[self.offset];
            self.offset += 1;
        }
    }
}

impl Drop for AesCtr {
    fn drop(&mut self) {
        cleanse_secret(&mut self.counter);
        cleanse_secret(&mut self.block);
        self.offset = 0;
    }
}

#[derive(Default)]
struct VisionRecordHeaderMask {
    header: [u8; RECORD_HEADER_LEN],
    filled: usize,
    body_remaining: usize,
}

impl VisionRecordHeaderMask {
    fn apply(&mut self, ctr: &mut AesCtr, mut bytes: &mut [u8], decode: bool) {
        while !bytes.is_empty() {
            let skip = self.body_remaining.min(bytes.len());
            self.body_remaining -= skip;
            bytes = &mut bytes[skip..];
            if bytes.is_empty() {
                break;
            }

            let count = (RECORD_HEADER_LEN - self.filled).min(bytes.len());
            let (header_bytes, rest) = bytes.split_at_mut(count);
            let header = &mut self.header[self.filled..self.filled + count];
            if decode {
                ctr.apply(header_bytes);
            }
            header.copy_from_slice(header_bytes);
            if !decode {
                ctr.apply(header_bytes);
            }
            self.filled += count;
            if self.filled == RECORD_HEADER_LEN {
                if self.header[..3] == [23, 3, 3] {
                    self.body_remaining =
                        u16::from_be_bytes([self.header[3], self.header[4]]).into();
                }
                self.filled = 0;
            }
            bytes = rest;
        }
    }
}

pub struct VlessEncryptedStream<S> {
    inner: S,
    write_aead: AeadState,
    read_aead: Option<AeadState>,
    united_key: SecretVec,
    write_ctr: Option<AesCtr>,
    read_ctr: Option<AesCtr>,
    prewrite: Vec<u8>,
    pending_write: Vec<u8>,
    pending_offset: usize,
    read_state: ReadState,
    read_plain: Vec<u8>,
    read_plain_offset: usize,
    record_buffer_idle: Option<Pin<Box<tokio::time::Sleep>>>,
    waiting_on_record: bool,
    vision_raw_read_handoff_requested: bool,
    vision_raw_read_handoff_active: bool,
    vision_raw_write_handoff_requested: bool,
    vision_raw_write_handoff_active: bool,
    vision_read_header_mask: VisionRecordHeaderMask,
    vision_write_header_mask: VisionRecordHeaderMask,
    used_cached_ticket_identity: Option<[u8; 32]>,
    client: VlessEncryptionClient,
}

impl<S> Unpin for VlessEncryptedStream<S> where S: Unpin {}

impl<S> VlessEncryptedStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    pub async fn handshake(mut inner: S, client: VlessEncryptionClient) -> Result<Self> {
        let spec = &client.spec;
        let mut iv = [0_u8; 16];
        random_fill(&mut iv).map_err(|error| io_other(error.to_string()))?;
        let (relays, nfs_key) = build_relays(spec, &iv)?;
        let iv_and_relays_len = 16 + relays.len();
        let algorithm = AeadAlgorithm::preferred();
        let mut nfs_aead = AeadState::new(algorithm, &iv, &nfs_key)?;
        let mut prewrite = Vec::new();
        let read_state;
        let mut read_aead: Option<AeadState> = None;
        let mut write_ctr: Option<AesCtr> = None;
        let mut read_ctr: Option<AesCtr> = None;
        let mut united_key = SecretVec::new();
        if spec.rtt == VlessEncryptionRtt::ZeroRtt {
            let ticket = {
                let mut cached = client.ticket_guard();
                if cached
                    .as_ref()
                    .is_some_and(|ticket| ticket.expires_at <= Instant::now())
                {
                    *cached = None;
                }
                cached.clone()
            };
            if let Some(ticket) = ticket {
                let ticket_identity = cached_ticket_identity(&ticket);
                united_key.extend_from_slice(&ticket.pfs_key);
                united_key.extend_from_slice(&nfs_key);
                let mut prefix = Vec::with_capacity(iv_and_relays_len + 50);
                prefix.extend_from_slice(&iv);
                prefix.extend_from_slice(&relays);
                prefix.extend_from_slice(&nfs_aead.seal_next(&[0, 32], &[])?);
                let encrypted_ticket = nfs_aead.seal_next(&ticket.ticket, &[])?;
                prefix.extend_from_slice(&encrypted_ticket);
                prewrite = prefix;
                let write_aead = AeadState::new(algorithm, &encrypted_ticket, &united_key)?;
                if spec.mode.random_records() {
                    write_ctr = Some(AesCtr::new(&united_key, &iv));
                }
                read_state = ReadState::ServerRandom {
                    buffer: [0; 16],
                    filled: 0,
                };
                return Ok(Self {
                    inner,
                    write_aead,
                    read_aead,
                    united_key,
                    write_ctr,
                    read_ctr,
                    prewrite,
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
                    used_cached_ticket_identity: Some(ticket_identity),
                    client,
                });
            }
        }

        let (pfs_mlkem_public, pfs_decapsulation) = DecapsulationKey::generate();
        let mut x25519_private_bytes = SecretArray::<32>::zeroed();
        random_fill(&mut *x25519_private_bytes).map_err(|error| io_other(error.to_string()))?;
        let x25519_private = StaticSecret::from(x25519_private_bytes.copied());
        let x25519_public = PublicKey::from(&x25519_private);
        let mut pfs_public = Vec::with_capacity(1216);
        pfs_public.extend_from_slice(&pfs_mlkem_public);
        pfs_public.extend_from_slice(x25519_public.as_bytes());

        let padding = spec.padding.encoded_fragment_lengths();
        let padding_plain_len = padding.0.iter().sum::<usize>();
        let padding_total_len = padding_plain_len;
        if padding_total_len < 35 {
            return Err(io_other(
                "VLESS Encryption sampled padding is below 35 bytes",
            ));
        }
        let pfs_cipher_len = 18 + pfs_public.len() + 16;
        let mut pfs_exchange = Vec::with_capacity(pfs_cipher_len);
        // The length field is the ciphertext size that follows it (the
        // 1216-byte PFS public key plus its 16-byte AEAD tag), matching
        // Xray's `pfsKeyExchangeLength - 18` calculation.
        pfs_exchange.extend_from_slice(&nfs_aead.seal_next(
            &encode_len(pfs_public.len().saturating_add(AEAD_TAG_LEN)),
            &[],
        )?);
        pfs_exchange.extend_from_slice(&nfs_aead.seal_next(&pfs_public, &[])?);
        debug_assert_eq!(pfs_exchange.len(), pfs_cipher_len);
        let mut padding_exchange = vec![0_u8; padding_total_len];
        let padding_length_cipher =
            nfs_aead.seal_next(&encode_len(padding_total_len.saturating_sub(18)), &[])?;
        if padding_length_cipher.len() != 18 {
            return Err(io_other("VLESS Encryption padding length framing failed"));
        }
        padding_exchange[..18].copy_from_slice(&padding_length_cipher);
        let padding_data_len = padding_total_len.saturating_sub(34);
        let padding_data_cipher = nfs_aead.seal_next(&vec![0_u8; padding_data_len], &[])?;
        if padding_data_cipher.len() != padding_data_len + 16 {
            return Err(io_other("VLESS Encryption padding framing failed"));
        }
        if 18 + padding_data_cipher.len() != padding_exchange.len() {
            return Err(io_other("VLESS Encryption padding length mismatch"));
        }
        padding_exchange[18..].copy_from_slice(&padding_data_cipher);

        let mut client_hello =
            Vec::with_capacity(iv_and_relays_len + pfs_exchange.len() + padding_exchange.len());
        client_hello.extend_from_slice(&iv);
        client_hello.extend_from_slice(&relays);
        client_hello.extend_from_slice(&pfs_exchange);
        client_hello.extend_from_slice(&padding_exchange);
        let mut fragment_lengths = padding.0;
        fragment_lengths[0] =
            fragment_lengths[0].saturating_add(iv_and_relays_len + pfs_exchange.len());
        let mut cursor = 0usize;
        for (index, length) in fragment_lengths.into_iter().enumerate() {
            let end = cursor.saturating_add(length);
            if end > client_hello.len() {
                return Err(io_other(
                    "VLESS Encryption handshake fragmentation overflow",
                ));
            }
            inner.write_all(&client_hello[cursor..end]).await?;
            inner.flush().await?;
            cursor = end;
            if let Some(gap) = padding.1.get(index)
                && !gap.is_zero()
            {
                tokio::time::sleep(*gap).await;
            }
        }
        if cursor != client_hello.len() {
            return Err(io_other(
                "VLESS Encryption handshake fragmentation underflow",
            ));
        }

        let mut encrypted_peer_pfs = vec![0_u8; SERVER_PFS_RESPONSE_LEN];
        inner.read_exact(&mut encrypted_peer_pfs).await?;
        let max_nonce = MAX_NONCE;
        let peer_pfs_plain =
            SecretVec::from(nfs_aead.open_with_nonce(&max_nonce, &encrypted_peer_pfs, &[])?);
        if peer_pfs_plain.len() != 1120 {
            return Err(io_other(
                "VLESS Encryption server PFS response length mismatch",
            ));
        }
        let mlkem_secret = pfs_decapsulation
            .decapsulate(&peer_pfs_plain[..1088])
            .map_err(|_| io_other("VLESS ML-KEM-768 decapsulation failed"))?;
        let server_x25519_public = PublicKey::from(
            <[u8; 32]>::try_from(&peer_pfs_plain[1088..1120])
                .map_err(|_| io_other("VLESS X25519 server public key length mismatch"))?,
        );
        let x25519_secret = x25519_private.diffie_hellman(&server_x25519_public);
        let mut pfs_key = SecretArray::<64>::zeroed();
        pfs_key[..32].copy_from_slice(mlkem_secret.as_bytes());
        pfs_key[32..].copy_from_slice(x25519_secret.as_bytes());
        united_key.extend_from_slice(&*pfs_key);
        united_key.extend_from_slice(&nfs_key);
        let write_aead = AeadState::new(algorithm, &pfs_public, &united_key)?;
        let mut peer_aead = AeadState::new(algorithm, &peer_pfs_plain, &united_key)?;

        let mut encrypted_ticket = [0_u8; 32];
        inner.read_exact(&mut encrypted_ticket).await?;
        let ticket = SecretVec::from(peer_aead.open_next(&encrypted_ticket, &[])?);
        if ticket.len() != 16 {
            return Err(io_other("VLESS Encryption ticket length mismatch"));
        }
        let mut ticket_bytes = SecretArray::<16>::zeroed();
        ticket_bytes.copy_from_slice(&ticket);
        let server_seconds = u16::from_be_bytes([ticket[0], ticket[1]]) as u64;
        // The actual ticket duration is encoded in the first two bytes by
        // Xray. A zero value means no 0-RTT cache is admitted.
        if spec.rtt == VlessEncryptionRtt::ZeroRtt && server_seconds != 0 {
            let mut guard = client.ticket_guard();
            *guard = Some(VlessEncryptionTicket {
                expires_at: Instant::now() + Duration::from_secs(server_seconds),
                pfs_key: pfs_key.copied(),
                ticket: ticket_bytes.copied(),
            });
        }

        let mut encrypted_padding_len = [0_u8; 18];
        inner.read_exact(&mut encrypted_padding_len).await?;
        let padding_len_plain = peer_aead.open_next(&encrypted_padding_len, &[])?;
        if padding_len_plain.len() != 2 {
            return Err(io_other("VLESS Encryption server padding length mismatch"));
        }
        let peer_padding_len =
            u16::from_be_bytes([padding_len_plain[0], padding_len_plain[1]]) as usize;
        read_state = ReadState::PeerPadding {
            buffer: vec![0_u8; peer_padding_len],
            filled: 0,
        };
        if spec.mode.random_records() {
            write_ctr = Some(AesCtr::new(&united_key, &iv));
            read_ctr = Some(AesCtr::new(&united_key, &ticket_bytes));
        }
        read_aead = Some(peer_aead);
        Ok(Self {
            inner,
            write_aead,
            read_aead,
            united_key,
            write_ctr,
            read_ctr,
            prewrite,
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
        })
    }

    pub fn into_inner(self) -> S {
        self.inner
    }

    pub fn mode(&self) -> VlessEncryptionMode {
        self.client.spec.mode
    }

    /// Bypass the VLESS AEAD record layer after Vision's direct command.
    /// In random mode Xray continues masking the inner TLS record headers.
    pub fn request_vision_raw_read_handoff(&mut self) {
        self.vision_raw_read_handoff_requested = true;
    }

    pub fn vision_raw_handoff_active(&self) -> bool {
        self.vision_raw_read_handoff_active
    }

    pub fn request_vision_raw_write_handoff(&mut self) {
        self.vision_raw_write_handoff_requested = true;
    }

    fn activate_vision_raw_read_handoff(&mut self) {
        if self.vision_raw_read_handoff_requested && self.read_plain_offset >= self.read_plain.len()
        {
            self.vision_raw_read_handoff_requested = false;
            self.vision_raw_read_handoff_active = true;
        }
    }

    fn activate_vision_raw_write_handoff(&mut self) {
        if self.vision_raw_write_handoff_requested
            && self.pending_offset >= self.pending_write.len()
        {
            self.vision_raw_write_handoff_requested = false;
            self.vision_raw_write_handoff_active = true;
        }
    }

    fn build_record(&mut self, payload: &[u8]) -> Result<()> {
        let length = payload.len().saturating_add(AEAD_TAG_LEN);
        if length > u16::MAX as usize || length + RECORD_HEADER_LEN > MAX_RECORD_LEN {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "VLESS Encryption record is too large",
            ));
        }
        let mut header = [0_u8; RECORD_HEADER_LEN];
        header[..3].copy_from_slice(&[23, 3, 3]);
        header[3..].copy_from_slice(&(length as u16).to_be_bytes());
        self.pending_write.clear();
        self.pending_offset = 0;
        if !self.prewrite.is_empty() {
            if self.pending_write.capacity() < self.prewrite.len() {
                self.pending_write = std::mem::take(&mut self.prewrite);
            } else {
                self.pending_write.append(&mut self.prewrite);
            }
        }
        let record_start = self.pending_write.len();
        self.pending_write
            .reserve(RECORD_HEADER_LEN + payload.len() + AEAD_TAG_LEN);
        self.pending_write.extend_from_slice(&header);
        let payload_offset = self.pending_write.len();
        let reset = self.write_aead.nonce == MAX_NONCE;
        self.write_aead
            .seal_next_append(payload, &header, &mut self.pending_write)?;
        // Xray rekeys from the record that wrapped the nonce to zero, before
        // applying any random-mode header camouflage.
        if reset {
            self.write_aead = AeadState::new(
                self.write_aead.algorithm(),
                &self.pending_write[record_start..],
                &self.united_key,
            )?;
        }
        if let Some(ctr) = &mut self.write_ctr {
            ctr.apply(&mut self.pending_write[record_start..payload_offset]);
        }
        Ok(())
    }

    fn evict_used_ticket(&self) -> bool {
        let Some(expected_identity) = self.used_cached_ticket_identity else {
            return false;
        };
        {
            let mut guard = self.client.ticket_guard();
            // Xray treats an invalid 0-RTT response as a stale or replayed
            // ticket and forces the next connection through a full handshake.
            // Keeping a still-in-TTL ticket after an invalid record would
            // make every subsequent request reuse the same bad state.
            if guard
                .as_ref()
                .is_some_and(|ticket| cached_ticket_identity(ticket) == expected_identity)
            {
                guard.take();
                return true;
            }
        }
        false
    }
}

fn cached_ticket_identity(ticket: &VlessEncryptionTicket) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&ticket.pfs_key);
    hasher.update(&ticket.ticket);
    *hasher.finalize().as_bytes()
}

fn build_relays(spec: &VlessEncryptionSpec, iv: &[u8; 16]) -> Result<(Vec<u8>, SecretVec)> {
    let mut relays = Vec::new();
    let mut nfs_key = SecretVec::new();
    let mut last_ctr: Option<AesCtr> = None;
    for (index, public_key) in spec.public_keys.iter().enumerate() {
        let relay_offset = relays.len();
        if public_key.len() == 32 {
            let key = PublicKey::from(
                <[u8; 32]>::try_from(public_key.as_slice())
                    .map_err(|_| io_other("VLESS X25519 key length mismatch"))?,
            );
            let mut private_bytes = SecretArray::<32>::zeroed();
            random_fill(&mut *private_bytes).map_err(|error| io_other(error.to_string()))?;
            let private = StaticSecret::from(private_bytes.copied());
            let public = PublicKey::from(&private);
            relays.extend_from_slice(public.as_bytes());
            nfs_key = SecretVec::from(private.diffie_hellman(&key).as_bytes().to_vec());
            if spec.mode.xor_public_key() {
                let mut ctr = AesCtr::new(public_key, iv);
                ctr.apply(&mut relays[relay_offset..relay_offset + 32]);
            }
        } else {
            let key = EncapsulationKey::from_encoded(public_key)
                .map_err(|_| io_other("invalid VLESS ML-KEM-768 client public key"))?;
            let (ciphertext, secret) = key.encapsulate();
            relays.extend_from_slice(&ciphertext);
            nfs_key = SecretVec::from(secret.as_bytes().to_vec());
            if spec.mode.xor_public_key() {
                let mut ctr = AesCtr::new(public_key, iv);
                ctr.apply(&mut relays[relay_offset..relay_offset + 1088]);
            }
        }
        if let Some(ctr) = &mut last_ctr {
            ctr.apply(&mut relays[relay_offset..relay_offset + 32]);
        }
        if index + 1 != spec.public_keys.len() {
            let next_hash = blake3::hash(&spec.public_keys[index + 1]);
            let link_start = relays.len();
            relays.extend_from_slice(&[0_u8; 32]);
            let mut ctr = AesCtr::new(&nfs_key, iv);
            let mut linked = next_hash.as_bytes().to_owned();
            ctr.apply(&mut linked);
            relays[link_start..link_start + 32].copy_from_slice(&linked);
            last_ctr = Some(ctr);
        }
    }
    if nfs_key.len() != 32 {
        return Err(io_other(
            "VLESS Encryption static key exchange produced invalid secret",
        ));
    }
    Ok((relays, nfs_key))
}

fn encode_len(value: usize) -> [u8; 2] {
    (value as u16).to_be_bytes()
}

fn io_other(message: impl Into<String>) -> io::Error {
    Error::other(message.into())
}

#[cfg(test)]
mod tests;
