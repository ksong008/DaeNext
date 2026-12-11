use super::kdf::derive_key_bytes;
use super::{
    VlessEncryptionClient, VlessEncryptionMode, VlessEncryptionRtt, VlessEncryptionSpec,
    VlessEncryptionTicket,
};
use aes::Aes256;
use aes::cipher::{BlockEncrypt, KeyInit as BlockKeyInit};
#[cfg(feature = "experiment-aws-lc-encryption")]
use aws_lc_rs::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use getrandom::fill as random_fill;
use std::future::Future;
use std::io::{self, Error, ErrorKind, Result};
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
#[cfg(not(feature = "experiment-aws-lc-encryption"))]
use {
    boring::aead::{AeadCtx, Algorithm},
    foreign_types::ForeignType,
};

use super::mlkem::{DecapsulationKey, EncapsulationKey};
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

pub(super) fn cleanse_secret(bytes: &mut [u8]) {
    #[cfg(feature = "experiment-aws-lc-encryption")]
    zeroize::Zeroize::zeroize(bytes);
    #[cfg(not(feature = "experiment-aws-lc-encryption"))]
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
        // Keep the existing wire AEAD preference. Either algorithm is
        // supported by the record and handshake codecs.
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        if std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
        {
            return Self::Aes;
        }
        Self::ChaCha
    }
}

struct AeadState {
    #[cfg(feature = "experiment-aws-lc-encryption")]
    cipher: LessSafeKey,
    #[cfg(not(feature = "experiment-aws-lc-encryption"))]
    cipher: AeadCtx,
    algorithm: AeadAlgorithm,
    nonce: [u8; 12],
}

impl AeadState {
    fn new(algorithm: AeadAlgorithm, context: &[u8], key_material: &[u8]) -> Result<Self> {
        let key = SecretArray::from(derive_key_bytes(context, key_material));
        #[cfg(feature = "experiment-aws-lc-encryption")]
        let cipher = {
            let backend = match algorithm {
                AeadAlgorithm::Aes => &aead::AES_256_GCM,
                AeadAlgorithm::ChaCha => &aead::CHACHA20_POLY1305,
            };
            UnboundKey::new(backend, &key[..])
                .map(LessSafeKey::new)
                .map_err(|_| io_other("VLESS Encryption could not initialize AEAD"))?
        };
        #[cfg(not(feature = "experiment-aws-lc-encryption"))]
        let backend = match algorithm {
            AeadAlgorithm::Aes => Algorithm::aes_256_gcm(),
            AeadAlgorithm::ChaCha => Algorithm::chacha20_poly1305(),
        };
        #[cfg(not(feature = "experiment-aws-lc-encryption"))]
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
        self.seal_append(nonce, plaintext, aad, output)
    }

    #[cfg(feature = "experiment-aws-lc-encryption")]
    fn seal_append(
        &self,
        nonce: [u8; 12],
        plaintext: &[u8],
        aad: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<()> {
        let original = output.len();
        output.resize(original + plaintext.len() + AEAD_TAG_LEN, 0);
        let (ciphertext, tag) = output[original..].split_at_mut(plaintext.len());
        if self
            .cipher
            .seal_out_of_place_scatter(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                plaintext,
                ciphertext,
                &[],
                tag,
            )
            .is_err()
        {
            output.truncate(original);
            return Err(Error::new(
                ErrorKind::InvalidData,
                "VLESS Encryption seal failed",
            ));
        }
        Ok(())
    }

    #[cfg(not(feature = "experiment-aws-lc-encryption"))]
    fn seal_append(
        &self,
        nonce: [u8; 12],
        plaintext: &[u8],
        aad: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<()> {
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
        #[cfg(feature = "experiment-aws-lc-encryption")]
        self.cipher
            .open_in_place_separate_tag(
                Nonce::assume_unique_for_key(*nonce),
                Aad::from(aad),
                tag,
                payload,
            )
            .map_err(|_| io_other("VLESS Encryption open failed"))?;
        #[cfg(not(feature = "experiment-aws-lc-encryption"))]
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
        self.open_into(nonce, ciphertext, tag, aad, output)
    }

    #[cfg(feature = "experiment-aws-lc-encryption")]
    fn open_into(
        &self,
        nonce: [u8; 12],
        ciphertext: &[u8],
        tag: &[u8],
        aad: &[u8],
        output: &mut ReadBuf<'_>,
    ) -> Result<()> {
        let length = ciphertext.len();
        let slot = output.initialize_unfilled_to(length);
        self.cipher
            .open_separate_gather(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                ciphertext,
                tag,
                slot,
            )
            .map_err(|_| io_other("VLESS Encryption open failed"))?;
        output.advance(length);
        Ok(())
    }

    #[cfg(not(feature = "experiment-aws-lc-encryption"))]
    fn open_into(
        &self,
        nonce: [u8; 12],
        ciphertext: &[u8],
        tag: &[u8],
        aad: &[u8],
        output: &mut ReadBuf<'_>,
    ) -> Result<()> {
        let length = ciphertext.len();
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

#[cfg(test)]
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

#[derive(Debug)]
enum ReadState {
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

        let (pfs_mlkem_public, pfs_decapsulation) = DecapsulationKey::generate()?;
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
        pfs_key[..32].copy_from_slice(mlkem_secret.as_ref());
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
            let (ciphertext, secret) = key.encapsulate()?;
            relays.extend_from_slice(&ciphertext);
            nfs_key = SecretVec::from(secret.as_ref().to_vec());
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
mod tests {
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
        let cached =
            VlessEncryptedStream::handshake(ChunkedIo::new(Vec::new(), 10000), client.clone())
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
            read_aead: Some(
                AeadState::new(AeadAlgorithm::Aes, b"fixture-read", &[0x22; 32]).unwrap(),
            ),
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
            let mut aead =
                AeadState::new(AeadAlgorithm::Aes, b"fixture-write", &[0x11; 32]).unwrap();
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
}
