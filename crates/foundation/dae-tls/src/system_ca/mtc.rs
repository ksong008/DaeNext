use std::sync::Arc;

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{
    AlgorithmIdentifier, CertificateDer, InvalidSignature, ServerName,
    SignatureVerificationAlgorithm, TrustAnchor, UnixTime,
};
use rustls::server::ParsedCertificate;
use rustls::{CertificateError, DigitallySignedStruct, Error, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};

const PROOF_OID: &[u8] = b"\x06\x0a\x2b\x06\x01\x04\x01\x82\xda\x4b\x2f\x00";
const ISSUER_OID: &[u8] = b"\x06\x0a\x2b\x06\x01\x04\x01\x82\xda\x4b\x2f\x01";

#[derive(Clone, Debug, Default)]
pub(super) struct MtcTrust {
    valid_from: u64,
    expires: u64,
    ids: Arc<[u8]>,
    logs: Arc<[MtcLog]>,
}

#[derive(Debug)]
struct MtcLog {
    roots: RootCertStore,
    revoked: Vec<u64>,
}

#[derive(Debug)]
struct Verifier {
    standard: Arc<WebPkiServerVerifier>,
    mtc: MtcTrust,
}

impl MtcTrust {
    pub(super) fn from_wire(mut data: &[u8]) -> Option<Self> {
        if data.is_empty() {
            return Some(Self::default());
        }
        let valid_from = read_u64(&mut data)?;
        let expires = read_u64(&mut data)?;
        let ids = read_vector(&mut data)?.into();
        let mut logs = Vec::new();
        while !data.is_empty() {
            let (&len, rest) = data.split_first()?;
            let (oid, rest) = rest.split_at_checked(usize::from(len))?;
            data = rest;
            let trees = read_vector(&mut data)?;
            let (revoked, trailing) = read_vector(&mut data)?.as_chunks::<8>();
            if !trailing.is_empty() {
                return None;
            }
            let revoked = revoked.iter().copied().map(u64::from_be_bytes).collect();
            let mut attribute = ISSUER_OID.to_vec();
            attribute.extend(der(0x0c, relative_oid(oid)?.as_bytes()));
            let subject = der(0x31, &der(0x30, &attribute));
            let mut spki = der(0x30, PROOF_OID);
            let mut public_key = vec![0];
            public_key.extend_from_slice(trees);
            spki.extend(der(0x03, &public_key));
            logs.push(MtcLog {
                roots: RootCertStore {
                    roots: vec![TrustAnchor {
                        subject: subject.into(),
                        subject_public_key_info: spki.into(),
                        name_constraints: None,
                    }],
                },
                revoked,
            });
        }
        Some(Self {
            valid_from,
            expires,
            ids,
            logs: logs.into(),
        })
    }

    pub(super) fn advertised_ids(&self, now: UnixTime) -> &[u8] {
        if (self.valid_from..self.expires).contains(&now.as_secs()) {
            &self.ids
        } else {
            &[]
        }
    }

    pub(super) fn verifier(
        &self,
        standard: Arc<WebPkiServerVerifier>,
    ) -> Arc<dyn ServerCertVerifier> {
        if self.logs.is_empty() {
            return standard;
        }
        Arc::new(Verifier {
            standard,
            mtc: self.clone(),
        })
    }
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let Some((serial, issuer)) = mtc_leaf_identity(leaf.as_ref()) else {
            return self
                .standard
                .verify_server_cert(leaf, intermediates, name, ocsp, now);
        };
        let log = self
            .mtc
            .logs
            .iter()
            .find(|log| log.roots.roots[0].subject.as_ref() == issuer)
            .filter(|_| !self.mtc.advertised_ids(now).is_empty())
            .ok_or(CertificateError::UnknownIssuer)?;
        if log.revoked.binary_search(&serial).is_ok() {
            return Err(CertificateError::Revoked.into());
        }
        let cert = ParsedCertificate::try_from(leaf)?;
        rustls::client::verify_server_cert_signed_by_trust_anchor(
            &cert,
            &log.roots,
            &[],
            now,
            &[&MtcProof],
        )?;
        rustls::client::verify_server_name(&cert, name)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.standard
            .verify_tls12_signature(message, cert, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.standard
            .verify_tls13_signature(message, cert, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.standard.supported_verify_schemes()
    }
}

#[derive(Debug)]
struct MtcProof;

impl SignatureVerificationAlgorithm for MtcProof {
    fn verify_signature(
        &self,
        trees: &[u8],
        tbs: &[u8],
        proof: &[u8],
    ) -> Result<(), InvalidSignature> {
        let (start, end, root) = evaluate_proof(tbs, proof).ok_or(InvalidSignature)?;
        let (trees, trailing) = trees.as_chunks::<48>();
        let matches = trailing.is_empty()
            && trees.iter().any(|tree| {
                tree[..8] == start.to_be_bytes()
                    && tree[8..16] == end.to_be_bytes()
                    && tree[16..] == root
            });
        matches.then_some(()).ok_or(InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        AlgorithmIdentifier::from_slice(PROOF_OID)
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        AlgorithmIdentifier::from_slice(PROOF_OID)
    }
}

fn mtc_leaf_identity(mut data: &[u8]) -> Option<(u64, &[u8])> {
    let mut certificate = read_der(&mut data, 0x30)?.1;
    let mut tbs = read_der(&mut certificate, 0x30)?.1;
    if read_der(&mut certificate, 0x30)?.1 != PROOF_OID {
        return None;
    }
    let (serial, _, issuer) = read_tbs_identity(&mut tbs)?;
    Some((serial, issuer))
}

fn read_tbs_identity<'a>(tbs: &mut &'a [u8]) -> Option<(u64, &'a [u8], &'a [u8])> {
    let (version, _) = read_der(tbs, 0xa0)?;
    let serial = read_der(tbs, 0x02)?.1;
    if serial.first()? & 0x80 != 0 {
        return None;
    }
    let serial = serial.strip_prefix(&[0]).unwrap_or(serial);
    if serial.len() > 8 {
        return None;
    }
    let serial = serial
        .iter()
        .fold(0, |value, &byte| (value << 8) | u64::from(byte));
    if read_der(tbs, 0x30)?.1 != PROOF_OID {
        return None;
    }
    Some((serial, version, read_der(tbs, 0x30)?.1))
}

fn evaluate_proof(mut tbs: &[u8], mut proof: &[u8]) -> Option<(u64, u64, [u8; 32])> {
    let start = read_u64(&mut proof)?;
    let end = read_u64(&mut proof)?;
    let inclusion = read_vector(&mut proof)?;
    let _signatures = read_vector(&mut proof)?;
    if !proof.is_empty() || inclusion.len() % 32 != 0 {
        return None;
    }
    let mut body = read_der(&mut tbs, 0x30)?.1;
    let (serial, version, issuer) = read_tbs_identity(&mut body)?;
    if !(start..end).contains(&serial) {
        return None;
    }
    let validity = read_der(&mut body, 0x30)?.0;
    let subject = read_der(&mut body, 0x30)?.0;
    let spki = read_der(&mut body, 0x30)?.0;
    let mut entry = version.to_vec();
    entry.extend(der(0x30, issuer));
    entry.extend_from_slice(validity);
    entry.extend_from_slice(subject);
    entry.extend(der(0x04, &Sha256::digest(spki)));
    entry.extend_from_slice(body);
    let mut leaf = Sha256::new();
    leaf.update([0, 0, 1]);
    leaf.update(der(0x30, &entry));
    let mut hash: [u8; 32] = leaf.finalize().into();
    let mut index = serial - start;
    let mut last = end - start - 1;
    for sibling in inclusion.as_chunks::<32>().0 {
        if last == 0 {
            return None;
        }
        let mut node = Sha256::new();
        node.update([1]);
        if index & 1 != 0 || index == last {
            node.update(sibling);
            node.update(hash);
            while index != 0 && index & 1 == 0 {
                index >>= 1;
                last >>= 1;
            }
        } else {
            node.update(hash);
            node.update(sibling);
        }
        hash = node.finalize().into();
        index >>= 1;
        last >>= 1;
    }
    (last == 0).then_some((start, end, hash))
}

fn read_der<'a>(input: &mut &'a [u8], tag: u8) -> Option<(&'a [u8], &'a [u8])> {
    let original = *input;
    let ([actual, length], fields) = original.split_first_chunk()?;
    if *actual != tag {
        return None;
    }
    let (len, body) = match *length {
        len @ 0..=127 => (usize::from(len), fields),
        len @ 129..=131 => {
            let (bytes, body) = fields.split_at_checked(usize::from(len - 128))?;
            (
                bytes
                    .iter()
                    .fold(0, |n, &byte| (n << 8) | usize::from(byte)),
                body,
            )
        }
        _ => return None,
    };
    let (value, rest) = body.split_at_checked(len)?;
    *input = rest;
    Some((&original[..original.len() - rest.len()], value))
}

fn der(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut data = vec![tag];
    if value.len() < 128 {
        data.push(value.len() as u8);
    } else {
        let bytes = value.len().to_be_bytes();
        let first = bytes.iter().position(|&byte| byte != 0).unwrap();
        data.push(128 | (bytes.len() - first) as u8);
        data.extend_from_slice(&bytes[first..]);
    }
    data.extend_from_slice(value);
    data
}

fn relative_oid(bytes: &[u8]) -> Option<String> {
    let mut text = String::new();
    let mut component = 0_u64;
    for &byte in bytes {
        component = component
            .checked_mul(128)?
            .checked_add(u64::from(byte & 0x7f))?;
        if byte & 0x80 == 0 {
            if !text.is_empty() {
                text.push('.');
            }
            text.push_str(&component.to_string());
            component = 0;
        }
    }
    bytes.last().filter(|byte| *byte & 0x80 == 0).map(|_| text)
}

fn read_u64(input: &mut &[u8]) -> Option<u64> {
    let (bytes, rest) = input.split_first_chunk()?;
    *input = rest;
    Some(u64::from_be_bytes(*bytes))
}

fn read_vector<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (length, rest) = input.split_first_chunk()?;
    let (body, rest) = rest.split_at_checked(usize::from(u16::from_be_bytes(*length)))?;
    *input = rest;
    Some(body)
}
