//! TLS 1.2 compatibility suites for browser-shaped clients.
//!
//! AWS-LC performs the combined CBC padding and MAC check. The record layer
//! never inspects unauthenticated padding or exposes partial plaintext.

use alloc::boxed::Box;

use craftls_aws_lc_record::{BLOCK_LEN, MAC_LEN, OpeningKey, SealingKey};

use super::tls12::{TLS12_ECDSA_SCHEMES, TLS12_RSA_SCHEMES, Tls12Prf};
use crate::crypto::SecureRandom;
use crate::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, KeyBlockShape, MessageDecrypter,
    MessageEncrypter, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload,
    Tls12AeadAlgorithm, UnsupportedOperationError, make_tls12_aad,
};
use crate::enums::CipherSuite;
use crate::error::Error;
use crate::msgs::fragmenter::MAX_FRAGMENT_LEN;
use crate::suites::{CipherSuiteCommon, ConnectionTrafficSecrets, SupportedCipherSuite};
use crate::tls12::Tls12CipherSuite;

pub(super) static CIPHER_SUITES: &[SupportedCipherSuite] = &[
    SupportedCipherSuite::Tls12(&suite(
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
        TLS12_ECDSA_SCHEMES,
        &AES_128,
    )),
    SupportedCipherSuite::Tls12(&suite(
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
        TLS12_ECDSA_SCHEMES,
        &AES_256,
    )),
    SupportedCipherSuite::Tls12(&suite(
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
        TLS12_RSA_SCHEMES,
        &AES_128,
    )),
    SupportedCipherSuite::Tls12(&suite(
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
        TLS12_RSA_SCHEMES,
        &AES_256,
    )),
];

pub(super) static RSA_CIPHER_SUITES: &[SupportedCipherSuite] = &[
    SupportedCipherSuite::Tls12(&rsa_suite(
        CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256,
        &super::tls12::AES128_GCM,
        &super::hash::SHA256,
        &RSA_PRF_SHA256,
    )),
    SupportedCipherSuite::Tls12(&rsa_suite(
        CipherSuite::TLS_RSA_WITH_AES_256_GCM_SHA384,
        &super::tls12::AES256_GCM,
        &super::hash::SHA384,
        &RSA_PRF_SHA384,
    )),
    SupportedCipherSuite::Tls12(&rsa_suite(
        CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA,
        &AES_128,
        &super::hash::SHA256,
        &RSA_PRF_SHA256,
    )),
    SupportedCipherSuite::Tls12(&rsa_suite(
        CipherSuite::TLS_RSA_WITH_AES_256_CBC_SHA,
        &AES_256,
        &super::hash::SHA256,
        &RSA_PRF_SHA256,
    )),
];

const fn rsa_suite(
    name: CipherSuite,
    algorithm: &'static dyn Tls12AeadAlgorithm,
    hash_provider: &'static dyn crate::crypto::hash::Hash,
    prf: &'static Tls12Prf,
) -> Tls12CipherSuite {
    Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: name,
            hash_provider,
            confidentiality_limit: 1 << 23,
        },
        kx: crate::crypto::KeyExchangeAlgorithm::RSA,
        sign: TLS12_RSA_SCHEMES,
        aead_alg: algorithm,
        prf_provider: prf,
    }
}

static RSA_PRF_SHA256: Tls12Prf = Tls12Prf(&aws_lc_rs::tls_prf::P_SHA256);
static RSA_PRF_SHA384: Tls12Prf = Tls12Prf(&aws_lc_rs::tls_prf::P_SHA384);

const fn suite(
    name: CipherSuite,
    signatures: &'static [crate::SignatureScheme],
    algorithm: &'static CbcAlgorithm,
) -> Tls12CipherSuite {
    Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: name,
            hash_provider: &super::hash::SHA256,
            confidentiality_limit: 1 << 23,
        },
        kx: crate::crypto::KeyExchangeAlgorithm::ECDHE,
        sign: signatures,
        aead_alg: algorithm,
        prf_provider: &Tls12Prf(&aws_lc_rs::tls_prf::P_SHA256),
    }
}

static AES_128: CbcAlgorithm = CbcAlgorithm(16);
static AES_256: CbcAlgorithm = CbcAlgorithm(32);
struct CbcAlgorithm(usize);

impl Tls12AeadAlgorithm for CbcAlgorithm {
    fn encrypter(
        &self,
        key: AeadKey,
        _: &[u8],
        _: &[u8],
        mac_key: &[u8],
    ) -> Box<dyn MessageEncrypter> {
        match SealingKey::new(key.as_ref(), mac_key) {
            Ok(key) => Box::new(CbcEncrypter(key)),
            Err(_) => <dyn MessageEncrypter>::invalid(),
        }
    }

    fn decrypter(&self, key: AeadKey, _: &[u8], mac_key: &[u8]) -> Box<dyn MessageDecrypter> {
        match OpeningKey::new(key.as_ref(), mac_key) {
            Ok(key) => Box::new(CbcDecrypter(key)),
            Err(_) => <dyn MessageDecrypter>::invalid(),
        }
    }

    fn mac_key_len(&self) -> usize {
        MAC_LEN
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        KeyBlockShape {
            enc_key_len: self.0,
            fixed_iv_len: 0,
            explicit_nonce_len: 0,
        }
    }

    fn extract_keys(
        &self,
        _: AeadKey,
        _: &[u8],
        _: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Err(UnsupportedOperationError)
    }
}

struct CbcEncrypter(SealingKey);
struct CbcDecrypter(OpeningKey);

impl MessageEncrypter for CbcEncrypter {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let plain_len = msg.payload.len();
        let total_len = self.encrypted_payload_len(plain_len);
        let mut payload = PrefixedPayload::with_capacity(total_len);
        let mut iv = [0; BLOCK_LEN];
        super::AwsLcRs.fill(&mut iv)?;
        payload.extend_from_slice(&iv);
        payload.extend_from_chunks(&msg.payload);
        payload.extend_from_slice(&[0; MAC_LEN + BLOCK_LEN][..total_len - BLOCK_LEN - plain_len]);
        let aad = make_tls12_aad(seq, msg.typ, msg.version, 0);
        let ciphertext = &mut payload.as_mut()[BLOCK_LEN..];
        let written = self
            .0
            .seal_in_place(&iv, aad[..11].try_into().unwrap(), ciphertext, plain_len)
            .map_err(|_| Error::EncryptError)?;
        payload.truncate(BLOCK_LEN + written);
        Ok(OutboundOpaqueMessage::new(msg.typ, msg.version, payload))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        BLOCK_LEN + ((payload_len + MAC_LEN) / BLOCK_LEN + 1) * BLOCK_LEN
    }
}

impl MessageDecrypter for CbcDecrypter {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        if msg.payload.len() < BLOCK_LEN * 3 || msg.payload.len() % BLOCK_LEN != 0 {
            return Err(Error::DecryptError);
        }
        let aad = make_tls12_aad(seq, msg.typ, msg.version, 0);
        let (iv, ciphertext) = msg.payload.split_at_mut(BLOCK_LEN);
        let written = self
            .0
            .open_in_place(
                (&*iv).try_into().unwrap(),
                aad[..11].try_into().unwrap(),
                ciphertext,
            )
            .map_err(|_| Error::DecryptError)?;
        if written > MAX_FRAGMENT_LEN {
            return Err(Error::PeerSentOversizedRecord);
        }
        Ok(msg.into_plain_message_range(BLOCK_LEN..BLOCK_LEN + written))
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use rcgen::{CertificateParams, KeyPair, KeyUsagePurpose, PKCS_RSA_SHA256};

    #[cfg(feature = "std")]
    #[test]
    fn tls12_ecdhe_cbc_handshake_and_records_in_both_directions() {
        for &suite in super::CIPHER_SUITES {
            let (signature_algorithm, _) = ecdhe_cbc_test_parameters(suite.suite());
            check_ecdhe_cbc_exchange(suite, signature_algorithm);
        }
    }

    #[cfg(feature = "std")]
    fn ecdhe_cbc_test_parameters(
        suite: super::CipherSuite,
    ) -> (&'static rcgen::SignatureAlgorithm, &'static str) {
        use rcgen::PKCS_ECDSA_P256_SHA256;

        use super::CipherSuite::*;

        match suite {
            TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA => {
                (&PKCS_ECDSA_P256_SHA256, "ECDHE-ECDSA-AES128-SHA")
            }
            TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA => {
                (&PKCS_ECDSA_P256_SHA256, "ECDHE-ECDSA-AES256-SHA")
            }
            TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA => (&PKCS_RSA_SHA256, "ECDHE-RSA-AES128-SHA"),
            TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA => (&PKCS_RSA_SHA256, "ECDHE-RSA-AES256-SHA"),
            _ => panic!("missing test parameters for {suite:?}"),
        }
    }

    #[cfg(feature = "std")]
    fn check_ecdhe_cbc_exchange(
        selected_suite: super::SupportedCipherSuite,
        signature_algorithm: &'static rcgen::SignatureAlgorithm,
    ) {
        use std::io::{Read, Write};
        use std::sync::Arc;

        use super::*;
        use crate::pki_types::PrivatePkcs8KeyDer;
        use crate::{
            ClientConfig, ClientConnection, Connection, RootCertStore, ServerConfig,
            ServerConnection,
        };

        let key = KeyPair::generate_for(signature_algorithm).unwrap();
        let cert = CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let mut provider = super::super::default_provider();
        provider.cipher_suites = vec![selected_suite];
        let provider = Arc::new(provider);
        let mut roots = RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let client_config = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&crate::version::TLS12])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let server_config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&crate::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap();
        let mut client = Connection::Client(
            ClientConnection::new(Arc::new(client_config), "localhost".try_into().unwrap())
                .unwrap(),
        );
        let mut server =
            Connection::Server(ServerConnection::new(Arc::new(server_config)).unwrap());

        fn transfer(sender: &mut Connection, receiver: &mut Connection) {
            let mut wire = vec![];
            while sender.wants_write() {
                assert_ne!(sender.write_tls(&mut wire).unwrap(), 0);
            }
            let mut input = wire.as_slice();
            while !input.is_empty() {
                assert_ne!(receiver.read_tls(&mut input).unwrap(), 0);
                receiver.process_new_packets().unwrap();
            }
        }

        for _ in 0..8 {
            transfer(&mut client, &mut server);
            transfer(&mut server, &mut client);
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
        }
        assert!(
            !client.is_handshaking() && !server.is_handshaking(),
            "{selected_suite:?}"
        );
        let exchange = |sender: &mut Connection, receiver: &mut Connection, byte| {
            assert_eq!(
                sender.protocol_version(),
                Some(crate::ProtocolVersion::TLSv1_2)
            );
            assert_eq!(
                sender.negotiated_cipher_suite().unwrap().suite(),
                selected_suite.suite()
            );
            let body = vec![byte; 32_769];
            let mut received = vec![0; body.len()];
            for (source, target) in body
                .chunks(MAX_FRAGMENT_LEN)
                .zip(received.chunks_mut(MAX_FRAGMENT_LEN))
            {
                sender.writer().write_all(source).unwrap();
                transfer(sender, receiver);
                receiver.reader().read_exact(target).unwrap();
            }
            assert_eq!(received, body);
        };
        exchange(&mut client, &mut server, 0x51);
        exchange(&mut server, &mut client, 0x72);
    }

    #[cfg(all(feature = "std", target_os = "linux"))]
    #[test]
    fn tls12_ecdhe_cbc_interoperates_with_openssl() {
        for &suite in super::CIPHER_SUITES {
            let (signature_algorithm, cipher) = ecdhe_cbc_test_parameters(suite.suite());
            check_cbc_exchange_with_openssl(
                suite,
                cipher,
                signature_algorithm,
                KeyUsagePurpose::DigitalSignature,
            );
        }
    }

    #[cfg(all(feature = "std", target_os = "linux"))]
    #[test]
    fn tls12_static_rsa_cbc_interoperates_with_openssl() {
        use super::CipherSuite::*;

        for &suite in super::RSA_CIPHER_SUITES {
            let cipher = match suite.suite() {
                TLS_RSA_WITH_AES_128_CBC_SHA => "AES128-SHA",
                TLS_RSA_WITH_AES_256_CBC_SHA => "AES256-SHA",
                TLS_RSA_WITH_AES_128_GCM_SHA256 | TLS_RSA_WITH_AES_256_GCM_SHA384 => continue,
                id => panic!("missing test parameters for {id:?}"),
            };
            check_cbc_exchange_with_openssl(
                suite,
                cipher,
                &PKCS_RSA_SHA256,
                KeyUsagePurpose::KeyEncipherment,
            );
        }
    }

    #[cfg(all(feature = "std", target_os = "linux"))]
    fn check_cbc_exchange_with_openssl(
        suite: super::SupportedCipherSuite,
        cipher: &str,
        signature_algorithm: &'static rcgen::SignatureAlgorithm,
        key_usage: KeyUsagePurpose,
    ) {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::sync::Arc;
        use std::time::Duration;

        use openssl::pkey::PKey;
        use openssl::ssl::{Ssl, SslContextBuilder, SslMethod, SslVersion};
        use openssl::x509::X509;

        use crate::{ClientConfig, ClientConnection, ProtocolVersion, RootCertStore, StreamOwned};

        let key = KeyPair::generate_for(signature_algorithm).unwrap();
        let mut params = CertificateParams::new(vec!["localhost".into()]).unwrap();
        params.key_usages = vec![key_usage];
        let cert = params.self_signed(&key).unwrap();
        let server_cert = X509::from_der(cert.der().as_ref()).unwrap();
        let server_key = PKey::private_key_from_der(&key.serialize_der()).unwrap();
        let timeout = Some(Duration::from_secs(5));
        let request = vec![0x51; 32_769];
        let response = vec![0x72; 32_769];

        let mut context = SslContextBuilder::new(SslMethod::tls_server()).unwrap();
        context
            .set_min_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
        context
            .set_max_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
        context.set_cipher_list(cipher).unwrap();
        context.set_certificate(&server_cert).unwrap();
        context.set_private_key(&server_key).unwrap();
        context.check_private_key().unwrap();
        let server = Ssl::new(&context.build()).unwrap();

        let mut provider = super::super::default_provider();
        provider.cipher_suites = vec![suite];
        let mut roots = RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&crate::version::TLS12])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let client =
            ClientConnection::new(Arc::new(config), "localhost".try_into().unwrap()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (peer, _) = listener.accept().unwrap();
        for stream in [&socket, &peer] {
            stream.set_read_timeout(timeout).unwrap();
            stream.set_write_timeout(timeout).unwrap();
        }

        std::thread::scope(|scope| {
            scope.spawn(|| {
                let mut tls = server.accept(peer).unwrap();
                assert_eq!(tls.ssl().version2(), Some(SslVersion::TLS1_2));
                assert_eq!(tls.ssl().current_cipher().unwrap().name(), cipher);
                let mut received = vec![0; request.len()];
                tls.read_exact(&mut received).unwrap();
                assert_eq!(received, request);
                tls.write_all(&response).unwrap();
            });
            let mut tls = StreamOwned::new(client, socket);
            tls.write_all(&request)
                .unwrap_or_else(|error| panic!("{cipher}: {error}"));
            assert_eq!(tls.conn.protocol_version(), Some(ProtocolVersion::TLSv1_2));
            assert_eq!(
                tls.conn.negotiated_cipher_suite().unwrap().suite(),
                suite.suite()
            );
            let mut received = vec![0; response.len()];
            tls.read_exact(&mut received).unwrap();
            assert_eq!(received, response);
        });
    }

    #[test]
    fn rejects_cbc_payload_with_partial_ciphertext_block() {
        use super::*;
        use crate::{ContentType, ProtocolVersion};

        let mut decrypter = CbcDecrypter(OpeningKey::new(&[0; 16], &[0; MAC_LEN]).unwrap());
        let mut payload = [0; BLOCK_LEN * 3 + 1];
        let record = InboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            &mut payload,
        );
        assert!(matches!(
            decrypter.decrypt(record, 0),
            Err(Error::DecryptError)
        ));
    }

    #[test]
    fn static_rsa_requires_a_certificate_key_that_can_encipher() {
        let key = KeyPair::generate_for(&PKCS_RSA_SHA256).unwrap();
        let mut params = CertificateParams::new(vec!["localhost".into()]).unwrap();
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let signing = params.self_signed(&key).unwrap();
        let secret = [0x42; 48];
        assert!(
            craftls_aws_lc_record::encrypt_rsa_premaster(signing.der().as_ref(), &secret).is_err()
        );
        params.key_usages.push(KeyUsagePurpose::KeyEncipherment);
        let encipherment = params.self_signed(&key).unwrap();
        let encrypted =
            craftls_aws_lc_record::encrypt_rsa_premaster(encipherment.der().as_ref(), &secret)
                .unwrap();
        assert_eq!(encrypted.len(), 256);
        assert!(craftls_aws_lc_record::encrypt_rsa_premaster(&[0; 24], &secret).is_err());
    }
}
