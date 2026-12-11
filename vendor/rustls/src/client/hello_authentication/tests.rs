use super::*;
use crate::client::{ClientConfig, ClientConnection, Resumption};
use crate::crypto::aws_lc_rs;
use crate::msgs::base::PayloadU16;
use crate::msgs::handshake::{
    HandshakeMessagePayload, HandshakePayload, HelloRetryRequest, HelloRetryRequestExtensions,
    SessionId,
};
use crate::msgs::message::{Message, MessagePayload};
use crate::pki_types::ServerName;
use crate::sync::Arc;
use crate::{CipherSuite, ProtocolVersion, RootCertStore, version};
use alloc::{vec, vec::Vec};
use core::sync::atomic::{AtomicUsize, Ordering};

#[derive(Debug, Default)]
struct Authentication {
    calls: AtomicUsize,
    hello: std::sync::Mutex<Vec<u8>>,
}

impl ClientHelloAuthentication for Authentication {
    fn authenticate(
        &self,
        exchange: &dyn ActiveKeyExchange,
        hello: &[u8],
    ) -> Result<[u8; 32], Error> {
        assert!(!exchange.pub_key().is_empty());
        assert_eq!(&hello[39..71], &[0; 32]);
        self.calls
            .fetch_add(1, Ordering::SeqCst);
        *self.hello.lock().unwrap() = hello.to_vec();
        Ok([7; 32])
    }

    fn server_hello(&self, _: &[u8]) -> Result<(), Error> {
        Ok(())
    }
}

fn config(authentication: Arc<Authentication>) -> ClientConfig {
    let mut config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&version::TLS13])
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    config.resumption = Resumption::disabled();
    config.hello_authentication = Some(authentication);
    config
}

#[test]
fn authentication_binds_the_exact_emitted_client_hello() {
    let authentication = Arc::new(Authentication::default());
    let mut connection = ClientConnection::new(
        Arc::new(config(authentication.clone())),
        ServerName::try_from("example.com").unwrap(),
    )
    .unwrap();
    let mut wire = Vec::new();
    connection.write_tls(&mut wire).unwrap();
    let mut expected = authentication
        .hello
        .lock()
        .unwrap()
        .clone();
    expected[39..71].fill(7);
    assert_eq!(&wire[5..], expected);
    assert_eq!(
        authentication
            .calls
            .load(Ordering::SeqCst),
        1
    );
}

#[cfg(feature = "tls12")]
#[test]
fn authentication_rejects_tls12_before_calling_the_hook() {
    let authentication = Arc::new(Authentication::default());
    let mut config = config(authentication.clone());
    config.versions = crate::versions::EnabledVersions::new(crate::ALL_VERSIONS);
    assert!(
        ClientConnection::new(
            Arc::new(config),
            ServerName::try_from("example.com").unwrap()
        )
        .is_err()
    );
    assert_eq!(
        authentication
            .calls
            .load(Ordering::SeqCst),
        0
    );
}

#[test]
fn authentication_rejects_quic_before_calling_the_hook() {
    let authentication = Arc::new(Authentication::default());
    assert!(
        crate::quic::ClientConnection::new(
            Arc::new(config(authentication.clone())),
            crate::quic::Version::V1,
            ServerName::try_from("example.com").unwrap(),
            Vec::new()
        )
        .is_err()
    );
    assert_eq!(
        authentication
            .calls
            .load(Ordering::SeqCst),
        0
    );
}

#[test]
fn authentication_rejects_hello_retry_without_authenticating_a_second_hello() {
    let authentication = Arc::new(Authentication::default());
    let mut connection = ClientConnection::new(
        Arc::new(config(authentication.clone())),
        ServerName::try_from("example.com").unwrap(),
    )
    .unwrap();
    let mut sent = Vec::new();
    connection.write_tls(&mut sent).unwrap();
    let hrr = Message {
        version: ProtocolVersion::TLSv1_3,
        payload: MessagePayload::handshake(HandshakeMessagePayload(
            HandshakePayload::HelloRetryRequest(HelloRetryRequest {
                cipher_suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
                legacy_version: ProtocolVersion::TLSv1_2,
                session_id: SessionId::from_bytes([7; 32]),
                extensions: HelloRetryRequestExtensions {
                    cookie: Some(PayloadU16::new(vec![1, 2, 3, 4])),
                    supported_versions: Some(ProtocolVersion::TLSv1_3),
                    ..Default::default()
                },
            }),
        )),
    };
    connection
        .read_tls(&mut hrr.into_wire_bytes().as_slice())
        .unwrap();
    let error = connection
        .process_new_packets()
        .unwrap_err();
    assert_eq!(
        error,
        Error::General("unsupported authenticated ClientHello mode".into())
    );
    assert_eq!(
        authentication
            .calls
            .load(Ordering::SeqCst),
        1
    );
}
