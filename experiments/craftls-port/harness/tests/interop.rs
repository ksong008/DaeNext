use std::io::{Cursor, Read, Write};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::client::ClientHelloProfile;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, HandshakeKind, NamedGroup, RootCertStore};
use rustls::{ServerConfig, ServerConnection};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn provider(only_group: Option<NamedGroup>) -> Arc<CryptoProvider> {
    let mut provider = if only_group == Some(NamedGroup::secp521r1) {
        aws_lc_rs::browser_compatibility_provider()
    } else {
        aws_lc_rs::default_provider()
    };
    if let Some(group) = only_group {
        provider
            .kx_groups
            .retain(|candidate| candidate.name() == group);
    }
    Arc::new(provider)
}

fn configs(
    profile: Option<ClientHelloProfile>,
    alpn: &[u8],
    server_group: Option<NamedGroup>,
    trusted: bool,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = CertificateDer::from(identity.cert);
    let key = PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der());
    let mut roots = RootCertStore::empty();
    if trusted {
        roots.add(cert.clone()).unwrap();
    }
    let client_provider = match profile {
        Some(
            ClientHelloProfile::Chrome102
            | ClientHelloProfile::Firefox150
            | ClientHelloProfile::Safari27_2
            | ClientHelloProfile::Chrome155
            | ClientHelloProfile::Firefox105
            | ClientHelloProfile::Safari16_0,
        ) => Arc::new(aws_lc_rs::browser_compatibility_provider()),
        _ => provider(None),
    };
    let mut client = ClientConfig::builder_with_provider(client_provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols.push(alpn.to_vec());
    if let Some(profile) = profile {
        client = client.with_client_hello_profile(profile).unwrap();
    }
    let mut server = ServerConfig::builder_with_provider(provider(server_group))
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())
        .unwrap();
    server.alpn_protocols.push(alpn.to_vec());
    (Arc::new(client), Arc::new(server))
}

fn name() -> ServerName<'static> {
    ServerName::try_from("localhost").unwrap()
}

fn take<'a>(bytes: &mut &'a [u8], len: usize) -> &'a [u8] {
    let (head, rest) = bytes.split_at(len);
    *bytes = rest;
    head
}

fn byte(bytes: &mut &[u8]) -> u8 {
    take(bytes, 1)[0]
}

fn u16_value(bytes: &mut &[u8]) -> u16 {
    u16::from_be_bytes(take(bytes, 2).try_into().unwrap())
}

fn vector_u8<'a>(bytes: &mut &'a [u8]) -> &'a [u8] {
    let len = usize::from(byte(bytes));
    take(bytes, len)
}

fn vector_u16<'a>(bytes: &mut &'a [u8]) -> &'a [u8] {
    let len = usize::from(u16_value(bytes));
    take(bytes, len)
}

fn u16_list(bytes: &[u8]) -> Vec<u16> {
    let (pairs, remainder) = bytes.as_chunks::<2>();
    assert!(remainder.is_empty());
    pairs.iter().copied().map(u16::from_be_bytes).collect()
}

struct WireHello<'a> {
    ciphers: Vec<u16>,
    extensions: Vec<(u16, &'a [u8])>,
}

impl<'a> WireHello<'a> {
    fn parse_tcp(wire: &'a [u8]) -> Self {
        assert_eq!(wire[0], 22);
        Self::parse(&wire[5..])
    }

    fn parse(mut wire: &'a [u8]) -> Self {
        assert_eq!(byte(&mut wire), 1);
        let length = take(&mut wire, 3);
        let length = u32::from_be_bytes([0, length[0], length[1], length[2]]);
        let mut hello = take(&mut wire, length as usize);
        take(&mut hello, 34);
        vector_u8(&mut hello);
        let ciphers = u16_list(vector_u16(&mut hello));
        vector_u8(&mut hello);
        let mut wire_extensions = vector_u16(&mut hello);
        let mut extensions = Vec::new();
        while !wire_extensions.is_empty() {
            let id = u16_value(&mut wire_extensions);
            let body = vector_u16(&mut wire_extensions);
            assert!(!extensions.iter().any(|(existing, _)| *existing == id));
            extensions.push((id, body));
        }
        Self {
            ciphers,
            extensions,
        }
    }

    fn extension(&self, id: u16) -> Option<&'a [u8]> {
        self.extensions
            .iter()
            .find(|(key, _)| *key == id)
            .map(|(_, body)| *body)
    }

    fn key_shares(&self) -> Vec<(u16, usize)> {
        let mut body = self.extension(51).unwrap();
        let mut entries = vector_u16(&mut body);
        let mut shares = Vec::new();
        while !entries.is_empty() {
            shares.push((u16_value(&mut entries), vector_u16(&mut entries).len()));
        }
        shares
    }
}

fn is_grease(value: u16) -> bool {
    let [a, b] = value.to_be_bytes();
    a == b && a & 0xf == 0xa
}

fn fixture_ids(profile: &serde_json::Value, field: &str) -> Vec<u16> {
    profile[field]
        .as_array()
        .unwrap()
        .iter()
        .map(|id| u16::from_str_radix(id.as_str().unwrap(), 16).unwrap())
        .filter(|id| !is_grease(*id))
        .collect()
}

fn assert_reference_order(actual: &[u16], reference: &[u16]) {
    let actual_common: Vec<_> = actual
        .iter()
        .copied()
        .filter(|id| reference.contains(id))
        .collect();
    let mut expected: Vec<_> = reference
        .iter()
        .copied()
        .filter(|id| actual.contains(id))
        .collect();
    // Some uTLS sample lists repeat a signature scheme.
    expected.dedup();
    assert_eq!(actual_common, expected);
}

#[test]
fn chrome102_preserves_cipher_group_and_signature_order() {
    let (client, server) = configs(
        Some(ClientHelloProfile::Chrome102),
        b"h2",
        None,
        true,
        &[&rustls::version::TLS13, &rustls::version::TLS12],
    );
    let (connected, hellos) = handshake(client, server);
    assert_eq!(connected.alpn_protocol(), Some(&b"h2"[..]));
    // The 0.23.49 server prefers P-384. Chrome 102 still starts with just
    // X25519, so the server asks for P-384 in a HelloRetryRequest.
    assert_eq!(
        connected.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    assert_eq!(hellos.len(), 2);
    assert_eq!(
        WireHello::parse_tcp(&hellos[1]).key_shares(),
        [(0x0018, 97)]
    );
    assert_eq!(
        connected.negotiated_key_exchange_group().unwrap().name(),
        NamedGroup::secp384r1
    );
    let hello = WireHello::parse_tcp(&hellos[0]);
    assert!(is_grease(hello.ciphers[0]));
    assert!(is_grease(hello.extensions[0].0));
    assert!(is_grease(hello.extensions[hello.extensions.len() - 2].0));
    assert_eq!(hellos[0].len() - 5, 512);
    assert_eq!(hello.extensions.last().unwrap().0, 21);
    assert!(hello.extension(21).unwrap().iter().all(|byte| *byte == 0));
    assert_eq!(
        &hello.ciphers[1..],
        [
            0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
            0x009c, 0x009d, 0x002f, 0x0035
        ],
    );
    let groups = u16_list(vector_u16(&mut hello.extension(10).unwrap()));
    assert!(is_grease(groups[0]));
    assert_eq!(&groups[1..], [0x001d, 0x0017, 0x0018]);
    let shares = hello.key_shares();
    assert!(is_grease(shares[0].0));
    assert_eq!(&shares[1..], [(0x001d, 32)]);
    let signatures = u16_list(vector_u16(&mut hello.extension(13).unwrap()));
    assert_eq!(
        signatures,
        [
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601
        ]
    );
    assert_eq!(hello.extension(18), Some(&[][..]));
    assert_eq!(hello.extension(27), Some(&[2, 0, 2][..]));
}

#[test]
fn chrome102_connects_without_retry_when_the_server_selects_x25519() {
    let (client, server) = configs(
        Some(ClientHelloProfile::Chrome102),
        b"h2",
        Some(NamedGroup::X25519),
        true,
        &[&rustls::version::TLS13],
    );
    let (connected, hellos) = handshake(client, server);
    assert_eq!(hellos.len(), 1);
    assert_eq!(connected.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(
        connected.negotiated_key_exchange_group().unwrap().name(),
        NamedGroup::X25519
    );
}

#[test]
fn chrome132_requires_and_negotiates_the_hybrid_group() {
    let unsupported = ClientConfig::builder_with_provider(provider(Some(NamedGroup::X25519)))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    assert!(
        unsupported
            .with_client_hello_profile(ClientHelloProfile::Chrome132)
            .is_err()
    );

    for group in [NamedGroup::X25519MLKEM768, NamedGroup::X25519] {
        let (client, server) = configs(
            Some(ClientHelloProfile::Chrome132),
            b"h2",
            Some(group),
            true,
            &[&rustls::version::TLS13],
        );
        let (connection, hellos) = handshake(client.clone(), server.clone());
        assert_eq!(
            connection.negotiated_key_exchange_group().unwrap().name(),
            group
        );
        assert_eq!(connection.alpn_protocol(), Some(&b"h2"[..]));
        let (resumed, resumed_hellos) = handshake(client, server);
        assert_eq!(resumed.handshake_kind(), Some(HandshakeKind::Resumed));
        for wire in [&hellos[0], &resumed_hellos[0]] {
            let hello = WireHello::parse_tcp(wire);
            let shares = hello.key_shares();
            assert!(is_grease(shares[0].0));
            assert_eq!(&shares[1..], [(0x11ec, 1216), (0x001d, 32)]);
        }
    }
}

#[test]
fn firefox_and_safari_match_supported_utls_fields_and_connect() {
    let fixtures: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../testdata/rebuild-golden/outbound/protocol/utls_clienthello_profile.json"
    ))
    .unwrap();
    for (profile, fixture_name, uses_grease) in [
        (ClientHelloProfile::Firefox105, "firefox_105", false),
        (ClientHelloProfile::Safari16_0, "safari_16_0", true),
    ] {
        let reference = fixtures["samples"]
            .as_array()
            .unwrap()
            .iter()
            .find(|sample| sample["fingerprint"] == fixture_name)
            .unwrap();
        let reference = &reference["profile"];
        let (client, server) = configs(
            Some(profile),
            b"h2",
            None,
            true,
            &[&rustls::version::TLS13, &rustls::version::TLS12],
        );
        let (connected, hellos) = handshake(client.clone(), server.clone());
        assert_eq!(connected.alpn_protocol(), Some(&b"h2"[..]));
        let hello = WireHello::parse_tcp(&hellos[0]);
        assert_eq!(is_grease(hello.ciphers[0]), uses_grease);
        assert_eq!(is_grease(hello.extensions[0].0), uses_grease);
        assert_eq!(
            is_grease(hello.extensions[hello.extensions.len() - 2].0),
            uses_grease
        );
        assert_eq!(hellos[0].len() - 5, 512);
        assert_eq!(hello.extensions.last().unwrap().0, 21);
        assert_eq!(hello.extension(0xff01), Some(&[0][..]));
        assert_eq!(hello.extension(35).is_some(), !uses_grease);
        assert_eq!(hello.extension(27), uses_grease.then_some(&[2, 0, 1][..]));
        let groups = u16_list(vector_u16(&mut hello.extension(10).unwrap()));
        let classical_groups: Vec<_> = groups
            .iter()
            .copied()
            .filter(|id| !is_grease(*id))
            .collect();
        assert_eq!(classical_groups, [0x001d, 0x0017, 0x0018, 0x0019]);
        assert_eq!(hello.extension(18), uses_grease.then_some(&[][..]));
        let shares: Vec<_> = hello
            .key_shares()
            .into_iter()
            .filter(|(group, _)| !is_grease(*group))
            .collect();
        let expected: &[(u16, usize)] = if profile == ClientHelloProfile::Firefox105 {
            &[(0x001d, 32), (0x0017, 65)]
        } else {
            &[(0x001d, 32)]
        };
        assert_eq!(shares, expected);
        assert!(hello.ciphers.len() >= 9);
        assert_reference_order(&hello.ciphers, &fixture_ids(reference, "cipher_suites"));
        assert_reference_order(&groups, &fixture_ids(reference, "supported_groups"));
        assert_reference_order(
            &u16_list(vector_u16(&mut hello.extension(13).unwrap())),
            &fixture_ids(reference, "signature_schemes"),
        );
        let actual: Vec<_> = hello
            .extensions
            .iter()
            .map(|(id, _)| *id)
            .filter(|id| !is_grease(*id))
            .collect();
        let mut expected = fixture_ids(reference, "extension_types");
        expected.retain(|id| ![0x15, 0x1c, 0x22].contains(id));
        expected.push(0x15);
        assert_eq!(actual, expected, "{fixture_name}");

        let (resumed, hellos) = handshake(client, server);
        assert_eq!(resumed.handshake_kind(), Some(HandshakeKind::Resumed));
        assert_eq!(
            WireHello::parse_tcp(&hellos[0])
                .extensions
                .last()
                .unwrap()
                .0,
            41
        );

        let (client, server) =
            configs(Some(profile), b"h2", None, true, &[&rustls::version::TLS12]);
        let (connected, _) = handshake(client, server);
        assert_eq!(
            connected.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_2)
        );
    }
}

#[test]
fn profile_keeps_explicit_tls12_ticket_disable() {
    let (client, server) = configs(None, b"http/1.1", None, true, &[&rustls::version::TLS12]);
    let mut client = Arc::unwrap_or_clone(client);
    client.resumption = rustls::client::Resumption::disabled();
    let client = client
        .with_client_hello_profile(ClientHelloProfile::Firefox105)
        .unwrap();
    let (_, hellos) = handshake(Arc::new(client), server);
    assert!(WireHello::parse_tcp(&hellos[0]).extension(35).is_none());
}

fn handshake(
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
) -> (ClientConnection, Vec<Vec<u8>>) {
    let mut client = ClientConnection::new(client, name()).unwrap();
    let mut server = ServerConnection::new(server).unwrap();
    let mut hellos = Vec::new();
    for _ in 0..16 {
        let mut wire = Vec::new();
        if client.wants_write() {
            client.write_tls(&mut wire).unwrap();
            let mut remaining = wire.as_slice();
            while !remaining.is_empty() {
                let record_len = usize::from(u16::from_be_bytes([remaining[3], remaining[4]]));
                let record = take(&mut remaining, 5 + record_len);
                if record[0] == 22 && record.get(5) == Some(&1) {
                    hellos.push(record.to_vec());
                }
            }
            let mut input = Cursor::new(&wire);
            while input.position() < wire.len() as u64 {
                server.read_tls(&mut input).unwrap();
                server.process_new_packets().unwrap();
            }
        }
        wire.clear();
        if server.wants_write() {
            server.write_tls(&mut wire).unwrap();
            let mut input = Cursor::new(&wire);
            while input.position() < wire.len() as u64 {
                client.read_tls(&mut input).unwrap();
                client.process_new_packets().unwrap();
            }
        }
        if !client.is_handshaking() && !server.is_handshaking() && !server.wants_write() {
            assert_eq!(client.alpn_protocol(), server.alpn_protocol());
            client.writer().write_all(b"craftls").unwrap();
            wire.clear();
            client.write_tls(&mut wire).unwrap();
            server.read_tls(&mut Cursor::new(wire)).unwrap();
            server.process_new_packets().unwrap();
            let mut echo = [0; 7];
            server.reader().read_exact(&mut echo).unwrap();
            assert_eq!(&echo, b"craftls");
            return (client, hellos);
        }
    }
    panic!("handshake did not complete");
}

#[test]
fn chrome133_shapes_wire_and_resumes_with_psk_last() {
    let (client, server) = configs(
        Some(ClientHelloProfile::Chrome133),
        b"http/1.1",
        Some(NamedGroup::X25519MLKEM768),
        true,
        &[&rustls::version::TLS13, &rustls::version::TLS12],
    );
    let (full, hellos) = handshake(client.clone(), server.clone());
    let hello = WireHello::parse_tcp(&hellos[0]);
    assert_eq!(full.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(
        full.negotiated_key_exchange_group().unwrap().name(),
        NamedGroup::X25519MLKEM768,
    );
    assert!(is_grease(hello.ciphers[0]));
    assert_eq!(&hello.ciphers[1..4], &[0x1301, 0x1302, 0x1303]);
    let mut raw_versions = hello.extension(43).unwrap();
    let versions = u16_list(vector_u8(&mut raw_versions));
    assert!(is_grease(versions[0]));
    assert_eq!(&versions[1..], &[0x0304, 0x0303]);
    let mut raw_groups = hello.extension(10).unwrap();
    let groups = u16_list(vector_u16(&mut raw_groups));
    assert!(is_grease(groups[0]));
    assert_eq!(&groups[1..5], &[0x11ec, 0x001d, 0x0017, 0x0018]);
    let shares = hello.key_shares();
    assert_eq!(shares[..3], [(groups[0], 1), (0x11ec, 1216), (0x001d, 32)]);
    assert!(is_grease(hello.extensions.first().unwrap().0));
    assert!(is_grease(hello.extensions.last().unwrap().0));
    assert_ne!(
        hello.extensions.first().unwrap().0,
        hello.extensions.last().unwrap().0
    );
    assert_eq!(hello.extension(16), Some(&b"\x00\x09\x08http/1.1"[..]));
    assert!(hello.extension(27).is_some());

    let (resumed, hellos) = handshake(client, server);
    assert_eq!(resumed.handshake_kind(), Some(HandshakeKind::Resumed));
    let resumed_hello = WireHello::parse_tcp(&hellos[0]);
    assert_eq!(resumed_hello.extensions.last().unwrap().0, 41);
    assert!(is_grease(
        resumed_hello.extensions[resumed_hello.extensions.len() - 2].0
    ));
}

#[test]
fn chrome_connections_sharing_a_config_refresh_grease_and_extension_order() {
    let (config, _) = configs(
        Some(ClientHelloProfile::Chrome132),
        b"h2",
        None,
        true,
        &[&rustls::version::TLS13],
    );
    let mut grease_values = std::collections::BTreeSet::new();
    let mut extension_orders = std::collections::BTreeSet::new();

    for _ in 0..24 {
        let mut client = ClientConnection::new(Arc::clone(&config), name()).unwrap();
        let mut wire = Vec::new();
        client.write_tls(&mut wire).unwrap();
        let hello = WireHello::parse_tcp(&wire);
        assert_eq!(hello.extension(0x44cd), Some(&b"\x00\x03\x02h2"[..]));
        assert!(is_grease(hello.ciphers[0]));
        grease_values.insert(hello.ciphers[0]);
        extension_orders.insert(
            hello
                .extensions
                .iter()
                .map(|&(id, _)| id)
                .filter(|&id| !is_grease(id))
                .collect::<Vec<_>>(),
        );
        assert!(hello.key_shares().contains(&(0x11ec, 1216)));
    }

    assert!(grease_values.len() > 1);
    assert!(extension_orders.len() > 1);
}

#[test]
fn chrome_alps_requires_matching_alpn() {
    let versions = &[&rustls::version::TLS13];
    let (tcp, _) = configs(
        Some(ClientHelloProfile::Chrome132),
        b"http/1.1",
        None,
        true,
        versions,
    );
    let mut client = ClientConnection::new(tcp, name()).unwrap();
    let mut wire = Vec::new();
    client.write_tls(&mut wire).unwrap();
    assert_eq!(WireHello::parse_tcp(&wire).extension(0x44cd), None);

    let (quic, _) = configs(
        Some(ClientHelloProfile::Chrome152Quic),
        b"h3",
        None,
        true,
        versions,
    );
    let mut client = rustls::quic::ClientConnection::new(
        quic,
        rustls::quic::Version::V1,
        name(),
        vec![0x0f, 0x00],
    )
    .unwrap();
    wire.clear();
    client.write_hs(&mut wire);
    assert_eq!(
        WireHello::parse(&wire).extension(0x44cd),
        Some(&b"\x00\x03\x02h3"[..])
    );
}

#[tokio::test]
async fn tls_transport_reports_handshake_eof_and_authenticated_close_separately() {
    let (config, server) = configs(None, b"http/1.1", None, true, &[&rustls::version::TLS13]);
    let connector = tokio_rustls::TlsConnector::from(config);
    let (client_io, mut peer) = tokio::io::duplex(64 * 1024);
    peer.shutdown().await.unwrap();
    let err = connector.connect(name(), client_io).await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);

    let acceptor = tokio_rustls::TlsAcceptor::from(server);
    for send_close_notify in [false, true] {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn({
            let acceptor = acceptor.clone();
            async move {
                let mut tls = acceptor.accept(server_io).await.unwrap();
                tls.write_all(b"authenticated response").await.unwrap();
                tls.flush().await.unwrap();
                if send_close_notify {
                    tls.shutdown().await.unwrap();
                } else {
                    tls.get_mut().0.shutdown().await.unwrap();
                }
            }
        });
        let mut tls = connector.connect(name(), client_io).await.unwrap();
        let mut response = Vec::new();
        let end = tls.read_to_end(&mut response).await;
        server.await.unwrap();
        assert_eq!(response, b"authenticated response");
        if send_close_notify {
            assert!(end.is_ok());
        } else {
            let err = end.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
            assert!(err.to_string().contains("close_notify"));
        }
    }
}

#[test]
fn chrome133_preserves_retry_and_tls12() {
    let (client, server) = configs(
        Some(ClientHelloProfile::Chrome133),
        b"http/1.1",
        Some(NamedGroup::secp256r1),
        true,
        &[&rustls::version::TLS13],
    );
    let (retried, hellos) = handshake(client, server);
    assert_eq!(
        retried.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    assert_eq!(hellos.len(), 2);
    let initial = WireHello::parse_tcp(&hellos[0]);
    let retry = WireHello::parse_tcp(&hellos[1]);
    assert_eq!(initial.ciphers, retry.ciphers);
    assert_eq!(
        initial.extensions.first().unwrap().0,
        retry.extensions.first().unwrap().0
    );
    assert_eq!(retry.key_shares(), [(0x0017, 65)]);

    let (client, server) = configs(
        Some(ClientHelloProfile::Chrome133),
        b"http/1.1",
        None,
        true,
        &[&rustls::version::TLS12],
    );
    let (connected, _) = handshake(client, server);
    assert_eq!(
        connected.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_2)
    );
}

#[test]
fn default_client_keeps_upstream_wire_defaults() {
    let (client, server) = configs(None, b"http/1.1", None, true, &[&rustls::version::TLS13]);
    let (_, hellos) = handshake(client, server);
    let hello = WireHello::parse_tcp(&hellos[0]);
    assert!(!hello.ciphers.iter().copied().any(is_grease));
    assert!(!hello.extensions.iter().any(|(id, _)| is_grease(*id)));
    // rustls 0.23.49 with the default AWS-LC provider selects P-384.
    assert_eq!(hello.key_shares(), [(0x11ec, 1216), (0x0018, 97)]);
}

#[test]
fn modern_browser_profiles_negotiate_both_tls_versions_and_supported_compression() {
    use ClientHelloProfile::*;
    for (profile, compression) in [(Chrome155, 2), (Firefox150, 2), (Safari27_2, 1)] {
        for version in [&rustls::version::TLS13, &rustls::version::TLS12] {
            let (client, server) = configs(
                Some(profile),
                b"h2",
                Some(NamedGroup::X25519),
                true,
                &[version],
            );
            let (conn, hellos) = handshake(client, server);
            assert_eq!(conn.protocol_version(), Some(version.version));
            assert_eq!(conn.alpn_protocol(), Some(&b"h2"[..]));
            let hello = WireHello::parse_tcp(&hellos[0]);
            if version.version == rustls::ProtocolVersion::TLSv1_3 {
                assert_eq!(hello.extension(27).unwrap(), [2, 0, compression]);
            }
            assert_eq!(hello.extension(0x12e0), None);
            assert_eq!(hello.extension(0xca34), None);
        }
    }
}

#[test]
fn profile_shares_survive_a_server_preference_for_p384() {
    use ClientHelloProfile::*;

    for (profile, use_hint) in [
        (ChromeDefault, false),
        (Chrome102, false),
        (Chrome132, false),
        (Chrome133, true),
        (Chrome152, false),
        (Chrome155, false),
        (Firefox150, false),
        (Safari27_2, false),
        (Firefox105, false),
        (Safari16_0, true),
    ] {
        let (client, server) = configs(
            Some(profile),
            b"h2",
            Some(NamedGroup::secp384r1),
            true,
            &[&rustls::version::TLS13],
        );
        let initial: &[(u16, usize)] = match profile {
            Chrome132 | Chrome133 | Chrome152 | Chrome155 | Safari27_2 => {
                &[(0x11ec, 1216), (0x001d, 32)]
            }
            Firefox150 => &[(0x11ec, 1216), (0x001d, 32), (0x0017, 65)],
            Firefox105 => &[(0x001d, 32), (0x0017, 65)],
            _ => &[(0x001d, 32)],
        };
        for resumed in [false, true] {
            let (conn, hellos) = handshake(client.clone(), server.clone());
            assert_eq!(
                conn.negotiated_key_exchange_group().unwrap().name(),
                NamedGroup::secp384r1
            );
            if resumed {
                assert_eq!(
                    conn.handshake_kind(),
                    Some(HandshakeKind::Resumed),
                    "{profile:?}"
                );
            }
            let shares: Vec<_> = WireHello::parse_tcp(&hellos[0])
                .key_shares()
                .into_iter()
                .filter(|(group, _)| !is_grease(*group))
                .collect();
            if resumed && use_hint {
                assert_eq!(hellos.len(), 1, "{profile:?}");
                assert_eq!(shares, [(0x0018, 97)], "{profile:?}");
            } else {
                assert_eq!(hellos.len(), 2, "{profile:?}");
                assert_eq!(shares, initial, "{profile:?}");
                assert_eq!(
                    WireHello::parse_tcp(&hellos[1]).key_shares(),
                    [(0x0018, 97)]
                );
            }
        }
    }
}

#[test]
fn quic_profiles_select_only_their_requested_initial_shares() {
    use ClientHelloProfile::*;

    for (profile, hybrid) in [
        (Chrome115Quic, false),
        (ChromeQuic, false),
        (ChromeHybridQuic, true),
        (Chrome152Quic, true),
        (Chrome155Quic, true),
    ] {
        let (client, _) = configs(Some(profile), b"h3", None, true, &[&rustls::version::TLS13]);
        let mut conn = rustls::quic::ClientConnection::new(
            client,
            rustls::quic::Version::V1,
            name(),
            vec![0x0f, 0x00],
        )
        .unwrap();
        let mut wire = Vec::new();
        conn.write_hs(&mut wire);
        if profile == Chrome155Quic {
            let hello = WireHello::parse(&wire);
            assert_eq!(hello.extension(0x44cd).unwrap(), [0, 3, 2, b'h', b'3']);
            assert!(hello.extension(0x12e0).is_none());
            assert!(hello.extension(0xca34).is_none());
        }
        let shares: Vec<_> = WireHello::parse(&wire)
            .key_shares()
            .into_iter()
            .filter(|(group, _)| !is_grease(*group))
            .collect();
        let expected: &[(u16, usize)] = if hybrid {
            &[(0x11ec, 1216), (0x001d, 32)]
        } else {
            &[(0x001d, 32)]
        };
        assert_eq!(shares, expected, "{profile:?}");
    }
}

#[tokio::test]
async fn tokio_tcp_echo_and_certificate_validation() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for trusted in [true, false] {
            let (client, server) = configs(
                Some(ClientHelloProfile::Chrome133),
                b"http/1.1",
                None,
                trusted,
                &[&rustls::version::TLS13],
            );
            let acceptor = tokio_rustls::TlsAcceptor::from(server);
            let connector = tokio_rustls::TlsConnector::from(client);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = async {
                let (stream, _) = listener.accept().await.unwrap();
                if let Ok(mut tls) = acceptor.accept(stream).await {
                    let mut bytes = [0; 4];
                    tls.read_exact(&mut bytes).await.unwrap();
                    tls.write_all(&bytes).await.unwrap();
                }
            };
            let client = async {
                let stream = tokio::net::TcpStream::connect(address).await.unwrap();
                match connector.connect(name(), stream).await {
                    Ok(mut tls) => {
                        assert!(trusted);
                        tls.write_all(b"ping").await.unwrap();
                        let mut bytes = [0; 4];
                        tls.read_exact(&mut bytes).await.unwrap();
                        assert_eq!(&bytes, b"ping");
                    }
                    Err(err) => {
                        assert!(!trusted);
                        assert!(matches!(
                            err.get_ref()
                                .and_then(|err| err.downcast_ref::<rustls::Error>()),
                            Some(rustls::Error::InvalidCertificate(
                                rustls::CertificateError::UnknownIssuer
                            ))
                        ));
                    }
                }
            };
            tokio::join!(server, client);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn quinn_udp_echo_and_quic_clienthello() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (client, server) = configs(
            Some(ClientHelloProfile::Chrome115Quic),
            b"h3",
            None,
            true,
            &[&rustls::version::TLS13],
        );
        let mut quic = rustls::quic::ClientConnection::new(
            client.clone(),
            rustls::quic::Version::V1,
            name(),
            vec![0x0f, 0x00],
        )
        .unwrap();
        let mut wire = Vec::new();
        quic.write_hs(&mut wire);
        let hello = WireHello::parse(&wire);
        assert_eq!(hello.ciphers, [0x1301, 0x1302, 0x1303]);
        assert_eq!(hello.key_shares(), [(0x001d, 32)]);
        assert_eq!(hello.extension(57), Some(&[0x0f, 0x00][..]));
        assert_eq!(hello.extension(16), Some(&b"\x00\x03\x02h3"[..]));
        assert!(ClientConnection::new(client.clone(), name()).is_err());

        let server =
            quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server).unwrap()));
        let server = quinn::Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap();
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
            QuicClientConfig::try_from(client).unwrap(),
        )));
        let address = server.local_addr().unwrap();
        let server_echo = async {
            let conn = server.accept().await.unwrap().await.unwrap();
            let (mut tx, mut rx) = conn.accept_bi().await.unwrap();
            let ping = rx.read_to_end(64).await.unwrap();
            tx.write_all(&ping).await.unwrap();
            tx.finish().unwrap();
            assert_eq!(tx.stopped().await.unwrap(), None);
        };
        let client_echo = async {
            let conn = endpoint
                .connect(address, "localhost")
                .unwrap()
                .await
                .unwrap();
            let handshake = conn.handshake_data().unwrap();
            let handshake = handshake
                .downcast::<quinn::crypto::rustls::HandshakeData>()
                .unwrap();
            assert_eq!(handshake.protocol.as_deref(), Some(&b"h3"[..]));
            let (mut tx, mut rx) = conn.open_bi().await.unwrap();
            tx.write_all(b"quic").await.unwrap();
            tx.finish().unwrap();
            assert_eq!(rx.read_to_end(64).await.unwrap(), b"quic");
            conn
        };
        let (_, _client) = tokio::join!(server_echo, client_echo);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http3_negotiates_x25519_mlkem768_and_delivers_body() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let group = NamedGroup::X25519MLKEM768;
        let (client, server) = configs(None, b"h3", Some(group), true, &[&rustls::version::TLS13]);
        let server_config =
            quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server).unwrap()));
        let server =
            quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let address = server.local_addr().unwrap();
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
            QuicClientConfig::try_from(client).unwrap(),
        )));
        let (release, released) = tokio::sync::oneshot::channel();
        let peer = async {
            let connection = server.accept().await.unwrap().await.unwrap();
            let mut h3: h3::server::Connection<_, Bytes> =
                h3::server::Connection::new(h3_quinn::Connection::new(connection))
                    .await
                    .unwrap();
            let (request, mut stream) = h3
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            assert_eq!(request.method(), http::Method::POST);
            assert_eq!(request.uri().path(), "/hybrid");
            let mut received = Vec::new();
            while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                let length = chunk.remaining();
                received.extend_from_slice(&chunk.copy_to_bytes(length));
            }
            assert_eq!(received, b"hybrid request");
            stream.send_response(http::Response::new(())).await.unwrap();
            stream
                .send_data(Bytes::from_static(b"hybrid response"))
                .await
                .unwrap();
            stream.finish().await.unwrap();
            released.await.unwrap();
        };
        let exchange = async {
            let connection = endpoint
                .connect(address, "localhost")
                .unwrap()
                .await
                .unwrap();
            let tls = connection
                .handshake_data()
                .unwrap()
                .downcast::<quinn::crypto::rustls::HandshakeData>()
                .unwrap();
            assert_eq!(tls.negotiated_key_exchange_group, group);
            assert_eq!(tls.protocol.as_deref(), Some(&b"h3"[..]));
            let (mut driver, mut h3) = h3::client::new(h3_quinn::Connection::new(connection))
                .await
                .unwrap();
            let driver_task =
                tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
            let request = http::Request::post("https://localhost/hybrid")
                .body(())
                .unwrap();
            let mut stream = h3.send_request(request).await.unwrap();
            stream
                .send_data(Bytes::from_static(b"hybrid request"))
                .await
                .unwrap();
            stream.finish().await.unwrap();
            assert_eq!(
                stream.recv_response().await.unwrap().status(),
                http::StatusCode::OK
            );
            let mut received = Vec::new();
            while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                let length = chunk.remaining();
                received.extend_from_slice(&chunk.copy_to_bytes(length));
            }
            assert_eq!(received, b"hybrid response");
            release.send(()).unwrap();
            driver_task.abort();
        };
        tokio::join!(peer, exchange);
    })
    .await
    .unwrap();
}

#[test]
fn firefox105_negotiates_its_second_share_and_retries_only_unoffered_groups() {
    for (group, share_length, kind) in [
        (NamedGroup::secp256r1, 65, HandshakeKind::Full),
        (
            NamedGroup::secp384r1,
            97,
            HandshakeKind::FullWithHelloRetryRequest,
        ),
        (
            NamedGroup::secp521r1,
            133,
            HandshakeKind::FullWithHelloRetryRequest,
        ),
    ] {
        let (client, server) = configs(
            Some(ClientHelloProfile::Firefox105),
            b"h2",
            Some(group),
            true,
            &[&rustls::version::TLS13],
        );
        let (connected, hellos) = handshake(client.clone(), server.clone());
        assert_eq!(connected.handshake_kind(), Some(kind));
        assert_eq!(
            connected.negotiated_key_exchange_group().unwrap().name(),
            group
        );
        assert_eq!(
            WireHello::parse_tcp(&hellos[0]).key_shares(),
            [(0x001d, 32), (0x0017, 65)]
        );
        if kind == HandshakeKind::FullWithHelloRetryRequest {
            assert_eq!(hellos.len(), 2);
            assert_eq!(
                WireHello::parse_tcp(&hellos[1]).key_shares(),
                [(u16::from(group), share_length)]
            );
        } else {
            assert_eq!(hellos.len(), 1);
            let (resumed, hellos) = handshake(client, server);
            assert_eq!(resumed.handshake_kind(), Some(HandshakeKind::Resumed));
            assert_eq!(
                resumed.negotiated_key_exchange_group().unwrap().name(),
                group
            );
            assert_eq!(
                WireHello::parse_tcp(&hellos[0]).key_shares(),
                [(0x001d, 32), (0x0017, 65)]
            );
        }
    }
}
