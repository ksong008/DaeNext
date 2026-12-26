use super::{decode_client_packet, decode_client_packet_with_replay};
use crate::shadowsocks::ss2022_udp_dataplane::{
    Ss2022UdpCodec, Ss2022UdpReplayPolicy, Ss2022UdpReplayTracker, unix_timestamp_now,
};

#[test]
fn wire_only_client_matches_full_packets_across_targets_and_ids() {
    let cipher = "2022-blake3-aes-128-gcm";
    let password = "AQIDBAUGBwgJCgsMDQ4PEA==";
    let mut full = Ss2022UdpCodec::new(cipher, password, [0x41; 8]).unwrap();
    let mut wire = Ss2022UdpCodec::new(cipher, password, [0x41; 8]).unwrap();
    for target in ["192.0.2.1:443", "[2001:db8::1]:53", "example.org:80"] {
        let address = crate::socks5::Socks5Address::parse(target).unwrap();
        let payload = [0x5a; 1200];
        let expected = full
            .encode_client_packet(target, &payload, 1700000000, None)
            .unwrap();
        let actual = wire
            .encode_client_wire(&address, &payload, 1700000000, None)
            .unwrap();
        assert_eq!(actual, expected.wire);
    }
}

#[test]
fn replay_aware_decode_rejects_replayed_packet() {
    let cipher = "2022-blake3-aes-128-gcm";
    let password = "AQIDBAUGBwgJCgsMDQ4PEA==";
    let mut codec = Ss2022UdpCodec::new(cipher, password, [0x41; 8]).unwrap();
    let encoded = codec
        .encode_client_packet(
            "replay.fixture.invalid:443",
            b"payload",
            unix_timestamp_now(),
            None,
        )
        .unwrap();
    let packet = encoded.wire;
    let mut replay = Ss2022UdpReplayTracker::with_policy(Ss2022UdpReplayPolicy::default()).unwrap();
    assert!(
        decode_client_packet_with_replay(
            cipher,
            password,
            &packet,
            unix_timestamp_now(),
            &mut replay
        )
        .is_ok()
    );
    assert!(
        decode_client_packet_with_replay(
            cipher,
            password,
            &packet,
            unix_timestamp_now(),
            &mut replay
        )
        .is_err()
    );
    assert!(decode_client_packet(cipher, password, &packet, unix_timestamp_now()).is_ok());
}

#[test]
fn append_client_datagrams_match_full_wire_after_failed_middle_packet() {
    use crate::socks5::Socks5Address;
    for (cipher, key, merged) in [
        ("2022-blake3-aes-128-gcm", "AQIDBAUGBwgJCgsMDQ4PEA==", false),
        (
            "2022-blake3-chacha20-poly1305",
            "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=",
            true,
        ),
    ] {
        let mut batch = Ss2022UdpCodec::new(cipher, key, [0x71; 8]).unwrap();
        let mut full = Ss2022UdpCodec::new(cipher, key, [0x71; 8]).unwrap();
        let mut out = vec![1, 2, 3];
        let mut expected = out.clone();
        for id in 1..=3 {
            let nonce = [id; 24];
            let n = merged.then_some(nonce.as_slice());
            let dst = "[2001:db8::7]:53";
            let payload = [id; 900];
            let reference = full
                .encode_client_packet(dst, &payload, 1700000000, n)
                .unwrap();
            let target = if id == 2 {
                Socks5Address::Domain {
                    hostname: "x".repeat(256),
                    port: 53,
                }
            } else {
                Socks5Address::parse(dst).unwrap()
            };
            let result = batch.append_client_wire(&target, &payload, 1700000000, n, &mut out);
            if id == 2 {
                assert!(result.is_err());
            } else {
                result.unwrap();
                expected.extend(reference.wire);
            }
            assert_eq!(out, expected);
        }
    }
}
