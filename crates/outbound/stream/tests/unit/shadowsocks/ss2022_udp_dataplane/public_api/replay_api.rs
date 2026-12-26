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
