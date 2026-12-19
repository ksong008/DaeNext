use std::net::{Ipv4Addr, Ipv6Addr};

use dae_outbound_core::error::OutboundError;

pub const TUIC_VERSION5: u8 = 0x05;
pub const TUIC_AUTHENTICATE_TYPE: u8 = 0x00;
pub const TUIC_CONNECT_TYPE: u8 = 0x01;
pub const TUIC_PACKET_TYPE: u8 = 0x02;
pub const TUIC_DISSOCIATE_TYPE: u8 = 0x03;
pub const TUIC_HEARTBEAT_TYPE: u8 = 0x04;
pub const TUIC_AUTH_TOKEN_LEN: usize = 32;
pub const TUIC_AUTHENTICATE_FRAME_LEN: usize = 2 + 16 + TUIC_AUTH_TOKEN_LEN;
pub const TUIC_DISSOCIATE_FRAME_LEN: usize = 4;
pub const TUIC_HEARTBEAT_FRAME_LEN: usize = 2;
pub const TUIC_MAX_UDP_PAYLOAD_LENGTH: usize = u16::MAX as usize;
/// Fixed packet fields plus the largest address (255-byte domain and port).
pub const TUIC_MAX_UDP_HEADER_LENGTH: usize = 10 + 1 + 1 + u8::MAX as usize + 2;
pub const TUIC_MAX_UDP_STREAM_FRAME_LEN: usize =
    TUIC_MAX_UDP_HEADER_LENGTH + TUIC_MAX_UDP_PAYLOAD_LENGTH;

const ATYP_DOMAIN_NAME: u8 = 0;
const ATYP_IPV4: u8 = 1;
const ATYP_IPV6: u8 = 2;
const ATYP_NONE: u8 = 255;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TuicAuthenticateFrame {
    pub version: u8,
    pub uuid: [u8; 16],
    pub token: [u8; TUIC_AUTH_TOKEN_LEN],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TuicUdpPacket {
    assoc_id: u16,
    packet_id: u16,
    fragment_count: u8,
    fragment_id: u8,
    target: Option<String>,
    payload: Vec<u8>,
}

// The encoder borrows domains and keeps parsed IP addresses inline.
enum TuicAddress<'a> {
    V4(Ipv4Addr, u16),
    V6(Ipv6Addr, u16),
    Domain(&'a str, u16),
    Encoded(&'a [u8]),
    None,
}

pub fn parse_uuid(input: &str) -> Result<[u8; 16], OutboundError> {
    let compact = input.replace('-', "");
    if compact.len() != 32 || !compact.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(bad_wire(format!("parse UUID: {input}")));
    }
    let mut out = [0_u8; 16];
    for index in 0..16 {
        out[index] = u8::from_str_radix(&compact[index * 2..index * 2 + 2], 16)
            .map_err(|err| bad_wire(format!("parse UUID byte: {err}")))?;
    }
    Ok(out)
}

pub fn build_authenticate_frame(uuid: [u8; 16], token: [u8; TUIC_AUTH_TOKEN_LEN]) -> Vec<u8> {
    let mut out = Vec::with_capacity(TUIC_AUTHENTICATE_FRAME_LEN);
    out.push(TUIC_VERSION5);
    out.push(TUIC_AUTHENTICATE_TYPE);
    out.extend_from_slice(&uuid);
    out.extend_from_slice(&token);
    out
}

pub fn parse_authenticate_frame(input: &[u8]) -> Result<TuicAuthenticateFrame, OutboundError> {
    if input.len() != TUIC_AUTHENTICATE_FRAME_LEN {
        return Err(bad_wire(format!(
            "invalid TUIC authenticate frame length: {}",
            input.len()
        )));
    }
    validate_command_head(input, TUIC_AUTHENTICATE_TYPE, "authenticate")?;
    let mut uuid = [0_u8; 16];
    uuid.copy_from_slice(&input[2..18]);
    let mut token = [0_u8; TUIC_AUTH_TOKEN_LEN];
    token.copy_from_slice(&input[18..50]);
    Ok(TuicAuthenticateFrame {
        version: input[0],
        uuid,
        token,
    })
}

pub fn build_packet_frame(
    assoc_id: u16,
    packet_id: u16,
    frag_total: u8,
    frag_id: u8,
    target: &str,
    payload: &[u8],
) -> Result<Vec<u8>, OutboundError> {
    let address = (frag_id == 0).then_some(target);
    encode_tuic_udp_payload(assoc_id, packet_id, frag_total, frag_id, address, payload)
}

pub fn build_connect_frame(target: &str) -> Result<Vec<u8>, OutboundError> {
    let address = build_address(target)?;
    let mut out = Vec::with_capacity(2 + address.encoded_len());
    out.push(TUIC_VERSION5);
    out.push(TUIC_CONNECT_TYPE);
    address.write_to(&mut out);
    Ok(out)
}

pub fn parse_packet_frame(input: &[u8]) -> Result<TuicUdpPacket, OutboundError> {
    decode_tuic_udp_packet(input)
}

pub fn encode_tuic_udp_packet(packet: &TuicUdpPacket) -> Result<Vec<u8>, OutboundError> {
    encode_tuic_udp_payload(
        packet.assoc_id,
        packet.packet_id,
        packet.fragment_count,
        packet.fragment_id,
        packet.target.as_deref(),
        &packet.payload,
    )
}

/// Length of a complete datagram without encoding or copying its payload.
pub fn tuic_udp_payload_wire_len(target: &str, payload: &[u8]) -> Result<usize, OutboundError> {
    validate_udp_packet_fields(1, 0, Some(target), payload)?;
    let address = address_for_optional_target(Some(target))?;
    Ok(10 + address.encoded_len() + payload.len())
}

pub fn encode_tuic_udp_payload(
    assoc_id: u16,
    packet_id: u16,
    fragment_count: u8,
    fragment_id: u8,
    target: Option<&str>,
    payload: &[u8],
) -> Result<Vec<u8>, OutboundError> {
    validate_udp_packet_fields(fragment_count, fragment_id, target, payload)?;
    let address = address_for_optional_target(target)?;
    Ok(write_packet(
        assoc_id,
        packet_id,
        fragment_count,
        fragment_id,
        payload,
        address,
    ))
}

/// Validated destination shared by complete datagrams in one association.
#[derive(Debug)]
pub struct TuicUdpTarget {
    target: String,
    address: Vec<u8>,
}

impl TuicUdpTarget {
    pub fn new(target: String) -> Result<Self, OutboundError> {
        let addr = build_address(&target)?;
        let mut address = Vec::with_capacity(addr.encoded_len());
        addr.write_to(&mut address);
        Ok(Self { target, address })
    }

    pub fn as_str(&self) -> &str {
        &self.target
    }

    pub fn wire_len(&self, payload: &[u8]) -> Result<usize, OutboundError> {
        validate_udp_packet_fields(1, 0, Some(&self.target), payload)?;
        Ok(10 + self.address.len() + payload.len())
    }

    pub fn encode(
        &self,
        assoc_id: u16,
        packet_id: u16,
        payload: &[u8],
    ) -> Result<Vec<u8>, OutboundError> {
        validate_udp_packet_fields(1, 0, Some(&self.target), payload)?;
        Ok(write_packet(
            assoc_id,
            packet_id,
            1,
            0,
            payload,
            TuicAddress::Encoded(&self.address),
        ))
    }
}

#[test]
fn cached_target_matches_canonical_packet_across_packet_ids() {
    for target in ["192.0.2.1:443", "[2001:db8::2]:53", "example.org:80"] {
        let cached = TuicUdpTarget::new(target.into()).unwrap();
        for id in [0, 1, u16::MAX] {
            let wire = encode_tuic_udp_payload(42, id, 1, 0, Some(target), b"test").unwrap();
            assert_eq!(cached.encode(42, id, b"test").unwrap(), wire);
            assert_eq!(cached.wire_len(b"test").unwrap(), wire.len());
        }
        assert!(cached.encode(1, 0, b"").is_err());
    }
}

fn write_packet(
    assoc_id: u16,
    packet_id: u16,
    fragment_count: u8,
    fragment_id: u8,
    payload: &[u8],
    address: TuicAddress<'_>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + address.encoded_len() + payload.len());
    out.push(TUIC_VERSION5);
    out.push(TUIC_PACKET_TYPE);
    out.extend_from_slice(&assoc_id.to_be_bytes());
    out.extend_from_slice(&packet_id.to_be_bytes());
    out.push(fragment_count);
    out.push(fragment_id);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    address.write_to(&mut out);
    out.extend_from_slice(payload);
    out
}

pub fn decode_tuic_udp_packet(input: &[u8]) -> Result<TuicUdpPacket, OutboundError> {
    if input.len() < 10 {
        return Err(bad_wire("short TUIC packet frame"));
    }
    validate_command_head(input, TUIC_PACKET_TYPE, "packet")?;
    let assoc_id = u16::from_be_bytes([input[2], input[3]]);
    let packet_id = u16::from_be_bytes([input[4], input[5]]);
    let fragment_count = input[6];
    let fragment_id = input[7];
    let size = u16::from_be_bytes([input[8], input[9]]) as usize;
    let (target, offset) = read_address(input, 10)?;
    let payload_end = offset
        .checked_add(size)
        .ok_or_else(|| bad_wire("TUIC packet payload length overflow"))?;
    if input.len() != payload_end {
        return Err(bad_wire("TUIC packet payload length mismatch"));
    }
    TuicUdpPacket::from_parts(
        assoc_id,
        packet_id,
        fragment_count,
        fragment_id,
        target,
        input[offset..payload_end].to_vec(),
    )
}

pub fn encode_tuic_udp_stream_packet(packet: &TuicUdpPacket) -> Result<Vec<u8>, OutboundError> {
    let encoded = encode_tuic_udp_packet(packet)?;
    if encoded.len() > TUIC_MAX_UDP_STREAM_FRAME_LEN {
        return Err(bad_wire("TUIC UDP stream packet exceeds frame limit"));
    }
    Ok(encoded)
}

pub fn encode_tuic_udp_stream_payload(
    assoc_id: u16,
    packet_id: u16,
    target: &str,
    payload: &[u8],
) -> Result<Vec<u8>, OutboundError> {
    let encoded = encode_tuic_udp_payload(assoc_id, packet_id, 1, 0, Some(target), payload)?;
    if encoded.len() > TUIC_MAX_UDP_STREAM_FRAME_LEN {
        return Err(bad_wire("TUIC UDP stream packet exceeds frame limit"));
    }
    Ok(encoded)
}

pub fn decode_tuic_udp_stream_packet(input: &[u8]) -> Result<TuicUdpPacket, OutboundError> {
    if input.len() > TUIC_MAX_UDP_STREAM_FRAME_LEN {
        return Err(bad_wire("TUIC UDP stream packet exceeds frame limit"));
    }
    decode_tuic_udp_packet(input)
}

pub fn fragment_tuic_udp_packet(
    packet: &TuicUdpPacket,
    packet_id: u16,
    max_wire_size: usize,
) -> Result<Vec<TuicUdpPacket>, OutboundError> {
    if packet.fragment_count != 1 || packet.fragment_id != 0 || packet.target.is_none() {
        return Err(bad_wire(
            "only a complete TUIC UDP packet can be fragmented",
        ));
    }
    if packet.encoded_len()? <= max_wire_size {
        return Err(bad_wire(format!(
            "TUIC UDP packet fits max wire size {max_wire_size} without fragmentation"
        )));
    }
    let first_header_len = packet
        .encoded_len()?
        .checked_sub(packet.payload.len())
        .ok_or_else(|| bad_wire("TUIC UDP header length underflow"))?;
    let max_fragment_payload = max_wire_size.checked_sub(first_header_len).ok_or_else(|| {
        bad_wire(format!(
            "TUIC UDP header is larger than max wire size {max_wire_size}"
        ))
    })?;
    if max_fragment_payload == 0 {
        return Err(bad_wire(format!(
            "TUIC UDP header leaves no payload at max wire size {max_wire_size}"
        )));
    }
    let fragment_count = packet.payload.len().div_ceil(max_fragment_payload);
    let fragment_count = u8::try_from(fragment_count)
        .map_err(|_| bad_wire("TUIC UDP fragment count exceeds 255"))?;
    if fragment_count <= 1 {
        return Err(bad_wire(
            "TUIC UDP fragmentation did not produce multiple fragments",
        ));
    }

    let mut fragments = Vec::with_capacity(fragment_count as usize);
    for (fragment_id, payload) in packet.payload.chunks(max_fragment_payload).enumerate() {
        fragments.push(TuicUdpPacket::from_parts(
            packet.assoc_id,
            packet_id,
            fragment_count,
            fragment_id as u8,
            (fragment_id == 0).then(|| {
                packet
                    .target
                    .as_ref()
                    .expect("complete TUIC packet target was checked")
                    .clone()
            }),
            payload.to_vec(),
        )?);
    }
    Ok(fragments)
}

pub fn build_tuic_dissociate_frame(association_id: u16) -> [u8; TUIC_DISSOCIATE_FRAME_LEN] {
    let bytes = association_id.to_be_bytes();
    [TUIC_VERSION5, TUIC_DISSOCIATE_TYPE, bytes[0], bytes[1]]
}

pub const fn build_tuic_heartbeat_frame() -> [u8; TUIC_HEARTBEAT_FRAME_LEN] {
    [TUIC_VERSION5, TUIC_HEARTBEAT_TYPE]
}

fn build_address(target: &str) -> Result<TuicAddress<'_>, OutboundError> {
    let (host, port) = split_host_port(target)?;
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(TuicAddress::V4(ip, port));
    }
    if let Ok(ip) = host.parse::<Ipv6Addr>() {
        return Ok(TuicAddress::V6(ip, port));
    }
    if host.is_empty() || host.len() > u8::MAX as usize {
        return Err(bad_wire("invalid TUIC domain address length"));
    }
    Ok(TuicAddress::Domain(host, port))
}

fn read_address(input: &[u8], offset: usize) -> Result<(Option<String>, usize), OutboundError> {
    let Some(&atyp) = input.get(offset) else {
        return Err(bad_wire("missing TUIC address type"));
    };
    if atyp == ATYP_NONE {
        return Ok((None, offset + 1));
    }
    let mut cursor = offset + 1;
    let addr = match atyp {
        ATYP_IPV4 => {
            if input.len() < cursor + 4 {
                return Err(bad_wire("short TUIC IPv4 address"));
            }
            let addr = &input[cursor..cursor + 4];
            cursor += 4;
            addr
        }
        ATYP_IPV6 => {
            if input.len() < cursor + 16 {
                return Err(bad_wire("short TUIC IPv6 address"));
            }
            let addr = &input[cursor..cursor + 16];
            cursor += 16;
            addr
        }
        ATYP_DOMAIN_NAME => {
            let Some(&len) = input.get(cursor) else {
                return Err(bad_wire("missing TUIC domain length"));
            };
            let domain_len = len as usize;
            if domain_len == 0 || input.len() < cursor + 1 + domain_len {
                return Err(bad_wire("invalid TUIC domain length"));
            }
            let addr = &input[cursor..cursor + 1 + domain_len];
            cursor += 1 + domain_len;
            addr
        }
        _ => return Err(bad_wire(format!("unsupported TUIC address type: {atyp}"))),
    };
    if input.len() < cursor + 2 {
        return Err(bad_wire("missing TUIC address port"));
    }
    let port = u16::from_be_bytes([input[cursor], input[cursor + 1]]);
    cursor += 2;
    Ok((Some(target_from_address(atyp, addr, port)?), cursor))
}

fn split_host_port(target: &str) -> Result<(&str, u16), OutboundError> {
    if let Some(rest) = target.strip_prefix('[') {
        let (host, port) = rest
            .split_once("]:")
            .ok_or_else(|| bad_wire(format!("invalid TUIC target: {target}")))?;
        return Ok((host, parse_port(port)?));
    }
    let (host, port) = target
        .rsplit_once(':')
        .ok_or_else(|| bad_wire(format!("invalid TUIC target: {target}")))?;
    Ok((host, parse_port(port)?))
}

fn parse_port(input: &str) -> Result<u16, OutboundError> {
    input
        .parse::<u16>()
        .map_err(|err| bad_wire(format!("invalid TUIC target port: {err}")))
}

fn target_from_address(atyp: u8, addr: &[u8], port: u16) -> Result<String, OutboundError> {
    match atyp {
        ATYP_IPV4 => {
            if addr.len() != 4 {
                return Err(bad_wire("invalid TUIC IPv4 address length"));
            }
            Ok(format!(
                "{}.{}.{}.{}:{}",
                addr[0], addr[1], addr[2], addr[3], port
            ))
        }
        ATYP_IPV6 => {
            if addr.len() != 16 {
                return Err(bad_wire("invalid TUIC IPv6 address length"));
            }
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(addr);
            Ok(format!("[{}]:{}", Ipv6Addr::from(octets), port))
        }
        ATYP_DOMAIN_NAME => {
            if addr.is_empty() {
                return Err(bad_wire("invalid TUIC domain address"));
            }
            let domain = std::str::from_utf8(&addr[1..])
                .map_err(|err| bad_wire(format!("TUIC domain utf8: {err}")))?;
            Ok(format!("{domain}:{port}"))
        }
        _ => Err(bad_wire(format!("unsupported TUIC address type: {atyp}"))),
    }
}

impl TuicAddress<'_> {
    fn encoded_len(&self) -> usize {
        match self {
            Self::None => 1,
            Self::Encoded(bytes) => bytes.len(),
            Self::V4(..) => 7,
            Self::V6(..) => 19,
            Self::Domain(host, _) => 4 + host.len(),
        }
    }

    fn write_to(&self, out: &mut Vec<u8>) {
        let port = match self {
            Self::None => return out.push(ATYP_NONE),
            Self::Encoded(bytes) => return out.extend_from_slice(bytes),
            Self::V4(ip, port) => {
                out.push(ATYP_IPV4);
                out.extend_from_slice(&ip.octets());
                port
            }
            Self::V6(ip, port) => {
                out.push(ATYP_IPV6);
                out.extend_from_slice(&ip.octets());
                port
            }
            Self::Domain(host, port) => {
                out.extend_from_slice(&[ATYP_DOMAIN_NAME, host.len() as u8]);
                out.extend_from_slice(host.as_bytes());
                port
            }
        };
        out.extend_from_slice(&port.to_be_bytes());
    }
}

impl TuicUdpPacket {
    pub fn new(
        assoc_id: u16,
        packet_id: u16,
        target: impl AsRef<str>,
        payload: impl AsRef<[u8]>,
    ) -> Result<Self, OutboundError> {
        Self::from_parts(
            assoc_id,
            packet_id,
            1,
            0,
            Some(target.as_ref().to_owned()),
            payload.as_ref().to_vec(),
        )
    }

    fn from_parts(
        assoc_id: u16,
        packet_id: u16,
        fragment_count: u8,
        fragment_id: u8,
        target: Option<String>,
        payload: Vec<u8>,
    ) -> Result<Self, OutboundError> {
        validate_udp_packet_fields(fragment_count, fragment_id, target.as_deref(), &payload)?;
        Ok(Self {
            assoc_id,
            packet_id,
            fragment_count,
            fragment_id,
            target,
            payload,
        })
    }

    pub fn association_id(&self) -> u16 {
        self.assoc_id
    }

    pub fn packet_id(&self) -> u16 {
        self.packet_id
    }

    pub fn fragment_count(&self) -> u8 {
        self.fragment_count
    }

    pub fn fragment_id(&self) -> u8 {
        self.fragment_id
    }

    pub fn target(&self) -> Option<&str> {
        self.target.as_deref()
    }

    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    pub fn into_payload(self) -> Vec<u8> {
        self.payload
    }

    pub fn encoded_len(&self) -> Result<usize, OutboundError> {
        let address = address_for_optional_target(self.target.as_deref())?;
        Ok(10 + address.encoded_len() + self.payload.len())
    }
}

fn address_for_optional_target(target: Option<&str>) -> Result<TuicAddress<'_>, OutboundError> {
    target.map_or(Ok(TuicAddress::None), build_address)
}

fn validate_command_head(
    input: &[u8],
    command_type: u8,
    command_name: &str,
) -> Result<(), OutboundError> {
    if input.first().copied() != Some(TUIC_VERSION5) {
        return Err(bad_wire(format!("unsupported TUIC {command_name} version")));
    }
    if input.get(1).copied() != Some(command_type) {
        return Err(bad_wire(format!("bad TUIC {command_name} command type")));
    }
    Ok(())
}

fn validate_udp_packet_fields(
    fragment_count: u8,
    fragment_id: u8,
    target: Option<&str>,
    payload: &[u8],
) -> Result<(), OutboundError> {
    if payload.is_empty() || payload.len() > TUIC_MAX_UDP_PAYLOAD_LENGTH {
        return Err(bad_wire("invalid TUIC UDP payload length"));
    }
    if fragment_count == 0 || fragment_id >= fragment_count {
        return Err(bad_wire(format!(
            "invalid TUIC UDP fragment fields: fragment_id={fragment_id} fragment_count={fragment_count}"
        )));
    }
    if fragment_id == 0 {
        let target = target
            .ok_or_else(|| bad_wire("TUIC UDP first fragment requires a target/source address"))?;
        if target.is_empty() {
            return Err(bad_wire("TUIC UDP first fragment address cannot be empty"));
        }
    } else if target.is_some() {
        return Err(bad_wire(
            "TUIC UDP non-first fragment requires the None address type",
        ));
    }
    Ok(())
}

fn bad_wire(message: impl Into<String>) -> OutboundError {
    OutboundError::BadTuic(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete_udp_wire_len_matches_encoder_and_header_bound() {
        let max_domain = format!("{}:65535", "a".repeat(u8::MAX as usize));
        for target in [
            "192.0.2.1:53",
            "[2001:db8::1]:53",
            "[::ffff:192.0.2.1]:53",
            &max_domain,
        ] {
            for size in [1, 63, 64, 1_200, TUIC_MAX_UDP_PAYLOAD_LENGTH] {
                let payload = vec![7; size];
                let encoded = encode_tuic_udp_payload(7, 11, 1, 0, Some(target), &payload).unwrap();
                assert_eq!(
                    tuic_udp_payload_wire_len(target, &payload).unwrap(),
                    encoded.len()
                );
                assert!(encoded.len() - size <= TUIC_MAX_UDP_HEADER_LENGTH);
                if target == max_domain {
                    assert_eq!(encoded.len() - size, TUIC_MAX_UDP_HEADER_LENGTH);
                }
            }
        }
        for (target, payload) in [
            ("192.0.2.1:53".to_owned(), vec![]),
            (format!("{}:53", "a".repeat(256)), vec![1]),
            (
                "192.0.2.1:53".to_owned(),
                vec![1; TUIC_MAX_UDP_PAYLOAD_LENGTH + 1],
            ),
        ] {
            assert!(tuic_udp_payload_wire_len(&target, &payload).is_err());
            assert!(encode_tuic_udp_payload(7, 11, 1, 0, Some(&target), &payload).is_err());
        }
    }

    #[test]
    fn borrowed_udp_encoders_match_owned_packet_wire() {
        let packet = TuicUdpPacket::new(7, 11, "192.0.2.1:53", b"payload").unwrap();
        let encoded = encode_tuic_udp_packet(&packet).unwrap();
        assert_eq!(
            encode_tuic_udp_payload(7, 11, 1, 0, Some("192.0.2.1:53"), b"payload").unwrap(),
            encoded
        );
        assert_eq!(
            encode_tuic_udp_stream_payload(7, 11, "192.0.2.1:53", b"payload").unwrap(),
            encode_tuic_udp_stream_packet(&packet).unwrap()
        );
    }

    #[test]
    fn udp_packet_roundtrips_supported_address_families() {
        for target in ["192.0.2.1:53", "[2001:db8::1]:5353", "dns.example:443"] {
            let packet = TuicUdpPacket::new(7, 11, target, b"payload").unwrap();
            let encoded = encode_tuic_udp_packet(&packet).unwrap();
            assert_eq!(encoded.len(), packet.encoded_len().unwrap());
            let decoded = decode_tuic_udp_packet(&encoded).unwrap();
            assert_eq!(decoded, packet);
        }
    }

    #[test]
    fn fragmentation_uses_address_only_on_first_fragment() {
        for target in ["192.0.2.1:53", "[2001:db8::1]:5353"] {
            for payload_len in [1_400, 1_500, 4_096] {
                let payload = vec![payload_len as u8; payload_len];
                let packet = TuicUdpPacket::new(9, 1, target, &payload).unwrap();
                let fragments = fragment_tuic_udp_packet(&packet, 17, 1_200).unwrap();
                assert!(fragments.len() > 1);
                assert_eq!(fragments[0].target(), Some(target));
                assert!(
                    fragments
                        .iter()
                        .skip(1)
                        .all(|fragment| fragment.target().is_none())
                );
                let reassembled = fragments
                    .iter()
                    .flat_map(|fragment| fragment.payload().iter().copied())
                    .collect::<Vec<_>>();
                assert_eq!(reassembled, payload);
                for fragment in fragments {
                    let encoded = encode_tuic_udp_packet(&fragment).unwrap();
                    assert!(encoded.len() <= 1_200);
                    let frame = build_packet_frame(
                        9,
                        17,
                        fragment.fragment_count(),
                        fragment.fragment_id(),
                        target,
                        fragment.payload(),
                    )
                    .unwrap();
                    assert_eq!(frame, encoded);
                    assert_eq!(decode_tuic_udp_packet(&encoded).unwrap(), fragment);
                }
            }
        }
    }

    #[test]
    fn parser_rejects_wrong_version_and_fragment_address_shape() {
        let packet = TuicUdpPacket::new(5, 8, "192.0.2.1:53", vec![1; 1_500]).unwrap();
        let fragments = fragment_tuic_udp_packet(&packet, 9, 1_200).unwrap();

        let mut wrong_version = encode_tuic_udp_packet(&fragments[0]).unwrap();
        wrong_version[0] = TUIC_VERSION5 - 1;
        assert!(decode_tuic_udp_packet(&wrong_version).is_err());

        let mut address_on_non_first = encode_tuic_udp_packet(&fragments[0]).unwrap();
        address_on_non_first[7] = 1;
        assert!(decode_tuic_udp_packet(&address_on_non_first).is_err());

        let mut missing_first_address = encode_tuic_udp_packet(&fragments[1]).unwrap();
        missing_first_address[7] = 0;
        assert!(decode_tuic_udp_packet(&missing_first_address).is_err());
    }

    #[test]
    fn control_commands_match_the_version_five_wire_shape() {
        assert_eq!(
            build_tuic_dissociate_frame(0x1234),
            [TUIC_VERSION5, TUIC_DISSOCIATE_TYPE, 0x12, 0x34]
        );
        assert_eq!(
            build_tuic_heartbeat_frame(),
            [TUIC_VERSION5, TUIC_HEARTBEAT_TYPE]
        );
        let mut auth = build_authenticate_frame([1; 16], [2; TUIC_AUTH_TOKEN_LEN]);
        assert!(parse_authenticate_frame(&auth).is_ok());
        auth[0] = TUIC_VERSION5 - 1;
        assert!(parse_authenticate_frame(&auth).is_err());
    }
}
