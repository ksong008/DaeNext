use super::*;

fn server_reply() -> (BytesMut, Wire) {
    let profile =
        MieruProfile::parse("mierus://u:p@proxy.example?port=30775&protocol=TCP").unwrap();
    let mut server = Wire::new(&profile).unwrap();
    let mut client = Wire::new(&profile).unwrap();
    client.id = server.id;
    client.cipher = server.cipher.clone();
    let mut bytes = BytesMut::new();
    server
        .encode(
            Frame {
                kind: OPENED,
                data: b"reply",
            },
            &mut bytes,
        )
        .unwrap();
    (bytes, client)
}

#[test]
fn close_status_distinguishes_eof_quota_and_unknown_peer_errors() {
    let (_, mut wire) = server_reply();
    let mut header = [0; HEADER];
    header[2..6].copy_from_slice(&((now().unwrap() / 60) as u32).to_be_bytes());
    header[6..10].copy_from_slice(&wire.id.to_be_bytes());
    for kind in [CLOSE, CLOSED] {
        header[0] = kind;
        for status in [0, 1, 17] {
            header[10..14].copy_from_slice(&wire.recv_seq.to_be_bytes());
            header[14] = status;
            let result = wire.parse_header(&header);
            match status {
                0 => assert!(result.is_ok()),
                1 => assert_eq!(
                    result.err().unwrap().kind(),
                    io::ErrorKind::PermissionDenied
                ),
                _ => assert!(result.err().unwrap().to_string().contains("status 17")),
            }
        }
    }
    header[10..14].copy_from_slice(&wire.recv_seq.to_be_bytes());
    header[16] = 1;
    assert_eq!(
        wire.parse_header(&header).err().unwrap().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn decodes_a_segment_fragmented_at_every_byte() {
    let (wire, mut client) = server_reply();
    let mut buffer = BytesMut::new();
    for (index, byte) in wire.iter().enumerate() {
        buffer.extend_from_slice(&[*byte]);
        let frame = client.decode(&mut buffer).unwrap();
        if index + 1 == wire.len() {
            assert_eq!(frame, Some((OPENED, Bytes::from_static(b"reply"))));
        } else {
            assert!(frame.is_none());
        }
    }
    assert!(buffer.is_empty());
    assert!(client.decode_eof(&mut buffer).unwrap().is_none());
}

#[test]
fn rejects_truncated_and_unauthenticated_segments() {
    let (mut wire, mut client) = server_reply();
    wire.truncate(NONCE + HEADER + TAG);
    assert_eq!(
        client.decode_eof(&mut wire).unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );

    let (mut wire, mut client) = server_reply();
    let last = wire.len() - 1;
    wire[last] ^= 1;
    assert_eq!(
        client.decode(&mut wire).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}
