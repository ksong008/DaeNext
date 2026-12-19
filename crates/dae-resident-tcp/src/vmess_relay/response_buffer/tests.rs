use super::*;

const TEST_UUID: &str = "11111111-1111-4111-8111-111111111111";

#[test]
fn incremental_response_decode_preserves_header_and_chunk_state() {
    let session = aead_tcp_client_session_start(TEST_UUID, "example.com:443", &[]).unwrap();
    let payloads = [
        b"incremental-response-one".as_slice(),
        b"incremental-response-two".as_slice(),
        b"incremental-response-three".as_slice(),
    ];
    let response =
        dae_outbound::vmess::aead_tcp_response_packet_chunks(&session.request, &payloads).unwrap();
    let mut decoder = VmessAeadResponseBuffer::new(session.request);
    let mut decoded = Vec::new();

    for byte in response {
        decoder.extend_from_slice(&[byte]).unwrap();
        while let Some(chunk) = decoder.next_chunk().unwrap() {
            decoded.push(chunk.to_vec());
        }
    }

    assert!(decoder.response_header_received());
    assert_eq!(
        decoded,
        payloads
            .iter()
            .map(|payload| payload.to_vec())
            .collect::<Vec<_>>()
    );
}

#[test]
fn buffered_response_decodes_multiple_chunks_without_returning_owned_chunk_vectors() {
    let session = aead_tcp_client_session_start(TEST_UUID, "example.com:443", &[]).unwrap();
    let payloads = [vec![0x11; 16 * 1024], vec![0x22; 4097], b"tail".to_vec()];
    let response = dae_outbound::vmess::aead_tcp_response_packet_chunks(
        &session.request,
        &payloads.iter().map(Vec::as_slice).collect::<Vec<_>>(),
    )
    .unwrap();
    let mut decoder = VmessAeadResponseBuffer::new(session.request);
    decoder.extend_from_slice(&response).unwrap();

    for expected in &payloads {
        assert_eq!(decoder.next_chunk().unwrap().unwrap(), expected);
    }
    assert!(decoder.next_chunk().unwrap().is_none());
    assert!(decoder.finish("VMess").is_ok());

    let complete_prefix = dae_outbound::vmess::aead_tcp_response_packet_chunks(
        &decoder.request,
        &payloads[..2].iter().map(Vec::as_slice).collect::<Vec<_>>(),
    )
    .unwrap();
    for end in [complete_prefix.len() + 2, response.len() - 1] {
        let mut truncated = VmessAeadResponseBuffer::new(decoder.request.clone());
        truncated.extend_from_slice(&response[..end]).unwrap();
        assert_eq!(truncated.next_chunk().unwrap().unwrap(), &payloads[0]);
        assert_eq!(truncated.next_chunk().unwrap().unwrap(), &payloads[1]);
        assert!(truncated.next_chunk().unwrap().is_none());
        assert!(
            truncated
                .finish("VMess")
                .unwrap_err()
                .contains("incomplete")
        );
    }
}
