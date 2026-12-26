use super::*;

#[tokio::test]
async fn idle_release_keeps_pending_frame_bytes_and_discards_empty_storage() {
    let mut reader = AnyTlsFrameReader::default();
    reader.buffered.reserve(32 * 1024);
    reader.read_chunk_size = ANYTLS_FRAME_READ_CHUNK_SIZE;
    let heartbeat =
        dae_outbound_stream::anytls::link::frame(anytls_contract::CMD_HEART_REQUEST, 0, &[])
            .unwrap();
    reader.buffered.extend_from_slice(&heartbeat[..3]);
    reader.release_idle_buffer();
    assert_eq!(&reader.buffered[..], &heartbeat[..3]);

    let frame = reader.read_frame(&mut &heartbeat[3..]).await.unwrap();
    assert_eq!(
        (frame.cmd, frame.sid),
        (anytls_contract::CMD_HEART_REQUEST, 0)
    );
    reader.release_idle_buffer();
    assert_eq!(reader.buffered.capacity(), 0);
    assert_eq!(reader.read_chunk_size, ANYTLS_FRAME_INITIAL_READ_CHUNK_SIZE);
}
