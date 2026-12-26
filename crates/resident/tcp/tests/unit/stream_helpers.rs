use super::*;

#[tokio::test]
async fn simple_obfs_tls_reads_large_fragmented_and_consecutive_records() {
    let lengths = [
        0,
        1,
        16 * 1024,
        16399,
        16417,
        16449,
        TLS_RECORD_MAX_PAYLOAD_LEN,
    ];
    let mut wire = Vec::new();
    let mut expected = Vec::new();
    for (index, len) in lengths.into_iter().enumerate() {
        let payload = vec![index as u8; len];
        wire.extend(simple_obfs_tls_application_data_frame(&payload).unwrap());
        expected.extend(payload);
    }
    let (mut writer, mut stream) = tokio::io::duplex(257);
    let task = tokio::spawn(async move {
        for chunk in wire.chunks(113) {
            writer.write_all(chunk).await.unwrap();
        }
    });
    let mut reader = AsyncSimpleObfsTlsAppDataReader::new(Vec::new(), &mut stream);
    let mut actual = Vec::new();
    reader.read_to_end(&mut actual).await.unwrap();
    task.await.unwrap();
    assert_eq!(actual, expected);
}

#[tokio::test]
async fn simple_obfs_tls_rejects_oversized_and_truncated_records() {
    let wire = simple_obfs_tls_application_data_header(TLS_RECORD_MAX_PAYLOAD_LEN + 1).unwrap();
    let mut stream = std::io::Cursor::new(wire);
    let mut reader = AsyncSimpleObfsTlsAppDataReader::new(Vec::new(), &mut stream);
    assert_eq!(
        reader.read(&mut [0; 1]).await.unwrap_err().kind(),
        ErrorKind::InvalidData
    );

    let mut wire = simple_obfs_tls_application_data_header(16417)
        .unwrap()
        .to_vec();
    wire.extend_from_slice(&[0; 7]);
    let mut stream = std::io::Cursor::new(wire);
    let mut reader = AsyncSimpleObfsTlsAppDataReader::new(Vec::new(), &mut stream);
    assert_eq!(
        reader.read(&mut [0; 1]).await.unwrap_err().kind(),
        ErrorKind::UnexpectedEof
    );
}

#[tokio::test]
async fn generic_http_head_reader_returns_early_tunnel_bytes() {
    let (mut writer, mut reader) = tokio::io::duplex(512);
    let response =
        b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: fixture\r\n\r\nearly-tunnel";
    let write_task = tokio::spawn(async move { writer.write_all(response).await });

    let (head, leftover) = read_http_head_and_leftover_from_async_stream(&mut reader)
        .await
        .expect("generic HTTP head must parse");

    write_task.await.unwrap().unwrap();
    assert_eq!(
        head,
        b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: fixture\r\n\r\n"
    );
    assert_eq!(leftover, b"early-tunnel");
}
