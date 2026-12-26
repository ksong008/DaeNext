use super::*;

async fn read_test_response(response: &[u8]) -> Result<Vec<u8>, String> {
    let (mut client, mut server) = tokio::io::duplex(response.len().max(64));
    let response = response.to_vec();
    let writer = tokio::spawn(async move {
        server.write_all(&response).await.unwrap();
        server.shutdown().await.unwrap();
    });
    let result = read_meek_http_response_body_async(
        &mut client,
        dae_runtime_control::AbsoluteDeadline::from_now(Instant::now(), Duration::from_secs(1)),
        MeekTransportResourceProfile::from_runtime_profile(ResidentRuntimeProfile::LowMemory),
    )
    .await;
    writer.await.unwrap();
    result
}

#[test]
fn meek_response_head_selects_strict_bounded_framing() {
    let content_length =
        MeekResponseHead::parse(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n", 8).unwrap();
    assert_eq!(
        content_length.framing,
        MeekResponseFraming::ContentLength(7)
    );
    assert!(content_length.reusable);
    assert_eq!(
        MeekResponseHead::parse(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", 8,)
            .unwrap()
            .framing,
        MeekResponseFraming::Chunked
    );
    assert_eq!(
        MeekResponseHead::parse(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n", 8)
            .unwrap()
            .framing,
        MeekResponseFraming::CloseDelimited
    );
    assert!(
        !MeekResponseHead::parse(
            b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            8,
        )
        .unwrap()
        .reusable
    );
    assert!(
        !MeekResponseHead::parse(b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n", 8)
            .unwrap()
            .reusable
    );
}

#[test]
fn meek_response_head_rejects_ambiguous_or_oversized_framing() {
    assert!(
        MeekResponseHead::parse(
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
            8,
        )
        .unwrap_err()
        .contains("cannot combine")
    );
    assert!(
        MeekResponseHead::parse(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n", 8)
            .unwrap_err()
            .contains("selected limit")
    );
}

#[tokio::test(flavor = "current_thread")]
async fn meek_response_reader_decodes_chunked_and_close_delimited_bodies() {
    assert_eq!(
        read_test_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\nX-End: yes\r\n\r\n",
        )
        .await
        .unwrap(),
        b"abcde"
    );
    assert_eq!(
        read_test_response(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nclose-body")
            .await
            .unwrap(),
        b"close-body"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn meek_response_reader_rejects_short_or_trailing_content_length() {
    let short = read_test_response(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabc")
        .await
        .unwrap_err();
    assert!(short.contains("before Content-Length"), "{short}");

    let trailing = read_test_response(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabcd")
        .await
        .unwrap_err();
    assert!(trailing.contains("beyond Content-Length"), "{trailing}");

    let trailing_chunked = read_test_response(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\n\r\nx",
    )
    .await
    .unwrap_err();
    assert!(
        trailing_chunked.contains("beyond chunked"),
        "{trailing_chunked}"
    );
}
