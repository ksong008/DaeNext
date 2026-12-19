use super::*;
#[test]
fn doh_content_length_is_bounded_and_unambiguous() {
    for (values, valid) in [
        (vec![], true),
        (vec!["65535"], true),
        (vec!["42", "42"], true),
        (vec!["42, 42"], true),
        (vec!["65536"], false),
        (vec!["42", "43"], false),
        (vec!["42, 43"], false),
        (vec!["-1"], false),
        (vec!["+1"], false),
        (vec![""], false),
        (vec!["9999999999999999999999999"], false),
    ] {
        let mut headers = http::HeaderMap::new();
        for value in values {
            headers.append(http::header::CONTENT_LENGTH, value.parse().unwrap());
        }
        assert_eq!(
            validate_doh_content_length(&headers).is_ok(),
            valid,
            "{headers:?}"
        );
    }
}

fn response(size: usize, chunked: bool) -> Vec<u8> {
    let mut raw =
        b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nX-Padding: ".to_vec();
    raw.extend(vec![b'x'; 8192]);
    if chunked {
        raw.extend_from_slice(b"\r\nTransfer-Encoding: chunked\r\n\r\n");
        for n in [size / 2, size - size / 2] {
            raw.extend(format!("{n:x}\r\n").as_bytes());
            raw.extend(vec![0; n]);
            raw.extend_from_slice(b"\r\n");
        }
        raw.extend_from_slice(b"0\r\n\r\n");
    } else {
        raw.extend(format!("\r\nContent-Length: {size}\r\n\r\n").as_bytes());
        raw.extend(vec![0; size]);
    }
    raw
}
#[tokio::test]
async fn doh_http1_limits_decoded_body_separately_from_headers_and_chunks() {
    for size in [65535, 65536] {
        for chunked in [false, true] {
            let raw = response(size, chunked);
            assert_eq!(
                parse_doh_http_response(&[0x12, 0x34], &raw).is_ok(),
                size == 65535
            );
            let mut source = raw.as_slice();
            assert_eq!(
                read_http1_response_message_capped_async(&mut source, DNS_DOH_HTTP_READ_LIMIT)
                    .await
                    .is_ok(),
                size == 65535
            );
            let mut source = raw.as_slice();
            assert_eq!(
                read_doh_http1_close_response_async(&mut source)
                    .await
                    .is_ok(),
                size == 65535
            );
        }
    }
    for headers in [
        "Content-Length: 65536",
        "Content-Length: 2\r\nContent-Length: 3",
        "Content-Length: 2\r\nTransfer-Encoding: chunked",
    ] {
        let raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n{headers}\r\n\r\n"
        );
        let mut source = raw.as_bytes();
        assert!(
            read_doh_http1_close_response_async(&mut source)
                .await
                .is_err()
        );
    }
    let prefix = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n\r\n";
    let mut raw = prefix.to_vec();
    raw.extend(vec![0; 65536]);
    assert!(
        read_doh_http1_close_response_async(&mut raw.as_slice())
            .await
            .is_err()
    );
}
