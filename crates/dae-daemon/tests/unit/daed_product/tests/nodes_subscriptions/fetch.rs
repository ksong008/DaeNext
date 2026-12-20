use super::*;

#[test]
pub(crate) fn subscription_https_client_does_not_advertise_http2() {
    assert!(subscription_tls_alpn_protocols().is_empty());
}

#[test]
pub(crate) fn subscription_http_request_formats_authority_and_accepts_compression() {
    let ipv4 = url::Url::parse("http://127.0.0.1:18080/list").unwrap();
    let ipv4_request = subscription_http_request(&ipv4).unwrap();
    assert!(ipv4_request.contains("\r\nHost: 127.0.0.1:18080\r\n"));
    assert!(ipv4_request.contains("\r\nAccept-Encoding: gzip, br\r\n"));

    let ipv6 = url::Url::parse("http://[2001:db8::1]:18080/list").unwrap();
    let ipv6_request = subscription_http_request(&ipv6).unwrap();
    assert!(ipv6_request.contains("\r\nHost: [2001:db8::1]:18080\r\n"));
}

#[test]
pub(crate) fn subscription_http_response_decodes_gzip_and_brotli_with_limits() {
    let content = b"socks://127.0.0.1:1080#compressed";
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gzip.write_all(content).unwrap();
    let gzip = gzip.finish().unwrap();
    let mut gzip_response = format!(
        "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
        gzip.len()
    )
    .into_bytes();
    gzip_response.extend_from_slice(&gzip);
    assert_eq!(
        http_response_body_with_limit(&gzip_response, 1024).unwrap(),
        String::from_utf8_lossy(content)
    );

    let mut brotli = Vec::new();
    {
        let mut writer = brotli::CompressorWriter::new(&mut brotli, 4096, 5, 22);
        writer.write_all(content).unwrap();
    }
    let mut brotli_response = format!(
        "HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Length: {}\r\n\r\n",
        brotli.len()
    )
    .into_bytes();
    brotli_response.extend_from_slice(&brotli);
    assert_eq!(
        http_response_body_with_limit(&brotli_response, 1024).unwrap(),
        String::from_utf8_lossy(content)
    );

    assert!(http_response_body_with_limit(&gzip_response, 8).is_err());
}

#[test]
pub(crate) fn subscription_http_fetch_follows_redirects_without_losing_hysteria2_to_user_agent() {
    const COMPLETE_SUBSCRIPTION: &str = "socks://127.0.0.1:1080#redirected\nhysteria2://secret@hy2.example:443?sni=hy2.example#official\nhy2://secret@hy2.example:8443?sni=hy2.example#alias";
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut requests = Vec::new();
        for index in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = Vec::new();
            let mut buffer = [0_u8; 1024];
            while find_subsequence(&request, b"\r\n\r\n").is_none() {
                let read = stream.read(&mut buffer).unwrap();
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&buffer[..read]);
            }
            requests.push(String::from_utf8(request).unwrap());
            if index == 0 {
                stream
                    .write_all(
                        b"HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .unwrap();
            } else {
                // Subscription providers may omit protocols based on the client UA.
                let legacy_client = requests.last().unwrap().lines().any(|line| {
                    let lower = line.to_ascii_lowercase();
                    lower.starts_with("user-agent:") && lower.contains("v2ray")
                });
                let body = STANDARD.encode(if legacy_client {
                    "socks://127.0.0.1:1080#redirected"
                } else {
                    COMPLETE_SUBSCRIPTION
                });
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .unwrap();
                stream.write_all(body.as_bytes()).unwrap();
            }
        }
        requests
    });

    let fetched =
        fetch_subscription_content(Path::new("/tmp"), None, &format!("http://{address}/start"))
            .unwrap();
    let links = subscription_links_from_content(&fetched);
    assert_eq!(links, COMPLETE_SUBSCRIPTION.lines().collect::<Vec<_>>());
    for link in &links[1..] {
        assert_eq!(parse_node_link(link, None).protocol, "hysteria2");
    }
    let requests = server.join().unwrap();
    assert!(requests[0].starts_with("GET /start HTTP/1.1\r\n"));
    assert!(requests[1].starts_with("GET /final HTTP/1.1\r\n"));
    assert!(
        requests
            .iter()
            .all(|request| request.contains(&format!("\r\nHost: {address}\r\n")))
    );
    assert!(requests.iter().all(|request| {
        !request
            .lines()
            .any(|line| line.to_ascii_lowercase().starts_with("user-agent:"))
    }));
}

#[test]
pub(crate) fn subscription_http_body_limit_is_enforced_without_preallocating_limit() {
    let body = b"vmess://small-node#ok\n";
    let mut response = Vec::from(&b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"[..]);
    response.extend_from_slice(body);
    let parsed = http_response_body_with_limit(&response, 1024).unwrap();
    assert_eq!(parsed.as_bytes(), body);

    let mut oversized = Vec::from(&b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"[..]);
    oversized.extend(std::iter::repeat_n(b'a', 17));
    let err = http_response_body_with_limit(&oversized, 16).unwrap_err();
    assert!(
        err.to_string()
            .contains("subscription response body exceeds 16 bytes"),
        "{err}"
    );
}

#[test]
pub(crate) fn subscription_chunked_body_limit_is_cumulative_and_checks_crlf() {
    let decoded = decode_chunked_body(b"4\r\nnode\r\n2\r\nok\r\n0\r\n\r\n").unwrap();
    assert_eq!(decoded, b"nodeok");

    let err =
        decode_chunked_body_with_limit(b"8\r\n12345678\r\n1\r\n9\r\n0\r\n\r\n", 8).unwrap_err();
    assert!(
        err.to_string()
            .contains("decoded subscription body exceeds 8 bytes"),
        "{err}"
    );

    let err = decode_chunked_body_with_limit(b"4\r\nnodeXX0\r\n\r\n", 16).unwrap_err();
    assert!(
        err.to_string()
            .contains("chunked body chunk missing trailing CRLF"),
        "{err}"
    );
}

#[test]
pub(crate) fn subscription_response_reader_stops_after_configured_limit() {
    let mut reader = io::Cursor::new(vec![b'a'; 128 * 1024 + 17]);
    let err = read_subscription_http_response_with_limit(&mut reader, 16).unwrap_err();
    assert!(
        err.to_string().contains("subscription response exceeds"),
        "{err}"
    );
}

#[test]
pub(crate) fn subscription_content_supports_sip008_plain_and_base64_lists() {
    let sip008 = r#"{
        "version": 1,
        "servers": [{
            "remarks": "sip-node",
            "server": "example.com",
            "server_port": 8388,
            "method": "aes-128-gcm",
            "password": "secret",
            "plugin": "v2ray-plugin",
            "plugin_opts": "tls;host=front.example.com"
        }]
    }"#;
    let sip008_links = subscription_links_from_content(sip008);
    assert_eq!(sip008_links.len(), 1);
    assert!(sip008_links[0].starts_with("ss://"));
    assert!(sip008_links[0].contains("example.com:8388"));
    assert!(sip008_links[0].contains("sip-node"));
    assert!(sip008_links[0].contains("plugin="));

    let plain = "vless://uuid@example.com:443#plain\n# comment\n";
    assert_eq!(
        subscription_links_from_content(plain),
        vec!["vless://uuid@example.com:443#plain".to_owned()]
    );

    let encoded = STANDARD.encode("vmess://eyJwcyI6ImJhc2U2NCIsImFkZCI6ImV4YW1wbGUuY29tIn0=\n");
    assert_eq!(
        subscription_links_from_content(&encoded),
        vec!["vmess://eyJwcyI6ImJhc2U2NCIsImFkZCI6ImV4YW1wbGUuY29tIn0=".to_owned()]
    );
}

#[test]
pub(crate) fn hysteria2_mport_node_link_is_stored_as_official_port_hopping_link() {
    let parsed = parse_node_link(
        "hysteria2://auth@pq.us1.globals-download.com:35000/?insecure=1&sni=www.apple.com&mport=35000-39000#pq",
        None,
    );

    assert_eq!(parsed.protocol, "hysteria2");
    assert_eq!(parsed.address, "pq.us1.globals-download.com:35000-39000");
    assert_eq!(
        parsed.normalized_link.as_deref(),
        Some(
            "hysteria2://auth@pq.us1.globals-download.com:35000-39000?insecure=1&sni=www.apple.com#pq"
        )
    );
}

#[test]
pub(crate) fn subscription_file_and_http_file_fallback_follow_config_dir_scope() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let relative_dir = dir.join("relative").join("path");
    fs::create_dir_all(&relative_dir).unwrap();
    let file_path = relative_dir.join("mysub.sub");
    fs::write(
        &file_path,
        b"@ignored instruction\nvless://uuid@example.com:443#file\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&file_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let content = fetch_subscription_content(&dir, None, "file://relative/path/mysub.sub").unwrap();
    assert_eq!(content, "vless://uuid@example.com:443#file");
    let escaped = fetch_subscription_content(&dir, None, "file:///tmp/mysub.sub")
        .unwrap_err()
        .to_string();
    assert!(escaped.contains("not support absolute path"), "{escaped}");

    let persist_dir = dir.join("persist.d");
    fs::create_dir_all(&persist_dir).unwrap();
    let cached = persist_dir.join("cached.sub");
    fs::write(&cached, b"vless://uuid@example.com:443#cached\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&cached, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let content =
        fetch_subscription_content(&dir, Some("cached"), "http-file://127.0.0.1:9/sub").unwrap();
    assert_eq!(content, "vless://uuid@example.com:443#cached");

    fs::remove_dir_all(dir).unwrap();
}
