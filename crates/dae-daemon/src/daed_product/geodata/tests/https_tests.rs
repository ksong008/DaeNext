use super::*;
use dae_outbound::shared_transport::test_support::{
    TestCertificateValidity, signed_tls_certificate_chain, tls13_server_config,
};
use std::net::TcpListener;
use std::process::Command;

#[test]
fn product_https_uses_current_roots_for_geodata_and_subscriptions() {
    const FIXTURE: &str = "DAE_TEST_PRODUCT_HTTPS_ROOT";
    if let Some(path) = std::env::var_os(FIXTURE) {
        exchange(Path::new(&path));
        return;
    }
    let path = std::env::temp_dir().join(format!("dae-product-https-{:016x}", fastrand::u64(..)));
    fs::create_dir(&path).unwrap();
    let name = concat!(
        module_path!(),
        "::product_https_uses_current_roots_for_geodata_and_subscriptions"
    );
    let (_, name) = name.split_once("::").unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture"])
        .env(FIXTURE, &path)
        .env("SSL_CERT_FILE", path.join("roots.pem"))
        .env_remove("DAE_TLS_TRUST_METADATA_FILE")
        .output()
        .unwrap();
    fs::remove_dir_all(path).unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn exchange(path: &Path) {
    let chain =
        signed_tls_certificate_chain("localhost", TestCertificateValidity::Current).unwrap();
    let replacement =
        signed_tls_certificate_chain("localhost", TestCertificateValidity::Current).unwrap();
    fs::write(path.join("roots.pem"), chain.root_pem()).unwrap();
    let acceptor = tls13_server_config(&chain.leaf_identity, &[b"http/1.1".to_vec()]).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = url::Url::parse(&format!(
        "https://localhost:{}/data",
        listener.local_addr().unwrap().port()
    ))
    .unwrap();
    let peer = std::thread::spawn(move || {
        // Exercise clean TLS shutdown, raw TCP EOF with complete framing, and truncation.
        for attempt in 0..13 {
            let (tcp, _) = listener.accept().unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
            let tls = rustls::ServerConnection::new(acceptor.clone()).and_then(|mut conn| {
                let mut tcp = tcp;
                conn.complete_io(&mut tcp)
                    .map_err(|err| rustls::Error::General(err.to_string()))?;
                Ok(rustls::StreamOwned::new(conn, tcp))
            });
            if attempt >= 10 {
                assert!(tls.is_err(), "old signer accepted after CA refresh");
                continue;
            }
            let mut tls = tls.unwrap();
            assert_eq!(tls.conn.alpn_protocol(), None);
            let mut request = Vec::new();
            let mut byte = [0];
            while !request.ends_with(b"\r\n\r\n") {
                tls.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
                assert!(request.len() < 8192);
            }
            let response = match attempt {
                6 => "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntest\r\n0\r\n\r\n",
                7 => "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntest\r\n",
                8 => "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntes",
                9 => "HTTP/1.1 200 OK\r\n\r\ntest",
                _ => "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntest",
            };
            tls.write_all(response.as_bytes()).unwrap();
            tls.flush().unwrap();
            if attempt < 3 {
                tls.conn.send_close_notify();
                tls.conn.complete_io(&mut tls.sock).unwrap();
            }
        }
    });
    let runtime = crate::daed_product::product_test_control_runtime();
    for _ in 0..2 {
        assert_eq!(
            super::super::http::fetch_geodata_url(&runtime, &url).unwrap(),
            b"test"
        );
        let output = path.join("geodata");
        let download =
            super::super::http::fetch_geodata_url_to_file(&runtime, &url, &output, None).unwrap();
        assert_eq!(download.bytes, 4);
        assert_eq!(fs::read(output).unwrap(), b"test");
        assert_eq!(
            crate::daed_product::fetch_subscription_content(path, None, url.as_str()).unwrap(),
            "test"
        );
    }
    assert_eq!(
        crate::daed_product::fetch_subscription_content(path, None, url.as_str()).unwrap(),
        "test"
    );
    for _ in 0..2 {
        assert!(crate::daed_product::fetch_subscription_content(path, None, url.as_str()).is_err());
    }
    let unframed = crate::daed_product::fetch_subscription_content(path, None, url.as_str());
    #[cfg(feature = "experiment-rustls-tcp")]
    assert!(unframed.is_err());
    #[cfg(not(feature = "experiment-rustls-tcp"))]
    assert_eq!(unframed.unwrap(), "test");
    fs::write(path.join("roots.pem"), replacement.root_pem()).unwrap();
    dae_tls::refresh_system_ca_snapshot().unwrap();
    assert!(super::super::http::fetch_geodata_url(&runtime, &url).is_err());
    assert!(
        super::super::http::fetch_geodata_url_to_file(&runtime, &url, &path.join("rejected"), None)
            .is_err()
    );
    assert!(crate::daed_product::fetch_subscription_content(path, None, url.as_str()).is_err());
    peer.join().unwrap();
}
