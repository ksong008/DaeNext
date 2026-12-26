use super::*;

pub(crate) fn fetch_subscription_content(
    config_dir: &Path,
    tag: Option<&str>,
    link: &str,
) -> io::Result<String> {
    let control_runtime = product_test_control_runtime();
    fetch_subscription_content_with_proxy_config(
        &control_runtime,
        config_dir,
        tag,
        link,
        None,
        None,
    )
    .map(|fetched| fetched.content)
}

#[test]
fn subscription_dns_redirect_resolves_each_hop_and_preserves_host() {
    use std::io::{Read, Write};
    let dns = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    dns.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let resolver = dns.local_addr().unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        for name in ["start", "final"] {
            for _ in 0..2 {
                let mut packet = [0; 512];
                let (n, peer) = dns.recv_from(&mut packet).unwrap();
                assert_eq!(&packet[13..18], name.as_bytes());
                let mut response = packet[..n].to_vec();
                response[2..4].copy_from_slice(&[0x81, 0x80]);
                if packet[n - 3] == 1 {
                    response[7] = 1;
                    response.extend([192, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 127, 0, 0, 1]);
                }
                dns.send_to(&response, peer).unwrap();
            }
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut data = vec![];
            while !data.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                data.push(byte[0]);
            }
            let head = String::from_utf8(data).unwrap();
            assert!(head.contains(&format!("Host: {name}.invalid:{port}\r\n")));
            if name == "start" {
                write!(stream,"HTTP/1.1 302 Found\r\nLocation: http://final.invalid:{port}/list\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
            } else {
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .unwrap();
            }
        }
    });
    let response = fetch_subscription_content_with_proxy_config(
        &product_test_control_runtime(),
        Path::new("."),
        None,
        &format!("http://start.invalid:{port}/"),
        Some(resolver.to_string().parse().unwrap()),
        None,
    )
    .unwrap();
    assert_eq!(response.content, "ok");
    server.join().unwrap();
}
