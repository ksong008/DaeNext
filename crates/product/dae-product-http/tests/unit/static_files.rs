use super::*;
use crate::find_subsequence;
use std::net::{TcpListener, TcpStream};
use std::thread;

#[test]
fn static_response_streams_the_complete_file_with_bounded_chunks() {
    let root = std::env::temp_dir().join(format!("dae-static-response-{}", fastrand::u64(..)));
    fs::create_dir_all(&root).unwrap();
    let body = vec![0x5a; STATIC_FILE_CHUNK_BYTES * 3 + 17];
    fs::write(root.join("asset.bin"), &body).unwrap();
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    let request = HttpRequest {
        method: "GET".to_owned(),
        path: "/asset.bin".to_owned(),
        query: std::collections::HashMap::new(),
        headers: std::collections::HashMap::new(),
        body: Vec::new(),
    };
    let writer = thread::spawn(move || {
        write_static_file_response(&mut server, &root, &request, false).unwrap();
        fs::remove_dir_all(root).unwrap();
    });
    let mut response = Vec::new();
    client.read_to_end(&mut response).unwrap();
    writer.join().unwrap();
    let body_start = find_subsequence(&response, b"\r\n\r\n").unwrap() + 4;
    assert_eq!(&response[body_start..], body.as_slice());
    assert!(
        String::from_utf8_lossy(&response[..body_start])
            .contains(&format!("Content-Length: {}", body.len()))
    );
}

#[test]
fn hashed_assets_are_immutable_while_index_stays_revalidated() {
    let root = std::env::temp_dir().join(format!("dae-static-cache-{}", fastrand::u64(..)));
    let assets = root.join("assets");
    fs::create_dir_all(&assets).unwrap();
    let index = root.join("index.html");
    let asset = assets.join("index-AbCd1234.js");
    let unhashed_asset = assets.join("runtime.js");
    fs::write(&index, b"index").unwrap();
    fs::write(&asset, b"asset").unwrap();
    fs::write(&unhashed_asset, b"runtime").unwrap();

    assert_eq!(
        static_cache_control(&root, &index),
        STATIC_INDEX_CACHE_CONTROL
    );
    assert_eq!(
        static_cache_control(&root, &asset),
        STATIC_HASHED_ASSET_CACHE_CONTROL
    );
    assert_eq!(
        static_cache_control(&root, &unhashed_asset),
        STATIC_INDEX_CACHE_CONTROL
    );

    fs::remove_dir_all(root).unwrap();
}
