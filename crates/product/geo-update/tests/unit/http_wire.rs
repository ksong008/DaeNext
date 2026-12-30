use super::*;

#[test]
fn proxy_progress_only_counts_chunk_payload() {
    let body = b"4;foo=bar\r\n1234\r\n2\r\n56\r\n0\r\nFoo: z\r\n\r\n";
    let mut c = ChunkProgress::default();
    for i in 0..=body.len() {
        assert_eq!(
            c.payload_bytes(&body[..i]),
            i.saturating_sub(11).min(4) + i.saturating_sub(20).min(2)
        );
    }
}

#[test]
fn verify_size_digest_and_invalid_metadata_separately() {
    let release = |size: u64, digest: &str| {
        let json = serde_json::json!({"tag_name":"v1","assets":[{
            "name":"geoip.dat", "browser_download_url":"https://example.org/geoip.dat",
            "size":size,"digest":digest
        }]});
        parse_geodata_latest_release(GeodataKind::Geoip, json.to_string().as_bytes())
    };
    let sha256 = "ab".repeat(32);
    let digest = format!("sha256:{sha256}");
    let file = GeodataFileDownload { bytes: 12, sha256 };
    release(12, &digest).unwrap().verify(&file).unwrap();
    assert!(release(11, &digest).unwrap().verify(&file).is_err());
    assert!(
        release(12, &digest.replace("ab", "cd"))
            .unwrap()
            .verify(&file)
            .is_err()
    );
    assert!(release(12, "sha256:123").is_err());
    assert!(release(0, &digest).is_err());
}
