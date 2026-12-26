use super::*;

#[test]
fn status_keeps_the_original_contents_when_an_asset_is_replaced() {
    let dir = std::env::temp_dir().join(format!("geo-snapshot-{}", fastrand::u64(..)));
    fs::create_dir(&dir).unwrap();
    let kind = GeodataKind::Geosite;
    let path = dir.join(kind.file_name());
    let next = dir.join("next.dat");
    let first = b"\x0a\x02\x12\x00";
    fs::write(&path, first).unwrap();
    fs::write(&next, first.repeat(2)).unwrap();
    let original = with_geodata_summary(kind, &path, |summary, data, metadata| {
        fs::rename(&next, &path).unwrap();
        (summary.item_count, data.to_vec(), metadata.len())
    })
    .unwrap();
    assert_eq!(original, (1, first.to_vec(), first.len() as u64));
    let updated = crate::geodata_resource_status_result(&dir, kind).unwrap();
    assert_eq!(updated["ruleCount"], 2);
    assert_eq!(updated["fileSize"], 8);
    assert_eq!(updated["sha256"], sha256_file(&path).unwrap());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn summary_rejects_empty_malformed_and_oversized_files() {
    let path = std::env::temp_dir().join(format!("geo-invalid-{}", fastrand::u64(..)));
    for data in [&b""[..], &b"\x0a\x04\x12"[..]] {
        fs::write(&path, data).unwrap();
        let err = summarize_geodata_file(GeodataKind::Geoip, &path).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
    fs::File::create(&path)
        .unwrap()
        .set_len(GEODATA_HTTP_BODY_LIMIT as u64 + 1)
        .unwrap();
    assert_eq!(
        summarize_geodata_file(GeodataKind::Geoip, &path)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(
        sha256_file(&path).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    fs::remove_file(path).unwrap();
}
