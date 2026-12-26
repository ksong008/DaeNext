use super::*;

#[test]
fn helper_protocol_round_trips_a_valid_prepared_download() {
    let prepared = GeodataPreparedDownload {
        version: "v1.2.3".to_owned(),
        summary: dae_geodata::GeoDataSummary {
            category_count: 12,
            item_count: 345,
        },
        sha256: "a".repeat(64),
        download_bytes: 4096,
    };
    let encoded = serde_json::to_vec(&encode_geodata_helper_success(
        GeodataKind::Geosite,
        &prepared,
    ))
    .unwrap();
    assert_eq!(
        decode_geodata_helper_response(&encoded, GeodataKind::Geosite).unwrap(),
        prepared
    );
}

#[test]
fn bounded_response_rejects_oversized_files() {
    let path = std::env::temp_dir().join(format!(
        "dae-geodata-helper-oversized-response-{}",
        fastrand::u64(..)
    ));
    fs::write(&path, vec![b'x'; GEODATA_HELPER_MAX_RESPONSE_BYTES + 1]).unwrap();
    assert_eq!(
        read_bounded_response(&path).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    fs::remove_file(path).unwrap();
}
