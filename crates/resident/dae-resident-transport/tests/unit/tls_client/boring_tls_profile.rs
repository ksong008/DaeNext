use super::*;

#[test]
fn profile_snapshot_counts_sizes_and_resets() {
    let _ = take_boring_tls_io_profile_snapshot();
    record_ssl_read(Some(63));
    record_ssl_write(None);
    record_bio_read(Some(1024));
    record_bio_write(Some(65_537));
    let snapshot = take_boring_tls_io_profile_snapshot();
    assert_eq!(snapshot.ssl_read_calls, 1);
    assert_eq!(snapshot.ssl_read_bytes, 63);
    assert_eq!(snapshot.ssl_read_sizes[0], 1);
    assert_eq!(snapshot.ssl_write_calls, 1);
    assert_eq!(snapshot.bio_read_sizes[2], 1);
    assert_eq!(snapshot.bio_write_sizes[6], 1);
    assert_eq!(take_boring_tls_io_profile_snapshot().ssl_read_calls, 0);
}
