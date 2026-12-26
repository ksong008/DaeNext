use super::*;
use crate::shared_transport::{TLS_HANDSHAKE_CONTENT_TYPE, TLS_RECORD_HEADER_LEN};

#[test]
fn poisoned_statistics_do_not_fail_an_already_written_record() {
    let stats = crate::shared_transport::new_tls_fragment_stats();
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = stats.lock().unwrap();
        panic!("injected stats poison");
    }));
    let options = TlsFragmentOptions::from_ranges("8-8", "0-0").unwrap();
    let mut stream = TlsFragmentingStream::new(Vec::new(), options, stats.clone());
    let mut input = vec![TLS_HANDSHAKE_CONTENT_TYPE, 3, 3, 0, 20];
    input.extend(0_u8..20);
    assert_eq!(stream.write(&input).unwrap(), input.len());
    stream.flush().unwrap();
    assert_eq!(stream.inner.len(), input.len() + 2 * TLS_RECORD_HEADER_LEN);
    assert!(!stats.is_poisoned());
    assert_eq!(
        crate::shared_transport::snapshot_tls_fragment_stats(&stats).fragment_payload_lens(),
        vec![8, 8, 4]
    );
}

#[test]
fn synchronous_stream_buffers_split_records_until_complete() {
    let options = TlsFragmentOptions::from_ranges("8-8", "0-0").unwrap();
    let stats = crate::shared_transport::new_tls_fragment_stats();
    let mut stream = TlsFragmentingStream::new(Vec::new(), options, stats.clone());
    let mut input = vec![TLS_HANDSHAKE_CONTENT_TYPE, 0x03, 0x03, 0, 20];
    input.extend(0_u8..20);

    stream
        .write_all(&input[..TLS_RECORD_HEADER_LEN + 3])
        .unwrap();
    assert!(stream.inner.is_empty());
    stream
        .write_all(&input[TLS_RECORD_HEADER_LEN + 3..])
        .unwrap();

    let stats = crate::shared_transport::snapshot_tls_fragment_stats(&stats);
    assert_eq!(stats.fragment_payload_lens(), vec![8, 8, 4]);
    assert_eq!(stream.inner.len(), input.len() + 2 * TLS_RECORD_HEADER_LEN);
}
