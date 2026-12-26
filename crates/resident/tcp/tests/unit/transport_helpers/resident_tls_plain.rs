use super::*;

#[test]
#[allow(clippy::assertions_on_constants)]
fn tls_plain_relay_uses_coalesced_flush_threshold() {
    assert!(TLS_PLAIN_RELAY_FLUSH_BYTES >= 64 * 1024);
    assert!(TLS_PLAIN_RELAY_FLUSH_DELAY <= Duration::from_millis(5));
}

#[test]
fn tls_plain_flush_deadline_is_not_reset_by_later_pending_writes() {
    let mut pending = 0_usize;
    let mut deadline = None;
    note_pending_tls_plain_flush(&mut pending, &mut deadline, 1);
    let first = deadline;
    note_pending_tls_plain_flush(&mut pending, &mut deadline, 2);

    assert_eq!(pending, 3);
    assert_eq!(deadline, first);
}
