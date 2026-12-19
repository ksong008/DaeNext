use super::*;

#[test]
fn length_packets_preserve_partial_headers_and_following_frames() {
    let mut buf = bytes::BytesMut::from(&[0][..]);
    assert_eq!(pop_length_prefixed_packet(&mut buf), None);
    buf.extend([3, 10, 20]);
    assert_eq!(pop_length_prefixed_packet(&mut buf), None);
    buf.extend([30, 0, 0, 0, 1, 40, 1]);
    assert_eq!(pop_length_prefixed_packet(&mut buf), Some(vec![10, 20, 30]));
    assert_eq!(pop_length_prefixed_packet(&mut buf), Some(vec![]));
    assert_eq!(pop_length_prefixed_packet(&mut buf), Some(vec![40]));
    assert_eq!(&buf[..], &[1]);
}
