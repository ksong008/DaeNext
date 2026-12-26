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

#[test]
fn complete_packet_bypasses_accumulator_without_swallowing_a_tail() {
    let mut pending = bytes::BytesMut::new();
    assert_eq!(
        take_complete_packet(&mut pending, &[0, 2, 7, 9]),
        Some(vec![7, 9])
    );
    assert_eq!(pending.capacity(), 0);
    assert_eq!(
        take_complete_packet(&mut pending, &[0, 0, 0, 2, 5]),
        Some(vec![])
    );
    assert_eq!(&pending[..], &[0, 2, 5]);
    assert_eq!(take_complete_packet(&mut pending, &[0, 0]), None);
    assert_eq!(&pending[..], &[0, 2, 5]);
    pending.extend_from_slice(&[8]);
    assert_eq!(pop_length_prefixed_packet(&mut pending), Some(vec![5, 8]));
}

#[test]
fn packet_fast_path_and_fragmented_path_produce_the_same_frames() {
    let wire = [0, 0, 0, 3, 1, 2, 3, 0, 2, 4, 5, 0];
    for n in 0..=wire.len() {
        let mut buf = bytes::BytesMut::new();
        let mut result = Vec::new();
        for chunk in [&wire[..n], &wire[n..]] {
            if let Some(frame) = take_complete_packet(&mut buf, chunk) {
                result.push(frame);
            } else {
                buf.extend_from_slice(chunk);
            }
            while let Some(frame) = pop_length_prefixed_packet(&mut buf) {
                result.push(frame);
            }
        }
        assert_eq!(result, [vec![], vec![1, 2, 3], vec![4, 5]]);
        assert_eq!(&buf[..], &[0]);
    }
}
