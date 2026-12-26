use super::ConnectionStateMap;

#[test]
fn late_packet_cannot_consume_a_new_sample_or_leave_holes() {
    let mut state = ConnectionStateMap::<u64>::default();
    let capacity = ConnectionStateMap::<u64>::MAX_SPAN as u64;
    for token in 1..=capacity + 2 {
        state.insert(token, token);
    }
    assert_eq!(state.packet_map.len(), capacity as usize);
    assert_eq!(state.take(2), None);
    for token in (4..=capacity + 2).rev() {
        assert_eq!(state.take(token), Some(token));
    }
    assert_eq!(state.take(3), Some(3));
    assert!(state.packet_map.is_empty());
}
