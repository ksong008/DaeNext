use super::*;

#[test]
fn first_wakeup_has_one_owner_in_both_registration_orders() {
    unsafe {
        let mut state = BpfUdpConnState::new(false);
        assert!(!share_first_wakeup(&mut state));
        state.last_seen_ns = 100;
        assert!(share_first_wakeup(&mut state));
        assert!(!share_first_wakeup(&mut state));
        assert!(take_first_wakeup(&mut state));
        assert!(!take_first_wakeup(&mut state));
        assert!(!share_first_wakeup(&mut state));

        let mut early = BpfUdpConnState::new(false);
        assert!(!take_first_wakeup(&mut early));
        early.last_seen_ns = 200;
        assert!(!share_first_wakeup(&mut early));

        let mut expired = BpfUdpConnState::new(false);
        expired.last_seen_ns = udp_timer::RETIRING;
        assert!(!share_first_wakeup(&mut expired));
    }
}

#[test]
fn delayed_inserter_preserves_the_observers_direction_deadline() {
    let key = BpfTuplesKey::zeroed();
    let mut state = BpfUdpConnState::new(false);
    let ptr = ptr::addr_of_mut!(state);
    unsafe {
        assert_eq!(refresh_state_timer(&key, ptr, false, 200), ptr);
        assert_eq!(refresh_state_timer(&key, ptr, true, 100), ptr);
        assert_eq!(state.last_seen_ns, 200);
        state.last_seen_ns = udp_timer::RETIRING;
        assert!(refresh_state_timer(&key, &mut state, true, 300).is_null());
    }
}
