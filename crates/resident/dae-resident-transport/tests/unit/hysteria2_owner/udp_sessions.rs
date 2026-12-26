use super::*;

fn udp_test_resources(session_limit: usize, queue_depth: usize) -> Hysteria2OwnerResourceProfile {
    Hysteria2OwnerResourceProfile::with_udp_session_limits_for_test(session_limit, queue_depth)
}

#[test]
fn udp_session_manager_demultiplexes_and_reconciles_session_ids() {
    let metrics = Arc::new(Hysteria2OwnerRegistryMetrics::default());
    let manager = Hysteria2UdpSessionManager::new(
        OwnerGeneration::new(7),
        udp_test_resources(2, 2),
        Arc::clone(&metrics),
    );
    let (first_id, mut first_rx, first_registration) = manager.register().unwrap();
    let (second_id, mut second_rx, second_registration) = manager.register().unwrap();
    assert_ne!(first_id, second_id);
    assert_eq!(metrics.active_udp_sessions.load(Ordering::Relaxed), 2);
    assert_eq!(metrics.high_water_udp_sessions.load(Ordering::Relaxed), 2);

    let first = Hysteria2UdpMessage::new(first_id, "192.0.2.1:53", b"first").unwrap();
    let second = Hysteria2UdpMessage::new(second_id, "[2001:db8::1]:53", b"second").unwrap();
    manager.dispatch(second.clone());
    manager.dispatch(first.clone());
    assert_eq!(first_rx.try_recv().unwrap().into_message(), first);
    assert_eq!(second_rx.try_recv().unwrap().into_message(), second);
    assert!(matches!(
        first_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert!(matches!(
        second_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));

    drop(first_registration);
    drop(second_registration);
    assert_eq!(metrics.active_udp_sessions.load(Ordering::Relaxed), 0);
    assert!(
        manager
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .sessions
            .is_empty()
    );
}

#[test]
fn quarantine_deadline_preserves_replacement_expiry_and_metrics() {
    let metrics = Arc::new(Hysteria2OwnerRegistryMetrics::default());
    let manager = Hysteria2UdpSessionManager::new(
        OwnerGeneration::new(7),
        udp_test_resources(3, 1),
        Arc::clone(&metrics),
    );
    let mut state = manager.state.lock().unwrap();
    manager.insert_quarantine(&mut state, 1);
    let first = state.quarantine.next_expiry().unwrap();
    manager.insert_quarantine(&mut state, 1);
    manager.insert_quarantine(&mut state, 2);
    assert_eq!(state.quarantine.len(), 2);
    assert_eq!(
        metrics
            .active_udp_session_quarantine
            .load(Ordering::Relaxed),
        2
    );
    manager.expire_quarantine(&mut state, first - std::time::Duration::from_nanos(1));
    assert_eq!(state.quarantine.len(), 2);
    let last = state.quarantine.last_expiry().unwrap();
    manager.expire_quarantine(&mut state, last);
    assert_eq!(state.quarantine.len(), 0);
    assert!(state.quarantine.next_expiry().is_none());
    assert_eq!(
        metrics
            .active_udp_session_quarantine
            .load(Ordering::Relaxed),
        0
    );
    drop(state);
    manager.close();
    assert!(
        manager
            .state
            .lock()
            .unwrap()
            .quarantine
            .next_expiry()
            .is_none()
    );
}

#[test]
fn udp_session_manager_bounds_sessions_and_response_queues() {
    let metrics = Arc::new(Hysteria2OwnerRegistryMetrics::default());
    let resources = udp_test_resources(1, 2);
    let manager =
        Hysteria2UdpSessionManager::new(OwnerGeneration::new(7), resources, Arc::clone(&metrics));
    let (session_id, mut receiver, registration) = manager.register().unwrap();
    let Err(error) = manager.register() else {
        panic!("a second Hysteria2 UDP session must exceed the configured budget");
    };
    assert!(error.contains("budget is full"));
    let first = Hysteria2UdpMessage::new(session_id, "192.0.2.2:53", b"first").unwrap();
    let second = Hysteria2UdpMessage::new(session_id, "192.0.2.2:53", b"second").unwrap();
    let dropped = Hysteria2UdpMessage::new(session_id, "192.0.2.2:53", b"third").unwrap();
    manager.dispatch(first.clone());
    manager.dispatch(second.clone());
    manager.dispatch(dropped);
    assert_eq!(receiver.try_recv().unwrap().into_message(), first);
    assert_eq!(receiver.try_recv().unwrap().into_message(), second);
    assert_eq!(metrics.udp_session_rejections.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.udp_session_queue_drops.load(Ordering::Relaxed), 1);

    let target = "192.0.2.2:53";
    let payload_len = resources.udp_session_queue_bytes() / 2 + 1;
    let large = Hysteria2UdpMessage::new(session_id, target, vec![0_u8; payload_len]).unwrap();
    assert!(large.encoded_len() <= resources.udp_session_queue_bytes());
    assert!(large.encoded_len() * 2 > resources.udp_session_queue_bytes());
    manager.dispatch(large.clone());
    manager.dispatch(large.clone());
    assert_eq!(
        metrics.udp_session_queue_byte_drops.load(Ordering::Relaxed),
        1
    );
    assert_eq!(receiver.try_recv().unwrap().into_message(), large);
    assert_eq!(manager.queued_payload_snapshot()["currentBytes"], 0);
    drop(registration);
    assert_eq!(metrics.active_udp_sessions.load(Ordering::Relaxed), 0);
    assert_eq!(manager.quarantine_len(), 1);
}

#[test]
fn automatic_udp_session_admission_exceeds_old_profile_limits_and_reconciles() {
    let metrics = Arc::new(Hysteria2OwnerRegistryMetrics::default());
    let resources =
        Hysteria2OwnerResourceProfile::from_runtime_profile(ResidentRuntimeProfile::Balanced);
    assert_eq!(resources.udp_session_limit(), None);
    let manager =
        Hysteria2UdpSessionManager::new(OwnerGeneration::new(7), resources, Arc::clone(&metrics));
    let sessions = (0..2_048)
        .map(|_| manager.register().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(metrics.active_udp_sessions.load(Ordering::Relaxed), 2_048);
    assert_eq!(
        metrics.high_water_udp_sessions.load(Ordering::Relaxed),
        2_048
    );
    assert_eq!(metrics.udp_session_rejections.load(Ordering::Relaxed), 0);

    drop(sessions);
    assert_eq!(metrics.active_udp_sessions.load(Ordering::Relaxed), 0);
    assert!(
        manager
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .sessions
            .is_empty()
    );
    assert_eq!(
        manager.quarantine_len(),
        resources.udp_session_quarantine_limit()
    );
}

#[test]
fn udp_session_manager_drops_unknown_ids_and_closes_receivers() {
    let metrics = Arc::new(Hysteria2OwnerRegistryMetrics::default());
    let manager = Hysteria2UdpSessionManager::new(
        OwnerGeneration::new(7),
        udp_test_resources(2, 1),
        Arc::clone(&metrics),
    );
    let (session_id, mut receiver, registration) = manager.register().unwrap();
    let unknown = session_id.wrapping_add(1).max(1);
    manager.dispatch(Hysteria2UdpMessage::new(unknown, "192.0.2.3:53", b"unknown").unwrap());
    assert_eq!(metrics.unknown_udp_sessions.load(Ordering::Relaxed), 1);
    manager.close();
    assert!(matches!(
        receiver.try_recv(),
        Err(mpsc::error::TryRecvError::Disconnected)
    ));
    assert_eq!(metrics.active_udp_sessions.load(Ordering::Relaxed), 0);
    drop(registration);
    assert_eq!(metrics.active_udp_sessions.load(Ordering::Relaxed), 0);
}

#[test]
fn udp_session_ids_skip_collisions_quarantine_and_wrap_without_zero() {
    let metrics = Arc::new(Hysteria2OwnerRegistryMetrics::default());
    let manager = Hysteria2UdpSessionManager::new(
        OwnerGeneration::new(7),
        udp_test_resources(3, 1),
        Arc::clone(&metrics),
    );
    manager
        .state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .next_session_id = u32::MAX;
    let (wrapped_id, _wrapped_rx, wrapped_registration) = manager.register().unwrap();
    assert_eq!(wrapped_id, 1);
    manager
        .state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .next_session_id = u32::MAX;
    let (collision_id, _collision_rx, collision_registration) = manager.register().unwrap();
    assert_eq!(collision_id, 2);
    drop(wrapped_registration);
    assert!(
        manager
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .quarantine
            .contains_key(&1)
    );
    manager
        .state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .next_session_id = u32::MAX;
    let (quarantine_id, _quarantine_rx, quarantine_registration) = manager.register().unwrap();
    assert_eq!(quarantine_id, 3);
    manager.dispatch(Hysteria2UdpMessage::new(1, "192.0.2.4:53", b"late").unwrap());
    assert_eq!(metrics.late_udp_sessions.load(Ordering::Relaxed), 1);
    drop(collision_registration);
    drop(quarantine_registration);
    assert_eq!(metrics.active_udp_sessions.load(Ordering::Relaxed), 0);
}

impl Hysteria2UdpSessionManager {
    pub(super) fn queued_payload_snapshot(&self) -> Value {
        self.owner_payload_admission.snapshot()
    }

    pub(super) fn quarantine_len(&self) -> usize {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.expire_quarantine(&mut state, Instant::now());
        state.quarantine.len()
    }
}
