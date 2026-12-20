use super::*;

#[tokio::test]
async fn full_and_closed_session_channels_remain_distinct() {
    let (full_sender, mut full_receiver) = mpsc::channel(1);
    full_sender.try_send(1_u8).unwrap();
    assert!(matches!(
        classify_session_send(full_sender.try_send(2_u8)),
        UdpSessionSend::Full(2)
    ));
    assert_eq!(full_receiver.recv().await, Some(1));

    let (closed_sender, closed_receiver) = mpsc::channel(1);
    drop(closed_receiver);
    assert!(matches!(
        classify_session_send(closed_sender.try_send(3_u8)),
        UdpSessionSend::Closed(3)
    ));
}

#[test]
fn stale_cleanup_cannot_remove_a_recreated_actor() {
    assert!(cleanup_matches_actor(12, 12));
    assert!(!cleanup_matches_actor(13, 12));
}

#[test]
fn automatic_session_admission_obeys_resource_budget_without_a_fixed_override() {
    let admission = Arc::new(ResidentUdpSessionAdmission::new(None));
    admission.set_resource_budget(4 * 128 * 1024);
    let mut permits = Vec::new();
    for _ in 0..4 {
        permits.push(try_reserve_session(&admission).unwrap());
    }
    assert_eq!(admission.current(), 4);
    assert_eq!(admission.configured_limit(), None);
    assert!(try_reserve_session(&admission).is_err());
    drop(permits);
    assert!(try_reserve_session(&admission).is_ok());
}

#[test]
fn configured_session_admission_releases_capacity_on_drop() {
    let admission = Arc::new(ResidentUdpSessionAdmission::new(Some(2)));
    let first = try_reserve_session(&admission).unwrap();
    let second = try_reserve_session(&admission).unwrap();
    assert!(try_reserve_session(&admission).is_err());
    drop(first);
    assert!(try_reserve_session(&admission).is_ok());
    drop(second);
}
