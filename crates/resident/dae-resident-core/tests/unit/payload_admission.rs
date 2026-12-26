use super::*;

#[test]
fn byte_admission_releases_exactly_once_on_all_drop_paths() {
    let admission = ResidentUdpPayloadAdmission::new(7, 10);
    let first = admission.try_acquire(6).unwrap();
    assert_eq!(admission.current(), 6);
    assert_eq!(admission.try_acquire(5).unwrap_err().limit, 10);
    let second = admission.try_acquire(4).unwrap();
    assert_eq!(admission.current(), 10);
    drop(first);
    assert_eq!(admission.current(), 4);
    drop(second);
    assert_eq!(admission.current(), 0);
    assert_eq!(admission.snapshot()["peakBytes"], 10);
    assert_eq!(admission.snapshot()["rejectedPackets"], 1);
}

#[test]
fn byte_admission_releases_during_panic_unwind() {
    let admission = ResidentUdpPayloadAdmission::new(8, 1024);
    let unwind_admission = admission.clone();
    let result = std::panic::catch_unwind(move || {
        let _permit = unwind_admission.try_acquire(512).unwrap();
        panic!("injected queued payload owner panic");
    });
    assert!(result.is_err());
    assert_eq!(admission.current(), 0);
}

#[tokio::test]
async fn dropping_a_closed_queue_releases_queued_payload_bytes() {
    struct QueuedPayload {
        _permit: ResidentUdpPayloadPermit,
    }

    let admission = ResidentUdpPayloadAdmission::new(9, 1024);
    let (sender, receiver) = tokio::sync::mpsc::channel(1);
    sender
        .send(QueuedPayload {
            _permit: admission.try_acquire(768).unwrap(),
        })
        .await
        .unwrap();
    assert_eq!(admission.current(), 768);
    drop(receiver);
    assert_eq!(admission.current(), 0);
}
