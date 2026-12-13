use super::*;

#[test]
fn packet_up_batches_keep_complete_frames_in_fifo_order() {
    let (tx, mut rx) = mpsc::channel(4);
    for len in [3, 8, 1] {
        tx.try_send(len).unwrap();
    }
    let mut deferred = None;
    let batch = collect_packet_up_batch(2, &mut rx, &mut deferred, 8, 11, |len| *len);
    assert_eq!(batch.as_slice(), &[2, 3]);
    assert_eq!(deferred, Some(8));

    let batch = collect_packet_up_batch(
        deferred.take().unwrap(),
        &mut rx,
        &mut deferred,
        8,
        9,
        |len| *len,
    );
    assert_eq!(batch.as_slice(), &[8]);
    assert_eq!(deferred, None);
    assert_eq!(rx.try_recv().unwrap(), 1);
}

#[test]
fn packet_up_scalar_mode_leaves_queue_untouched() {
    let (tx, mut rx) = mpsc::channel(2);
    tx.try_send(3).unwrap();
    let mut deferred = None;
    let batch = collect_packet_up_batch(2, &mut rx, &mut deferred, 1, 32, |len| *len);
    assert_eq!(batch.as_slice(), &[2]);
    assert_eq!(deferred, None);
    assert_eq!(rx.try_recv().unwrap(), 3);
}

#[tokio::test]
async fn cancelled_batch_drops_dequeued_work_without_polling_flush() {
    let stop = ResidentStopSignal::shared();
    let metrics = ResidentDataplaneMetrics::default();
    let work = [
        UdpQueuedPacketGuard::new(&metrics, 3),
        UdpQueuedPacketGuard::new(&metrics, 5),
    ];
    stop.store(true, Ordering::Release);
    let result = flush_udp_batch(&mut stop.listener(), Duration::from_secs(1), async {
        panic!("cancelled batch polled its upload");
    })
    .await;
    assert!(result.is_none());
    drop(work);
    assert_eq!(metrics.snapshot()["udpSessionQueuedDropped"], 2);
    assert_eq!(metrics.snapshot()["udpSessionQueuedDroppedBytes"], 8);
}

#[tokio::test]
async fn packet_up_flush_timeout_is_distinct_from_generation_stop() {
    let stop = ResidentStopSignal::shared();
    let result = flush_udp_batch(
        &mut stop.listener(),
        Duration::ZERO,
        std::future::pending::<()>(),
    )
    .await;
    assert!(result.unwrap().is_err());
}
