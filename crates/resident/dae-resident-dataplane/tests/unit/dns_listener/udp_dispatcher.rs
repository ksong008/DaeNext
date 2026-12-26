use std::sync::atomic::AtomicUsize;

use super::*;

#[test]
fn shard_capacity_covers_without_expanding_the_global_contract() {
    for (inflight, shards) in [(256, 1), (256, 4), (1_024, 4), (4_096, 4), (5, 2)] {
        let capacity = ResidentDnsUdpBindDispatcher::shard_capacity(inflight, shards);
        let aggregate = capacity * shards;
        assert!(aggregate >= inflight);
        assert!(aggregate - inflight < shards);
    }
}

#[tokio::test]
async fn round_robin_dispatch_uses_each_bounded_shard_before_rejecting() {
    let (first_sender, mut first_receiver) = mpsc::channel(1);
    let (second_sender, mut second_receiver) = mpsc::channel(1);
    let senders = vec![first_sender, second_sender];
    let mut next_shard = 0;

    assert_eq!(
        try_dispatch_round_robin(&senders, &mut next_shard, 1),
        Ok(())
    );
    assert_eq!(
        try_dispatch_round_robin(&senders, &mut next_shard, 2),
        Ok(())
    );
    assert_eq!(
        try_dispatch_round_robin(&senders, &mut next_shard, 3),
        Err(3)
    );
    assert_eq!(first_receiver.recv().await, Some(1));
    assert_eq!(second_receiver.recv().await, Some(2));
}

#[tokio::test]
async fn bounded_worker_overlaps_slow_requests_without_exceeding_concurrency() {
    let (sender, receiver) = mpsc::channel(8);
    for request in 0_u8..8 {
        sender.try_send(request).unwrap();
    }
    drop(sender);
    let gate = Arc::new(Semaphore::new(0));
    let active = Arc::new(AtomicUsize::new(0));
    let maximum = Arc::new(AtomicUsize::new(0));
    let worker_gate = Arc::clone(&gate);
    let worker_active = Arc::clone(&active);
    let worker_maximum = Arc::clone(&maximum);

    let worker = tokio::spawn(run_bounded_udp_bind_futures(receiver, 3, move |_| {
        let gate = Arc::clone(&worker_gate);
        let active = Arc::clone(&worker_active);
        let maximum = Arc::clone(&worker_maximum);
        async move {
            let current = active.fetch_add(1, Ordering::Relaxed) + 1;
            maximum.fetch_max(current, Ordering::Relaxed);
            let permit = gate.acquire().await.unwrap();
            permit.forget();
            active.fetch_sub(1, Ordering::Relaxed);
        }
    }));

    time::timeout(Duration::from_secs(1), async {
        while maximum.load(Ordering::Relaxed) < 3 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(maximum.load(Ordering::Relaxed), 3);
    gate.add_permits(8);
    assert_eq!(worker.await.unwrap(), 8);
    assert_eq!(active.load(Ordering::Relaxed), 0);
}
