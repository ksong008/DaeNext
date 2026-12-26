use super::*;
use std::sync::{
    Arc, Barrier,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
use std::thread;

#[test]
fn queue_preserves_capacity_order_and_close() {
    let queue = ProductHttpJobQueue::new(2);
    queue.try_submit(1, || {}).unwrap();
    queue.try_submit(2, || {}).unwrap();
    assert!(matches!(
        queue.try_submit(3, || {}),
        Err(ProductHttpQueueSendError::Full(3))
    ));
    assert_eq!(queue.receive_timeout(Duration::ZERO).unwrap(), 1);
    assert_eq!(queue.receive_timeout(Duration::ZERO).unwrap(), 2);
    queue.close();
    assert!(matches!(
        queue.try_submit(4, || {}),
        Err(ProductHttpQueueSendError::Closed(4))
    ));
    assert!(matches!(
        queue.receive_timeout(Duration::ZERO),
        Err(ProductHttpQueueReceiveError::Closed)
    ));
}

#[test]
fn idle_consumers_reach_their_maintenance_deadline_independently() {
    const CONSUMERS: usize = 4;
    let queue = Arc::new(ProductHttpJobQueue::<usize>::new(CONSUMERS));
    let barrier = Arc::new(Barrier::new(CONSUMERS + 1));
    let (completed, observed) = mpsc::sync_channel(CONSUMERS);
    let mut workers = Vec::with_capacity(CONSUMERS);
    for _ in 0..CONSUMERS {
        let queue = Arc::clone(&queue);
        let barrier = Arc::clone(&barrier);
        let completed = completed.clone();
        workers.push(thread::spawn(move || {
            barrier.wait();
            let result = queue.receive_timeout(Duration::from_millis(20));
            completed.send(result).unwrap();
        }));
    }
    barrier.wait();
    drop(completed);
    for _ in 0..CONSUMERS {
        assert!(matches!(
            observed.recv_timeout(Duration::from_secs(1)).unwrap(),
            Err(ProductHttpQueueReceiveError::Timeout)
        ));
    }
    for worker in workers {
        worker.join().unwrap();
    }
}

#[test]
fn admission_is_recorded_before_a_consumer_can_receive() {
    let queue = Arc::new(ProductHttpJobQueue::new(1));
    let admitted = Arc::new(AtomicBool::new(false));
    let worker_queue = Arc::clone(&queue);
    let worker_admitted = Arc::clone(&admitted);
    let worker = thread::spawn(move || {
        assert_eq!(
            worker_queue
                .receive_timeout(Duration::from_secs(1))
                .unwrap(),
            7
        );
        worker_admitted.load(Ordering::Acquire)
    });
    queue
        .try_submit(7, || admitted.store(true, Ordering::Release))
        .unwrap();
    assert!(worker.join().unwrap());
}

#[test]
fn maintenance_broadcast_survives_registration_gap_and_is_seen_by_all_workers() {
    let queue = Arc::new(ProductHttpJobQueue::<usize>::new(2));
    let wake = Waker::from(Arc::clone(&queue));
    // Publish before either thread has reached its condition-variable wait.
    wake.wake_by_ref();
    let mut observed = [0; 2];
    for worker in &mut observed {
        assert!(matches!(
            queue.receive_until(worker, Some(Instant::now() + Duration::from_millis(200))),
            Err(ProductHttpQueueReceiveError::Timeout)
        ));
        assert_eq!(*worker, 1);
    }
    queue.try_submit(9, || {}).unwrap();
    assert_eq!(queue.receive_until(&mut observed[0], None).unwrap(), 9);
    queue.schedule_maintenance(Instant::now() + Duration::from_secs(60));
    queue.maintenance_waker().wake();
    queue.try_submit(10, || {}).unwrap();
    assert!(matches!(
        queue.receive_until(&mut observed[1], None),
        Err(ProductHttpQueueReceiveError::Timeout)
    ));
    assert_eq!(queue.receive_until(&mut observed[0], None).unwrap(), 10);
    queue.close();
    assert!(matches!(
        queue.receive_until(&mut observed[1], None),
        Err(ProductHttpQueueReceiveError::Closed)
    ));
}

#[test]
fn indefinite_wait_wakes_for_earlier_timer_or_close() {
    let queue = Arc::new(ProductHttpJobQueue::<usize>::new(1));
    let (tx, rx) = mpsc::channel();
    let waiter = Arc::clone(&queue);
    let thread = thread::spawn(move || {
        let mut observed = 0;
        tx.send(waiter.receive_until(&mut observed, None)).unwrap();
        tx.send(waiter.receive_until(&mut observed, None)).unwrap();
    });
    queue.schedule_maintenance(Instant::now() + Duration::from_secs(30));
    queue.schedule_maintenance(Instant::now() + Duration::from_millis(10));
    let first = rx.recv_timeout(Duration::from_secs(1));
    queue.close();
    assert!(matches!(
        first,
        Ok(Err(ProductHttpQueueReceiveError::Timeout))
    ));
    assert!(matches!(
        rx.recv_timeout(Duration::from_secs(1)),
        Ok(Err(ProductHttpQueueReceiveError::Closed))
    ));
    thread.join().unwrap();
}
