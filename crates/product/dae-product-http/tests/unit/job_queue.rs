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
