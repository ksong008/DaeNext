use super::*;

#[test]
fn latency_writer_flushes_on_size_idle_deadline_and_close() {
    let (tx, rx) = sync_channel(32);
    let (acks, done) = sync_channel(3);
    let worker = thread::spawn(move || {
        collect_batches(rx, |batch| {
            acks.send(batch.to_vec()).unwrap();
            Ok(())
        })
    });
    for n in 0..32 {
        tx.send(n).unwrap();
    }
    assert_eq!(
        done.recv_timeout(Duration::from_secs(2)).unwrap(),
        (0..32).collect::<Vec<_>>()
    );
    let start = Instant::now();
    tx.send(32).unwrap();
    assert_eq!(done.recv_timeout(Duration::from_secs(2)).unwrap(), vec![32]);
    assert!(start.elapsed() >= WINDOW);
    tx.send(33).unwrap();
    drop(tx);
    worker.join().unwrap().unwrap();
    assert_eq!(done.recv().unwrap(), vec![33]);
}
#[test]
fn latency_writer_failure_releases_backpressure() {
    let (tx, rx) = sync_channel(32);
    let worker = thread::spawn(move || collect_batches(rx, |_| Err(io::Error::other("locked"))));
    for n in 0..32 {
        tx.send(n).unwrap();
    }
    assert!(worker.join().unwrap().is_err());
    assert!(tx.send(33).is_err());
}
