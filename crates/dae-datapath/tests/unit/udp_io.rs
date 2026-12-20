use std::hint::black_box;
use std::thread;
use std::time::{Duration, Instant};

use super::*;

#[test]
fn recycled_payload_buffer_grows_to_the_requested_capacity() {
    let pool = UdpPayloadPool::new(8, 1);
    let (buffer, lease) = pool.take(UDP_RECV_DEFAULT_CAPACITY);
    lease.recycle(buffer);
    // reserve(request - capacity) after clear would leave this too small.
    let (buffer, lease) = pool.take(3000);
    assert!(buffer.capacity() >= 3000);
    lease.recycle(buffer);
    let (buffer, _) = pool.take(UDP_RECV_DEFAULT_CAPACITY);
    assert_eq!(buffer.capacity(), UDP_RECV_DEFAULT_CAPACITY);
}

#[test]
fn scalar_receive_reuses_small_buffer_for_a_larger_datagram() {
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let pool = UdpPayloadPool::new(8, 1);
    for size in [192, 3000, 60_000, 0, 1400] {
        let payload = (0..size).map(|i| i as u8).collect::<Vec<_>>();
        sender
            .send_to(&payload, receiver.local_addr().unwrap())
            .unwrap();
        let packet =
            try_recv_udp_with_original_dst_from_pool(&receiver, UDP_RECV_DEFAULT_CAPACITY, &pool)
                .unwrap();
        assert_eq!(packet.payload.as_slice(), payload.as_slice());
        assert_eq!(
            packet.payload.retained_capacity(),
            size.max(UDP_RECV_DEFAULT_CAPACITY)
        );
    }
}

#[test]
fn udp_receive_preserves_datagrams_larger_than_the_default_capacity() {
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let payload = (0..8192).map(|index| index as u8).collect::<Vec<_>>();
    sender
        .send_to(&payload, receiver.local_addr().unwrap())
        .unwrap();

    let packet = recv_udp_with_original_dst(&receiver, UDP_RECV_DEFAULT_CAPACITY).unwrap();
    assert_eq!(packet.payload.as_slice(), payload.as_slice());
}

#[test]
fn udp_receive_reports_kernel_truncation_instead_of_accepting_partial_payload() {
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    sender
        .send_to(&vec![7_u8; 4096], receiver.local_addr().unwrap())
        .unwrap();

    let err = recvmsg_udp_original_dst_with_capacity(&receiver, UDP_RECV_DEFAULT_CAPACITY, None)
        .err()
        .unwrap();
    assert!(err.is_truncated());
}

#[test]
fn udp_payload_pool_bounds_idle_capacity_by_configured_pool_size() {
    let pool = UdpPayloadPool::new(2, 1);
    let (_, first) = pool.take(UDP_RECV_DEFAULT_CAPACITY);
    let (_, second) = pool.take(UDP_RECV_DEFAULT_CAPACITY);
    let (_, third) = pool.take(UDP_RECV_DEFAULT_CAPACITY);
    first.recycle(Vec::with_capacity(UDP_RECV_DEFAULT_CAPACITY));
    second.recycle(Vec::with_capacity(UDP_RECV_DEFAULT_CAPACITY));
    third.recycle(Vec::with_capacity(UDP_RECV_DEFAULT_CAPACITY));
    let (buffers, retained_bytes) = pool.retained_snapshot();
    assert_eq!(buffers, 2);
    assert_eq!(
        retained_bytes,
        2_usize.saturating_mul(UDP_RECV_DEFAULT_CAPACITY)
    );
}

#[test]
fn udp_payload_pool_preserves_global_budget_across_shards() {
    let pool = UdpPayloadPool::new(5, 3);
    let leases = (0..9)
        .map(|_| pool.take(UDP_RECV_DEFAULT_CAPACITY).1)
        .collect::<Vec<_>>();
    for lease in leases {
        lease.recycle(Vec::with_capacity(UDP_RECV_DEFAULT_CAPACITY));
    }

    assert_eq!(
        pool.retained_snapshot(),
        (5, 5_usize.saturating_mul(UDP_RECV_DEFAULT_CAPACITY))
    );
    assert_eq!(
        pool.retained_shard_snapshot(0),
        (2, 2_usize.saturating_mul(UDP_RECV_DEFAULT_CAPACITY))
    );
    assert_eq!(
        pool.retained_shard_snapshot(1),
        (2, 2_usize.saturating_mul(UDP_RECV_DEFAULT_CAPACITY))
    );
    assert_eq!(
        pool.retained_shard_snapshot(2),
        (1, UDP_RECV_DEFAULT_CAPACITY)
    );
}

#[test]
fn udp_payload_pool_recycles_into_originating_shard() {
    let pool = UdpPayloadPool::new(4, 2);
    let (_, first_lease) = pool.take(UDP_RECV_DEFAULT_CAPACITY);
    let (_, second_lease) = pool.take(UDP_RECV_DEFAULT_CAPACITY);

    assert_eq!(first_lease.shard_index, 0);
    assert_eq!(second_lease.shard_index, 1);
    second_lease.recycle(Vec::with_capacity(UDP_RECV_DEFAULT_CAPACITY));
    assert_eq!(pool.retained_shard_snapshot(0), (0, 0));
    assert_eq!(
        pool.retained_shard_snapshot(1),
        (1, UDP_RECV_DEFAULT_CAPACITY)
    );
    first_lease.recycle(Vec::with_capacity(UDP_RECV_DEFAULT_CAPACITY));
    assert_eq!(
        pool.retained_shard_snapshot(0),
        (1, UDP_RECV_DEFAULT_CAPACITY)
    );
}

#[test]
fn udp_payload_pool_clone_shares_retained_buffers() {
    let pool = UdpPayloadPool::new(2, 2);
    let clone = pool.clone();
    let (buffer, lease) = clone.take(UDP_RECV_DEFAULT_CAPACITY);
    lease.recycle(buffer);

    assert_eq!(pool.retained_snapshot(), (1, UDP_RECV_DEFAULT_CAPACITY));
}

#[test]
fn idle_pool_trims_excess_and_pressure_prevents_late_lease_refill() {
    let pool = UdpPayloadPool::new(8, 1);
    let leases: Vec<_> = (0..4)
        .map(|_| pool.take(UDP_RECV_DEFAULT_CAPACITY))
        .collect();
    for (buffer, lease) in leases {
        lease.recycle(buffer);
    }
    assert_eq!(pool.retained_snapshot().0, 4);
    let timeout = Duration::from_secs(30);
    assert_eq!(pool.trim_idle(Instant::now(), timeout, false), 0);
    assert_eq!(
        pool.trim_idle(Instant::now() + timeout, timeout, false),
        3 * UDP_RECV_DEFAULT_CAPACITY
    );
    let (held, lease) = pool.take(UDP_RECV_DEFAULT_CAPACITY);
    pool.trim_idle(Instant::now(), timeout, true);
    lease.recycle(held);
    assert_eq!(pool.retained_snapshot(), (0, 0));
    pool.trim_idle(Instant::now(), timeout, false);
    let (buffer, lease) = pool.take(UDP_RECV_DEFAULT_CAPACITY);
    lease.recycle(buffer);
    assert_eq!(pool.retained_snapshot().0, 1);
}

#[test]
fn udp_payload_pool_recycles_buffers_after_receive_errors() {
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    receiver.set_nonblocking(true).unwrap();
    let pool = UdpPayloadPool::new(2, 1);

    let err = match recvmsg_udp_original_dst_with_capacity(
        &receiver,
        UDP_RECV_DEFAULT_CAPACITY,
        Some(&pool),
    ) {
        Ok(_) => panic!("empty nonblocking socket unexpectedly returned a datagram"),
        Err(err) => err,
    };

    assert!(err.is_would_block());
    assert_eq!(pool.retained_snapshot(), (1, UDP_RECV_DEFAULT_CAPACITY));
}

#[test]
fn udp_payload_pool_recycles_truncated_datagram_buffer() {
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    sender
        .send_to(&[1_u8, 2, 3], receiver.local_addr().unwrap())
        .unwrap();
    let pool = UdpPayloadPool::new(2, 1);

    let err = match recvmsg_udp_original_dst_with_capacity(&receiver, 2, Some(&pool)) {
        Ok(_) => panic!("undersized receive buffer unexpectedly accepted a datagram"),
        Err(err) => err,
    };

    assert!(err.is_truncated());
    assert_eq!(pool.retained_snapshot(), (1, 2));
}

#[test]
fn udp_payload_drops_its_retained_owner() {
    let drops = Arc::new(AtomicUsize::new(0));
    #[derive(Debug)]
    struct DropCounter(Arc<AtomicUsize>);
    impl Drop for DropCounter {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    let mut payload = UdpPayload::from_vec(vec![0_u8; 768]);
    payload
        .attach_retained_owner(DropCounter(Arc::clone(&drops)))
        .unwrap();
    drop(payload);
    assert_eq!(drops.load(Ordering::Relaxed), 1);
}

#[test]
#[ignore = "explicit high-concurrency buffer ownership microbenchmark"]
fn udp_payload_pool_high_concurrency_microbenchmark() {
    const TOTAL_OPERATIONS: usize = 1_048_576;
    const CONCURRENCY_LEVELS: [usize; 5] = [1, 4, 16, 64, 256];
    let runtime_shards = thread::available_parallelism()
        .map(|parallelism| parallelism.get())
        .unwrap_or(1)
        .min(32);
    for concurrency in CONCURRENCY_LEVELS {
        let shared_pool = UdpPayloadPool::new(1_024, 1);
        let shared =
            benchmark_payload_buffers(concurrency, TOTAL_OPERATIONS, move |_| shared_pool.clone());
        let sharded_pool = UdpPayloadPool::new(1_024, runtime_shards);
        let sharded =
            benchmark_payload_buffers(concurrency, TOTAL_OPERATIONS, move |_| sharded_pool.clone());
        let allocated = benchmark_payload_allocations(concurrency, TOTAL_OPERATIONS);
        eprintln!(
            "udp_payload_pool_concurrency_benchmark {}",
            serde_json::json!({
                "concurrency": concurrency,
                "operations": TOTAL_OPERATIONS,
                "runtimeShards": runtime_shards,
                "sharedPoolNsPerOperation": shared.as_nanos() / TOTAL_OPERATIONS as u128,
                "shardedPoolNsPerOperation": sharded.as_nanos() / TOTAL_OPERATIONS as u128,
                "allocateNsPerOperation": allocated.as_nanos() / TOTAL_OPERATIONS as u128,
            })
        );
    }
}

fn benchmark_payload_buffers(
    concurrency: usize,
    total_operations: usize,
    pool_for_worker: impl Fn(usize) -> UdpPayloadPool,
) -> Duration {
    let operations_per_worker = total_operations.div_ceil(concurrency);
    let started = Instant::now();
    thread::scope(|scope| {
        for worker in 0..concurrency {
            let pool = pool_for_worker(worker);
            scope.spawn(move || {
                for _ in 0..operations_per_worker {
                    let (mut buffer, lease) = pool.take(UDP_RECV_DEFAULT_CAPACITY);
                    buffer.resize(UDP_RECV_DEFAULT_CAPACITY, 0);
                    black_box(buffer.as_mut_slice());
                    lease.recycle(buffer);
                }
            });
        }
    });
    started.elapsed()
}

fn benchmark_payload_allocations(concurrency: usize, total_operations: usize) -> Duration {
    let operations_per_worker = total_operations.div_ceil(concurrency);
    let started = Instant::now();
    thread::scope(|scope| {
        for _ in 0..concurrency {
            scope.spawn(move || {
                for _ in 0..operations_per_worker {
                    let mut buffer = vec![0_u8; UDP_RECV_DEFAULT_CAPACITY];
                    black_box(buffer.as_mut_slice());
                }
            });
        }
    });
    started.elapsed()
}

impl UdpOriginalDstRecvError {
    pub(in super::super) fn is_truncated(&self) -> bool {
        matches!(self, Self::Truncated { .. })
    }
}

impl UdpPayloadPool {
    pub(super) fn retained_snapshot(&self) -> (usize, usize) {
        self.inner
            .shards
            .iter()
            .fold((0_usize, 0_usize), |(buffers, bytes), shard| {
                let state = shard
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                (
                    buffers.saturating_add(state.buffers.len()),
                    bytes.saturating_add(state.retained_bytes),
                )
            })
    }

    pub(super) fn retained_shard_snapshot(&self, shard_index: usize) -> (usize, usize) {
        let shard = &self.inner.shards[shard_index];
        let state = shard
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        (state.buffers.len(), state.retained_bytes)
    }
}
