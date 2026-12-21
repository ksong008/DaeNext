use super::*;
use crate::udp::{chain_execution_tests, reclaim_tests, reply::test_reply_handle};
use std::task::Wake;

#[derive(Default)]
struct Counter(AtomicUsize);
impl Wake for Counter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

fn packet(dscp: u8) -> Packet {
    let addr = "127.0.0.1:3333".parse().unwrap();
    Packet {
        work: None,
        dscp,
        payload: reclaim_tests::packet(addr, addr).payload,
    }
}

fn fixture(
    f: impl FnOnce(mpsc::Receiver<Packet>, Handoff) -> Driver,
) -> (UdpProxyFlow, UdpProxyDriver) {
    let (sender, rx) = mpsc::channel(1);
    let input = Handoff::default();
    let local = Arc::new(Mutex::new(Local {
        future: Some(f(rx, input.clone())),
        input,
        waker: None,
        panic: None,
    }));
    (
        UdpProxyFlow {
            sender,
            local: Some(Arc::downgrade(&local)),
        },
        UdpProxyDriver(Execution::Local(local)),
    )
}

#[tokio::test]
async fn ready_input_avoids_wake_and_busy_input_preserves_fifo_and_capacity() {
    let (tx, wait) = tokio::sync::oneshot::channel();
    let observed = Arc::new(Mutex::new(Vec::new()));
    let seen = observed.clone();
    let (mut flow, mut driver) = fixture(|mut rx, input| {
        Box::pin(async move {
            let mut blocker = Some(wait);
            while let Some(p) = receive(&mut rx, Some(&input)).await {
                seen.lock().unwrap().push(p.dscp);
                if p.dscp == 2 {
                    blocker.take().unwrap().await.unwrap();
                }
            }
        })
    });
    let count = Arc::new(Counter::default());
    let waker = Waker::from(count.clone());
    let cx = &mut Context::from_waker(&waker);
    assert!(Pin::new(&mut driver).poll(cx).is_pending());
    for id in 1..=2 {
        assert!(flow.try_send(packet(id)).is_ok());
    }
    assert_eq!(*observed.lock().unwrap(), [1, 2]);
    assert_eq!(count.0.load(Ordering::Relaxed), 0);
    assert!(flow.try_send(packet(3)).is_ok());
    assert!(matches!(
        flow.try_send(packet(4)),
        Err(TrySendError::Full(_))
    ));
    tx.send(()).unwrap();
    assert!(Pin::new(&mut driver).poll(cx).is_pending());
    assert!(flow.try_send(packet(5)).is_ok());
    assert_eq!(*observed.lock().unwrap(), [1, 2, 3, 5]);
    drop(driver);
    assert!(matches!(
        flow.try_send(packet(6)),
        Err(TrySendError::Closed(_))
    ));
}

#[tokio::test]
async fn inline_failure_is_delivered_to_driver_without_unwinding_the_sender() {
    let (mut flow, mut driver) = fixture(|mut rx, input| {
        Box::pin(async move {
            receive(&mut rx, Some(&input)).await.unwrap();
            panic!("protocol failed");
        })
    });
    let count = Arc::new(Counter::default());
    let waker = Waker::from(count.clone());
    assert!(
        Pin::new(&mut driver)
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    assert!(flow.try_send(packet(1)).is_ok());
    assert!(count.0.load(Ordering::Relaxed) > 0);
    assert!(tokio::spawn(driver).await.unwrap_err().is_panic());
    assert!(matches!(
        flow.try_send(packet(2)),
        Err(TrySendError::Closed(_))
    ));
}

fn poison<T>(lock: &Mutex<T>) {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = lock.lock().unwrap();
        panic!("poison test lock");
    }));
    assert!(result.is_err() && lock.is_poisoned());
}

#[tokio::test]
async fn poisoned_handoff_keeps_packet_ownership_and_driver_poison_closes_the_flow() {
    let (tx, mut rx) = tokio::sync::oneshot::channel();
    let (mut flow, mut driver) = fixture(|mut input, handoff| {
        Box::pin(async move {
            let packet = receive(&mut input, Some(&handoff)).await.unwrap();
            tx.send(packet.dscp).unwrap();
            receive(&mut input, Some(&handoff)).await;
        })
    });
    let local = flow.local.as_ref().unwrap().upgrade().unwrap();
    let input = local.lock().unwrap().input.clone();
    let mut cx = Context::from_waker(Waker::noop());
    assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
    poison(&input);
    flow.try_send(packet(7)).unwrap();
    assert_eq!(rx.try_recv().unwrap(), 7);

    poison(&local);
    assert!(matches!(flow.try_send(packet(8)), Err(TrySendError::Closed(p)) if p.dscp == 8));
    assert!(Pin::new(&mut driver).poll(&mut cx).is_ready());
}

#[tokio::test]
async fn only_plain_socks_associations_run_on_shard() {
    let metrics = Arc::new(ResidentDataplaneMetrics::default());
    let (reply, _, task) = test_reply_handle(metrics.clone());
    let context = reclaim_tests::context(metrics, reply);
    let mut plan = chain_execution_tests::proxy_plan(ResidentProxyProtocolPlan::Socks5Tcp {
        username: String::new(),
        password: String::new(),
    });
    plan.protocol = "socks5";
    for (port, force, chain, local) in [
        (443, false, false, true),
        (53, false, false, false),
        (443, true, false, false),
        (443, false, true, false),
    ] {
        let mut current = plan.clone();
        if chain {
            current.chain_parent = Some(Arc::new(plan.clone()));
        }
        let upstream = Arc::new(UdpSessionUpstream {
            proxy: chain_execution_tests::proxy_binding(&current),
            force_proxy_packet: force,
            availability: None,
        });
        let key = UdpSessionKey::new(
            &upstream.proxy,
            "127.0.0.1:4321".parse().unwrap(),
            SocketAddr::from(([192, 0, 2, 1], port)),
        );
        let (_, driver) = UdpProxyFlow::new(key, upstream, context.clone(), 1);
        assert_eq!(driver.is_local(), local);
    }
    task.abort();
}
