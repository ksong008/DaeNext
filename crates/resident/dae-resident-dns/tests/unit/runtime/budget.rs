use super::*;

#[tokio::test]
async fn reservations_protect_first_and_release_both_dimensions_after_cancellation() {
    static TEST: Budget = Budget::new();
    let front = Request {
        budget: &TEST,
        slots: 8,
        bytes: 64 * KIB,
        background: false,
    };
    let background = Request {
        background: true,
        ..front
    };
    let deadline = time::Instant::now() + Duration::from_secs(2);
    let mut leases = Vec::new();
    for _ in 0..4 {
        leases.push(background.first(deadline).await.unwrap());
    }
    assert!(background.first(deadline).await.is_err());
    for _ in 0..2 {
        leases.push(front.extra().unwrap());
    }
    assert!(front.extra().is_none());
    for _ in 0..2 {
        leases.push(front.first(deadline).await.unwrap());
    }
    let waiting = front.first(deadline);
    tokio::pin!(waiting);
    assert!(futures_util::poll!(waiting.as_mut()).is_pending());
    leases.pop();
    let replacement = waiting.await.unwrap();
    assert_eq!(TEST.usage.load(Relaxed) / SLOT, 8);
    drop(leases);
    drop(replacement);
    assert_eq!(TEST.usage.load(Relaxed), 0);
    let large = Request {
        bytes: 180 * KIB,
        ..front
    };
    let a = large.extra().unwrap();
    let b = large.extra().unwrap();
    assert!(large.extra().is_none());
    drop((a, b));
    assert_eq!(TEST.usage.load(Relaxed), 0);
}

#[tokio::test]
async fn cancelled_owned_handshake_holds_charge_until_task_exits() {
    static TEST: Budget = Budget::new();
    let req = Request {
        budget: &TEST,
        slots: 4,
        bytes: 64 * KIB,
        background: false,
    };
    let executor = super::super::transport::udp_multiplex::ResidentDnsUdpActorExecutor::default();
    let (ready, wait) = tokio::sync::oneshot::channel();
    let lease = req.extra().unwrap();
    let job = tokio::spawn(async move {
        scoped(
            Some(lease),
            executor.execute_owned_task(async move {
                ready.send(()).unwrap();
                std::future::pending::<()>().await;
            }),
        )
        .await
    });
    wait.await.unwrap();
    assert_ne!(TEST.usage.load(Relaxed), 0);
    job.abort();
    let _ = job.await;
    time::timeout(Duration::from_secs(2), async {
        while TEST.usage.load(Relaxed) != 0 {
            tokio::task::yield_now().await
        }
    })
    .await
    .unwrap();
}
