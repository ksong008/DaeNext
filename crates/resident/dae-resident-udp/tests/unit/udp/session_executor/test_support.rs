use super::*;

#[tokio::test]
async fn checkpoint_observes_and_releases_every_session() {
    let checkpoint = ProxyUdpSessionCheckpoint::new(3);
    let mut sessions = tokio::task::JoinSet::new();
    for _ in 0..3 {
        let checkpoint = checkpoint.clone();
        sessions.spawn(async move {
            checkpoint.hold_session().await;
        });
    }
    tokio::time::timeout(Duration::from_secs(1), checkpoint.wait_until_held())
        .await
        .unwrap()
        .unwrap();
    checkpoint.release_sessions();
    while let Some(result) = sessions.join_next().await {
        result.unwrap();
    }
}

#[tokio::test]
async fn checkpoint_reports_a_session_failure_without_waiting_for_timeout() {
    let checkpoint = ProxyUdpSessionCheckpoint::new(2);
    checkpoint.record_failure();
    let error = checkpoint.wait_until_held().await.unwrap_err();
    assert!(error.contains("1 proxy UDP live-test session"));
}
