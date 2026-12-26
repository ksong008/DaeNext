use super::*;

#[test]
fn duplex_activity_records_both_directions_without_self_wakeup() {
    let (progress, activity) = resident_duplex_progress();

    let start = activity.started;
    for _ in 0..64 {
        progress.record_upload(1);
    }
    let upload = activity.last_activity(&progress);
    assert!(upload >= start);
    assert_eq!(progress.snapshot().client_to_direct, 64);

    progress.record_download(7);
    assert!(activity.last_activity(&progress) >= upload);
    assert_eq!(progress.snapshot().direct_to_client, 7);
}

#[tokio::test]
async fn half_close_drain_deadline_tracks_continuing_download_progress() {
    let (progress, activity) = resident_duplex_progress();
    let download_progress = progress.clone();
    let upload = async { Ok(()) };
    let download = async move {
        for _ in 0..4 {
            tokio::time::sleep(std::time::Duration::from_millis(60)).await;
            download_progress.record_download(1);
        }
        Ok(())
    };

    let stats = run_resident_duplex_relay(
        Box::pin(upload),
        Box::pin(download),
        ResidentStopSignal::shared(),
        &progress,
        activity,
        "test relay idle timeout",
        Some(std::time::Duration::from_millis(100)),
    )
    .await
    .unwrap();

    assert_eq!(stats.direct_to_client, 4);
}

#[tokio::test]
async fn half_close_expires_even_without_any_more_io() {
    let (progress, activity) = resident_duplex_progress();
    progress.record_upload(7);
    let relay = run_resident_duplex_relay(
        Box::pin(async { Ok(()) }),
        Box::pin(std::future::pending()),
        ResidentStopSignal::shared(),
        &progress,
        activity,
        "idle",
        Some(std::time::Duration::from_millis(20)),
    );
    let stats = tokio::time::timeout(std::time::Duration::from_secs(2), relay)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stats.client_to_direct, 7);
}
