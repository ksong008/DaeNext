use super::*;

#[tokio::test(flavor = "current_thread")]
async fn closed_tcp_admission_waits_for_a_real_state_change() {
    let stop = ResidentStopSignal::shared();
    let mut stop_listener = stop.listener();
    let (publication, mut publication_listener) =
        tokio::sync::watch::channel(PublicationEpoch::INITIAL);
    let mut flows = tokio::task::JoinSet::new();
    let mut shutdown = ResidentTaskSetShutdown::default();

    assert!(
        time::timeout(
            Duration::from_millis(25),
            wait_while_tcp_admission_is_closed(
                &mut stop_listener,
                &mut publication_listener,
                &mut flows,
                &mut shutdown,
            ),
        )
        .await
        .is_err()
    );

    publication.send_replace(PublicationEpoch::new(2));
    assert!(
        !wait_while_tcp_admission_is_closed(
            &mut stop_listener,
            &mut publication_listener,
            &mut flows,
            &mut shutdown,
        )
        .await
    );
}
