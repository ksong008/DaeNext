use super::*;

#[tokio::test]
async fn pending_task_is_aborted_and_joined_with_bounded_evidence() {
    let mut task = tokio::spawn(std::future::pending::<()>());

    let shutdown = shutdown_resident_owned_task(&mut task, tokio::time::Instant::now()).await;

    assert_eq!(shutdown.status(), "pass");
    assert_eq!(shutdown.safety_status(), "pass");
    assert!(!shutdown.graceful());
    assert_eq!(shutdown.completion_mode(), "forced-bounded");
    assert!(shutdown.joined);
    assert!(shutdown.forced);
    assert!(shutdown.cancelled);
}

#[tokio::test]
async fn completed_task_keeps_graceful_completion() {
    let mut task = tokio::spawn(async { 7_u8 });

    let shutdown = shutdown_resident_owned_task(
        &mut task,
        tokio::time::Instant::now() + std::time::Duration::from_secs(1),
    )
    .await;

    assert_eq!(shutdown.output, Some(7));
    assert!(shutdown.graceful());
    assert_eq!(shutdown.completion_mode(), "graceful");
}

#[tokio::test]
async fn panicked_task_is_reaped_without_being_reported_safe() {
    let mut task = tokio::spawn(async { panic!("injected owned task panic") });

    let shutdown = shutdown_resident_owned_task(
        &mut task,
        tokio::time::Instant::now() + std::time::Duration::from_secs(1),
    )
    .await;

    assert!(shutdown.joined);
    assert!(shutdown.panicked);
    assert_eq!(shutdown.status(), "fail");
    assert_eq!(shutdown.safety_status(), "fail");
    assert!(!shutdown.graceful());
    assert_eq!(shutdown.completion_mode(), "incomplete");
}
