use super::*;

#[tokio::test]
async fn task_join_uses_one_shared_deadline_and_aborts_remaining_tasks() {
    let mut tasks = vec![
        tokio::spawn(std::future::pending::<()>()),
        tokio::spawn(async {}),
    ];
    let deadline = time::Instant::now() + Duration::from_millis(10);
    let (joined, panicked, timed_out) = join_udp_tasks_until_deadline(&mut tasks, deadline).await;
    assert_eq!(joined, 1);
    assert_eq!(panicked, 0);
    assert_eq!(timed_out, 1);
    assert!(tasks.is_empty());
}
