use super::*;

#[test]
fn candidate_deduplication_preserves_resolver_order() {
    let first = "[2001:db8::1]:443".parse().unwrap();
    let second = "192.0.2.1:443".parse().unwrap();
    assert_eq!(
        unique_socket_addr_candidates([first, second, first]),
        vec![first, second]
    );
}

#[tokio::test]
async fn candidate_attempts_fall_back_without_reordering() {
    let first = "[2001:db8::2]:443".parse().unwrap();
    let second = "192.0.2.2:443".parse().unwrap();
    let attempted = std::sync::Mutex::new(Vec::new());
    let (selected, value) =
        try_socket_addr_candidates(&[first, second], "test candidate fallback", |candidate| {
            attempted.lock().unwrap().push(candidate);
            async move {
                if candidate == first {
                    Err("injected first-candidate failure".to_owned())
                } else {
                    Ok("connected")
                }
            }
        })
        .await
        .unwrap();

    assert_eq!(selected, second);
    assert_eq!(value, "connected");
    assert_eq!(*attempted.lock().unwrap(), vec![first, second]);
}

#[tokio::test]
async fn candidate_failure_retains_bounded_typed_details() {
    let candidates = (1..=10)
        .map(|last| SocketAddr::from(([192, 0, 2, last], 443)))
        .collect::<Vec<_>>();
    let error =
        try_socket_addr_candidates(&candidates, "connect fixture", |candidate| async move {
            Err::<(), _>(format!("injected failure for {}", candidate.ip()))
        })
        .await
        .unwrap_err();

    assert!(matches!(
        error,
        SocketCandidateAttemptError::AllFailed {
            candidate_count: 10,
            omitted: 2,
            ..
        }
    ));
    let message = error.to_string();
    assert!(message.starts_with("connect fixture: all 10 resolved address candidates failed"));
    assert!(message.contains("192.0.2.1:443: injected failure for 192.0.2.1"));
    assert!(message.ends_with("2 additional failures omitted"));
}
