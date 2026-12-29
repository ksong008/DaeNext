use super::*;

#[test]
pub(crate) fn jwt_roundtrip_uses_user_secret() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    let token = create_user(&state, "admin", "abc12345").unwrap();
    let user = verify_token(&state, &token).unwrap().unwrap();
    assert_eq!(user.username(), "admin");
    assert!(user.password_hash().starts_with("$argon2id$"));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn valid_jwt_verification_loads_the_user_once() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    let token = create_user(&state, "admin", "abc12345").unwrap();

    reset_user_query_count_for_current_thread();
    let user = verify_token(&state, &token).unwrap().unwrap();

    assert_eq!(user.username(), "admin");
    assert_eq!(user_query_count_for_current_thread(), 1);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn username_change_invalidates_the_old_subject_and_new_login_succeeds() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    let old_token = create_user(&state, "admin", "abc12345").unwrap();
    let app = product_test_app(&dir, &state);
    let mut headers = HashMap::new();
    headers.insert("authorization".to_owned(), format!("Bearer {old_token}"));
    let request = HttpRequest {
        method: "PATCH".to_owned(),
        path: "/api/user/me".to_owned(),
        query: HashMap::new(),
        headers,
        body: br#"{"username":"operator"}"#.to_vec(),
    };

    let response = route_request(&app, &request);
    assert_eq!(response.status, 200);
    assert!(verify_token(&state, &old_token).unwrap().is_none());
    let new_token = issue_token(&state, "operator", "abc12345").unwrap();
    assert_eq!(
        verify_token(&state, &new_token)
            .unwrap()
            .unwrap()
            .username(),
        "operator"
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn initial_user_creation_is_single_winner_under_concurrency() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();

    let thread_count = 4;
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(thread_count));
    let mut handles = Vec::new();
    for index in 0..thread_count {
        let state = state.clone();
        let barrier = std::sync::Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            create_user(&state, &format!("admin{index}"), "abc12345")
        }));
    }

    let successes = handles
        .into_iter()
        .map(|handle| handle.join().unwrap())
        .filter(Result::is_ok)
        .count();
    assert_eq!(successes, 1);
    assert_eq!(user_count(&state).unwrap(), 1);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn http_auth_argon2_runs_only_on_dedicated_auth_workers() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let app = product_test_app(&dir, &state);
    let password = format!("Fixture9{}", fastrand::u64(..));
    begin_password_execution_probe(&password);
    let request = HttpRequest {
        method: "POST".to_owned(),
        path: "/api/auth/users".to_owned(),
        query: HashMap::new(),
        headers: HashMap::new(),
        body: serde_json::to_vec(&json!({
            "username": "admin",
            "password": password,
        }))
        .unwrap(),
    };

    let response = route_request(&app, &request);
    let threads = finish_password_execution_probe();

    assert_eq!(response.status, 201);
    assert!(!threads.is_empty());
    assert!(
        threads.iter().all(|name| name.starts_with("daed-auth-")),
        "Argon2 ran outside dedicated auth workers: {threads:?}"
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn http_auth_credential_failures_back_off_source_and_username() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    create_user(&state, "admin", "abc12345").unwrap();
    let app = product_test_app(&dir, &state);
    let context = ProductHttpRequestContext {
        peer_ip: Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
    };
    let login_request = |username: &str, password: &str| HttpRequest {
        method: "POST".to_owned(),
        path: "/api/auth/token".to_owned(),
        query: HashMap::new(),
        headers: HashMap::new(),
        body: serde_json::to_vec(&json!({
            "username": username,
            "password": password,
        }))
        .unwrap(),
    };

    let failed = route_request_with_context(&app, &login_request("admin", "wrong12345"), context);
    assert_eq!(failed.status, 401);
    for request in [
        login_request("admin", "abc12345"),
        login_request("different-user", "abc12345"),
    ] {
        let limited = route_request_with_context(&app, &request, context);
        assert_eq!(limited.status, 429);
        assert_eq!(
            limited
                .extra_headers
                .iter()
                .find(|(name, _)| name == "Retry-After")
                .map(|(_, value)| value.as_str()),
            Some("1")
        );
    }
    let other_source = ProductHttpRequestContext {
        peer_ip: Some(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
    };
    assert_eq!(
        route_request_with_context(&app, &login_request("admin", "abc12345"), other_source,).status,
        429,
        "username backoff must apply independently of source"
    );

    thread::sleep(Duration::from_millis(120));
    assert_eq!(
        route_request_with_context(&app, &login_request("admin", "abc12345"), context,).status,
        200
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn http_auth_waiter_saturation_returns_429_without_running_argon2() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let app = product_test_app(&dir, &state);
    let runtime = Arc::clone(&app.auth_runtime);
    let (started_sender, started_receiver) = std::sync::mpsc::sync_channel(1);
    let (release_sender, release_receiver) = std::sync::mpsc::sync_channel(1);
    let holder = thread::spawn(move || {
        runtime.execute(None, "holder", move || {
            started_sender.send(()).unwrap();
            release_receiver.recv().unwrap();
            ProductAuthJobOutcome::neutral(HttpResponse::json(200, json!({})))
        })
    });
    started_receiver
        .recv_timeout(Duration::from_secs(1))
        .unwrap();
    let request = HttpRequest {
        method: "POST".to_owned(),
        path: "/api/auth/users".to_owned(),
        query: HashMap::new(),
        headers: HashMap::new(),
        body: br#"{"username":"admin","password":"abc12345"}"#.to_vec(),
    };

    let started_at = Instant::now();
    let response = route_request(&app, &request);

    assert_eq!(response.status, 429);
    assert!(started_at.elapsed() < Duration::from_millis(100));
    release_sender.send(()).unwrap();
    assert_eq!(holder.join().unwrap().unwrap().status, 200);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn legacy_password_hash_migrates_to_argon2id_after_successful_login() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    let secret = random_secret_hex().unwrap();
    let legacy_hash = legacy_password_hash_for_test(secret.as_bytes(), "abc12345");
    conn.execute(
        "INSERT INTO users(username, password_hash, jwt_secret, json_storage) VALUES(?1, ?2, ?3, '{}')",
        params!["admin", legacy_hash, secret],
    )
    .unwrap();
    drop(conn);

    let token = issue_token(&state, "admin", "abc12345").unwrap();
    assert!(verify_token(&state, &token).unwrap().is_some());
    let migrated = load_user_by_username(&state, "admin").unwrap().unwrap();
    assert!(migrated.password_hash().starts_with("$argon2id$"));
    assert!(verify_password_hash(
        migrated.password_hash(),
        migrated.jwt_secret().as_bytes(),
        "abc12345"
    ));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn token_auth_prefers_bearer_header_over_event_query_token() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    let token = create_user(&state, "admin", "abc12345").unwrap();
    let app = product_test_app(&dir, &state);
    let request = token_request(
        "GET",
        "/api/events/runtime",
        Some(&token),
        Some("not-a-token"),
    );

    let user = authenticate_request(&app, &request).unwrap().unwrap();
    assert_eq!(user.username(), "admin");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn token_query_auth_is_limited_to_event_streams() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    let token = create_user(&state, "admin", "abc12345").unwrap();
    let app = product_test_app(&dir, &state);

    for path in ["/api/events/runtime", "/api/events/logs"] {
        let request = token_request("GET", path, None, Some(&token));
        assert!(
            authenticate_request(&app, &request).unwrap().is_some(),
            "query token should authenticate {path}"
        );
    }

    let mut modern = token_request("GET", "/api/events/logs", None, Some(&token));
    modern.query.insert("generation".into(), vec!["1".into()]);
    assert!(authenticate_request(&app, &modern).unwrap().is_none());
    modern
        .headers
        .insert("authorization".into(), format!("Bearer {token}"));
    assert!(authenticate_request(&app, &modern).unwrap().is_some());
    let request = token_request("GET", "/api/runtime/overview", None, Some(&token));
    assert!(authenticate_request(&app, &request).unwrap().is_none());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn token_verifier_rejects_expired_wrong_alg_and_bad_signature() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    let token = create_user(&state, "admin", "abc12345").unwrap();
    let user = load_user_by_username(&state, "admin").unwrap().unwrap();

    let expired = signed_test_token(
        &user,
        "HS256",
        json!({"role": "admin", "sub": "admin", "exp": unix_now().saturating_sub(1)}),
    );
    assert!(verify_token(&state, &expired).unwrap().is_none());

    let wrong_alg = signed_test_token(
        &user,
        "HS512",
        json!({"role": "admin", "sub": "admin", "exp": unix_now() + 300}),
    );
    assert!(verify_token(&state, &wrong_alg).unwrap().is_none());

    let bad_signature = format!("{token}x");
    assert!(verify_token(&state, &bad_signature).unwrap().is_none());

    assert!(
        verify_token(&state, "definitely.bad.token")
            .unwrap()
            .is_none()
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn password_update_rotates_secret_and_invalidates_old_token() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    let old_token = create_user(&state, "admin", "abc12345").unwrap();
    let app = product_test_app(&dir, &state);
    let mut headers = HashMap::new();
    headers.insert("authorization".to_owned(), format!("Bearer {old_token}"));
    let request = HttpRequest {
        method: "POST".to_owned(),
        path: "/api/user/me/password".to_owned(),
        query: HashMap::new(),
        headers,
        body: br#"{"currentPassword":"abc12345","newPassword":"def45678"}"#.to_vec(),
    };

    let response = route_request(&app, &request);
    assert_eq!(
        response.status,
        200,
        "{}",
        String::from_utf8_lossy(&response.body)
    );
    let body: Value = serde_json::from_slice(&response.body).unwrap();
    let new_token = body["token"].as_str().unwrap();
    assert!(verify_token(&state, &old_token).unwrap().is_none());
    assert_eq!(
        verify_token(&state, new_token).unwrap().unwrap().username(),
        "admin"
    );
    for (token, expected) in [(&old_token[..], 401), (new_token, 204)] {
        let mut heartbeat = request.clone();
        heartbeat.path = "/api/ui/session".to_owned();
        heartbeat.body.clear();
        heartbeat
            .headers
            .insert("authorization".to_owned(), format!("Bearer {token}"));
        heartbeat
            .headers
            .insert("x-daed-page-id".to_owned(), "rotation-test-page".to_owned());
        assert_eq!(route_request(&app, &heartbeat).status, expected);
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn cors_origin_policy_allows_only_local_origins() {
    assert_eq!(
        allowed_cors_origin_value("http://localhost:5173"),
        Some("http://localhost:5173")
    );
    assert_eq!(
        allowed_cors_origin_value("http://127.0.0.1:2023"),
        Some("http://127.0.0.1:2023")
    );
    assert_eq!(
        allowed_cors_origin_value("http://[::1]:2023"),
        Some("http://[::1]:2023")
    );
    assert!(allowed_cors_origin_value("https://fixture.invalid").is_none());
    assert!(allowed_cors_origin_value("http://localhost:2023\r\nX-Test: 1").is_none());
}

#[test]
pub(crate) fn resetpass_recovery_password_uses_account_password_policy() {
    for _ in 0..16 {
        let password = random_recovery_password().unwrap();
        assert_eq!(password.len(), 12);
        assert!(password.chars().any(char::is_alphabetic), "{password}");
        assert!(password.chars().any(|ch| ch.is_ascii_digit()), "{password}");
        assert!(
            password.chars().all(|ch| ch.is_ascii_alphanumeric()),
            "{password}"
        );
    }
}
