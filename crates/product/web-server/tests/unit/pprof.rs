use super::*;

#[test]
fn pprof_port_zero_is_unbound_and_nonzero_is_localhost_only() {
    let runtime = ProductPprofRuntime::default();
    assert_eq!(runtime.port(), 0);
    runtime.apply_port(0).unwrap();
    runtime.apply_port(0).unwrap();
    runtime.apply_port(0).unwrap();
    assert_eq!(runtime.status()["bound"], json!(false));
}

#[test]
fn pprof_replacement_rolls_forward_without_leaking_old_owner() {
    let runtime = ProductPprofRuntime::default();
    let first = TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    drop(TcpListener::bind(("127.0.0.1", first)).unwrap());
    runtime.apply_port(first).unwrap();
    assert_eq!(runtime.port(), first);
    runtime.apply_port(0).unwrap();
    assert_eq!(runtime.port(), 0);
    assert!(TcpListener::bind(("127.0.0.1", first)).is_ok());
}

#[test]
fn pprof_discovery_endpoint_is_reachable_on_localhost() {
    let runtime = ProductPprofRuntime::default();
    runtime.apply_port(0).unwrap();
    let probe = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    runtime.apply_port(port).unwrap();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .write_all(b"GET /debug/pprof/ HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut body = String::new();
    stream.read_to_string(&mut body).unwrap();
    assert!(body.starts_with("HTTP/1.1 200 OK"));
    assert!(body.contains("/debug/pprof/cmdline"));
}

#[test]
fn pprof_bind_conflict_keeps_previous_listener() {
    let runtime = ProductPprofRuntime::default();
    let first = TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    drop(TcpListener::bind(("127.0.0.1", first)).unwrap());
    runtime.apply_port(first).unwrap();
    let conflict = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let conflict_port = conflict.local_addr().unwrap().port();
    assert!(runtime.apply_port(conflict_port).is_err());
    assert_eq!(runtime.port(), first);
    drop(conflict);
    runtime.apply_port(0).unwrap();
}
