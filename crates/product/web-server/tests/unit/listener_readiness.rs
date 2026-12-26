use super::*;
use std::{net::TcpStream, thread};

#[test]
fn incoming_connection_wakes_listener_without_waiting_for_timeout() {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let connector = thread::spawn(move || {
        thread::sleep(Duration::from_millis(20));
        TcpStream::connect(address).unwrap()
    });

    let started = Instant::now();
    assert_eq!(
        wait_for_listener_readiness(&listener, Duration::from_secs(1)).unwrap(),
        ListenerReadiness::Ready
    );
    assert!(started.elapsed() < Duration::from_millis(200));
    let (_server, _) = listener.accept().unwrap();
    drop(connector.join().unwrap());
}

#[test]
fn idle_listener_reports_timeout() {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();

    let started = Instant::now();
    assert_eq!(
        wait_for_listener_readiness(&listener, Duration::from_millis(20)).unwrap(),
        ListenerReadiness::TimedOut
    );
    assert!(started.elapsed() >= Duration::from_millis(10));
}

#[test]
fn shutdown_wakes_listener_and_preserves_accepted_connections() {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (accepted, _) = listener.accept().unwrap();
    let shutdown = std::sync::Arc::new(ProductShutdown::default());
    wake_listener_on_shutdown(&listener, &shutdown).unwrap();
    let requested = shutdown.clone();
    let requester = thread::spawn(move || {
        thread::sleep(Duration::from_millis(20));
        requested.request(15);
    });
    let started = Instant::now();
    assert_eq!(
        wait_for_listener_readiness(&listener, Duration::from_secs(2)).unwrap(),
        ListenerReadiness::Ready,
    );
    assert!(started.elapsed() < Duration::from_millis(200));
    requester.join().unwrap();
    assert!(accepted.peer_addr().is_ok());
}
