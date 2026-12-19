use super::*;
use std::net::TcpListener;

#[test]
fn shutdown_interrupts_registered_socket_and_rejects_late_registration() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    let registry = Arc::new(ProductHttpConnectionRegistry::default());
    let lease = registry.register(&server).unwrap();
    assert_eq!(registry.active_count(), 1);
    assert_eq!(registry.shutdown_all().unwrap(), 1);
    assert_eq!(registry.active_count(), 0);
    assert_eq!(
        registry.register(&server).unwrap_err().kind(),
        io::ErrorKind::ConnectionAborted
    );
    drop(lease);
    drop(peer);
}
