use super::*;

#[test]
fn ipv6_fallback_only_handles_missing_loopback_support() {
    for errno in [
        libc::EAFNOSUPPORT,
        libc::EPROTONOSUPPORT,
        libc::EADDRNOTAVAIL,
    ] {
        assert!(ipv6_unavailable(&io::Error::from_raw_os_error(errno)));
    }
    for errno in [libc::EACCES, libc::EPERM, libc::EMFILE, libc::EADDRINUSE] {
        assert!(!ipv6_unavailable(&io::Error::from_raw_os_error(errno)));
    }
}

#[test]
fn release_check_detects_a_live_descriptor_and_accepts_reuse() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let fd = listener.as_raw_fd();
    let cookie = validate_socket(fd, true).unwrap();
    assert!(verify_released(fd, cookie).is_err());
    let other = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    verify_released(other.as_raw_fd(), cookie).unwrap();
    drop(listener);
    verify_released(fd, cookie).unwrap();
}
