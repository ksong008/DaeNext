use super::*;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::time::Duration;
#[test]
fn ack_requires_matching_token_and_version() {
    for message in [
        "DAE_LISTENER_READY_V1 abc\n",
        "DAE_LISTENER_READY_V1 def\n",
        "DAE_LISTENER_READY_V0 abc\n",
    ] {
        let (a, mut b) = UnixStream::pair().unwrap();
        b.write_all(message.as_bytes()).unwrap();
        assert_eq!(
            await_listener_ready(a.as_raw_fd(), "abc", Duration::from_millis(100)).is_ok(),
            message.ends_with("V1 abc\n")
        );
    }
}
#[test]
fn missing_ack_and_closed_or_failed_delivery_are_bounded_errors() {
    let (a, b) = UnixStream::pair().unwrap();
    assert!(
        await_listener_ready(a.as_raw_fd(), "abc", Duration::from_millis(10))
            .unwrap_err()
            .contains("timed out")
    );
    drop(b);
    assert!(await_listener_ready(a.as_raw_fd(), "abc", Duration::from_millis(100)).is_err());
    assert!(send_fd_handoff(a.as_raw_fd(), b"prepare", &[a.as_raw_fd()]).is_err());
}
#[test]
fn fragmented_stream_ack_is_supported() {
    let (a, mut b) = UnixStream::pair().unwrap();
    let writer = std::thread::spawn(move || {
        b.write_all(b"DAE_LISTENER_").unwrap();
        b.write_all(b"READY_V1 abc\n").unwrap();
    });
    await_listener_ready(a.as_raw_fd(), "abc", Duration::from_secs(1)).unwrap();
    writer.join().unwrap();
}
