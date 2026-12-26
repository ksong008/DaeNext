use super::*;
use std::io::Read;
use std::os::unix::net::UnixStream;
use std::time::Duration;

#[test]
fn required_option_failures_are_contextual_and_close_the_socket() {
    for (failed_call, expected_option) in [
        (0, "SO_KEEPALIVE"),
        (1, "TCP_KEEPIDLE"),
        (2, "TCP_KEEPINTVL"),
    ] {
        let (socket, mut peer) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let fd: OwnedFd = socket.into();
        let mut call = 0_usize;
        let result = apply_tcp_liveness_policy_with(
            fd,
            DEFAULT_TCP_LIVENESS_POLICY,
            |_fd, _level, _option, _value| {
                let current_call = call;
                call += 1;
                if current_call == failed_call {
                    return Err(io::Error::from_raw_os_error(libc::EPERM));
                }
                Ok(())
            },
        );

        let err = result.unwrap_err();
        assert!(
            err.to_string().contains(expected_option),
            "missing option context in {err}"
        );
        let mut byte = [0_u8; 1];
        assert_eq!(
            peer.read(&mut byte).unwrap(),
            0,
            "failed configuration leaked socket"
        );
    }
}
