use super::*;
use std::os::fd::AsRawFd;

#[test]
fn udp_socket_tuning_reports_kernel_values_and_errors() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    for requested in [64 * 1024, 8 * 1024 * 1024] {
        let result = tune_udp_socket_buffers(socket.as_raw_fd(), requested, requested);
        assert_eq!(result.requested_bytes, requested);
        for (setting, option) in [
            (&result.receive, libc::SO_RCVBUF),
            (&result.send, libc::SO_SNDBUF),
        ] {
            assert_eq!(setting.set_errno, None);
            assert_eq!(setting.read_errno, None);
            assert_eq!(
                setting.kernel_bytes,
                Some(socket_buffer_bytes(socket.as_raw_fd(), option).unwrap())
            );
            assert!(setting.kernel_bytes.unwrap() > 0);
        }
    }
    let result = tune_udp_socket_buffers(-1, 512 * 1024, 512 * 1024);
    for setting in [&result.receive, &result.send] {
        assert_eq!(setting.kernel_bytes, None);
        assert_eq!(setting.set_errno, Some(libc::EBADF));
        assert_eq!(setting.read_errno, Some(libc::EBADF));
    }
}
