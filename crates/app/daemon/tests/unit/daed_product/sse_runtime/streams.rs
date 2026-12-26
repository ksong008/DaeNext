use super::*;

#[test]
fn transient_log_stream_io_errors_are_classified() {
    let transient = [
        io::ErrorKind::NotFound,
        io::ErrorKind::Interrupted,
        io::ErrorKind::WouldBlock,
        io::ErrorKind::TimedOut,
        io::ErrorKind::ConnectionReset,
        io::ErrorKind::ConnectionAborted,
    ];
    for kind in transient {
        assert!(
            is_transient_log_stream_error(&io::Error::new(kind, "probe")),
            "{kind:?} must be treated as transient"
        );
    }
    for kind in [
        io::ErrorKind::PermissionDenied,
        io::ErrorKind::InvalidData,
        io::ErrorKind::UnexpectedEof,
        io::ErrorKind::Other,
    ] {
        assert!(
            !is_transient_log_stream_error(&io::Error::new(kind, "probe")),
            "{kind:?} must be treated as fatal"
        );
    }
}
