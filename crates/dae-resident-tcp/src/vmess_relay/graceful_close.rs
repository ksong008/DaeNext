use super::*;
pub fn is_graceful_shadowsocks_response_message(message: &str) -> bool {
    message.contains("early eof")
        || message.contains("failed to fill whole buffer")
        || message.contains("Connection reset")
        || message.contains("connection reset")
        || message.contains("timed out")
        || message.contains("broken pipe")
        || message.contains("close_notify")
}

pub fn is_graceful_stream_close_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::BrokenPipe
            | ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionReset
            | ErrorKind::NotConnected
    )
}

pub fn is_graceful_stream_close_message(message: &str) -> bool {
    message.contains("Broken pipe")
        || message.contains("Connection reset")
        || message.contains("Connection aborted")
        || message.contains("Not connected")
        || message.contains("broken pipe")
        || message.contains("connection reset")
        || message.contains("connection aborted")
        || message.contains("not connected")
}

pub fn is_graceful_tls_plain_close_error(err: &std::io::Error) -> bool {
    is_graceful_stream_close_error(err)
        || (err.kind() == ErrorKind::UnexpectedEof
            && err.get_ref().is_some_and(|cause| {
                cause
                    .to_string()
                    .starts_with("peer closed connection without sending TLS close_notify")
            }))
}
