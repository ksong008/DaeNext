use super::*;

#[test]
fn remote_goaway_retires_the_h3_carrier() {
    assert!(xhttp_h3_stream_error_retires_carrier(
        &h3::error::StreamError::RemoteClosing
    ));
}

#[test]
fn request_header_limit_does_not_retire_the_h3_carrier() {
    assert!(!xhttp_h3_stream_error_retires_carrier(
        &h3::error::StreamError::HeaderTooBig {
            actual_size: 2,
            max_size: 1,
        }
    ));
}
