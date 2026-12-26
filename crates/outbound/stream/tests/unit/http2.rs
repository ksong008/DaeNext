use crate::{grpc_http2::*, xhttp::*};

fn grpc() -> GrpcHttp2LifecycleOptions {
    GrpcHttp2LifecycleOptions {
        authority: "example.org".into(),
        service_name: String::new(),
    }
}

fn xhttp() -> XHttpLifecycleOptions {
    XHttpLifecycleOptions::new(
        "example.org",
        "/rpc",
        "packet-up",
        "tls",
        "h2",
        "session",
        5,
    )
    .unwrap()
}

#[test]
fn grpc_wire_lengths_and_payload_round_trip() {
    let mut wire = Vec::new();
    let sent = write_grpc_http2_request(&mut wire, &grpc(), b"request").unwrap();
    assert_eq!(
        wire.len(),
        sent.client_preface_len
            + sent.request_settings_frame_len
            + sent.request_headers_frame_len
            + sent.request_data_frame_len
    );
    let request = read_grpc_http2_request(&mut wire.as_slice(), &grpc()).unwrap();
    assert_eq!(request.report, sent);
    assert_eq!(request.grpc_payload, b"request");

    wire.clear();
    let sent = write_grpc_http2_response(&mut wire, b"response").unwrap();
    assert_eq!(
        wire.len(),
        sent.response_settings_ack_len
            + sent.response_headers_frame_len
            + sent.response_data_frame_len
    );
    let (payload, received) = read_grpc_http2_response(&mut wire.as_slice()).unwrap();
    assert_eq!(received, sent);
    assert_eq!(payload, b"response");
}

#[test]
fn xhttp_wire_lengths_and_payload_round_trip() {
    let mut wire = Vec::new();
    let sent = write_xhttp_http2_request(&mut wire, &xhttp(), b"request").unwrap();
    assert_eq!(
        wire.len(),
        sent.client_preface_len
            + sent.request_settings_frame_len
            + sent.request_headers_frame_len
            + sent.request_data_frame_len
    );
    let request = read_xhttp_http2_request(&mut wire.as_slice(), &xhttp()).unwrap();
    assert_eq!(request.report, sent);
    assert_eq!(request.payload, b"request");

    wire.clear();
    let sent = write_xhttp_http2_response(&mut wire, b"").unwrap();
    assert_eq!(
        wire.len(),
        sent.response_settings_ack_len
            + sent.response_headers_frame_len
            + sent.response_data_frame_len
    );
    let (payload, received) = read_xhttp_http2_response(&mut wire.as_slice()).unwrap();
    assert_eq!(received, sent);
    assert!(payload.is_empty());
}

#[test]
fn invalid_preface_flags_and_stream_are_rejected() {
    let mut wire = Vec::new();
    write_grpc_http2_request(&mut wire, &grpc(), b"").unwrap();
    for (offset, label) in [
        (0, "preface"),
        (HTTP2_CLIENT_PREFACE.len() + 4, "settings flags"),
        (wire.len() - 1, "data stream id"),
    ] {
        wire[offset] ^= 1;
        let error = read_grpc_http2_request(&mut wire.as_slice(), &grpc()).unwrap_err();
        assert!(error.to_string().contains(label), "{error}");
        wire[offset] ^= 1;
    }
}

#[test]
fn invalid_request_headers_preserve_protocol_specific_consumption() {
    let mut wire = Vec::new();
    let report = write_grpc_http2_request(&mut wire, &grpc(), b"data").unwrap();
    let mut stream = wire.as_slice();
    let error = read_xhttp_http2_request(&mut stream, &xhttp()).unwrap_err();
    assert!(error.to_string().contains("request headers mismatch"));
    assert_eq!(stream.len(), report.request_data_frame_len);

    wire.clear();
    write_xhttp_http2_request(&mut wire, &xhttp(), b"data").unwrap();
    let mut stream = wire.as_slice();
    let error = read_grpc_http2_request(&mut stream, &grpc()).unwrap_err();
    assert!(error.to_string().contains("request headers mismatch"));
    assert!(stream.is_empty());
}
