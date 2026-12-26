use super::http1::xhttp_request_path;
use super::options::XHttpLifecycleOptions;
use crate::hpack::{push_hpack_literal_indexed_name, push_hpack_literal_new_name};

pub(super) fn xhttp_request_headers_payload(options: &XHttpLifecycleOptions) -> Vec<u8> {
    let mut payload = vec![0x83, 0x87];
    push_hpack_literal_indexed_name(&mut payload, 4, xhttp_request_path(options).as_bytes());
    push_hpack_literal_indexed_name(&mut payload, 1, options.host.as_bytes());
    push_hpack_literal_new_name(&mut payload, b"content-type", b"application/octet-stream");
    push_hpack_literal_new_name(&mut payload, b"x-dae-xhttp-mode", options.mode.as_bytes());
    push_hpack_literal_new_name(&mut payload, b"x-dae-xhttp-alpn", options.alpn.as_bytes());
    payload
}
pub(super) fn xhttp_response_headers_payload() -> Vec<u8> {
    let mut payload = vec![0x88];
    push_hpack_literal_new_name(&mut payload, b"content-type", b"application/octet-stream");
    payload
}
