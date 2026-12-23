use std::io::{Read, Write};

use dae_outbound_core::error::OutboundError;

use super::{
    GRPC_ACCEPT_ENCODING_HEADER, GRPC_CONTENT_TYPE_APPLICATION, GRPC_CONTENT_TYPE_HEADER,
    GRPC_ENCODING_HEADER, GRPC_IDENTITY_ENCODING, GRPC_TE_HEADER, GRPC_TE_TRAILERS,
    grpc_hunk_frame,
};

use crate::hpack::{push_hpack_literal_indexed_name, push_hpack_literal_new_name};
use crate::http2::{self, FrameLengths, Message};
pub use crate::http2::{
    HTTP2_CLIENT_PREFACE, HTTP2_FLAG_ACK, HTTP2_FLAG_END_HEADERS, HTTP2_FRAME_DATA,
    HTTP2_FRAME_HEADERS, HTTP2_FRAME_SETTINGS, Http2Frame, http2_frame, read_http2_frame,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GrpcHttp2LifecycleOptions {
    pub authority: String,
    pub service_name: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GrpcHttp2FrameReport {
    pub client_preface_len: usize,
    pub request_settings_frame_len: usize,
    pub request_headers_frame_len: usize,
    pub request_data_frame_len: usize,
    pub response_settings_ack_len: usize,
    pub response_headers_frame_len: usize,
    pub response_data_frame_len: usize,
    pub request_stream_id: u32,
    pub response_stream_id: u32,
    pub service_name: String,
    pub authority: String,
    pub http2_client_preface_validated: bool,
    pub settings_frame_validated: bool,
    pub headers_frame_validated: bool,
    pub data_frame_validated: bool,
    pub response_settings_ack_validated: bool,
    pub response_headers_validated: bool,
    pub response_data_validated: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GrpcHttp2Request {
    pub grpc_payload: Vec<u8>,
    pub report: GrpcHttp2FrameReport,
}

impl GrpcHttp2LifecycleOptions {
    pub fn service_name_or_default(&self) -> String {
        if self.service_name.is_empty() {
            "GunService".to_owned()
        } else {
            self.service_name.clone()
        }
    }
}

pub fn write_grpc_http2_request(
    stream: &mut impl Write,
    options: &GrpcHttp2LifecycleOptions,
    grpc_payload: &[u8],
) -> Result<GrpcHttp2FrameReport, OutboundError> {
    let service_name = options.service_name_or_default();
    let headers = grpc_request_headers_payload(&service_name, &options.authority);
    let lengths = http2::write_message(stream, Message::Request, &headers, grpc_payload)?;
    Ok(request_report(options, service_name, lengths))
}

pub fn read_grpc_http2_request(
    stream: &mut impl Read,
    options: &GrpcHttp2LifecycleOptions,
) -> Result<GrpcHttp2Request, OutboundError> {
    let (settings, headers) =
        http2::read_request_head(stream, "grpc", "request settings", "request headers")?;
    let (data, lengths) = http2::read_data(stream, "request data", &settings, &headers)?;
    let service_name = options.service_name_or_default();
    let decoded = crate::hpack_decode::decode_header_block(&headers.payload)?;
    let expected: &[(&str, &str)] = &[
        (":method", "POST"),
        (":scheme", "https"),
        (":path", &format!("/{service_name}/Tun")),
        (":authority", &options.authority),
        (GRPC_CONTENT_TYPE_HEADER, GRPC_CONTENT_TYPE_APPLICATION),
        (GRPC_TE_HEADER, GRPC_TE_TRAILERS),
        (GRPC_ENCODING_HEADER, GRPC_IDENTITY_ENCODING),
        (GRPC_ACCEPT_ENCODING_HEADER, GRPC_IDENTITY_ENCODING),
    ];
    if !crate::hpack_decode::semantic_headers_match(&decoded, expected) {
        return Err(OutboundError::BadSharedTransport(
            "grpc http2 request headers mismatch".to_owned(),
        ));
    }
    Ok(GrpcHttp2Request {
        grpc_payload: data,
        report: request_report(options, service_name, lengths),
    })
}

pub fn write_grpc_http2_response(
    stream: &mut impl Write,
    grpc_payload: &[u8],
) -> Result<GrpcHttp2FrameReport, OutboundError> {
    let headers = grpc_response_headers_payload();
    let lengths = http2::write_message(stream, Message::Response, &headers, grpc_payload)?;
    Ok(response_report(lengths))
}

pub fn read_grpc_http2_response(
    stream: &mut impl Read,
) -> Result<(Vec<u8>, GrpcHttp2FrameReport), OutboundError> {
    let (settings, headers) = http2::read_head(
        stream,
        HTTP2_FLAG_ACK,
        "response settings ack",
        "response headers",
    )?;
    let decoded = crate::hpack_decode::decode_header_block(&headers.payload)?;
    let expected: &[(&str, &str)] = &[
        (":status", "200"),
        (GRPC_CONTENT_TYPE_HEADER, GRPC_CONTENT_TYPE_APPLICATION),
    ];
    if !crate::hpack_decode::semantic_headers_match(&decoded, expected) {
        return Err(OutboundError::BadSharedTransport(
            "grpc http2 response headers mismatch".to_owned(),
        ));
    }
    let (data, lengths) = http2::read_data(stream, "response data", &settings, &headers)?;
    Ok((data, response_report(lengths)))
}

pub fn grpc_hunk_http2_data(payload: &[u8]) -> Result<Vec<u8>, OutboundError> {
    grpc_hunk_frame(payload)
}

fn request_report(
    options: &GrpcHttp2LifecycleOptions,
    service_name: String,
    lengths: FrameLengths,
) -> GrpcHttp2FrameReport {
    GrpcHttp2FrameReport {
        client_preface_len: HTTP2_CLIENT_PREFACE.len(),
        request_settings_frame_len: lengths.settings,
        request_headers_frame_len: lengths.headers,
        request_data_frame_len: lengths.data,
        response_settings_ack_len: 0,
        response_headers_frame_len: 0,
        response_data_frame_len: 0,
        request_stream_id: 1,
        response_stream_id: 0,
        service_name,
        authority: options.authority.clone(),
        http2_client_preface_validated: true,
        settings_frame_validated: true,
        headers_frame_validated: true,
        data_frame_validated: true,
        response_settings_ack_validated: false,
        response_headers_validated: false,
        response_data_validated: false,
    }
}
fn response_report(lengths: FrameLengths) -> GrpcHttp2FrameReport {
    GrpcHttp2FrameReport {
        client_preface_len: 0,
        request_settings_frame_len: 0,
        request_headers_frame_len: 0,
        request_data_frame_len: 0,
        response_settings_ack_len: lengths.settings,
        response_headers_frame_len: lengths.headers,
        response_data_frame_len: lengths.data,
        request_stream_id: 0,
        response_stream_id: 1,
        service_name: String::new(),
        authority: String::new(),
        http2_client_preface_validated: false,
        settings_frame_validated: false,
        headers_frame_validated: false,
        data_frame_validated: false,
        response_settings_ack_validated: true,
        response_headers_validated: true,
        response_data_validated: true,
    }
}

fn grpc_request_headers_payload(service_name: &str, authority: &str) -> Vec<u8> {
    let path = format!("/{service_name}/Tun");
    let mut payload = vec![0x83, 0x87];
    push_hpack_literal_indexed_name(&mut payload, 4, path.as_bytes());
    push_hpack_literal_indexed_name(&mut payload, 1, authority.as_bytes());
    push_hpack_literal_new_name(
        &mut payload,
        GRPC_CONTENT_TYPE_HEADER.as_bytes(),
        GRPC_CONTENT_TYPE_APPLICATION.as_bytes(),
    );
    push_hpack_literal_new_name(
        &mut payload,
        GRPC_TE_HEADER.as_bytes(),
        GRPC_TE_TRAILERS.as_bytes(),
    );
    push_hpack_literal_new_name(
        &mut payload,
        GRPC_ENCODING_HEADER.as_bytes(),
        GRPC_IDENTITY_ENCODING.as_bytes(),
    );
    push_hpack_literal_new_name(
        &mut payload,
        GRPC_ACCEPT_ENCODING_HEADER.as_bytes(),
        GRPC_IDENTITY_ENCODING.as_bytes(),
    );
    payload
}

fn grpc_response_headers_payload() -> Vec<u8> {
    let mut payload = vec![0x88];
    push_hpack_literal_new_name(
        &mut payload,
        GRPC_CONTENT_TYPE_HEADER.as_bytes(),
        GRPC_CONTENT_TYPE_APPLICATION.as_bytes(),
    );
    payload
}

#[cfg(test)]
#[path = "../tests/unit/grpc_http2/hpack.rs"]
mod hpack_tests;
