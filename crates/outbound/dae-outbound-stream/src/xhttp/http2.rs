use std::io::{Read, Write};

use crate::http2::{self, FrameLengths, HTTP2_CLIENT_PREFACE, HTTP2_FLAG_ACK, Message};
use crate::ir;
use dae_outbound_core::error::OutboundError;

use super::hpack::{xhttp_request_headers_payload, xhttp_response_headers_payload};
use super::http1::xhttp_request_path;
use super::options::XHttpLifecycleOptions;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct XHttpHttp2FrameReport {
    pub client_preface_len: usize,
    pub request_settings_frame_len: usize,
    pub request_headers_frame_len: usize,
    pub request_data_frame_len: usize,
    pub response_settings_ack_len: usize,
    pub response_headers_frame_len: usize,
    pub response_data_frame_len: usize,
    pub request_stream_id: u32,
    pub response_stream_id: u32,
    pub host: String,
    pub path: String,
    pub request_path: String,
    pub mode: String,
    pub alpn: String,
    pub use_h3: bool,
    pub http2_client_preface_validated: bool,
    pub settings_frame_validated: bool,
    pub headers_frame_validated: bool,
    pub data_frame_validated: bool,
    pub response_settings_ack_validated: bool,
    pub response_headers_validated: bool,
    pub response_data_validated: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct XHttpHttp2Request {
    pub payload: Vec<u8>,
    pub report: XHttpHttp2FrameReport,
}

pub fn write_xhttp_http2_request(
    stream: &mut impl Write,
    options: &XHttpLifecycleOptions,
    payload: &[u8],
) -> Result<XHttpHttp2FrameReport, OutboundError> {
    let headers = xhttp_request_headers_payload(options);
    let lengths = http2::write_message(stream, Message::Request, &headers, payload)?;
    Ok(request_report(options, lengths))
}

pub fn read_xhttp_http2_request(
    stream: &mut impl Read,
    options: &XHttpLifecycleOptions,
) -> Result<XHttpHttp2Request, OutboundError> {
    let (settings, headers) = http2::read_request_head(
        stream,
        "xhttp",
        "xhttp request settings",
        "xhttp request headers",
    )?;
    let decoded = crate::hpack_decode::decode_header_block(&headers.payload)?;
    let expected: &[(&str, &str)] = &[
        (":method", "POST"),
        (":scheme", "https"),
        (":path", &xhttp_request_path(options)),
        (":authority", &options.host),
        ("content-type", "application/octet-stream"),
        ("x-dae-xhttp-mode", &options.mode),
        ("x-dae-xhttp-alpn", &options.alpn),
    ];
    if !crate::hpack_decode::semantic_headers_match(&decoded, expected) {
        return Err(OutboundError::BadSharedTransport(
            "xhttp http2 request headers mismatch".to_owned(),
        ));
    }
    let (data, lengths) = http2::read_data(stream, "xhttp request data", &settings, &headers)?;
    Ok(XHttpHttp2Request {
        payload: data,
        report: request_report(options, lengths),
    })
}

pub fn write_xhttp_http2_response(
    stream: &mut impl Write,
    payload: &[u8],
) -> Result<XHttpHttp2FrameReport, OutboundError> {
    let headers = xhttp_response_headers_payload();
    let lengths = http2::write_message(stream, Message::Response, &headers, payload)?;
    Ok(response_report(lengths))
}

pub fn read_xhttp_http2_response(
    stream: &mut impl Read,
) -> Result<(Vec<u8>, XHttpHttp2FrameReport), OutboundError> {
    let (settings, headers) = http2::read_head(
        stream,
        HTTP2_FLAG_ACK,
        "xhttp response settings ack",
        "xhttp response headers",
    )?;
    let decoded = crate::hpack_decode::decode_header_block(&headers.payload)?;
    let expected: &[(&str, &str)] = &[
        (":status", "200"),
        ("content-type", "application/octet-stream"),
    ];
    if !crate::hpack_decode::semantic_headers_match(&decoded, expected) {
        return Err(OutboundError::BadSharedTransport(
            "xhttp http2 response headers mismatch".to_owned(),
        ));
    }
    let (data, lengths) = http2::read_data(stream, "xhttp response data", &settings, &headers)?;
    Ok((data, response_report(lengths)))
}

fn request_report(options: &XHttpLifecycleOptions, lengths: FrameLengths) -> XHttpHttp2FrameReport {
    let alpn = ir::validate_xhttp_alpn(&options.security, &options.alpn);
    XHttpHttp2FrameReport {
        client_preface_len: HTTP2_CLIENT_PREFACE.len(),
        request_settings_frame_len: lengths.settings,
        request_headers_frame_len: lengths.headers,
        request_data_frame_len: lengths.data,
        response_settings_ack_len: 0,
        response_headers_frame_len: 0,
        response_data_frame_len: 0,
        request_stream_id: 1,
        response_stream_id: 0,
        host: options.host.clone(),
        path: ir::normalize_xhttp_path_and_query(&options.path).path,
        request_path: xhttp_request_path(options),
        mode: options.mode.clone(),
        alpn: options.alpn.clone(),
        use_h3: alpn.use_h3,
        http2_client_preface_validated: true,
        settings_frame_validated: true,
        headers_frame_validated: true,
        data_frame_validated: true,
        response_settings_ack_validated: false,
        response_headers_validated: false,
        response_data_validated: false,
    }
}

fn response_report(lengths: FrameLengths) -> XHttpHttp2FrameReport {
    XHttpHttp2FrameReport {
        client_preface_len: 0,
        request_settings_frame_len: 0,
        request_headers_frame_len: 0,
        request_data_frame_len: 0,
        response_settings_ack_len: lengths.settings,
        response_headers_frame_len: lengths.headers,
        response_data_frame_len: lengths.data,
        request_stream_id: 0,
        response_stream_id: 1,
        host: String::new(),
        path: String::new(),
        request_path: String::new(),
        mode: String::new(),
        alpn: String::new(),
        use_h3: false,
        http2_client_preface_validated: false,
        settings_frame_validated: false,
        headers_frame_validated: false,
        data_frame_validated: false,
        response_settings_ack_validated: true,
        response_headers_validated: true,
        response_data_validated: true,
    }
}
