//! The synchronous gRPC and XHTTP adapters exchange one SETTINGS,
//! HEADERS and DATA frame on stream 1. Header semantics stay with the adapter.
use crate::OutboundError;
use std::io::{Read, Write};

pub const HTTP2_CLIENT_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

pub const HTTP2_FRAME_DATA: u8 = 0x0;
pub const HTTP2_FRAME_HEADERS: u8 = 0x1;
pub const HTTP2_FRAME_SETTINGS: u8 = 0x4;

pub const HTTP2_FLAG_ACK: u8 = 0x1;
pub const HTTP2_FLAG_END_HEADERS: u8 = 0x4;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Http2Frame {
    pub frame_type: u8,
    pub flags: u8,
    pub stream_id: u32,
    pub payload: Vec<u8>,
}

pub fn http2_frame(
    frame_type: u8,
    flags: u8,
    stream_id: u32,
    payload: &[u8],
) -> Result<Vec<u8>, OutboundError> {
    if payload.len() > 0x00ff_ffff {
        return Err(OutboundError::BadSharedTransport(
            "http2 payload too large".to_owned(),
        ));
    }
    if stream_id > 0x7fff_ffff {
        return Err(OutboundError::BadSharedTransport(
            "http2 stream id exceeds 31 bits".to_owned(),
        ));
    }
    let len = payload.len() as u32;
    let mut frame = Vec::with_capacity(payload.len() + 9);
    frame.push((len >> 16) as u8);
    frame.push((len >> 8) as u8);
    frame.push(len as u8);
    frame.push(frame_type);
    frame.push(flags);
    frame.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

pub fn read_http2_frame(stream: &mut impl Read) -> Result<Http2Frame, OutboundError> {
    let mut header = [0_u8; 9];
    stream
        .read_exact(&mut header)
        .map_err(|err| OutboundError::BadSharedTransport(err.to_string()))?;
    let len = ((header[0] as usize) << 16) | ((header[1] as usize) << 8) | header[2] as usize;
    let frame_type = header[3];
    let flags = header[4];
    let stream_id = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) & 0x7fff_ffff;
    let mut payload = vec![0_u8; len];
    stream
        .read_exact(&mut payload)
        .map_err(|err| OutboundError::BadSharedTransport(err.to_string()))?;
    Ok(Http2Frame {
        frame_type,
        flags,
        stream_id,
        payload,
    })
}

fn validate_http2_frame(
    frame: &Http2Frame,
    expected_type: u8,
    expected_flags: u8,
    expected_stream_id: u32,
    label: &str,
) -> Result<(), OutboundError> {
    if frame.frame_type != expected_type {
        return Err(OutboundError::BadSharedTransport(format!(
            "{label} frame type mismatch: got {}, want {expected_type}",
            frame.frame_type
        )));
    }
    if frame.flags != expected_flags {
        return Err(OutboundError::BadSharedTransport(format!(
            "{label} flags mismatch: got {}, want {expected_flags}",
            frame.flags
        )));
    }
    if frame.stream_id != expected_stream_id {
        return Err(OutboundError::BadSharedTransport(format!(
            "{label} stream id mismatch: got {}, want {expected_stream_id}",
            frame.stream_id
        )));
    }
    Ok(())
}

pub(crate) enum Message {
    Request,
    Response,
}

pub(crate) struct FrameLengths {
    pub settings: usize,
    pub headers: usize,
    pub data: usize,
}

pub(crate) fn write_message(
    stream: &mut impl Write,
    message: Message,
    headers: &[u8],
    data: &[u8],
) -> Result<FrameLengths, OutboundError> {
    let flags = match message {
        Message::Request => 0,
        Message::Response => HTTP2_FLAG_ACK,
    };
    let settings = http2_frame(HTTP2_FRAME_SETTINGS, flags, 0, &[])?;
    let headers = http2_frame(HTTP2_FRAME_HEADERS, HTTP2_FLAG_END_HEADERS, 1, headers)?;
    let data = http2_frame(HTTP2_FRAME_DATA, 0, 1, data)?;
    // Validate all lengths before writing the first byte.
    (|| -> std::io::Result<()> {
        if matches!(message, Message::Request) {
            stream.write_all(HTTP2_CLIENT_PREFACE)?;
        }
        stream.write_all(&settings)?;
        stream.write_all(&headers)?;
        stream.write_all(&data)?;
        stream.flush()
    })()
    .map_err(|err| OutboundError::BadSharedTransport(err.to_string()))?;
    Ok(FrameLengths {
        settings: settings.len(),
        headers: headers.len(),
        data: data.len(),
    })
}

pub(crate) fn read_request_head(
    stream: &mut impl Read,
    protocol: &str,
    settings_label: &str,
    headers_label: &str,
) -> Result<(Http2Frame, Http2Frame), OutboundError> {
    let mut preface = [0; HTTP2_CLIENT_PREFACE.len()];
    stream
        .read_exact(&mut preface)
        .map_err(|err| OutboundError::BadSharedTransport(err.to_string()))?;
    if preface != HTTP2_CLIENT_PREFACE {
        return Err(OutboundError::BadSharedTransport(format!(
            "{protocol} http2 client preface mismatch"
        )));
    }
    read_head(stream, 0, settings_label, headers_label)
}

pub(crate) fn read_head(
    stream: &mut impl Read,
    flags: u8,
    settings_label: &str,
    headers_label: &str,
) -> Result<(Http2Frame, Http2Frame), OutboundError> {
    let settings = read_http2_frame(stream)?;
    validate_http2_frame(&settings, HTTP2_FRAME_SETTINGS, flags, 0, settings_label)?;
    let headers = read_http2_frame(stream)?;
    validate_http2_frame(
        &headers,
        HTTP2_FRAME_HEADERS,
        HTTP2_FLAG_END_HEADERS,
        1,
        headers_label,
    )?;
    Ok((settings, headers))
}

pub(crate) fn read_data(
    stream: &mut impl Read,
    label: &str,
    settings: &Http2Frame,
    headers: &Http2Frame,
) -> Result<(Vec<u8>, FrameLengths), OutboundError> {
    let data = read_http2_frame(stream)?;
    validate_http2_frame(&data, HTTP2_FRAME_DATA, 0, 1, label)?;
    let lengths = FrameLengths {
        settings: settings.payload.len() + 9,
        headers: headers.payload.len() + 9,
        data: data.payload.len() + 9,
    };
    Ok((data.payload, lengths))
}

#[cfg(test)]
#[path = "../tests/unit/http2.rs"]
mod tests;
