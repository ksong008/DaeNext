use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use crate::error::OutboundError;
#[cfg(test)]
pub(crate) use dae_outbound_stream::http_head::read_http_message;
pub(crate) use dae_outbound_stream::websocket::read_websocket_binary_frame;
#[cfg(test)]
pub(crate) use dae_outbound_stream::websocket::validate_http_field;
#[cfg(test)]
pub(crate) use dae_outbound_stream::websocket::websocket_server_binary_frame;
use dae_outbound_stream::websocket::{
    DEFAULT_WS_KEY, HttpUpgradeOptions, SimpleObfsHttpOptions, WS_ACCEPT_SAMPLE, WS_MASK_KEY,
    http_upgrade_request, simpleobfs_http_request, validate_http_status,
    validate_websocket_handshake_response, websocket_client_binary_frame,
    websocket_handshake_request,
};
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SharedTransportLoopbackReport {
    pub transport: &'static str,
    pub endpoint: String,
    pub host: String,
    pub path: String,
    pub payload_len: usize,
    pub echoed_payload: Vec<u8>,
    pub true_dataplane: bool,
}

pub fn http_upgrade_exchange(
    endpoint: &str,
    options: &HttpUpgradeOptions,
    payload: &[u8],
    timeout: Duration,
) -> Result<SharedTransportLoopbackReport, OutboundError> {
    let mut stream = TcpStream::connect(endpoint)
        .map_err(|err| OutboundError::BadSharedTransport(err.to_string()))?;
    set_timeout(&mut stream, timeout)?;
    let request = http_upgrade_request(options)?;
    stream
        .write_all(&request)
        .map_err(|err| OutboundError::BadSharedTransport(err.to_string()))?;
    let response = read_http_head(&mut stream)?;
    validate_http_status(&response, 101)?;
    stream
        .write_all(payload)
        .map_err(|err| OutboundError::BadSharedTransport(err.to_string()))?;
    let echoed_payload = read_exact_payload(&mut stream, payload.len())?;
    Ok(report(
        "httpupgrade",
        endpoint,
        &options.host,
        &options.path,
        payload,
        echoed_payload,
    ))
}

pub fn websocket_exchange(
    endpoint: &str,
    options: &HttpUpgradeOptions,
    payload: &[u8],
    timeout: Duration,
) -> Result<SharedTransportLoopbackReport, OutboundError> {
    let mut stream = TcpStream::connect(endpoint)
        .map_err(|err| OutboundError::BadSharedTransport(err.to_string()))?;
    set_timeout(&mut stream, timeout)?;
    let request = websocket_handshake_request(options, DEFAULT_WS_KEY)?;
    stream
        .write_all(&request)
        .map_err(|err| OutboundError::BadSharedTransport(err.to_string()))?;
    let response = read_http_head(&mut stream)?;
    validate_websocket_handshake_response(&response, WS_ACCEPT_SAMPLE)?;
    let frame = websocket_client_binary_frame(payload, WS_MASK_KEY)?;
    stream
        .write_all(&frame)
        .map_err(|err| OutboundError::BadSharedTransport(err.to_string()))?;
    let echoed_payload = read_websocket_binary_frame(&mut stream)?;
    Ok(report(
        "websocket",
        endpoint,
        &options.host,
        &options.path,
        payload,
        echoed_payload,
    ))
}

pub fn simpleobfs_http_exchange(
    endpoint: &str,
    options: &SimpleObfsHttpOptions,
    payload: &[u8],
    timeout: Duration,
) -> Result<SharedTransportLoopbackReport, OutboundError> {
    let mut stream = TcpStream::connect(endpoint)
        .map_err(|err| OutboundError::BadSharedTransport(err.to_string()))?;
    set_timeout(&mut stream, timeout)?;
    let request = simpleobfs_http_request(options)?;
    stream
        .write_all(&request)
        .map_err(|err| OutboundError::BadSharedTransport(err.to_string()))?;
    stream
        .write_all(payload)
        .map_err(|err| OutboundError::BadSharedTransport(err.to_string()))?;
    let echoed_payload = read_exact_payload(&mut stream, payload.len())?;
    Ok(report(
        "simpleobfs-http",
        endpoint,
        &options.host,
        &options.path,
        payload,
        echoed_payload,
    ))
}

fn set_timeout(stream: &mut TcpStream, timeout: Duration) -> Result<(), OutboundError> {
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|err| OutboundError::BadSharedTransport(err.to_string()))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|err| OutboundError::BadSharedTransport(err.to_string()))
}

pub fn read_http_head(stream: &mut impl Read) -> Result<Vec<u8>, OutboundError> {
    dae_outbound_stream::http_head::read_http_head(stream)
}

pub fn read_http_head_with_leftover(
    stream: &mut impl Read,
    max_bytes: usize,
    error: impl Fn(String) -> OutboundError,
) -> Result<(Vec<u8>, Vec<u8>), OutboundError> {
    dae_outbound_stream::http_head::read_http_head_with_leftover(stream, max_bytes, error)
}

fn read_exact_payload(stream: &mut TcpStream, len: usize) -> Result<Vec<u8>, OutboundError> {
    let mut payload = vec![0_u8; len];
    stream
        .read_exact(&mut payload)
        .map_err(|err| OutboundError::BadSharedTransport(err.to_string()))?;
    Ok(payload)
}

fn report(
    transport: &'static str,
    endpoint: &str,
    host: &str,
    path: &str,
    payload: &[u8],
    echoed_payload: Vec<u8>,
) -> SharedTransportLoopbackReport {
    SharedTransportLoopbackReport {
        transport,
        endpoint: endpoint.to_owned(),
        host: host.to_owned(),
        path: path.to_owned(),
        payload_len: payload.len(),
        echoed_payload,
        true_dataplane: true,
    }
}

#[cfg(test)]
#[path = "../../unit/shared_transport/dataplane/http_control_character_tests.rs"]
mod http_control_character_tests;
