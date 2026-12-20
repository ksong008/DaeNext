use std::io::Read;

use crate::error::DnsError;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UdpForwardError {
    Timeout,
    Other,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UdpForwardOutcome {
    pub response: Vec<u8>,
    pub write_count: usize,
    pub retry_counter_delta: u64,
}

pub fn read_tcp_dns_response(mut reader: impl Read, max_len: usize) -> Result<Vec<u8>, DnsError> {
    let mut len_buf = [0u8; 2];
    reader.read_exact(&mut len_buf)?;
    let len = u16::from_be_bytes(len_buf) as usize;
    if len > max_len {
        return Err(DnsError::TooBigDnsResp);
    }
    let mut response = vec![0u8; len];
    reader.read_exact(&mut response)?;
    Ok(response)
}

pub fn forward_udp_with_retry(
    attempts: usize,
    mut exchange: impl FnMut(usize) -> Result<Vec<u8>, UdpForwardError>,
) -> Result<UdpForwardOutcome, DnsError> {
    let mut retry_counter_delta = 0;
    for attempt in 0..attempts {
        match exchange(attempt) {
            Ok(response) => {
                return Ok(UdpForwardOutcome {
                    response,
                    write_count: attempt + 1,
                    retry_counter_delta,
                });
            }
            Err(UdpForwardError::Timeout) if attempt + 1 < attempts => {
                retry_counter_delta += 1;
            }
            Err(UdpForwardError::Timeout) => return Err(DnsError::Timeout),
            Err(UdpForwardError::Other) => {
                return Err(DnsError::Io("udp forward failed".to_owned()));
            }
        }
    }
    Err(DnsError::Timeout)
}

#[cfg(test)]
#[path = "../tests/unit/netutils/tests.rs"]
mod tests;
