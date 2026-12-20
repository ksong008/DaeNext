use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use url::Url;

use crate::error::DnsError;
use crate::message::dns_data_with_zero_id;

pub const DOH_MEDIA_TYPE: &str = "application/dns-message";
pub const DOH_GET_MAX_ENCODED_QUERY_BYTES: usize = 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DohRequest {
    pub method: String,
    pub url: String,
    pub host: String,
    pub accept: String,
    pub content_type: String,
    pub body: Vec<u8>,
    pub dns_query: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DohValidationCounters {
    pub status_failure_delta: u64,
    pub content_type_failure_delta: u64,
}

pub fn build_doh_request(
    target: &str,
    hostname: &str,
    path: &str,
    data: &[u8],
) -> Result<DohRequest, DnsError> {
    let request_body = dns_data_with_zero_id(data);
    let encoded = URL_SAFE_NO_PAD.encode(&request_body);
    let base = format!("https://{target}{path}");
    Url::parse(&base).map_err(|err| DnsError::Resolve(err.to_string()))?;

    if encoded.len() <= DOH_GET_MAX_ENCODED_QUERY_BYTES {
        let url = format!("{base}?dns={encoded}");
        Ok(DohRequest {
            method: "GET".to_owned(),
            url,
            host: hostname.to_owned(),
            accept: DOH_MEDIA_TYPE.to_owned(),
            content_type: String::new(),
            body: Vec::new(),
            dns_query: Some(encoded),
        })
    } else {
        Ok(DohRequest {
            method: "POST".to_owned(),
            url: base,
            host: hostname.to_owned(),
            accept: DOH_MEDIA_TYPE.to_owned(),
            content_type: DOH_MEDIA_TYPE.to_owned(),
            body: request_body,
            dns_query: None,
        })
    }
}

pub fn validate_doh_response(
    status_code: u16,
    status: &str,
    content_type: &[u8],
) -> Result<DohValidationCounters, DnsError> {
    if status_code != 200 {
        return Err(DnsError::DohStatus(status.to_owned()));
    }
    if content_type.is_empty() {
        return Ok(DohValidationCounters::default());
    }
    if content_type
        .iter()
        .any(|byte| !byte.is_ascii() || *byte < 0x20 || *byte == 0x7f)
    {
        return Err(DnsError::InvalidDohContentType(
            String::from_utf8_lossy(content_type).into_owned(),
        ));
    }
    let raw = std::str::from_utf8(content_type).map_err(|_| {
        DnsError::InvalidDohContentType(String::from_utf8_lossy(content_type).into_owned())
    })?;
    let media_type = raw
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if media_type != DOH_MEDIA_TYPE {
        return Err(DnsError::UnexpectedDohContentType(raw.to_owned()));
    }
    Ok(DohValidationCounters::default())
}

#[cfg(test)]
#[path = "../tests/unit/doh/tests.rs"]
mod tests;
