use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::{
    GEODATA_HTTP_BODY_LIMIT, GEODATA_HTTP_HEADER_LIMIT, GeodataFileDownload, GeodataKind,
    GeodataRelease, is_valid_geodata_release_version,
};

pub fn parse_geodata_latest_release(kind: GeodataKind, body: &[u8]) -> io::Result<GeodataRelease> {
    let release: serde_json::Value = serde_json::from_slice(body).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("parse geodata release metadata: {error}"),
        )
    })?;
    let version = release
        .get("tag_name")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|value| is_valid_geodata_release_version(value))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing geodata release tag"))?
        .to_owned();
    let asset_name = kind.file_name();
    let asset = release
        .get("assets")
        .and_then(|assets| assets.as_array())
        .and_then(|assets| {
            assets
                .iter()
                .find(|a| a["name"].as_str() == Some(asset_name))
        })
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("missing geodata release asset: {asset_name}"),
            )
        })?;
    let download_url = asset["browser_download_url"]
        .as_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing geodata asset URL"))?;
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid geodata release integrity metadata",
        )
    };
    let sha256 = match &asset["digest"] {
        serde_json::Value::Null => None,
        digest => Some(
            digest
                .as_str()
                .and_then(|s| s.strip_prefix("sha256:"))
                .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                .ok_or_else(invalid)?
                .to_ascii_lowercase(),
        ),
    };
    let size = match &asset["size"] {
        serde_json::Value::Null => None,
        value => Some(
            value
                .as_u64()
                .filter(|v| (1..=GEODATA_HTTP_BODY_LIMIT as u64).contains(v))
                .ok_or_else(invalid)?,
        ),
    };
    let download_url = url::Url::parse(download_url).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid geodata release asset url: {error}"),
        )
    })?;
    Ok(GeodataRelease {
        sha256,
        size,
        version: Some(version),
        download_url,
    })
}

impl GeodataRelease {
    pub fn verify(&self, download: &GeodataFileDownload) -> io::Result<()> {
        if self.size.is_some_and(|size| size != download.bytes)
            || self
                .sha256
                .as_ref()
                .is_some_and(|digest| digest != &download.sha256)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "geodata release size or SHA-256 mismatch",
            ));
        }
        Ok(())
    }
}

pub enum GeodataHttpResult {
    Body(Vec<u8>),
    Redirect(url::Url),
}

pub enum GeodataHttpFileResult {
    Body(GeodataFileDownload),
    Redirect(url::Url),
}
pub fn geodata_http_request(url: &url::Url) -> io::Result<String> {
    let host = url
        .host_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing geodata url host"))?;
    let mut path = url.path().to_owned();
    if path.is_empty() {
        path = "/".to_owned();
    }
    if let Some(query) = url.query() {
        path.push('?');
        path.push_str(query);
    }
    let host_header = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    };
    Ok(format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: dae/{}\r\nAccept: application/octet-stream, */*\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    ))
}

pub fn geodata_http_response_limit() -> io::Result<usize> {
    GEODATA_HTTP_HEADER_LIMIT
        .checked_add(GEODATA_HTTP_BODY_LIMIT)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "geodata response limit overflow",
            )
        })
}

pub fn read_geodata_http_response<R: Read>(reader: &mut R) -> io::Result<Vec<u8>> {
    let response_limit = geodata_http_response_limit()?;
    let mut response = Vec::new();
    let mut buffer = [0_u8; 8192];
    loop {
        let read = match reader.read(&mut buffer) {
            Ok(read) => read,
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof && !response.is_empty() => {
                break;
            }
            Err(err) => return Err(err),
        };
        if read == 0 {
            break;
        }
        let next_len = response.len().checked_add(read).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "geodata response size overflow")
        })?;
        if next_len > response_limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("geodata response exceeds {response_limit} bytes"),
            ));
        }
        response.extend_from_slice(&buffer[..read]);
    }
    Ok(response)
}

pub fn read_geodata_http_response_to_file<R: Read>(
    base_url: &url::Url,
    reader: &mut R,
    output_path: &Path,
) -> io::Result<GeodataHttpFileResult> {
    let (headers, initial_body) = read_geodata_http_headers(reader)?;
    geodata_http_body_to_file(base_url, &headers, initial_body, reader, output_path)
}

fn read_geodata_http_headers<R: Read>(reader: &mut R) -> io::Result<(String, Vec<u8>)> {
    let mut response = Vec::new();
    let mut buffer = [0_u8; 8192];
    loop {
        let read = match reader.read(&mut buffer) {
            Ok(read) => read,
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof && !response.is_empty() => {
                break;
            }
            Err(err) => return Err(err),
        };
        if read == 0 {
            break;
        }
        response.extend_from_slice(&buffer[..read]);
        let split = find_subsequence(&response, b"\r\n\r\n")
            .or_else(|| find_subsequence(&response, b"\n\n"));
        if let Some(split) = split {
            if split > GEODATA_HTTP_HEADER_LIMIT {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("geodata response headers exceed {GEODATA_HTTP_HEADER_LIMIT} bytes"),
                ));
            }
            let header_end = if response.get(split..split + 4) == Some(b"\r\n\r\n") {
                split + 4
            } else {
                split + 2
            };
            let headers = String::from_utf8_lossy(&response[..split]).into_owned();
            let initial_body = response[header_end..].to_vec();
            return Ok((headers, initial_body));
        }
        if response.len() > GEODATA_HTTP_HEADER_LIMIT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("geodata response headers exceed {GEODATA_HTTP_HEADER_LIMIT} bytes"),
            ));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "missing geodata http headers",
    ))
}

/// The proxy fetcher buffers a response before replaying it to disk. Track
/// the payload while it arrives, excluding headers, chunk framing and trailers.
pub type ProxyGeodataObserver = Box<dyn FnMut(&[u8]) + Send>;

pub fn proxy_geodata_download() -> ProxyGeodataObserver {
    let mut chunks = ChunkProgress::default();
    Box::new(move |response| {
        let prefix = &response[..response.len().min(GEODATA_HTTP_HEADER_LIMIT)];
        let Some(end) = find_subsequence(prefix, b"\r\n\r\n") else {
            return;
        };
        let Ok(headers) = std::str::from_utf8(&prefix[..end]) else {
            return;
        };
        if headers.split_whitespace().nth(1) != Some("200") {
            return;
        }
        let body = &response[end + 4..];
        let chunked = header_value(headers, "transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
        let (bytes, total) = if chunked {
            (chunks.payload_bytes(body), None)
        } else {
            (body.len(), geodata_content_length(headers).ok().flatten())
        };
        crate::report_geodata_progress("downloading", bytes as u64, total);
    })
}

#[derive(Default)]
struct ChunkProgress {
    offset: usize,
    complete: usize,
}

impl ChunkProgress {
    fn payload_bytes(&mut self, body: &[u8]) -> usize {
        while let Some(tail) = body.get(self.offset..) {
            let line = &tail[..tail.len().min(GEODATA_HTTP_HEADER_LIMIT)];
            let Some(end) = find_subsequence(line, b"\r\n") else {
                break;
            };
            let Some(size) = std::str::from_utf8(&line[..end])
                .ok()
                .and_then(|v| v.split(';').next())
                .and_then(|v| usize::from_str_radix(v.trim(), 16).ok())
            else {
                break;
            };
            if size == 0 {
                break;
            }
            let data = &tail[end + 2..];
            if data.len().saturating_sub(2) < size {
                return self.complete + data.len().min(size);
            }
            self.offset += end + size + 4;
            self.complete += size;
        }
        self.complete
    }
}

pub fn geodata_http_response_to_file_from_bytes(
    base_url: &url::Url,
    response: Vec<u8>,
    output_path: &Path,
) -> io::Result<GeodataHttpFileResult> {
    read_geodata_http_response_to_file(base_url, &mut io::Cursor::new(response), output_path)
}

pub fn geodata_http_body(
    base_url: &url::Url,
    mut response: Vec<u8>,
) -> io::Result<GeodataHttpResult> {
    let split = find_subsequence(&response, b"\r\n\r\n")
        .or_else(|| find_subsequence(&response, b"\n\n"))
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "missing geodata http headers")
        })?;
    if split > GEODATA_HTTP_HEADER_LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("geodata response headers exceed {GEODATA_HTTP_HEADER_LIMIT} bytes"),
        ));
    }
    let header_end = if response.get(split..split + 4) == Some(b"\r\n\r\n") {
        split + 4
    } else {
        split + 2
    };
    let headers = String::from_utf8_lossy(&response[..split]).into_owned();
    let status = headers
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(0);
    if (300..400).contains(&status) {
        let location = header_value(&headers, "location").ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("geodata fetch returned HTTP {status} without Location"),
            )
        })?;
        let next = geodata_redirect_url(base_url, location)?;
        return Ok(GeodataHttpResult::Redirect(next));
    }
    if !(200..300).contains(&status) {
        return Err(io::Error::other(format!(
            "geodata fetch returned HTTP {status}"
        )));
    }

    let body_len = response.len().saturating_sub(header_end);
    if body_len > GEODATA_HTTP_BODY_LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("geodata response body exceeds {GEODATA_HTTP_BODY_LIMIT} bytes"),
        ));
    }
    response.drain(..header_end);
    let mut body = response;
    if header_values(&headers, "transfer-encoding")
        .iter()
        .any(|value| {
            value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
        })
    {
        body = decode_geodata_chunked_body(&body)?;
    }
    Ok(GeodataHttpResult::Body(body))
}

fn geodata_http_body_to_file<R: Read>(
    base_url: &url::Url,
    headers: &str,
    initial_body: Vec<u8>,
    reader: &mut R,
    output_path: &Path,
) -> io::Result<GeodataHttpFileResult> {
    let status = headers
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(0);
    if (300..400).contains(&status) {
        let location = header_value(headers, "location").ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("geodata fetch returned HTTP {status} without Location"),
            )
        })?;
        let next = geodata_redirect_url(base_url, location)?;
        return Ok(GeodataHttpFileResult::Redirect(next));
    }
    if !(200..300).contains(&status) {
        return Err(io::Error::other(format!(
            "geodata fetch returned HTTP {status}"
        )));
    }

    let mut file = fs::File::create(output_path)?;
    let mut hasher = Sha256::new();
    let bytes = if header_values(headers, "transfer-encoding")
        .iter()
        .any(|value| {
            value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
        }) {
        crate::report_geodata_progress("downloading", 0, None);
        copy_chunked_body_to_file(reader, initial_body, &mut file, &mut hasher)?
    } else if let Some(content_length) = geodata_content_length(headers)? {
        crate::report_geodata_progress("downloading", 0, Some(content_length));
        copy_fixed_body_to_file(reader, initial_body, content_length, &mut file, &mut hasher)?
    } else {
        crate::report_geodata_progress("downloading", 0, None);
        copy_body_to_file_until_eof(reader, initial_body, &mut file, &mut hasher)?
    };
    file.sync_all()?;
    Ok(GeodataHttpFileResult::Body(GeodataFileDownload {
        bytes,
        sha256: hex_encode(&hasher.finalize()),
    }))
}

fn geodata_redirect_url(base_url: &url::Url, location: &str) -> io::Result<url::Url> {
    let next = base_url.join(location.trim()).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid geodata redirect location: {err}"),
        )
    })?;
    if base_url.scheme() == "https" && next.scheme() == "http" {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "geodata HTTPS to HTTP redirect downgrade is not allowed",
        ));
    }
    if !matches!(next.scheme(), "http" | "https") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported geodata redirect scheme: {}", next.scheme()),
        ));
    }
    Ok(next)
}

fn geodata_content_length(headers: &str) -> io::Result<Option<u64>> {
    let Some(value) = header_value(headers, "content-length") else {
        return Ok(None);
    };
    let value = value.trim().parse::<u64>().map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid geodata content-length: {err}"),
        )
    })?;
    if value > GEODATA_HTTP_BODY_LIMIT as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("geodata response body exceeds {GEODATA_HTTP_BODY_LIMIT} bytes"),
        ));
    }
    Ok(Some(value))
}

fn copy_body_to_file_until_eof<R: Read>(
    reader: &mut R,
    initial_body: Vec<u8>,
    file: &mut fs::File,
    hasher: &mut Sha256,
) -> io::Result<u64> {
    let mut written = 0_u64;
    write_geodata_body_part(file, hasher, &initial_body, &mut written)?;
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = match reader.read(&mut buffer) {
            Ok(read) => read,
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(err) => return Err(err),
        };
        if read == 0 {
            break;
        }
        write_geodata_body_part(file, hasher, &buffer[..read], &mut written)?;
    }
    Ok(written)
}

fn copy_fixed_body_to_file<R: Read>(
    reader: &mut R,
    initial_body: Vec<u8>,
    content_length: u64,
    file: &mut fs::File,
    hasher: &mut Sha256,
) -> io::Result<u64> {
    if initial_body.len() as u64 > content_length {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "geodata response body exceeded content-length",
        ));
    }
    let mut written = 0_u64;
    write_geodata_body_part(file, hasher, &initial_body, &mut written)?;
    let mut buffer = [0_u8; 64 * 1024];
    while written < content_length {
        let remaining = content_length - written;
        let read_limit = buffer.len().min(remaining as usize);
        let read = reader.read(&mut buffer[..read_limit])?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated geodata response body",
            ));
        }
        write_geodata_body_part(file, hasher, &buffer[..read], &mut written)?;
    }
    Ok(written)
}

fn copy_chunked_body_to_file<R: Read>(
    reader: &mut R,
    initial_body: Vec<u8>,
    file: &mut fs::File,
    hasher: &mut Sha256,
) -> io::Result<u64> {
    let chain = io::Cursor::new(initial_body).chain(reader);
    let mut reader = io::BufReader::new(chain);
    let mut written = 0_u64;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated geodata chunked body",
            ));
        }
        let size_text = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid geodata chunk size: {err}"),
            )
        })?;
        if size == 0 {
            break;
        }
        let mut remaining = size;
        let mut buffer = [0_u8; 64 * 1024];
        while remaining > 0 {
            let read_limit = buffer.len().min(remaining);
            let read = reader.read(&mut buffer[..read_limit])?;
            if read == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated geodata chunk",
                ));
            }
            write_geodata_body_part(file, hasher, &buffer[..read], &mut written)?;
            remaining -= read;
        }
        let mut crlf = [0_u8; 2];
        reader.read_exact(&mut crlf)?;
        if crlf != *b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "geodata chunk missing trailing CRLF",
            ));
        }
    }
    Ok(written)
}

fn write_geodata_body_part(
    file: &mut fs::File,
    hasher: &mut Sha256,
    data: &[u8],
    written: &mut u64,
) -> io::Result<()> {
    let next = written
        .checked_add(data.len() as u64)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "geodata body size overflow"))?;
    if next > GEODATA_HTTP_BODY_LIMIT as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("geodata response body exceeds {GEODATA_HTTP_BODY_LIMIT} bytes"),
        ));
    }
    file.write_all(data)?;
    sha2::Digest::update(hasher, data);
    *written = next;
    if next > 0 {
        crate::report_geodata_progress("downloading", next, None);
    }
    Ok(())
}

fn decode_geodata_chunked_body(body: &[u8]) -> io::Result<Vec<u8>> {
    let mut index = 0;
    let mut out = Vec::new();
    while index < body.len() {
        let Some(line_end) = find_subsequence(&body[index..], b"\r\n") else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid geodata chunked body",
            ));
        };
        let size_text = String::from_utf8_lossy(&body[index..index + line_end]);
        let size_text = size_text.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid geodata chunk size: {err}"),
            )
        })?;
        let next_len = out.len().checked_add(size).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "geodata chunked body size overflow",
            )
        })?;
        if next_len > GEODATA_HTTP_BODY_LIMIT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("decoded geodata body exceeds {GEODATA_HTTP_BODY_LIMIT} bytes"),
            ));
        }
        index += line_end + 2;
        if size == 0 {
            break;
        }
        if index + size > body.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated geodata chunked body",
            ));
        }
        out.extend_from_slice(&body[index..index + size]);
        let data_end = index + size;
        if body.get(data_end..data_end + 2) != Some(b"\r\n") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "geodata chunk missing trailing CRLF",
            ));
        }
        index = data_end + 2;
    }
    Ok(out)
}

fn header_value<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
    header_values(headers, name).into_iter().next()
}

fn header_values<'a>(headers: &'a str, name: &str) -> Vec<&'a str> {
    let mut values = Vec::new();
    for line in headers.lines().skip(1) {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case(name) {
            values.push(value.trim());
        }
    }
    values
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

#[cfg(test)]
#[path = "../tests/unit/http_wire.rs"]
mod tests;
