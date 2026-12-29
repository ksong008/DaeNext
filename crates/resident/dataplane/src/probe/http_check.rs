use std::time::Duration;

use ::tls::{BoringTlsVerification, build_boring_tls_context, connect_boring_tls_async};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ResidentTcpProbeHttpStage {
    Security,
    Write,
    Read,
}

#[derive(Debug)]
pub(crate) struct ResidentTcpProbeHttpError {
    pub(crate) stage: ResidentTcpProbeHttpStage,
    pub(crate) detail: String,
    pub(crate) timed_out: bool,
}

impl ResidentTcpProbeHttpError {
    fn deadline(stage: ResidentTcpProbeHttpStage, detail: impl Into<String>) -> Self {
        Self {
            stage,
            detail: detail.into(),
            timed_out: true,
        }
    }
    fn new(stage: ResidentTcpProbeHttpStage, detail: impl Into<String>) -> Self {
        Self {
            stage,
            timed_out: false,
            detail: detail.into(),
        }
    }
}

pub(crate) fn resident_tcp_probe_http_request(method: &str, path: &str, host: &str) -> Vec<u8> {
    let method = if method == "GET" { "GET" } else { "HEAD" };
    let path = if path.is_empty() { "/" } else { path };
    format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: dae-rust-resident-check\r\nConnection: close\r\n\r\n"
    )
    .into_bytes()
}

pub(crate) async fn read_resident_tcp_probe_https_response_over_stream_async<S>(
    stream: S,
    host: &str,
    path: &str,
    method: &str,
    expected: &[u16],
    deadline: runtime_control::AbsoluteDeadline,
) -> Result<(), ResidentTcpProbeHttpError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let context = build_boring_tls_context(BoringTlsVerification::SystemRoots).map_err(|err| {
        ResidentTcpProbeHttpError::new(
            ResidentTcpProbeHttpStage::Security,
            format!("resident TCP probe create BoringSSL context: {err}"),
        )
    })?;
    let mut tls = time::timeout(
        resident_http_probe_remaining(deadline, ResidentTcpProbeHttpStage::Security)?,
        connect_boring_tls_async(&context, host, stream),
    )
    .await
    .map_err(|_| {
        ResidentTcpProbeHttpError::deadline(
            ResidentTcpProbeHttpStage::Security,
            "resident TCP probe HTTPS handshake timeout",
        )
    })?
    .map_err(|err| {
        ResidentTcpProbeHttpError::new(
            ResidentTcpProbeHttpStage::Security,
            format!("resident TCP probe create BoringSSL HTTPS client: {err}"),
        )
    })?;
    exchange_resident_tcp_probe_https(&mut tls, host, path, method, expected, deadline).await
}

async fn exchange_resident_tcp_probe_https<S>(
    tls: &mut S,
    host: &str,
    path: &str,
    method: &str,
    expected: &[u16],
    deadline: runtime_control::AbsoluteDeadline,
) -> Result<(), ResidentTcpProbeHttpError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request = resident_tcp_probe_http_request(method, path, host);
    time::timeout(
        resident_http_probe_remaining(deadline, ResidentTcpProbeHttpStage::Write)?,
        tls.write_all(&request),
    )
    .await
    .map_err(|_| {
        ResidentTcpProbeHttpError::deadline(
            ResidentTcpProbeHttpStage::Write,
            "write resident HTTPS probe request: timeout",
        )
    })?
    .map_err(|err| {
        ResidentTcpProbeHttpError::new(
            ResidentTcpProbeHttpStage::Write,
            format!("write resident HTTPS probe request: {err}"),
        )
    })?;
    time::timeout(
        resident_http_probe_remaining(deadline, ResidentTcpProbeHttpStage::Write)?,
        tls.flush(),
    )
    .await
    .map_err(|_| {
        ResidentTcpProbeHttpError::deadline(
            ResidentTcpProbeHttpStage::Write,
            "flush resident HTTPS probe request: timeout",
        )
    })?
    .map_err(|err| {
        ResidentTcpProbeHttpError::new(
            ResidentTcpProbeHttpStage::Write,
            format!("flush resident HTTPS probe request: {err}"),
        )
    })?;
    read_resident_tcp_probe_response_async(tls, path, expected, deadline).await
}

pub(crate) async fn read_resident_tcp_probe_response_async<S>(
    stream: &mut S,
    path: &str,
    expected: &[u16],
    deadline: runtime_control::AbsoluteDeadline,
) -> Result<(), ResidentTcpProbeHttpError>
where
    S: AsyncRead + Unpin + ?Sized,
{
    let mut response = Vec::new();
    let mut buf = [0_u8; 256];
    while response.len() < 8192 {
        let read = time::timeout(
            resident_http_probe_remaining(deadline, ResidentTcpProbeHttpStage::Read)?,
            stream.read(&mut buf),
        )
        .await
        .map_err(|_| {
            ResidentTcpProbeHttpError::deadline(
                ResidentTcpProbeHttpStage::Read,
                "read resident TCP probe response: timeout",
            )
        })?
        .map_err(|err| {
            ResidentTcpProbeHttpError::new(
                ResidentTcpProbeHttpStage::Read,
                format!("read resident TCP probe response: {err}"),
            )
        })?;
        if read == 0 {
            break;
        }
        response.extend_from_slice(&buf[..read]);
        if response.windows(2).any(|window| window == b"\r\n") && response.len() >= 12 {
            break;
        }
    }
    if response.is_empty() {
        return Err(ResidentTcpProbeHttpError::new(
            ResidentTcpProbeHttpStage::Read,
            "resident TCP probe got empty response",
        ));
    }
    let text = String::from_utf8_lossy(&response);
    let mut fields = text.split_whitespace();
    let version = fields.next().unwrap_or("");
    let status = fields
        .next()
        .and_then(|status| status.parse::<u16>().ok())
        .ok_or_else(|| {
            ResidentTcpProbeHttpError::new(
                ResidentTcpProbeHttpStage::Read,
                format!("resident TCP probe bad HTTP response: {text:?}"),
            )
        })?;
    if !version.starts_with("HTTP/") {
        return Err(ResidentTcpProbeHttpError::new(
            ResidentTcpProbeHttpStage::Read,
            format!("resident TCP probe non-HTTP response: {text:?}"),
        ));
    }
    if probe_status_matches(path, status, expected) {
        Ok(())
    } else {
        Err(ResidentTcpProbeHttpError::new(
            ResidentTcpProbeHttpStage::Read,
            format!("resident TCP probe bad HTTP status: {status}"),
        ))
    }
}

fn resident_http_probe_remaining(
    deadline: runtime_control::AbsoluteDeadline,
    stage: ResidentTcpProbeHttpStage,
) -> Result<Duration, ResidentTcpProbeHttpError> {
    deadline
        .remaining_at(std::time::Instant::now())
        .filter(|remaining| !remaining.is_zero())
        .ok_or_else(|| ResidentTcpProbeHttpError::deadline(stage, "deadline elapsed"))
}

#[cfg(test)]
pub(crate) fn resident_tcp_probe_status_ok(path: &str, status: u16) -> bool {
    probe_status_matches(path, status, &[])
}

fn probe_status_matches(path: &str, status: u16, expected: &[u16]) -> bool {
    let path = path.split_once('?').map_or(path, |(p, _)| p);
    if let Some(page) = path.rsplit('/').next()
        && let Some(code) = page.strip_prefix("generate_")
        && let Ok(code) = code.parse::<u16>()
    {
        return code == status;
    }
    if expected.is_empty() {
        (200..300).contains(&status)
    } else {
        expected.contains(&status)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/probe/http_check.rs"]
mod tests;
