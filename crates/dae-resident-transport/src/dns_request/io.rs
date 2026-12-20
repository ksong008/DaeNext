use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::{
    ProxyDnsRequestContext, ProxyDnsRequestError, ProxyDnsRequestFailure, ProxyDnsRequestStage,
};

pub async fn exchange_proxy_dns_framed_stream<S>(
    stream: &mut S,
    payload: &[u8],
    response_limit: usize,
    context: ProxyDnsRequestContext,
) -> Result<Vec<u8>, ProxyDnsRequestError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let len = u16::try_from(payload.len()).map_err(|_| {
        ProxyDnsRequestError::new(
            ProxyDnsRequestStage::Send,
            ProxyDnsRequestFailure::Capacity,
            format!("DNS request exceeds TCP frame limit: {}", payload.len()),
        )
    })?;
    context
        .run(
            ProxyDnsRequestStage::Send,
            ProxyDnsRequestFailure::Network,
            write_proxy_dns_framed_request(stream, len, payload),
        )
        .await?;

    context
        .run_typed(
            ProxyDnsRequestStage::Read,
            read_proxy_dns_framed_response(stream, response_limit),
        )
        .await
}

async fn write_proxy_dns_framed_request<S>(
    stream: &mut S,
    length: u16,
    payload: &[u8],
) -> std::io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    stream.write_all(&length.to_be_bytes()).await?;
    stream.write_all(payload).await?;
    stream.flush().await
}

async fn read_proxy_dns_framed_response<S>(
    stream: &mut S,
    response_limit: usize,
) -> Result<Vec<u8>, ProxyDnsRequestError>
where
    S: AsyncRead + Unpin,
{
    let mut length = [0_u8; 2];
    stream.read_exact(&mut length).await.map_err(|error| {
        ProxyDnsRequestError::new(
            ProxyDnsRequestStage::Read,
            ProxyDnsRequestFailure::Network,
            error.to_string(),
        )
    })?;
    let length = u16::from_be_bytes(length) as usize;
    if length > response_limit {
        return Err(ProxyDnsRequestError::new(
            ProxyDnsRequestStage::Read,
            ProxyDnsRequestFailure::Capacity,
            format!("proxy DNS TCP response length {length} exceeds {response_limit}"),
        ));
    }
    let mut response = vec![0_u8; length];
    stream.read_exact(&mut response).await.map_err(|error| {
        ProxyDnsRequestError::new(
            ProxyDnsRequestStage::Read,
            ProxyDnsRequestFailure::Network,
            error.to_string(),
        )
    })?;
    Ok(response)
}

#[cfg(test)]
#[path = "../../tests/unit/dns_request/io/tests.rs"]
mod tests;
