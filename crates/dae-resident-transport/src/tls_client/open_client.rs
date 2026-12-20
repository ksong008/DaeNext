use super::*;

pub async fn open_async_resident_tls_client_with_binding(
    binding: &ResidentProxyBinding,
    mptcp: bool,
) -> Result<AsyncResidentTlsClient, String> {
    let tcp = open_proxy_tcp_stream_with_binding(binding, mptcp).await?;
    if binding.plan().ech.is_some() {
        return open_async_ech_resident_tls_client_with_binding(binding, mptcp, tcp).await;
    }
    let retry_dial = binding
        .plan()
        .chain_parent
        .is_none()
        .then_some((binding.effective_socket_mark(), mptcp));
    open_async_resident_tls_client_over_stream(binding.plan(), tcp, retry_dial).await
}

pub async fn open_async_vless_tls_client_with_flow_at_candidates(
    proxy: &ResidentProxyPlan,
    candidates: &[SocketAddr],
    mark: u32,
    mptcp: bool,
) -> Result<AsyncVlessTlsClient, String> {
    if proxy.chain_parent.is_some() {
        return Err(
            "xHTTP shared transport parent chains are rejected by the typed chain contract"
                .to_owned(),
        );
    }
    let tcp = open_proxy_tcp_stream_at_candidates(proxy, candidates, mark, mptcp).await?;
    if proxy.ech.is_some() {
        return open_async_ech_resident_tls_client_at_candidates(
            proxy, candidates, mark, mptcp, tcp,
        )
        .await;
    }
    open_async_resident_tls_client_over_stream(proxy, tcp, Some((mark, mptcp))).await
}

async fn open_async_resident_tls_client_over_stream(
    proxy: &ResidentProxyPlan,
    tcp: TokioTcpStream,
    retry_dial: Option<(u32, bool)>,
) -> Result<AsyncResidentTlsClient, String> {
    let selection = ResidentTlsFactorySelection::from_proxy(proxy)?;
    let policy = &selection.policy;
    if reality_rustls::supports(proxy, policy) {
        return reality_rustls::open(proxy, policy, tcp).await;
    }
    if rustls_tcp::supports_proxy(proxy, policy) {
        return rustls_tcp::open_proxy(proxy, policy, tcp, retry_dial).await;
    }
    Err(format!(
        "Craftls cannot open the requested TLS underlay for {}",
        proxy.protocol
    ))
}

pub async fn open_async_xhttp_endpoint_tls_client(
    endpoint: &ResidentXhttpEndpointPlan,
    mark: u32,
    mptcp: bool,
) -> Result<AsyncResidentTlsClient, String> {
    let tcp = open_xhttp_endpoint_tcp_stream_async(endpoint, mark, mptcp).await?;
    if endpoint.ech.is_some() {
        return open_async_ech_xhttp_client(endpoint, mark, mptcp, tcp).await;
    }
    open_async_xhttp_endpoint_tls_client_over_stream(endpoint, tcp, (mark, mptcp)).await
}

pub async fn open_async_xhttp_endpoint_tls_client_at_candidates(
    endpoint: &ResidentXhttpEndpointPlan,
    candidates: &[SocketAddr],
    mark: u32,
    mptcp: bool,
) -> Result<AsyncResidentTlsClient, String> {
    let tcp =
        open_xhttp_endpoint_tcp_stream_at_candidates(endpoint, candidates, mark, mptcp).await?;
    if endpoint.ech.is_some() {
        return open_async_ech_xhttp_client_at_candidates(endpoint, candidates, mark, mptcp, tcp)
            .await;
    }
    open_async_xhttp_endpoint_tls_client_over_stream(endpoint, tcp, (mark, mptcp)).await
}

async fn open_async_xhttp_endpoint_tls_client_over_stream(
    endpoint: &ResidentXhttpEndpointPlan,
    tcp: TokioTcpStream,
    retry_dial: (u32, bool),
) -> Result<AsyncResidentTlsClient, String> {
    let selection = ResidentTlsFactorySelection::from_xhttp_endpoint(endpoint)?;
    if reality_rustls::supports_xhttp_endpoint(endpoint, &selection.policy) {
        return reality_rustls::open_xhttp_endpoint(endpoint, &selection.policy, tcp).await;
    }
    if rustls_tcp::supports_xhttp_endpoint(endpoint, &selection.policy) {
        return rustls_tcp::open_xhttp_endpoint(endpoint, &selection.policy, tcp, retry_dial).await;
    }
    Err("Craftls cannot open the requested xHTTP TLS underlay".to_owned())
}

#[cfg(test)]
pub(crate) async fn open_proxy_tcp_stream_async(
    proxy: &ResidentProxyPlan,
) -> Result<TokioTcpStream, String> {
    open_proxy_tcp_stream_async_with_flow(proxy, proxy.mark, proxy.mptcp).await
}

#[cfg(test)]
pub(crate) async fn open_proxy_tcp_stream_async_with_flow(
    proxy: &ResidentProxyPlan,
    mark: u32,
    mptcp: bool,
) -> Result<TokioTcpStream, String> {
    if let Some(parent) = proxy.chain_parent.as_deref() {
        return open_proxy_tcp_stream_through_configured_parent_async(proxy, parent).await;
    }
    let protocol = &proxy.protocol;
    let target = authority_from_host_port(proxy.server_host.as_str(), proxy.server_port);
    let connected = open_direct_tcp_connection_async(target.clone(), mark, mptcp)
        .await
        .map_err(|err| format!("connect {protocol} server {target}: {err}"))?;
    connected
        .stream
        .set_read_timeout(None)
        .map_err(|err| format!("clear {protocol} TCP read timeout: {err}"))?;
    connected
        .stream
        .set_write_timeout(None)
        .map_err(|err| format!("clear {protocol} TCP write timeout: {err}"))?;
    TokioTcpStream::from_std(connected.stream)
        .map_err(|err| format!("adopt async proxy TCP stream: {err}"))
}

pub async fn open_proxy_tcp_stream_with_binding(
    binding: &ResidentProxyBinding,
    mptcp: bool,
) -> Result<TokioTcpStream, String> {
    let proxy = binding.plan();
    if proxy.chain_parent.is_some() {
        return open_proxy_tcp_stream_through_parent_async(binding).await;
    }
    let protocol = &proxy.protocol;
    let target = authority_from_host_port(proxy.server_host.as_str(), proxy.server_port);
    let connected =
        open_direct_tcp_connection_async(target.clone(), binding.effective_socket_mark(), mptcp)
            .await
            .map_err(|err| format!("connect {protocol} server {target}: {err}"))?;
    connected
        .stream
        .set_read_timeout(None)
        .map_err(|err| format!("clear {protocol} TCP read timeout: {err}"))?;
    connected
        .stream
        .set_write_timeout(None)
        .map_err(|err| format!("clear {protocol} TCP write timeout: {err}"))?;
    TokioTcpStream::from_std(connected.stream)
        .map_err(|err| format!("adopt async proxy TCP stream: {err}"))
}

pub(crate) async fn open_xhttp_endpoint_tcp_stream_async(
    endpoint: &ResidentXhttpEndpointPlan,
    mark: u32,
    mptcp: bool,
) -> Result<TokioTcpStream, String> {
    let target = format!("{}:{}", endpoint.server_host, endpoint.server_port);
    let connected = open_direct_tcp_connection_async(target.clone(), mark, mptcp)
        .await
        .map_err(|err| format!("connect xHTTP endpoint {target}: {err}"))?;
    connected
        .stream
        .set_read_timeout(None)
        .map_err(|err| format!("clear xHTTP endpoint TCP read timeout: {err}"))?;
    connected
        .stream
        .set_write_timeout(None)
        .map_err(|err| format!("clear xHTTP endpoint TCP write timeout: {err}"))?;
    TokioTcpStream::from_std(connected.stream)
        .map_err(|err| format!("adopt async xHTTP endpoint TCP stream: {err}"))
}

async fn open_proxy_tcp_stream_at_candidates(
    proxy: &ResidentProxyPlan,
    candidates: &[SocketAddr],
    mark: u32,
    mptcp: bool,
) -> Result<TokioTcpStream, String> {
    let protocol = proxy.protocol;
    let connected = open_direct_tcp_connection_at_candidates(
        candidates,
        mark,
        mptcp,
        &format!("connect resolved {protocol} server"),
    )
    .await?;
    adopt_direct_tcp_connection(
        connected,
        &format!("clear {protocol} TCP read timeout"),
        &format!("clear {protocol} TCP write timeout"),
        "adopt async proxy TCP stream",
    )
}

async fn open_xhttp_endpoint_tcp_stream_at_candidates(
    _endpoint: &ResidentXhttpEndpointPlan,
    candidates: &[SocketAddr],
    mark: u32,
    mptcp: bool,
) -> Result<TokioTcpStream, String> {
    let connected = open_direct_tcp_connection_at_candidates(
        candidates,
        mark,
        mptcp,
        "connect resolved xHTTP endpoint",
    )
    .await?;
    adopt_direct_tcp_connection(
        connected,
        "clear xHTTP endpoint TCP read timeout",
        "clear xHTTP endpoint TCP write timeout",
        "adopt async xHTTP endpoint TCP stream",
    )
}

async fn open_direct_tcp_connection_at_candidates(
    candidates: &[SocketAddr],
    mark: u32,
    mptcp: bool,
    context: &str,
) -> Result<DirectTcpConnection, String> {
    let (_, connected) = try_tcp_socket_addr_candidates(
        candidates,
        context,
        TcpCandidateRacePolicy::new(
            RESIDENT_TCP_CANDIDATE_ATTEMPT_DELAY,
            RESIDENT_CONNECT_TIMEOUT,
            RESIDENT_TCP_CANDIDATE_MAX_IN_FLIGHT,
        ),
        |candidate| open_direct_tcp_connection_async(candidate.to_string(), mark, mptcp),
    )
    .await
    .map_err(|err| err.to_string())?;
    Ok(connected)
}

fn adopt_direct_tcp_connection(
    connected: DirectTcpConnection,
    read_context: &str,
    write_context: &str,
    adopt_context: &str,
) -> Result<TokioTcpStream, String> {
    connected
        .stream
        .set_read_timeout(None)
        .map_err(|err| format!("{read_context}: {err}"))?;
    connected
        .stream
        .set_write_timeout(None)
        .map_err(|err| format!("{write_context}: {err}"))?;
    TokioTcpStream::from_std(connected.stream).map_err(|err| format!("{adopt_context}: {err}"))
}

#[derive(Debug)]
pub(super) enum ResidentEchHandshakeError {
    Rejected(Vec<u8>),
    Failed(String),
}

async fn open_async_ech_resident_tls_client_with_binding(
    binding: &ResidentProxyBinding,
    mptcp: bool,
    initial_tcp: TokioTcpStream,
) -> Result<AsyncResidentTlsClient, String> {
    let proxy = binding.plan();
    let initial = proxy
        .ech
        .as_ref()
        .ok_or_else(|| "resident ECH plan missing config list".to_owned())?;
    match open_async_ech_resident_tls_attempt(proxy, initial_tcp, initial.config_list_bytes()).await
    {
        Ok(client) => Ok(client),
        Err(ResidentEchHandshakeError::Rejected(retry)) => {
            let retry = validated_ech_retry_config(retry)?;
            let tcp = open_proxy_tcp_stream_with_binding(binding, mptcp).await?;
            finish_ech_resident_retry(proxy, tcp, &retry).await
        }
        Err(ResidentEchHandshakeError::Failed(error)) => Err(error),
    }
}

async fn open_async_ech_resident_tls_client_at_candidates(
    proxy: &ResidentProxyPlan,
    candidates: &[SocketAddr],
    mark: u32,
    mptcp: bool,
    initial_tcp: TokioTcpStream,
) -> Result<AsyncResidentTlsClient, String> {
    let initial = proxy
        .ech
        .as_ref()
        .ok_or_else(|| "resident ECH plan missing config list".to_owned())?;
    match open_async_ech_resident_tls_attempt(proxy, initial_tcp, initial.config_list_bytes()).await
    {
        Ok(client) => Ok(client),
        Err(ResidentEchHandshakeError::Rejected(retry)) => {
            let retry = validated_ech_retry_config(retry)?;
            let tcp = open_proxy_tcp_stream_at_candidates(proxy, candidates, mark, mptcp).await?;
            finish_ech_resident_retry(proxy, tcp, &retry).await
        }
        Err(ResidentEchHandshakeError::Failed(error)) => Err(error),
    }
}

async fn finish_ech_resident_retry(
    proxy: &ResidentProxyPlan,
    tcp: TokioTcpStream,
    retry: &EchConfigList,
) -> Result<AsyncResidentTlsClient, String> {
    finish_ech_retry_result(
        open_async_ech_resident_tls_attempt(proxy, tcp, retry.bytes()).await,
        "VLESS",
    )
}

async fn open_async_ech_resident_tls_attempt(
    proxy: &ResidentProxyPlan,
    tcp: TokioTcpStream,
    ech_config_list: &[u8],
) -> Result<AsyncResidentTlsClient, ResidentEchHandshakeError> {
    let policy = ResidentTlsPolicy::from_proxy(proxy);
    if proxy.execution_plan().security.is_standard_tls_stream()
        && rustls_tcp::supports_ech(&policy, proxy.utls_fingerprint.as_ref())
    {
        let tcp = if proxy.execution_plan().protocol == ResidentProtocolShape::VlessVision
            && proxy.vless_encryption().ok().flatten().is_none()
        {
            AsyncResidentTcpStream::new_vision(tcp, proxy.tls_fragment.clone())
        } else {
            AsyncResidentTcpStream::new(tcp, proxy.tls_fragment.clone())
        };
        return rustls_tcp::open_ech(
            &policy,
            tcp,
            ech_config_list,
            proxy.utls_fingerprint.as_ref(),
        )
        .await;
    }
    Err(ResidentEchHandshakeError::Failed(
        "Craftls cannot open the requested ECH underlay".to_owned(),
    ))
}

async fn open_async_ech_xhttp_client(
    endpoint: &ResidentXhttpEndpointPlan,
    mark: u32,
    mptcp: bool,
    initial_tcp: TokioTcpStream,
) -> Result<AsyncResidentTlsClient, String> {
    let initial = endpoint
        .ech
        .as_ref()
        .ok_or_else(|| "xHTTP ECH plan missing config list".to_owned())?;
    match open_async_ech_xhttp_attempt(endpoint, initial_tcp, initial.config_list_bytes()).await {
        Ok(client) => Ok(client),
        Err(ResidentEchHandshakeError::Rejected(retry)) => {
            let retry = validated_ech_retry_config(retry)?;
            let tcp = open_xhttp_endpoint_tcp_stream_async(endpoint, mark, mptcp).await?;
            finish_ech_xhttp_retry(endpoint, tcp, &retry).await
        }
        Err(ResidentEchHandshakeError::Failed(error)) => Err(error),
    }
}

async fn open_async_ech_xhttp_client_at_candidates(
    endpoint: &ResidentXhttpEndpointPlan,
    candidates: &[SocketAddr],
    mark: u32,
    mptcp: bool,
    initial_tcp: TokioTcpStream,
) -> Result<AsyncResidentTlsClient, String> {
    let initial = endpoint
        .ech
        .as_ref()
        .ok_or_else(|| "xHTTP ECH plan missing config list".to_owned())?;
    match open_async_ech_xhttp_attempt(endpoint, initial_tcp, initial.config_list_bytes()).await {
        Ok(client) => Ok(client),
        Err(ResidentEchHandshakeError::Rejected(retry)) => {
            let retry = validated_ech_retry_config(retry)?;
            let tcp =
                open_xhttp_endpoint_tcp_stream_at_candidates(endpoint, candidates, mark, mptcp)
                    .await?;
            finish_ech_xhttp_retry(endpoint, tcp, &retry).await
        }
        Err(ResidentEchHandshakeError::Failed(error)) => Err(error),
    }
}

async fn finish_ech_xhttp_retry(
    endpoint: &ResidentXhttpEndpointPlan,
    tcp: TokioTcpStream,
    retry: &EchConfigList,
) -> Result<AsyncResidentTlsClient, String> {
    finish_ech_retry_result(
        open_async_ech_xhttp_attempt(endpoint, tcp, retry.bytes()).await,
        "xHTTP",
    )
}

fn finish_ech_retry_result<T>(
    result: Result<T, ResidentEchHandshakeError>,
    label: &str,
) -> Result<T, String> {
    match result {
        Ok(client) => Ok(client),
        Err(ResidentEchHandshakeError::Rejected(_)) => Err(format!(
            "{label} ECH rejected after one authenticated retry"
        )),
        Err(ResidentEchHandshakeError::Failed(error)) => Err(error),
    }
}

async fn open_async_ech_xhttp_attempt(
    endpoint: &ResidentXhttpEndpointPlan,
    tcp: TokioTcpStream,
    ech_config_list: &[u8],
) -> Result<AsyncResidentTlsClient, ResidentEchHandshakeError> {
    let policy = ResidentTlsPolicy::from_xhttp_endpoint(endpoint);
    if !rustls_tcp::supports_ech(&policy, endpoint.utls_fingerprint.as_ref()) {
        return Err(ResidentEchHandshakeError::Failed(
            "Craftls cannot open the requested xHTTP ECH underlay".to_owned(),
        ));
    }
    rustls_tcp::open_ech(
        &policy,
        AsyncResidentTcpStream::new(tcp, endpoint.tls_fragment.clone()),
        ech_config_list,
        endpoint.utls_fingerprint.as_ref(),
    )
    .await
}

fn validated_ech_retry_config(bytes: Vec<u8>) -> Result<EchConfigList, String> {
    EchConfigList::from_bytes(bytes)
        .map_err(|err| format!("server returned invalid ECH retry config list: {err}"))
}

#[cfg(test)]
#[path = "../../tests/unit/tls_client/open_client/rustls_tests.rs"]
mod rustls_tests;
