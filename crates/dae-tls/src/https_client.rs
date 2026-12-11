use std::io;

#[cfg(not(feature = "experiment-rustls-tcp"))]
pub fn connect_https_sync<S: io::Read + io::Write>(
    name: &str,
    stream: S,
) -> io::Result<boring::ssl::SslStream<S>> {
    let config = crate::build_boring_tls_context(crate::BoringTlsVerification::SystemRoots)?;
    crate::connect_boring_tls_sync(&config, name, stream)
}

#[cfg(not(feature = "experiment-rustls-tcp"))]
pub async fn connect_https_async<S>(name: &str, stream: S) -> io::Result<tokio_boring::SslStream<S>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let config = crate::build_boring_tls_context(crate::BoringTlsVerification::SystemRoots)?;
    crate::connect_boring_tls_async(&config, name, stream).await
}

#[cfg(feature = "experiment-rustls-tcp")]
fn client_config(
    name: &str,
) -> io::Result<(
    std::sync::Arc<rustls::ClientConfig>,
    rustls::pki_types::ServerName<'static>,
)> {
    use std::sync::Arc;

    let name = rustls::pki_types::ServerName::try_from(name.to_owned())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let snapshot = crate::system_ca_snapshot()
        .map_err(|error| io::Error::other(format!("load system CA bundle: {error}")))?;
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(io::Error::other)?
    .with_root_certificates(snapshot.rustls_roots().clone())
    .with_no_client_auth();
    Ok((Arc::new(config), name))
}

#[cfg(feature = "experiment-rustls-tcp")]
pub fn connect_https_sync<S: io::Read + io::Write>(
    name: &str,
    mut stream: S,
) -> io::Result<rustls::StreamOwned<rustls::ClientConnection, S>> {
    let (config, name) = client_config(name)?;
    let mut tls = rustls::ClientConnection::new(config, name).map_err(io::Error::other)?;
    tls.complete_io(&mut stream)
        .map_err(crate::TlsClientError::from_rustls)?;
    Ok(rustls::StreamOwned::new(tls, stream))
}

#[cfg(feature = "experiment-rustls-tcp")]
pub async fn connect_https_async<S>(
    name: &str,
    stream: S,
) -> io::Result<tokio_rustls::client::TlsStream<S>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (config, name) = client_config(name)?;
    tokio_rustls::TlsConnector::from(config)
        .connect(name, stream)
        .await
        .map_err(crate::TlsClientError::from_rustls)
}
