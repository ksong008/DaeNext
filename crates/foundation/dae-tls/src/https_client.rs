use std::io;

fn client_config(
    name: &str,
) -> io::Result<(
    std::sync::Arc<rustls::ClientConfig>,
    rustls::pki_types::ServerName<'static>,
)> {
    let name = rustls::pki_types::ServerName::try_from(name.to_owned())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let snapshot = crate::system_ca_snapshot()
        .map_err(|error| io::Error::other(format!("load system CA bundle: {error}")))?;
    Ok((
        snapshot.https_client_config().map_err(io::Error::other)?,
        name,
    ))
}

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
