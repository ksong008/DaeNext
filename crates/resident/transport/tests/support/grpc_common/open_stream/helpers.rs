use super::*;

pub async fn open_grpc_h2_stream_on_io<T>(
    client: T,
    request: http::Request<()>,
    first_payload: &[u8],
) -> Result<
    (
        h2::SendStream<Bytes>,
        GrpcH2Response,
        tokio::task::JoinHandle<()>,
    ),
    String,
>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) =
        time::timeout(RESIDENT_CONNECT_TIMEOUT, h2::client::handshake(client))
            .await
            .map_err(|_| "gRPC HTTP/2 handshake timeout".to_owned())?
            .map_err(|err| format!("gRPC HTTP/2 client handshake: {err}"))?;
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });
    let (response, send_stream) = sender
        .send_request(request, false)
        .map_err(|err| format!("send gRPC HTTP/2 request headers: {err}"))?;
    let mut send_stream = send_stream;
    send_grpc_hunk(&mut send_stream, first_payload, false).await?;
    Ok((
        send_stream,
        GrpcH2Response::new(response, GrpcMode::Gun),
        connection_task,
    ))
}
