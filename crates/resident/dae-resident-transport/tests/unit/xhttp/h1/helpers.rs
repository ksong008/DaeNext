use super::*;

pub(super) async fn begin_xhttp_h1_packet_up_request_on_client<T>(
    client: T,
    request: Vec<u8>,
) -> Result<XhttpPacketUpCompletion, String>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    send_on_connection(client, request, None).await
}
