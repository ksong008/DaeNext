use super::*;

pub(super) async fn read_meek_http_response_body_async<R>(
    client: &mut R,
    deadline: dae_runtime_control::AbsoluteDeadline,
    resources: MeekTransportResourceProfile,
) -> Result<Vec<u8>, String>
where
    R: AsyncRead + Unpin,
{
    read_meek_http_response_async(client, deadline, resources)
        .await
        .map(|response| response.body)
}
