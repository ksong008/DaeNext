use super::*;

pub struct AnyTlsUdpTestExchange {
    pub payload: Vec<u8>,
    pub sid: u32,
    pub physical_instance_id: u64,
    pub reused: bool,
}

pub async fn exercise_anytls_udp_stream_session(
    binding: ResidentProxyBinding,
    owner_registry: AnyTlsOwnerRegistryHandle,
    original_dst: SocketAddr,
    payload: &[u8],
    deadline: dae_runtime_control::AbsoluteDeadline,
) -> Result<AnyTlsUdpTestExchange, String> {
    let proxy = Arc::clone(binding.shared_plan());
    let mut session = AnyTlsPacketStreamSession::new(binding, Some(owner_registry));
    session.set_owner_deadline(deadline);
    let mut response = session.exchange(&proxy, original_dst, payload).await?;
    if !response.reply_forwarded {
        response = session
            .wait_response()
            .await?
            .ok_or_else(|| "AnyTLS UDP test session returned no response".to_owned())?;
    }
    let expectation = response.fixed_target_expectation(original_dst);
    let payload = response
        .take_fixed_target_payload(expectation)
        .into_payload()
        .map_err(|reason| format!("AnyTLS UDP test fixed-target rejection: {}", reason.label()))?;
    let logical = session
        .logical
        .as_ref()
        .ok_or_else(|| "AnyTLS UDP test logical lease is unavailable".to_owned())?;
    let report = AnyTlsUdpTestExchange {
        payload,
        sid: logical.inspect(|io| io.sid())?,
        physical_instance_id: logical.inspect(|io| io.physical_instance_id())?,
        reused: logical.inspect(|io| io.reused())?,
    };
    session.shutdown().await;
    Ok(report)
}
