use super::*;

pub async fn exercise_juicity_udp_stream_session(
    binding: ResidentProxyBinding,
    registry: JuicityOwnerRegistryHandle,
    target: SocketAddr,
    payloads: &[&[u8]],
) -> Result<(u64, Vec<Vec<u8>>), String> {
    let exchange_binding = binding.clone();
    let mut session = JuicityQuicStreamPacketSession::new(binding, Some(registry));
    let mut responses = Vec::with_capacity(payloads.len());
    for payload in payloads {
        let response = session.exchange(&exchange_binding, target, payload).await?;
        if response.reply_forwarded {
            return Err(
                "Juicity stream write unexpectedly produced a synchronous reply".to_owned(),
            );
        }
    }
    for _ in payloads {
        let mut response = session
            .wait_response()
            .await?
            .ok_or_else(|| "Juicity stream response reader returned no frame".to_owned())?;
        let expectation = response.fixed_target_expectation(target);
        let payload = response
            .take_fixed_target_payload(expectation)
            .into_payload()
            .map_err(|validation| {
                format!("Juicity test response validation failed: {validation:?}")
            })?;
        responses.push(payload);
    }
    let owner_id = session
        .transport
        .as_ref()
        .map(JuicityTransportLease::physical_owner_id)
        .ok_or_else(|| "Juicity test session did not retain its transport lease".to_owned())?;
    session.shutdown().await;
    Ok((owner_id, responses))
}
