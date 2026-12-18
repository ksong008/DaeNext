use super::*;

pub(super) async fn wait_and_record_udp_session_response(
    key: &UdpSessionKey,
    context: &UdpSessionActorContext,
    executor: &mut Option<UdpSessionExecutor>,
    upstream: Option<&UdpSessionUpstream>,
    last_activity: &mut time::Instant,
) -> Result<(), String> {
    let (Some(executor), Some(upstream)) = (executor.as_mut(), upstream) else {
        return std::future::pending().await;
    };
    let exchange = match executor.wait_response().await {
        Ok(Some(exchange)) => exchange,
        Ok(None) => return Ok(()),
        Err(err) => {
            record_response_error(key, context, &upstream.proxy, &err, last_activity).await;
            return Err(format!("upstream-read-failed: {err}"));
        }
    };
    record_response(key, context, upstream, exchange, last_activity).await;
    drain_udp_session_responses(key, context, executor, upstream, last_activity)
        .await
        .map(|_| ())
}

pub(super) async fn drain_udp_session_responses(
    key: &UdpSessionKey,
    context: &UdpSessionActorContext,
    executor: &mut UdpSessionExecutor,
    upstream: &UdpSessionUpstream,
    last_activity: &mut time::Instant,
) -> Result<bool, String> {
    for _ in 0..16 {
        let exchange = match executor.poll_response().await {
            Ok(Some(exchange)) => exchange,
            Ok(None) => return Ok(false),
            Err(err) => {
                record_response_error(key, context, &upstream.proxy, &err, last_activity).await;
                return Err(format!("upstream-read-failed: {err}"));
            }
        };
        record_response(key, context, upstream, exchange, last_activity).await;
    }
    Ok(true)
}

async fn record_response(
    key: &UdpSessionKey,
    context: &UdpSessionActorContext,
    upstream: &UdpSessionUpstream,
    exchange: (ResidentEventKind, UdpExchangeResult),
    last_activity: &mut time::Instant,
) {
    let _work = ResidentUdpWorkGuard::new(
        Arc::clone(&context.metrics),
        ResidentUdpWorkStage::Processing,
    );
    let validated = record_udp_session_response_result(
        &upstream.proxy,
        key.peer(),
        key.original_destination(),
        &context.event_file,
        &context.event_lock,
        &context.metrics,
        &context.udp_reply,
        key,
        Ok(exchange),
        last_activity,
    )
    .await;
    upstream.record_validated_response(validated);
}

async fn record_response_error(
    key: &UdpSessionKey,
    context: &UdpSessionActorContext,
    proxy: &ResidentProxyBinding,
    error: &str,
    last_activity: &mut time::Instant,
) {
    let _work = ResidentUdpWorkGuard::new(
        Arc::clone(&context.metrics),
        ResidentUdpWorkStage::Processing,
    );
    record_udp_session_response_result(
        proxy,
        key.peer(),
        key.original_destination(),
        &context.event_file,
        &context.event_lock,
        &context.metrics,
        &context.udp_reply,
        key,
        Err(error.to_owned()),
        last_activity,
    )
    .await;
}
