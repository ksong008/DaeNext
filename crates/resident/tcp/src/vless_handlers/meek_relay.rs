use super::*;
use std::borrow::Cow;

pub async fn relay_tcp_over_vless_meek(
    inbound: &mut (impl AsyncRead + AsyncWrite + Unpin),
    binding: &ResidentProxyBinding,
    options: &MeekRoundTripOptions,
    first_payload: Vec<u8>,
    stop: SharedResidentStopSignal,
    metrics: &ResidentDataplaneMetrics,
) -> Result<DirectTcpRelayStats, String> {
    relay(
        inbound,
        first_payload,
        stop,
        metrics,
        RESIDENT_TCP_IDLE_TIMEOUT,
        HttpPoller { binding, options },
    )
    .await
}

trait Poller {
    fn poll(&mut self, body: &[u8]) -> impl Future<Output = Result<Vec<u8>, String>> + Send;
}

struct HttpPoller<'a> {
    binding: &'a ResidentProxyBinding,
    options: &'a MeekRoundTripOptions,
}

impl Poller for HttpPoller<'_> {
    async fn poll(&mut self, body: &[u8]) -> Result<Vec<u8>, String> {
        meek_round_trip_async(self.binding, self.options, body).await
    }
}

async fn relay(
    inbound: &mut (impl AsyncRead + AsyncWrite + Unpin),
    first_payload: Vec<u8>,
    stop: SharedResidentStopSignal,
    metrics: &ResidentDataplaneMetrics,
    idle: Duration,
    mut exchange: impl Poller,
) -> Result<DirectTcpRelayStats, String> {
    let mut stats = DirectTcpRelayStats::default();
    let mut listener = stop.listener();
    let mut stripper = VlessResponseStripper::default();
    let mut initial = Some(first_payload);
    let mut buffer = [0_u8; 16 * 1024];
    let mut write_closed = false;
    let mut draining = false;
    let mut empty_polls = 0_u32;
    let mut last_activity = time::Instant::now();

    let pump = async {
        loop {
            if last_activity.elapsed() >= idle {
                break;
            }
            let body: Cow<'_, [u8]> = if let Some(first) = initial.take() {
                Cow::Owned(first)
            } else if write_closed {
                // A local FIN only ends uploads. V2Fly can send the same empty
                // response between chunks and after the destination closes.
                if !draining {
                    let delay = match empty_polls {
                        0 | 1 => 10,
                        2 => 50,
                        3..=12 => 200,
                        _ => 1000,
                    };
                    time::sleep_until(
                        (time::Instant::now() + Duration::from_millis(delay))
                            .min(last_activity + idle),
                    )
                    .await;
                }
                Cow::Borrowed(&[])
            } else {
                let read = tokio::select! {
                    biased;
                    result = inbound.read(&mut buffer) => Some(result),
                    _ = async {
                        if !draining {
                            time::sleep_until((time::Instant::now() + Duration::from_millis(150)).min(last_activity + idle)).await;
                        }
                    } => None,
                };
                match read {
                    Some(Ok(0)) => {
                        write_closed = true;
                        Cow::Borrowed(&[])
                    }
                    Some(Ok(n)) => {
                        stats.client_to_direct += n;
                        metrics.add_upload(n);
                        last_activity = time::Instant::now();
                        Cow::Borrowed(&buffer[..n])
                    }
                    Some(Err(err)) => {
                        return Err(format!("read inbound TCP for Meek relay: {err}"));
                    }
                    None => Cow::Borrowed(&[]),
                }
            };

            let deadline = last_activity + idle;
            if time::Instant::now() >= deadline {
                break;
            }
            let Ok(response) = time::timeout_at(deadline, exchange.poll(&body)).await else {
                break;
            };
            let response = response?;
            let payload = stripper.consume(&response)?;
            draining = !response.is_empty();
            if write_closed {
                empty_polls = if draining {
                    0
                } else {
                    empty_polls.saturating_add(1)
                };
            }
            if !payload.is_empty() {
                let Ok(written) = time::timeout(idle, inbound.write_all(&payload)).await else {
                    break;
                };
                written.map_err(|err| format!("write Meek response payload to client: {err}"))?;
                stats.direct_to_client += payload.len();
                metrics.add_download(payload.len());
                last_activity = time::Instant::now();
            }
        }
        Ok::<(), String>(())
    };
    tokio::select! {
        biased;
        _ = listener.cancelled() => {},
        result = pump => result?,
    }
    Ok(stats)
}
