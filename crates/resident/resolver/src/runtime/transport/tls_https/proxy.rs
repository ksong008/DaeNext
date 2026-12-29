//! Keep the TLS and proxy session alive for the lifetime of the H2 driver.
//! ALPN fallback consumes the very same tunnel, never a direct connection.
use super::*;
use crate::{ResidentDnsProxyTcpOpenRequest, ResidentDnsProxyTcpSession};
use ProxyDnsRequestFailure as Failure;
use ProxyDnsRequestStage as Stage;
use std::time::Duration;
use tokio::sync::watch;

const IDLE: Duration = Duration::from_secs(45);
const FAILED_DIAL_GRACE: Duration = Duration::from_millis(250);
type Tunnel = Box<dyn ResidentDnsProxyTcpSession>;

/// Only the final lease starts the idle timer. A cancelled stream also
/// drops its lease. Both expiry and admission use the same watch state.
pub(crate) struct ProxyActivity {
    streams: usize,
    idle_until: time::Instant,
}

impl ProxyActivity {
    fn active() -> Self {
        Self {
            streams: 1,
            idle_until: time::Instant::now(),
        }
    }
    fn expired(&self) -> bool {
        self.streams == 0 && time::Instant::now() >= self.idle_until
    }
    fn acquire(&mut self) -> bool {
        if self.expired() {
            return false;
        }
        self.streams += 1;
        true
    }
    fn release(&mut self) {
        self.streams -= 1;
        if self.streams == 0 {
            self.idle_until = time::Instant::now() + IDLE;
        }
    }
}

struct Lease(Arc<ResidentDnsH2Forwarder>);
impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(activity) = &self.0.activity {
            activity.send_modify(ProxyActivity::release);
        }
    }
}

enum Channel {
    H2(Lease, bool),
    Http1(Tunnel, ResidentDnsTlsStream),
}

impl ResidentDnsHttpsForwarder {
    pub(super) async fn exchange_proxy(
        &self,
        payload: &[u8],
        binding: &ResidentProxyBinding,
        transport: &dyn ResidentDnsProxyTcpTransport,
        context: ProxyDnsRequestContext,
    ) -> Result<Vec<u8>, ProxyDnsRequestError> {
        let _permit = context
            .run(
                Stage::OwnerAcquire,
                Failure::Capacity,
                self.h2_permits.acquire(),
            )
            .await?;
        let mut retried = false;
        loop {
            let channel = self.proxy_channel(binding, transport, context).await?;
            let (lease, reused) = match channel {
                Channel::H2(c, reused) => (c, reused),
                Channel::Http1(session, tls) => {
                    let result = exchange_http1(&self.upstream, tls, payload, context).await;
                    let cleanup = session.finish(context.deadline(), result.is_err()).await;
                    let response = result?;
                    cleanup.map_err(|e| {
                        ProxyDnsRequestError::new(Stage::Cleanup, Failure::Network, e)
                    })?;
                    return Ok(response);
                }
            };
            let connection = &lease.0;
            let mut sender = connection.sender.clone();
            let result =
                forward_dns_https_over_h2_async(&self.upstream, payload, &mut sender, context)
                    .await;
            let expired = result.is_err() && time::Instant::now() >= context.deadline();
            let timeouts = &connection.consecutive_timeouts;
            let stalled = if expired {
                timeouts.fetch_add(1, std::sync::atomic::Ordering::Relaxed) >= 2
            } else {
                timeouts.store(0, std::sync::atomic::Ordering::Relaxed);
                false
            };
            let error = match result {
                Ok(answer) => return Ok(answer),
                Err(error) => error,
            };
            if error.is_connection() || stalled {
                // Retire only this physical connection. Existing streams own Arc leases.
                let mut state = self.h2.lock().await;
                if state
                    .current
                    .as_ref()
                    .is_some_and(|c| Arc::ptr_eq(c, connection))
                {
                    state.current.take();
                }
                drop(state);
                if !expired && reused && !retried && !error.response_started {
                    context.ensure(Stage::Retry)?;
                    exchanges::retry()?;
                    retried = true;
                    continue;
                }
            }
            context.ensure(Stage::Read)?;
            return Err(ProxyDnsRequestError::new(
                Stage::Read,
                if error.is_connection() {
                    Failure::Network
                } else {
                    Failure::Protocol
                },
                error.to_string(),
            ));
        }
    }

    async fn proxy_channel(
        &self,
        binding: &ResidentProxyBinding,
        transport: &dyn ResidentDnsProxyTcpTransport,
        context: ProxyDnsRequestContext,
    ) -> Result<Channel, ProxyDnsRequestError> {
        if let Some(c) = self.reusable_proxy(context).await? {
            return Ok(Channel::H2(c, true));
        }
        let dial = time::timeout_at(context.deadline(), self.h2_open_lock.lock())
            .await
            .map_err(|_| ProxyDnsRequestError::deadline(Stage::OwnerAcquire))?;
        if let Some(c) = self.reusable_proxy(context).await? {
            return Ok(Channel::H2(c, true));
        }
        // Recheck after waiting for a cold dial. A known H1 peer can use
        // concurrent one-shot tunnels until the next ALPN probe.
        let h1 = self
            .h2
            .lock()
            .await
            .proxy_http1_until
            .is_some_and(|until| time::Instant::now() < until);
        let _dial = if h1 {
            drop(dial);
            None
        } else {
            Some(dial)
        };
        let result = self
            .negotiate_proxy(binding, transport, budget::handshake(context), h1)
            .await;
        if !h1 && matches!(result, Ok(Channel::Http1(..))) {
            self.h2.lock().await.proxy_http1_until = Some(time::Instant::now() + IDLE);
        }
        if !h1
            && let Err(err) = &result
            && !matches!(err.failure(), Failure::Cancelled | Failure::Deadline)
        {
            // Share a failed dial too, instead of making every waiter redial.
            self.h2.lock().await.proxy_dial_failure =
                Some((time::Instant::now() + FAILED_DIAL_GRACE, err.clone()));
        }
        result
    }

    async fn reusable_proxy(
        &self,
        context: ProxyDnsRequestContext,
    ) -> Result<Option<Lease>, ProxyDnsRequestError> {
        let mut state = time::timeout_at(context.deadline(), self.h2.lock())
            .await
            .map_err(|_| ProxyDnsRequestError::deadline(Stage::OwnerAcquire))?;
        if self.h2_permits.is_closed() {
            return Err(ProxyDnsRequestError::cancelled(Stage::OwnerAcquire));
        }
        let now = time::Instant::now();
        if let Some((until, err)) = &state.proxy_dial_failure
            && *until > now
        {
            return Err(err.clone());
        }
        state.proxy_dial_failure = None;
        if let Some(c) = &state.current
            && !c.driver_abort.is_finished()
            && let Some(activity) = &c.activity
            && !activity.is_closed()
            && activity.send_if_modified(ProxyActivity::acquire)
        {
            return Ok(Some(Lease(Arc::clone(c))));
        }
        state.current.take();
        state.reap();
        Ok(None)
    }

    async fn negotiate_proxy(
        &self,
        binding: &ResidentProxyBinding,
        transport: &dyn ResidentDnsProxyTcpTransport,
        context: ProxyDnsRequestContext,
        http1_only: bool,
    ) -> Result<Channel, ProxyDnsRequestError> {
        let alpn: &[&str] = if http1_only {
            &["http/1.1"]
        } else {
            &["h2", "http/1.1"]
        };
        let mut session = context
            .run_typed(
                Stage::Connect,
                transport.open(ResidentDnsProxyTcpOpenRequest {
                    binding: binding.clone(),
                    target: self.target.to_string(),
                    dial_ip: true,
                    sniff_payload: Vec::new(),
                    sniff_domain: self.upstream.target.host.clone(),
                    context,
                }),
            )
            .await?;
        let stream = session.take_stream().ok_or_else(|| {
            ProxyDnsRequestError::new(
                Stage::OwnerAcquire,
                Failure::Network,
                "missing proxy DoH stream",
            )
        })?;
        let tls = context
            .run(
                Stage::Authenticate,
                Failure::Network,
                open_dns_boring_tls_stream_async(&self.upstream, stream, alpn, context),
            )
            .await?;
        if self.h2_permits.is_closed() {
            return Err(ProxyDnsRequestError::cancelled(Stage::OwnerAcquire));
        }
        match tls.alpn_protocol().as_deref() {
            Some(b"h2") if !http1_only => {}
            None | Some(b"http/1.1") => return Ok(Channel::Http1(session, tls)),
            _ => {
                return Err(ProxyDnsRequestError::new(
                    Stage::Authenticate,
                    Failure::Protocol,
                    "unexpected proxy DoH ALPN",
                ));
            }
        }
        let (sender, driver) = context
            .run(
                Stage::Authenticate,
                Failure::Network,
                h2::client::handshake(tls),
            )
            .await?;
        let (tx, rx) = watch::channel(ProxyActivity::active());
        let c = self
            .install_driver(sender, drive(session, driver, rx), context, Some(tx))
            .await
            .map_err(|e| {
                ProxyDnsRequestError::new(Stage::OwnerAcquire, Failure::Cancelled, e.to_string())
            })?;
        Ok(Channel::H2(Lease(c), false))
    }
}

pub(super) async fn idle_or_closed(mut activity: watch::Receiver<ProxyActivity>) {
    loop {
        let idle = {
            let current = activity.borrow_and_update();
            if current.expired() {
                return;
            }
            (current.streams == 0).then_some(current.idle_until)
        };
        if let Some(until) = idle {
            tokio::select! {
                changed=activity.changed()=>if changed.is_err(){return;},
                _=time::sleep_until(until)=>{},
            }
        } else if activity.changed().await.is_err() {
            return;
        }
    }
}

async fn drive(
    session: Tunnel,
    driver: impl std::future::Future<Output = Result<(), h2::Error>>,
    activity: watch::Receiver<ProxyActivity>,
) -> Result<(), h2::Error> {
    let result = tokio::select! {
        result=driver=>result,
        _=idle_or_closed(activity)=>Ok(()),
    };
    let deadline = time::Instant::now() + RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE;
    let cleanup = time::timeout_at(deadline, session.finish(deadline, result.is_err())).await;
    result?;
    if !matches!(cleanup, Ok(Ok(_))) {
        return Err(h2::Reason::INTERNAL_ERROR.into());
    }
    Ok(())
}

async fn exchange_http1(
    upstream: &ResidentDnsUpstream,
    mut tls: ResidentDnsTlsStream,
    payload: &[u8],
    context: ProxyDnsRequestContext,
) -> Result<Vec<u8>, ProxyDnsRequestError> {
    let doh = build_doh_request(
        &upstream.target.authority,
        &upstream.target.authority,
        &upstream.path,
        payload,
    )
    .map_err(|error| {
        ProxyDnsRequestError::new(
            ProxyDnsRequestStage::Send,
            ProxyDnsRequestFailure::Protocol,
            format!("build proxied DoH request: {error}"),
        )
    })?;
    let request_target = doh_request_target(&upstream.path, doh.dns_query.as_deref());
    let request = http1_doh_request_bytes(&doh, &request_target);
    context
        .run(
            ProxyDnsRequestStage::Send,
            ProxyDnsRequestFailure::Network,
            async {
                tls.write_all(&request).await?;
                tls.flush().await
            },
        )
        .await?;
    let raw = context
        .run(
            ProxyDnsRequestStage::Read,
            ProxyDnsRequestFailure::Network,
            read_doh_http1_close_response_async(&mut tls),
        )
        .await?;
    parse_doh_http_response(payload, &raw).map_err(|error| {
        ProxyDnsRequestError::new(
            ProxyDnsRequestStage::Read,
            ProxyDnsRequestFailure::Protocol,
            error,
        )
    })
}

#[cfg(test)]
#[path = "../../../../tests/unit/runtime/transport/tls_https/proxy.rs"]
mod tests;
