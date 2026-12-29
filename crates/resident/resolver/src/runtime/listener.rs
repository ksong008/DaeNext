use super::*;
use crate::error_response::{CheckedQuery, check_query};
use std::cell::RefCell;

// Each in-flight send owns its vector. A cancelled task drops the vector;
// no borrowed scratch space or mutex guard crosses an await point.
thread_local! {static OUTPUT:RefCell<Vec<Vec<u8>>>=const{RefCell::new(Vec::new())};}
tokio::task_local! {static LOCAL_UDP:();}

pub(super) fn udp() -> bool {
    LOCAL_UDP.try_with(|_| ()).is_ok()
}

pub(super) fn buffer() -> Vec<u8> {
    if LOCAL_UDP.try_with(|_| ()).is_ok() {
        OUTPUT
            .with_borrow_mut(|pool| pool.pop())
            .unwrap_or_default()
    } else {
        Vec::new()
    }
}

impl ResidentDnsPlan {
    pub fn recycle_udp_response(&self, mut out: Vec<u8>) {
        if out.capacity() > 4096 || out.capacity() == 0 {
            return;
        }
        out.clear();
        OUTPUT.with_borrow_mut(|pool| {
            if pool.len() < 8 {
                pool.push(out)
            }
        })
    }

    pub async fn local_tcp(
        &self,
        local: SocketAddr,
        peer: SocketAddr,
        request: &[u8],
    ) -> Result<ResidentDnsQueryResult, String> {
        views::CLIENT
            .scope(
                peer.ip(),
                handle_resident_dns_local_trace_async(self, local, request),
            )
            .await
    }

    pub async fn local_tcp_diagnostic(
        &self,
        local: SocketAddr,
        peer: SocketAddr,
        request: &[u8],
        diagnostic: bool,
    ) -> Result<(Vec<u8>, Option<ResidentDnsTraceSummary>), String> {
        if diagnostic {
            let r = self.local_tcp(local, peer, request).await?;
            return Ok((r.response, Some(r.trace)));
        }
        views::CLIENT
            .scope(peer.ip(), async move {
                let wire = match check_query(request)? {
                    CheckedQuery::Reply(wire) => wire,
                    CheckedQuery::Query(view, _) => {
                        handle_resident_dns_request_without_preference(self, local, &view, None)
                            .await?
                    }
                };
                Ok((wire, None))
            })
            .await
    }

    pub fn local_udp(
        &self,
        local: SocketAddr,
        peer: SocketAddr,
        payload: &[u8],
        diagnostic: bool,
    ) -> impl std::future::Future<
        Output = Result<(Vec<u8>, Option<ResidentDnsTraceSummary>, bool), String>,
    > {
        views::CLIENT.scope(
            peer.ip(),
            LOCAL_UDP.scope((), async move {
                if diagnostic {
                    let result = Box::pin(handle_resident_dns_local_udp_trace_async(
                        self, local, payload,
                    ))
                    .await?;
                    let limit = matches!(result.trace.rcode, Some(1 | 4 | 16))
                        && result.trace.upstream_chain.is_empty();
                    return Ok((result.response, Some(result.trace), limit));
                }
                match check_query(payload)? {
                    CheckedQuery::Reply(wire) => Ok((wire, None, true)),
                    CheckedQuery::Query(view, opt) => {
                        let wire = handle_resident_dns_request_without_preference(
                            self, local, &view, None,
                        )
                        .await?;
                        Ok((
                            crate::udp_response::fit_with_edns(&view, opt, wire)?,
                            None,
                            false,
                        ))
                    }
                }
            }),
        )
    }
}
