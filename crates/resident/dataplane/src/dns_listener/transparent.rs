use super::*;
use ::resolver::{ResidentDnsDispatcher, ResidentDnsResolver};

#[derive(Clone)]
pub(crate) struct TransparentDnsLog {
    file: PathBuf,
    lock: Arc<Mutex<()>>,
}

#[derive(Clone, Copy)]
pub(crate) enum TransparentResolver<'a> {
    Tcp(&'a ResidentDnsResolver),
    Udp(&'a ResidentDnsDispatcher),
}

impl TransparentDnsLog {
    pub(crate) fn new(file: PathBuf, lock: Arc<Mutex<()>>) -> Self {
        Self { file, lock }
    }

    pub(crate) async fn query(
        &self,
        resolver: TransparentResolver<'_>,
        peer: SocketAddr,
        dst: SocketAddr,
        request: &[u8],
    ) -> Result<Vec<u8>, String> {
        let diagnostic = DnsDiagnostic::begin();
        let network = match resolver {
            TransparentResolver::Tcp(_) => "tcp",
            TransparentResolver::Udp(_) => "udp",
        };
        // Keep trace state and its much larger future out of the ordinary query.
        let result = if diagnostic.trace {
            Box::pin(async {
                let result = match resolver {
                    TransparentResolver::Tcp(dns) => dns.trace_tcp_from(peer, dst, request).await,
                    TransparentResolver::Udp(dns) => dns.trace_udp_from(peer, dst, request).await,
                };
                result.map(|answer| (answer.response, Some(Box::new(answer.trace))))
            })
            .await
        } else {
            match resolver {
                TransparentResolver::Tcp(dns) => dns.query_tcp_from(peer, dst, request).await,
                TransparentResolver::Udp(dns) => dns.query_udp_from(peer, dst, request).await,
            }
            .map(|wire| (wire, None))
        };
        match result {
            Ok((wire, path)) => {
                diagnostic.complete(
                    &self.file,
                    &self.lock,
                    dst,
                    peer,
                    network,
                    request,
                    &wire,
                    None,
                    path.as_deref(),
                );
                Ok(wire)
            }
            Err(error) => {
                let kind = ResidentEventKind::DnsBindQueryFailed;
                append_event_with_metadata(
                    &self.file,
                    &self.lock,
                    ResidentEventMetadata::new(kind),
                    || {
                        json!({"event":kind.name(), "network":network, "service":"transparent-dns",
                        "peer":peer, "original_dst":dst, "request_bytes":request.len()})
                    },
                );
                Err(error)
            }
        }
    }
}
