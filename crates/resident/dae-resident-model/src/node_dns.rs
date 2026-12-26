use std::{future::Future, net::SocketAddr, pin::Pin, sync::Arc, time::Duration};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedHostAddrs {
    pub addrs: Vec<SocketAddr>,
    pub valid_for: Duration,
}

pub type NodeLookup<'a> =
    Pin<Box<dyn Future<Output = Result<ResolvedHostAddrs, String>> + Send + 'a>>;

/// The plan supplies the configured exchange. Transports have no dependency
/// on the DNS router and use the same lookup for all node protocols.
pub trait NodeResolver: Send + Sync {
    fn key(&self) -> &str;
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> NodeLookup<'a>;
}

#[derive(Clone)]
pub enum NodeDns {
    Udp(SocketAddr),
    Upstream(Arc<dyn NodeResolver>),
}

impl std::fmt::Debug for NodeDns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Udp(addr) => addr.fmt(f),
            Self::Upstream(_) => f.write_str("configured DNS upstream"),
        }
    }
}

impl PartialEq for NodeDns {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Udp(a), Self::Udp(b)) => a == b,
            (Self::Upstream(a), Self::Upstream(b)) => a.key() == b.key(),
            _ => false,
        }
    }
}

impl Eq for NodeDns {}

impl std::hash::Hash for NodeDns {
    fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
        std::mem::discriminant(self).hash(h);
        match self {
            Self::Udp(a) => a.hash(h),
            Self::Upstream(a) => a.key().hash(h),
        }
    }
}
