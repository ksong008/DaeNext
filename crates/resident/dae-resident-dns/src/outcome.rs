//! Count a logical operation exactly once, even when its future is dropped.
//! These process counters deliberately exclude cache hits, flight followers
//! and losing candidates, which have separate activity counters.
use crate::runtime::transport::error::ResidentDnsTransportError as Transport;
use dae_resident_transport::{ProxyDnsRequestError, ProxyDnsRequestFailure};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

macro_rules! outcomes {
    ($($variant:ident => $name:literal),+ $(,)?) => {
        #[derive(Clone,Copy,Debug,PartialEq,Eq)]
        pub(crate) enum Kind { $($variant),+ }
        const NAMES:&[&str]=&[$($name),+];
    }
}
outcomes! {
    Answer=>"answer", NoData=>"noData", NxDomain=>"nxDomain", Rejected=>"rejected",
    Refused=>"refused", ServFail=>"servFail", Other=>"other", Truncated=>"truncated",
    Stale=>"stale", Suppressed=>"suppressed", Repaired=>"repaired", Skipped=>"skipped",
    Capacity=>"capacity", Deadline=>"deadline", Cancelled=>"cancelled", Network=>"network",
    Protocol=>"protocol", Policy=>"policy", Superseded=>"superseded", Projection=>"projection",
    Internal=>"internal"
}

pub(crate) type Result<T> = std::result::Result<T, Failure>;
#[derive(Debug)]
pub(crate) struct Failure {
    pub kind: Kind,
    pub message: String,
    pub stale: bool,
}
impl Kind {
    pub fn error(self, message: impl Into<String>) -> Failure {
        Failure {
            kind: self,
            message: message.into(),
            stale: false,
        }
    }
}
impl From<String> for Failure {
    fn from(message: String) -> Self {
        Kind::Internal.error(message)
    }
}
impl From<ProxyDnsRequestError> for Failure {
    fn from(error: ProxyDnsRequestError) -> Self {
        Self::from(Transport::Proxy(error))
    }
}
impl From<Transport> for Failure {
    fn from(error: Transport) -> Self {
        let kind = match &error {
            Transport::Proxy(e) => match e.failure() {
                ProxyDnsRequestFailure::Cancelled => Kind::Cancelled,
                ProxyDnsRequestFailure::Deadline => Kind::Deadline,
                ProxyDnsRequestFailure::Network => Kind::Network,
                ProxyDnsRequestFailure::Protocol => Kind::Protocol,
                ProxyDnsRequestFailure::Capacity => Kind::Capacity,
            },
            Transport::Protocol(_) => Kind::Protocol,
            Transport::ResponseTimeout(_) => Kind::Deadline,
            Transport::UdpTruncated(_) => Kind::Truncated,
            Transport::UdpIdExhausted => Kind::Capacity,
            Transport::Message(_) | Transport::TargetConnect(_) | Transport::Refresh(_) => {
                Kind::Network
            }
        };
        Self {
            kind,
            stale: error.allows_stale_response(),
            message: error.to_string(),
        }
    }
}

pub(crate) struct Counts([AtomicU64; NAMES.len()]);
pub(crate) static FOREGROUND: Counts = Counts::new();
pub(crate) static PREFETCH: Counts = Counts::new();
pub(crate) static REPAIR: Counts = Counts::new();

impl Counts {
    const fn new() -> Self {
        Self([const { AtomicU64::new(0) }; NAMES.len()])
    }
    pub fn begin(&self) -> Operation<'_> {
        Operation {
            counts: self,
            kind: Kind::Cancelled,
        }
    }
    fn snapshot(&self) -> serde_json::Value {
        NAMES
            .iter()
            .zip(&self.0)
            .map(|(&key, value)| (key.to_owned(), value.load(Relaxed).into()))
            .collect::<serde_json::Map<_, _>>()
            .into()
    }
}
pub(crate) struct Operation<'a> {
    counts: &'a Counts,
    kind: Kind,
}
impl Operation<'_> {
    pub fn finish<T>(mut self, result: &Result<T>, classify: impl FnOnce(&T) -> Kind) {
        self.kind = match result {
            Ok(v) => classify(v),
            Err(e) => e.kind,
        };
    }
}
impl Drop for Operation<'_> {
    fn drop(&mut self) {
        self.counts.0[self.kind as usize].fetch_add(1, Relaxed);
    }
}
pub(crate) fn metrics() -> serde_json::Value {
    serde_json::json!({"foreground":FOREGROUND.snapshot(),"prefetch":PREFETCH.snapshot(),"repair":REPAIR.snapshot()})
}
#[cfg(test)]
#[path = "../tests/unit/outcome.rs"]
mod tests;
