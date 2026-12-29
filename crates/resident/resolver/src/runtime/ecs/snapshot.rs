//! One immutable publication per policy and address family. Binding and
//! validity travel with the tag, so readers never combine two generations.
use super::*;
use ResidentDnsUpstreamSelection::{Direct, Proxy};
use arc_swap::ArcSwapOption;

#[derive(Debug)]
struct Published {
    selection: ResidentDnsUpstreamSelection,
    tag: u64,
    until: Instant,
}
#[derive(Debug, Default)]
pub(super) struct Snapshot(ArcSwapOption<Published>);
impl Snapshot {
    pub(super) fn publish(
        &self,
        selection: &ResidentDnsUpstreamSelection,
        prefix: Option<Prefix>,
        until: Instant,
    ) {
        self.0.store(Some(Arc::new(Published {
            selection: selection.clone(),
            tag: tags::encode(prefix).unwrap_or(0),
            until,
        })));
    }
    pub(super) fn clear(&self) {
        self.0.store(None);
    }
    pub(super) fn read(&self, target: &Target, now: Instant) -> Option<Option<Prefix>> {
        let value = self.0.load();
        let v = value.as_ref()?;
        if now >= v.until {
            return None;
        }
        let same = match (&v.selection, &target.selection) {
            (Direct { mark: a }, Direct { mark: b }) => a == b,
            (Proxy { binding: a }, Proxy { binding: b }) => {
                Arc::ptr_eq(a.shared_plan(), b.shared_plan())
                    && a.effective_socket_mark() == b.effective_socket_mark()
            }
            _ => false,
        };
        same.then(|| tags::decode(v.tag))
    }
}
