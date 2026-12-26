use super::super::topology_netlink::{open_namespace, read_link};
use super::*;
use std::{
    os::unix::fs::MetadataExt,
    sync::atomic::{AtomicBool, Ordering},
};

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(super) struct TopologyIdentity {
    namespace: u64,
    host: (u32, [u8; 6]),
    peer: (u32, [u8; 6]),
}

impl TopologyIdentity {
    pub(super) fn read() -> Option<Self> {
        let namespace = open_namespace("daens").ok()?;
        let host = read_link("dae0", None).ok()?;
        let peer = read_link("dae0peer", Some(&namespace)).ok()?;
        Some(Self {
            namespace: namespace.metadata().ok()?.ino(),
            host: (host.index, host.mac),
            peer: (peer.index, peer.mac),
        })
    }
    pub(super) fn matches(&self) -> bool {
        Self::read().as_ref() == Some(self)
    }
}

// A prepared replacement may claim this only after all old attachments
// have detached. A failed preparation before that point owns nothing.
#[derive(Debug)]
pub(super) struct TopologyLease {
    id: TopologyIdentity,
    released: Arc<AtomicBool>,
}

impl ResidentPreparedGeneration {
    pub(crate) fn request_topology(&mut self, old: &mut ResidentProductionRuntime) {
        if !old.native_backend_requested
            || old.cleaned
            || old.reload_conflict_cleanup.is_some()
            || !old.native_runtime.peer_attached()
            || !old.native_runtime.host_attached()
        {
            return;
        }
        if let Some(id) = old.topology.filter(TopologyIdentity::matches) {
            let released = Arc::new(AtomicBool::new(false));
            old.transfer = Some(Arc::clone(&released));
            self.topology = Some(TopologyLease { id, released });
        }
    }
}

impl ResidentProductionRuntime {
    pub(super) fn release_topology(&mut self) -> bool {
        if let Some(token) = self.transfer.take()
            && Arc::strong_count(&token) > 1
            && self.topology.is_some_and(|id| id.matches())
        {
            token.store(true, Ordering::Release);
            return true;
        }
        false
    }
}

impl TopologyLease {
    pub(super) fn check(&self) -> Result<(), String> {
        if !self.released.load(Ordering::Acquire)
            || !self.id.matches()
            || runtime_resource_leftovers(false)
                .iter()
                .any(|s| !Self::owns(s))
        {
            return Err("resident topology identity changed during transfer".into());
        }
        Ok(())
    }
    pub(super) fn owns(name: &str) -> bool {
        matches!(name, "iface:dae0" | "netns:daens")
    }
    pub(super) fn claim(self) -> Result<(), String> {
        self.check()?;
        self.released.store(false, Ordering::Release);
        Ok(())
    }
}

impl Drop for TopologyLease {
    fn drop(&mut self) {
        if self.released.load(Ordering::Acquire) && self.id.matches() {
            let mut steps = Vec::new();
            cleanup_production_topology(&mut steps, false, false, true);
            if !runtime_resource_leftovers(false).is_empty() {
                eprintln!("unclaimed resident topology cleanup incomplete: {steps:?}");
            }
        }
    }
}
