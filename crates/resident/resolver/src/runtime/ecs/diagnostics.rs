//! Debug-only DNS events. Never include probe URLs, raw echo bodies or client subnets.
use super::*;
use ::lifecycle::events::{ResidentEventKind, ResidentEventMetadata, append_event_with_metadata};
use serde_json::json;
use std::{path::PathBuf, sync::OnceLock};

#[derive(Debug, Clone, Default)]
pub(super) struct Events(Arc<OnceLock<(PathBuf, Arc<Mutex<()>>)>>);
impl Events {
    pub(super) fn emit(&self, build: impl FnOnce() -> Value) {
        if let Some((file, lock)) = self.0.get() {
            append_event_with_metadata(
                file,
                lock,
                ResidentEventMetadata::new(ResidentEventKind::DnsEcs),
                build,
            );
        }
    }
}
impl ResidentDnsPlan {
    pub fn with_ecs_events(self, path: PathBuf, lock: Arc<Mutex<()>>) -> Self {
        if let Some(policy) = &self.ecs {
            let _ = policy.events.0.set((path, lock));
        }
        self
    }
}
pub(super) fn masked(prefix: Option<Prefix>) -> String {
    prefix.map_or_else(|| "none".into(), |Prefix(ip, bits)| format!("{ip}/{bits}"))
}
impl Session {
    pub(in crate::runtime) fn report_cache(
        &self,
        action: &ResidentDnsRequestAction,
        wire: &[u8],
        state: &str,
    ) {
        let members = match action {
            ResidentDnsRequestAction::Upstream(u) => std::slice::from_ref(u),
            ResidentDnsRequestAction::Group(g) => &g.members,
            _ => return,
        };
        for u in members {
            let target = self.pins.get(&u.index).and_then(|p| p.targets.first());
            self.report(
                u,
                target,
                self.expected.get(&u.index).copied().flatten(),
                wire,
                state,
            );
        }
    }
    pub(super) fn report(
        &self,
        u: &ResidentDnsUpstream,
        target: Option<&Target>,
        prefix: Option<Prefix>,
        wire: &[u8],
        state: &str,
    ) {
        self.policy.events.emit(|| {
            let (status, last) = match self.policy.settings.for_tag(&u.tag) {
                Mode::Off => ("off", 0),
                Mode::Manual { .. } => ("manual", 0),
                Mode::Auto => target.map_or(("inactive", 0), |t| self.policy.probes.status(t)),
            };
            json!({
                "event":"dns_ecs", "upstream":u.tag, "ecs_prefix":masked(prefix),
                "ecs_cache":state, "probe_status":status, "last_probe_unix":last,
                "query_id":u16::from_be_bytes([wire[0],wire[1]])
            })
        });
    }
}
