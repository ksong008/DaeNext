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
impl Policy {
    pub(in crate::runtime) fn report_client(&self, action: &ResidentDnsRequestAction, wire: &[u8]) {
        let members = match action {
            ResidentDnsRequestAction::Upstream(u) => std::slice::from_ref(u),
            ResidentDnsRequestAction::Group(g) => &g.members,
            _ => return,
        };
        for u in members {
            self.events.emit(|| {
                json!({
                    "event":"dns_ecs","upstream":u.tag,"ecs_src":"client","ecs_target":"client",
                    "ecs_prefix":"redacted","ecs_cache":"bypass","probe_status":"inactive",
                    "last_probe_unix":0,"query_id":u16::from_be_bytes([wire[0],wire[1]])
                })
            });
        }
    }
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
                self.expected(u.index).copied().flatten(),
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
            let slot = self.policy.policies.get(self.rule, u);
            let src = if self.policy.policies.override_at(self.rule) {
                "rule"
            } else if self.policy.settings.overrides.contains_key(&u.tag) {
                "upstream"
            } else {
                "global"
            };
            let label = match &slot.mode {
                Mode::Off => "off".into(),
                Mode::Auto => "upstream_egress".into(),
                Mode::Direct => "direct".into(),
                Mode::Manual { .. } => "manual".into(),
                Mode::ProxyGroup(name) => format!("proxy_group:{name}"),
                Mode::Node(name) => format!("node:{name}"),
            };
            // Logging must never perform a second selection or alter health.
            let (status, last) = match &slot.mode {
                Mode::Off => ("off", 0),
                Mode::Manual { .. } => ("manual", 0),
                _ => target.map(|t| t.target).or(u.target.literal_addr)
                    .map_or(("inactive", 0), |addr| self.policy.probes.status(slot, addr)),
            };
            json!({
                "event":"dns_ecs", "upstream":u.tag, "ecs_prefix":masked(prefix),
                "ecs_src":src,"ecs_target":label,"ecs_cache":state, "probe_status":status, "last_probe_unix":last,
                "query_id":u16::from_be_bytes([wire[0],wire[1]])
            })
        });
    }
}
