use super::*;
use dae_config::Config;
use dae_core_types::OutboundIndex;
use std::collections::BTreeMap;

/// A tuple may outlive the policy which assigned its numeric outbound.
/// Do not lend a retired name's number to a different group until rebind.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Outbounds(BTreeMap<String, u8>);

impl Outbounds {
    pub(super) fn capacity(
        &self,
        active: &Config,
        desired: &Config,
        entries: u32,
    ) -> serde_json::Value {
        let capacity = Self::limit(entries);
        let active = active
            .group
            .iter()
            .map(|g| &g.name)
            .collect::<BTreeSet<_>>()
            .len();
        let new_names = desired
            .group
            .iter()
            .map(|g| &g.name)
            .filter(|name| !self.0.contains_key(*name))
            .collect::<BTreeSet<_>>()
            .len();
        serde_json::json!({
            "capacity":capacity,"assigned":self.0.len(),"active":active,
            "retired":self.0.len().saturating_sub(active),
            "remaining":capacity.saturating_sub(self.0.len()),"required":new_names,
        })
    }

    fn limit(entries: u32) -> usize {
        let ids = usize::from(
            OutboundIndex::USER_DEFINED_MAX.value() - OutboundIndex::USER_DEFINED_MIN.value(),
        ) + 1;
        ids.min((entries / CONNECTIVITY_KEYS_PER_OUTBOUND) as usize)
    }

    pub(super) fn accepts(&self, config: &Config, entries: u32) -> bool {
        let limit = Self::limit(entries);
        if self.0.len() + config.group.len() <= limit {
            return true;
        }
        let mut added = BTreeSet::new();
        for group in &config.group {
            if !self.0.contains_key(&group.name)
                && added.insert(&group.name)
                && self.0.len() + added.len() > limit
            {
                return false;
            }
        }
        true
    }

    pub(super) fn extend(&self, config: &Config) -> Option<Self> {
        let mut next = self.clone();
        for group in &config.group {
            if !next.0.contains_key(&group.name) {
                let id = OutboundIndex::try_from_user_offset(next.0.len())
                    .ok()?
                    .value();
                next.0.insert(group.name.clone(), id);
            }
        }
        Some(next)
    }

    pub(super) fn new_keys(&self, previous: &Self, config: &Config) -> Vec<[u8; 3]> {
        let mut keys = Vec::new();
        if self.0.len() == previous.0.len() {
            return keys;
        }
        for entry in maps::resident_outbound_connectivity_entries(config) {
            let index = (entry.outbound - OutboundIndex::USER_DEFINED_MIN.value()) as usize;
            let name = &config.group[index].name;
            if previous.0.contains_key(name) {
                continue;
            }
            keys.push([self.0[name], entry.l4proto, entry.ipversion]);
        }
        keys
    }

    pub(super) fn ids(&self, config: &Config) -> Vec<u8> {
        config
            .group
            .iter()
            .map(|group| self.0[&group.name])
            .collect()
    }
}
