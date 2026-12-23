use super::*;
use dae_config::Config;
use dae_core_types::OutboundIndex;
use std::collections::BTreeMap;

/// A tuple may outlive the policy which assigned its numeric outbound.
/// Do not lend a retired name's number to a different group until rebind.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Outbounds(BTreeMap<String, u8>);

impl Outbounds {
    pub(super) fn accepts(&self, config: &Config) -> bool {
        // The common case has room even if every group is new.
        if OutboundIndex::try_from_user_offset(
            (self.0.len() + config.group.len()).saturating_sub(1),
        )
        .is_ok()
        {
            return true;
        }
        let mut added = std::collections::BTreeSet::new();
        for group in &config.group {
            if !self.0.contains_key(&group.name)
                && added.insert(&group.name)
                && OutboundIndex::try_from_user_offset(self.0.len() + added.len() - 1).is_err()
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
