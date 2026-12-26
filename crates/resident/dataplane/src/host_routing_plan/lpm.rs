use super::super::geodata::SharedResidentIpPrefixSet;
use super::ResidentRoutingPlan;
use std::collections::BTreeMap;
use std::sync::Arc;

// Avoid building a tree for small policies. The keys share prefix storage
// with the plan and compare the entire canonical sequence, including family
// and prefix length. Neither compilation nor publication retains this index.
const INDEX_THRESHOLD: usize = 128;

#[derive(Default)]
pub(super) struct LpmIndex(BTreeMap<SharedResidentIpPrefixSet, usize>);

impl LpmIndex {
    fn build(&mut self, sets: &[SharedResidentIpPrefixSet]) {
        for (index, set) in sets.iter().enumerate() {
            self.0.entry(Arc::clone(set)).or_insert(index);
        }
    }

    fn find(
        &self,
        sets: &[SharedResidentIpPrefixSet],
        set: &SharedResidentIpPrefixSet,
    ) -> Option<usize> {
        if self.0.is_empty() {
            return sets
                .iter()
                .position(|old| Arc::ptr_eq(old, set) || old == set);
        }
        self.0.get(set).copied()
    }

    pub(super) fn intern(
        &mut self,
        sets: &mut Vec<SharedResidentIpPrefixSet>,
        set: SharedResidentIpPrefixSet,
    ) -> u32 {
        if sets.len() == INDEX_THRESHOLD && self.0.is_empty() {
            self.build(sets);
        }
        if let Some(index) = self.find(sets, &set) {
            return index as u32;
        }
        let index = sets.len();
        if !self.0.is_empty() {
            self.0.insert(Arc::clone(&set), index);
        }
        sets.push(set);
        index as u32
    }
}

impl ResidentRoutingPlan {
    /// Return the first equivalent logical index in the previous generation
    /// for each requested trie. Physical slot ownership stays with the caller.
    pub fn reused_lpm_indices<'a>(
        &'a self,
        previous: &'a Self,
    ) -> impl Iterator<Item = Option<usize>> + 'a {
        let mut index = LpmIndex::default();
        let old = &previous.lpm_sets;
        if old.len() >= INDEX_THRESHOLD && self.lpm_sets.len() >= INDEX_THRESHOLD {
            index.build(old);
        }
        self.lpm_sets.iter().map(move |set| index.find(old, set))
    }
}

#[cfg(test)]
#[path = "../../tests/unit/host_routing_plan/lpm.rs"]
mod tests;
