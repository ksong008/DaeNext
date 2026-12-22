use super::*;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ResidentDnsDomainRoutingReloadSnapshot {
    accepted_responses: Vec<(DnsCacheKey, Arc<DnsCacheEntry>)>,
    epoch: Option<std::time::Instant>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ResidentDnsDomainRoutingRestoreReport {
    pub accepted_response_entries: usize,
    pub sniffed_domain_entries: usize,
    pub skipped_expired_entries: usize,
    pub skipped_unmatched_entries: usize,
    pub skipped_superseded_entries: usize,
}

impl ResidentDnsDomainRoutingReloadSnapshot {
    // Previously unmatched answers have no old bitmap owner. Re-evaluate
    // them against new rules, but never override a live owner or choose
    // arbitrarily between conflicting upstream views of one name.
    pub(crate) fn include_unmatched<'a>(
        &mut self,
        candidates: impl Iterator<Item = (&'a DnsCacheKey, &'a Arc<DnsCacheEntry>)>,
    ) {
        if self
            .epoch
            .is_some_and(|epoch| epoch != crate::clock::cache_epoch())
        {
            return;
        }
        self.epoch = Some(crate::clock::cache_epoch());
        let mut missing = std::collections::BTreeMap::new();
        for (key, entry) in candidates {
            missing
                .entry(key)
                .and_modify(|old: &mut Option<&Arc<DnsCacheEntry>>| {
                    if old.is_some_and(|v| v.ips != entry.ips) {
                        *old = None;
                    } else if old.is_some_and(|v| v.cache_expires_at() > entry.cache_expires_at()) {
                        *old = Some(entry);
                    }
                })
                .or_insert(Some(entry));
        }
        for (key, _) in &self.accepted_responses {
            missing.remove(key);
        }
        self.accepted_responses.extend(
            missing
                .into_iter()
                .filter_map(|(key, v)| v.map(|entry| (key.clone(), Arc::clone(entry)))),
        );
    }

    pub fn entry_count(&self) -> usize {
        self.accepted_responses.len()
    }
}

impl ResidentDnsDomainRouting {
    pub fn snapshot_for_reload(&self) -> Result<ResidentDnsDomainRoutingReloadSnapshot, String> {
        let now_unix = unix_now();
        self.sweep_expired_until(now_unix)?;
        let state = self
            .state
            .lock()
            .map_err(|_| "resident DNS domain routing state lock poisoned".to_owned())?;
        let accepted_responses = state.cache.snapshot_live_entries_shared(now_unix);
        Ok(ResidentDnsDomainRoutingReloadSnapshot {
            accepted_responses,
            epoch: Some(crate::clock::cache_epoch()),
        })
    }

    pub fn restore_reload_snapshot(
        &self,
        snapshot: &ResidentDnsDomainRoutingReloadSnapshot,
    ) -> Result<ResidentDnsDomainRoutingRestoreReport, String> {
        if snapshot.epoch != Some(crate::clock::cache_epoch()) {
            return Ok(ResidentDnsDomainRoutingRestoreReport {
                skipped_expired_entries: snapshot.accepted_responses.len(),
                ..Default::default()
            });
        }
        let now_unix = unix_now();
        self.sweep_expired_until(now_unix)?;
        let mut domain_bitmap = Vec::new();
        let mut report = ResidentDnsDomainRoutingRestoreReport::default();
        for (key, entry) in &snapshot.accepted_responses {
            if entry.cache_expires_at() <= now_unix {
                report.skipped_expired_entries += 1;
                continue;
            }
            let revision = self.response_revisions.begin(key)?;
            let Some(plan) = build_resident_dns_domain_routing_update_plan_from_entry(
                &self.routing_matcher,
                &mut domain_bitmap,
                key,
                entry,
            )?
            else {
                report.skipped_unmatched_entries += 1;
                continue;
            };
            if self.commit_response(Some(plan), &revision, || Ok(()))? {
                report.accepted_response_entries += 1;
            } else if entry.cache_expires_at() <= unix_now() {
                report.skipped_expired_entries += 1;
            } else {
                report.skipped_superseded_entries += 1;
            }
        }

        self.maintenance.notify_deadline_changed();
        Ok(report)
    }
}

pub(super) fn build_resident_dns_domain_routing_update_plan_from_entry(
    routing_matcher: &RoutingMatcher,
    domain_bitmap: &mut Vec<u32>,
    key: &DnsCacheKey,
    entry: &DnsCacheEntry,
) -> Result<Option<ResidentDnsDomainRoutingUpdatePlan>, String> {
    if entry.ips.is_empty() {
        return Ok(None);
    }
    let bitmap = routing_matcher
        .domain_bitmap_for_domain_into(&key.qname, domain_bitmap)
        .map_err(|err| format!("match resident DNS reload domain routing bitmap: {err}"))?;
    if bitmap.iter().all(|word| *word == 0) {
        return Ok(None);
    }
    let ips = entry.ips.iter().copied().map(ip_to_key).collect::<Vec<_>>();
    let mut entry = entry.clone();
    if entry.route_owner_key.is_empty() {
        entry.route_owner_key = key.to_string();
    }
    entry.domain_bitmap.clear();
    entry.domain_bitmap.extend_from_slice(bitmap);
    Ok(Some(ResidentDnsDomainRoutingUpdatePlan {
        key: key.clone(),
        entry,
        ips,
        restore_only: true,
    }))
}

#[cfg(test)]
#[path = "../../tests/unit/domain_routing/reload.rs"]
mod tests;
