use super::*;
impl DomainRoutingOwner {
    /// Reserve one IP per route as a hint only. Multi-address answers can
    /// exceed it, and allocation failure keeps ordinary on-demand growth.
    pub fn reserve_route_capacity(&mut self, routes: usize) {
        let _ = self
            .tracker
            .owners
            .try_reserve(routes.saturating_sub(self.tracker.owners.len()));
        let _ = self
            .tracker
            .ips
            .try_reserve(routes.saturating_sub(self.tracker.ips.len()));
    }

    /// Called by idle maintenance only. Leave headroom for the next burst.
    pub fn trim_sparse_tables(&mut self) {
        fn trim<K: Eq + std::hash::Hash, V>(table: &mut std::collections::HashMap<K, V>) {
            if table.capacity() >= 256 && table.len() <= table.capacity() / 4 {
                table.shrink_to(table.len() * 2);
            }
        }
        trim(&mut self.tracker.owners);
        trim(&mut self.tracker.ips);
    }

    pub fn map_id(&self) -> Option<u32> {
        self.map_id
    }

    pub fn tracker(&self) -> &DomainRoutingTracker {
        &self.tracker
    }

    pub fn install_map(&mut self, map_id: u32) -> DomainRoutingMapReplay {
        let changed = self.map_id != Some(map_id);
        self.map_id = Some(map_id);
        DomainRoutingMapReplay {
            map_id,
            changed,
            entries: if changed {
                self.tracker.entries()
            } else {
                Vec::new()
            },
        }
    }

    pub fn prepare_reload_map(
        &mut self,
        map_id: u32,
        existing_keys: impl IntoIterator<Item = DomainRoutingIpKey>,
    ) -> DomainRoutingReloadClearPlan {
        let map_id_changed = self.map_id != Some(map_id);
        self.map_id = Some(map_id);
        self.tracker = DomainRoutingTracker::default();
        let deletes = normalize_ip_keys(existing_keys);
        DomainRoutingReloadClearPlan {
            map_id,
            map_id_changed,
            deletes,
            owner_count: self.tracker.owner_count(),
            ip_count: self.tracker.ip_count(),
        }
    }

    pub fn apply_owner_snapshot(
        &mut self,
        owner_key: &str,
        snapshot: DomainRoutingOwnerSnapshot,
    ) -> DomainRoutingOwnerUpdate {
        self.apply_owner_snapshot_ref(owner_key, &snapshot)
    }

    pub fn apply_owner_snapshot_ref(
        &mut self,
        owner_key: &str,
        snapshot: &DomainRoutingOwnerSnapshot,
    ) -> DomainRoutingOwnerUpdate {
        let plan = self.tracker.apply_owner_update_ref(owner_key, snapshot);
        DomainRoutingOwnerUpdate {
            map_id: self.map_id,
            flush: self.map_id.is_some() && (!plan.updates.is_empty() || !plan.deletes.is_empty()),
            plan,
        }
    }

    pub fn apply_owner_snapshot_by_id(
        &mut self,
        map_id: u32,
        owner_key: &str,
        snapshot: DomainRoutingOwnerSnapshot,
    ) -> io::Result<DomainRoutingOwnerApplyReport> {
        self.apply_owner_snapshot_with(map_id, owner_key, snapshot, |map_id, updates, deletes| {
            apply_domain_routing_state_entries_by_id(map_id, updates, deletes)
        })
    }

    pub fn apply_dns_event_by_id(
        &mut self,
        map_id: u32,
        event: DomainRoutingDnsEvent<'_>,
    ) -> io::Result<DomainRoutingOwnerApplyReport> {
        self.apply_dns_event_with(map_id, event, |map_id, updates, deletes| {
            apply_domain_routing_state_entries_by_id(map_id, updates, deletes)
        })
    }

    pub fn apply_dns_events_by_id<'event>(
        &mut self,
        map_id: u32,
        events: impl IntoIterator<Item = DomainRoutingDnsEvent<'event>>,
    ) -> io::Result<DomainRoutingOwnerApplyReport> {
        self.apply_dns_events_with(map_id, events, |map_id, updates, deletes| {
            apply_domain_routing_state_entries_by_id(map_id, updates, deletes)
        })
    }

    pub fn apply_dns_events_with<'event>(
        &mut self,
        map_id: u32,
        events: impl IntoIterator<Item = DomainRoutingDnsEvent<'event>>,
        apply: impl FnOnce(u32, &[DomainRoutingStateEntry], &[DomainRoutingIpKey]) -> io::Result<()>,
    ) -> io::Result<DomainRoutingOwnerApplyReport> {
        // The common eviction is one exclusive old address followed by
        // one fresh owner. A changed map, shared IP, unknown removal, or
        // replacement of an existing name must use the full merge below.
        let mut rest = events.into_iter().fuse().peekable();
        let first = rest.next();
        let second = rest.next();
        if self.map_id == Some(map_id)
            && rest.peek().is_none()
            && let Some(new) = second.as_ref().or(first.as_ref())
            && let [ip] = new.ips.as_slice()
            && !new.owner_key.is_empty()
            && new.bitmap.iter().any(|&word| word != 0)
            && !self.tracker.owners.contains_key(new.owner_key)
            && !self.tracker.ips.contains_key(ip)
        {
            let retired = first.as_ref().filter(|_| second.is_some()).and_then(|old| {
                if old.owner_key.is_empty() || !old.ips.is_empty() {
                    return None;
                }
                let [ip] = self.tracker.owners.get(old.owner_key)?.ips.as_slice() else {
                    return None;
                };
                let row = self.tracker.ips.get(ip)?;
                (row.owners.len() == 1 && row.owners.contains(old.owner_key))
                    .then_some((old.owner_key, *ip))
            });
            if second.is_none() || retired.is_some() {
                let entry = DomainRoutingStateEntry {
                    key: *ip,
                    bitmap: new.bitmap,
                };
                let deleted = retired.map(|(_, ip)| ip);
                apply(map_id, &[entry], deleted.as_slice())?;
                if let Some((key, ip)) = retired {
                    self.tracker.owners.remove(key);
                    self.tracker.ips.remove(&ip);
                }
                let key = new.owner_key;
                self.tracker
                    .ips
                    .entry(*ip)
                    .or_default()
                    .add(key, new.bitmap);
                if let Some(event) = second.or(first) {
                    self.tracker
                        .owners
                        .insert(key.to_owned(), event.into_snapshot());
                }
                return Ok(DomainRoutingOwnerApplyReport {
                    map_id,
                    map_id_changed: false,
                    skipped: false,
                    owner_snapshot_changed: true,
                    affected_keys: 1 + deleted.as_slice().len(),
                    entries_updated: 1,
                    entries_deleted: deleted.as_slice().len(),
                    owner_count: self.tracker.owner_count(),
                    ip_count: self.tracker.ip_count(),
                });
            }
        }
        let events = first.into_iter().chain(second).chain(rest);
        // Coalesce owner replacements before staging only the affected IPs.
        // Neither the local tracker nor its map id changes until BPF succeeds.
        let mut replacements = HashMap::new();
        for event in events {
            if event.owner_key.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "domain routing owner key is empty",
                ));
            }
            replacements.insert(event.owner_key, event.into_snapshot());
        }
        replacements.retain(|key, snapshot| match self.tracker.owners.get(*key) {
            Some(old) => old != snapshot,
            None => !snapshot.is_empty(),
        });
        let owner_snapshot_changed = !replacements.is_empty();
        let mut affected = Vec::new();
        for (key, snapshot) in &replacements {
            if let Some(old) = self.tracker.owners.get(*key) {
                affected.extend_from_slice(&old.ips);
            }
            affected.extend_from_slice(&snapshot.ips);
        }
        affected.sort_unstable();
        affected.dedup();
        let affected_keys = affected.len();
        // Stage just the resulting bitmap, never a clone of every
        // domain string sharing a CDN address. Install contributions only
        // after the external transaction succeeds.
        let mut removed = HashMap::<DomainRoutingIpKey, Vec<&[u32; 32]>>::new();
        for key in replacements.keys() {
            if let Some(old) = self.tracker.owners.get(*key) {
                // Public snapshots can be unordered and contain duplicate IPs.
                let mut seen = std::collections::HashSet::new();
                for &ip in &old.ips {
                    if old.ips.len() == 1 || seen.insert(ip) {
                        removed.entry(ip).or_default().push(&old.bitmap);
                    }
                }
            }
        }
        let mut staged = HashMap::with_capacity(affected.len());
        for ip in &affected {
            let next = self.tracker.ips.get(ip).map_or(([0; 32], false), |state| {
                removed.get(ip).map_or((state.merged, true), |lost| {
                    state.without(lost.iter().copied())
                })
            });
            staged.insert(*ip, next);
        }
        for snapshot in replacements.values().filter(|s| !s.is_empty()) {
            for ip in &snapshot.ips {
                if let Some((bits, present)) = staged.get_mut(ip) {
                    or_bitmap(bits, &snapshot.bitmap);
                    *present = true;
                }
            }
        }
        let mut updates = Vec::new();
        let mut deletes = Vec::new();
        for ip in &affected {
            let (bitmap, present) = staged[ip];
            match (self.tracker.ips.get(ip), present) {
                (Some(_), false) => deletes.push(*ip),
                (old, true) if old.is_none_or(|o| o.merged != bitmap) => {
                    updates.push(DomainRoutingStateEntry { key: *ip, bitmap })
                }
                _ => {}
            }
        }
        let map_id_changed = self.map_id != Some(map_id);
        if map_id_changed {
            // A new map needs a one-time replay, including untouched IPs.
            updates = self
                .tracker
                .ips
                .iter()
                .filter(|(ip, _)| !staged.contains_key(*ip))
                .map(|(ip, state)| DomainRoutingStateEntry {
                    key: *ip,
                    bitmap: state.merged,
                })
                .chain(staged.iter().filter(|(_, (_, present))| *present).map(
                    |(ip, (bitmap, _))| DomainRoutingStateEntry {
                        key: *ip,
                        bitmap: *bitmap,
                    },
                ))
                .collect();
            updates.sort_by_key(|entry| entry.key);
            deletes.clear();
        }
        let skipped = updates.is_empty() && deletes.is_empty();
        if !skipped {
            apply(map_id, &updates, &deletes)?;
        }
        for (key, snapshot) in replacements {
            if let Some(old) = self.tracker.owners.remove(key) {
                for ip in old.ips {
                    if let Some(row) = self.tracker.ips.get_mut(&ip) {
                        row.remove(key, &old.bitmap);
                    }
                }
            }
            if !snapshot.is_empty() {
                for &ip in &snapshot.ips {
                    self.tracker
                        .ips
                        .entry(ip)
                        .or_default()
                        .add(key, snapshot.bitmap);
                }
                self.tracker.owners.insert(key.to_owned(), snapshot);
            }
        }
        for (ip, (bitmap, present)) in staged {
            if !present {
                self.tracker.ips.remove(&ip);
            } else if let Some(row) = self.tracker.ips.get_mut(&ip) {
                row.merged = bitmap;
            }
        }
        self.map_id = Some(map_id);
        Ok(DomainRoutingOwnerApplyReport {
            map_id,
            map_id_changed,
            skipped,
            owner_snapshot_changed,
            affected_keys,
            entries_updated: updates.len(),
            entries_deleted: deletes.len(),
            owner_count: self.tracker.owner_count(),
            ip_count: self.tracker.ip_count(),
        })
    }

    pub fn apply_dns_event_with(
        &mut self,
        map_id: u32,
        event: DomainRoutingDnsEvent<'_>,
        apply: impl FnOnce(u32, &[DomainRoutingStateEntry], &[DomainRoutingIpKey]) -> io::Result<()>,
    ) -> io::Result<DomainRoutingOwnerApplyReport> {
        let DomainRoutingDnsEvent {
            owner_key,
            bitmap,
            ips,
        } = event;
        self.apply_owner_snapshot_with(
            map_id,
            owner_key,
            DomainRoutingOwnerSnapshot { bitmap, ips },
            apply,
        )
    }

    pub fn apply_owner_snapshot_with(
        &mut self,
        map_id: u32,
        owner_key: &str,
        snapshot: DomainRoutingOwnerSnapshot,
        apply: impl FnOnce(u32, &[DomainRoutingStateEntry], &[DomainRoutingIpKey]) -> io::Result<()>,
    ) -> io::Result<DomainRoutingOwnerApplyReport> {
        self.apply_dns_events_with(
            map_id,
            [DomainRoutingDnsEvent {
                owner_key,
                bitmap: snapshot.bitmap,
                ips: snapshot.ips,
            }],
            apply,
        )
    }

    pub fn prepare_reload_map_by_id(
        &mut self,
        map_id: u32,
        existing_keys: impl IntoIterator<Item = DomainRoutingIpKey>,
    ) -> io::Result<DomainRoutingReloadClearPlan> {
        self.prepare_reload_map_with(map_id, existing_keys, |map_id, deletes| {
            apply_domain_routing_state_entries_by_id(map_id, &[], deletes)
        })
    }

    pub fn prepare_reload_map_with(
        &mut self,
        map_id: u32,
        existing_keys: impl IntoIterator<Item = DomainRoutingIpKey>,
        apply: impl FnOnce(u32, &[DomainRoutingIpKey]) -> io::Result<()>,
    ) -> io::Result<DomainRoutingReloadClearPlan> {
        let deletes = normalize_ip_keys(existing_keys);
        if !deletes.is_empty() {
            apply(map_id, &deletes)?;
        }
        let map_id_changed = self.map_id != Some(map_id);
        self.map_id = Some(map_id);
        self.tracker = DomainRoutingTracker::default();
        Ok(DomainRoutingReloadClearPlan {
            map_id,
            map_id_changed,
            deletes,
            owner_count: self.tracker.owner_count(),
            ip_count: self.tracker.ip_count(),
        })
    }
}
