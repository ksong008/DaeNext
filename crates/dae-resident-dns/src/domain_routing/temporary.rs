//! Short-lived address contributions have no independent response template.
//! Store only the lease and identity here. The owner tracker merges all sources.
use super::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr},
};

const PER_FAMILY: usize = 8;
const GRACE: i64 = 5;
const WINDOW: i64 = 15;
type Id = (DnsCacheKey, IpAddr, String);
fn targets<'a>(id: &'a Id, lease: &'a Lease) -> impl Iterator<Item = DnsCacheKey> + 'a {
    let family = if id.1.is_ipv4() { 1 } else { 28 };
    std::iter::once(dependencies::named(&id.0, &id.2, family)).chain(
        lease
            .aliases
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|name| dependencies::named(&id.0, name, id.0.qtype)),
    )
}
#[derive(Clone, Debug)]
pub(super) struct Lease {
    pub owner: String,
    aliases: Option<Arc<[String]>>,
    until: i64,
}

#[derive(Default, Debug)]
pub(super) struct Index {
    leases: BTreeMap<Id, Lease>,
    targets: BTreeMap<DnsCacheKey, BTreeSet<Id>>,
    deadlines: BTreeSet<(i64, Id)>,
}

#[derive(Default)]
pub(super) struct Delta {
    pub deleted: Vec<(Id, Lease)>,
    pub added: Vec<(Id, Lease)>,
    shorter: Vec<(Id, i64)>,
}

impl Index {
    pub fn next(&self) -> Option<i64> {
        self.deadlines.first().map(|x| x.0)
    }
    pub fn expired(&self, now: i64) -> Vec<(Id, Lease)> {
        self.deadlines
            .iter()
            .take_while(|(t, _)| *t <= now)
            .take(128)
            .filter_map(|(_, id)| Some((id.clone(), self.leases.get(id)?.clone())))
            .collect()
    }
    pub fn remove(&mut self, id: &Id) {
        if let Some(old) = self.leases.remove(id) {
            self.deadlines.remove(&(old.until, id.clone()));
            for key in targets(id, &old) {
                if let Some(set) = self.targets.get_mut(&key) {
                    set.remove(id);
                    if set.is_empty() {
                        self.targets.remove(&key);
                    }
                }
            }
        }
    }
    pub fn apply(&mut self, delta: Delta) {
        for (id, _) in delta.deleted {
            self.remove(&id);
        }
        for (id, until) in delta.shorter {
            if let Some(old) = self.leases.get_mut(&id) {
                self.deadlines.remove(&(old.until, id.clone()));
                old.until = until;
                self.deadlines.insert((until, id));
            }
        }
        for (id, lease) in delta.added {
            for key in targets(&id, &lease) {
                self.targets.entry(key).or_default().insert(id.clone());
            }
            self.deadlines.insert((lease.until, id.clone()));
            self.leases.insert(id, lease);
        }
    }
    pub fn covers(&self, key: &DnsCacheKey, entry: &DnsCacheEntry, now: i64) -> bool {
        entry.ips.iter().enumerate().all(|(i, ip)| {
            let target = entry
                .hint_targets
                .as_deref()
                .and_then(|a| a.get(i))
                .unwrap_or(&key.qname);
            self.leases
                .get(&(key.clone(), *ip, target.clone()))
                .is_some_and(|l| l.until > now)
        })
    }
    pub fn stage(
        &self,
        answer: &DnsResponseCachePlan,
        denied: &[DnsCacheKey],
        matched: bool,
        limit: usize,
        now: i64,
    ) -> Delta {
        let key = &answer.key;
        let hint = matches!(key.qtype, 64 | 65);
        let zero = answer.min_ttl == 0 && !answer.entry.ips.is_empty();
        if denied.is_empty() && !hint && !matches!(key.qtype, 1 | 28) {
            return Delta::default();
        }
        if self.leases.is_empty() && !hint && !zero {
            return Delta::default();
        }
        let mut delta = Delta::default();
        let mut candidates = Vec::new();
        // A target can be outside every policy suffix. Its own answer
        // still affects hints attached to other names in the same view.
        let mut remove = BTreeSet::new();
        for target in denied {
            if let Some(ids) = self.targets.get(target) {
                remove.extend(ids.iter().cloned());
            }
        }
        let mut shorten = BTreeSet::new();
        if matches!(key.qtype, 1 | 28) && !zero && !answer.entry.ips.is_empty() {
            for target in std::iter::once(key.clone()).chain(
                answer
                    .entry
                    .aliases
                    .as_deref()
                    .unwrap_or_default()
                    .iter()
                    .map(|name| dependencies::named(key, name, key.qtype)),
            ) {
                for id in self.targets.get(&target).into_iter().flatten() {
                    if id.0.qtype >= 64 {
                        shorten.insert(id.clone());
                    }
                }
            }
        }
        let whole = denied
            .iter()
            .any(|k| k.qname == key.qname && k.qtype != key.qtype);
        for kind in [1, 28, 64, 65] {
            let base = DnsCacheKey {
                qtype: kind,
                ..key.clone()
            };
            for (id, old) in self
                .leases
                .range(
                    (
                        base.clone(),
                        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                        String::new(),
                    )..,
                )
                .take_while(|((k, _, _), _)| k == &base)
            {
                if whole
                    || old.until <= now
                    || (kind == key.qtype && (answer.entry.ips.is_empty() || (!hint && !zero)))
                {
                    remove.insert(id.clone());
                } else if !remove.contains(id) {
                    candidates.push((id.clone(), old.clone()));
                }
            }
        }
        for id in &remove {
            if let Some(old) = self.leases.get(id) {
                delta.deleted.push((id.clone(), old.clone()));
            }
        }
        // No bitmap change here. In particular, never copy the target's
        // (possibly empty) policy bitmap over the original name's lease.
        for id in shorten.difference(&remove) {
            if self
                .leases
                .get(id)
                .is_some_and(|old| old.until > now + GRACE)
            {
                delta.shorter.push((id.clone(), now + GRACE));
            }
        }
        if matched && !whole && (hint || zero) {
            let until = if zero {
                answer.entry.original_deadline_unix.saturating_add(WINDOW)
            } else {
                answer.entry.cache_expires_at().min(now + WINDOW)
            };
            if until > now {
                for (i, &ip) in answer.entry.ips.iter().enumerate() {
                    let target = answer
                        .entry
                        .hint_targets
                        .as_ref()
                        .and_then(|v| v.get(i))
                        .or_else(|| answer.entry.aliases.as_deref()?.last())
                        .unwrap_or(&key.qname);
                    let id = (key.clone(), ip, target.clone());
                    candidates.retain(|(old, _)| old != &id);
                    candidates.push((
                        id,
                        Lease {
                            owner: format!("{key}@{ip}@{target}"),
                            aliases: answer.entry.aliases.clone(),
                            until,
                        },
                    ));
                }
            }
        }
        candidates.reverse();
        candidates.sort_by_key(|(_, l)| std::cmp::Reverse(l.until));
        let mut counts = [0; 4];
        for (id, lease) in candidates {
            let counter =
                &mut counts[usize::from(id.0.qtype >= 64) * 2 + usize::from(id.1.is_ipv6())];
            *counter += 1;
            if !remove.contains(&id)
                && let Some(old) = self.leases.get(&id)
            {
                if *counter <= PER_FAMILY
                    && old.until == lease.until
                    && old.aliases == lease.aliases
                {
                    continue;
                }
                delta.deleted.push((id.clone(), old.clone()));
            }
            if *counter <= PER_FAMILY {
                delta.added.push((id, lease));
            }
        }
        let over =
            (self.leases.len() + delta.added.len()).saturating_sub(delta.deleted.len() + limit);
        for (_, id) in self
            .deadlines
            .iter()
            .filter(|(_, id)| !delta.deleted.iter().any(|(k, _)| k == id))
            .take(over)
            .cloned()
            .collect::<Vec<_>>()
        {
            if let Some(old) = self.leases.get(&id) {
                delta.deleted.push((id, old.clone()));
            }
        }
        delta
    }
}
