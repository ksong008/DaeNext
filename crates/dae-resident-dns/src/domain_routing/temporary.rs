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
type Id = (DnsCacheKey, IpAddr);
#[derive(Clone, Debug)]
pub(super) struct Lease {
    pub owner: String,
    target: String,
    until: i64,
}

#[derive(Default, Debug)]
pub(super) struct Index {
    leases: BTreeMap<Id, Lease>,
    deadlines: BTreeSet<(i64, Id)>,
}

#[derive(Default)]
pub(super) struct Delta {
    pub deleted: Vec<(Id, Lease)>,
    pub added: Vec<(Id, Lease)>,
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
        }
    }
    pub fn apply(&mut self, delta: Delta) {
        for (id, _) in delta.deleted {
            self.remove(&id);
        }
        for (id, lease) in delta.added {
            self.deadlines.insert((lease.until, id.clone()));
            self.leases.insert(id, lease);
        }
    }
    pub fn covers(&self, key: &DnsCacheKey, entry: &DnsCacheEntry, now: i64) -> bool {
        entry.ips.iter().all(|ip| {
            self.leases
                .get(&(key.clone(), *ip))
                .is_some_and(|l| l.until > now)
        })
    }
    pub fn stage(
        &self,
        answer: &DnsResponseCachePlan,
        whole: bool,
        limit: usize,
        now: i64,
    ) -> Delta {
        let key = &answer.key;
        let hint = matches!(key.qtype, 64 | 65);
        let zero = answer.min_ttl == 0 && !answer.entry.ips.is_empty();
        if !whole && !hint && !matches!(key.qtype, 1 | 28) {
            return Delta::default();
        }
        if self.leases.is_empty() && !hint && !zero {
            return Delta::default();
        }
        let mut delta = Delta::default();
        let mut candidates = Vec::new();
        for kind in [1, 28, 64, 65] {
            let base = DnsCacheKey {
                qtype: kind,
                ..key.clone()
            };
            for (id, old) in self
                .leases
                .range((base.clone(), IpAddr::V4(Ipv4Addr::UNSPECIFIED))..)
                .take_while(|((k, _), _)| k == &base)
            {
                let ip = id.1;
                let mut lease = old.clone();
                let same_family =
                    (key.qtype == 1 && ip.is_ipv4()) || (key.qtype == 28 && ip.is_ipv6());
                if whole
                    || old.until <= now
                    || (key.qtype == kind && answer.entry.ips.is_empty())
                    || (same_family
                        && !zero
                        && (kind == key.qtype
                            || (answer.entry.ips.is_empty() && old.target == key.qname)))
                {
                    delta.deleted.push((id.clone(), lease));
                    continue;
                }
                if same_family && kind >= 64 && !zero && old.target == key.qname {
                    lease.until = lease.until.min(now + GRACE);
                }
                candidates.push((id.clone(), lease));
            }
        }
        if !whole && (hint || zero) {
            let until = if zero {
                answer.entry.original_deadline_unix.saturating_add(WINDOW)
            } else {
                answer.entry.cache_expires_at().min(now + WINDOW)
            };
            if until > now {
                for (i, &ip) in answer.entry.ips.iter().enumerate() {
                    let id = (key.clone(), ip);
                    let target = answer
                        .entry
                        .hint_targets
                        .as_ref()
                        .and_then(|v| v.get(i))
                        .unwrap_or(&key.qname);
                    candidates.retain(|(old, _)| old != &id);
                    candidates.push((
                        id,
                        Lease {
                            owner: format!("{key}@{ip}"),
                            target: target.clone(),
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
            if let Some(old) = self.leases.get(&id) {
                if *counter <= PER_FAMILY && old.until == lease.until && old.target == lease.target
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
