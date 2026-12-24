//! Short-lived address contributions have no independent response template.
//! Store only the lease and identity here. The owner tracker merges all sources.
use super::*;
mod service;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

const PER_FAMILY: usize = 8;
const GRACE: i64 = 5;
const WINDOW: i64 = 15;
#[derive(Clone, Debug, Ord, PartialOrd, Eq, PartialEq)]
pub(super) enum Address {
    Client(IpAddr),
    Service(u16),
}
impl Address {
    fn family(&self) -> u16 {
        match self {
            Self::Client(ip) => {
                if ip.is_ipv4() {
                    1
                } else {
                    28
                }
            }
            Self::Service(kind) => *kind,
        }
    }
}
type Id = (DnsCacheKey, Address, String);
fn targets<'a>(id: &'a Id, lease: &'a Lease) -> impl Iterator<Item = DnsCacheKey> + 'a {
    let family = id.1.family();
    std::iter::once(dependencies::named(&id.0, &id.2, family))
        .chain(
            lease
                .aliases
                .as_deref()
                .unwrap_or_default()
                .iter()
                .map(|name| dependencies::named(&id.0, name, id.0.qtype)),
        )
        .chain(
            lease
                .service
                .iter()
                .flat_map(|s| s.aliases.as_deref().unwrap_or_default())
                .map(move |name| dependencies::named(&id.0, name, family)),
        )
}
#[derive(Clone, Debug)]
pub(super) struct Lease {
    pub owner: String,
    aliases: Option<Arc<[String]>>,
    bitmap: Arc<[u32]>,
    service: Option<Box<service::Binding>>,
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

impl Delta {
    pub(super) fn is_empty(&self) -> bool {
        self.deleted.is_empty() && self.added.is_empty() && self.shorter.is_empty()
    }

    pub fn inserts(&self) -> impl Iterator<Item = DomainRoutingDnsEvent<'_>> {
        self.added.iter().filter_map(|(id, lease)| {
            let ips = match &id.1 {
                Address::Client(ip) => std::slice::from_ref(ip),
                Address::Service(_) => lease.service.as_ref()?.ips.as_slice(),
            };
            Some(DomainRoutingDnsEvent::from_keys(
                &lease.owner,
                &lease.bitmap,
                ips.iter().copied().map(ip_to_key),
            ))
        })
    }
}
impl Index {
    // A formal answer may shorten a target's hints or remove leases of
    // its own name. Unrelated leases need not prevent an inline commit.
    pub(super) fn related(&self, key: &DnsCacheKey) -> bool {
        if self.leases.is_empty() {
            return false;
        }
        self.targets.contains_key(key)
            || [1, 28, 64, 65].into_iter().any(|qtype| {
                let base = DnsCacheKey {
                    qtype,
                    ..key.clone()
                };
                let first = (
                    base.clone(),
                    Address::Client(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
                    String::new(),
                );
                self.leases
                    .range(first..)
                    .next()
                    .is_some_and(|((k, _, _), _)| *k == base)
            })
    }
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
                .get(&(key.clone(), Address::Client(*ip), target.clone()))
                .is_some_and(|l| l.until > now)
        })
    }
    pub fn stage(
        &self,
        answer: &DnsResponseCachePlan,
        denied: &[DnsCacheKey],
        bitmap: Option<&[u32]>,
        change: Option<&Change>,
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
                    if id.0.qtype >= 64 && matches!(id.1, Address::Client(_)) {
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
                        Address::Client(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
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
                } else if !remove.contains(id) && old.service.is_none() {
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
        if let Some(bits) = bitmap
            && !whole
            && (hint || zero)
        {
            let bitmap = Arc::<[u32]>::from(bits);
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
                    let id = (key.clone(), Address::Client(ip), target.clone());
                    candidates.retain(|(old, _)| old != &id);
                    candidates.push((
                        id,
                        Lease {
                            owner: format!("{key}@{ip}@{target}"),
                            bitmap: bitmap.clone(),
                            service: None,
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
                &mut counts[usize::from(id.0.qtype >= 64) * 2 + usize::from(id.1.family() == 28)];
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
        self.bind_services(answer, change, now, limit, &mut delta);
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
