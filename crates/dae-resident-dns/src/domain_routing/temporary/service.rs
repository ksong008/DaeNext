//! A service can name an address owner outside the matched suffix. Preserve
//! the policy name's bitmap only for a verified, live service binding.
use super::*;

#[derive(Clone, Debug)]
pub(super) struct Binding {
    pub ips: Vec<IpAddr>,
    pub aliases: Option<Arc<[String]>>,
}

impl Index {
    pub(super) fn bind_services(
        &self,
        answer: &DnsResponseCachePlan,
        change: Option<&Change>,
        now: i64,
        limit: usize,
        delta: &mut Delta,
    ) {
        if answer.entry.ips.is_empty() {
            return;
        }
        let key = &answer.key;
        let mut links = BTreeMap::<Id, Lease>::new();
        match key.qtype {
            1 | 28 => {
                for id in self.targets.get(key).into_iter().flatten() {
                    if id.0.qtype < 64 || id.0.qname == key.qname || id.2 != key.qname {
                        continue;
                    }
                    if let Some(old) = self.leases.get(id)
                        && old.until > now
                    {
                        let binding = (id.0.clone(), Address::Service(key.qtype), id.2.clone());
                        if links.get(&binding).is_none_or(|v| v.until < old.until) {
                            links.insert(binding, old.clone());
                        }
                    }
                }
            }
            64 | 65 => {
                for (id, lease) in &delta.added {
                    if id.2 != id.0.qname {
                        links.insert(
                            (id.0.clone(), Address::Service(id.1.family()), id.2.clone()),
                            lease.clone(),
                        );
                    }
                }
            }
            _ => return,
        }
        for (id, mut lease) in links {
            let family = id.1.family();
            if !self.leases.contains_key(&id) {
                // Bound the number of different targets even when a service
                // rotates its hints faster than their short expiry window.
                let first = (id.0.clone(), Address::Service(family), String::new());
                let live = self
                    .leases
                    .range(first..)
                    .take_while(|(k, _)| k.0 == id.0 && k.1 == id.1)
                    .count();
                let pending = delta
                    .added
                    .iter()
                    .filter(|(k, _)| k.0 == id.0 && k.1 == id.1)
                    .count();
                if live + pending >= PER_FAMILY {
                    continue;
                }
            }
            let cached;
            let entry = if matches!(key.qtype, 64 | 65) {
                let Some(c) = change else { continue };
                let Some(source) = &c.source else { continue };
                let target = dependencies::named(key, &id.2, family);
                let Some(snapshot) = c.cache.service_addresses(&source.with_base(target), now)
                else {
                    continue;
                };
                cached = snapshot;
                &cached
            } else {
                &answer.entry
            };
            let old = self.leases.get(&id);
            let mut ips: Vec<_> = entry
                .ips
                .iter()
                .copied()
                .filter(|ip| ip.is_ipv4() == (family == 1))
                .take(PER_FAMILY)
                .collect();
            if ips.is_empty() {
                continue;
            }
            if answer.min_ttl == 0 && matches!(key.qtype, 1 | 28) {
                // The existing service window is already at most 15s. Retain
                // earlier rotating addresses only for its remaining lifetime.
                if let Some(binding) = old
                    .filter(|v| v.until > now)
                    .and_then(|v| v.service.as_ref())
                {
                    for ip in &binding.ips {
                        if ips.len() >= PER_FAMILY {
                            break;
                        }
                        if !ips.contains(ip) {
                            ips.push(*ip);
                        }
                    }
                }
            } else {
                lease.until = lease
                    .until
                    .min(entry.original_deadline_unix)
                    .min(entry.deadline_unix);
            }
            if lease.until <= now {
                continue;
            }
            if let Some(old) = old {
                if !delta.deleted.iter().any(|(key, _)| key == &id) {
                    delta.deleted.push((id.clone(), old.clone()));
                }
            } else if self.leases.len() + delta.added.len() >= limit + delta.deleted.len() {
                // Never evict an address just delivered to a client to make
                // room for a supplementary service binding.
                continue;
            }
            lease.owner = format!("{}@service-{family}@{}", id.0, id.2);
            lease.service = Some(Box::new(Binding {
                ips,
                aliases: entry.aliases.clone(),
            }));
            delta.added.push((id, lease));
        }
    }
}
