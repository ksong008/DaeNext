//! One configured upstream index identifies a transport and endpoint for
//! this DNS generation. Only a successful plain control reply is evidence.
use super::*;
use std::{collections::VecDeque, time::Instant};

pub(super) const PERIOD: Duration = Duration::from_secs(300);
const MAX_REFUSED: usize = 64; // per configured upstream and address family
type Endpoint = (u8, bool);

#[derive(Debug)]
struct Gate {
    until: Instant,
    testing: AtomicBool,
}

impl Gate {
    fn new(now: Instant) -> Arc<Self> {
        Arc::new(Self {
            until: now + PERIOD,
            testing: AtomicBool::new(false),
        })
    }
}

#[derive(Debug)]
struct Refusal {
    name: String,
    qtype: u16,
    subnet: Prefix,
    gate: Arc<Gate>,
}

#[derive(Debug, Default)]
struct History {
    first: Option<(String, Instant)>,
    incompatible: Option<Arc<Gate>>,
    refused: VecDeque<Refusal>,
}

impl History {
    fn find(&mut self, key: &DnsCacheKey, subnet: Prefix) -> Option<Arc<Gate>> {
        let i = self
            .refused
            .iter()
            .position(|r| r.qtype == key.qtype && r.subnet == subnet && r.name == key.qname)?;
        let item = self.refused.remove(i)?;
        let gate = Arc::clone(&item.gate);
        self.refused.push_back(item);
        Some(gate)
    }
}

#[derive(Debug)]
pub(super) struct Registry {
    // No lock or name allocation on the normal path before the first refusal.
    active: [AtomicBool; 256],
    entries: Mutex<BTreeMap<Endpoint, History>>,
}

impl Default for Registry {
    fn default() -> Self {
        Self {
            active: std::array::from_fn(|_| AtomicBool::new(false)),
            entries: Mutex::default(),
        }
    }
}

pub(super) enum Decision {
    Normal,
    Plain,
    Trial(Trial),
}

pub(super) struct Trial {
    gate: Arc<Gate>,
}

impl Trial {
    // Do not reserve a half-open probe during cache lookup or admission.
    fn claim(gate: Arc<Gate>) -> Option<Self> {
        gate.testing
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()?;
        Some(Self { gate })
    }
}

impl Drop for Trial {
    fn drop(&mut self) {
        // A cancelled transport or losing race never leaves the gate stuck.
        self.gate.testing.store(false, Ordering::Release);
    }
}

impl Registry {
    pub(super) fn active(&self, index: u8) -> bool {
        self.active[usize::from(index)].load(Ordering::Acquire)
    }

    pub(super) fn check(
        &self,
        index: u8,
        subnet: Prefix,
        key: &DnsCacheKey,
        now: Instant,
        claim: bool,
    ) -> Decision {
        if !self.active(index) {
            return Decision::Normal;
        }
        let Ok(mut entries) = self.entries.lock() else {
            return Decision::Plain;
        };
        let Some(h) = entries.get_mut(&(index, subnet.0.is_ipv6())) else {
            return Decision::Normal;
        };
        let local = h.find(key, subnet);
        let mut due = None;
        for gate in [local, h.incompatible.clone()].into_iter().flatten() {
            if now < gate.until || gate.testing.load(Ordering::Acquire) {
                return Decision::Plain;
            }
            due = Some(gate);
        }
        match due {
            None => Decision::Normal,
            Some(_) if !claim => Decision::Normal,
            Some(gate) => Trial::claim(gate).map_or(Decision::Plain, Decision::Trial),
        }
    }

    pub(super) fn recovered(&self, index: u8, subnet: Prefix, trial: &Trial) {
        let Ok(mut entries) = self.entries.lock() else {
            return;
        };
        let Some(h) = entries.get_mut(&(index, subnet.0.is_ipv6())) else {
            return;
        };
        // Compare identities so late probes cannot clear a newer cooldown.
        if h.incompatible
            .as_ref()
            .is_some_and(|g| Arc::ptr_eq(g, &trial.gate))
        {
            h.incompatible = None;
        }
        h.refused.retain(|v| !Arc::ptr_eq(&v.gate, &trial.gate));
        if !entries
            .iter()
            .any(|(&(id, _), h)| id == index && (h.incompatible.is_some() || !h.refused.is_empty()))
        {
            self.active[usize::from(index)].store(false, Ordering::Release);
        }
    }

    pub(super) fn rejected(
        &self,
        index: u8,
        subnet: Prefix,
        key: &DnsCacheKey,
        refused: bool,
        trial: Option<&Trial>,
        now: Instant,
    ) -> bool {
        let Ok(mut entries) = self.entries.lock() else {
            return false;
        };
        let h = entries.entry((index, subnet.0.is_ipv6())).or_default();
        let own = |gate: &Arc<Gate>| trial.is_some_and(|t| Arc::ptr_eq(gate, &t.gate));
        if let Some(g) = &h.incompatible {
            if !own(g) {
                return false;
            }
            // A previously incompatible server can now reject just one name.
            if refused {
                h.incompatible = None;
            }
        }
        if refused {
            if let Some(g) = h.find(key, subnet) {
                if !own(&g) {
                    return false;
                }
                h.refused.pop_back();
            }
            if h.refused.len() >= MAX_REFUSED {
                // Never evict an in-flight trial to admit a random new name.
                let Some(pos) = h
                    .refused
                    .iter()
                    .position(|r| !r.gate.testing.load(Ordering::Acquire))
                else {
                    return false;
                };
                h.refused.remove(pos);
            }
            h.refused.push_back(Refusal {
                name: key.qname.clone(),
                qtype: key.qtype,
                subnet,
                gate: Gate::new(now),
            });
        } else {
            if h.incompatible.is_none() {
                // Require two independent names within one observation window.
                match &h.first {
                    Some((name, until)) if now < *until => {
                        if *name == key.qname {
                            return false;
                        }
                    }
                    _ => {
                        h.first = Some((key.qname.clone(), now + PERIOD));
                        return false;
                    }
                }
            }
            h.first = None;
            h.incompatible = Some(Gate::new(now));
        }
        self.active[usize::from(index)].store(true, Ordering::Release);
        true
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/runtime/ecs/cooldown.rs"]
mod tests;
