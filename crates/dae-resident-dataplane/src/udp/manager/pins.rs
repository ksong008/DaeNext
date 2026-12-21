use super::*;
use std::collections::BTreeSet;
use std::ops::{Deref, DerefMut};

type Expiry = (Instant, UdpGenerationPinKey);
type ExpiryIndex = BTreeSet<Expiry>;

pub(super) struct UdpGenerationPins {
    limit: usize,
    extra: Arc<AtomicUsize>,
    entries: HashMap<UdpGenerationPinKey, UdpGenerationPin>,
    next_expiry: Option<Instant>,
    // Build only on the first eviction. Uncongested refreshes stay O(1).
    pressure: Option<ExpiryIndex>,
}

impl UdpGenerationPins {
    pub(super) fn for_profile(profile: &str) -> Self {
        let limit = match profile {
            "high-performance" => 32_768,
            "balanced" => 16_384,
            _ => UDP_GENERATION_PIN_MAX_ENTRIES,
        };
        Self::with_pool(limit.saturating_sub(1), Arc::default())
    }

    pub(super) fn split(profile: &str, count: usize) -> impl Iterator<Item = Self> {
        let pool = Self::for_profile(profile);
        let extra_limit = (pool.limit + 1).saturating_sub(count);
        (0..count).map(move |_| Self::with_pool(extra_limit, pool.extra.clone()))
    }

    fn with_pool(limit: usize, extra: Arc<AtomicUsize>) -> Self {
        Self {
            limit,
            extra,
            entries: HashMap::new(),
            next_expiry: None,
            pressure: None,
        }
    }

    pub(super) fn get_mut(&mut self, key: &UdpGenerationPinKey) -> Option<PinUpdate<'_>> {
        let pin = self.entries.get_mut(key)?;
        Some(PinUpdate {
            pressure: self
                .pressure
                .as_mut()
                .map(|index| (index, (pin.expires_at, *key))),
            pin,
            next_expiry: &mut self.next_expiry,
        })
    }

    pub(super) fn insert(&mut self, key: UdpGenerationPinKey, pin: UdpGenerationPin) {
        // Every shard owns its first slot. Hot shards can borrow the entire
        // remaining budget. Under pressure only the local oldest pin is evicted.
        if !self.entries.is_empty()
            && !self.entries.contains_key(&key)
            && self
                .extra
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                    (n < self.limit).then_some(n + 1)
                })
                .is_err()
        {
            let index = self.pressure.get_or_insert_with(|| {
                self.entries
                    .iter()
                    .map(|(key, pin)| (pin.expires_at, *key))
                    .collect()
            });
            if index
                .pop_first()
                .and_then(|(_, oldest)| self.entries.remove(&oldest))
                .is_none()
            {
                // Keep the hard cap and rebuild a stale index on the next admission.
                self.pressure = None;
                return;
            }
        }
        if let Some(index) = self.pressure.as_mut() {
            if let Some(old) = self.entries.get(&key) {
                index.remove(&(old.expires_at, key));
            }
            index.insert((pin.expires_at, key));
        }
        self.next_expiry = Some(
            self.next_expiry
                .map_or(pin.expires_at, |old| old.min(pin.expires_at)),
        );
        self.entries.insert(key, pin);
    }

    pub(super) fn retain(
        &mut self,
        mut keep: impl FnMut(&UdpGenerationPinKey, &mut UdpGenerationPin) -> bool,
    ) {
        let mut next_expiry: Option<Instant> = None;
        let before = self.entries.len().saturating_sub(1);
        self.entries.retain(|key, pin| {
            let old = pin.expires_at;
            let retained = keep(key, pin);
            if let Some(index) = self.pressure.as_mut()
                && (!retained || old != pin.expires_at)
            {
                index.remove(&(old, *key));
                if retained {
                    index.insert((pin.expires_at, *key));
                }
            }
            if !retained {
                return false;
            }
            next_expiry = Some(next_expiry.map_or(pin.expires_at, |t| t.min(pin.expires_at)));
            true
        });
        let released = before - self.entries.len().saturating_sub(1);
        if released > 0 {
            self.extra.fetch_sub(released, Ordering::Relaxed);
        }
        if self.entries.len() < self.limit / 2 {
            self.pressure = None;
        }
        // A burst must not retain a large table of inline proxy routes forever.
        if self.entries.is_empty() && self.entries.capacity() > UDP_GENERATION_PIN_MAX_ENTRIES {
            self.entries = HashMap::new();
        }
        self.next_expiry = next_expiry;
    }

    pub(super) fn as_map(&self) -> &HashMap<UdpGenerationPinKey, UdpGenerationPin> {
        &self.entries
    }
    pub(super) fn next_expiry(&self) -> Option<Instant> {
        self.next_expiry
    }
}

impl Drop for UdpGenerationPins {
    fn drop(&mut self) {
        self.extra
            .fetch_sub(self.entries.len().saturating_sub(1), Ordering::Relaxed);
    }
}

pub(super) struct PinUpdate<'a> {
    pin: &'a mut UdpGenerationPin,
    pressure: Option<(&'a mut ExpiryIndex, Expiry)>,
    next_expiry: &'a mut Option<Instant>,
}

impl Deref for PinUpdate<'_> {
    type Target = UdpGenerationPin;
    fn deref(&self) -> &Self::Target {
        self.pin
    }
}

impl DerefMut for PinUpdate<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.pin
    }
}

impl Drop for PinUpdate<'_> {
    fn drop(&mut self) {
        if let Some((index, (old, key))) = self.pressure.take()
            && old != self.pin.expires_at
        {
            index.remove(&(old, key));
            index.insert((self.pin.expires_at, key));
        }
        // This is a conservative lower bound, not an exact min after extension.
        // An old deadline may wake early; retain recomputes it during maintenance.
        *self.next_expiry = Some(
            self.next_expiry
                .map_or(self.pin.expires_at, |old| old.min(self.pin.expires_at)),
        );
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/udp/manager/pins.rs"]
mod tests;
