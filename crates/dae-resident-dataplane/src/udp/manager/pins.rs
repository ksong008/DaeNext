use super::*;
use std::collections::BTreeSet;
use std::ops::{Deref, DerefMut};

type Expiry = (Instant, UdpGenerationPinKey);
type ExpiryIndex = BTreeSet<Expiry>;

pub(super) struct UdpGenerationPins {
    limit: usize,
    entries: HashMap<UdpGenerationPinKey, UdpGenerationPin>,
    next_expiry: Option<Instant>,
    // Build only on the first eviction. Uncongested refreshes stay O(1).
    pressure: Option<ExpiryIndex>,
}

#[cfg(test)]
impl Default for UdpGenerationPins {
    fn default() -> Self {
        Self::for_profile("low-memory")
    }
}

impl UdpGenerationPins {
    pub(super) fn for_profile(profile: &str) -> Self {
        let limit = match profile {
            "high-performance" => 32_768,
            "balanced" => 16_384,
            _ => UDP_GENERATION_PIN_MAX_ENTRIES,
        };
        Self {
            limit,
            entries: HashMap::new(),
            next_expiry: None,
            pressure: None,
        }
    }

    #[cfg(test)]
    pub(super) fn get(&self, key: &UdpGenerationPinKey) -> Option<&UdpGenerationPin> {
        self.entries.get(key)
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
        if self.entries.len() >= self.limit && !self.entries.contains_key(&key) {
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
mod tests {
    use super::*;

    fn key(id: u16) -> UdpGenerationPinKey {
        UdpGenerationPinKey {
            peer: SocketAddr::from(([127, 0, 0, 1], id)),
            original_dst: SocketAddr::from(([192, 0, 2, 1], 53)),
        }
    }

    #[test]
    fn balanced_keeps_a_full_reload_working_set_then_releases_the_table() {
        let mut pins = UdpGenerationPins::for_profile("balanced");
        let deadline = Instant::now() + Duration::from_secs(60);
        for id in 0..12_240 {
            pins.insert(
                key(id),
                UdpGenerationPin {
                    requires_sni: false,
                    recheck_quic: false,
                    generation: 1,
                    expires_at: deadline,
                    route: None,
                },
            );
        }
        assert!(pins.pressure.is_none());
        for id in 0..12_240 {
            let mut pin = pins.get_mut(&key(id)).unwrap();
            refresh_udp_generation_pin_expiry(&mut pin, deadline, Duration::from_secs(60), 2);
            assert_eq!(pin.expires_at, deadline);
        }
        pins.retain(|_, pin| pin.expires_at > deadline);
        assert_eq!(pins.entries.capacity(), 0);
        assert!(pins.next_expiry().is_none());
    }

    #[test]
    fn mutations_keep_a_conservative_deadline_and_maintenance_recomputes_it() {
        let mut pins = UdpGenerationPins::default();
        let now = Instant::now();
        for step in 0..10_000_u64 {
            let id = (step % 73) as u16;
            if step % 7 == 0 {
                pins.retain(|key, _| key.peer.port() != id);
            } else if let Some(mut pin) = pins.get_mut(&key(id)) {
                pin.expires_at = now + Duration::from_millis((step * 37) % 2000);
            } else {
                pins.insert(
                    key(id),
                    UdpGenerationPin {
                        requires_sni: false,
                        recheck_quic: false,
                        generation: 1,
                        expires_at: now + Duration::from_millis(step % 2000),
                        route: None,
                    },
                );
            }
            if let Some(actual) = pins.as_map().values().map(|pin| pin.expires_at).min() {
                assert!(pins.next_expiry().is_some_and(|cached| cached <= actual));
            }
        }
        pins.retain(|_, _| false);
        assert!(pins.next_expiry().is_none());
        pins.insert(
            key(1),
            UdpGenerationPin {
                requires_sni: false,
                recheck_quic: false,
                generation: 1,
                expires_at: now,
                route: None,
            },
        );
        assert_eq!(pins.next_expiry(), Some(now));
    }

    #[tokio::test]
    async fn expiry_timer_can_be_disabled_and_rearmed_with_an_earlier_pin() {
        let now = Instant::now();
        let mut pins = UdpGenerationPins::default();
        pins.insert(
            key(1),
            UdpGenerationPin {
                requires_sni: false,
                recheck_quic: false,
                generation: 1,
                expires_at: now + Duration::from_secs(60),
                route: None,
            },
        );
        let timer = time::sleep_until(time::Instant::from_std(pins.next_expiry().unwrap()));
        tokio::pin!(timer);
        pins.retain(|_, _| false);
        assert!(pins.next_expiry().is_none());
        pins.insert(
            key(2),
            UdpGenerationPin {
                requires_sni: false,
                recheck_quic: false,
                generation: 2,
                expires_at: now,
                route: None,
            },
        );
        timer
            .as_mut()
            .reset(time::Instant::from_std(pins.next_expiry().unwrap()));
        time::timeout(Duration::from_secs(1), timer).await.unwrap();
        pins.retain(|_, pin| pin.expires_at > Instant::now());
        assert!(pins.next_expiry().is_none());
    }
}

#[test]
fn pressure_index_tracks_refresh_and_bulk_expiry() {
    let key = |id: u16| UdpGenerationPinKey {
        peer: ([127, 0, 0, 1], id).into(),
        original_dst: ([192, 0, 2, 1], 53).into(),
    };
    let now = Instant::now();
    let pin = |id: u16| UdpGenerationPin {
        requires_sni: false,
        recheck_quic: false,
        generation: 1,
        route: None,
        expires_at: now + Duration::from_millis(id as u64),
    };
    let mut table = UdpGenerationPins::default();
    let limit = UDP_GENERATION_PIN_MAX_ENTRIES as u16;
    for id in 0..limit {
        table.insert(key(id), pin(id));
    }
    assert!(table.pressure.is_none());
    table.insert(key(limit), pin(limit));
    table.get_mut(&key(1)).unwrap().expires_at = now + Duration::from_secs(60);
    table.insert(key(limit + 1), pin(limit + 1));
    assert!(table.get(&key(1)).is_some() && table.get(&key(2)).is_none());
    if std::env::var_os("DAE_MEASURE_PINS").is_some() {
        let mut times = Vec::new();
        for id in limit + 2..limit + 4098 {
            let start = Instant::now();
            table.insert(key(id), pin(id));
            times.push(start.elapsed().as_nanos());
        }
        times.sort_unstable();
        let start = Instant::now();
        for i in 0..4096u16 {
            table.get_mut(&key(1)).unwrap().expires_at =
                now + Duration::from_millis(60000 + u64::from(i));
        }
        eprintln!(
            "PINS replace_p50_ns={} replace_p99_ns={} refresh_avg_ns={}",
            times[2048],
            times[4055],
            start.elapsed().as_nanos() / 4096
        );
    }
    table.pressure = Some(ExpiryIndex::new());
    let fresh = limit + 4098;
    table.insert(key(fresh), pin(fresh));
    assert_eq!(table.entries.len(), usize::from(limit));
    assert!(table.pressure.is_none());
    table.insert(key(fresh), pin(fresh));
    assert!(table.get(&key(fresh)).is_some());
    assert_eq!(table.entries.len(), usize::from(limit));
    table.retain(|k, _| k.peer.port() == 1);
    assert!(table.pressure.is_none());
    assert_eq!(table.entries.len(), 1);
}
