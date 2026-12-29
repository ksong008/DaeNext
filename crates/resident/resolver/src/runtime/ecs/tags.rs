//! Inline the common case. The high half is reserved for exact interned
//! combinations. Never recycle their epochs, even across plan replacements.
use super::*;
use std::sync::atomic::AtomicU64;

pub(super) fn encode(p: Option<Prefix>) -> Option<u64> {
    Some(match p {
        None => 0,
        Some(Prefix(IpAddr::V4(a), n @ 0..=32)) => ((1 + n as u64) << 56) | u32::from(a) as u64,
        Some(Prefix(IpAddr::V6(a), n @ 0..=56)) => {
            ((34 + n as u64) << 56) | (u128::from(a) >> 72) as u64
        }
        _ => return None,
    })
}
pub(super) fn decode(tag: u64) -> Option<Prefix> {
    match (tag >> 56) as u8 {
        n @ 1..=33 => Some(Prefix(IpAddr::V4((tag as u32).into()), n - 1)),
        n @ 34..=90 => Some(Prefix(IpAddr::V6(((tag as u128) << 72).into()), n - 34)),
        _ => None,
    }
}
const CAPACITY: usize = 4096;
static EPOCH: AtomicU64 = AtomicU64::new(1);
#[derive(Default, Debug)]
pub(super) struct Handles {
    by_key: BTreeMap<Arc<PartitionKey>, (u64, u64)>,
    lru: BTreeMap<u64, Arc<PartitionKey>>,
    tick: u64,
}
impl Handles {
    pub(super) fn intern(&mut self, key: PartitionKey) -> Option<u64> {
        self.tick = self.tick.checked_add(1)?;
        if let Some((tag, tick)) = self.by_key.get_mut(&key) {
            let k = self.lru.remove(tick)?;
            *tick = self.tick;
            self.lru.insert(*tick, k);
            return Some(*tag);
        }
        let epoch = EPOCH
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < 1 << 47).then_some(n + 1)
            })
            .ok()?;
        let slot = if self.by_key.len() == CAPACITY {
            let (_, old) = self.lru.pop_first()?;
            self.by_key.remove(&old)?.0 & 0xffff
        } else {
            self.by_key.len() as u64
        };
        let tag = (1 << 63) | (epoch << 16) | slot;
        let key = Arc::new(key);
        self.by_key.insert(key.clone(), (tag, self.tick));
        self.lru.insert(self.tick, key);
        Some(tag)
    }
}
