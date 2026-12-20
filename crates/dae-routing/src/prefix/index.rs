use std::net::IpAddr;
use std::sync::Arc;

use super::IpPrefix;

// The permanent routing benchmarks compare the retained linear path at 32
// entries with the indexed crossover at 64 entries for IPv4 and IPv6. Keep
// this policy tied to those cases rather than a deployment-specific rule set.
const PREFIX_INDEX_MIN_PREFIXES: usize = 64;

#[derive(Clone, Debug)]
pub(super) enum IpPrefixLookup {
    Linear,
    Indexed(Arc<IpRangeIndex>),
}

impl IpPrefixLookup {
    pub(super) fn for_prefixes(prefixes: &[IpPrefix]) -> Self {
        if prefixes.len() < PREFIX_INDEX_MIN_PREFIXES {
            return Self::Linear;
        }
        Self::Indexed(Arc::new(IpRangeIndex::new(prefixes)))
    }

    pub(super) fn contains(&self, prefixes: &[IpPrefix], addr: IpAddr) -> bool {
        match self {
            Self::Linear => prefixes.iter().any(|prefix| prefix.contains(addr)),
            Self::Indexed(index) => index.contains(addr),
        }
    }

    #[cfg(test)]
    fn is_indexed(&self) -> bool {
        matches!(self, Self::Indexed(_))
    }
}

#[derive(Clone, Debug)]
pub(super) struct IpRangeIndex {
    ipv4: Vec<PrefixRange<u32>>,
    ipv6: Vec<PrefixRange<u128>>,
}

impl IpRangeIndex {
    fn new(prefixes: &[IpPrefix]) -> Self {
        let ipv4_count = prefixes
            .iter()
            .filter(|prefix| prefix.addr().is_ipv4())
            .count();
        let mut ipv4 = Vec::with_capacity(ipv4_count);
        let mut ipv6 = Vec::with_capacity(prefixes.len() - ipv4_count);
        for prefix in prefixes {
            match prefix.addr() {
                IpAddr::V4(addr) => {
                    let mask = prefix_mask_u32(prefix.bits());
                    let start = u32::from(addr) & mask;
                    ipv4.push(PrefixRange {
                        start,
                        end: start | !mask,
                    });
                }
                IpAddr::V6(addr) => {
                    let mask = prefix_mask_u128(prefix.bits());
                    let start = u128::from(addr) & mask;
                    ipv6.push(PrefixRange {
                        start,
                        end: start | !mask,
                    });
                }
            }
        }
        Self {
            ipv4: merge_ranges(ipv4),
            ipv6: merge_ranges(ipv6),
        }
    }

    fn contains(&self, addr: IpAddr) -> bool {
        match addr {
            IpAddr::V4(addr) => range_contains(&self.ipv4, u32::from(addr)),
            IpAddr::V6(addr) => range_contains(&self.ipv6, u128::from(addr)),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct PrefixRange<T> {
    start: T,
    end: T,
}

trait RangeValue: Copy + Ord {
    fn next_saturating(self) -> Self;
}

impl RangeValue for u32 {
    fn next_saturating(self) -> Self {
        self.saturating_add(1)
    }
}

impl RangeValue for u128 {
    fn next_saturating(self) -> Self {
        self.saturating_add(1)
    }
}

fn merge_ranges<T: RangeValue>(mut ranges: Vec<PrefixRange<T>>) -> Vec<PrefixRange<T>> {
    ranges.sort_unstable_by(|left, right| {
        left.start
            .cmp(&right.start)
            .then_with(|| left.end.cmp(&right.end))
    });
    if ranges.is_empty() {
        return ranges;
    }
    let mut merged_end = 0;
    for current in 1..ranges.len() {
        let range = ranges[current];
        let previous = &mut ranges[merged_end];
        if range.start <= previous.end.next_saturating() {
            previous.end = previous.end.max(range.end);
        } else {
            merged_end += 1;
            ranges[merged_end] = range;
        }
    }
    ranges.truncate(merged_end + 1);
    ranges
}

fn range_contains<T: Copy + Ord>(ranges: &[PrefixRange<T>], value: T) -> bool {
    let insertion = ranges.partition_point(|range| range.start <= value);
    insertion > 0 && value <= ranges[insertion - 1].end
}

fn prefix_mask_u32(bits: u8) -> u32 {
    if bits == 0 {
        0
    } else {
        u32::MAX << (u32::BITS - u32::from(bits))
    }
}

fn prefix_mask_u128(bits: u8) -> u128 {
    if bits == 0 {
        0
    } else {
        u128::MAX << (u128::BITS - u32::from(bits))
    }
}

#[cfg(test)]
#[path = "../../tests/unit/prefix/index/tests.rs"]
mod tests;
