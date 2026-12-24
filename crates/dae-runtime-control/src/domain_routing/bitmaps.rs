use super::*;
pub(super) fn or_bitmap(dst: &mut [u32; 32], src: &[u32; 32]) {
    for (dst, src) in dst.iter_mut().zip(src.iter()) {
        *dst |= *src;
    }
}

impl types::IpState {
    /// Compute the remaining union without mutating the live row before
    /// external commit. The caller supplies each removed owner at most once.
    pub(super) fn without<'a>(
        &self,
        removed: impl Iterator<Item = &'a [u32; 32]>,
    ) -> ([u32; 32], bool) {
        let Some(counts) = &self.counts else {
            return if removed.count() >= self.owners.len() {
                ([0; 32], false)
            } else {
                (self.merged, true)
            };
        };
        let mut dropped = HashMap::new();
        for bits in removed {
            *dropped.entry(bits).or_insert(0usize) += 1;
        }
        if dropped.is_empty() {
            return (self.merged, true);
        }
        let mut bitmap = [0; 32];
        let mut present = false;
        for (bits, n) in counts.iter() {
            if dropped.get(bits).copied().unwrap_or_default() < *n {
                or_bitmap(&mut bitmap, bits);
                present = true;
            }
        }
        (bitmap, present)
    }

    pub(super) fn add(&mut self, name: &str, bits: [u32; 32]) {
        let n = self.owners.len();
        if !self.owners.insert(name.to_owned()) {
            return;
        }
        if n == 0 {
            self.merged = bits;
        } else if bits != self.merged || self.counts.is_some() {
            let counts = self
                .counts
                .get_or_insert_with(|| Box::new(HashMap::from([(self.merged, n)])));
            *counts.entry(bits).or_default() += 1;
            or_bitmap(&mut self.merged, &bits);
        }
    }

    pub(super) fn remove(&mut self, name: &str, bits: &[u32; 32]) {
        if !self.owners.remove(name) {
            return;
        }
        if self.owners.is_empty() {
            self.merged = [0; 32];
            self.counts = None;
            return;
        }
        let Some(counts) = &mut self.counts else {
            return;
        };
        if let Some(n) = counts.get_mut(bits) {
            *n -= 1;
            if *n != 0 {
                return;
            }
        }
        counts.remove(bits);
        self.merged = [0; 32];
        for remaining in counts.keys() {
            or_bitmap(&mut self.merged, remaining);
        }
        if counts.len() == 1 {
            self.counts = None;
        }
    }
}
