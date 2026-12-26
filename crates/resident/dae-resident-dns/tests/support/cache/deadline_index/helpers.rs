use super::*;

impl ResidentDnsCacheDeadlineIndex {
    pub(in super::super) fn len(&self) -> usize {
        self.entries.len()
    }
}
