use super::ResidentXhttpXmuxPlan;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct XhttpXmuxConnectionCapacity {
    preferred: usize,
    limit: usize,
}

impl XhttpXmuxConnectionCapacity {
    pub fn from_plan(plan: &ResidentXhttpXmuxPlan) -> Self {
        Self {
            preferred: plan.sampled_connection_target(),
            limit: plan.physical_connection_limit(),
        }
    }

    // Preserve custom XMUX targets and concurrency contracts. Only the
    // standard high-performance H3 pool keeps extra slots for pressure.
    pub(super) fn h3_normal(self, plan: &ResidentXhttpXmuxPlan) -> Self {
        if !self.tracks_pending() {
            return self;
        }
        let mut default = ResidentXhttpXmuxPlan::official_default();
        default.runtime_generation = plan.runtime_generation;
        default.physical_connection_limit = plan.physical_connection_limit;
        if *plan == default {
            Self {
                preferred: 2,
                limit: 2,
            }
        } else {
            self
        }
    }

    pub(super) fn tracks_pending(self) -> bool {
        self.limit > 2
    }

    pub fn should_fill_preferred(self, reusable: usize, opening: usize) -> bool {
        self.preferred > 0 && reusable.saturating_add(opening) < self.preferred
    }

    pub fn can_open(self, reusable: usize, opening: usize) -> bool {
        reusable.saturating_add(opening) < self.limit
    }

    pub fn can_start_opening(self, reusable: usize, opening: usize) -> bool {
        self.can_open(reusable, opening) && (opening == 0 || self.preferred > 0)
    }
}

pub fn can_release_retiring_owner(open_usage: i32) -> bool {
    open_usage <= 0
}

#[cfg(test)]
#[path = "../../../tests/unit/xhttp/xmux/capacity.rs"]
mod tests;
