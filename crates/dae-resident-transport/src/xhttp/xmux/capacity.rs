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
#[path = "../../../tests/unit/xhttp/xmux/capacity/tests.rs"]
mod tests;
