use super::*;

impl ResidentDataplaneMetrics {
    pub fn proxied_doh3_cleanup_snapshot(&self) -> Value {
        self.proxied_doh3_cleanup.snapshot()
    }
}
