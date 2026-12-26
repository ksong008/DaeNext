use super::*;

impl TuicTransportLease {
    pub fn instance_id(&self) -> u64 {
        self.transport.instance_id
    }
}
