use super::*;

impl JuicityTransportLease {
    pub fn connection_stable_id(&self) -> usize {
        self.shared.connection.stable_id()
    }
}
