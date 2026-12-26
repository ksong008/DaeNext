use super::*;

impl VisionDuplexDriver {
    pub fn new(user_uuid: [u8; 16], initial_payload: Vec<u8>) -> Result<Self, String> {
        Self::new_with_response_prefix(user_uuid, initial_payload, Vec::new())
    }

    pub fn uplink_state(&self) -> VisionUplinkState {
        self.uplink_state
    }

    pub fn downlink_direct(&self) -> bool {
        self.downlink_state == VisionDownlinkState::DirectPass
    }

    pub fn pending_uplink_input_len(&self) -> usize {
        self.pending_uplink_input.len()
    }

    pub fn force_uplink_decision(&mut self, decision: VisionTlsDecision) {
        self.inner_tls.client_tls_observed = true;
        self.inner_tls.decision = decision;
    }

    pub fn force_client_tls_filter_active(&mut self) {
        self.inner_tls.client_tls_observed = true;
    }
}
