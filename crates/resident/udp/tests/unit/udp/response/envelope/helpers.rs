use super::*;

impl UdpResponseEnvelope {
    pub(in crate::udp) fn payload_for_test(&self) -> &[u8] {
        &self.payload
    }

    pub(in crate::udp) fn with_session_ownership(
        mut self,
        session_ownership: &'static str,
    ) -> Self {
        self.session_ownership = session_ownership;
        self
    }
}
