use super::*;

impl UdpBatchReceiver {
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn force_next_errno(&mut self, errno: i32) {
        self.forced_errno = Some(errno);
    }
}
