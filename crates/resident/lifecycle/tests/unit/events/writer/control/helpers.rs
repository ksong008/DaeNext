use super::*;

impl ResidentEventWriterHandle {
    pub(in super::super) fn control_with_timeout(
        &self,
        build: impl FnOnce(ResidentEventWriterAck) -> ResidentEventWriterCommand,
        timeout: Duration,
    ) -> std::io::Result<()> {
        self.control_until(build, deadline_after(timeout))
    }
}
