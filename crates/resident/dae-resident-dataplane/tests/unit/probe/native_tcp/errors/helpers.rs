use super::*;

impl NativeTcpProbeFailure {
    pub(in super::super) fn stage(&self) -> NativeTcpProbeStage {
        self.stage
    }
}
