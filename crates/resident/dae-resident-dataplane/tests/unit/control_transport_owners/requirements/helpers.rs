use super::*;

impl ControlTransportOwnerRequirements {
    pub(in super::super) fn with_hysteria2() -> Self {
        Self {
            hysteria2: true,
            ..Self::default()
        }
    }

    pub(in super::super) fn with_h2_carrier() -> Self {
        Self {
            h2_carrier: true,
            ..Self::default()
        }
    }
}
