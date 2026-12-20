mod envelope;
mod fixed_target;

pub use self::envelope::UdpExchangeResult;
pub use self::fixed_target::{
    UdpFixedTargetExpectation, UdpFixedTargetPayload, UdpFixedTargetValidation,
    UdpResponseDropReason, UdpResponseIdentityEvidence, UdpResponseIdentityToken,
    UdpSessionFixedTarget,
};

#[cfg(test)]
#[path = "../../tests/unit/udp/response/tests.rs"]
mod tests;
