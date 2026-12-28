mod bbr2;
pub(crate) use bbr2::Bbr2;
use std::fmt;
use std::sync::Arc;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum QuicCongestionController {
    Bbr,
    /// Opt in with TUIC `congestion_control=bbr2`. Plain `bbr` keeps
    /// Quinn BBR on TUIC and the existing BBR2 policy on Juicity.
    Bbr2,
    Cubic,
    NewReno,
}

impl QuicCongestionController {
    pub fn from_config(value: &str) -> Result<Self, QuicCongestionControllerError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "bbr" => Ok(Self::Bbr),
            "bbr2" => Ok(Self::Bbr2),
            "cubic" => Ok(Self::Cubic),
            "new_reno" | "new-reno" | "reno" => Ok(Self::NewReno),
            _ => Err(QuicCongestionControllerError),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bbr => "bbr",
            Self::Bbr2 => "bbr2",
            Self::Cubic => "cubic",
            Self::NewReno => "new_reno",
        }
    }

    pub(crate) fn install_juicity(self, transport: &mut quinn::TransportConfig) {
        if self == Self::Bbr {
            transport.congestion_controller_factory(Arc::new(bbr2::Bbr2Config));
        } else {
            self.install(transport);
        }
    }

    pub fn install(self, transport: &mut quinn::TransportConfig) {
        match self {
            Self::Bbr => transport
                .congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default())),
            Self::Bbr2 => transport.congestion_controller_factory(Arc::new(bbr2::Bbr2Config)),
            Self::Cubic => transport
                .congestion_controller_factory(Arc::new(quinn::congestion::CubicConfig::default())),
            Self::NewReno => transport.congestion_controller_factory(Arc::new(
                quinn::congestion::NewRenoConfig::default(),
            )),
        };
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuicCongestionControllerError;

impl fmt::Display for QuicCongestionControllerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("unsupported QUIC congestion controller")
    }
}

impl std::error::Error for QuicCongestionControllerError {}
