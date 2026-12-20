use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct OutboundIndex(pub u8);

impl OutboundIndex {
    pub const DIRECT: Self = Self(0);
    pub const BLOCK: Self = Self(1);
    pub const USER_DEFINED_MIN: Self = Self(2);
    pub const MUST_RULES: Self = Self(0xFC);
    pub const CONTROL_PLANE_ROUTING: Self = Self(0xFD);
    pub const LOGICAL_OR: Self = Self(0xFE);
    pub const LOGICAL_AND: Self = Self(0xFF);
    pub const LOGICAL_MASK: Self = Self(0xFE);
    pub const USER_DEFINED_MAX: Self = Self(Self::MUST_RULES.0 - 1);

    pub const fn value(self) -> u8 {
        self.0
    }

    pub fn is_reserved(self) -> bool {
        self.0 <= Self::BLOCK.0 || self.0 >= Self::MUST_RULES.0
    }
}

impl OutboundIndex {
    pub const fn try_from_user_offset(offset: usize) -> Result<Self, &'static str> {
        let value = Self::USER_DEFINED_MIN.0 as usize + offset;
        if value > Self::USER_DEFINED_MAX.0 as usize {
            return Err("user outbound index exceeds reserved control range");
        }
        Ok(Self(value as u8))
    }
}

impl fmt::Display for OutboundIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::MUST_RULES => f.write_str("must_rules"),
            Self::DIRECT => f.write_str("direct"),
            Self::BLOCK => f.write_str("block"),
            Self::CONTROL_PLANE_ROUTING => f.write_str("<Control Plane Routing>"),
            Self::LOGICAL_OR => f.write_str("<OR>"),
            Self::LOGICAL_AND => f.write_str("<AND>"),
            _ => write!(f, "<index: {}>", self.0),
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/outbound/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "../tests/unit/outbound/outbound_index_tests.rs"]
mod outbound_index_tests;
