use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DnsRequestOutboundIndex(pub u8);

impl DnsRequestOutboundIndex {
    pub const REJECT: Self = Self(0xFC);
    pub const ASIS: Self = Self(0xFD);
    pub const LOGICAL_OR: Self = Self(0xFE);
    pub const LOGICAL_AND: Self = Self(0xFF);
    pub const LOGICAL_MASK: Self = Self(0xFE);
    pub const USER_DEFINED_MIN: Self = Self(0);
    pub const USER_DEFINED_MAX: Self = Self(Self::REJECT.0 - 1);

    pub const fn value(self) -> u8 {
        self.0
    }

    pub const fn is_reserved(self) -> bool {
        self.0 > Self::USER_DEFINED_MAX.0
    }
}

impl TryFrom<usize> for DnsRequestOutboundIndex {
    type Error = DnsUserDefinedOutboundIndexError;

    fn try_from(value: usize) -> Result<Self, Self::Error> {
        if value <= Self::USER_DEFINED_MAX.0 as usize {
            Ok(Self(value as u8))
        } else {
            Err(DnsUserDefinedOutboundIndexError { value })
        }
    }
}

impl fmt::Display for DnsRequestOutboundIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::REJECT => f.write_str("reject"),
            Self::ASIS => f.write_str("asis"),
            Self::LOGICAL_OR => f.write_str("<OR>"),
            Self::LOGICAL_AND => f.write_str("<AND>"),
            _ => write!(f, "<index: {}>", self.0),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DnsResponseOutboundIndex(pub u8);

impl DnsResponseOutboundIndex {
    pub const ACCEPT: Self = Self(0xFC);
    pub const REJECT: Self = Self(0xFD);
    pub const LOGICAL_OR: Self = Self(0xFE);
    pub const LOGICAL_AND: Self = Self(0xFF);
    pub const LOGICAL_MASK: Self = Self(0xFE);
    pub const USER_DEFINED_MIN: Self = Self(0);
    pub const USER_DEFINED_MAX: Self = Self(Self::ACCEPT.0 - 1);

    pub const fn value(self) -> u8 {
        self.0
    }

    pub const fn is_reserved(self) -> bool {
        self.0 > Self::USER_DEFINED_MAX.0
    }
}

impl TryFrom<usize> for DnsResponseOutboundIndex {
    type Error = DnsUserDefinedOutboundIndexError;

    fn try_from(value: usize) -> Result<Self, Self::Error> {
        if value <= Self::USER_DEFINED_MAX.0 as usize {
            Ok(Self(value as u8))
        } else {
            Err(DnsUserDefinedOutboundIndexError { value })
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DnsUserDefinedOutboundIndexError {
    value: usize,
}

impl fmt::Display for DnsUserDefinedOutboundIndexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "DNS user-defined outbound index {} exceeds {}",
            self.value,
            DnsRequestOutboundIndex::USER_DEFINED_MAX.value()
        )
    }
}

impl std::error::Error for DnsUserDefinedOutboundIndexError {}

impl fmt::Display for DnsResponseOutboundIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::ACCEPT => f.write_str("accept"),
            Self::REJECT => f.write_str("reject"),
            Self::LOGICAL_OR => f.write_str("<OR>"),
            Self::LOGICAL_AND => f.write_str("<AND>"),
            _ => write!(f, "<index: {}>", self.0),
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/dns/tests.rs"]
mod tests;
