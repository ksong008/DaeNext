use std::net::{IpAddr, Ipv6Addr};
use std::str::FromStr;
use std::sync::Arc;

use crate::RoutingError;

mod index;
use self::index::IpPrefixLookup;

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct IpPrefix {
    addr: IpAddr,
    bits: u8,
}

#[derive(Clone, Debug)]
pub struct SharedIpPrefixSet {
    prefixes: Arc<[IpPrefix]>,
    lookup: IpPrefixLookup,
}

impl From<Arc<[IpPrefix]>> for SharedIpPrefixSet {
    fn from(prefixes: Arc<[IpPrefix]>) -> Self {
        Self {
            lookup: IpPrefixLookup::for_prefixes(&prefixes),
            prefixes,
        }
    }
}

impl SharedIpPrefixSet {
    pub fn new(prefixes: impl IntoIterator<Item = IpPrefix>) -> Self {
        Self::from(prefixes.into_iter().collect::<Arc<[_]>>())
    }

    pub fn as_slice(&self) -> &[IpPrefix] {
        &self.prefixes
    }

    pub fn iter(&self) -> std::slice::Iter<'_, IpPrefix> {
        self.as_slice().iter()
    }

    pub fn contains(&self, addr: IpAddr) -> bool {
        self.lookup.contains(&self.prefixes, addr)
    }

    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.prefixes, &other.prefixes)
    }
}

impl PartialEq for SharedIpPrefixSet {
    fn eq(&self, other: &Self) -> bool {
        self.prefixes == other.prefixes
    }
}

impl Eq for SharedIpPrefixSet {}

impl IpPrefix {
    pub fn new(addr: IpAddr, bits: u8) -> Result<Self, RoutingError> {
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if bits > max {
            return Err(RoutingError::InvalidPrefixBits {
                input: format!("{addr}/{bits}"),
                bits,
            });
        }
        Ok(Self { addr, bits })
    }

    pub fn parse(input: &str) -> Result<Self, RoutingError> {
        let Some((addr, bits)) = input.split_once('/') else {
            let addr = IpAddr::from_str(input)
                .map_err(|_| RoutingError::InvalidPrefix(input.to_owned()))?;
            let bits = if addr.is_ipv4() { 32 } else { 128 };
            return Ok(Self { addr, bits });
        };

        let addr =
            IpAddr::from_str(addr).map_err(|_| RoutingError::InvalidPrefix(input.to_owned()))?;
        let bits = bits
            .parse::<u8>()
            .map_err(|_| RoutingError::InvalidPrefix(input.to_owned()))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if bits > max {
            return Err(RoutingError::InvalidPrefixBits {
                input: input.to_owned(),
                bits,
            });
        }
        Ok(Self { addr, bits })
    }

    pub const fn bits(&self) -> u8 {
        self.bits
    }

    pub const fn addr(&self) -> IpAddr {
        self.addr
    }

    pub fn contains(&self, addr: IpAddr) -> bool {
        match (self.addr, addr) {
            (IpAddr::V4(prefix), IpAddr::V4(addr)) => prefix_contains(
                u32::from(prefix) as u128,
                u32::from(addr) as u128,
                self.bits,
                32,
            ),
            (IpAddr::V6(prefix), IpAddr::V6(addr)) => {
                prefix_contains(ipv6_to_u128(prefix), ipv6_to_u128(addr), self.bits, 128)
            }
            _ => false,
        }
    }
}

impl FromStr for IpPrefix {
    type Err = RoutingError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl std::fmt::Display for IpPrefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.bits)
    }
}

pub fn parse_prefixes_to_strings(inputs: &[impl AsRef<str>]) -> Result<Vec<String>, RoutingError> {
    inputs
        .iter()
        .map(|input| IpPrefix::parse(input.as_ref()).map(|prefix| prefix.to_string()))
        .collect()
}

fn prefix_contains(prefix: u128, addr: u128, bits: u8, width: u8) -> bool {
    if bits == 0 {
        return true;
    }
    let shift = width - bits;
    (prefix >> shift) == (addr >> shift)
}

fn ipv6_to_u128(addr: Ipv6Addr) -> u128 {
    u128::from_be_bytes(addr.octets())
}

#[cfg(test)]
#[path = "../tests/unit/prefix.rs"]
mod tests;
