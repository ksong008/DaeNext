use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::GeoDataError;
use crate::wire::{
    decode_entry_bytes, entries_from_list, read_length_delimited, read_varint, skip_field, string,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GeoIp {
    pub country_code: String,
    pub cidrs: Vec<String>,
    pub inverse_match: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GeoSite {
    pub country_code: String,
    pub domains: Vec<Domain>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Domain {
    pub domain_type: DomainType,
    pub value: String,
    pub attributes: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DomainType {
    Plain,
    Regex,
    RootDomain,
    Full,
}

impl DomainType {
    pub fn wire_name(self) -> &'static str {
        match self {
            Self::Plain => "Plain",
            Self::Regex => "Regex",
            Self::RootDomain => "RootDomain",
            Self::Full => "Full",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoadResult<T> {
    pub decode_ok: bool,
    pub fallback_ok: bool,
    pub decoded_entry_bytes: usize,
    pub value: T,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GeoDataSummary {
    pub category_count: usize,
    pub item_count: usize,
}

pub fn summarize_geoip_bytes(data: &[u8]) -> Result<GeoDataSummary, GeoDataError> {
    summarize_list(data, count_geoip_cidrs)
}

pub fn summarize_geosite_bytes(data: &[u8]) -> Result<GeoDataSummary, GeoDataError> {
    summarize_list(data, count_geosite_rules)
}

pub fn load_geoip_bytes(data: &[u8], code: &str) -> Result<LoadResult<GeoIp>, GeoDataError> {
    match decode_entry_bytes(data, code) {
        Ok(entry) => load_geoip_entry_bytes(&entry),
        Err(err) if err.is_full_read_fallback_candidate() => {
            let (value, decoded_entry_bytes) = find_geoip_from_list(data, code)?;
            Ok(LoadResult {
                decode_ok: false,
                fallback_ok: true,
                decoded_entry_bytes,
                value,
            })
        }
        Err(GeoDataError::CodeNotFound) => Err(GeoDataError::CountryCodeNotFound(code.to_owned())),
        Err(err) => Err(err),
    }
}

pub fn load_geoip_entry_bytes(entry: &[u8]) -> Result<LoadResult<GeoIp>, GeoDataError> {
    Ok(LoadResult {
        decode_ok: true,
        fallback_ok: false,
        decoded_entry_bytes: entry.len(),
        value: parse_geoip_entry(entry)?,
    })
}

pub fn load_geosite_bytes(data: &[u8], code: &str) -> Result<LoadResult<GeoSite>, GeoDataError> {
    match decode_entry_bytes(data, code) {
        Ok(entry) => load_geosite_entry_bytes(&entry),
        Err(err) if err.is_full_read_fallback_candidate() => {
            let (value, decoded_entry_bytes) = find_geosite_from_list(data, code)?;
            Ok(LoadResult {
                decode_ok: false,
                fallback_ok: true,
                decoded_entry_bytes,
                value,
            })
        }
        Err(GeoDataError::CodeNotFound) => Err(GeoDataError::GeoSiteCodeNotFound(code.to_owned())),
        Err(err) => Err(err),
    }
}

pub fn load_geosite_entry_bytes(entry: &[u8]) -> Result<LoadResult<GeoSite>, GeoDataError> {
    Ok(LoadResult {
        decode_ok: true,
        fallback_ok: false,
        decoded_entry_bytes: entry.len(),
        value: parse_geosite_entry(entry)?,
    })
}

/// Validate every nested record before publishing a downloaded asset.
/// Both lists use the same container tags, so counting those tags is insufficient.
pub fn validate_geoip_bytes(data: &[u8]) -> Result<GeoDataSummary, GeoDataError> {
    summarize_list(data, |entry| validate_entry(entry, true))
}

pub fn validate_geosite_bytes(data: &[u8]) -> Result<GeoDataSummary, GeoDataError> {
    summarize_list(data, |entry| validate_entry(entry, false))
}

fn validate_entry(mut entry: &[u8], ip: bool) -> Result<usize, GeoDataError> {
    let mut code = "";
    let mut count = 0;
    while !entry.is_empty() {
        let tag = read_varint(&mut entry)?;
        match (tag >> 3, tag & 7) {
            (1, 2) => {
                code = std::str::from_utf8(read_length_delimited(&mut entry)?)
                    .map_err(|_| GeoDataError::InvalidUtf8)?
            }
            (2, 2) => {
                let item = read_length_delimited(&mut entry)?;
                if ip {
                    decode_cidr(item)?;
                } else if parse_domain(item)?.value.trim().is_empty() {
                    return Err(GeoDataError::InvalidGeodataFile);
                }
                count += 1;
            }
            (_, wire) => skip_field(wire, &mut entry)?,
        }
    }
    if code.trim().is_empty() {
        return Err(GeoDataError::InvalidGeodataFile);
    }
    Ok(count)
}

fn summarize_list(
    data: &[u8],
    count_entry_items: fn(&[u8]) -> Result<usize, GeoDataError>,
) -> Result<GeoDataSummary, GeoDataError> {
    let mut input = data;
    let mut summary = GeoDataSummary::default();
    while !input.is_empty() {
        let tag = read_varint(&mut input)?;
        match (tag >> 3, tag & 0x07) {
            (1, 2) => {
                let entry = read_length_delimited(&mut input)?;
                summary.category_count += 1;
                summary.item_count += count_entry_items(entry)?;
            }
            (_, wire_type) => skip_field(wire_type, &mut input)?,
        }
    }
    Ok(summary)
}

fn count_geoip_cidrs(entry: &[u8]) -> Result<usize, GeoDataError> {
    count_repeated_message_field(entry, 2)
}

fn count_geosite_rules(entry: &[u8]) -> Result<usize, GeoDataError> {
    count_repeated_message_field(entry, 2)
}

fn count_repeated_message_field(entry: &[u8], target_field: u64) -> Result<usize, GeoDataError> {
    let mut input = entry;
    let mut count = 0;
    while !input.is_empty() {
        let tag = read_varint(&mut input)?;
        match (tag >> 3, tag & 0x07) {
            (field, 2) if field == target_field => {
                validate_nested_message(read_length_delimited(&mut input)?)?;
                count += 1;
            }
            (_, wire_type) => skip_field(wire_type, &mut input)?,
        }
    }
    Ok(count)
}

fn validate_nested_message(data: &[u8]) -> Result<(), GeoDataError> {
    let mut input = data;
    while !input.is_empty() {
        let tag = read_varint(&mut input)?;
        skip_field(tag & 0x07, &mut input)?;
    }
    Ok(())
}

fn find_geoip_from_list(data: &[u8], code: &str) -> Result<(GeoIp, usize), GeoDataError> {
    for entry in entries_from_list(data)? {
        let decoded_entry_bytes = entry.len();
        let geoip = parse_geoip_entry(&entry)?;
        if geoip.country_code.eq_ignore_ascii_case(code) {
            return Ok((geoip, decoded_entry_bytes));
        }
    }
    Err(GeoDataError::CountryCodeNotFound(code.to_owned()))
}

fn find_geosite_from_list(data: &[u8], code: &str) -> Result<(GeoSite, usize), GeoDataError> {
    for entry in entries_from_list(data)? {
        let decoded_entry_bytes = entry.len();
        let geosite = parse_geosite_entry(&entry)?;
        if geosite.country_code.eq_ignore_ascii_case(code) {
            return Ok((geosite, decoded_entry_bytes));
        }
    }
    Err(GeoDataError::GeoSiteCodeNotFound(code.to_owned()))
}

fn parse_geoip_entry(entry: &[u8]) -> Result<GeoIp, GeoDataError> {
    let mut input = entry;
    let mut country_code = String::new();
    let mut cidrs = Vec::new();
    let mut inverse_match = false;
    while !input.is_empty() {
        let tag = read_varint(&mut input)?;
        match (tag >> 3, tag & 0x07) {
            (1, 2) => country_code = string(read_length_delimited(&mut input))?,
            (2, 2) => cidrs.push(parse_cidr(read_length_delimited(&mut input)?)?),
            (3, 0) => inverse_match = read_varint(&mut input)? != 0,
            (_, wire_type) => skip_field(wire_type, &mut input)?,
        }
    }
    Ok(GeoIp {
        country_code,
        cidrs,
        inverse_match,
    })
}

fn parse_geosite_entry(entry: &[u8]) -> Result<GeoSite, GeoDataError> {
    let mut input = entry;
    let mut country_code = String::new();
    let mut domains = Vec::new();
    while !input.is_empty() {
        let tag = read_varint(&mut input)?;
        match (tag >> 3, tag & 0x07) {
            (1, 2) => country_code = string(read_length_delimited(&mut input))?,
            (2, 2) => domains.push(parse_domain(read_length_delimited(&mut input)?)?),
            (_, wire_type) => skip_field(wire_type, &mut input)?,
        }
    }
    Ok(GeoSite {
        country_code,
        domains,
    })
}

fn parse_cidr(data: &[u8]) -> Result<String, GeoDataError> {
    let (addr, prefix) = decode_cidr(data)?;
    Ok(format!("{addr}/{prefix}"))
}

fn decode_cidr(data: &[u8]) -> Result<(IpAddr, u32), GeoDataError> {
    let mut input = data;
    let mut ip: &[u8] = &[];
    let mut prefix = 0_u32;
    while !input.is_empty() {
        let tag = read_varint(&mut input)?;
        match (tag >> 3, tag & 0x07) {
            (1, 2) => ip = read_length_delimited(&mut input)?,
            (2, 0) => {
                let raw = read_varint(&mut input)?;
                prefix = u32::try_from(raw).map_err(|_| GeoDataError::InvalidCidrPrefix(raw))?;
            }
            (_, wire_type) => skip_field(wire_type, &mut input)?,
        }
    }

    let addr = match ip.len() {
        4 => IpAddr::V4(Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3])),
        16 => {
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(ip);
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        length => return Err(GeoDataError::InvalidIpLength(length)),
    };
    let max_prefix = if ip.len() == 4 { 32 } else { 128 };
    if prefix > max_prefix {
        return Err(GeoDataError::InvalidCidrPrefix(u64::from(prefix)));
    }
    Ok((addr, prefix))
}

fn parse_domain(data: &[u8]) -> Result<Domain, GeoDataError> {
    let mut input = data;
    let mut domain_type = DomainType::Plain;
    let mut value = String::new();
    let mut attributes = Vec::new();
    while !input.is_empty() {
        let tag = read_varint(&mut input)?;
        match (tag >> 3, tag & 0x07) {
            (1, 0) => domain_type = domain_type_from_u64(read_varint(&mut input)?),
            (2, 2) => value = string(read_length_delimited(&mut input))?,
            (3, 2) => attributes.push(parse_attribute_key(read_length_delimited(&mut input)?)?),
            (_, wire_type) => skip_field(wire_type, &mut input)?,
        }
    }
    Ok(Domain {
        domain_type,
        value,
        attributes,
    })
}

fn parse_attribute_key(data: &[u8]) -> Result<String, GeoDataError> {
    let mut input = data;
    let mut key = String::new();
    while !input.is_empty() {
        let tag = read_varint(&mut input)?;
        match (tag >> 3, tag & 0x07) {
            (1, 2) => key = string(read_length_delimited(&mut input))?,
            (_, wire_type) => skip_field(wire_type, &mut input)?,
        }
    }
    Ok(key)
}

fn domain_type_from_u64(value: u64) -> DomainType {
    match value {
        1 => DomainType::Regex,
        2 => DomainType::RootDomain,
        3 => DomainType::Full,
        _ => DomainType::Plain,
    }
}

#[cfg(test)]
#[path = "../tests/unit/model.rs"]
mod tests;
