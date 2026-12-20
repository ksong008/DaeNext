use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub fn clone_strings(input: Option<&[String]>) -> Vec<String> {
    input.map_or_else(Vec::new, <[String]>::to_vec)
}

pub fn a_range_u32(n: u32) -> Vec<u32> {
    (0..n).collect()
}

pub fn deduplicate_strings(input: Option<&[String]>) -> Option<Vec<String>> {
    let input = input?;
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(input.len());
    for value in input {
        if seen.insert(value.clone()) {
            out.push(value.clone());
        }
    }
    Some(out)
}

pub fn string_set(input: &[String]) -> BTreeSet<String> {
    input.iter().cloned().collect()
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MapKeysError;

impl fmt::Display for MapKeysError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MapKeys requires map[string]*")
    }
}

impl std::error::Error for MapKeysError {}

pub fn map_keys<T>(map: &BTreeMap<String, T>) -> Vec<String> {
    map.keys().cloned().collect()
}

#[cfg(test)]
#[path = "../tests/unit/collections/tests.rs"]
mod tests;
