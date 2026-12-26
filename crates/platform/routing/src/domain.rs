use hashbrown::HashTable;
use std::borrow::Cow;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::sync::{Arc, Weak};

use aho_corasick::AhoCorasick;
use regex::{Regex, RegexSet};

use crate::RoutingError;

const DOMAIN_SET_INDEX_MIN_PATTERNS: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DomainKey {
    Full,
    Keyword,
    Suffix,
    Regex,
}

impl TryFrom<&str> for DomainKey {
    type Error = RoutingError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl std::str::FromStr for DomainKey {
    type Err = RoutingError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "full" => Ok(Self::Full),
            "keyword" => Ok(Self::Keyword),
            "suffix" => Ok(Self::Suffix),
            "regex" => Ok(Self::Regex),
            _ => Err(RoutingError::InvalidDomainKey(value.to_owned())),
        }
    }
}

#[derive(Clone, Debug)]
pub struct DomainMatcher {
    bit_length: usize,
    sets: Vec<DomainSet>,
}

#[derive(Clone, Debug)]
struct DomainSet {
    bit_index: usize,
    data: SharedDomainSet,
}

#[derive(Clone, Debug)]
pub struct SharedDomainSet {
    inner: Arc<SharedDomainSetInner>,
}

#[derive(Clone, Debug)]
pub struct WeakSharedDomainSet {
    inner: Weak<SharedDomainSetInner>,
}

#[derive(Debug)]
struct SharedDomainSetInner {
    key: DomainKey,
    patterns: Arc<[String]>,
    regex: Arc<[Regex]>,
    index: Option<SharedDomainSetIndex>,
}

#[derive(Debug)]
enum SharedDomainSetIndex {
    Full(PatternIndex),
    Keyword(AhoCorasick),
    Suffix(PatternIndex),
    Regex(RegexSet),
}

#[derive(Debug)]
struct PatternIndex {
    hash: RandomState,
    slots: HashTable<u32>,
    position_mask: u32,
    has_leading_dot: bool,
}

// Low bits address the immutable pattern slice. Spare bits carry a hash
// fingerprint so most misses never need to fetch a String. Even when no
// bits are spare, a hit always requires equality with the full pattern.
impl PatternIndex {
    fn new(patterns: &[String]) -> Option<Self> {
        let count = u32::try_from(patterns.len()).ok()?;
        let position_mask = count
            .checked_next_power_of_two()
            .map_or(u32::MAX, |n| n - 1);
        let hash = RandomState::new();
        let mut slots = HashTable::with_capacity(patterns.len());
        let mut has_leading_dot = false;
        for (i, pattern) in (0..count).zip(patterns) {
            has_leading_dot |= pattern.starts_with('.');
            let h = Self::pattern_hash(&hash, pattern);
            let tag = h as u32 & !position_mask;
            slots
                .entry(
                    h,
                    |&slot| {
                        slot & !position_mask == tag
                            && &patterns[(slot & position_mask) as usize] == pattern
                    },
                    |&slot| Self::pattern_hash(&hash, &patterns[(slot & position_mask) as usize]),
                )
                .or_insert(tag | i);
        }
        Some(Self {
            hash,
            slots,
            position_mask,
            has_leading_dot,
        })
    }

    // Each key is one normalized string. Feed its bytes in one write
    // using the same per-index seed for insertion, rehashing and lookup.
    fn pattern_hash(hash: &RandomState, name: &str) -> u64 {
        let mut state = hash.build_hasher();
        state.write(name.as_bytes());
        state.finish()
    }

    fn contains(&self, patterns: &[String], name: &str) -> bool {
        let h = Self::pattern_hash(&self.hash, name);
        let mask = self.position_mask;
        let tag = h as u32 & !mask;
        self.slots
            .find(h, |&slot| {
                slot & !mask == tag && patterns[(slot & mask) as usize] == name
            })
            .is_some()
    }

    fn matches_suffix(&self, patterns: &[String], domain: &str) -> bool {
        let mut candidate = domain;
        loop {
            if (!self.has_leading_dot || !candidate.starts_with('.'))
                && self.contains(patterns, candidate)
            {
                return true;
            }
            let Some(dot) = candidate.find('.') else {
                return false;
            };
            if self.has_leading_dot && self.contains(patterns, &candidate[dot..]) {
                return true;
            }
            candidate = &candidate[dot + 1..];
        }
    }
}

impl SharedDomainSet {
    pub fn new(
        patterns: impl IntoIterator<Item = impl Into<String>>,
        key: DomainKey,
    ) -> Result<Self, RoutingError> {
        Self::from_vec(patterns.into_iter().map(Into::into).collect(), key)
    }

    pub fn from_vec(raw_patterns: Vec<String>, key: DomainKey) -> Result<Self, RoutingError> {
        let patterns = normalize_patterns(raw_patterns, key);
        let regex = if key == DomainKey::Regex {
            regex_vec(&patterns)?
        } else {
            Vec::new()
        };
        let index = SharedDomainSetIndex::new(key, &patterns)?;
        Ok(Self {
            inner: Arc::new(SharedDomainSetInner {
                key,
                patterns: Arc::from(patterns),
                regex: Arc::from(regex),
                index,
            }),
        })
    }

    pub fn key(&self) -> DomainKey {
        self.inner.key
    }

    pub fn patterns(&self) -> &[String] {
        &self.inner.patterns
    }

    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    pub fn downgrade(&self) -> WeakSharedDomainSet {
        WeakSharedDomainSet {
            inner: Arc::downgrade(&self.inner),
        }
    }

    fn matches_normalized(&self, domain: &str) -> bool {
        if let Some(index) = self.inner.index.as_ref() {
            return index.matches(domain, self.patterns());
        }
        linear_domain_set_matches(self.key(), domain, self.patterns(), &self.inner.regex)
    }
}

impl WeakSharedDomainSet {
    pub fn upgrade(&self) -> Option<SharedDomainSet> {
        self.inner.upgrade().map(|inner| SharedDomainSet { inner })
    }
}

impl PartialEq for SharedDomainSet {
    fn eq(&self, other: &Self) -> bool {
        self.key() == other.key() && self.patterns() == other.patterns()
    }
}

impl Eq for SharedDomainSet {}

impl DomainMatcher {
    pub fn new(bit_length: usize) -> Self {
        Self {
            bit_length,
            sets: Vec::new(),
        }
    }

    pub fn add_set(
        &mut self,
        bit_index: usize,
        patterns: impl IntoIterator<Item = impl Into<String>>,
        key: DomainKey,
    ) -> Result<(), RoutingError> {
        self.add_shared_set(bit_index, SharedDomainSet::new(patterns, key)?);
        Ok(())
    }

    pub fn add_shared_set(&mut self, bit_index: usize, data: SharedDomainSet) {
        self.sets.push(DomainSet { bit_index, data });
    }

    pub fn match_domain_bitmap(&self, domain: &str) -> Vec<u32> {
        let mut bitmap = vec![0; self.bitmap_words()];
        self.fill_bitmap(domain, &mut bitmap);
        bitmap
    }

    pub fn match_domain_bitmap_into(&self, domain: &str, bitmap: &mut [u32]) -> Vec<u32> {
        match self.fill_domain_bitmap(domain, bitmap) {
            Ok(words) => bitmap[..words].to_vec(),
            Err(_) => self.match_domain_bitmap(domain),
        }
    }

    pub fn fill_domain_bitmap(
        &self,
        domain: &str,
        bitmap: &mut [u32],
    ) -> Result<usize, RoutingError> {
        let words = self.bitmap_words();
        if bitmap.len() < words {
            return Err(RoutingError::InvalidFixture(format!(
                "domain bitmap buffer too short: got {}, want {words}",
                bitmap.len()
            )));
        }
        let bitmap = &mut bitmap[..words];
        bitmap.fill(0);
        self.fill_bitmap(domain, bitmap);
        Ok(words)
    }

    pub const fn bit_length(&self) -> usize {
        self.bit_length
    }

    pub fn bitmap_words(&self) -> usize {
        self.bit_length.div_ceil(32)
    }

    fn fill_bitmap(&self, domain: &str, bitmap: &mut [u32]) {
        let domain = normalize_query_domain(domain);
        for set in &self.sets {
            if set.bit_index >= self.bit_length || bitmap_has(bitmap, set.bit_index) {
                continue;
            }
            if set.data.matches_normalized(&domain) {
                bitmap[set.bit_index / 32] |= 1 << (set.bit_index % 32);
            }
        }
    }
}

impl SharedDomainSetIndex {
    fn new(key: DomainKey, patterns: &[String]) -> Result<Option<Self>, RoutingError> {
        if patterns.len() < DOMAIN_SET_INDEX_MIN_PATTERNS {
            return Ok(None);
        }
        match key {
            DomainKey::Full => Ok(PatternIndex::new(patterns).map(Self::Full)),
            DomainKey::Keyword => {
                if patterns.iter().any(String::is_empty) {
                    return Ok(None);
                }
                AhoCorasick::new(patterns.iter().map(String::as_str))
                    .map(Self::Keyword)
                    .map(Some)
                    .map_err(|err| {
                        RoutingError::InvalidFixture(format!(
                            "invalid keyword domain set index: {err}"
                        ))
                    })
            }
            DomainKey::Suffix => Ok(PatternIndex::new(patterns).map(Self::Suffix)),
            DomainKey::Regex => Ok(Some(Self::Regex(regex_set(patterns)?))),
        }
    }

    fn matches(&self, domain: &str, patterns: &[String]) -> bool {
        match self {
            Self::Full(index) => index.contains(patterns, domain),
            Self::Keyword(index) => index.is_match(domain),
            Self::Suffix(index) => index.matches_suffix(patterns, domain),
            Self::Regex(regex) => regex.is_match(domain),
        }
    }
}

fn regex_set(patterns: &[String]) -> Result<RegexSet, RoutingError> {
    RegexSet::new(patterns).map_err(|_| {
        patterns
            .iter()
            .find(|pattern| Regex::new(pattern).is_err())
            .cloned()
            .map(RoutingError::InvalidRegex)
            .unwrap_or_else(|| RoutingError::InvalidFixture("invalid regex set".to_owned()))
    })
}

fn regex_vec(patterns: &[String]) -> Result<Vec<Regex>, RoutingError> {
    patterns
        .iter()
        .map(|pattern| Regex::new(pattern).map_err(|_| RoutingError::InvalidRegex(pattern.clone())))
        .collect()
}

fn linear_domain_set_matches(
    key: DomainKey,
    domain: &str,
    patterns: &[String],
    regex: &[Regex],
) -> bool {
    match key {
        DomainKey::Full => patterns
            .iter()
            .any(|pattern| domain.eq_ignore_ascii_case(pattern.trim_end_matches('.'))),
        DomainKey::Keyword => patterns.iter().any(|pattern| domain.contains(pattern)),
        DomainKey::Suffix => patterns
            .iter()
            .any(|pattern| suffix_matches(domain, pattern)),
        DomainKey::Regex => regex.iter().any(|regex| regex.is_match(domain)),
    }
}

fn suffix_matches(domain: &str, pattern: &str) -> bool {
    if let Some(stripped) = pattern.strip_prefix('.') {
        has_label_suffix(domain, stripped)
    } else {
        domain == pattern || has_label_suffix(domain, pattern)
    }
}

fn has_label_suffix(domain: &str, suffix: &str) -> bool {
    domain.len() > suffix.len()
        && domain.ends_with(suffix)
        && domain.as_bytes()[domain.len() - suffix.len() - 1] == b'.'
}

fn normalize_patterns(patterns: Vec<String>, key: DomainKey) -> Vec<String> {
    match key {
        DomainKey::Full | DomainKey::Keyword => patterns
            .into_iter()
            .map(|pattern| pattern.trim_end_matches('.').to_ascii_lowercase())
            .collect(),
        DomainKey::Suffix => patterns
            .into_iter()
            .map(|pattern| pattern.trim_end_matches('.').to_ascii_lowercase())
            .collect(),
        DomainKey::Regex => patterns,
    }
}

fn normalize_query_domain(domain: &str) -> Cow<'_, str> {
    let trimmed = domain.trim_end_matches('.');
    if trimmed.bytes().any(|ch| ch.is_ascii_uppercase()) {
        Cow::Owned(trimmed.to_ascii_lowercase())
    } else if trimmed.len() == domain.len() {
        Cow::Borrowed(domain)
    } else {
        Cow::Borrowed(trimmed)
    }
}

fn bitmap_has(bitmap: &[u32], bit: usize) -> bool {
    bitmap
        .get(bit / 32)
        .map(|word| ((word >> (bit % 32)) & 1) != 0)
        .unwrap_or(false)
}

#[cfg(test)]
#[path = "../tests/unit/domain.rs"]
mod tests;
