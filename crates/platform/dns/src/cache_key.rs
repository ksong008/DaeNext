use std::fmt;
use std::hash::{Hash, Hasher};

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct DnsCacheKey {
    /// Zero is the default resolver view. Named policy views never cross reloads.
    pub view_id: u32,
    /// Effective EDNS subnet or process-unique composite. Zero is plain DNS.
    pub ecs_tag: u64,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DnsCacheKeyView<'a> {
    pub qname: &'a str,
    pub qtype: u16,
    pub qclass: u16,
}

impl DnsCacheKey {
    pub fn new(qname: impl AsRef<str>, qtype: u16, qclass: u16) -> Self {
        Self {
            view_id: 0,
            ecs_tag: 0,
            qname: canonical_name_lowercase(qname.as_ref()),
            qtype,
            qclass,
        }
    }

    pub fn matches_view(&self, view: DnsCacheKeyView<'_>) -> bool {
        self.view_id == 0
            && self.ecs_tag == 0
            && self.qtype == view.qtype
            && self.qclass == view.qclass
            && canonical_name_eq_ignore_ascii_case(&self.qname, view.qname)
    }
}

impl Hash for DnsCacheKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        hash_dns_cache_key_parts(&self.qname, self.qtype, self.qclass, state);
        if self.ecs_tag != 0 {
            self.ecs_tag.hash(state);
        }
        if self.view_id != 0 {
            self.view_id.hash(state);
        }
    }
}

impl Hash for DnsCacheKeyView<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        hash_dns_cache_key_parts(self.qname, self.qtype, self.qclass, state);
    }
}

impl fmt::Display for DnsCacheKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}|{}|{}", self.qname, self.qtype, self.qclass)?;
        if self.view_id != 0 {
            write!(f, "|view={}", self.view_id)?;
        }
        if self.ecs_tag != 0 {
            write!(f, "|ecs={:016x}", self.ecs_tag)?;
        }
        Ok(())
    }
}

pub(crate) fn hash_dns_cache_key_parts<H: Hasher>(
    qname: &str,
    qtype: u16,
    qclass: u16,
    state: &mut H,
) {
    hash_canonical_name_into(qname, state);
    qtype.hash(state);
    qclass.hash(state);
}

pub(crate) fn hash_dns_cache_key_wire_parts<H: Hasher>(
    qname_wire: &[u8],
    qtype: u16,
    qclass: u16,
    state: &mut H,
) {
    hash_canonical_wire_name_into(qname_wire, state);
    qtype.hash(state);
    qclass.hash(state);
}

fn hash_canonical_name_into<H: Hasher>(name: &str, state: &mut H) {
    let canonical;
    let name = if needs_presentation_normalization(name) {
        canonical = canonical_name_lowercase(name);
        canonical.as_str()
    } else {
        name
    };
    // Use identical Hasher calls for presentation and wire lookups. A
    // streaming hash per byte is expensive on every route admission.
    let trimmed = name.trim();
    let body = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if body.is_empty() {
        state.write_u8(b'.');
    } else {
        for label in body.split('.') {
            hash_label(label.as_bytes(), state);
        }
    }
    state.write_u8(0);
}

fn hash_label<H: Hasher>(label: &[u8], state: &mut H) {
    // Escaped canonical labels may be longer than the wire limit. They
    // have already been folded by canonical_name_lowercase.
    if !label.iter().any(u8::is_ascii_uppercase) {
        state.write(label);
    } else if label.len() <= 63 {
        let mut folded = [0; 63];
        folded[..label.len()].copy_from_slice(label);
        folded[..label.len()].make_ascii_lowercase();
        state.write(&folded[..label.len()]);
    } else {
        state.write(&label.to_ascii_lowercase());
    }
    state.write_u8(b'.');
}

fn hash_canonical_wire_name_into<H: Hasher>(mut wire: &[u8], state: &mut H) {
    let mut root = true;
    while let Some((&len, rest)) = wire.split_first() {
        if len == 0 || len > 63 || rest.len() < usize::from(len) {
            break;
        }
        let (label, tail) = rest.split_at(usize::from(len));
        if label.iter().all(|&b| crate::name::literal_byte(b)) {
            hash_label(label, state);
        } else {
            hash_escaped_label(label, state);
        }
        root = false;
        wire = tail;
    }
    if root {
        state.write_u8(b'.');
    }
    state.write_u8(0);
}

#[cold]
fn hash_escaped_label<H: Hasher>(label: &[u8], state: &mut H) {
    let mut escaped = [0; 4 * 63];
    let mut n = 0;
    for &b in label {
        let b = b.to_ascii_lowercase();
        if crate::name::literal_byte(b) {
            escaped[n] = b;
            n += 1;
        } else {
            escaped[n..n + 4].copy_from_slice(&[
                b'\\',
                b'0' + b / 100,
                b'0' + b / 10 % 10,
                b'0' + b % 10,
            ]);
            n += 4;
        }
    }
    state.write(&escaped[..n]);
    state.write_u8(b'.');
}

fn needs_presentation_normalization(name: &str) -> bool {
    name.bytes()
        .any(|byte| byte != b'.' && !crate::name::literal_byte(byte))
}

pub fn canonical_name(name: &str) -> String {
    let trimmed = name.trim();
    if trimmed.ends_with('.') {
        trimmed.to_owned()
    } else {
        format!("{trimmed}.")
    }
}

pub fn canonical_name_lowercase(name: &str) -> String {
    let trimmed = name.trim();
    if needs_presentation_normalization(trimmed) {
        let mut wire = Vec::new();
        if crate::encode_dns_name_into(&mut wire, trimmed).is_ok()
            && let Ok(canonical) = crate::name::canonical_wire_name(&wire)
        {
            return canonical;
        }
    }
    let needs_dot = !trimmed.ends_with('.');
    if !needs_dot && !trimmed.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return trimmed.to_owned();
    }
    let mut out = String::with_capacity(trimmed.len() + usize::from(needs_dot));
    for ch in trimmed.chars() {
        out.push(ch.to_ascii_lowercase());
    }
    if needs_dot {
        out.push('.');
    }
    out
}

pub fn canonical_name_eq_ignore_ascii_case(canonical: &str, candidate: &str) -> bool {
    if needs_presentation_normalization(candidate) {
        return canonical == canonical_name_lowercase(candidate);
    }
    let candidate = candidate.trim();
    if candidate.ends_with('.') {
        canonical.eq_ignore_ascii_case(candidate)
    } else {
        canonical.len() == candidate.len() + 1
            && canonical.as_bytes().last() == Some(&b'.')
            && canonical[..candidate.len()].eq_ignore_ascii_case(candidate)
    }
}

pub fn parse_dns_cache_key(raw: &str) -> Option<DnsCacheKey> {
    let view = parse_dns_cache_key_view(raw)?;
    Some(DnsCacheKey::new(view.qname, view.qtype, view.qclass))
}

pub fn parse_dns_cache_key_view(raw: &str) -> Option<DnsCacheKeyView<'_>> {
    if let Some(last_sep) = raw.rfind('|') {
        let before_class = &raw[..last_sep];
        let class_raw = &raw[last_sep + 1..];
        if let Some(prev_sep) = before_class.rfind('|') {
            let qtype = before_class[prev_sep + 1..].parse::<u16>().ok()?;
            let qclass = class_raw.parse::<u16>().ok()?;
            return Some(DnsCacheKeyView {
                qname: &before_class[..prev_sep],
                qtype,
                qclass,
            });
        }
    }

    let last_dot = raw.rfind('.')?;
    if last_dot == raw.len() - 1 {
        return None;
    }
    let qtype = raw[last_dot + 1..].parse::<u16>().ok()?;
    Some(DnsCacheKeyView {
        qname: &raw[..last_dot],
        qtype,
        qclass: 1,
    })
}

#[cfg(test)]
#[path = "../tests/unit/cache_key.rs"]
mod tests;

#[cfg(test)]
#[path = "../tests/unit/cache_key/label_boundary.rs"]
mod label_boundary_tests;
