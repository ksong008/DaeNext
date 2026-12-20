#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct StableNodeKey(String);

impl StableNodeKey {
    pub fn from_link(link: &str) -> Self {
        Self(dae_outbound_stream::canonical_link_without_display_name(
            link,
        ))
    }

    pub fn from_canonical(value: String) -> Self {
        Self(value)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
#[path = "../tests/unit/node_identity/tests.rs"]
mod tests;
