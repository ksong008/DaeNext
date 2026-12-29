#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct StableNodeKey(String);

impl StableNodeKey {
    pub fn from_link(link: &str) -> Self {
        if link.contains("->") {
            // A fragment on an earlier hop must not hide the rest of the chain.
            let hops = link
                .split("->")
                .map(|hop| single_key(hop.trim()))
                .collect::<Vec<_>>();
            return Self(format!(
                "chain:{}",
                crate::runtime_link_hash(&serde_json::json!(hops).to_string())
            ));
        }
        Self(single_key(link))
    }

    pub fn from_canonical(value: String) -> Self {
        Self(value)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn single_key(link: &str) -> String {
    if link.starts_with("ssr://")
        && let Ok(parsed) = stream::shadowsocks::ShadowsocksRLink::parse(link)
    {
        // The SSR name is encoded in remarks inside the optional Base64 wrapper.
        return format!(
            "ssr:{}",
            crate::runtime_link_hash(
                &serde_json::json!([
                    parsed.server,
                    parsed.port,
                    parsed.proto,
                    parsed.cipher,
                    parsed.obfs,
                    parsed.password,
                    parsed.proto_param,
                    parsed.obfs_param
                ])
                .to_string()
            )
        );
    }
    stream::canonical_link_without_display_name(link)
}

#[cfg(test)]
#[path = "../tests/unit/node_identity.rs"]
mod tests;
