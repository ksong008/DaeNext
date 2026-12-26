use std::path::Path;

use crate::{ParsedNodeLink, SubscriptionContentKind};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubscriptionSourceIdentity {
    pub id: i64,
    pub link: String,
    pub tag: Option<String>,
    pub use_proxy: bool,
    pub fetch_dns: Option<dae_product_core::DedicatedDns>,
}

#[derive(Clone, Debug)]
pub struct PreparedSubscriptionNode {
    pub stored_link: String,
    pub parsed: ParsedNodeLink,
}

#[derive(Clone, Debug)]
pub struct RejectedSubscriptionNode {
    pub link: String,
    pub reason: String,
}

#[derive(Clone, Debug, Default)]
pub struct PreparedSubscriptionNodes {
    pub admitted: Vec<PreparedSubscriptionNode>,
    pub invalid: Vec<RejectedSubscriptionNode>,
    pub not_admitted: Vec<RejectedSubscriptionNode>,
}

#[derive(Clone, Debug)]
pub struct PreparedSubscriptionRefresh {
    pub content_kind: SubscriptionContentKind,
    pub source_node_count: usize,
    pub invalid_source_count: usize,
    pub empty: bool,
    pub nodes: PreparedSubscriptionNodes,
    pub persist_content: bool,
}

pub enum PersistedSubscriptionContent<'a> {
    Bytes { path: &'a Path, bytes: &'a [u8] },
    StagedFile { path: &'a Path, staging: &'a Path },
}

/// Omitted fields are unchanged on a partial update. Null or a blank input clears the override.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SubscriptionDnsUpdate {
    pub fetch: Option<Option<dae_product_core::DedicatedDns>>,
    pub node: Option<Option<dae_product_core::DedicatedDns>>,
}

impl SubscriptionDnsUpdate {
    pub fn parse(value: &serde_json::Value) -> std::io::Result<Self> {
        let field = |key: &str| -> std::io::Result<_> {
            let Some(value) = value.get(key) else {
                return Ok(None);
            };
            let raw = match value {
                serde_json::Value::Null => "",
                serde_json::Value::String(raw) => raw.trim(),
                _ => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("{key} must be a DNS endpoint"),
                    ));
                }
            };
            if raw.is_empty() {
                return Ok(Some(None));
            }
            let address = raw.parse::<dae_product_core::DedicatedDns>().map_err(|s| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("{key} {s}"))
            })?;
            Ok(Some(Some(address)))
        };
        Ok(Self {
            fetch: field("fetchDns")?,
            node: field("nodeDns")?,
        })
    }
}
