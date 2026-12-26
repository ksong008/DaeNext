pub mod domain;
pub mod error;
pub mod prefix;
mod route_index;
pub use route_index::RouteIndex;
pub mod trie;
pub mod userspace;

pub use domain::{DomainKey, DomainMatcher, SharedDomainSet, WeakSharedDomainSet};
pub use error::RoutingError;
pub use prefix::{IpPrefix, SharedIpPrefixSet, parse_prefixes_to_strings};
pub use trie::{PrefixSet, ValidChars};
pub use userspace::{
    Query, RoutingDomainSet, RoutingLpmSet, RoutingMatchKind, RoutingMatchSet, RoutingMatcher,
    RoutingSharedDomainSet, RoutingSharedLpmSet,
};
