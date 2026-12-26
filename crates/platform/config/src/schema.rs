use std::net::SocketAddr;
use std::str::FromStr;

use config_util::{ConfigDuration, FuzzyDecode, fuzzy_decode, is_valid_http_method};

use crate::ast::{Function, Item, Param, RoutingRule, Section};
use crate::dynamic::DynamicFunctionValue;
use crate::error::ConfigError;

mod bootstrap;
mod dedicated_dns;
pub use dedicated_dns::DedicatedDns;
mod build;
mod parser;
mod patch;
mod types;
mod utils;

#[cfg(test)]
#[path = "../tests/unit/schema.rs"]
mod tests;

pub use self::build::{build_config, build_config_owned};
pub use bootstrap::parse_dns_address;
pub use types::*;
