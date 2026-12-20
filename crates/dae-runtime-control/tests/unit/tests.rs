use serde_json::Value;

use crate::*;
use dae_core_types::OutboundIndex;
use dae_ebpf_support::{BpfMatchSet, ConnectivityEvent, ConnectivityKey, RoutingMapEntry};
use dae_routing::IpPrefix;

#[path = "tests/domain_routing.rs"]
mod domain_routing;
#[path = "tests/helpers.rs"]
mod helpers;
#[path = "tests/outbound_connectivity.rs"]
mod outbound_connectivity;
#[path = "tests/reload_control.rs"]
mod reload_control;
#[path = "tests/routing_owner.rs"]
mod routing_owner;
use self::helpers::*;
