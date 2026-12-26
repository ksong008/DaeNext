use serde_json::Value;

use crate::*;
use dae_core_types::OutboundIndex;
use dae_ebpf_support::{BpfMatchSet, ConnectivityEvent, ConnectivityKey, RoutingMapEntry};
use dae_routing::IpPrefix;

#[path = "runtime_control/domain_routing.rs"]
mod domain_routing;
#[path = "runtime_control/helpers.rs"]
mod helpers;
#[path = "runtime_control/outbound_connectivity.rs"]
mod outbound_connectivity;
#[path = "runtime_control/reload_control.rs"]
mod reload_control;
#[path = "runtime_control/routing_owner.rs"]
mod routing_owner;
use self::helpers::*;
