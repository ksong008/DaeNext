use std::mem::{align_of, offset_of, size_of};
use std::path::PathBuf;

use serde_json::Value;

use crate::*;

#[path = "ebpf_support/abi_maps.rs"]
mod abi_maps;
#[path = "ebpf_support/aya_smoke.rs"]
mod aya_smoke;
#[path = "ebpf_support/connectivity_routing.rs"]
mod connectivity_routing;
#[path = "ebpf_support/helpers.rs"]
mod helpers;
#[path = "ebpf_support/map_diff.rs"]
mod map_diff;
#[path = "ebpf_support/param.rs"]
mod param;
#[path = "ebpf_support/tc_attach.rs"]
mod tc_attach;
use self::helpers::*;
