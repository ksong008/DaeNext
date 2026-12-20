use std::mem::{align_of, offset_of, size_of};
use std::path::PathBuf;

use serde_json::Value;

use crate::*;

#[path = "tests/abi_maps.rs"]
mod abi_maps;
#[path = "tests/aya_smoke.rs"]
mod aya_smoke;
#[path = "tests/connectivity_routing.rs"]
mod connectivity_routing;
#[path = "tests/helpers.rs"]
mod helpers;
#[path = "tests/map_diff.rs"]
mod map_diff;
#[path = "tests/param.rs"]
mod param;
#[path = "tests/tc_attach.rs"]
mod tc_attach;
use self::helpers::*;
