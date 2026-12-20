#[path = "tests/shared.rs"]
mod shared;
pub(super) use self::shared::*;
#[path = "tests/connectivity.rs"]
mod connectivity;
#[path = "tests/geodata_assets.rs"]
mod geodata_assets;
#[path = "tests/plan_compile.rs"]
mod plan_compile;
#[path = "tests/userspace_matcher.rs"]
mod userspace_matcher;
