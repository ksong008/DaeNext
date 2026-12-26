use super::*;
mod config_assessment;
#[cfg(test)]
#[path = "../tests/unit/runtime/remote_strategy/live_strategy.rs"]
mod live_strategy_tests;
pub use self::config_assessment::*;
mod udp_probe;
pub use self::udp_probe::*;

fn redacted_path_identity(path: &Path) -> String {
    link_hash(&path_string(path))
}
