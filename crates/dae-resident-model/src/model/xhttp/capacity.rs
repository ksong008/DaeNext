use dae_resident_core::{ResidentRuntimeProfile, ResidentRuntimeProfileSelection};

const LOW_MEMORY_XHTTP_PHYSICAL_CONNECTION_LIMIT: usize = 1;
const BALANCED_XHTTP_PHYSICAL_CONNECTION_LIMIT: usize = 2;
const HIGH_PERFORMANCE_XHTTP_PHYSICAL_CONNECTION_LIMIT: usize = 4;

pub(super) fn selected_xhttp_physical_connection_limit() -> usize {
    xhttp_physical_connection_limit(ResidentRuntimeProfileSelection::selected().profile)
}

fn xhttp_physical_connection_limit(profile: ResidentRuntimeProfile) -> usize {
    match profile {
        ResidentRuntimeProfile::LowMemory => LOW_MEMORY_XHTTP_PHYSICAL_CONNECTION_LIMIT,
        ResidentRuntimeProfile::Balanced => BALANCED_XHTTP_PHYSICAL_CONNECTION_LIMIT,
        ResidentRuntimeProfile::HighPerformance => HIGH_PERFORMANCE_XHTTP_PHYSICAL_CONNECTION_LIMIT,
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/model/xhttp/capacity/tests.rs"]
mod tests;
