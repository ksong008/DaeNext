use super::*;

#[test]
fn resource_profiles_keep_xhttp_physical_connections_bounded_and_monotonic() {
    let low = xhttp_physical_connection_limit(ResidentRuntimeProfile::LowMemory);
    let balanced = xhttp_physical_connection_limit(ResidentRuntimeProfile::Balanced);
    let high = xhttp_physical_connection_limit(ResidentRuntimeProfile::HighPerformance);

    assert!(low > 0);
    assert!(low <= balanced);
    assert!(balanced <= high);
}
