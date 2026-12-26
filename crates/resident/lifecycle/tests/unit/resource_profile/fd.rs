use super::*;

#[test]
fn startup_table_budget_obeys_profile_and_soft_limit() {
    use ResidentRuntimeProfile::*;
    assert_eq!(warm_target(LowMemory, usize::MAX), 512);
    assert_eq!(warm_target(Balanced, usize::MAX), 4096);
    assert_eq!(warm_target(HighPerformance, usize::MAX), 8192);
    for limit in [0, 127, 255, 256, 511, 1023, 1024, 2049, 8191] {
        let target = warm_target(HighPerformance, limit);
        assert!(target <= limit);
        assert!(target == 0 || target.is_power_of_two());
    }
}

#[test]
fn table_probe_preserves_listener_and_process_limit() {
    let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    let limit = soft_limit();
    let probe = prepare_resident_fd_table(&socket, ResidentRuntimeProfile::LowMemory);
    assert_eq!(socket.local_addr().unwrap(), addr);
    assert_eq!(soft_limit(), limit);
    if let Some(slots) = probe["after"].as_u64() {
        assert!(slots >= probe["before"].as_u64().unwrap());
    }
}
