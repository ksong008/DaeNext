use super::*;

#[test]
fn low_memory_shards_require_two_cpus_and_two_workers() {
    use ResidentRuntimeProfile::{Balanced, HighPerformance, LowMemory};
    for (cpus, workers, expected) in [
        (1, 1, 1),
        (1, 2, 1),
        (2, 1, 1),
        (2, 2, 2),
        (8, 1, 1),
        (8, 8, 2),
    ] {
        assert_eq!(default_udp_shards(LowMemory, cpus, workers), expected);
    }
    assert_eq!(default_udp_shards(Balanced, 8, 1), 4);
    assert_eq!(default_udp_shards(HighPerformance, 8, 1), 8);
    assert_eq!(default_udp_shards(HighPerformance, 1, 8), 1);
}
