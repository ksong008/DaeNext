use std::sync::atomic::{AtomicBool, Ordering};

// Published by the process telemetry sampler independently of allocator purges.
static MEMORY_PRESSURE: AtomicBool = AtomicBool::new(false);

pub fn set_resident_memory_pressure(pressured: bool) {
    MEMORY_PRESSURE.store(pressured, Ordering::Release);
}

pub fn resident_memory_pressure() -> bool {
    MEMORY_PRESSURE.load(Ordering::Acquire)
}

// Extra QUIC connections are optional. Share the latest admission sample
// without touching procfs, cgroup files or a mutex on the stream path.
// Stale pressure must not survive shutdown of the sampling runtime.
static QUIC_PAUSE_UNTIL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn monotonic_ms() -> u64 {
    static ORIGIN: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    ORIGIN
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as u64
}

pub fn publish_quic_pressure(sample: &crate::ResidentMemoryHeadroom) {
    let until = if sample.suppress_quic_growth() {
        monotonic_ms().saturating_add(3000)
    } else {
        0
    };
    QUIC_PAUSE_UNTIL.store(until, Ordering::Release);
}

pub fn quic_growth_paused() -> bool {
    let until = QUIC_PAUSE_UNTIL.load(Ordering::Acquire);
    resident_memory_pressure() || (until != 0 && monotonic_ms() < until)
}
