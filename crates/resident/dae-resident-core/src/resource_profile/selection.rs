use super::{
    RESIDENT_RUNTIME_PROFILE_ENV, ResidentRuntimeProfile, select_resident_runtime_profile,
};
use std::cell::Cell;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU8, Ordering};

// Only the physical replacement path publishes a new selection. Zero keeps
// the standalone or environment policy separate from DaedNext's auto mode.
static ACTIVE: AtomicU8 = AtomicU8::new(0);
const AUTO: u8 = 1;
const LOW: u8 = 2;
const BALANCED: u8 = 3;
const HIGH: u8 = 4;

thread_local! {
    static PREPARING: Cell<Option<u8>> = const { Cell::new(None) };
}

fn policy(name: &str) -> u8 {
    if std::env::var_os(RESIDENT_RUNTIME_PROFILE_ENV).is_some() {
        return 0;
    }
    match ResidentRuntimeProfile::parse(name) {
        Some(ResidentRuntimeProfile::LowMemory) => LOW,
        Some(ResidentRuntimeProfile::Balanced) => BALANCED,
        Some(ResidentRuntimeProfile::HighPerformance) => HIGH,
        None => AUTO,
    }
}

fn manual_profile(code: u8) -> Option<ResidentRuntimeProfile> {
    match code {
        LOW => Some(ResidentRuntimeProfile::LowMemory),
        BALANCED => Some(ResidentRuntimeProfile::Balanced),
        HIGH => Some(ResidentRuntimeProfile::HighPerformance),
        _ => None,
    }
}

pub(super) fn configured_profile() -> Option<ResidentRuntimeProfile> {
    manual_profile(
        PREPARING
            .get()
            .unwrap_or_else(|| ACTIVE.load(Ordering::Acquire)),
    )
}

impl ResidentRuntimeProfile {
    // Transport limits can be read on every frame. Cache only the immutable
    // environment / memory decision, never the first configured manual tier.
    pub(super) fn current() -> Self {
        static FALLBACK: OnceLock<ResidentRuntimeProfile> = OnceLock::new();
        configured_profile().unwrap_or_else(|| {
            *FALLBACK.get_or_init(|| {
                let env = std::env::var(RESIDENT_RUNTIME_PROFILE_ENV).ok();
                select_resident_runtime_profile(env.as_deref()).profile
            })
        })
    }
}

pub fn daed_configured_runtime_profile() -> Option<&'static str> {
    match ACTIVE.load(Ordering::Acquire) {
        AUTO => Some("auto"),
        code => manual_profile(code).map(ResidentRuntimeProfile::name),
    }
}

pub fn activate_daed_runtime_profile(name: &str) {
    ACTIVE.store(policy(name), Ordering::Release);
}

/// Synchronous plan compilation creates DNS caches before the old dataplane
/// stops. Only the compiler thread may observe the candidate during preflight.
pub fn with_prepared_runtime_profile<T>(name: &str, prepare: impl FnOnce() -> T) -> T {
    struct Restore(Option<u8>);
    impl Drop for Restore {
        fn drop(&mut self) {
            PREPARING.set(self.0);
        }
    }
    let _restore = Restore(PREPARING.replace(Some(policy(name))));
    prepare()
}
