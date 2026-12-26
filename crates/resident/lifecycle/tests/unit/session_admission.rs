use super::*;

#[test]
fn simultaneous_direct_and_proxy_starts_share_sampled_memory_even_with_a_fixed_count() {
    let admission = ResidentUdpSessionAdmission::new(Some(308));
    let direct = UDP_DIRECT_SESSION_RESERVATION_BYTES as u64;
    let proxy = UDP_SESSION_RESERVATION_BYTES as u64;
    admission.refresh_sample(Some(1), true, Some((0, direct + proxy)), Some(false));
    std::thread::scope(|scope| {
        let first = scope.spawn(|| admission.try_acquire_proxy().unwrap());
        let second = scope.spawn(|| admission.try_acquire().unwrap());
        drop((first.join().unwrap(), second.join().unwrap()));
    });
    assert_eq!(admission.current(), 0);
    assert!(admission.try_acquire().is_err());
    let sampled = admission.admitted_bytes();
    admission.refresh_sample(Some(1), true, Some((sampled, direct + proxy)), Some(false));
    assert!(admission.try_acquire().is_err());
    admission.refresh_sample(Some(1), true, Some((sampled, direct + proxy)), Some(false));
    assert!(admission.try_acquire_proxy().is_ok());
}

#[test]
fn ancestor_pause_survives_failed_samples_and_preserves_existing_permits() {
    let admission = ResidentUdpSessionAdmission::new(Some(308));
    let existing = admission.try_acquire_proxy().unwrap();
    admission.set_memory_pressure(false);
    admission.refresh_sample(
        Some(0),
        true,
        Some((admission.admitted_bytes(), 0)),
        Some(true),
    );
    assert!(admission.try_acquire().is_err());
    admission.refresh_sample(None, false, None, None);
    assert!(admission.memory_pressured());
    assert_eq!(existing.current(), 1);
    admission.refresh_sample(
        Some(8),
        true,
        Some((admission.admitted_bytes(), 512 * 1024)),
        Some(false),
    );
    assert!(admission.try_acquire().is_ok());
}

#[test]
fn profile_automatic_budget_allows_the_expanded_udp_limits() {
    use crate::ResidentRuntimeProfile;

    for (profile, maximum) in [
        (ResidentRuntimeProfile::LowMemory, 256),
        (ResidentRuntimeProfile::Balanced, 1_024),
        (ResidentRuntimeProfile::HighPerformance, 4_096),
    ] {
        let admission = ResidentUdpSessionAdmission::new(None);
        admission.set_resource_budget(profile.udp_session_resource_budget_bytes());
        assert_eq!(admission.effective_limit(None), maximum);
    }
}

#[test]
fn automatic_fd_limit_preserves_sessions_and_fixed_override() {
    let admission = ResidentUdpSessionAdmission::new(None);
    let first = admission.try_acquire().unwrap();
    admission.set_automatic_limit(Some(0), true);
    assert!(admission.try_acquire().is_err());
    assert_eq!(admission.current(), 1);
    admission.set_limit(Some(3));
    let second = admission.try_acquire().unwrap();
    admission.set_limit(None);
    assert!(admission.try_acquire().is_err());
    admission.set_automatic_limit(Some(3), true);
    let third = admission.try_acquire().unwrap();
    drop((first, second, third));
    assert_eq!(admission.current(), 0);
}

#[test]
fn complete_sampling_can_exceed_fallback_and_incomplete_sampling_cannot() {
    let admission = ResidentUdpSessionAdmission::new(None);
    admission.set_resource_budget(2 * UDP_SESSION_RESERVATION_BYTES);
    admission.set_automatic_limit(Some(6), true);
    let held: Vec<_> = (0..6).map(|_| admission.try_acquire().unwrap()).collect();
    assert!(admission.try_acquire().is_err());
    admission.set_automatic_limit(Some(4), false);
    assert_eq!(admission.effective_limit(None), 2);
    assert_eq!(admission.current(), 6);
    admission.set_resource_budget(3 * UDP_SESSION_RESERVATION_BYTES);
    assert_eq!(admission.effective_limit(None), 3);
    admission.set_automatic_limit(Some(1), false);
    assert_eq!(admission.effective_limit(None), 1);
    admission.set_automatic_limit(None, false);
    assert_eq!(admission.effective_limit(None), 3);
    drop(held);
    admission.set_automatic_limit(Some(6), true);
    assert!(admission.try_acquire().is_ok());
}

#[test]
fn automatic_budget_and_pressure_preserve_existing_sessions_and_recover() {
    let admission = ResidentUdpSessionAdmission::new(None);
    admission.set_resource_budget(2 * UDP_SESSION_RESERVATION_BYTES);
    let first = admission.try_acquire().unwrap();
    let second = admission.try_acquire().unwrap();
    assert!(admission.try_acquire().is_err());
    admission.set_memory_pressure(true);
    drop(second);
    assert_eq!(first.current(), 1);
    assert!(admission.try_acquire().is_err());
    admission.set_memory_pressure(false);
    let replacement = admission.try_acquire().unwrap();
    admission.set_resource_budget(UDP_SESSION_RESERVATION_BYTES);
    assert_eq!(admission.current(), 2);
    assert!(admission.try_acquire().is_err());
    drop((first, replacement));
    assert!(admission.try_acquire().is_ok());
}

#[test]
fn automatic_admission_does_not_reject_normal_session_counts() {
    let admission = ResidentUdpSessionAdmission::new(None);
    let permits: Vec<_> = (0..1024)
        .map(|_| admission.try_acquire().unwrap())
        .collect();
    assert_eq!(admission.current(), permits.len());
    drop(permits);
    assert_eq!(admission.current(), 0);
    assert_eq!(admission.snapshot()["mode"], "automatic");
}

#[test]
fn fixed_admission_is_shared_and_releases_on_drop() {
    let admission = ResidentUdpSessionAdmission::new(Some(2));
    let first = admission.try_acquire().unwrap();
    let second = admission.try_acquire().unwrap();
    assert_eq!(
        admission.try_acquire().unwrap_err(),
        ResidentUdpSessionAdmissionError {
            current: 2,
            limit: Some(2),
        }
    );
    drop(first);
    assert_eq!(admission.current(), 1);
    drop(second);
    assert_eq!(admission.current(), 0);
    assert_eq!(admission.snapshot()["peak"], 2);
}

#[test]
fn maximum_explicit_limit_remains_fixed() {
    let admission = ResidentUdpSessionAdmission::new(Some(usize::MAX));
    assert_eq!(admission.configured_limit(), Some(usize::MAX));
    assert_eq!(admission.snapshot()["mode"], "fixed");
}

#[test]
fn changing_the_active_generation_limit_preserves_existing_permits() {
    let admission = ResidentUdpSessionAdmission::new(None);
    let retained = admission.try_acquire().unwrap();
    admission.set_limit(Some(1));
    assert!(admission.try_acquire().is_err());
    admission.set_limit(None);
    let extra = admission.try_acquire().unwrap();
    assert_eq!(admission.current(), 2);
    drop(retained);
    assert_eq!(admission.current(), 1);
    drop(extra);
    assert_eq!(admission.current(), 0);
}
