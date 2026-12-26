use super::*;
use dae_resident_core::ResidentGenerationLifecycle;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[derive(Debug)]
struct TestDrainControl {
    id: LogicalGenerationId,
    lifecycle: ResidentGenerationLifecycle,
    stop_requests: Arc<AtomicUsize>,
    flow_stop: AtomicBool,
    udp_stop: AtomicBool,
}

impl ResidentDrainControl for TestDrainControl {
    fn id(&self) -> LogicalGenerationId {
        self.id
    }

    fn close_admission(&self) {
        self.lifecycle.close_admission();
    }

    fn reopen_admission(&self) -> Result<(), String> {
        self.lifecycle.reopen_admission().map_err(str::to_owned)
    }

    fn stop_is_requested(&self) -> bool {
        self.lifecycle.stop_is_requested()
    }

    fn udp_stop_is_requested(&self) -> bool {
        self.udp_stop.load(Ordering::Acquire)
    }

    fn flow_stop_is_requested(&self) -> bool {
        self.flow_stop.load(Ordering::Acquire)
    }

    fn udp_router_is_retained(&self) -> bool {
        false
    }

    fn udp_dns_runtime_is_retained(&self) -> bool {
        false
    }

    fn request_force_stop(&self) {
        self.retire_workloads();
        self.flow_stop.store(true, Ordering::Release);
        self.udp_stop.store(true, Ordering::Release);
        self.lifecycle.stop();
    }
}

impl TestDrainControl {
    fn retire_workloads(&self) {
        if self.lifecycle.request_stop() {
            self.stop_requests.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[derive(Debug)]
struct TestGeneration {
    control: Arc<TestDrainControl>,
}

impl TestGeneration {
    fn new(id: u64) -> (Arc<Self>, Arc<AtomicUsize>) {
        let stop_requests = Arc::new(AtomicUsize::new(0));
        let lifecycle = ResidentGenerationLifecycle::default();
        lifecycle.activate().unwrap();
        (
            Arc::new(Self {
                control: Arc::new(TestDrainControl {
                    id: LogicalGenerationId::new(id),
                    lifecycle,
                    stop_requests: Arc::clone(&stop_requests),
                    flow_stop: AtomicBool::new(false),
                    udp_stop: AtomicBool::new(false),
                }),
            }),
            stop_requests,
        )
    }
}

impl ResidentDrainableGeneration for TestGeneration {
    fn drain_control(&self) -> Arc<dyn ResidentDrainControl> {
        self.control.clone()
    }

    fn retire_workloads(&self) {
        self.control.retire_workloads();
    }

    fn request_force_stop(&self) {
        self.control.request_force_stop();
    }
}

fn test_drain(maximum_age: Duration, maximum_retired: usize) -> ResidentGenerationDrain {
    ResidentGenerationDrain::new(ResidentGenerationDrainPolicy::for_test(
        maximum_age,
        maximum_retired,
    ))
}

#[test]
fn retired_generation_survives_the_old_cleanup_grace() {
    let drain = test_drain(Duration::from_secs(60), 2);
    let now = Instant::now();
    let (generation, stop_requests) = TestGeneration::new(1);
    drain.retire_at(generation.clone(), now);

    drain.reap(now + Duration::from_secs(2));

    assert_eq!(stop_requests.load(Ordering::Relaxed), 0);
    assert!(!generation.control.lifecycle.admission_is_open());
    assert_eq!(drain.snapshot()["retired"], 1);
    assert_eq!(drain.snapshot()["forcedTotal"], 0);
}

#[test]
fn retirement_budget_only_evicts_after_successful_commit() {
    let drain = test_drain(Duration::from_secs(60), 1);
    let (old, old_stops) = TestGeneration::new(1);
    let (active, active_stops) = TestGeneration::new(2);
    drain.retire_before_commit(old.clone());
    drain.commit_retirements();

    drain.retire_before_commit(active.clone());
    assert_eq!(drain.snapshot()["retired"], 2);
    assert_eq!(old_stops.load(Ordering::Relaxed), 0);
    drain.reactivate(active.control.id()).unwrap();
    assert!(active.control.lifecycle.admission_is_open());
    assert_eq!(old_stops.load(Ordering::Relaxed), 0);

    drain.retire_before_commit(active.clone());
    drain.commit_retirements();
    assert_eq!(old_stops.load(Ordering::Relaxed), 1);
    assert_eq!(active_stops.load(Ordering::Relaxed), 0);
    assert_eq!(drain.snapshot()["retired"], 1);
}

#[test]
fn idle_drain_only_polls_while_retirements_exist() {
    let drain = test_drain(Duration::from_secs(60), 2);
    assert!(!drain.has_pending_retirements());
    let (generation, _) = TestGeneration::new(1);
    drain.retire_at(generation, Instant::now());
    assert!(drain.has_pending_retirements());
    drain.stop_all();
    assert!(!drain.has_pending_retirements());
}

#[test]
fn retirement_commit_evicts_all_generations_over_budget() {
    let drain = test_drain(Duration::from_secs(60), 1);
    let generations: Vec<_> = (1..=3).map(TestGeneration::new).collect();
    for (generation, stops) in &generations {
        drain.retire_before_commit(generation.clone());
        assert_eq!(stops.load(Ordering::Relaxed), 0);
    }
    assert_eq!(drain.snapshot()["retired"], 3);

    drain.commit_retirements();

    assert_eq!(drain.snapshot()["retired"], 1);
    assert_eq!(drain.snapshot()["pressureEvictedTotal"], 2);
    let stops: Vec<_> = generations
        .iter()
        .map(|(_, stops)| stops.load(Ordering::Relaxed))
        .collect();
    assert_eq!(stops, [1, 1, 0]);
}

#[test]
fn final_owner_release_reaps_generation_naturally() {
    let drain = test_drain(Duration::from_secs(60), 2);
    let now = Instant::now();
    let (generation, stop_requests) = TestGeneration::new(1);
    drain.retire_at(generation.clone(), now);
    drop(generation);

    drain.reap(now + Duration::from_secs(2));

    assert_eq!(stop_requests.load(Ordering::Relaxed), 1);
    let snapshot = drain.snapshot();
    assert_eq!(snapshot["retired"], 0);
    assert_eq!(snapshot["releasedTotal"], 1);
    assert_eq!(snapshot["naturalTotal"], 1);
    assert_eq!(snapshot["forcedTotal"], 0);
}

#[test]
fn maximum_age_requests_stop_without_losing_retirement_record() {
    let drain = test_drain(Duration::from_secs(10), 2);
    let now = Instant::now();
    let (generation, stop_requests) = TestGeneration::new(1);
    drain.retire_at(generation.clone(), now);

    drain.reap(now + Duration::from_secs(11));

    assert_eq!(stop_requests.load(Ordering::Relaxed), 1);
    assert!(generation.control.lifecycle.stop_is_requested());
    let snapshot = drain.snapshot();
    assert_eq!(snapshot["retired"], 1);
    assert_eq!(snapshot["deadlineForcedTotal"], 1);
    assert_eq!(snapshot["forcedTotal"], 1);
}

#[test]
fn rollback_reactivation_removes_stale_retirement_record() {
    let drain = test_drain(Duration::from_secs(60), 2);
    let now = Instant::now();
    let (generation, stop_requests) = TestGeneration::new(7);
    drain.retire_at(generation.clone(), now);

    drain.reactivate(generation.control.id).unwrap();
    drain.reap(now + Duration::from_secs(120));

    assert!(generation.control.lifecycle.admission_is_open());
    assert!(!generation.control.flow_stop.load(Ordering::Acquire));
    assert!(!generation.control.udp_stop.load(Ordering::Acquire));
    assert_eq!(stop_requests.load(Ordering::Relaxed), 0);
    let snapshot = drain.snapshot();
    assert_eq!(snapshot["retired"], 0);
    assert_eq!(snapshot["reactivatedTotal"], 1);
}

#[test]
fn stopped_generation_cannot_be_reactivated() {
    let drain = test_drain(Duration::from_secs(60), 1);
    let now = Instant::now();
    let (generation, stop_requests) = TestGeneration::new(3);
    drain.retire_at(generation.clone(), now);

    let (next, _) = TestGeneration::new(4);
    drain.retire_at(next.clone(), now);
    drain.commit_retirements();
    assert_eq!(stop_requests.load(Ordering::Relaxed), 1);
    assert!(drain.reactivate(generation.control.id).is_err());
    assert!(!generation.control.lifecycle.admission_is_open());
    assert_eq!(drain.snapshot()["retired"], 1);
}

#[test]
fn capacity_pressure_evicts_the_oldest_generation_and_keeps_publication_admitted() {
    let drain = test_drain(Duration::from_secs(60), 2);
    let now = Instant::now();
    let (first, first_stop_requests) = TestGeneration::new(1);
    let (second, second_stop_requests) = TestGeneration::new(2);
    drain.retire_at(first.clone(), now);
    drain.retire_at(second.clone(), now + Duration::from_secs(1));

    let (third, _) = TestGeneration::new(3);
    drain.retire_at(third.clone(), now + Duration::from_secs(2));
    drain.commit_retirements();

    assert_eq!(first_stop_requests.load(Ordering::Relaxed), 1);
    assert_eq!(second_stop_requests.load(Ordering::Relaxed), 0);
    let snapshot = drain.snapshot();
    assert_eq!(snapshot["retired"], 2);
    assert_eq!(snapshot["pressureForcedTotal"], 1);
    assert_eq!(snapshot["pressureEvictedTotal"], 1);
    assert_eq!(snapshot["publicationRejectedTotal"], 0);
}

#[test]
fn committed_retirements_remain_bounded_without_live_owners() {
    let drain = test_drain(Duration::from_secs(60), 1);
    let now = Instant::now();
    let (first, first_stop_requests) = TestGeneration::new(1);
    let (second, second_stop_requests) = TestGeneration::new(2);

    drain.retire_at(first, now);
    drain.retire_at(second, now);
    drain.commit_retirements();

    assert_eq!(first_stop_requests.load(Ordering::Relaxed), 1);
    assert_eq!(second_stop_requests.load(Ordering::Relaxed), 1);
    let snapshot = drain.snapshot();
    assert_eq!(snapshot["retired"], 0);
    assert_eq!(snapshot["maximumRetired"], 1);
    assert_eq!(snapshot["pressureEvictedTotal"], 0);
}

#[test]
fn committed_publication_keeps_owned_retired_generation_draining() {
    let drain = test_drain(Duration::from_secs(60), 2);
    let now = Instant::now();
    let (generation, stop_requests) = TestGeneration::new(1);
    drain.retire_at(generation.clone(), now);

    drain.commit_retirements();

    assert_eq!(stop_requests.load(Ordering::Relaxed), 0);
    assert!(!generation.control.lifecycle.stop_is_requested());
    assert!(!generation.control.flow_stop.load(Ordering::Acquire));
    assert!(!generation.control.udp_stop.load(Ordering::Acquire));
    assert_eq!(drain.snapshot()["retired"], 1);
    assert_eq!(drain.snapshot()["finalizationForcedTotal"], 0);
}

#[test]
fn committed_publication_detaches_heavy_state_without_stopping_owned_flows() {
    let drain = test_drain(Duration::from_secs(60), 2);
    let now = Instant::now();
    let (generation, stop_requests) = TestGeneration::new(1);
    let flow_owner = Arc::clone(&generation.control);
    drain.retire_at(generation.clone(), now);
    drop(generation);

    drain.commit_retirements();

    assert_eq!(stop_requests.load(Ordering::Relaxed), 1);
    assert!(!flow_owner.flow_stop.load(Ordering::Acquire));
    assert!(!flow_owner.udp_stop.load(Ordering::Acquire));
    let snapshot = drain.snapshot();
    assert_eq!(snapshot["retired"], 1);
    assert_eq!(snapshot["detachedTotal"], 1);
    assert_eq!(snapshot["releasedTotal"], 0);
    assert_eq!(snapshot["naturalTotal"], 0);
    assert_eq!(snapshot["finalizationForcedTotal"], 0);
}

#[test]
fn committed_publication_does_not_stop_the_active_generation() {
    let drain = test_drain(Duration::from_secs(60), 2);
    let now = Instant::now();
    let (retired, retired_stop_requests) = TestGeneration::new(1);
    let (active, active_stop_requests) = TestGeneration::new(2);
    drain.retire_at(retired.clone(), now);

    drain.commit_retirements();

    assert_eq!(retired_stop_requests.load(Ordering::Relaxed), 0);
    assert!(!retired.control.flow_stop.load(Ordering::Acquire));
    assert!(!retired.control.udp_stop.load(Ordering::Acquire));
    assert_eq!(active_stop_requests.load(Ordering::Relaxed), 0);
    assert!(active.control.lifecycle.admission_is_open());
    assert!(!active.control.flow_stop.load(Ordering::Acquire));
    assert!(!active.control.udp_stop.load(Ordering::Acquire));
}

#[test]
fn process_shutdown_stops_every_retired_generation() {
    let drain = test_drain(Duration::from_secs(60), 2);
    let now = Instant::now();
    let (first, first_stop_requests) = TestGeneration::new(1);
    let (second, second_stop_requests) = TestGeneration::new(2);
    drain.retire_at(first, now);
    drain.retire_at(second, now);

    drain.stop_all();

    assert_eq!(first_stop_requests.load(Ordering::Relaxed), 1);
    assert_eq!(second_stop_requests.load(Ordering::Relaxed), 1);
    assert_eq!(drain.snapshot()["retired"], 0);
}

#[test]
fn lightweight_drain_owner_does_not_retain_heavy_generation() {
    let drain = test_drain(Duration::from_secs(60), 2);
    let now = Instant::now();
    let (generation, stop_requests) = TestGeneration::new(1);
    let drain_owner = Arc::clone(&generation.control);
    drain.retire_at(generation.clone(), now);
    drop(generation);

    drain.reap(now + Duration::from_secs(1));

    assert_eq!(stop_requests.load(Ordering::Relaxed), 1);
    assert!(!drain_owner.udp_stop.load(Ordering::Acquire));
    let snapshot = drain.snapshot();
    assert_eq!(snapshot["retired"], 1);
    assert_eq!(snapshot["detachedTotal"], 1);
    assert_eq!(snapshot["releasedTotal"], 0);
    assert_eq!(
        snapshot["ownerEvidence"][0]["heavyGenerationRetained"],
        false
    );
    assert_eq!(snapshot["ownerEvidence"][0]["externalDrainOwners"], 1);
    assert_eq!(snapshot["ownerEvidence"][0]["udpStopRequested"], false);

    drop(drain_owner);
    drain.reap(now + Duration::from_secs(2));

    let snapshot = drain.snapshot();
    assert_eq!(snapshot["retired"], 0);
    assert_eq!(snapshot["releasedTotal"], 1);
    assert_eq!(snapshot["naturalTotal"], 1);
}

#[test]
fn detached_udp_owner_is_force_stopped_at_the_generation_deadline() {
    let drain = test_drain(Duration::from_secs(10), 2);
    let now = Instant::now();
    let (generation, stop_requests) = TestGeneration::new(1);
    let drain_owner = Arc::clone(&generation.control);
    drain.retire_at(generation.clone(), now);
    drop(generation);

    drain.reap(now + Duration::from_secs(1));
    assert_eq!(stop_requests.load(Ordering::Relaxed), 1);
    assert!(!drain_owner.udp_stop.load(Ordering::Acquire));

    drain.reap(now + Duration::from_secs(11));
    assert!(drain_owner.udp_stop.load(Ordering::Acquire));
    let snapshot = drain.snapshot();
    assert_eq!(snapshot["retired"], 1);
    assert_eq!(snapshot["deadlineForcedTotal"], 1);
    assert_eq!(snapshot["ownerEvidence"][0]["udpStopRequested"], true);

    drop(drain_owner);
    drain.reap(now + Duration::from_secs(12));
    assert_eq!(drain.snapshot()["retired"], 0);
}

#[test]
fn publication_and_rollback_keep_a_single_owner_on_resource_failure() {
    use dae_resident_core::{
        ActiveGenerationSlot, GenerationCoordinator, GenerationGate, GenerationToken,
        PhysicalRuntimeId,
    };
    let token = |id| GenerationToken::new(PhysicalRuntimeId::new(1), LogicalGenerationId::new(id));
    let drain = test_drain(Duration::from_secs(60), 2);
    let (first, first_stops) = TestGeneration::new(1);
    let (second, second_stops) = TestGeneration::new(2);
    let slot = GenerationCoordinator::with_gate(
        ActiveGenerationSlot::new(first.clone()),
        Arc::new(GenerationGate::new(Some(token(1)))),
    );
    let (bad, bad_stops) = TestGeneration::new(3);
    assert!(
        drain
            .publish_and_retire(
                &slot,
                token(3),
                bad,
                |_| Err("activate".to_owned()),
                || panic!()
            )
            .is_err()
    );
    assert_eq!(bad_stops.load(Ordering::Acquire), 1);
    assert!(Arc::ptr_eq(&first, &slot.load()));
    drain
        .publish_and_retire(&slot, token(2), second.clone(), |_| Ok(()), || {})
        .unwrap();
    assert!(
        drain
            .restore_and_stop_displaced(
                &slot,
                token(1),
                first.clone(),
                |_| Err("dns".to_owned()),
                || panic!()
            )
            .is_err()
    );
    assert!(Arc::ptr_eq(&second, &slot.load()));
    drain
        .restore_and_stop_displaced(&slot, token(1), first.clone(), |_| Ok(()), || {})
        .unwrap();
    assert!(Arc::ptr_eq(&first, &slot.load()));
    assert_eq!(second_stops.load(Ordering::Acquire), 1);
    assert_eq!(first_stops.load(Ordering::Acquire), 0);
}

impl ResidentGenerationDrainPolicy {
    pub(super) const fn for_test(maximum_age: Duration, maximum_retired: usize) -> Self {
        Self {
            maximum_age,
            maximum_retired,
            source: "test",
        }
    }
}

#[test]
fn repeated_poll_preserves_pending_queue_and_eviction_order() {
    let drain = test_drain(Duration::from_secs(60), 3);
    let now = Instant::now();
    let (first, _) = TestGeneration::new(1);
    let (middle, _) = TestGeneration::new(2);
    let (last, _) = TestGeneration::new(3);
    drain.retire_at(first.clone(), now);
    drain.retire_at(middle.clone(), now);
    drain.retire_at(last.clone(), now);
    let storage = || drain.state.lock().unwrap().retired.as_ptr();
    let before = storage();
    drain.reap(now);
    assert_eq!(before, storage());
    drop(middle);
    drain.reap(now);
    assert_eq!(before, storage());
    let ids = drain
        .state
        .lock()
        .unwrap()
        .retired
        .iter()
        .map(RetiredResidentGeneration::id)
        .collect::<Vec<_>>();
    assert_eq!(ids, [first.control.id(), last.control.id()]);
    drop((first, last));
    drain.reap(now);
    assert_eq!(drain.snapshot()["naturalTotal"], 3);
    assert!(!drain.has_pending_retirements());
}
