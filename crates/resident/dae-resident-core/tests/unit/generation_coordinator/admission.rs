use super::*;
use crate::{LogicalGenerationId, PhysicalRuntimeId};

#[test]
fn a_batch_snapshot_cannot_admit_after_publication_or_aba() {
    let token = |id| GenerationToken::new(PhysicalRuntimeId::new(1), LogicalGenerationId::new(id));
    let first = Arc::new(1_u64);
    let coordinator = GenerationCoordinator::with_gate(
        ActiveGenerationSlot::new(Arc::clone(&first)),
        Arc::new(GenerationGate::new(Some(token(1)))),
    );
    let (epoch, active) = coordinator.load_versioned();
    assert_eq!(
        coordinator.with_current(epoch, token(1), &active, |id| *id),
        Some(1)
    );
    coordinator.publish(token(2), Arc::new(2));
    assert_eq!(
        coordinator.with_current(epoch, token(1), &active, |id| *id),
        None
    );
    let (new_epoch, current) = coordinator.load_versioned();
    assert_eq!(
        coordinator.with_current(new_epoch, token(2), &current, |id| *id),
        Some(2)
    );
    coordinator.publish(token(1), first);
    assert_eq!(
        coordinator.with_current(epoch, token(1), &active, |id| *id),
        None
    );
}

#[test]
fn fresh_reservations_are_bound_to_the_published_token_and_fail_closed_on_clear() {
    let token = |id| GenerationToken::new(PhysicalRuntimeId::new(2), LogicalGenerationId::new(id));
    let slot = ActiveGenerationSlot::new(Arc::new(token(1)));
    let coordinator =
        GenerationCoordinator::with_gate(slot, Arc::new(GenerationGate::new(Some(token(2)))));
    assert!(coordinator.reserve_current(|v| *v, |v| Some(**v)).is_none());
    coordinator.publish(token(2), Arc::new(token(2)));
    assert_eq!(
        coordinator.reserve_current(|v| *v, |v| Some(**v)),
        Some(token(2))
    );
    coordinator.clear();
    assert!(coordinator.reserve_current(|v| *v, |v| Some(**v)).is_none());
}
