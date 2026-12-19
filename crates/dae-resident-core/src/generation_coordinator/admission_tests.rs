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
