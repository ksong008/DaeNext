use super::select_or_restore;
use dae_resident_core::{GenerationGate, GenerationToken, LogicalGenerationId, PhysicalRuntimeId};

#[test]
fn failed_selector_with_failed_dns_restore_blocks_both_generations() {
    let token = |id| GenerationToken::new(PhysicalRuntimeId::new(7), LogicalGenerationId::new(id));
    let (old, candidate) = (token(1), token(2));
    for failed in [false, true] {
        let gate = GenerationGate::new(Some(old));
        let mut bank = 1;
        gate.switch(candidate, || {
            bank = 2;
            Ok::<_, String>(())
        })
        .unwrap();
        let error = select_or_restore(
            &gate,
            old,
            || Err("selector failed".into()),
            || {
                if failed {
                    return Err("DNS bank failed".into());
                }
                bank = 1;
                Ok(())
            },
        )
        .unwrap_err();
        assert!(error.contains("selector failed"));
        assert_eq!(error.contains("DNS bank failed"), failed);
        assert_eq!(bank, if failed { 2 } else { 1 });
        assert!(!gate.is_active(candidate));
        assert_eq!(gate.is_active(old), !failed);
        assert_eq!(gate.acquire_write(old).is_some(), !failed);
    }
}
