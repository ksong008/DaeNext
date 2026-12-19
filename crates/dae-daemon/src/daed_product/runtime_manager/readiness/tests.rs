use super::*;

#[test]
fn runtime_readiness_requirement_is_explicit_and_reversible() {
    let runtime = ProductRuntimeManager::new();
    assert!(!runtime.runtime_required_for_readiness());

    runtime.set_runtime_required_for_readiness(true);
    assert!(runtime.runtime_required_for_readiness());

    runtime.set_runtime_required_for_readiness(false);
    assert!(!runtime.runtime_required_for_readiness());
}
