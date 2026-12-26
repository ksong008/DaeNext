use super::*;

#[test]
fn materialized_execution_plan_stays_compact() {
    assert!(std::mem::size_of::<ResidentExecutionPlan>() <= 16);
    assert!(std::mem::size_of::<Option<ResidentExecutionPlan>>() <= 16);
}
