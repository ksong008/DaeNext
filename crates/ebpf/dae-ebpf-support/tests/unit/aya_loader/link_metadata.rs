use super::*;

#[test]
fn enumeration_failures_are_diagnostic_evidence() {
    let report = collect_program_links(123, [Err("EPERM while reading link metadata".to_owned())]);
    assert!(report.links.is_empty());
    assert_eq!(report.errors, ["EPERM while reading link metadata"]);
}
