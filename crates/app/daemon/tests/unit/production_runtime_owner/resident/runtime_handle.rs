use super::evidence_phase_ok;

#[test]
fn evidence_phase_ok_accepts_pass_and_skipped() {
    assert!(evidence_phase_ok("pass"));
    assert!(evidence_phase_ok("skipped"));
}

#[test]
fn evidence_phase_ok_rejects_fail() {
    assert!(!evidence_phase_ok("fail"));
}
