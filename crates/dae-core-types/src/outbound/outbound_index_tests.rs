use super::OutboundIndex;

#[test]
fn user_offset_within_range_succeeds() {
    assert_eq!(
        OutboundIndex::try_from_user_offset(0).unwrap(),
        OutboundIndex::USER_DEFINED_MIN
    );
    assert_eq!(
        OutboundIndex::try_from_user_offset(100).unwrap().value(),
        102
    );
}

#[test]
fn user_offset_beyond_range_fails_without_wraparound() {
    let max_offset = OutboundIndex::USER_DEFINED_MAX.value() as usize
        - OutboundIndex::USER_DEFINED_MIN.value() as usize;
    assert!(OutboundIndex::try_from_user_offset(max_offset).is_ok());
    assert!(OutboundIndex::try_from_user_offset(max_offset + 1).is_err());
}

#[test]
fn is_reserved_uses_numeric_criteria() {
    assert!(OutboundIndex::DIRECT.is_reserved());
    assert!(OutboundIndex::BLOCK.is_reserved());
    assert!(OutboundIndex::MUST_RULES.is_reserved());
    assert!(OutboundIndex::CONTROL_PLANE_ROUTING.is_reserved());
    assert!(OutboundIndex::LOGICAL_OR.is_reserved());
    assert!(!OutboundIndex::USER_DEFINED_MIN.is_reserved());
    assert!(!OutboundIndex::USER_DEFINED_MAX.is_reserved());
}
