use super::recovery::recovery_identity_matches;

#[test]
fn tc_recovery_identity_requires_id_and_tag() {
    use super::super::tc_netlink_query::FilterIdentity;

    let tag = 0x0123_4567_89ab_cdef_u64;
    let mut observed = FilterIdentity {
        program_id: 42,
        tag: Some(tag.to_be_bytes()),
    };
    assert!(recovery_identity_matches(&observed, 42, tag));
    assert!(!recovery_identity_matches(&observed, 43, tag));
    assert!(!recovery_identity_matches(&observed, 42, tag + 1));
    observed.tag = None;
    assert!(!recovery_identity_matches(&observed, 42, tag));
}
