use super::*;

#[test]
fn program_query_layout_matches_the_kernel_uapi() {
    assert_eq!(std::mem::size_of::<BpfAttrProgQuery>(), 64);
    assert_eq!(std::mem::align_of::<BpfAttrProgQuery>(), 8);
}

#[test]
fn only_empty_or_multi_attachment_sets_are_compatible() {
    let mut query = CgroupAttachmentQuery {
        role: DaeCgroupAttachRole::SockCreate,
        attach_type: DaeCgroupAttachRole::SockCreate.bpf_attach_type(),
        attach_flags: 0,
        revision: 0,
        program_ids: Vec::new(),
    };
    assert!(query.compatible_with_multiple_attach());

    query.program_ids.push(7);
    assert!(!query.compatible_with_multiple_attach());

    query.attach_flags = CGROUP_ATTACH_FLAG_ALLOW_MULTIPLE;
    assert!(query.compatible_with_multiple_attach());
}
