use super::EmbeddedPnameObject;

#[test]
fn load_pin_selects_object_and_btf_contract_from_pname_request() {
    let default = EmbeddedPnameObject::for_request(false);
    assert_eq!(default.label(), "memory:native-ebpf-object");
    assert_eq!(default.source(), "bpf_get_current_comm");
    assert!(!default.target_btf_required());

    let core = EmbeddedPnameObject::for_request(true);
    assert_eq!(core.label(), "memory:native-ebpf-object-pname-core");
    assert_eq!(core.source(), "current_task_argv0_basename");
    assert!(core.target_btf_required());
}
