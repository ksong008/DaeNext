use super::*;

#[test]
fn section_classification_keeps_btf_and_programs_out_of_debug_removal() {
    assert!(is_program_section("classifier/dae0_ingress"));
    assert!(is_program_section("cgroup/connect4"));
    assert!(!is_program_section(".text"));
    assert!(is_debug_section(".debug_info"));
    assert!(is_debug_section(".rel.debug_line"));
    assert!(is_debug_section(".zdebug_info"));
    assert!(is_debug_section(".zdebug_line"));
    assert!(!is_debug_section(".BTF"));
    assert!(!is_debug_section(".BTF.ext"));
}

#[test]
fn btf_identifier_match_requires_a_nul_terminated_name() {
    let btf_strings = b"\0BpfUdpConnState\0bpf_timer\0__opaque\0";
    assert!(contains_bytes(btf_strings, b"bpf_timer\0"));
    assert!(contains_bytes(btf_strings, b"__opaque\0"));
    assert!(!contains_bytes(btf_strings, b"timer_missing\0"));
}
