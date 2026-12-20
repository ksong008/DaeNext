use core::ptr;

use super::*;

const HELPER_PARENT_ARGV0_BASENAME: &[u8] = b"daed";

fn process_name(bytes: &[u8]) -> [i8; TASK_COMM_LEN] {
    let mut out = [0; TASK_COMM_LEN];
    for (dst, src) in out.iter_mut().zip(bytes.iter().copied()) {
        *dst = src as i8;
    }
    out
}

#[test]
fn process_name_comparison_covers_every_byte_without_alignment() {
    let mut storage = [0u8; TASK_COMM_LEN + 1];
    let name = b"1234567890123456";
    let unaligned = &mut storage[1..];
    unaligned.copy_from_slice(name);
    assert!(unsafe { names_equal(unaligned.as_ptr(), name.as_ptr()) });
    for index in 0..TASK_COMM_LEN {
        unaligned[index] ^= 1;
        assert!(!unsafe { names_equal(unaligned.as_ptr(), name.as_ptr()) });
        unaligned[index] ^= 1;
    }
}

#[test]
fn latency_helper_control_identity_uses_task_comm_not_enhanced_pname() {
    let helper_comm = process_name(&LATENCY_PROBE_HELPER_COMM);
    let enhanced_pname = process_name(HELPER_PARENT_ARGV0_BASENAME);
    let helper_identity = BpfPidPname {
        pid: 0,
        comm: helper_comm,
        pname: enhanced_pname,
        ..BpfPidPname::zeroed()
    };
    assert!(unsafe { pid_pname_is_control_helper(ptr::addr_of!(helper_identity)) });

    let reversed_identity = BpfPidPname {
        pid: 0,
        comm: enhanced_pname,
        pname: helper_comm,
        ..BpfPidPname::zeroed()
    };
    assert!(!unsafe { pid_pname_is_control_helper(ptr::addr_of!(reversed_identity)) });
}

#[test]
fn geodata_helper_control_identity_uses_task_comm() {
    let helper_comm = process_name(&GEODATA_PREPARE_HELPER_COMM);
    let helper_identity = BpfPidPname {
        pid: 0,
        comm: helper_comm,
        pname: process_name(HELPER_PARENT_ARGV0_BASENAME),
        ..BpfPidPname::zeroed()
    };
    assert!(unsafe { pid_pname_is_control_helper(ptr::addr_of!(helper_identity)) });
}
