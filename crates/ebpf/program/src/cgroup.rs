use core::{ffi::c_void, ptr};

use aya_ebpf::bindings::{bpf_sock, bpf_sock_addr};

#[cfg(feature = "pname-core")]
use crate::abi;
use crate::abi::{BpfPidPname, TASK_COMM_LEN};
use crate::{helpers, maps};

const BPF_ANY: u64 = 0;
#[cfg(feature = "pname-core")]
const MAX_ARG_LEN: usize = 128;

#[cfg(feature = "pname-core")]
#[repr(C)]
struct PnameArgScanCtx {
    arg_buf: *const u8,
    offset: u32,
    end: u32,
}

pub fn allow() -> i32 {
    1
}

#[inline(always)]
unsafe fn update_map_elem_by_cookie(ctx: *mut c_void, connecting: bool) {
    let cookie = unsafe { helpers::bpf_get_socket_cookie(ctx) };
    if cookie == 0 {
        return;
    }

    let key = ptr::addr_of!(cookie).cast::<c_void>();
    let old = crate::routing::pid_pname_for_cookie(cookie);
    if !old.is_null() {
        // AF_UNSPEC disconnect preserves the socket cookie. Revoke the old
        // decision even when the next SYN leaves via an unmonitored device.
        if connecting {
            unsafe {
                ptr::addr_of_mut!((*old).direct_cookie).write_volatile(0);
                ptr::addr_of_mut!((*old).connect_epoch)
                    .write_volatile(crate::redirect_tcp::connect_epoch());
            }
        }
        return;
    }

    let mut val = unsafe { get_pid_pname() };
    if connecting {
        val.connect_epoch = crate::redirect_tcp::connect_epoch();
    }

    let val_ptr = ptr::addr_of!(val).cast::<c_void>();
    let _ =
        unsafe { helpers::bpf_map_update_elem(maps::cookie_pid_map_ptr(), key, val_ptr, BPF_ANY) };
}

#[inline(always)]
unsafe fn get_pid_pname() -> BpfPidPname {
    let mut val = BpfPidPname::zeroed();
    val.pid = (unsafe { helpers::bpf_get_current_pid_tgid() } >> 32) as u32;
    let _ = unsafe {
        helpers::bpf_get_current_comm(val.comm.as_mut_ptr().cast::<c_void>(), TASK_COMM_LEN as u32)
    };
    val.pname = val.comm;
    #[cfg(feature = "pname-core")]
    {
        if abi::param_has_bpf_get_current_task() != 0
            && unsafe { fill_current_task_argv0_basename(&mut val) }
        {
            return val;
        }
    }
    val
}

#[cfg(feature = "pname-core")]
#[inline(always)]
unsafe fn fill_current_task_argv0_basename(val: &mut BpfPidPname) -> bool {
    let task = unsafe { helpers::bpf_get_current_task() };
    if task.is_null() {
        return false;
    }

    let task_struct_mm_offset = abi::param_task_struct_mm_offset();
    let mm_struct_arg_start_offset = abi::param_mm_struct_arg_start_offset();
    if task_struct_mm_offset == 0 || mm_struct_arg_start_offset == 0 {
        return false;
    }

    let mut mm_addr = 0u64;
    let mm_field_ptr = ((task as u64) + task_struct_mm_offset as u64) as *const c_void;
    let ret = unsafe {
        helpers::bpf_probe_read_kernel(
            ptr::addr_of_mut!(mm_addr).cast::<c_void>(),
            core::mem::size_of::<u64>() as u32,
            mm_field_ptr,
        )
    };
    if ret != 0 || mm_addr == 0 {
        return false;
    }

    let mut arg_start = 0u64;
    let arg_start_field_ptr = (mm_addr + mm_struct_arg_start_offset as u64) as *const c_void;
    let ret = unsafe {
        helpers::bpf_probe_read_kernel(
            ptr::addr_of_mut!(arg_start).cast::<c_void>(),
            core::mem::size_of::<u64>() as u32,
            arg_start_field_ptr,
        )
    };
    if ret != 0 {
        return false;
    }
    if arg_start == 0 {
        return false;
    }

    let mut arg_buf = [0u8; MAX_ARG_LEN];
    let ret = unsafe {
        helpers::bpf_probe_read_user_str(
            arg_buf.as_mut_ptr().cast::<c_void>(),
            MAX_ARG_LEN as u32,
            arg_start as *const c_void,
        )
    };
    if ret <= 1 {
        return false;
    }

    let mut ctx = PnameArgScanCtx {
        arg_buf: arg_buf.as_ptr(),
        offset: 0,
        end: MAX_ARG_LEN as u32 - 1,
    };
    let ret = unsafe {
        helpers::bpf_loop(
            MAX_ARG_LEN as u32,
            pname_arg_scan_loop_cb as *const c_void,
            ptr::addr_of_mut!(ctx).cast::<c_void>(),
            0,
        )
    };
    if ret < 0 || ctx.offset >= ctx.end || ctx.end >= MAX_ARG_LEN as u32 {
        return false;
    }

    // Keep the verifier's stack accesses fixed-width after the callback.
    // The extra byte leaves room for the helper's terminator even for a full name.
    let mut basename = [0i8; TASK_COMM_LEN + 1];
    let size = (ctx.end - ctx.offset).min(TASK_COMM_LEN as u32) + 1;
    let read = unsafe {
        helpers::bpf_probe_read_user_str(
            basename.as_mut_ptr().cast::<c_void>(),
            size,
            arg_start.wrapping_add(ctx.offset as u64) as *const c_void,
        )
    };
    if read <= 1 {
        return false;
    }
    val.pname.copy_from_slice(&basename[..TASK_COMM_LEN]);
    true
}

#[cfg(feature = "pname-core")]
#[inline(never)]
extern "C" fn pname_arg_scan_loop_cb(index: u32, data: *mut c_void) -> i64 {
    if index >= MAX_ARG_LEN as u32 {
        return 1;
    }
    unsafe {
        let ctx = data.cast::<PnameArgScanCtx>();
        let arg_buf = (*ctx).arg_buf;
        let byte = arg_buf.add(index as usize).read();
        if byte == b'/' {
            (*ctx).offset = index + 1;
        }
        if byte == b' ' || byte == 0 {
            (*ctx).end = index;
            return 1;
        }
    }
    0
}

#[inline(always)]
unsafe fn delete_map_elem_by_cookie(ctx: *mut c_void) {
    let cookie = unsafe { helpers::bpf_get_socket_cookie(ctx) };
    if cookie == 0 {
        return;
    }
    let _ = unsafe {
        helpers::bpf_map_delete_elem(
            maps::cookie_pid_map_ptr(),
            ptr::addr_of!(cookie).cast::<c_void>(),
        )
    };
}

pub fn update_sock(ctx: *mut bpf_sock) -> i32 {
    unsafe {
        update_map_elem_by_cookie(ctx.cast::<c_void>(), false);
    }
    allow()
}

#[inline(always)]
pub fn update_sock_addr(ctx: *mut bpf_sock_addr, connect: bool) -> i32 {
    unsafe {
        let connecting = connect && (*ctx).protocol == u32::from(crate::packet::IPPROTO_TCP) && {
            let sk = (*ctx).__bindgen_anon_1.sk;
            !sk.is_null() && (*sk).state == 7 // TCP_CLOSE, before active open
        };
        update_map_elem_by_cookie(ctx.cast::<c_void>(), connecting);
    }
    allow()
}

pub fn release_sock(ctx: *mut bpf_sock) -> i32 {
    unsafe {
        delete_map_elem_by_cookie(ctx.cast::<c_void>());
    }
    allow()
}
