pub const TPROXY_MARK: u32 = 0x08000000;
pub const TPROXY_MARK_STRING: &str = "0x08000000";
pub const RECOGNIZE: u16 = 0x2017;
pub const LOOPBACK_IFINDEX: u32 = 1;
pub const TASK_COMM_LEN: usize = 16;
pub const BPF_PIN_ROOT: &str = "/sys/fs/bpf";

#[cfg(test)]
#[path = "../tests/unit/tproxy/tests.rs"]
mod tests;
