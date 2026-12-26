use super::super::io;
use super::*;

pub(in crate::daed_product) fn mark_system_stopped(state: &Path) -> io::Result<()> {
    ensure_state_schema(state)?;
    persist_system_stopped(state)
}
