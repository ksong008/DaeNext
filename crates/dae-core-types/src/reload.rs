pub const RELOAD_SEND: u8 = b'0';
pub const RELOAD_PROCESSING: u8 = b'1';
pub const RELOAD_DONE: u8 = b'2';
pub const RELOAD_ERROR: u8 = b'3';

#[cfg(test)]
#[path = "../tests/unit/reload/tests.rs"]
mod tests;
