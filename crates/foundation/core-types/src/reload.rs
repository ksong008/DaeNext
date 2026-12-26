pub const RELOAD_SEND: u8 = b'0';
pub const RELOAD_PROCESSING: u8 = b'1';
pub const RELOAD_DONE: u8 = b'2';
pub const RELOAD_ERROR: u8 = b'3';

use std::fmt;

/// A publication failure retains its cause and request-local LPM demand across
/// preparation, rollback and delivery to coalesced callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyErrorKind {
    Limit,
    SwapConflict,
    SlotsBusy,
    MemoryBusy,
    Reconciliation,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyError {
    pub kind: PolicyErrorKind,
    pub demand: Option<(usize, usize)>,
    pub message: String,
}

impl PolicyError {
    pub fn new(kind: PolicyErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            demand: None,
            message: message.into(),
        }
    }

    pub fn reconciliation(mut self, cause: &str) -> Self {
        self.kind = PolicyErrorKind::Reconciliation;
        self.message
            .push_str("; runtime reconciliation is required: ");
        self.message.push_str(cause);
        self
    }
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for PolicyError {}
impl From<String> for PolicyError {
    fn from(message: String) -> Self {
        Self::new(PolicyErrorKind::Other, message)
    }
}
impl From<&str> for PolicyError {
    fn from(message: &str) -> Self {
        Self::new(PolicyErrorKind::Other, message)
    }
}
impl From<PolicyError> for String {
    fn from(error: PolicyError) -> Self {
        error.message
    }
}

#[cfg(test)]
#[path = "../tests/unit/reload.rs"]
mod tests;
