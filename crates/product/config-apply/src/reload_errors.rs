use core_types::reload::{PolicyError, PolicyErrorKind};
use std::fmt;

#[derive(Debug, Clone)]
pub enum ReloadGateError {
    Busy(String),
    Superseded(&'static str),
    Cancelled,
    Internal(String),
}
impl fmt::Display for ReloadGateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Busy(msg) | Self::Internal(msg) => msg,
            Self::Superseded(msg) => msg,
            Self::Cancelled => "runtime reload request cancelled before commit",
        })
    }
}
impl From<String> for ReloadGateError {
    fn from(msg: String) -> Self {
        Self::Internal(msg)
    }
}

fn policy_status(error: &PolicyError, fallback: (u16, &'static str)) -> (u16, &'static str) {
    match error.kind {
        PolicyErrorKind::Limit => (422, "POLICY_LIMIT_EXCEEDED"),
        PolicyErrorKind::SwapConflict => (409, "POLICY_SWAP_CONFLICT"),
        PolicyErrorKind::SlotsBusy => (503, "POLICY_SLOTS_BUSY"),
        PolicyErrorKind::MemoryBusy => (503, "POLICY_MEMORY_BUSY"),
        PolicyErrorKind::Reconciliation => (500, "RELOAD_RECONCILIATION_REQUIRED"),
        PolicyErrorKind::Other => fallback,
    }
}

#[derive(Clone, Debug)]
pub enum RuntimeReloadPrepareError {
    Materialize(String),
    BuildConfig(String),
    NetworkWait(String),
    Preflight(String),
    Policy(PolicyError),
}

impl RuntimeReloadPrepareError {
    pub fn http_status(&self) -> u16 {
        self.classification().0
    }

    pub fn classification(&self) -> (u16, &'static str) {
        let conflict = (409, "RELOAD_CONFLICT");
        match self {
            Self::Materialize(_) | Self::BuildConfig(_) => (400, "RELOAD_INVALID_CONFIG"),
            Self::NetworkWait(_) => (503, "RELOAD_UNAVAILABLE"),
            Self::Preflight(_) => conflict,
            Self::Policy(error) => policy_status(error, conflict),
        }
    }
    pub fn api_log_message(&self) -> &'static str {
        match self {
            Self::Materialize(_) => "[Reload] Failed to materialize runtime preview",
            Self::BuildConfig(_) => "[Reload] Failed to build runtime config",
            Self::NetworkWait(_) => "[Runtime] Waiting for network before runtime build failed",
            Self::Preflight(_) | Self::Policy(_) => "[Reload] Candidate preflight failed",
        }
    }
}

impl fmt::Display for RuntimeReloadPrepareError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Materialize(error)
            | Self::BuildConfig(error)
            | Self::NetworkWait(error)
            | Self::Preflight(error) => formatter.write_str(error),
            Self::Policy(error) => fmt::Display::fmt(error, formatter),
        }
    }
}

#[derive(Clone, Debug)]
pub enum CoordinatedRuntimeReloadError {
    Prepare(RuntimeReloadPrepareError),
    Apply(String),
    Gate(ReloadGateError),
    Policy(PolicyError),
}

impl From<String> for CoordinatedRuntimeReloadError {
    fn from(error: String) -> Self {
        Self::Apply(error)
    }
}

impl CoordinatedRuntimeReloadError {
    pub fn http_status(&self) -> u16 {
        self.classification().0
    }

    pub fn classification(&self) -> (u16, &'static str) {
        let failed = (500, "RELOAD_FAILED");
        match self {
            Self::Prepare(error) => error.classification(),
            Self::Gate(ReloadGateError::Busy(_)) => (503, "RELOAD_BUSY"),
            Self::Gate(ReloadGateError::Superseded(_)) => (409, "RELOAD_SUPERSEDED"),
            Self::Gate(ReloadGateError::Cancelled) => (408, "RELOAD_CANCELLED"),
            Self::Policy(error) => policy_status(error, failed),
            Self::Gate(ReloadGateError::Internal(_)) | Self::Apply(_) => failed,
        }
    }

    pub fn demand(&self) -> Option<(usize, usize)> {
        match self {
            Self::Policy(error) | Self::Prepare(RuntimeReloadPrepareError::Policy(error)) => {
                error.demand
            }
            _ => None,
        }
    }
    pub fn api_log_message(&self) -> &'static str {
        match self {
            Self::Prepare(error) => error.api_log_message(),
            Self::Apply(_) | Self::Gate(_) | Self::Policy(_) => "[Reload] Failed to reload",
        }
    }
}

impl fmt::Display for CoordinatedRuntimeReloadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Prepare(error) => fmt::Display::fmt(error, formatter),
            Self::Apply(error) => formatter.write_str(error),
            Self::Gate(error) => fmt::Display::fmt(error, formatter),
            Self::Policy(error) => fmt::Display::fmt(error, formatter),
        }
    }
}
