use std::fmt;

// Preparation and application cross the runtime boundary as strings.
// Classify only exact diagnostic prefixes, never arbitrary configuration text.
fn routing_status(message: &str) -> Option<u16> {
    if message.starts_with("resident routing_map match set overflow:")
        || message.starts_with("resident LPM set limit exceeded:")
        || message.starts_with("resident LPM prefix limit exceeded:")
    {
        Some(422)
    } else if message.starts_with("insufficient LPM slots for atomic routing update ") {
        Some(409)
    } else if message.starts_with("resident LPM cleanup pending:")
        || message.starts_with("routing update would consume over half of remaining memory ")
        || message.starts_with("resident policy allocation temporarily unavailable:")
    {
        Some(503)
    } else {
        None
    }
}

#[derive(Clone, Debug)]
pub enum RuntimeReloadPrepareError {
    Materialize(String),
    BuildConfig(String),
    NetworkWait(String),
    Preflight(String),
}

impl RuntimeReloadPrepareError {
    pub fn http_status(&self) -> u16 {
        match self {
            Self::Materialize(_) | Self::BuildConfig(_) => 400,
            Self::NetworkWait(_) => 503,
            Self::Preflight(message) => routing_status(message).unwrap_or(409),
        }
    }

    pub fn api_log_message(&self) -> &'static str {
        match self {
            Self::Materialize(_) => "[Reload] Failed to materialize runtime preview",
            Self::BuildConfig(_) => "[Reload] Failed to build runtime config",
            Self::NetworkWait(_) => "[Runtime] Waiting for network before runtime build failed",
            Self::Preflight(_) => "[Reload] Candidate preflight failed",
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
        }
    }
}

#[derive(Clone, Debug)]
pub enum CoordinatedRuntimeReloadError {
    Prepare(RuntimeReloadPrepareError),
    Apply(String),
}

impl From<String> for CoordinatedRuntimeReloadError {
    fn from(error: String) -> Self {
        Self::Apply(error)
    }
}

impl CoordinatedRuntimeReloadError {
    pub fn http_status(&self) -> u16 {
        match self {
            Self::Prepare(error) => error.http_status(),
            Self::Apply(error)
                if error.starts_with("runtime apply gate busy; intent rejected after ") =>
            {
                503
            }
            Self::Apply(error)
                if error.starts_with("runtime reload preparation was superseded by ")
                    || error == "runtime apply intent was superseded by stop" =>
            {
                409
            }
            Self::Apply(error) if error == "runtime reload request cancelled before commit" => 408,
            Self::Apply(message) => routing_status(message).unwrap_or(500),
        }
    }

    pub fn api_log_message(&self) -> &'static str {
        match self {
            Self::Prepare(error) => error.api_log_message(),
            Self::Apply(_) => "[Reload] Failed to reload",
        }
    }
}

impl fmt::Display for CoordinatedRuntimeReloadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Prepare(error) => fmt::Display::fmt(error, formatter),
            Self::Apply(error) => formatter.write_str(error),
        }
    }
}
