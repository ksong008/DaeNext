/// Ordered by severity so aggregation is associative and order independent.
/// Safety and graceful completion are derived, never set independently.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CleanupMode {
    Graceful,
    Degraded,
    Forced,
    Incomplete,
}

impl CleanupMode {
    /// Compatibility boundary for reporters that have not yet adopted typed
    /// outcomes. Accept status-only legacy reports, reject contradictory flags.
    pub fn from_report(report: &serde_json::Value) -> Self {
        if report["status"] != "pass"
            || report.get("safetyStatus").is_some_and(|s| s != "pass")
            || report.get("graceful").is_some_and(|g| !g.is_boolean())
        {
            return CleanupMode::Incomplete;
        }
        match report.get("completionMode").map(serde_json::Value::as_str) {
            Some(Some("forced-bounded")) if report["graceful"] != true => CleanupMode::Forced,
            Some(Some("completed-degraded")) if report["graceful"] != true => CleanupMode::Degraded,
            Some(Some("graceful")) if report["graceful"] != false => CleanupMode::Graceful,
            Some(Some("resource-lease-owner")) | None => {
                CleanupMode::from_results(true, false, report["graceful"] == false)
            }
            _ => CleanupMode::Incomplete,
        }
    }

    pub fn from_results(safe: bool, forced: bool, degraded: bool) -> Self {
        if !safe {
            Self::Incomplete
        } else if forced {
            Self::Forced
        } else if degraded {
            Self::Degraded
        } else {
            Self::Graceful
        }
    }

    pub fn safe(self) -> bool {
        self != Self::Incomplete
    }
    pub fn graceful(self) -> bool {
        self == Self::Graceful
    }
    pub fn status(self) -> &'static str {
        if self.safe() { "pass" } else { "fail" }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Graceful => "graceful",
            Self::Degraded => "completed-degraded",
            Self::Forced => "forced-bounded",
            Self::Incomplete => "incomplete",
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/cleanup.rs"]
mod tests;
