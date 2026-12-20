use crate::error::DnsError;

pub fn guard_synthetic_asis_lookup(request_fallback: &str) -> Result<(), DnsError> {
    if request_fallback == "asis" {
        Err(DnsError::SyntheticAsisOriginalTarget)
    } else {
        Ok(())
    }
}

#[cfg(test)]
#[path = "../tests/unit/resolve/tests.rs"]
mod tests;
