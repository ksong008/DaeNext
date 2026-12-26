use super::*;

impl ResidentDnsResolver {
    pub fn asis(mark: u32) -> Self {
        Self::new(Arc::new(ResidentDnsPlan::asis(mark)))
    }
}
