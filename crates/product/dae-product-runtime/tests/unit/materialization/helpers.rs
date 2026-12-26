use super::*;

impl ActiveRuntimeFingerprint {
    pub fn for_test(value: &str) -> Self {
        Self(value.to_owned())
    }
}
