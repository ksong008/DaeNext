use super::*;

pub(crate) struct AyaTestPinGuard(pub(crate) PathBuf);

impl Drop for AyaTestPinGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
