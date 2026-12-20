use super::*;

impl ProductRuntimeManager {
    pub(in crate::daed_product) fn stop(&self) -> Result<Value, String> {
        self.prepare_stop()
            .map(PreparedProductRuntimeStop::commit_background)
    }
}
