use super::*;

#[derive(Default, Debug)]
pub(super) struct TestHealthTargetRefreshHook {
    pub(super) calls: std::sync::atomic::AtomicUsize,
    pub(super) release: tokio::sync::Notify,
}

impl ResidentHealthTargetResolver {
    pub(crate) fn with_test_result(mut self, result: ResidentHealthTargetFamilies) -> Self {
        self.test_result = Some(result);
        self
    }

    pub(super) fn with_test_refresh(mut self, hook: Arc<TestHealthTargetRefreshHook>) -> Self {
        self.test_refresh = Some(hook);
        self
    }
}
