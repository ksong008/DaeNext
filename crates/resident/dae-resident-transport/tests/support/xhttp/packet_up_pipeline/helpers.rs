use super::*;

impl XhttpPacketUpPipeline {
    pub fn for_test(max_in_flight: usize) -> Self {
        Self {
            completions: FuturesUnordered::new(),
            completion_error: None,
            max_in_flight,
            max_post_bytes: usize::MAX,
            min_post_interval_ms: (0, 0),
            last_post_started: None,
        }
    }

    pub fn push_test_completion(&self, completion: XhttpPacketUpCompletion) {
        self.completions.push(completion);
    }
}
