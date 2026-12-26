use super::*;

impl GeodataResolver {
    pub fn shared_domain_set_for_test(
        &self,
        key: &str,
        values: Vec<String>,
    ) -> Result<SharedDomainSet, String> {
        self.shared_domain_set(key, values)
    }

    pub fn shared_domain_set_count(&self) -> usize {
        self.shared_domain_sets
            .lock()
            .expect("shared domain set cache lock")
            .len()
    }

    pub fn shared_prefix_set_count(&self) -> usize {
        self.shared_prefix_sets
            .lock()
            .expect("shared prefix set cache lock")
            .len()
    }
}
