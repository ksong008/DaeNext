use super::*;

impl ResidentManualProbeIndex {
    pub(crate) fn new(
        plans: BTreeMap<String, Result<plan::ResidentProxyProbePlan, String>>,
    ) -> Self {
        let index = Self {
            config: None,
            reload_generation: 0,
            plans_by_identity: Mutex::new(BTreeMap::new()),
            links_by_hash: Mutex::new(BTreeMap::new()),
        };
        for (link, plan) in plans {
            index.cache_plan(&link, plan);
        }
        index
    }
}
