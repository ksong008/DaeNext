use super::*;

impl ResidentProxyProbePlan {
    pub(crate) fn shares_profile_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.profile, &other.profile)
    }

    pub(crate) fn profile_mut_for_test(&mut self) -> &mut ResidentProbeProfile {
        Arc::make_mut(&mut self.profile)
    }
}

impl ResidentUdpCheckTarget {
    pub(crate) fn network_type_hint(&self) -> Option<NetworkType> {
        self.literal_addr.map(resident_udp_check_network_type)
    }
}
