use super::*;

impl ResidentProxyGroupPlan {
    #[cfg(test)]
    pub(crate) fn select_proxy_for_tcp(&self) -> Result<Arc<ResidentProxyPlan>, String> {
        self.select_proxy_for_tcp_network(NetworkType::TCP4)
    }

    #[cfg(any(test, feature = "benchmark-support"))]
    pub(crate) fn select_proxy_for_tcp_network(
        &self,
        network_type: NetworkType,
    ) -> Result<Arc<ResidentProxyPlan>, String> {
        self.select_candidate(network_type, false)
            .map(|candidate| Arc::clone(candidate.binding.shared_plan()))
    }

    #[cfg(test)]
    pub(crate) fn select_proxy_for_tcp_runtime(
        &self,
        network_type: NetworkType,
        strict_ip_version: bool,
    ) -> Result<Arc<ResidentProxyPlan>, String> {
        self.select_proxy_for_tcp_runtime_detail(network_type, strict_ip_version)
            .map(ResidentProxyBinding::into_shared_plan)
            .map_err(|err| err.message)
    }

    pub(crate) fn select_proxy_for_tcp_runtime_detail(
        &self,
        network_type: NetworkType,
        strict_ip_version: bool,
    ) -> Result<ResidentProxyBinding, ResidentProxySelectionError> {
        self.select_candidate_with_selection_detail(network_type, strict_ip_version)
            .map(|candidate| candidate.candidate.binding.clone())
    }

    #[cfg(test)]
    pub(crate) fn select_proxy_for_udp(&self) -> Result<Arc<ResidentProxyPlan>, String> {
        self.select_proxy_for_udp_network(NetworkType::DNS_UDP4)
    }

    #[cfg(test)]
    pub(crate) fn select_proxy_for_udp_network(
        &self,
        network_type: NetworkType,
    ) -> Result<Arc<ResidentProxyPlan>, String> {
        self.select_candidate(network_type, false)
            .map(|candidate| Arc::clone(candidate.binding.shared_plan()))
    }

    #[cfg(test)]
    pub(crate) fn select_proxy_for_udp_runtime(
        &self,
        network_type: NetworkType,
        strict_ip_version: bool,
    ) -> Result<Arc<ResidentProxyPlan>, String> {
        self.select_proxy_for_udp_runtime_candidate(network_type, strict_ip_version)
            .map(|selection| selection.proxy.into_shared_plan())
    }

    #[cfg(test)]
    pub(crate) fn select_proxy_for_udp_runtime_candidate(
        &self,
        network_type: NetworkType,
        strict_ip_version: bool,
    ) -> Result<ResidentProxySelection, String> {
        self.select_proxy_for_udp_runtime_candidate_detail(network_type, strict_ip_version)
            .map_err(|err| err.message)
    }

    pub(crate) fn select_proxy_for_udp_runtime_candidate_detail(
        &self,
        network_type: NetworkType,
        strict_ip_version: bool,
    ) -> Result<ResidentProxySelection, ResidentProxySelectionError> {
        let selected =
            self.select_candidate_with_selection_detail(network_type, strict_ip_version)?;
        Ok(ResidentProxySelection {
            proxy: selected.candidate.binding.clone(),
            network_type: selected.network_type,
            latency_ms: selected.latency_ms,
        })
    }

    pub(crate) fn data_udp_availability_handle(
        &self,
        node_tag: &str,
    ) -> Result<ResidentDataUdpAvailabilityHandle, String> {
        let Some(candidate_index) = self
            .candidates
            .iter()
            .position(|candidate| candidate.binding.plan().node_tag == node_tag)
        else {
            return Err(format!(
                "resident dataplane group {} has no admitted candidate named {node_tag}",
                self.group_name
            ));
        };
        let selector = Arc::downgrade(&self.selector);
        let health_bootstrap = self.health_bootstrap.clone();
        let observation = Arc::clone(&self.candidates[candidate_index].data_udp_observation);
        let enabled = self.group_policy.needs_alive_state();
        Ok(ResidentDataUdpAvailabilityHandle::new(
            move |network_type, checked_at_unix| {
                if !enabled || !observation.should_publish(network_type, checked_at_unix) {
                    return;
                }
                if let Some(selector) = selector.upgrade()
                    && let Ok(mut selector) = selector.write()
                {
                    selector.record_available_traffic(
                        candidate_index,
                        network_type,
                        checked_at_unix,
                    );
                }
                health_bootstrap.observe(candidate_index, HealthState::Alive);
            },
        ))
    }

    #[cfg(test)]
    pub(crate) fn select_proxy_for_dns_upstream(
        &self,
        network_type: NetworkType,
    ) -> Result<Arc<ResidentProxyPlan>, String> {
        self.select_proxy_for_dns_upstream_candidate(network_type)
            .map(|selection| selection.proxy.into_shared_plan())
    }

    #[cfg(test)]
    pub(crate) fn select_proxy_for_dns_upstream_candidate(
        &self,
        network_type: NetworkType,
    ) -> Result<ResidentProxySelection, String> {
        self.select_proxy_for_dns_upstream_candidate_detail(network_type)
            .map_err(|err| err.message)
    }

    pub(crate) fn select_proxy_for_dns_upstream_candidate_detail(
        &self,
        network_type: NetworkType,
    ) -> Result<ResidentProxySelection, ResidentProxySelectionError> {
        let selected = self.select_candidate_with_selection_detail(network_type, false)?;
        Ok(ResidentProxySelection {
            proxy: selected.candidate.binding.clone(),
            network_type: selected.network_type,
            latency_ms: selected.latency_ms,
        })
    }

    pub(crate) fn snapshot_candidate(&self) -> Option<&ResidentProxyCandidatePlan> {
        match self.group_policy {
            ResidentGroupPolicyPlan::Fixed { index } => self
                .candidates
                .iter()
                .find(|candidate| candidate.match_index == index),
            ResidentGroupPolicyPlan::Random
            | ResidentGroupPolicyPlan::MinLastLatency
            | ResidentGroupPolicyPlan::MinAverage10
            | ResidentGroupPolicyPlan::MinMovingAverage => self.candidates.first(),
        }
    }

    #[cfg(any(test, feature = "benchmark-support"))]
    pub(crate) fn select_candidate(
        &self,
        network_type: NetworkType,
        strict_ip_version: bool,
    ) -> Result<&ResidentProxyCandidatePlan, String> {
        self.select_candidate_with_selection(network_type, strict_ip_version)
            .map(|selected| selected.candidate)
    }

    #[cfg(any(test, feature = "benchmark-support"))]
    fn select_candidate_with_selection(
        &self,
        network_type: NetworkType,
        strict_ip_version: bool,
    ) -> Result<ResidentSelectedProxyCandidate<'_>, String> {
        self.select_candidate_with_selection_detail(network_type, strict_ip_version)
            .map_err(|err| err.message)
    }

    fn select_candidate_with_selection_detail(
        &self,
        network_type: NetworkType,
        strict_ip_version: bool,
    ) -> Result<ResidentSelectedProxyCandidate<'_>, ResidentProxySelectionError> {
        let network = network_type.label_without_dns();
        if self.candidates.is_empty() {
            return Err(resident_proxy_selection_error(
                format!(
                    "resident dataplane group {} has no admitted candidate for {network}",
                    self.group_name
                ),
                false,
            ));
        }
        match self.group_policy {
            ResidentGroupPolicyPlan::Fixed { index } => {
                let candidate = self
                    .candidates
                    .iter()
                    .find(|candidate| candidate.match_index == index)
                    .ok_or_else(|| {
                        resident_proxy_selection_error(
                            format!(
                                "resident dataplane group {} fixed policy index {} is not admitted for {network}",
                                self.group_name, index
                            ),
                            false,
                        )
                    })?;
                Ok(ResidentSelectedProxyCandidate {
                    candidate,
                    network_type,
                    latency_ms: 0,
                })
            }
            ResidentGroupPolicyPlan::MinLastLatency
            | ResidentGroupPolicyPlan::MinAverage10
            | ResidentGroupPolicyPlan::MinMovingAverage
            | ResidentGroupPolicyPlan::Random => {
                let selected = self
                    .selector
                    .read()
                    .map_err(|_| {
                        resident_proxy_selection_error(
                            format!(
                                "resident dataplane group {} selector lock is poisoned",
                                self.group_name
                            ),
                            false,
                        )
                    })?
                    .select(network_type, strict_ip_version)
                    .map_err(|err| {
                        resident_proxy_selection_error(
                            format!(
                                "resident dataplane group {} selector failed for {network}: {err}",
                                self.group_name
                            ),
                            matches!(err, OutboundError::NoAliveDialer),
                        )
                    })?;
                let candidate = self.candidates.get(selected.index).ok_or_else(|| {
                    resident_proxy_selection_error(
                        format!(
                            "resident dataplane group {} selector returned missing candidate {} for {network}",
                            self.group_name, selected.index
                        ),
                        false,
                    )
                })?;
                Ok(ResidentSelectedProxyCandidate {
                    candidate,
                    network_type: selected.network_type,
                    latency_ms: selected.latency_ms,
                })
            }
        }
    }
}
