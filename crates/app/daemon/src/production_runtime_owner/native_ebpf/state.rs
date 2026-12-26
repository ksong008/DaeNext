use super::*;
impl NativeEbpfRuntimeState {
    pub(in crate::production_runtime_owner) fn new() -> Self {
        Self::default()
    }

    pub(in crate::production_runtime_owner) fn peer_attached(&self) -> bool {
        self.peer_attached
    }

    pub(in crate::production_runtime_owner) fn host_attached(&self) -> bool {
        self.host_attached
    }

    pub(in crate::production_runtime_owner) fn cgroup_attached(&self) -> bool {
        self.cgroup_attached
    }

    pub(in crate::production_runtime_owner) fn lan_attached(&self) -> bool {
        self.lan_attached
    }

    #[cfg(feature = "native-ebpf")]
    pub(in crate::production_runtime_owner) fn install_domain_bank(
        &mut self,
        compact: bool,
    ) -> Result<(), String> {
        let profile = self
            .load_input
            .as_ref()
            .ok_or("missing native map profile")?
            .map_profile
            .profile;
        let capacity = profile
            .max_entries_overrides()
            .iter()
            .find(|(name, _)| *name == "domain_routing_map")
            .ok_or("missing domain capacity")?
            .1;
        let name = if compact {
            "domain_small"
        } else {
            "domain_banks"
        };
        let outer_id = self
            .loaded_map_id(name)
            .ok_or("missing native domain banks")?;
        let outer = dae_ebpf_support::ValidatedRuntimeMapHandle::open_by_id(outer_id)
            .map_err(|e| e.to_string())?;
        let bank = crate::production_runtime_owner::resident_routing::create_domain_map(
            capacity, compact,
        )?;
        outer
            .update_elem_bytes(&1u32.to_ne_bytes(), &bank.as_raw_fd().to_ne_bytes())
            .map_err(|e| format!("install initial domain bank: {e}"))?;
        self.loaded_map_ids
            .insert("domain_routing_map".into(), bank.info().id);
        Ok(())
    }

    pub(in crate::production_runtime_owner) fn loaded_map_id(&self, name: &str) -> Option<u32> {
        #[cfg(feature = "native-ebpf")]
        {
            self.loaded_map_ids.get(name).copied().or_else(|| {
                let truncated = truncated_bpf_name(name);
                (truncated != name)
                    .then(|| self.loaded_map_ids.get(&truncated).copied())
                    .flatten()
            })
        }
        #[cfg(not(feature = "native-ebpf"))]
        {
            let _ = name;
            None
        }
    }

    pub(in crate::production_runtime_owner) fn pin_root(&self) -> Option<&Path> {
        #[cfg(feature = "native-ebpf")]
        {
            self.pin_root.as_deref()
        }
        #[cfg(not(feature = "native-ebpf"))]
        {
            let _ = self;
            None
        }
    }

    pub(in crate::production_runtime_owner) fn set_load_input(
        &mut self,
        input: Option<NativeEbpfLoadInput>,
    ) {
        #[cfg(feature = "native-ebpf")]
        {
            self.load_input = input;
        }
        #[cfg(not(feature = "native-ebpf"))]
        {
            let _ = input;
        }
    }

    pub(in crate::production_runtime_owner) fn pname_evidence(
        &self,
        pname_rules_required: bool,
        native_param_image: &Value,
    ) -> Value {
        #[cfg(feature = "native-ebpf")]
        let mut value = self
            .pname_report
            .clone()
            .unwrap_or_else(|| current_comm_pname_report("not_loaded"));
        #[cfg(not(feature = "native-ebpf"))]
        let mut value = current_comm_pname_report("native_ebpf_not_compiled");
        if let Value::Object(map) = &mut value {
            map.insert("pnameRulesRequired".to_owned(), json!(pname_rules_required));
            map.insert(
                "paramHasBpfGetCurrentTask".to_owned(),
                native_param_image
                    .pointer("/param/has_bpf_get_current_task")
                    .cloned()
                    .unwrap_or(Value::Null),
            );
        }
        value
    }

    pub(in crate::production_runtime_owner) fn metrics_read_handle(
        &self,
    ) -> NativeEbpfRuntimeReadHandle {
        #[cfg(feature = "native-ebpf")]
        {
            let profile = self.load_input.as_ref().map(|input| &input.map_profile);
            let redirect_generation = self.load_input.as_ref().map(|input| {
                redirect_runtime_generation(input.param.control_plane_pid, input.param.dae0_ifindex)
            });
            let udp_state_capacity = self.loaded.as_ref().and_then(|loaded| {
                loaded
                    .report
                    .loaded_map_specs
                    .iter()
                    .find(|spec| spec.name == "udp_conn_state_map")
                    .map(|spec| spec.max_entries)
            });
            NativeEbpfRuntimeReadHandle {
                map_profile: profile.map(|selection| selection.profile),
                map_profile_source: profile.map(|selection| selection.source),
                udp_state_capacity,
                udp_pressure_map_id: self.loaded_map_id("udp_pressure"),
                udp_state_metrics_map_id: self
                    .loaded
                    .as_ref()
                    .and_then(|_| self.loaded_map_id("udp_state_metrics")),
                tproxy_metrics_map_id: self
                    .loaded
                    .as_ref()
                    .and_then(|_| self.loaded_map_id("tproxy_metrics")),
                redirect_generation,
            }
        }
        #[cfg(not(feature = "native-ebpf"))]
        {
            let _ = self;
            NativeEbpfRuntimeReadHandle {}
        }
    }

    pub(in crate::production_runtime_owner) fn cleanup_evidence(&self) -> Option<Value> {
        self.cleanup_report.clone()
    }

    pub(in crate::production_runtime_owner) fn reset(&mut self) -> Result<(), String> {
        #[cfg(feature = "native-ebpf")]
        {
            let mut attempts = Vec::new();
            if let Some(loaded) = self.loaded.as_mut() {
                for _ in 0..3 {
                    let result = loaded.cleanup_retained_links(None);
                    let error = result.err();
                    let stop_retry = error.as_ref().is_some_and(|error| {
                        error.contains("Operation not permitted")
                            || error.contains("Permission denied")
                            || error.contains("foreign")
                    });
                    attempts.push(
                        json!({"error": error, "pending": loaded.pending_attachment_count()}),
                    );
                    if error.is_none() || stop_retry {
                        break;
                    }
                }
                let pending = loaded.pending_attachment_count();
                self.cleanup_report = Some(json!({
                    "status": if pending == 0 { "pass" } else { "fail" },
                    "pendingAttachments": pending, "attempts": attempts,
                    "owners": loaded.pending_attachment_evidence(),
                }));
                if pending != 0 {
                    // bpffs cannot store ordinary JSON. This directory refuses
                    // automatic broad crash cleanup; the structured owner
                    // evidence is written in the resident cleanup report.
                    if let Some(root) = self.pin_root.as_ref()
                        && let Err(error) = std::fs::create_dir_all(root.join("cleanup-pending"))
                    {
                        self.cleanup_report.as_mut().unwrap()["recoveryMarkerError"] =
                            json!(error.to_string());
                    }
                    return Err(format!(
                        "native attachments still pending: {}",
                        self.cleanup_report.as_ref().unwrap()
                    ));
                }
            }
            // Pins are recovery evidence until all physical links are gone.
            if let Some(pin_root) = self.pin_root.as_ref() {
                match std::fs::remove_dir_all(pin_root) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => {
                        return Err(format!(
                            "remove native owner pins {}: {error}",
                            pin_root.display()
                        ));
                    }
                }
            }
            self.pin_root.take();
            self.loaded.take();
            self.peer_netns.take();
            self.loaded_map_ids.clear();
            self.load_input.take();
            self.pname_report.take();
        }
        self.peer_attached = false;
        self.lan_attached = false;
        self.host_attached = false;
        self.cgroup_attached = false;
        Ok(())
    }
}

pub(super) fn current_comm_pname_report(reason: &'static str) -> Value {
    json!({
        "source": "current_comm",
        "fallbackSource": "bpf_get_current_comm",
        "semantics": "non_core_task_comm",
        "coreEnabled": false,
        "nonCoreTaskCommEnabled": true,
        "currentTaskArgvEnabled": false,
        "officialArgvSemanticsImplemented": false,
        "coreStatus": reason,
    })
}
