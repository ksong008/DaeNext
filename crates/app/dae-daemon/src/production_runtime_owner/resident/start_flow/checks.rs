use super::*;

pub(super) fn check_startup(
    options: &ProductionRuntimeOwnerOptions,
    lan_ifaces: &[String],
    wan_ifaces: &[String],
    topology: Option<&TopologyLease>,
) -> Result<Vec<Value>, String> {
    if let Some(lease) = topology {
        if !options.native_ebpf_requested || !options.execute {
            return Err("topology transfer requires native execution".into());
        }
        lease.check()?;
    }
    let mut checks = preflight_checks(options);
    checks.extend(resident_interface_validation_checks(lan_ifaces, wan_ifaces));
    checks.extend(resident_kernel_feature_checks(lan_ifaces, wan_ifaces));
    checks.push(resident_cgroup_preflight_check(options, wan_ifaces));
    let failure = |blockers: Vec<String>| {
        format!(
            "resident production runtime preflight failed: {}",
            blockers.join("; ")
        )
    };
    if !preflight_blockers(&checks, false).is_empty() {
        return Err(failure(preflight_blockers(&checks, true)));
    }
    let names_in_use = production_names_check_failed(&checks);
    if topology.is_some() {
        checks.retain(|item| item["name"] != "production-names-free");
        checks.push(json!({"name":"production-topology-verified","status":"pass"}));
    } else if options.execute && (options.native_ebpf_requested || names_in_use) {
        cleanup_stale_production_owner_after_crash(
            lan_ifaces,
            wan_ifaces,
            options.native_ebpf_requested,
        )?;
        if names_in_use {
            refresh_production_names_check(&mut checks, options);
        }
    }
    let blockers = preflight_blockers(&checks, true);
    if !blockers.is_empty() {
        return Err(failure(blockers));
    }
    Ok(checks)
}

pub(super) fn resident_topology_readiness(
    dae0_ifindex: Option<u32>,
    dae0_mac: Option<[u8; 6]>,
    dae0peer_mac: Option<[u8; 6]>,
) -> Value {
    let mut missing = Vec::new();
    if dae0_ifindex.is_none() {
        missing.push("dae0_ifindex");
    }
    if dae0_mac.is_none() {
        missing.push("dae0_mac");
    }
    if dae0peer_mac.is_none() {
        missing.push("dae0peer_mac");
    }
    json!({
        "status": if missing.is_empty() { "pass" } else { "fail" },
        "dae0_ifindex_present": dae0_ifindex.is_some(),
        "dae0_mac_present": dae0_mac.is_some(),
        "dae0peer_mac_present": dae0peer_mac.is_some(),
        "missing": missing,
        "fatal": !missing.is_empty(),
        "reason": if missing.is_empty() {
            "production dae0/dae0peer topology values are ready"
        } else {
            "production dae0/dae0peer topology values are required before PARAM rewrite and native attach"
        },
    })
}

pub(super) fn attach_verified(
    options: &ProductionRuntimeOwnerOptions,
    native_runtime: &NativeEbpfRuntimeState,
    peer_attach_show: &Value,
    host_attach_show: &Value,
) -> bool {
    let peer_output = peer_attach_show["stdout"].as_str().unwrap_or_default();
    let host_output = host_attach_show["stdout"].as_str().unwrap_or_default();
    let attach_outputs_passed = peer_attach_show["status"].as_str() == Some("pass")
        && peer_output.contains(&options.peer_section)
        && peer_output.contains("tproxy_dae0peer")
        && host_attach_show["status"].as_str() == Some("pass")
        && host_output.contains(&options.host_section)
        && host_output.contains("tproxy_dae0_ing");
    attach_outputs_passed || (native_runtime.peer_attached() && native_runtime.host_attached())
}
