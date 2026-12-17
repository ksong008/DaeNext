use super::*;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResidentNodeSourceAdmission {
    Admitted,
    Invalid { reason: String },
    NotAdmitted { reason: String },
}

pub fn resident_node_source_admissions(links: &[String]) -> Vec<ResidentNodeSourceAdmission> {
    let config = source_admission_config();
    links
        .iter()
        .enumerate()
        .map(|(index, link)| {
            node_plan(&config, index, link)
                .map_or_else(|reason| reason, |_| ResidentNodeSourceAdmission::Admitted)
        })
        .collect()
}

fn node_plan(
    config: &Config,
    index: usize,
    link: &str,
) -> Result<ResidentProxyPlan, ResidentNodeSourceAdmission> {
    let link = link.trim();
    if link.is_empty() {
        return Err(ResidentNodeSourceAdmission::Invalid {
            reason: "node source is empty".to_owned(),
        });
    }
    if let Err(err) = parse_link_chain(link) {
        return Err(ResidentNodeSourceAdmission::Invalid {
            reason: format!("parse node source: {err}"),
        });
    }
    match build_resident_proxy_plan_for_node(
        config,
        "__subscription_source_admission".to_owned(),
        format!("__subscription_source_{index}"),
        link.to_owned(),
    ) {
        Ok(plan) if plan.net == "xdrive" => Err(ResidentNodeSourceAdmission::NotAdmitted {
            reason: "XDrive local requires a locally configured storage directory".to_owned(),
        }),
        Ok(plan) => Ok(plan),
        Err(reason) => Err(ResidentNodeSourceAdmission::NotAdmitted { reason }),
    }
}

/// Inspect the same configuration-time execution plan used by subscriptions.
/// The response intentionally omits raw parser errors and node source text.
pub fn resident_node_capabilities(links: &[&str]) -> Vec<serde_json::Value> {
    use serde_json::json;
    let config = source_admission_config();
    links.iter().enumerate().map(|(index, link)| {
        match node_plan(&config, index, link) {
            Ok(plan) => {
                let execution = plan.execution_plan();
                let contract = execution.executor_contract();
                let chain = dae_resident_plan::resident_udp_chain_admission(&plan);
                json!({
                    "admitted": true,
                    "tcp": contract.tcp_executor,
                    "udp": contract.udp_executor,
                    "udpReason": chain.unsupported_reason().or_else(|| execution.udp.policy_closed_reason()),
                    "carrier":chain.carrier(),
                    "probe": execution.protocol.probe_dispatch().as_str(),
                    "chained": plan.chain_parent.is_some(),
                })
            }
            Err(reason) => {
                let why = match reason {
                    _ if link.trim().split_once("://").is_some_and(|(scheme,_)| scheme.eq_ignore_ascii_case("masque")) => "masque-unavailable",
                    ResidentNodeSourceAdmission::Invalid { .. } => "invalid-link",
                    _ if link.contains("->") => "chain-unavailable",
                    _ if link.contains("type=xdrive") => "xdrive-local-storage",
                    _ => "unsupported-transport",
                };
                json!({"admitted":false, "reason":why})
            }
        }
    }).collect()
}

fn source_admission_config() -> Config {
    Config {
        global: Default::default(),
        subscription: Vec::new(),
        node: Vec::new(),
        group: Vec::new(),
        routing: Default::default(),
        dns: Default::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capabilities_match_admission_without_disclosing_links() {
        let rows = resident_node_capabilities(&[
            "socks://127.0.0.1:1080",
            "http://127.0.0.1:80",
            "masque://private@localhost:443",
            "",
        ]);
        assert_eq!(rows[0]["admitted"], true);
        assert!(rows[0]["udpReason"].is_null());
        assert!(rows[1]["udpReason"].is_string());
        assert_eq!(rows[2]["admitted"], false);
        assert!(!rows[2].to_string().contains("private"));
        assert_eq!(rows[3]["reason"], "invalid-link");
    }

    #[test]
    fn source_admission_uses_the_real_resident_builder() {
        let links = vec![
            "socks://127.0.0.1:1080#valid".to_owned(),
            "missing-scheme".to_owned(),
            "unknown://127.0.0.1:1#unsupported".to_owned(),
            "vless://fixture@127.0.0.1:443?type=xdrive&service=local&remoteFolder=%2Ftmp%2Fdrive&mux=1&encryption=mlkem768x25519plus.native.1rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
        ];

        let results = resident_node_source_admissions(&links);

        assert_eq!(results[0], ResidentNodeSourceAdmission::Admitted);
        assert!(matches!(
            results[1],
            ResidentNodeSourceAdmission::Invalid { .. }
        ));
        assert!(matches!(
            results[2],
            ResidentNodeSourceAdmission::NotAdmitted { .. }
        ));
        assert!(matches!(
            &results[3],
            ResidentNodeSourceAdmission::NotAdmitted { reason }
                if reason == "XDrive local requires a locally configured storage directory"
        ));
    }
}
