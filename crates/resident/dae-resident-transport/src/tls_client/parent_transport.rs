use super::*;
use crate::{http_proxy_connect_plain_async, socks5_connect_async};
use dae_resident_model::{
    ResidentProxyProtocolPlan, ResidentSecurityUnderlayPlan, ResidentStreamWrapperPlan,
};

pub(super) async fn open_proxy_tcp_stream_through_parent_async(
    binding: &ResidentProxyBinding,
) -> Result<TokioTcpStream, String> {
    let mut parent_chain = Vec::new();
    let mut current = binding.chain_parent()?;
    while let Some(parent) = current {
        current = parent.chain_parent()?;
        parent_chain.push(parent);
    }

    let first_parent = parent_chain
        .first()
        .ok_or_else(|| "resident chain has no parent".to_owned())?;
    let parent_target =
        authority_from_host_port(first_parent.server_host.as_str(), first_parent.server_port);
    let connection = crate::direct_dial::open_node_tcp_connection(
        parent_target,
        first_parent.effective_socket_mark(),
        first_parent.mptcp,
        first_parent.node_dns.clone(),
    )
    .await?;
    let mut stream = TokioTcpStream::from_std(connection.stream)
        .map_err(|err| format!("adopt async parent proxy TCP stream: {err}"))?;

    for window in parent_chain.windows(2) {
        let current_parent = &window[0];
        let next_parent = &window[1];
        let next_target = chain_target(next_parent).await?;
        connect_plain_parent_to_target_async(&mut stream, current_parent, &next_target).await?;
    }

    let final_parent = parent_chain
        .last()
        .ok_or_else(|| "resident chain has no final parent".to_owned())?;
    let proxy = binding.plan();
    let final_target = chain_target(proxy).await?;
    connect_plain_parent_to_target_async(&mut stream, final_parent, &final_target).await?;
    Ok(stream)
}

async fn chain_target(node: &ResidentProxyPlan) -> Result<String, String> {
    let target = authority_from_host_port(&node.server_host, node.server_port);
    if node.node_dns.is_none() {
        return Ok(target);
    }
    crate::resolve_node_candidates(
        &target,
        node.node_dns.clone(),
        crate::RESIDENT_CONNECT_TIMEOUT,
        "resolve chain node",
    )
    .await?
    .first()
    .map(ToString::to_string)
    .ok_or_else(|| "node_dns returned no chain target".into())
}

async fn connect_plain_parent_to_target_async(
    stream: &mut TokioTcpStream,
    parent: &ResidentProxyPlan,
    target: &str,
) -> Result<(), String> {
    match &parent.handler {
        ResidentProxyProtocolPlan::Socks5Tcp { username, password } => {
            socks5_connect_async(stream, target, username, password).await?;
        }
        ResidentProxyProtocolPlan::HttpProxyTcp {
            username, password, ..
        } if parent.execution_plan().security == ResidentSecurityUnderlayPlan::None
            && parent.execution_plan().wrapper == ResidentStreamWrapperPlan::None =>
        {
            http_proxy_connect_plain_async(stream, target, username, password, false, "", "")
                .await?;
        }
        _ => {
            return Err(format!(
                "resident chain parent {} is not backed by a plain parent CONNECT executor",
                parent.protocol
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/unit/tls_client/parent_transport/helpers.rs"]
mod test_helpers;
#[cfg(test)]
pub(super) use self::test_helpers::open_proxy_tcp_stream_through_configured_parent_async;

#[cfg(test)]
#[path = "../../tests/unit/tls_client/parent_transport.rs"]
mod tests;
