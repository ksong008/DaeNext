use super::*;
use crate::{http_proxy_connect_plain_async, socks5_connect_async};
use proxy_model::{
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

    let mut stream = open_prefix(&parent_chain, &[]).await?;
    let mut prefix = Vec::new();
    let nodes = parent_chain
        .iter()
        .skip(1)
        .map(ResidentProxyBinding::plan)
        .chain(std::iter::once(binding.plan()));
    // Retain only the targets needed to replay a tunnel to a later DNS hop.
    let mut dns_hops = nodes.clone().filter(|node| node.node_dns.is_some()).count();
    for (parent, node) in parent_chain.iter().zip(nodes) {
        let mut target = authority_from_host_port(&node.server_host, node.server_port);
        if let Some(dns) = &node.node_dns {
            dns_hops -= 1;
            let addresses = crate::resolve_node_candidates(
                &target,
                Some(dns.clone()),
                RESIDENT_CONNECT_TIMEOUT,
                "resolve chain node",
            )
            .await?;
            let mut candidates = addresses.into_iter();
            let mut address = candidates
                .next()
                .ok_or("node_dns returned no chain target")?;
            let deadline = time::Instant::now() + RESIDENT_CONNECT_TIMEOUT;
            loop {
                target = address.to_string();
                let remaining = deadline.saturating_duration_since(time::Instant::now());
                let budget = remaining / (candidates.len() + 1) as u32;
                let attempt = time::timeout(
                    budget,
                    connect_plain_parent_to_target_async(&mut stream, parent, &target),
                )
                .await;
                let error = match attempt {
                    Ok(Ok(())) => break,
                    Ok(Err(error)) => error,
                    Err(_) => "chain CONNECT timeout".to_owned(),
                };
                let Some(next) = candidates.next() else {
                    return Err(error);
                };
                // CONNECT may consume or close the stream. Only replay the
                // established prefix, never dial an inner node directly.
                drop(stream);
                stream = time::timeout_at(deadline, open_prefix(&parent_chain, &prefix))
                    .await
                    .map_err(|_| "chain prefix reconnect timeout")??;
                address = next;
            }
        } else {
            connect_plain_parent_to_target_async(&mut stream, parent, &target).await?;
        }
        if dns_hops > 0 {
            prefix.push(target);
        }
    }
    Ok(stream)
}

async fn open_prefix(
    chain: &[ResidentProxyBinding],
    targets: &[String],
) -> Result<TokioTcpStream, String> {
    let first = chain.first().ok_or("resident chain has no parent")?;
    let mut stream = open_first_parent(first).await?;
    for (parent, target) in chain.iter().zip(targets) {
        connect_plain_parent_to_target_async(&mut stream, parent, target).await?;
    }
    Ok(stream)
}

async fn open_first_parent(first_parent: &ResidentProxyBinding) -> Result<TokioTcpStream, String> {
    let parent_target =
        authority_from_host_port(first_parent.server_host.as_str(), first_parent.server_port);
    let connection = crate::direct_dial::open_node_tcp_connection(
        parent_target,
        first_parent.effective_socket_mark(),
        first_parent.mptcp,
        first_parent.node_dns.clone(),
    )
    .await?;
    TokioTcpStream::from_std(connection.stream)
        .map_err(|err| format!("adopt async parent proxy TCP stream: {err}"))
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
