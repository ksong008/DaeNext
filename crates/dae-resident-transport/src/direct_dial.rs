use std::io::{self, ErrorKind};
use std::net::{SocketAddr, TcpStream};

use dae_datapath::{
    TcpDirectDialOptions, TcpDirectDialReport, tcp_direct_connect_finish, tcp_direct_connect_start,
};
use dae_resident_core::{
    RESIDENT_CONNECT_TIMEOUT, RESIDENT_TCP_CANDIDATE_ATTEMPT_DELAY,
    RESIDENT_TCP_CANDIDATE_MAX_IN_FLIGHT,
};
use tokio::net::TcpStream as TokioTcpStream;
use tokio::time;

use crate::{
    TcpCandidateRacePolicy, resolve_socket_addr_candidates, try_tcp_socket_addr_candidates,
};

#[derive(Debug)]
pub struct DirectTcpConnection {
    pub stream: TcpStream,
    pub report: TcpDirectDialReport,
    pub target: SocketAddr,
}

pub async fn open_direct_tcp_connection_async(
    dial_target: String,
    mark: u32,
    mptcp: bool,
) -> Result<DirectTcpConnection, String> {
    open_node_tcp_connection(dial_target, mark, mptcp, None).await
}

pub(crate) async fn open_node_tcp_connection(
    dial_target: String,
    mark: u32,
    mptcp: bool,
    node_dns: Option<dae_resident_model::NodeDns>,
) -> Result<DirectTcpConnection, String> {
    let targets = if node_dns.is_some() {
        crate::resolve_node_candidates(
            &dial_target,
            node_dns,
            RESIDENT_CONNECT_TIMEOUT,
            "resolve proxy TCP target",
        )
        .await?
    } else {
        resolve_direct_tcp_targets_async(&dial_target).await?
    };
    let options = TcpDirectDialOptions {
        mark,
        mptcp,
        timeout: RESIDENT_CONNECT_TIMEOUT,
    };
    let (target, connected) =
        connect_direct_tcp_candidates_async(&targets, &options, mptcp).await?;
    connected
        .stream
        .set_nonblocking(true)
        .map_err(|err| format!("set direct TCP nonblocking: {err}"))?;
    connected
        .stream
        .set_nodelay(true)
        .map_err(|err| format!("set direct TCP_NODELAY: {err}"))?;
    Ok(DirectTcpConnection {
        stream: connected.stream,
        report: connected.report,
        target,
    })
}

async fn connect_direct_tcp_candidates_async(
    targets: &[SocketAddr],
    options: &TcpDirectDialOptions,
    mptcp: bool,
) -> Result<(SocketAddr, dae_datapath::TcpDirectConnection), String> {
    try_tcp_socket_addr_candidates(
        targets,
        "connect direct TCP",
        TcpCandidateRacePolicy::new(
            RESIDENT_TCP_CANDIDATE_ATTEMPT_DELAY,
            options.timeout,
            RESIDENT_TCP_CANDIDATE_MAX_IN_FLIGHT,
        ),
        |target| connect_direct_tcp_candidate_async(target, options, mptcp),
    )
    .await
    .map_err(|err| err.to_string())
}

async fn connect_direct_tcp_candidate_async(
    target: SocketAddr,
    options: &TcpDirectDialOptions,
    mptcp: bool,
) -> Result<dae_datapath::TcpDirectConnection, String> {
    if !mptcp {
        return connect_direct_tcp_attempt_async(target, options, false)
            .await
            .map_err(|err| err.to_string());
    }
    match connect_direct_tcp_attempt_async(target, options, true).await {
        Ok(mut connected) => {
            connected.report.mptcp_tcp_retry_used = false;
            Ok(connected)
        }
        Err(mptcp_err) => match connect_direct_tcp_attempt_async(target, options, false).await {
            Ok(mut connected) => {
                connected.report.mptcp_socket_attempted = true;
                connected.report.mptcp_tcp_retry_used = true;
                Ok(connected)
            }
            Err(tcp_err) => Err(format!(
                "MPTCP attempt failed ({mptcp_err}); TCP retry failed ({tcp_err})"
            )),
        },
    }
}

async fn connect_direct_tcp_attempt_async(
    target: SocketAddr,
    options: &TcpDirectDialOptions,
    use_mptcp: bool,
) -> io::Result<dae_datapath::TcpDirectConnection> {
    let attempt = tcp_direct_connect_start(target, options, use_mptcp)?;
    let (stream, state) = attempt.into_parts();
    let stream = TokioTcpStream::from_std(stream)?;
    time::timeout(options.timeout, stream.writable())
        .await
        .map_err(|_| io::Error::new(ErrorKind::TimedOut, "direct TCP connect timeout"))??;
    let stream = stream.into_std()?;
    tcp_direct_connect_finish(stream, state)
}

async fn resolve_direct_tcp_targets_async(dial_target: &str) -> Result<Vec<SocketAddr>, String> {
    resolve_socket_addr_candidates(
        dial_target,
        RESIDENT_CONNECT_TIMEOUT,
        "resolve direct TCP target",
    )
    .await
    .map_err(|err| err.to_string())
}

#[cfg(test)]
#[path = "../tests/unit/direct_dial.rs"]
mod tests;
