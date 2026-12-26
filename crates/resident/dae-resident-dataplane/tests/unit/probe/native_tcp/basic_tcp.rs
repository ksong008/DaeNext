use super::*;
#[tokio::test]
async fn mieru_probe_distinguishes_connect_failure_from_rejected_handshake() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = dae_config::Config {
        global: Default::default(),
        subscription: Vec::new(),
        link_dns: Default::default(),
        node: Vec::new(),
        group: Vec::new(),
        routing: Default::default(),
        dns: Default::default(),
    };
    let plan = super::super::super::super::plan::build_resident_proxy_plan_for_node(
        &config,
        "group".into(),
        "node".into(),
        format!("mierus://u:p@127.0.0.1?mtu=1400&port={port}&protocol=TCP"),
    )
    .unwrap();
    let proxy = ResidentProxyBinding::configuration(std::sync::Arc::new(plan)).unwrap();
    let target = "example.org:443";
    let closing_peer = async { drop(listener.accept().await.unwrap()) };
    let (result, ()) = tokio::join!(
        open_basic_native_tcp_tunnel(proxy.clone(), target),
        closing_peer
    );
    assert!(matches!(result, Err(NativeTcpProbeError::Open(_))));
    drop(listener);
    assert!(matches!(
        open_basic_native_tcp_tunnel(proxy, target).await,
        Err(NativeTcpProbeError::Connect(_))
    ));
}
