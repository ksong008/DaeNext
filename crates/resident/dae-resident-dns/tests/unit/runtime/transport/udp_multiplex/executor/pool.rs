use super::*;

#[test]
fn dns_udp_worker_thread_name_stays_functional() {
    assert_eq!(DNS_UDP_ACTOR_WORKER_THREAD_NAME, "dns-udp");
    assert!(!DNS_UDP_ACTOR_WORKER_THREAD_NAME.contains("daed"));
    assert!(!DNS_UDP_ACTOR_WORKER_THREAD_NAME.contains("shard"));
}
