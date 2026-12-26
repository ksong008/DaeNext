use super::*;

pub(super) const DNS_UPSTREAM_REFRESH_TEST_INTERVAL: Duration = Duration::from_secs(60);

pub fn parse_dns_upstream(
    index: u8,
    tag: &str,
    link: &str,
    fallback_resolver: SocketAddr,
    resolver_mark: u32,
) -> Result<ResidentDnsUpstream, String> {
    parse_dns_upstream_with_refresh_interval(
        index,
        tag,
        link,
        fallback_resolver,
        resolver_mark,
        DNS_UPSTREAM_REFRESH_TEST_INTERVAL,
    )
}
