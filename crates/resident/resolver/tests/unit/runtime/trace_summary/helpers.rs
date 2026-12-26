use super::*;

impl ResidentDnsTraceSummary {
    pub fn new_for_test(qname: String, qtype: u16, qclass: u16) -> Self {
        Self {
            qname,
            qtype,
            qclass,
            cache: DNS_TRACE_CACHE_UNRESOLVED.to_owned(),
            request_routing: DNS_TRACE_ROUTING_UNRESOLVED.to_owned(),
            response_routing: DNS_TRACE_ROUTING_UNRESOLVED.to_owned(),
            upstream: None,
            upstream_scheme: None,
            upstream_chain: Vec::new(),
            reroutes: 0,
            fallback: false,
            rcode: None,
            reason: String::new(),
            total_ms: 0,
            cache_ms: 0,
            routing_ms: 0,
            upstream_ms: 0,
            transport_attempts: Vec::new(),
            started_at: Instant::now(),
            upstream_started_at: None,
        }
    }
}
