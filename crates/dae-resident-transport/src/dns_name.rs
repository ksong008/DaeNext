pub fn encode_dns_qname(out: &mut Vec<u8>, lookup_host: &str) -> Result<(), String> {
    dae_dns::encode_dns_name_into(out, lookup_host)
        .map_err(|error| format!("invalid DNS lookup host: {error}"))
}

#[cfg(test)]
#[path = "../tests/unit/dns_name/tests.rs"]
mod tests;
