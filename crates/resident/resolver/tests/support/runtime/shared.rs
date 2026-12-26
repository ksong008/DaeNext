use super::*;

pub fn build_resident_dns_plan(
    config: &Config,
    geodata: &dyn ResidentDnsGeodata,
) -> Result<ResidentDnsPlan, String> {
    build_resident_dns_plan_with_refresh_interval(
        config,
        geodata,
        std::time::Duration::from_secs(60),
    )
}
