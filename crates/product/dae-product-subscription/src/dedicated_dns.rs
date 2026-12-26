use dae_product_core::{DedicatedDns, SectionKind};
use rusqlite::Connection;
use std::{io, net::SocketAddr};

fn invalid(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

fn selected_bootstrap(conn: &Connection) -> io::Result<Option<SocketAddr>> {
    let Some((_, _, raw, _)) =
        dae_product_persistence::selected_section_raw(conn, SectionKind::Dns)?
    else {
        return Ok(None);
    };
    dae_product_core::subscription_bootstrap(&raw).map_err(invalid)
}

pub(crate) fn bind(conn: &Connection, dns: DedicatedDns) -> io::Result<DedicatedDns> {
    if !dns.needs_bootstrap() {
        return Ok(dns);
    }
    dns.bind(selected_bootstrap(conn)?).map_err(invalid)
}

impl crate::SubscriptionDnsUpdate {
    pub(crate) fn validate(&self, conn: &Connection) -> io::Result<()> {
        if [self.fetch.as_ref(), self.node.as_ref()]
            .into_iter()
            .flatten()
            .flatten()
            .any(DedicatedDns::needs_bootstrap)
            && selected_bootstrap(conn)?.is_none()
        {
            return Err(invalid(
                "dns.bootstrap is required for a subscription DNS server name".into(),
            ));
        }
        Ok(())
    }
}

/// Validate the final selected DNS section within an import or configuration
/// transaction. A non-selected DNS preset has no effect on subscriptions.
pub fn validate_subscription_dns(conn: &Connection, raw: &str) -> io::Result<()> {
    if dae_product_core::subscription_bootstrap(raw)
        .map_err(invalid)?
        .is_some()
    {
        return Ok(());
    }
    let mut stmt = conn
        .prepare(
            "SELECT fetch_dns, node_dns FROM subscriptions
         WHERE fetch_dns IS NOT NULL OR node_dns IS NOT NULL",
        )
        .map_err(io::Error::other)?;
    let mut rows = stmt.query([]).map_err(io::Error::other)?;
    while let Some(row) = rows.next().map_err(io::Error::other)? {
        for i in 0..2 {
            if let Some(raw) = row.get::<_, Option<String>>(i).map_err(io::Error::other)?
                && raw
                    .parse::<DedicatedDns>()
                    .map_err(invalid)?
                    .needs_bootstrap()
            {
                return Err(invalid(
                    "dns.bootstrap is required by a subscription DNS server name".into(),
                ));
            }
        }
    }
    Ok(())
}
