use crate::{VLESSLink, VMessLink};
use dae_outbound_core::{Hysteria2Link, JuicityLink, ShadowsocksLink, TrojanLink, TuicLink};

/// Internal identity for the link-keyed probe protocol and runtime. The
/// separator cannot occur in an admitted URL. Never persist this as a URL.
/// Links without an override keep their existing hashes byte for byte.
pub fn node_execution_key(link: String, dns: Option<std::net::SocketAddr>) -> String {
    match dns {
        Some(dns) => format!("\0{dns}\0{link}"),
        None => link,
    }
}

pub fn split_node_execution_key(key: &str) -> (&str, Option<std::net::SocketAddr>) {
    if let Some((address, link)) = key.strip_prefix('\0').and_then(|s| s.split_once('\0'))
        && let Ok(dns) = address.parse()
    {
        return (link, Some(dns));
    }
    (key, None)
}

/// Return the execution-relevant form of a share link.
///
/// Display names are deliberately excluded, while endpoint, authentication,
/// protocol, security, transport, and query parameters remain part of the
/// identity. Protocol parsers are used where a display name may live outside a
/// conventional URL fragment (notably VMess JSON links).
pub fn canonical_link_without_display_name(link: &str) -> String {
    let (link, dns) = split_node_execution_key(link);
    let mut parameters = tcp_tls_trust_parameters(link).peekable();
    let mut canonical = canonical_base_link(link);
    if parameters.peek().is_some() && tcp_tls_trust_parameters(&canonical).next().is_none() {
        let separator = if canonical.contains('?') { '&' } else { '?' };
        canonical.push(separator);
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        query.extend_pairs(parameters);
        canonical.push_str(&query.finish());
    }
    node_execution_key(canonical, dns)
}

pub const TCP_TLS_CA_PARAM: &str = "daeTlsCa";
pub const TCP_TLS_PIN_PARAM: &str = "daeTlsPinSha256";

pub fn tcp_tls_trust_parameters(
    link: &str,
) -> impl Iterator<Item = (std::borrow::Cow<'_, str>, std::borrow::Cow<'_, str>)> {
    let query = link.split('#').next().unwrap_or_default().split_once('?');
    url::form_urlencoded::parse(query.map_or("", |(_, query)| query).as_bytes())
        .filter(|(name, _)| matches!(name.as_ref(), TCP_TLS_CA_PARAM | TCP_TLS_PIN_PARAM))
}

fn canonical_base_link(link: &str) -> String {
    if let Ok(mut parsed) = VMessLink::parse(link) {
        parsed.ps.clear();
        return parsed.export_url();
    }
    if let Ok(mut parsed) = VLESSLink::parse(link) {
        parsed.ps.clear();
        return parsed.export_url();
    }
    if let Ok(mut parsed) = TrojanLink::parse(link) {
        parsed.name.clear();
        return parsed.export_url();
    }
    if let Ok(mut parsed) = ShadowsocksLink::parse(link) {
        parsed.name.clear();
        return parsed.export_url();
    }
    if let Ok(mut parsed) = Hysteria2Link::parse(link) {
        parsed.name.clear();
        return parsed.export_url();
    }
    if let Ok(mut parsed) = TuicLink::parse(link) {
        parsed.name.clear();
        return parsed.export_url();
    }
    if let Ok(mut parsed) = JuicityLink::parse(link) {
        parsed.name.clear();
        return parsed.export_url();
    }
    url_without_fragment(link)
}

fn url_without_fragment(link: &str) -> String {
    if let Ok(mut url) = url::Url::parse(link) {
        url.set_fragment(None);
        return url.to_string();
    }
    link.split_once('#')
        .map(|(without_fragment, _)| without_fragment.to_owned())
        .unwrap_or_else(|| link.to_owned())
}

#[cfg(test)]
#[path = "../tests/unit/link_identity.rs"]
mod tests;
