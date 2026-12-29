use super::{Pin, StableNodeKey};
use stream::shadowsocks::ShadowsocksRLink;
use url::Url;

pub(super) fn changed_fields(old: &Pin, link: &str, protocol: &str) -> Vec<&'static str> {
    if !old.link.contains("->") && !link.contains("->") {
        return single_change(&old.link, link, old.protocol != protocol);
    }
    if old.link.matches("->").count() != link.matches("->").count() {
        return vec!["protocol"];
    }
    let mut fields = Vec::new();
    let mut left = old.link.split("->").map(str::trim);
    let mut right = link.split("->").map(str::trim);
    loop {
        match (left.next(), right.next()) {
            (Some(a), Some(b)) => {
                if a == b || StableNodeKey::from_link(a) == StableNodeKey::from_link(b) {
                    continue;
                }
                let changed = crate::parse_node_link(a, None).protocol
                    != crate::parse_node_link(b, None).protocol;
                for f in single_change(a, b, changed) {
                    if !fields.contains(&f) {
                        fields.push(f);
                    }
                }
            }
            (None, None) => break,
            _ => {
                if !fields.contains(&"protocol") {
                    fields.push("protocol");
                }
                break;
            }
        }
    }
    if fields.is_empty() {
        fields.push("parameters");
    }
    fields
}

/// Compare the same canonical inputs as the pin. A Base64 payload can change
/// both endpoint and credentials in a single refresh. Only emit field names.
fn single_change(previous: &str, link: &str, protocol_changed: bool) -> Vec<&'static str> {
    // Decode embedded names and wrapped userinfo. Keep ordinary URLs as
    // supplied: re-exporting Trojan fills in SNI from the current host.
    fn comparable(link: &str) -> Option<StableNodeKey> {
        (link.starts_with("ss://")
            || link.starts_with("shadowsocks://")
            || link.starts_with("vmess://"))
        .then(|| StableNodeKey::from_link(link))
    }
    let before = comparable(previous);
    let after = comparable(link);
    let a = before.as_ref().map_or(previous, StableNodeKey::as_str);
    let b = after.as_ref().map_or(link, StableNodeKey::as_str);
    let mut fields = Vec::new();
    if protocol_changed {
        fields.push("protocol");
        // With unlike embedded/compound formats the raw URL may use the
        // host for a Base64 payload or encode the port inside the query.
        let compound = |raw: &str| {
            matches!(
                raw.split_once("://").map(|pair| pair.0),
                Some("vmess" | "ssr" | "hysteria2" | "hy2" | "mierus")
            )
        };
        if compound(a) || compound(b) {
            return fields;
        }
    }
    if let (Ok(mut x), Ok(y)) = (ShadowsocksRLink::parse(a), ShadowsocksRLink::parse(b)) {
        if x.server != y.server {
            fields.push("address");
        }
        if x.port != y.port {
            fields.push("port");
        }
        if x.password != y.password {
            fields.push("auth");
        }
        x.name.clone_from(&y.name);
        x.server.clone_from(&y.server);
        x.port = y.port;
        x.password.clone_from(&y.password);
        if x != y {
            fields.push("parameters");
        }
    } else if let (Ok(mut x), Ok(y)) = (stream::VMessLink::parse(a), stream::VMessLink::parse(b)) {
        if x.add != y.add {
            fields.push("address");
        }
        if x.port != y.port {
            fields.push("port");
        }
        if x.id != y.id || x.aid != y.aid {
            fields.push("auth");
        }
        // Names are already removed. Compare all remaining transport and TLS settings.
        x.add.clone_from(&y.add);
        x.port.clone_from(&y.port);
        x.id.clone_from(&y.id);
        x.aid.clone_from(&y.aid);
        // BoringSSL's canonical VMess link carries all comparable settings in the payload.
        if x != y {
            fields.push("parameters");
        }
    } else if let (Ok(mut x), Ok(y)) = (
        dialer::Hysteria2Link::parse(a),
        dialer::Hysteria2Link::parse(b),
    ) {
        // Port hopping ranges are valid here but cannot be parsed as URL ports.
        let left = dialer::hysteria2::server_contract(&x.server);
        let right = dialer::hysteria2::server_contract(&y.server);
        if left.host != right.host {
            fields.push("address");
        }
        if left.port != right.port {
            fields.push("port");
        }
        if x.user != y.user || x.password != y.password {
            fields.push("auth");
        }
        x.name.clone_from(&y.name);
        x.server.clone_from(&y.server);
        x.user.clone_from(&y.user);
        x.password.clone_from(&y.password);
        if x != y {
            fields.push("parameters");
        }
    } else if let (Ok(x), Ok(y)) = (Url::parse(a), Url::parse(b)) {
        // Canonical Shadowsocks links have ordinary userinfo and host/port.
        if x.host_str() != y.host_str() {
            fields.push("address");
        }
        let mieru = x.scheme() == "mierus" && y.scheme() == "mierus";
        let query_port = |url: &Url| {
            url.query_pairs()
                .find(|(k, _)| k == "port")
                .map(|(_, v)| v.into_owned())
        };
        if x.port() != y.port() || (mieru && query_port(&x) != query_port(&y)) {
            fields.push("port");
        }
        if x.username() != y.username() || x.password() != y.password() {
            fields.push("auth");
        }
        let params_changed = if mieru {
            x.query_pairs()
                .filter(|(k, _)| k != "port")
                .ne(y.query_pairs().filter(|(k, _)| k != "port"))
        } else {
            x.query() != y.query()
        };
        if params_changed || x.path() != y.path() {
            fields.push("parameters");
        }
    } else {
        // Do not suppress unknown parameter changes when an address also changed.
        fields.push("parameters");
    }
    if fields.is_empty() {
        fields.push("parameters");
    }
    fields
}
