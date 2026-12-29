use crate::StableNodeKey;

#[derive(Clone, Debug)]
pub struct ParsedNodeLink {
    pub display_name: String,
    pub address: String,
    pub protocol: String,
    pub stable_key: StableNodeKey,
    pub normalized_link: Option<String>,
}

pub fn validate_mieru_node_link(link: &str) -> Result<(), &'static str> {
    let link = link.trim();
    match link.split_once("://").map(|(scheme, _)| scheme) {
        Some("mierus") => stream::mieru::MieruProfile::parse(link).map(|_| ()),
        Some(scheme)
            if scheme.eq_ignore_ascii_case("mieru") || scheme.eq_ignore_ascii_case("mierus") =>
        {
            Err("Mieru requires a simple mierus:// share link")
        }
        _ => Ok(()),
    }
}

pub fn parse_node_link(link: &str, tag: Option<&str>) -> ParsedNodeLink {
    if let Some((parent, rest)) = link.split_once("->") {
        let first = parse_single(parent.trim(), None);
        let hops = rest.split("->").map(|s| parse_single(s.trim(), None));
        let protocol = first.protocol.clone();
        let mut display_name = first.display_name;
        let mut address = first.address;
        for hop in hops {
            address.push_str("->");
            address.push_str(&hop.address);
            display_name = hop.display_name;
        }
        return ParsedNodeLink {
            display_name: tag.map(decode_node_label).unwrap_or(display_name),
            address,
            protocol,
            stable_key: StableNodeKey::from_link(link),
            normalized_link: None,
        };
    }
    parse_single(link, tag)
}

fn parse_single(link: &str, tag: Option<&str>) -> ParsedNodeLink {
    if let Some(parsed) = parse_node_link_with_outbound_parser(link, tag) {
        return parsed;
    }
    let protocol = link
        .split_once("://")
        .map(|(value, _)| value)
        .unwrap_or("unknown");
    let parsed_url = url::Url::parse(link).ok();
    let address = parsed_url
        .as_ref()
        .and_then(url::Url::host_str)
        .map(str::to_owned)
        .or_else(|| {
            link.split_once("://").map(|(_, rest)| {
                rest.split(['@', '/', '?', '#'])
                    .next_back()
                    .unwrap_or(rest)
                    .split(':')
                    .next()
                    .unwrap_or("unknown")
                    .to_owned()
            })
        })
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "unknown".to_owned());
    let display_name = tag
        .map(decode_node_label)
        .or_else(|| parsed_url.and_then(|url| url.fragment().map(decode_node_label)))
        .unwrap_or_else(|| format!("{protocol}-{address}"));
    ParsedNodeLink {
        display_name,
        address,
        protocol: protocol.to_owned(),
        stable_key: StableNodeKey::from_link(link),
        normalized_link: None,
    }
}

fn parse_node_link_with_outbound_parser(link: &str, tag: Option<&str>) -> Option<ParsedNodeLink> {
    let tag = tag.map(decode_node_label);
    let trimmed = link.trim();
    if trimmed.starts_with("ssr://")
        && let Ok(parsed) = stream::shadowsocks::ShadowsocksRLink::parse(trimmed)
    {
        return Some(ParsedNodeLink {
            display_name: tag
                .or_else(|| non_empty(parsed.name.clone()))
                .unwrap_or_else(|| format!("ssr-{}", parsed.address())),
            address: parsed.server,
            protocol: "ssr".to_owned(),
            stable_key: StableNodeKey::from_link(trimmed),
            normalized_link: (link != trimmed).then(|| trimmed.to_owned()),
        });
    }
    if trimmed.starts_with("mierus://")
        && let Ok(parsed) = stream::mieru::MieruProfile::parse(trimmed)
    {
        let address = parsed.address();
        let display_name = tag
            .or_else(|| {
                url::Url::parse(trimmed)
                    .ok()?
                    .fragment()
                    .map(decode_node_label)
            })
            .unwrap_or_else(|| format!("mieru-{address}"));
        return Some(ParsedNodeLink {
            display_name,
            address,
            protocol: "mieru".to_owned(),
            stable_key: StableNodeKey::from_link(trimmed),
            normalized_link: (link != trimmed).then(|| trimmed.to_owned()),
        });
    }
    if let Ok(parsed) = stream::VMessLink::parse(link) {
        let address = parsed.address();
        return Some(ParsedNodeLink {
            display_name: tag
                .clone()
                .or_else(|| non_empty(decode_node_label(&parsed.ps)))
                .unwrap_or_else(|| format!("vmess-{address}")),
            address,
            protocol: parsed.protocol,
            stable_key: StableNodeKey::from_link(link),
            normalized_link: None,
        });
    }
    if let Ok(parsed) = stream::VLESSLink::parse(link) {
        let address = parsed.add.clone();
        return Some(ParsedNodeLink {
            display_name: tag
                .clone()
                .or_else(|| non_empty(decode_node_label(&parsed.ps)))
                .unwrap_or_else(|| format!("vless-{address}")),
            address,
            protocol: parsed.protocol,
            stable_key: StableNodeKey::from_link(link),
            normalized_link: None,
        });
    }
    if let Ok(parsed) = dialer::ShadowsocksLink::parse(link) {
        let address = parsed.address();
        return Some(ParsedNodeLink {
            display_name: tag
                .clone()
                .or_else(|| non_empty(decode_node_label(&parsed.name)))
                .unwrap_or_else(|| format!("{}-{address}", parsed.protocol)),
            address: parsed.server,
            protocol: parsed.protocol,
            stable_key: StableNodeKey::from_link(link),
            normalized_link: None,
        });
    }
    if let Ok(parsed) = dialer::Hysteria2Link::parse(link) {
        let address = parsed.property_address();
        let normalized_link = hysteria2_mport_query_present(link).then(|| parsed.export_url());
        return Some(ParsedNodeLink {
            display_name: tag
                .or_else(|| non_empty(parsed.name))
                .unwrap_or_else(|| format!("hysteria2-{address}")),
            address,
            protocol: "hysteria2".to_owned(),
            stable_key: StableNodeKey::from_link(link),
            normalized_link,
        });
    }
    None
}

fn hysteria2_mport_query_present(link: &str) -> bool {
    let Some((_, rest)) = link.split_once('?') else {
        return false;
    };
    let query = rest.split('#').next().unwrap_or(rest);
    url::form_urlencoded::parse(query.as_bytes()).any(|(key, _)| key.as_ref() == "mport")
}

fn non_empty(value: String) -> Option<String> {
    if value.is_empty() { None } else { Some(value) }
}

pub fn decode_node_label(value: &str) -> String {
    service_base::decode_product_label(value)
}

pub fn decode_percent_escapes(value: &str) -> String {
    let mut out = Vec::with_capacity(value.len());
    let bytes = value.as_bytes();
    let mut changed = false;
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let (Some(high), Some(low)) =
                (hex_value(bytes[index + 1]), hex_value(bytes[index + 2]))
        {
            out.push((high << 4) | low);
            changed = true;
            index += 3;
            continue;
        }
        out.push(bytes[index]);
        index += 1;
    }
    if changed {
        String::from_utf8_lossy(&out).into_owned()
    } else {
        value.to_owned()
    }
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
#[path = "../tests/unit/parser.rs"]
mod tests;
