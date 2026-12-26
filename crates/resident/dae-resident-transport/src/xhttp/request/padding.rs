use super::*;

pub(super) fn xhttp_apply_padding(
    endpoint: &impl ResidentXhttpEndpointView,
    headers: &mut HeaderList,
    cookies: &mut Vec<(String, String)>,
    query: &mut Vec<(String, String)>,
) {
    let settings = endpoint.xhttp_settings();
    let padding_len = ResidentXhttpSettingsPlan::sample_range(settings.normalized_x_padding_bytes())
        .max(0) as usize;
    let padding = xhttp_generate_padding(settings.x_padding_method, padding_len);
    if !settings.x_padding_obfs_mode {
        xhttp_set_header(
            headers,
            http::header::REFERER.as_str().to_owned(),
            xhttp_padding_referer(&xhttp_uri(endpoint, ""), &padding),
        );
        return;
    }
    match settings.x_padding_placement {
        ResidentXhttpPaddingPlacement::Header => {
            xhttp_set_header(headers, settings.x_padding_header.clone(), padding);
        }
        ResidentXhttpPaddingPlacement::QueryInHeader => {
            xhttp_set_header(
                headers,
                settings.x_padding_header.clone(),
                xhttp_query_in_header_padding(
                    &xhttp_uri(endpoint, ""),
                    &settings.x_padding_key,
                    &padding,
                ),
            );
        }
        ResidentXhttpPaddingPlacement::Query => {
            query.push((settings.x_padding_key.clone(), padding));
        }
        ResidentXhttpPaddingPlacement::Cookie => {
            cookies.push((settings.x_padding_key.clone(), padding));
        }
    }
}

pub(super) fn xhttp_generate_padding(method: ResidentXhttpPaddingMethod, len: usize) -> String {
    if len == 0 {
        return String::new();
    }
    match method {
        ResidentXhttpPaddingMethod::RepeatX => "X".repeat(len),
        ResidentXhttpPaddingMethod::Tokenish => {
            const BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
            let token_len = ((len as f64) / 0.8).ceil().max(1.0) as usize;
            let mut token = random_ascii(BASE62, token_len);
            // Xray sizes tokenish padding against the HTTP/2 HPACK or HTTP/3
            // QPACK Huffman representation, not the raw character count.
            // Correct the estimate so the encoded value stays within two
            // bytes of the requested target.
            for adjustment in 0..150 {
                let encoded_len = hpack_huffman_len(token.as_bytes());
                if encoded_len.abs_diff(len) <= 2 {
                    break;
                }
                if encoded_len < len {
                    token.push(if adjustment % 2 == 0 { 'X' } else { 'Z' });
                } else if token.len() > 1 {
                    token.pop();
                } else {
                    break;
                }
            }
            token
        }
    }
}

pub(super) fn hpack_huffman_len(input: &[u8]) -> usize {
    // RFC 7541 Appendix B code lengths for the base62 alphabet, in the same
    // order as BASE62 above. The wire length is the byte-rounded bit count.
    const LENGTHS: [u8; 62] = [
        5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
        7, 7, 7, 8, 7, 8, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7,
        7, 7,
    ];
    let bits: usize = input
        .iter()
        .map(|byte| match byte {
            b'0'..=b'9' => LENGTHS[(byte - b'0') as usize],
            b'A'..=b'Z' => LENGTHS[10 + (byte - b'A') as usize],
            b'a'..=b'z' => LENGTHS[36 + (byte - b'a') as usize],
            _ => 8,
        } as usize)
        .sum();
    bits.div_ceil(8)
}

// Only nonsecret padding may fall back to fastrand on entropy failure.
// Session IDs must use secure_random_ascii and propagate entropy errors.
pub(super) fn random_ascii(table: &[u8], len: usize) -> String {
    debug_assert!(!table.is_empty() && table.len() <= 128 && table.is_ascii());
    let limit = 256 - 256 % table.len();
    let mut output = String::with_capacity(len);
    let mut random = [0_u8; 256];
    while output.len() < len {
        if getrandom::fill(&mut random).is_err() {
            // Padding carries no key, nonce or session identity.
            fastrand::fill(&mut random);
        }
        for byte in random {
            if usize::from(byte) < limit {
                output.push(table[usize::from(byte) % table.len()] as char);
                if output.len() == len {
                    break;
                }
            }
        }
    }
    output
}

pub(super) fn secure_random_ascii(table: &[u8], len: usize) -> Result<String, String> {
    debug_assert!(!table.is_empty() && table.len() <= 128 && table.is_ascii());
    let limit = 256 - 256 % table.len();
    let mut output = String::with_capacity(len);
    let mut random = [0_u8; 256];
    while output.len() < len {
        dae_resident_core::fill_wire_random_pooled(&mut random)
            .map_err(|error| format!("generate XHTTP session ID: {error}"))?;
        for byte in random {
            if usize::from(byte) < limit {
                output.push(table[usize::from(byte) % table.len()] as char);
                if output.len() == len {
                    break;
                }
            }
        }
    }
    Ok(output)
}

pub(super) fn xhttp_query_in_header_padding(base_uri: &str, key: &str, padding: &str) -> String {
    let base_without_query = base_uri.split_once('?').map_or(base_uri, |(base, _)| base);
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.append_pair(key, padding);
    let query = serializer.finish();
    format!("{base_without_query}?{query}")
}
