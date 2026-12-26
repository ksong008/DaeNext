use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use dae_outbound_stream::{TCP_TLS_CA_PARAM, TCP_TLS_PIN_PARAM, tcp_tls_trust_parameters};
use dae_resident_plan::ResidentTcpTlsTrust;

pub(super) fn parse(link: &str) -> Result<Option<ResidentTcpTlsTrust>, &'static str> {
    const MAX_CA_PARAMETER_BYTES: usize = 22 * 1024;
    let mut ca_der = None;
    let mut leaf_pin = None;
    for (name, value) in tcp_tls_trust_parameters(link) {
        match name.as_ref() {
            TCP_TLS_CA_PARAM if ca_der.is_some() => return Err("duplicate daeTlsCa"),
            TCP_TLS_CA_PARAM => {
                if value.len() > MAX_CA_PARAMETER_BYTES {
                    return Err("daeTlsCa exceeds the maximum encoded certificate size");
                }
                let der = URL_SAFE_NO_PAD
                    .decode(value.as_bytes())
                    .map_err(|_| "daeTlsCa requires unpadded base64url DER")?;
                dae_tls::node_ca_root_store(&der)
                    .map_err(|_| "daeTlsCa requires a DER CA certificate")?;
                ca_der = Some(der);
            }
            TCP_TLS_PIN_PARAM if leaf_pin.is_some() => return Err("duplicate daeTlsPinSha256"),
            TCP_TLS_PIN_PARAM => {
                const INVALID_PIN: &str = "daeTlsPinSha256 requires 64 hexadecimal digits";
                let mut pin = [0; 32];
                if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    return Err(INVALID_PIN);
                }
                for (index, byte) in pin.iter_mut().enumerate() {
                    *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
                        .map_err(|_| INVALID_PIN)?;
                }
                leaf_pin = Some(pin);
            }
            _ => continue,
        }
    }
    Ok(
        (ca_der.is_some() || leaf_pin.is_some())
            .then(|| ResidentTcpTlsTrust::new(ca_der, leaf_pin)),
    )
}
