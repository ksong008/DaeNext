// Wire format: https://github.com/enfein/mieru/blob/v3.41.0/docs/protocol.md
mod stream;

use std::fmt;
use std::io;

use sha2::{Digest, Sha256};
use url::Url;
use zeroize::Zeroizing;

pub use stream::{MieruStream, open_session};

pub struct MieruProfile {
    pub host: String,
    pub port: u16,
    username: String,
    secret: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for MieruProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MieruProfile")
            .field("host", &self.host)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

impl MieruProfile {
    pub fn address(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub fn parse(link: &str) -> Result<Self, &'static str> {
        let url = Url::parse(link).map_err(|_| "invalid Mieru share link")?;
        if url.scheme() != "mierus" {
            return Err("Mieru requires a simple mierus:// share link");
        }
        let host = url.host_str().ok_or("Mieru server host is missing")?;
        let username = decode_userinfo(url.username())?;
        let password = Zeroizing::new(decode_userinfo(url.password().unwrap_or_default())?);
        if username.is_empty() || username.len() > 64 || password.is_empty() || password.len() > 64
        {
            return Err("Mieru username and password must contain 1 to 64 bytes");
        }
        let mut port = None;
        let mut tcp = false;
        let mut mtu_seen = false;
        for (key, value) in url.query_pairs() {
            match key.as_ref() {
                "profile" => {}
                "mtu" => {
                    // The upstream stream carrier always uses maxPDU, independent of MTU.
                    if mtu_seen
                        || !value.bytes().all(|b| b.is_ascii_digit())
                        || !matches!(value.parse::<u16>(), Ok(0 | 1280..=1500))
                    {
                        return Err("Mieru mtu must appear once at most and be 0 or 1280-1500");
                    }
                    mtu_seen = true;
                }
                "port" if port.is_none() => {
                    port = Some(value.parse::<u16>().map_err(|_| "invalid Mieru TCP port")?)
                }
                "protocol" if value == "TCP" && !tcp => tcp = true,
                "multiplexing"
                    if matches!(value.as_ref(), "MULTIPLEXING_OFF" | "MULTIPLEXING_DEFAULT") => {}
                "handshake-mode"
                    if matches!(value.as_ref(), "HANDSHAKE_DEFAULT" | "HANDSHAKE_STANDARD") => {}
                _ => {
                    return Err(
                        "Mieru link requires one TCP carrier with standard handshake and default traffic pattern",
                    );
                }
            }
        }
        if !tcp {
            return Err("Mieru TCP carrier requires protocol=TCP");
        }
        let port = port
            .filter(|port| *port != 0)
            .ok_or("Mieru TCP port is missing")?;
        let hash = Sha256::new()
            .chain_update(password.as_bytes())
            .chain_update([0])
            .chain_update(username.as_bytes())
            .finalize();
        Ok(Self {
            host: host.trim_matches(['[', ']']).to_owned(),
            port,
            username,
            secret: Zeroizing::new(hash.into()),
        })
    }
}

fn decode_userinfo(encoded: &str) -> Result<String, &'static str> {
    percent_encoding::percent_decode_str(encoded)
        .decode_utf8()
        .map(|value| value.into_owned())
        .map_err(|_| "invalid Mieru credentials")
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_simple_share_link_and_hides_credentials_in_debug_output() {
        let profile = MieruProfile::parse(
            "mierus://u%40example:p%3Ass@[2001:db8::1]?profile=default&port=30775&protocol=TCP&multiplexing=MULTIPLEXING_OFF",
        )
        .unwrap();
        assert_eq!(profile.host, "2001:db8::1");
        assert_eq!(profile.port, 30775);
        assert_eq!(profile.address(), "[2001:db8::1]:30775");
        assert_eq!(profile.username, "u@example");
        assert_eq!(
            profile.secret.as_ref(),
            Sha256::digest(b"p:ss\0u@example").as_slice()
        );
        let debug = format!("{profile:?}");
        assert!(!debug.contains("u@example"));
        assert!(!debug.contains("p:ss"));
    }

    #[test]
    fn validates_official_stream_profile_mtu_without_changing_credentials() {
        let link = "mierus://u:p@proxy.example?handshake-mode=HANDSHAKE_STANDARD&mtu=1400&multiplexing=MULTIPLEXING_OFF&port=30775&profile=default&protocol=TCP";
        let original = MieruProfile::parse(&link.replace("mtu=1400&", "")).unwrap();
        for value in ["0", "1280", "1400", "1500"] {
            let parsed = MieruProfile::parse(&link.replace("1400", value)).unwrap();
            assert_eq!(parsed.secret.as_ref(), original.secret.as_ref());
            assert_eq!(parsed.address(), original.address());
        }
        for value in ["", "-1", "1279", "1501", "1400&mtu=0", "14e2", "bogus"] {
            assert!(
                MieruProfile::parse(&link.replace("1400", value))
                    .unwrap_err()
                    .contains("mtu")
            );
        }
    }

    #[test]
    fn rejects_unsupported_carrier_options() {
        let base = "mierus://u:p@proxy.example?profile=default&port=30775&protocol=TCP";
        for option in [
            "&port=30776",
            "&multiplexing=MULTIPLEXING_HIGH",
            "&handshake-mode=unknown",
            "&traffic-pattern=encoded",
        ] {
            assert!(MieruProfile::parse(&format!("{base}{option}")).is_err());
        }
        assert!(MieruProfile::parse(&base.replace("protocol=TCP", "protocol=UDP")).is_err());
        assert!(MieruProfile::parse("mieru://full-config").is_err());
    }
}
