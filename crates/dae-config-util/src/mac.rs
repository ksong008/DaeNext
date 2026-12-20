use std::fmt;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ParseMacError {
    InvalidMac { input: String },
    ParseMac { input: String, source: String },
}

impl fmt::Display for ParseMacError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMac { input } => write!(f, "invalid mac: {input}"),
            Self::ParseMac { input, source } => write!(f, "parse mac {input}: {source}"),
        }
    }
}

impl std::error::Error for ParseMacError {}

pub fn parse_mac(input: &str) -> Result<[u8; 6], ParseMacError> {
    let fields: Vec<_> = input.splitn(6, ':').collect();
    if fields.len() != 6 {
        return Err(ParseMacError::InvalidMac {
            input: input.to_owned(),
        });
    }

    let mut addr = [0_u8; 6];
    for (index, field) in fields.iter().enumerate() {
        if field.len() % 2 == 1 {
            return Err(ParseMacError::ParseMac {
                input: input.to_owned(),
                source: "encoding/hex: odd length hex string".to_owned(),
            });
        }
        let value = u8::from_str_radix(field, 16).map_err(|_| ParseMacError::ParseMac {
            input: input.to_owned(),
            source: format!("encoding/hex: invalid byte in {field:?}"),
        })?;
        if field.len() != 2 {
            return Err(ParseMacError::InvalidMac {
                input: input.to_owned(),
            });
        }
        addr[index] = value;
    }

    Ok(addr)
}

#[cfg(test)]
#[path = "../tests/unit/mac/tests.rs"]
mod tests;
