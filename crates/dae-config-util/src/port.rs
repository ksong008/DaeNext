use std::fmt;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ParsePortRangeError {
    BadPortRange { input: String },
    InvalidDecimal { field: String },
    ExceedsUint16 { port: i64 },
}

impl fmt::Display for ParsePortRangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadPortRange { input } => write!(f, "bad port range: {input}"),
            Self::InvalidDecimal { field } => {
                write!(f, "strconv.Atoi: parsing \"{field}\": invalid syntax")
            }
            Self::ExceedsUint16 { port } => write!(f, "port {port} exceeds uint16 range"),
        }
    }
}

impl std::error::Error for ParsePortRangeError {}

pub fn parse_port_range(input: &str) -> Result<[u16; 2], ParsePortRangeError> {
    let fields: Vec<_> = input.splitn(2, '-').collect();
    let mut range = [0_u16; 2];

    for (index, field) in fields.iter().enumerate() {
        if field.is_empty() {
            return Err(ParsePortRangeError::BadPortRange {
                input: input.to_owned(),
            });
        }

        let port = field
            .parse::<i64>()
            .map_err(|_| ParsePortRangeError::InvalidDecimal {
                field: (*field).to_owned(),
            })?;
        if !(0..=0xffff).contains(&port) {
            return Err(ParsePortRangeError::ExceedsUint16 { port });
        }
        range[index] = port as u16;
    }

    if fields.len() == 1 {
        range[1] = range[0];
    }

    Ok(range)
}

#[cfg(test)]
#[path = "../tests/unit/port/tests.rs"]
mod tests;
