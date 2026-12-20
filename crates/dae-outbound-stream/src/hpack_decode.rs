use std::collections::VecDeque;
use std::sync::OnceLock;

use dae_outbound_core::error::OutboundError;

include!("huffman_table.rs");

const STATIC_TABLE: [(&str, Option<&str>); 61] = [
    (":authority", None),
    (":method", Some("GET")),
    (":method", Some("POST")),
    (":path", Some("/")),
    (":path", Some("/index.html")),
    (":scheme", Some("http")),
    (":scheme", Some("https")),
    (":status", Some("200")),
    (":status", Some("204")),
    (":status", Some("206")),
    (":status", Some("304")),
    (":status", Some("400")),
    (":status", Some("404")),
    (":status", Some("500")),
    ("accept-charset", None),
    ("accept-encoding", Some("gzip, deflate")),
    ("accept-language", None),
    ("accept-ranges", None),
    ("accept", None),
    ("access-control-allow-origin", None),
    ("age", None),
    ("allow", None),
    ("authorization", None),
    ("cache-control", None),
    ("content-disposition", None),
    ("content-encoding", None),
    ("content-language", None),
    ("content-length", None),
    ("content-location", None),
    ("content-range", None),
    ("content-type", None),
    ("cookie", None),
    ("date", None),
    ("etag", None),
    ("expect", None),
    ("expires", None),
    ("from", None),
    ("host", None),
    ("if-match", None),
    ("if-modified-since", None),
    ("if-none-match", None),
    ("if-range", None),
    ("if-unmodified-since", None),
    ("last-modified", None),
    ("link", None),
    ("location", None),
    ("max-forwards", None),
    ("proxy-authenticate", None),
    ("proxy-authorization", None),
    ("range", None),
    ("referer", None),
    ("refresh", None),
    ("retry-after", None),
    ("server", None),
    ("set-cookie", None),
    ("strict-transport-security", None),
    ("transfer-encoding", None),
    ("user-agent", None),
    ("vary", None),
    ("via", None),
    ("www-authenticate", None),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HpackHeader {
    pub(crate) name: Vec<u8>,
    pub(crate) value: Vec<u8>,
}

const MAX_HEADER_BLOCK_BYTES: usize = 64 * 1024;
const MAX_HEADER_FIELDS: usize = 128;
const MAX_DECODED_HEADER_BYTES: usize = 128 * 1024;
const MAX_DYNAMIC_TABLE_BYTES: usize = 4 * 1024;
const MAX_HPACK_STRING_BYTES: usize = 64 * 1024;

#[derive(Default)]
struct HpackDynamicTable {
    entries: VecDeque<(Vec<u8>, Vec<u8>)>,
    bytes: usize,
    max_bytes: usize,
}

impl HpackDynamicTable {
    fn new() -> Self {
        Self {
            max_bytes: MAX_DYNAMIC_TABLE_BYTES,
            ..Self::default()
        }
    }

    fn set_max_bytes(&mut self, max_bytes: usize) -> Result<(), OutboundError> {
        if max_bytes > MAX_DYNAMIC_TABLE_BYTES {
            return Err(hpack_error(format!(
                "HPACK dynamic table size {max_bytes} exceeds {MAX_DYNAMIC_TABLE_BYTES}"
            )));
        }
        self.max_bytes = max_bytes;
        self.evict_to_budget();
        Ok(())
    }

    fn insert(&mut self, name: Vec<u8>, value: Vec<u8>) -> Result<(), OutboundError> {
        let entry_bytes = name
            .len()
            .checked_add(value.len())
            .and_then(|bytes| bytes.checked_add(32))
            .ok_or_else(|| hpack_error("HPACK dynamic entry size overflow"))?;
        if entry_bytes > self.max_bytes {
            self.entries.clear();
            self.bytes = 0;
            return Ok(());
        }
        self.bytes = self
            .bytes
            .checked_add(entry_bytes)
            .ok_or_else(|| hpack_error("HPACK dynamic table size overflow"))?;
        self.entries.push_front((name, value));
        self.evict_to_budget();
        Ok(())
    }

    fn evict_to_budget(&mut self) {
        while self.bytes > self.max_bytes {
            let Some((name, value)) = self.entries.pop_back() else {
                self.bytes = 0;
                break;
            };
            self.bytes = self
                .bytes
                .saturating_sub(name.len().saturating_add(value.len()).saturating_add(32));
        }
    }

    fn get(&self, index: usize) -> Option<&(Vec<u8>, Vec<u8>)> {
        self.entries.get(index)
    }
}

pub fn decode_header_block(block: &[u8]) -> Result<Vec<HpackHeader>, OutboundError> {
    if block.len() > MAX_HEADER_BLOCK_BYTES {
        return Err(hpack_error(format!(
            "HPACK header block exceeds {MAX_HEADER_BLOCK_BYTES} bytes"
        )));
    }
    let mut headers = Vec::new();
    let mut dynamic = HpackDynamicTable::new();
    let mut decoded_bytes = 0_usize;
    let mut offset = 0_usize;
    let mut saw_header = false;
    while offset < block.len() {
        let first = block[offset];
        let header = if first & 0x80 != 0 {
            let (index, consumed) = decode_integer(block, offset, 7)?;
            offset += consumed;
            Some(indexed_entry(index, &dynamic)?)
        } else if first & 0x40 != 0 {
            let (index, consumed) = decode_integer(block, offset, 6)?;
            offset += consumed;
            let header = literal_header(block, &mut offset, index, &dynamic)?;
            dynamic.insert(header.name.clone(), header.value.clone())?;
            Some(header)
        } else if first & 0x20 != 0 {
            if saw_header {
                return Err(hpack_error(
                    "HPACK dynamic table size update appears after a header field",
                ));
            }
            let (max_bytes, consumed) = decode_integer(block, offset, 5)?;
            offset += consumed;
            dynamic.set_max_bytes(max_bytes)?;
            None
        } else {
            let (index, consumed) = decode_integer(block, offset, 4)?;
            offset += consumed;
            Some(literal_header(block, &mut offset, index, &dynamic)?)
        };

        if let Some(header) = header {
            saw_header = true;
            decoded_bytes = decoded_bytes
                .checked_add(header.name.len())
                .and_then(|bytes| bytes.checked_add(header.value.len()))
                .ok_or_else(|| hpack_error("HPACK decoded header size overflow"))?;
            if decoded_bytes > MAX_DECODED_HEADER_BYTES {
                return Err(hpack_error(format!(
                    "HPACK decoded headers exceed {MAX_DECODED_HEADER_BYTES} bytes"
                )));
            }
            if headers.len() >= MAX_HEADER_FIELDS {
                return Err(hpack_error(format!(
                    "HPACK header count exceeds {MAX_HEADER_FIELDS}"
                )));
            }
            headers.push(header);
        }
    }
    Ok(headers)
}

fn literal_header(
    block: &[u8],
    offset: &mut usize,
    index: usize,
    dynamic: &HpackDynamicTable,
) -> Result<HpackHeader, OutboundError> {
    let name = if index == 0 {
        let (name, consumed) = decode_hpack_string(block, *offset)?;
        *offset = offset
            .checked_add(consumed)
            .ok_or_else(|| hpack_error("HPACK literal name offset overflow"))?;
        name
    } else {
        indexed_name(index, dynamic)?
    };
    let (value, consumed) = decode_hpack_string(block, *offset)?;
    *offset = offset
        .checked_add(consumed)
        .ok_or_else(|| hpack_error("HPACK literal value offset overflow"))?;
    Ok(HpackHeader { name, value })
}

fn indexed_entry(index: usize, dynamic: &HpackDynamicTable) -> Result<HpackHeader, OutboundError> {
    if index == 0 {
        return Err(hpack_error("HPACK index zero is invalid"));
    }
    if index <= STATIC_TABLE.len() {
        let (name, value) = STATIC_TABLE[index - 1];
        return Ok(HpackHeader {
            name: name.as_bytes().to_vec(),
            value: value.unwrap_or_default().as_bytes().to_vec(),
        });
    }
    let dynamic_index = index - STATIC_TABLE.len() - 1;
    let (name, value) = dynamic
        .get(dynamic_index)
        .ok_or_else(|| hpack_error(format!("HPACK dynamic index {index} out of range")))?;
    Ok(HpackHeader {
        name: name.clone(),
        value: value.clone(),
    })
}

fn indexed_name(index: usize, dynamic: &HpackDynamicTable) -> Result<Vec<u8>, OutboundError> {
    if index == 0 {
        return Err(hpack_error("HPACK name index zero requires a literal name"));
    }
    if index <= STATIC_TABLE.len() {
        return Ok(STATIC_TABLE[index - 1].0.as_bytes().to_vec());
    }
    let dynamic_index = index - STATIC_TABLE.len() - 1;
    dynamic
        .get(dynamic_index)
        .map(|(name, _)| name.clone())
        .ok_or_else(|| hpack_error(format!("HPACK dynamic name index {index} out of range")))
}

fn decode_integer(
    block: &[u8],
    start: usize,
    prefix_bits: u8,
) -> Result<(usize, usize), OutboundError> {
    if start >= block.len() {
        return Err(hpack_error("HPACK integer truncated"));
    }
    if !(1..=8).contains(&prefix_bits) {
        return Err(hpack_error("HPACK integer prefix is invalid"));
    }
    let prefix_max = if prefix_bits == 8 {
        u8::MAX
    } else {
        ((1_u16 << prefix_bits) - 1) as u8
    };
    let first = block[start];
    let mut value = usize::from(first & prefix_max);
    if value < usize::from(prefix_max) {
        return Ok((value, 1));
    }
    let mut shift = 0_usize;
    let mut offset = start + 1;
    loop {
        if offset >= block.len() {
            return Err(hpack_error("HPACK integer continuation truncated"));
        }
        let byte = block[offset];
        offset += 1;
        value = value
            .checked_add(
                usize::from(byte & 0x7f)
                    .checked_shl(shift as u32)
                    .ok_or_else(|| hpack_error("HPACK integer overflow"))?,
            )
            .ok_or_else(|| hpack_error("HPACK integer overflow"))?;
        if byte & 0x80 == 0 {
            return Ok((value, offset - start));
        }
        shift += 7;
        if shift > 63 {
            return Err(hpack_error("HPACK integer too long"));
        }
    }
}

fn decode_hpack_string(block: &[u8], start: usize) -> Result<(Vec<u8>, usize), OutboundError> {
    if start >= block.len() {
        return Err(hpack_error("HPACK string truncated"));
    }
    let huffman = block[start] & 0x80 != 0;
    let (len, consumed) = decode_integer(block, start, 7)?;
    if len > MAX_HPACK_STRING_BYTES {
        return Err(hpack_error(format!(
            "HPACK string exceeds {MAX_HPACK_STRING_BYTES} bytes"
        )));
    }
    let data_start = start
        .checked_add(consumed)
        .ok_or_else(|| hpack_error("HPACK string offset overflow"))?;
    let data_end = data_start
        .checked_add(len)
        .ok_or_else(|| hpack_error("HPACK string length overflow"))?;
    if data_end > block.len() {
        return Err(hpack_error("HPACK string length exceeds block"));
    }
    let raw = &block[data_start..data_end];
    let out = if huffman {
        decode_huffman(raw)?
    } else {
        raw.to_vec()
    };
    Ok((out, consumed + len))
}

fn decode_huffman(input: &[u8]) -> Result<Vec<u8>, OutboundError> {
    let mut out = Vec::new();
    let trie = huffman_decode_trie();
    let mut node = 0_usize;
    let mut code = 0_u32;
    let mut code_len = 0_u8;
    for &byte in input {
        for shift in (0..8).rev() {
            let bit = usize::from((byte >> shift) & 1);
            code = (code << 1) | bit as u32;
            code_len = code_len
                .checked_add(1)
                .ok_or_else(|| hpack_error("HPACK Huffman code length overflow"))?;
            node = trie[node].children[bit]
                .ok_or_else(|| hpack_error("invalid HPACK Huffman code"))?;
            if let Some(symbol) = trie[node].symbol {
                out.push(symbol);
                if out.len() > MAX_HPACK_STRING_BYTES {
                    return Err(hpack_error(format!(
                        "HPACK Huffman output exceeds {MAX_HPACK_STRING_BYTES} bytes"
                    )));
                }
                node = 0;
                code = 0;
                code_len = 0;
            }
        }
    }
    if code_len > 7 || (code_len != 0 && code != (1_u32 << code_len) - 1) {
        return Err(hpack_error("invalid HPACK Huffman padding"));
    }
    Ok(out)
}

#[derive(Clone, Copy, Debug, Default)]
struct HuffmanDecodeNode {
    children: [Option<usize>; 2],
    symbol: Option<u8>,
}

fn huffman_decode_trie() -> &'static [HuffmanDecodeNode] {
    static TRIE: OnceLock<Box<[HuffmanDecodeNode]>> = OnceLock::new();
    TRIE.get_or_init(|| {
        let mut nodes = vec![HuffmanDecodeNode::default()];
        for (symbol, (code, code_len)) in HUFFMAN_TABLE.iter().copied().enumerate() {
            let mut node = 0_usize;
            for shift in (0..code_len).rev() {
                let bit = ((code >> shift) & 1) as usize;
                let child = match nodes[node].children[bit] {
                    Some(child) => child,
                    None => {
                        let child = nodes.len();
                        nodes.push(HuffmanDecodeNode::default());
                        nodes[node].children[bit] = Some(child);
                        child
                    }
                };
                node = child;
            }
            debug_assert!(nodes[node].symbol.is_none());
            nodes[node].symbol = Some(symbol as u8);
        }
        nodes.into_boxed_slice()
    })
}

fn hpack_error(message: impl Into<String>) -> OutboundError {
    OutboundError::BadSharedTransport(message.into())
}

#[cfg(test)]
#[path = "../tests/unit/hpack_decode/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "../tests/unit/hpack_decode/huffman_tests.rs"]
mod huffman_tests;

pub fn semantic_headers_match(decoded: &[HpackHeader], expected: &[(&str, &str)]) -> bool {
    expected.iter().all(|(name, value)| {
        let mut values = decoded
            .iter()
            .filter(|header| header.name.eq_ignore_ascii_case(name.as_bytes()));
        values
            .next()
            .is_some_and(|header| header.value.as_slice() == value.as_bytes())
            && values.next().is_none()
    })
}

#[cfg(test)]
#[path = "../tests/unit/hpack_decode/semantic_tests.rs"]
mod semantic_tests;
