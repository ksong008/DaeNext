use super::*;
pub fn parse_config(_input: &str) -> Result<Vec<Section>, ConfigError> {
    if _input.len() > MAX_CONFIG_BYTES {
        return Err(ConfigError::Parse(format!(
            "config exceeds byte limit of {MAX_CONFIG_BYTES}"
        )));
    }
    let tokens = Lexer::new(_input).tokenize()?;
    Parser::new(_input, tokens).parse_sections()
}

/// Parse the leading sections of a document whose remaining sections are
/// generated directly as AST. The caller supplies upper bounds for that tail.
/// Fall back to parsing the original document for exact errors near any limit.
pub fn parse_generated_prefix(
    document: &str,
    header_len: usize,
    tail_tokens: usize,
    tail_nodes: usize,
    longest_literal: usize,
) -> Option<Vec<Section>> {
    if document.len() > MAX_CONFIG_BYTES || longest_literal > MAX_CONFIG_TOKEN_BYTES {
        return None;
    }
    let header = document.get(..header_len)?;
    let tokens = Lexer::new(header).tokenize().ok()?;
    if tokens.len() - 1 > MAX_CONFIG_TOKENS.checked_sub(tail_tokens)? {
        return None;
    }
    let mut parser = Parser::new(header, tokens);
    let sections = parser.parse_sections().ok()?;
    (parser.ast_nodes <= MAX_CONFIG_AST_NODES.checked_sub(tail_nodes)?).then_some(sections)
}

/// Preserve the original formatting, comments and unrelated literals when
/// upgrading a stored global section. Ignore malformed or oversized input.
pub fn migrate_tcp_check_method(input: &str) -> Option<String> {
    if input.len() > MAX_CONFIG_BYTES || !input.contains("tcp_check_http_method") {
        return None;
    }
    let tokens = Lexer::new(input).tokenize().ok()?;
    let mut output = String::new();
    let mut cursor = 0;
    for triple in tokens.windows(3) {
        let (TokenKind::Literal(key), TokenKind::Colon, TokenKind::Literal(verb)) =
            (&triple[0].kind, &triple[1].kind, &triple[2].kind)
        else {
            continue;
        };
        if key != "tcp_check_http_method"
            || !matches!(
                verb.as_str(),
                "POST" | "PUT" | "PATCH" | "DELETE" | "CONNECT" | "OPTIONS" | "TRACE"
            )
        {
            continue;
        }
        let offset = triple[2].offset;
        let quoted = matches!(input.as_bytes().get(offset), Some(b'\'' | b'"'));
        let start = offset + usize::from(quoted);
        let end = start + verb.len();
        if input.get(start..end) != Some(verb.as_str()) {
            continue;
        }
        output.push_str(input.get(cursor..start)?);
        output.push_str("HEAD");
        cursor = end;
    }
    if cursor == 0 {
        return None;
    }
    output.push_str(input.get(cursor..)?);
    Some(output)
}
