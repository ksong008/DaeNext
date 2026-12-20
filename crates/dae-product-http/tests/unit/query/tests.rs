use super::*;
use std::collections::HashMap;

#[test]
fn query_values_use_the_first_value_and_parse_strictly() {
    let request = HttpRequest {
        method: "GET".to_owned(),
        path: "/api/test".to_owned(),
        query: HashMap::from([
            ("u64".to_owned(), vec!["42".to_owned(), "43".to_owned()]),
            ("usize".to_owned(), vec!["7".to_owned()]),
            ("bool".to_owned(), vec![" YES ".to_owned()]),
        ]),
        headers: HashMap::new(),
        body: Vec::new(),
    };

    assert_eq!(query_u64(&request, "u64"), Some(42));
    assert_eq!(query_usize(&request, "usize"), Some(7));
    assert_eq!(query_bool(&request, "bool"), Some(true));
    assert_eq!(query_u64(&request, "missing"), None);
    assert_eq!(query_usize(&request, "invalid"), None);
}

#[test]
fn boolean_query_parser_accepts_documented_spellings_only() {
    for value in ["1", "true", "yes", "on", " TRUE "] {
        assert_eq!(parse_bool(value), Some(true), "{value}");
    }
    for value in ["0", "false", "no", "off", " OFF "] {
        assert_eq!(parse_bool(value), Some(false), "{value}");
    }
    for value in ["", "2", "maybe"] {
        assert_eq!(parse_bool(value), None, "{value}");
    }
}
