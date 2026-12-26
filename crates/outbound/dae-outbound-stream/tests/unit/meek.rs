use super::*;

#[test]
fn new_streams_to_the_same_endpoint_get_distinct_meek_ids() {
    let mut ids = std::collections::HashSet::new();
    for _ in 0..64 {
        let options = MeekRoundTripOptions::new_session("example.org:8443", "/poll?q=1").unwrap();
        assert_eq!(options.url, "https://example.org:8443/poll?q=1");
        let id = options.session_id();
        let bytes = general_purpose::URL_SAFE_NO_PAD.decode(&id).unwrap();
        assert_eq!(bytes.len(), 16);
        assert!(ids.insert(id));
    }
}

#[test]
fn the_initial_request_and_later_polls_keep_one_session_id() {
    let session = MeekRoundTripOptions::new_session("example.org", "/poll").unwrap();
    let header = format!("X-Session-ID: {}\r\n", session.session_id());
    for body in [b"initial".as_slice(), b"", b"upload", b""] {
        let request = meek_http_request(&session, body).unwrap();
        let text = std::str::from_utf8(&request).unwrap();
        assert_eq!(text.matches(&header).count(), 1);
        assert!(request.ends_with(body));
    }
}
