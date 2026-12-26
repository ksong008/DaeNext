use super::*;

#[test]
fn auth_and_tcp_padding_are_randomized_inside_official_half_open_ranges() {
    let auth = (0..128).map(|_| auth_request_padding()).collect::<Vec<_>>();
    let tcp = (0..128).map(|_| tcp_request_padding()).collect::<Vec<_>>();

    assert!(auth.iter().all(|padding| {
        (HYSTERIA2_AUTH_PADDING_MIN..HYSTERIA2_AUTH_PADDING_MAX_EXCLUSIVE).contains(&padding.len())
            && padding.bytes().all(|byte| PADDING_ALPHABET.contains(&byte))
    }));
    assert!(tcp.iter().all(|padding| {
        (HYSTERIA2_TCP_REQUEST_PADDING_MIN..HYSTERIA2_TCP_REQUEST_PADDING_MAX_EXCLUSIVE)
            .contains(&padding.len())
            && padding.iter().all(|byte| PADDING_ALPHABET.contains(byte))
    }));
    assert!(auth.windows(2).any(|pair| pair[0] != pair[1]));
    assert!(tcp.windows(2).any(|pair| pair[0] != pair[1]));

    let snapshot = hysteria2_padding_metrics_snapshot();
    assert!(snapshot.auth_samples >= 128);
    assert!(snapshot.tcp_request_samples >= 128);
    assert!(snapshot.auth_min_observed.unwrap() >= HYSTERIA2_AUTH_PADDING_MIN);
    assert!(snapshot.auth_max_observed.unwrap() < HYSTERIA2_AUTH_PADDING_MAX_EXCLUSIVE);
    assert!(snapshot.tcp_request_min_observed.unwrap() >= HYSTERIA2_TCP_REQUEST_PADDING_MIN);
    assert!(
        snapshot.tcp_request_max_observed.unwrap() < HYSTERIA2_TCP_REQUEST_PADDING_MAX_EXCLUSIVE
    );
}
