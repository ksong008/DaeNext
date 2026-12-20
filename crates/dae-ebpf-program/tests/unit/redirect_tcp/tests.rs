#[test]
fn inactive_or_replaced_connect_hooks_cannot_authorize_a_cached_route() {
    for (active, observed) in [(0, 0), (0, 3), (3, 0), (4, 3)] {
        assert!(!super::current_connect(active, observed));
    }
    assert!(super::current_connect(3, 3));
}

#[test]
fn only_live_child_sockets_can_own_redirects() {
    let owners = (0..=12)
        .filter(|state| super::socket_owns_flow(*state))
        .collect::<Vec<_>>();
    assert_eq!(owners, [1, 4, 5, 8, 9, 11]);
}
