use super::*;

#[test]
fn executor_state_does_not_inline_the_largest_transport() {
    assert!(std::mem::size_of::<Option<UdpSessionExecutor>>() <= 4 * std::mem::size_of::<usize>());
}
