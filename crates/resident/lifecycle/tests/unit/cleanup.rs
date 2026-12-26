use super::CleanupMode::{self, *};

#[test]
fn strongest_completion_wins_and_only_incomplete_is_unsafe() {
    for first in [Graceful, Degraded, Forced, Incomplete] {
        for second in [Graceful, Degraded, Forced, Incomplete] {
            let result = first.max(second);
            assert_eq!(result.safe(), first.safe() && second.safe());
            assert_eq!(result.graceful(), first.graceful() && second.graceful());
            assert_eq!(result.status() == "pass", result.safe());
            assert_eq!(result.safe(), result != Incomplete);
        }
    }
    assert_eq!(Degraded.max(Forced), Forced);
    assert_eq!(CleanupMode::from_results(false, true, true), Incomplete);
    assert_eq!(CleanupMode::from_results(true, true, true), Forced);
    assert_eq!(CleanupMode::from_results(true, false, true), Degraded);
}
