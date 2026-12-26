use super::*;

#[test]
fn backoff_grows_exponentially_within_jitter_bounds() {
    // retry n -> exponent min(n, 6) -> base 50ms * 2^n, backoff in
    // [base, 2*base)
    let cases = [(1, 100, 200), (2, 200, 400), (3, 400, 800), (6, 3200, 6400)];
    for (count, lo, hi) in cases {
        for _ in 0..64 {
            let ms = anytls_acquire_retry_backoff(count).as_millis() as u64;
            assert!(
                (lo..hi).contains(&ms),
                "retry {count} backoff {ms}ms outside [{lo},{hi})"
            );
        }
    }
}

#[test]
fn backoff_caps_at_max_exponent() {
    let capped = (6..=20)
        .flat_map(|count| {
            (0..16).map(move |_| anytls_acquire_retry_backoff(count).as_millis() as u64)
        })
        .collect::<Vec<_>>();
    assert!(
        capped.iter().all(|ms| *ms < 6400),
        "backoff must cap below 6.4s"
    );
}
