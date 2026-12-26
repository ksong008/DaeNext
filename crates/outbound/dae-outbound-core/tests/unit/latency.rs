use super::*;

#[test]
fn empty_average_is_none_without_dividing_by_zero() {
    let latencies = LatenciesN::new(10);

    assert_eq!(latencies.avg(), None);
}

#[test]
fn average_uses_recorded_samples_only() {
    let mut latencies = LatenciesN::new(3);
    latencies.append(10);
    latencies.append(20);

    assert_eq!(latencies.avg(), Some(15));
}

#[test]
fn average_respects_ring_capacity() {
    let mut latencies = LatenciesN::new(2);
    latencies.append(10);
    latencies.append(30);
    latencies.append(50);

    assert_eq!(latencies.avg(), Some(40));
    assert_eq!(latencies.last(), Some(50));
}

#[test]
fn extreme_samples_do_not_overflow_the_sum() {
    let mut latencies = LatenciesN::new(2);
    latencies.append(i64::MAX);
    latencies.append(i64::MAX);
    assert_eq!(latencies.avg(), Some(i64::MAX / 2));

    latencies.append(i64::MIN);
    assert_eq!(latencies.avg(), Some(i64::MIN / 2));
}
