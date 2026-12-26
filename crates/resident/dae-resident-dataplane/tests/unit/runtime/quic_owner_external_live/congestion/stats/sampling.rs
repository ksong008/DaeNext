use super::*;

#[test]
fn percentile_uses_nearest_rank_without_floating_point() {
    let samples = [5, 1, 4, 2, 3];
    assert_eq!(percentile(&samples, 50), Some(3));
    assert_eq!(percentile(&samples, 95), Some(5));
    assert_eq!(percentile(&[], 99), None);
}

#[test]
fn process_sample_reads_bounded_linux_counters() {
    let sample = ProcessResourceSample::capture();
    assert!(sample.fds > 0);
    assert!(sample.threads > 0);
    assert!(sample.rss_kib > 0);
}
