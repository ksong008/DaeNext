use super::*;

#[test]
fn separate_tail_buckets_and_empty_stage() {
    let mut bins = [0; BINS];
    assert_eq!(percentile(&bins, 0, 999), 0);
    bins[0] = 990;
    bins[5] = 9;
    bins[12] = 1;
    assert_eq!(percentile(&bins, 1000, 990), 1);
    assert_eq!(percentile(&bins, 1000, 999), 32);
    assert_eq!(percentile(&bins, 1000, 1000), 4096);
    let values = metrics();
    assert_eq!(values.as_object().unwrap().len(), STAGES.len());
    for (index, &(stage, name)) in STAGES.iter().enumerate() {
        assert_eq!(stage as usize, index);
        assert!(values[name]["totalNs"].is_u64());
    }
}
