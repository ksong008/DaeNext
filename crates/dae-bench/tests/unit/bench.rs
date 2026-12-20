use super::{BenchmarkMeasurementRow, Measurement};

#[test]
fn benchmark_measurement_row_preserves_functional_summary_fields() {
    let row = BenchmarkMeasurementRow::from_measurement(
        "routing/domain-match",
        2,
        10,
        Measurement {
            checksum: 7,
            elapsed_ns: 20_000,
            allocs: 5,
            bytes: 80,
        },
    )
    .to_json();

    assert_eq!(row["engine"].as_str().unwrap(), "rust");
    assert_eq!(row["case"].as_str().unwrap(), "routing/domain-match");
    assert_eq!(row["repeat"].as_u64().unwrap(), 2);
    assert_eq!(row["iters"].as_u64().unwrap(), 10);
    assert_eq!(row["us_per_op"].as_f64().unwrap(), 2.0);
    assert_eq!(row["bytes_per_op"].as_f64().unwrap(), 8.0);
    assert_eq!(row["allocs_per_op"].as_f64().unwrap(), 0.5);
    assert_eq!(row["checksum"].as_u64().unwrap(), 7);
}
