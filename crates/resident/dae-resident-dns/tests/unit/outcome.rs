use super::*;
use dae_resident_transport::ProxyDnsRequestStage;

#[test]
fn one_terminal_outcome_even_on_cancel_and_transport_errors() {
    let counts = Counts::new();
    drop(counts.begin());
    let timeout: Result<()> =
        Err(ProxyDnsRequestError::deadline(ProxyDnsRequestStage::Read).into());
    counts.begin().finish(&timeout, |_| Kind::Answer);
    counts.begin().finish(&Ok(Kind::Stale), |kind| *kind);
    let values = counts.snapshot();
    assert_eq!(values["deadline"], 1);
    assert_eq!(values["cancelled"], 1);
    assert_eq!(values["stale"], 1);
    assert_eq!(
        values
            .as_object()
            .unwrap()
            .values()
            .map(|v| v.as_u64().unwrap())
            .sum::<u64>(),
        3
    );
    assert!(timeout.is_err_and(|e| e.stale));
    let invalid = Failure::from(Transport::protocol("timed out"));
    assert_eq!(invalid.kind, Kind::Protocol);
    assert!(!invalid.stale);
}
