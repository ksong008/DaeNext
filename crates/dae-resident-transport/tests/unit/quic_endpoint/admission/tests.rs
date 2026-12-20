use std::time::{Duration, Instant};

use super::*;

fn test_admission(max_active: usize, max_bytes: usize) -> PhysicalOwnerAdmission {
    PhysicalOwnerAdmission::new(OwnerResourceBudget::new(
        NonZeroUsize::new(max_active).unwrap(),
        NonZeroUsize::new(max_bytes).unwrap(),
    ))
}

fn reserve(
    admission: &PhysicalOwnerAdmission,
    bytes: usize,
) -> Result<OwnerReservation, OwnerAdmissionRejection> {
    admission.try_reserve(
        ChargedOwnerBytes::new(NonZeroUsize::new(bytes).unwrap()),
        AbsoluteDeadline::from_now(Instant::now(), Duration::from_secs(1)),
        &OwnerCancellationSignal::new(),
    )
}

#[test]
fn count_and_charged_bytes_are_independent_limits() {
    let count_limited = test_admission(1, 1_000);
    let first = reserve(&count_limited, 10).unwrap();
    assert!(matches!(
        reserve(&count_limited, 10),
        Err(OwnerAdmissionRejection::LimitsExceeded {
            count: true,
            charged_bytes: false,
        })
    ));
    drop(first);

    let byte_limited = test_admission(10, 15);
    let first = reserve(&byte_limited, 10).unwrap();
    assert!(matches!(
        reserve(&byte_limited, 10),
        Err(OwnerAdmissionRejection::LimitsExceeded {
            count: false,
            charged_bytes: true,
        })
    ));
    drop(first);
    assert_eq!(byte_limited.metrics().active_charged_bytes, 0);
}
