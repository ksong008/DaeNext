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

#[test]
fn changing_budget_keeps_outstanding_reservations_charged() {
    let admission = test_admission(4, 100);
    let first = reserve(&admission, 60).unwrap();
    let small = test_admission(1, 25).metrics().budget;
    admission.update_budget(small);
    assert_eq!(admission.metrics().budget, small);
    assert_eq!(admission.metrics().active_charged_bytes, 60);
    assert!(reserve(&admission, 1).is_err());
    drop(first);
    let second = reserve(&admission, 25).unwrap();
    admission.update_budget(test_admission(4, 100).metrics().budget);
    let third = reserve(&admission, 75).unwrap();
    assert_eq!(admission.metrics().active_charged_bytes, 100);
    drop((second, third));
    assert_eq!(admission.metrics().active_owners, 0);
}

#[tokio::test]
async fn queued_reservations_recheck_limits_on_both_budget_changes() {
    let admission = test_admission(1, 100);
    let _held = reserve(&admission, 30).unwrap();
    let cancellation = OwnerCancellationSignal::new();
    for (count, bytes, allowed) in [(1, 40, false), (2, 100, true)] {
        admission.update_budget(test_admission(1, 100).metrics().budget);
        let mut waiting = std::pin::pin!(admission.reserve_until(
            ChargedOwnerBytes::new(NonZeroUsize::new(50).unwrap()),
            AbsoluteDeadline::from_now(Instant::now(), Duration::from_secs(2)),
            &cancellation,
        ));
        tokio::select! {
            biased;
            _ = &mut waiting => panic!("a full owner budget must queue the request"),
            _ = tokio::task::yield_now() => {}
        }
        admission.update_budget(test_admission(count, bytes).metrics().budget);
        let result = tokio::time::timeout(Duration::from_secs(1), waiting)
            .await
            .unwrap();
        if allowed {
            assert!(result.is_ok());
        } else {
            assert!(matches!(
                result,
                Err(OwnerAdmissionRejection::LimitsExceeded {
                    charged_bytes: true,
                    ..
                })
            ));
        }
    }
}
