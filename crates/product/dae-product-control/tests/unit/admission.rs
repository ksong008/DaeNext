use super::*;

#[test]
fn operation_class_admission_is_bounded_and_reusable() {
    let admission = Arc::new(ProductControlAdmission::new(
        ProductControlRuntimeConfig::for_test(),
    ));
    let permit = admission.try_acquire(ProductControlTaskKind::Dns).unwrap();
    assert!(admission.try_acquire(ProductControlTaskKind::Dns).is_none());
    assert_eq!(admission.snapshot()["dns"], json!(1));
    drop(permit);
    assert!(admission.try_acquire(ProductControlTaskKind::Dns).is_some());
}
