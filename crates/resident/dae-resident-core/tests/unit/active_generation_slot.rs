use std::time::Duration;

use super::*;

#[test]
fn loaded_arc_remains_pinned_across_publication() {
    let first = Arc::new(String::from("first"));
    let slot = ActiveGenerationSlot::new(Arc::clone(&first));
    let (first_publication, pinned) = slot.load_versioned();
    let retired = slot.publish_unchecked(Arc::new(String::from("second")));
    let (second_publication, active) = slot.load_versioned();

    assert_eq!(pinned.as_str(), "first");
    assert!(Arc::ptr_eq(&pinned, &first));
    assert!(Arc::ptr_eq(&retired, &first));
    assert_eq!(active.as_str(), "second");
    assert!(second_publication > first_publication);
}

#[tokio::test]
async fn publication_notifies_waiters() {
    let first = Arc::new(String::from("first"));
    let slot = ActiveGenerationSlot::new(Arc::clone(&first));
    let mut publication = slot.subscribe_publication();
    assert_eq!(*publication.borrow_and_update(), PublicationEpoch::INITIAL);

    let (epoch, _) = slot.load_versioned();
    assert!(slot.is_current_publication(epoch));
    let previous = slot.publish_unchecked(Arc::new(String::from("second")));
    assert!(!slot.is_current_publication(epoch));

    tokio::time::timeout(Duration::from_secs(1), publication.changed())
        .await
        .expect("generation publication must wake waiters")
        .expect("active generation slot must retain its publication sender");
    assert_eq!(*publication.borrow_and_update(), PublicationEpoch::new(2));
    assert!(Arc::ptr_eq(&previous, &first));
}

#[test]
fn clear_releases_shared_generation_owner() {
    let generation = Arc::new(String::from("generation"));
    let slot = ActiveGenerationSlot::new(Arc::clone(&generation));
    let cloned_slot = slot.clone();

    let cleared = slot.clear().expect("active generation must be present");

    assert!(Arc::ptr_eq(&cleared, &generation));
    assert!(cloned_slot.clear().is_none());
    assert_eq!(Arc::strong_count(&generation), 2);
}

#[test]
fn publication_wrap_is_change_only() {
    let slot = ActiveGenerationSlot::new(Arc::new(String::from("first")));
    slot.inner.publication.store(u64::MAX, Ordering::Release);

    slot.publish_unchecked(Arc::new(String::from("second")));

    let (publication, active) = slot.load_versioned();
    assert_eq!(publication, PublicationEpoch::new(0));
    assert_eq!(active.as_str(), "second");
}
