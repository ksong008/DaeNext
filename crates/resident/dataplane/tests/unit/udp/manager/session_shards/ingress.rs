use super::*;

#[tokio::test]
async fn first_attachment_after_publication_reselects_and_never_opens_a_stale_owner() {
    let mut fixture = crate::generation_tests::Fixture::new();
    let registry = GenerationRegistry::new(
        fixture.coordinator.clone(),
        fixture.owner.event_file(),
        fixture.owner.event_lock(),
        Arc::default(),
        Arc::new(ResidentUdpSessionAdmission::new(None)),
        Arc::default(),
    );
    let stale = admit_new_udp_generation(&registry.coordinator).unwrap();
    let next = fixture.next();
    fixture.coordinator.publish(next.token(), next.clone());
    let mut generations = HashMap::new();
    let partition = attach_admitted(&mut generations, &registry, stale).unwrap();
    assert_eq!(partition.generation_id, next.id.get());
    assert_eq!(generations.len(), 1);
    assert_eq!(
        generations.remove(&next.id.get()).unwrap().shutdown().await["status"],
        "pass"
    );
    let mut owners = registry.take_all();
    assert_eq!(owners.len(), 1);
    assert_eq!(
        owners
            .remove(&next.id.get())
            .unwrap()
            .shutdown()
            .await
            .into_report()["status"],
        "pass"
    );
    assert_eq!(fixture.owner.shutdown()["status"], "pass");
}
