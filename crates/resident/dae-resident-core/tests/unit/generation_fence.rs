use super::*;
use crate::{LogicalGenerationId, PhysicalRuntimeId};

fn generation(logical: u64) -> GenerationToken {
    GenerationToken::new(PhysicalRuntimeId::new(1), LogicalGenerationId::new(logical))
}

#[test]
fn failed_switch_keeps_the_previous_generation() {
    let gate = GenerationGate::new(Some(generation(1)));

    let result: Result<(), &str> = gate.switch(generation(2), || Err("not ready"));

    assert_eq!(result, Err("not ready"));
    assert_eq!(gate.active(), Some(generation(1)));
}

#[test]
fn resource_writes_are_rejected_after_a_generation_switch() {
    let gate = Arc::new(GenerationGate::new(Some(generation(1))));
    let fence = GenerationFence::new(Arc::clone(&gate), 0_u32);

    assert_eq!(
        fence.with_active(generation(1), |value| {
            *value += 1;
            Ok::<_, ()>(())
        }),
        Ok(Some(()))
    );
    gate.switch(generation(2), || Ok::<_, ()>(())).unwrap();
    assert_eq!(
        fence.with_active(generation(1), |_| Ok::<_, ()>(())),
        Ok(None)
    );
    assert_eq!(
        fence
            .with_active(generation(2), |value| Ok::<_, ()>(*value))
            .unwrap(),
        Some(1)
    );
}

#[test]
fn write_permit_is_shared_and_generation_scoped() {
    let first = generation(1);
    let second = generation(2);
    let gate = GenerationGate::new(Some(first));

    assert!(gate.acquire_write(second).is_none());
    let permit = gate
        .acquire_write(first)
        .expect("active generation write permit");
    assert_eq!(permit.generation(), first);
    drop(permit);

    gate.switch(second, || Ok::<_, ()>(())).unwrap();
    assert!(gate.acquire_write(first).is_none());
    assert_eq!(gate.acquire_write(second).unwrap().generation(), second);
}

#[test]
fn resource_factory_keeps_resources_on_the_same_generation_gate() {
    let first = generation(1);
    let second = generation(2);
    let gate = Arc::new(GenerationGate::new(Some(first)));
    let first_resource = gate.resource(0_u32);
    let second_resource = gate.resource(0_u32);

    assert_eq!(
        first_resource.with_active(first, |_| Ok::<_, ()>(())),
        Ok(Some(()))
    );
    gate.switch(second, || Ok::<_, ()>(())).unwrap();
    assert_eq!(
        first_resource.with_active(first, |_| Ok::<_, ()>(())),
        Ok(None)
    );
    assert_eq!(
        second_resource.with_active(second, |_| Ok::<_, ()>(())),
        Ok(Some(()))
    );
}

#[test]
fn clearing_the_gate_rejects_terminal_generation_writes() {
    let first = generation(1);
    let gate = GenerationGate::new(Some(first));

    assert_eq!(gate.clear(), Some(first));
    assert_eq!(gate.active(), None);
    assert!(!gate.is_active(first));
    assert!(gate.acquire_write(first).is_none());
}

#[test]
fn generation_switch_waits_for_an_in_flight_resource_write() {
    use std::sync::{Arc, Barrier};
    use std::thread;

    let first = generation(1);
    let second = generation(2);
    let gate = Arc::new(GenerationGate::new(Some(first)));
    let fence = Arc::new(GenerationFence::new(Arc::clone(&gate), 0_u32));
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));

    let writer_fence = Arc::clone(&fence);
    let writer_entered = Arc::clone(&entered);
    let writer_release = Arc::clone(&release);
    let writer = thread::spawn(move || {
        writer_fence
            .with_active(first, |value| {
                writer_entered.wait();
                writer_release.wait();
                *value = 1;
                Ok::<_, ()>(())
            })
            .unwrap();
    });
    entered.wait();

    let switch_gate = Arc::clone(&gate);
    let switch = thread::spawn(move || switch_gate.switch(second, || Ok::<_, ()>(())));
    release.wait();
    writer.join().unwrap();
    switch.join().unwrap().unwrap();

    assert_eq!(
        fence
            .with_active(second, |value| Ok::<_, ()>(*value))
            .unwrap(),
        Some(1)
    );
}
