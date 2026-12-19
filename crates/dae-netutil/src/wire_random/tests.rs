use super::*;

#[test]
fn failed_refill_never_publishes_partial_bytes_and_can_recover() {
    let mut pool = WireRandomPool::<16>::default();
    let mut out = [0xaa; 8];
    assert!(
        pool.fill_with(&mut out, |bytes| {
            bytes[..4].fill(7);
            Err(io::Error::other("injected entropy failure"))
        })
        .is_err()
    );
    assert_eq!(out, [0xaa; 8]);
    assert!(pool.bytes.is_empty());
    pool.fill_with(&mut out, |bytes| {
        bytes.fill(9);
        Ok(())
    })
    .unwrap();
    assert_eq!(out, [9; 8]);
    pool.fill_with(&mut out, |_| panic!("remaining pool bytes must be used"))
        .unwrap();
    assert_eq!(out, [9; 8]);
    assert!(
        pool.fill_with(&mut out, |_| Err(io::Error::other("next refill failed")))
            .is_err()
    );
    assert!(pool.bytes.is_empty());
}

#[test]
fn batched_random_draws_do_not_repeat_consumed_bytes() {
    let mut pool = WireRandomPool::<16>::default();
    let mut out = [0; 8];
    pool.fill_with(&mut out, |bytes| {
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = i as u8;
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(out, [0, 1, 2, 3, 4, 5, 6, 7]);
    pool.fill_with(&mut out, |_| panic!("unexpected refill"))
        .unwrap();
    assert_eq!(out, [8, 9, 10, 11, 12, 13, 14, 15]);
    assert!(pool.bytes.iter().all(|byte| *byte == 0));
    assert!(
        pool.fill_with(&mut [0; 17], |_| panic!(
            "oversized request must be rejected"
        ))
        .is_err()
    );
}
