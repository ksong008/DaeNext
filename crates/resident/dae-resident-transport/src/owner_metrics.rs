use std::sync::atomic::{AtomicUsize, Ordering};

pub(crate) fn update_high_water(high_water: &AtomicUsize, value: usize) {
    let mut current = high_water.load(Ordering::Relaxed);
    while value > current {
        match high_water.compare_exchange_weak(current, value, Ordering::Relaxed, Ordering::Relaxed)
        {
            Ok(_) => break,
            Err(observed) => current = observed,
        }
    }
}
