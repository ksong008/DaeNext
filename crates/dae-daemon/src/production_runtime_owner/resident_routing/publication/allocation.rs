use super::*;

#[derive(Debug)]
pub(super) struct Slots {
    pub(super) indices: Vec<u32>,
    pub(super) create: Vec<(usize, u32)>,
}

// The compiler canonicalizes prefix sets before assigning logical indices.
// Plan the union without consulting transient availability first.
pub(super) fn allocate(
    current: &Image,
    plan: &Plan,
    capacity: u32,
    unavailable: &BTreeSet<u32>,
) -> Result<Slots, String> {
    if plan.lpm_sets.len() > capacity as usize {
        return Err(format!(
            "resident LPM set limit exceeded: {} > {capacity}",
            plan.lpm_sets.len()
        ));
    }
    let used: BTreeSet<_> = current.slots.iter().copied().collect();
    if current.slots.len() != current.plan.lpm_sets.len()
        || used.last().is_some_and(|v| *v >= capacity)
        || unavailable.last().is_some_and(|v| *v >= capacity)
        || !used.is_disjoint(unavailable)
    {
        return Err("inconsistent resident LPM slot ownership".into());
    }
    let mut indices = Vec::with_capacity(plan.lpm_sets.len());
    let mut missing = Vec::new();
    for (index, set) in plan.lpm_sets.iter().enumerate() {
        if let Some(old) = current
            .plan
            .lpm_sets
            .iter()
            .position(|s| Arc::ptr_eq(s, set) || s == set)
        {
            indices.push(current.slots[old]);
        } else {
            missing.push(index);
            indices.push(0);
        }
    }
    let union = used.len() + missing.len();
    if union > capacity as usize {
        return Err(format!(
            "insufficient LPM slots for atomic routing update (capacity {capacity}, union {union})"
        ));
    }
    if union + unavailable.len() > capacity as usize {
        return Err(format!(
            "resident LPM cleanup pending: {} unavailable slots",
            unavailable.len()
        ));
    }
    let mut free = (0..capacity).filter(|s| !used.contains(s) && !unavailable.contains(s));
    let mut create = Vec::with_capacity(missing.len());
    for index in missing {
        let slot = free
            .next()
            .ok_or("resident LPM allocation invariant failed")?;
        indices[index] = slot;
        create.push((index, slot));
    }
    Ok(Slots { indices, create })
}
