use super::*;

#[derive(Debug)]
pub(super) struct Slots {
    pub(super) indices: Vec<u32>,
    pub(super) create: Vec<(usize, u32)>,
}

// Keep the comparison local to this publication. Remapping outbound IDs
// changes match records only, so the comparison survives that remapping.
pub(in crate::production_runtime_owner) enum LpmDemand {
    Unchanged(usize),
    Changed {
        previous: Vec<Option<usize>>,
        required: usize,
    },
}

impl LpmDemand {
    pub(super) fn compare(current: &Plan, next: &Plan) -> Self {
        if current.lpm_sets == next.lpm_sets {
            return Self::Unchanged(next.lpm_sets.len());
        }
        let mut required = 0;
        let previous = next
            .reused_lpm_indices(current)
            .inspect(|old| {
                required += usize::from(old.is_none());
            })
            .collect();
        Self::Changed { previous, required }
    }

    pub(in crate::production_runtime_owner) fn counts(&self) -> (usize, usize) {
        match self {
            Self::Unchanged(n) => (*n, 0),
            Self::Changed { previous, required } => (previous.len() - required, *required),
        }
    }
}

// The compiler canonicalizes prefix sets before assigning logical indices.
// Plan the union without consulting transient availability first.
pub(super) fn allocate(
    current: &Image,
    demand: &LpmDemand,
    capacity: u32,
    unavailable: &BTreeSet<u32>,
) -> Result<Slots, PolicyError> {
    let (reused, required) = demand.counts();
    let count = reused + required;
    if count > capacity as usize {
        return Err(PolicyError::new(
            PolicyErrorKind::Limit,
            format!("resident LPM set limit exceeded: {count} > {capacity}"),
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
    let union = used.len() + required;
    if union > capacity as usize {
        return Err(PolicyError::new(
            PolicyErrorKind::SwapConflict,
            format!(
                "insufficient LPM slots for atomic routing update (capacity {capacity}, union {union})"
            ),
        ));
    }
    if union + unavailable.len() > capacity as usize {
        return Err(PolicyError::new(
            PolicyErrorKind::SlotsBusy,
            format!(
                "resident LPM cleanup pending: {} unavailable slots",
                unavailable.len()
            ),
        ));
    }
    let LpmDemand::Changed { previous, .. } = demand else {
        return Ok(Slots {
            indices: current.slots.clone(),
            create: Vec::new(),
        });
    };
    let mut free = (0..capacity).filter(|s| !used.contains(s) && !unavailable.contains(s));
    let mut indices = Vec::with_capacity(count);
    let mut create = Vec::with_capacity(required);
    for (index, old) in previous.iter().enumerate() {
        let slot = if let Some(old) = old {
            *current
                .slots
                .get(*old)
                .ok_or("inconsistent resident LPM slot ownership")?
        } else {
            let slot = free
                .next()
                .ok_or("resident LPM allocation invariant failed")?;
            create.push((index, slot));
            slot
        };
        indices.push(slot);
    }
    Ok(Slots { indices, create })
}
