use super::*;

// Inner ARRAY[0] contains the header followed by 1024 rules. The callback
// receives a bounded value pointer, never a map reference. An empty selector
// means the original, bootstrap routing_map (also used by command loaders).
#[repr(C)]
pub(super) struct Policy {
    pub generation: u32,
    pub count: u32,
    pub domain_layout: u32,
    reserved: [u32; 3],
    rules: [BpfMatchSet; MAX_MATCH_SET_LEN as usize],
}

const _: () = assert!(size_of::<Policy>() == 24 * 1025);

#[inline(always)]
pub(super) fn active() -> *mut Policy {
    #[cfg(test)]
    {
        ptr::null_mut()
    }
    #[cfg(not(test))]
    unsafe {
        let key = 0u32;
        let inner =
            helpers::bpf_map_lookup_elem(maps::active_policy_ptr(), ptr::addr_of!(key).cast());
        if inner.is_null() {
            return ptr::null_mut();
        }
        helpers::bpf_map_lookup_elem(inner, ptr::addr_of!(key).cast()).cast()
    }
}

#[inline(always)]
pub(super) unsafe fn rule(policy: *mut Policy, index: u32) -> *mut BpfMatchSet {
    if policy.is_null() {
        return lookup_match_set(&index);
    }
    let index = unsafe { ptr::addr_of!(index).read_volatile() } & (MAX_MATCH_SET_LEN - 1);
    unsafe {
        ptr::addr_of_mut!((*policy).rules)
            .cast::<BpfMatchSet>()
            .add(index as usize)
    }
}

#[inline(always)]
pub(super) fn generation(policy: *mut Policy) -> u32 {
    let generation = if !policy.is_null() {
        unsafe { (*policy).generation }
    } else {
        let slot = lookup_match_set(&ROUTING_POLICY_SLOT);
        if slot.is_null() {
            return 0;
        }
        unsafe { ptr::addr_of!((*slot).value).cast::<u32>().read_volatile() }
    };
    if generation == 0 || generation > ROUTING_POLICY_MAX_GENERATION {
        return 0;
    }
    generation
}

#[inline(always)]
pub(super) fn tag(generation: u32, wan: bool, ipv4: bool) -> u64 {
    if generation == 0 {
        return 0;
    }
    ((generation as u64) << 44) | ((ipv4 as u64) << 42) | ((wan as u64) << 41)
}

// Keep DNS-dependent misses outside the inline rule loop to bound
// verifier complexity. A scalar result fits the BPF calling convention.
pub(super) const CACHE_MISS: i64 = -1;

#[inline(never)]
pub(super) unsafe fn domain_action(
    state: *mut BpfUdpConnState,
    info: &ParsedPacket,
    wan: bool,
    tag: u64,
    cached: u64,
) -> i64 {
    let action = (cached & ACTION_MASK) as i64;
    // Validate even negative DNS cache hits against the selected bank.
    let selected = policy::active();
    if policy::tag(generation(selected), wan, info.is_ipv4 != 0) != tag {
        return CACHE_MISS;
    }
    let domain = lookup_domain_route(selected, &info.dip);
    if cached as u8 != WORD_MARKER {
        return if domain.is_null() { action } else { CACHE_MISS };
    }
    if domain.is_null() {
        return CACHE_MISS;
    }

    // A parallel publisher can replace the descriptor. Read the two fields
    // together, then release the lock before calling any BPF helpers.
    let Some(descriptor) = (unsafe {
        helpers::locked(ptr::addr_of_mut!((*state).lock), || {
            (ptr::addr_of!((*state).cached_route).read_volatile() == cached)
                .then_some((*state).domain_rule)
        })
    }) else {
        return CACHE_MISS;
    };
    let word = ((descriptor >> RULE_BITS) & 31) as usize;
    if unsafe { (*domain).bitmap[word] } != (cached >> 8) as u32 {
        return CACHE_MISS;
    }
    let index = (descriptor as u32) & (MAX_MATCH_SET_LEN - 1);
    let rule = unsafe { policy::rule(selected, index) };
    if rule.is_null() {
        return CACHE_MISS;
    }
    let mark = unsafe { ptr::addr_of!((*rule).mark).read_volatile() };
    let outbound = if cached & MUST_BIT == 0 && u16::from_be(info.dport) == DNS_DEFAULT_PORT {
        OUTBOUND_CONTROL_PLANE_ROUTING
    } else {
        unsafe { ptr::addr_of!((*rule).outbound).read_volatile() }
    };
    ((cached & MUST_BIT) | ((mark as u64) << 8) | outbound as u64) as i64
}
