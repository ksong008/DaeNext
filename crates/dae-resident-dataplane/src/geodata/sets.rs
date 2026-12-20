use super::*;

fn domain_key_name(key: DomainKey) -> &'static str {
    match key {
        DomainKey::Full => "full",
        DomainKey::Keyword => "keyword",
        DomainKey::Suffix => "suffix",
        DomainKey::Regex => "regex",
    }
}

fn shared_string_set_key(kind: &'static str, key: &str, values: &[String]) -> SharedSetCacheKey {
    let mut hash = Sha256::new();
    for value in values {
        hash.update((value.len() as u64).to_le_bytes());
        hash.update(value.as_bytes());
    }
    SharedSetCacheKey {
        kind,
        key: key.to_owned(),
        len: values.len(),
        digest: hash.finalize().into(),
    }
}

fn shared_prefix_set_key(prefixes: &[IpPrefix]) -> SharedSetCacheKey {
    let mut hash = Sha256::new();
    for prefix in prefixes {
        match prefix.addr() {
            std::net::IpAddr::V4(addr) => {
                hash.update([4]);
                hash.update(addr.octets());
            }
            std::net::IpAddr::V6(addr) => {
                hash.update([6]);
                hash.update(addr.octets());
            }
        }
        hash.update([prefix.bits()]);
    }
    SharedSetCacheKey {
        kind: "prefix",
        key: String::new(),
        len: prefixes.len(),
        digest: hash.finalize().into(),
    }
}

impl GeodataResolver {
    pub(crate) fn shared_domain_set(
        &self,
        key: &str,
        values: Vec<String>,
    ) -> Result<SharedDomainSet, String> {
        let key = DomainKey::try_from(key)
            .map_err(|err| format!("resident shared domain set key: {err}"))?;
        let cache_key = shared_string_set_key("domain", domain_key_name(key), &values);
        if let Some((cached, last_used)) = self
            .shared_domain_sets
            .lock()
            .map_err(|_| "geodata shared domain set cache lock poisoned".to_owned())?
            .get_mut(&cache_key)
        {
            *last_used = self.next_cache_tick();
            return Ok(cached.clone());
        }
        if key == DomainKey::Regex {
            // `regex::Regex` and `RegexSet` own lazy hybrid-DFA cache pools. Those pools retain
            // one cache for every OS thread that has used the matcher. A physical reload replaces
            // the Tokio worker threads, so process-wide interning of the complete regex object
            // made each reload permanently add caches for the dead worker generation. Keep regex
            // sets shared within one resolver/generation, but give every physical generation a
            // fresh cache owner so dropping the generation also drops its retired-thread caches.
            let built = SharedDomainSet::from_vec(values, key)
                .map_err(|err| format!("build shared resident domain set: {err}"))?;
            self.cache_shared_domain_set(cache_key, built.clone())?;
            return Ok(built);
        }
        if let Some(shared) = shared_domain_set_interner()
            .lock()
            .map_err(|_| "process shared domain set interner lock poisoned".to_owned())?
            .get(&cache_key)
            .and_then(WeakSharedDomainSet::upgrade)
        {
            self.cache_shared_domain_set(cache_key, shared.clone())?;
            return Ok(shared);
        }
        let built = SharedDomainSet::from_vec(values, key)
            .map_err(|err| format!("build shared resident domain set: {err}"))?;
        let shared = {
            let mut interner = shared_domain_set_interner()
                .lock()
                .map_err(|_| "process shared domain set interner lock poisoned".to_owned())?;
            interner.retain(|_, shared| shared.upgrade().is_some());
            if let Some(shared) = interner
                .get(&cache_key)
                .and_then(WeakSharedDomainSet::upgrade)
            {
                shared
            } else {
                interner.insert(cache_key.clone(), built.downgrade());
                built
            }
        };
        self.cache_shared_domain_set(cache_key, shared.clone())?;
        Ok(shared)
    }

    /// Insert a shared domain set into the resolver's strong cache, evicting
    /// the least-recently-used entry when the cache is at its cap. Evicting the
    /// resolver's strong reference lets the process interner reclaim its weak
    /// entry (the set stays alive through routing-plan/matcher Arcs).
    fn cache_shared_domain_set(
        &self,
        cache_key: SharedSetCacheKey,
        set: SharedDomainSet,
    ) -> Result<(), String> {
        let mut cache = self
            .shared_domain_sets
            .lock()
            .map_err(|_| "geodata shared domain set cache lock poisoned".to_owned())?;
        cache.insert(cache_key, (set, self.next_cache_tick()));
        self.evict_lru_entries(
            &mut cache,
            GEODATA_SHARED_SET_CACHE_MAX_ENTRIES,
            |(_, last_used)| *last_used,
        );
        Ok(())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn shared_domain_set_for_test(
        &self,
        key: &str,
        values: Vec<String>,
    ) -> Result<SharedDomainSet, String> {
        self.shared_domain_set(key, values)
    }

    pub(crate) fn shared_prefix_set(
        &self,
        prefixes: Vec<IpPrefix>,
    ) -> Result<SharedResidentIpPrefixSet, String> {
        let cache_key = shared_prefix_set_key(&prefixes);
        if let Some((cached, last_used)) = self
            .shared_prefix_sets
            .lock()
            .map_err(|_| "geodata shared prefix set cache lock poisoned".to_owned())?
            .get_mut(&cache_key)
        {
            *last_used = self.next_cache_tick();
            return Ok(Arc::clone(cached));
        }
        if let Some(shared) = shared_prefix_set_interner()
            .lock()
            .map_err(|_| "process shared prefix set interner lock poisoned".to_owned())?
            .get(&cache_key)
            .and_then(Weak::upgrade)
        {
            self.cache_shared_prefix_set(cache_key, Arc::clone(&shared))?;
            return Ok(shared);
        }
        let built: SharedResidentIpPrefixSet = Arc::from(prefixes);
        let shared = {
            let mut interner = shared_prefix_set_interner()
                .lock()
                .map_err(|_| "process shared prefix set interner lock poisoned".to_owned())?;
            interner.retain(|_, shared| shared.strong_count() > 0);
            if let Some(shared) = interner.get(&cache_key).and_then(Weak::upgrade) {
                shared
            } else {
                interner.insert(cache_key.clone(), Arc::downgrade(&built));
                built
            }
        };
        self.cache_shared_prefix_set(cache_key, Arc::clone(&shared))?;
        Ok(shared)
    }

    /// Insert a shared prefix set into the resolver's strong cache with the
    /// same cap/eviction as `cache_shared_domain_set`.
    fn cache_shared_prefix_set(
        &self,
        cache_key: SharedSetCacheKey,
        set: SharedResidentIpPrefixSet,
    ) -> Result<(), String> {
        let mut cache = self
            .shared_prefix_sets
            .lock()
            .map_err(|_| "geodata shared prefix set cache lock poisoned".to_owned())?;
        cache.insert(cache_key, (set, self.next_cache_tick()));
        self.evict_lru_entries(
            &mut cache,
            GEODATA_SHARED_SET_CACHE_MAX_ENTRIES,
            |(_, last_used)| *last_used,
        );
        Ok(())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn shared_domain_set_count(&self) -> usize {
        self.shared_domain_sets
            .lock()
            .expect("shared domain set cache lock")
            .len()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn shared_prefix_set_count(&self) -> usize {
        self.shared_prefix_sets
            .lock()
            .expect("shared prefix set cache lock")
            .len()
    }
}
