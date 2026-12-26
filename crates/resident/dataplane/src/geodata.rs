use std::{
    collections::BTreeMap,
    fs, io,
    ops::Range,
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    ptr::NonNull,
    slice,
    sync::{
        Arc, Mutex, OnceLock, Weak,
        atomic::{AtomicU64, Ordering},
    },
};

use ::config::{Function, Param, RoutingRule};
use ::geodata::{
    DomainType, decode_entry_range, load_geoip_bytes, load_geoip_entry_bytes, load_geosite_bytes,
    load_geosite_entry_bytes,
};
use ::routing::{DomainKey, IpPrefix, SharedDomainSet, WeakSharedDomainSet};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

mod rules;
mod sets;
pub(crate) use self::rules::{
    expand_resident_dns_request_qname_rules_with_resolver,
    expand_resident_dns_response_ip_params_with_resolver,
    expand_resident_dns_response_qname_rules_with_resolver,
};
pub(crate) use sets::domain_key_name;

const PRODUCT_BINARY_NAME: &str = "daed";

/// Upper bounds for the per-resolver geodata caches.
///
/// Reloads can otherwise accumulate memory monotonically: the asset cache pins
/// full `.dat` file mappings, the decoded-entry cache pins one entry per
/// (file, code) pair (each sharing the asset bytes through an `Arc`), and the
/// shared-set maps pin process-interner entries alive for as long as the
/// resolver lives. Capping each map and evicting the least-recently-used
/// entry bounds that memory; evicted shared sets stay reachable through the
/// routing plan/matcher Arcs, and their now-dead interner entries are
/// reclaimed during interner sweeps.
const GEODATA_ASSET_CACHE_MAX_ENTRIES: usize = 32; // each entry is a full .dat mapping
const GEODATA_DECODED_ENTRY_CACHE_MAX_ENTRIES: usize = 4096; // one per (file, code) decode
const GEODATA_SHARED_SET_CACHE_MAX_ENTRIES: usize = 4096; // one per distinct domain/prefix set

pub type SharedResidentIpPrefixSet = Arc<[IpPrefix]>;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GeodataResolutionReport {
    pub lookups: Vec<GeodataLookup>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GeodataLookup {
    pub kind: &'static str,
    pub filename: String,
    pub code: String,
    pub attr: Option<String>,
    pub path: Option<PathBuf>,
    pub decode_ok: bool,
    pub fallback_ok: bool,
    pub output_count: usize,
    pub raw_file_bytes: usize,
    pub decoded_entry_bytes: usize,
    pub expanded_string_bytes: usize,
    pub asset_cache_hit: bool,
    pub decoded_entry_cache_hit: bool,
    pub asset_storage: &'static str,
}

#[derive(Debug)]
pub struct GeodataResolver {
    identity: u64,
    asset_dirs: Vec<PathBuf>,
    asset_cache: Mutex<BTreeMap<String, CachedGeodataAsset>>,
    decoded_entry_cache: Mutex<BTreeMap<DecodedEntryCacheKey, CachedDecodedEntry>>,
    shared_domain_sets: Mutex<BTreeMap<SharedSetCacheKey, (SharedDomainSet, u64)>>,
    shared_prefix_sets: Mutex<BTreeMap<SharedSetCacheKey, (SharedResidentIpPrefixSet, u64)>>,
    cache_tick: AtomicU64,
}

#[derive(Clone, Debug)]
struct CachedGeodataAsset {
    path: PathBuf,
    data: SharedGeodataBytes,
    last_used: u64,
}

#[derive(Clone, Debug)]
struct GeodataAsset {
    path: PathBuf,
    data: SharedGeodataBytes,
    cache_hit: bool,
}

#[derive(Clone, Debug)]
struct SharedGeodataBytes {
    inner: Arc<GeodataBytes>,
}

#[derive(Debug)]
enum GeodataBytes {
    Mmap(MmapGeodataBytes),
    Owned(Box<[u8]>),
}

#[derive(Debug)]
struct MmapGeodataBytes {
    ptr: NonNull<u8>,
    len: usize,
    file: fs::File,
}

// The mapping is read-only for the process lifetime covered by this value.
unsafe impl Send for MmapGeodataBytes {}
unsafe impl Sync for MmapGeodataBytes {}

impl SharedGeodataBytes {
    fn read(path: &Path) -> Result<Self, String> {
        match MmapGeodataBytes::map_file(path) {
            Ok(mapped) => Ok(Self {
                inner: Arc::new(GeodataBytes::Mmap(mapped)),
            }),
            Err(_) => {
                let data = fs::read(path)
                    .map_err(|err| format!("read geodata asset {}: {err}", path.display()))?;
                let _ = advise_file_dontneed(path);
                Ok(Self {
                    inner: Arc::new(GeodataBytes::Owned(data.into_boxed_slice())),
                })
            }
        }
    }

    fn as_slice(&self) -> &[u8] {
        match self.inner.as_ref() {
            GeodataBytes::Mmap(mapped) => mapped.as_slice(),
            GeodataBytes::Owned(data) => data,
        }
    }

    fn len(&self) -> usize {
        self.as_slice().len()
    }

    fn storage_kind(&self) -> &'static str {
        match self.inner.as_ref() {
            GeodataBytes::Mmap(_) => "mmap",
            GeodataBytes::Owned(_) => "owned",
        }
    }
}

impl MmapGeodataBytes {
    fn map_file(path: &Path) -> io::Result<Self> {
        let file = fs::File::open(path)?;
        let len_u64 = file.metadata()?.len();
        let len = usize::try_from(len_u64).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("geodata asset {} is too large to map", path.display()),
            )
        })?;
        if len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("geodata asset {} is empty", path.display()),
            ));
        }
        let mapped = unsafe {
            // SAFETY: `file` is open for the duration of mmap creation, the mapping
            // is read-only/private, and the returned pointer/length are owned by
            // `MmapGeodataBytes` until `Drop` calls `munmap` exactly once.
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let ptr = NonNull::new(mapped.cast::<u8>())
            .ok_or_else(|| io::Error::other("mmap returned a null pointer"))?;
        Ok(Self { ptr, len, file })
    }

    fn as_slice(&self) -> &[u8] {
        unsafe {
            // SAFETY: `ptr` and `len` come from a successful immutable mmap and
            // stay valid until `Drop` unmaps them after the last shared reference.
            slice::from_raw_parts(self.ptr.as_ptr(), self.len)
        }
    }

    fn advise_dontneed(&self) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        unsafe {
            // SAFETY: this advisory call covers the still-live immutable mapping
            // owned by this value. Failure is non-fatal and ignored by callers.
            let _ = libc::madvise(self.ptr.as_ptr().cast(), self.len, libc::MADV_DONTNEED);
        }
        advise_open_file_dontneed(&self.file)
    }
}

impl Drop for MmapGeodataBytes {
    fn drop(&mut self) {
        let _ = self.advise_dontneed();
        unsafe {
            // SAFETY: this value owns the mmap range and `Drop` runs once, so the
            // exact pointer/length returned by mmap are unmapped exactly once.
            libc::munmap(self.ptr.as_ptr().cast(), self.len);
        }
    }
}

fn advise_file_dontneed(path: &Path) -> io::Result<()> {
    let file = fs::File::open(path)?;
    advise_open_file_dontneed(&file)
}

fn advise_open_file_dontneed(file: &fs::File) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let rc = unsafe { libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED) };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = file;
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct DecodedEntryCacheKey {
    kind: &'static str,
    filename: String,
    code: String,
}

#[derive(Clone, Debug)]
struct CachedDecodedEntry {
    asset: SharedGeodataBytes,
    range: Range<usize>,
    last_used: u64,
}

#[derive(Clone, Debug)]
struct DecodedEntry {
    asset: SharedGeodataBytes,
    range: Range<usize>,
    cache_hit: bool,
}

impl DecodedEntry {
    fn as_slice(&self) -> &[u8] {
        &self.asset.as_slice()[self.range.clone()]
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct SharedSetCacheKey {
    kind: &'static str,
    key: String,
    len: usize,
    digest: [u8; 32],
}

fn shared_domain_set_interner() -> &'static Mutex<BTreeMap<SharedSetCacheKey, WeakSharedDomainSet>>
{
    static INTERNER: OnceLock<Mutex<BTreeMap<SharedSetCacheKey, WeakSharedDomainSet>>> =
        OnceLock::new();
    INTERNER.get_or_init(|| Mutex::new(BTreeMap::new()))
}

#[derive(Default)]
struct PrefixInterner {
    entries: BTreeMap<SharedSetCacheKey, Weak<[IpPrefix]>>,
    until_sweep: usize,
}

impl PrefixInterner {
    fn sweep(&mut self) {
        self.entries.retain(|_, shared| shared.strong_count() > 0);
        self.until_sweep = self.entries.len();
    }

    fn intern(
        &mut self,
        key: SharedSetCacheKey,
        set: SharedResidentIpPrefixSet,
    ) -> SharedResidentIpPrefixSet {
        if let Some(shared) = self.entries.get(&key).and_then(Weak::upgrade) {
            return shared;
        }
        // Amortize dead weak-key collection across a batch of distinct rules.
        // A sweep is due after at most one more insertion per live entry.
        if self.until_sweep == 0 {
            self.sweep();
        } else {
            self.until_sweep -= 1;
        }
        self.entries.insert(key, Arc::downgrade(&set));
        set
    }
}

fn shared_prefix_set_interner() -> &'static Mutex<PrefixInterner> {
    static INTERNER: OnceLock<Mutex<PrefixInterner>> = OnceLock::new();
    INTERNER.get_or_init(Default::default)
}

impl resolver::ResidentDnsGeodata for GeodataResolver {
    fn expand_request_qname_rules(
        &self,
        rules: &[RoutingRule],
    ) -> Result<Vec<RoutingRule>, String> {
        expand_resident_dns_request_qname_rules_with_resolver(rules, self)
    }

    fn expand_response_qname_rules(
        &self,
        rules: &[RoutingRule],
    ) -> Result<Vec<RoutingRule>, String> {
        expand_resident_dns_response_qname_rules_with_resolver(rules, self)
    }

    fn expand_response_ip_params(&self, params: &[Param]) -> Result<Vec<Param>, String> {
        expand_resident_dns_response_ip_params_with_resolver(params, self)
    }

    fn shared_domain_set(&self, key: &str, values: Vec<String>) -> Result<SharedDomainSet, String> {
        GeodataResolver::shared_domain_set(self, key, values)
    }
}

pub(crate) fn load_geoip_params(
    resolver: &GeodataResolver,
    filename: &str,
    code: &str,
    geodata_report: &mut GeodataResolutionReport,
) -> Result<Vec<Param>, String> {
    let filename = dat_filename(filename);
    let asset = resolver.read_asset(&filename)?;
    let decoded = resolver.decoded_entry("geoip", &filename, code, &asset)?;
    let loaded = match decoded.as_ref() {
        Some(entry) => load_geoip_entry_bytes(entry.as_slice()),
        None => load_geoip_bytes(asset.data.as_slice(), code),
    }
    .map_err(|err| {
        format!(
            "load geoip {filename}:{code} from {}: {err}",
            asset.path.display()
        )
    })?;
    if loaded.value.inverse_match {
        return Err("not support inverse match yet".to_owned());
    }
    let output_count = loaded.value.cidrs.len();
    let expanded_string_bytes = loaded.value.cidrs.iter().map(String::len).sum();
    geodata_report.lookups.push(GeodataLookup {
        kind: "geoip",
        filename,
        code: code.to_owned(),
        attr: None,
        path: Some(asset.path),
        decode_ok: loaded.decode_ok,
        fallback_ok: loaded.fallback_ok,
        output_count,
        raw_file_bytes: asset.data.len(),
        decoded_entry_bytes: loaded.decoded_entry_bytes,
        expanded_string_bytes,
        asset_cache_hit: asset.cache_hit,
        decoded_entry_cache_hit: decoded.as_ref().is_some_and(|entry| entry.cache_hit),
        asset_storage: asset.data.storage_kind(),
    });
    Ok(loaded
        .value
        .cidrs
        .into_iter()
        .map(|cidr| Param {
            key: String::new(),
            val: cidr,
            ..Param::default()
        })
        .collect())
}

pub(crate) fn load_geosite_params(
    resolver: &GeodataResolver,
    filename: &str,
    code: &str,
    geodata_report: &mut GeodataResolutionReport,
) -> Result<Vec<Param>, String> {
    let filename = dat_filename(filename);
    let (code, attr) = split_geosite_code_attr(code);
    let asset = resolver.read_asset(&filename)?;
    let decoded = resolver.decoded_entry("geosite", &filename, &code, &asset)?;
    let loaded = match decoded.as_ref() {
        Some(entry) => load_geosite_entry_bytes(entry.as_slice()),
        None => load_geosite_bytes(asset.data.as_slice(), &code),
    }
    .map_err(|err| {
        format!(
            "load geosite {filename}:{code} from {}: {err}",
            asset.path.display()
        )
    })?;
    let attr_filter = attr.as_deref();
    let params = loaded
        .value
        .domains
        .into_iter()
        .filter(|domain| {
            attr_filter.is_none_or(|attr| {
                domain
                    .attributes
                    .iter()
                    .any(|item_attr| item_attr.eq_ignore_ascii_case(attr))
            })
        })
        .map(|domain| Param {
            key: match domain.domain_type {
                DomainType::Full => "full",
                DomainType::RootDomain => "suffix",
                DomainType::Plain => "keyword",
                DomainType::Regex => "regex",
            }
            .to_owned(),
            val: domain.value,
            ..Param::default()
        })
        .collect::<Vec<_>>();
    let expanded_string_bytes = params
        .iter()
        .map(|param| param.key.len() + param.val.len())
        .sum();
    geodata_report.lookups.push(GeodataLookup {
        kind: "geosite",
        filename,
        code,
        attr,
        path: Some(asset.path),
        decode_ok: loaded.decode_ok,
        fallback_ok: loaded.fallback_ok,
        output_count: params.len(),
        raw_file_bytes: asset.data.len(),
        decoded_entry_bytes: loaded.decoded_entry_bytes,
        expanded_string_bytes,
        asset_cache_hit: asset.cache_hit,
        decoded_entry_cache_hit: decoded.as_ref().is_some_and(|entry| entry.cache_hit),
        asset_storage: asset.data.storage_kind(),
    });
    Ok(params)
}

fn dat_filename(filename: &str) -> String {
    if filename.ends_with(".dat") {
        filename.to_owned()
    } else {
        format!("{filename}.dat")
    }
}

fn split_geosite_code_attr(code: &str) -> (String, Option<String>) {
    let (code, attr) = code.split_once('@').unwrap_or((code, ""));
    (code.to_owned(), (!attr.is_empty()).then(|| attr.to_owned()))
}

impl GeodataResolver {
    pub fn new(asset_dirs: impl IntoIterator<Item = impl Into<PathBuf>>) -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        let dirs = ::geodata::paths::geodata_asset_dirs(PRODUCT_BINARY_NAME, asset_dirs);
        Self {
            identity: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            asset_dirs: dirs,
            asset_cache: Mutex::new(BTreeMap::new()),
            decoded_entry_cache: Mutex::new(BTreeMap::new()),
            shared_domain_sets: Mutex::new(BTreeMap::new()),
            shared_prefix_sets: Mutex::new(BTreeMap::new()),
            cache_tick: AtomicU64::new(1),
        }
    }

    pub fn cache_identity(&self) -> u64 {
        self.identity
    }

    /// Monotonic LRU tick shared by all resolver caches. Never returns 0 so a
    /// fresh entry can never collide with an entry's initial `last_used`.
    fn next_cache_tick(&self) -> u64 {
        self.cache_tick.fetch_add(1, Ordering::Relaxed).max(1)
    }

    /// Evict the least-recently-used entry while `map` holds more than `cap`
    /// entries. O(n) per eviction, which is fine: these caches are only
    /// touched during config/geodata resolution, never on the packet path.
    fn evict_lru_entries<K: Ord + Clone, V>(
        &self,
        map: &mut BTreeMap<K, V>,
        cap: usize,
        last_used_of: impl Fn(&V) -> u64,
    ) {
        while map.len() > cap {
            let Some(oldest) = map
                .iter()
                .min_by_key(|(_, value)| last_used_of(value))
                .map(|(key, _)| (*key).clone())
            else {
                break;
            };
            map.remove(&oldest);
        }
    }

    fn read_asset(&self, filename: &str) -> Result<GeodataAsset, String> {
        if let Some(cached) = self
            .asset_cache
            .lock()
            .map_err(|_| "geodata asset cache lock poisoned".to_owned())?
            .get_mut(filename)
        {
            cached.last_used = self.next_cache_tick();
            return Ok(GeodataAsset {
                path: cached.path.clone(),
                data: cached.data.clone(),
                cache_hit: true,
            });
        }

        if let Some(path) = ::geodata::paths::find_geodata_asset(&self.asset_dirs, filename) {
            return self.read_uncached_asset(filename, &path);
        }
        Err(format!(
            "geodata asset {filename} not found in [{}]",
            self.asset_dirs
                .iter()
                .map(|dir| dir.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ))
    }

    fn read_uncached_asset(&self, cache_key: &str, path: &Path) -> Result<GeodataAsset, String> {
        let data = SharedGeodataBytes::read(path)?;
        let cached = CachedGeodataAsset {
            path: path.to_path_buf(),
            data,
            last_used: self.next_cache_tick(),
        };
        let mut cache = self
            .asset_cache
            .lock()
            .map_err(|_| "geodata asset cache lock poisoned".to_owned())?;
        cache.insert(cache_key.to_owned(), cached.clone());
        self.evict_lru_entries(&mut cache, GEODATA_ASSET_CACHE_MAX_ENTRIES, |entry| {
            entry.last_used
        });
        Ok(GeodataAsset {
            path: cached.path,
            data: cached.data,
            cache_hit: false,
        })
    }

    fn decoded_entry(
        &self,
        kind: &'static str,
        filename: &str,
        code: &str,
        asset: &GeodataAsset,
    ) -> Result<Option<DecodedEntry>, String> {
        let key = DecodedEntryCacheKey {
            kind,
            filename: filename.to_owned(),
            code: code.to_owned(),
        };
        if let Some(cached) = self
            .decoded_entry_cache
            .lock()
            .map_err(|_| "geodata decoded-entry cache lock poisoned".to_owned())?
            .get_mut(&key)
        {
            cached.last_used = self.next_cache_tick();
            return Ok(Some(DecodedEntry {
                asset: cached.asset.clone(),
                range: cached.range.clone(),
                cache_hit: true,
            }));
        }

        let Ok(range) = decode_entry_range(asset.data.as_slice(), code) else {
            return Ok(None);
        };
        let cached = CachedDecodedEntry {
            asset: asset.data.clone(),
            range,
            last_used: self.next_cache_tick(),
        };
        let mut cache = self
            .decoded_entry_cache
            .lock()
            .map_err(|_| "geodata decoded-entry cache lock poisoned".to_owned())?;
        cache.insert(key, cached.clone());
        self.evict_lru_entries(
            &mut cache,
            GEODATA_DECODED_ENTRY_CACHE_MAX_ENTRIES,
            |entry| entry.last_used,
        );
        Ok(Some(DecodedEntry {
            asset: cached.asset,
            range: cached.range,
            cache_hit: false,
        }))
    }
}

pub fn geodata_report_json(report: &GeodataResolutionReport) -> Value {
    let lookup_count = report.lookups.len();
    let asset_cache_hit_count = report
        .lookups
        .iter()
        .filter(|lookup| lookup.asset_cache_hit)
        .count();
    let decoded_entry_cache_hit_count = report
        .lookups
        .iter()
        .filter(|lookup| lookup.decoded_entry_cache_hit)
        .count();
    let raw_file_bytes_read: usize = report
        .lookups
        .iter()
        .filter(|lookup| !lookup.asset_cache_hit)
        .map(|lookup| lookup.raw_file_bytes)
        .sum();
    let raw_file_bytes_seen: usize = report
        .lookups
        .iter()
        .map(|lookup| lookup.raw_file_bytes)
        .sum();
    let decoded_entry_bytes_sum: usize = report
        .lookups
        .iter()
        .map(|lookup| lookup.decoded_entry_bytes)
        .sum();
    let expanded_string_bytes_sum: usize = report
        .lookups
        .iter()
        .map(|lookup| lookup.expanded_string_bytes)
        .sum();
    json!({
        "lookup_count": lookup_count,
        "asset_read_count": lookup_count.saturating_sub(asset_cache_hit_count),
        "asset_cache_hit_count": asset_cache_hit_count,
        "decoded_entry_cache_hit_count": decoded_entry_cache_hit_count,
        "raw_file_bytes_read": raw_file_bytes_read,
        "raw_file_bytes_seen": raw_file_bytes_seen,
        "decoded_entry_bytes_sum": decoded_entry_bytes_sum,
        "expanded_string_bytes_sum": expanded_string_bytes_sum,
        "lookups": report.lookups.iter().map(|lookup| {
            json!({
                "kind": lookup.kind,
                "filename": &lookup.filename,
                "code": &lookup.code,
                "attr": &lookup.attr,
                "path": lookup.path.as_ref().map(|path| path.display().to_string()),
                "decode_ok": lookup.decode_ok,
                "fallback_ok": lookup.fallback_ok,
                "output_count": lookup.output_count,
                "raw_file_bytes": lookup.raw_file_bytes,
                "decoded_entry_bytes": lookup.decoded_entry_bytes,
                "expanded_string_bytes": lookup.expanded_string_bytes,
                "asset_cache_hit": lookup.asset_cache_hit,
                "decoded_entry_cache_hit": lookup.decoded_entry_cache_hit,
                "asset_storage": lookup.asset_storage,
            })
        }).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
#[path = "../tests/unit/geodata.rs"]
mod tests;
