use std::collections::HashSet;
use std::env;
use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use arc_swap::ArcSwapOption;
use boring::error::ErrorStack;
use boring::sha::sha256;
use boring::ssl::{SslContext, SslContextBuilder};
use boring::x509::X509;
use boring::x509::store::{X509Store, X509StoreBuilder};
use foreign_types::ForeignType;
use once_cell::sync::OnceCell;

mod chrome_trust_anchors;
mod trust_metadata;

use chrome_trust_anchors::CHROME_152_TRUST_ANCHORS;

pub const SYSTEM_CA_BUNDLE_PATHS: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

#[derive(Default)]
struct SystemCaCache {
    snapshot: ArcSwapOption<SystemCaSnapshot>,
    writer: Mutex<()>,
}

static SYSTEM_CA_SNAPSHOT: OnceLock<SystemCaCache> = OnceLock::new();

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SystemCaIdentity {
    pub path: PathBuf,
    pub sha256: String,
    pub certificate_count: usize,
    pub trust_metadata_sha256: Option<String>,
}

pub struct SystemCaSnapshot {
    identity: SystemCaIdentity,
    boring_store: X509Store,
    pub(crate) https_context: OnceCell<Arc<SslContext>>,
    trust_metadata: trust_metadata::TrustMetadata,
}

impl SystemCaSnapshot {
    pub fn identity(&self) -> &SystemCaIdentity {
        &self.identity
    }

    pub fn boring_store(&self) -> X509Store {
        self.boring_store.clone()
    }

    /// Chrome 152 X.509 trust anchor IDs present in this CA bundle, in TLS wire format.
    pub fn chrome_152_trust_anchor_ids(&self) -> &[u8] {
        &self.trust_metadata.individual_x509_ids
    }

    pub fn has_mtc_trust(&self) -> bool {
        !self.trust_metadata.mtc.is_empty()
    }

    pub fn install_chrome_152_trust_in_builder(
        &self,
        builder: &mut SslContextBuilder,
    ) -> Result<(), ErrorStack> {
        unsafe { self.install_chrome_152_trust(builder.as_ptr()) }
    }

    /// Install the trust extensions on a BoringSSL client context.
    ///
    /// # Safety
    /// The caller must provide a live context from this BoringSSL build and
    /// hold exclusive access before constructing any connections from it.
    pub unsafe fn install_chrome_152_trust(
        &self,
        ctx: *mut boring_sys::SSL_CTX,
    ) -> Result<(), ErrorStack> {
        let ids = &self.trust_metadata.requested_x509_ids;
        let mtc = &self.trust_metadata.mtc;
        let ok = unsafe {
            (ids.is_empty()
                || boring_sys::SSL_CTX_set1_requested_trust_anchors(ctx, ids.as_ptr(), ids.len())
                    == 1)
                && (mtc.is_empty()
                    || boring_sys::DAE_SSL_CTX_set1_mtc_trust(ctx, mtc.as_ptr(), mtc.len()) == 1)
        };
        if ok { Ok(()) } else { Err(ErrorStack::get()) }
    }

    pub fn install_boring_builder(&self, builder: &mut SslContextBuilder) {
        builder.set_cert_store_ref(&self.boring_store);
    }

    pub fn install_boring_context(&self, context: &mut SslContext) -> Result<(), SystemCaError> {
        let up_ref_result = unsafe { boring_sys::X509_STORE_up_ref(self.boring_store.as_ptr()) };
        if up_ref_result != 1 {
            return Err(SystemCaError::BoringStore {
                message: ErrorStack::get().to_string(),
            });
        }
        unsafe {
            boring_sys::SSL_CTX_set_cert_store(context.as_ptr(), self.boring_store.as_ptr());
        }
        Ok(())
    }

    fn load_from_environment() -> Result<Self, SystemCaError> {
        Self::load_from_path_with_optional_trust_metadata(
            Self::environment_bundle_path()?,
            trust_metadata_path(),
        )
    }

    fn environment_bundle_path() -> Result<PathBuf, SystemCaError> {
        let explicit = env::var_os("SSL_CERT_FILE").filter(|value| !value.is_empty());
        let candidates = SYSTEM_CA_BUNDLE_PATHS
            .iter()
            .map(PathBuf::from)
            .collect::<Vec<_>>();
        select_bundle_path(explicit.as_deref(), &candidates)
    }

    pub fn load_from_path(path: PathBuf) -> Result<Self, SystemCaError> {
        Self::load_from_path_with_optional_trust_metadata(path, None)
    }

    pub fn load_from_path_with_trust_metadata(
        path: PathBuf,
        metadata: PathBuf,
    ) -> Result<Self, SystemCaError> {
        Self::load_from_path_with_optional_trust_metadata(path, Some(metadata))
    }

    fn load_from_path_with_optional_trust_metadata(
        path: PathBuf,
        metadata: Option<PathBuf>,
    ) -> Result<Self, SystemCaError> {
        let bytes = fs::read(&path).map_err(|error| SystemCaError::Read {
            path: path.clone(),
            message: error.to_string(),
        })?;
        let sha256 = encode_hex(&sha256(&bytes));
        let metadata = read_trust_metadata(metadata)?;
        Self::parse_bundle(path, &bytes, sha256, metadata.as_ref())
    }

    fn parse_bundle(
        path: PathBuf,
        bytes: &[u8],
        bundle_sha256: String,
        metadata: Option<&TrustMetadataSource>,
    ) -> Result<Self, SystemCaError> {
        if bytes.is_empty() {
            return Err(SystemCaError::Empty { path });
        }

        let certificates = X509::stack_from_pem(bytes).map_err(|error| SystemCaError::Parse {
            path: path.clone(),
            message: error.to_string(),
        })?;
        if certificates.is_empty() {
            return Err(SystemCaError::NoUsableCertificates { path });
        }

        let mut boring_builder =
            X509StoreBuilder::new().map_err(|error| SystemCaError::BoringStore {
                message: error.to_string(),
            })?;
        let mut unique_der = HashSet::new();
        let mut trusted_digests = HashSet::new();

        for certificate in certificates {
            let der = certificate.to_der().map_err(|error| SystemCaError::Parse {
                path: path.clone(),
                message: error.to_string(),
            })?;
            let digest = sha256(&der);
            if !unique_der.insert(der) {
                continue;
            }
            boring_builder
                .add_cert(&certificate)
                .map_err(|error| SystemCaError::BoringStore {
                    message: error.to_string(),
                })?;
            trusted_digests.insert(digest);
        }

        let certificate_count = unique_der.len();
        if certificate_count == 0 {
            return Err(SystemCaError::NoUsableCertificates { path });
        }

        let trust_metadata = trust_metadata::TrustMetadata::from_bundle(
            metadata.map(|source| source.bytes.as_slice()),
            &trusted_digests,
        )
        .map_err(|message| SystemCaError::TrustMetadata {
            path: metadata
                .map(|source| source.path.clone())
                .unwrap_or_else(|| path.clone()),
            message,
        })?;
        Ok(Self {
            identity: SystemCaIdentity {
                path,
                sha256: bundle_sha256,
                certificate_count,
                trust_metadata_sha256: metadata.map(|source| source.sha256.clone()),
            },
            boring_store: boring_builder.build(),
            https_context: OnceCell::new(),
            trust_metadata,
        })
    }
}

struct TrustMetadataSource {
    path: PathBuf,
    bytes: Vec<u8>,
    sha256: String,
}

fn trust_metadata_path() -> Option<PathBuf> {
    env::var_os("DAE_TLS_TRUST_METADATA_FILE")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn read_trust_metadata(
    path: Option<PathBuf>,
) -> Result<Option<TrustMetadataSource>, SystemCaError> {
    path.map(|path| {
        let bytes =
            trust_metadata::read(&path).map_err(|message| SystemCaError::TrustMetadata {
                path: path.clone(),
                message,
            })?;
        let sha256 = encode_hex(&sha256(&bytes));
        Ok(TrustMetadataSource {
            path,
            bytes,
            sha256,
        })
    })
    .transpose()
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SystemCaError {
    ExplicitPathMissing { path: PathBuf },
    NoBundleFound { candidates: Vec<PathBuf> },
    Read { path: PathBuf, message: String },
    Empty { path: PathBuf },
    Parse { path: PathBuf, message: String },
    NoUsableCertificates { path: PathBuf },
    BoringStore { message: String },
    TrustMetadata { path: PathBuf, message: String },
    CachePoisoned,
}

impl fmt::Display for SystemCaError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExplicitPathMissing { path } => write!(
                formatter,
                "SSL_CERT_FILE does not name a regular CA bundle file: {}",
                path.display()
            ),
            Self::NoBundleFound { candidates } => write!(
                formatter,
                "no system CA bundle found in {}",
                candidates
                    .iter()
                    .map(|path| path.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Self::Read { path, message } => write!(
                formatter,
                "read system CA bundle {}: {message}",
                path.display()
            ),
            Self::Empty { path } => {
                write!(formatter, "system CA bundle is empty: {}", path.display())
            }
            Self::Parse { path, message } => write!(
                formatter,
                "parse system CA bundle {}: {message}",
                path.display()
            ),
            Self::NoUsableCertificates { path } => write!(
                formatter,
                "system CA bundle contains no usable certificates: {}",
                path.display()
            ),
            Self::BoringStore { message } => {
                write!(formatter, "build BoringSSL system CA store: {message}")
            }
            Self::TrustMetadata { path, message } => {
                write!(
                    formatter,
                    "load TLS trust metadata {}: {message}",
                    path.display()
                )
            }
            Self::CachePoisoned => formatter.write_str("system CA snapshot cache lock poisoned"),
        }
    }
}

impl std::error::Error for SystemCaError {}

pub fn system_ca_snapshot() -> Result<Arc<SystemCaSnapshot>, SystemCaError> {
    let cache = SYSTEM_CA_SNAPSHOT.get_or_init(SystemCaCache::default);
    cached_system_ca_snapshot(cache, SystemCaSnapshot::load_from_environment)
}

fn cached_system_ca_snapshot(
    cache: &SystemCaCache,
    load: impl FnOnce() -> Result<SystemCaSnapshot, SystemCaError>,
) -> Result<Arc<SystemCaSnapshot>, SystemCaError> {
    if !cache.writer.is_poisoned()
        && let Some(snapshot) = cache.snapshot.load_full()
    {
        return Ok(snapshot);
    }
    let _writer = lock_system_ca_writer(cache);
    if let Some(snapshot) = cache.snapshot.load_full() {
        return Ok(snapshot);
    }
    // Missing mounts and bundles can recover without a process restart. Cache
    // only validated successes; an error must not disable every future attempt.
    let snapshot = Arc::new(load()?);
    cache.snapshot.store(Some(Arc::clone(&snapshot)));
    Ok(snapshot)
}

/// Reload trust for a new configuration generation. Existing snapshot owners
/// retain their trust; a failed reload leaves no stale success for new callers.
/// Readers with a published snapshot can proceed during refresh. A cache miss
/// waits for the writer, which serializes initial load, refresh and invalidation.
pub fn refresh_system_ca_snapshot() -> Result<Arc<SystemCaSnapshot>, SystemCaError> {
    let cache = SYSTEM_CA_SNAPSHOT.get_or_init(SystemCaCache::default);
    refresh_system_ca_snapshot_from(
        cache,
        SystemCaSnapshot::environment_bundle_path,
        trust_metadata_path(),
    )
}

fn refresh_system_ca_snapshot_from(
    cache: &SystemCaCache,
    bundle_path: impl FnOnce() -> Result<PathBuf, SystemCaError>,
    metadata_path: Option<PathBuf>,
) -> Result<Arc<SystemCaSnapshot>, SystemCaError> {
    let _writer = lock_system_ca_writer(cache);
    let refreshed = load_refreshed_snapshot(cache.snapshot.load_full(), bundle_path, metadata_path);
    cache.snapshot.store(refreshed.as_ref().ok().cloned());
    refreshed
}

fn load_refreshed_snapshot(
    previous: Option<Arc<SystemCaSnapshot>>,
    bundle_path: impl FnOnce() -> Result<PathBuf, SystemCaError>,
    metadata_path: Option<PathBuf>,
) -> Result<Arc<SystemCaSnapshot>, SystemCaError> {
    let path = bundle_path()?;
    let bytes = fs::read(&path).map_err(|error| SystemCaError::Read {
        path: path.clone(),
        message: error.to_string(),
    })?;
    let sha256 = encode_hex(&sha256(&bytes));
    let metadata = read_trust_metadata(metadata_path)?;
    let snapshot = match previous {
        Some(snapshot)
            if snapshot.identity.path == path
                && snapshot.identity.sha256 == sha256
                && snapshot.identity.trust_metadata_sha256.as_ref()
                    == metadata.as_ref().map(|source| &source.sha256) =>
        {
            snapshot
        }
        _ => Arc::new(SystemCaSnapshot::parse_bundle(
            path,
            &bytes,
            sha256,
            metadata.as_ref(),
        )?),
    };
    Ok(snapshot)
}

pub fn invalidate_system_ca_snapshot() -> Result<bool, SystemCaError> {
    let cache = SYSTEM_CA_SNAPSHOT.get_or_init(SystemCaCache::default);
    invalidate_cached_system_ca_snapshot(cache)
}

fn invalidate_cached_system_ca_snapshot(cache: &SystemCaCache) -> Result<bool, SystemCaError> {
    let _writer = lock_system_ca_writer(cache);
    Ok(cache.snapshot.swap(None).is_some())
}

fn lock_system_ca_writer(cache: &SystemCaCache) -> MutexGuard<'_, ()> {
    cache.writer.lock().unwrap_or_else(|poisoned| {
        let writer = poisoned.into_inner();
        // Reload through the same bundle selection and certificate validation.
        // Existing Arc snapshots remain valid; no trust policy is relaxed.
        cache.snapshot.store(None);
        cache.writer.clear_poison();
        writer
    })
}

fn select_bundle_path(
    explicit: Option<&OsStr>,
    candidates: &[PathBuf],
) -> Result<PathBuf, SystemCaError> {
    if let Some(explicit) = explicit {
        let path = PathBuf::from(explicit);
        return path
            .is_file()
            .then_some(path.clone())
            .ok_or(SystemCaError::ExplicitPathMissing { path });
    }
    candidates
        .iter()
        .find(|path| path.is_file())
        .cloned()
        .ok_or_else(|| SystemCaError::NoBundleFound {
            candidates: candidates.to_vec(),
        })
}

fn encode_hex(bytes: &[u8]) -> String {
    use fmt::Write;

    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut output, "{byte:02x}").expect("writing to a String cannot fail");
    }
    output
}

#[cfg(test)]
#[path = "../tests/unit/system_ca/tests.rs"]
mod tests;
