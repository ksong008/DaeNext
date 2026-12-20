use std::collections::HashSet;
use std::env;
use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use arc_swap::ArcSwapOption;
use rustls::pki_types::{CertificateDer, pem::PemObject};
use sha2::{Digest, Sha256};

mod chrome_trust_anchors;

mod mtc;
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
    rustls_roots: Arc<rustls::RootCertStore>,
    https_client_config: OnceLock<Result<Arc<rustls::ClientConfig>, rustls::Error>>,

    rustls_mtc: mtc::MtcTrust,
    trust_metadata: trust_metadata::TrustMetadata,
}

impl SystemCaSnapshot {
    pub fn identity(&self) -> &SystemCaIdentity {
        &self.identity
    }

    pub fn rustls_roots(&self) -> &Arc<rustls::RootCertStore> {
        &self.rustls_roots
    }

    pub(crate) fn https_client_config(&self) -> Result<Arc<rustls::ClientConfig>, rustls::Error> {
        self.https_client_config
            .get_or_init(|| {
                let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_safe_default_protocol_versions()?
                .with_root_certificates(Arc::clone(&self.rustls_roots))
                .with_no_client_auth();
                // This helper serves independent HTTPS callers that may reach
                // different peers with the same certificate name.
                config.resumption = rustls::client::Resumption::disabled();
                Ok(Arc::new(config))
            })
            .clone()
    }

    /// Chrome 152 X.509 trust anchor IDs present in this CA bundle, in TLS wire format.
    pub fn chrome_152_trust_anchor_ids(&self) -> &[u8] {
        &self.trust_metadata.individual_x509_ids
    }

    /// Initial anchor selection, using group IDs where all members are trusted.
    pub fn chrome_152_requested_x509_ids(&self) -> &[u8] {
        &self.trust_metadata.requested_x509_ids
    }

    pub fn chrome_152_requested_trust_anchor_ids(
        &self,
        now: rustls::pki_types::UnixTime,
    ) -> Vec<u8> {
        let mut ids = self.chrome_152_requested_x509_ids().to_vec();
        ids.extend_from_slice(self.rustls_mtc.advertised_ids(now));
        ids
    }

    pub fn chrome_152_rustls_verifier(
        &self,
        provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> Result<
        Arc<dyn rustls::client::danger::ServerCertVerifier>,
        rustls::client::VerifierBuilderError,
    > {
        let webpki = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::clone(&self.rustls_roots),
            provider,
        )
        .build()?;
        Ok(self.rustls_mtc.verifier(webpki))
    }

    pub fn has_mtc_trust(&self) -> bool {
        !self.trust_metadata.mtc.is_empty()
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
        let sha256 = encode_hex(&Sha256::digest(&bytes));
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

        let mut rustls_roots = rustls::RootCertStore::empty();
        let mut trusted_digests = HashSet::new();
        for certificate in CertificateDer::pem_slice_iter(bytes) {
            let certificate = certificate.map_err(|error| SystemCaError::Parse {
                path: path.clone(),
                message: error.to_string(),
            })?;
            let digest: [u8; 32] = Sha256::digest(certificate.as_ref()).into();
            if trusted_digests.contains(&digest)
                || rustls_roots
                    .add(CertificateDer::from(certificate.as_ref()))
                    .is_err()
            {
                continue;
            }
            trusted_digests.insert(digest);
        }

        let certificate_count = rustls_roots.len();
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

        let rustls_mtc = mtc::MtcTrust::from_wire(&trust_metadata.mtc).ok_or_else(|| {
            SystemCaError::TrustMetadata {
                path: metadata
                    .map(|source| source.path.clone())
                    .unwrap_or_else(|| path.clone()),
                message: "invalid Craftls MTC metadata".to_owned(),
            }
        })?;
        Ok(Self {
            rustls_mtc,

            rustls_roots: Arc::new(rustls_roots),
            https_client_config: OnceLock::new(),
            identity: SystemCaIdentity {
                path,
                sha256: bundle_sha256,
                certificate_count,
                trust_metadata_sha256: metadata.map(|source| source.sha256.clone()),
            },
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
        let sha256 = encode_hex(&Sha256::digest(&bytes));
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

/// Read the published CA snapshot without taking the writer lock. When the
/// cache is empty, callers wait for the serialized bundle load.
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

/// Reload trust for a new configuration generation. The writer lock serializes
/// loading, publication, and invalidation. Readers can use the published
/// snapshot during loading. A failed refresh clears it for subsequent readers.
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
    let sha256 = encode_hex(&Sha256::digest(&bytes));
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
