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
mod tests {
    use super::*;
    use boring::asn1::Asn1Time;
    use boring::bn::{BigNum, MsbOption};
    use boring::hash::MessageDigest;
    use boring::pkey::PKey;
    use boring::rsa::Rsa;
    use boring::stack::Stack;
    use boring::x509::extension::{
        AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage,
        SubjectAlternativeName, SubjectKeyIdentifier,
    };
    use boring::x509::{X509Builder, X509NameBuilder, X509StoreContext};
    use foreign_types::ForeignTypeRef;
    use sha2::{Digest, Sha256};
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_DIRECTORY_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new(name: &str) -> Self {
            let sequence = TEST_DIRECTORY_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let path = env::temp_dir().join(format!(
                "daenext-system-ca-{name}-{}-{sequence}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct CertificateChain {
        root_pem: Vec<u8>,
        leaf: X509,
        leaf_key: PKey<boring::pkey::Private>,
    }

    fn random_serial(builder: &mut X509Builder) {
        let mut serial = BigNum::new().unwrap();
        serial.rand(159, MsbOption::MAYBE_ZERO, false).unwrap();
        builder
            .set_serial_number(&serial.to_asn1_integer().unwrap())
            .unwrap();
    }

    fn certificate_name(common_name: &str) -> boring::x509::X509Name {
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", common_name).unwrap();
        name.build()
    }

    fn signed_certificate_chain(server_name: &str, expired: bool) -> CertificateChain {
        let root_key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let root_name = certificate_name("DaeNext system CA test root");
        let mut root = X509::builder().unwrap();
        root.set_version(2).unwrap();
        random_serial(&mut root);
        root.set_subject_name(&root_name).unwrap();
        root.set_issuer_name(&root_name).unwrap();
        root.set_pubkey(&root_key).unwrap();
        root.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        root.set_not_after(&Asn1Time::days_from_now(3650).unwrap())
            .unwrap();
        root.append_extension(&BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
        root.append_extension(
            &KeyUsage::new()
                .critical()
                .digital_signature()
                .key_cert_sign()
                .crl_sign()
                .build()
                .unwrap(),
        )
        .unwrap();
        let root_key_identifier = SubjectKeyIdentifier::new()
            .build(&root.x509v3_context(None, None))
            .unwrap();
        root.append_extension(&root_key_identifier).unwrap();
        root.sign(&root_key, MessageDigest::sha256()).unwrap();
        let root = root.build();

        let leaf_key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let leaf_name = certificate_name(server_name);
        let mut leaf = X509::builder().unwrap();
        leaf.set_version(2).unwrap();
        random_serial(&mut leaf);
        leaf.set_subject_name(&leaf_name).unwrap();
        leaf.set_issuer_name(root.subject_name()).unwrap();
        leaf.set_pubkey(&leaf_key).unwrap();
        let not_before = if expired {
            Asn1Time::from_unix(1_262_304_000).unwrap()
        } else {
            Asn1Time::days_from_now(0).unwrap()
        };
        let not_after = if expired {
            Asn1Time::from_unix(1_293_840_000).unwrap()
        } else {
            Asn1Time::days_from_now(30).unwrap()
        };
        leaf.set_not_before(&not_before).unwrap();
        leaf.set_not_after(&not_after).unwrap();
        leaf.append_extension(&BasicConstraints::new().critical().build().unwrap())
            .unwrap();
        leaf.append_extension(
            &KeyUsage::new()
                .critical()
                .digital_signature()
                .key_encipherment()
                .build()
                .unwrap(),
        )
        .unwrap();
        leaf.append_extension(&ExtendedKeyUsage::new().server_auth().build().unwrap())
            .unwrap();
        let authority_key_identifier = AuthorityKeyIdentifier::new()
            .keyid(true)
            .build(&leaf.x509v3_context(Some(&root), None))
            .unwrap();
        leaf.append_extension(&authority_key_identifier).unwrap();
        let alternative_names = SubjectAlternativeName::new()
            .dns(server_name)
            .build(&leaf.x509v3_context(Some(&root), None))
            .unwrap();
        leaf.append_extension(&alternative_names).unwrap();
        leaf.sign(&root_key, MessageDigest::sha256()).unwrap();

        CertificateChain {
            root_pem: root.to_pem().unwrap(),
            leaf: leaf.build(),
            leaf_key,
        }
    }

    fn ca_pem() -> Vec<u8> {
        signed_certificate_chain("root-only.system-ca.test", false).root_pem
    }

    fn verify(snapshot: &SystemCaSnapshot, chain: &CertificateChain, host: &str) -> bool {
        let intermediates = Stack::new().unwrap();
        let mut context = X509StoreContext::new().unwrap();
        context
            .init(
                &snapshot.boring_store,
                &chain.leaf,
                &intermediates,
                |context| {
                    context.verify_param_mut().set_host(host)?;
                    context.verify_cert()
                },
            )
            .unwrap_or(false)
    }

    #[test]
    fn explicit_path_is_authoritative() {
        let directory = TestDirectory::new("explicit");
        let explicit = directory.path("explicit.pem");
        let fallback = directory.path("fallback.pem");
        fs::write(&explicit, ca_pem()).unwrap();
        fs::write(&fallback, ca_pem()).unwrap();

        assert_eq!(
            select_bundle_path(Some(explicit.as_os_str()), &[fallback]).unwrap(),
            explicit
        );
    }

    #[test]
    fn invalid_explicit_path_does_not_fall_back() {
        let directory = TestDirectory::new("invalid-explicit");
        let explicit = directory.path("missing.pem");
        let fallback = directory.path("fallback.pem");
        fs::write(&fallback, ca_pem()).unwrap();

        assert_eq!(
            select_bundle_path(Some(explicit.as_os_str()), &[fallback]),
            Err(SystemCaError::ExplicitPathMissing { path: explicit })
        );
    }

    #[test]
    fn candidates_use_fixed_order() {
        let directory = TestDirectory::new("order");
        let first = directory.path("first.pem");
        let second = directory.path("second.pem");
        fs::write(&first, ca_pem()).unwrap();
        fs::write(&second, ca_pem()).unwrap();

        assert_eq!(
            select_bundle_path(None, &[first.clone(), second]).unwrap(),
            first
        );
    }

    #[test]
    fn valid_bundle_builds_boringssl_store_and_identity() {
        let directory = TestDirectory::new("valid");
        let path = directory.path("roots.pem");
        let pem = ca_pem();
        fs::write(&path, &pem).unwrap();

        let snapshot = SystemCaSnapshot::load_from_path(path.clone()).unwrap();
        assert_eq!(snapshot.identity().path, path);
        assert_eq!(snapshot.identity().certificate_count, 1);
        assert_eq!(
            snapshot.identity().sha256,
            encode_hex(Sha256::digest(&pem).as_ref())
        );
        let mut builder = SslContextBuilder::new(boring::ssl::SslMethod::tls()).unwrap();
        snapshot.install_boring_builder(&mut builder);
        assert_eq!(
            builder.build().cert_store().as_ptr(),
            snapshot.boring_store.as_ptr()
        );
    }

    #[test]
    fn boringssl_enforces_trust_validity_and_hostname_contract() {
        const SERVER_NAME: &str = "trusted.system-ca.test";

        let directory = TestDirectory::new("provider-contract");
        let path = directory.path("roots.pem");
        let trusted = signed_certificate_chain(SERVER_NAME, false);
        let unknown = signed_certificate_chain(SERVER_NAME, false);
        let expired = signed_certificate_chain(SERVER_NAME, true);
        let mut roots = trusted.root_pem.clone();
        roots.extend_from_slice(&expired.root_pem);
        fs::write(&path, roots).unwrap();
        let snapshot = SystemCaSnapshot::load_from_path(path).unwrap();

        assert!(verify(&snapshot, &trusted, SERVER_NAME));
        assert!(!verify(&snapshot, &unknown, SERVER_NAME));
        assert!(!verify(&snapshot, &expired, SERVER_NAME));
        assert!(!verify(&snapshot, &trusted, "wrong.system-ca.test"));
    }

    #[test]
    fn duplicate_certificates_do_not_inflate_effective_count() {
        let directory = TestDirectory::new("duplicates");
        let path = directory.path("roots.pem");
        let pem = ca_pem();
        let mut duplicate = pem.clone();
        duplicate.extend_from_slice(&pem);
        fs::write(&path, duplicate).unwrap();

        assert_eq!(
            SystemCaSnapshot::load_from_path(path)
                .unwrap()
                .identity()
                .certificate_count,
            1
        );
    }

    #[test]
    fn install_boring_context_replaces_its_certificate_store() {
        let directory = TestDirectory::new("boring-context");
        let path = directory.path("roots.pem");
        fs::write(&path, ca_pem()).unwrap();
        let snapshot = SystemCaSnapshot::load_from_path(path).unwrap();
        let mut context = SslContextBuilder::new(boring::ssl::SslMethod::tls())
            .unwrap()
            .build();

        snapshot.install_boring_context(&mut context).unwrap();
        assert_eq!(
            context.cert_store().as_ptr(),
            snapshot.boring_store.as_ptr()
        );
    }

    #[test]
    fn cache_invalidation_rereads_bundle_without_invalidating_old_snapshot() {
        let directory = TestDirectory::new("cache-reload");
        let path = directory.path("roots.pem");
        fs::write(&path, ca_pem()).unwrap();
        let cache = SystemCaCache::default();
        let first =
            cached_system_ca_snapshot(&cache, || SystemCaSnapshot::load_from_path(path.clone()))
                .unwrap();
        let first_hash = first.identity().sha256.clone();
        fs::write(&path, ca_pem()).unwrap();
        let cached =
            cached_system_ca_snapshot(&cache, || SystemCaSnapshot::load_from_path(path.clone()))
                .unwrap();
        assert!(Arc::ptr_eq(&first, &cached));

        assert!(invalidate_cached_system_ca_snapshot(&cache).unwrap());
        let reloaded =
            cached_system_ca_snapshot(&cache, || SystemCaSnapshot::load_from_path(path.clone()))
                .unwrap();
        assert_ne!(reloaded.identity().sha256, first_hash);
        assert_eq!(first.identity().sha256, first_hash);
    }

    #[test]
    fn cache_retries_missing_and_invalid_bundles_without_invalidation() {
        let directory = TestDirectory::new("cache-retry");
        let path = directory.path("roots.pem");
        let cache = SystemCaCache::default();
        assert!(
            cached_system_ca_snapshot(&cache, || SystemCaSnapshot::load_from_path(path.clone()))
                .is_err()
        );
        fs::write(&path, b"invalid certificate bundle").unwrap();
        assert!(
            cached_system_ca_snapshot(&cache, || SystemCaSnapshot::load_from_path(path.clone()))
                .is_err()
        );
        fs::write(&path, ca_pem()).unwrap();
        let recovered =
            cached_system_ca_snapshot(&cache, || SystemCaSnapshot::load_from_path(path.clone()))
                .unwrap();
        assert_eq!(recovered.identity().certificate_count, 1);
    }

    #[test]
    fn refresh_replaces_trust_and_failed_refresh_cannot_reuse_stale_roots() {
        let directory = TestDirectory::new("cache-refresh");
        let path = directory.path("roots.pem");
        fs::write(&path, ca_pem()).unwrap();
        let cache = SystemCaCache::default();
        let old =
            cached_system_ca_snapshot(&cache, || SystemCaSnapshot::load_from_path(path.clone()))
                .unwrap();
        fs::write(&path, ca_pem()).unwrap();
        let refresh = || refresh_system_ca_snapshot_from(&cache, || Ok(path.clone()), None);
        let new = refresh().unwrap();
        assert_ne!(old.identity(), new.identity());
        fs::remove_file(&path).unwrap();
        assert!(refresh().is_err());
        assert!(
            cached_system_ca_snapshot(&cache, || SystemCaSnapshot::load_from_path(path.clone()))
                .is_err()
        );
        assert_eq!(old.identity().certificate_count, 1);
        fs::write(&path, ca_pem()).unwrap();
        assert!(
            cached_system_ca_snapshot(&cache, || SystemCaSnapshot::load_from_path(path.clone()))
                .is_ok()
        );
    }

    #[test]
    fn published_snapshot_remains_readable_during_refresh() {
        use std::sync::mpsc;
        use std::time::Duration;

        let directory = TestDirectory::new("concurrent-refresh");
        let path = directory.path("roots.pem");
        fs::write(&path, ca_pem()).unwrap();
        let cache = SystemCaCache::default();
        let previous = refresh_system_ca_snapshot_from(&cache, || Ok(path.clone()), None).unwrap();
        fs::write(&path, ca_pem()).unwrap();

        let refreshed = std::thread::scope(|scope| {
            let (started, wait_started) = mpsc::channel();
            let (finish, wait_finish) = mpsc::channel();
            let cache = &cache;
            let refresh = scope.spawn(|| {
                refresh_system_ca_snapshot_from(
                    cache,
                    move || {
                        started.send(()).unwrap();
                        wait_finish.recv().unwrap();
                        Ok(path)
                    },
                    None,
                )
                .unwrap()
            });
            wait_started.recv_timeout(Duration::from_secs(2)).unwrap();

            let (observed, wait_observed) = mpsc::channel();
            scope.spawn(move || {
                let snapshot = cached_system_ca_snapshot(cache, || panic!("cache miss")).unwrap();
                observed.send(snapshot).unwrap();
            });
            let observed = wait_observed.recv_timeout(Duration::from_secs(2));
            finish.send(()).unwrap();
            assert!(Arc::ptr_eq(&previous, &observed.unwrap()));
            refresh.join().unwrap()
        });
        assert_ne!(previous.identity(), refreshed.identity());
        assert!(Arc::ptr_eq(
            &refreshed,
            &cache.snapshot.load_full().unwrap()
        ));
    }

    #[test]
    fn refresh_tracks_trust_metadata_and_reuses_identical_snapshot() {
        let directory = TestDirectory::new("metadata-refresh");
        let path = directory.path("roots.pem");
        let metadata = directory.path("trust.json");
        fs::write(&path, ca_pem()).unwrap();
        fs::write(&metadata, b"{}").unwrap();
        let cache = SystemCaCache::default();
        let refresh =
            || refresh_system_ca_snapshot_from(&cache, || Ok(path.clone()), Some(metadata.clone()));
        let first = refresh().unwrap();
        assert!(Arc::ptr_eq(&first, &refresh().unwrap()));
        assert!(!first.has_mtc_trust());

        fs::write(
            &metadata,
            include_bytes!("../../../testdata/tls_trust/mtc.json"),
        )
        .unwrap();
        let changed = refresh().unwrap();
        assert_eq!(changed.identity().sha256, first.identity().sha256);
        assert_ne!(
            changed.identity().trust_metadata_sha256,
            first.identity().trust_metadata_sha256
        );
        assert!(changed.has_mtc_trust());
        assert!(Arc::ptr_eq(&changed, &refresh().unwrap()));

        fs::write(&metadata, b"truncated").unwrap();
        assert!(matches!(
            refresh(),
            Err(SystemCaError::TrustMetadata { .. })
        ));
        assert!(cache.snapshot.load().is_none());
        assert!(changed.has_mtc_trust());
    }

    #[test]
    fn verified_https_context_tracks_the_ca_snapshot() {
        let directory = TestDirectory::new("https-context");
        let path = directory.path("roots.pem");
        fs::write(&path, ca_pem()).unwrap();
        let cache = SystemCaCache::default();
        let refresh = || refresh_system_ca_snapshot_from(&cache, || Ok(path.clone()), None);
        let first = refresh().unwrap();
        let context = crate::client::cached_boring_https_context(&first).unwrap();
        let reused = crate::client::cached_boring_https_context(&refresh().unwrap()).unwrap();
        assert!(Arc::ptr_eq(&context, &reused));
        assert_eq!(context.cert_store().as_ptr(), first.boring_store.as_ptr());
        let h2 = crate::build_boring_tls_context_with_system_ca(&first, &[b"h2"]).unwrap();
        assert!(!Arc::ptr_eq(&context, &h2));

        fs::write(&path, ca_pem()).unwrap();
        let changed = refresh().unwrap();
        let new_context = crate::client::cached_boring_https_context(&changed).unwrap();
        assert!(!Arc::ptr_eq(&context, &new_context));
        assert_eq!(
            new_context.cert_store().as_ptr(),
            changed.boring_store.as_ptr()
        );
        assert_eq!(context.cert_store().as_ptr(), first.boring_store.as_ptr());
    }

    #[tokio::test]
    async fn shared_https_context_verifies_each_hostname_and_delivers_eof() {
        use boring::ssl::{SslAcceptor, SslMethod};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const HOST: &str = "trusted.system-ca.test";
        let directory = TestDirectory::new("https-handshake");
        let path = directory.path("roots.pem");
        let chain = signed_certificate_chain(HOST, false);
        fs::write(&path, chain.root_pem).unwrap();
        let snapshot = SystemCaSnapshot::load_from_path(path).unwrap();
        let context = crate::client::cached_boring_https_context(&snapshot).unwrap();
        let mut server = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        server.set_certificate(&chain.leaf).unwrap();
        server.set_private_key(&chain.leaf_key).unwrap();
        let server = server.build();

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            for (host, notify) in [(HOST, false), ("wrong.system-ca.test", true), (HOST, true)] {
                let (client_io, server_io) = tokio::io::duplex(4096);
                let peer = async {
                    if let Ok(mut stream) = tokio_boring::accept(&server, server_io).await {
                        stream.write_all(b"body").await.unwrap();
                        if notify {
                            stream.shutdown().await.unwrap();
                        }
                    }
                };
                let client = async {
                    let stream = crate::connect_boring_tls_async(&context, host, client_io).await;
                    if host == HOST {
                        let mut bytes = Vec::new();
                        stream.unwrap().read_to_end(&mut bytes).await.unwrap();
                        assert_eq!(bytes, b"body");
                    } else {
                        let error = stream.unwrap_err();
                        let cause = error.get_ref().unwrap();
                        assert_eq!(
                            cause
                                .downcast_ref::<crate::TlsClientError>()
                                .unwrap()
                                .kind(),
                            crate::TlsClientErrorKind::HostnameMismatch
                        );
                    }
                };
                tokio::join!(peer, client);
            }
        })
        .await
        .unwrap();
    }

    #[test]
    fn poisoned_cache_reloads_validated_bundle_and_preserves_live_snapshot() {
        let directory = TestDirectory::new("poison-reload");
        let path = directory.path("roots.pem");
        fs::write(&path, ca_pem()).unwrap();
        let cache = SystemCaCache::default();
        let old =
            cached_system_ca_snapshot(&cache, || SystemCaSnapshot::load_from_path(path.clone()))
                .unwrap();
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = cache.writer.lock().unwrap();
            panic!("injected CA cache poison");
        }));
        fs::write(&path, b"invalid certificate bundle").unwrap();
        assert!(matches!(
            cached_system_ca_snapshot(&cache, || SystemCaSnapshot::load_from_path(path.clone())),
            Err(SystemCaError::Parse { .. } | SystemCaError::NoUsableCertificates { .. })
        ));
        assert!(!cache.writer.is_poisoned());
        assert_eq!(old.identity().certificate_count, 1);
        fs::write(&path, ca_pem()).unwrap();
        let new =
            cached_system_ca_snapshot(&cache, || SystemCaSnapshot::load_from_path(path.clone()))
                .unwrap();
        assert!(!Arc::ptr_eq(&old, &new));
    }

    #[test]
    fn empty_and_damaged_bundles_fail_closed() {
        let directory = TestDirectory::new("invalid");
        let empty = directory.path("empty.pem");
        let damaged = directory.path("damaged.pem");
        fs::write(&empty, []).unwrap();
        fs::write(&damaged, b"not a PEM certificate").unwrap();

        assert!(matches!(
            SystemCaSnapshot::load_from_path(empty.clone()),
            Err(SystemCaError::Empty { path }) if path == empty
        ));
        assert!(matches!(
            SystemCaSnapshot::load_from_path(damaged.clone()),
            Err(SystemCaError::Parse { path, .. }) | Err(SystemCaError::NoUsableCertificates { path })
                if path == damaged
        ));
    }

    #[test]
    fn system_snapshot_builds_a_nonempty_boringssl_store() {
        let snapshot = system_ca_snapshot().unwrap();
        assert!(snapshot.identity().path.is_file());
        assert!(!snapshot.identity().sha256.is_empty());
        assert!(snapshot.identity().certificate_count > 0);
    }

    #[test]
    fn missing_candidates_fail_closed() {
        let directory = TestDirectory::new("missing");
        let candidates = vec![directory.path("one.pem"), directory.path("two.pem")];
        assert_eq!(
            select_bundle_path(None, &candidates),
            Err(SystemCaError::NoBundleFound { candidates })
        );
    }
}
