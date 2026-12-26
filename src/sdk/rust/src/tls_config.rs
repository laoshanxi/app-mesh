// tls_config.rs
//! Shared TLS type definitions used by TCP and WSS transports.

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;

/// SSL verification configuration
#[derive(Clone, Debug)]
pub enum SslVerify {
    /// Use system/webpki CA store
    True,
    /// Disable verification (insecure — development only)
    False,
    /// Custom CA file or directory of PEM files
    Path(String),
}

/// Resolve the constructor-level CA option to an [`SslVerify`] mode.
/// `Some(path)` pins a CA file/dir (missing path is a hard error in the transports);
/// `None` or an empty/whitespace-only path (auto) discovers CA via env/platform
/// defaults or falls back to system/webpki roots. Use
/// `danger_accept_invalid_certs(true)` to disable verification explicitly.
pub(crate) fn resolve_ssl_verify(ssl_verify: Option<String>) -> Result<SslVerify, crate::error::AppMeshError> {
    match ssl_verify {
        Some(s) if !s.trim().is_empty() => Ok(SslVerify::Path(s)),
        _ => Ok(resolve_default_ssl_verify()),
    }
}

/// Dynamically discover the default CA at client construction.
pub(crate) fn resolve_default_ssl_verify() -> SslVerify {
    resolve_default_ssl_verify_with(|key| std::env::var(key).ok(), crate::constants::DEFAULT_SSL_CA_CANDIDATES)
}

fn resolve_default_ssl_verify_with<F>(env_get: F, platform_defaults: &[&str]) -> SslVerify
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(ca) = env_get("APPMESH_CA").map(|v| v.trim().to_string()).filter(|v| !v.is_empty()) {
        return SslVerify::Path(ca);
    }

    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    if let Some(work_dir) = env_get("APPMESH_WORK_DIR").map(|v| v.trim().to_string()).filter(|v| !v.is_empty()) {
        candidates.push(std::path::PathBuf::from(work_dir).join("ssl").join("ca.pem"));
    }
    if let Some(home) = env_get("APPMESH_HOME").map(|v| v.trim().to_string()).filter(|v| !v.is_empty()) {
        let base = std::path::PathBuf::from(home);
        candidates.push(base.join("work").join("ssl").join("ca.pem"));
        candidates.push(base.join("ssl").join("ca.pem"));
    }
    for p in platform_defaults {
        candidates.push(std::path::PathBuf::from(p));
    }

    for candidate in candidates {
        if candidate.exists() {
            return SslVerify::Path(candidate.to_string_lossy().into_owned());
        }
    }
    SslVerify::True
}

/// Install the ring rustls crypto provider once per process (reqwest is built
/// with `rustls-no-provider`; without a default, client construction panics).
/// `Err` from `install_default` means the app already installed one — keep it.
// ring stays a deliberate choice over the aws-lc-rs provider rustls prefers:
// a pure-Rust build chain for every SDK consumer.
#[allow(deprecated)]
pub(crate) fn ensure_crypto_provider() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Apply verification and client identity to a reqwest builder. reqwest's
/// rustls backend uses the platform verifier by default and ignores
/// `add_root_certificate`, so a pinned CA or the explicit no-verify mode must
/// be preconfigured; `SslVerify::True` keeps the platform (keychain) roots.
pub(crate) fn configure_reqwest_tls(
    mut builder: reqwest::ClientBuilder,
    ssl_verify: &SslVerify,
    ssl_client_cert: Option<&ClientCert>,
) -> Result<reqwest::ClientBuilder, String> {
    // Every branch builds a rustls-backed client, and reqwest carries the
    // `rustls-no-provider` feature: without an installed process default the
    // builder panics at build(). The platform-roots branch configures no
    // custom TLS, so the install has to happen before it returns.
    ensure_crypto_provider();
    if matches!(ssl_verify, SslVerify::True) {
        if let Some(cert) = ssl_client_cert {
            let pem = read_client_identity_pem(cert)?;
            let identity =
                reqwest::Identity::from_pem(pem.as_bytes()).map_err(|e| format!("Invalid client certificate/key: {}", e))?;
            builder = builder.identity(identity);
        }
        return Ok(builder);
    }
    let config = build_rustls_client_config(ssl_verify, ssl_client_cert)?;
    Ok(builder.use_preconfigured_tls(config))
}

/// Concatenate the certificate and key PEM for `reqwest::Identity::from_pem`.
fn read_client_identity_pem(client_cert: &ClientCert) -> Result<String, String> {
    match client_cert {
        ClientCert::Pair(cert_path, key_path) => {
            let cert = std::fs::read_to_string(cert_path)
                .map_err(|e| format!("Failed to read client certificate '{}': {}", cert_path, e))?;
            let key =
                std::fs::read_to_string(key_path).map_err(|e| format!("Failed to read client key '{}': {}", key_path, e))?;
            Ok(format!("{}\n{}", cert, key))
        }
        ClientCert::Single(path) => {
            std::fs::read_to_string(path).map_err(|e| format!("Failed to read client certificate '{}': {}", path, e))
        }
    }
}

/// Client certificate for mutual TLS
#[derive(Clone, Debug)]
pub enum ClientCert {
    /// Single PEM file containing both cert and key
    Single(String),
    /// Separate PEM files for cert and key
    Pair(String, String),
}

/// Certificate verifier that accepts any server certificate.
/// Only reachable via the explicit [`SslVerify::False`] flag; shared by the
/// TCP and WSS transports.
#[derive(Debug)]
pub(crate) struct NoVerifier;

impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    #[allow(deprecated)] // ring provider, deliberate: see ensure_crypto_provider
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider().signature_verification_algorithms.supported_schemes()
    }
}

/// Build a rustls `ClientConfig` from the shared verification and client-cert
/// settings: `SslVerify::False` installs [`NoVerifier`], a CA path loads PEMs
/// from a file or a directory of `.pem` files, anything else uses the webpki
/// root set. Errors with a message the caller maps to its own error type.
pub(crate) fn build_rustls_client_config(
    ssl_verify: &SslVerify,
    ssl_client_cert: Option<&ClientCert>,
) -> Result<rustls::ClientConfig, String> {
    let builder = if matches!(ssl_verify, SslVerify::False) {
        // Insecure mode is only reachable via the explicit SslVerify::False flag
        rustls::ClientConfig::builder().dangerous().with_custom_certificate_verifier(std::sync::Arc::new(NoVerifier))
    } else if let SslVerify::Path(path) = ssl_verify {
        let p = std::path::Path::new(path);
        let mut root_store = rustls::RootCertStore::empty();
        if p.is_file() {
            let pem = std::fs::read(p).map_err(|e| format!("Failed to read CA certificate '{}': {}", path, e))?;
            for cert in CertificateDer::pem_slice_iter(&pem) {
                let cert = cert.map_err(|e| format!("Invalid CA certificate '{}': {}", path, e))?;
                root_store.add(cert).map_err(|e| e.to_string())?;
            }
        } else if p.is_dir() {
            // Directory of PEM files (see the SslVerify::Path doc).
            for entry in std::fs::read_dir(p).map_err(|e| e.to_string())? {
                let entry_path = entry.map_err(|e| e.to_string())?.path();
                if entry_path.extension().and_then(|s| s.to_str()) == Some("pem") {
                    let pem = std::fs::read(&entry_path)
                        .map_err(|e| format!("Failed to read CA certificate '{}': {}", entry_path.display(), e))?;
                    for cert in CertificateDer::pem_slice_iter(&pem).flatten() {
                        let _ = root_store.add(cert);
                    }
                }
            }
        } else {
            // A configured CA path that is missing/unreadable is a hard error,
            // never a silent fallback to no-verification.
            return Err(format!("CA certificate path '{}' not found", path));
        }
        if root_store.is_empty() {
            return Err(format!("CA certificate path '{}' contains no valid certificates", path));
        }
        rustls::ClientConfig::builder().with_root_certificates(root_store)
    } else {
        let root_store = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        rustls::ClientConfig::builder().with_root_certificates(root_store)
    };

    match ssl_client_cert {
        Some(client_cert) => {
            let (chain, key) = load_client_auth(client_cert)?;
            builder.with_client_auth_cert(chain, key).map_err(|e| format!("Invalid client certificate/key: {}", e))
        }
        None => Ok(builder.with_no_client_auth()),
    }
}

/// Load a client certificate chain and private key for mutual TLS.
/// Errors with a message on unreadable/invalid PEM (caller maps it to its own error type).
pub(crate) fn load_client_auth(
    client_cert: &ClientCert,
) -> Result<(Vec<rustls::pki_types::CertificateDer<'static>>, rustls::pki_types::PrivateKeyDer<'static>), String> {
    let (cert_pem, key_pem) = match client_cert {
        ClientCert::Pair(cert_path, key_path) => (
            std::fs::read(cert_path).map_err(|e| format!("Failed to read client certificate '{}': {}", cert_path, e))?,
            std::fs::read(key_path).map_err(|e| format!("Failed to read client key '{}': {}", key_path, e))?,
        ),
        ClientCert::Single(path) => {
            // Concatenated PEM: parse cert(s) and key from the same file
            let buf = std::fs::read(path).map_err(|e| format!("Failed to read client certificate '{}': {}", path, e))?;
            (buf.clone(), buf)
        }
    };

    let chain: Vec<rustls::pki_types::CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("Invalid client certificate PEM: {}", e))?;
    if chain.is_empty() {
        return Err("Client certificate PEM contains no certificates".into());
    }

    let key = load_private_key(&key_pem)?;

    Ok((chain, key))
}

/// Extract the first unencrypted private key (PKCS#8, PKCS#1 RSA, or SEC1 EC) from PEM bytes.
fn load_private_key(pem: &[u8]) -> Result<rustls::pki_types::PrivateKeyDer<'static>, String> {
    use rustls::pki_types::pem::{PemObject, SectionKind};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer};

    for item in <(SectionKind, Vec<u8>)>::pem_slice_iter(pem) {
        let (kind, der) = item.map_err(|e| format!("Invalid client key PEM: {}", e))?;
        let key = match kind {
            SectionKind::PrivateKey => PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der)),
            SectionKind::RsaPrivateKey => PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der)),
            SectionKind::EcPrivateKey => PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der)),
            _ => continue,
        };
        return Ok(key);
    }
    Err("Client key PEM contains no private key".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn assert_same_verify_mode(a: &SslVerify, b: &SslVerify) {
        match (a, b) {
            (SslVerify::True, SslVerify::True) | (SslVerify::False, SslVerify::False) => {}
            (SslVerify::Path(left), SslVerify::Path(right)) => assert_eq!(left, right),
            _ => panic!("verification modes differ: {:?} vs {:?}", a, b),
        }
    }

    #[test]
    fn empty_or_whitespace_ca_path_uses_auto_discovery() {
        // An empty CA path means "not configured": it must use the same default
        // CA discovery as None and never silently disable verification.
        let _guard = ENV_LOCK.lock().unwrap();
        let auto = resolve_ssl_verify(None).unwrap();
        assert!(matches!(auto, SslVerify::Path(_) | SslVerify::True));
        for value in ["", "   ", "\t\n"] {
            let got = resolve_ssl_verify(Some(value.to_string())).unwrap();
            assert_same_verify_mode(&got, &auto);
        }
    }
    #[test]
    fn load_private_key_reads_pkcs8_and_sec1() {
        // Keys must load as PrivateKeyDer regardless of PEM encoding, or mutual TLS fails at connect time.
        const PKCS8: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg3LaVdCLGXM4mlGY2
mkgNk37uPSZdkXfcVKzreVKfNOmhRANCAASXmzeuIAcNLhtT0l8OMZUIZYSriby7
YSdAnsxpYaKuG7gII3dhHJcMT0/s/muVW7z2sCoGxJrizXXnRXJ/KTyy
-----END PRIVATE KEY-----";
        const SEC1: &str = "-----BEGIN EC PRIVATE KEY-----
MHcCAQEEINy2lXQixlzOJpRmNppIDZN+7j0mXZF33FSs63lSnzTpoAoGCCqGSM49
AwEHoUQDQgAEl5s3riAHDS4bU9JfDjGVCGWEq4m8u2EnQJ7MaWGirhu4CCN3YRyX
DE9P7P5rlVu89rAqBsSa4s1150Vyfyk8sg==
-----END EC PRIVATE KEY-----";
        assert!(matches!(load_private_key(PKCS8.as_bytes()), Ok(rustls::pki_types::PrivateKeyDer::Pkcs8(_))));
        assert!(matches!(load_private_key(SEC1.as_bytes()), Ok(rustls::pki_types::PrivateKeyDer::Sec1(_))));
        assert!(load_private_key(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n").is_err());
    }
    #[test]
    fn explicit_ca_path_is_pinned() {
        assert!(matches!(resolve_ssl_verify(Some("/x/ca.pem".into())), Ok(SslVerify::Path(p)) if p == "/x/ca.pem"));
    }
    #[test]
    fn auto_never_disables_and_never_errors() {
        // No CA expressed: default bundle if present, else system/webpki roots — verification stays on.
        assert!(matches!(resolve_ssl_verify(None), Ok(SslVerify::Path(_)) | Ok(SslVerify::True)));
    }

    #[test]
    fn default_ca_discovery_precedence_and_platforms() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let write_ca = |rel: &str| {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, b"dummy").unwrap();
            p
        };

        let work_ca = write_ca("work/ssl/ca.pem");
        let home_work_ca = write_ca("home/work/ssl/ca.pem");
        let home_ca = write_ca("home/ssl/ca.pem");
        let plat_work = write_ca("plat/work/ssl/ca.pem");
        let plat_legacy = write_ca("plat/ssl/ca.pem");
        let plat_defaults = [plat_work.to_str().unwrap(), plat_legacy.to_str().unwrap()];

        // 1. APPMESH_CA wins (trimmed, even if missing — fail-closed at TLS build)
        let res = resolve_default_ssl_verify_with(
            |k| match k {
                "APPMESH_CA" => Some("  /missing/custom-ca.pem \t".into()),
                "APPMESH_WORK_DIR" => Some(root.join("work").to_string_lossy().into_owned()),
                _ => None,
            },
            &plat_defaults,
        );
        assert!(matches!(res, SslVerify::Path(p) if p == "/missing/custom-ca.pem"));

        // 2. Whitespace-only APPMESH_CA falls through to APPMESH_WORK_DIR
        let res = resolve_default_ssl_verify_with(
            |k| match k {
                "APPMESH_CA" => Some("   ".into()),
                "APPMESH_WORK_DIR" => Some(format!(" {} ", root.join("work").display())),
                "APPMESH_HOME" => Some(root.join("home").to_string_lossy().into_owned()),
                _ => None,
            },
            &plat_defaults,
        );
        assert!(matches!(res, SslVerify::Path(p) if p == work_ca.to_string_lossy()));

        // 3. APPMESH_HOME work/ssl/ca.pem precedes ssl/ca.pem
        let res = resolve_default_ssl_verify_with(
            |k| (k == "APPMESH_HOME").then(|| format!(" {} ", root.join("home").display())),
            &plat_defaults,
        );
        assert!(matches!(res, SslVerify::Path(p) if p == home_work_ca.to_string_lossy()));

        std::fs::remove_file(&home_work_ca).unwrap();
        let res = resolve_default_ssl_verify_with(
            |k| (k == "APPMESH_HOME").then(|| root.join("home").to_string_lossy().into_owned()),
            &plat_defaults,
        );
        assert!(matches!(res, SslVerify::Path(p) if p == home_ca.to_string_lossy()));

        // 4. Platform defaults ordering
        let res = resolve_default_ssl_verify_with(|_| None, &plat_defaults);
        assert!(matches!(res, SslVerify::Path(p) if p == plat_work.to_string_lossy()));
        std::fs::remove_file(&plat_work).unwrap();
        let res = resolve_default_ssl_verify_with(|_| None, &plat_defaults);
        assert!(matches!(res, SslVerify::Path(p) if p == plat_legacy.to_string_lossy()));

        // 5. System trust fallback when none exist
        std::fs::remove_file(&plat_legacy).unwrap();
        let res = resolve_default_ssl_verify_with(|_| None, &plat_defaults);
        assert!(matches!(res, SslVerify::True));
    }

    #[test]
    fn real_env_appmesh_ca_is_dynamic_and_fail_closed() {
        let _guard = ENV_LOCK.lock().unwrap();

        let prev_ca = std::env::var_os("APPMESH_CA");
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("missing-ca.pem");

        std::env::set_var("APPMESH_CA", format!(" {} ", missing.display()));
        let resolved = resolve_ssl_verify(None).unwrap();
        assert!(matches!(&resolved, SslVerify::Path(p) if p == missing.to_str().unwrap()));
        // Fail-closed: building TLS config with missing APPMESH_CA must error.
        assert!(build_rustls_client_config(&resolved, None).is_err());

        match prev_ca {
            Some(v) => std::env::set_var("APPMESH_CA", v),
            None => std::env::remove_var("APPMESH_CA"),
        }
    }
}
