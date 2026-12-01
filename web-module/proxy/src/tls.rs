//! HTTPS support: a local certificate authority for opt-in inspection, and a
//! verified TLS connector for the upstream side.
//!
//! ## What this does and does not do
//!
//! * The gateway never installs its CA into the system trust store. It writes
//!   the CA certificate to the data directory and prints the exact command an
//!   operator would run, so trust is an explicit human decision.
//! * Only hosts on the `mitm_hosts` allowlist are terminated. Every other
//!   CONNECT is relayed as an opaque tunnel and recorded as **not inspected**.
//! * The upstream connection is always verified (system roots + webpki roots).
//!   The gateway does not disable certificate validation to make interception
//!   work.
//! * Certificate pinning cannot work through a decrypting proxy. When a client
//!   aborts the handshake right after the gateway presents its certificate, the
//!   transaction is recorded as `tls_client_rejected` so the failure is visible
//!   rather than silent.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("certificate generation failed: {0}")]
    Generate(String),
    #[error("tls configuration failed: {0}")]
    Config(String),
}

/// A locally generated CA plus a cache of per-host leaf certificates.
pub struct CertificateAuthority {
    dir: PathBuf,
    ca_cert: rcgen::Certificate,
    ca_key: rcgen::KeyPair,
    ca_pem: String,
    cache: Mutex<HashMap<String, Arc<ServerConfig>>>,
}

impl CertificateAuthority {
    /// Loads the CA from `dir`, creating it on first use (files are 0600).
    pub fn load_or_create(dir: impl AsRef<Path>) -> Result<Self, TlsError> {
        let dir = dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir)?;
        let cert_path = dir.join("ca-cert.pem");
        let key_path = dir.join("ca-key.pem");

        let (ca_cert, ca_key, ca_pem) = if cert_path.exists() && key_path.exists() {
            let pem = std::fs::read_to_string(&cert_path)?;
            let key_pem = std::fs::read_to_string(&key_path)?;
            let key = rcgen::KeyPair::from_pem(&key_pem)
                .map_err(|error| TlsError::Config(format!("ca key: {error}")))?;
            let params = rcgen::CertificateParams::from_ca_cert_pem(&pem)
                .map_err(|error| TlsError::Config(format!("ca cert: {error}")))?;
            let cert = params
                .self_signed(&key)
                .map_err(|error| TlsError::Generate(error.to_string()))?;
            (cert, key, pem)
        } else {
            let mut params = rcgen::CertificateParams::new(Vec::new())
                .map_err(|error| TlsError::Generate(error.to_string()))?;
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "Securitai Local Inspection CA");
            let key = rcgen::KeyPair::generate()
                .map_err(|error| TlsError::Generate(error.to_string()))?;
            let cert = params
                .self_signed(&key)
                .map_err(|error| TlsError::Generate(error.to_string()))?;
            let pem = cert.pem();
            std::fs::write(&cert_path, &pem)?;
            std::fs::write(&key_path, key.serialize_pem())?;
            restrict(&cert_path)?;
            restrict(&key_path)?;
            (cert, key, pem)
        };

        Ok(Self {
            dir,
            ca_cert,
            ca_key,
            ca_pem,
            cache: Mutex::new(HashMap::new()),
        })
    }

    /// PEM of the CA certificate, for the operator to install explicitly.
    pub fn ca_pem(&self) -> &str {
        &self.ca_pem
    }

    pub fn ca_path(&self) -> PathBuf {
        self.dir.join("ca-cert.pem")
    }

    /// Server configuration with a leaf certificate for `host`, cached.
    pub fn acceptor_for(&self, host: &str) -> Result<TlsAcceptor, TlsError> {
        if let Some(config) = self
            .cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(host)
        {
            return Ok(TlsAcceptor::from(config.clone()));
        }

        let mut params = rcgen::CertificateParams::new(vec![host.to_string()])
            .map_err(|error| TlsError::Generate(error.to_string()))?;
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, host);
        let key =
            rcgen::KeyPair::generate().map_err(|error| TlsError::Generate(error.to_string()))?;
        let cert = params
            .signed_by(&key, &self.ca_cert, &self.ca_key)
            .map_err(|error| TlsError::Generate(error.to_string()))?;

        let chain = vec![CertificateDer::from(cert.der().to_vec())];
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(chain, key_der)
            .map_err(|error| TlsError::Config(error.to_string()))?;
        let config = Arc::new(config);
        self.cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(host.to_string(), config.clone());
        Ok(TlsAcceptor::from(config))
    }
}

fn restrict(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = std::fs::metadata(path)?.permissions();
        permissions.set_mode(0o600);
        std::fs::set_permissions(path, permissions)?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// A verified TLS connector for the upstream destination.
///
/// Trust is anchored in the bundled webpki roots, plus one optional extra CA
/// from `SECURITAI_UPSTREAM_CA` for origins behind another trusted inspection
/// layer. Verification is never disabled.
pub fn upstream_connector() -> Result<tokio_rustls::TlsConnector, TlsError> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = std::env::var_os("SECURITAI_UPSTREAM_CA") {
        let pem = std::fs::read(&path)?;
        for cert in rustls_pemfile::certs(&mut pem.as_slice()) {
            let cert = cert.map_err(|error| TlsError::Config(error.to_string()))?;
            roots
                .add(cert)
                .map_err(|error| TlsError::Config(error.to_string()))?;
        }
    }
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(config)))
}

/// Installs the process-wide crypto provider once (rustls 0.23 requires it).
pub fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}
