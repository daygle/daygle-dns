//! TLS certificate loading and self-signed generation.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use daygle_dns_core::config::DotSettings;
use daygle_dns_core::error::{DaygleError, Result};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls_pki_types::pem::PemObject;
use tracing::info;

/// Ensure the configured certificate/key exist, generating a self-signed pair
/// when `settings.self_signed` is enabled.
pub fn ensure_certificate(settings: &DotSettings) -> Result<()> {
    ensure_certificate_paths(
        &settings.cert_path,
        &settings.key_path,
        settings.self_signed,
        &settings.server_name,
    )
}

/// Ensure the given certificate/key exist, generating a self-signed pair when
/// `self_signed` is enabled. Shared by DoT and DoH (both may reuse the same
/// certificate files). A pair with only one half present is reported as an
/// error rather than completed: writing the generator's output over the file
/// that exists could destroy a certificate the operator installed.
pub fn ensure_certificate_paths(
    cert_path: &str,
    key_path: &str,
    self_signed: bool,
    server_name: &str,
) -> Result<()> {
    let have_cert = Path::new(cert_path).exists();
    let have_key = Path::new(key_path).exists();

    match (have_cert, have_key) {
        (true, true) => return Ok(()),
        // Only one half present: generating a pair here would overwrite the
        // file that exists, which may be a CA-issued certificate and its
        // only copy (a mistyped key_path must not destroy it). Name the
        // missing file and let the operator fix the path or remove the
        // other half deliberately.
        (true, false) => {
            return Err(DaygleError::Tls(format!(
                "certificate '{cert_path}' is present but its key '{key_path}' is missing; \
                 fix key_path, or remove the certificate so a self-signed pair is generated"
            )))
        }
        (false, true) => {
            return Err(DaygleError::Tls(format!(
                "key '{key_path}' is present but its certificate '{cert_path}' is missing; \
                 fix cert_path, or remove the key so a self-signed pair is generated"
            )))
        }
        (false, false) => {}
    }
    if !self_signed {
        return Err(DaygleError::Tls(format!(
            "certificate '{cert_path}' or key '{key_path}' is missing (set self_signed = true to generate one)"
        )));
    }
    generate_self_signed(cert_path, key_path, server_name)
}

/// The signature algorithm of every key daygle-dns creates for a TLS
/// certificate (self-signed, or requested from an ACME CA): ECDSA P-384.
///
/// Pinned here rather than left to rcgen's and instant-acme's defaults,
/// which were P-256 until patch releases changed them. A self-signed
/// certificate is its own CA, and Windows (February 23, 2027) and Chrome,
/// Edge and Firefox (March 15, 2027) stop trusting CA keys on P-256.
pub static TLS_KEY_ALGORITHM: &rcgen::SignatureAlgorithm = &rcgen::PKCS_ECDSA_P384_SHA384;

/// A new private key for a TLS certificate ([`TLS_KEY_ALGORITHM`]).
pub fn generate_tls_key() -> Result<rcgen::KeyPair> {
    rcgen::KeyPair::generate_for(TLS_KEY_ALGORITHM)
        .map_err(|e| DaygleError::Tls(format!("key generation failed: {e}")))
}

/// A certificate signing request for `names` (DNS names) with a new key
/// ([`TLS_KEY_ALGORITHM`]), for an ACME order: the DER request and the PEM
/// private key.
pub fn certificate_request(names: Vec<String>) -> Result<(Vec<u8>, String)> {
    let key = generate_tls_key()?;
    let mut params = rcgen::CertificateParams::new(names)
        .map_err(|e| DaygleError::Tls(format!("invalid certificate names: {e}")))?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    let request = params
        .serialize_request(&key)
        .map_err(|e| DaygleError::Tls(format!("certificate request failed: {e}")))?;
    Ok((request.der().to_vec(), key.serialize_pem()))
}

/// Generate a self-signed ECDSA P-384 certificate for `server_name`,
/// returning the PEM certificate and private key (no files are touched).
pub fn generate_self_signed_pem(server_name: &str) -> Result<(String, String)> {
    generate_self_signed_pem_with_addresses(server_name, &[])
}

/// Generate a self-signed ECDSA P-384 certificate for `server_name` that also
/// names each of `addresses` (as IP-address subject alternative names), so
/// clients that verify the address they connect to - Windows and Apple
/// devices upgrading through Automatic Discovery (DDR, RFC 9462) - accept
/// it once they trust it.
pub fn generate_self_signed_pem_with_addresses(
    server_name: &str,
    addresses: &[std::net::IpAddr],
) -> Result<(String, String)> {
    let mut subject_alt_names = vec![server_name.to_string(), "localhost".to_string()];
    for address in addresses {
        let address = address.to_string();
        if !subject_alt_names.contains(&address) {
            subject_alt_names.push(address);
        }
    }
    let key = generate_tls_key()?;
    let cert = rcgen::CertificateParams::new(subject_alt_names)
        .and_then(|params| params.self_signed(&key))
        .map_err(|e| DaygleError::Tls(format!("certificate generation failed: {e}")))?;

    Ok((cert.pem(), key.serialize_pem()))
}

/// Generate a self-signed ECDSA P-384 certificate and write PEM files to disk.
pub fn generate_self_signed(cert_path: &str, key_path: &str, server_name: &str) -> Result<()> {
    if Path::new(cert_path) == Path::new(key_path) {
        return Err(DaygleError::Tls(
            "self-signed generation requires separate certificate and key paths".to_string(),
        ));
    }
    let (cert_pem, key_pem) = generate_self_signed_pem(server_name)?;

    // Half a pair would stop every later start ("key is missing"): on a
    // failed write, remove what this call created.
    let existed = (Path::new(cert_path).exists(), Path::new(key_path).exists());
    let written = write_pem_file(cert_path, cert_pem.as_bytes(), false)
        .and_then(|()| write_pem_file(key_path, key_pem.as_bytes(), true));
    if let Err(e) = written {
        if !existed.0 {
            let _ = fs::remove_file(cert_path);
        }
        if !existed.1 {
            let _ = fs::remove_file(key_path);
        }
        return Err(e);
    }
    info!("generated self-signed certificate for '{server_name}' at '{cert_path}'");
    Ok(())
}

/// What the console shows about a certificate: its first (leaf) entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateInfo {
    /// Subject common name (or the whole subject when it has no CN).
    pub subject: String,
    /// Issuer common name (or the whole issuer).
    pub issuer: String,
    /// Issued by itself rather than by a certificate authority.
    pub self_signed: bool,
    /// Validity window, as UNIX seconds.
    pub not_before: i64,
    pub not_after: i64,
    /// Subject alternative names (DNS names and IP addresses).
    pub names: Vec<String>,
    /// The leaf's key, e.g. `ECDSA P-384` or `RSA 2048`.
    pub key_type: String,
    /// The subject of the first certificate authority in the chain whose
    /// key is ECDSA P-256 (a self-signed leaf is its own authority), which
    /// Windows stops trusting on February 23, 2027 and Chrome, Edge and
    /// Firefox on March 15, 2027. Only the certificates in the PEM are
    /// checked: a root that is not included cannot be.
    pub p256_ca: Option<String>,
}

/// Where Windows, Chrome, Edge and Firefox stop trusting certificate
/// authority keys on ECDSA P-256 (see [`CertificateInfo::p256_ca`]).
pub const P256_CA_DISTRUST: &str =
    "Windows stops trusting P-256 roots on February 23, 2027, and Chrome, Edge and Firefox \
     stop trusting any P-256 certificate authority key on March 15, 2027";

const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_EC_P256: &str = "1.2.840.10045.3.1.7";

/// A readable name for a certificate's public key.
fn key_type(spki: &x509_parser::x509::SubjectPublicKeyInfo<'_>) -> String {
    let algorithm = spki.algorithm.algorithm.to_id_string();
    let curve = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.as_oid().ok())
        .map(|oid| oid.to_id_string());
    match (algorithm.as_str(), curve.as_deref()) {
        (OID_EC_PUBLIC_KEY, Some(OID_EC_P256)) => "ECDSA P-256".into(),
        (OID_EC_PUBLIC_KEY, Some("1.3.132.0.34")) => "ECDSA P-384".into(),
        (OID_EC_PUBLIC_KEY, Some("1.3.132.0.35")) => "ECDSA P-521".into(),
        (OID_EC_PUBLIC_KEY, _) => "ECDSA".into(),
        ("1.2.840.113549.1.1.1", _) => match spki.parsed().map(|k| k.key_size()) {
            Ok(bits) if bits > 0 => format!("RSA {bits}"),
            _ => "RSA".into(),
        },
        ("1.3.101.112", _) => "Ed25519".into(),
        ("1.3.101.113", _) => "Ed448".into(),
        _ => "Unknown".into(),
    }
}

/// Whether a certificate's key is ECDSA P-256.
fn is_p256(spki: &x509_parser::x509::SubjectPublicKeyInfo<'_>) -> bool {
    key_type(spki) == "ECDSA P-256"
}

/// When a certificate valid from `not_before` to `not_after` (UNIX seconds)
/// is due for renewal: `renew_days` before it expires, but never earlier
/// than two thirds of the way through its life. A Let's Encrypt 90-day
/// certificate with the default 30 days is renewed at day 60 either way; a
/// short-lived one (a private CA's day-long certificates, a CA's
/// short-lived profile) is renewed partway through its life instead of at
/// every check, which a fixed window would demand from the day it is
/// issued.
pub fn renewal_due_at(not_before: i64, not_after: i64, renew_days: u32) -> i64 {
    let lifetime = (not_after - not_before).max(0);
    let window = (i64::from(renew_days) * 86_400).min(lifetime / 3);
    not_after - window
}

/// Read the leaf certificate of a PEM chain for display.
pub fn describe_certificate(cert_pem: &str) -> Result<CertificateInfo> {
    use x509_parser::extensions::GeneralName;
    use x509_parser::x509::X509Name;

    let mut chain = CertificateDer::pem_slice_iter(cert_pem.as_bytes());
    let der = chain
        .next()
        .ok_or_else(|| DaygleError::Tls("no certificate found in the PEM".to_string()))?
        .map_err(|e| DaygleError::Tls(format!("cannot parse certificate PEM: {e}")))?;
    let (_, cert) = x509_parser::parse_x509_certificate(&der)
        .map_err(|e| DaygleError::Tls(format!("cannot read certificate: {e}")))?;

    let common_name = |name: &X509Name<'_>| {
        name.iter_common_name()
            .next()
            .and_then(|cn| cn.as_str().ok())
            .map(str::to_string)
            .unwrap_or_else(|| name.to_string())
    };
    let mut names = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            match name {
                GeneralName::DNSName(dns) => names.push(dns.to_string()),
                GeneralName::IPAddress(bytes) => match bytes.len() {
                    4 => names.push(
                        std::net::Ipv4Addr::from(<[u8; 4]>::try_from(*bytes).unwrap_or_default())
                            .to_string(),
                    ),
                    16 => names.push(
                        std::net::Ipv6Addr::from(<[u8; 16]>::try_from(*bytes).unwrap_or_default())
                            .to_string(),
                    ),
                    _ => {}
                },
                _ => {}
            }
        }
    }
    let self_signed = cert.subject().as_raw() == cert.issuer().as_raw();
    // Every certificate after the leaf is an authority that signed the
    // one before it; the leaf is one only when it signed itself.
    let p256_ca = if self_signed && is_p256(cert.public_key()) {
        Some(common_name(cert.subject()))
    } else {
        chain.find_map(|der| {
            let der = der.ok()?;
            let (_, ca) = x509_parser::parse_x509_certificate(&der).ok()?;
            is_p256(ca.public_key()).then(|| common_name(ca.subject()))
        })
    };
    let validity = cert.validity();
    Ok(CertificateInfo {
        subject: common_name(cert.subject()),
        issuer: common_name(cert.issuer()),
        self_signed,
        not_before: validity.not_before.timestamp(),
        not_after: validity.not_after.timestamp(),
        names,
        key_type: key_type(cert.public_key()),
        p256_ca,
    })
}

/// Build a TLS server config from an in-memory PEM pair (a certificate
/// managed on the Certificates page), offering the given ALPN protocols.
pub fn tls_config_from_pem(
    cert_pem: &str,
    key_pem: &str,
    alpn: &[&[u8]],
) -> Result<rustls::ServerConfig> {
    let certs = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| DaygleError::Tls(format!("cannot parse certificate PEM: {e}")))?;
    if certs.is_empty() {
        return Err(DaygleError::Tls("no certificate found in the PEM".into()));
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|e| DaygleError::Tls(format!("cannot parse key PEM: {e}")))?;
    let provider = crypto_provider().ok_or_else(|| {
        DaygleError::Tls("no rustls crypto provider available; enable `aws_lc_rs`".into())
    })?;
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| DaygleError::Tls(format!("TLS protocol setup failed: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| DaygleError::Tls(format!("invalid TLS material: {e}")))?;
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(config)
}

/// Validate that the PEM `cert_pem`/`key_pem` pair is well-formed and the key
/// matches the certificate (by building a rustls server config from them).
pub fn validate_pem_pair(cert_pem: &str, key_pem: &str) -> Result<()> {
    let certs = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| DaygleError::Tls(format!("cannot parse certificate PEM: {e}")))?;
    if certs.is_empty() {
        return Err(DaygleError::Tls(
            "no certificates found in the uploaded PEM".to_string(),
        ));
    }
    let key = PrivateKeyDer::pem_slice_iter(key_pem.as_bytes())
        .next()
        .ok_or_else(|| DaygleError::Tls("no private key found in the uploaded PEM".to_string()))?
        .map_err(|e| DaygleError::Tls(format!("cannot parse key PEM: {e}")))?;

    let provider = crypto_provider().ok_or_else(|| {
        DaygleError::Tls(
            "no rustls crypto provider available; enable the `aws_lc_rs` feature".into(),
        )
    })?;
    rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| DaygleError::Tls(format!("TLS protocol setup failed: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| {
            DaygleError::Tls(format!(
                "invalid TLS material (key does not match the certificate?): {e}"
            ))
        })?;
    Ok(())
}

/// Return a crypto provider for rustls: the process-wide default, else
/// aws-lc-rs, installed as the default.
///
/// aws-lc-rs is the only provider the build enables for TLS. Unlike ring it
/// offers the hybrid post-quantum key exchange X25519MLKEM768, which rustls
/// prefers, so sessions recorded today cannot be decrypted later by a
/// quantum computer.
pub fn crypto_provider() -> Option<Arc<rustls::crypto::CryptoProvider>> {
    if let Some(p) = rustls::crypto::CryptoProvider::get_default() {
        return Some(p.clone());
    }
    // On a race with another thread that already installed a provider,
    // `install_default` returns it in the Err.
    match rustls::crypto::aws_lc_rs::default_provider().install_default() {
        Ok(()) => rustls::crypto::CryptoProvider::get_default().cloned(),
        Err(installed) => Some(installed),
    }
}

/// Write a PEM file, creating its directory first; a private key is created
/// owner-only (`0600`) and an existing file's mode is tightened before the
/// new bytes are written.
fn write_pem_file(path: &str, bytes: &[u8], private: bool) -> Result<()> {
    if let Some(parent) = Path::new(path).parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(DaygleError::Io)?;
        }
    }
    #[cfg(unix)]
    if private {
        use std::io::Write as _;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true).mode(0o600);
        let mut file = options.open(path).map_err(DaygleError::Io)?;
        // Existing files retain their old mode when opened, so tighten it
        // before writing any new private-key bytes.
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(DaygleError::Io)?;
        file.write_all(bytes).map_err(DaygleError::Io)?;
        return Ok(());
    }
    #[cfg(not(unix))]
    let _ = private;
    fs::write(path, bytes).map_err(DaygleError::Io)
}

/// TLS sessions an encrypted listener remembers for resumption. rustls keeps
/// 256 by default; a resolver with many (mobile) clients reconnecting after
/// every network change would evict them before they come back, and pay a
/// full handshake each time. An entry is a few hundred bytes.
pub const SESSION_CACHE_SIZE: usize = 8192;

/// Load a PEM certificate chain + private key into a rustls server config
/// advertising the given ALPN protocol (e.g. `dot` for DoT, `h2` for DoH),
/// with TLS 1.2 and 1.3.
pub fn load_tls_config(
    cert_path: &str,
    key_path: &str,
    alpn: &[u8],
) -> Result<rustls::ServerConfig> {
    load_tls_config_versions(cert_path, key_path, alpn, rustls::DEFAULT_VERSIONS)
}

/// Like [`load_tls_config`], restricted to `versions` (DoQ: QUIC requires
/// TLS 1.3 only).
pub fn load_tls_config_versions(
    cert_path: &str,
    key_path: &str,
    alpn: &[u8],
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<rustls::ServerConfig> {
    load_tls_config_alpns(cert_path, key_path, &[alpn], versions)
}

/// Like [`load_tls_config_versions`], offering several ALPN protocols on one
/// listener (the DoT listener also serves zone transfers over TLS, RFC 9103).
pub fn load_tls_config_alpns(
    cert_path: &str,
    key_path: &str,
    alpns: &[&[u8]],
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<rustls::ServerConfig> {
    let certs = read_certs(cert_path)?;
    let key = read_key(key_path)?;

    // The process-wide provider (aws-lc-rs unless another was installed).
    let provider = crypto_provider().ok_or_else(|| {
        DaygleError::Tls("no rustls crypto provider available; enable `aws_lc_rs`".into())
    })?;
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|e| DaygleError::Tls(format!("TLS protocol setup failed: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| DaygleError::Tls(format!("invalid TLS material: {e}")))?;

    config.alpn_protocols = alpns.iter().map(|p| p.to_vec()).collect();
    config.session_storage = rustls::server::ServerSessionMemoryCache::new(SESSION_CACHE_SIZE);
    Ok(config)
}

fn read_certs(path: &str) -> Result<Vec<CertificateDer<'static>>> {
    let certs = CertificateDer::pem_file_iter(path)
        .map_err(|e| DaygleError::Tls(format!("cannot open cert file '{path}': {e}")))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| DaygleError::Tls(format!("cannot parse certificate '{path}': {e}")))?;
    if certs.is_empty() {
        return Err(DaygleError::Tls(format!(
            "no certificates found in '{path}'"
        )));
    }
    Ok(certs)
}

fn read_key(path: &str) -> Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::pem_file_iter(path)
        .map_err(|e| DaygleError::Tls(format!("cannot open key file '{path}': {e}")))?
        .next()
        .ok_or_else(|| DaygleError::Tls(format!("no private key found in '{path}'")))?
        .map_err(|e| DaygleError::Tls(format!("cannot parse key '{path}': {e}")))
}

#[cfg(test)]
mod tests {

    #[test]
    fn renewal_is_due_a_window_before_expiry_capped_at_a_third_of_the_life() {
        let day = 86_400;
        // 90 days, 30-day window: day 60.
        assert_eq!(renewal_due_at(0, 90 * day, 30), 60 * day);
        // 397 days: 30 days before expiry.
        assert_eq!(renewal_due_at(0, 397 * day, 30), 367 * day);
        // A day-long certificate: two thirds of the way, not at once.
        assert_eq!(renewal_due_at(0, day, 30), day - day / 3);
        // 6 days: day 4.
        assert_eq!(renewal_due_at(0, 6 * day, 30), 4 * day);
        // Nonsense validity (after before before): due at expiry.
        assert_eq!(renewal_due_at(day, 0, 30), 0);
    }

    #[test]
    fn describes_a_generated_certificate() {
        let (cert_pem, _) = generate_self_signed_pem("dns.example.test").unwrap();
        let info = describe_certificate(&cert_pem).unwrap();
        assert!(info.self_signed);
        assert_eq!(info.subject, info.issuer);
        assert!(info.names.contains(&"dns.example.test".to_string()));
        assert!(info.names.contains(&"localhost".to_string()));
        assert!(info.not_before < info.not_after);
        assert!(describe_certificate("not a certificate").is_err());
    }

    /// A self-signed certificate with a key on `algorithm` (a test CA).
    fn self_signed_with(
        name: &str,
        algorithm: &'static rcgen::SignatureAlgorithm,
    ) -> (rcgen::CertificateParams, rcgen::KeyPair, String) {
        let key = rcgen::KeyPair::generate_for(algorithm).unwrap();
        let mut params = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let pem = params.clone().self_signed(&key).unwrap().pem();
        (params, key, pem)
    }

    /// A leaf for `name` with a key on `algorithm`, issued by the CA.
    fn leaf_with(
        name: &str,
        algorithm: &'static rcgen::SignatureAlgorithm,
        ca_params: rcgen::CertificateParams,
        ca_key: &rcgen::KeyPair,
    ) -> String {
        let key = rcgen::KeyPair::generate_for(algorithm).unwrap();
        let issuer = rcgen::Issuer::new(ca_params, ca_key);
        rcgen::CertificateParams::new(vec![name.to_string()])
            .unwrap()
            .signed_by(&key, &issuer)
            .unwrap()
            .pem()
    }

    /// Every key daygle-dns creates is P-384, whatever its dependencies
    /// default to: a self-signed P-256 certificate is a P-256 CA key.
    #[test]
    fn generated_keys_are_p384() {
        let (cert_pem, key_pem) = generate_self_signed_pem("dns.example.test").unwrap();
        let info = describe_certificate(&cert_pem).unwrap();
        assert_eq!(info.key_type, "ECDSA P-384");
        assert_eq!(info.p256_ca, None);
        let key = rcgen::KeyPair::from_pem(&key_pem).unwrap();
        assert!(key.is_compatible(&rcgen::PKCS_ECDSA_P384_SHA384));
        validate_pem_pair(&cert_pem, &key_pem).unwrap();

        let (request, key_pem) =
            certificate_request(vec!["dns.example.test".into(), "*.example.test".into()]).unwrap();
        let key = rcgen::KeyPair::from_pem(&key_pem).unwrap();
        assert!(key.is_compatible(&rcgen::PKCS_ECDSA_P384_SHA384));
        use x509_parser::prelude::FromDer;
        let (_, csr) =
            x509_parser::certification_request::X509CertificationRequest::from_der(&request)
                .unwrap();
        assert_eq!(
            key_type(&csr.certification_request_info.subject_pki),
            "ECDSA P-384"
        );
    }

    #[test]
    fn flags_a_self_signed_p256_certificate() {
        let (_, _, pem) = self_signed_with("old.example.test", &rcgen::PKCS_ECDSA_P256_SHA256);
        let info = describe_certificate(&pem).unwrap();
        assert_eq!(info.key_type, "ECDSA P-256");
        assert_eq!(info.p256_ca.as_deref(), Some("old.example.test"));
    }

    #[test]
    fn flags_a_p256_authority_in_the_chain_not_a_p256_leaf() {
        // P-384 leaf under a P-256 intermediate: the chain is distrusted.
        let (ca_params, ca_key, ca_pem) =
            self_signed_with("Weak Intermediate", &rcgen::PKCS_ECDSA_P256_SHA256);
        let leaf = leaf_with(
            "dns.example.test",
            &rcgen::PKCS_ECDSA_P384_SHA384,
            ca_params,
            &ca_key,
        );
        let info = describe_certificate(&format!("{leaf}{ca_pem}")).unwrap();
        assert_eq!(info.key_type, "ECDSA P-384");
        assert!(!info.self_signed);
        assert_eq!(info.p256_ca.as_deref(), Some("Weak Intermediate"));

        // P-256 leaf under a P-384 intermediate: still trusted.
        let (ca_params, ca_key, ca_pem) =
            self_signed_with("Strong Intermediate", &rcgen::PKCS_ECDSA_P384_SHA384);
        let leaf = leaf_with(
            "dns.example.test",
            &rcgen::PKCS_ECDSA_P256_SHA256,
            ca_params,
            &ca_key,
        );
        let info = describe_certificate(&format!("{leaf}{ca_pem}")).unwrap();
        assert_eq!(info.key_type, "ECDSA P-256");
        assert_eq!(info.p256_ca, None);
    }

    #[test]
    fn names_other_key_types() {
        let (_, _, pem) = self_signed_with("ed.example.test", &rcgen::PKCS_ED25519);
        let info = describe_certificate(&pem).unwrap();
        assert_eq!(info.key_type, "Ed25519");
        assert_eq!(info.p256_ca, None);
    }

    #[test]
    fn generated_certificate_names_given_addresses() {
        let addresses: Vec<std::net::IpAddr> =
            vec!["192.168.1.10".parse().unwrap(), "fd00::53".parse().unwrap()];
        let (cert_pem, _) =
            generate_self_signed_pem_with_addresses("dns.example.test", &addresses).unwrap();
        let names = describe_certificate(&cert_pem).unwrap().names;
        assert!(names.contains(&"dns.example.test".to_string()));
        assert!(names.contains(&"192.168.1.10".to_string()));
        assert!(names.contains(&"fd00::53".to_string()));
    }
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn generates_and_loads_self_signed() {
        let dir = tempdir().unwrap();
        let cert = dir.path().join("server.crt");
        let key = dir.path().join("server.key");
        let cert = cert.to_str().unwrap().to_string();
        let key = key.to_str().unwrap().to_string();

        generate_self_signed(&cert, &key, "daygle.test").unwrap();
        assert!(Path::new(&cert).exists());
        assert!(Path::new(&key).exists());

        let config = load_tls_config(&cert, &key, crate::DOT_ALPN).unwrap();
        assert_eq!(config.alpn_protocols, vec![crate::DOT_ALPN.to_vec()]);
        assert!(config.session_storage.can_cache());

        // DoQ: TLS 1.3 only.
        let quic =
            load_tls_config_versions(&cert, &key, crate::DOQ_ALPN, &[&rustls::version::TLS13])
                .unwrap();
        assert_eq!(quic.alpn_protocols, vec![crate::DOQ_ALPN.to_vec()]);
    }

    /// Every listener config prefers the hybrid post-quantum key exchange,
    /// which only the aws-lc-rs provider offers.
    #[test]
    fn listeners_prefer_post_quantum_key_exchange() {
        let dir = tempdir().unwrap();
        let cert = dir.path().join("server.crt");
        let key = dir.path().join("server.key");
        let (cert, key) = (cert.to_str().unwrap(), key.to_str().unwrap());
        generate_self_signed(cert, key, "daygle.test").unwrap();
        let first_group =
            |config: &rustls::ServerConfig| config.crypto_provider().kx_groups[0].name();

        let dot = load_tls_config(cert, key, crate::DOT_ALPN).unwrap();
        assert_eq!(first_group(&dot), rustls::NamedGroup::X25519MLKEM768);
        let doq = load_tls_config_versions(cert, key, crate::DOQ_ALPN, &[&rustls::version::TLS13])
            .unwrap();
        assert_eq!(first_group(&doq), rustls::NamedGroup::X25519MLKEM768);
        let (cert_pem, key_pem) = generate_self_signed_pem("daygle.test").unwrap();
        let managed = tls_config_from_pem(&cert_pem, &key_pem, &[b"h2"]).unwrap();
        assert_eq!(first_group(&managed), rustls::NamedGroup::X25519MLKEM768);
    }

    #[cfg(unix)]
    #[test]
    fn generated_private_key_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let cert = dir.path().join("server.crt");
        let key = dir.path().join("server.key");
        fs::write(&key, b"old key with permissive mode").unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
        generate_self_signed(cert.to_str().unwrap(), key.to_str().unwrap(), "daygle.test").unwrap();

        assert_eq!(
            fs::metadata(key).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    /// A half-present pair is never "completed" by generating a new
    /// certificate: that would overwrite the file that does exist.
    #[test]
    fn does_not_overwrite_the_half_of_a_pair_that_exists() {
        let dir = tempdir().unwrap();
        let cert = dir.path().join("server.crt");
        let key = dir.path().join("server.key");
        fs::write(&cert, b"a CA-issued certificate the operator must not lose").unwrap();

        let error = ensure_certificate_paths(
            cert.to_str().unwrap(),
            key.to_str().unwrap(),
            true,
            "daygle.test",
        )
        .unwrap_err();
        let text = error.to_string();
        assert!(text.contains("key"), "{text}");
        assert!(!key.exists(), "a key was generated anyway");
        assert_eq!(
            fs::read(&cert).unwrap(),
            b"a CA-issued certificate the operator must not lose"
        );

        // The mirror case: a stray key does not overwrite itself either.
        let key_only = dir.path().join("only.key");
        fs::write(&key_only, b"stray key").unwrap();
        assert!(ensure_certificate_paths(
            dir.path().join("absent.crt").to_str().unwrap(),
            key_only.to_str().unwrap(),
            true,
            "daygle.test",
        )
        .is_err());
        assert_eq!(fs::read(&key_only).unwrap(), b"stray key");
    }

    #[test]
    fn generation_rejects_a_shared_output_path_without_writing_it() {
        let dir = tempfile::tempdir().unwrap();
        let pem = dir.path().join("shared.pem");
        let path = pem.to_str().unwrap();
        assert!(ensure_certificate_paths(path, path, true, "dns.example").is_err());
        assert!(!pem.exists());
    }

    #[test]
    fn missing_cert_without_self_signed_fails() {
        let settings = DotSettings {
            cert_path: "/nonexistent/a.crt".to_string(),
            key_path: "/nonexistent/a.key".to_string(),
            self_signed: false,
            ..Default::default()
        };
        assert!(matches!(
            ensure_certificate(&settings),
            Err(DaygleError::Tls(_))
        ));
    }

    #[test]
    fn rejects_garbage_cert() {
        let dir = tempdir().unwrap();
        let cert = dir.path().join("bad.crt");
        fs::write(&cert, b"not a certificate").unwrap();
        let key = dir.path().join("bad.key");
        fs::write(&key, b"not a key").unwrap();
        assert!(load_tls_config(
            cert.to_str().unwrap(),
            key.to_str().unwrap(),
            crate::DOT_ALPN
        )
        .is_err());
    }
}
