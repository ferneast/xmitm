//! The certificate authority and the leaf certificates it signs on demand.
//!
//! The CA's subject is its common name alone, so the engine can rebuild the issuer
//! from the private key and that name without parsing the CA certificate. A new CA has
//! a P-384 key, the smallest elliptic curve Apple's root program still takes for one; a
//! P-256 CA made by an earlier version keeps working. Every leaf shares one P-256 key,
//! and a cache miss costs one signature by the CA.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
    IsCa, Issuer, KeyPair, KeyUsagePurpose, SerialNumber, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384,
};
use rustls::crypto::{CryptoProvider, SecureRandom};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::{CertifiedKey, SigningKey};
use time::OffsetDateTime;

const DAY: i64 = 86_400;
/// Leaves are short-lived; iOS accepts at most 825 days for any TLS server certificate.
const LEAF_LIFETIME: i64 = 30 * DAY;
const CA_LIFETIME: i64 = 5 * 365 * DAY;
/// Validity starts this long before now, for devices whose clock runs slow.
const BACKDATE: i64 = DAY;
/// A cached leaf this close to its expiry is signed again.
const RENEW_BEFORE: i64 = DAY;
/// X.520's upper bound for a common name.
const MAX_COMMON_NAME: usize = 64;

pub(crate) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn date(unix: i64) -> Result<OffsetDateTime, String> {
    OffsetDateTime::from_unix_timestamp(unix).map_err(|e| format!("date: {e}"))
}

fn random_serial(random: &dyn SecureRandom) -> Result<SerialNumber, String> {
    let mut bytes = [0u8; 16];
    random.fill(&mut bytes).map_err(|_| "random serial".to_string())?;
    // Positive and with a non-zero first byte, so it encodes in exactly 16 bytes.
    bytes[0] = (bytes[0] & 0x7f) | 0x40;
    Ok(SerialNumber::from_slice(&bytes))
}

pub(crate) fn ca_params(common_name: &str) -> CertificateParams {
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params
}

/// A new CA: its private key (PKCS#8 DER) and its self-signed certificate (DER).
pub struct GeneratedCa {
    pub key_pkcs8: Vec<u8>,
    pub cert_der: Vec<u8>,
}

pub fn generate_ca(common_name: &str, provider: &CryptoProvider) -> Result<GeneratedCa, String> {
    if common_name.is_empty() || common_name.len() > MAX_COMMON_NAME {
        return Err("the common name must be 1 to 64 bytes".into());
    }
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).map_err(|e| format!("ca key: {e}"))?;
    let mut params = ca_params(common_name);
    let now = now();
    params.not_before = date(now - BACKDATE)?;
    params.not_after = date(now + CA_LIFETIME)?;
    params.serial_number = Some(random_serial(provider.secure_random)?);
    let cert = params.self_signed(&key).map_err(|e| format!("ca certificate: {e}"))?;
    Ok(GeneratedCa { key_pkcs8: key.serialize_der(), cert_der: cert.der().to_vec() })
}

struct CachedLeaf {
    host: String,
    key: Arc<CertifiedKey>,
    not_after: i64,
}

pub(crate) struct LeafMinter {
    issuer: Issuer<'static, KeyPair>,
    leaf_key: KeyPair,
    signing_key: Arc<dyn SigningKey>,
    random: &'static dyn SecureRandom,
    capacity: usize,
    /// Most recently used first; small enough that a linear scan beats a map.
    cache: Mutex<Vec<CachedLeaf>>,
    pub(crate) minted: AtomicU64,
}

impl std::fmt::Debug for LeafMinter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LeafMinter")
    }
}

impl LeafMinter {
    pub(crate) fn new(
        ca_key_pkcs8: &[u8],
        ca_common_name: &str,
        capacity: usize,
        provider: &CryptoProvider,
    ) -> Result<LeafMinter, String> {
        let ca_key = KeyPair::try_from(ca_key_pkcs8).map_err(|e| format!("ca key: {e}"))?;
        let issuer = Issuer::new(ca_params(ca_common_name), ca_key);
        let leaf_key =
            KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|e| format!("leaf key: {e}"))?;
        let signing_key = provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())))
            .map_err(|e| format!("leaf signing key: {e}"))?;
        Ok(LeafMinter {
            issuer,
            leaf_key,
            signing_key,
            random: provider.secure_random,
            capacity: capacity.max(1),
            cache: Mutex::new(Vec::new()),
            minted: AtomicU64::new(0),
        })
    }

    pub(crate) fn certified_key(&self, host: &str) -> Option<Arc<CertifiedKey>> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            return None;
        }
        let now = now();
        // A panic elsewhere while the lock was held leaves the cache usable.
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(i) = cache.iter().position(|c| c.host == host) {
            let entry = cache.remove(i);
            if entry.not_after - RENEW_BEFORE > now {
                let key = entry.key.clone();
                cache.insert(0, entry);
                return Some(key);
            }
        }
        let not_after = now + LEAF_LIFETIME;
        let key = self.sign(&host, now, not_after).ok()?;
        self.minted.fetch_add(1, Ordering::Relaxed);
        cache.insert(0, CachedLeaf { host, key: key.clone(), not_after });
        cache.truncate(self.capacity);
        Some(key)
    }

    fn sign(&self, host: &str, now: i64, not_after: i64) -> Result<Arc<CertifiedKey>, String> {
        // One subject alternative name, so an h2 client cannot coalesce another host's
        // requests onto this connection.
        let mut params = CertificateParams::new(vec![host.to_string()]).map_err(|e| e.to_string())?;
        if host.len() <= MAX_COMMON_NAME {
            params.distinguished_name.push(DnType::CommonName, host);
        }
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.use_authority_key_identifier_extension = true;
        params.not_before = date(now - BACKDATE)?;
        params.not_after = date(not_after)?;
        // rcgen's default serial is a hash of the subject key, which every leaf shares.
        params.serial_number = Some(random_serial(self.random)?);
        let cert = params.signed_by(&self.leaf_key, &self.issuer).map_err(|e| e.to_string())?;
        Ok(Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(cert.der().to_vec())],
            self.signing_key.clone(),
        )))
    }

    #[cfg(test)]
    pub(crate) fn cached(&self) -> usize {
        self.cache.lock().unwrap().len()
    }
}

impl ResolvesServerCert for LeafMinter {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.certified_key(hello.server_name()?)
    }
}
