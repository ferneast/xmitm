//! What every connection shares: the leaf minter and the prebuilt TLS configurations.

use std::cell::Cell;
use std::sync::Arc;

use rustls::client::danger::ServerCertVerifier;
use rustls::client::{ClientSessionMemoryCache, ResolvesClientCert, Resumption};
use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::server::NoServerSessionStorage;
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, NamedGroup, ServerConfig, SignatureScheme};

use crate::ca::{self, GeneratedCa, LeafMinter};

pub(crate) const ALPN_HTTP11: &[u8] = b"http/1.1";
pub(crate) const ALPN_H2: &[u8] = b"h2";
/// The application protocols the engine relays itself, as offered in ALPN.
pub(crate) const RELAYED_HTTP11: &[&[u8]] = &[ALPN_HTTP11];
/// The same when the caller relays HTTP/2 ([`crate::Conn::into_sessions`]).
pub(crate) const RELAYED_WITH_H2: &[&[u8]] = &[ALPN_H2, ALPN_HTTP11];

thread_local! {
    /// Set when an upstream asks for a client certificate while this thread processes its
    /// handshake: a connection clears it before handing rustls the upstream's bytes and
    /// reads it after. rustls tells the resolver nothing about the connection.
    pub(crate) static CERTIFICATE_REQUESTED: Cell<bool> = const { Cell::new(false) };
}

/// Sends no client certificate, as `with_no_client_auth` does, and notes the request.
#[derive(Debug)]
struct NoClientCertificate;

impl ResolvesClientCert for NoClientCertificate {
    fn resolve(&self, _root_hint_subjects: &[&[u8]], _sigschemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        CERTIFICATE_REQUESTED.with(|flag| flag.set(true));
        None
    }

    fn has_certs(&self) -> bool {
        false
    }
}

pub(crate) struct Shared {
    pub(crate) minter: Arc<LeafMinter>,
    /// The app side once the upstream negotiated HTTP/1.1 (or no ALPN at all), without
    /// secp384r1. A rustls server ranks secp384r1 above X25519 whatever the configured
    /// order, so a client that offers both but sends its key share for X25519 alone (iOS
    /// before 26) would get a HelloRetryRequest on every connection.
    pub(crate) server_http11: Arc<ServerConfig>,
    /// The same with secp384r1, for a client that offers none of the other groups.
    pub(crate) server_http11_secp384r1: Arc<ServerConfig>,
    /// The app side once the upstream negotiated h2, without and with secp384r1.
    pub(crate) server_h2: Arc<ServerConfig>,
    pub(crate) server_h2_secp384r1: Arc<ServerConfig>,
    /// The upstream side when the app offered X25519MLKEM768.
    pub(crate) client_post_quantum: Arc<ClientConfig>,
    /// The upstream side when it did not: classical groups only, so the proxy's
    /// ClientHello is no larger than the app's own would have been.
    pub(crate) client_classical: Arc<ClientConfig>,
}

/// Thread-safe; connections keep what they need alive, so it may be dropped while
/// connections created from it are still open.
pub struct Engine {
    pub(crate) shared: Arc<Shared>,
}

/// aws-lc-rs with its key exchange groups in the order browsers and iOS 26 offer them.
pub(crate) fn provider() -> CryptoProvider {
    let mut provider = aws_lc_rs::default_provider();
    let order = [NamedGroup::X25519MLKEM768, NamedGroup::X25519, NamedGroup::secp256r1, NamedGroup::secp384r1];
    provider.kx_groups = order
        .iter()
        .filter_map(|name| aws_lc_rs::ALL_KX_GROUPS.iter().copied().find(|g| g.name() == *name))
        .collect();
    provider
}

pub fn generate_ca(common_name: &str) -> Result<GeneratedCa, String> {
    ca::generate_ca(common_name, &provider())
}

impl Engine {
    /// For a connection whose app offered nothing itself: plain HTTP a rule sends to a TLS
    /// server.
    pub(crate) fn client_config(&self) -> Arc<ClientConfig> {
        self.shared.client_post_quantum.clone()
    }

    /// Verifies upstream certificates with the operating system's trust store, so the
    /// result matches what the app itself would conclude, enterprise roots included.
    pub fn new(ca_key_pkcs8: &[u8], ca_common_name: &str, cache_capacity: usize) -> Result<Engine, String> {
        let provider = Arc::new(provider());
        let verifier = rustls_platform_verifier::Verifier::new(provider.clone())
            .map_err(|e| format!("platform verifier: {e}"))?;
        Self::build(ca_key_pkcs8, ca_common_name, cache_capacity, provider, Arc::new(verifier))
    }

    pub fn with_verifier(
        ca_key_pkcs8: &[u8],
        ca_common_name: &str,
        cache_capacity: usize,
        verifier: Arc<dyn ServerCertVerifier>,
    ) -> Result<Engine, String> {
        Self::build(ca_key_pkcs8, ca_common_name, cache_capacity, Arc::new(provider()), verifier)
    }

    fn build(
        ca_key_pkcs8: &[u8],
        ca_common_name: &str,
        cache_capacity: usize,
        provider: Arc<CryptoProvider>,
        verifier: Arc<dyn ServerCertVerifier>,
    ) -> Result<Engine, String> {
        let minter = Arc::new(LeafMinter::new(ca_key_pkcs8, ca_common_name, cache_capacity, &provider)?);

        let without_secp384r1 = Arc::new(CryptoProvider {
            kx_groups: provider.kx_groups.iter().copied().filter(|g| g.name() != NamedGroup::secp384r1).collect(),
            ..(*provider).clone()
        });
        let server = server_config(without_secp384r1.clone(), minter.clone(), ALPN_HTTP11)?;
        let server_secp384r1 = server_config(provider.clone(), minter.clone(), ALPN_HTTP11)?;
        let server_h2 = server_config(without_secp384r1, minter.clone(), ALPN_H2)?;
        let server_h2_secp384r1 = server_config(provider.clone(), minter.clone(), ALPN_H2)?;

        let sessions = Arc::new(ClientSessionMemoryCache::new(32));
        let post_quantum = client_config(provider.clone(), verifier.clone(), sessions.clone())?;
        let classical_groups =
            provider.kx_groups.iter().copied().filter(|g| g.name() != NamedGroup::X25519MLKEM768).collect();
        let classical = Arc::new(CryptoProvider { kx_groups: classical_groups, ..(*provider).clone() });
        let classical = client_config(classical, verifier, sessions)?;

        Ok(Engine {
            shared: Arc::new(Shared {
                minter,
                server_http11: Arc::new(server),
                server_http11_secp384r1: Arc::new(server_secp384r1),
                server_h2: Arc::new(server_h2),
                server_h2_secp384r1: Arc::new(server_h2_secp384r1),
                client_post_quantum: Arc::new(post_quantum),
                client_classical: Arc::new(classical),
            }),
        })
    }

    /// Leaf certificates signed so far (cache misses).
    pub fn certs_minted(&self) -> u64 {
        self.shared.minter.minted.load(std::sync::atomic::Ordering::Relaxed)
    }
}

fn server_config(provider: Arc<CryptoProvider>, minter: Arc<LeafMinter>, alpn: &[u8]) -> Result<ServerConfig, String> {
    let mut server = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_cert_resolver(minter);
    server.alpn_protocols = vec![alpn.to_vec()];
    // Every app connection gets a full handshake, so each one shows up and is decided
    // on its own.
    server.session_storage = Arc::new(NoServerSessionStorage {});
    server.send_tls13_tickets = 0;
    Ok(server)
}

fn client_config(
    provider: Arc<CryptoProvider>,
    verifier: Arc<dyn ServerCertVerifier>,
    sessions: Arc<ClientSessionMemoryCache>,
) -> Result<ClientConfig, String> {
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_cert_resolver(Arc::new(NoClientCertificate));
    config.resumption = Resumption::store(sessions);
    Ok(config)
}
