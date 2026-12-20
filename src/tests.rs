//! End-to-end tests in memory: a rustls client plays the app, a rustls server plays
//! the origin, and a `Conn` sits between them.

use std::io::{Read, Write};
use std::sync::Arc;

use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::server::Acceptor;
use rustls::{
    AlertDescription, ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConfig, ServerConnection,
};

use crate::ca::LeafMinter;
use crate::engine::provider;
use crate::*;

const CN: &str = "xmitm test CA";
const HOST: &str = "origin.test";
const X25519MLKEM768: u16 = 0x11ec;
const X25519: u16 = 0x001d;

struct Ca {
    key: Vec<u8>,
    cert: Vec<u8>,
}

fn new_ca() -> Ca {
    let ca = generate_ca(CN).unwrap();
    Ca { key: ca.key_pkcs8, cert: ca.cert_der }
}

fn roots(ca: &Ca) -> Arc<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ca.cert.clone())).unwrap();
    Arc::new(roots)
}

/// The upstream verifier trusts the test CA instead of the system's roots.
fn engine(ca: &Ca) -> Engine {
    let verifier = WebPkiServerVerifier::builder_with_provider(roots(ca), Arc::new(provider())).build().unwrap();
    Engine::with_verifier(&ca.key, CN, 4, verifier).unwrap()
}

#[derive(Clone, Copy, PartialEq)]
enum Groups {
    PostQuantum,
    Classical,
}

struct AppOptions {
    groups: Groups,
    alpn: Vec<&'static [u8]>,
    trusts_ca: bool,
}

impl Default for AppOptions {
    fn default() -> Self {
        AppOptions { groups: Groups::PostQuantum, alpn: vec![b"h2", b"http/1.1"], trusts_ca: true }
    }
}

fn app_client(ca: &Ca, options: &AppOptions) -> ClientConnection {
    let mut p = provider();
    if options.groups == Groups::Classical {
        p.kx_groups.retain(|g| matches!(g.name(), NamedGroup::X25519 | NamedGroup::secp256r1));
    }
    let roots = if options.trusts_ca { roots(ca) } else { Arc::new(RootCertStore::empty()) };
    let mut config = ClientConfig::builder_with_provider(Arc::new(p))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = options.alpn.iter().map(|p| p.to_vec()).collect();
    let mut c = ClientConnection::new(Arc::new(config), ServerName::try_from(HOST).unwrap()).unwrap();
    c.set_buffer_limit(None);
    c
}

/// The real server. It accepts through an Acceptor so a test can read what the
/// engine offered it.
struct Origin {
    acceptor: Option<Acceptor>,
    conn: Option<ServerConnection>,
    config: Arc<ServerConfig>,
    offered_alpn: Vec<Vec<u8>>,
    offered_groups: Vec<NamedGroup>,
    received: Vec<u8>,
    closed_cleanly: bool,
    /// Its TLS session failed (an alert from the engine, say).
    failed: bool,
}

impl Origin {
    fn new(signing_ca: &Ca, alpn: Vec<&[u8]>) -> Origin {
        // Without secp384r1, which a rustls server would always prefer to X25519 (with a
        // HelloRetryRequest), so the group it picks shows what the engine offered first.
        let mut p = provider();
        p.kx_groups.retain(|g| g.name() != NamedGroup::secp384r1);
        let p = Arc::new(p);
        let minter = Arc::new(LeafMinter::new(&signing_ca.key, CN, 4, &p).unwrap());
        let mut config = ServerConfig::builder_with_provider(p)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(minter);
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        Origin {
            acceptor: Some(Acceptor::default()),
            conn: None,
            config: Arc::new(config),
            offered_alpn: Vec::new(),
            offered_groups: Vec::new(),
            received: Vec::new(),
            closed_cleanly: false,
            failed: false,
        }
    }

    /// TLS bytes in, TLS bytes out.
    fn exchange(&mut self, mut input: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(acceptor) = self.acceptor.as_mut() {
            while !input.is_empty() {
                if acceptor.read_tls(&mut input).unwrap() == 0 {
                    break;
                }
            }
            match acceptor.accept() {
                Ok(None) => return out,
                Ok(Some(accepted)) => {
                    let ch = accepted.client_hello();
                    self.offered_alpn = ch.alpn().map(|l| l.map(|p| p.to_vec()).collect()).unwrap_or_default();
                    self.offered_groups = ch.named_groups().map(|g| g.to_vec()).unwrap_or_default();
                    let mut conn = accepted.into_connection(self.config.clone()).map_err(|e| e.0).unwrap();
                    conn.set_buffer_limit(None);
                    self.conn = Some(conn);
                    self.acceptor = None;
                }
                Err((e, _)) => panic!("origin accept: {e}"),
            }
        }
        let conn = self.conn.as_mut().unwrap();
        loop {
            let n = if input.is_empty() { 0 } else { conn.read_tls(&mut input).unwrap() };
            if conn.process_new_packets().is_err() {
                self.failed = true;
                return out;
            }
            let mut buf = [0u8; 16384];
            loop {
                match conn.reader().read(&mut buf) {
                    Ok(0) => {
                        self.closed_cleanly = true;
                        break;
                    }
                    Ok(n) => self.received.extend_from_slice(&buf[..n]),
                    Err(_) => break,
                }
            }
            if n == 0 {
                break;
            }
        }
        while conn.wants_write() {
            conn.write_tls(&mut out).unwrap();
        }
        out
    }

    fn send(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let conn = self.conn.as_mut().unwrap();
        conn.writer().write_all(plaintext).unwrap();
        let mut out = Vec::new();
        while conn.wants_write() {
            conn.write_tls(&mut out).unwrap();
        }
        out
    }
}

struct Run {
    conn: Conn,
    app: ClientConnection,
    origin: Origin,
    app_received: Vec<u8>,
    app_error: Option<rustls::Error>,
    /// Upstream negotiation as it stood when the app got its first byte.
    upstream_group_at_first_app_byte: Option<u16>,
}

impl Run {
    fn new(engine: &Engine, app: ClientConnection, origin: Origin) -> Run {
        Run {
            conn: Conn::new(engine),
            app,
            origin,
            app_received: Vec::new(),
            app_error: None,
            upstream_group_at_first_app_byte: None,
        }
    }

    fn take_all(&mut self, to: Side) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = vec![0u8; 65536];
        loop {
            let n = self.conn.take(to, &mut buf);
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        out
    }

    /// One round in each direction; false when nothing moved.
    fn step(&mut self) -> bool {
        let mut moved = false;
        let mut from_app = Vec::new();
        while self.app.wants_write() {
            self.app.write_tls(&mut from_app).unwrap();
        }
        if !from_app.is_empty() && self.conn.state() != State::Failed {
            moved = true;
            let _ = self.conn.feed(Side::App, &from_app);
        }
        if matches!(self.conn.state(), State::Hello | State::Decide | State::Passthrough) {
            return moved;
        }
        let up = self.take_all(Side::Upstream);
        if !up.is_empty() {
            moved = true;
            let back = self.origin.exchange(&up);
            if !back.is_empty() && self.conn.state() != State::Failed {
                let _ = self.conn.feed(Side::Upstream, &back);
            }
        }
        let down = self.take_all(Side::App);
        if !down.is_empty() {
            moved = true;
            if self.upstream_group_at_first_app_byte.is_none() {
                self.upstream_group_at_first_app_byte = Some(self.conn.upstream_negotiated.group);
            }
            self.deliver_to_app(&down);
        }
        moved
    }

    fn deliver_to_app(&mut self, mut tls: &[u8]) {
        if self.app_error.is_some() {
            return;
        }
        while !tls.is_empty() {
            if self.app.read_tls(&mut tls).unwrap() == 0 {
                break;
            }
            if let Err(e) = self.app.process_new_packets() {
                self.app_error = Some(e);
                return;
            }
            let mut buf = [0u8; 16384];
            while let Ok(n) = self.app.reader().read(&mut buf) {
                if n == 0 {
                    break;
                }
                self.app_received.extend_from_slice(&buf[..n]);
            }
        }
    }

    fn settle(&mut self) {
        for _ in 0..10_000 {
            if !self.step() {
                return;
            }
        }
        panic!("did not settle");
    }

    fn events(&mut self) -> Vec<(EventKind, u64, i32, Vec<u8>)> {
        let mut out = Vec::new();
        while let Some(e) = self.conn.next_event() {
            out.push((e.kind, e.sequence, e.status, e.data.clone()));
        }
        out
    }
}

fn hello_bytes(app: &mut ClientConnection) -> Vec<u8> {
    let mut out = Vec::new();
    while app.wants_write() {
        app.write_tls(&mut out).unwrap();
    }
    out
}

#[test]
fn environment_boots() {}

#[test]
fn relays_http11_with_the_upstream_handshake_first() {
    let ca = new_ca();
    let engine = engine(&ca);
    let mut app = app_client(&ca, &AppOptions::default());
    app.writer().write_all(b"GET /x HTTP/1.1\r\nHost: origin.test\r\n\r\n").unwrap();
    let mut run = Run::new(&engine, app, Origin::new(&ca, vec![b"h2", b"http/1.1"]));

    run.step();
    assert_eq!(run.conn.state(), State::Decide);
    let hello = run.conn.hello().unwrap().clone();
    assert_eq!(hello.server_name.as_deref(), Some(HOST));
    assert!(hello.offers_post_quantum && hello.offers(b"h2") && hello.offers(b"http/1.1"));
    assert!(hello.interceptable());
    assert_eq!(run.conn.pending(Side::App), 0, "nothing answered before the decision");

    run.conn.intercept(Capture::HeadsAndBodies).unwrap();
    assert_eq!(run.conn.state(), State::Handshake);
    assert!(run.conn.pending(Side::Upstream) > 0);
    assert_eq!(run.conn.pending(Side::App), 0);
    run.settle();

    assert_eq!(run.upstream_group_at_first_app_byte, Some(X25519MLKEM768), "the app was answered only after the upstream");
    assert_eq!(run.origin.offered_alpn, vec![b"http/1.1".to_vec()], "h2 is not offered before the engine relays it");
    assert!(run.origin.offered_groups.contains(&NamedGroup::X25519MLKEM768));
    assert!(run.origin.received.starts_with(b"GET /x HTTP/1.1\r\n"));

    let back = run.origin.send(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    run.conn.feed(Side::Upstream, &back).unwrap();
    run.settle();
    assert!(run.app_received.ends_with(b"hello"));
    assert_eq!(run.app.alpn_protocol(), Some(&b"http/1.1"[..]));
    assert_eq!(run.conn.state(), State::Established);
    assert_eq!(run.conn.app_negotiated, Negotiated { group: X25519MLKEM768, version: 0x0304, alpn: 1 });
    assert_eq!(run.conn.upstream_negotiated, Negotiated { group: X25519MLKEM768, version: 0x0304, alpn: 1 });
    assert_eq!(engine.certs_minted(), 1);

    let events = run.events();
    let kinds: Vec<_> = events.iter().map(|e| (e.0, e.1)).collect();
    use EventKind::*;
    assert_eq!(kinds, vec![(RequestHead, 0), (RequestEnd, 0), (ResponseHead, 0), (ResponseBody, 0), (ResponseEnd, 0)]);
    assert_eq!(events[2].2, 200);
    assert_eq!(events[3].3, b"hello");
}

#[test]
fn a_classical_app_gets_a_classical_upstream() {
    let ca = new_ca();
    let engine = engine(&ca);
    let app = app_client(&ca, &AppOptions { groups: Groups::Classical, ..Default::default() });
    let mut run = Run::new(&engine, app, Origin::new(&ca, vec![b"http/1.1"]));
    run.step();
    assert!(!run.conn.hello().unwrap().offers_post_quantum);
    run.conn.intercept(Capture::None).unwrap();
    run.settle();
    assert_eq!(run.conn.state(), State::Established);
    assert!(!run.origin.offered_groups.contains(&NamedGroup::X25519MLKEM768));
    assert_eq!(run.conn.upstream_negotiated.group, X25519);
    assert_eq!(run.conn.app_negotiated.group, X25519);
}

#[test]
fn an_app_that_sent_an_x25519_share_is_not_asked_to_retry() {
    let ca = new_ca();
    let engine = engine(&ca);
    let mut p = provider();
    p.kx_groups.retain(|g| g.name() != NamedGroup::X25519MLKEM768);
    // X25519 first, so its only key share is X25519; secp384r1 is offered as well.
    let mut config = ClientConfig::builder_with_provider(Arc::new(p))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots(&ca))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let app = ClientConnection::new(Arc::new(config), ServerName::try_from(HOST).unwrap()).unwrap();
    let mut run = Run::new(&engine, app, Origin::new(&ca, vec![b"http/1.1"]));
    run.step();
    run.conn.intercept(Capture::None).unwrap();
    run.settle();
    assert_eq!(run.conn.app_negotiated.group, X25519);
    assert_eq!(run.app.handshake_kind(), Some(rustls::HandshakeKind::Full));
}

#[test]
fn an_app_that_offers_only_secp384r1_is_served() {
    let ca = new_ca();
    let engine = engine(&ca);
    let mut p = provider();
    p.kx_groups.retain(|g| g.name() == NamedGroup::secp384r1);
    let config = ClientConfig::builder_with_provider(Arc::new(p))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots(&ca))
        .with_no_client_auth();
    let app = ClientConnection::new(Arc::new(config), ServerName::try_from(HOST).unwrap()).unwrap();
    let mut run = Run::new(&engine, app, Origin::new(&ca, vec![b"http/1.1"]));
    run.step();
    assert!(run.conn.hello().unwrap().needs_secp384r1);
    run.conn.intercept(Capture::None).unwrap();
    run.settle();
    assert_eq!(run.conn.state(), State::Established);
    assert_eq!(run.conn.app_negotiated.group, 0x0018);
}

#[test]
fn no_alpn_from_the_app_means_none_upstream() {
    let ca = new_ca();
    let engine = engine(&ca);
    let app = app_client(&ca, &AppOptions { alpn: vec![], ..Default::default() });
    let mut run = Run::new(&engine, app, Origin::new(&ca, vec![b"http/1.1"]));
    run.step();
    run.conn.intercept(Capture::None).unwrap();
    run.settle();
    assert_eq!(run.conn.state(), State::Established);
    assert!(run.origin.offered_alpn.is_empty());
    assert_eq!(run.app.alpn_protocol(), None);
}

#[test]
fn an_h2_only_hello_is_passed_through_unchanged() {
    let ca = new_ca();
    let engine = engine(&ca);
    let mut app = app_client(&ca, &AppOptions { alpn: vec![b"h2"], ..Default::default() });
    let hello = hello_bytes(&mut app);
    let mut conn = Conn::new(&engine);
    // Split, so the ClientHello arrives in two reads.
    conn.feed(Side::App, &hello[..100]).unwrap();
    assert_eq!(conn.state(), State::Hello);
    conn.feed(Side::App, &hello[100..]).unwrap();
    assert_eq!(conn.state(), State::Decide);
    assert!(!conn.hello().unwrap().interceptable());
    assert_eq!(conn.intercept(Capture::None), Err(ErrorKind::Usage));
    assert_eq!(conn.state(), State::Decide, "a refused intercept leaves the connection alone");
    conn.passthrough().unwrap();
    assert_eq!(conn.state(), State::Passthrough);
    let mut out = vec![0u8; hello.len() + 10];
    let n = conn.take(Side::Upstream, &mut out);
    assert_eq!(&out[..n], &hello[..]);
    assert_eq!(engine.certs_minted(), 0);
}

#[test]
fn bytes_that_are_not_tls_pass_through() {
    let ca = new_ca();
    let engine = engine(&ca);
    let mut conn = Conn::new(&engine);
    let request = b"GET / HTTP/1.1\r\nHost: plain\r\n\r\n";
    conn.feed(Side::App, request).unwrap();
    assert_eq!(conn.state(), State::Passthrough);
    let mut out = [0u8; 64];
    let n = conn.take(Side::Upstream, &mut out);
    assert_eq!(&out[..n], request);
    assert!(conn.feed(Side::App, b"more").is_err(), "after a passthrough the caller relays");
}

#[test]
fn an_upstream_that_fails_verification_fails_the_app_handshake() {
    let ca = new_ca();
    let impostor = new_ca();
    let engine = engine(&ca);
    let app = app_client(&ca, &AppOptions::default());
    let mut run = Run::new(&engine, app, Origin::new(&impostor, vec![b"http/1.1"]));
    run.step();
    run.conn.intercept(Capture::Heads).unwrap();
    run.settle();
    assert_eq!(run.conn.state(), State::Failed);
    assert_eq!(run.conn.error().0, ErrorKind::UpstreamCertificate);
    assert!(run.origin.failed, "the origin heard the engine's alert");
    assert!(matches!(run.app_error, Some(rustls::Error::AlertReceived(AlertDescription::HandshakeFailure))));
    assert_eq!(engine.certs_minted(), 0, "no certificate was forged for a host that failed");
    assert!(run.conn.should_close(Side::App) && run.conn.should_close(Side::Upstream));
}

#[test]
fn an_app_that_rejects_the_certificate_is_reported_as_pinning() {
    let ca = new_ca();
    let engine = engine(&ca);
    let app = app_client(&ca, &AppOptions { trusts_ca: false, ..Default::default() });
    let mut run = Run::new(&engine, app, Origin::new(&ca, vec![b"http/1.1"]));
    run.step();
    run.conn.intercept(Capture::Heads).unwrap();
    run.settle();
    assert_eq!(run.conn.state(), State::Failed);
    assert_eq!(run.conn.error().0, ErrorKind::AppTls);
    assert_eq!(run.conn.pinning, Pinning::Alert);
}

#[test]
fn an_app_that_closes_after_the_certificate_is_reported_as_pinning() {
    let ca = new_ca();
    let engine = engine(&ca);
    let mut app = app_client(&ca, &AppOptions::default());
    let mut conn = Conn::new(&engine);
    let mut origin = Origin::new(&ca, vec![b"http/1.1"]);
    conn.feed(Side::App, &hello_bytes(&mut app)).unwrap();
    conn.intercept(Capture::None).unwrap();
    // Upstream handshake only; the app's answer is taken but never delivered.
    let mut buf = vec![0u8; 65536];
    for _ in 0..10 {
        let n = conn.take(Side::Upstream, &mut buf);
        if n == 0 {
            break;
        }
        let back = origin.exchange(&buf[..n]);
        conn.feed(Side::Upstream, &back).unwrap();
    }
    assert!(conn.pending(Side::App) > 0);
    conn.eof(Side::App);
    assert_eq!(conn.pinning, Pinning::ClosedInHandshake);
    assert_eq!(conn.error().0, ErrorKind::AppClosed);
}

#[test]
fn an_app_that_closes_before_its_hello_is_answered_is_not_pinning() {
    let ca = new_ca();
    let engine = engine(&ca);
    let mut app = app_client(&ca, &AppOptions::default());
    let mut conn = Conn::new(&engine);
    conn.feed(Side::App, &hello_bytes(&mut app)).unwrap();
    conn.intercept(Capture::None).unwrap();
    conn.eof(Side::App);
    assert_eq!(conn.pinning, Pinning::None);
    assert_eq!(conn.error().0, ErrorKind::AppClosed);
}

#[test]
fn an_app_that_closes_without_sending_is_reported_weakly() {
    let ca = new_ca();
    let engine = engine(&ca);
    let app = app_client(&ca, &AppOptions::default());
    let mut run = Run::new(&engine, app, Origin::new(&ca, vec![b"http/1.1"]));
    run.step();
    run.conn.intercept(Capture::None).unwrap();
    run.settle();
    assert_eq!(run.conn.state(), State::Established);
    run.conn.eof(Side::App);
    assert_eq!(run.conn.pinning, Pinning::ClosedWithoutData);
    assert_eq!(run.conn.state(), State::Established);
    run.take_all(Side::Upstream);
    assert!(run.conn.should_close(Side::Upstream));
}

#[test]
fn an_upstream_that_closes_during_its_handshake_fails_the_app() {
    let ca = new_ca();
    let engine = engine(&ca);
    let mut app = app_client(&ca, &AppOptions::default());
    let mut conn = Conn::new(&engine);
    conn.feed(Side::App, &hello_bytes(&mut app)).unwrap();
    conn.intercept(Capture::None).unwrap();
    let mut buf = vec![0u8; 65536];
    conn.take(Side::Upstream, &mut buf);
    conn.eof(Side::Upstream);
    assert_eq!(conn.error().0, ErrorKind::UpstreamClosed);
    let n = conn.take(Side::App, &mut buf);
    assert_eq!(&buf[..n], &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 40]);
}

#[test]
fn a_large_upload_arrives_whole_before_close_notify() {
    let ca = new_ca();
    let engine = engine(&ca);
    let mut app = app_client(&ca, &AppOptions::default());
    let body = vec![b'x'; 1024 * 1024];
    let head = format!("POST /up HTTP/1.1\r\nHost: origin.test\r\nContent-Length: {}\r\n\r\n", body.len());
    app.writer().write_all(head.as_bytes()).unwrap();
    app.writer().write_all(&body).unwrap();
    let mut run = Run::new(&engine, app, Origin::new(&ca, vec![b"http/1.1"]));
    run.step();
    run.conn.intercept(Capture::HeadsAndBodies).unwrap();
    run.settle();
    assert_eq!(run.origin.received.len(), head.len() + body.len());
    run.conn.eof(Side::App);
    run.settle();
    assert!(run.origin.closed_cleanly, "close_notify came after the last byte");
    assert!(run.conn.should_close(Side::Upstream));
    let captured: usize = run
        .events()
        .iter()
        .filter(|e| e.0 == EventKind::RequestBody)
        .map(|e| e.3.len())
        .sum();
    assert_eq!(captured, body.len());
    assert!(run.conn.plaintext_up as usize >= body.len());
}

#[test]
fn a_streamed_download_reaches_the_app_and_ends_with_the_upstream() {
    let ca = new_ca();
    let engine = engine(&ca);
    let mut app = app_client(&ca, &AppOptions::default());
    app.writer().write_all(b"GET /big HTTP/1.1\r\nHost: origin.test\r\n\r\n").unwrap();
    let mut run = Run::new(&engine, app, Origin::new(&ca, vec![b"http/1.1"]));
    run.step();
    run.conn.intercept(Capture::Heads).unwrap();
    run.settle();
    let mut sent = 0;
    let back = run.origin.send(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n");
    run.conn.feed(Side::Upstream, &back).unwrap();
    for _ in 0..64 {
        let back = run.origin.send(&[b'y'; 32 * 1024]);
        sent += 32 * 1024;
        run.conn.feed(Side::Upstream, &back).unwrap();
        run.settle();
    }
    run.conn.eof(Side::Upstream);
    run.settle();
    let head_len = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".len();
    assert_eq!(run.app_received.len(), head_len + sent);
    assert!(run.conn.should_close(Side::App));
    let kinds: Vec<_> = run.events().iter().map(|e| e.0).collect();
    assert_eq!(kinds.last(), Some(&EventKind::ResponseEnd));
}

/// The serial number of a DER certificate: Certificate → TBSCertificate → [0] version → serial.
fn serial(cert: &[u8]) -> Vec<u8> {
    fn header(d: &[u8], i: usize) -> (usize, usize) {
        let first = d[i + 1] as usize;
        if first < 0x80 {
            (i + 2, first)
        } else {
            let n = first & 0x7f;
            let len = d[i + 2..i + 2 + n].iter().fold(0usize, |a, b| (a << 8) | *b as usize);
            (i + 2 + n, len)
        }
    }
    let (tbs, _) = header(cert, 0);
    let (mut i, _) = header(cert, tbs);
    if cert[i] == 0xa0 {
        let (start, len) = header(cert, i);
        i = start + len;
    }
    let (start, len) = header(cert, i);
    cert[start..start + len].to_vec()
}

#[test]
fn leaves_are_cached_per_host_and_serials_are_unique() {
    let ca = new_ca();
    let p = provider();
    let minter = LeafMinter::new(&ca.key, CN, 2, &p).unwrap();
    let a = minter.certified_key("Example.com").unwrap();
    let b = minter.certified_key("example.com.").unwrap();
    assert!(Arc::ptr_eq(&a, &b));
    let c = minter.certified_key("other.example").unwrap();
    assert_ne!(serial(a.cert[0].as_ref()), serial(c.cert[0].as_ref()));
    assert_eq!(serial(a.cert[0].as_ref()).len(), 16);
    minter.certified_key("third.example").unwrap();
    assert_eq!(minter.cached(), 2);
    assert_eq!(minter.minted.load(std::sync::atomic::Ordering::Relaxed), 3);
    assert!(minter.certified_key("").is_none());
}

#[test]
fn the_ca_subject_is_its_common_name() {
    let ca = new_ca();
    let name = CN.as_bytes();
    assert!(ca.cert.windows(name.len()).any(|w| w == name));
    assert!(generate_ca("").is_err());
    assert!(generate_ca(&"n".repeat(65)).is_err());
}

#[test]
fn the_c_interface_round_trips_and_contains_panics() {
    use crate::ffi::*;
    use std::ffi::CString;
    let name = CString::new("xmitm ffi CA").unwrap();
    let (mut key, mut cert) = (vec![0u8; 4096], vec![0u8; 4096]);
    let (mut key_len, mut cert_len) = (0usize, 0usize);
    let rc = unsafe {
        xmitm_ca_generate(name.as_ptr(), key.as_mut_ptr(), key.len(), &mut key_len, cert.as_mut_ptr(), cert.len(), &mut cert_len)
    };
    assert_eq!(rc, 0);
    let small = unsafe {
        xmitm_ca_generate(name.as_ptr(), key.as_mut_ptr(), 8, &mut key_len, cert.as_mut_ptr(), cert.len(), &mut cert_len)
    };
    assert_eq!(small, -2);

    let engine = unsafe { xmitm_engine_new(key.as_ptr(), key_len, name.as_ptr(), 16) };
    assert!(!engine.is_null(), "the platform verifier builds on this host");
    let conn = unsafe { xmitm_conn_new(engine) };
    // Connections outlive the engine handle.
    unsafe { xmitm_engine_free(engine) };
    let request = b"GET / HTTP/1.1\r\n\r\n";
    assert_eq!(unsafe { xmitm_conn_feed(conn, 0, request.as_ptr(), request.len()) }, 0);
    assert_eq!(unsafe { xmitm_conn_state(conn) }, State::Passthrough as u8);
    let mut out = [0u8; 64];
    let n = unsafe { xmitm_conn_take(conn, 1, out.as_mut_ptr(), out.len()) };
    assert_eq!(&out[..n], request);
    assert_eq!(unsafe { xmitm_conn_feed(conn, 9, request.as_ptr(), request.len()) }, -1, "unknown side");

    assert_eq!(guard_for_tests(7, || -> i32 { panic!("boom") }), 7);
    let survived = unsafe { with_conn_for_tests(conn, 3, |_| -> i32 { panic!("inside a connection") }) };
    assert_eq!(survived, 3);
    assert_eq!(unsafe { xmitm_conn_state(conn) }, State::Failed as u8);
    let mut message = [0 as std::ffi::c_char; 128];
    let kind = unsafe { xmitm_conn_error(conn, message.as_mut_ptr(), message.len()) };
    assert_eq!(kind, ErrorKind::Internal as u8);
    let text = unsafe { std::ffi::CStr::from_ptr(message.as_ptr()) }.to_str().unwrap();
    assert_eq!(text, "panic: inside a connection");
    assert_eq!(unsafe { xmitm_conn_should_close(conn, 0) }, 1);
    unsafe { xmitm_conn_free(conn) };

    let (mut now, mut peak) = (0u64, 0u64);
    unsafe { xmitm_heap_stats(&mut now, &mut peak) };
    assert!(peak >= now && now > 0);
}

/// The header's constants match the values the Rust side uses.
#[test]
fn the_header_matches_the_enums() {
    let header = include_str!("../include/xmitm.h");
    let define = |name: &str| -> u64 {
        let line = header
            .lines()
            .find(|l| l.split_whitespace().nth(1) == Some(name) && l.starts_with("#define"))
            .unwrap_or_else(|| panic!("{name} missing"));
        line.split_whitespace().nth(2).unwrap().parse().unwrap()
    };
    let states = [
        ("HELLO", State::Hello), ("DECIDE", State::Decide), ("HANDSHAKE", State::Handshake),
        ("ESTABLISHED", State::Established), ("PASSTHROUGH", State::Passthrough), ("FAILED", State::Failed),
    ];
    for (name, state) in states {
        assert_eq!(define(&format!("XMITM_STATE_{name}")), state as u64);
    }
    let errors = [
        ("NONE", ErrorKind::None), ("APP_TLS", ErrorKind::AppTls), ("UPSTREAM_TLS", ErrorKind::UpstreamTls),
        ("UPSTREAM_CERTIFICATE", ErrorKind::UpstreamCertificate), ("UPSTREAM_CLOSED", ErrorKind::UpstreamClosed),
        ("APP_CLOSED", ErrorKind::AppClosed), ("USAGE", ErrorKind::Usage), ("INTERNAL", ErrorKind::Internal),
    ];
    for (name, kind) in errors {
        assert_eq!(define(&format!("XMITM_ERROR_{name}")), kind as u64);
    }
    let pinning = [
        ("NONE", Pinning::None), ("ALERT", Pinning::Alert), ("CLOSED_IN_HANDSHAKE", Pinning::ClosedInHandshake),
        ("CLOSED_WITHOUT_DATA", Pinning::ClosedWithoutData),
    ];
    for (name, p) in pinning {
        assert_eq!(define(&format!("XMITM_PINNING_{name}")), p as u64);
    }
    let events = [
        ("REQUEST_HEAD", EventKind::RequestHead), ("REQUEST_BODY", EventKind::RequestBody),
        ("REQUEST_END", EventKind::RequestEnd), ("RESPONSE_HEAD", EventKind::ResponseHead),
        ("RESPONSE_BODY", EventKind::ResponseBody), ("RESPONSE_END", EventKind::ResponseEnd),
        ("UPGRADED", EventKind::Upgraded),
    ];
    for (name, kind) in events {
        assert_eq!(define(&format!("XMITM_EVENT_{name}")), kind as u64);
    }
    assert_eq!(define("XMITM_CAPTURE_NONE"), Capture::None as u64);
    assert_eq!(define("XMITM_CAPTURE_HEADS"), Capture::Heads as u64);
    assert_eq!(define("XMITM_CAPTURE_HEADS_AND_BODIES"), Capture::HeadsAndBodies as u64);
    assert_eq!(define("XMITM_SIDE_APP"), Side::App as u64);
    assert_eq!(define("XMITM_SIDE_UPSTREAM"), Side::Upstream as u64);
}
