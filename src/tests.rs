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

pub(crate) const CN: &str = "xmitm test CA";
pub(crate) const HOST: &str = "origin.test";
const X25519MLKEM768: u16 = 0x11ec;
const X25519: u16 = 0x001d;

pub(crate) struct Ca {
    pub(crate) key: Vec<u8>,
    pub(crate) cert: Vec<u8>,
}

pub(crate) fn new_ca() -> Ca {
    let ca = generate_ca(CN).unwrap();
    Ca { key: ca.key_pkcs8, cert: ca.cert_der }
}

pub(crate) fn roots(ca: &Ca) -> Arc<RootCertStore> {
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
pub(crate) enum Groups {
    PostQuantum,
    Classical,
}

pub(crate) struct AppOptions {
    pub(crate) groups: Groups,
    pub(crate) alpn: Vec<&'static [u8]>,
    pub(crate) trusts_ca: bool,
}

impl Default for AppOptions {
    fn default() -> Self {
        AppOptions { groups: Groups::PostQuantum, alpn: vec![b"h2", b"http/1.1"], trusts_ca: true }
    }
}

pub(crate) fn app_client(ca: &Ca, options: &AppOptions) -> ClientConnection {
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

fn read_plaintext(reader: &mut dyn Read) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 16384];
    while let Ok(n) = reader.read(&mut buf) {
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    out
}

fn tls_out(conn: &mut rustls::Connection) -> Vec<u8> {
    let mut out = Vec::new();
    while conn.wants_write() {
        conn.write_tls(&mut out).unwrap();
    }
    out
}

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const H2_EMPTY_SETTINGS: &[u8] = b"\x00\x00\x00\x04\x00\x00\x00\x00\x00";

#[test]
fn an_h2_upstream_hands_both_sessions_over_after_the_handshakes() {
    let ca = new_ca();
    let engine = engine(&ca);
    let mut app = app_client(&ca, &AppOptions::default());
    // Written before the handshake, it leaves with the app's Finished.
    app.writer().write_all(H2_PREFACE).unwrap();
    let mut run = Run::new(&engine, app, Origin::new(&ca, vec![b"h2", b"http/1.1"]));

    run.step();
    assert!(run.conn.hello().unwrap().interceptable_with(true));
    assert_eq!(run.conn.awaiting(), Some(Side::App));
    run.conn.intercept_with(Capture::HeadsAndBodies, true).unwrap();
    assert_eq!(run.conn.awaiting(), Some(Side::Upstream));
    run.settle();

    assert_eq!(run.origin.offered_alpn, vec![b"h2".to_vec(), b"http/1.1".to_vec()], "the app's order");
    assert_eq!(run.app.alpn_protocol(), Some(&b"h2"[..]), "the app gets what the upstream chose");
    assert_eq!(run.conn.state(), State::Established);
    assert!(run.conn.is_h2());
    assert_eq!(run.conn.awaiting(), None);
    assert!(run.origin.received.is_empty(), "the connection relays no h2 plaintext itself");
    let settings = run.origin.send(H2_EMPTY_SETTINGS);
    run.conn.feed(Side::Upstream, &settings).unwrap();
    assert_eq!(run.conn.pending(Side::App), 0);
    assert!(run.events().is_empty());

    let Run { conn, mut app, mut origin, .. } = run;
    let Ok(sessions) = Box::new(conn).into_sessions() else { panic!("not handed over") };
    let Sessions { app: session_app, upstream: session_upstream, app_received, upstream_received, to_app, to_upstream, app_negotiated, upstream_negotiated, .. } = *sessions;
    assert!(to_app.is_empty() && to_upstream.is_empty(), "the caller took everything");
    assert_eq!((app_negotiated.alpn, upstream_negotiated.alpn), (2, 2));
    assert_eq!(app_negotiated.group, X25519MLKEM768);

    // What each side sent may sit in its session already or in what was kept: read
    // the one, then feed the other.
    let mut session_app = rustls::Connection::Server(session_app);
    let mut from_app = read_plaintext(&mut session_app.reader());
    let mut rest = &app_received[..];
    while !rest.is_empty() {
        session_app.read_tls(&mut rest).unwrap();
        session_app.process_new_packets().unwrap();
    }
    from_app.extend(read_plaintext(&mut session_app.reader()));
    assert_eq!(from_app, H2_PREFACE);

    let mut session_upstream = rustls::Connection::Client(session_upstream);
    let mut from_origin = read_plaintext(&mut session_upstream.reader());
    let mut rest = &upstream_received[..];
    while !rest.is_empty() {
        session_upstream.read_tls(&mut rest).unwrap();
        session_upstream.process_new_packets().unwrap();
    }
    from_origin.extend(read_plaintext(&mut session_upstream.reader()));
    assert_eq!(from_origin, H2_EMPTY_SETTINGS);

    // Both sessions go on talking to their peers.
    session_app.writer().write_all(b"to the app").unwrap();
    let tls = tls_out(&mut session_app);
    let mut rest = &tls[..];
    while !rest.is_empty() {
        app.read_tls(&mut rest).unwrap();
        app.process_new_packets().unwrap();
    }
    assert_eq!(read_plaintext(&mut app.reader()), b"to the app");
    session_upstream.writer().write_all(b"to the origin").unwrap();
    let tls = tls_out(&mut session_upstream);
    origin.exchange(&tls);
    assert_eq!(origin.received, b"to the origin");
}

#[test]
fn an_upstream_without_h2_is_relayed_here_as_http11() {
    let ca = new_ca();
    let engine = engine(&ca);
    let mut app = app_client(&ca, &AppOptions::default());
    app.writer().write_all(b"GET / HTTP/1.1\r\nHost: origin.test\r\n\r\n").unwrap();
    let mut run = Run::new(&engine, app, Origin::new(&ca, vec![b"http/1.1"]));
    run.step();
    run.conn.intercept_with(Capture::None, true).unwrap();
    run.settle();
    assert_eq!(run.origin.offered_alpn, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    assert_eq!(run.app.alpn_protocol(), Some(&b"http/1.1"[..]));
    assert!(!run.conn.is_h2());
    assert!(run.origin.received.starts_with(b"GET / HTTP/1.1\r\n"), "relayed by the connection");
    assert!(Box::new(run.conn).into_sessions().is_err());
}

#[test]
fn an_http11_connection_is_handed_over_when_the_caller_relays_it() {
    let ca = new_ca();
    let engine = engine(&ca);
    let request = b"GET / HTTP/1.1\r\nHost: origin.test\r\n\r\n";
    let mut app = app_client(&ca, &AppOptions::default());
    app.writer().write_all(request).unwrap();
    let mut run = Run::new(&engine, app, Origin::new(&ca, vec![b"http/1.1"]));
    run.step();
    run.conn.hand_over();
    run.conn.intercept_with(Capture::HeadsAndBodies, true).unwrap();
    run.settle();
    assert_eq!(run.conn.state(), State::Established);
    assert!(run.conn.hands_over() && !run.conn.is_h2());
    assert!(run.origin.received.is_empty(), "the connection relays no plaintext itself");
    assert!(run.events().is_empty());
    let Ok(sessions) = Box::new(run.conn).into_sessions() else { panic!("not handed over") };
    let Sessions { h2, app, app_received, .. } = *sessions;
    assert!(!h2);
    let mut app = rustls::Connection::Server(app);
    let mut from_app = read_plaintext(&mut app.reader());
    let mut rest = &app_received[..];
    while !rest.is_empty() {
        app.read_tls(&mut rest).unwrap();
        app.process_new_packets().unwrap();
    }
    from_app.extend(read_plaintext(&mut app.reader()));
    assert_eq!(from_app, request);
}

#[test]
fn an_h2_only_hello_is_interceptable_when_h2_is_relayed() {
    let ca = new_ca();
    let engine = engine(&ca);
    let mut app = app_client(&ca, &AppOptions { alpn: vec![b"h2"], ..Default::default() });
    app.writer().write_all(H2_PREFACE).unwrap();
    let mut run = Run::new(&engine, app, Origin::new(&ca, vec![b"h2"]));
    run.step();
    assert!(!run.conn.hello().unwrap().interceptable());
    assert!(run.conn.hello().unwrap().interceptable_with(true));
    run.conn.intercept_with(Capture::None, true).unwrap();
    run.settle();
    assert_eq!(run.origin.offered_alpn, vec![b"h2".to_vec()]);
    assert_eq!(run.app.alpn_protocol(), Some(&b"h2"[..]));
    assert!(Box::new(run.conn).into_sessions().is_ok());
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
    assert_eq!(conn.unreadable_hello(), None, "the caller asked for this passthrough");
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
    assert!(conn.unreadable_hello().is_some());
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

// DER object identifiers, tag and length included.
const OID_P256: &[u8] = b"\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07";
const OID_P384: &[u8] = b"\x06\x05\x2b\x81\x04\x00\x22";
const OID_ECDSA_SHA256: &[u8] = b"\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02";
const OID_ECDSA_SHA384: &[u8] = b"\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x03";

fn count(der: &[u8], oid: &[u8]) -> usize {
    der.windows(oid.len()).filter(|w| *w == oid).count()
}

/// A CA as versions up to 0.4.0 made it.
fn p256_ca() -> Ca {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = crate::ca::ca_params(CN).self_signed(&key).unwrap();
    Ca { key: key.serialize_der(), cert: cert.der().to_vec() }
}

#[test]
fn a_new_ca_is_p384_and_signs_p256_leaves() {
    let ca = new_ca();
    assert_eq!((count(&ca.cert, OID_P384), count(&ca.cert, OID_P256)), (1, 0));
    // Named twice: inside the signed part and beside the signature.
    assert_eq!((count(&ca.cert, OID_ECDSA_SHA384), count(&ca.cert, OID_ECDSA_SHA256)), (2, 0));

    let leaf = LeafMinter::new(&ca.key, CN, 1, &provider()).unwrap().certified_key(HOST).unwrap();
    let leaf = leaf.cert[0].as_ref();
    assert_eq!((count(leaf, OID_P256), count(leaf, OID_P384)), (1, 0));
    assert_eq!((count(leaf, OID_ECDSA_SHA384), count(leaf, OID_ECDSA_SHA256)), (2, 0));
}

#[test]
fn a_p256_ca_from_an_earlier_version_still_serves() {
    let ca = p256_ca();
    assert_eq!((count(&ca.cert, OID_P256), count(&ca.cert, OID_ECDSA_SHA256)), (1, 2));
    let engine = engine(&ca);
    let mut app = app_client(&ca, &AppOptions::default());
    app.writer().write_all(b"GET /old HTTP/1.1\r\nHost: origin.test\r\n\r\n").unwrap();
    let mut run = Run::new(&engine, app, Origin::new(&ca, vec![b"http/1.1"]));
    run.step();
    run.conn.intercept(Capture::HeadsAndBodies).unwrap();
    run.settle();
    assert_eq!(run.app_error, None);
    assert!(run.origin.received.starts_with(b"GET /old HTTP/1.1\r\n"));
}

/// The C interface end to end: a CA, a proxy with C callbacks, a flow whose upstream
/// refuses, and no callback once stop returns.
#[test]
fn the_c_interface_starts_serves_and_stops_a_proxy() {
    use crate::ffi::*;
    use std::ffi::{c_char, c_void, CString};
    use std::sync::Mutex;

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

    #[derive(Default)]
    struct Calls {
        closes: Vec<(u64, u8)>,
        other: usize,
        logs: Vec<String>,
        datagram_reads: usize,
        /// Copied during the write callback, as the header asks.
        delivered: Vec<(Vec<u8>, String, u16)>,
    }
    unsafe extern "C" fn read(context: *mut c_void, _: u64) {
        (*(context as *const Mutex<Calls>)).lock().unwrap().other += 1;
    }
    unsafe extern "C" fn write(context: *mut c_void, _: u64, _: *const u8, _: usize, buffer: *mut c_void) {
        (*(context as *const Mutex<Calls>)).lock().unwrap().other += 1;
        xmitm_buffer_release(buffer);
    }
    unsafe extern "C" fn close(context: *mut c_void, flow: u64, how: u8) {
        (*(context as *const Mutex<Calls>)).lock().unwrap().closes.push((flow, how));
    }
    unsafe extern "C" fn log(context: *mut c_void, _: u8, message: *const c_char, length: usize) {
        let text = String::from_utf8_lossy(std::slice::from_raw_parts(message as *const u8, length)).into_owned();
        (*(context as *const Mutex<Calls>)).lock().unwrap().logs.push(text);
    }
    unsafe extern "C" fn read_datagrams(context: *mut c_void, _: u64) {
        (*(context as *const Mutex<Calls>)).lock().unwrap().datagram_reads += 1;
    }
    unsafe extern "C" fn write_datagrams(context: *mut c_void, _: u64, datagrams: *const XmitmDatagram, count: usize) {
        let copies = std::slice::from_raw_parts(datagrams, count).iter().map(|d| {
            let bytes = std::slice::from_raw_parts(d.bytes, d.length).to_vec();
            (bytes, std::ffi::CStr::from_ptr(d.host).to_str().unwrap().to_string(), d.port)
        });
        (*(context as *const Mutex<Calls>)).lock().unwrap().delivered.extend(copies);
    }
    let calls: &'static Mutex<Calls> = Box::leak(Box::default());
    let host = XmitmHost {
        context: calls as *const Mutex<Calls> as *mut c_void,
        read: Some(read),
        write: Some(write),
        close: Some(close),
        log: Some(log),
        read_datagrams: Some(read_datagrams),
        write_datagrams: Some(write_datagrams),
    };
    let directory = CString::new(std::env::temp_dir().to_str().unwrap()).unwrap();
    let config = b"{}";
    let proxy = unsafe {
        xmitm_proxy_start(&host, config.as_ptr(), config.len(), directory.as_ptr(), key.as_ptr(), key_len, name.as_ptr())
    };
    assert!(!proxy.is_null());

    let refused = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = refused.local_addr().unwrap().port();
    drop(refused);
    let address = CString::new("127.0.0.1").unwrap();
    unsafe { xmitm_flow_new(proxy, 7, std::ptr::null(), address.as_ptr(), port, std::ptr::null()) };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while calls.lock().unwrap().closes.is_empty() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(calls.lock().unwrap().closes, vec![(7, 2)], "an upstream that refuses closes the flow with an error");

    // A UDP flow: a datagram to an echo server comes back, then the app closes its socket.
    let echo = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut buffer = [0u8; 64];
        if let Ok((length, from)) = echo.recv_from(&mut buffer) {
            let _ = echo.send_to(&buffer[..length], from);
        }
    });
    let wait = |done: &dyn Fn(&Calls) -> bool| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !done(&calls.lock().unwrap()) && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    };
    unsafe { xmitm_udp_flow_new(proxy, 9, std::ptr::null(), std::ptr::null(), std::ptr::null()) };
    wait(&|c| c.datagram_reads == 1);
    let payload = [9u8, 8, 7];
    let datagram = XmitmDatagram { bytes: payload.as_ptr(), length: 3, host: address.as_ptr(), port: echo_port };
    unsafe { xmitm_udp_read_done(proxy, 9, &datagram, 1, 0) };
    wait(&|c| !c.delivered.is_empty());
    assert_eq!(calls.lock().unwrap().delivered, vec![(payload.to_vec(), "127.0.0.1".to_string(), echo_port)]);
    unsafe { xmitm_udp_write_done(proxy, 9, 0) };
    wait(&|c| c.datagram_reads == 2);
    unsafe { xmitm_udp_read_done(proxy, 9, std::ptr::null(), 0, 1) };
    wait(&|c| c.closes.len() == 2);
    assert_eq!(calls.lock().unwrap().closes[1], (9, 1), "the app closed its socket");

    let mut snapshot = XmitmSnapshot::default();
    unsafe { xmitm_proxy_snapshot(proxy, &mut snapshot) };
    assert_eq!((snapshot.flows_total, snapshot.flows_active, snapshot.upstream_failures), (1, 0, 1));
    assert_eq!((snapshot.udp_flows_total, snapshot.udp_flows_active), (1, 0));
    assert_eq!((snapshot.datagrams_up, snapshot.datagrams_down, snapshot.datagrams_dropped), (1, 1, 0));
    assert_eq!(snapshot.decrypting, 1, "every host is decrypted unless the config says otherwise");
    assert_eq!(snapshot.has_memory, 1);
    assert!(snapshot.kernel_peak >= snapshot.footprint && snapshot.footprint > 0);
    let mut info: [std::mem::MaybeUninit<XmitmConnectionInfo>; 4] = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { xmitm_proxy_connections(proxy, info.as_mut_ptr() as *mut XmitmConnectionInfo, 4) }, 0);

    unsafe { xmitm_proxy_stop(proxy) };
    let after_stop = {
        let calls = calls.lock().unwrap();
        (calls.closes.len(), calls.other, calls.logs.len())
    };
    unsafe { xmitm_flow_new(proxy, 8, std::ptr::null(), address.as_ptr(), port, std::ptr::null()) };
    unsafe { xmitm_flow_read_done(proxy, 8, std::ptr::null(), 0, 1, std::ptr::null_mut(), None) };
    // A lent buffer comes back even when nothing uses it.
    static RELEASED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    unsafe extern "C" fn release(_: *mut c_void) {
        RELEASED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
    let bytes = [1u8; 4];
    unsafe { xmitm_flow_read_done(proxy, 8, bytes.as_ptr(), 4, 0, std::ptr::null_mut(), Some(release)) };
    unsafe { xmitm_flow_read_done(std::ptr::null_mut(), 8, bytes.as_ptr(), 4, 0, std::ptr::null_mut(), Some(release)) };
    assert_eq!(RELEASED.load(std::sync::atomic::Ordering::SeqCst), 2);
    unsafe { xmitm_proxy_reload(proxy) };
    std::thread::sleep(std::time::Duration::from_millis(50));
    let now = {
        let calls = calls.lock().unwrap();
        (calls.closes.len(), calls.other, calls.logs.len())
    };
    assert_eq!(now, after_stop, "no callback after stop");
    unsafe { xmitm_proxy_free(proxy) };

    unsafe { xmitm_proxy_snapshot(std::ptr::null_mut(), &mut snapshot) };
    unsafe { xmitm_buffer_release(std::ptr::null_mut()) };
}

/// The header's constants and structures match the Rust side.
#[test]
fn the_header_matches_the_rust_side() {
    use crate::ffi::{XmitmConnectionInfo, XmitmSnapshot};
    use crate::proxy::flow::Kind;
    use crate::proxy::host::{Close, Level};

    let header = include_str!("../include/xmitm.h");
    let define = |name: &str| -> u64 {
        let line = header
            .lines()
            .find(|l| l.split_whitespace().nth(1) == Some(name) && l.starts_with("#define"))
            .unwrap_or_else(|| panic!("{name} missing"));
        line.split_whitespace().nth(2).unwrap().parse().unwrap()
    };
    for (name, close) in [("WRITE", Close::Write), ("NORMAL", Close::Normal), ("ERROR", Close::Error)] {
        assert_eq!(define(&format!("XMITM_CLOSE_{name}")), close as u64);
    }
    for (name, level) in [("DEBUG", Level::Debug), ("INFO", Level::Info), ("ERROR", Level::Error)] {
        assert_eq!(define(&format!("XMITM_LOG_{name}")), level as u64);
    }
    for (name, kind) in
        [("OPENING", Kind::Opening), ("FORWARD", Kind::Forward), ("DECRYPT", Kind::Decrypt), ("UDP", Kind::Udp)]
    {
        assert_eq!(define(&format!("XMITM_KIND_{name}")), kind as u64);
    }
    assert_eq!((define("XMITM_READ_DATA"), define("XMITM_READ_END")), (0, 1));

    // Field names and types, in order, of a typedef'd struct.
    let fields = |name: &str| -> Vec<(String, String)> {
        let end = header.find(&format!("}} {name};")).unwrap_or_else(|| panic!("{name} missing"));
        let start = header[..end].rfind("typedef struct {").unwrap();
        header[start..end]
            .lines()
            .skip(1)
            .map(|l| l.split("//").next().unwrap().trim())
            .filter(|l| l.ends_with(';'))
            .map(|l| {
                let mut parts = l.trim_end_matches(';').split_whitespace();
                (parts.next().unwrap().to_string(), parts.next().unwrap().to_string())
            })
            .collect()
    };
    let snapshot = fields("XmitmSnapshot");
    let u64s = snapshot.iter().take_while(|(t, _)| t == "uint64_t").count();
    assert_eq!(u64s, 52);
    assert!(snapshot[u64s..].iter().all(|(t, _)| t == "uint8_t"));
    assert_eq!(snapshot.len(), 57);
    assert_eq!(std::mem::size_of::<XmitmSnapshot>(), 52 * 8 + 8);
    assert_eq!(snapshot[0].1, "footprint");
    assert_eq!(snapshot[26].1, "certificates");
    assert_eq!(snapshot[35].1, "capture_sessions");
    assert_eq!(snapshot[42].1, "bypass_table");
    assert_eq!(snapshot[48].1, "datagrams_dropped");
    assert_eq!(snapshot[50].1, "dns_failures");
    assert_eq!(snapshot[51].1, "evictions_cut");
    assert_eq!(snapshot[56].1, "failed");
    assert_eq!(std::mem::offset_of!(XmitmSnapshot, certificates), 26 * 8);
    assert_eq!(std::mem::offset_of!(XmitmSnapshot, capture_sessions), 35 * 8);
    assert_eq!(std::mem::offset_of!(XmitmSnapshot, bypass_table), 42 * 8);
    assert_eq!(std::mem::offset_of!(XmitmSnapshot, datagrams_dropped), 48 * 8);
    assert_eq!(std::mem::offset_of!(XmitmSnapshot, dns_failures), 50 * 8);
    assert_eq!(std::mem::offset_of!(XmitmSnapshot, evictions_cut), 51 * 8);
    assert_eq!(std::mem::offset_of!(XmitmSnapshot, failed), 52 * 8 + 4);

    let datagram = header.find("} XmitmDatagram;").unwrap();
    let body = &header[header[..datagram].rfind("typedef struct {").unwrap()..datagram];
    let lines: Vec<&str> =
        body.lines().map(|l| l.split("//").next().unwrap().trim()).filter(|l| l.ends_with(';')).collect();
    assert_eq!(lines, ["const uint8_t *bytes;", "size_t length;", "const char *host;", "uint16_t port;"]);
    assert_eq!(std::mem::offset_of!(crate::ffi::XmitmDatagram, host), 16);
    assert_eq!(std::mem::size_of::<crate::ffi::XmitmDatagram>(), 32);

    let names: Vec<String> = fields("XmitmConnectionInfo").into_iter().map(|(_, n)| n).collect();
    assert_eq!(names, ["flow", "up", "down", "age_milliseconds", "port", "kind", "host[96]"]);
    assert_eq!(std::mem::offset_of!(XmitmConnectionInfo, port), 32);
    assert_eq!(std::mem::offset_of!(XmitmConnectionInfo, kind), 34);
    assert_eq!(std::mem::offset_of!(XmitmConnectionInfo, host), 35);
}
