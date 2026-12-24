//! One intercepted connection: the app's TLS session, the upstream's, and the
//! plaintext between them.
//!
//! The handshakes run in order. The app's ClientHello is read first and nothing is
//! answered; the caller then decides between intercepting and passing the connection
//! through untouched (the raw ClientHello is handed back for the upstream). To
//! intercept, the engine completes the upstream handshake first, offering only the
//! application protocols it can relay and post-quantum key exchange only when the app
//! offered it, and only then answers the app, with the protocol the upstream chose.
//! An upstream that fails verification therefore never sees the app get a forged
//! certificate: the app's handshake fails instead.
//!
//! HTTP/1.1 is relayed here, byte for byte. When the caller relays HTTP/2 itself and the
//! upstream chooses h2, or relays the connection itself whatever the protocol
//! ([`Conn::hand_over`]), it stops at the end of the handshakes and hands its two TLS
//! sessions over ([`Conn::into_sessions`]).

use std::io::{Read, Write};
use std::sync::Arc;

use rustls::server::{Accepted, Acceptor};
use rustls::sign::SingleCertAndKey;
use rustls::{AlertDescription, ClientConfig, ClientConnection, NamedGroup, ServerConnection};
use rustls::pki_types::ServerName;

use crate::engine::{Engine, Shared, ALPN_H2, ALPN_HTTP11, CERTIFICATE_REQUESTED, RELAYED_HTTP11, RELAYED_WITH_H2};
use crate::http1::{Capture, Event, Http1};

/// Each side's TLS buffer for outgoing data.
pub(crate) const TLS_BUFFER_LIMIT: usize = 32 * 1024;
/// A ClientHello larger than this is passed through rather than buffered.
const MAX_HELLO: usize = 32 * 1024;
/// App bytes accepted while the upstream handshake runs (early data at most).
const MAX_APP_BACKLOG: usize = 64 * 1024;
/// Plaintext read out of rustls at a time.
const READ_CHUNK: usize = 8 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Side {
    App = 0,
    Upstream = 1,
}

impl Side {
    pub fn from_raw(raw: u8) -> Option<Side> {
        match raw {
            0 => Some(Side::App),
            1 => Some(Side::Upstream),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum State {
    /// Reading the app's ClientHello.
    Hello = 0,
    /// The ClientHello is in: intercept or pass through.
    Decide = 1,
    /// Handshaking, upstream first.
    Handshake = 2,
    /// Both handshakes are done.
    Established = 3,
    /// Not intercepted: take what is pending for the upstream, then relay raw bytes.
    Passthrough = 4,
    Failed = 5,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum ErrorKind {
    None = 0,
    AppTls = 1,
    UpstreamTls = 2,
    /// The upstream's certificate did not verify.
    UpstreamCertificate = 3,
    /// The upstream closed before its handshake finished.
    UpstreamClosed = 4,
    /// The app closed before its handshake finished.
    AppClosed = 5,
    /// The caller used the API out of order.
    Usage = 6,
    /// A panic inside the engine.
    Internal = 7,
}

/// Evidence that the app refused the engine's certificate, typically because it pins
/// the server's.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Pinning {
    None = 0,
    /// It answered the certificate with bad_certificate, unknown_ca or certificate_unknown.
    Alert = 1,
    /// It closed after receiving the certificate, before finishing its handshake. An app
    /// that cancels a request, or is suspended meanwhile, does so too: once is not evidence.
    ClosedInHandshake = 2,
    /// It finished the handshake, then closed without sending a byte. A connection
    /// opened ahead of need and dropped unused ends the same way, so this alone is not
    /// evidence of pinning; it is reported for logging.
    ClosedWithoutData = 3,
}

/// What the app's ClientHello offered.
#[derive(Clone, Debug, Default)]
pub struct Hello {
    pub server_name: Option<String>,
    pub alpn: Vec<Vec<u8>>,
    pub offers_post_quantum: bool,
    /// It offers none of X25519MLKEM768, X25519 and secp256r1.
    pub needs_secp384r1: bool,
}

impl Hello {
    pub fn offers_alpn(&self) -> bool {
        !self.alpn.is_empty()
    }

    pub fn offers(&self, protocol: &[u8]) -> bool {
        self.alpn.iter().any(|p| p == protocol)
    }

    /// A server name to sign for and an application protocol the engine relays.
    pub fn interceptable(&self) -> bool {
        self.interceptable_with(false)
    }

    /// The same when the caller relays HTTP/2 too.
    pub fn interceptable_with(&self, h2: bool) -> bool {
        self.server_name.is_some() && self.offers_relayed(h2)
    }

    /// No ALPN list, or one with a protocol the engine relays (and h2 when the caller
    /// relays HTTP/2).
    pub fn offers_relayed(&self, h2: bool) -> bool {
        !self.offers_alpn() || relayed(h2).iter().any(|p| self.offers(p))
    }

    /// The app's ALPN list cut down to what is relayed, in the app's order.
    fn upstream_alpn(&self, h2: bool) -> Vec<Vec<u8>> {
        self.alpn.iter().filter(|p| relayed(h2).contains(&p.as_slice())).cloned().collect()
    }
}

fn relayed(h2: bool) -> &'static [&'static [u8]] {
    if h2 {
        RELAYED_WITH_H2
    } else {
        RELAYED_HTTP11
    }
}

/// A connection whose handshakes are done, for the caller to relay.
pub struct Sessions {
    /// The upstream chose HTTP/2; HTTP/1.1 otherwise.
    pub h2: bool,
    pub app: ServerConnection,
    pub upstream: ClientConnection,
    /// Bytes each side sent after its handshake, not yet given to its session: feed them
    /// to it before anything read later.
    pub app_received: Vec<u8>,
    pub upstream_received: Vec<u8>,
    /// Bytes for each side the caller has not taken yet: write them first.
    pub to_app: Vec<u8>,
    pub to_upstream: Vec<u8>,
    pub app_negotiated: Negotiated,
    pub upstream_negotiated: Negotiated,
    /// What the upstream session was made with, for more connections on the app's behalf.
    pub client_config: Arc<ClientConfig>,
}

#[derive(Debug)]
struct Failure {
    kind: ErrorKind,
    message: String,
}

impl Failure {
    fn new(kind: ErrorKind, message: impl Into<String>) -> Failure {
        Failure { kind, message: message.into() }
    }
}

/// Negotiated parameters of one side.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Negotiated {
    /// TLS NamedGroup code point, 0 when none (or not yet).
    pub group: u16,
    /// 0x0303 for TLS 1.2, 0x0304 for TLS 1.3.
    pub version: u16,
    /// 0 none, 1 http/1.1, 2 h2.
    pub alpn: u8,
}

fn alpn_code(protocol: Option<&[u8]>) -> u8 {
    match protocol {
        Some(p) if p == ALPN_HTTP11 => 1,
        Some(p) if p == ALPN_H2 => 2,
        _ => 0,
    }
}

pub struct Conn {
    shared: Arc<Shared>,
    state: State,
    acceptor: Option<Acceptor>,
    accepted: Option<Accepted>,
    hello: Option<Hello>,
    /// Why the app's first bytes could not be read as a ClientHello.
    unreadable_hello: Option<String>,
    /// Every app byte fed before the decision, for a passthrough.
    raw_hello: Vec<u8>,
    /// App bytes that arrived while the upstream handshake ran.
    app_backlog: Vec<u8>,
    /// Offer h2 upstream; when the upstream takes it, hand the sessions over.
    relay_h2: bool,
    /// What the app's certificate is signed for when its ClientHello names no server: the
    /// address, or the host name, it connected to.
    unnamed_target: Option<String>,
    /// The upstream chose h2.
    h2: bool,
    /// The caller relays HTTP/1.1 too.
    hand_over: bool,
    /// Bytes a side sent after its handshake, kept for a caller that relays the connection.
    app_received: Vec<u8>,
    upstream_received: Vec<u8>,
    app: Option<ServerConnection>,
    upstream: Option<ClientConnection>,
    to_app: Vec<u8>,
    to_upstream: Vec<u8>,
    /// Plaintext waiting for the other side's TLS writer to take it.
    plain_to_app: Vec<u8>,
    plain_to_upstream: Vec<u8>,
    http: Http1,
    app_eof: bool,
    upstream_eof: bool,
    /// The other side closed: send close_notify once its plaintext is all written.
    close_app_pending: bool,
    close_upstream_pending: bool,
    app_close_sent: bool,
    upstream_close_sent: bool,
    /// The proxy closes both sides of an idle connection (`shutdown`).
    shutting_down: bool,
    app_handshake_done: bool,
    pub(crate) plaintext_up: u64,
    pub(crate) plaintext_down: u64,
    pub(crate) app_negotiated: Negotiated,
    pub(crate) upstream_negotiated: Negotiated,
    pub(crate) pinning: Pinning,
    /// The upstream asked for a client certificate; the engine has none to send.
    pub(crate) client_certificate_requested: bool,
    error: Option<Failure>,
    /// The event the caller last took; its bytes stay valid until the next take.
    pub(crate) current_event: Option<Event>,
}

impl Conn {
    pub fn new(engine: &Engine) -> Conn {
        Conn {
            shared: engine.shared.clone(),
            state: State::Hello,
            acceptor: Some(Acceptor::default()),
            accepted: None,
            hello: None,
            unreadable_hello: None,
            raw_hello: Vec::new(),
            app_backlog: Vec::new(),
            relay_h2: false,
            unnamed_target: None,
            h2: false,
            hand_over: false,
            app_received: Vec::new(),
            upstream_received: Vec::new(),
            app: None,
            upstream: None,
            to_app: Vec::new(),
            to_upstream: Vec::new(),
            plain_to_app: Vec::new(),
            plain_to_upstream: Vec::new(),
            http: Http1::new(Capture::None),
            app_eof: false,
            upstream_eof: false,
            close_app_pending: false,
            close_upstream_pending: false,
            app_close_sent: false,
            upstream_close_sent: false,
            shutting_down: false,
            app_handshake_done: false,
            plaintext_up: 0,
            plaintext_down: 0,
            app_negotiated: Negotiated::default(),
            upstream_negotiated: Negotiated::default(),
            pinning: Pinning::None,
            client_certificate_requested: false,
            error: None,
            current_event: None,
        }
    }

    pub fn state(&self) -> State {
        self.state
    }

    pub fn hello(&self) -> Option<&Hello> {
        self.hello.as_ref()
    }

    /// Set when the connection went to `Passthrough` by itself: what the app sent is no
    /// ClientHello, or one the TLS library refuses.
    pub fn unreadable_hello(&self) -> Option<&str> {
        self.unreadable_hello.as_deref()
    }

    pub fn error(&self) -> (ErrorKind, Option<&str>) {
        match &self.error {
            Some(f) => (f.kind, Some(f.message.as_str())),
            None => (ErrorKind::None, None),
        }
    }

    pub(crate) fn http(&self) -> &Http1 {
        &self.http
    }

    pub fn next_event(&mut self) -> Option<&Event> {
        self.current_event = self.http.events.pop_front();
        self.current_event.as_ref()
    }

    /// The next framer event, owned.
    pub fn pop_event(&mut self) -> Option<Event> {
        self.http.events.pop_front()
    }

    // MARK: Input

    pub fn feed(&mut self, from: Side, data: &[u8]) -> Result<(), ErrorKind> {
        let result = match (self.state, from) {
            (State::Failed, _) => return Err(self.error.as_ref().map_or(ErrorKind::Internal, |f| f.kind)),
            (State::Hello, Side::App) => self.feed_hello(data),
            (State::Decide, Side::App) => self.hold_raw(data),
            (State::Handshake, Side::App) if self.app.is_none() => self.hold_backlog(data),
            (State::Handshake | State::Established, _) if self.hands_over() && self.handshake_done(from) => {
                self.keep_received(from, data);
                Ok(())
            }
            (State::Handshake | State::Established, _) => self.feed_tls(from, data),
            (State::Hello | State::Decide | State::Passthrough, _) => {
                Err(Failure::new(ErrorKind::Usage, format!("{from:?} bytes in state {:?}", self.state)))
            }
        };
        result.map_err(|f| self.fail(f))
    }

    fn feed_hello(&mut self, data: &[u8]) -> Result<(), Failure> {
        self.raw_hello.extend_from_slice(data);
        if self.raw_hello.len() > MAX_HELLO {
            self.unreadable_hello = Some(format!("longer than {MAX_HELLO} bytes"));
            self.pass_through();
            return Ok(());
        }
        let Some(acceptor) = self.acceptor.as_mut() else {
            return Err(Failure::new(ErrorKind::Internal, "no acceptor"));
        };
        let mut rest = data;
        while !rest.is_empty() {
            match acceptor.read_tls(&mut rest) {
                Ok(0) => break,
                Ok(_) => {}
                // Not TLS, or a record rustls will not buffer: leave it alone.
                Err(e) => {
                    self.unreadable_hello = Some(e.to_string());
                    self.pass_through();
                    return Ok(());
                }
            }
        }
        match acceptor.accept() {
            Ok(None) => Ok(()),
            Ok(Some(accepted)) => {
                let ch = accepted.client_hello();
                let groups = ch.named_groups().unwrap_or_default();
                let hello = Hello {
                    server_name: ch.server_name().map(|s| s.to_string()),
                    alpn: ch.alpn().map(|list| list.map(|p| p.to_vec()).collect()).unwrap_or_default(),
                    offers_post_quantum: groups.contains(&NamedGroup::X25519MLKEM768),
                    needs_secp384r1: !groups.iter().any(|g| {
                        matches!(g, NamedGroup::X25519MLKEM768 | NamedGroup::X25519 | NamedGroup::secp256r1)
                    }),
                };
                self.hello = Some(hello);
                self.accepted = Some(accepted);
                self.acceptor = None;
                self.state = State::Decide;
                Ok(())
            }
            Err((e, _)) => {
                self.unreadable_hello = Some(e.to_string());
                self.pass_through();
                Ok(())
            }
        }
    }

    fn hold_raw(&mut self, data: &[u8]) -> Result<(), Failure> {
        self.raw_hello.extend_from_slice(data);
        self.app_backlog.extend_from_slice(data);
        if self.raw_hello.len() > MAX_HELLO + MAX_APP_BACKLOG {
            return Err(Failure::new(ErrorKind::AppTls, "app sent too much before the handshake"));
        }
        Ok(())
    }

    fn hold_backlog(&mut self, data: &[u8]) -> Result<(), Failure> {
        self.app_backlog.extend_from_slice(data);
        if self.app_backlog.len() > MAX_APP_BACKLOG {
            return Err(Failure::new(ErrorKind::AppTls, "app sent too much before the handshake"));
        }
        Ok(())
    }

    // MARK: Decision

    /// Starts the upstream handshake. The caller connects the upstream first, since
    /// the upstream's ClientHello is pending as soon as this returns.
    ///
    /// Refused, with the connection left as it was, outside the decision state or when
    /// the ClientHello is not interceptable; pass it through then.
    pub fn intercept(&mut self, capture: Capture) -> Result<(), ErrorKind> {
        self.intercept_with(capture, false)
    }

    /// The same, offering h2 upstream too when `h2` is set. If the upstream takes it,
    /// the caller relays the connection after the handshakes: see [`Conn::into_sessions`].
    pub fn intercept_with(&mut self, capture: Capture, h2: bool) -> Result<(), ErrorKind> {
        let interceptable = self.hello.as_ref().is_some_and(|h| h.interceptable_with(h2));
        if self.state != State::Decide || !interceptable {
            return Err(ErrorKind::Usage);
        }
        self.relay_h2 = h2;
        let result = self.start_upstream(capture);
        result.map_err(|f| self.fail(f))
    }

    /// The same for a ClientHello that may name no server: `target`, the address or host
    /// name the app connected to, is then what both sides are verified against, and the
    /// app's certificate carries it, an IP address as an IP address SAN.
    pub fn intercept_as(&mut self, capture: Capture, h2: bool, target: &str) -> Result<(), ErrorKind> {
        let offered = self.hello.as_ref().is_some_and(|h| h.offers_relayed(h2));
        if self.state != State::Decide || !offered || target.is_empty() {
            return Err(ErrorKind::Usage);
        }
        if self.hello.as_ref().is_some_and(|h| h.server_name.is_none()) {
            self.unnamed_target = Some(target.to_string());
        }
        self.relay_h2 = h2;
        let result = self.start_upstream(capture);
        result.map_err(|f| self.fail(f))
    }

    /// The side the handshakes wait for, until they are done.
    pub fn awaiting(&self) -> Option<Side> {
        match self.state {
            State::Hello | State::Decide => Some(Side::App),
            State::Handshake if self.accepted.is_some() => Some(Side::Upstream),
            State::Handshake => Some(Side::App),
            State::Established | State::Passthrough | State::Failed => None,
        }
    }

    /// The caller relays the connection itself, HTTP/1.1 as well as h2. To be called before
    /// it is intercepted.
    pub fn hand_over(&mut self) {
        self.hand_over = true;
    }

    /// The upstream chose h2.
    pub fn is_h2(&self) -> bool {
        self.h2
    }

    /// Plaintext stays in the sessions. Once the connection is established, take them with
    /// [`Conn::into_sessions`].
    pub fn hands_over(&self) -> bool {
        self.h2 || self.hand_over
    }

    /// Hands an established connection over; gives it back when it is relayed here.
    pub fn into_sessions(mut self: Box<Self>) -> Result<Box<Sessions>, Box<Conn>> {
        if !self.hands_over() || self.state != State::Established || self.app.is_none() || self.upstream.is_none() {
            return Err(self);
        }
        let (Some(app), Some(upstream)) = (self.app.take(), self.upstream.take()) else { unreachable!() };
        Ok(Box::new(Sessions {
            h2: self.h2,
            app,
            upstream,
            app_received: std::mem::take(&mut self.app_received),
            upstream_received: std::mem::take(&mut self.upstream_received),
            to_app: std::mem::take(&mut self.to_app),
            to_upstream: std::mem::take(&mut self.to_upstream),
            app_negotiated: self.app_negotiated,
            upstream_negotiated: self.upstream_negotiated,
            client_config: self.client_config(),
        }))
    }

    fn handshake_done(&self, side: Side) -> bool {
        match side {
            Side::App => self.app_handshake_done,
            Side::Upstream => self.accepted.is_none() && self.app.is_some(),
        }
    }

    fn keep_received(&mut self, from: Side, data: &[u8]) {
        match from {
            Side::App => self.app_received.extend_from_slice(data),
            Side::Upstream => self.upstream_received.extend_from_slice(data),
        }
    }

    fn client_config(&self) -> Arc<ClientConfig> {
        if self.hello.as_ref().is_some_and(|h| h.offers_post_quantum) {
            self.shared.client_post_quantum.clone()
        } else {
            self.shared.client_classical.clone()
        }
    }

    fn start_upstream(&mut self, capture: Capture) -> Result<(), Failure> {
        let hello = self.hello.clone().unwrap_or_default();
        let name = hello.server_name.clone().or_else(|| self.unnamed_target.clone()).unwrap_or_default();
        let name = ServerName::try_from(name).map_err(|e| Failure::new(ErrorKind::Usage, format!("server name: {e}")))?;
        let mut upstream = ClientConnection::new_with_alpn(self.client_config(), name, hello.upstream_alpn(self.relay_h2))
            .map_err(|e| Failure::new(ErrorKind::UpstreamTls, format!("upstream: {e}")))?;
        upstream.set_buffer_limit(Some(TLS_BUFFER_LIMIT));
        self.upstream = Some(upstream);
        self.http.set_capture(capture);
        self.raw_hello = Vec::new();
        self.state = State::Handshake;
        self.flush();
        Ok(())
    }

    /// Gives the raw bytes back: they are pending for the upstream, and the caller
    /// relays the rest of the connection itself.
    pub fn passthrough(&mut self) -> Result<(), ErrorKind> {
        if self.state != State::Decide {
            return Err(ErrorKind::Usage);
        }
        self.pass_through();
        Ok(())
    }

    fn pass_through(&mut self) {
        self.acceptor = None;
        self.accepted = None;
        self.app_backlog = Vec::new();
        self.to_upstream = std::mem::take(&mut self.raw_hello);
        self.state = State::Passthrough;
    }

    // MARK: TLS

    fn feed_tls(&mut self, from: Side, mut data: &[u8]) -> Result<(), Failure> {
        while !data.is_empty() {
            let n = match from {
                Side::App => self.app.as_mut().map(|c| c.read_tls(&mut data)),
                Side::Upstream => self.upstream.as_mut().map(|c| c.read_tls(&mut data)),
            }
            .ok_or_else(|| Failure::new(ErrorKind::Internal, "no connection"))?
            .map_err(|e| Failure::new(side_error(from), format!("read_tls: {e}")))?;
            self.process(from)?;
            // What follows the handshake belongs to the caller's relay, and a session holds
            // only so much plaintext unread.
            if self.hands_over() && self.handshake_done(from) {
                self.keep_received(from, data);
                break;
            }
            if n == 0 {
                break;
            }
        }
        self.flush();
        Ok(())
    }

    fn process(&mut self, from: Side) -> Result<(), Failure> {
        match from {
            Side::App => {
                let Some(app) = self.app.as_mut() else { return Ok(()) };
                if let Err(e) = app.process_new_packets() {
                    if !self.app_handshake_done {
                        if let rustls::Error::AlertReceived(
                            AlertDescription::BadCertificate
                            | AlertDescription::UnknownCA
                            | AlertDescription::CertificateUnknown,
                        ) = e
                        {
                            self.pinning = Pinning::Alert;
                        }
                    }
                    return Err(Failure::new(ErrorKind::AppTls, format!("app: {e}")));
                }
                if !self.app_handshake_done && !app.is_handshaking() {
                    self.app_handshake_done = true;
                    self.app_negotiated = Negotiated {
                        group: app.negotiated_key_exchange_group().map_or(0, |g| u16::from(g.name())),
                        version: app.protocol_version().map_or(0, u16::from),
                        alpn: alpn_code(app.alpn_protocol()),
                    };
                    self.state = State::Established;
                }
            }
            Side::Upstream => {
                let Some(upstream) = self.upstream.as_mut() else { return Ok(()) };
                CERTIFICATE_REQUESTED.with(|flag| flag.set(false));
                let processed = upstream.process_new_packets();
                if CERTIFICATE_REQUESTED.with(|flag| flag.take()) {
                    self.client_certificate_requested = true;
                }
                if let Err(e) = processed {
                    let kind = match e {
                        rustls::Error::InvalidCertificate(_) if self.accepted.is_some() => {
                            ErrorKind::UpstreamCertificate
                        }
                        _ => ErrorKind::UpstreamTls,
                    };
                    return Err(Failure::new(kind, format!("upstream: {e}")));
                }
                if self.accepted.is_some() && !upstream.is_handshaking() {
                    self.upstream_negotiated = Negotiated {
                        group: upstream.negotiated_key_exchange_group().map_or(0, |g| u16::from(g.name())),
                        version: upstream.protocol_version().map_or(0, u16::from),
                        alpn: alpn_code(upstream.alpn_protocol()),
                    };
                    self.h2 = self.relay_h2 && upstream.alpn_protocol() == Some(ALPN_H2);
                    self.answer_app()?;
                }
            }
        }
        self.drain_plaintext(from)?;
        self.pump_plaintext();
        Ok(())
    }

    /// The upstream handshake is done: finish the app's, with the same protocol.
    fn answer_app(&mut self) -> Result<(), Failure> {
        let Some(accepted) = self.accepted.take() else { return Ok(()) };
        let secp384r1 = self.hello.as_ref().is_some_and(|h| h.needs_secp384r1);
        let config = match (self.h2, secp384r1) {
            (true, true) => self.shared.server_h2_secp384r1.clone(),
            (true, false) => self.shared.server_h2.clone(),
            (false, true) => self.shared.server_http11_secp384r1.clone(),
            (false, false) => self.shared.server_http11.clone(),
        };
        let config = match self.unnamed_target.as_deref() {
            Some(target) => {
                let Some(key) = self.shared.minter.certified_key(target) else {
                    return Err(Failure::new(ErrorKind::Internal, "no certificate for the address"));
                };
                let mut unnamed = (*config).clone();
                unnamed.cert_resolver = Arc::new(SingleCertAndKey::from(key));
                Arc::new(unnamed)
            }
            None => config,
        };
        match accepted.into_connection(config) {
            Ok(mut app) => {
                app.set_buffer_limit(Some(TLS_BUFFER_LIMIT));
                self.app = Some(app);
            }
            Err((e, mut alert)) => {
                let _ = alert.write_all(&mut self.to_app);
                return Err(Failure::new(ErrorKind::AppTls, format!("app: {e}")));
            }
        }
        // Records that came with the ClientHello wait in the connection's own buffer.
        self.process(Side::App)?;
        let backlog = std::mem::take(&mut self.app_backlog);
        if !backlog.is_empty() {
            self.feed_tls(Side::App, &backlog)?;
        }
        Ok(())
    }

    fn drain_plaintext(&mut self, from: Side) -> Result<(), Failure> {
        if self.hands_over() {
            return Ok(());
        }
        let mut buf = [0u8; READ_CHUNK];
        loop {
            let read = match from {
                Side::App => self.app.as_mut().map(|c| c.reader().read(&mut buf)),
                Side::Upstream => self.upstream.as_mut().map(|c| c.reader().read(&mut buf)),
            };
            match read {
                None | Some(Ok(0)) => return Ok(()),
                Some(Ok(n)) => {
                    let chunk = &buf[..n];
                    match from {
                        Side::App => {
                            self.plaintext_up += n as u64;
                            self.http.observe_request(chunk);
                            self.plain_to_upstream.extend_from_slice(chunk);
                        }
                        Side::Upstream => {
                            self.plaintext_down += n as u64;
                            self.http.observe_response(chunk);
                            self.plain_to_app.extend_from_slice(chunk);
                        }
                    }
                }
                Some(Err(e)) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(()),
                Some(Err(e)) => return Err(Failure::new(side_error(from), format!("plaintext: {e}"))),
            }
        }
    }

    fn pump_plaintext(&mut self) {
        if let Some(upstream) = self.upstream.as_mut() {
            if !self.plain_to_upstream.is_empty() {
                if let Ok(n) = upstream.writer().write(&self.plain_to_upstream) {
                    self.plain_to_upstream.drain(..n);
                }
            }
            if self.close_upstream_pending && self.plain_to_upstream.is_empty() && !self.upstream_close_sent {
                upstream.send_close_notify();
                self.upstream_close_sent = true;
            }
        }
        if let Some(app) = self.app.as_mut() {
            if !self.plain_to_app.is_empty() {
                if let Ok(n) = app.writer().write(&self.plain_to_app) {
                    self.plain_to_app.drain(..n);
                }
            }
            if self.close_app_pending && self.plain_to_app.is_empty() && !self.app_close_sent {
                app.send_close_notify();
                self.app_close_sent = true;
            }
        }
        shrink_if_idle(&mut self.plain_to_upstream);
        shrink_if_idle(&mut self.plain_to_app);
    }

    fn flush(&mut self) {
        // A handshake finishing on one side can unblock plaintext queued for it.
        for _ in 0..4 {
            self.pump_plaintext();
            let mut wrote = false;
            if let Some(app) = self.app.as_mut() {
                while app.wants_write() {
                    match app.write_tls(&mut self.to_app) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => wrote = true,
                    }
                }
            }
            if let Some(upstream) = self.upstream.as_mut() {
                while upstream.wants_write() {
                    match upstream.write_tls(&mut self.to_upstream) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => wrote = true,
                    }
                }
            }
            if !wrote {
                break;
            }
        }
    }

    // MARK: End of stream

    /// Bytes of a request body the app has yet to send, as far as HTTP/1.1 framing says.
    pub(crate) fn request_body_left(&self) -> u64 {
        self.http.request_body_left()
    }

    /// An established HTTP/1.1 connection that has finished an exchange, with no other in
    /// progress and nothing waiting to be written either way.
    pub(crate) fn is_idle(&self) -> bool {
        self.state == State::Established
            && self.http.responses > 0
            && !self.hands_over()
            && !self.shutting_down
            && !self.app_eof
            && !self.upstream_eof
            && self.http.is_between_exchanges()
            && self.to_app.is_empty()
            && self.to_upstream.is_empty()
            && self.plain_to_app.is_empty()
            && self.plain_to_upstream.is_empty()
    }

    /// Closes both sides of an idle connection, as a server ends an idle keep-alive
    /// connection: close_notify each way, then `should_close` for both.
    pub(crate) fn shutdown(&mut self) {
        if self.state != State::Established || self.shutting_down {
            return;
        }
        self.shutting_down = true;
        self.close_app_pending = true;
        self.close_upstream_pending = true;
        self.flush();
    }

    pub fn eof(&mut self, from: Side) {
        let result = self.handle_eof(from);
        if let Err(f) = result {
            self.fail(f);
        }
    }

    fn handle_eof(&mut self, from: Side) -> Result<(), Failure> {
        match (self.state, from) {
            (State::Failed | State::Passthrough, _) => Ok(()),
            (State::Hello | State::Decide, Side::App) => {
                Err(Failure::new(ErrorKind::AppClosed, "app closed before its ClientHello was answered"))
            }
            (State::Hello | State::Decide, Side::Upstream) => {
                Err(Failure::new(ErrorKind::Usage, "upstream end of stream before intercept"))
            }
            (State::Handshake, Side::Upstream) if self.accepted.is_some() => {
                Err(Failure::new(ErrorKind::UpstreamClosed, "upstream closed during its handshake"))
            }
            (State::Handshake, Side::App) => {
                if self.app.is_some() {
                    // It had the certificate and walked away.
                    self.pinning = Pinning::ClosedInHandshake;
                }
                Err(Failure::new(ErrorKind::AppClosed, "app closed during its handshake"))
            }
            (State::Established, Side::App) => {
                self.app_eof = true;
                if self.plaintext_up == 0 {
                    self.pinning = Pinning::ClosedWithoutData;
                }
                self.close_upstream_pending = true;
                self.flush();
                Ok(())
            }
            (State::Handshake | State::Established, Side::Upstream) => {
                self.upstream_eof = true;
                self.http.upstream_closed();
                self.close_app_pending = true;
                self.flush();
                Ok(())
            }
        }
    }

    // MARK: Output

    pub fn pending(&self, to: Side) -> usize {
        match to {
            Side::App => self.to_app.len(),
            Side::Upstream => self.to_upstream.len(),
        }
    }

    pub fn take(&mut self, to: Side, out: &mut [u8]) -> usize {
        let src = match to {
            Side::App => &mut self.to_app,
            Side::Upstream => &mut self.to_upstream,
        };
        let n = src.len().min(out.len());
        out[..n].copy_from_slice(&src[..n]);
        src.drain(..n);
        if src.is_empty() {
            shrink_if_idle(src);
            // flush() stops after a few rounds and rustls holds at most TLS_BUFFER_LIMIT,
            // so a large chunk leaves plaintext queued: encrypt the next part now that the
            // caller drained this one, or the tail of an upload waits for a feed that
            // never comes.
            if matches!(self.state, State::Handshake | State::Established) {
                self.flush();
            }
        }
        n
    }

    /// Takes what is pending for `to` without copying it. Like `take`, it then encrypts
    /// what the engine still holds, so calling it until it returns nothing takes all.
    pub fn take_all(&mut self, to: Side) -> Vec<u8> {
        let taken = match to {
            Side::App => std::mem::take(&mut self.to_app),
            Side::Upstream => std::mem::take(&mut self.to_upstream),
        };
        if !taken.is_empty() && matches!(self.state, State::Handshake | State::Established) {
            self.flush();
        }
        taken
    }

    /// Everything for `to` has been produced and taken: close its write side.
    pub fn should_close(&self, to: Side) -> bool {
        match self.state {
            State::Failed => self.pending(to) == 0,
            State::Passthrough | State::Hello | State::Decide => false,
            State::Handshake | State::Established => match to {
                Side::App => (self.upstream_eof || self.shutting_down) && self.app_close_sent && self.to_app.is_empty(),
                Side::Upstream => {
                    (self.app_eof || self.shutting_down) && self.upstream_close_sent && self.to_upstream.is_empty()
                }
            },
        }
    }

    // MARK: Failure

    /// Records the failure, tells the app when it has no TLS session of its own yet, and
    /// sends whatever alerts rustls queued. Returns the kind for the caller.
    fn fail(&mut self, failure: Failure) -> ErrorKind {
        let kind = failure.kind;
        if self.state == State::Failed {
            return kind;
        }
        if self.app.is_none() && self.state == State::Handshake {
            // The app still waits for a ServerHello; a plaintext alert ends its handshake.
            self.to_app.extend_from_slice(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 40]);
        }
        self.flush();
        self.error = Some(failure);
        self.state = State::Failed;
        self.accepted = None;
        self.acceptor = None;
        kind
    }
}

fn side_error(side: Side) -> ErrorKind {
    match side {
        Side::App => ErrorKind::AppTls,
        Side::Upstream => ErrorKind::UpstreamTls,
    }
}

fn shrink_if_idle(buf: &mut Vec<u8>) {
    if buf.is_empty() && buf.capacity() > 64 * 1024 {
        *buf = Vec::new();
    }
}
