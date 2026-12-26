//! The servers a connection's requests go to, other than over the HTTP/2 connection its app
//! was given: its own server over HTTP/1.1, and those rewriting rules send requests to
//! instead. Connections are made when a request needs one and kept for the next, as a
//! client does.

use std::error::Error;
use std::future::Future;
use std::io::{self, IoSlice};
use std::net::Ipv6Addr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{ready, Context, Poll};
use std::time::Duration;

use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::uri::{Authority, PathAndQuery, Scheme};
use http::{Request, Response, Uri, Version};
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::{Instant, Sleep};

use crate::conn::TLS_BUFFER_LIMIT;
use crate::engine::{ALPN_H2, RELAYED_HTTP11, RELAYED_WITH_H2};
use crate::proxy::exchanges::{Relayed, Spawn};
use crate::proxy::host::Level;
use crate::proxy::memory::HEADROOM_HOLD;
use crate::proxy::tls::{Compat, TlsStream};
use crate::proxy::{upstream, Ctx};

pub type BoxError = Box<dyn Error + Send + Sync>;

/// What one HTTP/2 connection may hold is bounded by these: the upstream's connection
/// window, plus a send buffer per stream, plus hyper's own state. Starting values, to be
/// settled on a device; hyper's defaults are megabytes.
pub const STREAM_WINDOW: u32 = 64 * 1024;
pub const CONNECTION_WINDOW: u32 = 256 * 1024;
pub const SEND_BUFFER: usize = 16 * 1024;
pub const HEADER_LIST: u32 = 16 * 1024;
/// The same for one side of an HTTP/1.1 connection: hyper's read buffer, which a head has
/// to fit in, and what it gathers before it writes.
pub const HTTP11_BUFFER: usize = 32 * 1024;
/// Fields in one HTTP/1.1 head; hyper refuses a message with more.
pub const HTTP11_FIELDS: usize = 256;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How often a held upstream read checks again, as the relays' waits do.
const PAUSE: Duration = Duration::from_millis(20);

/// Fields that describe one HTTP/1.1 connection and do not cross to HTTP/2.
static HOP_BY_HOP: [HeaderName; 5] = [
    header::CONNECTION,
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("proxy-connection"),
    header::TRANSFER_ENCODING,
    header::UPGRADE,
];

// MARK: - Origin

/// A server: what to connect to, and the name it is known by.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin {
    pub tls: bool,
    /// Lowercase; an IPv6 address without brackets.
    pub name: String,
    /// What to connect to: the name, or the address the app itself connected to.
    pub address: String,
    pub port: u16,
}

impl Origin {
    /// `https://host`, `http://host:port`. None for another scheme, no host, or a path.
    pub fn parse(text: &str) -> Option<Origin> {
        let uri = text.trim().parse::<Uri>().ok()?;
        let tls = match uri.scheme_str()? {
            "https" => true,
            "http" => false,
            _ => return None,
        };
        let name = uri.host()?.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
        if name.is_empty() || uri.path_and_query().is_some_and(|path| path != "/") {
            return None;
        }
        Some(Origin { tls, address: name.clone(), name, port: uri.port_u16().unwrap_or(default_port(tls)) })
    }

    pub fn scheme(&self) -> &'static str {
        if self.tls {
            "https"
        } else {
            "http"
        }
    }

    /// Whether `host`, as a URI has it, is this server: an IPv6 address is in brackets
    /// there, and has more than one spelling.
    pub fn is_named(&self, host: &str) -> bool {
        let host = host.trim_start_matches('[').trim_end_matches(']');
        host.eq_ignore_ascii_case(&self.name)
            || host.parse::<Ipv6Addr>().is_ok_and(|host| self.name.parse() == Ok(host))
    }

    /// The name, with the port when it is not the scheme's default, as in a `Host` header.
    pub fn authority(&self) -> String {
        let name = if self.name.contains(':') { format!("[{}]", self.name) } else { self.name.clone() };
        if self.port == default_port(self.tls) {
            name
        } else {
            format!("{name}:{}", self.port)
        }
    }
}

fn default_port(tls: bool) -> u16 {
    if tls {
        443
    } else {
        80
    }
}

// MARK: - Connections

pub trait Transport: hyper::rt::Read + hyper::rt::Write + Unpin + Send {}
impl<T: hyper::rt::Read + hyper::rt::Write + Unpin + Send> Transport for T {}
/// One side of a connection, decrypted.
pub type Stream = Box<dyn Transport>;

#[derive(Debug)]
enum Sender {
    Http11(http1::SendRequest<Relayed>),
    Http2(http2::SendRequest<Relayed>),
}

impl Sender {
    fn is_closed(&self) -> bool {
        match self {
            Sender::Http11(sender) => sender.is_closed(),
            Sender::Http2(sender) => sender.is_closed(),
        }
    }
}

pub struct Origins {
    ctx: Arc<Ctx>,
    flow: u64,
    /// The server the app connected to.
    pub home: Origin,
    tls: Arc<ClientConfig>,
    /// Offer HTTP/2 to other servers: when the app speaks it itself.
    http2: bool,
    /// Connections no request is using, and HTTP/2 ones, which take several.
    idle: Mutex<Vec<(Origin, Sender)>>,
    learned: tokio::sync::Mutex<Learned>,
    /// What runs the connections.
    drivers: Mutex<JoinSet<()>>,
    closing: AtomicBool,
}

/// What connecting showed about the servers that may speak HTTP/2.
#[derive(Default)]
struct Learned {
    /// They speak HTTP/1.1.
    http11: Vec<Origin>,
    /// The last that could not be reached, when, and why.
    failed: Option<(Origin, Instant, String)>,
}

/// A connection while an exchange uses it. An HTTP/1.1 one is kept for the next exchange
/// once this one's response has been read, or dropped.
pub struct Lease {
    origins: Arc<Origins>,
    sender: Option<(Origin, Sender)>,
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some((origin, sender)) = self.sender.take() {
            self.origins.keep(origin, sender);
        }
    }
}

/// A request that got no answer; `request` when no part of it left.
pub struct Unanswered {
    pub error: BoxError,
    pub request: Option<Box<Request<Relayed>>>,
}

impl<E: Into<BoxError>> From<E> for Unanswered {
    fn from(error: E) -> Unanswered {
        Unanswered { error: error.into(), request: None }
    }
}

impl Origins {
    pub fn new(ctx: Arc<Ctx>, flow: u64, home: Origin, tls: Arc<ClientConfig>, http2: bool) -> Origins {
        Origins {
            ctx,
            flow,
            home,
            tls,
            http2,
            idle: Mutex::new(Vec::new()),
            learned: Default::default(),
            drivers: Mutex::new(JoinSet::new()),
            closing: AtomicBool::new(false),
        }
    }

    fn idle(&self) -> std::sync::MutexGuard<'_, Vec<(Origin, Sender)>> {
        self.idle.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes the connection the app's own was established with.
    pub async fn adopt_http11(&self, stream: Stream) -> hyper::Result<()> {
        let sender = self.http11(stream).await?;
        self.keep(self.home.clone(), sender);
        Ok(())
    }

    /// Ends the connections, giving them `limit` to do so in order.
    pub async fn close(&self, limit: Duration) {
        self.closing.store(true, Ordering::Release);
        self.idle().clear();
        let mut drivers = std::mem::take(&mut *self.drivers.lock().unwrap_or_else(PoisonError::into_inner));
        let _ = tokio::time::timeout(limit, async { while drivers.join_next().await.is_some() {} }).await;
    }

    fn drive(&self, driver: impl Future<Output = ()> + Send + 'static) {
        let mut drivers = self.drivers.lock().unwrap_or_else(PoisonError::into_inner);
        while drivers.try_join_next().is_some() {}
        drivers.spawn(driver);
    }

    fn keep(&self, origin: Origin, sender: Sender) {
        let mut idle = self.idle();
        if !sender.is_closed() && !self.closing.load(Ordering::Acquire) {
            idle.push((origin, sender));
        }
    }

    /// A connection to `origin` that is open as far as anyone knows.
    fn take(&self, origin: &Origin) -> Option<Sender> {
        let mut idle = self.idle();
        idle.retain(|(_, sender)| !sender.is_closed());
        let at = idle.iter().position(|(o, _)| o == origin)?;
        if let Sender::Http2(sender) = &idle[at].1 {
            return Some(Sender::Http2(sender.clone()));
        }
        Some(idle.swap_remove(at).1)
    }

    /// Sends `request` to `origin`, over a connection kept from before when there is one. If
    /// the server closed that one meanwhile, the request goes over another, provided it did
    /// not leave or can be sent twice.
    ///
    /// No request waits for another to finish: over HTTP/2 the waiting one's body would
    /// hold the window the other needs. The streams the app may open bound them.
    pub async fn send(
        self: &Arc<Self>,
        origin: &Origin,
        mut request: Request<Relayed>,
    ) -> Result<(Response<Incoming>, Lease), Unanswered> {
        loop {
            let (sender, kept) = match self.take(origin) {
                Some(sender) => (sender, true),
                None => match self.connection(origin).await {
                    Ok(connection) => connection,
                    Err(error) => return Err(Unanswered { error, request: Some(request.into()) }),
                },
            };
            let again = if kept { repeatable(&request) } else { None };
            let sent = match sender {
                Sender::Http11(mut sender) => match sender.ready().await {
                    Err(_) if kept => continue,
                    Err(e) => return Err(Unanswered { error: e.into(), request: Some(request.into()) }),
                    Ok(()) => {
                        to_http11(&mut request, origin, *origin == self.home);
                        let sent = sender.try_send_request(request).await;
                        sent.map(|response| (response, Some((origin.clone(), Sender::Http11(sender)))))
                    }
                },
                Sender::Http2(mut sender) => match sender.ready().await {
                    Err(_) if kept => continue,
                    Err(e) => return Err(Unanswered { error: e.into(), request: Some(request.into()) }),
                    Ok(()) => {
                        to_http2(&mut request, origin)?;
                        sender.try_send_request(request).await.map(|response| (response, None))
                    }
                },
            };
            let mut failure = match sent {
                Ok((response, sender)) => return Ok((response, Lease { origins: self.clone(), sender })),
                Err(failure) => failure,
            };
            request = match failure.take_message().or(again) {
                Some(request) if kept => request,
                unsent => return Err(Unanswered { error: failure.into_error().into(), request: unsent.map(Box::new) }),
            };
        }
    }

    /// A connection for a request that found none, and whether it was there after all. Until
    /// a server is known to speak HTTP/1.1, requests that come together wait for the first
    /// one's connection, which may do for all of them.
    async fn connection(&self, origin: &Origin) -> Result<(Sender, bool), BoxError> {
        if !self.http2 || !origin.tls {
            return Ok((self.connect(origin).await?, false));
        }
        let asked = Instant::now();
        let mut learned = self.learned.lock().await;
        if learned.http11.contains(origin) {
            drop(learned);
            return Ok((self.connect(origin).await?, false));
        }
        if let Some(sender) = self.take(origin) {
            return Ok((sender, true));
        }
        if let Some((_, _, why)) = learned.failed.as_ref().filter(|(o, at, _)| o == origin && *at >= asked) {
            return Err(why.clone().into());
        }
        let sender = match self.connect(origin).await {
            Ok(sender) => sender,
            Err(e) => {
                learned.failed = Some((origin.clone(), Instant::now(), described(&*e)));
                return Err(e);
            }
        };
        match &sender {
            Sender::Http11(_) => learned.http11.push(origin.clone()),
            Sender::Http2(shared) => self.keep(origin.clone(), Sender::Http2(shared.clone())),
        }
        Ok((sender, false))
    }

    async fn connect(&self, origin: &Origin) -> Result<Sender, BoxError> {
        let message = format!("flow #{} connecting to {}://{}", self.flow, origin.scheme(), origin.authority());
        self.ctx.log(Level::Debug, &message);
        let stream = upstream::connect(&self.ctx, &origin.address, origin.port).await?;
        let stream = Upstream::new(stream, self.ctx.clone(), self.flow);
        if !origin.tls {
            return Ok(self.http11(Box::new(Compat(stream))).await?);
        }
        // What the app itself could not have spoken is not offered on its behalf.
        let alpn = if self.http2 { RELAYED_WITH_H2 } else { RELAYED_HTTP11 };
        let alpn = alpn.iter().map(|protocol| protocol.to_vec()).collect();
        let name = ServerName::try_from(origin.name.clone())?;
        let mut session = ClientConnection::new_with_alpn(self.tls.clone(), name, alpn)?;
        session.set_buffer_limit(Some(TLS_BUFFER_LIMIT));
        let mut stream = Box::new(TlsStream::new(stream, session, Vec::new(), Vec::new()));
        tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.handshake()).await??;
        if stream.session().alpn_protocol() != Some(ALPN_H2) {
            return Ok(self.http11(stream).await?);
        }
        let (sender, connection) = http2::Builder::new(Spawn)
            .initial_stream_window_size(STREAM_WINDOW)
            .initial_connection_window_size(CONNECTION_WINDOW)
            .max_send_buf_size(SEND_BUFFER)
            .adaptive_window(false)
            .max_header_list_size(HEADER_LIST)
            .handshake::<_, Relayed>(stream)
            .await?;
        self.drive(async move {
            let _ = connection.await;
        });
        Ok(Sender::Http2(sender))
    }

    async fn http11(&self, stream: Stream) -> hyper::Result<Sender> {
        let (sender, connection) = http1::Builder::new()
            .preserve_header_case(true)
            .title_case_headers(true)
            .max_buf_size(HTTP11_BUFFER)
            .max_headers(HTTP11_FIELDS)
            .handshake::<_, Relayed>(stream)
            .await?;
        let (ctx, flow) = (self.ctx.clone(), self.flow);
        self.drive(async move {
            if let Err(e) = connection.with_upgrades().await {
                ctx.log(Level::Debug, &format!("flow #{flow} http/1.1 upstream: {e:?}"));
            }
        });
        Ok(Sender::Http11(sender))
    }
}

/// `request` once more, when sending it twice does no harm: its method says so (RFC 9110,
/// 9.2.2) and it has no body.
fn repeatable(request: &Request<Relayed>) -> Option<Request<Relayed>> {
    if !request.method().is_idempotent() {
        return None;
    }
    let mut again = Request::new(request.body().empty_again()?);
    *again.method_mut() = request.method().clone();
    *again.uri_mut() = request.uri().clone();
    *again.version_mut() = request.version();
    *again.headers_mut() = request.headers().clone();
    Some(again)
}

/// An error with what caused it: hyper's own message names only the stage that failed.
pub fn described(error: &(dyn Error + 'static)) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text = format!("{text}: {cause}");
        source = cause.source();
    }
    text
}

// MARK: - Between the protocols

/// Gives a request the form of an HTTP/1.1 one: the authority in a `Host` header, the path
/// alone in the request line, one `Cookie` field. One an HTTP/1.1 app sent its own server
/// has a form that server takes: a whole URL, when it is a proxy.
fn to_http11(request: &mut Request<Relayed>, origin: &Origin, home: bool) {
    if home && request.version() != Version::HTTP_2 {
        return;
    }
    *request.version_mut() = Version::HTTP_11;
    let authority = request.uri().authority().map_or_else(|| origin.authority(), Authority::to_string);
    let target = request.uri().path_and_query().cloned().unwrap_or_else(|| PathAndQuery::from_static("/"));
    *request.uri_mut() = Uri::from(target);
    let headers = request.headers_mut();
    if !headers.contains_key(header::HOST) {
        if let Ok(host) = HeaderValue::from_str(&authority) {
            headers.insert(header::HOST, host);
        }
    }
    let cookies: Vec<&[u8]> = headers.get_all(header::COOKIE).iter().map(HeaderValue::as_bytes).collect();
    if cookies.len() > 1 {
        if let Ok(cookie) = HeaderValue::from_bytes(&cookies.join(&b"; "[..])) {
            headers.insert(header::COOKIE, cookie);
        }
    }
}

/// Gives a request the form of an HTTP/2 one: scheme and authority in the URI, taken from
/// its `Host` header, and nothing that describes an HTTP/1.1 connection.
pub fn to_http2(request: &mut Request<Relayed>, origin: &Origin) -> Result<(), http::Error> {
    let host = request.headers_mut().remove(header::HOST);
    let named = host.as_ref().and_then(|host| Authority::try_from(host.as_bytes()).ok());
    let mut uri = std::mem::take(request.uri_mut()).into_parts();
    uri.scheme = Some(if origin.tls { Scheme::HTTPS } else { Scheme::HTTP });
    uri.authority = match named.or(uri.authority) {
        Some(authority) => Some(authority),
        None => Some(Authority::try_from(origin.authority())?),
    };
    uri.path_and_query.get_or_insert_with(|| PathAndQuery::from_static("/"));
    *request.uri_mut() = Uri::from_parts(uri)?;
    *request.version_mut() = Version::HTTP_2;
    let headers = request.headers_mut();
    drop_hop_by_hop(headers);
    if headers.get(header::TE).is_some_and(|te| te != "trailers") {
        headers.remove(header::TE);
    }
    Ok(())
}

/// Removes the fields that describe one HTTP/1.1 connection, those `Connection` names
/// included.
pub fn drop_hop_by_hop(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect();
    for name in named.iter().chain(&HOP_BY_HOP) {
        headers.remove(name);
    }
}

// MARK: - Transport

/// An upstream socket, counted as the HTTP/1.1 relay counts it; its reads wait while
/// headroom is low, as that relay's do.
pub struct Upstream {
    stream: TcpStream,
    ctx: Arc<Ctx>,
    id: u64,
    pause: Option<Pin<Box<Sleep>>>,
    /// While a read is held: when it goes ahead without the headroom.
    held_until: Option<Instant>,
}

impl Upstream {
    pub fn new(stream: TcpStream, ctx: Arc<Ctx>, id: u64) -> Upstream {
        Upstream { stream, ctx, id, pause: None, held_until: None }
    }
}

impl AsyncRead for Upstream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if let Some(pause) = this.pause.as_mut() {
                ready!(pause.as_mut().poll(cx));
                this.pause = None;
            }
            let now = Instant::now();
            if !this.ctx.reads_held() || this.held_until.is_some_and(|until| until <= now) {
                break;
            }
            if this.held_until.is_none() {
                this.held_until = Some(now + HEADROOM_HOLD);
                this.ctx.shared.stats().headroom_pauses += 1;
            }
            this.pause = Some(Box::pin(tokio::time::sleep(PAUSE)));
        }
        let before = buf.filled().len();
        ready!(Pin::new(&mut this.stream).poll_read(cx, buf))?;
        this.held_until = None;
        let read = buf.filled().len() - before;
        if read > 0 {
            this.ctx.record_server_read(this.id, read);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Upstream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_origin_is_a_scheme_a_host_and_a_port() {
        let origin = Origin::parse("https://API.example.test/").unwrap();
        assert_eq!((origin.tls, origin.name.as_str(), origin.port), (true, "api.example.test", 443));
        assert_eq!(origin.authority(), "api.example.test");
        let origin = Origin::parse(" http://10.0.0.2:3000 ").unwrap();
        assert_eq!((origin.scheme(), origin.address.as_str(), origin.port), ("http", "10.0.0.2", 3000));
        assert_eq!(origin.authority(), "10.0.0.2:3000");
        let origin = Origin::parse("http://[::1]:8080").unwrap();
        assert_eq!((origin.address.as_str(), origin.authority().as_str()), ("::1", "[::1]:8080"));
        for text in ["", "example.test", "ftp://example.test", "https://", "/path"] {
            assert_eq!(Origin::parse(text), None, "{text:?}");
        }
    }

    #[test]
    fn fields_of_one_connection_are_dropped() {
        let mut headers = HeaderMap::new();
        for (name, value) in [("connection", "Keep-Alive, X-Own"), ("keep-alive", "timeout=5"), ("x-own", "1"), ("x-kept", "2")] {
            headers.insert(HeaderName::from_static(name), HeaderValue::from_static(value));
        }
        drop_hop_by_hop(&mut headers);
        assert_eq!(headers.len(), 1);
        assert_eq!(headers["x-kept"], "2");
    }
}
