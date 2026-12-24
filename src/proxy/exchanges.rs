//! Decrypted connections relayed exchange by exchange: HTTP/2 ones, and HTTP/1.1 ones to a
//! host that rewriting rules cover. hyper serves the app on one side and drives the server
//! on the other: each request the app sends is sent on as it arrives, its body and trailers
//! streamed through in both directions, after the rules that match it had their say.

use std::future::{poll_fn, Future};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{ready, Context, Poll};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderValue};
use http::uri::Authority;
use http::{request, response, Method, Request, Response, StatusCode, Version};
use http_body::{Body, Frame, SizeHint};
use hyper::body::Incoming;
use hyper::client::conn::http2::SendRequest;
use hyper::upgrade::OnUpgrade;
use rustls::ClientConfig;
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio::time::Sleep;

use crate::conn::Sessions;
use crate::http1::{Capture, Event, EventKind};
use crate::proxy::capture::{Assembler, CaptureSession, Sent};
use crate::proxy::flow::{Flow, FlowIo};
use crate::proxy::host::Level;
use crate::proxy::origins::{
    described, drop_hop_by_hop, to_http2, BoxError, Lease, Origin, Origins, Stream, Unanswered, Upstream,
    CONNECTION_WINDOW, HEADER_LIST, HTTP11_BUFFER, HTTP11_FIELDS, SEND_BUFFER, STREAM_WINDOW,
};
use crate::proxy::rewrite::{FileBody, Replacement, Rewrite};
use crate::proxy::slots::{self, Evictable};
use crate::proxy::tls::{Compat, TlsStream};
use crate::proxy::Ctx;

const MAX_STREAMS: u32 = 32;
/// How long the other side may take to finish once one side's connection has ended.
const WIND_DOWN: Duration = Duration::from_secs(2);
/// How long an idle connection asked to close for a waiting one has to end after
/// GOAWAY. hyper ends it once the app answers the PING sent with the GOAWAY, which an
/// app the system suspended in the background does not do; the connection is then cut.
/// Well under the wait for a slot, so that the waiting connection still gets this one.
const CLOSE_GRACE: Duration = Duration::from_millis(500);

/// How one connection went.
pub struct Totals {
    pub graceful: bool,
    pub requests: u64,
    pub responses: u64,
    pub last_status: i32,
    pub plaintext_up: u64,
    pub plaintext_down: u64,
    pub upgraded: bool,
    pub message: String,
}

/// A connection to relay, its handshakes done.
pub struct Connection<'a> {
    pub ctx: Arc<Ctx>,
    pub flow: &'a Flow,
    pub http2: bool,
    /// The server the app connected to, by the name it asked for: the only one its
    /// certificate covers.
    pub home: Origin,
    /// For connections to other servers, and more to this one.
    pub client_config: Arc<ClientConfig>,
    pub mode: Capture,
    pub capture: Option<(Arc<CaptureSession>, Assembler)>,
    pub evictable: Option<Arc<Evictable>>,
    pub app: Stream,
    pub upstream: Stream,
}

/// Both sides of a decrypted connection. Boxed, and made outside the future that uses them:
/// it would keep room for every place they pass through.
pub fn decrypted(ctx: &Arc<Ctx>, flow: &Flow, stream: TcpStream, sessions: Box<Sessions>) -> (Stream, Stream) {
    let sessions = *sessions;
    let upstream = Upstream::new(stream, ctx.clone(), flow.id);
    (
        Box::new(TlsStream::new(FlowIo::new(ctx.clone(), flow), sessions.app, sessions.app_received, sessions.to_app)),
        Box::new(TlsStream::new(upstream, sessions.upstream, sessions.upstream_received, sessions.to_upstream)),
    )
}

/// Both sides of a plain HTTP connection.
pub fn plain(ctx: &Arc<Ctx>, flow: &Flow, app: FlowIo, stream: TcpStream) -> (Stream, Stream) {
    (Box::new(Compat(app)), Box::new(Compat(Upstream::new(stream, ctx.clone(), flow.id))))
}

/// Runs until both connections have ended. The caller closes the flow.
pub async fn relay(connection: Connection<'_>) -> Totals {
    let Connection { ctx, flow, http2, home, client_config, mode, capture, evictable, app, upstream } = connection;
    let exchanges = Arc::new(Exchanges {
        next: AtomicU64::new(0),
        requests: AtomicU64::new(0),
        responses: AtomicU64::new(0),
        completed: AtomicU64::new(0),
        ended: AtomicU64::new(0),
        last_status: AtomicI32::new(0),
        up: AtomicU64::new(0),
        down: AtomicU64::new(0),
        http2,
        origins: Arc::new(Origins::new(ctx.clone(), flow.id, home, client_config, http2)),
        bodies: mode == Capture::HeadsAndBodies,
        recorder: capture.filter(|_| mode != Capture::None).map(|(session, mut assembler)| {
            if http2 {
                assembler.protocol = "h2".into();
            }
            Recorder { session, assembler: Mutex::new(assembler), finished: AtomicBool::new(false) }
        }),
        evictable,
        tunnel: Mutex::new(None),
        ctx,
    });
    let (graceful, message) = if http2 {
        Box::pin(run_http2(flow, app, upstream, &exchanges)).await
    } else {
        Box::pin(run_http11(flow, app, upstream, &exchanges)).await
    };
    // A protocol the connection switched to outlives the server that agreed to it.
    let tunnel = exchanges.tunnel.lock().unwrap_or_else(PoisonError::into_inner).take();
    let upgraded = tunnel.is_some();
    if let Some(tunnel) = tunnel {
        let _ = tunnel.await;
    }
    exchanges.origins.close(WIND_DOWN).await;
    if let Some(recorder) = exchanges.recorder.as_ref() {
        recorder.finish();
    }
    let load = |n: &AtomicU64| n.load(Ordering::Relaxed);
    Totals {
        graceful,
        requests: load(&exchanges.requests),
        responses: load(&exchanges.responses),
        last_status: exchanges.last_status.load(Ordering::Relaxed),
        plaintext_up: load(&exchanges.up),
        plaintext_down: load(&exchanges.down),
        upgraded,
        message,
    }
}

/// HTTP/1.1: the app's connection stays when the server's closes, which it also does when a
/// rule replaces a response still arriving; the next request opens another.
async fn run_http11(flow: &Flow, app: Stream, upstream: Stream, exchanges: &Arc<Exchanges>) -> (bool, String) {
    let ctx = &exchanges.ctx;
    if let Err(e) = exchanges.origins.adopt_http11(upstream).await {
        return (false, format!("upstream http/1.1: {e:?}"));
    }
    let service = {
        let exchanges = exchanges.clone();
        hyper::service::service_fn(move |request| exchanges.clone().forward(None, request))
    };
    let mut server = Box::pin(
        hyper::server::conn::http1::Builder::new()
            .half_close(true)
            .preserve_header_case(true)
            .title_case_headers(true)
            .auto_date_header(false)
            .max_buf_size(HTTP11_BUFFER)
            .max_headers(HTTP11_FIELDS)
            .serve_connection(app, service)
            .with_upgrades(),
    );
    let mut closing = false;
    let served = loop {
        tokio::select! {
            served = &mut server => break served,
            () = slots::asked(exchanges.evictable.as_deref()), if !closing => {
                if exchanges.is_idle() {
                    closing = true;
                    ctx.shared.stats().evictions += 1;
                    ctx.log(Level::Debug, &format!("decrypt #{} closing while idle, for a new connection", flow.id));
                    server.as_mut().graceful_shutdown();
                } else if let Some(evictable) = exchanges.evictable.as_ref() {
                    evictable.set_idle(false);
                    evictable.decline();
                }
            }
        }
    };
    match served {
        Ok(()) => (true, String::new()),
        Err(e) if exchanges.app_left(&e) => (true, String::new()),
        Err(e) => (false, format!("app: {e:?}")),
    }
}

async fn run_http2(flow: &Flow, app: Stream, upstream: Stream, exchanges: &Arc<Exchanges>) -> (bool, String) {
    let ctx = &exchanges.ctx;
    let handshake = hyper::client::conn::http2::Builder::new(Spawn)
        .initial_stream_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONNECTION_WINDOW)
        .max_send_buf_size(SEND_BUFFER)
        .adaptive_window(false)
        .max_header_list_size(HEADER_LIST)
        .handshake::<_, Relayed>(upstream)
        .await;
    let (sender, client) = match handshake {
        Ok(pair) => pair,
        Err(e) => return (false, format!("upstream h2 handshake: {e:?}")),
    };
    let service = {
        let exchanges = exchanges.clone();
        hyper::service::service_fn(move |request| exchanges.clone().forward(Some(sender.clone()), request))
    };
    let mut server = Box::pin(
        hyper::server::conn::http2::Builder::new(Spawn)
            .initial_stream_window_size(STREAM_WINDOW)
            .initial_connection_window_size(CONNECTION_WINDOW)
            .max_send_buf_size(SEND_BUFFER)
            .max_concurrent_streams(MAX_STREAMS)
            .adaptive_window(false)
            .max_header_list_size(HEADER_LIST)
            .serve_connection(app, service),
    );
    let mut client = Box::pin(client);
    // Set once the connection is asked to close while idle: when it is to be cut.
    let mut closing: Option<Pin<Box<Sleep>>> = None;
    loop {
        tokio::select! {
            served = &mut server => {
                if closing.is_some() {
                    ctx.shared.stats().evictions += 1;
                }
                // The service goes with the server, and with it the last handle on the
                // upstream connection, which then ends once its streams have.
                drop(server);
                let served = served.or_else(|e| if exchanges.app_left(&e) { Ok(()) } else { Err(e) });
                let driven = tokio::time::timeout(WIND_DOWN, client).await;
                return ended(("app", served), ("upstream", driven));
            }
            driven = &mut client => {
                if closing.is_some() {
                    ctx.shared.stats().evictions += 1;
                }
                // The server is gone: tell the app, and let its streams finish.
                server.as_mut().graceful_shutdown();
                let served = tokio::time::timeout(WIND_DOWN, server).await;
                return ended(("upstream", driven), ("app", served));
            }
            () = slots::asked(exchanges.evictable.as_deref()), if closing.is_none() => {
                // GOAWAY: the app opens no new stream here, and the server ends once
                // the streams it has are done.
                if exchanges.is_idle() {
                    let message = format!("decrypt #{} closing while idle, for a new connection", flow.id);
                    ctx.log(Level::Debug, &message);
                    server.as_mut().graceful_shutdown();
                    closing = Some(Box::pin(tokio::time::sleep(CLOSE_GRACE)));
                } else if let Some(evictable) = exchanges.evictable.as_ref() {
                    evictable.set_idle(false);
                    evictable.decline();
                }
            }
            () = due(&mut closing) => {
                if exchanges.is_idle() {
                    let mut stats = ctx.shared.stats();
                    stats.evictions += 1;
                    stats.evictions_cut += 1;
                    drop(stats);
                    let message = format!("decrypt #{} cut: the app did not end it after GOAWAY", flow.id);
                    ctx.log(Level::Debug, &message);
                    return (true, String::new());
                }
                // A stream the app opened before the GOAWAY reached it: look again once
                // that may have ended.
                closing = Some(Box::pin(tokio::time::sleep(CLOSE_GRACE)));
            }
        }
    }
}

/// Ends when `closing` is due; never while it is None.
async fn due(closing: &mut Option<Pin<Box<Sleep>>>) {
    match closing.as_mut() {
        Some(sleep) => sleep.as_mut().await,
        None => std::future::pending().await,
    }
}

/// Graceful when both connections ended without an error; otherwise what failed first.
fn ended(
    (first, done): (&str, hyper::Result<()>),
    (second, then): (&str, Result<hyper::Result<()>, tokio::time::error::Elapsed>),
) -> (bool, String) {
    match (done, then) {
        (Ok(()), Ok(Ok(()))) => (true, String::new()),
        (Err(e), _) => (false, format!("{first}: {e:?}")),
        (Ok(()), Ok(Err(e))) => (false, format!("{second}: {e:?}")),
        (Ok(()), Err(_)) => (false, format!("{second} did not finish")),
    }
}

/// hyper runs each stream, and the upstream connection's I/O, as a task of its own.
#[derive(Clone, Copy)]
pub(super) struct Spawn;

impl<F> hyper::rt::Executor<F> for Spawn
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, future: F) {
        tokio::spawn(future);
    }
}

// MARK: - Exchanges

/// What the connection's exchanges share.
struct Exchanges {
    ctx: Arc<Ctx>,
    next: AtomicU64,
    requests: AtomicU64,
    responses: AtomicU64,
    last_status: AtomicI32,
    /// Exchanges whose response the app was given whole.
    completed: AtomicU64,
    /// Exchanges that ended however they did: given whole, reset by the app, or failed.
    ended: AtomicU64,
    /// Plaintext each way: heads as recorded, bodies as relayed.
    up: AtomicU64,
    down: AtomicU64,
    /// The app speaks HTTP/2.
    http2: bool,
    origins: Arc<Origins>,
    bodies: bool,
    recorder: Option<Recorder>,
    evictable: Option<Arc<Evictable>>,
    /// What an HTTP/1.1 connection became when it switched protocols.
    tunnel: Mutex<Option<JoinHandle<()>>>,
}

impl Exchanges {
    /// An exchange ended, and every stream opened since has too. A stream the app reset
    /// or the server failed has ended: an app that cancels a request, as one does for an
    /// image scrolled away, keeps the connection for others, and the connection would
    /// otherwise count as busy, holding its decrypt slot, until the app closed it.
    fn is_idle(&self) -> bool {
        let ended = self.ended.load(Ordering::Acquire);
        ended > 0 && ended == self.requests.load(Ordering::Acquire)
    }

    /// An app that is done with a connection sends GOAWAY and closes it, and the server's
    /// own last frames then fail to write. Once every response went through whole, such a
    /// write error is how the app left, not a failure.
    fn app_left(&self, error: &hyper::Error) -> bool {
        let io = std::error::Error::source(error).is_some_and(|s| s.is::<io::Error>());
        io && self.completed.load(Ordering::Acquire) == self.requests.load(Ordering::Acquire)
    }

    /// `home` is the HTTP/2 connection to the app's own server; an HTTP/1.1 one is among
    /// the origins' connections.
    async fn forward(
        self: Arc<Self>,
        home: Option<SendRequest<Relayed>>,
        mut request: Request<Incoming>,
    ) -> Result<Response<Relayed>, BoxError> {
        let sequence = self.next.fetch_add(1, Ordering::Relaxed);
        self.requests.fetch_add(1, Ordering::AcqRel);
        if let Some(evictable) = self.evictable.as_ref() {
            evictable.set_idle(false);
        }
        // Ends with this future when hyper drops it before a response, and otherwise
        // with the response's body.
        let head_only = request.method() == Method::HEAD;
        let exchange = Exchange { exchanges: self.clone(), sequence, whole: false, head_only };
        let upgrade = request.headers().contains_key(header::UPGRADE).then(|| hyper::upgrade::on(&mut request));
        let (parts, body) = request.into_parts();
        let head = request_head(&parts);
        self.up.fetch_add(head.len() as u64, Ordering::Relaxed);
        let elsewhere = |a: &Authority| !a.host().eq_ignore_ascii_case(&self.origins.home.name);
        if self.http2 && parts.uri.authority().is_some_and(elsewhere) {
            // The upstream connection is to another server, and the leaf names only that
            // one: the client should not have sent this here.
            self.record(EventKind::RequestHead, sequence, 0, head);
            let mut parts = Response::new(()).into_parts().0;
            parts.status = StatusCode::MISDIRECTED_REQUEST;
            return Ok(self.respond(sequence, parts, Source::Nothing, None, Some(exchange)));
        }
        if let Some(rewrite) = self.rules_for(&parts) {
            return Box::pin(self.rewrite(exchange, home, rewrite, Request::from_parts(parts, body), head, upgrade)).await;
        }
        self.record(EventKind::RequestHead, sequence, 0, head);
        let request = Request::from_parts(parts, Relayed::up(Source::Stream(body), self.clone(), sequence));
        let (response, lease) = self.send(home, None, request).await.map_err(|unanswered| unanswered.error)?;
        if response.status() == StatusCode::SWITCHING_PROTOCOLS {
            return Ok(self.switch(exchange, response, upgrade));
        }
        let (parts, body) = response.into_parts();
        Ok(self.respond(sequence, parts, Source::Stream(body), lease, Some(exchange)))
    }

    /// The rules as they are now: a connection already open follows a change.
    fn rules_for(&self, parts: &request::Parts) -> Option<Rewrite> {
        let rules = self.ctx.rewriting();
        if rules.len() == 0 {
            return None;
        }
        let field = parts.headers.get(header::HOST).and_then(|host| Authority::try_from(host.as_bytes()).ok());
        let host = parts.uri.authority().or(field.as_ref()).map_or(self.origins.home.name.as_str(), Authority::host);
        let host = host.trim_start_matches('[').trim_end_matches(']');
        rules.matching(&parts.method, host, parts.uri.path_and_query())
    }

    /// Sends a request to `origin`, or to the app's own server.
    async fn send(
        &self,
        home: Option<SendRequest<Relayed>>,
        origin: Option<&Origin>,
        request: Request<Relayed>,
    ) -> Result<(Response<Incoming>, Option<Lease>), Unanswered> {
        let origin = origin.unwrap_or(&self.origins.home);
        if let Some(mut home) = home.filter(|_| *origin == self.origins.home) {
            home.ready().await?;
            return Ok((home.send_request(request).await?, None));
        }
        let (response, lease) = Box::pin(self.origins.send(origin, request)).await?;
        Ok((response, Some(lease)))
    }

    /// An exchange some rules apply to.
    async fn rewrite(
        self: Arc<Self>,
        exchange: Exchange,
        home: Option<SendRequest<Relayed>>,
        rewrite: Rewrite,
        request: Request<Incoming>,
        head: Vec<u8>,
        upgrade: Option<OnUpgrade>,
    ) -> Result<Response<Relayed>, BoxError> {
        let sequence = exchange.sequence;
        let (mut parts, body) = request.into_parts();
        if rewrite.answers() {
            self.record_rewritten(sequence, head, None, &rewrite);
            // Read first, as a server would: an app still sending when the answer comes and
            // the connection closes may never read it.
            drain(Relayed::up(Source::Stream(body), self.clone(), sequence)).await?;
            let mut parts = Response::new(()).into_parts().0;
            parts.headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            return Ok(self.finish(exchange, &rewrite, parts, Source::Nothing, None));
        }
        let (replaced, origin) = match rewrite.change_request(&mut parts) {
            Ok(changes) => changes,
            Err(e) => {
                self.record_rewritten(sequence, head, None, &rewrite);
                drain(Relayed::up(Source::Stream(body), self.clone(), sequence)).await?;
                return Ok(self.fail(exchange, &format!("The request could not be rewritten: {e}")));
            }
        };
        let destination = origin.as_ref().unwrap_or(&self.origins.home);
        let server = origin.as_ref().map(|origin| format!("{}://{}", origin.scheme(), origin.authority()));
        let sent = Sent { head: request_head(&parts), server };
        self.record_rewritten(sequence, head, Some(sent), &rewrite);
        let source = match replaced {
            Some(file) => {
                drain(body).await?;
                Source::File(file)
            }
            None => Source::Stream(body),
        };
        let mut request = Request::from_parts(parts, Relayed::up(source, self.clone(), sequence));
        if self.http2 {
            to_http2(&mut request, destination)?;
        }
        let (response, lease) = match self.send(home, origin.as_ref(), request).await {
            Ok(answered) => answered,
            // The app knows nothing of that server. Closing on it, as when its own fails,
            // would not say which one could not be reached.
            Err(Unanswered { error, request }) if *destination != self.origins.home => {
                if let Some(body) = request.map(|request| request.into_body()) {
                    // A rule's own body has nobody waiting to send it, and was not sent.
                    if matches!(body.source, Source::Stream(_)) {
                        drain(body).await?;
                    }
                }
                let server = format!("{}://{}", destination.scheme(), destination.authority());
                return Ok(self.fail(exchange, &format!("{server} could not be reached: {}", described(&*error))));
            }
            Err(unanswered) => return Err(unanswered.error),
        };
        if response.status() == StatusCode::SWITCHING_PROTOCOLS {
            return Ok(self.switch(exchange, response, upgrade));
        }
        let (parts, body) = response.into_parts();
        Ok(self.finish(exchange, &rewrite, parts, Source::Stream(body), lease))
    }

    /// Answers an exchange with what the rules make of `parts` and `source`.
    fn finish(
        self: Arc<Self>,
        exchange: Exchange,
        rewrite: &Rewrite,
        mut parts: response::Parts,
        source: Source,
        lease: Option<Lease>,
    ) -> Response<Relayed> {
        let replacement = match rewrite.change_response(&mut parts, exchange.head_only) {
            Ok(Replacement::None) => return self.respond(exchange.sequence, parts, source, lease, Some(exchange)),
            Ok(Replacement::Nothing) => Source::Nothing,
            Ok(Replacement::Body(file)) => Source::File(file),
            Err(e) => return self.fail(exchange, &format!("The response could not be replaced: {e}")),
        };
        // The server's body goes unread: HTTP/2 resets its stream, HTTP/1.1 closes the
        // connection unless the body was there already.
        drop(source);
        drop(lease);
        self.respond(exchange.sequence, parts, replacement, None, Some(exchange))
    }

    /// Answers for a rule that could not be carried out, saying why.
    fn fail(self: Arc<Self>, exchange: Exchange, message: &str) -> Response<Relayed> {
        self.ctx.log(Level::Debug, &format!("rewriting failed: {message}"));
        let mut parts = Response::new(()).into_parts().0;
        parts.status = StatusCode::BAD_GATEWAY;
        parts.headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
        parts.headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        let text = Source::Text((!exchange.head_only).then(|| Bytes::from(format!("{message}\n"))));
        self.respond(exchange.sequence, parts, text, None, Some(exchange))
    }

    /// The server agreed to another protocol (WebSocket): from here on bytes are copied both
    /// ways, and nothing of them is recorded.
    fn switch(self: Arc<Self>, mut exchange: Exchange, mut response: Response<Incoming>, app: Option<OnUpgrade>) -> Response<Relayed> {
        let server = hyper::upgrade::on(&mut response);
        let sequence = exchange.sequence;
        let response = self.clone().respond(sequence, response.into_parts().0, Source::Nothing, None, None);
        self.record(EventKind::Upgraded, sequence, 101, Vec::new());
        exchange.whole = true;
        let tunnel = tokio::spawn(async move {
            // The connection is in use for as long as this runs.
            let _exchange = exchange;
            let Some(app) = app else { return };
            if let (Ok(app), Ok(server)) = tokio::join!(app, server) {
                let _ = tokio::io::copy_bidirectional(&mut Compat(app), &mut Compat(server)).await;
            }
        });
        *self.tunnel.lock().unwrap_or_else(PoisonError::into_inner) = Some(tunnel);
        response
    }

    fn respond(
        self: Arc<Self>,
        sequence: u64,
        mut parts: response::Parts,
        source: Source,
        lease: Option<Lease>,
        exchange: Option<Exchange>,
    ) -> Response<Relayed> {
        if self.http2 && parts.version != Version::HTTP_2 {
            drop_hop_by_hop(&mut parts.headers);
            parts.version = Version::HTTP_2;
        } else if !self.http2 {
            parts.version = Version::HTTP_11;
        }
        let status = i32::from(parts.status.as_u16());
        self.responses.fetch_add(1, Ordering::Relaxed);
        self.last_status.store(status, Ordering::Relaxed);
        let head = response_head(&parts);
        self.down.fetch_add(head.len() as u64, Ordering::Relaxed);
        self.record(EventKind::ResponseHead, sequence, status, head);
        Response::from_parts(parts, Relayed { source, exchanges: self, sequence, direction: Direction::Down, ended: false, _lease: lease, exchange })
    }

    fn body(&self, sequence: u64, direction: Direction, data: &Bytes) {
        let total = if direction == Direction::Up { &self.up } else { &self.down };
        total.fetch_add(data.len() as u64, Ordering::Relaxed);
        if self.bodies && !data.is_empty() {
            let kind = if direction == Direction::Up { EventKind::RequestBody } else { EventKind::ResponseBody };
            self.record(kind, sequence, 0, data.to_vec());
        }
    }

    fn record(&self, kind: EventKind, sequence: u64, status: i32, data: Vec<u8>) {
        if let Some(recorder) = self.recorder.as_ref() {
            recorder.offer(Event { kind, sequence, status, data });
        }
    }

    /// The request's head, for an exchange rules apply to: as the app sent it, and as it
    /// was sent on.
    fn record_rewritten(&self, sequence: u64, head: Vec<u8>, sent: Option<Sent>, rewrite: &Rewrite) {
        if let Some(recorder) = self.recorder.as_ref() {
            recorder.offer_rewritten(sequence, head, sent, rewrite.names());
        }
    }
}

/// The capture's records for one connection, which its streams add to from their tasks.
struct Recorder {
    session: Arc<CaptureSession>,
    assembler: Mutex<Assembler>,
    finished: AtomicBool,
}

impl Recorder {
    fn offer(&self, event: Event) {
        let mut assembler = self.assembler.lock().unwrap_or_else(PoisonError::into_inner);
        if !self.finished.load(Ordering::Acquire) {
            assembler.record(&self.session, event, SystemTime::now());
        }
    }

    fn offer_rewritten(&self, sequence: u64, head: Vec<u8>, sent: Option<Sent>, rules: Vec<String>) {
        let mut assembler = self.assembler.lock().unwrap_or_else(PoisonError::into_inner);
        if !self.finished.load(Ordering::Acquire) {
            assembler.record_rewritten(&self.session, sequence, head, sent, rules, SystemTime::now());
        }
    }

    /// Writes what is still open; streams still running after this add nothing.
    fn finish(&self) {
        let mut assembler = self.assembler.lock().unwrap_or_else(PoisonError::into_inner);
        self.finished.store(true, Ordering::Release);
        for action in assembler.finish(SystemTime::now()) {
            self.session.offer(action);
        }
    }
}

/// An HTTP/1.1-style head for the capture, which records both protocols alike: over HTTP/2
/// the pseudo-headers become the request line, and `:authority` a `host` header unless the
/// app sent one.
fn request_head(parts: &request::Parts) -> Vec<u8> {
    let target = parts.uri.path_and_query().map_or("/", |p| p.as_str());
    let mut head = format!("{} {target} {}\r\n", parts.method, version_name(parts.version)).into_bytes();
    if !parts.headers.contains_key(header::HOST) {
        if let Some(authority) = parts.uri.authority() {
            head.extend_from_slice(format!("host: {authority}\r\n").as_bytes());
        }
    }
    append_headers(&mut head, &parts.headers);
    head
}

fn response_head(parts: &response::Parts) -> Vec<u8> {
    let mut head = format!("{} {}", version_name(parts.version), parts.status.as_u16()).into_bytes();
    if let Some(reason) = parts.status.canonical_reason().filter(|_| parts.version != Version::HTTP_2) {
        head.extend_from_slice(format!(" {reason}").as_bytes());
    }
    head.extend_from_slice(b"\r\n");
    append_headers(&mut head, &parts.headers);
    head
}

fn version_name(version: Version) -> &'static str {
    match version {
        Version::HTTP_2 => "HTTP/2",
        Version::HTTP_10 => "HTTP/1.0",
        _ => "HTTP/1.1",
    }
}

fn append_headers(head: &mut Vec<u8>, headers: &HeaderMap) {
    for (name, value) in headers {
        head.extend_from_slice(name.as_str().as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(value.as_bytes());
        head.extend_from_slice(b"\r\n");
    }
    head.extend_from_slice(b"\r\n");
}

/// One exchange from its request until its stream ends, counted as ended when dropped:
/// once its response went through whole, or when hyper drops the stream because the app
/// reset it or the server failed it.
struct Exchange {
    exchanges: Arc<Exchanges>,
    sequence: u64,
    whole: bool,
    /// A HEAD request, whose answer has no body.
    head_only: bool,
}

impl Drop for Exchange {
    fn drop(&mut self) {
        let exchanges = &self.exchanges;
        if !self.whole {
            exchanges.record(EventKind::Abandoned, self.sequence, 0, Vec::new());
        }
        exchanges.ended.fetch_add(1, Ordering::AcqRel);
        if let Some(evictable) = exchanges.evictable.as_ref() {
            evictable.set_idle(exchanges.is_idle());
        }
    }
}

// MARK: - Bodies

#[derive(Clone, Copy, PartialEq, Eq)]
enum Direction {
    Up,
    Down,
}

/// Where a body comes from.
enum Source {
    Nothing,
    /// The other side of the exchange.
    Stream(Incoming),
    /// A rule.
    File(FileBody),
    /// The proxy itself.
    Text(Option<Bytes>),
}

/// A body on its way through: frames pass unchanged, data is counted and recorded.
pub struct Relayed {
    source: Source,
    exchanges: Arc<Exchanges>,
    sequence: u64,
    direction: Direction,
    ended: bool,
    /// The connection a response came over, given back after its body (fields drop in
    /// order).
    _lease: Option<Lease>,
    /// A response's exchange, which ends with it.
    exchange: Option<Exchange>,
}

impl Relayed {
    fn up(source: Source, exchanges: Arc<Exchanges>, sequence: u64) -> Relayed {
        Relayed { source, exchanges, sequence, direction: Direction::Up, ended: false, _lease: None, exchange: None }
    }

    /// The same body for sending the request again; None when it has contents.
    pub fn empty_again(&self) -> Option<Relayed> {
        self.is_end_stream().then(|| Relayed::up(Source::Nothing, self.exchanges.clone(), self.sequence))
    }

    fn end(&mut self) {
        if self.ended {
            return;
        }
        self.ended = true;
        if self.direction == Direction::Up {
            self.exchanges.record(EventKind::RequestEnd, self.sequence, 0, Vec::new());
            return;
        }
        self.exchanges.completed.fetch_add(1, Ordering::AcqRel);
        self.exchanges.record(EventKind::ResponseEnd, self.sequence, 0, Vec::new());
        if let Some(mut exchange) = self.exchange.take() {
            exchange.whole = true;
        }
    }
}

impl Body for Relayed {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        let frame = match &mut this.source {
            Source::Nothing => None,
            Source::Stream(body) => ready!(Pin::new(body).poll_frame(cx)).map(|frame| frame.map_err(BoxError::from)),
            Source::File(file) => file.next().map(|piece| piece.map(Frame::data).map_err(BoxError::from)),
            Source::Text(text) => text.take().map(|text| Ok(Frame::data(text))),
        };
        match &frame {
            Some(Ok(frame)) => {
                if let Some(data) = frame.data_ref() {
                    this.exchanges.body(this.sequence, this.direction, data);
                }
            }
            None => this.end(),
            Some(Err(_)) => {}
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        match &self.source {
            Source::Nothing => true,
            Source::Stream(body) => body.is_end_stream(),
            Source::File(file) => file.left() == 0,
            Source::Text(text) => text.is_none(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match &self.source {
            Source::Nothing => SizeHint::with_exact(0),
            Source::Stream(body) => body.size_hint(),
            Source::File(file) => SizeHint::with_exact(file.left()),
            Source::Text(text) => SizeHint::with_exact(text.as_ref().map_or(0, |t| t.len() as u64)),
        }
    }
}

impl Drop for Relayed {
    /// hyper never polls a body that is empty from the start.
    fn drop(&mut self) {
        if self.is_end_stream() {
            self.end();
        }
    }
}

/// Reads a body to its end, and nothing more is done with it.
async fn drain<B>(mut body: B) -> Result<(), BoxError>
where
    B: Body + Unpin,
    B::Error: Into<BoxError>,
{
    while let Some(frame) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        frame.map_err(Into::into)?;
    }
    Ok(())
}
