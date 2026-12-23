//! Decrypted connections whose server chose HTTP/2. hyper serves the app on one TLS
//! session and drives the server on the other: each request the app sends is sent on as
//! it arrives, its body and trailers streamed through in both directions.

use std::future::Future;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{ready, Context, Poll};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use http::{request, response, HeaderMap, Request, Response, StatusCode};
use http_body::{Body, Frame, SizeHint};
use hyper::body::Incoming;
use hyper::client::conn::http2::SendRequest;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{Instant, Sleep};

use crate::conn::H2Sessions;
use crate::http1::{Capture, Event, EventKind};
use crate::proxy::capture::{Assembler, CaptureSession};
use crate::proxy::flow::{Flow, FlowIo};
use crate::proxy::memory::HEADROOM_HOLD;
use crate::proxy::slots::{self, Evictable};
use crate::proxy::tls::TlsStream;
use crate::proxy::Ctx;

/// What one connection may hold is bounded by these: the upstream's connection window,
/// plus a send buffer per stream, plus hyper's own state. Starting values, to be settled
/// on a device; hyper's defaults are megabytes.
const STREAM_WINDOW: u32 = 64 * 1024;
const CONNECTION_WINDOW: u32 = 256 * 1024;
const SEND_BUFFER: usize = 16 * 1024;
const MAX_STREAMS: u32 = 32;
const HEADER_LIST: u32 = 16 * 1024;
/// How long the other side may take to finish once one side's connection has ended.
const WIND_DOWN: Duration = Duration::from_secs(2);
/// How often a held upstream read checks again, as the relays' waits do.
const PAUSE: Duration = Duration::from_millis(20);
/// How long an idle connection asked to close for a waiting one has to end after
/// GOAWAY. hyper ends it once the app answers the PING sent with the GOAWAY, which an
/// app the system suspended in the background does not do; the connection is then cut.
/// Well under the wait for a slot, so that the waiting connection still gets this one.
const CLOSE_GRACE: Duration = Duration::from_millis(500);

/// How one HTTP/2 connection went.
pub struct Totals {
    pub graceful: bool,
    pub requests: u64,
    pub responses: u64,
    pub last_status: i32,
    pub plaintext_up: u64,
    pub plaintext_down: u64,
    pub message: String,
}

/// Runs until both connections have ended. The caller closes the flow. `host` is the
/// name the app asked for in its ClientHello, the only one its certificate covers.
#[allow(clippy::too_many_arguments)]
pub async fn relay(
    ctx: Arc<Ctx>,
    flow: &Flow,
    sessions: Box<H2Sessions>,
    stream: TcpStream,
    host: &str,
    mode: Capture,
    capture: Option<(Arc<CaptureSession>, Assembler)>,
    evictable: Option<Arc<Evictable>>,
) -> Totals {
    let exchanges = Arc::new(Exchanges {
        next: AtomicU64::new(0),
        requests: AtomicU64::new(0),
        responses: AtomicU64::new(0),
        completed: AtomicU64::new(0),
        ended: AtomicU64::new(0),
        last_status: AtomicI32::new(0),
        up: AtomicU64::new(0),
        down: AtomicU64::new(0),
        host: host.to_ascii_lowercase(),
        bodies: mode == Capture::HeadsAndBodies,
        recorder: capture.filter(|_| mode != Capture::None).map(|(session, mut assembler)| {
            assembler.protocol = "h2".into();
            Recorder { session, assembler: Mutex::new(assembler), finished: AtomicBool::new(false) }
        }),
        evictable,
    });
    let (graceful, message) = run(ctx, flow, sessions, stream, &exchanges).await;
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
        message,
    }
}

/// The sessions over their transports. Boxed, and made outside the future that uses them:
/// it would keep room for every place they pass through.
#[allow(clippy::type_complexity)]
fn streams(
    ctx: &Arc<Ctx>,
    flow: &Flow,
    stream: TcpStream,
    sessions: Box<H2Sessions>,
) -> (Box<TlsStream<FlowIo, rustls::ServerConnection>>, Box<TlsStream<Upstream, rustls::ClientConnection>>) {
    let sessions = *sessions;
    let upstream = Upstream { stream, ctx: ctx.clone(), id: flow.id, pause: None, held_until: None };
    (
        Box::new(TlsStream::new(FlowIo::new(ctx.clone(), flow), sessions.app, sessions.app_received, sessions.to_app)),
        Box::new(TlsStream::new(upstream, sessions.upstream, sessions.upstream_received, sessions.to_upstream)),
    )
}

async fn run(
    ctx: Arc<Ctx>,
    flow: &Flow,
    sessions: Box<H2Sessions>,
    stream: TcpStream,
    exchanges: &Arc<Exchanges>,
) -> (bool, String) {
    let (app, upstream) = streams(&ctx, flow, stream, sessions);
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
        hyper::service::service_fn(move |request| exchanges.clone().forward(sender.clone(), request))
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
                    ctx.log(crate::proxy::host::Level::Debug, &message);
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
                    ctx.log(crate::proxy::host::Level::Debug, &message);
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

/// The upstream socket, counted as the HTTP/1.1 relay counts it; its reads wait while
/// headroom is low, as that relay's do.
struct Upstream {
    stream: TcpStream,
    ctx: Arc<Ctx>,
    id: u64,
    pause: Option<Pin<Box<Sleep>>>,
    /// While a read is held: when it goes ahead without the headroom.
    held_until: Option<Instant>,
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

/// What the connection's streams share.
struct Exchanges {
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
    /// The ClientHello's server name, lowercased.
    host: String,
    bodies: bool,
    recorder: Option<Recorder>,
    evictable: Option<Arc<Evictable>>,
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

    async fn forward(
        self: Arc<Self>,
        mut sender: SendRequest<Relayed>,
        request: Request<Incoming>,
    ) -> hyper::Result<Response<Relayed>> {
        let sequence = self.next.fetch_add(1, Ordering::Relaxed);
        self.requests.fetch_add(1, Ordering::AcqRel);
        if let Some(evictable) = self.evictable.as_ref() {
            evictable.set_idle(false);
        }
        // Ends with this future when hyper drops it before a response, and otherwise
        // with the response's body.
        let exchange = Exchange { exchanges: self.clone(), sequence, whole: false };
        let (parts, body) = request.into_parts();
        let head = request_head(&parts);
        self.up.fetch_add(head.len() as u64, Ordering::Relaxed);
        self.record(EventKind::RequestHead, sequence, 0, head);
        if parts.uri.authority().is_some_and(|a| !a.host().eq_ignore_ascii_case(&self.host)) {
            // The upstream connection is to another server, and the leaf names only that
            // one: the client should not have sent this here.
            let mut response = Response::new(());
            *response.status_mut() = StatusCode::MISDIRECTED_REQUEST;
            let (parts, ()) = response.into_parts();
            return Ok(self.respond(exchange, parts, None));
        }
        let request = Request::from_parts(parts, Relayed::new(Some(body), self.clone(), sequence, Direction::Up, None));
        sender.ready().await?;
        let response = sender.send_request(request).await?;
        let (parts, body) = response.into_parts();
        Ok(self.respond(exchange, parts, Some(body)))
    }

    fn respond(self: Arc<Self>, exchange: Exchange, parts: response::Parts, body: Option<Incoming>) -> Response<Relayed> {
        let sequence = exchange.sequence;
        let status = i32::from(parts.status.as_u16());
        self.responses.fetch_add(1, Ordering::Relaxed);
        self.last_status.store(status, Ordering::Relaxed);
        let head = response_head(&parts);
        self.down.fetch_add(head.len() as u64, Ordering::Relaxed);
        self.record(EventKind::ResponseHead, sequence, status, head);
        Response::from_parts(parts, Relayed::new(body, self, sequence, Direction::Down, Some(exchange)))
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

    /// Writes what is still open; streams still running after this add nothing.
    fn finish(&self) {
        let mut assembler = self.assembler.lock().unwrap_or_else(PoisonError::into_inner);
        self.finished.store(true, Ordering::Release);
        for action in assembler.finish(SystemTime::now()) {
            self.session.offer(action);
        }
    }
}

/// An HTTP/1.1-style head for the capture, which records both protocols alike: the
/// pseudo-headers become the request line, and `:authority` a `host` header unless the
/// app sent one.
fn request_head(parts: &request::Parts) -> Vec<u8> {
    let target = parts.uri.path_and_query().map_or("/", |p| p.as_str());
    let mut head = format!("{} {target} HTTP/2\r\n", parts.method).into_bytes();
    if !parts.headers.contains_key(http::header::HOST) {
        if let Some(authority) = parts.uri.authority() {
            head.extend_from_slice(format!("host: {authority}\r\n").as_bytes());
        }
    }
    append_headers(&mut head, &parts.headers);
    head
}

fn response_head(parts: &response::Parts) -> Vec<u8> {
    let mut head = format!("HTTP/2 {}\r\n", parts.status.as_u16()).into_bytes();
    append_headers(&mut head, &parts.headers);
    head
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

/// A body on its way through: frames pass unchanged, data is counted and recorded.
pub struct Relayed {
    /// None for a response the relay makes up, which has no body.
    inner: Option<Incoming>,
    exchanges: Arc<Exchanges>,
    sequence: u64,
    direction: Direction,
    ended: bool,
    /// A response's exchange, which ends with it.
    exchange: Option<Exchange>,
}

impl Relayed {
    fn new(
        inner: Option<Incoming>,
        exchanges: Arc<Exchanges>,
        sequence: u64,
        direction: Direction,
        exchange: Option<Exchange>,
    ) -> Relayed {
        Relayed { inner, exchanges, sequence, direction, ended: false, exchange }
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
    type Error = hyper::Error;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let this = self.get_mut();
        let Some(inner) = this.inner.as_mut() else {
            this.end();
            return Poll::Ready(None);
        };
        let frame = ready!(Pin::new(inner).poll_frame(cx));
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
        self.inner.as_ref().is_none_or(Body::is_end_stream)
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.as_ref().map_or_else(|| SizeHint::with_exact(0), Body::size_hint)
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
