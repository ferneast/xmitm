//! One connection from start to end: forwarded byte for byte, recorded as plain HTTP
//! while it is forwarded, or decrypted through a [`Conn`].

use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use tokio::io::AsyncWriteExt;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};

use crate::conn::{Conn, ErrorKind, Hello, Negotiated, Pinning, Side, State};
use crate::engine::Engine;
use crate::http1::{Capture, Http1};
use crate::proxy::budget::{Held, ReadPacer};
use crate::proxy::capture::{key_exchange_name, named_host, Action, Assembler, CaptureSession, Flag};
use crate::proxy::exchanges;
use crate::proxy::flow::{Chunk, Flow, FlowIo, InFlightRead, Kind};
use crate::proxy::host::{Close, Level};
use crate::proxy::origins::Origin;
use crate::proxy::policy::{BypassReason, Decision};
use crate::proxy::slots::{self, Acquired, Evictable, Permit};
use crate::proxy::upstream::{self, read_chunk};
use crate::proxy::{locked, Ctx, Destination};

/// How long writers may go on delivering queued output after a failure.
const DRAIN_AFTER_FAILURE: Duration = Duration::from_secs(2);
/// How long the app may stay silent once the upstream is connected before the server is
/// taken to speak first. An app that speaks first (TLS, HTTP) has sent its first bytes by
/// then, usually before the upstream connected; one waiting for a greeting (SMTP, FTP,
/// IMAP) never would.
const FIRST_BYTES_WAIT: Duration = Duration::from_millis(300);
/// The request line of plain HTTP starts with one of these and a space.
const METHODS: &[&[u8]] = &[b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE "];

/// What a connection is to, as the host described it.
struct Target {
    id: u64,
    /// The host name the app connected to, or the address.
    host: String,
    port: u16,
    /// The signing identifier of the app.
    app: String,
    started_at: SystemTime,
}

pub(crate) async fn serve(ctx: Arc<Ctx>, destination: Destination) {
    let flow = Flow::new(destination.id, ctx.shared.clone());
    let by_name = destination.host.is_some();
    let target = Target {
        id: destination.id,
        host: destination.host.unwrap_or(destination.address),
        port: destination.port,
        app: destination.app,
        started_at: SystemTime::now(),
    };
    ctx.log(Level::Debug, &format!("flow #{} {}:{} byName={by_name} app={}", target.id, target.host, target.port, target.app));
    if let Some(engine) = ctx.decrypts() {
        sniff(&ctx, &flow, &target, engine).await;
        return;
    }
    let stream = match upstream::connect(&target.host, target.port, ctx.settings.send_buffer).await {
        Ok(stream) => stream,
        Err(e) => return upstream_failed(&ctx, &flow, target.port, &e),
    };
    let graceful = forward(&ctx, &flow, stream, Start::Fresh, None).await;
    close(&ctx, &flow, graceful);
}

fn upstream_failed(ctx: &Ctx, flow: &Flow, port: u16, error: &io::Error) {
    ctx.shared.stats().upstream_failures += 1;
    ctx.log(Level::Info, &format!("flow #{} upstream port {port} failed: {error}", flow.id));
    flow.close(Close::Error);
}

fn close(ctx: &Ctx, flow: &Flow, graceful: bool) {
    flow.close(if graceful { Close::Normal } else { Close::Error });
    ctx.log(Level::Debug, &format!("flow #{} closed", flow.id));
}

// MARK: - Routing

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum FirstBytes {
    Tls,
    Http,
    Other,
}

/// None while `data` could still begin a request line.
fn classify(data: &[u8]) -> Option<FirstBytes> {
    if data.is_empty() {
        return None;
    }
    if data[0] == 0x16 {
        return Some(FirstBytes::Tls);
    }
    for line in METHODS {
        if data.starts_with(line) {
            return Some(FirstBytes::Http);
        }
        if line.starts_with(data) {
            return None;
        }
    }
    Some(FirstBytes::Other)
}

/// Reads the app's first bytes while the upstream connects, then routes the connection by
/// them: a TLS ClientHello is decided on for decryption, an HTTP/1.x request line is
/// recorded as plain HTTP, anything else is forwarded. A server that speaks first has the
/// connection forwarded without waiting for the app.
async fn sniff(ctx: &Arc<Ctx>, flow: &Flow, target: &Target, engine: Arc<Engine>) {
    let id = flow.id;
    let mut pacer = ReadPacer::new();
    ctx.wait_for_headroom().await;
    let mut first = flow.start_read(&pacer);
    let connect = upstream::connect(&target.host, target.port, ctx.settings.send_buffer);
    tokio::pin!(connect);
    let mut read = None;
    let stream = loop {
        tokio::select! {
            result = &mut first, if read.is_none() => {
                if let Err(e) = &result {
                    ctx.log(Level::Debug, &format!("flow #{id} first read failed: {e}"));
                    return flow.close(Close::Error);
                }
                read = Some(result);
            }
            connected = &mut connect => match connected {
                Ok(stream) => break stream,
                Err(e) => return upstream_failed(ctx, flow, target.port, &e),
            },
        }
    };
    let read = match read {
        Some(read) => read,
        None => {
            let waited = tokio::select! {
                result = &mut first => Some(result),
                () = tokio::time::sleep(FIRST_BYTES_WAIT) => None,
                _ = stream.readable() => None,
            };
            match waited {
                Some(read) => read,
                None => return forward_unrecorded(ctx, flow, target, stream, Start::Pending(first), Flag::ServerFirst).await,
            }
        }
    };
    let (mut data, mut held) = match read {
        Ok(Some(read)) => read,
        Ok(None) => {
            let graceful = forward(ctx, flow, stream, Start::Ended, None).await;
            return close(ctx, flow, graceful);
        }
        Err(e) => {
            ctx.log(Level::Debug, &format!("flow #{id} first read failed: {e}"));
            return flow.close(Close::Error);
        }
    };
    pacer.record(data.len());
    ctx.record_app_read(id, data.len());
    let mut ended = false;
    let kind = loop {
        if let Some(kind) = classify(&data) {
            break kind;
        }
        // A request line cut short: read on, whatever arrives being part of it.
        match flow.read(&pacer).await {
            Ok(Some((more, _))) => {
                pacer.record(more.len());
                ctx.record_app_read(id, more.len());
                let mut joined = data.to_vec();
                joined.extend_from_slice(&more);
                held = ctx.shared.budget.charge(joined.capacity());
                data = Chunk::Owned(joined);
            }
            Ok(None) => {
                ended = true;
                break FirstBytes::Other;
            }
            Err(e) => {
                ctx.log(Level::Debug, &format!("flow #{id} read failed: {e}"));
                return flow.close(Close::Error);
            }
        }
    };
    match kind {
        // Boxed, as is the decryption within: every flow's task holds this future, and
        // inline these would make it tens of KiB for a flow that is only forwarded.
        FirstBytes::Tls => Box::pin(tls(ctx, flow, target, stream, engine, data, held)).await,
        FirstBytes::Http if rewrites_plain_http(ctx, target, &data) => {
            let app = FlowIo::resumed(ctx.clone(), flow, data, held, ended);
            Box::pin(rewrite_plain_http(ctx, flow, target, stream, engine, app)).await
        }
        FirstBytes::Http => plain_http(ctx, flow, target, stream, Start::Data(data, held, ended)).await,
        FirstBytes::Other => {
            forward_unrecorded(ctx, flow, target, stream, Start::Data(data, held, ended), Flag::NotHttp).await
        }
    }
}

/// Forwards a connection the proxy can record nothing of, then writes a connection record
/// with its bytes and duration, once per host, port and reason in a capture session.
async fn forward_unrecorded(ctx: &Ctx, flow: &Flow, target: &Target, stream: TcpStream, start: Start, flag: Flag) {
    let reason = if flag == Flag::ServerFirst {
        ctx.shared.stats().server_first += 1;
        "serverFirst"
    } else {
        ctx.shared.stats().not_http += 1;
        "notHTTP"
    };
    ctx.log(Level::Debug, &format!("flow #{} {}:{} forwarded: {reason}", flow.id, target.host, target.port));
    let graceful = forward(ctx, flow, stream, start, None).await;
    if let Some(capture) = ctx.capture_for_record() {
        if capture.note_once(&format!("{reason} {}:{}", target.host, target.port)) {
            let (up, down) = ctx.shared.flows().get(&flow.id).map_or((0, 0), |slot| (slot.up, slot.down));
            let mut assembler = assembler_for(target, &target.host, "tcp");
            assembler.protocol = "tcp".into();
            let mut record = assembler.connection_record(flag, target.started_at, SystemTime::now());
            record.request_body_bytes = up;
            record.response_body_bytes = down;
            capture.offer(Action::Record(Box::new(record)));
        }
    }
    close(ctx, flow, graceful);
}

async fn plain_http(ctx: &Ctx, flow: &Flow, target: &Target, stream: TcpStream, start: Start) {
    ctx.shared.stats().plain_http += 1;
    ctx.log(Level::Debug, &format!("flow #{} {}:{} plain HTTP", flow.id, target.host, target.port));
    let observer = Observer::new(ctx, target);
    let graceful = forward(ctx, flow, stream, start, observer.as_ref()).await;
    if let Some(observer) = observer {
        observer.finish();
    }
    close(ctx, flow, graceful);
}

/// Rules cover the host of a plain HTTP connection, by the name the app connected to or the
/// one its first request gives. Not for a tunnel (CONNECT), whose contents are not HTTP.
fn rewrites_plain_http(ctx: &Ctx, target: &Target, first: &[u8]) -> bool {
    let rules = ctx.rewriting();
    rules.len() > 0
        && !first.starts_with(b"CONNECT ")
        && (rules.covers(&target.host) || named_host(first).is_some_and(|host| rules.covers(&host)))
}

async fn rewrite_plain_http(ctx: &Arc<Ctx>, flow: &Flow, target: &Target, stream: TcpStream, engine: Arc<Engine>, app: FlowIo) {
    let id = flow.id;
    ctx.shared.stats().plain_http += 1;
    ctx.log(Level::Debug, &format!("flow #{id} {}:{} plain HTTP, with rewriting rules", target.host, target.port));
    flow.set_kind(Kind::Forward);
    let (app, upstream) = exchanges::plain(ctx, flow, app, stream);
    let connection = exchanges::Connection {
        ctx: ctx.clone(),
        flow,
        http2: false,
        home: home(target, false, target.host.clone()),
        client_config: engine.client_config(),
        mode: ctx.capture_mode(),
        capture: ctx.capture_for_record().map(|session| (session, assembler_for(target, &target.host, "http"))),
        evictable: None,
        app,
        upstream,
    };
    let totals = exchanges::relay(connection).await;
    if !totals.message.is_empty() {
        ctx.log(Level::Debug, &format!("flow #{id}: {}", totals.message));
    }
    close(ctx, flow, totals.graceful);
}

/// The server an app connected to, known as `name`.
fn home(target: &Target, tls: bool, name: String) -> Origin {
    Origin { tls, name: name.to_ascii_lowercase(), address: target.host.clone(), port: target.port }
}

fn assembler_for(target: &Target, name: &str, scheme: &'static str) -> Assembler {
    let mut assembler = Assembler::new(target.id, name.to_string());
    assembler.app = target.app.clone();
    assembler.scheme = scheme;
    assembler.port = target.port;
    assembler
}

/// Records a plain HTTP connection while it is forwarded. Both directions feed one
/// framer, so the two halves share it, under a lock held only while a chunk is parsed.
struct Observer {
    state: Mutex<Observed>,
    capture: Arc<CaptureSession>,
}

struct Observed {
    http: Http1,
    assembler: Assembler,
}

impl Observer {
    fn new(ctx: &Ctx, target: &Target) -> Option<Observer> {
        if ctx.settings.capture == Capture::None {
            return None;
        }
        let capture = ctx.capture_for_record()?;
        let observed = Observed { http: Http1::new(ctx.settings.capture), assembler: assembler_for(target, &target.host, "http") };
        Some(Observer { state: Mutex::new(observed), capture })
    }

    fn request(&self, data: &[u8]) {
        let mut observed = self.lock();
        observed.http.observe_request(data);
        self.drain(&mut observed);
    }

    fn response(&self, data: &[u8]) {
        let mut observed = self.lock();
        observed.http.observe_response(data);
        self.drain(&mut observed);
    }

    fn upstream_closed(&self) {
        let mut observed = self.lock();
        observed.http.upstream_closed();
        self.drain(&mut observed);
    }

    /// The connection ended: every exchange still open is written as incomplete.
    fn finish(&self) {
        let mut observed = self.lock();
        for action in observed.assembler.finish(SystemTime::now()) {
            self.capture.offer(action);
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Observed> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn drain(&self, observed: &mut Observed) {
        let now = SystemTime::now();
        while let Some(event) = observed.http.events.pop_front() {
            observed.assembler.record(&self.capture, event, now);
        }
    }
}

// MARK: - Forwarding

/// Where forwarding starts on the app's side.
enum Start {
    /// Nothing read yet.
    Fresh,
    /// Bytes read and counted already, followed by the app's end of stream when the flag
    /// says so.
    Data(Chunk, Held, bool),
    /// The app closed before sending anything.
    Ended,
    /// A read the host was asked for already.
    Pending(InFlightRead),
}

/// Copies both ways until both directions ended in order (true) or one failed.
///
/// Each direction reads its next chunk only after the last one has been written, and
/// every chunk is counted in the byte budget from before it is read until the other side
/// has taken it. App reads are the dangerous ones: one hands over up to 256 KiB, and
/// sixteen concurrent uploads in the prototype went past the 15 MiB limit before
/// anything per read could react (device run, 2026-12-18).
async fn forward(ctx: &Ctx, flow: &Flow, stream: TcpStream, start: Start, observer: Option<&Observer>) -> bool {
    flow.set_kind(Kind::Forward);
    let (reader, mut writer) = stream.into_split();
    let upload = upload(ctx, flow, &mut writer, start, observer);
    let download = download(ctx, flow, &reader, observer);
    tokio::pin!(upload, download);
    let (mut uploaded, mut downloaded) = (false, false);
    while !(uploaded && downloaded) {
        tokio::select! {
            result = &mut upload, if !uploaded => {
                if result.is_err() {
                    return false;
                }
                uploaded = true;
            }
            result = &mut download, if !downloaded => {
                if result.is_err() {
                    return false;
                }
                downloaded = true;
            }
        }
    }
    true
}

/// App to server.
async fn upload(
    ctx: &Ctx,
    flow: &Flow,
    writer: &mut OwnedWriteHalf,
    start: Start,
    observer: Option<&Observer>,
) -> io::Result<()> {
    let mut pacer = ReadPacer::new();
    let mut start = Some(start);
    let mut ended = false;
    loop {
        let read = match start.take() {
            Some(Start::Data(data, held, then_end)) => {
                ended = then_end;
                Some((data, held))
            }
            Some(Start::Ended) => None,
            Some(Start::Pending(read)) => counted(ctx, flow, &mut pacer, read.await?),
            Some(Start::Fresh) | None if ended => None,
            Some(Start::Fresh) | None => {
                ctx.wait_for_headroom().await;
                let read = flow.read(&pacer).await?;
                counted(ctx, flow, &mut pacer, read)
            }
        };
        let Some((data, held)) = read else {
            return writer.shutdown().await;
        };
        if let Some(observer) = observer {
            observer.request(&data);
        }
        writer.write_all(&data).await?;
        drop(held);
    }
}

fn counted(ctx: &Ctx, flow: &Flow, pacer: &mut ReadPacer, read: Option<(Chunk, Held)>) -> Option<(Chunk, Held)> {
    if let Some((data, _)) = &read {
        pacer.record(data.len());
        ctx.record_app_read(flow.id, data.len());
    }
    read
}

/// Server to app. A receive is at most 32 KiB, so it is counted once in memory rather
/// than reserved.
async fn download(ctx: &Ctx, flow: &Flow, reader: &OwnedReadHalf, observer: Option<&Observer>) -> io::Result<()> {
    loop {
        ctx.wait_for_headroom().await;
        let Some(data) = read_chunk(reader).await? else {
            if let Some(observer) = observer {
                observer.upstream_closed();
            }
            flow.close_write();
            return Ok(());
        };
        let held = ctx.shared.budget.charge(data.capacity());
        ctx.record_server_read(flow.id, data.len());
        if let Some(observer) = observer {
            observer.response(&data);
        }
        flow.write(data, held).await?;
    }
}

// MARK: - TLS

/// Reads the rest of the ClientHello, then decrypts the connection or forwards it with the
/// bytes already read.
async fn tls(
    ctx: &Arc<Ctx>,
    flow: &Flow,
    target: &Target,
    mut stream: TcpStream,
    engine: Arc<Engine>,
    first: Chunk,
    held: Held,
) {
    let id = flow.id;
    // Boxed: the futures below pass it on, and each would keep room for its 5 KiB.
    let mut conn = Box::new(Conn::new(&engine));
    let _ = conn.feed(Side::App, &first);
    drop((first, held));
    if !read_hello(ctx, flow, &mut conn).await {
        ctx.log(Level::Debug, &format!("flow #{id} closed before its hello was complete"));
        flow.close(Close::Error);
        return;
    }
    if let Some(why) = conn.unreadable_hello() {
        ctx.log(Level::Debug, &format!("flow #{id} unreadable ClientHello: {why}"));
        note_passthrough(ctx, target, &Hello::default(), Decision::UnreadableHandshake);
    } else if conn.state() == State::Decide {
        if let Some(hello) = conn.hello().cloned() {
            let (decision, permit) = admit(ctx, &hello, &target.host).await;
            if let Some(permit) = permit {
                if ctx.rewriting().covers(hello.server_name.as_deref().unwrap_or(&target.host)) {
                    conn.hand_over();
                }
                if conn.intercept_as(ctx.capture_mode(), ctx.settings.http2, &target.host).is_ok() {
                    let name = hello.server_name.unwrap_or_else(|| target.host.clone());
                    Box::pin(decrypt(ctx, flow, conn, stream, target, name, permit)).await;
                    return;
                }
            }
            note_passthrough(ctx, target, &hello, decision);
            let _ = conn.passthrough();
        }
    }
    if conn.state() != State::Passthrough {
        let (kind, _) = conn.error();
        ctx.log(Level::Error, &format!("flow #{id} engine state {:?} after the hello: {kind:?}", conn.state()));
        flow.close(Close::Error);
        return;
    }
    ctx.shared.stats().passed_through += 1;
    let hello = take_all(&mut conn, Side::Upstream);
    if let Err(e) = stream.write_all(&hello).await {
        ctx.log(Level::Info, &format!("flow #{id} upstream send failed: {e}"));
        flow.close(Close::Error);
        return;
    }
    let graceful = forward(ctx, flow, stream, Start::Fresh, None).await;
    close(ctx, flow, graceful);
}

/// The decision, and for an `Intercept` the decrypt slot it holds.
async fn admit(ctx: &Ctx, hello: &Hello, target: &str) -> (Decision, Option<Permit>) {
    let decision = ctx.admit(hello, target);
    if decision != Decision::Intercept {
        return (decision, None);
    }
    match ctx.decrypt_slot().await {
        Acquired::Slot(permit, waited) => {
            if let Some(waited) = waited {
                ctx.log(Level::Debug, &format!("decrypt slot after {}ms", waited.as_millis()));
            }
            (Decision::Intercept, Some(permit))
        }
        Acquired::TimedOut(waited) => {
            ctx.log(Level::Debug, &format!("no decrypt slot after {}ms", waited.as_millis()));
            (Decision::Busy, None)
        }
        Acquired::LowMemory(waited) => {
            ctx.log(Level::Debug, &format!("still low on memory after {}ms", waited.as_millis()));
            (Decision::LowMemory, None)
        }
    }
}

fn bypass_flag(reason: BypassReason) -> Flag {
    match reason {
        BypassReason::Pinned => Flag::Pinned,
        BypassReason::UpstreamUntrusted => Flag::UpstreamUntrusted,
        BypassReason::ClientCertificateRequired => Flag::ClientCertificateRequired,
    }
}

/// Counts and logs why a connection was passed through, and records it in the capture
/// session as a connection record, once per host and reason in a session.
fn note_passthrough(ctx: &Ctx, target: &Target, hello: &Hello, decision: Decision) {
    let name = hello.server_name.as_deref().unwrap_or(&target.host);
    let level = if decision == Decision::NotListed { Level::Debug } else { Level::Info };
    ctx.log(level, &format!("flow #{} {name} passed through: {}", target.id, decision.name()));
    let flag = {
        let mut stats = ctx.shared.stats();
        match decision {
            Decision::Busy => {
                stats.passed_busy += 1;
                Some(Flag::TooManyConnections)
            }
            Decision::LowMemory => {
                stats.passed_low_memory += 1;
                Some(Flag::LowMemory)
            }
            Decision::NotInterceptable => {
                stats.passed_unsupported += 1;
                Some(Flag::UnsupportedProtocol)
            }
            Decision::UnreadableHandshake => {
                stats.passed_unsupported += 1;
                Some(Flag::UnreadableHandshake)
            }
            Decision::Excluded => {
                stats.passed_excluded += 1;
                Some(Flag::Excluded)
            }
            Decision::Bypassed(reason) => {
                match reason {
                    BypassReason::Pinned => stats.passed_pinned += 1,
                    BypassReason::UpstreamUntrusted => stats.passed_untrusted += 1,
                    BypassReason::ClientCertificateRequired => stats.passed_client_certificate += 1,
                }
                Some(bypass_flag(reason))
            }
            Decision::SessionOver => {
                stats.passed_session_over += 1;
                None
            }
            Decision::NotListed | Decision::Intercept => None,
        }
    };
    let Some(flag) = flag else { return };
    let Some(capture) = ctx.capture_for_record() else { return };
    if !capture.note_once(&format!("{} {name}", decision.name())) {
        return;
    }
    let mut record = assembler_for(target, name, "https");
    if flag == Flag::UnsupportedProtocol {
        let offered: Vec<String> = hello.alpn.iter().map(|p| String::from_utf8_lossy(p).into_owned()).collect();
        record.protocol = offered.join(",");
    }
    capture.offer(Action::Record(Box::new(record.connection_record(flag, target.started_at, SystemTime::now()))));
}

/// False when the app closed, or its read failed, before the hello was complete.
async fn read_hello(ctx: &Ctx, flow: &Flow, conn: &mut Conn) -> bool {
    let mut pacer = ReadPacer::new();
    while conn.state() == State::Hello {
        ctx.wait_for_headroom().await;
        match flow.read(&pacer).await {
            Ok(Some((data, held))) => {
                pacer.record(data.len());
                ctx.record_app_read(flow.id, data.len());
                let _ = conn.feed(Side::App, &data);
                drop(held);
            }
            Ok(None) | Err(_) => return false,
        }
    }
    true
}

/// Everything pending for `to`, encrypting what the engine still holds as it goes.
fn take_all(conn: &mut Conn, to: Side) -> Vec<u8> {
    let mut all = Vec::new();
    loop {
        let chunk = conn.take_all(to);
        if chunk.is_empty() {
            return all;
        }
        if all.is_empty() {
            all = chunk;
        } else {
            all.extend_from_slice(&chunk);
        }
    }
}

// MARK: - Decryption

/// How one decrypted connection ended.
struct Outcome {
    error: ErrorKind,
    message: String,
    /// Both sides closed in order, rather than one of them failing.
    graceful: bool,
    requests: u64,
    responses: u64,
    last_status: i32,
    plaintext_up: u64,
    plaintext_down: u64,
    pinning: Pinning,
    client_certificate_requested: bool,
    app: Negotiated,
    upstream: Negotiated,
    unparsed: bool,
    upgraded: bool,
    h2: bool,
}

impl Outcome {
    fn of(conn: &Conn, graceful: bool) -> Outcome {
        let (error, message) = conn.error();
        let http = conn.http();
        Outcome {
            error,
            message: message.unwrap_or("").to_string(),
            graceful,
            requests: http.requests,
            responses: http.responses,
            last_status: http.last_status,
            plaintext_up: conn.plaintext_up,
            plaintext_down: conn.plaintext_down,
            pinning: conn.pinning,
            client_certificate_requested: conn.client_certificate_requested,
            app: conn.app_negotiated,
            upstream: conn.upstream_negotiated,
            unparsed: http.is_unparsed(),
            upgraded: http.upgraded,
            h2: false,
        }
    }
}

/// Gives a decrypt slot back however the connection ends.
struct DecryptSlot<'a>(&'a Ctx, #[allow(dead_code)] Permit);

impl Drop for DecryptSlot<'_> {
    fn drop(&mut self) {
        self.0.shared.stats().active_decrypts -= 1;
    }
}

/// Why decrypting the host failed in a way a retry would not fix, if it did. `refused`: the
/// app has shown that it refuses the proxy's certificate.
fn bypass_reason(outcome: &Outcome, refused: bool) -> Option<BypassReason> {
    if refused {
        return Some(BypassReason::Pinned);
    }
    if outcome.error == ErrorKind::UpstreamCertificate {
        return Some(BypassReason::UpstreamUntrusted);
    }
    // A TLS 1.3 server refuses the missing certificate after the client's handshake is
    // done: with an alert, or by closing, often with a reset that loses the alert when
    // the request is already on its way. So any failure before a response counts that is
    // not the app's; a server that asks for a certificate it does not need, met by an app
    // that resets its first request, would be taken for one that requires it.
    let failed = !outcome.graceful || outcome.error != ErrorKind::None;
    let apps_fault = matches!(outcome.error, ErrorKind::AppTls | ErrorKind::AppClosed);
    if outcome.client_certificate_requested && outcome.responses == 0 && failed && !apps_fault {
        return Some(BypassReason::ClientCertificateRequired);
    }
    None
}

#[allow(clippy::too_many_arguments)]
async fn decrypt(
    ctx: &Arc<Ctx>,
    flow: &Flow,
    mut conn: Box<Conn>,
    stream: TcpStream,
    target: &Target,
    server_name: String,
    permit: Permit,
) {
    let id = flow.id;
    flow.set_kind(Kind::Decrypt);
    {
        let mut stats = ctx.shared.stats();
        stats.decrypted += 1;
        stats.active_decrypts += 1;
    }
    let slot = DecryptSlot(ctx, permit);
    let capture = ctx.shared.capture();
    let mut assembler = capture.as_ref().map(|_| assembler_for(target, &server_name, "https"));
    let (reader, mut writer) = stream.into_split();
    let mut refused = false;
    let outcome = if let Err(closed_after) = handshake(ctx, flow, &mut conn, &reader, &mut writer).await {
        refused = match conn.pinning {
            Pinning::Alert => true,
            Pinning::ClosedInHandshake => closed_after.is_some_and(|after| {
                locked(&ctx.refusals).closed(&server_name, &target.app, target.started_at, SystemTime::now(), after)
            }),
            Pinning::ClosedWithoutData | Pinning::None => false,
        };
        Outcome::of(&conn, false)
    } else {
        locked(&ctx.refusals).accepted(&server_name, &target.app);
        note_established(ctx, id, &conn, assembler.as_mut());
        let registration = ctx.slots.register(id, (!conn.hands_over()).then(|| server_name.clone()));
        if !conn.hands_over() && ctx.rewriting().covers(&server_name) {
            // The rules came while it was shaking hands, too late for either.
            registration.evictable.retire();
        }
        let evictable = Some(registration.evictable.clone());
        if conn.hands_over() {
            let home = home(target, true, server_name.clone());
            Box::pin(relay_exchanges(ctx, flow, conn, home, reader, writer, capture.clone().zip(assembler), evictable)).await
        } else {
            Box::pin(relay_decrypted(ctx, flow, conn, reader, writer, capture.clone(), assembler, evictable)).await
        }
    };

    let reason = bypass_reason(&outcome, refused);
    let added = reason.is_some_and(|reason| ctx.record_bypass(&server_name, reason, &target.app));
    let flag = reason.map(bypass_flag);
    let failed =
        matches!(outcome.error, ErrorKind::AppTls | ErrorKind::UpstreamTls | ErrorKind::UpstreamCertificate | ErrorKind::Internal);
    {
        let mut stats = ctx.shared.stats();
        stats.decrypt_failures += u64::from(failed);
        stats.bypassed_hosts += u64::from(added);
    }
    drop(slot);
    if let (Some(reason), Some(flag)) = (reason, flag) {
        // Recorded once per host and reason in a session, as the connections passed
        // through from now on are.
        let capture = ctx.capture_for_record();
        if let Some(capture) = capture.filter(|c| c.note_once(&format!("{} {server_name}", reason.name()))) {
            let mut record = assembler_for(target, &server_name, "https");
            record.app_key_exchange = key_exchange_name(outcome.app.group);
            record.upstream_key_exchange = key_exchange_name(outcome.upstream.group);
            capture.offer(Action::Record(Box::new(record.connection_record(flag, target.started_at, SystemTime::now()))));
        }
    }
    let o = &outcome;
    ctx.log(
        Level::Info,
        &format!(
            "decrypt #{id} done {} requests={} responses={} status={} up={} down={} graceful={} error={:?} pinning={:?} unparsed={} upgraded={}{}",
            if o.h2 { "h2" } else { "http/1.1" },
            o.requests,
            o.responses,
            o.last_status,
            o.plaintext_up,
            o.plaintext_down,
            o.graceful,
            o.error,
            o.pinning,
            o.unparsed,
            o.upgraded,
            match reason {
                Some(reason) => format!(" bypass={}{}", reason.name(), if added { " (added)" } else { "" }),
                None => String::new(),
            }
        ),
    );
    if o.error != ErrorKind::None || !o.message.is_empty() {
        ctx.log(Level::Debug, &format!("decrypt #{id} {server_name}: {}", o.message));
    }
    flow.close(if o.graceful { Close::Normal } else { Close::Error });
}

/// Both handshakes, in turn: until the connection is established one side waits for
/// the other, so one loop writes what the engine produced and reads the side it waits
/// for. An error when the connection failed: how long after the last bytes for it the app
/// closed, if it did. What the engine had for either side, an alert above all, is written
/// by then.
async fn handshake(
    ctx: &Ctx,
    flow: &Flow,
    conn: &mut Conn,
    reader: &OwnedReadHalf,
    writer: &mut OwnedWriteHalf,
) -> Result<(), Option<Duration>> {
    let id = flow.id;
    let mut pacer = ReadPacer::first_request();
    let mut answered: Option<Instant> = None;
    let mut closed_after = None;
    loop {
        let upstream_bound = take_all(conn, Side::Upstream);
        if !upstream_bound.is_empty() {
            if let Err(e) = writer.write_all(&upstream_bound).await {
                ctx.log(Level::Debug, &format!("decrypt #{id} upstream write failed in the handshake: {e}"));
                return Err(closed_after);
            }
        }
        let app_bound = take_all(conn, Side::App);
        if !app_bound.is_empty() {
            let held = ctx.shared.budget.charge(app_bound.capacity());
            if let Err(e) = flow.write(app_bound, held).await {
                ctx.log(Level::Debug, &format!("decrypt #{id} app write failed in the handshake: {e}"));
                return Err(closed_after);
            }
            answered = Some(Instant::now());
        }
        if conn.state() == State::Failed {
            return Err(closed_after);
        }
        let Some(side) = conn.awaiting() else {
            return if conn.state() == State::Established { Ok(()) } else { Err(closed_after) };
        };
        ctx.wait_for_headroom().await;
        let read = match side {
            Side::App => flow.read(&pacer).await.map(|read| {
                read.map(|(data, held)| {
                    pacer.record(data.len());
                    ctx.record_app_read(id, data.len());
                    (data, held)
                })
            }),
            Side::Upstream => read_chunk(reader).await.map(|read| {
                read.map(|data| {
                    let held = ctx.shared.budget.charge(data.capacity());
                    ctx.record_server_read(id, data.len());
                    (Chunk::Owned(data), held)
                })
            }),
        };
        match read {
            Ok(Some((data, held))) => {
                let _ = conn.feed(side, &data);
                drop((data, held));
            }
            ended => {
                if let Err(e) = ended {
                    ctx.log(Level::Debug, &format!("decrypt #{id} {side:?} read ended in the handshake: {e}"));
                }
                if side == Side::App {
                    closed_after = answered.map(|at| at.elapsed());
                }
                conn.eof(side);
                // The engine fails on an end mid-handshake; this only stops the loop from
                // reading an ended side again should it not.
                if conn.state() != State::Failed {
                    return Err(closed_after);
                }
            }
        }
    }
}

fn note_established(ctx: &Ctx, id: u64, conn: &Conn, assembler: Option<&mut Assembler>) {
    let app = key_exchange_name(conn.app_negotiated.group);
    let upstream = key_exchange_name(conn.upstream_negotiated.group);
    ctx.log(
        Level::Info,
        &format!(
            "decrypt #{id} established app={}/{} upstream={}/{}{}",
            app.as_deref().unwrap_or("-"),
            version_name(conn.app_negotiated.version),
            upstream.as_deref().unwrap_or("-"),
            version_name(conn.upstream_negotiated.version),
            if conn.is_h2() { " h2" } else { "" },
        ),
    );
    if let Some(assembler) = assembler {
        assembler.app_key_exchange = app;
        assembler.upstream_key_exchange = upstream;
    }
}

#[allow(clippy::too_many_arguments)]
async fn relay_exchanges(
    ctx: &Arc<Ctx>,
    flow: &Flow,
    conn: Box<Conn>,
    home: Origin,
    reader: OwnedReadHalf,
    writer: OwnedWriteHalf,
    capture: Option<(Arc<CaptureSession>, Assembler)>,
    evictable: Option<Arc<Evictable>>,
) -> Outcome {
    let pinning = conn.pinning;
    let client_certificate_requested = conn.client_certificate_requested;
    let sessions = match conn.into_sessions() {
        Ok(sessions) => sessions,
        Err(conn) => return Outcome::of(&conn, false),
    };
    let (app, upstream) = (sessions.app_negotiated, sessions.upstream_negotiated);
    let (http2, client_config) = (sessions.h2, sessions.client_config.clone());
    let stream = match reader.reunite(writer) {
        Ok(stream) => stream,
        Err(_) => unreachable!("the halves of one stream"),
    };
    let (app_side, upstream_side) = exchanges::decrypted(ctx, flow, stream, sessions);
    let connection = exchanges::Connection {
        ctx: ctx.clone(),
        flow,
        http2,
        home,
        client_config,
        mode: ctx.capture_mode(),
        capture,
        evictable,
        app: app_side,
        upstream: upstream_side,
    };
    let totals = exchanges::relay(connection).await;
    Outcome {
        error: ErrorKind::None,
        message: totals.message,
        graceful: totals.graceful,
        requests: totals.requests,
        responses: totals.responses,
        last_status: totals.last_status,
        plaintext_up: totals.plaintext_up,
        plaintext_down: totals.plaintext_down,
        pinning,
        client_certificate_requested,
        app,
        upstream,
        unparsed: false,
        upgraded: totals.upgraded,
        h2: http2,
    }
}

enum Event {
    /// The reader goes on once `ack` says the output of this chunk is written, and how much
    /// more of a body is to come from its side; the sender is dropped once the relay has
    /// stopped.
    Data(Side, Chunk, Held, oneshot::Sender<u64>),
    End(Side),
    ReadFailed(Side, String),
    WriteFailed(Side, String),
}

/// Only the readers send events, so the channel ends once both have; writers report
/// failures on a channel of their own.
type Events = mpsc::UnboundedSender<Event>;

enum WriteItem {
    Data(Vec<u8>, Held),
    Resume(oneshot::Sender<u64>, u64),
    Close,
}

/// The engine's connection is not thread-safe, so one future owns it and handles what
/// the two readers deliver, in order; what it produces goes to one ordered writer per
/// side. A reader goes on only once the output of its chunk for the other side has been
/// written: backpressure per direction, without one direction blocking the other.
#[allow(clippy::too_many_arguments)]
async fn relay_decrypted(
    ctx: &Ctx,
    flow: &Flow,
    conn: Box<Conn>,
    reader: OwnedReadHalf,
    mut writer: OwnedWriteHalf,
    capture: Option<Arc<CaptureSession>>,
    assembler: Option<Assembler>,
    evictable: Option<Arc<Evictable>>,
) -> Outcome {
    let (events, event_receiver) = mpsc::unbounded_channel();
    let (failures, failure_receiver) = mpsc::unbounded_channel();
    let (to_app, app_queue) = mpsc::unbounded_channel();
    let (to_upstream, upstream_queue) = mpsc::unbounded_channel();
    let mut consumer = Consumer {
        ctx,
        id: flow.id,
        conn,
        events: event_receiver,
        failures: failure_receiver,
        to_app,
        to_upstream,
        capture,
        assembler,
        evictable,
    };
    consumer.flush();

    let readers = async {
        tokio::join!(read_app(ctx, flow, events.clone()), read_upstream(ctx, flow.id, &reader, events))
    };
    let writers = async {
        tokio::join!(
            write_app(flow, app_queue, failures.clone()),
            write_upstream(&mut writer, upstream_queue, failures)
        )
    };
    tokio::pin!(readers, writers);
    let consume = consumer.run();
    tokio::pin!(consume);
    let (mut readers_done, mut writers_done) = (false, false);
    let outcome = loop {
        tokio::select! {
            outcome = &mut consume => break outcome,
            _ = &mut writers, if !writers_done => writers_done = true,
            _ = &mut readers, if !readers_done => readers_done = true,
        }
    };
    // The consumer dropped the writers' queues: let them deliver what is queued.
    if !writers_done {
        if outcome.graceful {
            writers.await;
        } else {
            let _ = tokio::time::timeout(DRAIN_AFTER_FAILURE, writers).await;
        }
    }
    outcome
}

struct Consumer<'a> {
    ctx: &'a Ctx,
    id: u64,
    conn: Box<Conn>,
    events: mpsc::UnboundedReceiver<Event>,
    failures: mpsc::UnboundedReceiver<Event>,
    to_app: mpsc::UnboundedSender<WriteItem>,
    to_upstream: mpsc::UnboundedSender<WriteItem>,
    capture: Option<Arc<CaptureSession>>,
    assembler: Option<Assembler>,
    evictable: Option<Arc<Evictable>>,
}

enum Step {
    Event(Event),
    /// The slots asked the connection to close if idle.
    Asked,
}

impl Consumer<'_> {
    /// Ends once both sides closed in order, the connection failed, or both readers ended
    /// without that; dropping it then closes the writers' queues.
    async fn run(mut self) -> Outcome {
        let (mut closed_app, mut closed_upstream) = (false, false);
        let mut graceful = false;
        loop {
            // What the readers delivered goes first, so a request already read is not
            // closed on as idle.
            let step = tokio::select! {
                biased;
                Some(failure) = self.failures.recv() => Step::Event(failure),
                event = self.events.recv() => match event {
                    Some(event) => Step::Event(event),
                    None => break,
                },
                () = slots::asked(self.evictable.as_deref()) => Step::Asked,
            };
            let mut stopped = match step {
                Step::Event(event) => self.handle(event),
                Step::Asked => {
                    self.asked_to_close();
                    false
                }
            };
            if let Some(evictable) = self.evictable.as_ref() {
                evictable.set_idle(self.conn.is_idle());
                if evictable.is_retired() && self.conn.is_idle() {
                    self.ctx.log(Level::Debug, &format!("decrypt #{} closed while idle, for new rules", self.id));
                    self.conn.shutdown();
                    self.flush();
                }
            }
            self.drain_capture();
            if !closed_app && self.conn.should_close(Side::App) {
                closed_app = true;
                let _ = self.to_app.send(WriteItem::Close);
            }
            if !closed_upstream && self.conn.should_close(Side::Upstream) {
                closed_upstream = true;
                let _ = self.to_upstream.send(WriteItem::Close);
            }
            if self.conn.state() == State::Failed {
                stopped = true;
            }
            if closed_app && closed_upstream {
                stopped = true;
                graceful = self.conn.state() != State::Failed;
            }
            if stopped {
                break;
            }
        }
        self.finish_capture();
        Outcome::of(&self.conn, graceful)
    }

    /// True when the relay stops.
    fn handle(&mut self, event: Event) -> bool {
        match event {
            Event::Data(side, data, held, ack) => {
                let alive = self.conn.feed(side, &data).is_ok();
                // Fed to TLS: what is counted from here on is the output.
                drop((data, held));
                self.flush();
                let (other, left) = match side {
                    Side::App => (&self.to_upstream, self.conn.request_body_left()),
                    Side::Upstream => (&self.to_app, 0),
                };
                let _ = other.send(WriteItem::Resume(ack, left));
                !alive
            }
            Event::End(side) => {
                self.conn.eof(side);
                self.flush();
                false
            }
            Event::ReadFailed(side, message) => {
                self.ctx.log(Level::Debug, &format!("decrypt #{} {side:?} read ended: {message}", self.id));
                // The engine tells a reset during the handshake apart from one after it.
                self.conn.eof(side);
                self.flush();
                true
            }
            Event::WriteFailed(side, message) => {
                self.ctx.log(Level::Debug, &format!("decrypt #{} {side:?} write failed: {message}", self.id));
                true
            }
        }
    }

    /// Closes both sides if no exchange is in progress; otherwise the connection stays,
    /// and can be asked again.
    fn asked_to_close(&mut self) {
        let Some(evictable) = self.evictable.clone() else { return };
        if evictable.is_retired() {
            // Closed by whoever sees it idle next, `run` itself for one that is already.
            return;
        }
        if self.conn.is_idle() {
            self.ctx.shared.stats().evictions += 1;
            self.ctx.log(Level::Debug, &format!("decrypt #{} closed while idle, for a new connection", self.id));
            self.conn.shutdown();
            self.flush();
        } else {
            evictable.set_idle(false);
            evictable.decline();
        }
    }

    /// Queues everything pending for either side, counted in the byte budget until it is
    /// written.
    fn flush(&mut self) {
        loop {
            let mut moved = false;
            for side in [Side::App, Side::Upstream] {
                loop {
                    let chunk = self.conn.take_all(side);
                    if chunk.is_empty() {
                        break;
                    }
                    moved = true;
                    let held = self.ctx.shared.budget.charge(chunk.capacity());
                    let queue = if side == Side::App { &self.to_app } else { &self.to_upstream };
                    let _ = queue.send(WriteItem::Data(chunk, held));
                }
            }
            if !moved {
                return;
            }
        }
    }

    fn drain_capture(&mut self) {
        while let Some(event) = self.conn.pop_event() {
            let (Some(capture), Some(assembler)) = (self.capture.as_ref(), self.assembler.as_mut()) else { continue };
            assembler.record(capture, event, SystemTime::now());
        }
    }

    fn finish_capture(&mut self) {
        let (Some(capture), Some(assembler)) = (self.capture.as_ref(), self.assembler.as_mut()) else { return };
        for action in assembler.finish(SystemTime::now()) {
            capture.offer(action);
        }
    }
}

async fn read_app(ctx: &Ctx, flow: &Flow, events: Events) {
    let mut pacer = ReadPacer::first_request();
    loop {
        ctx.wait_for_headroom().await;
        match flow.read(&pacer).await {
            Ok(Some((data, held))) => {
                pacer.record(data.len());
                ctx.record_app_read(flow.id, data.len());
                let Some(left) = deliver(&events, Side::App, data, held).await else { return };
                pacer.expect(left);
            }
            Ok(None) => {
                let _ = events.send(Event::End(Side::App));
                return;
            }
            Err(e) => {
                let _ = events.send(Event::ReadFailed(Side::App, e.to_string()));
                return;
            }
        }
    }
}

async fn read_upstream(ctx: &Ctx, flow: u64, reader: &OwnedReadHalf, events: Events) {
    loop {
        ctx.wait_for_headroom().await;
        match read_chunk(reader).await {
            Ok(Some(data)) => {
                let held = ctx.shared.budget.charge(data.capacity());
                ctx.record_server_read(flow, data.len());
                if deliver(&events, Side::Upstream, Chunk::Owned(data), held).await.is_none() {
                    return;
                }
            }
            Ok(None) => {
                let _ = events.send(Event::End(Side::Upstream));
                return;
            }
            Err(e) => {
                let _ = events.send(Event::ReadFailed(Side::Upstream, e.to_string()));
                return;
            }
        }
    }
}

/// Returns once the chunk's output for the other side is written, with how much more of a
/// body is to come from this one; None once the relay has stopped.
async fn deliver(events: &Events, side: Side, data: Chunk, held: Held) -> Option<u64> {
    let (ack, written) = oneshot::channel();
    if events.send(Event::Data(side, data, held, ack)).is_err() {
        return None;
    }
    written.await.ok()
}

async fn write_app(flow: &Flow, mut queue: mpsc::UnboundedReceiver<WriteItem>, failures: Events) {
    let mut failed = false;
    while let Some(item) = queue.recv().await {
        match item {
            WriteItem::Resume(ack, left) => {
                let _ = ack.send(left);
            }
            WriteItem::Data(data, held) => {
                if failed {
                    continue;
                }
                if let Err(e) = flow.write(data, held).await {
                    failed = true;
                    let _ = failures.send(Event::WriteFailed(Side::App, e.to_string()));
                }
            }
            WriteItem::Close => {
                if !failed {
                    flow.close_write();
                }
            }
        }
    }
}

async fn write_upstream(
    writer: &mut OwnedWriteHalf,
    mut queue: mpsc::UnboundedReceiver<WriteItem>,
    failures: Events,
) {
    let mut failed = false;
    while let Some(item) = queue.recv().await {
        match item {
            WriteItem::Resume(ack, left) => {
                let _ = ack.send(left);
            }
            WriteItem::Data(data, held) => {
                if failed {
                    continue;
                }
                if let Err(e) = writer.write_all(&data).await {
                    failed = true;
                    let _ = failures.send(Event::WriteFailed(Side::Upstream, e.to_string()));
                }
                drop(held);
            }
            WriteItem::Close => {
                if !failed {
                    let _ = writer.shutdown().await;
                }
            }
        }
    }
}

fn version_name(version: u16) -> String {
    match version {
        0x0304 => "TLS1.3".into(),
        0x0303 => "TLS1.2".into(),
        0 => "-".into(),
        other => format!("0x{other:04X}"),
    }
}
