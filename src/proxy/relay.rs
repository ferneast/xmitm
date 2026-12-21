//! One connection from start to end: forwarded byte for byte, or decrypted through a
//! [`Conn`].

use std::io;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use tokio::io::AsyncWriteExt;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};

use crate::conn::{Conn, ErrorKind, Hello, Negotiated, Pinning, Side, State};
use crate::engine::Engine;
use crate::proxy::budget::{Held, ReadPacer};
use crate::proxy::capture::{key_exchange_name, Action, Assembler, CaptureSession, Flag};
use crate::proxy::h2;
use crate::proxy::flow::{Chunk, Flow, Kind};
use crate::proxy::host::{Close, Level};
use crate::proxy::policy::Decision;
use crate::proxy::slots::{self, Acquired, Evictable, Permit};
use crate::proxy::upstream::{self, read_chunk};
use crate::proxy::{Ctx, Destination};

/// How long writers may go on delivering queued output after a failure.
const DRAIN_AFTER_FAILURE: Duration = Duration::from_secs(2);

pub(crate) async fn serve(ctx: Arc<Ctx>, destination: Destination) {
    let flow = Flow::new(destination.id, ctx.shared.clone());
    let id = destination.id;
    let port = destination.port;
    let by_name = destination.host.is_some();
    let target = destination.host.unwrap_or(destination.address);
    ctx.log(Level::Debug, &format!("flow #{id} {target}:{port} byName={by_name} app={}", destination.app));
    if let Some(engine) = ctx.decrypts(port) {
        inspect(&ctx, &flow, &target, port, engine).await;
        return;
    }
    let stream = match upstream::connect(&target, port, ctx.settings.send_buffer).await {
        Ok(stream) => stream,
        Err(e) => return upstream_failed(&ctx, &flow, port, &e),
    };
    flow.set_kind(Kind::Forward);
    let graceful = forward(&ctx, &flow, stream).await;
    flow.close(if graceful { Close::Normal } else { Close::Error });
    ctx.log(Level::Debug, &format!("flow #{id} closed"));
}

fn upstream_failed(ctx: &Ctx, flow: &Flow, port: u16, error: &io::Error) {
    ctx.shared.stats().upstream_failures += 1;
    ctx.log(Level::Info, &format!("flow #{} upstream port {port} failed: {error}", flow.id));
    flow.close(Close::Error);
}

// MARK: - Forwarding

/// Copies both ways until both directions ended in order (true) or one failed.
///
/// Each direction reads its next chunk only after the last one has been written, and
/// every chunk is counted in the byte budget from before it is read until the other side
/// has taken it. App reads are the dangerous ones: one hands over up to 256 KiB, and
/// sixteen concurrent uploads in the prototype went past the 15 MiB limit before
/// anything per read could react (device run, 2026-12-18).
async fn forward(ctx: &Ctx, flow: &Flow, stream: TcpStream) -> bool {
    let (reader, mut writer) = stream.into_split();
    let upload = upload(ctx, flow, &mut writer);
    let download = download(ctx, flow, &reader);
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
async fn upload(ctx: &Ctx, flow: &Flow, writer: &mut OwnedWriteHalf) -> io::Result<()> {
    let mut pacer = ReadPacer::new();
    loop {
        ctx.wait_for_headroom().await;
        let Some((data, held)) = flow.read(&pacer).await? else {
            return writer.shutdown().await;
        };
        pacer.record(data.len());
        ctx.record_app_read(flow.id, data.len());
        writer.write_all(&data).await?;
        drop(held);
    }
}

/// Server to app. A receive is at most 32 KiB, so it is counted once in memory rather
/// than reserved.
async fn download(ctx: &Ctx, flow: &Flow, reader: &OwnedReadHalf) -> io::Result<()> {
    loop {
        ctx.wait_for_headroom().await;
        let Some(data) = read_chunk(reader).await? else {
            flow.close_write();
            return Ok(());
        };
        let held = ctx.shared.budget.charge(data.capacity());
        ctx.record_server_read(flow.id, data.len());
        flow.write(data, held).await?;
    }
}

// MARK: - Port 443

/// Reads the whole ClientHello while the upstream connects, then decrypts the connection
/// or forwards it with the bytes already read. The engine starts its upstream handshake
/// only once the upstream has connected.
async fn inspect(ctx: &Arc<Ctx>, flow: &Flow, target: &str, port: u16, engine: Arc<Engine>) {
    let id = flow.id;
    let started_at = SystemTime::now();
    let mut conn = Conn::new(&engine);
    // Whichever half fails first ends the other.
    let opened = tokio::try_join!(
        async { if read_hello(ctx, flow, &mut conn).await { Ok(()) } else { Err(None) } },
        async { upstream::connect(target, port, ctx.settings.send_buffer).await.map_err(Some) },
    );
    let stream = match opened {
        Ok(((), stream)) => stream,
        Err(Some(e)) => return upstream_failed(ctx, flow, port, &e),
        Err(None) => {
            ctx.log(Level::Debug, &format!("flow #{id} closed before its hello was complete"));
            flow.close(Close::Error);
            return;
        }
    };

    if conn.state() == State::Decide {
        if let Some(hello) = conn.hello().cloned() {
            let (decision, permit) = admit(ctx, &hello).await;
            if let Some(permit) = permit {
                if conn.intercept_with(ctx.capture_mode(), ctx.settings.http2).is_ok() {
                    decrypt(ctx, flow, conn, stream, hello.server_name.unwrap_or_default(), permit).await;
                    return;
                }
            }
            note_passthrough(ctx, id, &hello, decision, started_at);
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
    let mut stream = stream;
    let hello = take_all(&mut conn, Side::Upstream);
    if let Err(e) = stream.write_all(&hello).await {
        ctx.log(Level::Info, &format!("flow #{id} upstream send failed: {e}"));
        flow.close(Close::Error);
        return;
    }
    flow.set_kind(Kind::Forward);
    let graceful = forward(ctx, flow, stream).await;
    flow.close(if graceful { Close::Normal } else { Close::Error });
    ctx.log(Level::Debug, &format!("flow #{id} closed"));
}

/// The decision, and for an `Intercept` the decrypt slot it holds. A connection that
/// waited for its slot is checked for memory again, as other connections may have taken
/// it meanwhile.
async fn admit(ctx: &Ctx, hello: &Hello) -> (Decision, Option<Permit>) {
    let decision = ctx.admit(hello);
    if decision != Decision::Intercept {
        return (decision, None);
    }
    match ctx.decrypt_slot().await {
        Acquired::Slot(_, Some(_)) if ctx.low_on_memory() => (Decision::LowMemory, None),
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
    }
}

/// Counts and logs why a connection was passed through. A listed host's is logged at
/// Info, and recorded in the capture session as a connection record; a host the app
/// pinned only once per session, as all its connections are passed through.
fn note_passthrough(ctx: &Ctx, id: u64, hello: &Hello, decision: Decision, started_at: SystemTime) {
    let name = hello.server_name.as_deref().unwrap_or("-");
    let listed = hello.server_name.as_deref().is_some_and(|n| ctx.is_listed(n));
    let level = if listed { Level::Info } else { Level::Debug };
    ctx.log(level, &format!("flow #{id} {name} passed through: {}", decision.name()));
    if !listed {
        return;
    }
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
            Decision::Pinned => {
                stats.passed_pinned += 1;
                Some(Flag::Pinned)
            }
            Decision::SessionOver => {
                stats.passed_session_over += 1;
                None
            }
            Decision::NotListed | Decision::Intercept => None,
        }
    };
    let (Some(flag), Some(capture)) = (flag, ctx.shared.capture()) else { return };
    if !capture.is_active() || (flag == Flag::Pinned && !capture.note_once(&format!("pinned {name}"))) {
        return;
    }
    let mut record = Assembler::new(id, name.to_string());
    if flag == Flag::UnsupportedProtocol {
        let offered: Vec<String> = hello.alpn.iter().map(|p| String::from_utf8_lossy(p).into_owned()).collect();
        record.protocol = offered.join(",");
    }
    capture.offer(Action::Record(Box::new(record.connection_record(flag, started_at, SystemTime::now()))));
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

async fn decrypt(ctx: &Arc<Ctx>, flow: &Flow, mut conn: Conn, stream: TcpStream, server_name: String, permit: Permit) {
    let id = flow.id;
    flow.set_kind(Kind::Decrypt);
    {
        let mut stats = ctx.shared.stats();
        stats.decrypted += 1;
        stats.active_decrypts += 1;
    }
    let slot = DecryptSlot(ctx, permit);
    let started_at = SystemTime::now();
    let capture = ctx.shared.capture();
    let mut assembler = capture.as_ref().map(|_| Assembler::new(id, server_name.clone()));
    let (reader, mut writer) = stream.into_split();
    let outcome = if !handshake(ctx, flow, &mut conn, &reader, &mut writer).await {
        Outcome::of(&conn, false)
    } else {
        note_established(ctx, id, &conn, assembler.as_mut());
        let registration = ctx.slots.register(id);
        let evictable = Some(registration.evictable.clone());
        if conn.is_h2() {
            relay_h2(ctx, flow, conn, reader, writer, capture.clone(), assembler, evictable).await
        } else {
            relay_decrypted(ctx, flow, conn, reader, writer, capture.clone(), assembler, evictable).await
        }
    };

    let pinned = ctx.record_pinning(&server_name, outcome.pinning);
    let flag = if pinned {
        Some(Flag::Pinned)
    } else if outcome.error == ErrorKind::UpstreamCertificate {
        Some(Flag::UpstreamUntrusted)
    } else {
        None
    };
    let failed =
        matches!(outcome.error, ErrorKind::AppTls | ErrorKind::UpstreamTls | ErrorKind::UpstreamCertificate | ErrorKind::Internal);
    {
        let mut stats = ctx.shared.stats();
        stats.decrypt_failures += u64::from(failed);
        stats.pinned_hosts += u64::from(pinned);
    }
    drop(slot);
    if let (Some(flag), Some(capture)) = (flag, capture.as_ref()) {
        if flag == Flag::Pinned {
            // The connections passed through from now on add nothing to this record.
            capture.note_once(&format!("pinned {server_name}"));
        }
        let mut record = Assembler::new(id, server_name.clone());
        record.app_key_exchange = key_exchange_name(outcome.app.group);
        record.upstream_key_exchange = key_exchange_name(outcome.upstream.group);
        capture.offer(Action::Record(Box::new(record.connection_record(flag, started_at, SystemTime::now()))));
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
            match flag {
                Some(Flag::Pinned) => " flag=pinned",
                Some(Flag::UpstreamUntrusted) => " flag=upstreamUntrusted",
                _ => "",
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
/// for. False when the connection failed; what the engine had for either side, an alert
/// above all, is written by then.
async fn handshake(
    ctx: &Ctx,
    flow: &Flow,
    conn: &mut Conn,
    reader: &OwnedReadHalf,
    writer: &mut OwnedWriteHalf,
) -> bool {
    let id = flow.id;
    let mut pacer = ReadPacer::new();
    loop {
        let upstream_bound = take_all(conn, Side::Upstream);
        if !upstream_bound.is_empty() {
            if let Err(e) = writer.write_all(&upstream_bound).await {
                ctx.log(Level::Debug, &format!("decrypt #{id} upstream write failed in the handshake: {e}"));
                return false;
            }
        }
        let app_bound = take_all(conn, Side::App);
        if !app_bound.is_empty() {
            let held = ctx.shared.budget.charge(app_bound.capacity());
            if let Err(e) = flow.write(app_bound, held).await {
                ctx.log(Level::Debug, &format!("decrypt #{id} app write failed in the handshake: {e}"));
                return false;
            }
        }
        if conn.state() == State::Failed {
            return false;
        }
        let Some(side) = conn.awaiting() else { return conn.state() == State::Established };
        ctx.wait_for_headroom().await;
        ctx.wait_for_engine_heap().await;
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
            Ok(None) => {
                conn.eof(side);
                // The engine fails on an end mid-handshake; this only stops the loop from
                // reading an ended side again should it not.
                if conn.state() != State::Failed {
                    return false;
                }
            }
            Err(e) => {
                ctx.log(Level::Debug, &format!("decrypt #{id} {side:?} read ended in the handshake: {e}"));
                conn.eof(side);
                if conn.state() != State::Failed {
                    return false;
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
async fn relay_h2(
    ctx: &Arc<Ctx>,
    flow: &Flow,
    conn: Conn,
    reader: OwnedReadHalf,
    writer: OwnedWriteHalf,
    capture: Option<Arc<CaptureSession>>,
    assembler: Option<Assembler>,
    evictable: Option<Arc<Evictable>>,
) -> Outcome {
    let pinning = conn.pinning;
    let host = conn.hello().and_then(|hello| hello.server_name.clone()).unwrap_or_default();
    let sessions = match conn.into_h2() {
        Ok(sessions) => sessions,
        Err(conn) => return Outcome::of(&conn, false),
    };
    let (app, upstream) = (sessions.app_negotiated, sessions.upstream_negotiated);
    let stream = match reader.reunite(writer) {
        Ok(stream) => stream,
        Err(_) => unreachable!("the halves of one stream"),
    };
    let capture = capture.zip(assembler);
    let totals = h2::relay(ctx.clone(), flow, sessions, stream, &host, ctx.capture_mode(), capture, evictable).await;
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
        app,
        upstream,
        unparsed: false,
        upgraded: false,
        h2: true,
    }
}

enum Event {
    /// The reader goes on once `ack` says the output of this chunk is written; false once
    /// the relay has stopped.
    Data(Side, Chunk, Held, oneshot::Sender<bool>),
    End(Side),
    ReadFailed(Side, String),
    WriteFailed(Side, String),
}

/// Only the readers send events, so the channel ends once both have; writers report
/// failures on a channel of their own.
type Events = mpsc::UnboundedSender<Event>;

enum WriteItem {
    Data(Vec<u8>, Held),
    Resume(oneshot::Sender<bool>),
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
    conn: Conn,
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
    conn: Conn,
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
                let other = if side == Side::App { &self.to_upstream } else { &self.to_app };
                let _ = other.send(WriteItem::Resume(ack));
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
    let mut pacer = ReadPacer::new();
    loop {
        ctx.wait_for_headroom().await;
        ctx.wait_for_engine_heap().await;
        match flow.read(&pacer).await {
            Ok(Some((data, held))) => {
                pacer.record(data.len());
                ctx.record_app_read(flow.id, data.len());
                if !deliver(&events, Side::App, data, held).await {
                    return;
                }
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
        ctx.wait_for_engine_heap().await;
        match read_chunk(reader).await {
            Ok(Some(data)) => {
                let held = ctx.shared.budget.charge(data.capacity());
                ctx.record_server_read(flow, data.len());
                if !deliver(&events, Side::Upstream, Chunk::Owned(data), held).await {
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

/// Returns once the chunk's output for the other side is written; false once the relay
/// has stopped.
async fn deliver(events: &Events, side: Side, data: Chunk, held: Held) -> bool {
    let (ack, written) = oneshot::channel();
    if events.send(Event::Data(side, data, held, ack)).is_err() {
        return false;
    }
    written.await.unwrap_or(false)
}

async fn write_app(flow: &Flow, mut queue: mpsc::UnboundedReceiver<WriteItem>, failures: Events) {
    let mut failed = false;
    while let Some(item) = queue.recv().await {
        match item {
            WriteItem::Resume(ack) => {
                let _ = ack.send(true);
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
            WriteItem::Resume(ack) => {
                let _ = ack.send(true);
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
