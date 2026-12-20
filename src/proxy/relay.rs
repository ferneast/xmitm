//! One connection from start to end: forwarded byte for byte, or decrypted through a
//! [`Conn`].

use std::io;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use tokio::io::AsyncWriteExt;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};

use crate::conn::{Conn, ErrorKind, Negotiated, Pinning, Side, State};
use crate::engine::Engine;
use crate::proxy::budget::{Held, ReadPacer};
use crate::proxy::capture::{key_exchange_name, Action, Assembler, CaptureSession, Flag};
use crate::proxy::flow::{Chunk, Flow, Kind};
use crate::proxy::host::{Close, Level};
use crate::proxy::policy::Decision;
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
            let decision = ctx.admit(&hello);
            if decision == Decision::Intercept {
                if conn.intercept(ctx.capture_mode()).is_ok() {
                    decrypt(ctx, flow, conn, stream, hello.server_name.unwrap_or_default()).await;
                    return;
                }
                ctx.release_slot();
            }
            let name = hello.server_name.as_deref().unwrap_or("-");
            ctx.log(Level::Debug, &format!("flow #{id} {name} passed through: {}", decision.name()));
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
}

/// Gives a decrypt slot back however the connection ends.
struct DecryptSlot<'a>(&'a Ctx);

impl Drop for DecryptSlot<'_> {
    fn drop(&mut self) {
        self.0.release_slot();
        self.0.shared.stats().active_decrypts -= 1;
    }
}

async fn decrypt(ctx: &Ctx, flow: &Flow, conn: Conn, stream: TcpStream, server_name: String) {
    let id = flow.id;
    flow.set_kind(Kind::Decrypt);
    {
        let mut stats = ctx.shared.stats();
        stats.decrypted += 1;
        stats.active_decrypts += 1;
    }
    let slot = DecryptSlot(ctx);
    let started_at = SystemTime::now();
    let capture = ctx.shared.capture();
    let assembler = capture.as_ref().map(|_| Assembler::new(id, server_name.clone()));
    let outcome = relay_decrypted(ctx, flow, conn, stream, capture.clone(), assembler).await;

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
        let mut record = Assembler::new(id, server_name.clone());
        record.app_key_exchange = key_exchange_name(outcome.app.group);
        record.upstream_key_exchange = key_exchange_name(outcome.upstream.group);
        capture.offer(Action::Record(record.connection_record(flag, started_at, SystemTime::now())));
    }
    let o = &outcome;
    ctx.log(
        Level::Info,
        &format!(
            "decrypt #{id} done requests={} responses={} status={} up={} down={} graceful={} error={:?} pinning={:?} unparsed={} upgraded={}{}",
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
    if o.error != ErrorKind::None {
        ctx.log(Level::Debug, &format!("decrypt #{id} {server_name}: {}", o.message));
    }
    flow.close(if o.graceful { Close::Normal } else { Close::Error });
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
async fn relay_decrypted(
    ctx: &Ctx,
    flow: &Flow,
    conn: Conn,
    stream: TcpStream,
    capture: Option<Arc<CaptureSession>>,
    assembler: Option<Assembler>,
) -> Outcome {
    let (reader, mut writer) = stream.into_split();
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
        established: false,
    };
    // Whatever the engine produced while the hello was read: its ClientHello to the server.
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
    established: bool,
}

impl Consumer<'_> {
    /// Ends once both sides closed in order, the connection failed, or both readers ended
    /// without that; dropping it then closes the writers' queues.
    async fn run(mut self) -> Outcome {
        let (mut closed_app, mut closed_upstream) = (false, false);
        let mut graceful = false;
        loop {
            let event = tokio::select! {
                Some(failure) = self.failures.recv() => failure,
                event = self.events.recv() => match event {
                    Some(event) => event,
                    None => break,
                },
            };
            let mut stopped = false;
            match event {
                Event::Data(side, data, held, ack) => {
                    let alive = self.conn.feed(side, &data).is_ok();
                    // Fed to TLS: what is counted from here on is the output.
                    drop((data, held));
                    self.flush();
                    let other = if side == Side::App { &self.to_upstream } else { &self.to_app };
                    let _ = other.send(WriteItem::Resume(ack));
                    stopped = !alive;
                }
                Event::End(side) => {
                    self.conn.eof(side);
                    self.flush();
                }
                Event::ReadFailed(side, message) => {
                    self.ctx.log(Level::Debug, &format!("decrypt #{} {side:?} read ended: {message}", self.id));
                    // The engine tells a reset during the handshake apart from one after it.
                    self.conn.eof(side);
                    self.flush();
                    stopped = true;
                }
                Event::WriteFailed(side, message) => {
                    self.ctx.log(Level::Debug, &format!("decrypt #{} {side:?} write failed: {message}", self.id));
                    stopped = true;
                }
            }
            self.note_established();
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
        let (error, message) = self.conn.error();
        let http = self.conn.http();
        Outcome {
            error,
            message: message.unwrap_or("").to_string(),
            graceful,
            requests: http.requests,
            responses: http.responses,
            last_status: http.last_status,
            plaintext_up: self.conn.plaintext_up,
            plaintext_down: self.conn.plaintext_down,
            pinning: self.conn.pinning,
            app: self.conn.app_negotiated,
            upstream: self.conn.upstream_negotiated,
            unparsed: http.is_unparsed(),
            upgraded: http.upgraded,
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

    fn note_established(&mut self) {
        if self.established || self.conn.state() != State::Established {
            return;
        }
        self.established = true;
        let app = key_exchange_name(self.conn.app_negotiated.group);
        let upstream = key_exchange_name(self.conn.upstream_negotiated.group);
        self.ctx.log(
            Level::Info,
            &format!(
                "decrypt #{} established app={}/{} upstream={}/{}",
                self.id,
                app.as_deref().unwrap_or("-"),
                version_name(self.conn.app_negotiated.version),
                upstream.as_deref().unwrap_or("-"),
                version_name(self.conn.upstream_negotiated.version),
            ),
        );
        if let Some(assembler) = self.assembler.as_mut() {
            assembler.app_key_exchange = app;
            assembler.upstream_key_exchange = upstream;
        }
    }

    fn drain_capture(&mut self) {
        while let Some(event) = self.conn.pop_event() {
            let (Some(capture), Some(assembler)) = (self.capture.as_ref(), self.assembler.as_mut()) else { continue };
            if assembler.accepts_new_exchanges && !capture.is_active() {
                assembler.accepts_new_exchanges = false;
            }
            for action in assembler.consume(event, SystemTime::now()) {
                let truncated = match &action {
                    Action::Append { record_id, .. } => Some(record_id.clone()),
                    Action::Record(_) => None,
                };
                if !capture.offer(action) {
                    if let Some(record_id) = truncated {
                        assembler.mark_truncated(&record_id);
                    }
                }
            }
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
