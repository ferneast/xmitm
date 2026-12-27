//! The app's side of a connection: reads and writes the host performs on the proxy's
//! behalf, and their completions.

use std::ffi::c_void;
use std::future::Future;
use std::io::{self, IoSlice};
use std::ops::Deref;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::oneshot;

use crate::proxy::budget::{Held, ReadPacer};
use crate::proxy::capture::OpenConnection;
use crate::proxy::host::{Close, Datagram, WriteBuffer};
use crate::proxy::{Ctx, Shared};

/// How a host read ended.
pub enum ReadResult {
    Data(Chunk),
    /// The app closed its sending side.
    End,
    Error(i32),
}

/// Bytes read from either side: the proxy's own, or the host's buffer, kept without a
/// copy until the proxy is done with it.
pub enum Chunk {
    Owned(Vec<u8>),
    Host(HostBuffer),
}

/// A buffer the host lent with a read completion. Dropping it hands it back, once.
pub struct HostBuffer {
    pub(crate) bytes: *const u8,
    pub(crate) length: usize,
    pub(crate) owner: *mut c_void,
    pub(crate) release: unsafe extern "C" fn(owner: *mut c_void),
}

// The host promises the bytes stay valid and unchanged until `release`, which may be
// called from any thread.
unsafe impl Send for HostBuffer {}

impl Drop for HostBuffer {
    fn drop(&mut self) {
        unsafe { (self.release)(self.owner) };
    }
}

impl Deref for Chunk {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Chunk::Owned(data) => data,
            Chunk::Host(buffer) if buffer.length == 0 || buffer.bytes.is_null() => &[],
            Chunk::Host(buffer) => unsafe { std::slice::from_raw_parts(buffer.bytes, buffer.length) },
        }
    }
}

impl Chunk {
    /// What the chunk occupies in memory.
    pub fn footprint(&self) -> usize {
        match self {
            Chunk::Owned(data) => data.capacity(),
            Chunk::Host(buffer) => buffer.length,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Kind {
    /// Connecting, or reading the ClientHello.
    Opening = 0,
    Forward = 1,
    Decrypt = 2,
    /// A UDP flow.
    Udp = 3,
}

/// How a host read of a UDP flow ended. Each datagram is counted in the byte budget.
pub enum DatagramRead {
    Data(Vec<(Datagram, Held)>),
    /// The app closed its socket.
    End,
    Error(i32),
}

/// One open flow in the shared table.
pub struct Slot {
    read: Option<PendingRead>,
    /// A UDP flow's datagram read the host has not completed.
    datagrams: Option<oneshot::Sender<DatagramRead>>,
    write: Option<oneshot::Sender<i32>>,
    pub kind: Kind,
    /// What the app connected to: the host name, or the address.
    pub host: String,
    pub port: u16,
    pub started: Instant,
    /// App to server, and server to app, before decryption.
    pub up: u64,
    pub down: u64,
    /// When either side last carried data.
    pub last_active: Instant,
    /// The capture's record of a connection that is only forwarded.
    connection: Option<Box<OpenConnection>>,
}

/// A read the host has not completed, and the budget reserved for it, if still held.
pub(crate) struct PendingRead {
    sender: oneshot::Sender<(ReadResult, Option<Held>)>,
    reservation: Option<Held>,
}

impl Slot {
    pub fn new(host: String, port: u16) -> Slot {
        let now = Instant::now();
        Slot {
            read: None,
            datagrams: None,
            write: None,
            kind: Kind::Opening,
            host,
            port,
            started: now,
            up: 0,
            down: 0,
            last_active: now,
            connection: None,
        }
    }

    /// The flow is closed: completes its record, if it has one.
    fn finish(mut self) -> Kind {
        if let Some(connection) = self.connection.as_mut() {
            connection.up = self.up;
            connection.down = self.down;
        }
        self.kind
    }
}

impl Shared {
    /// From the host, any thread. Data is counted in the budget here, as it arrives, in
    /// place of the reservation: reads that complete together are all in memory before
    /// the runtime gets to them.
    pub(crate) fn read_done(&self, flow: u64, result: ReadResult) {
        let pending = self.flows().get_mut(&flow).and_then(|slot| slot.read.take());
        let Some(PendingRead { sender, reservation }) = pending else { return };
        let held = match &result {
            ReadResult::Data(chunk) => Some(match reservation {
                Some(mut held) => {
                    held.set(chunk.footprint());
                    held
                }
                None => self.budget.charge(chunk.footprint()),
            }),
            _ => None,
        };
        let _ = sender.send((result, held));
    }

    /// From the host, any thread.
    /// From the host, any thread. A datagram that does not fit in the budget is dropped
    /// here: the host keeps reading either way, as an app's datagrams would otherwise wait
    /// in the framework, where nothing counts them.
    pub(crate) fn udp_read_done(&self, flow: u64, datagrams: Result<Option<Vec<Datagram>>, i32>) {
        let Some(sender) = self.flows().get_mut(&flow).and_then(|slot| slot.datagrams.take()) else { return };
        let result = match datagrams {
            Ok(None) => DatagramRead::End,
            Ok(Some(datagrams)) => {
                let mut kept = Vec::with_capacity(datagrams.len());
                let mut dropped = 0;
                for datagram in datagrams {
                    match self.budget.try_charge(datagram.data.capacity()) {
                        Some(held) => kept.push((datagram, held)),
                        None => dropped += 1,
                    }
                }
                if dropped > 0 {
                    self.stats().datagrams_dropped += dropped;
                }
                DatagramRead::Data(kept)
            }
            Err(code) => DatagramRead::Error(code),
        };
        let _ = sender.send(result);
    }

    pub(crate) fn write_done(&self, flow: u64, status: i32) {
        let sender = self.flows().get_mut(&flow).and_then(|slot| slot.write.take());
        if let Some(sender) = sender {
            let _ = sender.send(status);
        }
    }

    /// Closes the flow once: later calls, and calls for a flow already closed, do nothing.
    pub(crate) fn close_flow(&self, flow: u64, how: Close) {
        if how == Close::Write {
            if self.flows().contains_key(&flow) {
                self.call_close(flow, how);
            }
            return;
        }
        let removed = self.flows().remove(&flow);
        if let Some(kind) = removed.map(Slot::finish) {
            let mut stats = self.stats();
            if kind == Kind::Udp {
                stats.udp_active -= 1;
            } else {
                stats.active_flows -= 1;
            }
            drop(stats);
            self.call_close(flow, how);
        }
    }

    pub(crate) fn set_kind(&self, flow: u64, kind: Kind) {
        if let Some(slot) = self.flows().get_mut(&flow) {
            slot.kind = kind;
        }
    }

    /// Has the record completed as the flow closes, at once if it has closed already.
    pub(crate) fn record_until_closed(&self, flow: u64, connection: OpenConnection) {
        if let Some(slot) = self.flows().get_mut(&flow) {
            slot.connection = Some(Box::new(connection));
        }
    }

    pub(crate) fn count(&self, flow: u64, up: usize, down: usize) {
        if let Some(slot) = self.flows().get_mut(&flow) {
            slot.up += up as u64;
            slot.down += down as u64;
            if up + down > 0 {
                slot.last_active = Instant::now();
            }
        }
    }
}

/// A flow as a connection task holds it. Dropping it closes the flow if nothing did,
/// so a connection that fails or panics still ends its flow.
pub struct Flow {
    pub id: u64,
    shared: Arc<Shared>,
}

impl Flow {
    pub fn new(id: u64, shared: Arc<Shared>) -> Flow {
        Flow { id, shared }
    }

    /// One budgeted read: reserves what the pacer says, reads, and returns the data with
    /// what counts it, charged when it arrived. With a hold time the reservation is given
    /// back if the read has not returned by then.
    pub async fn read(&self, pacer: &ReadPacer) -> io::Result<Option<(Chunk, Held)>> {
        read_flow(self.shared.clone(), self.id, pacer.reservation(), pacer.hold_time()).await
    }

    /// The same read as a future the caller owns, to keep across a decision and finish
    /// later: once the host was asked to read, dropping the read would lose its data.
    pub fn start_read(&self, pacer: &ReadPacer) -> InFlightRead {
        Box::pin(read_flow(self.shared.clone(), self.id, pacer.reservation(), pacer.hold_time()))
    }

    /// Returns once the host has taken the data.
    pub async fn write(&self, data: Vec<u8>, held: Held) -> io::Result<()> {
        write_flow(self.shared.clone(), self.id, data, held).await
    }

    pub fn close_write(&self) {
        self.shared.close_flow(self.id, Close::Write);
    }

    pub fn close(&self, how: Close) {
        self.shared.close_flow(self.id, how);
    }

    pub fn set_kind(&self, kind: Kind) {
        self.shared.set_kind(self.id, kind);
    }
}

/// [`Flow::read`] as a future that owns what it uses.
async fn read_flow(
    shared: Arc<Shared>,
    id: u64,
    reservation: usize,
    hold_time: Option<Duration>,
) -> io::Result<Option<(Chunk, Held)>> {
    let reservation = shared.budget.acquire(reservation).await;
    let (sender, mut receiver) = oneshot::channel();
    register(&shared, id, |slot| slot.read = Some(PendingRead { sender, reservation: Some(reservation) }))?;
    shared.call_read(id);
    let result = match hold_time {
        Some(grace) => {
            tokio::select! {
                result = &mut receiver => result,
                _ = tokio::time::sleep(grace) => {
                    let reservation = shared.flows().get_mut(&id)
                        .and_then(|slot| slot.read.as_mut())
                        .and_then(|pending| pending.reservation.take());
                    drop(reservation);
                    receiver.await
                }
            }
        }
        None => receiver.await,
    };
    match result {
        Ok((ReadResult::Data(data), Some(charged))) => Ok(Some((data, charged))),
        Ok((ReadResult::Data(data), None)) => {
            let charged = shared.budget.charge(data.footprint());
            Ok(Some((data, charged)))
        }
        Ok((ReadResult::End, _)) => Ok(None),
        Ok((ReadResult::Error(code), _)) => Err(io::Error::other(format!("flow read failed ({code})"))),
        Err(_) => Err(io::Error::new(io::ErrorKind::NotConnected, "flow closed")),
    }
}

/// [`Flow::write`] as a future that owns what it uses.
async fn write_flow(shared: Arc<Shared>, id: u64, data: Vec<u8>, held: Held) -> io::Result<()> {
    let (sender, receiver) = oneshot::channel();
    register(&shared, id, |slot| slot.write = Some(sender))?;
    shared.call_write(id, WriteBuffer::new(data, held));
    match receiver.await {
        Ok(0) => Ok(()),
        Ok(code) => Err(io::Error::other(format!("flow write failed ({code})"))),
        Err(_) => Err(io::Error::new(io::ErrorKind::NotConnected, "flow closed")),
    }
}

/// Reads a UDP flow's next datagrams; None once the app closed its socket. Every read
/// may come back empty of data, its datagrams all dropped for want of budget.
pub(crate) async fn read_datagrams(shared: &Arc<Shared>, id: u64) -> io::Result<Option<Vec<(Datagram, Held)>>> {
    let (sender, receiver) = oneshot::channel();
    register(shared, id, |slot| slot.datagrams = Some(sender))?;
    shared.call_read_datagrams(id);
    match receiver.await {
        Ok(DatagramRead::Data(datagrams)) => Ok(Some(datagrams)),
        Ok(DatagramRead::End) => Ok(None),
        Ok(DatagramRead::Error(code)) => Err(io::Error::other(format!("flow read failed ({code})"))),
        Err(_) => Err(io::Error::new(io::ErrorKind::NotConnected, "flow closed")),
    }
}

/// Writes datagrams to a UDP flow. The host copies them during the call; their budget is
/// held until it reports them written.
pub(crate) async fn write_datagrams(shared: &Arc<Shared>, id: u64, datagrams: &[Datagram]) -> io::Result<()> {
    let (sender, receiver) = oneshot::channel();
    register(shared, id, |slot| slot.write = Some(sender))?;
    shared.call_write_datagrams(id, datagrams);
    match receiver.await {
        Ok(0) => Ok(()),
        Ok(code) => Err(io::Error::other(format!("flow write failed ({code})"))),
        Err(_) => Err(io::Error::new(io::ErrorKind::NotConnected, "flow closed")),
    }
}

fn register(shared: &Shared, id: u64, store: impl FnOnce(&mut Slot)) -> io::Result<()> {
    match shared.flows().get_mut(&id) {
        Some(slot) => {
            store(slot);
            Ok(())
        }
        None => Err(io::Error::new(io::ErrorKind::NotConnected, "flow closed")),
    }
}

// MARK: - As a byte stream

type Pending<T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send>>;

/// A flow read in flight ([`Flow::start_read`]).
pub type InFlightRead = Pending<Option<(Chunk, Held)>>;

/// A decrypting connection's flow as a byte stream, for a TLS session over it. Reads
/// are budgeted as the relays' are but never held for memory: the app's acknowledgements
/// and window updates arrive on it, without which nothing in flight to the app is let
/// go, and HTTP/2 flow control already bounds what the app may send. One write is in
/// flight at a time, counted in the budget until the host takes it.
pub struct FlowIo {
    ctx: Arc<Ctx>,
    id: u64,
    pacer: ReadPacer,
    reading: Option<Pending<Option<(Chunk, Held)>>>,
    /// Read and not yet handed on, from `at`.
    chunk: Option<(Chunk, Held)>,
    at: usize,
    ended: bool,
    writing: Option<Pending<()>>,
    shut_down: bool,
}

impl FlowIo {
    /// Does not own the flow: whoever holds the [`Flow`] closes it.
    pub fn new(ctx: Arc<Ctx>, flow: &Flow) -> FlowIo {
        FlowIo {
            ctx,
            id: flow.id,
            pacer: ReadPacer::new(),
            reading: None,
            chunk: None,
            at: 0,
            ended: false,
            writing: None,
            shut_down: false,
        }
    }

    /// The same for a flow whose first bytes were read, and counted, already; `ended` when
    /// the app closed after them.
    pub fn resumed(ctx: Arc<Ctx>, flow: &Flow, chunk: Chunk, held: Held, ended: bool) -> FlowIo {
        let mut io = FlowIo::new(ctx, flow);
        io.chunk = Some((chunk, held)).filter(|(chunk, _)| !chunk.is_empty());
        io.ended = ended;
        io
    }

    fn start_read(&mut self) -> Pending<Option<(Chunk, Held)>> {
        let (reservation, hold_time) = (self.pacer.reservation(), self.pacer.hold_time());
        Box::pin(read_flow(self.ctx.shared.clone(), self.id, reservation, hold_time))
    }

    fn poll_written(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(writing) = self.writing.as_mut() else { return Poll::Ready(Ok(())) };
        let result = ready!(writing.as_mut().poll(cx));
        self.writing = None;
        Poll::Ready(result)
    }

    fn start_write(&mut self, data: Vec<u8>) {
        let held = self.ctx.shared.budget.charge(data.capacity());
        self.writing = Some(Box::pin(write_flow(self.ctx.shared.clone(), self.id, data, held)));
    }
}

impl AsyncRead for FlowIo {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if let Some((chunk, _)) = this.chunk.as_ref() {
                let n = (chunk.len() - this.at).min(buf.remaining());
                buf.put_slice(&chunk[this.at..this.at + n]);
                this.at += n;
                if this.at == chunk.len() {
                    // Hands a lent buffer back as soon as it is copied out.
                    this.chunk = None;
                }
                return Poll::Ready(Ok(()));
            }
            if this.ended {
                return Poll::Ready(Ok(()));
            }
            let reading = match this.reading.as_mut() {
                Some(reading) => reading,
                None => {
                    let reading = this.start_read();
                    this.reading.insert(reading)
                }
            };
            let result = ready!(reading.as_mut().poll(cx));
            this.reading = None;
            match result {
                Ok(Some((chunk, held))) => {
                    this.pacer.record(chunk.len());
                    this.ctx.record_app_read(this.id, chunk.len());
                    if !chunk.is_empty() {
                        this.chunk = Some((chunk, held));
                        this.at = 0;
                    }
                }
                Ok(None) => this.ended = true,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}

impl AsyncWrite for FlowIo {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        ready!(self.poll_written(cx))?;
        self.start_write(buf.to_vec());
        Poll::Ready(Ok(buf.len()))
    }

    /// One host write for everything given at once.
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        ready!(self.poll_written(cx))?;
        let length = bufs.iter().map(|b| b.len()).sum();
        let mut data = Vec::with_capacity(length);
        for buf in bufs {
            data.extend_from_slice(buf);
        }
        self.start_write(data);
        Poll::Ready(Ok(length))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_written(cx)
    }

    /// Sends a FIN once what was written has gone.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_written(cx))?;
        if !self.shut_down {
            self.shut_down = true;
            self.ctx.shared.close_flow(self.id, Close::Write);
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for Flow {
    fn drop(&mut self) {
        self.shared.close_flow(self.id, Close::Error);
    }
}
