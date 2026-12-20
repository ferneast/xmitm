//! The app's side of a connection: reads and writes the host performs on the proxy's
//! behalf, and their completions.

use std::ffi::c_void;
use std::io;
use std::ops::Deref;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use tokio::sync::oneshot;

use crate::proxy::budget::{Held, ReadPacer};
use crate::proxy::host::{Close, WriteBuffer};
use crate::proxy::Shared;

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
    /// Where the proxy counts it while it holds it.
    pub(crate) counted: Option<Arc<AtomicUsize>>,
}

impl HostBuffer {
    fn count_in(&mut self, total: &Arc<AtomicUsize>) {
        total.fetch_add(self.length, Ordering::AcqRel);
        self.counted = Some(total.clone());
    }
}

// The host promises the bytes stay valid and unchanged until `release`, which may be
// called from any thread.
unsafe impl Send for HostBuffer {}

impl Drop for HostBuffer {
    fn drop(&mut self) {
        if let Some(total) = self.counted.take() {
            total.fetch_sub(self.length, Ordering::AcqRel);
        }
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
}

/// One open flow in the shared table.
pub struct Slot {
    read: Option<PendingRead>,
    write: Option<oneshot::Sender<i32>>,
    pub kind: Kind,
    /// What the app connected to: the host name, or the address.
    pub host: String,
    pub port: u16,
    pub started: Instant,
    /// App to server, and server to app, before decryption.
    pub up: u64,
    pub down: u64,
}

/// A read the host has not completed, and the budget reserved for it, if still held.
pub(crate) struct PendingRead {
    sender: oneshot::Sender<(ReadResult, Option<Held>)>,
    reservation: Option<Held>,
}

impl Slot {
    pub fn new(host: String, port: u16) -> Slot {
        Slot { read: None, write: None, kind: Kind::Opening, host, port, started: Instant::now(), up: 0, down: 0 }
    }
}

impl Shared {
    /// From the host, any thread. Data is counted in the budget here, as it arrives, in
    /// place of the reservation: reads that complete together are all in memory before
    /// the runtime gets to them.
    pub(crate) fn read_done(&self, flow: u64, mut result: ReadResult) {
        let pending = self.flows().get_mut(&flow).and_then(|slot| slot.read.take());
        let Some(PendingRead { sender, reservation }) = pending else { return };
        if let ReadResult::Data(Chunk::Host(buffer)) = &mut result {
            buffer.count_in(&self.lent);
        }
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
        let removed = self.flows().remove(&flow).is_some();
        if removed {
            self.stats().active_flows -= 1;
            self.call_close(flow, how);
        }
    }

    pub(crate) fn set_kind(&self, flow: u64, kind: Kind) {
        if let Some(slot) = self.flows().get_mut(&flow) {
            slot.kind = kind;
        }
    }

    pub(crate) fn count(&self, flow: u64, up: usize, down: usize) {
        if let Some(slot) = self.flows().get_mut(&flow) {
            slot.up += up as u64;
            slot.down += down as u64;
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
        let reservation = self.shared.budget.acquire(pacer.reservation()).await;
        let (sender, mut receiver) = oneshot::channel();
        self.register(|slot| slot.read = Some(PendingRead { sender, reservation: Some(reservation) }))?;
        self.shared.call_read(self.id);
        let result = match pacer.hold_time() {
            Some(grace) => {
                tokio::select! {
                    result = &mut receiver => result,
                    _ = tokio::time::sleep(grace) => {
                        let reservation = self.shared.flows().get_mut(&self.id)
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
                let charged = self.shared.budget.charge(data.footprint());
                Ok(Some((data, charged)))
            }
            Ok((ReadResult::End, _)) => Ok(None),
            Ok((ReadResult::Error(code), _)) => Err(io::Error::other(format!("flow read failed ({code})"))),
            Err(_) => Err(io::Error::new(io::ErrorKind::NotConnected, "flow closed")),
        }
    }

    /// Returns once the host has taken the data.
    pub async fn write(&self, data: Vec<u8>, held: Held) -> io::Result<()> {
        let (sender, receiver) = oneshot::channel();
        self.register(|slot| slot.write = Some(sender))?;
        self.shared.call_write(self.id, WriteBuffer::new(data, held));
        match receiver.await {
            Ok(0) => Ok(()),
            Ok(code) => Err(io::Error::other(format!("flow write failed ({code})"))),
            Err(_) => Err(io::Error::new(io::ErrorKind::NotConnected, "flow closed")),
        }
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

    fn register(&self, store: impl FnOnce(&mut Slot)) -> io::Result<()> {
        match self.shared.flows().get_mut(&self.id) {
            Some(slot) => {
                store(slot);
                Ok(())
            }
            None => Err(io::Error::new(io::ErrorKind::NotConnected, "flow closed")),
        }
    }
}

impl Drop for Flow {
    fn drop(&mut self) {
        self.shared.close_flow(self.id, Close::Error);
    }
}
