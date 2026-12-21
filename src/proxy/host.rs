//! What the proxy needs from its host: the flows' read, write and close calls, and a log.

use crate::proxy::budget::Held;

/// How to close a flow.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Close {
    /// The server finished sending: close the write side only, the app reads end of stream.
    Write = 0,
    /// Both directions are done.
    Normal = 1,
    /// The connection failed.
    Error = 2,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[repr(u8)]
pub enum Level {
    /// Developer detail; the only level that may name a host or an address.
    Debug = 1,
    Info = 2,
    Error = 3,
}

/// Bytes for the host to write to a flow. They stay counted in the byte budget until the
/// buffer is dropped, which for the C host is when the host releases it.
pub struct WriteBuffer {
    data: Vec<u8>,
    _held: Held,
}

impl WriteBuffer {
    pub fn new(data: Vec<u8>, held: Held) -> WriteBuffer {
        WriteBuffer { data, _held: held }
    }

    pub fn bytes(&self) -> &[u8] {
        &self.data
    }
}

/// One UDP datagram and the far end it came from or goes to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Datagram {
    pub data: Vec<u8>,
    /// An address, or a host name when the app sent to one.
    pub host: String,
    pub port: u16,
}

/// Every call only starts the operation. Completions come back through
/// `Proxy::read_done`, `Proxy::udp_read_done` and `Proxy::write_done`, from any thread,
/// inside one of these calls too: no lock is held while they run.
pub trait Host: Send + Sync {
    /// Read the flow once.
    fn read(&self, flow: u64);
    /// Write the buffer to the flow.
    fn write(&self, flow: u64, buffer: WriteBuffer);
    /// Read the next datagrams of a UDP flow.
    fn read_datagrams(&self, flow: u64);
    /// Write datagrams to a UDP flow. The host copies what it needs during the call.
    fn write_datagrams(&self, flow: u64, datagrams: &[Datagram]);
    /// After `Normal` or `Error` the flow's id is not used again.
    fn close(&self, flow: u64, how: Close);
    fn log(&self, level: Level, message: &str);
}
