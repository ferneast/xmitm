//! TLS interception for HTTPS debugging proxies.
//!
//! Two layers. The proxy (`proxy`, the C interface) takes over every connection of the
//! apps a host serves: the host owns only the app's side of each flow and performs the
//! reads, writes and closes the proxy asks for; the proxy decides between forwarding
//! and decrypting, connects upstream, keeps memory within a byte budget and writes
//! capture files. Underneath it, [`Conn`] is sans-IO: it is fed the bytes of either side
//! of one connection and hands back what is pending for each. Towards the app it is a
//! TLS server presenting a leaf certificate signed on demand by the host's CA; towards
//! the server it is an ordinary TLS client that verifies the server with the operating
//! system's trust store. HTTP/1.1 messages are framed for capture and relayed byte for
//! byte; an HTTP/2 connection is handed over once its handshakes are done, and the
//! proxy relays it with hyper.
//!
//! The C interface is in `include/xmitm.h`.

mod ca;
mod conn;
mod engine;
mod ffi;
mod heap;
mod http1;
mod proxy;

#[cfg(test)]
mod tests;

pub use ca::GeneratedCa;
pub use conn::{Conn, ErrorKind, H2Sessions, Hello, Negotiated, Pinning, Side, State};
pub use engine::{generate_ca, Engine};
pub use http1::{Capture, Event, EventKind};

#[global_allocator]
static GLOBAL: heap::CountingAlloc = heap::CountingAlloc;

/// Bytes the engine holds now and its high-water mark.
pub fn heap_stats() -> (usize, usize) {
    heap::stats()
}
