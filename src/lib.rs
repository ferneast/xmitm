//! Sans-IO TLS interception for HTTPS debugging proxies.
//!
//! The host owns every socket. It feeds the bytes it read from either side of a
//! connection into a [`Conn`] and writes out whatever the connection has pending for
//! each side; nothing here spawns a thread or touches the network. Towards the app the
//! engine is a TLS server presenting a leaf certificate signed on demand by the host's
//! CA; towards the server it is an ordinary TLS client that verifies the server with
//! the operating system's trust store. HTTP/1.1 messages are framed for capture and
//! relayed byte for byte.
//!
//! The C interface is in `include/xmitm.h`.

mod ca;
mod conn;
mod engine;
mod ffi;
mod heap;
mod http1;

#[cfg(test)]
mod tests;

pub use ca::GeneratedCa;
pub use conn::{Conn, ErrorKind, Hello, Negotiated, Pinning, Side, State};
pub use engine::{generate_ca, Engine};
pub use http1::{Capture, Event, EventKind};

#[global_allocator]
static GLOBAL: heap::CountingAlloc = heap::CountingAlloc;

/// Bytes the engine holds now and its high-water mark.
pub fn heap_stats() -> (usize, usize) {
    heap::stats()
}
