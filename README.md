# xmitm

A sans-IO TLS interception engine for HTTPS debugging proxies, written in Rust on
[rustls](https://github.com/rustls/rustls) with the aws-lc-rs provider, and built as a
static library with a C interface for iOS.

The host owns every socket. It feeds the bytes it read from the client ("app") and from
the server ("upstream") into a connection object and writes out whatever is pending for
each side. The engine never spawns a thread or touches the network, so it fits hosts with
tight memory and threading constraints, such as a network extension.

## What it does

- **Reads the whole ClientHello before answering.** The host learns the server name,
  the offered ALPN protocols and whether post-quantum key exchange was offered, then
  decides per connection to intercept or to pass it through. A passed-through connection
  gets its original bytes back, unchanged. Bytes that are not a ClientHello pass through
  on their own.
- **Handshakes with the server first.** The client is answered only after the upstream
  handshake has finished, with the protocol the server chose. A server whose certificate
  fails verification never causes a forged certificate to be presented: the client's
  handshake fails instead.
- **Mirrors the client.** The upstream is offered only the ALPN protocols the engine
  relays, in the client's order, and X25519MLKEM768 only when the client offered it. A
  client without post-quantum support therefore never has its connection fail because a
  server or middlebox mishandles a large ClientHello.
- **Verifies servers with the operating system** through
  [rustls-platform-verifier](https://github.com/rustls/rustls-platform-verifier)
  (Security.framework on Apple platforms), so the result matches what the client itself
  would conclude, enterprise roots included.
- **Signs leaf certificates on demand** from a P-256 CA the host supplies. Every leaf
  shares one key and names a single host; leaves are short-lived, carry random serial
  numbers and are cached (LRU).
- **Detects certificate pinning.** A client that rejects the certificate with an alert,
  or closes during or right after the handshake without sending anything, is reported,
  so the host can pass that server through instead.
- **Frames HTTP/1.1 for capture.** Request and response heads and bodies (transfer
  coding removed, content coding kept) come out as events. The bytes relayed between
  client and server are never altered. Framing stops after a protocol switch.
- **Contains panics.** Every exported function catches unwinding: a panic fails one
  connection and the host process carries on.
- **Reports its heap.** A counting allocator tracks the bytes the engine holds and their
  high-water mark.

HTTP/2 is not relayed yet: an h2-capable client is offered HTTP/1.1, and a client that
offers only h2 is passed through.

## Building

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios
./build-xcframework.sh        # build/xmitm.xcframework
```

aws-lc-sys compiles its C and assembly sources with `cc`; CMake is not needed. The
library targets iOS 17 and later.

## Testing

```sh
cargo test
```

The tests run both handshakes in memory, with rustls playing the client and the server.

## C interface

[`include/xmitm.h`](include/xmitm.h) documents the API and the life of a connection.

## License

BSD 2-Clause; see [LICENSE](LICENSE).
