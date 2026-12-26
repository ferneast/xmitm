# xmitm

A TLS-intercepting proxy for HTTPS debugging, written in Rust on
[rustls](https://github.com/rustls/rustls) with the aws-lc-rs provider, and built as a
static library with a C interface for iOS and macOS.

It is made for a host that owns only the app's side of each connection, such as the
flows of an App Proxy network extension, and runs inside that process's memory limit.

## The proxy

The host hands over each new flow by id and performs three operations on it when the
proxy asks: read once, write a buffer, close. A UDP flow is read and written as
datagrams, each with its far end. Everything else happens in the library:

- **Routed by their first bytes.** The proxy reads what the client sends first while it
  connects upstream, on any port: a TLS ClientHello is decrypted, an HTTP/1.x request
  line is forwarded and recorded as plain HTTP, anything else is forwarded byte for byte
  and recorded once per host and port. A server that speaks first (SMTP, FTP) is
  forwarded at once: when it sends before the client, or the client stays silent for
  300 ms after the upstream connected. Hosts on the `bypassHosts` list of `rules.json`
  are passed through.
- **A bypass table that outlives the process.** A host is added to `bypassed.json` in
  the data directory, and its later connections are passed through, when decrypting it
  fails in a way a retry would not fix: the client rejects the proxy's certificate, the
  server's certificate fails verification, or the server requires a client certificate.
  An alert rejects the certificate. A handshake closed without one may have been cancelled
  instead, or its client suspended meanwhile, so that takes two: each closed within three
  seconds of the certificate, the second on a connection opened after the first closed,
  and no handshake of that client with that host finished in between. The host removes
  entries by rewriting the file and reloading.
- **UDP forwarded, QUIC closed.** Each UDP flow, one socket of the client, gets one
  unconnected socket of the proxy's: datagrams go to whatever far end each names, names
  resolved once per flow, and what comes back is handed to the client as sent by the far
  end it came from, under the name the client used. While the proxy decrypts, a flow
  whose first datagram is a QUIC Initial (version 1 or 2) is closed instead, so that the
  client falls back to TCP, where it can be decrypted. A flow quiet both ways for two
  minutes is closed. Datagrams that do not fit in the byte budget are dropped, not
  waited for. Each far end gets one record per session, written when its flow ends,
  and each host whose QUIC was closed one more.
- **DNS answered through the system resolver.** A host can give its clients DNS
  servers that exist nowhere and list them in `dnsServers`: a flow whose first
  datagram goes to one of them on port 53 is not forwarded, and each query in it is
  answered by asking the system resolver the same question with
  `DNSServiceQueryRecord`, from the proxy's process. The answer carries the records it
  returned, CNAME chain included, with their remaining TTLs (30 s at most, so that a
  client soon asks again after a VPN came or went) and owner names compressed;
  records beyond the query's UDP size are left out rather than truncated, since a
  retry over TCP would reach nothing.
- **Upstream sockets with a large send buffer.** The proxy resolves names with
  `DNSServiceGetAddrInfo`, connects with Happy Eyeballs, and gives every upstream socket
  a 1 MiB kernel send buffer. Data still waiting in the host's buffers counts against
  the process's memory limit; data in a kernel send buffer does not, so taking a burst
  off the flow quickly keeps the process small.
- **Follows a device-wide VPN.** The system may confine the proxy's process to a physical
  interface, as iOS does with an app proxy provider: its own traffic would then go around
  a VPN that holds the default route, although the client's would have gone through it.
  Before each upstream connection, and for each far end of a UDP flow, the proxy asks the
  routing table (`RTM_GET`) which interface leads there, and binds the socket to it when
  it is a tunnel. Addresses the VPN excludes go direct, as the table says. Lookups go
  through the tunnel that holds the default route, to its resolver; for a VPN that brings
  none, one that leaves lookups unanswered for two seconds, they go to the system's, but
  never again once the VPN's resolver has answered. A connection keeps the way it started.
- **Marks its connections as the user's.** Every upstream socket, TCP or UDP, is marked as
  following the user's choice (`ne_socket_set_attribution`) and given the name it was
  opened for, so that the App Privacy Report does not count the clients' destinations as
  the host application's own choice. It still lists them under the host application.
- **A byte budget.** The proxy reads a flow only within a process-wide budget of bytes
  in memory, counted where the bytes really are: read and not yet written, or TLS
  output the host has not released yet. Capture copies wait in a queue of their own,
  bounded in bytes. While the headroom below the process's memory limit is under a
  threshold, each read waits up to a quarter of a second for it to come back, except an
  HTTP/2 connection's reads from the app, which carry the acknowledgements that let data
  to the app go. The wait is bounded because what the open connections themselves hold
  does not come back by waiting. The thresholds are derived from the limit the system reports for the process, or from
  `memoryLimitMiB` where the system enforces none (macOS), and each can be set
  outright.
- **A bounded number of decrypted connections.** An idle decrypted connection keeps
  its memory until it closes, so the number decrypted at once scales with the memory
  limit (48 at 15 MiB). A connection that finds every slot taken, or little headroom
  left, waits up to two seconds, and meanwhile the decrypted connection quiet longest (at least five seconds)
  that has finished an exchange and has no other in progress (on HTTP/2, a stream the
  client reset or the server failed counts as finished) is closed the way a server
  closes an idle keep-alive connection: close_notify on HTTP/1.1, GOAWAY on HTTP/2. An
  HTTP/2 connection the app has not ended half a second after GOAWAY, as an app the
  system suspended in the background does not, is cut. A connection opened ahead of
  its first request is never closed this way. A connection
  still without a slot, or without headroom, is passed through, and logged and recorded as such.
- **Zero-copy in both directions.** A read buffer can be lent to the proxy and is
  released through a callback when the proxy is done with it; a written buffer stays
  the proxy's until the host releases it.
- **Its own threads.** Connections run on a two-thread tokio runtime at the
  user-interactive QoS, the class the system delivers flow completions at: at the
  default QoS the threads lost the CPU to the app sending data, and that data waited in
  memory.
- **Capture files.** Decrypted requests and responses, HTTP/1.1 and HTTP/2, are written
  to a session directory: an index of JSON lines plus each message's head and body.
  Each exchange records when the request was read in full and when the response head
  arrived from the server, which splits its duration into sending, waiting and
  receiving. A slow disk truncates a body instead of holding a connection back, and no
  more than 100 MiB of a body is recorded. A host that was not decrypted gets a record of
  its own saying why, once per reason while that record is kept. Records carry the
  client's signing identifier.
- **One session per run, holding its last while.** A proxy writes one session from start
  to stop. Records older than `captureSeconds` are deleted with their messages while it
  runs, within about a minute; a stopped session stays as it is. The index is a series
  of files, `index/000001.jsonl` and on, each deleted whole. The oldest ended sessions,
  then the running session's oldest records, are deleted to keep the directory within
  its retention.

## TLS

- **Reads the whole ClientHello before answering.** The server name, the offered ALPN
  protocols and whether post-quantum key exchange was offered decide whether the
  connection is intercepted. A ClientHello without a server name, as for a connection to
  an IP address, is answered with a certificate for the address the client connected to. A passed-through connection gets its original bytes back,
  unchanged. Bytes that are not a ClientHello pass through on their own.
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
- **Signs leaf certificates on demand** from the CA the host supplies: P-384 as
  `xmitm_ca_generate` makes it, or the P-256 one an earlier version made. Every leaf
  shares one P-256 key and names a single host; leaves are short-lived, carry random
  serial numbers and are cached (LRU).
- **Frames HTTP/1.1 for capture.** Request and response heads and bodies (transfer
  coding removed, content coding kept) are captured. Unless a rewriting rule covers the
  host, the bytes relayed between client and server are never altered. Framing stops
  after a protocol switch.
- **Relays HTTP/2 through [hyper](https://github.com/hyperium/hyper).**
  Once both handshakes are done, an h2 connection leaves the TLS engine: hyper serves
  the client on one session and drives the server on the other, stream by stream, with
  bodies and trailers streamed through. Small flow-control windows and send buffers keep
  what one connection holds under a megabyte. Headers are re-encoded and frames
  re-split on the way, so an h2 capture shows the messages as hyper parsed them. A
  request for another host than the one the client's certificate was minted for is
  answered 421 Misdirected Request instead of being sent to the wrong server.
- **Rewrites by rule.** A connection to a host that a rule of `rules.json` covers,
  HTTP/1.1 and plain HTTP included, is relayed exchange by exchange through hyper, so
  each request can be changed, sent to another server or answered without one, and each
  response changed. See [Rewriting rules](#rewriting-rules).
- **Contains panics.** Every exported function catches unwinding, and a panic in one
  connection closes that flow only.

With HTTP/2 turned off, an h2-capable client is offered HTTP/1.1, and a client that
offers only h2 is passed through. So is a connection that begins like TLS with a
ClientHello rustls refuses: one without `signature_algorithms`, say, or a protocol of the
client's own whose records carry no TLS version. Both are recorded.

## Configuration

The host passes a JSON object when it starts the proxy. Every key is optional; unknown
keys and values of the wrong type are ignored.

| Key | Meaning | Default |
| --- | --- | --- |
| `decrypt` | Decrypt at all. With `false` every connection is forwarded without being read. `xmitm_proxy_set_decrypt` changes it while the proxy runs. | `true` |
| `decryptHosts` | Host names whose TLS connections are decrypted; `*.example.com` matches subdomains, and an empty list turns decryption off. | `["*"]`: every host |
| `http2` | Relay HTTP/2 when the server chooses it. | `true` |
| `capture` | `none`, `heads` or `bodies`. | `bodies` |
| `captureSeconds` | How long the running session keeps a record. `rules.json` can set it too. | 1800 |
| `captureRetainMiB`, `captureRetainSessions` | What the capture directory keeps, oldest ended sessions deleted first. | 500, 100 |
| `captureNotification` | A Darwin notification posted when a session's index grows. | none |
| `dnsServers` | Resolver addresses whose queries the proxy answers through the system resolver. | none: port 53 is forwarded like any other |
| `memoryLimitMiB` | The memory limit thresholds are derived from where the system reports none; headroom is counted below it. Ignored where the system has a limit. | 15 MiB assumed |
| `forwardInFlightKiB` | The byte budget. | derived from the memory limit |
| `maxDecrypts` | Connections decrypted at once. | derived from the memory limit |
| `decryptFloorMiB`, `readFloorMiB` | Headroom below which new connections wait before they are decrypted, and reads are held back. | derived from the memory limit |
| `leafCertificates` | Leaf certificates kept signed. | 64 |
| `sendBufferKiB` | `SO_SNDBUF` of upstream sockets. | 1024 |
| `workerThreads` | Runtime threads, 1 to 8. | 2 |

`rules.json` in the data directory is read at start and on every reload:
`{"bypassHosts": ["*.example.com"]}` passes those hosts through, and
`{"decrypt": false}` forwards every connection. `{"captureSeconds": 600}` takes the place
of the configuration's; a shorter one deletes what it leaves out at once. A `decryptHosts`
key there is ignored. `{"apps": ["com.example.app"]}` names the apps the proxy serves, by
signing identifier, for a host that is shown every app's flows, as a transparent proxy is:
`xmitm_proxy_wants_flow` answers whether to take a new flow over, which without the key is
no. Flows handed over are served whether their app is named or not.

### Rewriting rules

`rewriteRules` in `rules.json` is a list of rules. Every key but `host` is optional:

```json
{
  "rewriteRules": [{
    "name": "Staging",
    "enabled": true,
    "method": "GET",
    "host": "api.example.com",
    "path": "/v1/*",
    "request": {
      "method": "POST",
      "server": "https://staging.example.com:8443",
      "path": "/v2/*",
      "removeHeaders": ["Cookie"],
      "setHeaders": [{ "name": "X-Env", "value": "staging" }],
      "body": { "file": "request.json", "contentType": "application/json" }
    },
    "answerLocally": false,
    "response": {
      "status": 200,
      "removeHeaders": ["Set-Cookie"],
      "setHeaders": [{ "name": "X-Rule", "value": "on" }],
      "body": { "file": "response.json", "contentType": "application/json" }
    }
  }]
}
```

- **What a rule applies to.** `host` is a name, `*.` and a name, or `*`. In `path`, `*`
  stands for any run of characters; the query counts only when the pattern has a `?`.
  Rules are matched against the request as the client sent it. All that match apply, in
  the order of the file, and where two set the same thing the later one wins.
- **The request.** Each `*` of the new `path` takes what the same one of the pattern
  matched, and the query stays unless the new path has one. `server` sends the request
  elsewhere, over HTTP/1.1 or HTTP/2 as that server and the client allow, with a `Host`
  to match.
- **Bodies** are replaced whole, with a file in `Rewrite/` in the data directory, read in
  pieces as it is sent. A replaced response loses its content coding, validators and
  lifetime, and gets `Cache-Control: no-store`; a request whose response is to be
  replaced loses its conditions and range.
- **`answerLocally`** answers the request without sending it anywhere: 200 with no body,
  as changed by `response`.
- **Failures.** A server that cannot be reached, or a file that cannot be read, is
  answered 502 with the reason. An enabled rule that cannot be read whole is left out and
  logged; `xmitm_rewrite_rule_check` tells which part of it is wrong. Headers that frame
  a message (`Content-Length`, `Transfer-Encoding`, `Connection`, `Upgrade`, `TE`,
  `Trailer`) cannot be named.
- **What rules do not reach.** The client's connection to its own server is established
  first, whatever the rules say, since its certificate and protocol come from there.
  Connections passed through are not rewritten.
- **In the capture**, the request is the one sent on and the response the one the client
  got. The record has the flag `rewritten`, the rules' names in `rewrittenBy`, and the
  URL the client asked for in `originalURL` when that changed.

## Building

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios \
    aarch64-apple-darwin x86_64-apple-darwin
./build-xcframework.sh        # build/xmitm.xcframework
```

aws-lc-sys compiles its C and assembly sources with `cc`; CMake is not needed. The
library targets iOS 17 and macOS 14 and later.

## Testing

```sh
cargo test
```

The TLS tests run both handshakes in memory, with rustls playing the client and the
server. The proxy tests drive whole connections through a test host: the app's side is
a client in the test, the upstream a local plain, HTTPS, HTTP/2 or UDP echo server.

## C interface

[`include/xmitm.h`](include/xmitm.h) documents the API, the configuration and the life
of a flow.

## License

BSD 2-Clause; see [LICENSE](LICENSE).
