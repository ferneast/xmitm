//! The proxy end to end: a fake host whose flows are socket pairs, real TCP servers
//! upstream, and rustls clients playing the apps.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::mem::ManuallyDrop;
use std::net::{Shutdown, TcpListener, TcpStream, UdpSocket};
use std::os::fd::FromRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::{Context, Poll};
use std::thread;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Request, Response};
use http_body::{Body, Frame};
use hyper::body::Incoming;
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, NamedGroup, ServerConfig, ServerConnection, StreamOwned};
use serde_json::Value;

use super::attribution::reading;
use super::flow::{Chunk, HostBuffer, ReadResult};
use super::exchanges::Spawn;
use super::tls::TlsStream;
use super::host::{Close, Datagram, Host, Level, WriteBuffer};
use super::{Authority, Destination, Options, Proxy, Shared, UdpDestination};
use crate::ca::LeafMinter;
use crate::engine::{generate_ca, provider};
use crate::tests::{app_client, new_ca, roots, AppOptions, Ca, CN, HOST};

mod rewriting;

const ORIGIN_CN: &str = "xmitm origin CA";

// MARK: - Fake host

#[derive(Default)]
struct Inner {
    shared: OnceLock<Weak<Shared>>,
    pipes: Mutex<HashMap<u64, UnixStream>>,
    udp: Mutex<HashMap<u64, UdpEnds>>,
    closes: Mutex<Vec<(u64, Close)>>,
    calls: AtomicUsize,
    /// Read buffers lent to the proxy, and how many it handed back.
    lent: AtomicUsize,
    released: AtomicUsize,
}

/// The proxy's ends of a UDP flow: what the app sends, None once it closes its socket,
/// and where what the proxy writes goes.
struct UdpEnds {
    sent: Arc<Mutex<Receiver<Option<Vec<Datagram>>>>>,
    delivered: Sender<Vec<Datagram>>,
}

/// The app's ends of a UDP flow.
struct UdpApp {
    send: Sender<Option<Vec<Datagram>>>,
    received: Receiver<Vec<Datagram>>,
}

impl UdpApp {
    fn send(&self, datagrams: Vec<Datagram>) {
        self.send.send(Some(datagrams)).unwrap();
    }

    fn receive(&self) -> Vec<Datagram> {
        self.received.recv_timeout(Duration::from_secs(20)).expect("datagrams delivered")
    }

    fn close(&self) {
        let _ = self.send.send(None);
    }
}

fn datagram(data: &[u8], host: &str, port: u16) -> Datagram {
    Datagram { data: data.to_vec(), host: host.into(), port }
}

/// A lent read buffer: the bytes, and the host that counts its release.
type Lent = (Vec<u8>, Arc<Inner>);

unsafe extern "C" fn release_lent(owner: *mut std::ffi::c_void) {
    let lent = Box::from_raw(owner as *mut Lent);
    lent.1.released.fetch_add(1, Ordering::SeqCst);
}

impl Inner {
    fn shared(&self) -> Option<Arc<Shared>> {
        self.shared.get().and_then(Weak::upgrade)
    }

    fn pipe(&self, flow: u64) -> Option<UnixStream> {
        self.pipes.lock().unwrap().get(&flow).and_then(|p| p.try_clone().ok())
    }
}

/// Each flow is the proxy's end of a socket pair; reads and writes run on threads of
/// their own, as an App Proxy's completion handlers would, and read data is lent to the
/// proxy without a copy, as the App Proxy host lends it.
#[derive(Clone, Default)]
struct FakeHost(Arc<Inner>);

impl Host for FakeHost {
    fn read(&self, flow: u64) {
        self.0.calls.fetch_add(1, Ordering::SeqCst);
        let inner = self.0.clone();
        thread::spawn(move || {
            let result = match inner.pipe(flow) {
                None => ReadResult::Error(-1),
                Some(mut pipe) => {
                    let mut buffer = vec![0u8; 128 * 1024];
                    match pipe.read(&mut buffer) {
                        Ok(0) => ReadResult::End,
                        Ok(n) => {
                            buffer.truncate(n);
                            inner.lent.fetch_add(1, Ordering::SeqCst);
                            let lent = Box::into_raw(Box::new((buffer, inner.clone())));
                            ReadResult::Data(Chunk::Host(HostBuffer {
                                bytes: unsafe { (*lent).0.as_ptr() },
                                length: n,
                                owner: lent as *mut std::ffi::c_void,
                                release: release_lent,
                            }))
                        }
                        Err(_) => ReadResult::Error(-5),
                    }
                }
            };
            if let Some(shared) = inner.shared() {
                shared.read_done(flow, result);
            }
        });
    }

    fn write(&self, flow: u64, buffer: WriteBuffer) {
        self.0.calls.fetch_add(1, Ordering::SeqCst);
        let inner = self.0.clone();
        thread::spawn(move || {
            let written = inner.pipe(flow).map(|mut pipe| pipe.write_all(buffer.bytes()));
            drop(buffer);
            let status = if matches!(written, Some(Ok(()))) { 0 } else { -32 };
            if let Some(shared) = inner.shared() {
                shared.write_done(flow, status);
            }
        });
    }

    fn read_datagrams(&self, flow: u64) {
        self.0.calls.fetch_add(1, Ordering::SeqCst);
        let inner = self.0.clone();
        let sent = inner.udp.lock().unwrap().get(&flow).map(|ends| ends.sent.clone());
        thread::spawn(move || {
            let result = match sent {
                None => Err(-1),
                Some(sent) => Ok(sent.lock().unwrap().recv().ok().flatten()),
            };
            if let Some(shared) = inner.shared() {
                shared.udp_read_done(flow, result);
            }
        });
    }

    fn write_datagrams(&self, flow: u64, datagrams: &[Datagram]) {
        self.0.calls.fetch_add(1, Ordering::SeqCst);
        let inner = self.0.clone();
        let delivered = inner.udp.lock().unwrap().get(&flow).map(|ends| ends.delivered.clone());
        let datagrams = datagrams.to_vec();
        thread::spawn(move || {
            let status = match delivered.map(|d| d.send(datagrams)) {
                Some(Ok(())) => 0,
                _ => -32,
            };
            if let Some(shared) = inner.shared() {
                shared.write_done(flow, status);
            }
        });
    }

    fn close(&self, flow: u64, how: Close) {
        self.0.calls.fetch_add(1, Ordering::SeqCst);
        self.0.closes.lock().unwrap().push((flow, how));
        self.0.udp.lock().unwrap().remove(&flow);
        match how {
            Close::Write => {
                if let Some(pipe) = self.0.pipe(flow) {
                    let _ = pipe.shutdown(Shutdown::Write);
                }
            }
            Close::Normal | Close::Error => {
                if let Some(pipe) = self.0.pipes.lock().unwrap().remove(&flow) {
                    let _ = pipe.shutdown(Shutdown::Both);
                }
            }
        }
    }

    fn log(&self, level: Level, message: &str) {
        self.0.calls.fetch_add(1, Ordering::SeqCst);
        eprintln!("[{level:?}] {message}");
    }
}

struct Harness {
    proxy: Proxy,
    host: FakeHost,
    directory: PathBuf,
    next_flow: AtomicU64,
}

#[derive(Default)]
struct Setup {
    config: Value,
    authority: Option<Authority>,
    /// The CA upstream certificates must chain to.
    upstream_ca: Option<Ca>,
    /// Files in the data directory before the proxy starts, as an earlier run left them.
    files: Vec<(&'static str, Vec<u8>)>,
    /// In place of the default wait for a decrypt slot, and quiet time before an idle
    /// decrypted connection may be closed for a new one.
    slot_wait: Option<Duration>,
    min_idle: Option<Duration>,
    udp_idle: Option<Duration>,
    /// How soon after the certificate a close counts as refusing it.
    prompt_refusal: Option<Duration>,
    /// Bytes of headroom the proxy sees; None for no limit.
    available: Option<Arc<AtomicUsize>>,
}

impl Harness {
    fn start(name: &str, setup: Setup) -> Harness {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let directory = std::env::temp_dir().join(format!(
            "xmitm-proxy-{name}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        for (name, contents) in &setup.files {
            std::fs::write(directory.join(name), contents).unwrap();
        }
        let host = FakeHost::default();
        let verifier = setup.upstream_ca.as_ref().map(|ca| {
            WebPkiServerVerifier::builder_with_provider(roots(ca), Arc::new(provider())).build().unwrap()
                as Arc<dyn rustls::client::danger::ServerCertVerifier>
        });
        let config = if setup.config.is_null() { serde_json::json!({}) } else { setup.config };
        let defaults = Options::default();
        let options = Options {
            verifier,
            available: match setup.available {
                Some(bytes) => Arc::new(move || Some(bytes.load(Ordering::SeqCst))),
                None => Arc::new(|| None),
            },
            slot_wait: setup.slot_wait.unwrap_or(defaults.slot_wait),
            min_idle: setup.min_idle.unwrap_or(defaults.min_idle),
            udp_idle: setup.udp_idle.unwrap_or(defaults.udp_idle),
            prompt_refusal: setup.prompt_refusal.unwrap_or(defaults.prompt_refusal),
        };
        let proxy = Proxy::start(
            Box::new(host.clone()),
            &serde_json::to_vec(&config).unwrap(),
            directory.clone(),
            setup.authority,
            options,
        )
        .unwrap();
        let _ = host.0.shared.set(proxy.shared_weak());
        Harness { proxy, host, directory, next_flow: AtomicU64::new(1) }
    }

    /// A new flow to `port`, by address or by name; returns the app's end.
    fn open(&self, host: Option<&str>, port: u16) -> UnixStream {
        let id = self.next_flow.fetch_add(1, Ordering::SeqCst);
        let (app, proxy_end) = UnixStream::pair().unwrap();
        self.host.0.pipes.lock().unwrap().insert(id, proxy_end);
        self.proxy.new_flow(Destination {
            id,
            host: host.map(str::to_string),
            address: "127.0.0.1".into(),
            port,
            app: "test.app".into(),
        });
        app.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        app
    }

    /// A new UDP flow; returns the app's ends.
    fn open_udp(&self, host: Option<&str>) -> UdpApp {
        self.open_udp_on(host, None)
    }

    fn open_udp_on(&self, host: Option<&str>, interface: Option<&str>) -> UdpApp {
        let id = self.next_flow.fetch_add(1, Ordering::SeqCst);
        let (send, sent) = mpsc::channel();
        let (delivered, received) = mpsc::channel();
        self.host.0.udp.lock().unwrap().insert(id, UdpEnds { sent: Arc::new(Mutex::new(sent)), delivered });
        self.proxy.new_udp_flow(UdpDestination {
            id,
            host: host.map(str::to_string),
            app: "test.app".into(),
            interface: interface.map(str::to_string),
        });
        UdpApp { send, received }
    }

    fn closes(&self) -> Vec<(u64, Close)> {
        self.host.0.closes.lock().unwrap().clone()
    }

    /// Flows count from 1.
    fn wait_for_close_of(&self, flow: u64) {
        wait_until(|| self.closes().iter().any(|(id, _)| *id == flow));
    }

    fn wait_for_closes(&self, count: usize) -> Vec<(u64, Close)> {
        wait_until(|| self.closes().len() >= count);
        self.closes()
    }

    fn stats(&self) -> super::Stats {
        self.proxy.snapshot().stats
    }

    /// Stops the proxy, which ends the capture session, and returns its directory.
    fn capture_directory(&self) -> PathBuf {
        let mut sessions = self.capture_directories();
        assert_eq!(sessions.len(), 1, "{sessions:?}");
        sessions.remove(0)
    }

    /// Stops the proxy and returns every capture session's directory, oldest first.
    fn capture_directories(&self) -> Vec<PathBuf> {
        self.proxy.stop();
        let root = self.directory.join("Capture");
        let mut sessions: Vec<PathBuf> = std::fs::read_dir(&root).unwrap().map(|e| e.unwrap().path()).collect();
        sessions.sort();
        sessions
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.proxy.stop();
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

fn wait_until(mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !condition() {
        assert!(Instant::now() < deadline, "timed out");
        thread::sleep(Duration::from_millis(5));
    }
}

fn authority(ca: &Ca) -> Authority {
    Authority { key: ca.key.clone(), common_name: CN.into() }
}

fn origin_ca() -> Ca {
    let ca = generate_ca(ORIGIN_CN).unwrap();
    Ca { key: ca.key_pkcs8, cert: ca.cert_der }
}

fn pattern(size: usize, seed: u8) -> Vec<u8> {
    (0..size).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

fn checksum(data: &[u8]) -> u64 {
    data.iter().fold(0u64, |sum, b| sum.wrapping_mul(131).wrapping_add(u64::from(*b)))
}

// MARK: - Upstream servers

/// Sends back what it reads, then closes its sending side once the client has.
fn echo_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            thread::spawn(move || {
                let mut writer = stream.try_clone().unwrap();
                let mut reader = stream;
                let _ = io::copy(&mut reader, &mut writer);
                let _ = writer.shutdown(Shutdown::Write);
            });
        }
    });
    port
}

/// Reads to the end, then answers with the byte count and checksum.
fn sink_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            thread::spawn(move || {
                let mut all = Vec::new();
                if stream.read_to_end(&mut all).is_ok() {
                    let _ = write!(stream, "{} {}", all.len(), checksum(&all));
                }
                let _ = stream.shutdown(Shutdown::Write);
            });
        }
    });
    port
}

/// Accepts connections that never answer.
fn silent_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        let mut held = Vec::new();
        for stream in listener.incoming().flatten() {
            held.push(stream);
        }
    });
    port
}

/// Sends every datagram back to where it came from, on both address families.
fn udp_echo_server() -> u16 {
    let socket = UdpSocket::bind("[::]:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    thread::spawn(move || {
        let mut buffer = vec![0u8; 65_535];
        while let Ok((length, from)) = socket.recv_from(&mut buffer) {
            let _ = socket.send_to(&buffer[..length], from);
        }
    });
    port
}

/// A client Initial of `version`, with `first` as its first byte, padded to 1200 bytes.
fn quic_initial(first: u8, version: u32) -> Vec<u8> {
    let mut packet = vec![first];
    packet.extend_from_slice(&version.to_be_bytes());
    packet.resize(1200, 0);
    packet
}

fn refused_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

/// Greets each client, as an SMTP server does, then sends back what it reads.
fn greeting_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            thread::spawn(move || {
                let mut writer = stream.try_clone().unwrap();
                let mut reader = stream;
                if writer.write_all(b"220 hello").is_ok() {
                    let _ = io::copy(&mut reader, &mut writer);
                }
                let _ = writer.shutdown(Shutdown::Write);
            });
        }
    });
    port
}

/// Plain HTTP: answers a request with the length and checksum of its body, then closes.
fn plain_http_origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            thread::spawn(move || {
                let mut request = Vec::new();
                let mut buffer = [0u8; 4096];
                loop {
                    if let Some((head_end, length)) = request_extent(&request) {
                        if request.len() >= head_end + length {
                            let answer = answer_for(&request[head_end..head_end + length]);
                            let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{answer}", answer.len());
                            break;
                        }
                    }
                    match stream.read(&mut buffer) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => request.extend_from_slice(&buffer[..n]),
                    }
                }
                let _ = stream.shutdown(Shutdown::Write);
                let _ = io::copy(&mut stream, &mut io::sink());
            });
        }
    });
    port
}

fn serve_with(config: ServerConfig) -> u16 {
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let config = config.clone();
            thread::spawn(move || {
                let _ = serve_https(config, stream);
            });
        }
    });
    port
}

/// An HTTPS origin reached by address: its certificate is for 127.0.0.1, whatever the
/// ClientHello names.
fn address_origin(ca: &Ca) -> u16 {
    let p = Arc::new(provider());
    let minter = LeafMinter::new(&ca.key, ORIGIN_CN, 4, &p).unwrap();
    let key = minter.certified_key("127.0.0.1").unwrap();
    let mut config = ServerConfig::builder_with_provider(p)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(key)));
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    serve_with(config)
}

/// An HTTPS origin that requires a client certificate issued by `ca`.
fn mutual_tls_origin(ca: &Ca) -> u16 {
    let p = Arc::new(provider());
    let minter = Arc::new(LeafMinter::new(&ca.key, ORIGIN_CN, 4, &p).unwrap());
    let clients = rustls::server::WebPkiClientVerifier::builder_with_provider(roots(ca), p.clone()).build().unwrap();
    let mut config = ServerConfig::builder_with_provider(p)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(clients)
        .with_cert_resolver(minter);
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    serve_with(config)
}

fn address_client_config(ca: &Ca) -> Arc<rustls::ClientConfig> {
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots(ca))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}

/// An HTTPS origin for any server name, with certificates from `ca`: it answers a
/// request with the length and checksum of its body, then closes.
fn https_origin(ca: &Ca, cn: &str) -> u16 {
    let mut p = provider();
    p.kx_groups.retain(|g| g.name() != NamedGroup::secp384r1);
    let p = Arc::new(p);
    let minter = Arc::new(LeafMinter::new(&ca.key, cn, 4, &p).unwrap());
    let mut config = ServerConfig::builder_with_provider(p)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(minter);
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let config = config.clone();
            thread::spawn(move || {
                let _ = serve_https(config, stream);
            });
        }
    });
    port
}

/// Like `https_origin`, but answers every request on a connection and keeps it open
/// until the client closes.
fn keep_alive_origin(ca: &Ca, cn: &str) -> u16 {
    let p = Arc::new(provider());
    let minter = Arc::new(LeafMinter::new(&ca.key, cn, 4, &p).unwrap());
    let mut config = ServerConfig::builder_with_provider(p)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(minter);
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let config = config.clone();
            thread::spawn(move || {
                let _ = serve_keep_alive(config, stream);
            });
        }
    });
    port
}

fn serve_keep_alive(config: Arc<ServerConfig>, stream: TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(20)))?;
    let conn = ServerConnection::new(config).map_err(io::Error::other)?;
    let mut tls = StreamOwned::new(conn, stream);
    let mut pending = Vec::new();
    let mut buffer = [0u8; 16 * 1024];
    loop {
        if let Some((head_end, length)) = request_extent(&pending) {
            if pending.len() >= head_end + length {
                let answer = answer_for(&pending[head_end..head_end + length]);
                pending.drain(..head_end + length);
                write!(tls, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{answer}", answer.len())?;
                tls.flush()?;
                continue;
            }
        }
        let n = tls.read(&mut buffer)?;
        if n == 0 {
            tls.conn.send_close_notify();
            let _ = tls.flush();
            return Ok(());
        }
        pending.extend_from_slice(&buffer[..n]);
    }
}

/// Where a message's head ends, and its Content-Length, once the head is complete.
fn request_extent(data: &[u8]) -> Option<(usize, usize)> {
    let head_end = data.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let head = String::from_utf8_lossy(&data[..head_end]).to_ascii_lowercase();
    let length = head.lines().find_map(|l| l.strip_prefix("content-length:")).and_then(|v| v.trim().parse().ok());
    Some((head_end, length.unwrap_or(0)))
}

fn serve_https(config: Arc<ServerConfig>, stream: TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(20)))?;
    let conn = ServerConnection::new(config).map_err(io::Error::other)?;
    let mut tls = StreamOwned::new(conn, stream);
    let mut request = Vec::new();
    let mut buffer = [0u8; 16 * 1024];
    let head_end = loop {
        if let Some(i) = request.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        let n = tls.read(&mut buffer)?;
        if n == 0 {
            return Ok(());
        }
        request.extend_from_slice(&buffer[..n]);
    };
    let head = String::from_utf8_lossy(&request[..head_end]).to_ascii_lowercase();
    let length: usize = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    while request.len() < head_end + length {
        let n = tls.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        request.extend_from_slice(&buffer[..n]);
    }
    let body = &request[head_end..];
    let answer = format!("{} {}", body.len(), checksum(body));
    write!(tls, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len())?;
    tls.conn.send_close_notify();
    tls.flush()?;
    tls.sock.shutdown(Shutdown::Write)?;
    // Read to the end, so closing does not reset what the client still sends.
    let _ = io::copy(&mut tls.sock, &mut io::sink());
    Ok(())
}

// MARK: - Apps

struct Exchange {
    response: String,
    group: Option<NamedGroup>,
}

/// One HTTPS request over `app`: a POST of `body`, read to close_notify.
fn https_request(app: UnixStream, ca: &Ca, body: &[u8]) -> io::Result<Exchange> {
    let conn = app_client(ca, &AppOptions::default());
    let mut tls = StreamOwned::new(conn, app);
    let head = format!("POST /upload HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: {}\r\n\r\n", body.len());
    tls.write_all(head.as_bytes())?;
    tls.write_all(body)?;
    tls.flush()?;
    let mut response = Vec::new();
    tls.read_to_end(&mut response)?;
    let group = tls.conn.negotiated_key_exchange_group().map(|g| g.name());
    tls.conn.send_close_notify();
    tls.flush()?;
    tls.sock.shutdown(Shutdown::Write)?;
    Ok(Exchange { response: String::from_utf8_lossy(&response).into_owned(), group })
}

type AppStream = StreamOwned<ClientConnection, UnixStream>;

/// One exchange on a connection the app keeps open; returns the response's body.
fn keep_alive_exchange(tls: &mut AppStream, body: &[u8]) -> io::Result<String> {
    let head = format!("POST /upload HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: {}\r\n\r\n", body.len());
    tls.write_all(head.as_bytes())?;
    tls.write_all(body)?;
    tls.flush()?;
    read_response(tls)
}

/// A response's body, read as far as its Content-Length.
fn read_response(tls: &mut AppStream) -> io::Result<String> {
    let mut response = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        if let Some((head_end, length)) = request_extent(&response) {
            if response.len() >= head_end + length {
                return Ok(String::from_utf8_lossy(&response[head_end..head_end + length]).into_owned());
            }
        }
        let n = tls.read(&mut buffer)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "closed mid-response"));
        }
        response.extend_from_slice(&buffer[..n]);
    }
}

fn answer_for(body: &[u8]) -> String {
    format!("{} {}", body.len(), checksum(body))
}

/// Both phase marks are set and fall within the exchange. Over HTTP/1.1 the request is
/// also over before the response starts, as the test origins answer only once they have
/// read the whole body; over HTTP/2 the end of the request is seen by another task, which
/// may run after the response head arrived.
fn assert_phase_marks(record: &Value, ordered: bool) {
    let mark = |key: &str| record[key].as_u64().unwrap_or_else(|| panic!("{key} missing: {record}"));
    let (sent, answered, total) = (mark("requestEndMilliseconds"), mark("responseHeadMilliseconds"), mark("durationMilliseconds"));
    assert!(sent <= total && answered <= total, "{record}");
    if ordered {
        assert!(sent <= answered, "{record}");
    }
}

/// The session's records as a reader has them: of two with the same id, the later one, in
/// the first one's place.
fn records(directory: &Path) -> Vec<Value> {
    let mut records: Vec<Value> = Vec::new();
    for line in index_lines(directory) {
        match records.iter_mut().find(|r| r["id"] == line["id"]) {
            Some(record) => *record = line,
            None => records.push(line),
        }
    }
    records
}

fn index_lines(directory: &Path) -> Vec<Value> {
    let mut files: Vec<PathBuf> =
        std::fs::read_dir(directory.join("index")).unwrap().map(|e| e.unwrap().path()).collect();
    files.sort();
    let lines = files.iter().map(|f| std::fs::read_to_string(f).unwrap_or_default());
    lines.flat_map(|text| text.lines().map(|l| serde_json::from_str(l).unwrap()).collect::<Vec<Value>>()).collect()
}

// MARK: - Tests

#[test]
fn forwards_both_ways_and_closes_in_order() {
    let port = echo_server();
    let harness = Harness::start("forward", Setup::default());
    let mut app = harness.open(None, port);
    let sent = pattern(300 * 1024, 1);
    let writer = {
        let mut app = app.try_clone().unwrap();
        let sent = sent.clone();
        thread::spawn(move || {
            app.write_all(&sent).unwrap();
            app.shutdown(Shutdown::Write).unwrap();
        })
    };
    let mut received = Vec::new();
    app.read_to_end(&mut received).unwrap();
    writer.join().unwrap();
    assert_eq!(received.len(), sent.len());
    assert!(received == sent);
    let closes = harness.wait_for_closes(2);
    assert_eq!(closes, vec![(1, Close::Write), (1, Close::Normal)]);
    let stats = harness.stats();
    assert_eq!((stats.bytes_up, stats.bytes_down), (sent.len() as u64, sent.len() as u64));
    assert_eq!((stats.total_flows, stats.active_flows), (1, 0));
    assert_eq!(harness.proxy.snapshot().budget.in_use, 0, "every buffer was given back");
    let lent = harness.host.0.lent.load(Ordering::SeqCst);
    assert!(lent > 1);
    assert_eq!(harness.host.0.released.load(Ordering::SeqCst), lent, "every lent buffer was released once");
}

#[test]
fn connects_by_name() {
    let port = echo_server();
    let harness = Harness::start("by-name", Setup::default());
    let mut app = harness.open(Some("localhost"), port);
    app.write_all(b"hello by name").unwrap();
    app.shutdown(Shutdown::Write).unwrap();
    let mut received = Vec::new();
    app.read_to_end(&mut received).unwrap();
    assert_eq!(received, b"hello by name");
}

#[test]
fn an_unreachable_upstream_is_counted() {
    let harness = Harness::start("refused", Setup::default());
    let mut app = harness.open(None, refused_port());
    assert_eq!(harness.wait_for_closes(1), vec![(1, Close::Error)]);
    let mut rest = Vec::new();
    let _ = app.read_to_end(&mut rest);
    assert!(rest.is_empty());
    assert_eq!(harness.stats().upstream_failures, 1);
}

#[test]
fn decrypts_and_captures_with_post_quantum_on_both_sides() {
    let ca = new_ca();
    let upstream = origin_ca();
    let port = https_origin(&upstream, ORIGIN_CN);
    let harness = Harness::start(
        "decrypt",
        Setup {
            config: serde_json::json!({ "decryptHosts": [HOST], "captureNotification": "xmitm.test.capture" }),
            authority: Some(authority(&ca)),
            upstream_ca: Some(upstream),
            ..Setup::default()
        },
    );
    let body = pattern(64 * 1024, 7);
    let exchange = https_request(harness.open(None, port), &ca, &body).unwrap();
    assert!(exchange.response.starts_with("HTTP/1.1 200 OK\r\n"), "{}", exchange.response);
    assert!(exchange.response.ends_with(&answer_for(&body)));
    assert_eq!(exchange.group, Some(NamedGroup::X25519MLKEM768));
    assert_eq!(harness.wait_for_closes(2).last(), Some(&(1, Close::Normal)));
    let stats = harness.stats();
    assert_eq!((stats.decrypted, stats.active_decrypts, stats.decrypt_failures), (1, 0, 0));
    assert!(harness.proxy.snapshot().certificates >= 1);

    let directory = harness.capture_directory();
    let records = records(&directory);
    assert_eq!(records.len(), 1, "{records:?}");
    let record = &records[0];
    assert_eq!(record["method"], "POST");
    assert_eq!(record["url"], format!("https://{HOST}:{port}/upload"));
    assert_eq!(record["status"], 200);
    assert_eq!(record["appKeyExchange"], "X25519MLKEM768");
    assert_eq!(record["upstreamKeyExchange"], "X25519MLKEM768");
    assert_eq!(record["requestBodyBytes"], body.len());
    assert_eq!(record["flags"], serde_json::json!([]));
    assert_phase_marks(record, true);
    let id = record["id"].as_str().unwrap();
    let request = std::fs::read(directory.join(format!("{id}.request"))).unwrap();
    assert!(request.ends_with(&body), "the request file holds the head, then the body");
    let response = std::fs::read(directory.join(format!("{id}.response"))).unwrap();
    assert!(response.ends_with(answer_for(&body).as_bytes()));
    let summary: Value = serde_json::from_slice(&std::fs::read(directory.join("session.json")).unwrap()).unwrap();
    assert_eq!(summary["endReason"], "stopped");
}

#[test]
fn a_host_that_pins_is_kept_in_the_bypass_table_until_the_app_deletes_it() {
    let ca = new_ca();
    let upstream = origin_ca();
    let port = https_origin(&upstream, ORIGIN_CN);
    let trusted_by_app = origin_ca_copy(&upstream);
    let harness = Harness::start(
        "pinning",
        Setup { authority: Some(authority(&ca)), upstream_ca: Some(upstream), ..Setup::default() },
    );
    // The app trusts only the origin's CA, as a pinning app trusts only its own key.
    let refused = https_request(harness.open(None, port), &trusted_by_app, b"first");
    assert!(refused.is_err(), "the app refuses the proxy's certificate");
    wait_until(|| harness.stats().bypassed_hosts == 1);
    let table: Value = serde_json::from_slice(&std::fs::read(harness.directory.join("bypassed.json")).unwrap()).unwrap();
    assert_eq!(table["hosts"][0]["host"], HOST);
    assert_eq!(table["hosts"][0]["reason"], "pinned");
    assert_eq!(table["hosts"][0]["app"], "test.app");

    let exchange = https_request(harness.open(None, port), &trusted_by_app, b"second").unwrap();
    assert!(exchange.response.ends_with(&answer_for(b"second")));
    // A reload keeps it: only the app's deleting the entry has the host decrypted again.
    harness.proxy.reload();
    let exchange = https_request(harness.open(None, port), &trusted_by_app, b"third").unwrap();
    assert!(exchange.response.ends_with(&answer_for(b"third")));
    let stats = harness.stats();
    assert_eq!((stats.decrypted, stats.passed_through, stats.decrypt_failures, stats.passed_pinned), (1, 2, 1, 2));
    assert_eq!(harness.proxy.snapshot().bypass_table, 1);

    std::fs::write(harness.directory.join("bypassed.json"), br#"{"hosts": []}"#).unwrap();
    harness.proxy.reload();
    let refused = https_request(harness.open(None, port), &trusted_by_app, b"fourth");
    assert!(refused.is_err(), "the host is decrypted again once its entry is gone");
    wait_until(|| harness.stats().bypassed_hosts == 2);

    let directory = harness.capture_directory();
    let records = records(&directory);
    // One record per host and reason in a session.
    let ids: Vec<&str> = records.iter().map(|r| r["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["1-connection"], "{records:?}");
    assert_eq!(records[0]["method"], "CONNECT");
    assert_eq!(records[0]["flags"], serde_json::json!(["pinned"]));
    assert_eq!(records[0]["app"], "test.app");
}

/// Starts a handshake and reads as far as the proxy's certificate, without answering.
fn half_a_handshake(mut app: UnixStream, ca: &Ca) -> UnixStream {
    let mut hello = Vec::new();
    app_client(ca, &AppOptions::default()).write_tls(&mut hello).unwrap();
    app.write_all(&hello).unwrap();
    assert!(app.read(&mut [0u8; 65536]).unwrap() > 0);
    app
}

#[test]
fn an_app_that_closes_every_handshake_without_an_alert_pins() {
    let ca = new_ca();
    let upstream = origin_ca();
    let port = https_origin(&upstream, ORIGIN_CN);
    let harness = Harness::start(
        "silent-refusal",
        Setup { authority: Some(authority(&ca)), upstream_ca: Some(upstream), ..Setup::default() },
    );
    // Two at once, as when a page is left while it loads.
    let both = [half_a_handshake(harness.open(None, port), &ca), half_a_handshake(harness.open(None, port), &ca)];
    drop(both);
    harness.wait_for_close_of(1);
    harness.wait_for_close_of(2);
    assert_eq!(harness.stats().bypassed_hosts, 0);
    // The app takes the certificate, so those were cancelled.
    assert!(https_request(harness.open(None, port), &ca, b"taken").is_ok());
    harness.wait_for_close_of(3);
    drop(half_a_handshake(harness.open(None, port), &ca));
    harness.wait_for_close_of(4);
    assert_eq!(harness.stats().bypassed_hosts, 0);
    // Closed again by the next connection, with none accepted in between.
    drop(half_a_handshake(harness.open(None, port), &ca));
    harness.wait_for_close_of(5);
    assert_eq!(harness.stats().bypassed_hosts, 1);
    let table: Value = serde_json::from_slice(&std::fs::read(harness.directory.join("bypassed.json")).unwrap()).unwrap();
    assert_eq!((&table["hosts"][0]["host"], &table["hosts"][0]["reason"]), (&HOST.into(), &"pinned".into()));
}

#[test]
fn an_app_that_closes_its_handshakes_late_does_not_pin() {
    let ca = new_ca();
    let upstream = origin_ca();
    let port = https_origin(&upstream, ORIGIN_CN);
    let harness = Harness::start(
        "late-close",
        Setup {
            authority: Some(authority(&ca)),
            upstream_ca: Some(upstream),
            prompt_refusal: Some(Duration::from_millis(100)),
            ..Setup::default()
        },
    );
    for flow in 1..=3 {
        let app = half_a_handshake(harness.open(None, port), &ca);
        std::thread::sleep(Duration::from_millis(300));
        drop(app);
        harness.wait_for_close_of(flow);
    }
    assert_eq!(harness.stats().bypassed_hosts, 0);
    assert!(https_request(harness.open(None, port), &ca, b"still decrypted").is_ok());
    assert_eq!(harness.stats().passed_through, 0);
}

#[test]
fn the_bypass_table_of_an_earlier_run_is_read_at_start() {
    let ca = new_ca();
    let upstream = origin_ca();
    let port = https_origin(&upstream, ORIGIN_CN);
    let trusted_by_app = origin_ca_copy(&upstream);
    let table = format!(r#"{{"hosts": [{{"host": "{HOST}", "reason": "upstreamUntrusted", "since": "x", "app": "a"}}]}}"#);
    let harness = Harness::start(
        "bypass-restart",
        Setup {
            authority: Some(authority(&ca)),
            upstream_ca: Some(upstream),
            files: vec![("bypassed.json", table.into_bytes())],
            ..Setup::default()
        },
    );
    let exchange = https_request(harness.open(None, port), &trusted_by_app, b"direct").unwrap();
    assert!(exchange.response.ends_with(&answer_for(b"direct")));
    let stats = harness.stats();
    assert_eq!((stats.decrypted, stats.passed_untrusted), (0, 1));
    let records = records(&harness.capture_directory());
    assert_eq!(records[0]["flags"], serde_json::json!(["upstreamUntrusted"]));
}

#[test]
fn a_server_that_requires_a_client_certificate_is_bypassed() {
    let ca = new_ca();
    let upstream = origin_ca();
    let port = mutual_tls_origin(&upstream);
    let harness = Harness::start(
        "client-certificate",
        Setup { authority: Some(authority(&ca)), upstream_ca: Some(origin_ca_copy(&upstream)), ..Setup::default() },
    );
    assert!(https_request(harness.open(None, port), &ca, b"first").is_err(), "the proxy has no certificate to present");
    wait_until(|| harness.stats().bypassed_hosts == 1);
    let table: Value = serde_json::from_slice(&std::fs::read(harness.directory.join("bypassed.json")).unwrap()).unwrap();
    assert_eq!(table["hosts"][0]["reason"], "clientCertificateRequired");

    // Passed through from now on: the app, with no certificate either, fails on its own.
    let _ = https_request(harness.open(None, port), &origin_ca_copy(&upstream), b"second");
    wait_until(|| harness.stats().passed_client_certificate == 1);
    let records = records(&harness.capture_directory());
    // One record for the host, and the request the server never answered, if it was read:
    // the server's alert can come before it.
    let connections: Vec<&Value> = records.iter().filter(|r| r["method"] == "CONNECT").collect();
    assert_eq!(connections.len(), 1, "{records:?}");
    assert_eq!(connections[0]["flags"], serde_json::json!(["clientCertificateRequired"]));
    let requests: Vec<&Value> = records.iter().filter(|r| r["method"] != "CONNECT").collect();
    assert!(requests.iter().all(|r| r["id"] == "1-0" && r["flags"] == serde_json::json!(["incomplete"])), "{records:?}");
}

#[test]
fn a_connection_to_an_address_is_decrypted_with_a_certificate_for_it() {
    let ca = new_ca();
    let upstream = origin_ca();
    let port = address_origin(&upstream);
    let harness = Harness::start(
        "address",
        Setup { authority: Some(authority(&ca)), upstream_ca: Some(upstream), ..Setup::default() },
    );
    // A ClientHello for an IP address names no server; the app accepts the proxy's
    // certificate only if it carries the address as an IP address SAN.
    let conn = ClientConnection::new(address_client_config(&ca), ServerName::try_from("127.0.0.1").unwrap()).unwrap();
    let mut tls = StreamOwned::new(conn, harness.open(None, port));
    tls.write_all(b"GET /ip HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\nip").unwrap();
    tls.flush().unwrap();
    let mut response = Vec::new();
    tls.read_to_end(&mut response).unwrap();
    assert!(String::from_utf8_lossy(&response).ends_with(&answer_for(b"ip")));
    wait_until(|| harness.stats().decrypted == 1);
    let records = records(&harness.capture_directory());
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0]["url"], format!("https://127.0.0.1:{port}/ip"));
    assert_eq!(records[0]["status"], 200);
}

#[test]
fn plain_http_is_recorded_while_it_is_forwarded() {
    let ca = new_ca();
    let port = plain_http_origin();
    let harness = Harness::start("plain-http", Setup { authority: Some(authority(&ca)), ..Setup::default() });
    // Recorded under the Host header's name, though the app connected to an address.
    let mut app = harness.open(None, port);
    app.write_all(b"POST /form HTTP/1.1\r\nHost: plain.test\r\nContent-Length: 5\r\n\r\nhello").unwrap();
    let mut response = Vec::new();
    app.read_to_end(&mut response).unwrap();
    assert!(String::from_utf8_lossy(&response).ends_with(&answer_for(b"hello")));
    drop(app);
    wait_until(|| harness.stats().active_flows == 0);
    assert_eq!((harness.stats().plain_http, harness.stats().decrypted), (1, 0));
    let directory = harness.capture_directory();
    let records = records(&directory);
    assert_eq!(records.len(), 1, "{records:?}");
    let record = &records[0];
    assert_eq!(record["method"], "POST");
    assert_eq!(record["url"], format!("http://plain.test:{port}/form"));
    assert_eq!(record["status"], 200);
    assert_eq!(record["app"], "test.app");
    assert_eq!(record["flags"], serde_json::json!([]));
    let request = std::fs::read(directory.join(format!("{}.request", record["id"].as_str().unwrap()))).unwrap();
    assert!(request.ends_with(b"hello"));
}

#[test]
fn other_protocols_are_forwarded_and_recorded_once() {
    let ca = new_ca();
    let port = echo_server();
    let harness = Harness::start("not-http", Setup { authority: Some(authority(&ca)), ..Setup::default() });
    for round in 0..2u8 {
        let mut app = harness.open(None, port);
        let sent = [0u8, 1, 2, round, 4, 5];
        app.write_all(&sent).unwrap();
        app.shutdown(Shutdown::Write).unwrap();
        let mut received = Vec::new();
        app.read_to_end(&mut received).unwrap();
        assert_eq!(received, sent);
    }
    wait_until(|| harness.stats().active_flows == 0);
    assert_eq!(harness.stats().not_http, 2);
    let records = records(&harness.capture_directory());
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0]["url"], format!("tcp://127.0.0.1:{port}"));
    assert_eq!(records[0]["flags"], serde_json::json!(["notHTTP"]));
    assert_eq!((records[0]["requestBodyBytes"].as_u64(), records[0]["responseBodyBytes"].as_u64()), (Some(6), Some(6)));
}

/// The session's directory while the proxy runs.
fn running_session(harness: &Harness) -> PathBuf {
    std::fs::read_dir(harness.directory.join("Capture")).unwrap().next().unwrap().unwrap().path()
}

#[test]
fn a_forwarded_connection_is_recorded_while_it_is_open() {
    let ca = new_ca();
    let port = echo_server();
    let harness = Harness::start("open-connection", Setup { authority: Some(authority(&ca)), ..Setup::default() });
    let mut app = harness.open(None, port);
    app.write_all(&[0, 1, 2, 3]).unwrap();
    app.read_exact(&mut [0u8; 4]).unwrap();
    let directory = running_session(&harness);
    wait_until(|| !records(&directory).is_empty());
    let opening = records(&directory).remove(0);
    assert_eq!(opening["url"], format!("tcp://127.0.0.1:{port}"));
    assert_eq!(opening["app"], "test.app");
    assert_eq!(opening["flags"], serde_json::json!(["notHTTP", "open"]));
    assert!(opening.get("durationMilliseconds").is_none(), "{opening}");

    app.write_all(&[4, 5]).unwrap();
    app.shutdown(Shutdown::Write).unwrap();
    app.read_to_end(&mut Vec::new()).unwrap();
    wait_until(|| index_lines(&directory).len() == 2);
    let ended = records(&directory);
    assert_eq!(ended.len(), 1, "{ended:?}");
    assert_eq!((&ended[0]["id"], &ended[0]["startedAt"]), (&opening["id"], &opening["startedAt"]));
    assert_eq!(ended[0]["flags"], serde_json::json!(["notHTTP"]));
    assert!(ended[0]["durationMilliseconds"].is_u64());
    assert_eq!((ended[0]["requestBodyBytes"].as_u64(), ended[0]["responseBodyBytes"].as_u64()), (Some(6), Some(6)));
}

#[test]
fn stopping_completes_the_records_of_connections_still_open() {
    let ca = new_ca();
    let (port, udp_port) = (echo_server(), udp_echo_server());
    let harness = Harness::start("stop-while-open", Setup { authority: Some(authority(&ca)), ..Setup::default() });
    let mut tcp = harness.open(None, port);
    tcp.write_all(&[0, 1, 2]).unwrap();
    tcp.read_exact(&mut [0u8; 3]).unwrap();
    let udp = harness.open_udp(None);
    udp.send(vec![datagram(&[1, 2, 3, 4], "127.0.0.1", udp_port)]);
    udp.receive();
    let directory = running_session(&harness);
    wait_until(|| records(&directory).len() == 2);
    let flags = |records: &[Value]| records.iter().map(|r| r["flags"].clone()).collect::<Vec<_>>();
    assert_eq!(flags(&records(&directory)), [serde_json::json!(["notHTTP", "open"]), serde_json::json!(["udp", "open"])]);

    let records = records(&harness.capture_directory());
    assert_eq!(flags(&records), [serde_json::json!(["notHTTP"]), serde_json::json!(["udp"])]);
    let bytes = |r: &Value| (r["requestBodyBytes"].as_u64(), r["responseBodyBytes"].as_u64());
    assert_eq!((bytes(&records[0]), bytes(&records[1])), ((Some(3), Some(3)), (Some(4), Some(4))));
}

#[test]
fn a_client_hello_that_cannot_be_read_is_passed_through_and_recorded_once() {
    let ca = new_ca();
    let port = echo_server();
    let harness = Harness::start("unreadable-hello", Setup { authority: Some(authority(&ca)), ..Setup::default() });
    // TLS 1.2 without extensions: no signature_algorithms.
    let mut hello = vec![0x16, 3, 1, 0, 45, 1, 0, 0, 41, 3, 3];
    hello.extend_from_slice(&[7; 32]);
    hello.extend_from_slice(&[0, 0, 2, 0xc0, 0x2f, 1, 0]);
    for _ in 0..2 {
        let mut app = harness.open(None, port);
        app.write_all(&hello).unwrap();
        app.shutdown(Shutdown::Write).unwrap();
        let mut received = Vec::new();
        app.read_to_end(&mut received).unwrap();
        assert_eq!(received, hello);
    }
    wait_until(|| harness.stats().active_flows == 0);
    let stats = harness.stats();
    assert_eq!((stats.passed_through, stats.passed_unsupported, stats.decrypted), (2, 2, 0));
    let records = records(&harness.capture_directory());
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0]["url"], format!("https://127.0.0.1:{port}"));
    assert_eq!(records[0]["flags"], serde_json::json!(["unreadableHandshake"]));
}

#[test]
fn a_server_that_speaks_first_is_forwarded_without_waiting_for_the_app() {
    let ca = new_ca();
    let port = greeting_server();
    let harness = Harness::start("server-first", Setup { authority: Some(authority(&ca)), ..Setup::default() });
    let mut app = harness.open(None, port);
    let mut greeting = [0u8; 9];
    app.read_exact(&mut greeting).unwrap();
    assert_eq!(&greeting, b"220 hello");
    app.write_all(b"QUIT").unwrap();
    app.shutdown(Shutdown::Write).unwrap();
    let mut rest = Vec::new();
    app.read_to_end(&mut rest).unwrap();
    assert_eq!(rest, b"QUIT");
    wait_until(|| harness.stats().active_flows == 0);
    assert_eq!(harness.stats().server_first, 1);
    let records = records(&harness.capture_directory());
    assert_eq!(records[0]["flags"], serde_json::json!(["serverFirst"]));
}

#[test]
fn an_app_slow_to_speak_is_forwarded_with_nothing_lost() {
    let ca = new_ca();
    let port = echo_server();
    let harness = Harness::start("slow-app", Setup { authority: Some(authority(&ca)), ..Setup::default() });
    let mut app = harness.open(None, port);
    // The read asked of the host before the wait ran out delivers these bytes.
    thread::sleep(Duration::from_millis(600));
    app.write_all(b"late").unwrap();
    app.shutdown(Shutdown::Write).unwrap();
    let mut received = Vec::new();
    app.read_to_end(&mut received).unwrap();
    assert_eq!(received, b"late");
    assert_eq!(harness.stats().server_first, 1);
}

#[test]
fn decrypt_off_forwards_without_reading_the_hello() {
    let ca = new_ca();
    let upstream = origin_ca();
    let port = https_origin(&upstream, ORIGIN_CN);
    let trusted_by_app = origin_ca_copy(&upstream);
    let harness = Harness::start(
        "decrypt-off",
        Setup {
            config: serde_json::json!({ "decrypt": false }),
            authority: Some(authority(&ca)),
            upstream_ca: Some(origin_ca_copy(&upstream)),
            ..Setup::default()
        },
    );
    let exchange = https_request(harness.open(None, port), &trusted_by_app, b"direct").unwrap();
    assert!(exchange.response.ends_with(&answer_for(b"direct")));
    let snapshot = harness.proxy.snapshot();
    assert!(!snapshot.decrypting);
    assert_eq!((snapshot.stats.passed_through, snapshot.stats.decrypted), (0, 0));

    // The rules file can turn it off too.
    let harness = Harness::start(
        "rules-forward-only",
        Setup {
            authority: Some(authority(&ca)),
            upstream_ca: Some(upstream),
            files: vec![("rules.json", br#"{"decrypt": false}"#.to_vec())],
            ..Setup::default()
        },
    );
    let exchange = https_request(harness.open(None, port), &trusted_by_app, b"direct").unwrap();
    assert!(exchange.response.ends_with(&answer_for(b"direct")));
    assert_eq!((harness.stats().passed_through, harness.stats().decrypted), (0, 0));
}

#[test]
fn a_connection_waits_for_memory_before_it_is_passed_through() {
    let ca = new_ca();
    let upstream = origin_ca();
    let trusted_by_app = origin_ca_copy(&upstream);
    let port = keep_alive_origin(&upstream, ORIGIN_CN);
    let available = Arc::new(AtomicUsize::new(3 << 20));
    let harness = Harness::start(
        "low-memory",
        Setup {
            config: serde_json::json!({ "decryptHosts": [HOST], "decryptFloorMiB": 4, "readFloorMiB": 1 }),
            authority: Some(authority(&ca)),
            upstream_ca: Some(upstream),
            slot_wait: Some(Duration::from_secs(1)),
            available: Some(available.clone()),
            ..Setup::default()
        },
    );
    let flow = harness.open(None, port);
    let returning = thread::spawn({
        let available = available.clone();
        move || {
            thread::sleep(Duration::from_millis(300));
            available.store(8 << 20, Ordering::SeqCst);
        }
    });
    let mut first = StreamOwned::new(app_client(&ca, &AppOptions::default()), flow);
    assert_eq!(keep_alive_exchange(&mut first, b"one").unwrap(), answer_for(b"one"));
    returning.join().unwrap();
    let stats = harness.stats();
    assert_eq!((stats.decrypted, stats.slot_waits, stats.passed_low_memory), (1, 1, 0));

    available.store(3 << 20, Ordering::SeqCst);
    let mut second = StreamOwned::new(app_client(&trusted_by_app, &AppOptions::default()), harness.open(None, port));
    assert_eq!(keep_alive_exchange(&mut second, b"direct").unwrap(), answer_for(b"direct"));
    let stats = harness.stats();
    assert_eq!((stats.decrypted, stats.slot_waits, stats.passed_low_memory, stats.passed_busy), (1, 2, 1, 0));
}

#[test]
fn connections_go_on_though_memory_stays_low() {
    let runtime = runtime();
    let ca = new_ca();
    let upstream = origin_ca();
    let upstream_h2 = origin_ca_copy(&upstream);
    let port = keep_alive_origin(&upstream, ORIGIN_CN);
    let h2_port = h2_origin(&runtime, &upstream_h2, ORIGIN_CN);
    let available = Arc::new(AtomicUsize::new(8 << 20));
    let harness = Harness::start(
        "stays-low",
        Setup {
            config: serde_json::json!({ "decryptHosts": [HOST], "decryptFloorMiB": 4, "readFloorMiB": 2 }),
            authority: Some(authority(&ca)),
            upstream_ca: Some(upstream),
            available: Some(available.clone()),
            ..Setup::default()
        },
    );
    let mut http1 = StreamOwned::new(app_client(&ca, &AppOptions::default()), harness.open(None, port));
    assert_eq!(keep_alive_exchange(&mut http1, b"one").unwrap(), answer_for(b"one"));
    let app = harness.open(None, h2_port);
    runtime.block_on(async {
        app.set_nonblocking(true).unwrap();
        let app = tokio::net::UnixStream::from_std(app).unwrap();
        let io = TlsStream::new(app, app_client(&ca, &AppOptions::default()), Vec::new(), Vec::new());
        let (mut sender, connection) =
            hyper::client::conn::http2::Builder::new(Spawn).handshake::<_, Fixed>(io).await.unwrap();
        tokio::spawn(connection);
        for round in 0..2 {
            let request = Request::builder().uri(format!("https://{HOST}/download/20000")).body(Fixed::new(Vec::new(), None));
            let response = tokio::time::timeout(Duration::from_secs(10), sender.send_request(request.unwrap()));
            let body = response.await.expect("answered in time").unwrap().into_body();
            assert_eq!(collect(body).await.unwrap().0.len(), 20000, "round {round}");
            available.store(1 << 20, Ordering::SeqCst);
        }
    });
    assert_eq!(keep_alive_exchange(&mut http1, b"two").unwrap(), answer_for(b"two"));
    let stats = harness.stats();
    assert_eq!(stats.decrypted, 2);
    assert!(stats.headroom_pauses >= 2, "{} pauses", stats.headroom_pauses);
}

#[test]
fn an_idle_decrypted_connection_is_closed_for_one_waiting_for_its_slot() {
    let ca = new_ca();
    let upstream = origin_ca();
    let port = keep_alive_origin(&upstream, ORIGIN_CN);
    let harness = Harness::start(
        "evict",
        Setup {
            config: serde_json::json!({ "decryptHosts": [HOST], "maxDecrypts": 1 }),
            authority: Some(authority(&ca)),
            upstream_ca: Some(upstream),
            min_idle: Some(Duration::ZERO),
            ..Setup::default()
        },
    );
    let mut first = StreamOwned::new(app_client(&ca, &AppOptions::default()), harness.open(None, port));
    assert_eq!(keep_alive_exchange(&mut first, b"one").unwrap(), answer_for(b"one"));
    wait_until(|| harness.stats().active_decrypts == 1);

    let second = harness.open(None, port);
    let mut second = StreamOwned::new(app_client(&ca, &AppOptions::default()), second);
    assert_eq!(keep_alive_exchange(&mut second, b"two").unwrap(), answer_for(b"two"));
    // The first was closed in order: close_notify, then the end of the stream.
    let mut rest = Vec::new();
    first.read_to_end(&mut rest).unwrap();
    assert!(rest.is_empty());
    let stats = harness.stats();
    assert_eq!((stats.decrypted, stats.evictions, stats.slot_waits, stats.passed_busy), (2, 1, 1, 0));
    wait_until(|| harness.closes().contains(&(1, Close::Normal)));
}

#[test]
fn a_connection_yet_to_send_its_first_request_keeps_its_slot() {
    let ca = new_ca();
    let upstream = origin_ca();
    let port = keep_alive_origin(&upstream, ORIGIN_CN);
    let trusted_by_app = origin_ca_copy(&upstream);
    let harness = Harness::start(
        "fresh",
        Setup {
            config: serde_json::json!({ "decryptHosts": [HOST], "maxDecrypts": 1 }),
            authority: Some(authority(&ca)),
            upstream_ca: Some(upstream),
            slot_wait: Some(Duration::from_millis(300)),
            min_idle: Some(Duration::ZERO),
            ..Setup::default()
        },
    );
    // Opened ahead of its request, as an app with a connection pool does.
    let mut first = StreamOwned::new(app_client(&ca, &AppOptions::default()), harness.open(None, port));
    while first.conn.is_handshaking() {
        first.conn.complete_io(&mut first.sock).unwrap();
    }
    wait_until(|| harness.stats().active_decrypts == 1);

    let mut second = StreamOwned::new(app_client(&trusted_by_app, &AppOptions::default()), harness.open(None, port));
    assert_eq!(keep_alive_exchange(&mut second, b"direct").unwrap(), answer_for(b"direct"));
    drop(second);
    assert_eq!(keep_alive_exchange(&mut first, b"later").unwrap(), answer_for(b"later"));
    let stats = harness.stats();
    assert_eq!((stats.decrypted, stats.evictions, stats.slot_waits, stats.passed_busy), (1, 0, 1, 1));
}

#[test]
fn a_busy_connection_keeps_its_slot_and_the_next_is_passed_through_and_recorded() {
    let ca = new_ca();
    let upstream = origin_ca();
    let port = keep_alive_origin(&upstream, ORIGIN_CN);
    let trusted_by_app = origin_ca_copy(&upstream);
    let harness = Harness::start(
        "busy",
        Setup {
            config: serde_json::json!({ "decryptHosts": [HOST], "maxDecrypts": 1 }),
            authority: Some(authority(&ca)),
            upstream_ca: Some(upstream),
            slot_wait: Some(Duration::from_millis(300)),
            min_idle: Some(Duration::ZERO),
            ..Setup::default()
        },
    );
    // Half a request body: an exchange in progress.
    let mut first = StreamOwned::new(app_client(&ca, &AppOptions::default()), harness.open(None, port));
    let head = format!("POST /upload HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: 10\r\n\r\n");
    first.write_all(head.as_bytes()).unwrap();
    first.write_all(b"01234").unwrap();
    first.flush().unwrap();
    let up = || harness.proxy.connections().iter().find(|c| c.flow == 1).map_or(0, |c| c.up);
    let mut seen = 0;
    while seen == 0 || up() != seen {
        seen = up();
        thread::sleep(Duration::from_millis(100));
    }

    // Passed through: the app sees the origin's own certificate.
    let mut second = StreamOwned::new(app_client(&trusted_by_app, &AppOptions::default()), harness.open(None, port));
    assert_eq!(keep_alive_exchange(&mut second, b"direct").unwrap(), answer_for(b"direct"));
    drop(second);
    first.write_all(b"56789").unwrap();
    first.flush().unwrap();
    assert_eq!(read_response(&mut first).unwrap(), answer_for(b"0123456789"));
    let stats = harness.stats();
    assert_eq!((stats.decrypted, stats.evictions, stats.slot_waits, stats.passed_busy), (1, 0, 1, 1));

    drop(first);
    let directory = harness.capture_directory();
    let records = records(&directory);
    let connection = records.iter().find(|r| r["id"] == "2-connection").expect("a record of the passed-through connection");
    assert_eq!(connection["method"], "CONNECT");
    assert_eq!(connection["flags"], serde_json::json!(["tooManyConnections"]));
    assert!(records.iter().any(|r| r["id"] == "1-0" && r["status"] == 200), "{records:?}");
}

#[test]
fn one_session_keeps_its_last_while_and_the_rules_file_sets_how_long() {
    let ca = new_ca();
    let upstream = origin_ca();
    let port = https_origin(&upstream, ORIGIN_CN);
    let harness = Harness::start(
        "window",
        Setup {
            config: serde_json::json!({ "decryptHosts": [HOST], "captureSeconds": 3600 }),
            authority: Some(authority(&ca)),
            upstream_ca: Some(upstream),
            ..Setup::default()
        },
    );
    let session = || std::fs::read_dir(harness.directory.join("Capture")).unwrap().next().unwrap().unwrap().path();
    let exchange = |body: &[u8]| {
        let exchange = https_request(harness.open(None, port), &ca, body).unwrap();
        assert!(exchange.response.ends_with(&answer_for(body)));
    };
    exchange(b"first");
    wait_until(|| records(&session()).len() == 1);
    std::fs::write(harness.directory.join("rules.json"), br#"{"captureSeconds": 2}"#).unwrap();
    harness.proxy.reload();
    wait_until(|| records(&session()).is_empty());
    std::fs::write(harness.directory.join("rules.json"), br#"{"captureSeconds": 600}"#).unwrap();
    harness.proxy.reload();
    exchange(b"second");
    let stats = harness.stats();
    assert_eq!((stats.decrypted, stats.passed_session_over, stats.capture_sessions), (2, 0, 1));
    let directory = harness.capture_directory();
    let records = records(&directory);
    assert_eq!(records.len(), 1, "{records:?}");
    let messages = std::fs::read_dir(&directory).unwrap().filter(|e| {
        let name = e.as_ref().unwrap().file_name();
        name.to_string_lossy().ends_with(".request") || name.to_string_lossy().ends_with(".response")
    });
    assert_eq!(messages.count(), 2, "the first exchange's messages went with its record");
    let summary: Value = serde_json::from_slice(&std::fs::read(directory.join("session.json")).unwrap()).unwrap();
    assert_eq!(summary["endReason"], "stopped");
}

fn origin_ca_copy(ca: &Ca) -> Ca {
    Ca { key: ca.key.clone(), cert: ca.cert.clone() }
}

#[test]
fn the_host_turns_decryption_off_and_on_for_new_connections() {
    let ca = new_ca();
    let upstream = origin_ca();
    let port = https_origin(&upstream, ORIGIN_CN);
    let trusted_by_app = origin_ca_copy(&upstream);
    let harness = Harness::start(
        "set-decrypt",
        Setup { authority: Some(authority(&ca)), upstream_ca: Some(upstream), ..Setup::default() },
    );
    // Commands run in order, so each takes effect before the flow opened after it.
    harness.proxy.set_decrypt(false);
    let exchange = https_request(harness.open(None, port), &trusted_by_app, b"direct").unwrap();
    assert!(exchange.response.ends_with(&answer_for(b"direct")));
    assert!(!harness.proxy.snapshot().decrypting);
    assert_eq!((harness.stats().passed_through, harness.stats().decrypted), (0, 0));

    harness.proxy.set_decrypt(true);
    let exchange = https_request(harness.open(None, port), &ca, b"decrypted").unwrap();
    assert!(exchange.response.ends_with(&answer_for(b"decrypted")));
    wait_until(|| harness.stats().decrypted == 1);
    assert!(harness.proxy.snapshot().decrypting);
}

#[test]
fn hosts_not_listed_are_passed_through() {
    let ca = new_ca();
    let upstream = origin_ca();
    let port = https_origin(&upstream, ORIGIN_CN);
    let trusted_by_app = origin_ca_copy(&upstream);
    let harness = Harness::start(
        "not-listed",
        Setup {
            config: serde_json::json!({ "decryptHosts": ["other.test"], "capture": "none" }),
            authority: Some(authority(&ca)),
            upstream_ca: Some(upstream),
            ..Setup::default()
        },
    );
    let exchange = https_request(harness.open(None, port), &trusted_by_app, b"direct").unwrap();
    assert!(exchange.response.ends_with(&answer_for(b"direct")));
    assert_eq!((harness.stats().passed_through, harness.stats().decrypted), (1, 0));
    assert!(!harness.directory.join("Capture").exists(), "capture none writes nothing");
}

#[test]
fn bypass_hosts_are_passed_through_and_rules_reload() {
    let ca = new_ca();
    let upstream = origin_ca();
    let port = https_origin(&upstream, ORIGIN_CN);
    let trusted_by_app = origin_ca_copy(&upstream);
    let rules = format!(r#"{{"bypassHosts": ["*.test", "{HOST}"]}}"#);
    let harness = Harness::start(
        "bypass-hosts",
        Setup {
            authority: Some(authority(&ca)),
            upstream_ca: Some(upstream),
            files: vec![("rules.json", rules.into_bytes())],
            ..Setup::default()
        },
    );
    let exchange = https_request(harness.open(None, port), &trusted_by_app, b"direct").unwrap();
    assert!(exchange.response.ends_with(&answer_for(b"direct")));
    assert_eq!((harness.stats().passed_excluded, harness.stats().decrypted), (1, 0));

    // An earlier version's rules file: its decrypt list limits nothing any more.
    std::fs::write(harness.directory.join("rules.json"), br#"{"decryptHosts": ["other.test"]}"#).unwrap();
    // Commands are applied in order, so the reload takes effect before the next flow.
    harness.proxy.reload();
    let exchange = https_request(harness.open(None, port), &ca, b"decrypted").unwrap();
    assert!(exchange.response.ends_with(&answer_for(b"decrypted")));
    wait_until(|| harness.stats().decrypted == 1);
    let records = records(&harness.capture_directory());
    let excluded = records.iter().find(|r| r["id"] == "1-connection").expect("a record of the excluded connection");
    assert_eq!(excluded["flags"], serde_json::json!(["excluded"]));
    assert_eq!(excluded["url"], format!("https://{HOST}:{port}"));
}

#[test]
fn concurrent_uploads_arrive_whole_within_a_small_budget() {
    let port = sink_server();
    let harness = Harness::start("budget-forward", Setup { config: serde_json::json!({ "forwardInFlightKiB": 64 }), ..Setup::default() });
    let uploads: Vec<_> = (0..8u8)
        .map(|i| {
            let mut app = harness.open(None, port);
            thread::spawn(move || {
                let body = pattern(1 << 20, i);
                app.write_all(&body).unwrap();
                app.shutdown(Shutdown::Write).unwrap();
                let mut answer = String::new();
                app.read_to_string(&mut answer).unwrap();
                assert_eq!(answer, answer_for(&body));
            })
        })
        .collect();
    for upload in uploads {
        upload.join().unwrap();
    }
    let snapshot = harness.proxy.snapshot();
    assert_eq!(snapshot.budget.limit, 64 * 1024);
    assert!(snapshot.budget.waits > 0, "uploads waited for the budget");
    wait_until(|| harness.proxy.snapshot().budget.in_use == 0);
    assert_eq!(harness.stats().bytes_up, 8 << 20);
    let host = &harness.host.0;
    wait_until(|| host.released.load(Ordering::SeqCst) == host.lent.load(Ordering::SeqCst));
}

#[test]
fn concurrent_decrypted_uploads_arrive_whole_within_a_small_budget() {
    let ca = new_ca();
    let upstream = origin_ca();
    let port = https_origin(&upstream, ORIGIN_CN);
    let harness = Harness::start(
        "budget-decrypt",
        Setup {
            config: serde_json::json!({ "decryptHosts": [HOST], "forwardInFlightKiB": 64, "capture": "heads" }),
            authority: Some(authority(&ca)),
            upstream_ca: Some(upstream),
            ..Setup::default()
        },
    );
    let ca = Arc::new(ca);
    let uploads: Vec<_> = (0..6u8)
        .map(|i| {
            let app = harness.open(None, port);
            let ca = ca.clone();
            thread::spawn(move || {
                let body = pattern(512 * 1024, i);
                let exchange = https_request(app, &ca, &body).unwrap();
                assert!(exchange.response.ends_with(&answer_for(&body)), "{}", exchange.response);
            })
        })
        .collect();
    for upload in uploads {
        upload.join().unwrap();
    }
    wait_until(|| harness.stats().active_decrypts == 0);
    let stats = harness.stats();
    assert_eq!((stats.decrypted, stats.decrypt_failures), (6, 0));
    wait_until(|| harness.proxy.snapshot().budget.in_use == 0);
    let directory = harness.capture_directory();
    let records = records(&directory);
    assert_eq!(records.len(), 6);
    for record in &records {
        assert_eq!(record["requestBodyBytes"], 0, "heads only sees no body events");
        let id = record["id"].as_str().unwrap();
        let request = std::fs::read(directory.join(format!("{id}.request"))).unwrap();
        assert!(request.ends_with(b"\r\n\r\n"), "heads only writes no body");
    }
}

#[test]
fn stop_closes_every_flow_and_calls_nothing_after() {
    let port = silent_server();
    let harness = Harness::start("stop", Setup::default());
    let apps: Vec<_> = (0..3).map(|_| harness.open(None, port)).collect();
    wait_until(|| harness.proxy.connections().iter().filter(|c| c.kind == super::flow::Kind::Forward).count() == 3);
    let connections = harness.proxy.connections();
    assert_eq!(connections.iter().map(|c| c.flow).collect::<Vec<_>>(), vec![1, 2, 3]);
    assert!(connections.iter().all(|c| c.host == "127.0.0.1" && c.port == port));

    harness.proxy.stop();
    let mut closes = harness.closes();
    closes.sort_by_key(|c| c.0);
    assert_eq!(closes, vec![(1, Close::Error), (2, Close::Error), (3, Close::Error)]);
    let calls = harness.host.0.calls.load(Ordering::SeqCst);
    let _late = harness.open(None, port);
    harness.proxy.read_done(1, ReadResult::End);
    harness.proxy.write_done(2, 0);
    harness.proxy.reload();
    thread::sleep(Duration::from_millis(100));
    assert_eq!(harness.host.0.calls.load(Ordering::SeqCst), calls, "no callback after stop");
    drop(apps);
}

#[test]
fn an_app_end_of_stream_leaves_the_download_open() {
    let port = silent_server();
    let harness = Harness::start("app-reset", Setup::default());
    let app = harness.open(None, port);
    wait_until(|| harness.proxy.connections().first().is_some_and(|c| c.kind == super::flow::Kind::Forward));
    drop(app);
    // The app's end of stream is forwarded; the silent server never closes, so the flow
    // stays open with its upload finished.
    thread::sleep(Duration::from_millis(100));
    assert_eq!(harness.stats().active_flows, 1);
    harness.proxy.stop();
    assert_eq!(harness.closes(), vec![(1, Close::Error)]);
}

// MARK: - HTTP/2

/// A body of one chunk, then trailers if any.
struct Fixed {
    data: Option<Bytes>,
    trailers: Option<HeaderMap>,
}

impl Fixed {
    fn new(data: Vec<u8>, trailers: Option<HeaderMap>) -> Fixed {
        Fixed { data: Some(Bytes::from(data)).filter(|d| !d.is_empty()), trailers }
    }
}

impl Body for Fixed {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        if let Some(data) = self.data.take() {
            return Poll::Ready(Some(Ok(Frame::data(data))));
        }
        Poll::Ready(self.trailers.take().map(|t| Ok(Frame::trailers(t))))
    }

    fn is_end_stream(&self) -> bool {
        self.data.is_none() && self.trailers.is_none()
    }
}

/// The whole body, and its trailers.
async fn collect(mut body: Incoming) -> hyper::Result<(Vec<u8>, Option<HeaderMap>)> {
    let mut data = Vec::new();
    let mut trailers = None;
    while let Some(frame) = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        let frame = frame?;
        if let Some(chunk) = frame.data_ref() {
            data.extend_from_slice(chunk);
        }
        if let Ok(t) = frame.into_trailers() {
            trailers = Some(t);
        }
    }
    Ok((data, trailers))
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap()
}

/// An HTTP/2 origin for any server name: answers each request with the length and
/// checksum of its body, or with `<size>` bytes for `/download/<size>`, then a
/// `grpc-status` trailer.
fn h2_origin(runtime: &tokio::runtime::Runtime, ca: &Ca, cn: &str) -> u16 {
    let p = Arc::new(provider());
    let minter = Arc::new(LeafMinter::new(&ca.key, cn, 4, &p).unwrap());
    let config = ServerConfig::builder_with_provider(p)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(minter);
    serve_h2(runtime, config, TcpListener::bind("127.0.0.1:0").unwrap())
}

fn serve_h2(runtime: &tokio::runtime::Runtime, mut config: ServerConfig, listener: TcpListener) -> u16 {
    config.alpn_protocols = vec![b"h2".to_vec()];
    let config = Arc::new(config);
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    runtime.spawn(async move {
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        while let Ok((stream, _)) = listener.accept().await {
            let session = ServerConnection::new(config.clone()).unwrap();
            let io = TlsStream::new(stream, session, Vec::new(), Vec::new());
            let service = hyper::service::service_fn(|request: Request<Incoming>| async move {
                let path = request.uri().path().to_string();
                let (body, _) = collect(request.into_body()).await?;
                let mut trailers = HeaderMap::new();
                trailers.insert("grpc-status", HeaderValue::from_static("0"));
                let data = match path.strip_prefix("/download/").and_then(|size| size.parse().ok()) {
                    Some(size) => pattern(size, 3),
                    None => answer_for(&body).into_bytes(),
                };
                let answer = Fixed::new(data, Some(trailers));
                let response = Response::builder().header("x-path", path).header("content-type", "Image/WebP");
                Ok::<_, hyper::Error>(response.body(answer).unwrap())
            });
            tokio::spawn(hyper::server::conn::http2::Builder::new(Spawn).serve_connection(io, service));
        }
    });
    port
}

/// An app on one HTTP/2 connection: POSTs each body to `/upload/<index>` at once,
/// checks every answer and its trailer, then closes the connection.
async fn h2_app(app: UnixStream, session: rustls::ClientConnection, bodies: Vec<Vec<u8>>) {
    app.set_nonblocking(true).unwrap();
    let app = tokio::net::UnixStream::from_std(app).unwrap();
    let io = TlsStream::new(app, session, Vec::new(), Vec::new());
    let (sender, connection) = hyper::client::conn::http2::Builder::new(Spawn).handshake::<_, Fixed>(io).await.unwrap();
    let connection = tokio::spawn(connection);
    let mut streams = Vec::new();
    for (i, body) in bodies.into_iter().enumerate() {
        let mut sender = sender.clone();
        streams.push(tokio::spawn(async move {
            let expected = answer_for(&body);
            let request = Request::builder()
                .method("POST")
                .uri(format!("https://{HOST}/upload/{i}"))
                .body(Fixed::new(body, None))
                .unwrap();
            let response = sender.send_request(request).await.unwrap();
            assert_eq!(response.status().as_u16(), 200);
            assert_eq!(response.headers()["x-path"], format!("/upload/{i}").as_str());
            let (data, trailers) = collect(response.into_body()).await.unwrap();
            assert_eq!(String::from_utf8(data).unwrap(), expected);
            assert_eq!(trailers.as_ref().and_then(|t| t.get("grpc-status")), Some(&HeaderValue::from_static("0")));
        }));
    }
    for stream in streams {
        stream.await.unwrap();
    }
    drop(sender);
    tokio::time::timeout(Duration::from_secs(10), connection).await.unwrap().unwrap().unwrap();
}

#[test]
fn relays_http2_streams_with_trailers_and_captures_them() {
    let runtime = runtime();
    let ca = new_ca();
    let upstream = origin_ca();
    let port = h2_origin(&runtime, &upstream, ORIGIN_CN);
    let harness = Harness::start(
        "h2",
        Setup {
            config: serde_json::json!({ "decryptHosts": [HOST] }),
            authority: Some(authority(&ca)),
            upstream_ca: Some(upstream),
            ..Setup::default()
        },
    );
    let bodies: Vec<Vec<u8>> = (0..4).map(|i| pattern(256 * 1024, 20 + i)).collect();
    let session = app_client(&ca, &AppOptions::default());
    runtime.block_on(h2_app(harness.open(None, port), session, bodies.clone()));
    wait_until(|| harness.closes().iter().any(|(id, how)| *id == 1 && *how != Close::Write));
    assert!(harness.closes().contains(&(1, Close::Normal)), "{:?}", harness.closes());
    let stats = harness.stats();
    assert_eq!((stats.decrypted, stats.active_decrypts, stats.decrypt_failures), (1, 0, 0));

    let directory = harness.capture_directory();
    let mut records = records(&directory);
    records.sort_by_key(|r| r["url"].as_str().unwrap().to_string());
    assert_eq!(records.len(), 4, "{records:?}");
    for (i, record) in records.iter().enumerate() {
        assert_eq!(record["protocol"], "h2");
        assert_eq!(record["method"], "POST");
        assert_eq!(record["url"], format!("https://{HOST}:{port}/upload/{i}"));
        assert_eq!(record["status"], 200);
        assert_eq!(record["responseContentType"], "image/webp");
        assert_eq!(record["requestBodyBytes"], bodies[i].len());
        assert_eq!(record["appKeyExchange"], "X25519MLKEM768");
        assert_eq!(record["flags"], serde_json::json!([]));
        assert_phase_marks(record, false);
        let id = record["id"].as_str().unwrap();
        let request = std::fs::read(directory.join(format!("{id}.request"))).unwrap();
        assert!(request.starts_with(format!("POST /upload/{i} HTTP/2\r\n").as_bytes()));
        assert!(request.ends_with(&bodies[i]));
        let response = std::fs::read(directory.join(format!("{id}.response"))).unwrap();
        assert!(response.starts_with(b"HTTP/2 200\r\n"));
        assert!(response.ends_with(answer_for(&bodies[i]).as_bytes()));
    }
}

#[test]
fn answers_421_for_a_request_to_another_host_and_relays_the_rest() {
    let runtime = runtime();
    let ca = new_ca();
    let upstream = origin_ca();
    let port = h2_origin(&runtime, &upstream, ORIGIN_CN);
    let harness = Harness::start(
        "h2-421",
        Setup {
            config: serde_json::json!({ "decryptHosts": [HOST] }),
            authority: Some(authority(&ca)),
            upstream_ca: Some(upstream),
            ..Setup::default()
        },
    );
    let session = app_client(&ca, &AppOptions::default());
    let app = harness.open(None, port);
    runtime.block_on(async move {
        app.set_nonblocking(true).unwrap();
        let app = tokio::net::UnixStream::from_std(app).unwrap();
        let io = TlsStream::new(app, session, Vec::new(), Vec::new());
        let (mut sender, connection) =
            hyper::client::conn::http2::Builder::new(Spawn).handshake::<_, Fixed>(io).await.unwrap();
        let connection = tokio::spawn(connection);
        let elsewhere = Request::builder().uri("https://other.test/x").body(Fixed::new(Vec::new(), None)).unwrap();
        let response = sender.send_request(elsewhere).await.unwrap();
        assert_eq!(response.status().as_u16(), 421);
        assert_eq!(collect(response.into_body()).await.unwrap().0, b"");
        let body = pattern(4096, 7);
        let expected = answer_for(&body);
        let request =
            Request::builder().method("POST").uri(format!("https://{HOST}/upload/0")).body(Fixed::new(body, None)).unwrap();
        let response = sender.send_request(request).await.unwrap();
        assert_eq!(response.status().as_u16(), 200);
        assert_eq!(String::from_utf8(collect(response.into_body()).await.unwrap().0).unwrap(), expected);
        drop(sender);
        tokio::time::timeout(Duration::from_secs(10), connection).await.unwrap().unwrap().unwrap();
    });
    wait_until(|| harness.closes().iter().any(|(id, how)| *id == 1 && *how != Close::Write));
    assert!(harness.closes().contains(&(1, Close::Normal)), "{:?}", harness.closes());
    let mut statuses: Vec<_> = records(&harness.capture_directory()).iter().map(|r| r["status"].clone()).collect();
    statuses.sort_by_key(|s| s.as_i64());
    assert_eq!(statuses, [serde_json::json!(200), serde_json::json!(421)]);
}

#[test]
fn an_http2_request_to_an_ipv6_address_is_relayed_however_it_is_written() {
    let runtime = runtime();
    let ca = new_ca();
    let upstream = origin_ca();
    let p = Arc::new(provider());
    let key = LeafMinter::new(&upstream.key, ORIGIN_CN, 4, &p).unwrap().certified_key("::1").unwrap();
    let config = ServerConfig::builder_with_provider(p)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(key)));
    let port = serve_h2(&runtime, config, TcpListener::bind("[::1]:0").unwrap());
    let harness = Harness::start(
        "h2-ipv6",
        Setup { authority: Some(authority(&ca)), upstream_ca: Some(upstream), ..Setup::default() },
    );
    let mut config = (*address_client_config(&ca)).clone();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let session = ClientConnection::new(Arc::new(config), ServerName::try_from("::1").unwrap()).unwrap();
    let app = harness.open(Some("::1"), port);
    runtime.block_on(async move {
        app.set_nonblocking(true).unwrap();
        let app = tokio::net::UnixStream::from_std(app).unwrap();
        let io = TlsStream::new(app, session, Vec::new(), Vec::new());
        let (mut sender, connection) =
            hyper::client::conn::http2::Builder::new(Spawn).handshake::<_, Fixed>(io).await.unwrap();
        tokio::spawn(connection);
        for (host, status) in [("[::1]", 200), ("[0:0:0:0:0:0:0:1]", 200), ("[::2]", 421)] {
            let request = Request::builder().uri(format!("https://{host}:{port}/x")).body(Fixed::new(Vec::new(), None));
            let response = sender.send_request(request.unwrap()).await.unwrap();
            assert_eq!(response.status().as_u16(), status, "{host}");
        }
    });
}

#[test]
fn with_http2_on_a_server_without_it_is_relayed_as_http11() {
    let ca = new_ca();
    let upstream = origin_ca();
    let port = https_origin(&upstream, ORIGIN_CN);
    let harness = Harness::start(
        "h2-fallback",
        Setup {
            config: serde_json::json!({ "decryptHosts": [HOST] }),
            authority: Some(authority(&ca)),
            upstream_ca: Some(upstream),
            ..Setup::default()
        },
    );
    let body = pattern(32 * 1024, 9);
    let exchange = https_request(harness.open(None, port), &ca, &body).unwrap();
    assert!(exchange.response.starts_with("HTTP/1.1 200 OK\r\n"), "{}", exchange.response);
    assert!(exchange.response.ends_with(&answer_for(&body)));
    assert_eq!(harness.wait_for_closes(2).last(), Some(&(1, Close::Normal)));
    let records = records(&harness.capture_directory());
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0]["protocol"], "http/1.1");
}

#[test]
fn concurrent_http2_streams_arrive_whole_within_a_small_budget() {
    let runtime = runtime();
    let ca = new_ca();
    let upstream = origin_ca();
    let port = h2_origin(&runtime, &upstream, ORIGIN_CN);
    let harness = Harness::start(
        "h2-budget",
        Setup {
            config: serde_json::json!({
                "decryptHosts": [HOST], "forwardInFlightKiB": 64, "capture": "heads"
            }),
            authority: Some(authority(&ca)),
            upstream_ca: Some(upstream),
            ..Setup::default()
        },
    );
    let connections: Vec<_> = (0..4u8)
        .map(|c| {
            let bodies: Vec<Vec<u8>> = (0..4).map(|i| pattern(256 * 1024, c * 4 + i)).collect();
            h2_app(harness.open(None, port), app_client(&ca, &AppOptions::default()), bodies)
        })
        .collect();
    runtime.block_on(async {
        let tasks: Vec<_> = connections.into_iter().map(tokio::spawn).collect();
        for task in tasks {
            task.await.unwrap();
        }
    });
    wait_until(|| harness.stats().active_decrypts == 0);
    let stats = harness.stats();
    assert_eq!((stats.decrypted, stats.decrypt_failures), (4, 0));
    wait_until(|| harness.proxy.snapshot().budget.in_use == 0);
    let records = records(&harness.capture_directory());
    assert_eq!(records.len(), 16);
    assert!(records.iter().all(|r| r["requestBodyBytes"] == 0), "heads only records no body");
}

#[test]
fn concurrent_http2_downloads_arrive_whole_within_a_small_budget() {
    let runtime = runtime();
    let ca = new_ca();
    let upstream = origin_ca();
    let port = h2_origin(&runtime, &upstream, ORIGIN_CN);
    let harness = Harness::start(
        "h2-download",
        Setup {
            config: serde_json::json!({ "decryptHosts": [HOST], "forwardInFlightKiB": 64 }),
            authority: Some(authority(&ca)),
            upstream_ca: Some(upstream),
            ..Setup::default()
        },
    );
    const SIZE: usize = 1024 * 1024;
    let expected = checksum(&pattern(SIZE, 3));
    let connections: Vec<_> = (0..2)
        .map(|_| (harness.open(None, port), app_client(&ca, &AppOptions::default())))
        .collect();
    runtime.block_on(async {
        let mut streams = Vec::new();
        for (app, session) in connections {
            app.set_nonblocking(true).unwrap();
            let io = TlsStream::new(tokio::net::UnixStream::from_std(app).unwrap(), session, Vec::new(), Vec::new());
            let (sender, connection) =
                hyper::client::conn::http2::Builder::new(Spawn).handshake::<_, Fixed>(io).await.unwrap();
            tokio::spawn(connection);
            for _ in 0..4 {
                let mut sender = sender.clone();
                streams.push(tokio::spawn(async move {
                    let request =
                        Request::get(format!("https://{HOST}/download/{SIZE}")).body(Fixed::new(Vec::new(), None)).unwrap();
                    let response = sender.send_request(request).await.unwrap();
                    let (data, trailers) = collect(response.into_body()).await.unwrap();
                    assert_eq!((data.len(), checksum(&data)), (SIZE, expected));
                    assert!(trailers.is_some_and(|t| t.contains_key("grpc-status")));
                }));
            }
        }
        for stream in streams {
            stream.await.unwrap();
        }
    });
    assert!(harness.stats().bytes_down > SIZE as u64 * 8, "server bytes are counted");
    wait_until(|| harness.stats().active_decrypts == 0);
    assert_eq!(harness.stats().decrypt_failures, 0);
    wait_until(|| harness.proxy.snapshot().budget.in_use == 0);
    // A GET has no body to poll: the end of the request is marked when hyper drops it.
    let records = records(&harness.capture_directory());
    assert_eq!(records.len(), 8, "{records:?}");
    records.iter().for_each(|r| assert_phase_marks(r, false));
}


#[test]
fn an_idle_http2_connection_is_sent_goaway_for_one_waiting_for_its_slot() {
    let runtime = runtime();
    let ca = new_ca();
    let upstream = origin_ca();
    let port = h2_origin(&runtime, &upstream, ORIGIN_CN);
    let harness = Harness::start(
        "h2-evict",
        Setup {
            config: serde_json::json!({ "decryptHosts": [HOST], "maxDecrypts": 1 }),
            authority: Some(authority(&ca)),
            upstream_ca: Some(upstream),
            min_idle: Some(Duration::ZERO),
            ..Setup::default()
        },
    );
    let first = harness.open(None, port);
    runtime.block_on(async {
        first.set_nonblocking(true).unwrap();
        let first = tokio::net::UnixStream::from_std(first).unwrap();
        let io = TlsStream::new(first, app_client(&ca, &AppOptions::default()), Vec::new(), Vec::new());
        let (mut sender, connection) =
            hyper::client::conn::http2::Builder::new(Spawn).handshake::<_, Fixed>(io).await.unwrap();
        let connection = tokio::spawn(connection);
        let body = pattern(1024, 3);
        let request = Request::builder().method("POST").uri(format!("https://{HOST}/upload/0")).body(Fixed::new(body.clone(), None)).unwrap();
        let response = sender.send_request(request).await.unwrap();
        let (data, _) = collect(response.into_body()).await.unwrap();
        assert_eq!(String::from_utf8(data).unwrap(), answer_for(&body));

        // The app keeps its connection; the proxy's GOAWAY ends it once the next
        // connection waits for the slot.
        let second = harness.open(None, port);
        let waiting = tokio::spawn(h2_app(second, app_client(&ca, &AppOptions::default()), vec![pattern(2048, 4)]));
        tokio::time::timeout(Duration::from_secs(10), connection).await.unwrap().unwrap().unwrap();
        drop(sender);
        waiting.await.unwrap();
    });
    let stats = harness.stats();
    assert_eq!((stats.decrypted, stats.evictions, stats.slot_waits, stats.passed_busy), (2, 1, 1, 0));
    assert_eq!(stats.evictions_cut, 0, "the app ended its connection after GOAWAY");
}

#[test]
fn an_idle_http2_connection_whose_app_is_suspended_is_cut_for_one_waiting_for_its_slot() {
    let runtime = runtime();
    let ca = new_ca();
    let upstream = origin_ca();
    let port = h2_origin(&runtime, &upstream, ORIGIN_CN);
    let harness = Harness::start(
        "h2-suspended",
        Setup {
            config: serde_json::json!({ "decryptHosts": [HOST], "maxDecrypts": 1 }),
            authority: Some(authority(&ca)),
            upstream_ca: Some(upstream),
            min_idle: Some(Duration::ZERO),
            ..Setup::default()
        },
    );
    let first = harness.open(None, port);
    runtime.block_on(async {
        first.set_nonblocking(true).unwrap();
        let suspended = Arc::new(AtomicBool::new(false));
        let first = Suspendable { io: tokio::net::UnixStream::from_std(first).unwrap(), suspended: suspended.clone() };
        let io = TlsStream::new(first, app_client(&ca, &AppOptions::default()), Vec::new(), Vec::new());
        let (mut sender, connection) =
            hyper::client::conn::http2::Builder::new(Spawn).handshake::<_, Fixed>(io).await.unwrap();
        let held = tokio::spawn(connection);
        let body = pattern(1024, 3);
        let request = Request::builder().method("POST").uri(format!("https://{HOST}/upload/0")).body(Fixed::new(body.clone(), None)).unwrap();
        let response = sender.send_request(request).await.unwrap();
        let (data, _) = collect(response.into_body()).await.unwrap();
        assert_eq!(String::from_utf8(data).unwrap(), answer_for(&body));
        suspended.store(true, Ordering::Release);

        let second = harness.open(None, port);
        let started = Instant::now();
        let waiting = h2_app(second, app_client(&ca, &AppOptions::default()), vec![pattern(2048, 4)]);
        tokio::time::timeout(Duration::from_secs(10), waiting).await.unwrap();
        assert!(started.elapsed() < Duration::from_secs(2), "the waiting connection got the slot within its wait");
        drop((held, sender));
    });
    let stats = harness.stats();
    let counts = (stats.decrypted, stats.evictions, stats.evictions_cut, stats.slot_waits, stats.passed_busy);
    assert_eq!(counts, (2, 1, 1, 1, 0));
    assert_eq!(stats.decrypt_failures, 0, "a connection cut while idle has not failed");
}

/// An app's socket that stops reading and writing once suspended, as an app the system
/// suspended in the background does, while staying open.
struct Suspendable<T> {
    io: T,
    suspended: Arc<AtomicBool>,
}

impl<T: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Suspendable<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.suspended.load(Ordering::Acquire) {
            return Poll::Pending;
        }
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Suspendable<T> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.suspended.load(Ordering::Acquire) {
            return Poll::Pending;
        }
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.suspended.load(Ordering::Acquire) {
            return Poll::Pending;
        }
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.suspended.load(Ordering::Acquire) {
            return Poll::Pending;
        }
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[test]
fn an_http2_connection_whose_app_reset_its_stream_is_idle_and_gives_its_slot_up() {
    let runtime = runtime();
    let ca = new_ca();
    let upstream = origin_ca();
    let port = h2_origin(&runtime, &upstream, ORIGIN_CN);
    let harness = Harness::start(
        "h2-reset",
        Setup {
            config: serde_json::json!({ "decryptHosts": [HOST], "maxDecrypts": 1 }),
            authority: Some(authority(&ca)),
            upstream_ca: Some(upstream),
            min_idle: Some(Duration::ZERO),
            ..Setup::default()
        },
    );
    let first = harness.open(None, port);
    runtime.block_on(async {
        first.set_nonblocking(true).unwrap();
        let first = tokio::net::UnixStream::from_std(first).unwrap();
        let io = TlsStream::new(first, app_client(&ca, &AppOptions::default()), Vec::new(), Vec::new());
        let (mut sender, connection) =
            hyper::client::conn::http2::Builder::new(Spawn).handshake::<_, Fixed>(io).await.unwrap();
        let connection = tokio::spawn(connection);
        // A download larger than the stream window, cancelled after its first data, as an
        // app cancels an image scrolled out of view and keeps the connection.
        let size = 1 << 20;
        let request =
            Request::builder().uri(format!("https://{HOST}/download/{size}")).body(Fixed::new(Vec::new(), None)).unwrap();
        let response = sender.send_request(request).await.unwrap();
        assert_eq!(response.status().as_u16(), 200);
        let mut body = response.into_body();
        let frame = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await.unwrap().unwrap();
        assert!(frame.data_ref().is_some_and(|d| !d.is_empty()));
        drop(body);

        // The capture closes the exchange when its stream ends, while the connection and
        // the session go on.
        let sessions = std::fs::read_dir(harness.directory.join("Capture")).unwrap();
        let directory = sessions.map(|e| e.unwrap().path()).next().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while records(&directory).is_empty() {
            assert!(Instant::now() < deadline, "the reset exchange was not recorded while its connection stayed open");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let record = records(&directory).remove(0);
        assert_eq!(record["url"], format!("https://{HOST}:{port}/download/{size}"));
        assert_eq!(record["flags"], serde_json::json!(["incomplete"]));
        assert!(record["responseBodyBytes"].as_u64().unwrap() < size as u64, "{record}");

        // The connection is idle, so the next one's wait for the slot ends it.
        let second = harness.open(None, port);
        let waiting = tokio::spawn(h2_app(second, app_client(&ca, &AppOptions::default()), vec![pattern(2048, 4)]));
        tokio::time::timeout(Duration::from_secs(10), connection).await.unwrap().unwrap().unwrap();
        drop(sender);
        waiting.await.unwrap();
    });
    let stats = harness.stats();
    assert_eq!((stats.decrypted, stats.evictions, stats.slot_waits, stats.passed_busy), (2, 1, 1, 0));
    assert_eq!(stats.evictions_cut, 0, "the app ended its connection after GOAWAY");
}


// MARK: - UDP

#[test]
fn recognizes_quic_initials_of_versions_1_and_2() {
    use super::udp::is_quic_initial;
    assert!(is_quic_initial(&quic_initial(0xc3, 1)), "v1 Initial");
    assert!(is_quic_initial(&quic_initial(0xd3, 0x6b33_43cf)), "v2 Initial");
    assert!(!is_quic_initial(&quic_initial(0xd3, 1)), "a v1 0-RTT packet");
    assert!(!is_quic_initial(&quic_initial(0xc3, 0x6b33_43cf)), "a v2 Retry");
    assert!(!is_quic_initial(&quic_initial(0xc3, 0)), "version negotiation");
    assert!(!is_quic_initial(&quic_initial(0x43, 1)), "a short header");
    assert!(!is_quic_initial(&quic_initial(0xc3, 1)[..1199]), "not padded as a client's");
    let mut query = vec![0xab, 0xcd, 0x01, 0x00, 0x00, 0x01];
    query.resize(1200, 0);
    assert!(!is_quic_initial(&query), "a DNS query");
}

#[test]
fn udp_is_echoed_and_recorded_once_per_far_end() {
    let ca = new_ca();
    let port = udp_echo_server();
    let harness = Harness::start("udp-echo", Setup { authority: Some(authority(&ca)), ..Setup::default() });
    for round in 0..2u8 {
        let app = harness.open_udp(None);
        app.send(vec![datagram(&[1, 2, 3, round], "127.0.0.1", port)]);
        assert_eq!(app.receive(), vec![datagram(&[1, 2, 3, round], "127.0.0.1", port)]);
        app.close();
    }
    wait_until(|| harness.closes().len() == 2);
    assert_eq!(harness.closes().iter().map(|c| c.1).collect::<Vec<_>>(), vec![Close::Normal, Close::Normal]);
    let stats = harness.stats();
    assert_eq!((stats.udp_total, stats.udp_active, stats.active_flows), (2, 0, 0));
    assert_eq!((stats.datagrams_up, stats.datagrams_down, stats.bytes_up, stats.bytes_down), (2, 2, 8, 8));
    let records = records(&harness.capture_directory());
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0]["url"], format!("udp://127.0.0.1:{port}"));
    assert_eq!(records[0]["protocol"], "udp");
    assert_eq!(records[0]["flags"], serde_json::json!(["udp"]));
    assert_eq!((records[0]["requestBodyBytes"].as_u64(), records[0]["responseBodyBytes"].as_u64()), (Some(4), Some(4)));
}

#[test]
fn one_flow_reaches_several_far_ends_by_address_and_by_name() {
    let ca = new_ca();
    let (a, b) = (udp_echo_server(), udp_echo_server());
    let harness = Harness::start("udp-several", Setup { authority: Some(authority(&ca)), ..Setup::default() });
    let app = harness.open_udp(None);
    app.send(vec![datagram(b"four", "127.0.0.1", a), datagram(b"six", "::1", b)]);
    let mut received = app.receive();
    if received.len() < 2 {
        received.extend(app.receive());
    }
    received.sort_by_key(|d| d.port == b);
    assert_eq!(received, vec![datagram(b"four", "127.0.0.1", a), datagram(b"six", "::1", b)]);
    app.send(vec![datagram(b"named", "localhost", a)]);
    assert_eq!(app.receive(), vec![datagram(b"named", "localhost", a)], "a reply comes from the name it was sent to");
    app.close();
    wait_until(|| harness.stats().udp_active == 0);
    let mut urls: Vec<String> =
        records(&harness.capture_directory()).iter().map(|r| r["url"].as_str().unwrap().to_string()).collect();
    urls.sort();
    let mut expected = vec![format!("udp://127.0.0.1:{a}"), format!("udp://[::1]:{b}"), format!("udp://localhost:{a}")];
    expected.sort();
    assert_eq!(urls, expected);
}

/// The sockets open in this process whose far end, or near end for UDP, has `port`: whether
/// each is marked as the user's, and the name it carries.
fn attributions(port: u16, near: bool) -> Vec<(bool, Option<String>)> {
    (0..2048)
        .filter(|fd| {
            // Borrowed: whoever opened it closes it.
            let socket = ManuallyDrop::new(unsafe { TcpStream::from_raw_fd(*fd) });
            let address = if near { socket.local_addr() } else { socket.peer_addr() };
            address.is_ok_and(|address| address.port() == port)
        })
        .map(|fd| (reading::is_users(fd), reading::domain(fd)))
        .collect()
}

#[test]
fn connections_are_marked_as_the_users() {
    let harness = Harness::start("attributed", Setup::default());
    for (host, domain) in [(Some("localhost"), Some("localhost".to_string())), (None, None)] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let _app = harness.open(host, port);
        let _server = listener.accept().unwrap();
        assert_eq!(attributions(port, false), vec![(true, domain)]);
    }
}

#[test]
fn udp_sockets_are_marked_as_the_users() {
    let harness = Harness::start("attributed-udp", Setup::default());
    let server = UdpSocket::bind("[::]:0").unwrap();
    server.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let port = server.local_addr().unwrap().port();
    // A socket connected to a name sends to the unspecified address.
    for (host, to, domain) in
        [(Some("localhost"), "0.0.0.0", Some("localhost".to_string())), (None, "127.0.0.1", None)]
    {
        let app = harness.open_udp(host);
        app.send(vec![datagram(b"hello", to, port)]);
        let (_, from) = server.recv_from(&mut [0; 16]).unwrap();
        assert_eq!(attributions(from.port(), true), vec![(true, domain)]);
    }
}

#[test]
fn quic_is_closed_while_decrypting_and_recorded_once_per_host() {
    let ca = new_ca();
    let port = udp_echo_server();
    let harness = Harness::start("udp-quic", Setup { authority: Some(authority(&ca)), ..Setup::default() });
    for initial in [quic_initial(0xc3, 1), quic_initial(0xd3, 0x6b33_43cf)] {
        let app = harness.open_udp(Some("h3.test"));
        app.send(vec![datagram(&initial, "127.0.0.1", port)]);
        assert!(app.received.recv_timeout(Duration::from_secs(20)).is_err(), "closed, nothing delivered");
    }
    assert_eq!(harness.closes().iter().map(|c| c.1).collect::<Vec<_>>(), vec![Close::Error, Close::Error]);
    assert_eq!((harness.stats().quic_closed, harness.stats().datagrams_up), (2, 0));
    let records = records(&harness.capture_directory());
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0]["url"], format!("udp://h3.test:{port}"));
    assert_eq!(records[0]["flags"], serde_json::json!(["quic"]));
}

#[test]
fn quic_is_forwarded_while_not_decrypting() {
    let port = udp_echo_server();
    let harness = Harness::start("udp-quic-off", Setup::default());
    let app = harness.open_udp(None);
    let initial = quic_initial(0xc3, 1);
    app.send(vec![datagram(&initial, "127.0.0.1", port)]);
    assert_eq!(app.receive(), vec![datagram(&initial, "127.0.0.1", port)]);
    app.close();
    wait_until(|| harness.stats().udp_active == 0);
    assert_eq!(harness.stats().quic_closed, 0);
}

#[test]
fn an_idle_udp_flow_is_closed() {
    let port = udp_echo_server();
    let harness =
        Harness::start("udp-idle", Setup { udp_idle: Some(Duration::from_millis(300)), ..Setup::default() });
    let app = harness.open_udp(None);
    app.send(vec![datagram(b"x", "127.0.0.1", port)]);
    app.receive();
    let started = Instant::now();
    assert_eq!(harness.wait_for_closes(1), vec![(1, Close::Normal)]);
    assert!(started.elapsed() >= Duration::from_millis(200), "{:?}", started.elapsed());
    assert_eq!(harness.stats().udp_active, 0);
}

#[test]
fn datagrams_to_the_unspecified_address_go_to_the_flow_name() {
    // A socket connected to a name sends to 0.0.0.0 with the port kept, the name being the
    // flow's: replies come back from where the app sent, records show the name.
    let ca = new_ca();
    let port = udp_echo_server();
    let harness = Harness::start("udp-unspecified", Setup { authority: Some(authority(&ca)), ..Setup::default() });
    let app = harness.open_udp(Some("localhost"));
    app.send(vec![datagram(b"connected", "0.0.0.0", port)]);
    assert_eq!(app.receive(), vec![datagram(b"connected", "0.0.0.0", port)]);
    app.close();
    wait_until(|| harness.stats().udp_active == 0);
    let urls: Vec<String> =
        records(&harness.capture_directory()).iter().map(|r| r["url"].as_str().unwrap().to_string()).collect();
    assert_eq!(urls, vec![format!("udp://localhost:{port}")]);
}

#[test]
fn a_link_local_address_without_a_zone_is_reached_through_the_flow_interface() {
    // NE hands over fe80::1 without its zone; macOS gives the loopback interface fe80::1%lo0.
    let port = udp_echo_server();
    let harness = Harness::start("udp-link-local", Setup::default());
    let app = harness.open_udp_on(None, Some("lo0"));
    app.send(vec![datagram(b"router", "fe80::1", port)]);
    assert_eq!(app.receive(), vec![datagram(b"router", "fe80::1", port)], "the reply carries the address as the app gave it");
    app.close();
    wait_until(|| harness.stats().udp_active == 0);
    assert_eq!(harness.stats().datagrams_dropped, 0);
}

/// A query for `name` (already in wire form), type A, class IN, recursion desired.
fn dns_query(id: u16, name: &[u8]) -> Vec<u8> {
    let mut query = id.to_be_bytes().to_vec();
    query.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    query.extend_from_slice(name);
    query.extend_from_slice(&[0, 1, 0, 1]);
    query
}

#[test]
fn queries_to_a_resolver_address_are_answered_by_the_system_resolver() {
    // Nothing listens at the resolver address: the answer can only come from the proxy.
    let harness =
        Harness::start("udp-dns", Setup { config: serde_json::json!({"dnsServers": ["198.18.0.53"]}), ..Setup::default() });
    let app = harness.open_udp(Some("198.18.0.53"));
    app.send(vec![datagram(&dns_query(0x4242, b"\x09localhost\x00"), "198.18.0.53", 53)]);
    let replies = app.receive();
    assert_eq!(replies.len(), 1);
    let reply = &replies[0];
    assert_eq!((reply.host.as_str(), reply.port), ("198.18.0.53", 53), "from the address the app asked");
    assert_eq!(&reply.data[..4], &[0x42, 0x42, 0x81, 0x80], "same id, a reply, no error");
    assert!(u16::from_be_bytes([reply.data[6], reply.data[7]]) >= 1, "with an answer");
    assert!(reply.data.ends_with(&[127, 0, 0, 1]), "localhost is 127.0.0.1");
    // The same port elsewhere is forwarded as before.
    let port = udp_echo_server();
    let other = harness.open_udp(None);
    other.send(vec![datagram(b"not dns", "127.0.0.1", port)]);
    assert_eq!(other.receive(), vec![datagram(b"not dns", "127.0.0.1", port)]);
    app.close();
    other.close();
    wait_until(|| harness.stats().udp_active == 0);
    let stats = harness.stats();
    assert_eq!((stats.dns_queries, stats.dns_failures, stats.datagrams_up), (1, 0, 1));
}

#[test]
fn datagrams_beyond_the_budget_are_dropped_and_reading_goes_on() {
    let port = udp_echo_server();
    let harness =
        Harness::start("udp-budget", Setup { config: serde_json::json!({ "forwardInFlightKiB": 2 }), ..Setup::default() });
    let app = harness.open_udp(None);
    let batch: Vec<Datagram> = (0..8u8).map(|i| datagram(&vec![i; 600], "127.0.0.1", port)).collect();
    app.send(batch);
    let mut echoed = app.receive();
    while let Ok(more) = app.received.recv_timeout(Duration::from_millis(300)) {
        echoed.extend(more);
    }
    assert_eq!(echoed.len(), 3, "as many as fit in 2 KiB");
    assert_eq!(harness.stats().datagrams_dropped, 5);
    app.send(vec![datagram(b"after", "127.0.0.1", port)]);
    assert_eq!(app.receive(), vec![datagram(b"after", "127.0.0.1", port)]);
    app.close();
    wait_until(|| harness.proxy.snapshot().budget.in_use == 0);
}

#[test]
fn stop_closes_udp_flows() {
    let port = udp_echo_server();
    let harness = Harness::start("udp-stop", Setup::default());
    let app = harness.open_udp(None);
    app.send(vec![datagram(b"x", "127.0.0.1", port)]);
    app.receive();
    let connection = &harness.proxy.connections()[0];
    assert_eq!((connection.kind, connection.host.as_str(), connection.port), (super::flow::Kind::Udp, "127.0.0.1", port));
    harness.proxy.stop();
    assert_eq!(harness.closes(), vec![(1, Close::Error)]);
}

/// Every flow's task holds the whole `serve` future, so what only TLS and decrypting
/// connections need is boxed behind it. Without the boxes it is about 42 KiB, and 8 KiB
/// with only the decryption boxed, in debug and release builds alike; a forwarded flow
/// needs 1 KiB of it.
#[test]
fn a_flow_task_holds_only_what_every_flow_needs() {
    let size = size_of_future(super::relay::serve);
    assert!(size <= 4 * 1024, "the serve future is {size} bytes");
}

fn size_of_future<F, Fut>(_: F) -> usize
where
    F: FnOnce(Arc<super::Ctx>, Destination) -> Fut,
{
    std::mem::size_of::<Fut>()
}
