//! The server's side of a connection: a TCP socket with a fixed kernel send buffer,
//! reached by name through `DNSServiceGetAddrInfo` and Happy Eyeballs.
//!
//! The send buffer is the point. Data the proxy has not yet taken from a flow waits in
//! NetworkExtension's buffers inside the process and counts toward its memory limit;
//! data in a socket's kernel send buffer does not. A send buffer that holds a whole
//! burst lets the proxy take the app's data as fast as the app writes it: on an iPhone,
//! 16 concurrent 1 MiB uploads peaked at 4.4 MiB with a 1 MiB buffer, and at 12–14 MiB
//! of the 15 MiB limit through `NWConnection` (device runs, 2026-12-20).

use std::collections::HashSet;
use std::ffi::{c_char, c_int, c_void, CString};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsRawFd, RawFd};
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::unix::AsyncFd;
use tokio::io::Interest;
use tokio::net::tcp::OwnedReadHalf;
use tokio::net::{TcpSocket, TcpStream};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout, Instant};

use crate::proxy::attribution;
use crate::proxy::host::Level;
use crate::proxy::route;
use crate::proxy::{Ctx, Shared};

pub const DEFAULT_SEND_BUFFER: usize = 1 << 20;
/// The smallest send buffer tried when the system refuses a larger one.
const MINIMUM_SEND_BUFFER: usize = 64 * 1024;
/// Largest single receive.
pub const RECEIVE_MAXIMUM: usize = 32 * 1024;
const ATTEMPT_DELAY: Duration = Duration::from_millis(250);
const MAXIMUM_ATTEMPTS: usize = 4;
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long to wait for the second address family once the first has answered (RFC 8305
/// §3 suggests 50 ms; a little more lets a slow AAAA answer still count).
const FAMILY_GRACE: Duration = Duration::from_millis(100);

/// Resolves `host` (a name, or an IPv4 or IPv6 address) and connects to `port`, for a
/// client.
pub(crate) async fn connect(ctx: &Ctx, host: &str, port: u16) -> io::Result<TcpStream> {
    let attempt = async {
        let addresses = resolve(host, port).await?;
        let target = Target { host: host.into(), send_buffer: ctx.settings.send_buffer, shared: ctx.shared.clone() };
        race(interleaved(addresses), target).await
    };
    timeout(CONNECT_TIMEOUT, attempt)
        .await
        .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "timed out")))
}

/// The next data from the server, at most `RECEIVE_MAXIMUM` bytes, sized to fit. None:
/// the server closed its sending side.
pub async fn read_chunk(socket: &OwnedReadHalf) -> io::Result<Option<Vec<u8>>> {
    loop {
        socket.readable().await?;
        match try_read_chunk(socket) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            result => return result,
        }
    }
}

/// Reads into a stack buffer, so no task keeps a full-size buffer between reads.
fn try_read_chunk(socket: &OwnedReadHalf) -> io::Result<Option<Vec<u8>>> {
    let mut buffer = [0u8; RECEIVE_MAXIMUM];
    let n = socket.try_read(&mut buffer)?;
    Ok((n > 0).then(|| buffer[..n].to_vec()))
}

// MARK: - Connecting

/// What the attempts at one connection have in common.
struct Target {
    host: String,
    send_buffer: usize,
    shared: Arc<Shared>,
}

/// Starts the next attempt when the previous one fails or `ATTEMPT_DELAY` after it
/// started, whichever comes first (RFC 8305 §5). The first to connect wins; dropping the
/// set aborts the others.
async fn race(addresses: Vec<SocketAddr>, target: Target) -> io::Result<TcpStream> {
    let candidates: Vec<SocketAddr> = addresses.into_iter().take(MAXIMUM_ATTEMPTS).collect();
    if candidates.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "no address"));
    }
    let target = Arc::new(target);
    let mut attempts = JoinSet::new();
    let mut next = 0;
    let mut last_error = io::Error::new(io::ErrorKind::NotFound, "no address");
    let mut delay = pin!(sleep(ATTEMPT_DELAY));
    start_attempt(&candidates, &mut next, &mut attempts, &target, delay.as_mut());
    loop {
        tokio::select! {
            joined = attempts.join_next(), if !attempts.is_empty() => {
                match joined {
                    Some(Ok(Ok(stream))) => return Ok(stream),
                    Some(Ok(Err(e))) => last_error = e,
                    Some(Err(e)) => last_error = io::Error::other(format!("connect attempt: {e}")),
                    None => {}
                }
                start_attempt(&candidates, &mut next, &mut attempts, &target, delay.as_mut());
            }
            _ = delay.as_mut(), if next < candidates.len() => {
                start_attempt(&candidates, &mut next, &mut attempts, &target, delay.as_mut());
            }
            else => return Err(last_error),
        }
    }
}

fn start_attempt(
    candidates: &[SocketAddr],
    next: &mut usize,
    attempts: &mut JoinSet<io::Result<TcpStream>>,
    target: &Arc<Target>,
    delay: std::pin::Pin<&mut tokio::time::Sleep>,
) {
    let Some(address) = candidates.get(*next).copied() else { return };
    *next += 1;
    attempts.spawn(attempt(address, target.clone()));
    delay.reset(Instant::now() + ATTEMPT_DELAY);
}

async fn attempt(address: SocketAddr, target: Arc<Target>) -> io::Result<TcpStream> {
    let socket = match address {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    set_send_buffer(&socket, target.send_buffer);
    if let Err(e) = attribution::mark(&socket, &target.host) {
        target.shared.log(Level::Debug, &format!("socket to {} not marked as the user's: {e}", target.host));
    }
    if let Some(tunnel) = route::tunnel_to(address.ip()) {
        route::bind(&socket, address.is_ipv6(), tunnel.index)?;
    }
    socket.connect(address).await
}

/// Halves the size while the system refuses it (above `kern.ipc.maxsockbuf`), down to
/// `MINIMUM_SEND_BUFFER`; below that the system's default stays.
fn set_send_buffer(socket: &TcpSocket, size: usize) {
    let mut size = size.min(u32::MAX as usize);
    while size >= MINIMUM_SEND_BUFFER {
        if socket.set_send_buffer_size(size as u32).is_ok() {
            return;
        }
        size /= 2;
    }
}

/// IPv6 first, then alternating families (RFC 8305 §4).
fn interleaved(addresses: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let (v6, v4): (Vec<SocketAddr>, Vec<SocketAddr>) = addresses.into_iter().partition(|a| a.is_ipv6());
    let mut result = Vec::with_capacity(v6.len() + v4.len());
    let (mut v6, mut v4) = (v6.into_iter(), v4.into_iter());
    loop {
        let a = v6.next();
        let b = v4.next();
        if a.is_none() && b.is_none() {
            return result;
        }
        result.extend(a);
        result.extend(b);
    }
}

// MARK: - Resolving

pub async fn resolve(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    let literal = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    if let Ok(ip) = literal.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let addresses = route::lookup(host, |interface| lookup(host.to_string(), port, interface)).await?;
    if addresses.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "no address"));
    }
    Ok(addresses)
}

/// The addresses of `host` as asked on one interface, 0 for the system's choice, and
/// whether a resolver answered. None is an answer too.
async fn lookup(host: String, port: u16, interface: u32) -> (io::Result<Vec<SocketAddr>>, bool) {
    let result = match Lookup::start(&host, port, interface) {
        Ok(lookup) => lookup.finish().await,
        Err(e) => Err(e),
    };
    let answered = result.is_ok();
    (result, answered)
}

pub(super) type DNSServiceRef = *mut c_void;

const FLAGS_MORE_COMING: u32 = 0x1;
const FLAGS_ADD: u32 = 0x2;
const FLAGS_TIMEOUT: u32 = 0x10000;
const PROTOCOL_IPV4: u32 = 0x1;
const PROTOCOL_IPV6: u32 = 0x2;
const ERROR_NO_SUCH_NAME: i32 = -65538;
const ERROR_NO_SUCH_RECORD: i32 = -65554;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 30;

type GetAddrInfoReply = extern "C" fn(
    sd_ref: DNSServiceRef,
    flags: u32,
    interface_index: u32,
    error_code: i32,
    hostname: *const c_char,
    address: *const u8,
    ttl: u32,
    context: *mut c_void,
);

extern "C" {
    fn DNSServiceGetAddrInfo(
        sd_ref: *mut DNSServiceRef,
        flags: u32,
        interface_index: u32,
        protocol: u32,
        hostname: *const c_char,
        callback: GetAddrInfoReply,
        context: *mut c_void,
    ) -> i32;
    pub(super) fn DNSServiceRefSockFD(sd_ref: DNSServiceRef) -> c_int;
    pub(super) fn DNSServiceProcessResult(sd_ref: DNSServiceRef) -> i32;
    pub(super) fn DNSServiceRefDeallocate(sd_ref: DNSServiceRef);
    fn poll(fds: *mut PollFd, nfds: u32, timeout: c_int) -> c_int;
}

#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

const POLLIN: i16 = 0x1;

/// What the callbacks gathered.
struct Answers {
    port: u16,
    addresses: Vec<SocketAddr>,
    /// Families that have answered, positively or not.
    answered: HashSet<u8>,
    batch: HashSet<u8>,
    error: Option<i32>,
}

/// The daemon's socket, owned by the service reference.
pub(super) struct ServiceFd(pub(super) RawFd);

impl AsRawFd for ServiceFd {
    fn as_raw_fd(&self) -> RawFd {
        self.0
    }
}

/// One `DNSServiceGetAddrInfo` call for A and AAAA. Its socket is watched by the runtime,
/// so a lookup takes no thread. Finishes when both families have answered, or
/// `FAMILY_GRACE` after the first one did.
struct Lookup {
    service: DNSServiceRef,
    fd: Option<AsyncFd<ServiceFd>>,
    answers: Box<Answers>,
}

// One task owns a lookup and makes every call on it, so calls never overlap, which is
// all DNS-SD asks of a DNSServiceRef; the callback runs inside DNSServiceProcessResult,
// on the thread of that call, and touches only `answers`.
unsafe impl Send for Lookup {}

impl Lookup {
    fn start(host: &str, port: u16, interface: u32) -> io::Result<Lookup> {
        let name = CString::new(host).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "host name"))?;
        let mut answers = Box::new(Answers {
            port,
            addresses: Vec::new(),
            answered: HashSet::new(),
            batch: HashSet::new(),
            error: None,
        });
        let mut service: DNSServiceRef = std::ptr::null_mut();
        let context = answers.as_mut() as *mut Answers as *mut c_void;
        let error = unsafe {
            DNSServiceGetAddrInfo(
                &mut service,
                FLAGS_TIMEOUT,
                interface,
                PROTOCOL_IPV4 | PROTOCOL_IPV6,
                name.as_ptr(),
                received,
                context,
            )
        };
        if error != 0 || service.is_null() {
            return Err(resolution_error(error));
        }
        let mut lookup = Lookup { service, fd: None, answers };
        let fd = unsafe { DNSServiceRefSockFD(service) };
        // The descriptor belongs to `service`, which Drop deallocates only after this
        // registration is dropped.
        let registered = unsafe { AsyncFd::register_with_interest(ServiceFd(fd), Interest::READABLE) };
        lookup.fd = Some(registered.map_err(|e| e.into_parts().1)?);
        Ok(lookup)
    }

    async fn finish(mut self) -> io::Result<Vec<SocketAddr>> {
        let mut grace = pin!(sleep(Duration::MAX));
        let mut grace_started = false;
        loop {
            let Some(fd) = self.fd.as_ref() else { return Err(io::Error::other("lookup closed")) };
            let grace_over = tokio::select! {
                ready = fd.readable() => {
                    let mut guard = ready?;
                    // One call reads one reply; keep going while the socket holds more, since
                    // readiness is only reported again for new data.
                    loop {
                        let error = unsafe { DNSServiceProcessResult(self.service) };
                        if error != 0 {
                            return Err(resolution_error(error));
                        }
                        if !readable_now(fd.get_ref().0) {
                            break;
                        }
                    }
                    guard.clear_ready();
                    false
                }
                _ = grace.as_mut(), if grace_started => true,
            };
            if grace_over {
                return Ok(std::mem::take(&mut self.answers.addresses));
            }
            if let Some(error) = self.answers.error {
                return Err(resolution_error(error));
            }
            if self.answers.answered.contains(&AF_INET) && self.answers.answered.contains(&AF_INET6) {
                return Ok(std::mem::take(&mut self.answers.addresses));
            }
            if !self.answers.answered.is_empty() && !grace_started {
                grace_started = true;
                grace.as_mut().reset(Instant::now() + FAMILY_GRACE);
            }
        }
    }
}

/// The daemon's socket holds another reply: readiness is reported again only for new data.
pub(super) fn readable_now(fd: RawFd) -> bool {
    let mut poll_fd = PollFd { fd, events: POLLIN, revents: 0 };
    unsafe { poll(&mut poll_fd, 1, 0) > 0 && poll_fd.revents & POLLIN != 0 }
}

impl Drop for Lookup {
    fn drop(&mut self) {
        // Stop watching the descriptor before the reference closes it.
        self.fd = None;
        unsafe { DNSServiceRefDeallocate(self.service) };
    }
}

fn resolution_error(code: i32) -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, format!("resolution failed ({code})"))
}

extern "C" fn received(
    _sd_ref: DNSServiceRef,
    flags: u32,
    _interface_index: u32,
    error_code: i32,
    _hostname: *const c_char,
    address: *const u8,
    _ttl: u32,
    context: *mut c_void,
) {
    if context.is_null() {
        return;
    }
    // Called only from DNSServiceProcessResult, while `finish` holds the lookup.
    let answers = unsafe { &mut *(context as *mut Answers) };
    let family = if address.is_null() { None } else { Some(unsafe { *address.add(1) }) };
    match error_code {
        0 => {
            if flags & FLAGS_ADD != 0 {
                if let Some(parsed) = unsafe { socket_address(address, answers.port) } {
                    answers.addresses.push(parsed);
                }
            }
        }
        // A negative answer for one family; the address carries which.
        ERROR_NO_SUCH_RECORD | ERROR_NO_SUCH_NAME => {}
        error => {
            answers.error = Some(error);
            return;
        }
    }
    if let Some(family) = family {
        answers.batch.insert(family);
    }
    if flags & FLAGS_MORE_COMING == 0 {
        let batch = std::mem::take(&mut answers.batch);
        answers.answered.extend(batch);
    }
}

/// A `sockaddr_in` or `sockaddr_in6`, with `port` in place of its own.
unsafe fn socket_address(address: *const u8, port: u16) -> Option<SocketAddr> {
    if address.is_null() {
        return None;
    }
    match *address.add(1) {
        AF_INET => {
            let mut octets = [0u8; 4];
            std::ptr::copy_nonoverlapping(address.add(4), octets.as_mut_ptr(), 4);
            Some(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(octets), port)))
        }
        AF_INET6 => {
            let mut octets = [0u8; 16];
            std::ptr::copy_nonoverlapping(address.add(8), octets.as_mut_ptr(), 16);
            let mut scope = [0u8; 4];
            std::ptr::copy_nonoverlapping(address.add(24), scope.as_mut_ptr(), 4);
            let scope = u32::from_ne_bytes(scope);
            Some(SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(octets), port, 0, scope)))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(n: u8) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, n)), 1)
    }

    fn v6(n: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, n)), 1)
    }

    #[test]
    fn addresses_alternate_families_ipv6_first() {
        assert_eq!(interleaved(vec![v4(1), v4(2), v6(1)]), vec![v6(1), v4(1), v4(2)]);
        assert_eq!(interleaved(vec![v6(1), v6(2), v4(1)]), vec![v6(1), v4(1), v6(2)]);
    }

    #[test]
    fn literal_addresses_skip_dns() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let resolved = rt.block_on(resolve("[::1]", 443)).unwrap();
        assert_eq!(resolved, vec!["[::1]:443".parse().unwrap()]);
        let resolved = rt.block_on(resolve("192.0.2.1", 80)).unwrap();
        assert_eq!(resolved, vec!["192.0.2.1:80".parse().unwrap()]);
    }

    #[test]
    fn localhost_resolves_through_dns_sd() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let resolved = rt.block_on(resolve("localhost", 8080)).unwrap();
        assert!(resolved.iter().any(|a| a.ip().is_loopback() && a.port() == 8080), "{resolved:?}");
    }
}
