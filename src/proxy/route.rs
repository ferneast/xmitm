//! Keeps upstream traffic in a device-wide VPN when the routing table sends it there.
//!
//! The system may confine this process to a physical interface: the sockets of an iOS app
//! proxy provider, and the lookups made for it, leave by Wi-Fi or cellular while a VPN
//! holds the default route, although the client itself would have gone through the VPN
//! (iPhone, iOS 27.3, 2026-12-23). The routing table is not confined that way. When it
//! names a tunnel for an address, the socket is bound to that tunnel; otherwise nothing is
//! bound and the system picks the interface, as it does for any process.

use std::ffi::c_int;
use std::fs::File;
use std::future::Future;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use tokio::task::JoinHandle;
use tokio::time::{timeout, Instant};

/// A tunnel interface: its index, and the address traffic through it leaves from, which
/// tells one VPN from the next when the system gives both the same index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Tunnel {
    pub index: u32,
    pub address: Option<IpAddr>,
}

/// The tunnel the routing table sends `address` to; None when it is reached any other way,
/// or not at all.
pub(super) fn tunnel_to(address: IpAddr) -> Option<Tunnel> {
    let address = address.to_canonical();
    // Link-local destinations carry their interface; the table knows no single one for them.
    let scoped = match address {
        IpAddr::V4(ip) => ip.is_multicast() || ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_multicast() || ip.segments()[0] & 0xffc0 == 0xfe80,
    };
    if scoped {
        return None;
    }
    let route = route_to(address)?;
    matches!(route.interface_type, IFT_OTHER | IFT_PPP).then_some(Tunnel { index: route.index, address: route.source })
}

/// The tunnel that holds the default route, IPv4's first.
fn default_tunnel() -> Option<Tunnel> {
    [IpAddr::V4(Ipv4Addr::UNSPECIFIED), IpAddr::V6(Ipv6Addr::UNSPECIFIED)].into_iter().find_map(tunnel_to)
}

/// Sends what the socket sends through one interface; 0 leaves the choice to the system
/// again. `v6`: the socket is an IPv6 one, mapped IPv4 addresses included.
pub(super) fn bind(socket: &impl AsRawFd, v6: bool, interface: u32) -> io::Result<()> {
    let (level, option) = if v6 { (IPPROTO_IPV6, IPV6_BOUND_IF) } else { (IPPROTO_IP, IP_BOUND_IF) };
    let size = std::mem::size_of::<u32>() as u32;
    match unsafe { setsockopt(socket.as_raw_fd(), level, option, &interface, size) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

// MARK: - The routing socket

const PF_ROUTE: c_int = 17;
const SOCK_RAW: c_int = 3;
const MSG_DONTWAIT: c_int = 0x80;
const IPPROTO_IP: c_int = 0;
const IPPROTO_IPV6: c_int = 41;
const IP_BOUND_IF: c_int = 25;
const IPV6_BOUND_IF: c_int = 125;
const AF_INET: u8 = 2;
const AF_LINK: u8 = 18;
const AF_INET6: u8 = 30;

/// The interface types of tunnels: `utun` and `ipsec` are "other", which no physical
/// interface is.
const IFT_OTHER: u8 = 0x01;
const IFT_PPP: u8 = 0x17;

/// `struct rt_msghdr` of <net/route.h>, which the iOS SDK leaves out: its size and the
/// offsets of the fields used.
const HEADER: usize = 92;
const INDEX: usize = 4;
const FLAGS: usize = 8;
const ADDRESSES: usize = 12;
const PID: usize = 16;
const SEQUENCE: usize = 20;
const ERRNO: usize = 24;
const RTM_VERSION: u8 = 5;
const RTM_GET: u8 = 4;
const RTF_UP: i32 = 0x1;
const RTF_HOST: i32 = 0x4;
const RTA_DST: i32 = 0x1;
const RTA_IFP: i32 = 0x10;
const RTA_IFA: i32 = 0x20;
/// Large enough for a reply with every address.
const REPLY_MAXIMUM: usize = 1024;

extern "C" {
    fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
    fn recv(fd: c_int, buffer: *mut u8, length: usize, flags: c_int) -> isize;
    fn setsockopt(fd: RawFd, level: c_int, name: c_int, value: *const u32, length: u32) -> c_int;
}

#[derive(Debug, PartialEq, Eq)]
struct Route {
    index: u32,
    interface_type: u8,
    source: Option<IpAddr>,
}

/// RTM_GET: the kernel queues its reply before the write returns, so this never waits.
fn route_to(address: IpAddr) -> Option<Route> {
    static NEXT: AtomicI32 = AtomicI32::new(1);
    let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id() as i32;
    let fd = unsafe { socket(PF_ROUTE, SOCK_RAW, 0) };
    if fd < 0 {
        return None;
    }
    // Owns the descriptor from here on.
    let mut socket = unsafe { File::from_raw_fd(fd) };
    // Fails when there is no route.
    socket.write_all(&request(address, pid, sequence)).ok()?;
    let mut reply = [0u8; REPLY_MAXIMUM];
    loop {
        let n = unsafe { recv(fd, reply.as_mut_ptr(), reply.len(), MSG_DONTWAIT) };
        // The socket also hears of every change to the table.
        let message = reply.get(..usize::try_from(n).ok()?)?;
        if message.is_empty() {
            return None;
        }
        if is_reply(message, pid, sequence) {
            return parse(message);
        }
    }
}

fn request(address: IpAddr, pid: i32, sequence: i32) -> Vec<u8> {
    let mut message = vec![0u8; HEADER];
    message[2] = RTM_VERSION;
    message[3] = RTM_GET;
    message[FLAGS..FLAGS + 4].copy_from_slice(&(RTF_UP | RTF_HOST).to_ne_bytes());
    message[ADDRESSES..ADDRESSES + 4].copy_from_slice(&(RTA_DST | RTA_IFP).to_ne_bytes());
    message[PID..PID + 4].copy_from_slice(&pid.to_ne_bytes());
    message[SEQUENCE..SEQUENCE + 4].copy_from_slice(&sequence.to_ne_bytes());
    match address {
        // sockaddr_in: length, family, port, address, padding.
        IpAddr::V4(ip) => {
            message.extend_from_slice(&[16, AF_INET, 0, 0]);
            message.extend_from_slice(&ip.octets());
            message.extend_from_slice(&[0; 8]);
        }
        // sockaddr_in6: length, family, port, flow label, address, scope.
        IpAddr::V6(ip) => {
            message.extend_from_slice(&[28, AF_INET6, 0, 0, 0, 0, 0, 0]);
            message.extend_from_slice(&ip.octets());
            message.extend_from_slice(&[0; 4]);
        }
    }
    let length = message.len() as u16;
    message[..2].copy_from_slice(&length.to_ne_bytes());
    message
}

fn int(message: &[u8], at: usize) -> i32 {
    let mut bytes = [0u8; 4];
    bytes.copy_from_slice(&message[at..at + 4]);
    i32::from_ne_bytes(bytes)
}

fn is_reply(message: &[u8], pid: i32, sequence: i32) -> bool {
    message.len() >= HEADER && message[3] == RTM_GET && int(message, PID) == pid && int(message, SEQUENCE) == sequence
}

fn parse(message: &[u8]) -> Option<Route> {
    if int(message, ERRNO) != 0 {
        return None;
    }
    let present = int(message, ADDRESSES);
    let index = u16::from_ne_bytes([message[INDEX], message[INDEX + 1]]).into();
    let mut route = Route { index, interface_type: 0, source: None };
    let mut at = HEADER;
    // One socket address per bit, lowest first, each padded to four bytes.
    for bit in (0..8).map(|n| 1 << n).filter(|bit| present & bit != 0) {
        let length = *message.get(at)? as usize;
        let address = message.get(at..at + length)?;
        match bit {
            // sockaddr_dl: length, family, index, type.
            RTA_IFP if address.len() > 4 && address[1] == AF_LINK => route.interface_type = address[4],
            RTA_IFA => route.source = ip(address),
            _ => {}
        }
        at += length.next_multiple_of(4).max(4);
    }
    (route.index != 0 && route.interface_type != 0).then_some(route)
}

fn ip(address: &[u8]) -> Option<IpAddr> {
    match *address.get(1)? {
        AF_INET => <[u8; 4]>::try_from(address.get(4..8)?).ok().map(IpAddr::from),
        AF_INET6 => <[u8; 16]>::try_from(address.get(8..24)?).ok().map(IpAddr::from),
        _ => None,
    }
}

// MARK: - Lookups

/// How long the first lookups through a tunnel may take before the tunnel is taken to have
/// no resolver, which the system does not say: such a lookup just stays unanswered.
const PATIENCE: Duration = Duration::from_secs(2);
/// How often a tunnel without a resolver is tried again, in case it was only slow.
const RETRY: Duration = Duration::from_secs(10);

static LOOKUPS: Lookups = Lookups::new(PATIENCE, RETRY);

/// Runs `make(interface)`, one system lookup of `name`, through the tunnel that holds the
/// default route: its resolver answers then, as it would the client. 0 leaves the
/// interface to the system. The future's flag says whether a resolver answered at all, if
/// only that the name does not exist.
///
/// A VPN need not come with a resolver. Lookups go to the system's own then, but only until
/// the tunnel's has answered once: after that a slow or failing VPN never sends a name
/// around itself.
pub(super) async fn lookup<T, F>(name: &str, make: impl Fn(u32) -> F) -> T
where
    T: Send + 'static,
    F: Future<Output = (T, bool)> + Send + 'static,
{
    let tunnel = if is_local_name(name) { None } else { default_tunnel() };
    LOOKUPS.run(tunnel, make).await
}

/// Names a tunnel's resolver knows nothing of: multicast DNS asks the local network, and
/// `localhost` is this device.
fn is_local_name(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    name.rsplit('.').next().is_some_and(|label| ["local", "localhost"].iter().any(|l| label.eq_ignore_ascii_case(l)))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Resolver {
    Answers,
    /// Not heard from; last tried then.
    Silent(Instant),
}

struct Lookups {
    patience: Duration,
    retry: Duration,
    /// The tunnel last looked up through.
    known: Mutex<Option<(Tunnel, Resolver)>>,
}

impl Lookups {
    const fn new(patience: Duration, retry: Duration) -> Lookups {
        Lookups { patience, retry, known: Mutex::new(None) }
    }

    async fn run<T, F>(&'static self, tunnel: Option<Tunnel>, make: impl Fn(u32) -> F) -> T
    where
        T: Send + 'static,
        F: Future<Output = (T, bool)> + Send + 'static,
    {
        let Some(tunnel) = tunnel else { return make(0).await.0 };
        match self.resolver(tunnel) {
            Some(Resolver::Answers) => return make(tunnel.index).await.0,
            Some(Resolver::Silent(tried)) => {
                if tried.elapsed() >= self.retry {
                    self.silent(tunnel);
                    drop(self.ask(tunnel, make(tunnel.index)));
                }
                return make(0).await.0;
            }
            None => {}
        }
        let mut asked = self.ask(tunnel, make(tunnel.index));
        if let Ok(Ok((value, true))) = timeout(self.patience, &mut asked).await {
            return value;
        }
        if self.silent(tunnel) {
            return make(0).await.0;
        }
        // Another lookup has been answered meanwhile, so this one is only slow.
        make(tunnel.index).await.0
    }

    /// A task of its own, so that a late answer still counts once the caller has gone on.
    fn ask<T, F>(&'static self, tunnel: Tunnel, lookup: F) -> JoinHandle<(T, bool)>
    where
        T: Send + 'static,
        F: Future<Output = (T, bool)> + Send + 'static,
    {
        tokio::spawn(async move {
            let (value, answered) = lookup.await;
            if answered {
                *self.known() = Some((tunnel, Resolver::Answers));
            }
            (value, answered)
        })
    }

    fn resolver(&self, tunnel: Tunnel) -> Option<Resolver> {
        self.known().filter(|(known, _)| *known == tunnel).map(|(_, resolver)| resolver)
    }

    /// Notes that the tunnel's resolver has not answered; false when it has before.
    fn silent(&self, tunnel: Tunnel) -> bool {
        let mut known = self.known();
        if *known == Some((tunnel, Resolver::Answers)) {
            return false;
        }
        *known = Some((tunnel, Resolver::Silent(Instant::now())));
        true
    }

    fn known(&self) -> MutexGuard<'_, Option<(Tunnel, Resolver)>> {
        self.known.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use tokio::net::{TcpListener, TcpSocket, UdpSocket};

    const TUNNEL: Tunnel = Tunnel { index: 7, address: Some(IpAddr::V4(Ipv4Addr::new(10, 88, 0, 4))) };

    /// A reply as the kernel writes it: destination, gateway, netmask, interface, source.
    fn reply(interface_type: u8, errno: i32) -> Vec<u8> {
        let mut message = request("192.0.2.1".parse().unwrap(), 42, 9);
        message[INDEX..INDEX + 2].copy_from_slice(&7u16.to_ne_bytes());
        message[ADDRESSES..ADDRESSES + 4].copy_from_slice(&0x37i32.to_ne_bytes());
        message[ERRNO..ERRNO + 4].copy_from_slice(&errno.to_ne_bytes());
        message.extend_from_slice(&[16, AF_INET, 0, 0, 10, 88, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
        // An empty netmask takes four bytes, and one of five bytes eight.
        message.extend_from_slice(&[5, AF_INET, 0, 0, 255, 0, 0, 0]);
        message.extend_from_slice(&[20, AF_LINK, 7, 0, interface_type, 5, 0, 0]);
        message.extend_from_slice(b"utun7\0\0\0\0\0\0\0");
        message.extend_from_slice(&[16, AF_INET, 0, 0, 10, 88, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0]);
        message
    }

    #[test]
    fn a_reply_names_the_interface_its_type_and_the_source() {
        let message = reply(IFT_OTHER, 0);
        assert!(is_reply(&message, 42, 9));
        assert!(!is_reply(&message, 42, 8) && !is_reply(&message, 41, 9) && !is_reply(&message[..80], 42, 9));
        assert_eq!(parse(&message), Some(Route { index: 7, interface_type: IFT_OTHER, source: TUNNEL.address }));
        assert_eq!(parse(&reply(IFT_OTHER, 3)), None);
        assert_eq!(parse(&message[..message.len() - 30]), None);
    }

    #[test]
    fn the_kernel_answers_and_loopback_is_no_tunnel() {
        for address in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            let address: IpAddr = address.parse().unwrap();
            let route = route_to(address.to_canonical()).unwrap();
            assert_eq!(route.interface_type, 0x18, "{address}");
            assert_eq!(route.source, Some(address.to_canonical()));
            assert_eq!(tunnel_to(address), None);
        }
        assert_eq!(tunnel_to("fe80::1".parse().unwrap()), None);
        assert_eq!(tunnel_to("224.0.0.251".parse().unwrap()), None);
    }

    #[tokio::test]
    async fn a_bound_socket_uses_that_interface_only() {
        let loopback = route_to("127.0.0.1".parse().unwrap()).unwrap().index;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let socket = TcpSocket::new_v4().unwrap();
        bind(&socket, false, loopback).unwrap();
        socket.connect(address).await.unwrap();
        // No such interface.
        assert!(bind(&TcpSocket::new_v4().unwrap(), false, 60_000).is_err());

        // A dual-stack socket's binding holds for mapped IPv4 addresses, and can be undone.
        let far = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let near = UdpSocket::bind("[::]:0").await.unwrap();
        let mapped: SocketAddr = format!("[::ffff:127.0.0.1]:{}", far.local_addr().unwrap().port()).parse().unwrap();
        let mut buffer = [0u8; 8];
        for interface in [loopback, 0] {
            bind(&near, true, interface).unwrap();
            near.send_to(b"ping", mapped).await.unwrap();
            let (length, from) = timeout(Duration::from_secs(5), far.recv_from(&mut buffer)).await.unwrap().unwrap();
            assert_eq!(&buffer[..length], b"ping");
            far.send_to(b"pong", from).await.unwrap();
            let (length, _) = timeout(Duration::from_secs(5), near.recv_from(&mut buffer)).await.unwrap().unwrap();
            assert_eq!(&buffer[..length], b"pong");
        }
    }

    // MARK: Lookups

    /// How a tunnel's resolver behaves; the system's own answers at once.
    #[derive(Clone, Copy)]
    enum Tunneled {
        Answers,
        Never,
        After(Duration),
    }

    /// Which interfaces were asked, in order.
    type Asked = Arc<Mutex<Vec<u32>>>;

    fn make(asked: &Asked, tunneled: Tunneled) -> impl Fn(u32) -> std::pin::Pin<Box<dyn Future<Output = (u32, bool)> + Send>> {
        let asked = asked.clone();
        move |interface| {
            asked.lock().unwrap().push(interface);
            Box::pin(async move {
                match tunneled {
                    Tunneled::Never if interface != 0 => std::future::pending().await,
                    Tunneled::After(delay) if interface != 0 => tokio::time::sleep(delay).await,
                    _ => {}
                }
                (interface, true)
            })
        }
    }

    fn lookups(patience: u64, retry: u64) -> &'static Lookups {
        Box::leak(Box::new(Lookups::new(Duration::from_millis(patience), Duration::from_millis(retry))))
    }

    fn taken(asked: &Asked) -> Vec<u32> {
        std::mem::take(&mut asked.lock().unwrap())
    }

    #[tokio::test]
    async fn lookups_go_through_the_tunnel_that_holds_the_default_route() {
        let (lookups, asked) = (lookups(5_000, 10_000), Asked::default());
        assert_eq!(lookups.run(None, make(&asked, Tunneled::Answers)).await, 0);
        assert_eq!(lookups.run(Some(TUNNEL), make(&asked, Tunneled::Answers)).await, 7);
        assert_eq!(lookups.run(Some(TUNNEL), make(&asked, Tunneled::Answers)).await, 7);
        assert_eq!(taken(&asked), [0, 7, 7]);
    }

    #[tokio::test]
    async fn a_tunnel_without_a_resolver_costs_one_wait() {
        let (lookups, asked) = (lookups(20, 60_000), Asked::default());
        assert_eq!(lookups.run(Some(TUNNEL), make(&asked, Tunneled::Never)).await, 0);
        assert_eq!(lookups.run(Some(TUNNEL), make(&asked, Tunneled::Never)).await, 0);
        assert_eq!(taken(&asked), [7, 0, 0]);
        // Another VPN at the same index starts afresh.
        let other = Tunnel { address: None, ..TUNNEL };
        assert_eq!(lookups.run(Some(other), make(&asked, Tunneled::Answers)).await, 7);
    }

    #[tokio::test]
    async fn a_resolver_that_was_only_slow_is_used_from_its_first_answer_on() {
        let (lookups, asked) = (lookups(20, 60_000), Asked::default());
        assert_eq!(lookups.run(Some(TUNNEL), make(&asked, Tunneled::After(Duration::from_millis(100)))).await, 0);
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(lookups.run(Some(TUNNEL), make(&asked, Tunneled::Answers)).await, 7);
        assert_eq!(taken(&asked), [7, 0, 7]);
    }

    #[tokio::test]
    async fn a_silent_tunnel_is_tried_again_without_waiting_for_it() {
        let (lookups, asked) = (lookups(20, 0), Asked::default());
        assert_eq!(lookups.run(Some(TUNNEL), make(&asked, Tunneled::Never)).await, 0);
        assert_eq!(lookups.run(Some(TUNNEL), make(&asked, Tunneled::Answers)).await, 0);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(lookups.run(Some(TUNNEL), make(&asked, Tunneled::Answers)).await, 7);
        assert_eq!(taken(&asked), [7, 0, 7, 0, 7]);
    }

    /// Once the tunnel's resolver has answered, a name never goes around the VPN.
    #[tokio::test]
    async fn a_resolver_that_stops_answering_is_not_replaced() {
        let (lookups, asked) = (lookups(20, 0), Asked::default());
        assert_eq!(lookups.run(Some(TUNNEL), make(&asked, Tunneled::Answers)).await, 7);
        let stalled = lookups.run(Some(TUNNEL), make(&asked, Tunneled::Never));
        assert!(timeout(Duration::from_millis(200), stalled).await.is_err());
        assert_eq!(taken(&asked), [7, 7]);
    }

    #[test]
    fn local_names_are_not_asked_of_a_tunnel() {
        assert!(is_local_name("printer.local") && is_local_name("Printer.LOCAL."));
        assert!(is_local_name("localhost") && is_local_name("app.localhost."));
        assert!(!is_local_name("local.example.com") && !is_local_name("notlocal"));
    }
}
