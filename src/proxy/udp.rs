//! UDP flows. Each is one socket of the app: its datagrams are forwarded through one
//! unconnected socket of the proxy's, to whatever far end each names, and what comes back
//! is handed to the app as sent by the far end it came from. A socket connected to a name
//! sends to the unspecified address, keeping only the port: its datagrams go to the flow's
//! name. Link-local addresses arrive without their zone: they are reached through the
//! flow's interface. While connections are
//! decrypted, a flow whose first datagram is a QUIC Initial is closed instead, so that the
//! app falls back to TCP, where its requests can be decrypted. A flow whose first datagram
//! goes to a resolver address of the configuration is answered here ([`dns`]).

use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::{c_char, CString};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Instant, SystemTime};

use tokio::net::UdpSocket;

use crate::proxy::attribution;
use crate::proxy::budget::Held;
use crate::proxy::capture::{Action, Assembler, Flag, OpenConnection};
use crate::proxy::dns;
use crate::proxy::flow;
use crate::proxy::host::{Close, Datagram, Level};
use crate::proxy::route;
use crate::proxy::upstream;
use crate::proxy::{Ctx, UdpDestination};

/// At most this many datagrams, and about this many bytes, go to the host in one write.
const BATCH_DATAGRAMS: usize = 32;
const BATCH_BYTES: usize = 64 * 1024;
/// The largest UDP payload.
const MAX_DATAGRAM: usize = 65_535;
/// Far ends a flow keeps apart, for its records and for naming replies.
const MAX_PEERS: usize = 32;
/// A client's Initial datagrams are padded to at least this size (RFC 9000 14.1).
const QUIC_INITIAL_MINIMUM: usize = 1200;
const QUIC_V1: u32 = 0x0000_0001;
const QUIC_V2: u32 = 0x6b33_43cf;

thread_local! {
    /// One receive buffer per worker thread rather than one per flow: an app can keep
    /// dozens of UDP sockets open, a resolver one per query.
    static RECEIVE: RefCell<Vec<u8>> = RefCell::new(vec![0; MAX_DATAGRAM]);
}

extern "C" {
    fn if_nametoindex(name: *const c_char) -> u32;
}

pub(crate) async fn serve(ctx: Arc<Ctx>, destination: UdpDestination) {
    let id = destination.id;
    let started_at = SystemTime::now();
    ctx.log(Level::Debug, &format!("flow #{id} udp app={}", destination.app));
    // The first read whose datagrams were not all dropped decides.
    let first = loop {
        match flow::read_datagrams(&ctx.shared, id).await {
            Ok(Some(datagrams)) if datagrams.is_empty() => continue,
            Ok(Some(datagrams)) => break datagrams,
            Ok(None) => return close(&ctx, id, Close::Normal),
            Err(e) => {
                ctx.log(Level::Debug, &format!("flow #{id} read failed: {e}"));
                return close(&ctx, id, Close::Error);
            }
        }
    };
    if dns::is_resolver(&ctx, &destination, &first[0].0.host, first[0].0.port) {
        return dns::serve(&ctx, &destination, first).await;
    }
    if ctx.decrypts().is_some() && is_quic_initial(&first[0].0.data) {
        let (host, port) = (destination.host.clone().unwrap_or_else(|| first[0].0.host.clone()), first[0].0.port);
        return close_quic(&ctx, &destination, &host, port, started_at);
    }
    forward(&ctx, &destination, first, started_at).await;
}

/// A QUIC long-header Initial packet of version 1 (RFC 9000 17.2.2) or 2 (RFC 9369 3.2),
/// in a datagram padded as a client's must be.
pub(crate) fn is_quic_initial(data: &[u8]) -> bool {
    if data.len() < QUIC_INITIAL_MINIMUM || data[0] & 0x80 == 0 {
        return false;
    }
    let version = u32::from_be_bytes([data[1], data[2], data[3], data[4]]);
    let packet_type = (data[0] >> 4) & 0x03;
    match version {
        QUIC_V1 => packet_type == 0,
        QUIC_V2 => packet_type == 1,
        _ => false,
    }
}

pub(super) fn close(ctx: &Ctx, id: u64, how: Close) {
    ctx.shared.close_flow(id, how);
    ctx.log(Level::Debug, &format!("flow #{id} closed"));
}

/// Closes the flow and records it, once per host in a capture session.
fn close_quic(ctx: &Ctx, destination: &UdpDestination, host: &str, port: u16, started_at: SystemTime) {
    let id = destination.id;
    ctx.shared.stats().quic_closed += 1;
    ctx.log(Level::Debug, &format!("flow #{id} {host}:{port} QUIC closed"));
    if let Some(capture) = ctx.capture_for_record() {
        if capture.note_once(&format!("quic {host}")) {
            let assembler = assembler(destination, host, port, "quic");
            let record = assembler.connection_record(Flag::Quic, started_at, SystemTime::now());
            capture.offer(Action::Record(Box::new(record)));
        }
    }
    close(ctx, id, Close::Error);
}

fn assembler(destination: &UdpDestination, host: &str, port: u16, protocol: &str) -> Assembler {
    let mut assembler = Assembler::new(destination.id, host.to_string());
    assembler.app = destination.app.clone();
    assembler.scheme = "udp";
    assembler.port = port;
    assembler.protocol = protocol.into();
    assembler
}

// MARK: - Forwarding

/// The far ends a flow has talked to.
struct Peers {
    /// When the flow opened.
    started_at: SystemTime,
    /// Where datagrams to a name go, resolved once.
    resolved: HashMap<(String, u16), SocketAddr>,
    /// How each far end is known, by address.
    names: HashMap<(IpAddr, u16), Name>,
    /// In the order first seen.
    recorded: Vec<Recorded>,
    /// The tunnel each address is reached through, 0 for none: asked of the routing table
    /// once per address, and again after a send to it failed.
    tunnels: HashMap<IpAddr, u32>,
    /// The interface the socket is bound to, 0 for none.
    bound: u32,
}

/// A far end as the app named it, which replies carry, and as records show it: the flow's
/// name where the app sent to the unspecified address.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Name {
    app: String,
    shown: String,
    port: u16,
}

struct Recorded {
    host: String,
    port: u16,
    /// None when the capture session has a record of this far end already.
    connection: Option<OpenConnection>,
}

impl Peers {
    fn new(started_at: SystemTime) -> Peers {
        Peers {
            started_at,
            resolved: HashMap::new(),
            names: HashMap::new(),
            recorded: Vec::new(),
            tunnels: HashMap::new(),
            bound: 0,
        }
    }

    /// The far end's record, begun with its first datagram; None when it has none.
    fn record(&mut self, ctx: &Ctx, destination: &UdpDestination, name: &Name) -> Option<&mut OpenConnection> {
        let known = self.recorded.iter().position(|r| r.host == name.shown && r.port == name.port);
        let index = known.unwrap_or(self.recorded.len());
        if known.is_none() {
            if index >= MAX_PEERS {
                return None;
            }
            let connection = open_record(ctx, destination, name, index, self.started_at);
            self.recorded.push(Recorded { host: name.shown.clone(), port: name.port, connection });
        }
        self.recorded[index].connection.as_mut()
    }

    /// Remembers what `address` is called, so that replies from it are handed over under the
    /// app's name for it.
    fn name(&mut self, address: SocketAddr, name: &Name) {
        if self.names.len() < MAX_PEERS {
            self.names.entry((address.ip(), address.port())).or_insert_with(|| name.clone());
        }
    }

    fn named(&self, from: SocketAddr) -> Name {
        match self.names.get(&(from.ip(), from.port())) {
            Some(name) => name.clone(),
            None => Name { app: from.ip().to_string(), shown: from.ip().to_string(), port: from.port() },
        }
    }
}

fn locked(peers: &Mutex<Peers>) -> MutexGuard<'_, Peers> {
    peers.lock().unwrap_or_else(|e| e.into_inner())
}

async fn forward(ctx: &Ctx, destination: &UdpDestination, first: Vec<(Datagram, Held)>, started_at: SystemTime) {
    let id = destination.id;
    let socket = match bind().await {
        Ok(socket) => socket,
        Err(e) => {
            ctx.log(Level::Error, &format!("flow #{id} UDP socket failed: {e}"));
            return close(ctx, id, Close::Error);
        }
    };
    // A socket has one name for all its far ends, and nearly every flow has only the first.
    let host = far_end(&first[0].0.host, destination.host.as_deref());
    if let Err(e) = attribution::mark(&socket, host) {
        ctx.log(Level::Debug, &format!("flow #{id} socket to {host} not marked as the user's: {e}"));
    }
    if let Some(slot) = ctx.shared.flows().get_mut(&id) {
        if slot.host.is_empty() {
            slot.host = first[0].0.host.clone();
        }
        slot.port = first[0].0.port;
    }
    let peers = Mutex::new(Peers::new(started_at));
    let how = tokio::select! {
        result = upload(ctx, destination, &socket, &peers, first) => match result {
            Ok(()) => Close::Normal,
            Err(e) => {
                ctx.log(Level::Debug, &format!("flow #{id} read failed: {e}"));
                Close::Error
            }
        },
        result = download(ctx, destination, &socket, &peers) => {
            if let Err(e) = result {
                ctx.log(Level::Debug, &format!("flow #{id} delivery failed: {e}"));
            }
            Close::Error
        },
        () = idle(ctx, id) => {
            ctx.log(Level::Debug, &format!("flow #{id} idle"));
            Close::Normal
        },
    };
    // Completes the records.
    drop(peers);
    close(ctx, id, how);
}

/// A socket for both address families where the system allows it, IPv4 addresses going
/// out mapped; else an IPv4 one.
async fn bind() -> io::Result<UdpSocket> {
    match UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).await {
        Ok(socket) => Ok(socket),
        Err(_) => UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await,
    }
}

/// App to far end, until the app closes its socket.
async fn upload(
    ctx: &Ctx,
    destination: &UdpDestination,
    socket: &UdpSocket,
    peers: &Mutex<Peers>,
    first: Vec<(Datagram, Held)>,
) -> io::Result<()> {
    let id = destination.id;
    let mut next = Some(first);
    loop {
        let datagrams = match next.take() {
            Some(datagrams) => datagrams,
            None => match flow::read_datagrams(&ctx.shared, id).await? {
                Some(datagrams) => datagrams,
                None => return Ok(()),
            },
        };
        for (datagram, held) in datagrams {
            send(ctx, destination, socket, peers, &datagram).await;
            drop(held);
        }
    }
}

async fn send(ctx: &Ctx, destination: &UdpDestination, socket: &UdpSocket, peers: &Mutex<Peers>, datagram: &Datagram) {
    let id = destination.id;
    let name = Name {
        app: datagram.host.clone(),
        shown: far_end(&datagram.host, destination.host.as_deref()).to_string(),
        port: datagram.port,
    };
    let Some(target) = target(ctx, destination, peers, &name).await else {
        ctx.shared.stats().datagrams_dropped += 1;
        return;
    };
    let to = match (target, socket.local_addr()) {
        (SocketAddr::V4(v4), Ok(SocketAddr::V6(_))) => SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port()),
        _ => target,
    };
    let sent = match follow_route(socket, peers, target.ip(), to.is_ipv6()) {
        Ok(()) => socket.send_to(&datagram.data, to).await,
        Err(e) => Err(e),
    };
    match sent {
        Ok(_) => {
            let length = datagram.data.len();
            {
                let mut stats = ctx.shared.stats();
                stats.datagrams_up += 1;
                stats.bytes_up += length as u64;
            }
            ctx.shared.count(id, length, 0);
            if let Some(connection) = locked(peers).record(ctx, destination, &name) {
                connection.up += length as u64;
            }
        }
        Err(e) => {
            locked(peers).tunnels.remove(&target.ip());
            ctx.shared.stats().datagrams_dropped += 1;
            ctx.log(Level::Debug, &format!("flow #{id} send to {}:{} failed: {e}", datagram.host, datagram.port));
        }
    }
}

/// Binds the socket to the tunnel that leads to `address`, or to no interface. A flow's far
/// ends are nearly always reached the same way, so this seldom changes anything.
fn follow_route(socket: &UdpSocket, peers: &Mutex<Peers>, address: IpAddr, v6: bool) -> io::Result<()> {
    let mut peers = locked(peers);
    let interface = match peers.tunnels.get(&address) {
        Some(interface) => *interface,
        None => {
            let interface = route::tunnel_to(address).map_or(0, |tunnel| tunnel.index);
            if peers.tunnels.len() < MAX_PEERS {
                peers.tunnels.insert(address, interface);
            }
            interface
        }
    };
    if peers.bound != interface {
        route::bind(socket, v6, interface)?;
        peers.bound = interface;
    }
    Ok(())
}

/// The host a datagram goes to: the one it names, or the flow's name when it names the
/// unspecified address, as a socket connected to a name does.
pub(super) fn far_end<'a>(host: &'a str, flow_name: Option<&'a str>) -> &'a str {
    let unspecified = host.is_empty() || literal(host, 0, 0).is_some_and(|address| address.ip().is_unspecified());
    match flow_name {
        Some(name) if unspecified && !name.is_empty() => name,
        _ => host,
    }
}

/// Where a datagram to `name` goes: the address it names, or what the name resolves to,
/// looked up once per flow.
async fn target(ctx: &Ctx, destination: &UdpDestination, peers: &Mutex<Peers>, name: &Name) -> Option<SocketAddr> {
    let id = destination.id;
    let (host, port) = (name.shown.as_str(), name.port);
    if let Some(address) = literal(host, port, zone(destination)) {
        locked(peers).name(address, name);
        return Some(address);
    }
    let key = (host.to_string(), port);
    if let Some(address) = locked(peers).resolved.get(&key) {
        return Some(*address);
    }
    let address = match upstream::resolve(host, port).await {
        Ok(addresses) => addresses.into_iter().next()?,
        Err(e) => {
            ctx.log(Level::Debug, &format!("flow #{id} {host} not resolved: {e}"));
            return None;
        }
    };
    let mut peers = locked(peers);
    if peers.resolved.len() < MAX_PEERS {
        peers.resolved.insert(key, address);
    }
    peers.name(address, name);
    Some(address)
}

/// An address, bracketed or not, an IPv6 one with its zone (`fe80::1%en0`) too. A
/// link-local address without a zone gets `default_zone`, an interface index.
pub(super) fn literal(host: &str, port: u16, default_zone: u32) -> Option<SocketAddr> {
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V6(ip)) if is_link_local(&ip) => return Some(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, default_zone))),
        Ok(ip) => return Some(SocketAddr::new(ip, port)),
        Err(_) => {}
    }
    let (address, zone) = host.split_once('%')?;
    let ip: Ipv6Addr = address.parse().ok()?;
    let scope = match zone.parse::<u32>() {
        Ok(index) => index,
        Err(_) => interface_index(zone)?,
    };
    Some(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, scope)))
}

/// fe80::/10.
fn is_link_local(ip: &Ipv6Addr) -> bool {
    ip.segments()[0] & 0xffc0 == 0xfe80
}

/// The index of the flow's interface, or 0 when it has none or the system does not know it.
fn zone(destination: &UdpDestination) -> u32 {
    destination.interface.as_deref().and_then(interface_index).unwrap_or(0)
}

fn interface_index(name: &str) -> Option<u32> {
    let name = CString::new(name).ok()?;
    let index = unsafe { if_nametoindex(name.as_ptr()) };
    (index != 0).then_some(index)
}

/// An IPv4 address the dual-stack socket reported mapped, as the IPv4 address it is.
fn unmapped(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => address,
        },
        v4 => v4,
    }
}

/// Far end to app. Fails only when the host cannot deliver, which means the flow is gone.
async fn download(ctx: &Ctx, destination: &UdpDestination, socket: &UdpSocket, peers: &Mutex<Peers>) -> io::Result<()> {
    let id = destination.id;
    loop {
        socket.readable().await?;
        let mut batch = Vec::new();
        let mut held = Vec::new();
        let mut bytes = 0;
        while batch.len() < BATCH_DATAGRAMS && bytes < BATCH_BYTES {
            let (data, from) = match receive(socket) {
                Ok(received) => received,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => {
                    // ICMP errors an earlier send caused: the socket goes on.
                    ctx.log(Level::Debug, &format!("flow #{id} receive failed: {e}"));
                    continue;
                }
            };
            let Some(charge) = ctx.shared.budget.try_charge(data.capacity()) else {
                ctx.shared.stats().datagrams_dropped += 1;
                continue;
            };
            let name = {
                let mut peers = locked(peers);
                let name = peers.named(unmapped(from));
                if let Some(connection) = peers.record(ctx, destination, &name) {
                    connection.down += data.len() as u64;
                }
                name
            };
            bytes += data.len();
            batch.push(Datagram { data, host: name.app, port: name.port });
            held.push(charge);
        }
        if batch.is_empty() {
            continue;
        }
        {
            let mut stats = ctx.shared.stats();
            stats.datagrams_down += batch.len() as u64;
            stats.bytes_down += bytes as u64;
        }
        ctx.shared.count(id, 0, bytes);
        flow::write_datagrams(&ctx.shared, id, &batch).await?;
        drop(held);
    }
}

fn receive(socket: &UdpSocket) -> io::Result<(Vec<u8>, SocketAddr)> {
    RECEIVE.with(|buffer| {
        let mut buffer = buffer.borrow_mut();
        let (length, from) = socket.try_recv_from(&mut buffer)?;
        Ok((buffer[..length].to_vec(), from))
    })
}

/// Returns once the flow has carried nothing either way for `Ctx::udp_idle`, or is gone.
pub(super) async fn idle(ctx: &Ctx, id: u64) {
    loop {
        let Some(last) = ctx.shared.flows().get(&id).map(|slot| slot.last_active) else { return };
        let deadline = last + ctx.udp_idle;
        if Instant::now() >= deadline {
            return;
        }
        tokio::time::sleep_until(deadline.into()).await;
    }
}

/// The record of one of the flow's far ends, once per far end in a capture session.
fn open_record(
    ctx: &Ctx,
    destination: &UdpDestination,
    name: &Name,
    index: usize,
    started_at: SystemTime,
) -> Option<OpenConnection> {
    let capture = ctx.capture_for_record()?;
    let assembler = assembler(destination, &name.shown, name.port, "udp");
    let mut record = assembler.connection_record(Flag::Udp, started_at, SystemTime::now());
    record.id = format!("{}-udp-{index}", destination.id);
    capture.open_connection(format!("udp {}:{}", name.shown, name.port), record)
}
