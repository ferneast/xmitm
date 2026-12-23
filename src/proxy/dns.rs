//! Queries to the resolver addresses the host names (`dnsServers`): a host can give its
//! apps DNS servers that exist nowhere, so that the system sends their lookups through the
//! proxy, where each is answered by asking the system resolver the same question from this
//! process, which those servers do not apply to. The answer carries the records the
//! resolver returned, CNAME chain included, with their remaining TTLs, 30 s at most.
//!
//! Answers that do not fit the query's UDP size lose their last records rather than set
//! TC: the client would retry over TCP to the same address, which nothing answers, and
//! fewer addresses serve it as well.

use std::ffi::{c_char, c_void, CStr, CString};
use std::io;
use std::net::IpAddr;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::unix::AsyncFd;
use tokio::io::Interest;
use tokio::sync::{mpsc, Semaphore};
use tokio::time::Instant;

use crate::proxy::budget::Held;
use crate::proxy::flow;
use crate::proxy::host::{Close, Datagram, Level};
use crate::proxy::route;
use crate::proxy::udp;
use crate::proxy::upstream::{self, DNSServiceProcessResult, DNSServiceRef, DNSServiceRefDeallocate, DNSServiceRefSockFD, ServiceFd};
use crate::proxy::{Ctx, UdpDestination};

pub(crate) const PORT: u16 = 53;
/// How long one lookup may take. The client asks again on its own before then.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
/// Lookups one flow may have in flight; queries beyond are dropped.
const MAX_IN_FLIGHT: usize = 16;
/// Records one answer keeps.
const MAX_RECORDS: usize = 64;
/// The longest a client may keep an answer, in seconds. The system drops what a client has
/// cached when a VPN comes or goes, but not what came from the host's made-up servers,
/// which stay the same: those answers have to run out by themselves.
const MAX_TTL: u32 = 30;
/// The UDP payload this side accepts, sent back to a client that offers EDNS.
const EDNS_PAYLOAD: u16 = 4096;
const CLASSIC_PAYLOAD: usize = 512;

const TYPE_CNAME: u16 = 5;
const TYPE_OPT: u16 = 41;
const TYPE_ANY: u16 = 255;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rcode {
    NoError = 0,
    FormErr = 1,
    ServFail = 2,
    NxDomain = 3,
    NotImp = 4,
}

/// Whether datagrams to `host` (as the app named it) and `port` are queries for a resolver
/// address of the configuration.
pub(crate) fn is_resolver(ctx: &Ctx, destination: &UdpDestination, host: &str, port: u16) -> bool {
    port == PORT && is_listed(&ctx.settings.dns_servers, udp::far_end(host, destination.host.as_deref()))
}

fn is_listed(servers: &[IpAddr], host: &str) -> bool {
    !servers.is_empty()
        && udp::literal(host, 0, 0).is_some_and(|address| servers.contains(&address.ip().to_canonical()))
}

// MARK: - The flow

struct Reply {
    datagram: Datagram,
    failed: bool,
}

pub(crate) async fn serve(ctx: &Ctx, destination: &UdpDestination, first: Vec<(Datagram, Held)>) {
    let id = destination.id;
    if let Some(slot) = ctx.shared.flows().get_mut(&id) {
        if slot.host.is_empty() {
            slot.host = first[0].0.host.clone();
        }
        slot.port = PORT;
    }
    let (replies, mut answered) = mpsc::channel(MAX_IN_FLIGHT);
    let how = tokio::select! {
        result = ask(ctx, destination, first, replies) => match result {
            Ok(()) => Close::Normal,
            Err(e) => {
                ctx.log(Level::Debug, &format!("flow #{id} read failed: {e}"));
                Close::Error
            }
        },
        result = deliver(ctx, id, &mut answered) => {
            if let Err(e) = result {
                ctx.log(Level::Debug, &format!("flow #{id} delivery failed: {e}"));
            }
            Close::Error
        },
        () = udp::idle(ctx, id) => Close::Normal,
    };
    udp::close(ctx, id, how);
}

/// Reads queries until the app closes its socket, starting a lookup for each.
async fn ask(
    ctx: &Ctx,
    destination: &UdpDestination,
    first: Vec<(Datagram, Held)>,
    replies: mpsc::Sender<Reply>,
) -> io::Result<()> {
    let in_flight = Arc::new(Semaphore::new(MAX_IN_FLIGHT));
    let mut next = Some(first);
    loop {
        let datagrams = match next.take() {
            Some(datagrams) => datagrams,
            None => match flow::read_datagrams(&ctx.shared, destination.id).await? {
                Some(datagrams) => datagrams,
                None => return Ok(()),
            },
        };
        for (datagram, held) in datagrams {
            start(ctx, destination, datagram, &replies, &in_flight);
            drop(held);
        }
    }
}

fn start(ctx: &Ctx, destination: &UdpDestination, datagram: Datagram, replies: &mpsc::Sender<Reply>, in_flight: &Arc<Semaphore>) {
    let id = destination.id;
    ctx.shared.count(id, datagram.data.len(), 0);
    if !is_resolver(ctx, destination, &datagram.host, datagram.port) {
        ctx.shared.stats().datagrams_dropped += 1;
        return;
    }
    let query = match parse(&datagram.data) {
        Parsed::Query(query) => query,
        Parsed::Refused(data) => {
            let datagram = Datagram { data, host: datagram.host, port: datagram.port };
            let _ = replies.try_send(Reply { datagram, failed: false });
            return;
        }
        Parsed::Dropped => {
            ctx.shared.stats().datagrams_dropped += 1;
            return;
        }
    };
    ctx.shared.stats().dns_queries += 1;
    let Ok(permit) = in_flight.clone().try_acquire_owned() else {
        ctx.shared.stats().datagrams_dropped += 1;
        return;
    };
    ctx.log(Level::Debug, &format!("flow #{id} dns {} type {}", query.name, query.qtype));
    let replies = replies.clone();
    tokio::spawn(async move {
        let (name, qtype, qclass) = (query.name.clone(), query.qtype, query.qclass);
        let answer = lookup(&name, qtype, qclass, LOOKUP_TIMEOUT).await;
        let data = response(&query, &answer);
        let datagram = Datagram { data, host: datagram.host, port: datagram.port };
        let _ = replies.send(Reply { datagram, failed: answer.rcode == Rcode::ServFail }).await;
        drop(permit);
    });
}

/// Hands answers to the app, one at a time: a flow takes one write at once. Fails only when
/// the host cannot deliver, which means the flow is gone.
async fn deliver(ctx: &Ctx, id: u64, replies: &mut mpsc::Receiver<Reply>) -> io::Result<()> {
    while let Some(reply) = replies.recv().await {
        let length = reply.datagram.data.len();
        let Some(held) = ctx.shared.budget.try_charge(length) else {
            ctx.shared.stats().datagrams_dropped += 1;
            continue;
        };
        if reply.failed {
            ctx.shared.stats().dns_failures += 1;
        }
        ctx.shared.count(id, 0, length);
        flow::write_datagrams(&ctx.shared, id, std::slice::from_ref(&reply.datagram)).await?;
        drop(held);
    }
    Ok(())
}

// MARK: - Messages

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Query {
    id: u16,
    flags: u16,
    /// The question section as received: name, type and class.
    question: Vec<u8>,
    /// The name in presentation form, as the system resolver takes it.
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    /// The UDP payload size an EDNS OPT record offers, if the query has one.
    payload: Option<u16>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Parsed {
    Query(Query),
    /// A message this side does not answer by lookup, and its reply.
    Refused(Vec<u8>),
    /// Not a query.
    Dropped,
}

pub(crate) fn parse(data: &[u8]) -> Parsed {
    if data.len() < 12 {
        return Parsed::Dropped;
    }
    let id = u16::from_be_bytes([data[0], data[1]]);
    let flags = u16::from_be_bytes([data[2], data[3]]);
    if flags & 0x8000 != 0 {
        return Parsed::Dropped;
    }
    let count = |at: usize| u16::from_be_bytes([data[at], data[at + 1]]);
    let (questions, answers, authorities, additionals) = (count(4), count(6), count(8), count(10));
    if (flags >> 11) & 0x0f != 0 {
        return Parsed::Refused(header_only(id, flags, Rcode::NotImp));
    }
    if questions != 1 {
        return Parsed::Refused(header_only(id, flags, Rcode::FormErr));
    }
    let Some((labels, end)) = read_name(data, 12) else {
        return Parsed::Refused(header_only(id, flags, Rcode::FormErr));
    };
    if end + 4 > data.len() {
        return Parsed::Refused(header_only(id, flags, Rcode::FormErr));
    }
    let qtype = u16::from_be_bytes([data[end], data[end + 1]]);
    let qclass = u16::from_be_bytes([data[end + 2], data[end + 3]]);
    let payload = if answers == 0 && authorities == 0 { opt_payload(data, end + 4, additionals) } else { None };
    Parsed::Query(Query {
        id,
        flags,
        question: data[12..end + 4].to_vec(),
        name: presentation(&labels),
        qtype,
        qclass,
        payload,
    })
}

/// The labels of an uncompressed name at `at`, and where it ends.
fn read_name(data: &[u8], mut at: usize) -> Option<(Vec<Vec<u8>>, usize)> {
    let mut labels = Vec::new();
    let mut length = 1;
    loop {
        let size = *data.get(at)? as usize;
        if size == 0 {
            return Some((labels, at + 1));
        }
        if size > 63 {
            return None;
        }
        length += size + 1;
        if length > 255 {
            return None;
        }
        labels.push(data.get(at + 1..at + 1 + size)?.to_vec());
        at += 1 + size;
    }
}

/// The payload size of an OPT record among the additional records at `at`.
fn opt_payload(data: &[u8], mut at: usize, records: u16) -> Option<u16> {
    for _ in 0..records {
        at = skip_name(data, at)?;
        let fixed = data.get(at..at + 10)?;
        let rrtype = u16::from_be_bytes([fixed[0], fixed[1]]);
        let class = u16::from_be_bytes([fixed[2], fixed[3]]);
        let length = u16::from_be_bytes([fixed[8], fixed[9]]) as usize;
        if rrtype == TYPE_OPT {
            return Some(class);
        }
        at += 10 + length;
    }
    None
}

fn skip_name(data: &[u8], mut at: usize) -> Option<usize> {
    loop {
        let size = *data.get(at)? as usize;
        match size {
            0 => return Some(at + 1),
            _ if size & 0xc0 == 0xc0 => return Some(at + 2),
            _ if size > 63 => return None,
            _ => at += 1 + size,
        }
    }
}

fn header_only(id: u16, flags: u16, rcode: Rcode) -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&reply_flags(flags, rcode).to_be_bytes());
    out.extend_from_slice(&[0; 8]);
    out
}

/// QR and RA set; opcode, RD and CD as the query had them.
fn reply_flags(query: u16, rcode: Rcode) -> u16 {
    0x8000 | (query & 0x7900) | 0x0080 | (query & 0x0010) | rcode as u16
}

/// A name in presentation form: dots between labels, a dot at the end, and dots,
/// backslashes and bytes that are not printable escaped.
fn presentation(labels: &[Vec<u8>]) -> String {
    if labels.is_empty() {
        return ".".into();
    }
    let mut out = String::new();
    for label in labels {
        for &byte in label {
            match byte {
                b'.' | b'\\' => {
                    out.push('\\');
                    out.push(byte as char);
                }
                0x21..=0x7e => out.push(byte as char),
                _ => out.push_str(&format!("\\{byte:03}")),
            }
        }
        out.push('.');
    }
    out
}

/// A name in presentation form, as the resolver reports it, in wire form.
fn wire(name: &str) -> Option<Vec<u8>> {
    if name.is_empty() || name == "." {
        return Some(vec![0]);
    }
    let bytes = name.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() + 2);
    let mut label = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'\\' => {
                let digits = bytes.get(at + 1..at + 4).filter(|d| d.iter().all(u8::is_ascii_digit));
                match digits {
                    Some(d) => {
                        let value = (d[0] - b'0') as u32 * 100 + (d[1] - b'0') as u32 * 10 + (d[2] - b'0') as u32;
                        label.push(u8::try_from(value).ok()?);
                        at += 4;
                    }
                    None => {
                        label.push(*bytes.get(at + 1)?);
                        at += 2;
                    }
                }
            }
            b'.' => {
                close_label(&mut out, &mut label)?;
                at += 1;
            }
            byte => {
                label.push(byte);
                at += 1;
            }
        }
    }
    if !label.is_empty() {
        close_label(&mut out, &mut label)?;
    }
    out.push(0);
    (out.len() <= 255).then_some(out)
}

fn close_label(out: &mut Vec<u8>, label: &mut Vec<u8>) -> Option<()> {
    if label.is_empty() || label.len() > 63 {
        return None;
    }
    out.push(label.len() as u8);
    out.append(label);
    Some(())
}

// MARK: - Answers

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Record {
    /// The owner name, in wire form.
    pub name: Vec<u8>,
    pub rrtype: u16,
    pub rrclass: u16,
    pub ttl: u32,
    pub rdata: Vec<u8>,
}

impl Record {
    fn same(&self, other: &Record) -> bool {
        self.rrtype == other.rrtype
            && self.rrclass == other.rrclass
            && self.rdata == other.rdata
            && self.name.eq_ignore_ascii_case(&other.name)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Answer {
    pub rcode: Rcode,
    pub records: Vec<Record>,
}

impl Answer {
    pub(crate) fn failure() -> Answer {
        Answer { rcode: Rcode::ServFail, records: Vec::new() }
    }
}

/// The reply to `query`, compressing owner names, within the payload size it offers.
pub(crate) fn response(query: &Query, answer: &Answer) -> Vec<u8> {
    let limit = match query.payload {
        Some(size) => (size as usize).clamp(CLASSIC_PAYLOAD, EDNS_PAYLOAD as usize) - 11,
        None => CLASSIC_PAYLOAD,
    };
    let mut writer = Writer { out: Vec::with_capacity(CLASSIC_PAYLOAD), names: Vec::new() };
    writer.out.extend_from_slice(&query.id.to_be_bytes());
    writer.out.extend_from_slice(&reply_flags(query.flags, answer.rcode).to_be_bytes());
    writer.out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, u8::from(query.payload.is_some())]);
    let name_end = query.question.len() - 4;
    writer.remember(&query.question[..name_end], 12);
    writer.out.extend_from_slice(&query.question);
    // The CNAME chain first, so that what is left out is a few addresses at the end.
    let mut records: Vec<&Record> = answer.records.iter().filter(|r| r.rrtype == TYPE_CNAME).collect();
    records.extend(answer.records.iter().filter(|r| r.rrtype != TYPE_CNAME));
    let mut written = 0u16;
    for record in records {
        let mark = (writer.out.len(), writer.names.len());
        writer.record(record);
        if writer.out.len() > limit {
            writer.out.truncate(mark.0);
            writer.names.truncate(mark.1);
            break;
        }
        written += 1;
    }
    writer.out[6..8].copy_from_slice(&written.to_be_bytes());
    if query.payload.is_some() {
        writer.out.push(0);
        writer.out.extend_from_slice(&TYPE_OPT.to_be_bytes());
        writer.out.extend_from_slice(&EDNS_PAYLOAD.to_be_bytes());
        writer.out.extend_from_slice(&[0; 6]);
    }
    writer.out
}

struct Writer {
    out: Vec<u8>,
    /// Names written so far, each suffix with its offset, for compression pointers.
    names: Vec<(Vec<u8>, u16)>,
}

impl Writer {
    fn record(&mut self, record: &Record) {
        self.name(&record.name);
        self.out.extend_from_slice(&record.rrtype.to_be_bytes());
        self.out.extend_from_slice(&record.rrclass.to_be_bytes());
        self.out.extend_from_slice(&record.ttl.to_be_bytes());
        self.out.extend_from_slice(&(record.rdata.len() as u16).to_be_bytes());
        let at = self.out.len();
        self.out.extend_from_slice(&record.rdata);
        if record.rrtype == TYPE_CNAME && read_name(&record.rdata, 0).is_some_and(|(_, end)| end == record.rdata.len()) {
            self.remember(&record.rdata, at);
        }
    }

    /// Writes a name in wire form, ending in a pointer to the longest suffix written before.
    fn name(&mut self, wire: &[u8]) {
        let mut at = 0;
        while at < wire.len() && wire[at] != 0 {
            if let Some(offset) = self.find(&wire[at..]) {
                self.out.extend_from_slice(&(0xc000 | offset).to_be_bytes());
                return;
            }
            if self.out.len() < 0x3fff {
                self.names.push((wire[at..].to_vec(), self.out.len() as u16));
            }
            let size = wire[at] as usize;
            self.out.extend_from_slice(&wire[at..at + 1 + size]);
            at += 1 + size;
        }
        self.out.push(0);
    }

    /// Notes the suffixes of a name written as it is at `offset`.
    fn remember(&mut self, wire: &[u8], offset: usize) {
        let mut at = 0;
        while at < wire.len() && wire[at] != 0 && offset + at < 0x3fff {
            self.names.push((wire[at..].to_vec(), (offset + at) as u16));
            at += 1 + wire[at] as usize;
        }
    }

    fn find(&self, suffix: &[u8]) -> Option<u16> {
        self.names.iter().find(|(name, _)| name.eq_ignore_ascii_case(suffix)).map(|(_, offset)| *offset)
    }
}

// MARK: - The system resolver

type QueryRecordReply = extern "C" fn(
    service: DNSServiceRef,
    flags: u32,
    interface: u32,
    error: i32,
    fullname: *const c_char,
    rrtype: u16,
    rrclass: u16,
    rdlen: u16,
    rdata: *const c_void,
    ttl: u32,
    context: *mut c_void,
);

extern "C" {
    fn DNSServiceQueryRecord(
        service: *mut DNSServiceRef,
        flags: u32,
        interface: u32,
        fullname: *const c_char,
        rrtype: u16,
        rrclass: u16,
        reply: QueryRecordReply,
        context: *mut c_void,
    ) -> i32;
}

const FLAG_MORE_COMING: u32 = 0x1;
const FLAG_ADD: u32 = 0x2;
/// Delivers CNAMEs on the way and negative answers, which otherwise never come.
const FLAG_RETURN_INTERMEDIATES: u32 = 0x1000;
const NO_ERROR: i32 = 0;
const NO_SUCH_NAME: i32 = -65538;
const NO_SUCH_RECORD: i32 = -65554;

/// Asks the system resolver for one record set, giving up after `timeout`.
pub(crate) async fn lookup(name: &str, qtype: u16, qclass: u16, timeout: Duration) -> Answer {
    let deadline = Instant::now() + timeout;
    route::lookup(name, |interface| ask_resolver(name.to_string(), qtype, qclass, interface, deadline)).await
}

/// The record set as asked on one interface, 0 for the system's choice, and whether a
/// resolver answered.
async fn ask_resolver(name: String, qtype: u16, qclass: u16, interface: u32, deadline: Instant) -> (Answer, bool) {
    let answer = match RecordLookup::start(&name, qtype, qclass, interface) {
        Some(lookup) => lookup.finish(deadline).await,
        None => Answer::failure(),
    };
    let answered = answer.rcode != Rcode::ServFail;
    (answer, answered)
}

/// One `DNSServiceQueryRecord` call. Like the upstream lookups, its socket is watched by
/// the runtime, so a lookup takes no thread.
struct RecordLookup {
    service: DNSServiceRef,
    fd: Option<AsyncFd<ServiceFd>>,
    progress: Box<Progress>,
}

// One task owns a lookup and makes every call on it, so calls never overlap; the callback
// runs inside DNSServiceProcessResult, on the thread of that call, and touches only
// `progress`.
unsafe impl Send for RecordLookup {}

impl RecordLookup {
    fn start(name: &str, qtype: u16, qclass: u16, interface: u32) -> Option<RecordLookup> {
        let fullname = CString::new(name).ok()?;
        let mut progress = Box::new(Progress::new(qtype));
        let context = progress.as_mut() as *mut Progress as *mut c_void;
        let mut service: DNSServiceRef = std::ptr::null_mut();
        let error = unsafe {
            DNSServiceQueryRecord(
                &mut service,
                FLAG_RETURN_INTERMEDIATES,
                interface,
                fullname.as_ptr(),
                qtype,
                qclass,
                reply,
                context,
            )
        };
        if error != NO_ERROR || service.is_null() {
            return None;
        }
        let mut lookup = RecordLookup { service, fd: None, progress };
        let fd = unsafe { DNSServiceRefSockFD(service) };
        // The descriptor belongs to `service`, which Drop deallocates only after this
        // registration is dropped.
        let registered = unsafe { AsyncFd::register_with_interest(ServiceFd(fd), Interest::READABLE) };
        lookup.fd = Some(registered.ok()?);
        Some(lookup)
    }

    async fn finish(mut self, deadline: Instant) -> Answer {
        let mut deadline = pin!(tokio::time::sleep_until(deadline));
        loop {
            let Some(fd) = self.fd.as_ref() else { return Answer::failure() };
            tokio::select! {
                ready = fd.readable() => {
                    let Ok(mut guard) = ready else { return Answer::failure() };
                    loop {
                        if unsafe { DNSServiceProcessResult(self.service) } != NO_ERROR {
                            self.progress.failed = true;
                            break;
                        }
                        if !upstream::readable_now(fd.get_ref().0) {
                            break;
                        }
                    }
                    guard.clear_ready();
                }
                () = deadline.as_mut() => return self.answer(false),
            }
            if self.progress.done() {
                return self.answer(true);
            }
        }
    }

    fn answer(&mut self, complete: bool) -> Answer {
        let qtype = self.progress.qtype;
        std::mem::replace(self.progress.as_mut(), Progress::new(qtype)).answer(complete)
    }
}

impl Drop for RecordLookup {
    fn drop(&mut self) {
        // Stop watching the descriptor before the reference closes it.
        self.fd = None;
        unsafe { DNSServiceRefDeallocate(self.service) };
    }
}

extern "C" fn reply(
    _service: DNSServiceRef,
    flags: u32,
    _interface: u32,
    error: i32,
    fullname: *const c_char,
    rrtype: u16,
    rrclass: u16,
    rdlen: u16,
    rdata: *const c_void,
    ttl: u32,
    context: *mut c_void,
) {
    if context.is_null() {
        return;
    }
    // Called only from DNSServiceProcessResult, while `finish` holds the lookup and its
    // `progress`; the resolver passes a C string and `rdlen` bytes of record data.
    let progress = unsafe { &mut *context.cast::<Progress>() };
    let name = if fullname.is_null() { "" } else { unsafe { CStr::from_ptr(fullname) }.to_str().unwrap_or("") };
    let rdata = if rdata.is_null() || rdlen == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(rdata.cast::<u8>(), rdlen as usize) }
    };
    progress.add(flags, error, name, rrtype, rrclass, rdata, ttl);
}

/// What the resolver has returned for one question.
pub(crate) struct Progress {
    qtype: u16,
    records: Vec<Record>,
    /// A negative answer, as the reply's rcode: the name does not exist, or has no record
    /// of the type asked.
    negative: Option<Rcode>,
    failed: bool,
    /// The last callback had no more coming right behind it.
    batch_complete: bool,
}

impl Progress {
    pub(crate) fn new(qtype: u16) -> Progress {
        Progress { qtype, records: Vec::new(), negative: None, failed: false, batch_complete: false }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn add(&mut self, flags: u32, error: i32, name: &str, rrtype: u16, rrclass: u16, rdata: &[u8], ttl: u32) {
        self.batch_complete = flags & FLAG_MORE_COMING == 0;
        let added = flags & FLAG_ADD != 0;
        match error {
            NO_ERROR => {
                let Some(name) = wire(name) else { return };
                let record = Record { name, rrtype, rrclass, ttl: ttl.min(MAX_TTL), rdata: rdata.to_vec() };
                if !added {
                    self.records.retain(|r| !r.same(&record));
                } else if self.records.len() < MAX_RECORDS && !self.records.iter().any(|r| r.same(&record)) {
                    self.records.push(record);
                }
            }
            NO_SUCH_NAME if added => self.negative = Some(Rcode::NxDomain),
            NO_SUCH_RECORD if added => self.negative = Some(Rcode::NoError),
            NO_SUCH_NAME | NO_SUCH_RECORD => {}
            _ => self.failed = true,
        }
    }

    /// The question is answered: records of its type, a negative answer at the end of the
    /// chain, or an error, with nothing more coming.
    pub(crate) fn done(&self) -> bool {
        self.batch_complete
            && (self.failed
                || self.negative.is_some()
                || self.records.iter().any(|r| r.rrtype == self.qtype)
                || (self.qtype == TYPE_ANY && !self.records.is_empty()))
    }

    /// The answer, `complete` or cut short by the timeout: whatever records came then.
    pub(crate) fn answer(self, complete: bool) -> Answer {
        let rcode = match self.negative {
            Some(rcode) if complete => rcode,
            _ if !self.records.is_empty() && !self.failed => Rcode::NoError,
            _ => Rcode::ServFail,
        };
        let records = if rcode == Rcode::ServFail { Vec::new() } else { self.records };
        Answer { rcode, records }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A query for `name` (wire form) and type, with an OPT record offering `payload`.
    fn query(id: u16, name: &[u8], qtype: u16, payload: Option<u16>) -> Vec<u8> {
        let mut out = id.to_be_bytes().to_vec();
        out.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, u8::from(payload.is_some())]);
        out.extend_from_slice(name);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        if let Some(size) = payload {
            out.push(0);
            out.extend_from_slice(&TYPE_OPT.to_be_bytes());
            out.extend_from_slice(&size.to_be_bytes());
            out.extend_from_slice(&[0; 6]);
        }
        out
    }

    fn parsed(data: &[u8]) -> Query {
        match parse(data) {
            Parsed::Query(query) => query,
            other => panic!("{other:?}"),
        }
    }

    fn a(name: &str, address: [u8; 4]) -> Record {
        Record { name: wire(name).unwrap(), rrtype: 1, rrclass: 1, ttl: 60, rdata: address.to_vec() }
    }

    fn cname(name: &str, target: &str) -> Record {
        Record { name: wire(name).unwrap(), rrtype: TYPE_CNAME, rrclass: 1, ttl: MAX_TTL, rdata: wire(target).unwrap() }
    }

    /// The labels of a possibly compressed name at `at`, and where it ends there.
    fn expand(data: &[u8], mut at: usize, out: &mut Vec<String>) -> usize {
        let mut end = None;
        loop {
            let size = data[at] as usize;
            if size == 0 {
                return end.unwrap_or(at + 1);
            }
            if size & 0xc0 == 0xc0 {
                let target = (u16::from_be_bytes([data[at], data[at + 1]]) & 0x3fff) as usize;
                end.get_or_insert(at + 2);
                at = target;
                continue;
            }
            out.push(String::from_utf8(data[at + 1..at + 1 + size].to_vec()).unwrap());
            at += 1 + size;
        }
    }

    /// The answer records of a reply, names expanded, read with an independent decoder.
    fn answers(reply: &[u8]) -> Vec<(String, u16, Vec<u8>)> {
        let count = u16::from_be_bytes([reply[6], reply[7]]);
        let mut at = expand(reply, 12, &mut Vec::new()) + 4;
        let mut records = Vec::new();
        for _ in 0..count {
            let mut labels = Vec::new();
            at = expand(reply, at, &mut labels);
            let rrtype = u16::from_be_bytes([reply[at], reply[at + 1]]);
            let length = u16::from_be_bytes([reply[at + 8], reply[at + 9]]) as usize;
            records.push((labels.join("."), rrtype, reply[at + 10..at + 10 + length].to_vec()));
            at += 10 + length;
        }
        records
    }

    const NAME: &[u8] = b"\x03vod\x05300hu\x03com\x00";

    #[test]
    fn reads_a_query_and_its_edns_payload() {
        let q = parsed(&query(0x1234, NAME, 28, Some(1232)));
        assert_eq!((q.id, q.name.as_str(), q.qtype, q.qclass, q.payload), (0x1234, "vod.300hu.com.", 28, 1, Some(1232)));
        assert_eq!(parsed(&query(1, NAME, 1, None)).payload, None);
        assert_eq!(parsed(&query(1, b"\x00", 2, None)).name, ".");
    }

    #[test]
    fn answers_what_it_does_not_look_up_and_drops_what_is_not_a_query() {
        let mut status = query(7, NAME, 1, None);
        status[2] = 0x10; // opcode 2
        match parse(&status) {
            Parsed::Refused(reply) => assert_eq!((&reply[..2], reply[3] & 0x0f, reply[2] & 0x80), (&[0, 7][..], 4, 0x80)),
            other => panic!("{other:?}"),
        }
        let mut compressed = query(7, NAME, 1, None);
        compressed[12] = 0xc0;
        assert!(matches!(parse(&compressed), Parsed::Refused(_)));
        let mut reply = query(7, NAME, 1, None);
        reply[2] |= 0x80;
        assert_eq!(parse(&reply), Parsed::Dropped);
        assert_eq!(parse(&[0; 11]), Parsed::Dropped);
    }

    #[test]
    fn names_go_both_ways_with_their_escapes() {
        let labels = vec![b"a.b".to_vec(), b"c\\d".to_vec(), vec![b'e', 0x20, 0xff], b"test".to_vec()];
        let shown = presentation(&labels);
        assert_eq!(shown, "a\\.b.c\\\\d.e\\032\\255.test.");
        assert_eq!(wire(&shown).unwrap(), b"\x03a.b\x03c\\d\x03e \xff\x04test\x00".to_vec());
        assert_eq!(wire("example.com").unwrap(), wire("example.com.").unwrap());
        assert_eq!(wire(".").unwrap(), vec![0]);
        assert_eq!(wire("a..b"), None);
        assert_eq!(wire(&format!("{}.test", "x".repeat(64))), None);
    }

    #[test]
    fn a_reply_carries_the_chain_and_the_addresses_with_names_compressed() {
        let q = parsed(&query(9, NAME, 1, None));
        let mut records = vec![
            cname("vod.300hu.com.", "vod.300hu.com.cdn.test."),
            cname("vod.300hu.com.cdn.test.", "edge.cdn.test."),
        ];
        for i in 0..12 {
            records.push(a("edge.cdn.test.", [10, 0, 0, i]));
        }
        let reply = response(&q, &Answer { rcode: Rcode::NoError, records: records.clone() });
        assert_eq!(&reply[..4], &[0, 9, 0x81, 0x80]);
        assert!(reply.len() < 300, "owner names are pointers: {} bytes", reply.len());
        let decoded = answers(&reply);
        assert_eq!(decoded.len(), 14);
        assert_eq!(decoded[1], ("vod.300hu.com.cdn.test".to_string(), TYPE_CNAME, wire("edge.cdn.test.").unwrap()));
        assert_eq!(decoded[13], ("edge.cdn.test".to_string(), 1, vec![10, 0, 0, 11]));
    }

    #[test]
    fn records_beyond_the_payload_size_are_left_out_without_truncation() {
        let q = parsed(&query(3, NAME, 16, None));
        let text = |i: u8| Record { name: NAME.to_vec(), rrtype: 16, rrclass: 1, ttl: 1, rdata: vec![i; 100] };
        let reply = response(&q, &Answer { rcode: Rcode::NoError, records: (0..8).map(text).collect() });
        assert!(reply.len() <= 512);
        assert_eq!(reply[2] & 0x02, 0, "no TC");
        assert_eq!(answers(&reply).len(), 4);
        let edns = parsed(&query(3, NAME, 16, Some(4096)));
        let reply = response(&edns, &Answer { rcode: Rcode::NoError, records: (0..8).map(text).collect() });
        assert_eq!(answers(&reply).len(), 8);
        assert_eq!(&reply[reply.len() - 11..reply.len() - 6], &[0, 0, 41, 0x10, 0x00], "OPT offering 4096");
        assert_eq!(reply[11], 1);
    }

    #[test]
    fn answers_are_kept_for_half_a_minute_at_most() {
        let mut p = Progress::new(1);
        p.add(FLAG_ADD, NO_ERROR, "a.test.", 1, 1, &[10, 0, 0, 1], 3600);
        p.add(FLAG_ADD, NO_ERROR, "a.test.", 1, 1, &[10, 0, 0, 2], 5);
        let ttls: Vec<u32> = p.answer(true).records.iter().map(|r| r.ttl).collect();
        assert_eq!(ttls, [MAX_TTL, 5]);
    }

    #[test]
    fn a_lookup_ends_with_records_of_the_type_asked_or_a_negative_answer() {
        let mut p = Progress::new(1);
        p.add(FLAG_ADD, NO_ERROR, "vod.300hu.com.", TYPE_CNAME, 1, &wire("edge.cdn.test.").unwrap(), 300);
        assert!(!p.done(), "a CNAME alone is on the way");
        p.add(FLAG_ADD | FLAG_MORE_COMING, NO_ERROR, "edge.cdn.test.", 1, 1, &[10, 0, 0, 1], 60);
        assert!(!p.done(), "more coming");
        p.add(FLAG_ADD, NO_ERROR, "edge.cdn.test.", 1, 1, &[10, 0, 0, 2], 60);
        p.add(FLAG_ADD, NO_ERROR, "edge.cdn.test.", 1, 1, &[10, 0, 0, 2], 60);
        assert!(p.done());
        let answer = p.answer(true);
        assert_eq!((answer.rcode, answer.records.len()), (Rcode::NoError, 3));

        let mut p = Progress::new(28);
        p.add(FLAG_ADD, NO_ERROR, "a.test.", TYPE_CNAME, 1, &wire("b.test.").unwrap(), 300);
        p.add(FLAG_ADD, NO_SUCH_RECORD, "b.test.", 28, 1, &[], 0);
        assert!(p.done());
        assert_eq!(p.answer(true), Answer { rcode: Rcode::NoError, records: vec![cname("a.test.", "b.test.")] });

        let mut p = Progress::new(1);
        p.add(FLAG_ADD, NO_SUCH_NAME, "nothing.test.", 1, 1, &[], 0);
        assert_eq!(p.answer(true).rcode, Rcode::NxDomain);

        let mut p = Progress::new(1);
        p.add(FLAG_ADD, NO_ERROR, "a.test.", TYPE_CNAME, 1, &wire("b.test.").unwrap(), 300);
        assert_eq!(p.answer(false).records.len(), 1, "what came before the timeout");
        assert_eq!(Progress::new(1).answer(false).rcode, Rcode::ServFail);
        let mut p = Progress::new(1);
        p.add(0, -65540, "", 0, 0, &[], 0);
        assert!(p.done());
        assert_eq!(p.answer(true).rcode, Rcode::ServFail);
    }

    #[test]
    fn only_the_listed_addresses_on_port_53_are_resolvers() {
        let servers: Vec<IpAddr> = vec!["198.18.0.53".parse().unwrap(), "2001:2::53".parse().unwrap()];
        assert!(is_listed(&servers, "198.18.0.53"));
        assert!(is_listed(&servers, "[2001:2::53]"));
        assert!(is_listed(&servers, "::ffff:198.18.0.53"));
        assert!(!is_listed(&servers, "198.18.0.54"));
        assert!(!is_listed(&servers, "resolver.test"));
        assert!(!is_listed(&[], "198.18.0.53"));
    }

    #[test]
    fn the_system_resolver_answers_localhost() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let answer = runtime.block_on(lookup("localhost.", 1, 1, Duration::from_secs(5)));
        assert_eq!(answer.rcode, Rcode::NoError, "{answer:?}");
        assert!(answer.records.iter().any(|r| r.rrtype == 1 && r.rdata == [127, 0, 0, 1]), "{answer:?}");
    }
}
