//! The proxy: every connection of the apps a host serves, on threads of its own.
//!
//! The host hands over each new flow by id and performs the flow's reads, writes and
//! closes when asked ([`Host`]); everything else happens here, on a multi-thread
//! runtime: deciding between forwarding and decrypting, connecting upstream, the byte
//! budget, TLS, HTTP framing and capture. Completions come back from any thread through
//! [`Proxy::read_done`] and [`Proxy::write_done`], which only hand them to the runtime.

mod attribution;
pub mod budget;
pub mod capture;
pub mod config;
mod dns;
mod exchanges;
pub mod flow;
pub mod host;
pub mod memory;
mod origins;
pub mod policy;
mod relay;
pub mod rewrite;
mod route;
mod slots;
mod tls;
mod udp;
pub mod upstream;

#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant, SystemTime};

use rustls::client::danger::ServerCertVerifier;
use tokio::sync::mpsc;

use crate::engine::Engine;
use crate::http1::Capture;
use crate::Hello;
use budget::{Budget, BudgetSnapshot};
use capture::CaptureSession;
use config::{Rules, Settings};
use flow::{Kind, ReadResult, Slot};
use host::{Close, Datagram, Host, Level, WriteBuffer};
use memory::{Available, Sample, Thresholds};
use policy::{BypassReason, BypassTable, Decision, HostList, Refusals};
use rewrite::RewriteRules;
use slots::{Acquired, Slots};

/// How long a connection waits for a decrypt slot before it is passed through. A
/// decrypted connection the app closed holds its slot until the server has closed too:
/// 80 to 380 ms on an iPhone 16 against speed.cloudflare.com.
const SLOT_WAIT: Duration = Duration::from_secs(2);
/// A decrypted connection quiet for less than this is not asked to close for a new one.
/// Longer than an app takes between the requests of one burst, so that the request it
/// sends on a connection it keeps seldom crosses the proxy's close_notify: a POST that
/// does is not retried.
const MIN_IDLE: Duration = Duration::from_secs(5);
/// A UDP flow that carried no datagram either way for this long is closed: the app's
/// socket may stay open for as long as the app likes.
const UDP_IDLE: Duration = Duration::from_secs(120);
/// An app that closes later than this after the certificate has not refused it. A refusal
/// takes URLSession about 10 ms, but an app may look at the certificate on a busy thread.
const PROMPT_REFUSAL: Duration = Duration::from_secs(3);
/// How long `stop` waits for the runtime, and for the capture writer.
const STOP_TIMEOUT: Duration = Duration::from_secs(2);
/// Where HTTP/3 servers listen, all but a few.
const QUIC_PORT: u16 = 443;
const RULES_FILE: &str = "rules.json";
const BYPASS_FILE: &str = "bypassed.json";

#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    pub active_flows: u64,
    pub total_flows: u64,
    pub upstream_failures: u64,
    /// App to server, and server to app, as read from either side.
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub largest_app_read: u64,
    pub headroom_pauses: u64,
    pub decrypted: u64,
    pub active_decrypts: u64,
    /// TLS connections whose hello was read and then passed through.
    pub passed_through: u64,
    /// Of those, by reason.
    pub passed_busy: u64,
    pub passed_low_memory: u64,
    pub passed_unsupported: u64,
    pub passed_excluded: u64,
    pub passed_pinned: u64,
    pub passed_untrusted: u64,
    pub passed_client_certificate: u64,
    pub passed_session_over: u64,
    /// Connections recorded as plain HTTP, forwarded as neither TLS nor HTTP, and
    /// forwarded because the server spoke first.
    pub plain_http: u64,
    pub not_http: u64,
    pub server_first: u64,
    /// Connections that waited for a decrypt slot, and idle decrypted connections closed
    /// for one.
    pub slot_waits: u64,
    pub evictions: u64,
    /// Of those, HTTP/2 connections cut because the app did not end them after GOAWAY.
    pub evictions_cut: u64,
    pub decrypt_failures: u64,
    /// Hosts added to the bypass table.
    pub bypassed_hosts: u64,
    pub capture_sessions: u64,
    /// UDP flows open now and in all; they are not in `active_flows` and `total_flows`.
    pub udp_active: u64,
    pub udp_total: u64,
    /// UDP flows closed because their first datagram was a QUIC Initial, so that the app
    /// falls back to TCP, which is decrypted.
    pub quic_closed: u64,
    /// Datagrams dropped: no room in the byte budget, or the far end unreachable.
    pub datagrams_dropped: u64,
    /// Datagrams forwarded from the app and delivered to it.
    pub datagrams_up: u64,
    pub datagrams_down: u64,
    /// Queries to the configuration's resolver addresses, and those answered SERVFAIL: the
    /// system resolver failed or took too long.
    pub dns_queries: u64,
    pub dns_failures: u64,
}

/// State the host's threads and the runtime share.
pub struct Shared {
    host: Box<dyn Host>,
    /// Set once `stop` returns: no host call is made after it.
    stopped: AtomicBool,
    failed: AtomicBool,
    flows: Mutex<HashMap<u64, Slot>>,
    budget: Arc<Budget>,
    /// Bytes of host buffers the proxy holds ([`flow::HostBuffer`]).
    stats: Mutex<Stats>,
    engine: Mutex<Option<Arc<Engine>>>,
    capture: Mutex<Option<Arc<CaptureSession>>>,
    thresholds: Thresholds,
    available: Available,
    /// The bypass table's size, for snapshots.
    bypass_table: AtomicUsize,
    /// What `Ctx::decryption_allowed` said last, for the snapshot.
    decryption_allowed: AtomicBool,
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

impl Shared {
    pub(crate) fn flows(&self) -> MutexGuard<'_, HashMap<u64, Slot>> {
        locked(&self.flows)
    }

    pub(crate) fn stats(&self) -> MutexGuard<'_, Stats> {
        locked(&self.stats)
    }

    pub(crate) fn engine(&self) -> Option<Arc<Engine>> {
        locked(&self.engine).clone()
    }

    pub(crate) fn capture(&self) -> Option<Arc<CaptureSession>> {
        locked(&self.capture).clone()
    }

    fn live(&self) -> bool {
        !self.stopped.load(Ordering::Acquire)
    }

    pub(crate) fn call_read(&self, flow: u64) {
        if self.live() {
            self.host.read(flow);
        }
    }

    pub(crate) fn call_write(&self, flow: u64, buffer: WriteBuffer) {
        if self.live() {
            self.host.write(flow, buffer);
        }
    }

    pub(crate) fn call_read_datagrams(&self, flow: u64) {
        if self.live() {
            self.host.read_datagrams(flow);
        }
    }

    pub(crate) fn call_write_datagrams(&self, flow: u64, datagrams: &[Datagram]) {
        if self.live() {
            self.host.write_datagrams(flow, datagrams);
        }
    }

    pub(crate) fn call_close(&self, flow: u64, how: Close) {
        if self.live() {
            self.host.close(flow, how);
        }
    }

    pub(crate) fn log(&self, level: Level, message: &str) {
        if self.live() {
            self.host.log(level, message);
        }
    }
}

/// The CA that signs leaf certificates: its private key (PKCS#8 DER, P-256) and common
/// name.
pub struct Authority {
    pub key: Vec<u8>,
    pub common_name: String,
}

/// What tests replace.
pub struct Options {
    /// Verifies upstream certificates; the operating system's trust store when None.
    pub verifier: Option<Arc<dyn ServerCertVerifier>>,
    pub available: Available,
    pub slot_wait: Duration,
    pub min_idle: Duration,
    pub udp_idle: Duration,
    pub prompt_refusal: Duration,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            verifier: None,
            available: memory::system_available(),
            slot_wait: SLOT_WAIT,
            min_idle: MIN_IDLE,
            udp_idle: UDP_IDLE,
            prompt_refusal: PROMPT_REFUSAL,
        }
    }
}

/// A new flow, as the host describes it.
pub struct Destination {
    pub id: u64,
    /// The host name the app connected to; None when it connected to an address.
    pub host: Option<String>,
    pub address: String,
    pub port: u16,
    /// The signing identifier of the app that opened it.
    pub app: String,
}

/// A new UDP flow. Its destinations come with each datagram.
pub struct UdpDestination {
    pub id: u64,
    /// The host name the app gave, when it gave one.
    pub host: Option<String>,
    /// The signing identifier of the app that opened it.
    pub app: String,
    /// The network interface the flow is on (`en0`), when the host knows it: link-local
    /// destinations the app named without a zone are reached through it.
    pub interface: Option<String>,
}

enum Command {
    Flow(Destination),
    Udp(UdpDestination),
    Reload,
    SetDecrypt(bool),
    Stop,
}

pub struct Snapshot {
    pub memory: Option<Sample>,
    pub available: Option<usize>,
    pub limit: usize,
    pub max_decrypts: usize,
    pub stats: Stats,
    pub budget: BudgetSnapshot,
    /// The engine's heap now, and its peak since the last reset.
    pub heap: (usize, usize),
    pub certificates: u64,
    /// Hosts in the bypass table now.
    pub bypass_table: usize,
    pub decrypting: bool,
    pub capturing: bool,
    pub failed: bool,
}

pub struct ConnectionInfo {
    pub flow: u64,
    pub kind: Kind,
    pub host: String,
    pub port: u16,
    pub up: u64,
    pub down: u64,
    pub age: Duration,
}

pub struct Proxy {
    shared: Arc<Shared>,
    ctx: Arc<Ctx>,
    commands: mpsc::UnboundedSender<Command>,
    finished: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}

impl Proxy {
    pub fn start(
        host: Box<dyn Host>,
        config: &[u8],
        data_directory: PathBuf,
        authority: Option<Authority>,
        mut options: Options,
    ) -> Result<Proxy, String> {
        let settings = Settings::parse(config);
        // The system's limit where it has one (iOS); else the host's, with headroom
        // counted below it (macOS); else the reference limit.
        let measured = memory::limit(&options.available);
        let chosen = settings.memory_limit.filter(|_| measured.is_none());
        if let Some(limit) = chosen {
            options.available = memory::available_under(limit);
        }
        let thresholds = Thresholds::new(measured.or(chosen)).overridden(&settings.limits);
        let in_flight = thresholds.in_flight;
        let shared = Arc::new(Shared {
            host,
            stopped: AtomicBool::new(false),
            failed: AtomicBool::new(false),
            flows: Mutex::new(HashMap::new()),
            budget: Budget::new(in_flight),
            stats: Mutex::new(Stats::default()),
            engine: Mutex::new(None),
            capture: Mutex::new(None),
            thresholds,
            available: options.available.clone(),
            bypass_table: AtomicUsize::new(0),
            decryption_allowed: AtomicBool::new(false),
        });
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(settings.worker_threads)
            .thread_name("xmitm-worker")
            .on_thread_start(|| {
                raise_qos();
            })
            .enable_io()
            .enable_time()
            .build()
            .map_err(|e| format!("runtime: {e}"))?;
        let (commands, receiver) = mpsc::unbounded_channel();
        let (finished_sender, finished) = std::sync::mpsc::channel();

        let hosts = HostList::new(&settings.decrypt_hosts);
        let footprint = memory::sample().map(|s| s.footprint as usize);
        shared.log(
            Level::Info,
            &format!(
                "start limit={}{} footprint={} inFlight={} readFloor={} decryptFloor={} maxDecrypts={} decrypt={} sndbuf={}",
                mib(thresholds.limit),
                match (measured, chosen) {
                    (Some(_), _) => "",
                    (None, Some(_)) => " (host)",
                    (None, None) => " (assumed)",
                },
                footprint.map_or("-".into(), mib),
                kib(in_flight),
                mib(thresholds.read_floor),
                mib(thresholds.decrypt_floor),
                thresholds.max_decrypts,
                if !settings.decrypt || hosts.is_empty() {
                    "off".to_string()
                } else {
                    format!("{} host patterns, capture {:?}", hosts.len(), settings.capture)
                },
                kib(settings.send_buffer),
            ),
        );
        // Reads the rules file before this returns, so that `wants` goes by it from the first
        // flow on.
        let ctx = Arc::new(Ctx::new(CtxParts {
            shared: shared.clone(),
            settings,
            hosts,
            authority,
            options,
            data_directory,
        }));
        let thread_ctx = ctx.clone();
        std::thread::Builder::new()
            .name("xmitm".into())
            .spawn(move || run(runtime, thread_ctx, receiver, finished_sender))
            .map_err(|e| format!("thread: {e}"))?;
        Ok(Proxy { shared, ctx, commands, finished: Mutex::new(Some(finished)) })
    }

    pub(crate) fn shared_weak(&self) -> Weak<Shared> {
        Arc::downgrade(&self.shared)
    }

    /// Whether a flow is worth handing over, for a host that can leave one to the system
    /// instead. See [`Ctx::wants`].
    pub fn wants(&self, app: &str, udp: bool, port: u16) -> bool {
        self.ctx.wants(app, udp, port)
    }

    pub fn new_flow(&self, destination: Destination) {
        let shown = destination.host.clone().unwrap_or_else(|| destination.address.clone());
        self.shared.flows().insert(destination.id, Slot::new(shown, destination.port));
        {
            let mut stats = self.shared.stats();
            stats.total_flows += 1;
            stats.active_flows += 1;
        }
        let id = destination.id;
        if self.commands.send(Command::Flow(destination)).is_err() {
            self.shared.close_flow(id, Close::Error);
        }
    }

    pub fn new_udp_flow(&self, destination: UdpDestination) {
        let shown = destination.host.clone().unwrap_or_default();
        let mut slot = Slot::new(shown, 0);
        slot.kind = Kind::Udp;
        self.shared.flows().insert(destination.id, slot);
        {
            let mut stats = self.shared.stats();
            stats.udp_total += 1;
            stats.udp_active += 1;
        }
        let id = destination.id;
        if self.commands.send(Command::Udp(destination)).is_err() {
            self.shared.close_flow(id, Close::Error);
        }
    }

    pub fn read_done(&self, flow: u64, result: ReadResult) {
        self.shared.read_done(flow, result);
    }

    /// The datagrams the host read from a UDP flow: None once the app closed its socket,
    /// or a negative error.
    pub fn udp_read_done(&self, flow: u64, datagrams: Result<Option<Vec<Datagram>>, i32>) {
        self.shared.udp_read_done(flow, datagrams);
    }

    pub fn write_done(&self, flow: u64, status: i32) {
        self.shared.write_done(flow, status);
    }

    /// Reads the rules file again; applies to connections from now on.
    pub fn reload(&self) {
        let _ = self.commands.send(Command::Reload);
    }

    /// Turns decryption on or off for new connections, in place of the configuration's
    /// `decrypt`: the host's say, such as whether the user may decrypt at all.
    pub fn set_decrypt(&self, on: bool) {
        let _ = self.commands.send(Command::SetDecrypt(on));
    }

    pub fn snapshot(&self) -> Snapshot {
        let shared = &self.shared;
        Snapshot {
            memory: memory::sample(),
            available: (shared.available)(),
            limit: shared.thresholds.limit,
            max_decrypts: shared.thresholds.max_decrypts,
            stats: *shared.stats(),
            budget: shared.budget.snapshot(),
            heap: crate::heap_stats(),
            certificates: shared.engine().map_or(0, |e| e.certs_minted()),
            bypass_table: shared.bypass_table.load(Ordering::Acquire),
            decrypting: shared.engine().is_some() && shared.decryption_allowed.load(Ordering::Acquire),
            capturing: shared.capture().is_some_and(|c| c.is_active()),
            failed: shared.failed.load(Ordering::Acquire),
        }
    }

    /// Starts the budget's and the heap's peaks over from what they hold now.
    pub fn reset_peaks(&self) {
        self.shared.budget.reset_peak();
        crate::heap::reset_peak();
    }

    pub fn connections(&self) -> Vec<ConnectionInfo> {
        let mut list: Vec<ConnectionInfo> = self
            .shared
            .flows()
            .iter()
            .map(|(id, slot)| ConnectionInfo {
                flow: *id,
                kind: slot.kind,
                host: slot.host.clone(),
                port: slot.port,
                up: slot.up,
                down: slot.down,
                age: slot.started.elapsed(),
            })
            .collect();
        list.sort_by_key(|c| c.flow);
        list
    }

    /// Closes every flow, ends the capture session and stops the runtime, waiting at most
    /// `STOP_TIMEOUT`. No host call is made once this returns.
    pub fn stop(&self) {
        let Some(finished) = locked(&self.finished).take() else { return };
        let _ = self.commands.send(Command::Stop);
        let _ = finished.recv_timeout(STOP_TIMEOUT + Duration::from_secs(1));
        self.shared.stopped.store(true, Ordering::Release);
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.stop();
    }
}

/// What the context is built from.
struct CtxParts {
    shared: Arc<Shared>,
    settings: Settings,
    hosts: HostList,
    authority: Option<Authority>,
    options: Options,
    data_directory: PathBuf,
}

fn run(
    runtime: tokio::runtime::Runtime,
    ctx: Arc<Ctx>,
    commands: mpsc::UnboundedReceiver<Command>,
    finished: std::sync::mpsc::Sender<()>,
) {
    let shared = ctx.shared.clone();
    if !raise_qos() {
        shared.log(Level::Error, "could not raise the proxy's thread priority");
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        ctx.note_malformed_rules();
        ctx.ensure_decryption();
        runtime.block_on(dispatch(ctx, commands));
    }));
    if result.is_err() {
        shared.failed.store(true, Ordering::Release);
        shared.log(Level::Error, "the proxy's runtime failed");
        close_all(&shared);
    }
    // Connections still running end here; their flows are closed already.
    runtime.shutdown_timeout(STOP_TIMEOUT);
    if let Some(capture) = shared.capture() {
        capture.stop(STOP_TIMEOUT);
    }
    let _ = finished.send(());
}

async fn dispatch(ctx: Arc<Ctx>, mut commands: mpsc::UnboundedReceiver<Command>) {
    while let Some(command) = commands.recv().await {
        match command {
            Command::Flow(destination) => {
                tokio::spawn(relay::serve(ctx.clone(), destination));
            }
            Command::Udp(destination) => {
                tokio::spawn(udp::serve(ctx.clone(), destination));
            }
            Command::Reload => ctx.reload(),
            Command::SetDecrypt(on) => ctx.set_decrypt(on),
            Command::Stop => break,
        }
    }
    ctx.shared.log(Level::Info, &format!("stop flows={}", ctx.shared.flows().len()));
    close_all(&ctx.shared);
}

const QOS_CLASS_USER_INTERACTIVE: u32 = 0x21;

extern "C" {
    fn pthread_set_qos_class_self_np(qos_class: u32, relative_priority: i32) -> i32;
}

/// Runs the calling thread at the QoS NetworkExtension delivers flow completions at.
/// At the default QoS the app sending the data kept the CPU: 16 uploads starting
/// together waited up to 16 ms for a worker, and what they had read waited in memory,
/// a peak of 8.4 MiB against 4.6 (iPhone 16, iOS 27.3). A thread the system refuses
/// keeps running at its default.
fn raise_qos() -> bool {
    unsafe { pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0) == 0 }
}

fn close_all(shared: &Shared) {
    let ids: Vec<u64> = shared.flows().keys().copied().collect();
    for id in ids {
        shared.close_flow(id, Close::Error);
    }
}

/// The runtime's view: settings and what the session learned, shared by its connections.
pub(crate) struct Ctx {
    pub shared: Arc<Shared>,
    pub settings: Settings,
    /// The decrypt list of the configuration: every host unless a profile limits it.
    hosts: HostList,
    /// From the app's rules file, read again on reload.
    rules: Mutex<RuleState>,
    /// The configuration's `decrypt`, then the host's `set_decrypt`.
    decrypt: AtomicBool,
    bypass: Mutex<BypassTable>,
    pub refusals: Mutex<Refusals>,
    pub slots: Slots,
    pub udp_idle: Duration,
    authority: Option<Authority>,
    verifier: Option<Arc<dyn ServerCertVerifier>>,
    available: Available,
    data_directory: PathBuf,
}

struct RuleState {
    apps: HashSet<String>,
    excluded: HostList,
    forward_only: bool,
    capture_window: Option<Duration>,
    rewriting: Arc<RewriteRules>,
}

impl RuleState {
    fn read(directory: &std::path::Path) -> RuleState {
        let rules = std::fs::read(directory.join(RULES_FILE)).map(|b| Rules::parse(&b)).unwrap_or_default();
        RuleState {
            apps: HashSet::from_iter(rules.apps),
            excluded: HostList::new(&rules.bypass_hosts),
            forward_only: rules.forward_only,
            capture_window: rules.capture_window,
            rewriting: Arc::new(RewriteRules::parse(
                rules.rewrite_rules.as_ref(),
                &directory.join(rewrite::CONTENT_DIRECTORY),
            )),
        }
    }
}

impl Ctx {
    fn new(parts: CtxParts) -> Ctx {
        let slots = Slots::new(parts.shared.thresholds.max_decrypts, parts.options.slot_wait, parts.options.min_idle);
        let bypass = BypassTable::load(Some(parts.data_directory.join(BYPASS_FILE)));
        parts.shared.bypass_table.store(bypass.len(), Ordering::Release);
        let decrypt = parts.settings.decrypt;
        Ctx {
            shared: parts.shared,
            settings: parts.settings,
            hosts: parts.hosts,
            rules: Mutex::new(RuleState::read(&parts.data_directory)),
            decrypt: AtomicBool::new(decrypt),
            bypass: Mutex::new(bypass),
            refusals: Mutex::new(Refusals::new(parts.options.prompt_refusal)),
            slots,
            udp_idle: parts.options.udp_idle,
            authority: parts.authority,
            verifier: parts.options.verifier,
            available: parts.options.available,
            data_directory: parts.data_directory,
        }
    }

    pub fn log(&self, level: Level, message: &str) {
        self.shared.log(level, message);
    }

    pub fn thresholds(&self) -> Thresholds {
        self.shared.thresholds
    }

    /// The engine while connections are decrypted: the configuration and the rules allow
    /// it, the decrypt list has entries and the CA made an engine. None forwards every
    /// connection without reading its first bytes.
    pub fn decrypts(&self) -> Option<Arc<Engine>> {
        if !self.decryption_allowed() {
            return None;
        }
        self.shared.engine()
    }

    fn decryption_allowed(&self) -> bool {
        self.decrypt.load(Ordering::Acquire) && !self.hosts.is_empty() && !locked(&self.rules).forward_only
    }

    /// Whether the proxy would do anything with a new flow but pass it on: it decrypts, the
    /// flow's app is one the rules file names, and the flow is TCP or could be QUIC, which is
    /// closed for the app to fall back to TCP. The host asks from a thread of its own, before
    /// it takes the flow over.
    fn wants(&self, app: &str, udp: bool, port: u16) -> bool {
        self.authority.is_some()
            && self.decryption_allowed()
            && (!udp || port == QUIC_PORT)
            && locked(&self.rules).apps.contains(app)
    }

    fn set_decrypt(&self, on: bool) {
        if self.decrypt.swap(on, Ordering::AcqRel) != on {
            self.log(Level::Info, &format!("decrypt={on}"));
        }
        self.ensure_decryption();
    }

    /// The capture mode for a connection being intercepted now.
    pub fn capture_mode(&self) -> Capture {
        if self.shared.capture().is_some() {
            self.settings.capture
        } else {
            Capture::None
        }
    }

    /// Creates the engine, and the capture session, once decryption is allowed.
    fn ensure_decryption(&self) {
        // Start, reload and set_decrypt all run on the dispatcher, so this does not race.
        let allowed = self.decryption_allowed();
        self.shared.decryption_allowed.store(allowed, Ordering::Release);
        if !allowed || self.shared.engine().is_some() {
            return;
        }
        let Some(authority) = self.authority.as_ref() else {
            self.log(Level::Error, "decryption off, no CA");
            return;
        };
        let leaves = self.settings.leaf_certificates;
        let engine = match &self.verifier {
            Some(verifier) => Engine::with_verifier(&authority.key, &authority.common_name, leaves, verifier.clone()),
            None => Engine::new(&authority.key, &authority.common_name, leaves),
        };
        let engine = match engine {
            Ok(engine) => Arc::new(engine),
            Err(e) => {
                self.log(Level::Error, &format!("decryption off, engine not created: {e}"));
                return;
            }
        };
        *locked(&self.shared.engine) = Some(engine);
        if self.settings.capture != Capture::None {
            *locked(&self.shared.capture) = self.start_capture();
        }
    }

    fn start_capture(&self) -> Option<Arc<CaptureSession>> {
        let weak: Weak<Shared> = Arc::downgrade(&self.shared);
        let log: capture::Logger = Arc::new(move |level, message| {
            if let Some(shared) = weak.upgrade() {
                shared.log(level, message);
            }
        });
        let root = self.data_directory.join("Capture");
        let session = CaptureSession::start(
            &root,
            self.capture_window(),
            self.settings.capture_retention,
            self.settings.capture_notification.clone(),
            log,
        );
        if session.is_some() {
            self.shared.stats().capture_sessions += 1;
        }
        session
    }

    fn capture_window(&self) -> Duration {
        locked(&self.rules).capture_window.unwrap_or(self.settings.capture_window)
    }

    /// False once writing the capture session failed; true without one.
    fn capture_continues(&self) -> bool {
        self.shared.capture().is_none_or(|c| c.is_active())
    }

    /// Reads the rules file and the bypass table again: the app writes the one and deletes
    /// entries from the other before asking for a reload.
    fn reload(&self) {
        let rules = RuleState::read(&self.data_directory);
        let (excluded, forward_only) = (rules.excluded.len(), rules.forward_only);
        let apps = rules.apps.len();
        let rewriting = rules.rewriting.clone();
        *locked(&self.rules) = rules;
        self.note_malformed_rules();
        // A connection relayed byte for byte cannot be rewritten: the next one can.
        self.slots.retire(|host| rewriting.covers(host));
        if let Some(capture) = self.shared.capture() {
            capture.set_window(self.capture_window());
        }
        let bypassed = {
            let mut table = locked(&self.bypass);
            table.reload();
            table.len()
        };
        self.shared.bypass_table.store(bypassed, Ordering::Release);
        self.log(
            Level::Info,
            &format!(
                "rules reloaded: {apps} apps named, {excluded} bypass patterns, {bypassed} hosts in the bypass table, {} rewriting rules, forwardOnly={forward_only}",
                rewriting.len()
            ),
        );
        self.ensure_decryption();
    }

    /// The rewriting rules as they are now.
    pub fn rewriting(&self) -> Arc<RewriteRules> {
        locked(&self.rules).rewriting.clone()
    }

    fn note_malformed_rules(&self) {
        let malformed = self.rewriting().malformed;
        if malformed > 0 {
            self.log(Level::Error, &format!("{malformed} rewriting rules could not be read and are not applied"));
        }
    }

    /// Everything but the decrypt slot, which `decrypt_slot` takes for an `Intercept`.
    /// `target` is what the app connected to, the name decided by when the ClientHello
    /// carries none.
    pub fn admit(&self, hello: &Hello, target: &str) -> Decision {
        let name = hello.server_name.as_deref().unwrap_or(target);
        if name.is_empty() || !hello.offers_relayed(self.settings.http2) {
            return Decision::NotInterceptable;
        }
        if !self.hosts.contains(name) {
            return Decision::NotListed;
        }
        if locked(&self.rules).excluded.contains(name) {
            return Decision::Excluded;
        }
        if let Some(reason) = locked(&self.bypass).reason(name) {
            return Decision::Bypassed(reason);
        }
        if !self.capture_continues() && !self.rewriting().covers(name) {
            return Decision::SessionOver;
        }
        Decision::Intercept
    }

    fn low_on_memory(&self) -> bool {
        (self.available)().is_some_and(|a| a < self.thresholds().decrypt_floor)
    }

    /// A decrypt slot: at once, or after waiting for one to be given back or for memory.
    pub async fn decrypt_slot(&self) -> Acquired {
        let shared = &self.shared;
        let acquired = self
            .slots
            .acquire(
                |flow| {
                    let now = Instant::now();
                    shared.flows().get(&flow).map(|slot| now.saturating_duration_since(slot.last_active))
                },
                || self.low_on_memory(),
            )
            .await;
        if !matches!(acquired, Acquired::Slot(_, None)) {
            shared.stats().slot_waits += 1;
        }
        acquired
    }

    /// Adds `host` to the bypass table; true when this added it.
    pub fn record_bypass(&self, host: &str, reason: BypassReason, app: &str) -> bool {
        let (result, size) = {
            let mut table = locked(&self.bypass);
            (table.record(host, reason, app, SystemTime::now()), table.len())
        };
        self.shared.bypass_table.store(size, Ordering::Release);
        match result {
            Ok(added) => added,
            Err(e) => {
                self.log(Level::Error, &format!("bypass table not written: {e}"));
                true
            }
        }
    }

    /// The capture session a record goes to; None when capture is off or the session is
    /// over.
    pub fn capture_for_record(&self) -> Option<Arc<CaptureSession>> {
        self.shared.capture().filter(|c| c.is_active())
    }

    /// Returns once the process has headroom above the read floor.
    pub async fn wait_for_headroom(&self) {
        if !self.reads_held() {
            return;
        }
        self.shared.stats().headroom_pauses += 1;
        let until = tokio::time::Instant::now() + memory::HEADROOM_HOLD;
        while self.reads_held() && tokio::time::Instant::now() < until {
            tokio::time::sleep(memory::HEADROOM_POLL).await;
        }
    }

    /// What the wait above checks, without waiting: true while it would hold a read.
    pub fn reads_held(&self) -> bool {
        let floor = self.thresholds().read_floor;
        (self.available)().is_some_and(|a| a < floor)
    }

    pub fn record_app_read(&self, flow: u64, bytes: usize) {
        {
            let mut stats = self.shared.stats();
            stats.bytes_up += bytes as u64;
            stats.largest_app_read = stats.largest_app_read.max(bytes as u64);
        }
        self.shared.count(flow, bytes, 0);
    }

    pub fn record_server_read(&self, flow: u64, bytes: usize) {
        self.shared.stats().bytes_down += bytes as u64;
        self.shared.count(flow, 0, bytes);
    }
}

pub(crate) fn mib(bytes: usize) -> String {
    format!("{:.2}MiB", bytes as f64 / 1_048_576.0)
}

pub(crate) fn kib(bytes: usize) -> String {
    format!("{}KiB", bytes / 1024)
}
