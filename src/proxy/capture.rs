//! Capture sessions: what decrypted connections carried, written to a directory the
//! host's app reads.
//!
//! A session's directory holds `session.json`, `index.jsonl` (one record per line, for a
//! request and its response) and the message files beside them: `<id>.request` and
//! `<id>.response`, each the message head followed by its body as transferred (transfer
//! coding removed, content coding kept). Connections hand pieces over without waiting;
//! one thread writes them in order, and what would push its queue past `QUEUE_LIMIT` is
//! refused, so a slow disk truncates a body instead of holding a connection back.
//!
//! A session ends at its first limit; the proxy then starts another for the next
//! connection it decrypts. Each new session's writer first deletes the oldest ended
//! sessions beyond the `Retention`.

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Map, Value};

use crate::http1::{Event, EventKind};
use crate::proxy::host::Level;

pub const QUEUE_LIMIT: usize = 1 << 20;
const INDEX_FILE: &str = "index.jsonl";
const SUMMARY_FILE: &str = "session.json";

pub type Logger = Arc<dyn Fn(Level, &str) + Send + Sync>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub seconds: u64,
    pub requests: u64,
    pub bytes: u64,
}

/// Decrypting every connection of an app while it is used: one cold start alone can
/// make a hundred requests.
impl Default for Limits {
    fn default() -> Limits {
        Limits { seconds: 1800, requests: 5000, bytes: 200 << 20 }
    }
}

/// What the capture directory keeps, the session being written included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Retention {
    pub bytes: u64,
    pub sessions: usize,
}

impl Default for Retention {
    fn default() -> Retention {
        Retention { bytes: 500 << 20, sessions: 100 }
    }
}

/// A session directory nothing has written to for this long belongs to a process that
/// is gone, even without an end in its summary.
const ABANDONED_AFTER: Duration = Duration::from_secs(600);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndReason {
    Duration,
    Requests,
    Bytes,
    Stopped,
    WriteFailed,
}

impl EndReason {
    fn name(self) -> &'static str {
        match self {
            EndReason::Duration => "duration",
            EndReason::Requests => "requests",
            EndReason::Bytes => "bytes",
            EndReason::Stopped => "stopped",
            EndReason::WriteFailed => "writeFailed",
        }
    }
}

enum Item {
    Append { file: String, data: Vec<u8> },
    Record(Value),
    End(EndReason, SystemTime),
}

#[derive(Default)]
struct State {
    queued: usize,
    bytes: u64,
    /// Exchange records: connection records do not count toward the request limit.
    records: u64,
    ended: Option<EndReason>,
    /// Keys `note_once` has seen.
    noted: HashSet<String>,
}

pub struct CaptureSession {
    pub id: String,
    limits: Limits,
    deadline: Instant,
    state: Arc<Mutex<State>>,
    sender: Mutex<Option<mpsc::Sender<Item>>>,
    writer: Mutex<Option<JoinHandle<()>>>,
    log: Logger,
}

impl CaptureSession {
    /// None when the session's directory cannot be created.
    pub fn start(
        root: &Path,
        limits: Limits,
        retention: Retention,
        notification: Option<String>,
        log: Logger,
    ) -> Option<Arc<CaptureSession>> {
        let now = SystemTime::now();
        // 2026-12-20T153000Z-41023: sorts by start time, and stays a valid file name.
        let id = format!("{}-{}", compact_stamp(now), random_u16());
        log(
            Level::Info,
            &format!("capture session {id} limits={}s/{} requests/{}MiB", limits.seconds, limits.requests, limits.bytes >> 20),
        );
        let directory = root.join(&id);
        let summary = Summary { id: id.clone(), started_at: now, ended_at: None, end_reason: None, limits };
        let created = std::fs::create_dir_all(&directory).and_then(|_| write_atomic(&directory, SUMMARY_FILE, &summary.json()));
        if let Err(e) = created {
            log(Level::Error, &format!("capture session not created: {e}"));
            return None;
        }
        let state = Arc::new(Mutex::new(State::default()));
        let (sender, receiver) = mpsc::channel();
        let notification = notification.and_then(|n| CString::new(n).ok());
        let writer = {
            let state = state.clone();
            let log = log.clone();
            let root = root.to_path_buf();
            std::thread::Builder::new()
                .name("xmitm-capture".into())
                .spawn(move || {
                    prune(&root, &summary.id, retention, &log);
                    write_items(receiver, directory, summary, state, notification, log)
                })
                .ok()?
        };
        Some(Arc::new(CaptureSession {
            id,
            limits,
            deadline: Instant::now() + Duration::from_secs(limits.seconds),
            state,
            sender: Mutex::new(Some(sender)),
            writer: Mutex::new(Some(writer)),
            log,
        }))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn send(&self, item: Item) {
        if let Some(sender) = self.sender.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            let _ = sender.send(item);
        }
    }

    /// Ended at a limit, so a new session can take over; not when stopped or when
    /// writing failed.
    pub fn is_renewable(&self) -> bool {
        !self.is_active() && matches!(self.lock().ended, Some(EndReason::Duration | EndReason::Requests | EndReason::Bytes))
    }

    /// True the first time `key` is noted in this session.
    pub fn note_once(&self, key: &str) -> bool {
        self.lock().noted.insert(key.to_string())
    }

    /// False once a limit was reached; the first call to notice the deadline ends it.
    pub fn is_active(&self) -> bool {
        if self.lock().ended.is_some() {
            return false;
        }
        if Instant::now() >= self.deadline {
            self.end(EndReason::Duration);
            return false;
        }
        true
    }

    /// False when refused: a body piece that would overfill the queue or the session, or
    /// anything after the session was stopped.
    pub fn offer(&self, action: Action) -> bool {
        match action {
            Action::Append { file, data, .. } => {
                let (accepted, ends) = {
                    let mut state = self.lock();
                    if state.ended.is_some() {
                        (false, None)
                    } else if state.bytes + data.len() as u64 > self.limits.bytes {
                        (false, Some(EndReason::Bytes))
                    } else if state.queued + data.len() > QUEUE_LIMIT {
                        (false, None)
                    } else {
                        state.queued += data.len();
                        state.bytes += data.len() as u64;
                        (true, None)
                    }
                };
                if let Some(reason) = ends {
                    self.end(reason);
                }
                if accepted {
                    self.send(Item::Append { file, data });
                }
                accepted
            }
            Action::Record(record) => {
                let (accepted, ends) = {
                    let mut state = self.lock();
                    if matches!(state.ended, Some(EndReason::Stopped | EndReason::WriteFailed)) {
                        (false, false)
                    } else if record.is_connection_record() {
                        (true, false)
                    } else {
                        state.records += 1;
                        (true, state.ended.is_none() && state.records >= self.limits.requests)
                    }
                };
                if accepted {
                    self.send(Item::Record(record.json()));
                }
                if ends {
                    self.end(EndReason::Requests);
                }
                accepted
            }
        }
    }

    /// Only the first reason counts; stopping still closes a session a limit ended.
    pub fn end(&self, reason: EndReason) {
        let first = {
            let mut state = self.lock();
            if state.ended.is_none() {
                state.ended = Some(reason);
                true
            } else {
                if reason == EndReason::Stopped {
                    state.ended = Some(EndReason::Stopped);
                }
                false
            }
        };
        if first {
            (self.log)(Level::Info, &format!("capture session {} ended: {}", self.id, reason.name()));
            self.send(Item::End(reason, SystemTime::now()));
        }
        if reason == EndReason::Stopped {
            self.sender.lock().unwrap_or_else(|e| e.into_inner()).take();
        }
    }

    /// Stops the session and waits up to `limit` for its writer to finish.
    pub fn stop(&self, limit: Duration) {
        self.end(EndReason::Stopped);
        let Some(writer) = self.writer.lock().unwrap_or_else(|e| e.into_inner()).take() else { return };
        let deadline = Instant::now() + limit;
        while !writer.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        if writer.is_finished() {
            let _ = writer.join();
        }
    }
}

struct Summary {
    id: String,
    started_at: SystemTime,
    ended_at: Option<SystemTime>,
    end_reason: Option<EndReason>,
    limits: Limits,
}

impl Summary {
    fn json(&self) -> Value {
        let mut map = Map::new();
        map.insert("id".into(), json!(self.id));
        map.insert("startedAt".into(), json!(iso8601(self.started_at)));
        if let Some(at) = self.ended_at {
            map.insert("endedAt".into(), json!(iso8601(at)));
        }
        if let Some(reason) = self.end_reason {
            map.insert("endReason".into(), json!(reason.name()));
        }
        map.insert(
            "limits".into(),
            json!({ "bytes": self.limits.bytes, "requests": self.limits.requests, "seconds": self.limits.seconds }),
        );
        Value::Object(map)
    }
}

fn write_items(
    receiver: mpsc::Receiver<Item>,
    directory: PathBuf,
    mut summary: Summary,
    state: Arc<Mutex<State>>,
    notification: Option<CString>,
    log: Logger,
) {
    let mut files: HashMap<String, File> = HashMap::new();
    let mut index: Option<File> = None;
    let lock = || state.lock().unwrap_or_else(|e| e.into_inner());
    for item in receiver {
        let result: std::io::Result<()> = (|| {
            match item {
                Item::Append { file, data } => {
                    let written = (|| {
                        if !files.contains_key(&file) {
                            files.insert(file.clone(), open_for_appending(&directory.join(&file))?);
                        }
                        files.get_mut(&file).map_or(Ok(()), |f| f.write_all(&data))
                    })();
                    lock().queued -= data.len();
                    written?;
                }
                Item::Record(record) => {
                    if index.is_none() {
                        index = Some(open_for_appending(&directory.join(INDEX_FILE))?);
                    }
                    let mut line = serde_json::to_vec(&record).map_err(std::io::Error::other)?;
                    line.push(b'\n');
                    if let Some(index) = index.as_mut() {
                        index.write_all(&line)?;
                    }
                    if let Some(id) = record.get("id").and_then(Value::as_str) {
                        files.remove(&format!("{id}.request"));
                        files.remove(&format!("{id}.response"));
                    }
                    post(&notification);
                }
                Item::End(reason, at) => {
                    summary.ended_at = Some(at);
                    summary.end_reason = Some(reason);
                    write_atomic(&directory, SUMMARY_FILE, &summary.json())?;
                    post(&notification);
                }
            }
            Ok(())
        })();
        if let Err(e) = result {
            log(Level::Error, &format!("capture write failed: {e}"));
            let first = {
                let mut state = lock();
                let first = state.ended.is_none();
                if first {
                    state.ended = Some(EndReason::WriteFailed);
                }
                first
            };
            if first {
                summary.ended_at = Some(SystemTime::now());
                summary.end_reason = Some(EndReason::WriteFailed);
                let _ = write_atomic(&directory, SUMMARY_FILE, &summary.json());
            }
        }
    }
}

/// Deletes the oldest ended sessions under `root` until what is left fits `retention`.
/// Session ids begin with their start time, so their names sort oldest first; `current`
/// and anything named after it stay.
fn prune(root: &Path, current: &str, retention: Retention, log: &Logger) {
    let Ok(entries) = std::fs::read_dir(root) else { return };
    let mut sessions: Vec<(String, PathBuf, u64)> = entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
        .map(|(name, path)| {
            let size = directory_size(&path);
            (name, path, size)
        })
        .collect();
    sessions.sort_by(|a, b| a.0.cmp(&b.0));
    let mut total: u64 = sessions.iter().map(|s| s.2).sum();
    let mut count = sessions.len();
    let mut removed = 0;
    for (name, path, size) in sessions {
        if total <= retention.bytes && count <= retention.sessions {
            break;
        }
        if name.as_str() >= current || !has_ended(&path) {
            continue;
        }
        if std::fs::remove_dir_all(&path).is_ok() {
            total -= size;
            count -= 1;
            removed += 1;
        }
    }
    if removed > 0 {
        log(Level::Info, &format!("capture: removed {removed} old sessions, {count} left, {}MiB", total >> 20));
    }
}

fn directory_size(path: &Path) -> u64 {
    std::fs::read_dir(path)
        .map(|entries| entries.flatten().filter_map(|e| e.metadata().ok()).filter(|m| m.is_file()).map(|m| m.len()).sum())
        .unwrap_or(0)
}

/// Its summary has an end, or nothing in it changed for `ABANDONED_AFTER`.
fn has_ended(path: &Path) -> bool {
    let summary = std::fs::read(path.join(SUMMARY_FILE)).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok());
    if summary.as_ref().is_some_and(|s| s.get("endedAt").is_some()) {
        return true;
    }
    let newest = std::fs::read_dir(path)
        .map(|entries| entries.flatten().filter_map(|e| e.metadata().ok()?.modified().ok()).max())
        .ok()
        .flatten();
    newest.is_none_or(|t| t.elapsed().is_ok_and(|age| age >= ABANDONED_AFTER))
}

fn open_for_appending(path: &Path) -> std::io::Result<File> {
    OpenOptions::new().create(true).append(true).open(path)
}

fn write_atomic(directory: &Path, name: &str, value: &Value) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(value).map_err(std::io::Error::other)?;
    let temporary = directory.join(format!(".{name}.tmp"));
    std::fs::write(&temporary, bytes)?;
    std::fs::rename(&temporary, directory.join(name))
}

/// Tells the app the index grew (a Darwin notification, which CFNotificationCenter's
/// Darwin center delivers).
fn post(name: &Option<CString>) {
    extern "C" {
        fn notify_post(name: *const std::ffi::c_char) -> u32;
    }
    if let Some(name) = name {
        unsafe { notify_post(name.as_ptr()) };
    }
}

// MARK: - Records

/// One line of `index.jsonl`: a request and its response, or a connection.
#[derive(Clone, Debug, PartialEq)]
pub struct Record {
    pub id: String,
    pub started_at: SystemTime,
    /// The signing identifier of the app that opened the connection.
    pub app: String,
    pub host: String,
    pub method: String,
    pub url: String,
    pub status: Option<i32>,
    /// `http/1.1`, or `h2` once the HTTP/2 relay exists.
    pub protocol: String,
    /// The key exchange each side negotiated, `X25519MLKEM768` for example.
    pub app_key_exchange: Option<String>,
    pub upstream_key_exchange: Option<String>,
    pub request_head_bytes: u64,
    pub request_body_bytes: u64,
    pub response_head_bytes: u64,
    pub response_body_bytes: u64,
    /// The response's media type, `image/webp` for example: its `Content-Type` lowercased,
    /// without parameters.
    pub response_content_type: Option<String>,
    /// When the request was read in full from the app, counted from `started_at`. With
    /// `response_head_milliseconds` this splits the duration into sending the request,
    /// waiting for the server and receiving the response.
    pub request_end_milliseconds: Option<u64>,
    /// When the response head was read from the server, counted from `started_at`.
    pub response_head_milliseconds: Option<u64>,
    pub duration_milliseconds: Option<u64>,
    pub flags: Vec<Flag>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flag {
    /// Part of a body was dropped because writing could not keep up.
    Truncated,
    /// The connection switched protocols after this exchange (WebSocket, CONNECT).
    Upgraded,
    /// The connection ended before the exchange did.
    Incomplete,
    /// A connection record: the app refused the proxy's certificate, so the host's
    /// connections are passed through for the rest of the session.
    Pinned,
    /// A connection record: the server's certificate failed verification, and the app's
    /// handshake was failed in turn.
    UpstreamUntrusted,
    /// A connection record: passed through, as many connections were decrypted already
    /// as the memory budget allows and none closed in time.
    TooManyConnections,
    /// A connection record: passed through for lack of memory.
    LowMemory,
    /// A connection record: passed through, as the app offered no protocol the proxy
    /// relays (its ALPN list is the record's protocol).
    UnsupportedProtocol,
    /// A connection record: passed through, as the host is on the app's bypass list.
    Excluded,
    /// A connection record: the server asked for a client certificate and failed the
    /// handshake without one, so the host's connections are passed through from now on.
    ClientCertificateRequired,
    /// A connection record: neither TLS nor HTTP, forwarded as it was. Written when the
    /// connection ends, with its bytes in the body counts.
    NotHttp,
    /// A connection record: the server spoke first (SMTP, FTP, IMAP), so the connection
    /// was forwarded without waiting for the app. Written when it ends, as `NotHttp` is.
    ServerFirst,
    /// A connection record: a UDP flow, forwarded datagram by datagram. Written when it
    /// ends, once per far end in a capture session, with that far end's bytes.
    Udp,
    /// A connection record: QUIC, which the proxy closes so that the app falls back to
    /// TCP. Written once per host in a capture session.
    Quic,
}

impl Flag {
    fn name(self) -> &'static str {
        match self {
            Flag::Truncated => "truncated",
            Flag::Upgraded => "upgraded",
            Flag::Incomplete => "incomplete",
            Flag::Pinned => "pinned",
            Flag::UpstreamUntrusted => "upstreamUntrusted",
            Flag::TooManyConnections => "tooManyConnections",
            Flag::LowMemory => "lowMemory",
            Flag::UnsupportedProtocol => "unsupportedProtocol",
            Flag::Excluded => "excluded",
            Flag::ClientCertificateRequired => "clientCertificateRequired",
            Flag::NotHttp => "notHTTP",
            Flag::ServerFirst => "serverFirst",
            Flag::Udp => "udp",
            Flag::Quic => "quic",
        }
    }

    /// Marks a record of the connection itself rather than of an exchange.
    fn is_connection(self) -> bool {
        !matches!(self, Flag::Truncated | Flag::Upgraded | Flag::Incomplete)
    }
}

impl Record {
    /// serde_json's map keeps keys sorted, which is how the app's earlier records were
    /// written too.
    pub fn json(&self) -> Value {
        let mut map = Map::new();
        map.insert("id".into(), json!(self.id));
        map.insert("startedAt".into(), json!(iso8601(self.started_at)));
        if !self.app.is_empty() {
            map.insert("app".into(), json!(self.app));
        }
        map.insert("host".into(), json!(self.host));
        map.insert("method".into(), json!(self.method));
        map.insert("url".into(), json!(self.url));
        if let Some(status) = self.status {
            map.insert("status".into(), json!(status));
        }
        map.insert("protocol".into(), json!(self.protocol));
        if let Some(group) = &self.app_key_exchange {
            map.insert("appKeyExchange".into(), json!(group));
        }
        if let Some(group) = &self.upstream_key_exchange {
            map.insert("upstreamKeyExchange".into(), json!(group));
        }
        map.insert("requestHeadBytes".into(), json!(self.request_head_bytes));
        map.insert("requestBodyBytes".into(), json!(self.request_body_bytes));
        map.insert("responseHeadBytes".into(), json!(self.response_head_bytes));
        map.insert("responseBodyBytes".into(), json!(self.response_body_bytes));
        if let Some(media_type) = &self.response_content_type {
            map.insert("responseContentType".into(), json!(media_type));
        }
        if let Some(ms) = self.request_end_milliseconds {
            map.insert("requestEndMilliseconds".into(), json!(ms));
        }
        if let Some(ms) = self.response_head_milliseconds {
            map.insert("responseHeadMilliseconds".into(), json!(ms));
        }
        if let Some(ms) = self.duration_milliseconds {
            map.insert("durationMilliseconds".into(), json!(ms));
        }
        map.insert("flags".into(), Value::Array(self.flags.iter().map(|f| json!(f.name())).collect()));
        Value::Object(map)
    }

    pub fn is_connection_record(&self) -> bool {
        self.flags.iter().any(|f| f.is_connection())
    }

    fn finish(&mut self, now: SystemTime) {
        self.duration_milliseconds = Some(self.milliseconds_until(now));
    }

    fn milliseconds_until(&self, now: SystemTime) -> u64 {
        now.duration_since(self.started_at).unwrap_or_default().as_millis() as u64
    }
}

/// The name of a TLS NamedGroup code point.
pub fn key_exchange_name(group: u16) -> Option<String> {
    Some(match group {
        0 => return None,
        0x11EC => "X25519MLKEM768".into(),
        0x001D => "X25519".into(),
        0x0017 => "secp256r1".into(),
        0x0018 => "secp384r1".into(),
        0x0019 => "secp521r1".into(),
        other => format!("0x{other:04X}"),
    })
}

/// What the writer should do with an assembled piece.
#[derive(Debug, PartialEq)]
pub enum Action {
    /// Append to `<record_id>.request` or `.response`. Refusing it marks the record
    /// truncated (`Assembler::mark_truncated`).
    Append { record_id: String, file: String, data: Vec<u8> },
    /// The exchange is over: write its index line. Boxed, as a record is several times
    /// the size of an append.
    Record(Box<Record>),
}

struct Open {
    record: Record,
}

/// Turns one connection's framer events into body pieces and index records.
pub struct Assembler {
    pub connection_id: u64,
    /// The TLS server name, used when a request has no Host header.
    pub server_name: String,
    /// The signing identifier of the app that opened the connection.
    pub app: String,
    /// `https` for a decrypted connection, `http` for plain HTTP, `tcp` for anything else;
    /// the scheme of the records' URLs.
    pub scheme: &'static str,
    /// The server's port, in URLs when it is not the scheme's default.
    pub port: u16,
    pub protocol: String,
    pub app_key_exchange: Option<String>,
    pub upstream_key_exchange: Option<String>,
    /// False once the capture session is over: exchanges already open are still
    /// recorded, new ones are not.
    pub accepts_new_exchanges: bool,
    open: HashMap<u64, Open>,
}

impl Assembler {
    pub fn new(connection_id: u64, server_name: String) -> Assembler {
        Assembler {
            connection_id,
            server_name,
            app: String::new(),
            scheme: "https",
            port: 443,
            protocol: "http/1.1".into(),
            app_key_exchange: None,
            upstream_key_exchange: None,
            accepts_new_exchanges: true,
            open: HashMap::new(),
        }
    }

    /// Hands what `event` makes to the session; a part it refuses marks its record
    /// truncated. Once the session is over, no new exchange is recorded.
    pub fn record(&mut self, session: &CaptureSession, event: Event, now: SystemTime) {
        if self.accepts_new_exchanges && !session.is_active() {
            self.accepts_new_exchanges = false;
        }
        for action in self.consume(event, now) {
            let truncated = match &action {
                Action::Append { record_id, .. } => Some(record_id.clone()),
                Action::Record(_) => None,
            };
            if !session.offer(action) {
                if let Some(record_id) = truncated {
                    self.mark_truncated(&record_id);
                }
            }
        }
    }

    pub fn consume(&mut self, event: Event, now: SystemTime) -> Vec<Action> {
        let sequence = event.sequence;
        match event.kind {
            EventKind::RequestHead => {
                if !self.accepts_new_exchanges {
                    return Vec::new();
                }
                let head = Head::parse(&event.data);
                let host = head.header("host").map(host_without_port).unwrap_or_else(|| self.server_name.clone());
                let id = format!("{}-{}", self.connection_id, sequence);
                let record = Record {
                    id: id.clone(),
                    started_at: now,
                    app: self.app.clone(),
                    url: url(self.scheme, head.target.as_deref().unwrap_or(""), &self.authority(&host)),
                    host,
                    method: head.method.unwrap_or_default(),
                    status: None,
                    protocol: self.protocol.clone(),
                    app_key_exchange: self.app_key_exchange.clone(),
                    upstream_key_exchange: self.upstream_key_exchange.clone(),
                    request_head_bytes: event.data.len() as u64,
                    request_body_bytes: 0,
                    response_head_bytes: 0,
                    response_body_bytes: 0,
                    response_content_type: None,
                    request_end_milliseconds: None,
                    response_head_milliseconds: None,
                    duration_milliseconds: None,
                    flags: Vec::new(),
                };
                self.open.insert(sequence, Open { record });
                vec![Action::Append { record_id: id.clone(), file: format!("{id}.request"), data: event.data }]
            }
            EventKind::RequestBody => self.append(sequence, event.data, true),
            EventKind::RequestEnd => {
                if let Some(entry) = self.open.get_mut(&sequence) {
                    let at = entry.record.milliseconds_until(now);
                    entry.record.request_end_milliseconds.get_or_insert(at);
                }
                Vec::new()
            }
            EventKind::ResponseHead => {
                let Some(entry) = self.open.get_mut(&sequence) else { return Vec::new() };
                entry.record.status = Some(event.status);
                entry.record.response_head_bytes = event.data.len() as u64;
                let content_type = Head::parse(&event.data).header("content-type").and_then(media_type);
                entry.record.response_content_type = content_type;
                let at = entry.record.milliseconds_until(now);
                entry.record.response_head_milliseconds.get_or_insert(at);
                let id = entry.record.id.clone();
                vec![Action::Append { record_id: id.clone(), file: format!("{id}.response"), data: event.data }]
            }
            EventKind::ResponseBody => self.append(sequence, event.data, false),
            EventKind::ResponseEnd => self.close(sequence, now, None),
            EventKind::Upgraded => self.close(sequence, now, Some(Flag::Upgraded)),
            EventKind::Abandoned => self.close(sequence, now, Some(Flag::Incomplete)),
        }
    }

    fn append(&mut self, sequence: u64, data: Vec<u8>, request: bool) -> Vec<Action> {
        let Some(entry) = self.open.get_mut(&sequence) else { return Vec::new() };
        let id = entry.record.id.clone();
        if request {
            entry.record.request_body_bytes += data.len() as u64;
            vec![Action::Append { record_id: id.clone(), file: format!("{id}.request"), data }]
        } else {
            entry.record.response_body_bytes += data.len() as u64;
            vec![Action::Append { record_id: id.clone(), file: format!("{id}.response"), data }]
        }
    }

    /// `host`, with the port when it is not the scheme's default.
    fn authority(&self, host: &str) -> String {
        let default = match self.scheme {
            "https" => 443,
            "http" => 80,
            _ => 0,
        };
        let bracketed = if host.contains(':') && !host.starts_with('[') { format!("[{host}]") } else { host.to_string() };
        if self.port == default {
            bracketed
        } else {
            format!("{bracketed}:{}", self.port)
        }
    }

    /// A record for the connection itself rather than an exchange: `CONNECT` to the
    /// server name, carrying `flag`.
    pub fn connection_record(&self, flag: Flag, started_at: SystemTime, now: SystemTime) -> Record {
        let mut record = Record {
            id: format!("{}-connection", self.connection_id),
            started_at,
            app: self.app.clone(),
            host: self.server_name.clone(),
            method: "CONNECT".into(),
            url: format!("{}://{}", self.scheme, self.authority(&self.server_name)),
            status: None,
            protocol: self.protocol.clone(),
            app_key_exchange: self.app_key_exchange.clone(),
            upstream_key_exchange: self.upstream_key_exchange.clone(),
            request_head_bytes: 0,
            request_body_bytes: 0,
            response_head_bytes: 0,
            response_body_bytes: 0,
            response_content_type: None,
            request_end_milliseconds: None,
            response_head_milliseconds: None,
            duration_milliseconds: None,
            flags: vec![flag],
        };
        record.finish(now);
        record
    }

    pub fn mark_truncated(&mut self, record_id: &str) {
        if let Some(entry) = self.open.values_mut().find(|e| e.record.id == record_id) {
            if !entry.record.flags.contains(&Flag::Truncated) {
                entry.record.flags.push(Flag::Truncated);
            }
        }
    }

    /// The connection ended: every exchange still open is written as incomplete.
    pub fn finish(&mut self, now: SystemTime) -> Vec<Action> {
        let mut keys: Vec<u64> = self.open.keys().copied().collect();
        keys.sort_unstable();
        keys.into_iter().flat_map(|k| self.close(k, now, Some(Flag::Incomplete))).collect()
    }

    fn close(&mut self, sequence: u64, now: SystemTime, flag: Option<Flag>) -> Vec<Action> {
        let Some(mut entry) = self.open.remove(&sequence) else { return Vec::new() };
        entry.record.flags.extend(flag);
        entry.record.finish(now);
        vec![Action::Record(Box::new(entry.record))]
    }
}

fn host_without_port(value: &str) -> String {
    if value.starts_with('[') {
        return match value.find(']') {
            Some(end) => value[..=end].to_string(),
            None => value.to_string(),
        };
    }
    value.split(':').next().unwrap_or(value).to_string()
}

/// `authority` is the host, with a port that is not the scheme's default.
fn url(scheme: &str, target: &str, authority: &str) -> String {
    if target.starts_with("http://") || target.starts_with("https://") {
        target.to_string()
    } else if target == "*" || !target.starts_with('/') {
        // `*` (OPTIONS) and an authority (CONNECT) name no path.
        format!("{scheme}://{authority}")
    } else {
        format!("{scheme}://{authority}{target}")
    }
}

/// The few parts of an HTTP/1.1 head a record needs.
struct Head {
    method: Option<String>,
    target: Option<String>,
    headers: Vec<(String, String)>,
}

impl Head {
    fn parse(data: &[u8]) -> Head {
        let text = String::from_utf8_lossy(data);
        let mut lines = text.split("\r\n");
        let start = lines.next().unwrap_or("");
        let parts: Vec<&str> = start.splitn(3, ' ').filter(|p| !p.is_empty()).collect();
        let (method, target) = if parts.len() >= 2 && !parts[0].starts_with("HTTP/") {
            (Some(parts[0].to_string()), Some(parts[1].to_string()))
        } else {
            (None, None)
        };
        let headers = lines
            .filter_map(|line| {
                let (name, value) = line.split_once(':')?;
                Some((name.trim().to_ascii_lowercase(), value.trim().to_string()))
            })
            .collect();
        Head { method, target, headers }
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }
}

/// `text/html; charset=utf-8` → `text/html`; nil when nothing is left.
fn media_type(value: &str) -> Option<String> {
    let media_type = value.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    (!media_type.is_empty()).then_some(media_type)
}

// MARK: - Time

/// `2026-12-20T05:30:07.123Z`.
pub fn iso8601(time: SystemTime) -> String {
    let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let (date, clock) = civil(since.as_secs());
    format!("{date}T{clock}.{:03}Z", since.subsec_millis())
}

/// `2026-12-20T053007Z`.
fn compact_stamp(time: SystemTime) -> String {
    let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let (date, clock) = civil(since.as_secs());
    format!("{date}T{}Z", clock.replace(':', ""))
}

/// `YYYY-MM-DD` and `hh:mm:ss` in UTC (Howard Hinnant's days-to-civil).
fn civil(seconds: u64) -> (String, String) {
    let days = (seconds / 86_400) as i64;
    let rest = seconds % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (
        format!("{year:04}-{month:02}-{day:02}"),
        format!("{:02}:{:02}:{:02}", rest / 3600, rest % 3600 / 60, rest % 60),
    )
}

fn random_u16() -> u16 {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().subsec_nanos();
    (nanos ^ std::process::id().rotate_left(16)) as u16 ^ (nanos >> 16) as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(kind: EventKind, sequence: u64, status: i32, data: &[u8]) -> Event {
        Event { kind, sequence, status, data: data.to_vec() }
    }

    /// A directory of the test's own: tests run in parallel, and a shared name let one
    /// test delete another's files.
    fn scratch_root(test: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("xmitm-capture-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        root
    }

    fn at(ms: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_millis(1_766_208_607_000 + ms)
    }

    #[test]
    fn times_are_utc_iso8601() {
        assert_eq!(iso8601(at(123)), "2025-12-20T05:30:07.123Z");
        assert_eq!(compact_stamp(at(0)), "2025-12-20T053007Z");
        assert_eq!(iso8601(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
        assert_eq!(civil(951_782_400).0, "2000-02-29");
    }

    #[test]
    fn an_exchange_becomes_files_and_one_record() {
        let mut a = Assembler::new(7, "sni.test".into());
        a.app_key_exchange = key_exchange_name(0x11EC);
        let head = b"POST /upload?x=1 HTTP/1.1\r\nHost: api.test:8443\r\n\r\n";
        let actions = a.consume(event(EventKind::RequestHead, 0, 0, head), at(0));
        assert_eq!(actions, vec![Action::Append { record_id: "7-0".into(), file: "7-0.request".into(), data: head.to_vec() }]);
        a.consume(event(EventKind::RequestBody, 0, 0, b"abc"), at(1));
        a.consume(event(EventKind::RequestEnd, 0, 0, b""), at(4));
        let response = b"HTTP/1.1 201 Created\r\nContent-Type: Application/JSON ; charset=utf-8\r\n\r\n";
        a.consume(event(EventKind::ResponseHead, 0, 201, response), at(31));
        a.consume(event(EventKind::ResponseBody, 0, 0, b"ok"), at(33));
        let actions = a.consume(event(EventKind::ResponseEnd, 0, 0, b""), at(40));
        let [Action::Record(record)] = actions.as_slice() else { panic!("{actions:?}") };
        assert_eq!(record.host, "api.test");
        assert_eq!(record.url, "https://api.test/upload?x=1");
        assert_eq!(record.method, "POST");
        assert_eq!(record.status, Some(201));
        assert_eq!((record.request_body_bytes, record.response_body_bytes), (3, 2));
        assert_eq!(record.duration_milliseconds, Some(40));
        assert_eq!((record.request_end_milliseconds, record.response_head_milliseconds), (Some(4), Some(31)));
        let json = serde_json::to_string(&record.json()).unwrap();
        assert!(json.starts_with(r#"{"appKeyExchange":"X25519MLKEM768","durationMilliseconds":40,"flags":[]"#), "{json}");
        assert!(json.contains(r#""url":"https://api.test/upload?x=1""#), "slashes stay unescaped: {json}");
        assert!(json.contains(r#""requestEndMilliseconds":4,"#), "{json}");
        assert!(json.contains(r#""responseHeadMilliseconds":31,"#), "{json}");
        assert!(json.contains(r#""responseContentType":"application/json","#), "{json}");
        assert!(!json.contains("upstreamKeyExchange"), "absent values are left out: {json}");
    }

    #[test]
    fn the_server_name_stands_in_for_a_missing_host_header() {
        let mut a = Assembler::new(1, "sni.test".into());
        a.consume(event(EventKind::RequestHead, 0, 0, b"GET / HTTP/1.1\r\n\r\n"), at(0));
        let actions = a.finish(at(5));
        let [Action::Record(record)] = actions.as_slice() else { panic!() };
        assert_eq!(record.host, "sni.test");
        assert_eq!(record.flags, vec![Flag::Incomplete]);
        assert_eq!((record.request_end_milliseconds, record.response_head_milliseconds), (None, None));
    }

    #[test]
    fn truncation_and_upgrades_are_flagged() {
        let mut a = Assembler::new(2, "s.test".into());
        a.consume(event(EventKind::RequestHead, 0, 0, b"GET /ws HTTP/1.1\r\nHost: [::1]:80\r\n\r\n"), at(0));
        a.mark_truncated("2-0");
        a.mark_truncated("2-0");
        let actions = a.consume(event(EventKind::Upgraded, 0, 0, b""), at(1));
        let [Action::Record(record)] = actions.as_slice() else { panic!() };
        assert_eq!(record.host, "[::1]");
        assert_eq!(record.flags, vec![Flag::Truncated, Flag::Upgraded]);
    }

    #[test]
    fn a_closed_session_takes_no_new_exchanges() {
        let mut a = Assembler::new(3, "s.test".into());
        a.accepts_new_exchanges = false;
        assert!(a.consume(event(EventKind::RequestHead, 0, 0, b"GET / HTTP/1.1\r\n\r\n"), at(0)).is_empty());
        assert!(a.consume(event(EventKind::ResponseEnd, 0, 0, b""), at(0)).is_empty());
    }

    #[test]
    fn a_session_writes_its_files_and_ends_at_the_request_limit() {
        let root = scratch_root("a_session_writes_its_files_and_ends_at_the_request_limit");
        let limits = Limits { seconds: 60, requests: 1, bytes: 1 << 20 };
        let log: Logger = Arc::new(|_, _| {});
        let session = CaptureSession::start(&root, limits, Retention::default(), None, log).unwrap();
        assert!(session.offer(Action::Append { record_id: "1-0".into(), file: "1-0.request".into(), data: b"GET".to_vec() }));
        let mut a = Assembler::new(1, "s.test".into());
        a.consume(event(EventKind::RequestHead, 0, 0, b"GET / HTTP/1.1\r\n\r\n"), at(0));
        let Some(Action::Record(record)) = a.finish(at(1)).into_iter().next() else { panic!() };
        assert!(session.offer(Action::Record(record)));
        assert!(!session.is_active(), "one request was the limit");
        assert!(!session.offer(Action::Append { record_id: "x".into(), file: "x".into(), data: vec![1] }));
        session.stop(Duration::from_secs(2));
        let directory = root.join(&session.id);
        assert_eq!(std::fs::read(directory.join("1-0.request")).unwrap(), b"GET");
        let index = std::fs::read_to_string(directory.join(INDEX_FILE)).unwrap();
        assert_eq!(index.lines().count(), 1);
        let summary: Value = serde_json::from_slice(&std::fs::read(directory.join(SUMMARY_FILE)).unwrap()).unwrap();
        assert_eq!(summary["endReason"], "requests");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn body_pieces_past_the_byte_limit_are_refused() {
        let root = scratch_root("body_pieces_past_the_byte_limit_are_refused");
        let limits = Limits { seconds: 60, requests: 10, bytes: 4 };
        let log: Logger = Arc::new(|_, _| {});
        let session = CaptureSession::start(&root, limits, Retention::default(), None, log).unwrap();
        let piece = |data: &[u8]| Action::Append { record_id: "1-0".into(), file: "1-0.response".into(), data: data.to_vec() };
        assert!(session.offer(piece(b"abc")));
        assert!(!session.offer(piece(b"de")));
        assert!(!session.is_active());
        session.stop(Duration::from_secs(2));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn connection_records_do_not_count_toward_the_request_limit() {
        let root = scratch_root("connection_records_do_not_count_toward_the_request_limit");
        let limits = Limits { seconds: 60, requests: 1, bytes: 1 << 20 };
        let log: Logger = Arc::new(|_, _| {});
        let session = CaptureSession::start(&root, limits, Retention::default(), None, log).unwrap();
        let a = Assembler::new(1, "s.test".into());
        let record = a.connection_record(Flag::TooManyConnections, at(0), at(1));
        assert!(record.is_connection_record());
        assert!(session.offer(Action::Record(Box::new(record))));
        assert!(session.is_active(), "a connection record is not a request");
        assert!(session.note_once("pinned s.test") && !session.note_once("pinned s.test"));
        session.stop(Duration::from_secs(2));
        assert!(!session.is_renewable(), "a stopped session stays stopped");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_session_that_reached_a_limit_can_be_renewed() {
        let root = scratch_root("a_session_that_reached_a_limit_can_be_renewed");
        let limits = Limits { seconds: 60, requests: 10, bytes: 2 };
        let log: Logger = Arc::new(|_, _| {});
        let session = CaptureSession::start(&root, limits, Retention::default(), None, log).unwrap();
        assert!(!session.is_renewable());
        assert!(!session.offer(Action::Append { record_id: "1-0".into(), file: "1-0.response".into(), data: vec![0; 3] }));
        assert!(session.is_renewable());
        session.stop(Duration::from_secs(2));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_new_session_deletes_the_oldest_ended_ones_beyond_the_retention() {
        let root = scratch_root("a_new_session_deletes_the_oldest_ended_ones_beyond_the_retention");
        let old = |name: &str, ended: bool, size: usize| {
            let directory = root.join(name);
            std::fs::create_dir_all(&directory).unwrap();
            let summary = if ended { json!({"id": name, "endedAt": "x"}) } else { json!({"id": name}) };
            std::fs::write(directory.join(SUMMARY_FILE), summary.to_string()).unwrap();
            std::fs::write(directory.join("1-0.response"), vec![0u8; size]).unwrap();
        };
        old("2026-01-01T000000Z-1", true, 3000);
        old("2026-01-02T000000Z-1", false, 3000);
        old("2026-01-03T000000Z-1", true, 3000);
        old("2026-01-04T000000Z-1", true, 3000);
        let log: Logger = Arc::new(|_, _| {});
        let retention = Retention { bytes: 7000, sessions: 100 };
        let session = CaptureSession::start(&root, Limits::default(), retention, None, log).unwrap();
        session.stop(Duration::from_secs(2));
        let mut left: Vec<String> =
            std::fs::read_dir(&root).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        left.sort();
        // The oldest ended one and the next ended one go; the one still being written
        // (no end, just modified) and the newest stay.
        assert_eq!(left, vec!["2026-01-02T000000Z-1".to_string(), "2026-01-04T000000Z-1".into(), session.id.clone()]);
        let _ = std::fs::remove_dir_all(&root);
    }
}
