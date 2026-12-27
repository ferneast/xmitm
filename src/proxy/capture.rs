//! The capture session: what decrypted connections carried, written to a directory the
//! host's app reads.
//!
//! A proxy writes one session, from its start to its stop. The session's directory holds
//! `session.json`, the index files in `index/` (one record per line, for a request and its
//! response) and the message files: `<id>.request` and `<id>.response`, each the message
//! head followed by its body as transferred (transfer coding removed, content coding kept).
//! A connection that is only forwarded gets a record as it opens and another with the same
//! id once it ends, which takes the first one's place.
//! Connections hand pieces over without waiting; one thread writes them in order, and what
//! would push its queue past `QUEUE_LIMIT` is refused, so a slow disk truncates a body
//! instead of holding a connection back.
//!
//! The session keeps the records of its last while, the window. The index is cut into
//! segments of about a minute, and once a segment's newest record is older than the window,
//! the segment goes with its records' messages: nothing is held in memory for each record,
//! and nothing is written again but the records of connections still open. The oldest ended
//! sessions, then the oldest segments, also go when the capture directory outgrows its
//! `Retention`.

use std::collections::{HashMap, VecDeque};
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Map, Value};

use crate::http1::{Event, EventKind};
use crate::proxy::host::Level;

pub const QUEUE_LIMIT: usize = 1 << 20;
/// What is recorded of one message's body. One long download would otherwise push out
/// everything else the session holds.
pub const BODY_LIMIT: u64 = 100 << 20;
/// How long a session keeps a record, unless the host says otherwise.
pub const DEFAULT_WINDOW: Duration = Duration::from_secs(1800);
const INDEX_DIRECTORY: &str = "index";
const SUMMARY_FILE: &str = "session.json";
/// How long one index file takes new records, and so how much later than the window a
/// record may go.
const SEGMENT_AGE: Duration = Duration::from_secs(60);
/// An index file also ends once its records hold this part of the retention's bytes, so
/// that making room does not delete much more than is needed.
const SEGMENTS_IN_RETENTION: u64 = 20;

pub type Logger = Arc<dyn Fn(Level, &str) + Send + Sync>;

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
    Stopped,
    WriteFailed,
}

impl EndReason {
    fn name(self) -> &'static str {
        match self {
            EndReason::Stopped => "stopped",
            EndReason::WriteFailed => "writeFailed",
        }
    }
}

enum Item {
    Append { file: String, data: Vec<u8> },
    Record(Value),
    Window(Duration),
    End(EndReason),
}

#[derive(Default)]
struct State {
    queued: usize,
    /// What the session holds, queued pieces included.
    bytes: u64,
    ended: Option<EndReason>,
    /// Keys `note_once` has seen, and when.
    noted: HashMap<String, SystemTime>,
    /// The keys of the connections open now that are recorded, by record id.
    open: HashMap<String, String>,
}

fn locked(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(|e| e.into_inner())
}

pub struct CaptureSession {
    pub id: String,
    byte_limit: u64,
    state: Arc<Mutex<State>>,
    sender: Mutex<Option<mpsc::Sender<Item>>>,
    writer: Mutex<Option<JoinHandle<()>>>,
    log: Logger,
}

impl CaptureSession {
    /// None when the session's directory cannot be created.
    pub fn start(
        root: &Path,
        window: Duration,
        retention: Retention,
        notification: Option<String>,
        log: Logger,
    ) -> Option<Arc<CaptureSession>> {
        let state = Arc::new(Mutex::new(State::default()));
        let notification = notification.and_then(|n| CString::new(n).ok());
        let writer = match Writer::new(root, window, retention, state.clone(), notification, log.clone(), SystemTime::now())
        {
            Ok(writer) => writer,
            Err(e) => {
                log(Level::Error, &format!("capture session not created: {e}"));
                return None;
            }
        };
        let id = writer.summary.id.clone();
        log(Level::Info, &format!("capture session {id} window={}s", window.as_secs()));
        let (sender, receiver) = mpsc::channel();
        let thread =
            std::thread::Builder::new().name("xmitm-capture".into()).spawn(move || writer.run(receiver)).ok()?;
        Some(Arc::new(CaptureSession {
            id,
            byte_limit: retention.bytes,
            state,
            sender: Mutex::new(Some(sender)),
            writer: Mutex::new(Some(thread)),
            log,
        }))
    }

    fn send(&self, item: Item) {
        if let Some(sender) = self.sender.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            let _ = sender.send(item);
        }
    }

    /// Keeps records for `window` from now on; a shorter one deletes what it leaves out.
    pub fn set_window(&self, window: Duration) {
        self.send(Item::Window(window));
    }

    /// True the first time `key` is noted, and again once what was recorded then is gone.
    pub fn note_once(&self, key: &str) -> bool {
        let mut state = locked(&self.state);
        if state.noted.contains_key(key) {
            return false;
        }
        state.noted.insert(key.to_string(), SystemTime::now());
        true
    }

    /// Records a connection from now until the returned value is dropped. None when a
    /// connection is recorded under `key` already, or the session is over.
    pub fn open_connection(self: &Arc<Self>, key: String, record: Record) -> Option<OpenConnection> {
        if !self.is_active() || !self.note_once(&key) {
            return None;
        }
        locked(&self.state).open.insert(record.id.clone(), key);
        let mut opening = record.clone();
        opening.duration_milliseconds = None;
        opening.flags.push(Flag::Open);
        self.offer(Action::Record(Box::new(opening)));
        Some(OpenConnection { session: self.clone(), record, up: 0, down: 0 })
    }

    /// False once the session was stopped or writing it failed.
    pub fn is_active(&self) -> bool {
        locked(&self.state).ended.is_none()
    }

    /// False when refused: a body piece that would overfill the queue or the disk space,
    /// or anything after the session ended.
    pub fn offer(&self, action: Action) -> bool {
        match action {
            Action::Append { file, data, .. } => {
                {
                    let mut state = locked(&self.state);
                    // The writer makes room once a piece takes the session past its limit;
                    // it is behind by as much as the queue holds.
                    let full = state.bytes + data.len() as u64 > self.byte_limit + QUEUE_LIMIT as u64;
                    if state.ended.is_some() || full || state.queued + data.len() > QUEUE_LIMIT {
                        return false;
                    }
                    state.queued += data.len();
                    state.bytes += data.len() as u64;
                }
                self.send(Item::Append { file, data });
                true
            }
            Action::Record(record) => {
                if !self.is_active() {
                    return false;
                }
                self.send(Item::Record(record.json()));
                true
            }
        }
    }

    /// Stops the session and waits up to `limit` for its writer to finish.
    pub fn stop(&self, limit: Duration) {
        let first = locked(&self.state).ended.replace(EndReason::Stopped).is_none();
        if first {
            (self.log)(Level::Info, &format!("capture session {} ended: {}", self.id, EndReason::Stopped.name()));
            self.send(Item::End(EndReason::Stopped));
        }
        self.sender.lock().unwrap_or_else(|e| e.into_inner()).take();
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

/// A forwarded connection's record while the connection is open. However that ends, a stop
/// of the proxy included, dropping this writes the record again with its duration and bytes.
pub struct OpenConnection {
    session: Arc<CaptureSession>,
    record: Record,
    /// Bytes from the app, and to it.
    pub up: u64,
    pub down: u64,
}

impl Drop for OpenConnection {
    fn drop(&mut self) {
        let now = SystemTime::now();
        {
            let mut state = locked(&self.session.state);
            if let Some(key) = state.open.remove(&self.record.id) {
                // Noted for as long as this record is kept, not the one it replaces.
                state.noted.insert(key, now);
            }
        }
        let mut record = self.record.clone();
        record.request_body_bytes = self.up;
        record.response_body_bytes = self.down;
        record.finish(now);
        self.session.offer(Action::Record(Box::new(record)));
    }
}

struct Summary {
    id: String,
    started_at: SystemTime,
    ended_at: Option<SystemTime>,
    end_reason: Option<EndReason>,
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
        Value::Object(map)
    }
}

/// An index file, and the messages of its records.
struct Segment {
    path: PathBuf,
    started: SystemTime,
    /// When its newest record was written.
    newest: SystemTime,
    bytes: u64,
}

/// A message file an open exchange still appends to.
struct MessageFile {
    file: File,
    bytes: u64,
}

/// The session's files. Runs on a thread of its own; `now` is passed in for the tests.
struct Writer {
    root: PathBuf,
    directory: PathBuf,
    summary: Summary,
    window: Duration,
    retention: Retention,
    state: Arc<Mutex<State>>,
    notification: Option<CString>,
    log: Logger,
    messages: HashMap<String, MessageFile>,
    /// Oldest first; the last one takes the new records.
    segments: VecDeque<Segment>,
    /// The last segment's file.
    index: Option<File>,
    segments_made: u32,
    /// What the other sessions under `root` hold.
    others: u64,
}

impl Writer {
    fn new(
        root: &Path,
        window: Duration,
        retention: Retention,
        state: Arc<Mutex<State>>,
        notification: Option<CString>,
        log: Logger,
        now: SystemTime,
    ) -> std::io::Result<Writer> {
        // 2026-12-20T153000Z-41023: sorts by start time, and stays a valid file name.
        let id = format!("{}-{}", compact_stamp(now), random_u16());
        let directory = root.join(&id);
        let summary = Summary { id, started_at: now, ended_at: None, end_reason: None };
        std::fs::create_dir_all(directory.join(INDEX_DIRECTORY))?;
        write_atomic(&directory, SUMMARY_FILE, &summary.json())?;
        Ok(Writer {
            root: root.to_path_buf(),
            directory,
            summary,
            window,
            retention,
            state,
            notification,
            log,
            messages: HashMap::new(),
            segments: VecDeque::new(),
            index: None,
            segments_made: 0,
            others: 0,
        })
    }

    fn run(mut self, receiver: mpsc::Receiver<Item>) {
        self.prune_others();
        loop {
            let item = match self.time_to_next_deletion(SystemTime::now()) {
                Some(wait) => match receiver.recv_timeout(wait) {
                    Ok(item) => Some(item),
                    Err(RecvTimeoutError::Timeout) => None,
                    Err(RecvTimeoutError::Disconnected) => break,
                },
                None => match receiver.recv() {
                    Ok(item) => Some(item),
                    Err(_) => break,
                },
            };
            let now = SystemTime::now();
            if let Some(item) = item {
                if let Err(e) = self.write(item, now) {
                    self.fail(e, now);
                }
            }
            self.delete_old(now);
        }
    }

    /// None while there is nothing to wait for.
    fn time_to_next_deletion(&self, now: SystemTime) -> Option<Duration> {
        if self.summary.ended_at.is_some() {
            return None;
        }
        let due = self.segments.front()?.newest + self.window;
        Some(due.duration_since(now).unwrap_or_default().max(Duration::from_secs(1)))
    }

    fn write(&mut self, item: Item, now: SystemTime) -> std::io::Result<()> {
        match item {
            Item::Append { file, data } => {
                locked(&self.state).queued -= data.len();
                if !self.messages.contains_key(&file) {
                    let opened = open_for_appending(&self.directory.join(&file))?;
                    self.messages.insert(file.clone(), MessageFile { file: opened, bytes: 0 });
                }
                if let Some(message) = self.messages.get_mut(&file) {
                    message.file.write_all(&data)?;
                    message.bytes += data.len() as u64;
                }
            }
            Item::Record(record) => {
                self.write_record(&record, now)?;
                post(&self.notification);
            }
            Item::Window(window) => {
                if window != self.window {
                    self.window = window;
                    (self.log)(Level::Info, &format!("capture window={}s", window.as_secs()));
                }
            }
            Item::End(reason) => {
                self.delete_old(now);
                self.end(reason, now)?;
                post(&self.notification);
            }
        }
        Ok(())
    }

    fn write_record(&mut self, record: &Value, now: SystemTime) -> std::io::Result<()> {
        let mut line = serde_json::to_vec(record).map_err(std::io::Error::other)?;
        line.push(b'\n');
        let segment_limit = self.retention.bytes / SEGMENTS_IN_RETENTION;
        let takes_more = self.segments.back().is_some_and(|s| {
            s.bytes < segment_limit && now.duration_since(s.started).is_ok_and(|age| age < SEGMENT_AGE)
        });
        if !takes_more {
            self.segments_made += 1;
            let path = self.directory.join(INDEX_DIRECTORY).join(format!("{:06}.jsonl", self.segments_made));
            self.index = Some(open_for_appending(&path)?);
            self.segments.push_back(Segment { path, started: now, newest: now, bytes: 0 });
        }
        if let Some(index) = self.index.as_mut() {
            index.write_all(&line)?;
        }
        locked(&self.state).bytes += line.len() as u64;
        let messages: u64 =
            message_names(record).into_iter().flatten().filter_map(|n| self.messages.remove(&n)).map(|m| m.bytes).sum();
        if let Some(segment) = self.segments.back_mut() {
            segment.newest = now;
            segment.bytes += line.len() as u64 + messages;
        }
        Ok(())
    }

    fn end(&mut self, reason: EndReason, now: SystemTime) -> std::io::Result<()> {
        self.summary.ended_at = Some(now);
        self.summary.end_reason = Some(reason);
        write_atomic(&self.directory, SUMMARY_FILE, &self.summary.json())
    }

    fn fail(&mut self, error: std::io::Error, now: SystemTime) {
        (self.log)(Level::Error, &format!("capture write failed: {error}"));
        locked(&self.state).ended.get_or_insert(EndReason::WriteFailed);
        if self.summary.ended_at.is_none() {
            let _ = self.end(EndReason::WriteFailed, now);
        }
    }

    /// Deletes the segments past the window, then what the retention has no room for, and
    /// writes the records of connections still open again. An ended session stays as it is.
    fn delete_old(&mut self, now: SystemTime) {
        if self.summary.ended_at.is_some() {
            return;
        }
        let before = self.segments.len();
        let mut still_open = Vec::new();
        while self
            .segments
            .front()
            .is_some_and(|s| now.duration_since(s.newest).is_ok_and(|age| age >= self.window))
        {
            still_open.append(&mut self.delete_oldest_segment());
        }
        if self.is_over_retention() && self.others > 0 {
            self.prune_others();
        }
        while self.is_over_retention() && !self.segments.is_empty() {
            still_open.append(&mut self.delete_oldest_segment());
        }
        let deleted = before - self.segments.len();
        if deleted == 0 {
            return;
        }
        (self.log)(Level::Debug, &format!("capture: deleted {deleted} old index files"));
        for (key, record) in still_open {
            if let Err(e) = self.write_record(&record, now) {
                return self.fail(e, now);
            }
            locked(&self.state).noted.insert(key, now);
        }
        post(&self.notification);
    }

    fn is_over_retention(&self) -> bool {
        locked(&self.state).bytes + self.others > self.retention.bytes
    }

    /// Returns its records of connections still open, with the keys they are noted under.
    fn delete_oldest_segment(&mut self) -> Vec<(String, Value)> {
        let mut still_open = Vec::new();
        let Some(segment) = self.segments.pop_front() else { return still_open };
        if self.segments.is_empty() {
            self.index = None;
        }
        // The index goes first, so that its reader does not list what is being deleted.
        let index = File::open(&segment.path);
        let _ = std::fs::remove_file(&segment.path);
        if let Ok(index) = index {
            for line in BufReader::new(index).lines().map_while(Result::ok) {
                let Ok(record) = serde_json::from_str::<Value>(&line) else { continue };
                for name in message_names(&record).into_iter().flatten() {
                    let _ = std::fs::remove_file(self.directory.join(name));
                }
                let key = record.get("id").and_then(Value::as_str).and_then(|id| locked(&self.state).open.get(id).cloned());
                if let Some(key) = key {
                    still_open.push((key, record));
                }
            }
        }
        let mut state = locked(&self.state);
        state.bytes = state.bytes.saturating_sub(segment.bytes);
        state.noted.retain(|_, at| *at > segment.newest);
        still_open
    }

    /// Deletes the oldest ended sessions under `root` until everything fits the retention.
    /// Session ids begin with their start time, so their names sort oldest first; this
    /// session and anything named after it stay.
    fn prune_others(&mut self) {
        let Ok(entries) = std::fs::read_dir(&self.root) else { return };
        let mut sessions: Vec<(String, PathBuf, u64)> = entries
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
            .filter(|(name, _)| *name != self.summary.id)
            .map(|(name, path)| {
                let size = measure(&path).0;
                (name, path, size)
            })
            .collect();
        sessions.sort_by(|a, b| a.0.cmp(&b.0));
        self.others = sessions.iter().map(|s| s.2).sum();
        let mut count = sessions.len() + 1;
        let mut removed = 0;
        for (name, path, size) in sessions {
            if !self.is_over_retention() && count <= self.retention.sessions {
                break;
            }
            if name > self.summary.id || !has_ended(&path) {
                continue;
            }
            if std::fs::remove_dir_all(&path).is_ok() {
                self.others -= size;
                count -= 1;
                removed += 1;
            }
        }
        if removed > 0 {
            let message = format!("capture: removed {removed} old sessions, {count} left, {}MiB", self.others >> 20);
            (self.log)(Level::Info, &message);
        }
    }
}

/// The message files of an index record; a connection's record has none.
fn message_names(record: &Value) -> Option<[String; 2]> {
    let id = record.get("id").and_then(Value::as_str)?;
    Some([format!("{id}.request"), format!("{id}.response")])
}

/// The bytes of every file under `path`, and when the newest was written.
fn measure(path: &Path) -> (u64, Option<SystemTime>) {
    let Ok(entries) = std::fs::read_dir(path) else { return (0, None) };
    entries.flatten().filter_map(|e| Some((e.path(), e.metadata().ok()?))).fold((0, None), |(bytes, newest), (path, m)| {
        let (size, written) = if m.is_dir() { measure(&path) } else { (m.len(), m.modified().ok()) };
        (bytes + size, newest.max(written))
    })
}

/// Its summary has an end, or nothing in it changed for `ABANDONED_AFTER`.
fn has_ended(path: &Path) -> bool {
    let summary = std::fs::read(path.join(SUMMARY_FILE)).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok());
    if summary.as_ref().is_some_and(|s| s.get("endedAt").is_some()) {
        return true;
    }
    measure(path).1.is_none_or(|t| t.elapsed().is_ok_and(|age| age >= ABANDONED_AFTER))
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

/// Tells the app the index changed (a Darwin notification, which CFNotificationCenter's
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

/// One line of an index file: a request and its response, or a connection. Of two with the
/// same id, the later one holds.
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
    /// The rewriting rules applied, by name; the record's request is then the one sent on,
    /// and its response the one the app was given.
    pub rewritten_by: Option<Vec<String>>,
    /// What the app asked for, when rules sent the request somewhere else.
    pub original_url: Option<String>,
    pub flags: Vec<Flag>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flag {
    /// Part of a body was dropped: it passed `BODY_LIMIT`, or writing could not keep up.
    Truncated,
    /// The connection switched protocols after this exchange (WebSocket, CONNECT).
    Upgraded,
    /// The connection ended before the exchange did.
    Incomplete,
    /// Rewriting rules applied to this exchange.
    Rewritten,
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
    /// A connection record: passed through, as it began like TLS but its ClientHello could
    /// not be read. The host is what the app connected to.
    UnreadableHandshake,
    /// A connection record: passed through, as the host is on the app's bypass list.
    Excluded,
    /// A connection record: the server asked for a client certificate and failed the
    /// handshake without one, so the host's connections are passed through from now on.
    ClientCertificateRequired,
    /// A connection record: neither TLS nor HTTP, forwarded as it was. Written as the
    /// connection opens and when it ends, then with its bytes in the body counts.
    NotHttp,
    /// A connection record: the server spoke first (SMTP, FTP, IMAP), so the connection
    /// was forwarded without waiting for the app. Written twice, as `NotHttp` is.
    ServerFirst,
    /// A connection record: a UDP flow, forwarded datagram by datagram. Written twice, as
    /// `NotHttp` is, once per far end in a capture session, with that far end's bytes.
    Udp,
    /// The connection was open when this was written: its bytes and duration come with a
    /// second record of the same id, without this flag. There is none if the process was
    /// killed first.
    Open,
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
            Flag::Rewritten => "rewritten",
            Flag::Pinned => "pinned",
            Flag::UpstreamUntrusted => "upstreamUntrusted",
            Flag::TooManyConnections => "tooManyConnections",
            Flag::LowMemory => "lowMemory",
            Flag::UnsupportedProtocol => "unsupportedProtocol",
            Flag::UnreadableHandshake => "unreadableHandshake",
            Flag::Excluded => "excluded",
            Flag::ClientCertificateRequired => "clientCertificateRequired",
            Flag::NotHttp => "notHTTP",
            Flag::ServerFirst => "serverFirst",
            Flag::Udp => "udp",
            Flag::Open => "open",
            Flag::Quic => "quic",
        }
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
        if let Some(rules) = &self.rewritten_by {
            map.insert("rewrittenBy".into(), json!(rules));
        }
        if let Some(url) = &self.original_url {
            map.insert("originalURL".into(), json!(url));
        }
        map.insert("flags".into(), Value::Array(self.flags.iter().map(|f| json!(f.name())).collect()));
        Value::Object(map)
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

/// A request as rewriting rules sent it on.
pub struct Sent {
    pub head: Vec<u8>,
    /// Where to, as `scheme://authority`; None for the server the app connected to.
    pub server: Option<String>,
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
    /// False once the capture session is over, so that nothing more is gathered for it.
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
        let actions = self.consume(event, now);
        self.hand_over(session, actions);
    }

    /// The same for the head of a request rewriting rules apply to: `head` as the app sent
    /// it, `sent` as it was sent on, None when it was not.
    pub fn record_rewritten(
        &mut self,
        session: &CaptureSession,
        sequence: u64,
        head: Vec<u8>,
        sent: Option<Sent>,
        rules: Vec<String>,
        now: SystemTime,
    ) {
        if self.accepts_new_exchanges && !session.is_active() {
            self.accepts_new_exchanges = false;
        }
        let actions = self.consume_rewritten(sequence, head, sent, rules, now);
        self.hand_over(session, actions);
    }

    pub fn consume_rewritten(
        &mut self,
        sequence: u64,
        head: Vec<u8>,
        sent: Option<Sent>,
        rules: Vec<String>,
        now: SystemTime,
    ) -> Vec<Action> {
        let asked = Head::parse(&head);
        let host = self.host_of(&asked);
        let asked_for = self.url_of(&asked, &host);
        let (data, server) = match sent {
            Some(sent) => (sent.head, sent.server),
            None => (head, None),
        };
        let actions = self.consume(Event { kind: EventKind::RequestHead, sequence, status: 0, data: data.clone() }, now);
        if let Some(entry) = self.open.get_mut(&sequence) {
            let record = &mut entry.record;
            // Listed under the host the app asked, wherever its request went.
            record.host = host;
            if let Some(server) = server {
                record.url = format!("{server}{}", Head::parse(&data).target.as_deref().unwrap_or("/"));
            }
            record.original_url = Some(asked_for).filter(|url| *url != record.url);
            record.rewritten_by = Some(rules);
            record.flags.push(Flag::Rewritten);
        }
        actions
    }

    fn hand_over(&mut self, session: &CaptureSession, actions: Vec<Action>) {
        for action in actions {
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
                let host = self.host_of(&head);
                let id = format!("{}-{}", self.connection_id, sequence);
                let record = Record {
                    id: id.clone(),
                    started_at: now,
                    app: self.app.clone(),
                    url: self.url_of(&head, &host),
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
                    rewritten_by: None,
                    original_url: None,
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
        let (total, file) = if request {
            (&mut entry.record.request_body_bytes, format!("{id}.request"))
        } else {
            (&mut entry.record.response_body_bytes, format!("{id}.response"))
        };
        *total += data.len() as u64;
        if *total > BODY_LIMIT {
            self.mark_truncated(&id);
            return Vec::new();
        }
        vec![Action::Append { record_id: id, file, data }]
    }

    fn host_of(&self, head: &Head) -> String {
        head.header("host").map(host_without_port).unwrap_or_else(|| self.server_name.clone())
    }

    fn url_of(&self, head: &Head, host: &str) -> String {
        url(self.scheme, head.target.as_deref().unwrap_or(""), &self.authority(host))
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
            rewritten_by: None,
            original_url: None,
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

/// The host a request names in the first bytes of its head, without a port.
pub fn named_host(head: &[u8]) -> Option<String> {
    Head::parse(head).header("host").map(host_without_port)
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

    fn quiet() -> Logger {
        Arc::new(|_, _| {})
    }

    fn piece(id: &str, data: Vec<u8>) -> Action {
        Action::Append { record_id: id.into(), file: format!("{id}.response"), data }
    }

    fn seconds(s: u64) -> SystemTime {
        at(s * 1000)
    }

    /// A writer whose clock the test moves, started at `seconds(0)`.
    fn writer(root: &Path, window: u64, retention: Retention) -> Writer {
        let state = Arc::new(Mutex::new(State::default()));
        Writer::new(root, Duration::from_secs(window), retention, state, None, quiet(), seconds(0)).unwrap()
    }

    fn append(writer: &mut Writer, id: &str, size: usize, now: SystemTime) {
        {
            let mut state = locked(&writer.state);
            state.queued += size;
            state.bytes += size as u64;
        }
        writer.write(Item::Append { file: format!("{id}.response"), data: vec![0; size] }, now).unwrap();
    }

    /// An exchange that ends at `now` with a response of `size` bytes.
    fn exchange(writer: &mut Writer, id: &str, size: usize, now: SystemTime) {
        append(writer, id, size, now);
        writer.write(Item::Record(json!({ "id": id })), now).unwrap();
        writer.delete_old(now);
    }

    /// The ids in the session's index, oldest first, and the message files there are.
    fn contents(directory: &Path) -> (Vec<String>, Vec<String>) {
        let names = |path: &Path| -> Vec<String> {
            let mut names: Vec<String> =
                std::fs::read_dir(path).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
            names.sort();
            names
        };
        let index = directory.join(INDEX_DIRECTORY);
        let ids = names(&index)
            .iter()
            .flat_map(|n| std::fs::read_to_string(index.join(n)).unwrap().lines().map(str::to_string).collect::<Vec<_>>())
            .map(|l| serde_json::from_str::<Value>(&l).unwrap()["id"].as_str().unwrap().to_string())
            .collect();
        (ids, names(directory).into_iter().filter(|n| n.ends_with(".request") || n.ends_with(".response")).collect())
    }

    fn sessions_in(root: &Path) -> Vec<String> {
        let mut names: Vec<String> =
            std::fs::read_dir(root).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }

    fn add_session(root: &Path, name: &str, ended: bool, size: usize) {
        let directory = root.join(name);
        std::fs::create_dir_all(&directory).unwrap();
        let summary = if ended { json!({"id": name, "endedAt": "x"}) } else { json!({"id": name}) };
        std::fs::write(directory.join(SUMMARY_FILE), summary.to_string()).unwrap();
        std::fs::write(directory.join("1-0.response"), vec![0u8; size]).unwrap();
    }

    #[test]
    fn a_session_writes_its_files_and_ends_when_stopped() {
        let root = scratch_root("a_session_writes_its_files_and_ends_when_stopped");
        let session = CaptureSession::start(&root, DEFAULT_WINDOW, Retention::default(), None, quiet()).unwrap();
        assert!(session.offer(piece("1-0", b"HTTP".to_vec())));
        let mut a = Assembler::new(1, "s.test".into());
        a.consume(event(EventKind::RequestHead, 0, 0, b"GET / HTTP/1.1\r\n\r\n"), at(0));
        let Some(Action::Record(record)) = a.finish(at(1)).into_iter().next() else { panic!() };
        assert!(session.offer(Action::Record(record.clone())));
        assert!(session.is_active());
        session.stop(Duration::from_secs(2));
        assert!(!session.is_active());
        assert!(!session.offer(piece("1-1", vec![1])) && !session.offer(Action::Record(record)));
        let directory = root.join(&session.id);
        assert_eq!(std::fs::read(directory.join("1-0.response")).unwrap(), b"HTTP");
        assert_eq!(contents(&directory), (vec!["1-0".into()], vec!["1-0.response".into()]));
        let summary: Value = serde_json::from_slice(&std::fs::read(directory.join(SUMMARY_FILE)).unwrap()).unwrap();
        assert_eq!(summary["endReason"], "stopped");
        assert!(summary["endedAt"].is_string());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn records_older_than_the_window_go_with_their_messages() {
        let root = scratch_root("records_older_than_the_window_go_with_their_messages");
        let mut w = writer(&root, 600, Retention::default());
        assert_eq!(w.time_to_next_deletion(seconds(0)), None);
        append(&mut w, "9-0", 5, seconds(0));
        exchange(&mut w, "1-0", 10, seconds(0));
        exchange(&mut w, "1-1", 10, seconds(30));
        exchange(&mut w, "2-0", 10, seconds(61));
        assert_eq!(w.segments.len(), 2, "a segment takes records for a minute");
        assert_eq!(w.time_to_next_deletion(seconds(61)), Some(Duration::from_secs(569)));
        w.delete_old(seconds(629));
        assert_eq!(contents(&w.directory).0, ["1-0", "1-1", "2-0"]);
        w.delete_old(seconds(630));
        // The exchange still open keeps what it has.
        assert_eq!(contents(&w.directory), (vec!["2-0".into()], vec!["2-0.response".into(), "9-0.response".into()]));
        let line = json!({ "id": "2-0" }).to_string().len() as u64 + 1;
        assert_eq!(locked(&w.state).bytes, 10 + line + 5);
        w.delete_old(seconds(700));
        assert_eq!(contents(&w.directory), (vec![], vec!["9-0.response".into()]));
        assert_eq!(w.time_to_next_deletion(seconds(700)), None);
        // Its record starts a new segment, and counts from when it ended.
        w.write(Item::Record(json!({ "id": "9-0" })), seconds(701)).unwrap();
        w.delete_old(seconds(1300));
        assert_eq!(contents(&w.directory).0, ["9-0"]);
        w.delete_old(seconds(1301));
        assert_eq!(contents(&w.directory), (vec![], vec![]));
        assert_eq!(locked(&w.state).bytes, 0);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_shorter_window_applies_to_what_is_there_and_an_ended_session_stays() {
        let root = scratch_root("a_shorter_window_applies_to_what_is_there_and_an_ended_session_stays");
        let mut w = writer(&root, 3600, Retention::default());
        for (i, s) in [0, 100, 200].into_iter().enumerate() {
            exchange(&mut w, &format!("{i}-0"), 1, seconds(s));
        }
        w.write(Item::Window(Duration::from_secs(150)), seconds(250)).unwrap();
        w.delete_old(seconds(250));
        assert_eq!(contents(&w.directory).0, ["2-0"], "100 s is the window's 150 s ago");
        w.write(Item::End(EndReason::Stopped), seconds(300)).unwrap();
        w.delete_old(seconds(100_000));
        assert_eq!(contents(&w.directory).0, ["2-0"]);
        assert_eq!(w.time_to_next_deletion(seconds(300)), None);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ending_deletes_what_the_window_has_passed() {
        let root = scratch_root("ending_deletes_what_the_window_has_passed");
        let mut w = writer(&root, 600, Retention::default());
        exchange(&mut w, "1-0", 1, seconds(0));
        exchange(&mut w, "2-0", 1, seconds(500));
        // The process was suspended meanwhile, so nothing was deleted on time.
        w.write(Item::End(EndReason::Stopped), seconds(900)).unwrap();
        assert_eq!(contents(&w.directory).0, ["2-0"]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn past_the_retention_ended_sessions_go_first_then_the_oldest_records() {
        let root = scratch_root("past_the_retention_ended_sessions_go_first_then_the_oldest_records");
        add_session(&root, "2025-01-01T000000Z-1", true, 3000);
        add_session(&root, "2025-01-02T000000Z-1", true, 3000);
        let mut w = writer(&root, 600, Retention { bytes: 10_000, sessions: 100 });
        w.prune_others();
        assert_eq!(sessions_in(&root).len(), 3);
        // A segment ends at a twentieth of the retention, so each of these has its own.
        for i in 0..3 {
            exchange(&mut w, &format!("{i}-0"), 2000, seconds(i));
        }
        assert_eq!(sessions_in(&root), ["2025-01-02T000000Z-1".to_string(), w.summary.id.clone()]);
        assert_eq!(contents(&w.directory).0, ["0-0", "1-0", "2-0"]);
        for i in 3..6 {
            exchange(&mut w, &format!("{i}-0"), 2000, seconds(i));
        }
        assert_eq!(sessions_in(&root), [w.summary.id.clone()]);
        assert_eq!(contents(&w.directory).0, ["2-0", "3-0", "4-0", "5-0"]);
        assert!(locked(&w.state).bytes <= 10_000);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_piece_past_the_disk_limit_is_refused() {
        let root = scratch_root("a_piece_past_the_disk_limit_is_refused");
        let retention = Retention { bytes: 4, sessions: 100 };
        let session = CaptureSession::start(&root, DEFAULT_WINDOW, retention, None, quiet()).unwrap();
        assert!(session.offer(piece("1-0", vec![0; QUEUE_LIMIT])));
        while locked(&session.state).queued > 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(session.offer(piece("1-0", vec![0; 4])));
        assert!(!session.offer(piece("1-0", vec![0; 1])), "the open exchange leaves nothing to delete");
        assert!(session.is_active());
        session.stop(Duration::from_secs(2));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_body_is_recorded_up_to_its_limit() {
        let mut a = Assembler::new(1, "s.test".into());
        a.consume(event(EventKind::RequestHead, 0, 0, b"GET / HTTP/1.1\r\n\r\n"), at(0));
        a.consume(event(EventKind::ResponseHead, 0, 200, b"HTTP/1.1 200 OK\r\n\r\n"), at(0));
        let mebibyte = vec![0; 1 << 20];
        for _ in 0..BODY_LIMIT >> 20 {
            assert_eq!(a.consume(event(EventKind::ResponseBody, 0, 0, &mebibyte), at(1)).len(), 1);
        }
        assert!(a.consume(event(EventKind::ResponseBody, 0, 0, b"x"), at(1)).is_empty());
        let actions = a.consume(event(EventKind::ResponseEnd, 0, 0, b""), at(2));
        let [Action::Record(record)] = actions.as_slice() else { panic!("{actions:?}") };
        assert_eq!(record.flags, vec![Flag::Truncated]);
        assert_eq!(record.response_body_bytes, BODY_LIMIT + 1);
    }

    #[test]
    fn a_connection_is_noted_again_once_its_record_is_gone() {
        let root = scratch_root("a_connection_is_noted_again_once_its_record_is_gone");
        let window = Duration::from_secs(1);
        let session = CaptureSession::start(&root, window, Retention::default(), None, quiet()).unwrap();
        let record = Assembler::new(1, "s.test".into()).connection_record(Flag::TooManyConnections, at(0), at(1));
        assert!(session.note_once("pinned s.test"));
        assert!(session.offer(Action::Record(Box::new(record))));
        assert!(!session.note_once("pinned s.test"));
        // Nothing else arrives: the writer wakes up by itself.
        let deadline = Instant::now() + Duration::from_secs(10);
        while !session.note_once("pinned s.test") {
            assert!(Instant::now() < deadline, "the record was not deleted");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(contents(&root.join(&session.id)), (vec![], vec![]));
        session.stop(Duration::from_secs(2));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The last record of the session's index.
    fn last_record(directory: &Path) -> Value {
        let index = directory.join(INDEX_DIRECTORY);
        let mut files: Vec<PathBuf> = std::fs::read_dir(index).unwrap().flatten().map(|e| e.path()).collect();
        files.sort();
        let text = std::fs::read_to_string(files.last().unwrap()).unwrap();
        serde_json::from_str(text.lines().last().unwrap()).unwrap()
    }

    #[test]
    fn the_record_of_an_open_connection_outlasts_the_window() {
        let root = scratch_root("the_record_of_an_open_connection_outlasts_the_window");
        let window = Duration::from_secs(1);
        let session = CaptureSession::start(&root, window, Retention::default(), None, quiet()).unwrap();
        let directory = root.join(&session.id);
        let record = |id| Assembler::new(id, "s.test".into()).connection_record(Flag::NotHttp, SystemTime::now(), SystemTime::now());
        let mut connection = session.open_connection("s.test:1".into(), record(1)).unwrap();
        assert!(session.open_connection("s.test:1".into(), record(2)).is_none(), "one is recorded already");
        // Longer than the window twice over: in a new file each time, and still noted.
        let deadline = Instant::now() + Duration::from_secs(10);
        while !directory.join(INDEX_DIRECTORY).join("000003.jsonl").exists() {
            assert!(Instant::now() < deadline, "{:?}", contents(&directory));
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(session.open_connection("s.test:1".into(), record(3)).is_none());
        assert_eq!(contents(&directory).0, ["1-connection"]);
        assert_eq!(last_record(&directory)["flags"], json!(["notHTTP", "open"]));

        (connection.up, connection.down) = (5, 7);
        drop(connection);
        session.set_window(Duration::from_secs(600));
        session.stop(Duration::from_secs(2));
        let ended = last_record(&directory);
        assert_eq!((&ended["id"], &ended["flags"]), (&json!("1-connection"), &json!(["notHTTP"])));
        assert_eq!((&ended["requestBodyBytes"], &ended["responseBodyBytes"]), (&json!(5), &json!(7)));
        assert!(ended["durationMilliseconds"].as_u64().unwrap() >= 2000, "{ended}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn an_open_connection_does_not_keep_a_full_capture_from_making_room() {
        let root = scratch_root("an_open_connection_does_not_keep_a_full_capture_from_making_room");
        let mut writer = writer(&root, 600, Retention { bytes: 4000, sessions: 10 });
        locked(&writer.state).open.insert("open".into(), "key".into());
        writer.write(Item::Record(json!({ "id": "open" })), seconds(0)).unwrap();
        for second in 1..=8u64 {
            exchange(&mut writer, &second.to_string(), 1000, seconds(second));
        }
        let (ids, _) = contents(&writer.directory);
        assert_eq!(ids.iter().filter(|id| *id == "open").count(), 1, "{ids:?}");
        assert!(ids.contains(&"8".to_string()) && !ids.contains(&"1".to_string()), "{ids:?}");
        assert!(locked(&writer.state).bytes <= 4000);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_new_session_deletes_the_oldest_ended_ones_beyond_the_retention() {
        let root = scratch_root("a_new_session_deletes_the_oldest_ended_ones_beyond_the_retention");
        add_session(&root, "2026-01-01T000000Z-1", true, 3000);
        add_session(&root, "2026-01-02T000000Z-1", false, 3000);
        add_session(&root, "2026-01-03T000000Z-1", true, 3000);
        add_session(&root, "2026-01-04T000000Z-1", true, 3000);
        let retention = Retention { bytes: 7000, sessions: 100 };
        let session = CaptureSession::start(&root, DEFAULT_WINDOW, retention, None, quiet()).unwrap();
        session.stop(Duration::from_secs(2));
        // The oldest ended one and the next ended one go; the one still being written
        // (no end, just modified) and the newest stay.
        let left = sessions_in(&root);
        assert_eq!(left, vec!["2026-01-02T000000Z-1".to_string(), "2026-01-04T000000Z-1".into(), session.id.clone()]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn more_sessions_than_the_retention_allows_lose_the_oldest() {
        let root = scratch_root("more_sessions_than_the_retention_allows_lose_the_oldest");
        for day in 1..=3 {
            add_session(&root, &format!("2026-01-0{day}T000000Z-1"), true, 1);
        }
        let retention = Retention { bytes: 1 << 20, sessions: 2 };
        let session = CaptureSession::start(&root, DEFAULT_WINDOW, retention, None, quiet()).unwrap();
        session.stop(Duration::from_secs(2));
        assert_eq!(sessions_in(&root), ["2026-01-03T000000Z-1".to_string(), session.id.clone()]);
        let _ = std::fs::remove_dir_all(&root);
    }
}
