//! Which connections are decrypted, and what a session learned about hosts.

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use serde_json::{json, Value};

use crate::proxy::capture::iso8601;

/// One entry of the decrypt list.
///
/// `example.com` matches that host only; `*.example.com` matches its subdomains but not
/// `example.com` itself (list both to get both); `*` matches every host. Matching ignores
/// case and a trailing dot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostPattern {
    Any,
    Exact(String),
    Subdomains(String),
}

impl HostPattern {
    /// None for an empty or malformed pattern (a wildcard anywhere but a leading `*.`).
    pub fn parse(text: &str) -> Option<HostPattern> {
        let trimmed = text.trim();
        let pattern = normalized(trimmed);
        if pattern == "*" {
            // `*.` would otherwise lose its dot and match everything.
            return (trimmed == "*").then_some(HostPattern::Any);
        }
        if let Some(suffix) = pattern.strip_prefix("*.") {
            if suffix.is_empty() || suffix.contains('*') {
                return None;
            }
            return Some(HostPattern::Subdomains(suffix.to_string()));
        }
        if pattern.is_empty() || pattern.contains('*') {
            return None;
        }
        Some(HostPattern::Exact(pattern))
    }

    pub fn matches(&self, host: &str) -> bool {
        let host = normalized(host);
        match self {
            HostPattern::Any => !host.is_empty(),
            HostPattern::Exact(name) => host == *name,
            HostPattern::Subdomains(suffix) => {
                host.len() > suffix.len() + 1 && host.ends_with(suffix.as_str()) && {
                    let dot = host.len() - suffix.len() - 1;
                    host.as_bytes()[dot] == b'.'
                }
            }
        }
    }
}

fn normalized(host: &str) -> String {
    host.to_ascii_lowercase().trim_end_matches('.').to_string()
}

/// The hosts whose connections are decrypted. Malformed entries are dropped.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostList {
    patterns: Vec<HostPattern>,
}

impl HostList {
    pub fn new<S: AsRef<str>>(entries: &[S]) -> HostList {
        HostList { patterns: entries.iter().filter_map(|e| HostPattern::parse(e.as_ref())).collect() }
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    pub fn len(&self) -> usize {
        self.patterns.len()
    }

    pub fn contains(&self, host: &str) -> bool {
        self.patterns.iter().any(|p| p.matches(host))
    }
}

/// Why a host is in the bypass table: decrypting it fails, and would fail again.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum BypassReason {
    /// The app refused the proxy's certificate, typically because it pins the server's.
    Pinned,
    /// The server's certificate failed verification: an app that trusts a private CA or
    /// a self-signed certificate the system does not.
    UpstreamUntrusted,
    /// The server asked for a client certificate and failed the handshake without one:
    /// the proxy cannot present the app's.
    ClientCertificateRequired,
}

impl BypassReason {
    pub fn name(self) -> &'static str {
        match self {
            BypassReason::Pinned => "pinned",
            BypassReason::UpstreamUntrusted => "upstreamUntrusted",
            BypassReason::ClientCertificateRequired => "clientCertificateRequired",
        }
    }

    fn parse(name: &str) -> Option<BypassReason> {
        [BypassReason::Pinned, BypassReason::UpstreamUntrusted, BypassReason::ClientCertificateRequired]
            .into_iter()
            .find(|r| r.name() == name)
    }
}

/// The handshakes an app closed without an alert, by host and app, and when the first of
/// them did.
///
/// URLSession refuses a certificate this way, about 10 ms after it got it, but an app that
/// cancels a request ends the handshake just the same, and one suspended in the background
/// ends it whenever it runs again (iOS 27.3). So a late close says nothing, and a prompt
/// one counts only when a connection opened since is closed that way too, with no
/// handshake finished in between: an app that refuses the certificate does so every time.
/// Connections already open at the first close are not a second try; a page left while it
/// loads closes several at once.
pub struct Refusals {
    /// How soon after the certificate a close is prompt.
    prompt: Duration,
    first: HashMap<(String, String), SystemTime>,
}

impl Refusals {
    /// Hosts remembered at most; all are forgotten beyond, which costs each one more try.
    const CAPACITY: usize = 256;

    pub fn new(prompt: Duration) -> Refusals {
        Refusals { prompt, first: HashMap::new() }
    }

    /// A connection opened at `opened` was closed by the app `after` it was sent the
    /// certificate. True when that shows that the app refuses it.
    pub fn closed(&mut self, host: &str, app: &str, opened: SystemTime, now: SystemTime, after: Duration) -> bool {
        if after > self.prompt {
            return false;
        }
        let key = (normalized(host), app.to_string());
        if let Some(first) = self.first.get(&key) {
            let again = opened > *first;
            if again {
                self.first.remove(&key);
            }
            return again;
        }
        if self.first.len() >= Self::CAPACITY {
            self.first.clear();
        }
        self.first.insert(key, now);
        false
    }

    /// The app finished a handshake with the host.
    pub fn accepted(&mut self, host: &str, app: &str) {
        self.first.remove(&(normalized(host), app.to_string()));
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BypassEntry {
    pub reason: BypassReason,
    /// When the host was added, ISO 8601 in UTC.
    pub since: String,
    /// The signing identifier of the app whose connection failed.
    pub app: String,
}

/// Hosts whose decryption failed in a way a retry does not fix. Their connections are
/// passed through from then on, so the app keeps working and the capture can say why the
/// host is missing.
///
/// Kept in a file the app reads and edits (`bypassed.json`), so it outlives the process
/// and a rules reload; the app deletes an entry to have the host decrypted again, then
/// asks for a reload, which reads the file back.
pub struct BypassTable {
    entries: HashMap<String, BypassEntry>,
    path: Option<PathBuf>,
}

impl BypassTable {
    /// Hosts kept at most, so failures cannot grow the file without bound.
    pub const CAPACITY: usize = 256;

    /// Reads the table from `path`; a missing or unreadable file is an empty table. None
    /// keeps it in memory only.
    pub fn load(path: Option<PathBuf>) -> BypassTable {
        let mut table = BypassTable { entries: HashMap::new(), path };
        table.reload();
        table
    }

    /// Takes the file as it is now, with the entries the app deleted gone.
    pub fn reload(&mut self) {
        let Some(path) = self.path.as_ref() else { return };
        self.entries = std::fs::read(path).map(|bytes| parse_table(&bytes)).unwrap_or_default();
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn reason(&self, host: &str) -> Option<BypassReason> {
        self.entries.get(&normalized(host)).map(|e| e.reason)
    }

    /// Adds `host` and writes the file. True when this added it.
    pub fn record(&mut self, host: &str, reason: BypassReason, app: &str, now: SystemTime) -> Result<bool, String> {
        let host = normalized(host);
        if host.is_empty() || self.entries.contains_key(&host) || self.entries.len() >= Self::CAPACITY {
            return Ok(false);
        }
        self.entries.insert(host, BypassEntry { reason, since: iso8601(now), app: app.to_string() });
        self.save().map(|()| true)
    }

    fn save(&self) -> Result<(), String> {
        let Some(path) = self.path.as_ref() else { return Ok(()) };
        let mut hosts: Vec<(&String, &BypassEntry)> = self.entries.iter().collect();
        hosts.sort_by(|a, b| (&a.1.since, a.0).cmp(&(&b.1.since, b.0)));
        let list: Vec<Value> = hosts
            .into_iter()
            .map(|(host, e)| json!({ "host": host, "reason": e.reason.name(), "since": e.since, "app": e.app }))
            .collect();
        let bytes = serde_json::to_vec_pretty(&json!({ "hosts": list })).map_err(|e| e.to_string())?;
        let temporary = path.with_extension("json.tmp");
        std::fs::write(&temporary, bytes).and_then(|()| std::fs::rename(&temporary, path)).map_err(|e| e.to_string())
    }
}

/// Entries without a host or with an unknown reason are dropped.
fn parse_table(bytes: &[u8]) -> HashMap<String, BypassEntry> {
    let Ok(value) = serde_json::from_slice::<Value>(bytes) else { return HashMap::new() };
    let Some(hosts) = value.get("hosts").and_then(Value::as_array) else { return HashMap::new() };
    hosts
        .iter()
        .filter_map(|entry| {
            let host = normalized(entry.get("host")?.as_str()?);
            let reason = BypassReason::parse(entry.get("reason")?.as_str()?)?;
            let text = |key: &str| entry.get(key).and_then(Value::as_str).unwrap_or("").to_string();
            (!host.is_empty()).then(|| (host, BypassEntry { reason, since: text("since"), app: text("app") }))
        })
        .take(BypassTable::CAPACITY)
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Decision {
    Intercept,
    /// No server name, or an ALPN list without a protocol the proxy relays.
    NotInterceptable,
    /// It began like TLS, but its ClientHello could not be read.
    UnreadableHandshake,
    NotListed,
    /// The host is on the app's bypass list.
    Excluded,
    /// The host is in the bypass table.
    Bypassed(BypassReason),
    /// As many connections are decrypted as the memory budget allows, and none closed
    /// while the connection waited.
    Busy,
    LowMemory,
    /// The capture session was stopped, or writing it failed.
    SessionOver,
}

impl Decision {
    pub fn name(self) -> &'static str {
        match self {
            Decision::Intercept => "intercept",
            Decision::NotInterceptable => "notInterceptable",
            Decision::UnreadableHandshake => "unreadableHandshake",
            Decision::NotListed => "notListed",
            Decision::Excluded => "excluded",
            Decision::Bypassed(reason) => reason.name(),
            Decision::Busy => "busy",
            Decision::LowMemory => "lowMemory",
            Decision::SessionOver => "sessionOver",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_patterns_match_their_host_only() {
        let p = HostPattern::parse("Example.COM.").unwrap();
        assert!(p.matches("example.com"));
        assert!(p.matches("EXAMPLE.com."));
        assert!(!p.matches("api.example.com"));
        assert!(!p.matches("example.co"));
    }

    #[test]
    fn subdomain_patterns_exclude_the_domain_itself() {
        let p = HostPattern::parse("*.example.com").unwrap();
        assert!(p.matches("api.example.com"));
        assert!(p.matches("a.b.example.com"));
        assert!(!p.matches("example.com"));
        assert!(!p.matches("badexample.com"));
    }

    #[test]
    fn a_lone_star_matches_every_host() {
        let p = HostPattern::parse("*").unwrap();
        assert!(p.matches("anything.test"));
        assert!(!p.matches(""));
    }

    #[test]
    fn malformed_patterns_are_dropped() {
        for text in ["", "  ", "*.", "a.*.com", "*example.com", "ex*ample.com", "*.*.com"] {
            assert_eq!(HostPattern::parse(text), None, "{text:?}");
        }
        let list = HostList::new(&["", "*.", "ok.test"]);
        assert_eq!(list.len(), 1);
        assert!(list.contains("OK.test"));
    }

    fn scratch(test: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(format!("xmitm-bypass-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        directory.join("bypassed.json")
    }

    #[test]
    fn a_second_prompt_close_by_a_later_connection_shows_a_refusal() {
        let at = |ms: u64| SystemTime::UNIX_EPOCH + Duration::from_millis(ms);
        let (prompt, late) = (Duration::from_millis(10), Duration::from_secs(13));
        let mut refusals = Refusals::new(Duration::from_secs(3));
        assert!(!refusals.closed("a.test", "app", at(0), at(100), prompt), "it may have been cancelled");
        assert!(!refusals.closed("a.test", "app", at(50), at(110), prompt), "opened before the first was closed");
        assert!(!refusals.closed("b.test", "app", at(200), at(300), prompt), "another host");
        assert!(!refusals.closed("a.test", "other", at(200), at(300), prompt), "another app");
        assert!(!refusals.closed("a.test", "app", at(200), at(13_200), late), "suspended meanwhile");
        assert!(refusals.closed("A.test.", "app", at(14_000), at(14_100), prompt));
        assert!(!refusals.closed("a.test", "app", at(15_000), at(15_100), prompt), "counted from the start again");
    }

    #[test]
    fn a_late_close_is_not_the_first_of_two() {
        let at = |ms: u64| SystemTime::UNIX_EPOCH + Duration::from_millis(ms);
        let mut refusals = Refusals::new(Duration::from_secs(3));
        assert!(!refusals.closed("a.test", "app", at(0), at(13_000), Duration::from_secs(13)));
        assert!(!refusals.closed("a.test", "app", at(14_000), at(14_100), Duration::from_millis(10)));
    }

    #[test]
    fn a_finished_handshake_clears_an_earlier_close() {
        let at = |ms: u64| SystemTime::UNIX_EPOCH + Duration::from_millis(ms);
        let prompt = Duration::from_millis(10);
        let mut refusals = Refusals::new(Duration::from_secs(3));
        assert!(!refusals.closed("a.test", "app", at(0), at(100), prompt));
        refusals.accepted("a.test", "app");
        assert!(!refusals.closed("a.test", "app", at(200), at(300), prompt));
        refusals.accepted("a.test", "other");
        assert!(refusals.closed("a.test", "app", at(400), at(500), prompt));
        for n in 0..=Refusals::CAPACITY {
            refusals.closed(&format!("{n}.test"), "app", at(600), at(700), prompt);
        }
        assert!(refusals.first.len() <= Refusals::CAPACITY);
    }

    #[test]
    fn the_bypass_table_outlives_the_process_and_takes_the_apps_deletions() {
        let path = scratch("persist");
        let now = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_797_825_879);
        let mut table = BypassTable::load(Some(path.clone()));
        assert!(table.record("Pinned.test.", BypassReason::Pinned, "app.one", now).unwrap());
        assert!(!table.record("pinned.test", BypassReason::UpstreamUntrusted, "app.one", now).unwrap(), "already in");
        assert!(table.record("mtls.test", BypassReason::ClientCertificateRequired, "app.two", now).unwrap());

        let reloaded = BypassTable::load(Some(path.clone()));
        assert_eq!(reloaded.reason("PINNED.test"), Some(BypassReason::Pinned));
        assert_eq!(reloaded.reason("mtls.test"), Some(BypassReason::ClientCertificateRequired));
        assert_eq!(reloaded.entries["mtls.test"].app, "app.two");
        assert_eq!(reloaded.entries["mtls.test"].since, "2026-12-21T04:04:39.000Z");

        // The app deletes an entry, then asks for a reload.
        std::fs::write(&path, br#"{"hosts": [{"host": "mtls.test", "reason": "clientCertificateRequired"},
            {"host": "odd.test", "reason": "unknown"}, {"reason": "pinned"}]}"#).unwrap();
        table.reload();
        assert_eq!(table.len(), 1);
        assert_eq!(table.reason("pinned.test"), None);
        std::fs::write(&path, b"garbage").unwrap();
        table.reload();
        assert_eq!(table.len(), 0);
    }

    #[test]
    fn the_bypass_table_is_bounded() {
        let mut t = BypassTable::load(None);
        for i in 0..BypassTable::CAPACITY {
            assert!(t.record(&format!("h{i}.test"), BypassReason::Pinned, "", SystemTime::now()).unwrap());
        }
        assert!(!t.record("one-more.test", BypassReason::Pinned, "", SystemTime::now()).unwrap());
        assert_eq!(t.len(), BypassTable::CAPACITY);
    }
}
