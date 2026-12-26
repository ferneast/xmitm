//! What the host's configuration (the profile's VendorConfig, as JSON) can set: whether
//! to decrypt and which hosts, capture settings, memory limits for a host whose process
//! is not limited the way an iOS extension is, and test knobs for measuring on a device;
//! and what the rules file the app writes can change while the proxy runs.

use std::net::IpAddr;
use std::time::Duration;

use serde_json::{Map, Value};

use crate::http1::Capture;
use crate::proxy::capture::{Retention, DEFAULT_WINDOW};
use crate::proxy::memory::{Overrides, MEBIBYTE};
use crate::proxy::upstream::DEFAULT_SEND_BUFFER;

/// A send takes 0.1 to 0.6 ms in the kernel whatever its size, so one thread kept 16
/// uploads starting together waiting a few milliseconds each; two did as well as four
/// (iPhone 16, iOS 27.3).
pub const DEFAULT_WORKER_THREADS: usize = 2;
/// Leaf certificates kept signed, about 1 KiB each. Decrypting every host an app opens
/// meets more than 16 hosts in a minute of use.
pub const DEFAULT_LEAF_CERTIFICATES: usize = 64;

#[derive(Clone, Debug, PartialEq)]
pub struct Settings {
    /// The memory the thresholds are scaled from where the system reports no limit, as
    /// on macOS (`memoryLimitMiB`); headroom is then counted below it. Ignored where the
    /// system has a limit of its own.
    pub memory_limit: Option<usize>,
    /// Thresholds set outright: the byte budget (`forwardInFlightKiB`), `decryptFloorMiB`,
    /// `readFloorMiB` and `maxDecrypts`.
    pub limits: Overrides,
    /// `leafCertificates`.
    pub leaf_certificates: usize,
    /// `SO_SNDBUF` of upstream sockets (`sendBufferKiB`).
    pub send_buffer: usize,
    /// Runtime worker threads (`workerThreads`, 1 to 8).
    pub worker_threads: usize,
    /// Decrypt at all (`decrypt`, on by default). Off: every connection is forwarded
    /// without its first bytes being read, as when the host has no CA.
    pub decrypt: bool,
    /// Hosts whose TLS connections are decrypted (`decryptHosts`), `*` (every host) by
    /// default. Empty: decryption is off. For tests and hand-written profiles: the app's
    /// own profile leaves it out.
    pub decrypt_hosts: Vec<String>,
    /// Decrypted connections whose server speaks HTTP/2 are relayed as HTTP/2 (`http2`, on
    /// by default). Off: the app is offered HTTP/1.1 only.
    pub http2: bool,
    /// `capture`: `none`, `heads` or `bodies` (the default).
    pub capture: Capture,
    /// How long the capture session keeps a record (`captureSeconds`), unless the rules
    /// file says otherwise.
    pub capture_window: Duration,
    /// What the capture directory keeps (`captureRetainMiB`, `captureRetainSessions`).
    pub capture_retention: Retention,
    /// The Darwin notification posted when a capture session's index grows
    /// (`captureNotification`, set by the host).
    pub capture_notification: Option<String>,
    /// Resolver addresses whose queries are answered by the system resolver
    /// (`dnsServers`): DNS servers the host gave its apps that exist nowhere. None by
    /// default: datagrams to port 53 are forwarded like any other.
    pub dns_servers: Vec<IpAddr>,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            memory_limit: None,
            limits: Overrides::default(),
            leaf_certificates: DEFAULT_LEAF_CERTIFICATES,
            send_buffer: DEFAULT_SEND_BUFFER,
            worker_threads: DEFAULT_WORKER_THREADS,
            decrypt: true,
            decrypt_hosts: vec!["*".to_string()],
            http2: true,
            capture: Capture::HeadsAndBodies,
            capture_window: DEFAULT_WINDOW,
            capture_retention: Retention::default(),
            capture_notification: None,
            dns_servers: Vec::new(),
        }
    }
}

impl Settings {
    /// Unknown keys and values of the wrong type are ignored.
    pub fn parse(json: &[u8]) -> Settings {
        let mut settings = Settings::default();
        let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(json) else { return settings };
        let positive = |key: &str| map.get(key).and_then(number).filter(|n| *n > 0);
        let mib = |key: &str| positive(key).map(|n| n as usize * MEBIBYTE);
        settings.memory_limit = mib("memoryLimitMiB");
        settings.limits = Overrides {
            in_flight: positive("forwardInFlightKiB").map(|kib| kib as usize * 1024),
            decrypt_floor: mib("decryptFloorMiB"),
            read_floor: mib("readFloorMiB"),
            max_decrypts: positive("maxDecrypts").map(|n| n as usize),
        };
        if let Some(n) = positive("leafCertificates") {
            settings.leaf_certificates = n as usize;
        }
        if let Some(kib) = positive("sendBufferKiB") {
            settings.send_buffer = kib as usize * 1024;
        }
        if let Some(threads) = positive("workerThreads") {
            settings.worker_threads = (threads as usize).min(8);
        }
        settings.decrypt = map.get("decrypt").and_then(Value::as_bool).unwrap_or(true);
        if let Some(hosts) = map.get("decryptHosts") {
            settings.decrypt_hosts = strings(Some(hosts));
        }
        settings.http2 = map.get("http2").and_then(Value::as_bool).unwrap_or(true);
        settings.capture = match map.get("capture").and_then(Value::as_str) {
            Some("none") => Capture::None,
            Some("heads") => Capture::Heads,
            _ => Capture::HeadsAndBodies,
        };
        if let Some(window) = capture_window(&map) {
            settings.capture_window = window;
        }
        if let Some(mib) = positive("captureRetainMiB") {
            settings.capture_retention.bytes = mib << 20;
        }
        if let Some(sessions) = positive("captureRetainSessions") {
            settings.capture_retention.sessions = sessions as usize;
        }
        settings.capture_notification =
            map.get("captureNotification").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string);
        settings.dns_servers = strings(map.get("dnsServers"))
            .iter()
            .filter_map(|s| s.parse::<IpAddr>().ok())
            .map(|ip| ip.to_canonical())
            .collect();
        settings
    }
}

/// What the app's rules file (`rules.json`) sets. A file it cannot read, or one written
/// by an earlier version with only `decryptHosts`, gives the defaults: decrypt every host
/// but the ones the bypass table holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rules {
    /// `decrypt: false` forwards every connection, as `decrypt` in the configuration does.
    pub forward_only: bool,
    /// `bypassHosts`: hosts never decrypted, in the decrypt list's pattern syntax.
    pub bypass_hosts: Vec<String>,
    /// `apps`: the signing identifiers of the apps whose flows a host that sees every app's
    /// should hand over.
    pub apps: Vec<String>,
    /// `captureSeconds`, in place of the configuration's.
    pub capture_window: Option<Duration>,
    /// `rewriteRules`, as [`crate::proxy::rewrite::RewriteRules`] reads them.
    pub rewrite_rules: Option<Value>,
}

impl Rules {
    pub fn parse(json: &[u8]) -> Rules {
        let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(json) else { return Rules::default() };
        Rules {
            forward_only: map.get("decrypt").and_then(Value::as_bool) == Some(false),
            bypass_hosts: strings(map.get("bypassHosts")),
            apps: strings(map.get("apps")),
            capture_window: capture_window(&map),
            rewrite_rules: map.get("rewriteRules").cloned(),
        }
    }
}

/// `captureSeconds`, a year at most.
fn capture_window(map: &Map<String, Value>) -> Option<Duration> {
    let seconds = map.get("captureSeconds").and_then(number).filter(|n| *n > 0)?;
    Some(Duration::from_secs(seconds.min(365 * 86_400)))
}

/// A property list number arrives as an integer or a float.
fn number(value: &Value) -> Option<u64> {
    value.as_u64().or_else(|| value.as_f64().filter(|f| *f >= 0.0).map(|f| f as u64))
}

fn strings(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(Value::as_str).map(str::to_string).collect())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_vendor_configuration() {
        let json = br#"{"forwardInFlightKiB": 512, "sendBufferKiB": 256.0, "decryptHosts": ["a.test", 3, "*.b.test"],
            "capture": "heads", "captureSeconds": 30,
            "captureNotification": "x.capture", "workerThreads": 20, "http2": false, "unknown": true,
            "dnsServers": ["198.18.0.53", "2001:2::53", "resolver.test", 5, "::ffff:192.0.2.1"]}"#;
        let s = Settings::parse(json);
        assert_eq!(s.limits.in_flight, Some(512 * 1024));
        assert_eq!(s.send_buffer, 256 * 1024);
        assert_eq!(s.decrypt_hosts, vec!["a.test", "*.b.test"]);
        assert_eq!(s.capture, Capture::Heads);
        assert_eq!(s.capture_window, Duration::from_secs(30));
        assert_eq!(Settings::parse(br#"{"captureSeconds": 0}"#).capture_window, DEFAULT_WINDOW);
        assert_eq!(s.capture_notification.as_deref(), Some("x.capture"));
        assert_eq!(s.worker_threads, 8);
        assert!(!s.http2);
        assert!(Settings::default().http2);
        assert_eq!(s.memory_limit, None);
        assert_eq!(s.leaf_certificates, DEFAULT_LEAF_CERTIFICATES);
        assert!(s.decrypt);
        let servers: Vec<IpAddr> =
            ["198.18.0.53", "2001:2::53", "192.0.2.1"].iter().map(|s| s.parse().unwrap()).collect();
        assert_eq!(s.dns_servers, servers);
        assert!(Settings::default().dns_servers.is_empty());
    }

    #[test]
    fn decrypts_every_host_unless_told_otherwise() {
        let s = Settings::default();
        assert!(s.decrypt);
        assert_eq!(s.decrypt_hosts, vec!["*"]);
        let s = Settings::parse(br#"{"decrypt": false, "decryptHosts": []}"#);
        assert!(!s.decrypt);
        assert!(s.decrypt_hosts.is_empty());
    }

    #[test]
    fn reads_the_rules_file() {
        let rules = Rules::parse(br#"{"bypassHosts": ["bank.test", 1, "*.pay.test"], "decrypt": true, "captureSeconds": 600, "rewriteRules": []}"#);
        assert_eq!(
            rules,
            Rules {
                forward_only: false,
                bypass_hosts: vec!["bank.test".into(), "*.pay.test".into()],
                apps: Vec::new(),
                capture_window: Some(Duration::from_secs(600)),
                rewrite_rules: Some(Value::Array(Vec::new())),
            }
        );
        assert!(Rules::parse(br#"{"decrypt": false}"#).forward_only);
        let apps = |json: &str| Rules::parse(json.as_bytes()).apps;
        assert_eq!(apps(r#"{"apps": ["com.example.a", 2]}"#), vec!["com.example.a".to_string()]);
        assert_eq!(apps(r#"{"apps": "com.example.a"}"#), Vec::<String>::new());
        // An earlier version's file: its decrypt list no longer limits anything.
        assert_eq!(Rules::parse(br#"{"decryptHosts": ["a.test"]}"#), Rules::default());
        assert_eq!(Rules::parse(b"not json"), Rules::default());
    }

    #[test]
    fn reads_the_limits_a_mac_host_sets() {
        let json = br#"{"memoryLimitMiB": 512, "maxDecrypts": 128, "decryptFloorMiB": 32,
            "readFloorMiB": 16.0, "leafCertificates": 256, "captureRetainMiB": 1024, "captureRetainSessions": 20}"#;
        let s = Settings::parse(json);
        assert_eq!(s.memory_limit, Some(512 * MEBIBYTE));
        assert_eq!(
            s.limits,
            Overrides {
                in_flight: None,
                decrypt_floor: Some(32 * MEBIBYTE),
                read_floor: Some(16 * MEBIBYTE),
                max_decrypts: Some(128),
            }
        );
        assert_eq!(s.leaf_certificates, 256);
        assert_eq!(s.capture_retention, Retention { bytes: 1024 << 20, sessions: 20 });
    }

    #[test]
    fn anything_unreadable_gives_the_defaults() {
        assert_eq!(Settings::parse(b"not json"), Settings::default());
        assert_eq!(Settings::parse(b"[1]"), Settings::default());
        assert_eq!(Settings::parse(br#"{"capture": "nonsense", "sendBufferKiB": -4, "http2": 1}"#), Settings::default());
    }
}
