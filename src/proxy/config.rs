//! What the host's configuration (the profile's VendorConfig, as JSON) can set: the
//! decrypt list until the app writes one, capture settings, memory limits for a host
//! whose process is not limited the way an iOS extension is, and test knobs for
//! measuring on a device.

use serde_json::Value;

use crate::http1::Capture;
use crate::proxy::capture::{Limits, Retention};
use crate::proxy::memory::{Overrides, MEBIBYTE};
use crate::proxy::upstream::DEFAULT_SEND_BUFFER;

/// A send takes 0.1 to 0.6 ms in the kernel whatever its size, so one thread kept 16
/// uploads starting together waiting a few milliseconds each; two did as well as four
/// (iPhone 16, iOS 27.3).
pub const DEFAULT_WORKER_THREADS: usize = 2;
/// Leaf certificates kept signed.
pub const DEFAULT_LEAF_CERTIFICATES: usize = 16;

#[derive(Clone, Debug, PartialEq)]
pub struct Settings {
    /// The memory the thresholds are scaled from where the system reports no limit, as
    /// on macOS (`memoryLimitMiB`); headroom is then counted below it. Ignored where the
    /// system has a limit of its own.
    pub memory_limit: Option<usize>,
    /// Thresholds set outright: the byte budget (`forwardInFlightKiB`), `engineHeapMiB`,
    /// `decryptFloorMiB`, `readFloorMiB` and `maxDecrypts`.
    pub limits: Overrides,
    /// `leafCertificates`.
    pub leaf_certificates: usize,
    /// `SO_SNDBUF` of upstream sockets (`sendBufferKiB`).
    pub send_buffer: usize,
    /// Runtime worker threads (`workerThreads`, 1 to 8).
    pub worker_threads: usize,
    /// Hosts whose port 443 connections are decrypted (`decryptHosts`). Empty: decryption
    /// is off.
    pub decrypt_hosts: Vec<String>,
    /// Decrypted connections whose server speaks HTTP/2 are relayed as HTTP/2 (`http2`, on
    /// by default). Off: the app is offered HTTP/1.1 only.
    pub http2: bool,
    /// `capture`: `none`, `heads` or `bodies` (the default).
    pub capture: Capture,
    /// `captureSeconds`, `captureRequests`, `captureMiB`.
    pub capture_limits: Limits,
    /// What the capture directory keeps of ended sessions (`captureRetainMiB`,
    /// `captureRetainSessions`).
    pub capture_retention: Retention,
    /// The Darwin notification posted when a capture session's index grows
    /// (`captureNotification`, set by the host).
    pub capture_notification: Option<String>,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            memory_limit: None,
            limits: Overrides::default(),
            leaf_certificates: DEFAULT_LEAF_CERTIFICATES,
            send_buffer: DEFAULT_SEND_BUFFER,
            worker_threads: DEFAULT_WORKER_THREADS,
            decrypt_hosts: Vec::new(),
            http2: true,
            capture: Capture::HeadsAndBodies,
            capture_limits: Limits::default(),
            capture_retention: Retention::default(),
            capture_notification: None,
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
            engine_heap: mib("engineHeapMiB"),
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
        settings.decrypt_hosts = strings(map.get("decryptHosts"));
        settings.http2 = map.get("http2").and_then(Value::as_bool).unwrap_or(true);
        settings.capture = match map.get("capture").and_then(Value::as_str) {
            Some("none") => Capture::None,
            Some("heads") => Capture::Heads,
            _ => Capture::HeadsAndBodies,
        };
        if let Some(seconds) = positive("captureSeconds") {
            settings.capture_limits.seconds = seconds;
        }
        if let Some(requests) = positive("captureRequests") {
            settings.capture_limits.requests = requests;
        }
        if let Some(mib) = positive("captureMiB") {
            settings.capture_limits.bytes = mib << 20;
        }
        if let Some(mib) = positive("captureRetainMiB") {
            settings.capture_retention.bytes = mib << 20;
        }
        if let Some(sessions) = positive("captureRetainSessions") {
            settings.capture_retention.sessions = sessions as usize;
        }
        settings.capture_notification =
            map.get("captureNotification").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string);
        settings
    }
}

/// The decrypt list from a rules file (`decryptHosts`), None when it has none.
pub fn rules_hosts(json: &[u8]) -> Option<Vec<String>> {
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(json) else { return None };
    map.get("decryptHosts").map(|v| strings(Some(v)))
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
            "capture": "heads", "captureSeconds": 30, "captureRequests": 0, "captureMiB": 5,
            "captureNotification": "x.capture", "workerThreads": 20, "http2": false, "unknown": true}"#;
        let s = Settings::parse(json);
        assert_eq!(s.limits.in_flight, Some(512 * 1024));
        assert_eq!(s.send_buffer, 256 * 1024);
        assert_eq!(s.decrypt_hosts, vec!["a.test", "*.b.test"]);
        assert_eq!(s.capture, Capture::Heads);
        assert_eq!(s.capture_limits, Limits { seconds: 30, requests: 100, bytes: 5 << 20 });
        assert_eq!(s.capture_notification.as_deref(), Some("x.capture"));
        assert_eq!(s.worker_threads, 8);
        assert!(!s.http2);
        assert!(Settings::default().http2);
        assert_eq!(s.memory_limit, None);
        assert_eq!(s.leaf_certificates, DEFAULT_LEAF_CERTIFICATES);
    }

    #[test]
    fn reads_the_limits_a_mac_host_sets() {
        let json = br#"{"memoryLimitMiB": 512, "maxDecrypts": 128, "engineHeapMiB": 64, "decryptFloorMiB": 32,
            "readFloorMiB": 16.0, "leafCertificates": 256, "captureRetainMiB": 1024, "captureRetainSessions": 20}"#;
        let s = Settings::parse(json);
        assert_eq!(s.memory_limit, Some(512 * MEBIBYTE));
        assert_eq!(
            s.limits,
            Overrides {
                in_flight: None,
                decrypt_floor: Some(32 * MEBIBYTE),
                read_floor: Some(16 * MEBIBYTE),
                engine_heap: Some(64 * MEBIBYTE),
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
