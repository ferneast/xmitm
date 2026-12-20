//! What the host's configuration (the profile's VendorConfig, as JSON) can set: the
//! decrypt list until the app writes one, capture settings, and test knobs for measuring
//! on a device.

use serde_json::Value;

use crate::http1::Capture;
use crate::proxy::capture::Limits;
use crate::proxy::upstream::DEFAULT_SEND_BUFFER;

/// A send takes 0.1 to 0.6 ms in the kernel whatever its size, so one thread kept 16
/// uploads starting together waiting a few milliseconds each; two did as well as four
/// (iPhone 16, iOS 27.3).
pub const DEFAULT_WORKER_THREADS: usize = 2;

#[derive(Clone, Debug, PartialEq)]
pub struct Settings {
    /// Overrides the byte budget (`forwardInFlightKiB`).
    pub in_flight: Option<usize>,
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
    /// The Darwin notification posted when a capture session's index grows
    /// (`captureNotification`, set by the host).
    pub capture_notification: Option<String>,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            in_flight: None,
            send_buffer: DEFAULT_SEND_BUFFER,
            worker_threads: DEFAULT_WORKER_THREADS,
            decrypt_hosts: Vec::new(),
            http2: true,
            capture: Capture::HeadsAndBodies,
            capture_limits: Limits::default(),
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
        if let Some(kib) = positive("forwardInFlightKiB") {
            settings.in_flight = Some(kib as usize * 1024);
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
        assert_eq!(s.in_flight, Some(512 * 1024));
        assert_eq!(s.send_buffer, 256 * 1024);
        assert_eq!(s.decrypt_hosts, vec!["a.test", "*.b.test"]);
        assert_eq!(s.capture, Capture::Heads);
        assert_eq!(s.capture_limits, Limits { seconds: 30, requests: 100, bytes: 5 << 20 });
        assert_eq!(s.capture_notification.as_deref(), Some("x.capture"));
        assert_eq!(s.worker_threads, 8);
        assert!(!s.http2);
        assert!(Settings::default().http2);
    }

    #[test]
    fn anything_unreadable_gives_the_defaults() {
        assert_eq!(Settings::parse(b"not json"), Settings::default());
        assert_eq!(Settings::parse(b"[1]"), Settings::default());
        assert_eq!(Settings::parse(br#"{"capture": "nonsense", "sendBufferKiB": -4, "http2": 1}"#), Settings::default());
    }
}
