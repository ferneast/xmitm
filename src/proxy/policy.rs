//! Which connections are decrypted, and what a session learned about hosts.

use std::collections::HashSet;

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

/// Hosts that refused the proxy's certificate during this session; their connections
/// are passed through from then on, so the app keeps working and the capture can say
/// why the host is missing.
#[derive(Default)]
pub struct PinningTracker {
    pinned: HashSet<String>,
}

impl PinningTracker {
    /// Hosts remembered at most, so a session cannot grow the set without bound.
    pub const CAPACITY: usize = 256;

    pub fn len(&self) -> usize {
        self.pinned.len()
    }

    pub fn is_pinned(&self, host: &str) -> bool {
        self.pinned.contains(&host.to_ascii_lowercase())
    }

    /// Records how one intercepted connection to `host` ended. True when this marked the
    /// host pinned. Only an alert or a close during the handshake counts: a connection
    /// that finished its handshake and closed unused is how a client warms up a
    /// connection too, and counting it pinned a host that a client had only warmed up.
    pub fn record(&mut self, host: &str, pinning: crate::Pinning) -> bool {
        match pinning {
            crate::Pinning::Alert | crate::Pinning::ClosedInHandshake => {
                let host = host.to_ascii_lowercase();
                if self.pinned.contains(&host) || self.pinned.len() >= Self::CAPACITY {
                    return false;
                }
                self.pinned.insert(host)
            }
            crate::Pinning::ClosedWithoutData | crate::Pinning::None => false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Decision {
    Intercept,
    /// No server name, or an ALPN list without a protocol the proxy relays.
    NotInterceptable,
    NotListed,
    /// The app refused the proxy's certificate since the rules were last loaded.
    Pinned,
    /// As many connections are decrypted as the memory budget allows, and none closed
    /// while the connection waited.
    Busy,
    LowMemory,
    /// The capture session was stopped, or failed to write; one that reached a limit is
    /// followed by a new one instead.
    SessionOver,
}

impl Decision {
    pub fn name(self) -> &'static str {
        match self {
            Decision::Intercept => "intercept",
            Decision::NotInterceptable => "notInterceptable",
            Decision::NotListed => "notListed",
            Decision::Pinned => "pinned",
            Decision::Busy => "busy",
            Decision::LowMemory => "lowMemory",
            Decision::SessionOver => "sessionOver",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Pinning;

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

    #[test]
    fn alerts_and_handshake_closes_pin_a_host() {
        let mut t = PinningTracker::default();
        assert!(t.record("A.test", Pinning::Alert));
        assert!(t.is_pinned("a.test"));
        assert!(!t.record("a.test", Pinning::Alert), "already pinned");
        assert!(t.record("b.test", Pinning::ClosedInHandshake));
    }

    #[test]
    fn a_close_without_data_is_not_evidence() {
        let mut t = PinningTracker::default();
        for _ in 0..5 {
            assert!(!t.record("warm.test", Pinning::ClosedWithoutData));
        }
        assert!(!t.is_pinned("warm.test"));
        assert!(!t.record("ok.test", Pinning::None));
    }

    #[test]
    fn the_tracker_is_bounded() {
        let mut t = PinningTracker::default();
        for i in 0..PinningTracker::CAPACITY {
            assert!(t.record(&format!("h{i}.test"), Pinning::Alert));
        }
        assert!(!t.record("one-more.test", Pinning::Alert));
        assert_eq!(t.pinned.len(), PinningTracker::CAPACITY);
    }
}
