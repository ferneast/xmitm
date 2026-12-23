//! HTTP/1.1 framing of a decrypted connection, for capture.
//!
//! The framers only observe: they find where messages start and end and copy what the
//! caller asked to capture. The bytes relayed between app and server are never
//! altered. After a protocol switch (101, or a successful CONNECT) or anything that
//! does not parse, framing stops and the bytes keep flowing.

use std::collections::VecDeque;

const MAX_HEAD: usize = 16 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum EventKind {
    /// `data`: the request line and headers, through the blank line.
    RequestHead = 1,
    /// `data`: request body bytes, transfer coding removed, content coding kept.
    RequestBody = 2,
    RequestEnd = 3,
    /// `data`: the status line and headers; `status` is set.
    ResponseHead = 4,
    ResponseBody = 5,
    ResponseEnd = 6,
    /// The connection switched protocols; nothing after this is framed.
    Upgraded = 7,
    /// An HTTP/2 stream ended before its response did: the app reset it, or the server
    /// failed it.
    Abandoned = 8,
}

#[derive(Debug)]
pub struct Event {
    pub kind: EventKind,
    /// Pairs a response with its request: the request's position on the connection,
    /// from 0.
    pub sequence: u64,
    pub status: i32,
    pub data: Vec<u8>,
}

/// What the caller wants copied out.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Capture {
    None = 0,
    Heads = 1,
    HeadsAndBodies = 2,
}

impl Capture {
    pub fn from_raw(raw: u8) -> Capture {
        match raw {
            0 => Capture::None,
            1 => Capture::Heads,
            _ => Capture::HeadsAndBodies,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Body {
    Length(u64),
    Chunked(ChunkState),
    UntilClose,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum ChunkState {
    Size { value: u64, in_ext: bool },
    SizeLf { value: u64 },
    Data(u64),
    DataCr,
    DataLf,
    TrailerLineStart,
    TrailerLine,
    TrailerLf { empty: bool },
}

#[derive(Debug, PartialEq)]
enum Phase {
    Head,
    Body(Body),
    Unparsed,
}

struct PendingRequest {
    sequence: u64,
    is_head: bool,
    is_connect: bool,
}

/// Both directions of one connection.
pub(crate) struct Http1 {
    capture: Capture,
    request_phase: Phase,
    response_phase: Phase,
    request_head: Vec<u8>,
    response_head: Vec<u8>,
    awaiting_response: VecDeque<PendingRequest>,
    next_sequence: u64,
    /// The sequence of the request whose body, or response, is being read.
    request_sequence: u64,
    response_sequence: u64,
    pub(crate) requests: u64,
    pub(crate) responses: u64,
    pub(crate) last_status: i32,
    pub(crate) upgraded: bool,
    pub(crate) events: VecDeque<Event>,
}

impl Http1 {
    pub(crate) fn new(capture: Capture) -> Http1 {
        Http1 {
            capture,
            request_phase: Phase::Head,
            response_phase: Phase::Head,
            request_head: Vec::new(),
            response_head: Vec::new(),
            awaiting_response: VecDeque::new(),
            next_sequence: 0,
            request_sequence: 0,
            response_sequence: 0,
            requests: 0,
            responses: 0,
            last_status: 0,
            upgraded: false,
            events: VecDeque::new(),
        }
    }

    pub(crate) fn set_capture(&mut self, capture: Capture) {
        self.capture = capture;
    }

    /// No exchange in progress: nothing of a request or a response read but not yet
    /// complete, no response awaited, and still HTTP.
    pub(crate) fn is_between_exchanges(&self) -> bool {
        self.request_phase == Phase::Head
            && self.response_phase == Phase::Head
            && self.request_head.is_empty()
            && self.response_head.is_empty()
            && self.awaiting_response.is_empty()
            && !self.upgraded
    }

    /// Bytes still to come of the request body being read, as far as its framing says.
    pub(crate) fn request_body_left(&self) -> u64 {
        match self.request_phase {
            Phase::Body(Body::Length(left) | Body::Chunked(ChunkState::Data(left))) => left,
            _ => 0,
        }
    }

    pub(crate) fn is_unparsed(&self) -> bool {
        self.request_phase == Phase::Unparsed || self.response_phase == Phase::Unparsed
    }

    fn emit(&mut self, kind: EventKind, sequence: u64, status: i32, data: &[u8]) {
        let wanted = match kind {
            EventKind::RequestBody | EventKind::ResponseBody => Capture::HeadsAndBodies,
            _ => Capture::Heads,
        };
        if self.capture < wanted {
            return;
        }
        if matches!(kind, EventKind::RequestBody | EventKind::ResponseBody) {
            // One event per decrypted chunk would be fine; merging keeps the queue short.
            if let Some(last) = self.events.back_mut() {
                if last.kind == kind && last.sequence == sequence {
                    last.data.extend_from_slice(data);
                    return;
                }
            }
        }
        self.events.push_back(Event { kind, sequence, status, data: data.to_vec() });
    }

    fn give_up(&mut self) {
        self.request_phase = Phase::Unparsed;
        self.response_phase = Phase::Unparsed;
        self.request_head = Vec::new();
        self.response_head = Vec::new();
    }

    // MARK: Requests

    pub(crate) fn observe_request(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            match self.request_phase {
                Phase::Unparsed => return,
                Phase::Head => match head_step(&mut self.request_head, data) {
                    HeadStep::NeedMore => return,
                    HeadStep::TooLarge => return self.give_up(),
                    HeadStep::Complete(head_len, consumed) => {
                        let head = std::mem::take(&mut self.request_head);
                        data = &data[consumed..];
                        if !self.request_head_complete(&head[..head_len]) {
                            return self.give_up();
                        }
                        self.request_head = head;
                        self.request_head.clear();
                        self.request_head.shrink_to(1024);
                    }
                },
                Phase::Body(body) => {
                    let sequence = self.request_sequence;
                    let (used, next) = advance_body(body, data, &mut |bytes| {
                        self.emit_body(EventKind::RequestBody, sequence, bytes)
                    });
                    data = &data[used..];
                    match next {
                        Some(b) => self.request_phase = Phase::Body(b),
                        None => {
                            self.request_phase = Phase::Head;
                            self.emit(EventKind::RequestEnd, sequence, 0, &[]);
                        }
                    }
                }
            }
        }
    }

    fn emit_body(&mut self, kind: EventKind, sequence: u64, bytes: &[u8]) {
        if !bytes.is_empty() {
            self.emit(kind, sequence, 0, bytes);
        }
    }

    /// False when the head does not parse.
    fn request_head_complete(&mut self, head: &[u8]) -> bool {
        let mut headers = [httparse::EMPTY_HEADER; 128];
        let mut req = httparse::Request::new(&mut headers);
        match req.parse(head) {
            Ok(httparse::Status::Complete(_)) => {}
            _ => return false,
        }
        let sequence = self.next_sequence;
        self.next_sequence += 1;
        self.requests += 1;
        self.request_sequence = sequence;
        let method = req.method.unwrap_or("");
        let is_connect = method == "CONNECT";
        self.awaiting_response.push_back(PendingRequest { sequence, is_head: method == "HEAD", is_connect });
        let body = if is_connect { Body::Length(0) } else { body_of(req.headers, false) };
        self.emit(EventKind::RequestHead, sequence, 0, head);
        if body == Body::Length(0) {
            self.emit(EventKind::RequestEnd, sequence, 0, &[]);
        } else {
            self.request_phase = Phase::Body(body);
        }
        true
    }

    // MARK: Responses

    pub(crate) fn observe_response(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            match self.response_phase {
                Phase::Unparsed => return,
                Phase::Head => match head_step(&mut self.response_head, data) {
                    HeadStep::NeedMore => return,
                    HeadStep::TooLarge => return self.give_up(),
                    HeadStep::Complete(head_len, consumed) => {
                        let head = std::mem::take(&mut self.response_head);
                        data = &data[consumed..];
                        if !self.response_head_complete(&head[..head_len]) {
                            return self.give_up();
                        }
                        if self.response_phase == Phase::Unparsed {
                            return;
                        }
                        self.response_head = head;
                        self.response_head.clear();
                        self.response_head.shrink_to(1024);
                    }
                },
                Phase::Body(body) => {
                    let sequence = self.response_sequence;
                    let (used, next) = advance_body(body, data, &mut |bytes| {
                        self.emit_body(EventKind::ResponseBody, sequence, bytes)
                    });
                    data = &data[used..];
                    match next {
                        Some(b) => self.response_phase = Phase::Body(b),
                        None => self.end_response(),
                    }
                }
            }
        }
    }

    fn end_response(&mut self) {
        self.response_phase = Phase::Head;
        self.emit(EventKind::ResponseEnd, self.response_sequence, self.last_status, &[]);
    }

    /// False when the head does not parse.
    fn response_head_complete(&mut self, head: &[u8]) -> bool {
        let mut headers = [httparse::EMPTY_HEADER; 128];
        let mut resp = httparse::Response::new(&mut headers);
        match resp.parse(head) {
            Ok(httparse::Status::Complete(_)) => {}
            _ => return false,
        }
        let code = resp.code.unwrap_or(0);
        if (100..200).contains(&code) && code != 101 {
            // Informational: the real response to the same request follows.
            return true;
        }
        let request = self.awaiting_response.pop_front();
        let sequence = request.as_ref().map(|r| r.sequence).unwrap_or_else(|| {
            // A response nobody asked for; give it a sequence of its own.
            let s = self.next_sequence;
            self.next_sequence += 1;
            s
        });
        self.responses += 1;
        self.response_sequence = sequence;
        self.last_status = code as i32;
        self.emit(EventKind::ResponseHead, sequence, code as i32, head);

        let tunnel = code == 101
            || (request.as_ref().is_some_and(|r| r.is_connect) && (200..300).contains(&code));
        if tunnel {
            self.emit(EventKind::ResponseEnd, sequence, code as i32, &[]);
            self.emit(EventKind::Upgraded, sequence, code as i32, &[]);
            self.upgraded = true;
            self.give_up();
            return true;
        }
        let no_body = code == 204 || code == 304 || request.as_ref().is_some_and(|r| r.is_head);
        let body = if no_body { Body::Length(0) } else { body_of(resp.headers, true) };
        if body == Body::Length(0) {
            self.end_response();
        } else {
            self.response_phase = Phase::Body(body);
        }
        true
    }

    /// The server closed its side: a response delimited by the close ends here.
    pub(crate) fn upstream_closed(&mut self) {
        if self.response_phase == Phase::Body(Body::UntilClose) {
            self.end_response();
        }
    }
}

enum HeadStep {
    NeedMore,
    TooLarge,
    /// (head length, bytes of this call's data it used)
    Complete(usize, usize),
}

/// Appends `data` to the head collected so far and looks for its end.
fn head_step(head: &mut Vec<u8>, data: &[u8]) -> HeadStep {
    let start = head.len();
    let take = data.len().min(MAX_HEAD + 4 - start.min(MAX_HEAD + 4));
    head.extend_from_slice(&data[..take]);
    // Search from a little before the new bytes, in case the blank line straddles them.
    let from = start.saturating_sub(3);
    match head[from..].windows(4).position(|w| w == b"\r\n\r\n") {
        Some(i) => {
            let head_len = from + i + 4;
            HeadStep::Complete(head_len, head_len - start)
        }
        None if head.len() > MAX_HEAD => HeadStep::TooLarge,
        None => HeadStep::NeedMore,
    }
}

fn header_value<'h>(headers: &'h [httparse::Header], name: &str) -> impl Iterator<Item = &'h [u8]> + 'h {
    let name = name.to_string();
    headers.iter().filter(move |h| h.name.eq_ignore_ascii_case(&name)).map(|h| h.value)
}

fn body_of(headers: &[httparse::Header], is_response: bool) -> Body {
    let chunked = header_value(headers, "transfer-encoding")
        .any(|v| std::str::from_utf8(v).is_ok_and(|v| v.to_ascii_lowercase().contains("chunked")));
    if chunked {
        return Body::Chunked(ChunkState::Size { value: 0, in_ext: false });
    }
    let length = header_value(headers, "content-length")
        .find_map(|v| std::str::from_utf8(v).ok().and_then(|v| v.trim().parse().ok()));
    if let Some(n) = length {
        return Body::Length(n);
    }
    if is_response {
        Body::UntilClose
    } else {
        Body::Length(0)
    }
}

/// Bytes of `data` used and the next body state (None once the body ended). Hands the
/// payload, chunk framing removed, to `sink`.
fn advance_body(body: Body, data: &[u8], sink: &mut dyn FnMut(&[u8])) -> (usize, Option<Body>) {
    match body {
        Body::UntilClose => {
            sink(data);
            (data.len(), Some(Body::UntilClose))
        }
        Body::Length(n) => {
            let take = n.min(data.len() as u64) as usize;
            sink(&data[..take]);
            let left = n - take as u64;
            (take, if left == 0 { None } else { Some(Body::Length(left)) })
        }
        Body::Chunked(mut st) => {
            let mut i = 0;
            while i < data.len() {
                let b = data[i];
                st = match st {
                    ChunkState::Size { value, in_ext } => match b {
                        b'\r' => ChunkState::SizeLf { value },
                        b';' => ChunkState::Size { value, in_ext: true },
                        _ if in_ext => ChunkState::Size { value, in_ext },
                        _ => match (b as char).to_digit(16) {
                            Some(d) => ChunkState::Size { value: value.saturating_mul(16).saturating_add(d as u64), in_ext },
                            None => ChunkState::Size { value, in_ext },
                        },
                    },
                    ChunkState::SizeLf { value } => {
                        if value == 0 {
                            ChunkState::TrailerLineStart
                        } else {
                            ChunkState::Data(value)
                        }
                    }
                    ChunkState::Data(n) => {
                        let take = n.min((data.len() - i) as u64);
                        sink(&data[i..i + take as usize]);
                        i += take as usize;
                        st = if n == take { ChunkState::DataCr } else { ChunkState::Data(n - take) };
                        continue;
                    }
                    ChunkState::DataCr => ChunkState::DataLf,
                    ChunkState::DataLf => ChunkState::Size { value: 0, in_ext: false },
                    ChunkState::TrailerLineStart => {
                        if b == b'\r' {
                            ChunkState::TrailerLf { empty: true }
                        } else {
                            ChunkState::TrailerLine
                        }
                    }
                    ChunkState::TrailerLine => {
                        if b == b'\r' {
                            ChunkState::TrailerLf { empty: false }
                        } else {
                            ChunkState::TrailerLine
                        }
                    }
                    ChunkState::TrailerLf { empty } => {
                        if empty {
                            return (i + 1, None);
                        }
                        ChunkState::TrailerLineStart
                    }
                };
                i += 1;
            }
            (i, Some(Body::Chunked(st)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(h: &Http1) -> Vec<(EventKind, u64)> {
        h.events.iter().map(|e| (e.kind, e.sequence)).collect()
    }

    fn body(h: &Http1, kind: EventKind) -> Vec<u8> {
        h.events.iter().filter(|e| e.kind == kind).flat_map(|e| e.data.clone()).collect()
    }

    #[test]
    fn says_how_much_of_a_request_body_is_still_to_come() {
        let mut h = Http1::new(Capture::None);
        assert_eq!(h.request_body_left(), 0);
        h.observe_request(b"POST /u HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nabc");
        assert_eq!(h.request_body_left(), 7);
        h.observe_request(b"defghij");
        assert_eq!(h.request_body_left(), 0);
        h.observe_request(b"POST /u HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n10\r\nabcdef");
        assert_eq!(h.request_body_left(), 10);
    }

    #[test]
    fn chunked_request_and_sized_response() {
        let mut h = Http1::new(Capture::HeadsAndBodies);
        let req = b"POST /u HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5;x=y\r\nhello\r\n6\r\n world\r\n0\r\nX-T: 1\r\n\r\n";
        // Byte by byte, so every state boundary straddles a call.
        for b in req.iter() {
            h.observe_request(std::slice::from_ref(b));
        }
        h.observe_response(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        use EventKind::*;
        assert_eq!(
            kinds(&h),
            vec![(RequestHead, 0), (RequestBody, 0), (RequestEnd, 0), (ResponseHead, 0), (ResponseBody, 0), (ResponseEnd, 0)]
        );
        assert_eq!(body(&h, RequestBody), b"hello world");
        assert_eq!(body(&h, ResponseBody), b"ok");
        assert!(h.events[0].data.ends_with(b"chunked\r\n\r\n"));
        assert_eq!(h.events[3].status, 200);
    }

    #[test]
    fn head_requests_pair_with_bodiless_responses_in_order() {
        let mut h = Http1::new(Capture::Heads);
        h.observe_request(b"HEAD /a HTTP/1.1\r\nHost: a\r\n\r\nGET /b HTTP/1.1\r\nHost: a\r\n\r\n");
        h.observe_response(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n");
        h.observe_response(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc");
        h.observe_response(b"HTTP/1.1 204 No Content\r\n\r\n");
        use EventKind::*;
        assert_eq!(
            kinds(&h),
            vec![
                (RequestHead, 0), (RequestEnd, 0), (RequestHead, 1), (RequestEnd, 1),
                (ResponseHead, 0), (ResponseEnd, 0), (ResponseHead, 1), (ResponseEnd, 1),
                (ResponseHead, 2), (ResponseEnd, 2),
            ]
        );
        assert_eq!(h.responses, 3);
        assert_eq!(h.last_status, 204);
        assert!(!h.is_unparsed());
    }

    #[test]
    fn switching_protocols_stops_framing() {
        let mut h = Http1::new(Capture::Heads);
        h.observe_request(b"GET /ws HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
        h.observe_response(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n\x81\x05hello");
        h.observe_request(b"\x81\x85garbage that is not HTTP");
        assert!(h.upgraded && h.is_unparsed());
        assert_eq!(h.events.back().unwrap().kind, EventKind::Upgraded);
    }

    #[test]
    fn connect_tunnel_stops_framing() {
        let mut h = Http1::new(Capture::Heads);
        h.observe_request(b"CONNECT b:443 HTTP/1.1\r\nHost: b:443\r\n\r\n");
        h.observe_response(b"HTTP/1.1 200 Connection established\r\n\r\n\x16\x03\x01");
        assert!(h.upgraded && h.is_unparsed());
    }

    #[test]
    fn response_until_close_ends_with_the_upstream() {
        let mut h = Http1::new(Capture::HeadsAndBodies);
        h.observe_request(b"GET / HTTP/1.0\r\n\r\n");
        h.observe_response(b"HTTP/1.0 200 OK\r\n\r\npartial");
        assert_eq!(h.events.back().unwrap().kind, EventKind::ResponseBody);
        h.upstream_closed();
        assert_eq!(h.events.back().unwrap().kind, EventKind::ResponseEnd);
    }

    #[test]
    fn capture_none_records_nothing_but_still_frames() {
        let mut h = Http1::new(Capture::None);
        h.observe_request(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
        h.observe_response(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
        assert!(h.events.is_empty());
        assert_eq!((h.requests, h.responses, h.last_status), (1, 1, 404));
    }

    #[test]
    fn oversized_or_broken_heads_give_up() {
        let mut h = Http1::new(Capture::Heads);
        h.observe_request(&vec![b'a'; MAX_HEAD + 10]);
        assert!(h.is_unparsed());
        let mut h = Http1::new(Capture::Heads);
        h.observe_request(b"\x00\x01 not http\r\n\r\n");
        assert!(h.is_unparsed());
    }
}
