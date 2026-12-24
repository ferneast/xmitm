//! Rewriting rules: which requests they apply to, and what they change.
//!
//! Rules are declarative. Each names a method, a host and a path, and may change the
//! request's head, send it to another server, replace its body, answer it without a
//! server, and change the response's head or replace its body. A body is replaced whole,
//! with a file sent piece by piece: nothing here holds one in memory, so the cost of a
//! rule does not depend on what it rewrites.
//!
//! Every enabled rule that matches the request as the app sent it applies, in the order of
//! the file; where two set the same thing, the later one wins.

use std::fs::File;
use std::io::{self, Read};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::uri::PathAndQuery;
use http::{request, response, Method, StatusCode, Uri};
use serde_json::{Map, Value};

use crate::proxy::origins::Origin;
use crate::proxy::policy::HostPattern;

/// The files bodies are replaced with, in the data directory.
pub const CONTENT_DIRECTORY: &str = "Rewrite";
/// A file is read and sent in pieces of this size.
const PIECE: usize = 16 * 1024;

/// How a message is framed is the proxy's business, whatever a rule says.
const FRAMING: &[HeaderName] = &[
    header::CONNECTION,
    header::CONTENT_LENGTH,
    header::TE,
    header::TRAILER,
    header::TRANSFER_ENCODING,
    header::UPGRADE,
];
/// What a response says about the server's own body, wrong for the one that replaces it.
/// The validators and the lifetime go too: a client that kept the replacement under them
/// would be told later that it is still current.
static ABOUT_THE_BODY: [HeaderName; 14] = [
    header::ACCEPT_RANGES,
    header::AGE,
    header::CONTENT_ENCODING,
    header::CONTENT_RANGE,
    header::ETAG,
    header::EXPIRES,
    header::LAST_MODIFIED,
    header::PRAGMA,
    header::TRAILER,
    header::TRANSFER_ENCODING,
    HeaderName::from_static("content-digest"),
    HeaderName::from_static("content-md5"),
    HeaderName::from_static("digest"),
    HeaderName::from_static("repr-digest"),
];
/// Asked with these, a server may answer without a body, or with a part of one.
const CONDITIONAL: &[HeaderName] = &[header::IF_MODIFIED_SINCE, header::IF_NONE_MATCH, header::IF_RANGE, header::RANGE];

// MARK: - Rules

#[derive(Clone, Debug, Default)]
pub struct RewriteRules {
    rules: Vec<Arc<Rule>>,
    /// Enabled rules left out because part of them could not be read.
    pub malformed: usize,
}

#[derive(Debug)]
struct Rule {
    name: String,
    method: Option<Method>,
    host: HostPattern,
    path: Option<PathPattern>,
    /// Answer without sending the request anywhere.
    answers: bool,
    request: RequestChanges,
    response: ResponseChanges,
}

#[derive(Debug, Default)]
struct RequestChanges {
    method: Option<Method>,
    server: Option<Origin>,
    /// The new path, each `*` standing for what the same one of the rule's pattern matched.
    path: Option<String>,
    headers: HeaderChanges,
    body: Option<Content>,
}

#[derive(Debug, Default)]
struct ResponseChanges {
    status: Option<StatusCode>,
    headers: HeaderChanges,
    body: Option<Content>,
}

#[derive(Debug, Default)]
struct HeaderChanges {
    remove: Vec<HeaderName>,
    set: Vec<(HeaderName, HeaderValue)>,
}

/// A file that replaces a body.
#[derive(Debug)]
struct Content {
    path: PathBuf,
    media_type: Option<HeaderValue>,
}

impl RewriteRules {
    /// Reads the `rewriteRules` of the rules file. `directory` holds the files they name.
    /// An enabled rule that cannot be read whole is left out: applied in part, it would do
    /// something its author did not ask for.
    pub fn parse(value: Option<&Value>, directory: &Path) -> RewriteRules {
        let mut parsed = RewriteRules::default();
        for value in value.and_then(Value::as_array).into_iter().flatten() {
            if value.get("enabled").and_then(Value::as_bool) == Some(false) {
                continue;
            }
            match Rule::parse(value, directory) {
                Ok(rule) => parsed.rules.push(Arc::new(rule)),
                Err(_) => parsed.malformed += 1,
            }
        }
        parsed
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Some rule may apply to requests to `host`.
    pub fn covers(&self, host: &str) -> bool {
        self.rules.iter().any(|rule| rule.host.matches(host))
    }

    /// The rules for a request as the app sent it; None when there are none.
    pub fn matching(&self, method: &Method, host: &str, target: Option<&PathAndQuery>) -> Option<Rewrite> {
        let target = target.map_or("/", PathAndQuery::as_str);
        let rules: Vec<_> = self
            .rules
            .iter()
            .filter(|rule| rule.host.matches(host) && rule.method.as_ref().is_none_or(|m| m == method))
            .filter_map(|rule| {
                let captures = match &rule.path {
                    Some(path) => path.captures(target)?,
                    // As `/*` would.
                    None => vec![path_of(target).trim_start_matches('/').to_string()],
                };
                Some((rule.clone(), captures))
            })
            .collect();
        (!rules.is_empty()).then_some(Rewrite { rules })
    }
}

/// The part of a rule that cannot be read, or asks for what no rule can do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum Fault {
    /// Not an object, or a key holds a value of the wrong type.
    Form = -1,
    Method = 1,
    Host = 2,
    Path = 3,
    Server = 4,
    Header = 5,
    /// A header that frames the message: the proxy sets it.
    FramingHeader = 6,
    Status = 7,
    Body = 8,
}

/// What is wrong with `rule`, one element of `rewriteRules`.
pub fn check(rule: &[u8]) -> Result<(), Fault> {
    let rule: Value = serde_json::from_slice(rule).map_err(|_| Fault::Form)?;
    Rule::parse(&rule, Path::new("")).map(|_| ())
}

impl Rule {
    fn parse(value: &Value, directory: &Path) -> Result<Rule, Fault> {
        let map = value.as_object().ok_or(Fault::Form)?;
        let request = section(map, "request")?;
        let response = section(map, "response")?;
        let host = text(map, "host")?.filter(|host| is_host(host)).and_then(HostPattern::parse).ok_or(Fault::Host)?;
        let path = match text(map, "path")? {
            Some(path) => Some(PathPattern::parse(path).ok_or(Fault::Path)?),
            None => None,
        };
        let server = match text(request, "server")? {
            Some(server) => Some(Origin::parse(server).ok_or(Fault::Server)?),
            None => None,
        };
        let new_path = match text(request, "path")?.map(encoded) {
            Some(path) if substituted(&path, &[], None).is_none() => return Err(Fault::Path),
            path => path,
        };
        Ok(Rule {
            name: text(map, "name")?.unwrap_or("").to_string(),
            method: method(map)?,
            host,
            path,
            answers: match map.get("answerLocally") {
                None => false,
                Some(answers) => answers.as_bool().ok_or(Fault::Form)?,
            },
            request: RequestChanges {
                method: method(request)?,
                server,
                path: new_path,
                headers: HeaderChanges::parse(request)?,
                body: Content::parse(request, directory)?,
            },
            response: ResponseChanges {
                status: match response.get("status") {
                    Some(status) => Some(final_status(status).ok_or(Fault::Status)?),
                    None => None,
                },
                headers: HeaderChanges::parse(response)?,
                body: Content::parse(response, directory)?,
            },
        })
    }
}

impl HeaderChanges {
    fn parse(map: &Map<String, Value>) -> Result<HeaderChanges, Fault> {
        let mut changes = HeaderChanges::default();
        for name in list(map, "removeHeaders")? {
            changes.remove.push(header_name(name)?);
        }
        for header in list(map, "setHeaders")? {
            let name = header_name(header.get("name").ok_or(Fault::Header)?)?;
            let value = header.get("value").and_then(Value::as_str).ok_or(Fault::Header)?;
            let value = HeaderValue::from_str(value.trim()).map_err(|_| Fault::Header)?;
            changes.set.push((name, value));
        }
        Ok(changes)
    }

    fn apply(&self, headers: &mut HeaderMap) {
        for name in &self.remove {
            headers.remove(name);
        }
        for (name, value) in &self.set {
            headers.insert(name, value.clone());
        }
    }
}

fn header_name(name: &Value) -> Result<HeaderName, Fault> {
    let name = name.as_str().ok_or(Fault::Header)?.trim();
    let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| Fault::Header)?;
    if FRAMING.contains(&name) {
        return Err(Fault::FramingHeader);
    }
    Ok(name)
}

impl Content {
    fn parse(map: &Map<String, Value>, directory: &Path) -> Result<Option<Content>, Fault> {
        let Some(body) = map.get("body") else { return Ok(None) };
        let body = body.as_object().ok_or(Fault::Body)?;
        // A name in the directory, not a way out of it.
        let file = text(body, "file")?.filter(|file| !file.contains('/') && !file.starts_with('.')).ok_or(Fault::Body)?;
        let media_type = match text(body, "contentType")? {
            Some(media_type) => Some(HeaderValue::from_str(media_type).map_err(|_| Fault::Header)?),
            None => None,
        };
        Ok(Some(Content { path: directory.join(file), media_type }))
    }

    fn open(&self) -> io::Result<FileBody> {
        let file = File::open(&self.path)?;
        let left = file.metadata()?.len();
        Ok(FileBody { file, left })
    }
}

/// None when the key is missing or empty.
fn text<'a>(map: &'a Map<String, Value>, key: &str) -> Result<Option<&'a str>, Fault> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => Ok(Some(value.as_str().ok_or(Fault::Form)?.trim()).filter(|text| !text.is_empty())),
    }
}

fn section<'a>(map: &'a Map<String, Value>, key: &str) -> Result<&'a Map<String, Value>, Fault> {
    static EMPTY: std::sync::OnceLock<Map<String, Value>> = std::sync::OnceLock::new();
    match map.get(key) {
        None => Ok(EMPTY.get_or_init(Map::new)),
        Some(value) => value.as_object().ok_or(Fault::Form),
    }
}

fn list<'a>(map: &'a Map<String, Value>, key: &str) -> Result<&'a [Value], Fault> {
    match map.get(key) {
        None => Ok(&[]),
        Some(value) => value.as_array().map(Vec::as_slice).ok_or(Fault::Form),
    }
}

fn method(map: &Map<String, Value>) -> Result<Option<Method>, Fault> {
    let Some(method) = text(map, "method")? else { return Ok(None) };
    Method::from_bytes(method.as_bytes()).map(Some).map_err(|_| Fault::Method)
}

/// Nothing but a host: neither a URL nor a port would ever match.
fn is_host(text: &str) -> bool {
    text.parse::<IpAddr>().is_ok() || text.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_*".contains(&b))
}

/// A 1xx is not an answer.
fn final_status(value: &Value) -> Option<StatusCode> {
    let code = u16::try_from(value.as_u64()?).ok()?;
    StatusCode::from_u16(code).ok().filter(|_| (200..=599).contains(&code))
}

/// `path` as a request carries it: with a leading slash, unless a wildcard stands there, and
/// what a URL may not hold as such percent-encoded.
fn encoded(path: &str) -> String {
    let mut target = String::with_capacity(path.len() + 1);
    if path == "*" || !path.starts_with(['/', '*']) {
        target.push('/');
    }
    for byte in path.bytes() {
        match byte {
            0..=b' ' | b'"' | b'#' | b'<' | b'>' | 0x7f.. => target.push_str(&format!("%{byte:02X}")),
            _ => target.push(char::from(byte)),
        }
    }
    target
}

/// A path with `*` for any run of characters. The query counts only when the pattern has a
/// `?` of its own.
#[derive(Debug, PartialEq, Eq)]
struct PathPattern {
    pieces: Vec<String>,
    with_query: bool,
}

impl PathPattern {
    /// None for one no request could match.
    fn parse(text: &str) -> Option<PathPattern> {
        let text = encoded(text);
        substituted(&text, &[], None)?;
        Some(PathPattern { pieces: text.split('*').map(str::to_string).collect(), with_query: text.contains('?') })
    }

    /// What each `*` stands for in `target`, a path with its query; None without a match.
    fn captures(&self, target: &str) -> Option<Vec<String>> {
        let target = if self.with_query { target } else { path_of(target) };
        let (first, rest) = self.pieces.split_first()?;
        let Some((last, middle)) = rest.split_last() else {
            return (target == first).then(Vec::new);
        };
        let mut left = target.strip_prefix(first.as_str())?.strip_suffix(last.as_str())?;
        let mut captures = Vec::with_capacity(rest.len());
        for piece in middle {
            let at = left.find(piece.as_str())?;
            captures.push(left[..at].to_string());
            left = &left[at + piece.len()..];
        }
        captures.push(left.to_string());
        Some(captures)
    }
}

fn path_of(target: &str) -> &str {
    target.split_once('?').map_or(target, |(path, _)| path)
}

/// `path` with each `*` replaced by the capture in its place, and the query of `original`
/// when it brings none.
fn substituted(path: &str, captures: &[String], original: Option<&PathAndQuery>) -> Option<PathAndQuery> {
    let mut captures = captures.iter();
    let mut target = String::with_capacity(path.len());
    for character in path.chars() {
        match character {
            '*' => target.push_str(captures.next().map_or("", String::as_str)),
            _ => target.push(character),
        }
    }
    if !target.starts_with('/') {
        target.insert(0, '/');
    }
    if let Some(query) = original.and_then(PathAndQuery::query).filter(|_| !target.contains('?')) {
        target.push('?');
        target.push_str(query);
    }
    PathAndQuery::try_from(target).ok()
}

// MARK: - One exchange

/// The rules that apply to one request, with what their paths' wildcards matched.
#[derive(Debug)]
pub struct Rewrite {
    rules: Vec<(Arc<Rule>, Vec<String>)>,
}

impl Rewrite {
    pub fn names(&self) -> Vec<String> {
        self.rules.iter().map(|(rule, _)| rule.name.clone()).collect()
    }

    /// The request is answered here, and no server sees it.
    pub fn answers(&self) -> bool {
        self.rules.iter().any(|(rule, _)| rule.answers)
    }

    /// Changes the request's head; returns the body that takes the place of the app's, and
    /// the server to send it to when it is not the app's own.
    pub fn change_request(&self, parts: &mut request::Parts) -> io::Result<(Option<FileBody>, Option<Origin>)> {
        let original = parts.uri.path_and_query().cloned();
        let mut origin = None;
        for (rule, captures) in &self.rules {
            let changes = &rule.request;
            if let Some(method) = &changes.method {
                parts.method = method.clone();
            }
            if let Some(path) = &changes.path {
                let path = substituted(path, captures, original.as_ref()).ok_or_else(|| invalid("the new path is not valid"))?;
                let mut uri = std::mem::take(&mut parts.uri).into_parts();
                uri.path_and_query = Some(path);
                parts.uri = Uri::from_parts(uri).map_err(|e| invalid(&e.to_string()))?;
            }
            if let Some(server) = &changes.server {
                parts.headers.insert(header::HOST, HeaderValue::from_str(&server.authority()).map_err(|e| invalid(&e.to_string()))?);
                origin = Some(server.clone());
            }
        }
        if self.rules.iter().any(|(rule, _)| rule.response.body.is_some()) {
            // The rule's body is meant to arrive, not a 304 or a range of it.
            remove_all(&mut parts.headers, CONDITIONAL);
        }
        let content = self.rules.iter().rev().find_map(|(rule, _)| rule.request.body.as_ref());
        let body = match content {
            Some(content) => {
                remove_all(&mut parts.headers, &[header::CONTENT_ENCODING, header::TRAILER, header::TRANSFER_ENCODING]);
                Some(framed(content, &mut parts.headers)?)
            }
            None => None,
        };
        for (rule, _) in &self.rules {
            rule.request.headers.apply(&mut parts.headers);
        }
        Ok((body, origin))
    }

    /// Changes the response's head; returns the body that takes the place of the server's.
    /// `head_only` for the answer to a HEAD request, which describes a body and has none.
    pub fn change_response(&self, parts: &mut response::Parts, head_only: bool) -> io::Result<Replacement> {
        let status = self.rules.iter().rev().find_map(|(rule, _)| rule.response.status);
        let content = self.rules.iter().rev().find_map(|(rule, _)| rule.response.body.as_ref());
        if let Some(status) = status {
            parts.status = status;
        } else if content.is_some() && matches!(parts.status.as_u16(), 204..=206 | 304) {
            parts.status = StatusCode::OK;
        }
        let mut replacement = Replacement::None;
        if let Some(content) = content {
            remove_all(&mut parts.headers, &ABOUT_THE_BODY);
            parts.headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            let body = framed(content, &mut parts.headers)?;
            replacement = if head_only { Replacement::Nothing } else { Replacement::Body(body) };
        }
        if matches!(parts.status.as_u16(), 204 | 205 | 304) {
            // Statuses that have no body, whatever came with them.
            remove_all(&mut parts.headers, &[header::CONTENT_LENGTH, header::TRANSFER_ENCODING]);
            replacement = Replacement::Nothing;
        }
        for (rule, _) in &self.rules {
            rule.response.headers.apply(&mut parts.headers);
        }
        Ok(replacement)
    }
}

/// What a response's body becomes.
#[derive(Debug)]
pub enum Replacement {
    /// The server's stays.
    None,
    /// It goes, and nothing takes its place.
    Nothing,
    Body(FileBody),
}

/// Opens `content` and describes it in `headers`.
fn framed(content: &Content, headers: &mut HeaderMap) -> io::Result<FileBody> {
    let body = content.open()?;
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(body.left));
    if let Some(media_type) = &content.media_type {
        headers.insert(header::CONTENT_TYPE, media_type.clone());
    }
    Ok(body)
}

fn remove_all(headers: &mut HeaderMap, names: &[HeaderName]) {
    for name in names {
        headers.remove(name);
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// A body read from a file, in pieces.
#[derive(Debug)]
pub struct FileBody {
    file: File,
    left: u64,
}

impl FileBody {
    pub fn left(&self) -> u64 {
        self.left
    }

    /// The next piece; None at the end. An error when the file got shorter meanwhile.
    pub fn next(&mut self) -> Option<io::Result<Bytes>> {
        if self.left == 0 {
            return None;
        }
        let mut piece = vec![0u8; self.left.min(PIECE as u64) as usize];
        if let Err(e) = self.file.read_exact(&mut piece) {
            return Some(Err(e));
        }
        self.left -= piece.len() as u64;
        Some(Ok(Bytes::from(piece)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::{Request, Response};
    use serde_json::json;

    fn scratch(test: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(format!("xmitm-rewrite-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        directory
    }

    fn rules(value: Value) -> RewriteRules {
        RewriteRules::parse(Some(&value), Path::new("/nowhere"))
    }

    fn matching(rules: &RewriteRules, method: &str, host: &str, target: &str) -> Option<Rewrite> {
        let target = PathAndQuery::try_from(target).unwrap();
        rules.matching(&Method::from_bytes(method.as_bytes()).unwrap(), host, Some(&target))
    }

    fn request(method: &str, uri: &str, headers: &[(&str, &str)]) -> request::Parts {
        let mut builder = Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder.body(()).unwrap().into_parts().0
    }

    fn response(status: u16, headers: &[(&str, &str)]) -> response::Parts {
        let mut builder = Response::builder().status(status);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder.body(()).unwrap().into_parts().0
    }

    fn captures(pattern: &str, target: &str) -> Option<Vec<String>> {
        PathPattern::parse(pattern).unwrap().captures(target)
    }

    #[test]
    fn path_patterns_match_whole_paths() {
        assert_eq!(captures("/v1/items", "/v1/items"), Some(vec![]));
        assert_eq!(captures("/v1/items", "/v1/items?page=2"), Some(vec![]), "the query is not looked at");
        assert_eq!(captures("/v1/items", "/v1/items/3"), None);
        assert_eq!(captures("/v1/*", "/v1/items/3"), Some(vec!["items/3".into()]));
        assert_eq!(captures("/v1/*", "/v1"), None);
        assert_eq!(captures("*/3", "/v1/items/3"), Some(vec!["/v1/items".into()]));
        assert_eq!(captures("/a/*/b/*", "/a/1/2/b/3/b/4"), Some(vec!["1/2".into(), "3/b/4".into()]));
        assert_eq!(captures("/aa*aa", "/aaa"), None, "the two ends do not share characters");
        assert_eq!(captures("/s?q=*", "/s?q=cat"), Some(vec!["cat".into()]));
        assert_eq!(captures("/s?q=*", "/s"), None);
        assert_eq!(captures("*", "/v1/items"), Some(vec!["v1/items".into()]));
        assert_eq!(captures("v1", "/v1"), Some(vec![]), "the slash may be left out");
        assert_eq!(captures("/café menu", "/caf%C3%A9%20menu"), Some(vec![]));
    }

    #[test]
    fn a_new_path_takes_what_the_wildcards_matched_and_keeps_the_query() {
        let original = PathAndQuery::from_static("/v1/items/3?page=2");
        let new = |path: &str, captures: &[&str]| {
            let captures: Vec<String> = captures.iter().map(|c| c.to_string()).collect();
            substituted(&encoded(path), &captures, Some(&original)).unwrap().to_string()
        };
        assert_eq!(new("/v2/*", &["items/3"]), "/v2/items/3?page=2");
        assert_eq!(new("/v2/*?debug=1", &["items/3"]), "/v2/items/3?debug=1");
        assert_eq!(new("fixed", &[]), "/fixed?page=2");
        assert_eq!(new("/*/x/*", &["a"]), "/a/x/?page=2", "a wildcard too many is empty");
        assert_eq!(new("/a b#c", &[]), "/a%20b%23c?page=2");
        assert_eq!(new("*/old", &["/v1"]), "/v1/old?page=2");
    }

    #[test]
    fn rules_match_by_method_host_and_path() {
        let rules = rules(json!([
            { "name": "one", "host": "*.example.test", "path": "/v1/*", "method": "GET" },
            { "name": "two", "host": "api.example.test" },
            { "name": "off", "host": "*", "enabled": false },
        ]));
        assert_eq!((rules.len(), rules.malformed), (2, 0));
        assert!(rules.covers("API.example.test"));
        assert!(!rules.covers("example.test"));
        assert_eq!(matching(&rules, "GET", "api.example.test", "/v1/a").unwrap().names(), ["one", "two"]);
        assert_eq!(matching(&rules, "POST", "api.example.test", "/v1/a").unwrap().names(), ["two"]);
        assert_eq!(matching(&rules, "GET", "www.example.test", "/v1/a").unwrap().names(), ["one"]);
        assert!(matching(&rules, "GET", "www.example.test", "/v2/a").is_none());
        assert!(matching(&rules, "GET", "other.test", "/v1/a").is_none());
    }

    #[test]
    fn a_rule_that_cannot_be_read_whole_is_left_out() {
        let broken = [
            (json!({ "path": "/" }), Fault::Host),
            (json!({ "host": "a.*.test" }), Fault::Host),
            (json!({ "host": "https://a.test/" }), Fault::Host),
            (json!({ "host": "a.test:443" }), Fault::Host),
            (json!({ "host": "a.test", "method": "G ET" }), Fault::Method),
            (json!({ "host": "a.test", "request": { "server": "ftp://a.test" } }), Fault::Server),
            (json!({ "host": "a.test", "request": { "server": "https://b.test/v2" } }), Fault::Server),
            (json!({ "host": "a.test", "request": { "setHeaders": [{ "name": "a b", "value": "" }] } }), Fault::Header),
            (json!({ "host": "a.test", "request": { "setHeaders": [{ "name": "a", "value": "x\ny" }] } }), Fault::Header),
            (json!({ "host": "a.test", "request": { "removeHeaders": ["Content-Length"] } }), Fault::FramingHeader),
            (json!({ "host": "a.test", "response": { "status": 101 } }), Fault::Status),
            (json!({ "host": "a.test", "response": { "body": { "file": "../rules.json" } } }), Fault::Body),
            (json!({ "host": "a.test", "response": { "body": { "file": ".." } } }), Fault::Body),
            (json!({ "host": "a.test", "response": { "body": {} } }), Fault::Body),
            (json!({ "host": "a.test", "answerLocally": "yes" }), Fault::Form),
            (json!("a.test"), Fault::Form),
        ];
        for (rule, fault) in &broken {
            assert_eq!(check(rule.to_string().as_bytes()), Err(*fault), "{rule}");
        }
        assert_eq!(check(b"{"), Err(Fault::Form));
        assert_eq!(check(br#"{ "host": "*", "enabled": false }"#), Ok(()));
        let count = broken.len();
        let parsed = rules(broken.into_iter().map(|(rule, _)| rule).collect());
        assert_eq!((parsed.len(), parsed.malformed), (0, count));
        assert_eq!(rules(json!({})).len(), 0);
        assert_eq!(RewriteRules::parse(None, Path::new("/")).len(), 0);
    }

    #[test]
    fn a_request_is_changed_in_the_order_of_the_rules() {
        let rules = rules(json!([
            { "host": "api.test", "path": "/v1/*", "request": {
                "method": "PUT", "path": "/v2/*", "server": "https://staging.test:8443",
                "removeHeaders": ["Cookie"], "setHeaders": [{ "name": "X-Env", "value": "staging" }] } },
            { "host": "*", "request": { "setHeaders": [{ "name": "x-env", "value": "last" }] } },
        ]));
        let mut parts = request("GET", "/v1/a?b=c", &[("host", "api.test"), ("cookie", "s=1")]);
        let rewrite = matching(&rules, "GET", "api.test", "/v1/a?b=c").unwrap();
        let (body, origin) = rewrite.change_request(&mut parts).unwrap();
        assert!(body.is_none());
        assert_eq!(origin, Origin::parse("https://staging.test:8443"));
        assert_eq!((parts.method.as_str(), parts.uri.to_string().as_str()), ("PUT", "/v2/a?b=c"));
        assert_eq!(parts.headers["host"], "staging.test:8443");
        assert_eq!(parts.headers["x-env"], "last");
        assert!(!parts.headers.contains_key("cookie"));
        assert!(!rewrite.answers());
    }

    #[test]
    fn a_rule_for_every_path_still_knows_what_the_path_was() {
        for path in [json!("/*"), json!("*"), Value::Null] {
            let rules = rules(json!([{ "host": "a.test", "path": path, "request": { "path": "/v2/*" } }]));
            let mut parts = request("GET", "/items/3?page=2", &[]);
            matching(&rules, "GET", "a.test", "/items/3?page=2").unwrap().change_request(&mut parts).unwrap();
            assert_eq!(parts.uri.to_string(), "/v2/items/3?page=2", "{path}");
        }
    }

    #[test]
    fn an_absolute_uri_keeps_its_authority() {
        let rules = rules(json!([{ "host": "api.test", "request": { "path": "/other" } }]));
        let mut parts = request("GET", "https://api.test/v1", &[]);
        matching(&rules, "GET", "api.test", "/v1").unwrap().change_request(&mut parts).unwrap();
        assert_eq!(parts.uri.to_string(), "https://api.test/other");
    }

    #[test]
    fn a_body_is_replaced_with_a_file_and_described_anew() {
        let directory = scratch("body");
        let contents: Vec<u8> = (0..40_000u32).map(|i| i as u8).collect();
        std::fs::write(directory.join("answer"), &contents).unwrap();
        let rules = RewriteRules::parse(
            Some(&json!([{ "host": "a.test",
                "request": { "body": { "file": "answer" } },
                "response": { "body": { "file": "answer", "contentType": "application/json" } } }])),
            &directory,
        );
        let rewrite = matching(&rules, "POST", "a.test", "/").unwrap();
        let mut parts = request("POST", "/", &[
            ("transfer-encoding", "chunked"),
            ("content-encoding", "gzip"),
            ("content-type", "text/plain"),
            ("if-none-match", "\"1\""),
            ("range", "bytes=0-1"),
        ]);
        let (body, _) = rewrite.change_request(&mut parts).unwrap();
        assert_eq!(body.unwrap().left(), 40_000);
        assert_eq!(parts.headers.len(), 2, "{:?}", parts.headers);
        assert_eq!(parts.headers["content-length"], "40000");
        assert_eq!(parts.headers["content-type"], "text/plain", "the rule names none");

        let mut parts = response(304, &[("etag", "\"1\""), ("content-encoding", "br"), ("cache-control", "max-age=60"), ("x-a", "b")]);
        let Replacement::Body(mut body) = rewrite.change_response(&mut parts, false).unwrap() else { panic!() };
        assert_eq!(parts.status, StatusCode::OK);
        assert_eq!(parts.headers["content-length"], "40000");
        assert_eq!(parts.headers["content-type"], "application/json");
        assert_eq!(parts.headers["cache-control"], "no-store");
        assert_eq!(parts.headers["x-a"], "b");
        assert!(!parts.headers.contains_key("etag") && !parts.headers.contains_key("content-encoding"));
        let mut read = Vec::new();
        let mut largest = 0;
        while let Some(piece) = body.next() {
            let piece = piece.unwrap();
            largest = largest.max(piece.len());
            read.extend_from_slice(&piece);
        }
        assert_eq!(read, contents);
        assert_eq!(largest, PIECE);

        let mut parts = response(200, &[]);
        assert!(matches!(rewrite.change_response(&mut parts, true).unwrap(), Replacement::Nothing), "HEAD");
        assert_eq!(parts.headers["content-length"], "40000");
        std::fs::remove_file(directory.join("answer")).unwrap();
        assert!(rewrite.change_response(&mut response(200, &[]), false).is_err());
    }

    #[test]
    fn a_status_without_a_body_drops_it() {
        let rules = rules(json!([{ "host": "a.test", "response": { "status": 204 } }]));
        let rewrite = matching(&rules, "GET", "a.test", "/").unwrap();
        let mut parts = response(200, &[("content-length", "12")]);
        assert!(matches!(rewrite.change_response(&mut parts, false).unwrap(), Replacement::Nothing));
        assert_eq!(parts.status.as_u16(), 204);
        assert!(!parts.headers.contains_key("content-length"));
        let head = rules_with_header_only();
        let mut parts = response(200, &[("content-length", "12")]);
        assert!(matches!(head.change_response(&mut parts, false).unwrap(), Replacement::None));
        assert_eq!(parts.headers["content-length"], "12");
        assert_eq!(parts.headers["x-a"], "b");
    }

    fn rules_with_header_only() -> Rewrite {
        let rules = rules(json!([{ "host": "a.test", "response": { "setHeaders": [{ "name": "X-A", "value": "b" }] } }]));
        matching(&rules, "GET", "a.test", "/").unwrap()
    }
}
