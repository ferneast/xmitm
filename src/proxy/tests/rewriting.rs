//! Rewriting rules end to end, over each kind of connection an app may use: HTTP/1.1 and
//! HTTP/2 over TLS, and plain HTTP.

use http::{response, StatusCode};
use hyper::client::conn::{http1, http2};

use super::*;
use crate::proxy::tls::Compat;

// MARK: - Servers

/// A server that answers each request with what it received: the request line, the fields
/// and the body, as text.
struct Echo {
    port: u16,
    connections: Arc<AtomicUsize>,
    requests: Arc<AtomicUsize>,
}

/// `tls`: the CA its certificates come from, and the protocol it speaks.
fn echo_origin(runtime: &tokio::runtime::Runtime, name: &'static str, tls: Option<(&Ca, &'static [u8])>) -> Echo {
    let config = tls.map(|(ca, alpn)| {
        let p = Arc::new(provider());
        let minter = Arc::new(LeafMinter::new(&ca.key, ORIGIN_CN, 4, &p).unwrap());
        let mut config = ServerConfig::builder_with_provider(p)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(minter);
        config.alpn_protocols = vec![alpn.to_vec()];
        (Arc::new(config), alpn == b"h2")
    });
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let (connections, requests) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let echo = Echo { port, connections: connections.clone(), requests: requests.clone() };
    runtime.spawn(async move {
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        while let Ok((stream, _)) = listener.accept().await {
            connections.fetch_add(1, Ordering::SeqCst);
            let requests = requests.clone();
            let service = hyper::service::service_fn(move |request| {
                requests.fetch_add(1, Ordering::SeqCst);
                echo_answer(name, request)
            });
            match &config {
                Some((config, http2)) => {
                    let session = ServerConnection::new(config.clone()).unwrap();
                    let io = TlsStream::new(stream, session, Vec::new(), Vec::new());
                    if *http2 {
                        tokio::spawn(hyper::server::conn::http2::Builder::new(Spawn).serve_connection(io, service));
                    } else {
                        let server = hyper::server::conn::http1::Builder::new();
                        tokio::spawn(server.serve_connection(io, service).with_upgrades());
                    }
                }
                None => {
                    let server = hyper::server::conn::http1::Builder::new();
                    tokio::spawn(server.serve_connection(Compat(stream), service).with_upgrades());
                }
            }
        }
    });
    echo
}

async fn echo_answer(name: &'static str, mut request: Request<Incoming>) -> hyper::Result<Response<Fixed>> {
    if request.uri().path() == "/switch" {
        let upgrade = hyper::upgrade::on(&mut request);
        tokio::spawn(async move {
            let (mut reader, mut writer) = tokio::io::split(Compat(upgrade.await.unwrap()));
            let _ = tokio::io::copy(&mut reader, &mut writer).await;
            let _ = tokio::io::AsyncWriteExt::shutdown(&mut writer).await;
        });
        let answer = Response::builder().status(101).header("connection", "upgrade").header("upgrade", "echo");
        return Ok(answer.body(Fixed::new(Vec::new(), None)).unwrap());
    }
    let (parts, body) = request.into_parts();
    if parts.headers.contains_key("if-none-match") {
        return Ok(Response::builder().status(304).header("etag", "\"1\"").body(Fixed::new(Vec::new(), None)).unwrap());
    }
    let mut text = format!("{} {}\n", parts.method, parts.uri);
    for (name, value) in &parts.headers {
        text.push_str(&format!("{name}: {}\n", value.to_str().unwrap()));
    }
    text.push('\n');
    let mut data = text.into_bytes();
    data.extend(collect(body).await?.0);
    let answer = Response::builder().header("x-origin", name).header("etag", "\"1\"").header("content-type", "text/plain");
    Ok(answer.body(Fixed::new(data, None)).unwrap())
}

/// Plain HTTP: closes each connection shortly after its first answer, without having said
/// so.
fn forgetful_origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            thread::spawn(move || {
                let mut buffer = [0u8; 4096];
                if stream.read(&mut buffer).is_ok_and(|n| n > 0) {
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ngone");
                    thread::sleep(Duration::from_millis(20));
                }
            });
        }
    });
    port
}

// MARK: - Apps

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Over {
    Http11,
    Http2,
    Plain,
}

const EVERY: [Over; 3] = [Over::Http11, Over::Http2, Over::Plain];

impl Over {
    fn alpn(self) -> &'static [u8] {
        if self == Over::Http2 {
            b"h2"
        } else {
            b"http/1.1"
        }
    }

    fn scheme(self) -> &'static str {
        if self == Over::Plain {
            "http"
        } else {
            "https"
        }
    }
}

enum App {
    Http11(http1::SendRequest<Fixed>),
    Http2(http2::SendRequest<Fixed>),
}

impl App {
    async fn connect(over: Over, app: UnixStream, ca: &Ca) -> App {
        app.set_nonblocking(true).unwrap();
        let app = tokio::net::UnixStream::from_std(app).unwrap();
        if over == Over::Plain {
            let (sender, connection) = http1::handshake(Compat(app)).await.unwrap();
            tokio::spawn(connection.with_upgrades());
            return App::Http11(sender);
        }
        let session = app_client(ca, &AppOptions { alpn: vec![over.alpn()], ..AppOptions::default() });
        let io = TlsStream::new(app, session, Vec::new(), Vec::new());
        if over == Over::Http2 {
            let (sender, connection) = http2::Builder::new(Spawn).handshake(io).await.unwrap();
            tokio::spawn(connection);
            App::Http2(sender)
        } else {
            let (sender, connection) = http1::handshake(io).await.unwrap();
            tokio::spawn(connection.with_upgrades());
            App::Http11(sender)
        }
    }

    async fn try_send(
        &mut self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> hyper::Result<(response::Parts, Vec<u8>)> {
        let mut request = Request::builder().method(method);
        request = match self {
            App::Http11(_) => request.uri(path).header("host", HOST),
            App::Http2(_) => request.uri(format!("https://{HOST}{path}")),
        };
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request.body(Fixed::new(body, None)).unwrap();
        let response = match self {
            App::Http11(sender) => {
                sender.ready().await?;
                sender.send_request(request).await?
            }
            App::Http2(sender) => sender.send_request(request).await?,
        };
        let (parts, body) = response.into_parts();
        Ok((parts, collect(body).await?.0))
    }

    async fn send(&mut self, method: &str, path: &str, headers: &[(&str, &str)], body: Vec<u8>) -> (response::Parts, String) {
        let (parts, body) = self.try_send(method, path, headers, body).await.unwrap();
        (parts, String::from_utf8(body).unwrap())
    }

    async fn get(&mut self, path: &str) -> (response::Parts, String) {
        self.send("GET", path, &[], Vec::new()).await
    }
}

// MARK: - The proxy

struct Scene {
    runtime: tokio::runtime::Runtime,
    ca: Ca,
    upstream: Ca,
    origin: Echo,
    harness: Harness,
    over: Over,
}

fn rules_file(rules: &Value) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({ "rewriteRules": rules })).unwrap()
}

impl Scene {
    fn new(name: &str, over: Over, rules: Value) -> Scene {
        Scene::with(name, over, |_, _| rules, serde_json::json!({}))
    }

    /// `rules` may name servers it starts.
    fn with(name: &str, over: Over, rules: impl FnOnce(&tokio::runtime::Runtime, &Ca) -> Value, config: Value) -> Scene {
        let runtime = runtime();
        let upstream = origin_ca();
        let rules = rules(&runtime, &upstream);
        let tls = (over != Over::Plain).then(|| (&upstream, over.alpn()));
        let origin = echo_origin(&runtime, "home", tls);
        let ca = new_ca();
        let harness = Harness::start(
            &format!("rewrite-{name}-{over:?}"),
            Setup {
                config,
                authority: Some(authority(&ca)),
                upstream_ca: Some(origin_ca_copy(&upstream)),
                files: vec![("rules.json", rules_file(&rules))],
                min_idle: Some(Duration::ZERO),
                ..Setup::default()
            },
        );
        std::fs::create_dir_all(harness.directory.join("Rewrite")).unwrap();
        Scene { runtime, ca, upstream, origin, harness, over }
    }

    /// A file rules name.
    fn write(&self, name: &str, contents: &[u8]) {
        std::fs::write(self.harness.directory.join("Rewrite").join(name), contents).unwrap();
    }

    fn app(&self) -> App {
        let app = self.harness.open(None, self.origin.port);
        self.runtime.block_on(App::connect(self.over, app, &self.ca))
    }

    fn home_requests(&self) -> usize {
        self.origin.requests.load(Ordering::SeqCst)
    }

    /// Stops the proxy; the capture's records in the order their exchanges began.
    fn records(&self) -> Vec<Value> {
        let mut records = records(&self.harness.capture_directory());
        records.sort_by_key(|r| {
            let id = r["id"].as_str().unwrap();
            id.split('-').map(|n| n.parse().unwrap_or(0)).collect::<Vec<u64>>()
        });
        records
    }

    fn url(&self, path: &str) -> String {
        format!("{}://{HOST}:{}{path}", self.over.scheme(), self.origin.port)
    }
}

// MARK: - Tests

#[test]
fn heads_are_rewritten_both_ways_and_other_requests_left_alone() {
    for over in EVERY {
        let scene = Scene::new(
            "heads",
            over,
            serde_json::json!([{
                "name": "Version 2", "host": HOST, "method": "GET", "path": "/v1/*",
                "request": { "method": "POST", "path": "/v2/*",
                             "removeHeaders": ["Cookie"], "setHeaders": [{ "name": "X-Env", "value": "staging" }] },
                "response": { "status": 418, "removeHeaders": ["ETag"], "setHeaders": [{ "name": "X-Rule", "value": "on" }] },
            }]),
        );
        let mut app = scene.app();
        let (changed, seen, plain, untouched) = scene.runtime.block_on(async {
            let (changed, seen) = app.send("GET", "/v1/items?page=2", &[("cookie", "s=1"), ("x-own", "a")], Vec::new()).await;
            let (plain, untouched) = app.send("GET", "/v3", &[("cookie", "s=1")], Vec::new()).await;
            (changed, seen, plain, untouched)
        });
        assert_eq!(changed.status.as_u16(), 418, "{over:?}");
        assert_eq!(changed.headers["x-rule"], "on");
        assert!(!changed.headers.contains_key("etag"));
        assert!(seen.lines().next().unwrap().ends_with("/v2/items?page=2") && seen.starts_with("POST "), "{over:?} {seen}");
        assert!(seen.contains("\nx-env: staging\n") && seen.contains("\nx-own: a\n") && !seen.contains("cookie"), "{seen}");
        assert_eq!((plain.status.as_u16(), plain.headers["etag"].to_str().unwrap()), (200, "\"1\""));
        assert!(untouched.contains("\ncookie: s=1\n") && !untouched.contains("x-env"), "{untouched}");
        drop(app);

        let records = scene.records();
        assert_eq!(records.len(), 2, "{records:?}");
        let changed = &records[0];
        assert_eq!(changed["flags"], serde_json::json!(["rewritten"]), "{changed}");
        assert_eq!(changed["rewrittenBy"], serde_json::json!(["Version 2"]));
        assert_eq!(changed["url"], scene.url("/v2/items?page=2"));
        assert_eq!(changed["originalURL"], scene.url("/v1/items?page=2"));
        assert_eq!((&changed["method"], &changed["status"]), (&"POST".into(), &418.into()));
        assert_eq!(changed["protocol"], if over == Over::Http2 { "h2" } else { "http/1.1" });
        assert_eq!(records[1]["flags"], serde_json::json!([]));
        assert!(records[1].get("rewrittenBy").is_none());
        let id = changed["id"].as_str().unwrap();
        let directory = scene.harness.capture_directories().remove(0);
        let request = std::fs::read_to_string(directory.join(format!("{id}.request"))).unwrap();
        assert!(request.starts_with("POST /v2/items?page=2 HTTP/") && request.contains("x-env: staging"), "{request}");
        let response = std::fs::read_to_string(directory.join(format!("{id}.response"))).unwrap();
        assert!(response.contains(" 418") && response.contains("x-rule: on"), "{response}");
    }
}

#[test]
fn request_bodies_are_replaced_with_a_file() {
    for over in EVERY {
        let scene = Scene::new(
            "request-body",
            over,
            serde_json::json!([{ "host": "*", "path": "/upload",
                "request": { "body": { "file": "body", "contentType": "application/json" } } }]),
        );
        scene.write("body", b"{\"from\":\"rule\"}");
        let mut app = scene.app();
        let (_, seen) =
            scene.runtime.block_on(app.send("POST", "/upload", &[("content-type", "text/plain")], pattern(300_000, 1)));
        assert!(seen.ends_with("\n\n{\"from\":\"rule\"}"), "{over:?} {seen}");
        assert!(seen.contains("\ncontent-length: 15\n") && seen.contains("\ncontent-type: application/json\n"), "{seen}");
        let (_, seen) = scene.runtime.block_on(app.send("POST", "/other", &[], b"as sent".to_vec()));
        assert!(seen.ends_with("\n\nas sent"), "{seen}");
        drop(app);
        assert_eq!(scene.records()[0]["requestBodyBytes"], 15);
    }
}

#[test]
fn a_rule_answers_without_a_server() {
    for over in EVERY {
        let scene = Scene::new(
            "local",
            over,
            serde_json::json!([
                { "name": "Local", "host": HOST, "path": "/config", "answerLocally": true,
                  "request": { "path": "/never" },
                  "response": { "status": 203, "setHeaders": [{ "name": "X-Local", "value": "1" }],
                                "body": { "file": "config", "contentType": "application/json" } } },
                { "name": "Empty", "host": HOST, "path": "/empty", "answerLocally": true },
            ]),
        );
        let contents = pattern(200_000, 9);
        scene.write("config", &contents);
        let mut app = scene.app();
        scene.runtime.block_on(async {
            let (parts, body) = app.try_send("POST", "/config", &[], pattern(300_000, 2)).await.unwrap();
            assert_eq!((parts.status.as_u16(), body.len()), (203, contents.len()), "{over:?}");
            assert!(body == contents);
            assert_eq!(parts.headers["content-length"], "200000");
            assert_eq!(parts.headers["content-type"], "application/json");
            assert_eq!(parts.headers["cache-control"], "no-store");
            assert_eq!(parts.headers["x-local"], "1");
            let (parts, body) = app.send("HEAD", "/config", &[], Vec::new()).await;
            assert_eq!((parts.headers["content-length"].to_str().unwrap(), body.as_str()), ("200000", ""));
            let (parts, body) = app.get("/empty").await;
            assert_eq!((parts.status.as_u16(), body.as_str()), (200, ""));
            assert_eq!(app.get("/elsewhere").await.0.headers["x-origin"], "home", "the connection goes on");
        });
        assert_eq!(scene.home_requests(), 1);
        drop(app);
        let records = scene.records();
        assert_eq!(records.len(), 4, "{records:?}");
        assert_eq!(records[0]["url"], scene.url("/config"), "as the app sent it");
        assert!(records[0].get("originalURL").is_none());
        assert_eq!(records[0]["requestBodyBytes"], 300_000);
        assert_eq!(records[0]["responseBodyBytes"], 200_000);
        assert_eq!(records[0]["rewrittenBy"], serde_json::json!(["Local"]));
    }
}

#[test]
fn response_bodies_are_replaced_and_asked_for_whole() {
    for over in EVERY {
        let scene = Scene::new(
            "response-body",
            over,
            serde_json::json!([{ "host": HOST, "path": "/page", "response": { "body": { "file": "page" } } }]),
        );
        scene.write("page", b"replaced");
        let mut app = scene.app();
        let headers = [("if-none-match", "\"1\""), ("range", "bytes=0-1")];
        let (parts, body) = scene.runtime.block_on(app.send("GET", "/page", &headers, Vec::new()));
        assert_eq!((parts.status, body.as_str()), (StatusCode::OK, "replaced"), "{over:?}");
        assert_eq!(parts.headers["x-origin"], "home", "the server was asked");
        assert!(!parts.headers.contains_key("etag"));
        let (parts, _) = scene.runtime.block_on(app.send("GET", "/other", &headers, Vec::new()));
        assert_eq!(parts.status.as_u16(), 304, "not for other requests");
        // The server's own answer is still arriving when the rule's goes out.
        for _ in 0..3 {
            let (_, body) = scene.runtime.block_on(app.send("POST", "/page", &[], pattern(1 << 20, 6)));
            assert_eq!(body, "replaced", "the connection goes on");
        }
    }
}

#[test]
fn requests_go_to_another_server_whatever_either_side_speaks() {
    for over in EVERY {
        for remote in EVERY {
            let mut started = None;
            let scene = Scene::with(
                &format!("remote-{remote:?}"),
                over,
                |runtime, ca| {
                    let tls = (remote != Over::Plain).then(|| (ca, remote.alpn()));
                    let echo = echo_origin(runtime, "remote", tls);
                    let server = format!("{}://localhost:{}", remote.scheme(), echo.port);
                    started = Some(echo);
                    serde_json::json!([{ "host": HOST, "path": "/api/*", "request": { "server": server } }])
                },
                serde_json::json!({}),
            );
            let remote_server = started.unwrap();
            // A server is offered no HTTP/2 the app could not have spoken itself, so one
            // that speaks nothing else cannot be reached.
            let reachable = remote != Over::Http2 || over == Over::Http2;
            let mut app = scene.app();
            scene.runtime.block_on(async {
                for i in 0..3 {
                    let headers = [("cookie", "a=1"), ("cookie", "b=2")];
                    let (parts, seen) = app.send("POST", &format!("/api/{i}"), &headers, pattern(100, 65).iter().map(|b| b % 26 + 97).collect()).await;
                    if !reachable {
                        assert_eq!(parts.status.as_u16(), 502, "{over:?} to {remote:?}");
                        assert!(seen.contains("could not be reached"), "{seen}");
                        continue;
                    }
                    assert_eq!(parts.headers["x-origin"], "remote", "{over:?} to {remote:?}");
                    let authority = format!("localhost:{}", remote_server.port);
                    if remote == Over::Http2 {
                        assert!(seen.starts_with(&format!("POST https://{authority}/api/{i}\n")), "{seen}");
                    } else {
                        assert!(seen.starts_with(&format!("POST /api/{i}\n")), "{seen}");
                        assert!(seen.contains(&format!("\nhost: {authority}\n")), "{seen}");
                    }
                    if over == Over::Http2 && remote != Over::Http2 {
                        assert!(seen.contains("\ncookie: a=1; b=2\n"), "one field over HTTP/1.1: {seen}");
                    }
                }
                assert_eq!(app.get("/home").await.0.headers["x-origin"], "home");
            });
            if !reachable {
                continue;
            }
            assert_eq!(remote_server.connections.load(Ordering::SeqCst), 1, "{over:?} to {remote:?}: one connection for all");
            assert_eq!(scene.home_requests(), 1);
            drop(app);
            let records = scene.records();
            assert_eq!(records[0]["url"], format!("{}://localhost:{}/api/0", remote.scheme(), remote_server.port));
            assert_eq!(records[0]["originalURL"], scene.url("/api/0"));
            assert_eq!(records[0]["host"], HOST);
        }
    }
}

#[test]
fn concurrent_streams_share_the_connections_to_another_server() {
    for remote in [Over::Http11, Over::Http2] {
        let mut started = None;
        let scene = Scene::with(
            "remote-streams",
            Over::Http2,
            |runtime, ca| {
                let echo = echo_origin(runtime, "remote", Some((ca, remote.alpn())));
                let server = format!("https://localhost:{}", echo.port);
                started = Some(echo);
                serde_json::json!([{ "host": HOST, "request": { "server": server } }])
            },
            serde_json::json!({}),
        );
        let App::Http2(sender) = scene.app() else { panic!() };
        scene.runtime.block_on(async {
            let mut streams = Vec::new();
            for i in 0..24u8 {
                let mut app = App::Http2(sender.clone());
                streams.push(tokio::spawn(async move {
                    let body = pattern(100_000, i);
                    let (_, seen) = app.try_send("POST", "/", &[], body.clone()).await.unwrap();
                    assert!(seen.ends_with(&body));
                }));
            }
            for stream in streams {
                stream.await.unwrap();
            }
        });
        let connections = started.unwrap().connections.load(Ordering::SeqCst);
        if remote == Over::Http2 {
            assert_eq!(connections, 1);
        } else {
            assert!(connections <= 24, "{connections}");
        }
    }
}

#[test]
fn a_rule_that_cannot_be_carried_out_says_so_and_the_connection_goes_on() {
    for over in EVERY {
        let nowhere = refused_port();
        let scene = Scene::new(
            "failing",
            over,
            serde_json::json!([
                { "host": HOST, "path": "/remote", "request": { "server": format!("http://127.0.0.1:{nowhere}") } },
                { "host": HOST, "path": "/unsent", "request": { "server": format!("http://127.0.0.1:{nowhere}"), "body": { "file": "body" } } },
                { "host": HOST, "path": "/missing", "response": { "body": { "file": "missing" } } },
                { "host": HOST, "path": "/upload", "request": { "body": { "file": "missing" } } },
            ]),
        );
        scene.write("body", &pattern(3 << 20, 7));
        let mut app = scene.app();
        scene.runtime.block_on(async {
            for (path, why) in [
                ("/remote", "could not be reached"),
                ("/unsent", "could not be reached"),
                ("/missing", "could not be replaced"),
                ("/upload", "could not be rewritten"),
            ] {
                let (parts, text) = app.send("POST", path, &[], pattern(100_000, 4)).await;
                assert_eq!(parts.status, StatusCode::BAD_GATEWAY, "{over:?} {path}");
                assert!(text.contains(why), "{text}");
                let (parts, text) = app.send("HEAD", path, &[], Vec::new()).await;
                assert_eq!((parts.status, text.as_str()), (StatusCode::BAD_GATEWAY, ""));
            }
            assert_eq!(app.get("/").await.0.headers["x-origin"], "home");
        });
        drop(app);
        let records = scene.records();
        assert_eq!(records[0]["requestBodyBytes"], 100_000, "what the app sent");
        assert_eq!(records[2]["originalURL"], scene.url("/unsent"));
        assert_eq!(records[2]["requestBodyBytes"], 0, "{over:?}: a rule's body that went nowhere");
        assert_eq!(records[2]["flags"], serde_json::json!(["rewritten"]));
    }
}

#[test]
fn a_connection_the_other_server_closed_is_replaced() {
    for over in EVERY {
        let port = forgetful_origin();
        let scene = Scene::new(
            "forgetful",
            over,
            serde_json::json!([{ "host": HOST, "path": "/r", "request": { "server": format!("http://127.0.0.1:{port}") } }]),
        );
        let mut app = scene.app();
        scene.runtime.block_on(async {
            for pause in [0, 19, 20, 21, 60, 0] {
                assert_eq!(app.get("/r").await.1, "gone", "{over:?}");
                tokio::time::sleep(Duration::from_millis(pause)).await;
            }
        });
    }
}

#[test]
fn a_connection_that_switches_protocols_is_copied_from_then_on() {
    for over in [Over::Http11, Over::Plain] {
        for path in ["/switch", "/old"] {
            let scene = Scene::new(
                "switch",
                over,
                serde_json::json!([{ "host": HOST, "path": "/old", "request": { "path": "/switch" } }]),
            );
            let App::Http11(mut app) = scene.app() else { panic!() };
            scene.runtime.block_on(async {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let request = Request::builder().uri(path).header("host", HOST).header("connection", "Upgrade").header("upgrade", "echo");
                let mut response = app.send_request(request.body(Fixed::new(Vec::new(), None)).unwrap()).await.unwrap();
                assert_eq!(response.status().as_u16(), 101, "{over:?}");
                assert_eq!(response.headers()["upgrade"], "echo");
                let mut io = Compat(hyper::upgrade::on(&mut response).await.unwrap());
                let data = pattern(100_000, 8);
                let mut back = vec![0; data.len()];
                let (mut reader, mut writer) = tokio::io::split(&mut io);
                let (sent, read) = tokio::join!(
                    async {
                        writer.write_all(&data).await?;
                        writer.flush().await
                    },
                    reader.read_exact(&mut back)
                );
                sent.unwrap();
                read.unwrap();
                assert!(back == data);
                writer.shutdown().await.unwrap();
                assert_eq!(reader.read(&mut back).await.unwrap(), 0);
            });
            scene.harness.wait_for_close_of(1);
            let records = scene.records();
            assert_eq!(records.len(), 1, "{records:?}");
            let expected = if path == "/old" { serde_json::json!(["rewritten", "upgraded"]) } else { serde_json::json!(["upgraded"]) };
            assert_eq!((&records[0]["flags"], &records[0]["status"]), (&expected, &101.into()));
        }
    }
}

#[test]
fn a_switch_is_flagged_without_rules_too() {
    for over in [Over::Http11, Over::Plain] {
        let scene = Scene::new("switch-plain", over, serde_json::json!([]));
        let App::Http11(mut app) = scene.app() else { panic!() };
        scene.runtime.block_on(async {
            let request = Request::builder().uri("/switch").header("host", HOST).header("connection", "Upgrade").header("upgrade", "echo");
            let mut response = app.send_request(request.body(Fixed::new(Vec::new(), None)).unwrap()).await.unwrap();
            assert_eq!(response.status().as_u16(), 101, "{over:?}");
            drop(hyper::upgrade::on(&mut response).await.unwrap());
        });
        drop(app);
        scene.harness.wait_for_close_of(1);
        let records = scene.records();
        assert_eq!((&records[0]["flags"], &records[0]["status"]), (&serde_json::json!(["upgraded"]), &101.into()), "{over:?}");
    }
}

#[test]
fn new_rules_reach_connections_already_open() {
    for over in [Over::Http11, Over::Http2] {
        let scene = Scene::new("reload", over, serde_json::json!([]));
        let mut app = scene.app();
        let other = scene.harness.open(None, scene.origin.port);
        let mut unused = scene.runtime.block_on(App::connect(over, other, &scene.ca));
        assert_eq!(scene.runtime.block_on(app.get("/")).0.status.as_u16(), 200);
        wait_until(|| scene.harness.stats().decrypted == 2);
        let rules = serde_json::json!([{ "host": HOST, "response": { "status": 299 } }]);
        std::fs::write(scene.harness.directory.join("rules.json"), rules_file(&rules)).unwrap();
        scene.harness.proxy.reload();
        if over == Over::Http11 {
            // Relayed byte for byte so far: closed while idle, and once it is.
            scene.harness.wait_for_close_of(1);
            assert_eq!(scene.runtime.block_on(unused.get("/")).0.status.as_u16(), 200);
            scene.harness.wait_for_close_of(2);
            assert_eq!(scene.harness.stats().evictions, 0);
            app = scene.app();
        } else {
            wait_until(|| scene.runtime.block_on(unused.get("/")).0.status.as_u16() == 299);
        }
        assert_eq!(scene.runtime.block_on(app.get("/")).0.status.as_u16(), 299, "{over:?}");
        std::fs::write(scene.harness.directory.join("rules.json"), b"{}").unwrap();
        scene.harness.proxy.reload();
        wait_until(|| scene.runtime.block_on(app.get("/")).0.status.as_u16() == 200);
    }
}

#[test]
fn new_rules_reach_a_connection_that_is_shaking_hands() {
    let scene = Scene::new("reload-handshake", Over::Http11, serde_json::json!([]));
    let file = scene.harness.directory.join("rules.json");
    let rules = serde_json::json!([{ "host": HOST, "response": { "status": 299 } }]);
    for i in 0..24u64 {
        std::fs::write(&file, b"{}").unwrap();
        scene.harness.proxy.reload();
        let stream = scene.harness.open(None, scene.origin.port);
        let ca = &scene.ca;
        scene.runtime.block_on(async {
            let mut app = App::connect(Over::Http11, stream, ca).await;
            tokio::time::sleep(Duration::from_micros(250 * i)).await;
            std::fs::write(&file, rules_file(&rules)).unwrap();
            scene.harness.proxy.reload();
            // Rewritten, or closed once it has answered: never kept as it was.
            let deadline = Instant::now() + Duration::from_secs(5);
            while app.try_send("GET", "/", &[], Vec::new()).await.is_ok_and(|(parts, _)| parts.status.as_u16() == 200) {
                assert!(Instant::now() < deadline, "{i}: the connection still answers without the rules");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
    }
}

#[test]
fn an_idle_connection_with_rules_gives_its_slot_up() {
    for over in [Over::Http11, Over::Http2] {
        let scene = Scene::with(
            "slots",
            over,
            |_, _| serde_json::json!([{ "host": HOST }]),
            serde_json::json!({ "maxDecrypts": 1 }),
        );
        let mut first = scene.app();
        assert_eq!(scene.runtime.block_on(first.get("/")).0.status.as_u16(), 200);
        let mut second = scene.app();
        assert_eq!(scene.runtime.block_on(second.get("/")).0.status.as_u16(), 200);
        scene.harness.wait_for_close_of(1);
        let stats = scene.harness.stats();
        assert_eq!((stats.decrypted, stats.evictions, stats.passed_busy), (2, 1, 0), "{over:?}");
    }
}

#[test]
fn the_connection_ends_when_the_app_or_the_server_ends_it() {
    for over in EVERY {
        let scene = Scene::new("end", over, serde_json::json!([{ "host": HOST }]));
        let mut app = scene.app();
        scene.runtime.block_on(app.get("/"));
        drop(app);
        scene.harness.wait_for_close_of(1);
        wait_until(|| scene.harness.closes().contains(&(1, Close::Normal)));
        assert_eq!(scene.harness.stats().active_decrypts, 0);
    }
    // One that answers once and closes, as `Connection: close` says it will.
    let ca = new_ca();
    let upstream = origin_ca();
    let port = https_origin(&upstream, ORIGIN_CN);
    let harness = Harness::start(
        "rewrite-server-ends",
        Setup {
            authority: Some(authority(&ca)),
            upstream_ca: Some(upstream),
            files: vec![("rules.json", rules_file(&serde_json::json!([{ "host": "*" }])))],
            ..Setup::default()
        },
    );
    let body = pattern(1 << 20, 3);
    let exchange = https_request(harness.open(None, port), &ca, &body).unwrap();
    assert!(exchange.response.starts_with("HTTP/1.1 200 OK\r\n"), "{}", exchange.response);
    assert!(exchange.response.contains("\r\nContent-Length: "), "names keep their case: {}", exchange.response);
    assert!(exchange.response.ends_with(&answer_for(&body)));
    wait_until(|| harness.closes().contains(&(1, Close::Normal)));
}

#[test]
fn a_server_that_requires_a_client_certificate_is_bypassed_with_rules_too() {
    let ca = new_ca();
    let upstream = origin_ca();
    let port = mutual_tls_origin(&upstream);
    let harness = Harness::start(
        "rewrite-client-certificate",
        Setup {
            authority: Some(authority(&ca)),
            upstream_ca: Some(upstream),
            files: vec![("rules.json", rules_file(&serde_json::json!([{ "host": "*" }])))],
            ..Setup::default()
        },
    );
    assert!(!https_request(harness.open(None, port), &ca, b"x").is_ok_and(|e| e.response.contains("200")));
    harness.wait_for_close_of(1);
    wait_until(|| harness.stats().bypassed_hosts == 1);
}

#[test]
fn an_app_that_waits_for_100_continue_gets_it() {
    let scene = Scene::new(
        "continue",
        Over::Plain,
        serde_json::json!([{ "host": HOST, "path": "/local", "answerLocally": true }]),
    );
    for path in ["/local", "/home"] {
        let mut app = scene.harness.open(None, scene.origin.port);
        write!(app, "POST {path} HTTP/1.1\r\nHost: {HOST}\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n").unwrap();
        let mut buffer = [0u8; 4096];
        let n = app.read(&mut buffer).unwrap();
        assert!(buffer[..n].starts_with(b"HTTP/1.1 100 "), "{}", String::from_utf8_lossy(&buffer[..n]));
        app.write_all(b"hello").unwrap();
        let n = app.read(&mut buffer).unwrap();
        assert!(buffer[..n].starts_with(b"HTTP/1.1 200 "), "{}", String::from_utf8_lossy(&buffer[..n]));
    }
}

#[test]
fn concurrent_transfers_arrive_whole_within_a_small_budget() {
    let scene = Scene::with(
        "budget",
        Over::Http11,
        |_, _| serde_json::json!([{ "host": HOST, "path": "/large", "answerLocally": true, "response": { "body": { "file": "large" } } }]),
        serde_json::json!({ "forwardInFlightKiB": 512, "capture": "heads" }),
    );
    let large = pattern(8 << 20, 5);
    scene.write("large", &large);
    let apps: Vec<App> = (0..8).map(|_| scene.app()).collect();
    scene.runtime.block_on(async {
        let mut tasks = Vec::new();
        for (i, mut app) in apps.into_iter().enumerate() {
            let large = large.clone();
            tasks.push(tokio::spawn(async move {
                let body = pattern(4 << 20, i as u8);
                let (_, seen) = app.try_send("POST", "/upload", &[], body.clone()).await.unwrap();
                assert!(seen.ends_with(&body));
                assert!(app.try_send("GET", "/large", &[], Vec::new()).await.unwrap().1 == large);
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
    });
    let budget = scene.harness.proxy.snapshot().budget;
    eprintln!("budget peak {} KiB", budget.peak / 1024);
    let _ = &scene.upstream;
}
