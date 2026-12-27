use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc, watch};
use tokio_tungstenite::tungstenite::Message;
use transport_spike::{BoxError, Config, Decision, Policy, Proxy, ProxyBody, full, serve, status};

// ---------- harness ----------

struct TestPolicy {
    inject: HeaderMap,
    revocation: Option<watch::Receiver<bool>>,
}

impl Policy for TestPolicy {
    fn decide(&self, parts: &http::request::Parts) -> Decision {
        if parts.uri.path() == "/denied" {
            return Decision::Deny(status(StatusCode::FORBIDDEN));
        }
        Decision::Allow {
            add_headers: self.inject.clone(),
            revocation: self.revocation.clone(),
        }
    }
}

fn config(upstream: SocketAddr) -> Config {
    Config {
        upstream: upstream.to_string().parse().unwrap(),
        header_read_timeout: Duration::from_secs(2),
        connect_timeout: Duration::from_millis(300),
        response_timeout: Duration::from_secs(2),
        upgrade_idle_timeout: Duration::from_secs(5),
        max_header_bytes: 16 * 1024,
        identity_headers: vec!["x-abalone-identity".parse().unwrap()],
    }
}

async fn spawn_proxy_with(cfg: Config, revocation: Option<watch::Receiver<bool>>) -> SocketAddr {
    let mut inject = HeaderMap::new();
    inject.insert("x-abalone-identity", HeaderValue::from_static("alice"));
    let proxy = Proxy::new(cfg, TestPolicy { inject, revocation });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve(listener, proxy));
    addr
}

async fn spawn_proxy(upstream: SocketAddr) -> SocketAddr {
    spawn_proxy_with(config(upstream), None).await
}

async fn spawn_upstream<F, Fut>(f: F) -> SocketAddr
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + Clone + 'static,
    Fut: Future<Output = Response<ProxyBody>> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let f = f.clone();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req| {
                    let f = f.clone();
                    async move { Ok::<_, Infallible>(f(req).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .with_upgrades()
                    .await;
            });
        }
    });
    addr
}

/// Upstream that answers with the request line and headers it received.
async fn echo_upstream() -> SocketAddr {
    spawn_upstream(|req: Request<Incoming>| async move {
        let mut out = format!("{:?} {}\n", req.version(), req.uri());
        for (k, v) in req.headers() {
            out.push_str(&format!("{}: {}\n", k, v.to_str().unwrap_or("?")));
        }
        Response::new(full(out))
    })
    .await
}

fn h1() -> Client<hyper_util::client::legacy::connect::HttpConnector, ProxyBody> {
    Client::builder(TokioExecutor::new()).build_http()
}

fn h2() -> Client<hyper_util::client::legacy::connect::HttpConnector, ProxyBody> {
    Client::builder(TokioExecutor::new())
        .http2_only(true)
        .build_http()
}

fn empty() -> ProxyBody {
    transport_spike::empty()
}

async fn text(resp: Response<Incoming>) -> String {
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(b.to_vec()).unwrap()
}

/// Sends raw bytes and returns whatever comes back before EOF or `wait`.
async fn raw(addr: SocketAddr, bytes: &[u8], wait: Duration) -> (String, Duration) {
    let start = Instant::now();
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(bytes).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(wait, s.read_to_end(&mut out)).await;
    (String::from_utf8_lossy(&out).into_owned(), start.elapsed())
}

fn counted_stream(
    total: usize,
    counter: Arc<AtomicUsize>,
) -> impl futures_util::Stream<Item = Result<Frame<Bytes>, BoxError>> + Send + 'static {
    let chunk = Bytes::from(vec![b'x'; 64 * 1024]);
    futures_util::stream::unfold(0usize, move |sent| {
        let chunk = chunk.clone();
        let counter = counter.clone();
        async move {
            if sent >= total {
                return None;
            }
            counter.fetch_add(chunk.len(), Ordering::SeqCst);
            Some((Ok(Frame::data(chunk.clone())), sent + chunk.len()))
        }
    })
}

const MB: usize = 1024 * 1024;

// ---------- headers and translation ----------

#[tokio::test(flavor = "multi_thread")]
async fn strips_hop_by_hop_and_identity_headers() {
    let proxy = spawn_proxy(echo_upstream().await).await;
    let req = Request::get(format!("http://{proxy}/path?q=1"))
        .header("connection", "x-nominated")
        .header("x-nominated", "drop me")
        .header("keep-alive", "timeout=5")
        .header("te", "trailers")
        .header("proxy-authorization", "Basic Zm9v")
        .header("x-abalone-identity", "forged")
        .header("X-ABALONE-IDENTITY", "forged-again")
        .header("x-keep", "yes")
        .body(empty())
        .unwrap();
    let body = text(h1().request(req).await.unwrap()).await;
    assert!(body.starts_with("HTTP/1.1 /path?q=1"), "{body}");
    assert!(body.contains("x-keep: yes"), "{body}");
    assert!(body.contains(&format!("host: {proxy}")), "{body}");
    assert!(body.contains("x-abalone-identity: alice"), "{body}");
    assert!(!body.contains("forged"), "{body}");
    for gone in ["x-nominated", "keep-alive", "te:", "proxy-authorization", "connection:"] {
        assert!(!body.contains(gone), "{gone} leaked: {body}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn h2c_is_translated_to_http11_with_host_and_joined_cookies() {
    let proxy = spawn_proxy(echo_upstream().await).await;
    let req = Request::get(format!("http://{proxy}/h2"))
        .version(Version::HTTP_2)
        .header("cookie", "a=1")
        .header("cookie", "b=2")
        .header("te", "trailers")
        .body(empty())
        .unwrap();
    let resp = h2().request(req).await.unwrap();
    assert_eq!(resp.version(), Version::HTTP_2);
    let body = text(resp).await;
    assert!(body.starts_with("HTTP/1.1 /h2"), "{body}");
    assert!(body.contains(&format!("host: {proxy}")), "{body}");
    assert!(body.contains("cookie: a=1; b=2"), "{body}");
    assert!(!body.contains("te:"), "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn conflicting_host_headers_are_rejected() {
    let proxy = spawn_proxy(echo_upstream().await).await;
    // HTTP/1.1: two Host headers.
    let (resp, _) = raw(
        proxy,
        b"GET / HTTP/1.1\r\nHost: a.test\r\nHost: b.test\r\n\r\n",
        Duration::from_secs(2),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 400"), "{resp}");
    // HTTP/1.1 absolute-form whose authority disagrees with Host.
    let (resp, _) = raw(
        proxy,
        b"GET http://a.test/ HTTP/1.1\r\nHost: b.test\r\n\r\n",
        Duration::from_secs(2),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 400"), "{resp}");
    // HTTP/2: :authority and Host disagree.
    let req = Request::get(format!("http://{proxy}/"))
        .version(Version::HTTP_2)
        .header("host", "evil.test")
        .body(empty())
        .unwrap();
    let resp = h2().request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test(flavor = "multi_thread")]
async fn policy_denial_is_not_forwarded() {
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    let upstream = spawn_upstream(move |_req| {
        let h = h.clone();
        async move {
            h.fetch_add(1, Ordering::SeqCst);
            Response::new(full("ok"))
        }
    })
    .await;
    let proxy = spawn_proxy(upstream).await;
    let req = Request::get(format!("http://{proxy}/denied"))
        .body(empty())
        .unwrap();
    assert_eq!(h1().request(req).await.unwrap().status(), StatusCode::FORBIDDEN);
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

// ---------- streaming and backpressure ----------

#[tokio::test(flavor = "multi_thread")]
async fn upload_is_streamed_with_backpressure() {
    let gate = Arc::new(Notify::new());
    let g = gate.clone();
    let upstream = spawn_upstream(move |req: Request<Incoming>| {
        let g = g.clone();
        async move {
            g.notified().await;
            let n = req.into_body().collect().await.unwrap().to_bytes().len();
            Response::new(full(n.to_string()))
        }
    })
    .await;
    let proxy = spawn_proxy_with(
        Config {
            response_timeout: Duration::from_secs(30),
            ..config(upstream)
        },
        None,
    )
    .await;
    let produced = Arc::new(AtomicUsize::new(0));
    let total = 256 * MB;
    let body = StreamBody::new(counted_stream(total, produced.clone())).boxed_unsync();
    let req = Request::post(format!("http://{proxy}/upload"))
        .body(body)
        .unwrap();
    let pending = tokio::spawn(async move { h1().request(req).await });
    tokio::time::sleep(Duration::from_secs(1)).await;
    let stalled_at = produced.load(Ordering::SeqCst);
    assert!(
        stalled_at < 48 * MB,
        "proxy buffered {} MB while upstream was not reading",
        stalled_at / MB
    );
    gate.notify_one();
    let resp = pending.await.unwrap().unwrap();
    assert_eq!(text(resp).await, total.to_string());
    eprintln!("upload: {} MB in flight while upstream stalled", stalled_at / MB);
}

#[tokio::test(flavor = "multi_thread")]
async fn download_is_streamed_with_backpressure() {
    let produced = Arc::new(AtomicUsize::new(0));
    let p = produced.clone();
    let total = 256 * MB;
    let upstream = spawn_upstream(move |_req| {
        let p = p.clone();
        async move { Response::new(StreamBody::new(counted_stream(total, p)).boxed_unsync()) }
    })
    .await;
    let proxy = spawn_proxy(upstream).await;
    let req = Request::get(format!("http://{proxy}/download"))
        .body(empty())
        .unwrap();
    let resp = h1().request(req).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let stalled_at = produced.load(Ordering::SeqCst);
    assert!(
        stalled_at < 48 * MB,
        "proxy buffered {} MB while client was not reading",
        stalled_at / MB
    );
    let n = resp.into_body().collect().await.unwrap().to_bytes().len();
    assert_eq!(n, total);
    eprintln!("download: {} MB in flight while client stalled", stalled_at / MB);
}

/// Upstream that streams whatever the test pushes into the returned sender.
async fn sse_upstream() -> (SocketAddr, mpsc::Receiver<mpsc::Sender<Result<Frame<Bytes>, BoxError>>>) {
    let (handoff_tx, handoff_rx) = mpsc::channel(4);
    let upstream = spawn_upstream(move |_req| {
        let handoff_tx = handoff_tx.clone();
        async move {
            let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, BoxError>>(1);
            handoff_tx.send(tx).await.unwrap();
            let stream = futures_util::stream::unfold(rx, |mut rx| async move {
                rx.recv().await.map(|item| (item, rx))
            });
            let mut resp = Response::new(StreamBody::new(stream).boxed_unsync());
            resp.headers_mut()
                .insert("content-type", HeaderValue::from_static("text/event-stream"));
            resp
        }
    })
    .await;
    (upstream, handoff_rx)
}

fn event(n: u32) -> Result<Frame<Bytes>, BoxError> {
    Ok(Frame::data(Bytes::from(format!("data: {n}\n\n"))))
}

#[tokio::test(flavor = "multi_thread")]
async fn sse_chunks_are_not_buffered() {
    let (upstream, mut handoff) = sse_upstream().await;
    let proxy = spawn_proxy(upstream).await;
    let req = Request::get(format!("http://{proxy}/events"))
        .body(empty())
        .unwrap();
    let resp = h1().request(req).await.unwrap();
    let tx = handoff.recv().await.unwrap();
    let mut body = resp.into_body();
    for n in 1..=3 {
        tx.send(event(n)).await.unwrap();
        let frame = tokio::time::timeout(Duration::from_millis(500), body.frame())
            .await
            .expect("chunk held back by the proxy")
            .unwrap()
            .unwrap();
        assert_eq!(frame.into_data().unwrap(), format!("data: {n}\n\n"));
    }
}

// ---------- cancellation ----------

#[tokio::test(flavor = "multi_thread")]
async fn client_disconnect_mid_stream_cancels_upstream() {
    let (upstream, mut handoff) = sse_upstream().await;
    let proxy = spawn_proxy(upstream).await;
    let req = Request::get(format!("http://{proxy}/events"))
        .body(empty())
        .unwrap();
    let client = h1();
    let resp = client.request(req).await.unwrap();
    let tx = handoff.recv().await.unwrap();
    tx.send(event(1)).await.unwrap();
    let mut body = resp.into_body();
    body.frame().await.unwrap().unwrap();
    drop(body);
    drop(client);
    let start = Instant::now();
    loop {
        if tx.send(event(2)).await.is_err() {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "upstream still streaming after client left"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    eprintln!("mid-stream cancellation reached upstream after {:?}", start.elapsed());
}

#[tokio::test(flavor = "multi_thread")]
async fn client_disconnect_mid_upload_cancels_upstream() {
    let (result_tx, result_rx) = mpsc::channel::<bool>(1);
    let upstream = spawn_upstream(move |req: Request<Incoming>| {
        let result_tx = result_tx.clone();
        async move {
            let failed = req.into_body().collect().await.is_err();
            let _ = result_tx.send(failed).await;
            Response::new(full("done"))
        }
    })
    .await;
    let proxy = spawn_proxy(upstream).await;
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(b"POST /up HTTP/1.1\r\nHost: a.test\r\nContent-Length: 1000000\r\n\r\npartial...")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(s);
    let mut result_rx = result_rx;
    let failed = tokio::time::timeout(Duration::from_secs(2), result_rx.recv())
        .await
        .expect("upstream never noticed the client left")
        .unwrap();
    assert!(failed, "upstream saw a complete body");
}

// ---------- timeouts ----------

#[tokio::test(flavor = "multi_thread")]
async fn upstream_response_timeout_gives_504() {
    let upstream = spawn_upstream(|_req| async {
        tokio::time::sleep(Duration::from_secs(5)).await;
        Response::new(full("late"))
    })
    .await;
    let proxy = spawn_proxy_with(
        Config {
            response_timeout: Duration::from_millis(300),
            ..config(upstream)
        },
        None,
    )
    .await;
    let start = Instant::now();
    let req = Request::get(format!("http://{proxy}/slow"))
        .body(empty())
        .unwrap();
    let resp = h1().request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::GATEWAY_TIMEOUT);
    assert!(start.elapsed() < Duration::from_secs(1));
}

#[tokio::test(flavor = "multi_thread")]
async fn upstream_connect_timeout_gives_502() {
    // TEST-NET-1: never routable; either times out or fails immediately.
    let proxy = spawn_proxy("192.0.2.1:80".parse().unwrap()).await;
    let start = Instant::now();
    let req = Request::get(format!("http://{proxy}/"))
        .body(empty())
        .unwrap();
    let resp = h1().request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    assert!(start.elapsed() < Duration::from_secs(1), "{:?}", start.elapsed());
}

#[tokio::test(flavor = "multi_thread")]
async fn slow_request_head_is_cut_off() {
    let proxy = spawn_proxy_with(
        Config {
            header_read_timeout: Duration::from_millis(300),
            ..config(echo_upstream().await)
        },
        None,
    )
    .await;
    let (resp, elapsed) = raw(proxy, b"GET / HTTP/1.1\r\nHost: a.test\r\n", Duration::from_secs(3)).await;
    assert!(elapsed < Duration::from_millis(1500), "{elapsed:?}");
    eprintln!("slow head: closed after {elapsed:?}, response {resp:?}");
}

// ---------- framing ----------

#[tokio::test(flavor = "multi_thread")]
async fn framing_attacks_are_rejected() {
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    let upstream = spawn_upstream(move |req: Request<Incoming>| {
        let h = h.clone();
        async move {
            h.fetch_add(1, Ordering::SeqCst);
            let _ = req.into_body().collect().await;
            Response::new(full("ok"))
        }
    })
    .await;
    let proxy = spawn_proxy(upstream).await;
    let wait = Duration::from_secs(2);
    let cases: [(&str, &[u8]); 6] = [
        (
            "CL+TE",
            b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: a.test\r\n\r\n",
        ),
        (
            "duplicate CL",
            b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\nabcde",
        ),
        (
            "TE not ending in chunked",
            b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked, gzip\r\n\r\n0\r\n\r\n",
        ),
        (
            "obs-fold",
            b"GET / HTTP/1.1\r\nHost: a.test\r\nX-Folded: a\r\n b\r\n\r\n",
        ),
        (
            "space before colon",
            b"GET / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n",
        ),
        ("bare LF", b"GET / HTTP/1.1\nHost: a.test\n\n"),
    ];
    for (name, bytes) in cases {
        let before = hits.load(Ordering::SeqCst);
        let (resp, _) = raw(proxy, bytes, wait).await;
        let status_line = resp.lines().next().unwrap_or("<closed>").to_owned();
        let forwarded = hits.load(Ordering::SeqCst) - before;
        eprintln!("{name}: {status_line} (forwarded {forwarded})");
        assert!(
            !resp.contains("smuggled"),
            "{name}: second request was processed"
        );
        match name {
            "CL+TE" => assert!(
                forwarded <= 1 && resp.matches("HTTP/1.1").count() <= 1,
                "{name}: {resp}"
            ),
            "bare LF" => {} // reported in FINDINGS, see eprintln
            _ => assert!(status_line.starts_with("HTTP/1.1 400") && forwarded == 0, "{name}: {resp}"),
        }
    }
    let big = format!(
        "GET / HTTP/1.1\r\nHost: a.test\r\nX-Big: {}\r\n\r\n",
        "a".repeat(64 * 1024)
    );
    let (resp, _) = raw(proxy, big.as_bytes(), wait).await;
    eprintln!("oversized head: {}", resp.lines().next().unwrap_or("<closed>"));
    assert!(resp.starts_with("HTTP/1.1 431"), "{resp}");
}

// ---------- WebSocket ----------

/// Raw WebSocket echo upstream; closes on "close-me".
async fn ws_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut ws = tokio_tungstenite::accept_async(s).await.unwrap();
                while let Some(Ok(msg)) = ws.next().await {
                    if msg.is_text() && msg.to_text().unwrap() == "close-me" {
                        let _ = ws.close(None).await;
                        return;
                    }
                    if msg.is_text() || msg.is_binary() {
                        ws.send(msg).await.unwrap();
                    }
                }
            });
        }
    });
    addr
}

async fn ws_connect(
    proxy: SocketAddr,
) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>> {
    let (ws, resp) = tokio_tungstenite::connect_async(format!("ws://{proxy}/ws"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    ws
}

async fn closed_within<S>(ws: &mut S, limit: Duration) -> bool
where
    S: futures_util::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    tokio::time::timeout(limit, async {
        loop {
            match ws.next().await {
                None | Some(Err(_)) | Some(Ok(Message::Close(_))) => return,
                Some(Ok(_)) => continue,
            }
        }
    })
    .await
    .is_ok()
}

#[tokio::test(flavor = "multi_thread")]
async fn websocket_round_trip_and_close_propagation() {
    let proxy = spawn_proxy(ws_upstream().await).await;
    let mut ws = ws_connect(proxy).await;
    for i in 0..3 {
        let m = format!("hello {i}");
        ws.send(Message::text(m.clone())).await.unwrap();
        let back = ws.next().await.unwrap().unwrap();
        assert_eq!(back.to_text().unwrap(), m);
    }
    ws.send(Message::binary(vec![0u8; 1 << 20])).await.unwrap();
    assert_eq!(ws.next().await.unwrap().unwrap().len(), 1 << 20);
    ws.send(Message::text("close-me")).await.unwrap();
    assert!(closed_within(&mut ws, Duration::from_secs(1)).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn idle_upgraded_connection_is_closed() {
    let proxy = spawn_proxy_with(
        Config {
            upgrade_idle_timeout: Duration::from_millis(300),
            ..config(ws_upstream().await)
        },
        None,
    )
    .await;
    let mut ws = ws_connect(proxy).await;
    let start = Instant::now();
    assert!(closed_within(&mut ws, Duration::from_secs(2)).await);
    assert!(start.elapsed() >= Duration::from_millis(250));
}

#[tokio::test(flavor = "multi_thread")]
async fn revocation_closes_websocket() {
    let (revoke, rx) = watch::channel(false);
    let proxy = spawn_proxy_with(config(ws_upstream().await), Some(rx)).await;
    let mut ws = ws_connect(proxy).await;
    ws.send(Message::text("ping")).await.unwrap();
    assert_eq!(ws.next().await.unwrap().unwrap().to_text().unwrap(), "ping");
    revoke.send(true).unwrap();
    assert!(closed_within(&mut ws, Duration::from_secs(1)).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn revocation_ends_streaming_response() {
    let (upstream, mut handoff) = sse_upstream().await;
    let (revoke, rx) = watch::channel(false);
    let proxy = spawn_proxy_with(config(upstream), Some(rx)).await;
    for client in [h1(), h2()] {
        let req = Request::get(format!("http://{proxy}/events"))
            .body(empty())
            .unwrap();
        let resp = client.request(req).await.unwrap();
        let tx = handoff.recv().await.unwrap();
        tx.send(event(1)).await.unwrap();
        let mut body = resp.into_body();
        body.frame().await.unwrap().unwrap();
        let _ = revoke.send(true);
        let ended = tokio::time::timeout(Duration::from_secs(1), body.frame())
            .await
            .expect("stream kept going after revocation");
        assert!(matches!(ended, Some(Err(_)) | None), "{ended:?}");
        let _ = revoke.send(false);
    }
}
