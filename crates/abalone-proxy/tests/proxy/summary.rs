//! Request summaries (audit-events.md §7): one per request, reported when the request
//! ends, with its completion and byte counts.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use abalone_proxy::observe::{Completion, Outcome, RequestSummary};
use bytes::Bytes;
use http::{Request, StatusCode};
use http_body::Frame;
use http_body_util::BodyExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::harness::*;

/// Waits for at least `n` summaries, then returns them all.
async fn summaries(env: &Env, n: usize) -> Vec<RequestSummary> {
    assert!(
        eventually(Duration::from_secs(3), || env
            .observer
            .requests
            .lock()
            .unwrap()
            .len()
            >= n)
        .await,
        "{:?}",
        env.observer.requests.lock().unwrap()
    );
    env.observer.requests.lock().unwrap().clone()
}

fn route(s: &RequestSummary) -> Option<&str> {
    s.route.as_ref().map(|r| r.as_str())
}

#[tokio::test]
async fn reported_at_body_end_with_byte_counts() {
    let (h, p) = probe();
    let env = Env::start(Options::default().app(h)).await;
    let (status, text) = env.get_text("public.example.com", "/x", &[]).await;
    assert_eq!(status, StatusCode::OK);
    let s = &summaries(&env, 1).await[0];
    assert_eq!(s.completion, Completion::Complete);
    assert_eq!(s.outcome, Outcome::Forwarded);
    assert_eq!(s.status, 200);
    assert_eq!(route(s), Some("pub"));
    assert_eq!(s.response_bytes, text.len() as u64);
    assert_eq!(s.request_bytes, 0);
    assert!(s.head_duration <= s.duration);

    let req = Request::post("/upload")
        .header("host", "public.example.com")
        .body(full("0123456789abcdef"))
        .unwrap();
    let resp = h1(env.addr, req).await;
    assert_eq!(text_of(resp).await, "uploaded");
    assert_eq!(p.log.lock().unwrap().as_slice(), ["ok 16"]);
    let s = &summaries(&env, 2).await[1];
    assert_eq!(s.request_bytes, 16);
    assert_eq!(s.response_bytes, 8);
    assert_eq!(s.completion, Completion::Complete);
    // Exactly one summary per request.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(env.observer.requests.lock().unwrap().len(), 2);
}

async fn text_of(resp: http::Response<hyper::body::Incoming>) -> String {
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8_lossy(&b).into_owned()
}

#[tokio::test]
async fn streaming_response_is_reported_when_it_ends() {
    let (h, _) = probe();
    let env = Env::start(Options::default().app(h)).await;
    let resp = env
        .get("stream.example.com", "/sse", &[("cookie", SESSION_COOKIE)])
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["x-content-type-options"], "nosniff");
    let mut body = resp.into_body();
    let mut received = 0usize;
    while received < 18 {
        let f = body.frame().await.unwrap().unwrap();
        received += f.data_ref().map_or(0, Bytes::len);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        env.observer.requests.lock().unwrap().is_empty(),
        "no summary while the stream is open"
    );
    // The session is revoked: the next re-check closes the stream.
    env.gate
        .revoked
        .store(true, std::sync::atomic::Ordering::SeqCst);
    while let Ok(Some(Ok(f))) = tokio::time::timeout(Duration::from_secs(2), body.frame()).await {
        received += f.data_ref().map_or(0, Bytes::len);
    }
    let s = &summaries(&env, 1).await[0];
    assert_eq!(s.completion, Completion::Recheck);
    assert_eq!(s.status, 200);
    assert_eq!(route(s), Some("stream"));
    assert!(s.response_bytes >= received as u64, "{s:?} {received}");
    assert!(s.duration >= Duration::from_millis(300), "{s:?}");
    assert!(s.head_duration < s.duration, "{s:?}");
}

#[tokio::test]
async fn client_abort() {
    let (h, _) = probe();
    let env = Env::start(Options::default().app(h)).await;
    let mut s = TcpStream::connect(env.addr).await.unwrap();
    s.write_all(
        format!(
            "GET /tick HTTP/1.1\r\nhost: stream.example.com\r\ncookie: {SESSION_COOKIE}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let head = read_head(&mut s).await;
    assert_eq!(status_of(&head), 200, "{head}");
    let mut b = [0u8; 64];
    let _ = s.read(&mut b).await.unwrap();
    drop(s);
    let s = &summaries(&env, 1).await[0];
    assert_eq!(s.completion, Completion::ClientAbort, "{s:?}");
    assert_eq!(s.status, 200);
    assert!(s.response_bytes > 0);
}

/// A body that sends one chunk, then fails 100 ms later.
pub struct Broken {
    sent: bool,
    wait: Pin<Box<tokio::time::Sleep>>,
}

impl Broken {
    pub fn new() -> Self {
        Self {
            sent: false,
            wait: Box::pin(tokio::time::sleep(Duration::from_millis(100))),
        }
    }
}

impl http_body::Body for Broken {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if !self.sent {
            self.sent = true;
            return Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"partial")))));
        }
        match self.wait.as_mut().poll(cx) {
            Poll::Ready(()) => Poll::Ready(Some(Err("upstream failed".into()))),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[tokio::test]
async fn upstream_abort() {
    let h = handler(|_req: Request<hyper::body::Incoming>| async move {
        http::Response::new(Broken::new().boxed_unsync())
    });
    let env = Env::start(Options::default().app(h)).await;
    let r = raw(
        env.addr,
        b"GET /x HTTP/1.1\r\nhost: public.example.com\r\n\r\n",
        Duration::from_secs(3),
    )
    .await;
    assert_eq!(status_of(&r.text), 200, "{}", r.text);
    assert!(r.closed);
    let s = &summaries(&env, 1).await[0];
    assert_eq!(s.completion, Completion::UpstreamAbort, "{s:?}");
}

#[tokio::test]
async fn response_deadline_is_a_timeout() {
    // `small` has `request_timeout = "1s"`; `/silent` sends one chunk, then nothing.
    let (h, _) = probe();
    let env = Env::start(Options::default().app(h)).await;
    let r = raw(
        env.addr,
        b"GET /silent HTTP/1.1\r\nhost: small.example.com\r\n\r\n",
        Duration::from_secs(3),
    )
    .await;
    assert_eq!(status_of(&r.text), 200, "{}", r.text);
    assert!(r.closed);
    let s = &summaries(&env, 1).await[0];
    assert_eq!(s.completion, Completion::Timeout, "{s:?}");
    assert!(s.duration >= Duration::from_millis(900), "{s:?}");
}

#[tokio::test]
async fn reset_is_reported_once() {
    let (h, _) = probe();
    let env = Env::start(Options::default().app(h)).await;
    let mut req =
        b"POST /upload HTTP/1.1\r\nhost: small.example.com\r\ntransfer-encoding: chunked\r\n\r\n"
            .to_vec();
    for _ in 0..4 {
        req.extend_from_slice(b"200\r\n");
        req.extend_from_slice(&[b'a'; 0x200]);
        req.extend_from_slice(b"\r\n");
    }
    req.extend_from_slice(b"0\r\n\r\n");
    let r = raw(env.addr, &req, Duration::from_secs(3)).await;
    assert!(r.closed);
    let s = &summaries(&env, 1).await[0];
    assert_eq!(s.status, 0);
    assert_eq!(s.outcome, Outcome::BodyAborted);
    assert_eq!(s.completion, Completion::TooLarge);
    // The bytes read from the client, including the data frame that broke `max_body`.
    assert!(s.request_bytes > 1024 && s.request_bytes <= 2048, "{s:?}");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(env.observer.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn refused_endpoint_body_counts_the_bytes_read() {
    // An endpoint body over `MAX_ENDPOINT_BODY`, chunked so its size is not known
    // up front: refused with 413 once read past the limit.
    let env = Env::default().await;
    let mut req =
        b"POST /.abalone/logout HTTP/1.1\r\nhost: app.example.com\r\ntransfer-encoding: chunked\r\n\r\n"
            .to_vec();
    for _ in 0..80 {
        req.extend_from_slice(b"400\r\n");
        req.extend_from_slice(&[b'a'; 0x400]);
        req.extend_from_slice(b"\r\n");
    }
    req.extend_from_slice(b"0\r\n\r\n");
    let r = raw(env.addr, &req, Duration::from_secs(3)).await;
    assert_eq!(status_of(&r.text), 413, "{}", r.text);
    let s = &summaries(&env, 1).await[0];
    assert_eq!(s.status, 413);
    assert_eq!(s.outcome, Outcome::TooLarge);
    let max = abalone_proxy::MAX_ENDPOINT_BODY as u64;
    assert!(
        s.request_bytes > max && s.request_bytes <= 80 * 0x400,
        "{s:?}"
    );
}

#[tokio::test]
async fn websocket_is_reported_when_the_tunnel_closes() {
    let env = Env::default().await;
    let mut s = TcpStream::connect(env.addr).await.unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nhost: wspub.example.com\r\nconnection: upgrade\r\nupgrade: websocket\r\nsec-websocket-version: 13\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").await.unwrap();
    assert_eq!(status_of(&read_head(&mut s).await), 101);
    s.write_all(b"hello").await.unwrap();
    let mut buf = [0u8; 5];
    s.read_exact(&mut buf).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        env.observer.requests.lock().unwrap().is_empty(),
        "no summary while the tunnel is open"
    );
    drop(s);
    let s = &summaries(&env, 1).await[0];
    assert_eq!(s.status, 101);
    assert_eq!(s.completion, Completion::Complete, "{s:?}");
    assert_eq!(route(s), Some("wspub"));
    assert_eq!((s.request_bytes, s.response_bytes), (5, 5), "{s:?}");
    assert!(s.duration >= Duration::from_millis(200), "{s:?}");
}

#[tokio::test]
async fn route_unstable_names_the_selected_route() {
    // P5: `abalone_route_unstable_total{route}` is fed from the summary's route.
    let env = Env::default().await;
    for (path, selected) in [
        ("/API/x", "root"),
        ("/health/", "root"),
        ("/api;v=1/x", "api"),
    ] {
        let before = env.observer.requests.lock().unwrap().len();
        let (status, _) = env
            .get_text("app.example.com", path, &[("cookie", SESSION_COOKIE)])
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}");
        let s = summaries(&env, before + 1).await.pop().unwrap();
        assert_eq!(s.outcome, Outcome::RouteUnstable, "{path}");
        assert_eq!(route(&s), Some(selected), "{path}");
        assert_eq!(s.canonical_path, None, "{path}");
        assert_eq!(s.upstream, None, "{path}");
    }
    assert_eq!(
        env.app
            .connections
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}

/// A check that should always hold failed: 500, reported once with its code, its source
/// position and the request (audit-events.md §8). A refused request reports nothing.
#[tokio::test]
async fn internal_errors_are_reported_with_the_request() {
    let env = Env::default().await;
    let (status, _) = env.get_text("public.example.com", "/denied", &[]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(env.observer.internal.lock().unwrap().is_empty());
    let (status, _) = env
        .get_text("public.example.com", "/misplaced-assertion", &[])
        .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    let s = &summaries(&env, 2).await[1];
    assert_eq!(s.outcome, Outcome::Internal);
    assert!(s.request_id.is_some());
    let errors = env.observer.internal.lock().unwrap().clone();
    let [(id, code, file)] = errors.as_slice() else {
        panic!("{errors:?}");
    };
    assert_eq!(*id, s.request_id);
    assert_eq!(*code, "proxy.assertion_misplaced");
    assert!(file.ends_with("handler.rs"), "{file}");
}

/// The panic hook finds the request of the task that panicked.
#[tokio::test]
async fn the_current_request_is_known_while_it_is_handled() {
    let env = Env::default().await;
    let (_, id) = env
        .get_text("public.example.com", "/current-request", &[])
        .await;
    let s = &summaries(&env, 1).await[0];
    assert_eq!(id, s.request_id.unwrap().hex());
    assert!(abalone_proxy::current_request().is_none());
}
