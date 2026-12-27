//! Graceful shutdown (configuration.md §2.12).

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use abalone_proxy::observe::{CloseReason, Completion};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::harness::h2raw::*;
use crate::harness::*;

#[tokio::test]
async fn drain_then_close() {
    let (h, _) = probe();
    let mut env = Env::start(
        Options::default()
            .app(h)
            .extra("[limits]\nshutdown_grace = \"1s\"\n"),
    )
    .await;
    // An h2 connection, an in-flight slow request, a WebSocket.
    let mut h2s = connect(env.addr).await;
    let mut slow = TcpStream::connect(env.addr).await.unwrap();
    slow.write_all(b"GET /slow/400 HTTP/1.1\r\nhost: public.example.com\r\n\r\n")
        .await
        .unwrap();
    let mut ws = TcpStream::connect(env.addr).await.unwrap();
    ws.write_all(b"GET / HTTP/1.1\r\nhost: wspub.example.com\r\nconnection: upgrade\r\nupgrade: websocket\r\nsec-websocket-version: 13\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").await.unwrap();
    assert_eq!(status_of(&read_head(&mut ws).await), 101);
    tokio::time::sleep(Duration::from_millis(100)).await;

    let start = Instant::now();
    env.shutdown();
    // GOAWAY on the h2 connection.
    let (frames, _) = read_frames(&mut h2s, Duration::from_millis(300)).await;
    assert!(frames.iter().any(|f| f.0 == GOAWAY), "{frames:?}");
    // The in-flight request finishes.
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(2), slow.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).contains("slow"));
    // New connections are refused.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        TcpStream::connect(env.addr).await.is_err(),
        "listener closed"
    );
    // The WebSocket lasts until the grace period ends, then closes.
    let mut b = [0u8; 16];
    let r = tokio::time::timeout(Duration::from_secs(3), ws.read(&mut b))
        .await
        .unwrap();
    assert!(matches!(r, Ok(0) | Err(_)));
    let e = start.elapsed();
    assert!(
        e >= Duration::from_millis(900) && e < Duration::from_millis(2000),
        "{e:?}"
    );
    let served = env.served.take().unwrap();
    tokio::time::timeout(Duration::from_secs(2), served)
        .await
        .unwrap()
        .unwrap();
    assert!(
        eventually(Duration::from_secs(1), || env
            .observer
            .long_lived
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.reason == CloseReason::Shutdown))
        .await
    );
    assert!(
        eventually(Duration::from_secs(1), || env
            .ws
            .closed
            .load(Ordering::SeqCst)
            == 1)
        .await
    );
    // One summary per request, each with how it ended: the slow request completed during
    // the drain, the WebSocket was closed by the end of the grace period.
    let requests = env.observer.requests.lock().unwrap().clone();
    let ended: Vec<(u16, Completion)> = requests.iter().map(|r| (r.status, r.completion)).collect();
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert!(ended.contains(&(200, Completion::Complete)), "{ended:?}");
    assert!(ended.contains(&(101, Completion::Shutdown)), "{ended:?}");
}
