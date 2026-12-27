//! HTTP/2 abuse over raw frames.

use std::time::Duration;

use abalone_proxy::observe::Completion;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

use crate::harness::h2raw::*;
use crate::harness::*;

type Frames = Vec<(u8, u8, u32, Vec<u8>)>;

/// Reads frames from `r` until `done` holds for the frames read so far, EOF, or `wait`;
/// returns the frames and whether `done` held.
async fn read_frames_until<R: AsyncRead + Unpin>(
    r: &mut R,
    wait: Duration,
    mut done: impl FnMut(&Frames) -> bool,
) -> (Frames, bool) {
    let mut frames = Vec::new();
    let mut buf = Vec::new();
    let mut chunk = vec![0u8; 65536];
    let reached = tokio::time::timeout(wait, async {
        loop {
            let n = match r.read(&mut chunk).await {
                Ok(0) | Err(_) => return false,
                Ok(n) => n,
            };
            buf.extend_from_slice(&chunk[..n]);
            let mut used = 0;
            while buf.len() - used >= 9 {
                let head = &buf[used..];
                let len = ((head[0] as usize) << 16) | ((head[1] as usize) << 8) | head[2] as usize;
                if head.len() < 9 + len {
                    break;
                }
                let stream = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff;
                frames.push((head[3], head[4], stream, head[9..9 + len].to_vec()));
                used += 9 + len;
            }
            buf.drain(..used);
            if done(&frames) {
                return true;
            }
        }
    })
    .await
    .unwrap_or(false);
    (frames, reached)
}

fn goaway_code(frames: &[(u8, u8, u32, Vec<u8>)]) -> Option<u32> {
    frames
        .iter()
        .find(|f| f.0 == GOAWAY)
        .map(|f| u32::from_be_bytes([f.3[4], f.3[5], f.3[6], f.3[7]]))
}

fn rst_codes(frames: &[(u8, u8, u32, Vec<u8>)]) -> Vec<(u32, u32)> {
    frames
        .iter()
        .filter(|f| f.0 == RST_STREAM)
        .map(|f| (f.2, u32::from_be_bytes([f.3[0], f.3[1], f.3[2], f.3[3]])))
        .collect()
}

#[tokio::test]
async fn rapid_reset_gets_goaway() {
    let env = Env::default().await;
    let mut s = connect(env.addr).await;
    let block = request_block("/slow/1000", "public.example.com", &[]);
    let mut burst = Vec::new();
    for i in 0..2000u32 {
        let id = 1 + 2 * i;
        burst.extend(frame(HEADERS, END_HEADERS | END_STREAM, id, &block));
        burst.extend(frame(RST_STREAM, 0, id, &8u32.to_be_bytes()));
    }
    let _ = s.write_all(&burst).await;
    let (frames, closed) = read_frames(&mut s, Duration::from_secs(3)).await;
    // ENHANCE_YOUR_CALM.
    assert_eq!(
        goaway_code(&frames),
        Some(0xb),
        "{:?}",
        frames.iter().map(|f| f.0).collect::<Vec<_>>()
    );
    assert!(closed);
}

#[tokio::test]
async fn continuation_flood_is_bounded() {
    let env = Env::default().await;
    let mut s = connect(env.addr).await;
    let block = request_block("/", "public.example.com", &[]);
    let _ = s.write_all(&frame(HEADERS, 0, 1, &block)).await;
    let mut chunk = Vec::new();
    literal(&mut chunk, b"x-flood", &[b'a'; 1000]);
    let mut sent = 0usize;
    let flood = frame(CONTINUATION, 0, 1, &chunk);
    let ok = tokio::time::timeout(Duration::from_secs(5), async {
        for _ in 0..100_000 {
            if s.write_all(&flood).await.is_err() {
                return;
            }
            sent += flood.len();
        }
    })
    .await;
    // The server stopped reading (or closed) long before 100 MB.
    let (frames, closed) = read_frames(&mut s, Duration::from_secs(3)).await;
    assert!(ok.is_ok() || sent < 50_000_000, "sent {sent}");
    assert!(closed || goaway_code(&frames).is_some(), "sent {sent}");
    assert_eq!(
        env.app
            .connections
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}

#[tokio::test]
async fn oversized_header_list_refused() {
    let env =
        Env::start(Options::default().extra("[limits]\nmax_header_bytes = \"16KiB\"\n")).await;
    let mut s = connect(env.addr).await;
    let big = vec![b'a'; 8000];
    let block = request_block(
        "/",
        "public.example.com",
        &[(b"x-a", &big), (b"x-b", &big), (b"x-c", &big)],
    );
    // Split across HEADERS + CONTINUATION under the default 16 KiB frame size.
    let (a, b) = block.split_at(block.len() / 2);
    s.write_all(&frame(HEADERS, 0, 1, a)).await.unwrap();
    s.write_all(&frame(CONTINUATION, END_HEADERS, 1, b))
        .await
        .unwrap();
    let (frames, _) = read_frames(&mut s, Duration::from_millis(800)).await;
    let refused_431 = frames
        .iter()
        .any(|f| f.0 == HEADERS && f.2 == 1 && f.3.windows(3).any(|w| w == b"431"));
    assert!(
        refused_431 || !rst_codes(&frames).is_empty() || goaway_code(&frames).is_some(),
        "{frames:?}"
    );
    assert_eq!(
        env.app
            .connections
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}

#[tokio::test]
async fn invalid_header_name_resets_stream() {
    let env = Env::default().await;
    let mut s = connect(env.addr).await;
    let block = request_block("/", "public.example.com", &[(b"X-Upper", b"1")]);
    s.write_all(&frame(HEADERS, END_HEADERS | END_STREAM, 1, &block))
        .await
        .unwrap();
    let block = request_block("/", "public.example.com", &[(b"x-ok", b"a\nb")]);
    s.write_all(&frame(HEADERS, END_HEADERS | END_STREAM, 3, &block))
        .await
        .unwrap();
    let (frames, _) = read_frames(&mut s, Duration::from_millis(800)).await;
    let resets = rst_codes(&frames);
    for id in [1, 3] {
        let refused = resets.iter().any(|(s, _)| *s == id)
            || frames
                .iter()
                .any(|f| f.0 == HEADERS && f.2 == id && f.3.first() == Some(&(0x80 | 12)))
            || goaway_code(&frames).is_some();
        assert!(refused, "stream {id}: {frames:?}");
    }
    assert_eq!(
        env.app
            .connections
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}

#[tokio::test]
async fn max_concurrent_streams() {
    let (h, _) = probe();
    let env = Env::start(
        Options::default()
            .app(h)
            .extra("[limits]\nmax_h2_streams = 2\n"),
    )
    .await;
    let mut s = connect(env.addr).await;
    let block = request_block("/slow/800", "public.example.com", &[]);
    for id in [1u32, 3, 5] {
        s.write_all(&frame(HEADERS, END_HEADERS | END_STREAM, id, &block))
            .await
            .unwrap();
    }
    let (frames, _) = read_frames(&mut s, Duration::from_millis(1500)).await;
    let resets = rst_codes(&frames);
    // REFUSED_STREAM (7) or PROTOCOL_ERROR (1) on the third.
    assert!(
        resets
            .iter()
            .any(|(id, c)| *id == 5 && (*c == 7 || *c == 1)),
        "{frames:?}"
    );
    for id in [1, 3] {
        assert!(
            frames.iter().any(|f| f.0 == HEADERS && f.2 == id),
            "stream {id}: {frames:?}"
        );
    }
}

#[tokio::test]
async fn transfer_encoding_over_h2_is_400() {
    let env = Env::default().await;
    let mut s = connect(env.addr).await;
    let block = request_block(
        "/",
        "public.example.com",
        &[(b"transfer-encoding", b"chunked")],
    );
    s.write_all(&frame(HEADERS, END_HEADERS | END_STREAM, 1, &block))
        .await
        .unwrap();
    let (frames, _) = read_frames(&mut s, Duration::from_millis(800)).await;
    let refused = !rst_codes(&frames).is_empty()
        || frames
            .iter()
            .any(|f| f.0 == HEADERS && f.2 == 1 && f.3.first() == Some(&(0x80 | 12)));
    assert!(refused, "{frames:?}");
    assert_eq!(
        env.app
            .connections
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}

/// Sends `flood` and then a request on stream 1 while the client does not read for 300 ms,
/// then reads until the request's response head; returns the frames read before it and
/// whether it came.
async fn flood_then_request(env: &Env, flood: Vec<u8>) -> (Frames, bool) {
    let (mut r, mut w) = connect(env.addr).await.into_split();
    let writer = tokio::spawn(async move {
        w.write_all(&flood).await.unwrap();
        let block = request_block("/x", "public.example.com", &[]);
        w.write_all(&frame(HEADERS, END_HEADERS | END_STREAM, 1, &block))
            .await
            .unwrap();
        w
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let read = read_frames_until(&mut r, Duration::from_secs(10), |frames| {
        frames.iter().any(|f| f.0 == HEADERS && f.2 == 1)
    })
    .await;
    // Kept open until everything was read.
    let _w = writer.await.unwrap();
    read
}

#[tokio::test]
async fn pings_within_the_burst_budget_are_acknowledged_in_turn() {
    // h2 reads the next frame only once the acknowledgement of the previous `PING` is
    // queued for writing (one pending acknowledgement at a time), so a client that does
    // not read its acknowledgements holds back its own flood (configuration.md §2.12).
    // A burst within Abalone's rate budget is acknowledged in order, and the connection
    // still serves a request afterwards. Larger floods are disconnected below.
    const PINGS: u64 = 200;
    let env = Env::default().await;
    let mut burst = Vec::new();
    for i in 0..PINGS {
        burst.extend(frame(PING, 0, 0, &i.to_be_bytes()));
    }
    let (frames, served) = flood_then_request(&env, burst).await;
    let acks: Vec<u64> = frames
        .iter()
        .filter(|f| f.0 == PING && f.1 == 1)
        .map(|f| u64::from_be_bytes(f.3[..8].try_into().unwrap()))
        .collect();
    assert_eq!(acks, (0..PINGS).collect::<Vec<_>>());
    assert!(served, "no response after the flood");
    // `:status 200` (HPACK static index 8).
    assert!(
        frames
            .iter()
            .any(|f| f.0 == HEADERS && f.2 == 1 && f.3.first() == Some(&(0x80 | 8))),
        "{:?}",
        frames.iter().filter(|f| f.0 != PING).collect::<Vec<_>>()
    );
}

// ---------------------------------------------------------------- slow clients (P2)

/// Writes `bytes` one at a time every `every` until the server closes the connection or
/// `max` passes; returns how long the connection lived, or `None` if it was not closed.
async fn trickle(
    s: &mut tokio::net::TcpStream,
    bytes: &[u8],
    every: Duration,
    max: Duration,
) -> Option<Duration> {
    let start = std::time::Instant::now();
    let mut i = 0usize;
    while start.elapsed() < max {
        if let Some(b) = bytes.get(i) {
            if s.write_all(&[*b]).await.is_err() {
                return Some(start.elapsed());
            }
            i += 1;
        }
        let mut buf = [0u8; 256];
        if let Ok(Ok(0) | Err(_)) = tokio::time::timeout(every, s.read(&mut buf)).await {
            return Some(start.elapsed());
        }
    }
    None
}

#[tokio::test]
async fn slow_preface_is_closed() {
    let env = Env::start(
        Options::default()
            .extra("[limits]\nheader_read_timeout = \"300ms\"\nidle_timeout = \"5s\"\n"),
    )
    .await;
    let mut s = tokio::net::TcpStream::connect(env.addr).await.unwrap();
    // A byte every 50 ms. Before the preface is recognised, the HTTP/1.1 head timeout
    // runs; hyper's HTTP/1 parser also closes the connection once the partial request
    // line says `HTTP/2` and the full preface is not there.
    let e = trickle(
        &mut s,
        PREFACE,
        Duration::from_millis(50),
        Duration::from_secs(3),
    )
    .await
    .expect("closed");
    assert!(e < Duration::from_millis(1000), "{e:?}");
}

#[tokio::test]
async fn slow_settings_is_closed() {
    let env = Env::start(
        Options::default()
            .extra("[limits]\nheader_read_timeout = \"300ms\"\nidle_timeout = \"5s\"\n"),
    )
    .await;
    let mut s = tokio::net::TcpStream::connect(env.addr).await.unwrap();
    // The preface at once, then the client's SETTINGS frame a byte every 50 ms: each
    // byte is activity, but no request starts in time.
    let start = std::time::Instant::now();
    s.write_all(PREFACE).await.unwrap();
    let settings = frame(
        SETTINGS,
        0,
        0,
        &[0, 3, 0, 0, 0, 100, 0, 4, 0, 0, 255, 255, 0, 2, 0, 0, 0, 0],
    );
    let closed = trickle(
        &mut s,
        &settings,
        Duration::from_millis(50),
        Duration::from_secs(3),
    )
    .await;
    assert!(closed.is_some(), "not closed");
    let e = start.elapsed();
    assert!(
        e >= Duration::from_millis(250) && e < Duration::from_millis(1000),
        "{e:?}"
    );
}

#[tokio::test]
async fn first_request_within_header_read_timeout() {
    let env = Env::start(
        Options::default()
            .extra("[limits]\nheader_read_timeout = \"300ms\"\nidle_timeout = \"5s\"\n"),
    )
    .await;
    // Preface and SETTINGS, then only PINGs: no request ever starts.
    let mut s = connect(env.addr).await;
    let start = std::time::Instant::now();
    let pings: Vec<u8> = (0..40).flat_map(|_| frame(PING, 0, 0, &[0; 8])).collect();
    let mut closed = None;
    for chunk in pings.chunks(17) {
        if s.write_all(chunk).await.is_err() {
            closed = Some(start.elapsed());
            break;
        }
        let (_, c) = read_frames(&mut s, Duration::from_millis(50)).await;
        if c {
            closed = Some(start.elapsed());
            break;
        }
    }
    let e = closed.expect("closed");
    assert!(
        e >= Duration::from_millis(250) && e < Duration::from_millis(1000),
        "{e:?}"
    );
}

#[tokio::test]
async fn slow_header_block_is_closed() {
    let env = Env::start(
        Options::default()
            .extra("[limits]\nheader_read_timeout = \"300ms\"\nidle_timeout = \"5s\"\n"),
    )
    .await;
    let mut s = connect(env.addr).await;
    let block = request_block("/", "public.example.com", &[]);
    let (a, b) = block.split_at(block.len() / 2);
    s.write_all(&frame(HEADERS, 0, 1, a)).await.unwrap();
    // The rest of the block in a CONTINUATION frame, one byte every 50 ms.
    let e = trickle(
        &mut s,
        &frame(CONTINUATION, END_HEADERS | END_STREAM, 1, b),
        Duration::from_millis(50),
        Duration::from_secs(3),
    )
    .await
    .expect("closed");
    assert!(e < Duration::from_millis(1000), "{e:?}");
    assert_eq!(
        env.app
            .connections
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}

#[tokio::test]
async fn pings_do_not_keep_an_idle_connection_open() {
    let env = Env::start(
        Options::default()
            .extra("[limits]\nheader_read_timeout = \"5s\"\nidle_timeout = \"600ms\"\n"),
    )
    .await;
    let mut s = connect(env.addr).await;
    let block = request_block("/x", "public.example.com", &[]);
    let start = std::time::Instant::now();
    s.write_all(&frame(HEADERS, END_HEADERS | END_STREAM, 1, &block))
        .await
        .unwrap();
    let (frames, _) = read_frames(&mut s, Duration::from_millis(200)).await;
    assert!(
        frames.iter().any(|f| f.0 == HEADERS && f.2 == 1),
        "{frames:?}"
    );
    // Then a PING every 100 ms, and every keep-alive PING of the server acknowledged:
    // bytes keep flowing, but no request is open.
    let mut closed = None;
    while start.elapsed() < Duration::from_secs(3) {
        if s.write_all(&frame(PING, 0, 0, &[1; 8])).await.is_err() {
            closed = Some(start.elapsed());
            break;
        }
        let (frames, c) = read_frames(&mut s, Duration::from_millis(100)).await;
        for f in frames.iter().filter(|f| f.0 == PING && f.1 == 0) {
            let _ = s.write_all(&frame(PING, 1, 0, &f.3)).await;
        }
        if c {
            closed = Some(start.elapsed());
            break;
        }
    }
    let e = closed.expect("closed");
    assert!(
        e >= Duration::from_millis(550) && e < Duration::from_millis(1300),
        "{e:?}"
    );
}

#[tokio::test]
async fn keep_alive_ping_closes_an_unresponsive_client() {
    let (h, _) = probe();
    let env = Env::start(
        Options::default()
            .app(h)
            .extra("[limits]\nidle_timeout = \"500ms\"\n"),
    )
    .await;
    let mut s = connect(env.addr).await;
    let cookie = SESSION_COOKIE.as_bytes();
    let block = request_block("/tick", "stream.example.com", &[(b"cookie", cookie)]);
    s.write_all(&frame(HEADERS, END_HEADERS | END_STREAM, 1, &block))
        .await
        .unwrap();
    // A stream that keeps sending: the connection is never idle and has an open request.
    // The client reads but never acknowledges the server's PINGs.
    let start = std::time::Instant::now();
    let (frames, closed) = read_frames(&mut s, Duration::from_secs(4)).await;
    let e = start.elapsed();
    assert!(frames.iter().any(|f| f.0 == DATA && f.2 == 1), "{frames:?}");
    assert!(frames.iter().any(|f| f.0 == PING && f.1 == 0), "{frames:?}");
    assert!(closed, "{frames:?}");
    assert!(
        e >= Duration::from_millis(800) && e < Duration::from_millis(2500),
        "{e:?}"
    );
    // hyper closed the connection for the keep-alive timeout: the unfinished stream is
    // reported as a timeout, not as a client abort (CX-P4-03).
    assert!(
        eventually(Duration::from_secs(2), || !env
            .observer
            .requests
            .lock()
            .unwrap()
            .is_empty())
        .await
    );
    let summaries = env.observer.requests.lock().unwrap().clone();
    assert_eq!(summaries.len(), 1, "{summaries:?}");
    assert_eq!(
        summaries[0].completion,
        Completion::Timeout,
        "{summaries:?}"
    );
    assert_eq!(summaries[0].status, 200, "{summaries:?}");
}

// ---------------------------------------------------------------- floods (P3)

#[tokio::test]
async fn empty_data_flood_gets_goaway() {
    let env = Env::default().await;
    let mut s = connect(env.addr).await;
    let block = request_block("/upload", "public.example.com", &[]);
    let mut burst = frame(HEADERS, END_HEADERS, 1, &block);
    for _ in 0..300 {
        burst.extend(frame(DATA, 0, 1, &[]));
    }
    let _ = s.write_all(&burst).await;
    let (frames, closed) = read_frames(&mut s, Duration::from_secs(2)).await;
    // ENHANCE_YOUR_CALM after 100 empty DATA frames (h2's fixed limit).
    assert_eq!(goaway_code(&frames), Some(0xb), "{frames:?}");
    assert!(closed);
}

#[tokio::test]
async fn settings_within_the_burst_budget_are_acknowledged_in_turn() {
    // Like `PING`: h2 acknowledges a `SETTINGS` frame before it reads the next frame
    // (one pending acknowledgement at a time). A burst within Abalone's rate budget is
    // acknowledged and the connection remains usable; larger floods are disconnected.
    const FLOOD: usize = 200;
    let env = Env::default().await;
    let mut burst = Vec::new();
    for _ in 0..FLOOD {
        // SETTINGS_MAX_CONCURRENT_STREAMS = 100.
        burst.extend(frame(SETTINGS, 0, 0, &[0, 3, 0, 0, 0, 100]));
    }
    let (frames, served) = flood_then_request(&env, burst).await;
    let acks = frames
        .iter()
        .filter(|f| f.0 == SETTINGS && f.1 == 1)
        .count();
    // The flood and the empty `SETTINGS` sent with the preface.
    assert_eq!(acks, FLOOD + 1);
    assert!(
        served,
        "no response after the flood ({acks} acknowledgements)"
    );
}

#[tokio::test]
async fn control_frame_floods_close_the_connection_even_while_the_client_reads() {
    for (kind, payload) in [(PING, vec![0; 8]), (SETTINGS, vec![0, 3, 0, 0, 0, 100])] {
        let env = Env::default().await;
        let (mut r, mut w) = connect(env.addr).await.into_split();
        let writer = tokio::spawn(async move {
            let burst: Vec<u8> = (0..20_000)
                .flat_map(|_| frame(kind, 0, 0, &payload))
                .collect();
            let _ = w.write_all(&burst).await;
            w
        });
        // Drain acknowledgements while the writer floods; a peer that reads its replies
        // must still be disconnected, rather than merely held back by backpressure.
        let _ = read_frames_until(&mut r, Duration::from_secs(3), |_| false).await;
        let mut byte = [0];
        let eof = tokio::time::timeout(Duration::from_secs(1), r.read(&mut byte)).await;
        assert!(
            matches!(eof, Ok(Ok(0) | Err(_))),
            "control frame flood {kind} was not closed"
        );
        writer.await.unwrap();
    }
}

// ---------------------------------------------------------------- CONNECT (P8)

/// `SETTINGS_ENABLE_CONNECT_PROTOCOL`.
const ENABLE_CONNECT_PROTOCOL: u16 = 0x8;

#[tokio::test]
async fn extended_connect_is_neither_advertised_nor_accepted() {
    let env = Env::default().await;
    let mut s = connect(env.addr).await;
    let mut b = Vec::new();
    literal(&mut b, b":method", b"CONNECT");
    literal(&mut b, b":protocol", b"websocket");
    literal(&mut b, b":scheme", b"http");
    literal(&mut b, b":path", b"/");
    literal(&mut b, b":authority", b"wspub.example.com");
    literal(&mut b, b"sec-websocket-version", b"13");
    s.write_all(&frame(HEADERS, END_HEADERS, 1, &b))
        .await
        .unwrap();
    let (frames, _) = read_frames(&mut s, Duration::from_millis(800)).await;
    let settings: Vec<(u16, u32)> = frames
        .iter()
        .filter(|f| f.0 == SETTINGS && f.1 == 0)
        .flat_map(|f| {
            f.3.chunks(6)
                .map(|c| {
                    (
                        u16::from_be_bytes([c[0], c[1]]),
                        u32::from_be_bytes([c[2], c[3], c[4], c[5]]),
                    )
                })
                .collect::<Vec<_>>()
        })
        .collect();
    assert!(!settings.is_empty(), "{frames:?}");
    assert!(
        !settings
            .iter()
            .any(|(id, v)| *id == ENABLE_CONNECT_PROTOCOL && *v != 0),
        "{settings:?}"
    );
    // PROTOCOL_ERROR on the stream, no response, nothing upstream.
    assert_eq!(rst_codes(&frames), [(1, 1)], "{frames:?}");
    assert!(!frames.iter().any(|f| f.0 == HEADERS), "{frames:?}");
    assert_eq!(
        env.ws.connections.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    assert!(env.observer.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn plain_connect_over_h2_is_400() {
    let env = Env::default().await;
    let mut s = connect(env.addr).await;
    let mut b = Vec::new();
    literal(&mut b, b":method", b"CONNECT");
    literal(&mut b, b":authority", b"public.example.com:443");
    s.write_all(&frame(HEADERS, END_HEADERS, 1, &b))
        .await
        .unwrap();
    let (frames, _) = read_frames(&mut s, Duration::from_millis(800)).await;
    assert!(
        frames
            .iter()
            .any(|f| f.0 == HEADERS && f.2 == 1 && f.3.first() == Some(&(0x80 | 12))),
        "{frames:?}"
    );
    assert_eq!(
        env.app
            .connections
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}
