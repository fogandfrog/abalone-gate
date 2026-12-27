//! WebSocket upgrades (routing.md §6.4): request checks, the end-to-end
//! `Sec-WebSocket-Accept` check, and the byte tunnel with its limits and re-checks.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http::header::{self, HeaderMap};
use http::{Method, StatusCode, Version};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;

use crate::body::CloseSignal;
use crate::hygiene::connection_has;
use crate::observe::CloseReason;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// `base64(SHA-1(key + GUID))` (RFC 6455 §4.2.2).
#[must_use]
pub fn websocket_accept(key: &[u8]) -> String {
    let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(key);
    ctx.update(WS_GUID.as_bytes());
    STANDARD.encode(ctx.finish().as_ref())
}

/// Whether a request qualifies as a WebSocket upgrade, all checks of §6.4 except
/// `allow_upgrade` and the origin check (the gate's, through `RequestMeta`).
#[must_use]
pub(crate) fn is_websocket_request(method: &Method, version: Version, headers: &HeaderMap) -> bool {
    if *method != Method::GET || version != Version::HTTP_11 || !connection_has(headers, b"upgrade")
    {
        return false;
    }
    let mut upgrades = headers.get_all(header::UPGRADE).iter();
    let (Some(upgrade), None) = (upgrades.next(), upgrades.next()) else {
        return false;
    };
    if !upgrade
        .as_bytes()
        .trim_ascii()
        .eq_ignore_ascii_case(b"websocket")
    {
        return false;
    }
    let mut keys = headers.get_all(header::SEC_WEBSOCKET_KEY).iter();
    let (Some(key), None) = (keys.next(), keys.next()) else {
        return false;
    };
    STANDARD
        .decode(key.as_bytes().trim_ascii())
        .is_ok_and(|k| k.len() == 16)
}

/// Whether the upstream's response completes the handshake for `key`.
#[must_use]
pub(crate) fn upstream_accepted(status: StatusCode, headers: &HeaderMap, key: &[u8]) -> bool {
    if status != StatusCode::SWITCHING_PROTOCOLS {
        return false;
    }
    let upgrade_ok = headers
        .get(header::UPGRADE)
        .is_some_and(|u| u.as_bytes().trim_ascii().eq_ignore_ascii_case(b"websocket"));
    let mut accepts = headers.get_all(header::SEC_WEBSOCKET_ACCEPT).iter();
    let accept_ok = match (accepts.next(), accepts.next()) {
        (Some(a), None) => {
            let expected = websocket_accept(key.trim_ascii());
            aws_lc_rs::constant_time::verify_slices_are_equal(
                a.as_bytes().trim_ascii(),
                expected.as_bytes(),
            )
            .is_ok()
        }
        _ => false,
    };
    upgrade_ok && accept_ok
}

/// How a tunnel ended, and the bytes it carried each way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TunnelEnd {
    pub reason: CloseReason,
    /// Bytes from the first stream (the client) to the second (the upstream).
    pub forward: u64,
    /// Bytes from the second stream to the first.
    pub backward: u64,
}

/// Bidirectional copy, ended by `idle` without bytes, by `close` (re-check failure,
/// `stream_max_duration`, shutdown), by an error or by both sides closing. The copy
/// carries bytes, not WebSocket frames: whatever ends the tunnel closes both connections
/// without a WebSocket close frame (configuration.md §2.12 `shutdown_grace`).
pub(crate) async fn tunnel<A, B>(a: A, b: B, idle: Duration, close: CloseSignal) -> TunnelEnd
where
    A: AsyncRead + AsyncWrite + Unpin + Send,
    B: AsyncRead + AsyncWrite + Unpin + Send,
{
    let start = Instant::now();
    let last = AtomicU64::new(0);
    let (forward, backward) = (AtomicU64::new(0), AtomicU64::new(0));
    let (ar, aw) = tokio::io::split(a);
    let (br, bw) = tokio::io::split(b);
    let copy = async {
        let _ = tokio::try_join!(
            pump(ar, bw, &last, &forward, start),
            pump(br, aw, &last, &backward, start)
        );
    };
    let idle_ms = u64::try_from(idle.as_millis()).unwrap_or(u64::MAX);
    let watchdog = async {
        let tick = idle
            .checked_div(4)
            .unwrap_or(idle)
            .max(Duration::from_millis(5));
        loop {
            tokio::time::sleep(tick).await;
            let now = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
            if now.saturating_sub(last.load(Ordering::Relaxed)) >= idle_ms {
                return;
            }
        }
    };
    let reason = tokio::select! {
        () = copy => CloseReason::Peer,
        () = watchdog => CloseReason::Idle,
        reason = close => reason,
    };
    TunnelEnd {
        reason,
        forward: forward.load(Ordering::Relaxed),
        backward: backward.load(Ordering::Relaxed),
    }
}

async fn pump<R, W>(
    mut r: R,
    mut w: W,
    last: &AtomicU64,
    carried: &AtomicU64,
    start: Instant,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            w.shutdown().await?;
            return Ok(());
        }
        w.write_all(buf.get(..n).unwrap_or_default()).await?;
        carried.fetch_add(u64::try_from(n).unwrap_or(u64::MAX), Ordering::Relaxed);
        last.store(
            u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6455_example() {
        assert_eq!(
            websocket_accept(b"dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn request_checks() {
        let mut h = HeaderMap::new();
        h.insert("connection", "keep-alive, Upgrade".parse().unwrap());
        h.insert("upgrade", "WebSocket".parse().unwrap());
        h.insert(
            "sec-websocket-key",
            "dGhlIHNhbXBsZSBub25jZQ==".parse().unwrap(),
        );
        assert!(is_websocket_request(&Method::GET, Version::HTTP_11, &h));
        assert!(!is_websocket_request(&Method::POST, Version::HTTP_11, &h));
        assert!(!is_websocket_request(&Method::GET, Version::HTTP_2, &h));
        let mut bad = h.clone();
        bad.insert("sec-websocket-key", "c2hvcnQ=".parse().unwrap());
        assert!(!is_websocket_request(&Method::GET, Version::HTTP_11, &bad));
        let mut bad = h.clone();
        bad.insert("upgrade", "h2c".parse().unwrap());
        assert!(!is_websocket_request(&Method::GET, Version::HTTP_11, &bad));
        let mut bad = h;
        bad.remove("connection");
        assert!(!is_websocket_request(&Method::GET, Version::HTTP_11, &bad));
    }

    #[test]
    fn response_checks() {
        let key = b"dGhlIHNhbXBsZSBub25jZQ==";
        let mut h = HeaderMap::new();
        h.insert("upgrade", "websocket".parse().unwrap());
        h.insert(
            "sec-websocket-accept",
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=".parse().unwrap(),
        );
        assert!(upstream_accepted(StatusCode::SWITCHING_PROTOCOLS, &h, key));
        assert!(!upstream_accepted(StatusCode::OK, &h, key));
        let mut bad = h.clone();
        bad.insert(
            "sec-websocket-accept",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAA=".parse().unwrap(),
        );
        assert!(!upstream_accepted(
            StatusCode::SWITCHING_PROTOCOLS,
            &bad,
            key
        ));
        let mut bad = h;
        bad.remove("upgrade");
        assert!(!upstream_accepted(
            StatusCode::SWITCHING_PROTOCOLS,
            &bad,
            key
        ));
    }
}
