//! Upstreams with `allow_plaintext` (configuration.md §4 rule 8): the address of every
//! new connection must be private, whatever the validation let through. The harness skips
//! validation, so these tests reach the transport's own check.

use std::net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::Ordering;
use std::time::Duration;

use abalone_proxy::observe::Outcome;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::harness::*;

/// An upstream with `allow_plaintext` at `authority`, with a route that accepts upgrades.
fn plaintext(authority: &str, http2: bool, mode: &str) -> String {
    let browser = if mode == "browser" {
        "application = \"app\"\npolicy = { allow_any_authenticated = true }\n"
    } else {
        ""
    };
    format!(
        "[[upstreams]]\nid = \"plain\"\nurl = \"http://{authority}\"\nallow_plaintext = true\n\
         http2 = {http2}\nconnect_timeout = \"1s\"\n\
         [[routes]]\nid = \"plain\"\nhost = \"plain.example.com\"\npath = \"/\"\n\
         mode = \"{mode}\"\nupstream = \"plain\"\nallow_upgrade = true\n{browser}"
    )
}

/// The response head of a WebSocket handshake, and its connection.
async fn upgrade(addr: SocketAddr) -> (TcpStream, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(
        b"GET /chat HTTP/1.1\r\nhost: plain.example.com\r\nconnection: Upgrade\r\nupgrade: websocket\r\nsec-websocket-version: 13\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
    )
    .await
    .unwrap();
    let head = tokio::time::timeout(Duration::from_secs(5), read_head(&mut s))
        .await
        .unwrap();
    (s, head)
}

/// Loopback by name, as a literal and as a mapped literal; pooled over HTTP/1.1 and
/// HTTP/2, and dedicated: 502, nothing connected, the reason reported to the observer only.
#[tokio::test]
async fn refused_addresses_are_never_connected() {
    let up = spawn_upstream(echo_handler()).await;
    let port = up.addr.port();
    for host in ["localhost", "127.0.0.1", "[::ffff:127.0.0.1]"] {
        for http2 in [false, true] {
            let toml = plaintext(&format!("{host}:{port}"), http2, "public");
            let env = Env::start(Options::default().extra(&toml)).await;
            let (status, body) = env.get_text("plain.example.com", "/x", &[]).await;
            assert_eq!(status, 502, "{host}");
            assert_eq!(body, "", "{host}");
            let (_s, head) = upgrade(env.addr).await;
            assert_eq!(status_of(&head), 502, "{host}: {head}");
            for word in ["127.0.0.1", "::1", "private", "plaintext"] {
                assert!(!head.contains(word), "{head}");
            }
            assert_eq!(up.connections.load(Ordering::SeqCst), 0, "{host}");
            let refused = env.observer.refused.lock().unwrap().clone();
            assert_eq!(refused.len(), 2, "{host}: {refused:?}");
            for (upstream, address) in refused {
                assert_eq!(upstream.as_str(), "plain");
                assert!(address.to_canonical().is_loopback(), "{address}");
            }
            let requests = &env.observer.requests;
            assert!(
                eventually(Duration::from_secs(2), || requests.lock().unwrap().len()
                    == 2)
                .await
            );
            for r in requests.lock().unwrap().iter() {
                assert_eq!(r.outcome, Outcome::UpstreamError);
            }
        }
    }
}

/// Other failures are not reported as refused addresses, and an upstream permitted by
/// `[development] allow_insecure` alone keeps its loopback address.
#[tokio::test]
async fn only_allow_plaintext_restricts_addresses() {
    let env = Env::default().await;
    assert_eq!(env.get("public.example.com", "/", &[]).await.status(), 200);
    assert_eq!(env.get("dead.example.com", "/", &[]).await.status(), 502);
    assert!(env.observer.refused.lock().unwrap().is_empty());
}

/// Validation refuses a `browser` route here. If one got through, its assertion must not
/// leave: 500 before any connection.
#[tokio::test]
async fn an_assertion_is_never_sent() {
    let up = spawn_upstream(echo_handler()).await;
    let toml = plaintext(&up.addr.to_string(), false, "browser");
    let env = Env::start(Options::default().extra(&toml)).await;
    let (status, _) = env
        .get_text("plain.example.com", "/", &[("cookie", SESSION_COOKIE)])
        .await;
    assert_eq!(status, 500);
    assert_eq!(up.connections.load(Ordering::SeqCst), 0);
    // Not even tried: the assertion is refused before the address is.
    assert!(env.observer.refused.lock().unwrap().is_empty());
}

/// A private address of this machine, and its name if the resolver gives that address for
/// it (as in a container), else its address on the default network. Nothing is sent:
/// connecting a UDP socket only selects a source address.
fn private_address() -> Option<(IpAddr, Option<String>)> {
    let private = |ip: &IpAddr| abalone_core::addr::is_private_network(*ip);
    let name = std::env::var("HOSTNAME")
        .or_else(|_| std::fs::read_to_string("/etc/hostname"))
        .unwrap_or_default();
    let name = name.trim();
    if let Ok(mut found) = (name, 0).to_socket_addrs()
        && let Some(ip) = found.find_map(|a| Some(a.ip()).filter(private))
    {
        return Some((ip, Some(name.to_owned())));
    }
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("10.255.255.254:9").ok()?;
    let ip = s.local_addr().ok()?.ip();
    private(&ip).then_some((ip, None))
}

/// The permitted path, for ordinary requests and upgrades, by address and by name. It
/// needs a private address, which a sandbox without a network does not have.
#[tokio::test]
async fn private_addresses_are_connected() {
    let Some((ip, name)) = private_address() else {
        eprintln!("skipped: no private address on this machine");
        return;
    };
    let listener = TcpListener::bind((ip, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let head = read_head(&mut s).await.to_ascii_lowercase();
                assert!(!head.contains("abalone-assertion"), "{head}");
                if head.contains("upgrade: websocket") {
                    let accept = abalone_proxy::websocket_accept(b"dGhlIHNhbXBsZSBub25jZQ==");
                    let resp = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: upgrade\r\nsec-websocket-accept: {accept}\r\n\r\n"
                    );
                    s.write_all(resp.as_bytes()).await.unwrap();
                    let mut b = [0u8; 4];
                    s.read_exact(&mut b).await.unwrap();
                    s.write_all(&b).await.unwrap();
                } else {
                    s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello")
                        .await
                        .unwrap();
                }
            });
        }
    });
    let mut targets = vec![("public", addr.to_string())];
    // By name too, so through the resolver.
    match name {
        Some(name) => targets.push(("upstream-auth", format!("{name}:{}", addr.port()))),
        None => eprintln!("skipped: no name for this machine's private address"),
    }
    for (mode, authority) in targets {
        let toml = plaintext(&authority, false, mode);
        let env = Env::start(Options::default().extra(&toml)).await;
        let (status, body) = env.get_text("plain.example.com", "/", &[]).await;
        assert_eq!((status.as_u16(), body.as_str()), (200, "hello"));
        let (mut s, head) = upgrade(env.addr).await;
        assert_eq!(status_of(&head), 101, "{head}");
        s.write_all(b"ping").await.unwrap();
        let mut b = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(2), s.read_exact(&mut b))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&b, b"ping");
        assert!(env.observer.refused.lock().unwrap().is_empty());
    }
}
