# Transport prototype findings (ADR 0002)

**Verdict: proceed with hyper.** Every behaviour Abalone needs works with hyper 1.13.1, hyper-util 0.1.22 and h2 0.4.21, in about 300 lines of forwarding code (`src/lib.rs`, 390 lines with comments and helpers). 17 integration tests pass, three runs in a row, in about 4 seconds. The gaps found are small: each is either covered by the load balancer or tunnel in front, or a few dozen lines to close. Nothing justifies the Envoy fallback. Run: `cargo test -j 2`.

## Results

| # | Requirement | Result | Test |
|---|---|---|---|
| — | Hop-by-hop, `Connection`-nominated and spoofed identity headers removed (any letter case); policy header injected | Works | `strips_hop_by_hop_and_identity_headers` |
| — | h2c to HTTP/1.1: `:authority` becomes `Host`, split `Cookie` fields joined, `te` dropped | Works | `h2c_is_translated_to_http11_with_host_and_joined_cookies` |
| — | Two `Host` headers; absolute-form target disagreeing with `Host`; HTTP/2 `Host` disagreeing with `:authority` | 400 | `conflicting_host_headers_are_rejected` |
| 1 | Upload backpressure (256 MB, upstream not reading) | About 7 MB in flight | `upload_is_streamed_with_backpressure` |
| 1 | Download backpressure (256 MB, client not reading) | About 17 MB in flight | `download_is_streamed_with_backpressure` |
| 2 | SSE | Each chunk within 500 ms, no buffering | `sse_chunks_are_not_buffered` |
| 3 | WebSocket (HTTP/1.1 Upgrade): round trip, 1 MB binary frame, close propagation | Works | `websocket_round_trip_and_close_propagation` |
| 4 | Client leaves mid-stream | Upstream sees it after about 50 ms | `client_disconnect_mid_stream_cancels_upstream` |
| 4 | Client leaves mid-upload | Upstream body read fails | `client_disconnect_mid_upload_cancels_upstream` |
| 5 | Slow request head | Closed at the 300 ms header-read timeout | `slow_request_head_is_cut_off` |
| 5 | Upstream response timeout | 504 | `upstream_response_timeout_gives_504` |
| 5 | Upstream connect failure | 502 within 1 s | `upstream_connect_timeout_gives_502` |
| 5 | Idle upgraded connection | Closed at the idle timeout | `idle_upgraded_connection_is_closed` |
| 6 | Duplicate `Content-Length`, `Transfer-Encoding` not ending in `chunked`, obsolete line folding, space before colon | 400, nothing forwarded | `framing_attacks_are_rejected` |
| 6 | Oversized request head | 431 | same |
| 6 | `Content-Length` + `Transfer-Encoding` | Neutralised, not 400 (pitfall 1) | `cl_te_and_bare_lf_behaviour_is_pinned` |
| 7 | Policy denial | 403, upstream never contacted | `policy_denial_is_not_forwarded` |
| 7 | Revocation closes a WebSocket | Within 1 s | `revocation_closes_websocket` |
| 7 | Revocation ends a streaming response (HTTP/1.1 and HTTP/2) | Within 1 s | `revocation_ends_streaming_response` |

The in-flight figures are mostly kernel socket buffers across two loopback hops. The proxy itself holds at most one chunk per direction.

## Pitfalls

1. **`Content-Length` + `Transfer-Encoding`:** hyper follows RFC 9112 §6.3. Chunked framing wins, `Content-Length` is removed before the handler, the connection is closed after the response, and the smuggled request is never read. Abalone can't log or refuse it. `docs/security-requirements.md` should read "rejected or neutralised (connection closed, upstream sees one framing)".
2. **Bare LF accepted:** allowed by RFC 9112 §2.2, and neither hyper nor httparse has a strict mode. Risk: a front proxy that parses it differently. Mitigation: the load balancer normalises, and a test pins the behaviour. A threat-model item.
3. **Upgrades are opt-in in three places:**
   - `serve_connection_with_upgrades` (auto builder) or `.with_upgrades()` (HTTP/1 builder);
   - `hyper::upgrade::on(&mut req)` before `into_parts()`, because the handle lives in the extensions;
   - the same call on the upstream response.

   Miss one and the 101 is sent but the tunnel silently never starts.
4. **Header order is a security property:** remove `Connection`-nominated headers, then identity headers, then inject. Otherwise `Connection: abalone-assertion` from a client could delete the injected header.
5. **HTTP/2 → HTTP/1.1 translation is manual:**
   - set the version to HTTP/1.1, or the legacy client refuses;
   - rewrite the URI to the upstream authority;
   - set `Host` explicitly (the client fills it only when absent);
   - join split `Cookie` fields (RFC 9113 §8.2.3);
   - remove connection-specific headers from responses, which h2 refuses to send to HTTP/2 clients.
6. **Wrapper bodies must forward `size_hint` and `is_end_stream`,** or hyper switches to chunked and `Content-Length` is lost.
7. **Runtime failures:** `max_buf_size` below 8192 panics; `header_read_timeout` needs `.timer(TokioTimer::new())` on the same builder. Config validation must enforce both.
8. **Revocation is a hard close:** HTTP/1.1 closes the connection, HTTP/2 sends `RST_STREAM`, and WebSocket gets a TCP close (the client sees code 1006). A clean close frame needs frame parsing; not needed for v1.
9. **`hyper_util::client::legacy`** is the only pooled hyper client. reqwest is built on it, but the name signals a future replacement. Track it in the dependency review.
10. **Connect timeout not isolated:** TEST-NET-1 failed within 1 s, possibly an immediate network error rather than the timeout. A production test should use a listener with a full backlog that never accepts.

## Behaviour hyper does not give us

- A strict mode refusing bare LF, or answering `Content-Length` + `Transfer-Encoding` with 400.
- **WebSocket over HTTP/2 (RFC 8441):** hyper's server supports it (`http2().enable_connect_protocol()`, `hyper::ext::Protocol`). Using it needs translation to an HTTP/1.1 Upgrade towards the upstream: generate `Sec-WebSocket-Key`, check `Sec-WebSocket-Accept`, map 101 to 200. About 100 lines. Browsers use it only when it's advertised, and behind a load balancer or tunnel the hop to Abalone is HTTP/1.1 anyway. Leave it disabled in v1.
- **Trailers and gRPC:** `te` is removed and the upstream hop is HTTP/1.1. Supporting them would need HTTP/2 upstreams. Out of scope for v1.

## Not covered by the prototype

`X-Forwarded-*` and trusted-proxy handling, route table, `Expect: 100-continue`, per-route body limits, metrics, outbound TLS. All are ordinary code on this base.

## Production estimate

Forwarding core about 300 lines. The full transport with forwarded headers, limits, outbound TLS, metrics and errors: about 1,000–1,500 lines, in line with ADR 0002.
