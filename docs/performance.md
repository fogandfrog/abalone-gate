# Abalone and Pomerium in an application staging environment

In a December 2026 migration benchmark, **Abalone with hybrid signatures handled about 24 times as many authenticated requests per second as Pomerium** at 32 persistent connections. This compares warm gateways. We measured the application's PHP and Python verification code separately.

## Gateway throughput

| Gateway | Requests/s | p95 latency |
|---|---:|---:|
| Pomerium v0.34.3-build.2 with Envoy, RS256 | 1,755 | 33.49 ms |
| Abalone v0.1.0-beta.10, ES384 | 42,328 | 1.00 ms |
| Abalone v0.1.0-beta.10, ES384 and ML-DSA-65 | 42,123 | 1.03 ms |

Each figure is the median of three five-second runs on the same host. Each gateway had two vCPUs and 1 GiB of memory and forwarded to the same 1 KiB HTTPS test endpoint. Pomerium used its file databroker and Abalone used Redis over TLS. The driver reused one synthetic session. Across 20 consecutive requests, Abalone reused one signed assertion per mode while Pomerium returned 20 distinct assertions.

The result reflects those session and caching behaviors. It cannot predict page load times or capacity across many users. Both Abalone modes slowed at 64 connections. Repeat the test with your own session mix before sizing a deployment.

## Cost of request limits

A route with one `client_ip` rate, one `user` rate and one `user` concurrency limit (ADR 0016) spends **0.26 µs** per request on checking them, and **1.3 µs** when four threads do nothing but count the same user. In the benchmark above, a request takes about 47 µs of CPU time (two vCPUs at 42,123 requests/s), so the limits add an estimated 0.6 % to 2.8 %, within the 5 % that ADR 0016 allows.

This is an estimate from the checks alone, timed in a container on a developer's Mac in December 2026 (`check_timings` in `abalone-core`). An end-to-end comparison on the same machine (`request_limits_throughput` in `crates/abalone/tests/e2e.rs`) could not confirm it: two routes without limits differed by up to 36 % in one round. Repeat that one on a quiet host.

These figures are for limits counted in memory. With several replicas, a concurrency limit is counted in Redis and adds one round trip per check to every request on its routes, two if the route has both a `client_ip` limit and a `user` or `total` one. That cost depends on the network and has not been measured. Rate limits stay in memory.

## Application verification

We ran the application's shipped adapters against the local verifier over a Unix socket. Both checked every assertion. With hybrid signatures, median verification took **0.20 ms in PHP** and **0.60 ms in Python**. The Python adapter previously took 2.94 ms when it created a new HTTP client per request. Reusing a client per worker brought the hybrid cost within 0.02 ms of ES384 alone.

For a long-running application, reuse the verifier connection pool and close it at worker shutdown. Continue to [verify every request](verifying-abalone-tokens.md).
