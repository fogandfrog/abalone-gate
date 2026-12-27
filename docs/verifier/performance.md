# Choosing a verifier mode

Use **`verify` for occasional checks** and **`serve` for sustained traffic or identity lookups**. Both use the same Rust verification code. With eight concurrent workers and pinned keys, the persistent socket handled about 2.5 times as many requests per second as the CLI. Its p95 latency was 3.74 ms versus 9.82 ms.

## Choosing for your application

| Requirement | Suggested mode | Operational cost |
| --- | --- | --- |
| Infrequent checks, batch jobs or no resident process | CLI with pinned keys | Each call starts a process and reads the key file. Rotate the file atomically. No network or writable cache is needed. |
| Infrequent checks with automatic key rotation | CLI with HTTPS JWKS | Give workers a shared, private cache directory. Allow time for the first fetch and later refreshes. |
| Sustained traffic, tight latency budgets or limited spare PIDs | Persistent Unix socket | Supervise one verifier per pod, check readiness and restrict socket access. The process keeps keys in memory between calls. |
| Extended profile attributes | Persistent socket with `/v1/identity` | Configure the internal TLS endpoint and budget for cache misses. Every request still verifies its assertion. |

For CLI deployments, count one child process per simultaneous verification in addition to application workers. For example, eight busy workers can add eight children. With a socket, reserve memory for the resident process and any cached profiles. See the [local API and deployment instructions](../contracts/verifier-api.md).

## v0.1.0-beta.5 benchmark

The [raw measurements](beta.5-benchmark.txt) come from the corrected Linux run. It used a static x86_64 musl executable with the same SHA-256 as the signed beta.5 verifier. The test used Python 3.12.3 on Ubuntu 24.04, two CPUs, 1 GiB of memory, a 128-PID limit, gateway-issued ML-DSA-65 assertions and a local TLS origin. The PHP 8.4 and Python 3.13 compatibility jobs ran separately.

**Correction.** The original CLI column reported the largest child RSS seen by the Python harness up to that point. The socket column sampled one process before and after a batch. Those values cannot establish the cost of a CLI call or a memory ratio between modes. The numbers below replace that comparison.

### Peak memory per CLI invocation

GNU time measured one verifier at a time in 16 independent calls per key source. Values are peak resident set size (RSS) in MiB. The pinned CLI used **3.37 MiB** at peak. No CLI process remains between calls.

| CLI key source | Median peak RSS | Highest peak RSS |
| --- | ---: | ---: |
| pinned keys | 3.37 | 3.37 |
| HTTPS warm | 3.62 | 3.62 |
| HTTPS cold | 4.87 | 4.87 |

### Aggregate memory by worker count

Each cell is the highest memory charge in MiB recorded by Linux cgroup v2 (`memory.peak`) for a fresh group over the entire workload. With pinned keys, increasing client concurrency from 1 to 32 workers raised the CLI peak from **1.19 to 10.32 MiB**. The socket peak stayed between **1.05 and 1.30 MiB**.

| Workload | 1 worker | 8 workers | 16 workers | 32 workers |
| --- | ---: | ---: | ---: | ---: |
| CLI, pinned keys | 1.19 | 3.53 | 6.03 | 10.32 |
| CLI, HTTPS warm | 1.23 | 3.50 | 5.77 | 9.84 |
| CLI, HTTPS cold | 2.95 | 7.28 | 12.76 | 23.06 |
| Socket, pinned keys | 1.12 | 1.05 | 1.18 | 1.30 |
| Socket, identity hit | 1.27 | 1.36 | 1.43 | 1.30 |
| Socket, identity miss | 1.36 | 1.83 | 2.20 | 2.96 |

**Why can a group peak be smaller than one process’s RSS?** RSS includes resident shared pages mapped into the process. Linux charges a shared page to one cgroup, which can be outside the measured group if the executable or key file was already cached. Group charges also include kernel allocations and file cache. Compare modes within the same table. Do not multiply RSS by the worker count or use these charges as a pod memory limit.

### Idle and burst memory at eight workers

All values are in MiB. Idle is `memory.current` after startup and warm-up for the socket. The CLI starts with an empty group. Both peak columns use the same cumulative counter, first after a synchronized wave of eight calls and then after the remaining calls.

| Workload | Idle | Through first burst | Through full run |
| --- | ---: | ---: | ---: |
| CLI, pinned keys | 0.00 | 2.06 | 3.53 |
| CLI, HTTPS warm | 0.00 | 2.13 | 3.50 |
| CLI, HTTPS cold | 0.00 | 5.68 | 7.28 |
| Socket, pinned keys | 0.64 | 1.01 | 1.05 |
| Socket, identity hit | 0.98 | 1.21 | 1.36 |
| Socket, identity miss | 0.97 | 1.59 | 1.83 |

### Timing at eight workers

The timing pass ran without memory instrumentation. Latency includes client calls and CLI startup. The socket was already listening. CPU is total verifier CPU time for the batch, whose size varies by workload.

| Operation | Calls | Requests/s | p50 (ms) | p95 (ms) | CPU (s/batch) |
| --- | ---: | ---: | ---: | ---: | ---: |
| CLI, pinned keys | 128 | 1380.8 | 5.18 | 9.82 | 0.118 |
| CLI, HTTPS warm | 128 | 1344.7 | 5.36 | 10.48 | 0.129 |
| CLI, HTTPS cold | 32 | 31.4 | 248.17 | 285.71 | 1.838 |
| Socket, pinned keys | 128 | 3512.5 | 1.80 | 3.74 | 0.020 |
| Socket, identity hit | 128 | 3606.0 | 1.81 | 3.84 | 0.030 |
| Socket, identity miss | 64 | 726.0 | 10.08 | 14.05 | 0.050 |

## Workload and limitations

- **Isolation.** The benchmark starts a new group for each workload and worker count. The launcher moves itself into the group immediately before executing the verifier. Python clients, the TLS server, the fixture generator and earlier subprocesses stay outside. Socket startup and warm-up count toward its peak.
- **Concurrency.** Client threads start one wave together, followed by 128 more requests at the same worker limit. Identity misses use 64 unique sessions total, including the first wave. Scheduling determines how many short-lived children overlap. The run peak includes the burst and cannot identify a steady-state average.
- **HTTPS.** Warm calls reuse a fresh key set. Each cold CLI call uses a different empty directory, forcing a fetch and cache write. File charges may accumulate. A separate test verifies that concurrent callers sharing one cold directory fetch only once.
- **Identity.** Hits reuse one profile and still verify every assertion. Misses contact the local TLS origin. Real network delays, profile sizes and session reuse will change the results.

## Repeating the comparison

In the [CI workflow](../../.github/workflows/verifier.yml), open **Verifier memory and timing** and expand **Measure isolated verifier processes**. Check the binary SHA-256 against the signed checksums for the version under test. [check.sh](check.sh) creates fixtures, [check.py](check.py) times requests, and [memory_bench.py](memory_bench.py) measures memory. The memory pass requires a delegated cgroup v2 subtree with a driver subgroup. The ordinary client jobs only report timings.

Before setting pod limits, measure the whole pod with realistic session reuse and network latency. Include application workers, shared files and cache storage. Check peak PID usage during a burst and compare p95 with your request budget, including the first request after a restart.

## Dual signature cost

A local ARM64 Linux Docker release build issued 500 distinct assertions per profile for the same wiki session and verified each once with pinned keys. Times are means per assertion. The line size includes the header name and separator.

| Profile | Header bytes | Issue | Verify |
|---|---:|---:|---:|
| ML-DSA-65 | 5,134 | 86 µs | 38 µs |
| ES384+ML-DSA-65 | 5,475 | 182 µs | 258 µs |

The second signature added 341 bytes. The dual fixture leaves 2,205 bytes under the 7,680-byte default. Use `abalone config validate` for the worst case with your own claim limits. Check the [wire format](../contracts/identity-jwt.md#dual-signatures) and budget separately for [internal identity lookup](../contracts/lookup-api.md), which encodes the JSON as a bearer credential.

Reproduce with `cargo test --release -p abalone-jwt --lib assertion_timings -- --ignored --nocapture`. Issuance includes claim mapping and serialization. Verification includes claim checks and cold cache insertion. These in-process numbers exclude process startup, socket I/O and network fetches. Measure your deployment before sizing pods.
