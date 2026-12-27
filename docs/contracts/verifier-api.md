# Local verifier v1

Use the static Linux x86_64 musl executable with PHP 8.4 or Python 3.13. It has no Redis, signing key, browser cookie or native language crypto dependency. Applications must reject missing and duplicate Abalone-Assertion headers before frameworks combine them. Never log input, results, request traces or exceptions containing profile data. Authenticate every request, including a hit in your own session cache.

## Install a pinned build

For production, fetch a signed release in a trusted build step. Check the [release identity](../releases.md) independently. Keep tokens out of Docker layers.

```sh
set -eu
tag=${ABALONE_TAG:?Set ABALONE_TAG to the signed release tag you have reviewed}
name=abalone-verifier-$tag-x86_64-linux
gh release download "$tag" -R fogandfrog/abalone-gate -p "$name" -p SHA256SUMS -p SHA256SUMS.sigstore.json
if [ "$tag" = v0.1.0-beta.15 ]; then
  cosign verify-blob --key cosign.pub --insecure-ignore-tlog --bundle SHA256SUMS.sigstore.json SHA256SUMS
else
  cosign verify-blob --certificate-identity https://github.com/fogandfrog/abalone-gate/.github/workflows/release.yml@refs/heads/main \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com --bundle SHA256SUMS.sigstore.json SHA256SUMS
fi
awk -v n="$name" '$2==n {print}' SHA256SUMS | sha256sum -c -
install -m755 "$name" abalone-verifier
```

In either consumer Dockerfile use `COPY --chmod=0755 abalone-verifier /usr/local/bin/abalone-verifier`. Test both clients before changing the pinned version, then roll pods. Roll back by restoring the previous image. Keep the same API major and check the release notes for configuration changes during beta.


## Configuration

Use `--config /etc/abalone/verifier.toml` or set the equivalent environment variables. Prefix uppercase field names with ABALONE_ (for example ABALONE_JWKS_URL). Environment overrides the matching field. Exactly one source must remain. Settings must come from the operator, never request headers.

```toml
issuer = "https://auth.example.com"
audience = "https://wiki.example.com"
algorithm = "ML-DSA-65"
jwks_url = "https://auth.example.com/.abalone/jwks.json"
# jwks_file = "/etc/abalone/keys.json"  # replaces jwks_url
# ca_file = "/etc/abalone/public-ca.pem"
cache_dir = "/var/cache/abalone"
cache_max_age = "10m"
# Optional in serve mode
# lookup_url = "https://gateway.internal/v1/identity"
# lookup_ca_file = "/etc/abalone/internal-ca.pem"
# client_cert_file = "/etc/abalone/client.pem"
# client_key_file = "/etc/abalone/client-key.pem"
```

Set `format` and `algorithm` to match the issuer. Compact `jwt` requires a string (`EdDSA`, `ES384` or `ML-DSA-65`) and rejects arrays of any length. Explicit `jws` supports a string or a nonempty list of those names. Every selected signature must verify. The legacy scalar `ES384+ML-DSA-65` defaults to JWS. Other scalars default to JWT. Lists require explicit JWS. See [wire profiles](identity-jwt.md#general-jws-json).

```toml
format = "jws"
algorithm = ["ES384", "ML-DSA-65"]
```

Use `ABALONE_FORMAT=jws` and `ABALONE_ALGORITHM='["ES384","ML-DSA-65"]'` for the equivalent environment configuration. Use a plain name such as `ABALONE_ALGORITHM=ES384` for a scalar.

Upgrade the PHP and Python helpers to accept commas in JSON and pass the header unchanged. Reject multiple header values before calling either helper. No fallback, composite signatures or nested assertions. Accept only user identities, with zero clock leeway. Synchronize clocks. See [identity checks](identity-jwt.md) and [lookup](lookup-api.md).

* Offline mode reads a public JWKS at startup on each invocation. Write the next complete set alongside the current file, fsync and rename over it. Overlap keys per the rotation schedule in §8 of the identity contract. Restart persistent workers on each replacement. No writable key directory or network needed.
* HTTPS uses TLS 1.3, the Linux system PEM bundle or explicit CA, a 2 second deadline and no redirects. Validate the entire Abalone set (1 MiB, 64 keys maximum). Cache only canonical public fields and refresh metadata. The CLI shares an owner-only directory (0700), atomic snapshots and a lock (3 second wait) across processes. Serve keeps keys in memory. Cache writers can replace the roots of trust. Isolate the UID and all parent directories from untrusted writers. Checksums detect corruption only.
* Cold start fetches on first use. Fresh known keys stay local. HTTP max-age defaults to 300 seconds. Subtract response age and cap at cache_max_age (30s to 600s, integer s or m). Refresh on demand at expiry or once for an unknown key, with one shared 30 second cooldown even after failure. Never use unknown keys. A failed refresh permits known keys only up to the original hard deadline. Reads and failures cannot extend it. Successful refresh replaces the set, including removals. Strict revalidation forbids stale use. No-store and no-cache responses disable the snapshot and fail closed. Emergency revocation can take the full hard interval during an outage.

## Clients and protocol

See [PHP](../verifier/client.php) and [Python](../verifier/client.py). Use the CLI for occasional calls or the socket to amortize startup across workers. Clients set a seven second timeout and must deny access on any exception, unexpected status, malformed output or socket loss. Do not pass assertions through argv or environment.

* `abalone-verifier verify` reads one raw assertion (≤16384 bytes, optional final LF) then EOF on stdin. Writes one JSON object to stdout. Exit 0 means verified, 1 means invalid and 2 means unavailable or configuration error.
* `abalone-verifier serve --socket /run/abalone/verifier.sock` accepts one HTTP/1.1 request per Unix connection, up to 64 connections, 6 seconds each. Overload closes the connection. POST /v1/verify with the same raw assertion bytes, no newline, authorization or assertion headers. Success returns 200 and the same JSON as the CLI. Fields are ver (1), iss, aud, sub, sid, kind, idp (iss and sub), iat, exp, auth_time, jti and claims. Use sub for the application record.
* POST /v1/identity adds an identity object from the internal lookup contract. Requires lookup_url and lookup_ca_file. For mTLS provide both PEM client files. Every request verifies first. Match aud, sub and sid, coalesce lookups per sid, cap at 256 sessions and 64 KiB per response. Use until the earlier of session expiry and latest verified token expiry. Lookup failure never disables /v1/verify.
* GET /healthz reports process health. GET /readyz checks keys, including lazy refresh. Success returns 200 and {"ok":true}. Errors use {"error":"invalid_assertion"} (401), {"error":"unavailable"} (503) or {"error":"not_found"} (404 for disabled or unknown routes). No error grants access.

## Pod lifecycle

For CLI-only pods keep the existing app entrypoint and use environment configuration. Mount a memory-backed emptyDir at /var/cache/abalone and set ABALONE_CACHE_DIR=/var/cache/abalone/private so the process creates the 0700 child. Use one non-root UID per trust boundary.

For persistent mode use a supervisor or the [native sidecar example](../verifier/pod.yaml). Start under a non-root UID with umask 007 and a dedicated socket directory. The socket is 0660. Only trusted workers may write its parent. A lock excludes concurrent startups and a refused same-owner stale socket is removed after a crash. Probe readiness using curl over the socket. Forward TERM, allow at least 7 seconds to drain and restart after failure. Workers must reject requests until ready again.

For a single image register this command under the existing supervisor alongside PHP-FPM or Uvicorn.

```sh
exec abalone-verifier serve --config /etc/abalone/verifier.toml --socket /run/abalone/verifier.sock
```

In Classic .build/bootstrap.sh and Server api/entrypoint.sh respectively, wait for readiness before launching the app. With a sidecar Kubernetes supervises the verifier.

```sh
curl --fail --silent --max-time 6 --unix-socket /run/abalone/verifier.sock http://localhost/readyz >/dev/null || exit 1
exec php-fpm -F
# Server uses this final line instead
# exec uvicorn api.main:app --host 0.0.0.0 --port 8000
```

## Testing and sizing

See [Choosing a verifier mode](../verifier/performance.md) for the beta.5 benchmarks, CLI and Unix socket trade-offs, and guidance on sizing pods and repeating the measurements.
